use crate::{
    args::DisplayOptions, datagen, lorem, stdio::Stdio, trace::TraceSink, CliError, CliResult,
};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zstd_codec::{
    compress_bound, decode, encode::MAX_COMPRESSION_LEVEL, DecodeStatus, Decoder, DecoderOptions,
    DictionaryContentType, Encoder, EncoderOptions, ResetDirective,
};
use zstd_core::{
    xxhash::{xxh64, Xxh64},
    CodecError, Result as CodecResult, VERSION_STRING,
};

const TIMELOOP_MICROSEC: u64 = 1_000_000;
const TIMELOOP_NANOSEC: u64 = TIMELOOP_MICROSEC * 1_000;
const KB: usize = 1 << 10;
const MB: usize = 1 << 20;
const GB: usize = 1 << 30;

const BMK_TIMETEST_DEFAULT_S: u64 = 3;
const BMK_RUNTEST_DEFAULT_MS: u32 = 1_000;
// These reference tuning constants are not used by the active timing loop.
#[allow(dead_code)]
const ACTIVEPERIOD_MICROSEC: u64 = 70 * TIMELOOP_MICROSEC;
#[allow(dead_code)]
const COOLPERIOD_SEC: u64 = 10;
const ZSTD_GIT_COMMIT_STRING: &str = match option_env!("ZSTD_GIT_COMMIT") {
    Some(commit) => commit,
    None => "",
};
const MB_UNIT: f64 = 1_000_000.0;
const MEMORY_STEP: usize = 64 * MB;
const MAX_MEMORY: usize = if usize::BITS == 32 {
    2 * GB - MEMORY_STEP
} else {
    (1u64 << (usize::BITS - 31)) as usize
};
const MARKS: [&str; 4] = [" |", " /", " =", " \\"];

macro_rules! debug_output {
    ($($arg:tt)*) => {
        if option_env!("DEBUG").and_then(|value| value.parse::<i32>().ok()) >= Some(1) {
            // Diagnostic output must not change a benchmark's result.
            let _ = std::io::Write::write_fmt(&mut std::io::stderr().lock(), format_args!($($arg)*));
        }
    };
}

macro_rules! return_quiet_error {
    ($error:expr, $($arg:tt)*) => {{
        debug_output!("{}: {}: \nError : {} \n", file!(), line!(), format_args!($($arg)*));
        return Err($error);
    }};
}

#[cfg(test)]
macro_rules! control {
    ($value:expr, $pattern:pat => $result:expr) => {
        match $value {
            $pattern => $result,
            _ => {
                debug_output!("error: {} \n", stringify!(matches!($value, $pattern)));
                std::process::abort();
            }
        }
    };
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct RunTime {
    nanoseconds_per_run: f64,
    sum_of_returns: usize,
}

type RunOutcome = Result<RunTime, usize>;

#[cfg(test)]
fn is_successful_run_outcome(outcome: &RunOutcome) -> bool {
    outcome.is_ok()
}

#[cfg(test)]
fn extract_run_time(outcome: RunOutcome) -> RunTime {
    control!(outcome, Ok(run_time) => run_time)
}

#[cfg(test)]
fn extract_error_result(outcome: RunOutcome) -> usize {
    control!(outcome, Err(error) => error)
}

type BenchFn<'a, C> = dyn FnMut(&mut C, &[u8], &mut [u8]) -> usize + 'a;
type InitFn<'a, C> = dyn FnMut(&mut C) + 'a;
type ErrorFn<'a> = dyn FnMut(usize) -> bool + 'a;

struct BenchBlock<'a> {
    source: &'a [u8],
    destination_buffer: usize,
    destination_range: Range<usize>,
}

impl BenchBlock<'_> {
    fn destination<'a>(&self, buffers: &'a mut [&mut [u8]]) -> &'a mut [u8] {
        buffers
            .get_mut(self.destination_buffer)
            .and_then(|buffer| buffer.get_mut(self.destination_range.clone()))
            .expect("benchmark destination range must fit its backing buffer")
    }
}

struct BenchParams<'a, 'buffers, C> {
    bench_fn: &'a mut BenchFn<'a, C>,
    context: &'a mut C,
    init_fn: Option<&'a mut InitFn<'a, C>>,
    error_fn: Option<&'a mut ErrorFn<'a>>,
    blocks: &'a [BenchBlock<'buffers>],
    destinations: &'a mut [&'buffers mut [u8]],
    block_results: Option<&'a mut [usize]>,
}

fn bench_function<C>(params: &mut BenchParams<'_, '_, C>, loops: u32) -> RunOutcome {
    let loops = loops.max(1);
    for block in params.blocks {
        block.destination(params.destinations).fill(0xE5);
    }

    let start = Instant::now();
    if let Some(init) = params.init_fn.as_mut() {
        init(params.context);
    }
    let mut sum_of_returns = 0usize;
    for pass in 0..loops {
        for (index, block) in params.blocks.iter().enumerate() {
            let destination = block.destination(params.destinations);
            let result = (params.bench_fn)(params.context, block.source, destination);
            // Only the first pass contributes sizes and can fail the timed run.
            if pass == 0 {
                if let Some(results) = params.block_results.as_deref_mut() {
                    results[index] = result;
                }
                if params.error_fn.as_mut().is_some_and(|check| check(result)) {
                    return_quiet_error!(
                        result,
                        "Function benchmark failed on block {} (of size {}) with error {}",
                        index,
                        block.source.len() as u32,
                        result as i32
                    );
                }
                sum_of_returns = sum_of_returns.wrapping_add(result);
            }
        }
    }

    Ok(RunTime {
        nanoseconds_per_run: start.elapsed().as_nanos() as f64 / f64::from(loops),
        sum_of_returns,
    })
}

struct TimedFnState {
    time_spent_ns: u64,
    time_budget_ns: u64,
    run_budget_ns: u64,
    fastest_run: RunTime,
    loops: u32,
    #[allow(dead_code, reason = "Retain the upstream benchmark cooling timestamp")]
    cool_time: Instant,
}

impl TimedFnState {
    fn new(total_ms: u32, run_ms: u32) -> Self {
        let total_ms = total_ms.max(1);
        let run_ms = run_ms.clamp(1, total_ms);
        let nanoseconds_per_millisecond = TIMELOOP_NANOSEC / 1_000;
        Self {
            time_spent_ns: 0,
            time_budget_ns: u64::from(total_ms) * nanoseconds_per_millisecond,
            run_budget_ns: u64::from(run_ms) * nanoseconds_per_millisecond,
            fastest_run: RunTime {
                nanoseconds_per_run: TIMELOOP_NANOSEC as f64 * 2_000_000_000.0,
                sum_of_returns: usize::MAX,
            },
            loops: 1,
            cool_time: Instant::now(),
        }
    }

    #[cfg(test)]
    fn init_static(
        storage: &mut std::mem::MaybeUninit<Self>,
        total_ms: u32,
        run_ms: u32,
    ) -> &mut Self {
        // Typed storage guarantees the size, alignment, and non-nullness checked in C.
        storage.write(Self::new(total_ms, run_ms))
    }

    #[cfg(test)]
    fn reset(&mut self, total_ms: u32, run_ms: u32) {
        *self = Self::new(total_ms, run_ms);
    }

    fn is_completed(&self) -> bool {
        self.time_spent_ns >= self.time_budget_ns
    }
}

fn bench_timed_fn<C>(state: &mut TimedFnState, params: &mut BenchParams<'_, '_, C>) -> RunOutcome {
    let run_budget_ns = state.run_budget_ns as f64;
    let minimum_run_ns = (state.run_budget_ns / 2) as f64;
    // The reference uses the stored best as a baseline but does not update it.
    let best_run = state.fastest_run;

    loop {
        let run = bench_function(params, state.loops)?;
        let duration_ns = run.nanoseconds_per_run * f64::from(state.loops);
        state.time_spent_ns = state.time_spent_ns.wrapping_add(duration_ns as u64);

        state.loops = if duration_ns > run_budget_ns / 50.0 {
            let fastest_ns = best_run.nanoseconds_per_run.min(run.nanoseconds_per_run);
            ((run_budget_ns / fastest_ns) as u32).saturating_add(1)
        } else {
            state
                .loops
                .checked_mul(10)
                .expect("benchmark loop count overflow")
        };

        if duration_ns >= minimum_run_ns {
            return Ok(if run.nanoseconds_per_run < best_run.nanoseconds_per_run {
                run
            } else {
                best_run
            });
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BenchMode {
    Both,
    CompressOnly,
    DecodeOnly,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SampleKind {
    Lorem,
    /// Probabilities are in [0, 1]; `None` uses the generator's default literal distribution.
    Bytes {
        match_probability: f64,
        literal_probability: Option<f64>,
    },
}

#[derive(Clone, Debug)]
pub enum BenchInput {
    Files {
        paths: Vec<PathBuf>,
        dictionary: Option<PathBuf>,
        separate: bool,
    },
    Synthetic(SampleKind),
}

#[derive(Clone, Debug)]
pub struct BenchOptions {
    pub mode: BenchMode,
    pub encoder: EncoderOptions,
    pub block_size: Option<NonZeroUsize>,
    /// Measured separately for each enabled codec direction.
    pub time_budget: Duration,
}

impl Default for BenchOptions {
    fn default() -> Self {
        Self {
            mode: BenchMode::Both,
            encoder: EncoderOptions::default(),
            block_size: None,
            time_budget: Duration::from_secs(BMK_TIMETEST_DEFAULT_S),
        }
    }
}

#[derive(Clone, Debug)]
pub struct BenchCommand {
    pub input: BenchInput,
    pub options: BenchOptions,
    /// Inclusive; absent means benchmark only `options.encoder.level`.
    pub last_level: Option<i32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BenchResult {
    pub compressed_bytes: usize,
    pub compression_bytes_per_second: Option<u64>,
    pub decompression_bytes_per_second: Option<u64>,
    pub compression_memory_bytes: Option<usize>,
    /// Byte offset of a round-trip mismatch, which is reported separately from codec errors.
    pub first_mismatch: Option<usize>,
}

/// Fills the destination reproducibly for a given generator, size and seed.
pub fn generate_sample(dst: &mut [u8], kind: SampleKind, seed: u32) -> CliResult<()> {
    match kind {
        SampleKind::Lorem => lorem::gen_buffer(dst, seed),
        SampleKind::Bytes {
            match_probability,
            literal_probability,
        } => {
            let literal_probability = literal_probability.unwrap_or(0.0);
            if !(0.0..=1.0).contains(&match_probability)
                || !(0.0..=1.0).contains(&literal_probability)
            {
                return Err(CliError::Usage(
                    "benchmark probabilities must be between 0 and 1".into(),
                ));
            }
            datagen::gen_buffer(dst, match_probability, literal_probability, seed);
        }
    }
    Ok(())
}

/// One level; each slice is a distinct file. Time passes over in-memory blocks, not file I/O.
pub fn benchmark_memory(
    inputs: &[&[u8]],
    dictionary: Option<&[u8]>,
    options: &BenchOptions,
) -> CodecResult<BenchResult> {
    benchmark_memory_with(inputs, dictionary, options, None, |_| Ok(()))
}

/// Runs the memory benchmark with caller-owned compressed storage.
///
/// Each nonempty input block writes a frame at the start of its own
/// [`compress_bound`]-sized slot, in input order. `compressed_bytes` sums the
/// frame sizes, not their slot sizes. In decode-only mode, the destination
/// instead holds a contiguous copy of the compressed inputs.
///
/// If the destination cannot hold all slots (or all input bytes in decode-only
/// mode), returns [`CodecError::DestinationTooSmall`] without writing to it.
pub fn benchmark_memory_into(
    inputs: &[&[u8]],
    destination: &mut [u8],
    dictionary: Option<&[u8]>,
    options: &BenchOptions,
) -> CodecResult<BenchResult> {
    benchmark_memory_with(inputs, dictionary, options, Some(destination), |_| Ok(()))
}

fn init_encoder(
    encoder: &mut Encoder,
    mut options: EncoderOptions,
    dictionary: Option<&Arc<[u8]>>,
) -> CodecResult<()> {
    encoder.reset(ResetDirective::SessionAndParameters)?;
    if options.workers.workers == 1 {
        options.workers.workers = 0;
    }
    encoder.set_options(options)?;
    if let Some(bytes) = dictionary {
        encoder.load_dictionary(Arc::clone(bytes), DictionaryContentType::Auto)?;
    }
    Ok(())
}

fn init_decoder(
    decoder: &mut Decoder,
    options: DecoderOptions,
    dictionary: Option<&Arc<[u8]>>,
) -> CodecResult<()> {
    decoder.reset(ResetDirective::SessionAndParameters)?;
    decoder.set_options(options)?;
    if let Some(bytes) = dictionary {
        decoder.load_dictionary(Arc::clone(bytes), DictionaryContentType::Auto)?;
    }
    Ok(())
}

fn decode_first_frame(decoder: &mut Decoder, src: &[u8], dst: &mut [u8]) -> CodecResult<usize> {
    let (mut input, mut output) = (0, 0);
    loop {
        if output == dst.len() {
            return Err(CodecError::DestinationTooSmall);
        }
        let progress = decoder.decode_step(&src[input..], &mut dst[output..])?;
        input += progress.consumed;
        output += progress.produced;
        if progress.status == DecodeStatus::FrameFinished {
            return Ok(output);
        }
        if input == src.len() && progress.consumed == 0 && progress.produced == 0 {
            return Err(CodecError::NoProgressInputEmpty);
        }
    }
}

fn time_codec<C>(
    state: &mut TimedFnState,
    codec: &mut C,
    blocks: &[BenchBlock<'_>],
    destination: &mut [u8],
    block_results: Option<&mut [usize]>,
    mut init: impl FnMut(&mut C) -> CodecResult<()>,
    mut run: impl FnMut(&mut C, &[u8], &mut [u8]) -> CodecResult<usize>,
) -> CodecResult<RunTime> {
    struct Context<'a, C> {
        codec: &'a mut C,
        init_result: CodecResult<()>,
        failure: Option<CodecError>,
    }

    // The shared timer classifies callback return sizes. Keep the actual error
    // typed in the adapter rather than encoding it as an unsigned error code.
    const FAILED: usize = usize::MAX;
    let mut context = Context {
        codec,
        init_result: Ok(()),
        failure: None,
    };
    let mut init_fn = |ctx: &mut Context<'_, C>| {
        ctx.init_result = init(ctx.codec);
    };
    let mut bench_fn = |ctx: &mut Context<'_, C>, src: &[u8], dst: &mut [u8]| match ctx
        .init_result
        .and_then(|()| run(ctx.codec, src, dst))
    {
        Ok(written) => written,
        Err(error) => {
            ctx.failure = Some(error);
            FAILED
        }
    };
    let outcome = bench_timed_fn(
        state,
        &mut BenchParams {
            bench_fn: &mut bench_fn,
            context: &mut context,
            init_fn: Some(&mut init_fn),
            error_fn: Some(&mut |size| size == FAILED),
            blocks,
            destinations: &mut [destination],
            block_results,
        },
    );
    outcome.map_err(|_| {
        context
            .failure
            .expect("a failed codec callback records its error")
    })
}

fn zeroed_buffer(size: usize) -> CodecResult<Vec<u8>> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(size)?;
    buffer.resize(size, 0);
    Ok(buffer)
}

fn next_range(position: &mut usize, size: usize) -> CodecResult<Range<usize>> {
    let start = *position;
    *position = start.checked_add(size).ok_or(CodecError::WrongSourceSize)?;
    Ok(start..*position)
}

enum BenchEvent<'a> {
    Start(usize),
    Progress {
        mark: usize,
        sizes: (usize, usize),
        speeds: (u64, Option<u64>),
    },
    Mismatch {
        offset: usize,
        sample: usize,
        position: usize,
        hashes: (u64, u64),
        inputs: &'a [&'a [u8]],
        decoded: &'a [u8],
    },
}

fn benchmark_memory_with<E: From<CodecError>>(
    inputs: &[&[u8]],
    dictionary: Option<&[u8]>,
    options: &BenchOptions,
    destination: Option<&mut [u8]>,
    mut report: impl FnMut(BenchEvent<'_>) -> Result<(), E>,
) -> Result<BenchResult, E> {
    let loaded_size = inputs.iter().try_fold(0usize, |total, input| {
        total
            .checked_add(input.len())
            .ok_or(CodecError::WrongSourceSize)
    })?;
    if loaded_size == 0 {
        return Err(CodecError::WrongSourceSize.into());
    }
    let mut compress_blocks = Vec::new();
    let mut decode_ranges = Vec::new();
    let mut compressed_capacity = 0;
    let mut decoded_size = 0;
    let decode_only = options.mode == BenchMode::DecodeOnly;
    if decode_only {
        decode_ranges
            .try_reserve_exact(inputs.len())
            .map_err(CodecError::from)?;
        for input in inputs {
            let size =
                decode::decompressed_size(input)?.ok_or(CodecError::UnsupportedFrameParameter)?;
            let size = usize::try_from(size).map_err(|_| CodecError::WrongSourceSize)?;
            decode_ranges.push(next_range(&mut decoded_size, size)?);
        }
    } else {
        let block_size = options
            .block_size
            .map(NonZeroUsize::get)
            .filter(|&size| size >= 32)
            .unwrap_or(loaded_size);
        for input in inputs {
            let count = input.len().div_ceil(block_size);
            compress_blocks
                .try_reserve(count)
                .map_err(CodecError::from)?;
            if options.mode == BenchMode::Both {
                decode_ranges.try_reserve(count).map_err(CodecError::from)?;
            }
            for block in input.chunks(block_size) {
                compress_blocks.push(BenchBlock {
                    source: block,
                    destination_buffer: 0,
                    destination_range: next_range(
                        &mut compressed_capacity,
                        compress_bound(block.len())?,
                    )?,
                });
                if options.mode == BenchMode::Both {
                    decode_ranges.push(next_range(&mut decoded_size, block.len())?);
                }
            }
        }
    }

    let stage_decode_input = decode_only && destination.is_some();
    let mut owned_compressed;
    let compressed = if let Some(destination) = destination {
        let required = if decode_only {
            loaded_size
        } else {
            compressed_capacity
        };
        destination
            .get_mut(..required)
            .ok_or(CodecError::DestinationTooSmall)?
    } else {
        owned_compressed = zeroed_buffer(compressed_capacity)?;
        owned_compressed.as_mut_slice()
    };
    if stage_decode_input {
        let mut remaining = &mut *compressed;
        for input in inputs {
            let (part, rest) = remaining.split_at_mut(input.len());
            part.copy_from_slice(input);
            remaining = rest;
        }
    } else if !decode_only {
        datagen::gen_buffer(compressed, 0.10, 0.50, 1);
    }
    let mut compressed_sizes = Vec::new();
    compressed_sizes
        .try_reserve_exact(compress_blocks.len())
        .map_err(CodecError::from)?;
    compressed_sizes.resize(compress_blocks.len(), 0);
    let mut decoded = zeroed_buffer(decoded_size)?;
    let dictionary = dictionary.filter(|bytes| !bytes.is_empty()).map(Arc::from);
    let original_hash = if options.mode == BenchMode::Both {
        let mut hash = Xxh64::new(0);
        for input in inputs {
            hash.update(input);
        }
        Some(hash.digest())
    } else {
        None
    };

    let mut encoder = Encoder::new(EncoderOptions::default())?;
    let decoder_options = if decode_only {
        DecoderOptions::default()
    } else {
        DecoderOptions {
            format: options.encoder.format,
            ..DecoderOptions::default()
        }
    };
    let mut decoder = Decoder::new(decoder_options)?;
    let time_ms = options.time_budget.as_millis().min(u128::from(u32::MAX)) as u32;
    let mut compress_time = TimedFnState::new(time_ms, BMK_RUNTEST_DEFAULT_MS);
    let mut decode_time = TimedFnState::new(time_ms, BMK_RUNTEST_DEFAULT_MS);
    let uncompressed_size = if decode_only {
        decoded_size
    } else {
        loaded_size
    };
    let mut compressed_size = if decode_only { loaded_size } else { 0 };
    let mut compress_speed = 0;
    let mut decode_speed = 0;
    let mut mark = 0;
    let speed = |run: RunTime| {
        (uncompressed_size as f64 * TIMELOOP_NANOSEC as f64 / run.nanoseconds_per_run) as u64
    };
    report(BenchEvent::Start(uncompressed_size))?;
    loop {
        let run_compress = !decode_only && !compress_time.is_completed();
        let run_decode = options.mode != BenchMode::CompressOnly && !decode_time.is_completed();
        if !run_compress && !run_decode {
            break;
        }
        if run_compress {
            let run = time_codec(
                &mut compress_time,
                &mut encoder,
                &compress_blocks,
                compressed,
                Some(&mut compressed_sizes),
                |encoder| init_encoder(encoder, options.encoder, dictionary.as_ref()),
                Encoder::compress,
            )?;
            compressed_size = run.sum_of_returns;
            compress_speed = compress_speed.max(speed(run));
            report(BenchEvent::Progress {
                mark,
                sizes: (uncompressed_size, compressed_size),
                speeds: (compress_speed, None),
            })?;
        }
        if run_decode {
            let mut decode_blocks = Vec::new();
            decode_blocks
                .try_reserve_exact(decode_ranges.len())
                .map_err(CodecError::from)?;
            if decode_only {
                let mut remaining: &[u8] = compressed;
                for (&source, range) in inputs.iter().zip(&decode_ranges) {
                    let source = if stage_decode_input {
                        let (part, rest) = remaining.split_at(source.len());
                        remaining = rest;
                        part
                    } else {
                        source
                    };
                    decode_blocks.push(BenchBlock {
                        source,
                        destination_buffer: 0,
                        destination_range: range.clone(),
                    });
                }
            } else {
                for ((block, &size), range) in compress_blocks
                    .iter()
                    .zip(&compressed_sizes)
                    .zip(&decode_ranges)
                {
                    let start = block.destination_range.start;
                    decode_blocks.push(BenchBlock {
                        source: &compressed[start..start + size],
                        destination_buffer: 0,
                        destination_range: range.clone(),
                    });
                }
            }
            let run = time_codec(
                &mut decode_time,
                &mut decoder,
                &decode_blocks,
                &mut decoded,
                None,
                |decoder| init_decoder(decoder, decoder_options, dictionary.as_ref()),
                decode_first_frame,
            )?;
            decode_speed = decode_speed.max(speed(run));
            report(BenchEvent::Progress {
                mark,
                sizes: (uncompressed_size, compressed_size),
                speeds: (compress_speed, Some(decode_speed)),
            })?;
        }
        mark = (mark + 1) % MARKS.len();
    }

    let mut first_mismatch = None;
    if let Some(original_hash) = original_hash {
        let decoded_hash = xxh64(&decoded, 0);
        if original_hash != decoded_hash {
            first_mismatch = inputs
                .iter()
                .flat_map(|input| input.iter())
                .zip(&decoded)
                .position(|(original, restored)| original != restored);
            if let Some(offset) = first_mismatch {
                let sample = decode_ranges.partition_point(|range| range.end <= offset);
                report(BenchEvent::Mismatch {
                    offset,
                    sample,
                    position: offset - decode_ranges[sample].start,
                    hashes: (original_hash, decoded_hash),
                    inputs,
                    decoded: &decoded,
                })?;
            }
        }
    }
    let window = 1usize
        .checked_shl(options.encoder.search.window_log.unwrap_or(0))
        .ok_or(CodecError::ParameterOutOfBounds)?;
    let memory = window
        .checked_add(encoder.memory_usage()?)
        .ok_or(CodecError::AllocationFailed)?;
    Ok(BenchResult {
        // The reference API reports the last input block's size in decode-only
        // mode, while its display uses the total compressed size.
        compressed_bytes: if decode_only {
            inputs.last().map_or(0, |input| input.len())
        } else {
            compressed_size
        },
        compression_bytes_per_second: (!decode_only).then_some(compress_speed),
        decompression_bytes_per_second: (options.mode != BenchMode::CompressOnly)
            .then_some(decode_speed),
        compression_memory_bytes: Some(memory),
        first_mismatch,
    })
}

fn benchmark_levels(
    inputs: &[&[u8]],
    dictionary: Option<&[u8]>,
    command: &BenchCommand,
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
    name: &str,
) -> CliResult<()> {
    let basename = name
        .rsplit_once('\\')
        .or_else(|| name.rsplit_once('/'))
        .map_or(name, |(_, name)| name);
    let name = basename
        .char_indices()
        .rev()
        .nth(16)
        .map_or(basename, |(start, _)| &basename[start..]);
    let start = command.options.encoder.level;
    let end = command.last_level.unwrap_or(start);
    if end > MAX_COMPRESSION_LEVEL {
        return Err(CliError::Usage("Invalid Compression Level".into()));
    }
    if end < start {
        return Err(CliError::Usage("Invalid Compression Level Range".into()));
    }

    if display.level == 1 {
        let input_size: usize = inputs.iter().map(|input| input.len()).sum();
        let block_kb = command.options.block_size.map_or(0, NonZeroUsize::get) / KB;
        writeln!(
            stdio.stdout,
            "bench {VERSION_STRING} {ZSTD_GIT_COMMIT_STRING}: input {input_size} bytes, {} seconds, {block_kb} KB blocks",
            command.options.time_budget.as_secs(),
        )?;
        stdio.stdout.flush()?;
    }
    let mut options = command.options.clone();
    for level in start..=end {
        options.encoder.level = level;
        let mut sizes = (0, 0);
        let result = benchmark_memory_with(
            inputs,
            dictionary,
            &options,
            None,
            |event| -> CliResult<()> {
                match event {
                    BenchEvent::Start(size) if display.level >= 2 => {
                        write!(
                            stdio.stdout,
                            "\r{:70}\r{}-{name:<17} :{size:10} -> \r",
                            "", MARKS[0]
                        )?;
                        stdio.stdout.flush()?;
                    }
                    BenchEvent::Progress {
                        mark,
                        sizes: (original, compressed),
                        speeds: (compression, decompression),
                    } => {
                        sizes = (original, compressed);
                        if display.level >= 2 {
                            let ratio = original as f64 / compressed as f64;
                            let ratio_digits =
                                1 + usize::from(ratio < 100.0) + usize::from(ratio < 10.0);
                            let c_speed = compression as f64 / MB_UNIT;
                            let speed_digits = 1 + usize::from(c_speed < 10.0);
                            write!(
                                stdio.stdout,
                                "{}-{name:<17} :{original:10} ->{compressed:10} \
                                 (x{ratio:5.ratio_digits$}), {c_speed:6.speed_digits$} MB/s",
                                MARKS[mark]
                            )?;
                            if let Some(speed) = decompression {
                                write!(stdio.stdout, ", {:6.1} MB/s", speed as f64 / MB_UNIT)?;
                            } else {
                                write!(stdio.stdout, " ")?;
                            }
                            write!(stdio.stdout, "\r")?;
                            stdio.stdout.flush()?;
                        }
                    }
                    BenchEvent::Mismatch {
                        offset,
                        sample,
                        position,
                        hashes: (original_hash, decoded_hash),
                        inputs,
                        decoded,
                    } => {
                        writeln!(
                            stdio.stderr,
                            "!!! WARNING !!! {name:>14} : Invalid Checksum : {:x} != {:x}   ",
                            original_hash as u32, decoded_hash as u32
                        )?;
                        writeln!(
                            stdio.stderr,
                            "Decoding error at pos {offset} \
                             (sample {sample}, block {}, pos {position}) ",
                            position / (128 * KB)
                        )?;
                        let start = offset.saturating_sub(5);
                        let end = offset.saturating_add(3).min(decoded.len());
                        let write_context = |stderr: &mut dyn Write,
                                             bytes: &mut dyn Iterator<Item = u8>|
                         -> io::Result<()> {
                            for (index, byte) in (start..end).zip(bytes) {
                                if index == offset {
                                    write!(stderr, " :{byte:02X}:  ")?;
                                } else {
                                    write!(stderr, "{byte:02X} ")?;
                                }
                            }
                            writeln!(stderr, " ")
                        };
                        write!(stdio.stderr, "origin: ")?;
                        write_context(
                            stdio.stderr,
                            &mut inputs
                                .iter()
                                .flat_map(|input| input.iter().copied())
                                .skip(start),
                        )?;
                        write!(stdio.stderr, "decode: ")?;
                        write_context(stdio.stderr, &mut decoded[start..end].iter().copied())?;
                        stdio.stderr.flush()?;
                    }
                    BenchEvent::Start(_) => {}
                }
                Ok(())
            },
        )?;

        if display.level == 1 {
            let (original, compressed) = sizes;
            let ratio = original as f64 / compressed as f64;
            let c_speed = result.compression_bytes_per_second.unwrap_or(0) as f64 / MB_UNIT;
            let d_speed = result.decompression_bytes_per_second.unwrap_or(0) as f64 / MB_UNIT;
            writeln!(
                stdio.stdout,
                "-{level:<3}{compressed:11} ({ratio:5.3}) {c_speed:6.2} MB/s {d_speed:6.1} MB/s  {name}"
            )?;
            stdio.stdout.flush()?;
        } else if display.level >= 2 {
            writeln!(stdio.stdout, "{level:2}#")?;
            stdio.stdout.flush()?;
        }
    }
    Ok(())
}

fn find_max_memory(required: u64) -> usize {
    let step = MEMORY_STEP as u64;
    let mut probe = ((required / step + 2).saturating_mul(step)).min(MAX_MEMORY as u64) as usize;
    while probe > 0 {
        // The extra allocation step probes headroom without touching the pages.
        let mut buffer = Vec::<u8>::new();
        let fits = buffer.try_reserve_exact(probe).is_ok();
        probe -= MEMORY_STEP;
        if fits {
            break;
        }
    }
    probe
}

fn regular_file_size(path: &Path) -> CliResult<u64> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: Some(path.to_owned()),
        source,
    })?;
    if !metadata.is_file() {
        return Err(CliError::Policy(format!(
            "Cannot evaluate size of {}: not a regular file",
            path.display()
        )));
    }
    Ok(metadata.len())
}

fn read_sample_file(
    path: &Path,
    output: &mut [u8],
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
) -> CliResult<()> {
    let path_error = |source| CliError::Io {
        path: Some(path.to_owned()),
        source,
    };
    let mut file = File::open(path).map_err(path_error)?;
    if display.level >= 2 {
        write!(stdio.stdout, "Loading {}...       \r", path.display())?;
        stdio.stdout.flush()?;
    }
    file.read_exact(output).map_err(path_error)
}

fn benchmark_files(
    paths: &[PathBuf],
    dictionary_path: Option<&Path>,
    command: &BenchCommand,
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
) -> CliResult<()> {
    if paths.is_empty() {
        return Err(CliError::Usage("No Files to Benchmark".into()));
    }
    if command.last_level.unwrap_or(command.options.encoder.level) > MAX_COMPRESSION_LEVEL {
        return Err(CliError::Usage("Invalid Compression Level".into()));
    }
    let mut sizes = Vec::new();
    sizes
        .try_reserve_exact(paths.len())
        .map_err(CodecError::from)?;
    let mut total_size = 0u64;
    for path in paths {
        let size = regular_file_size(path)?;
        sizes.push(size);
        total_size = total_size
            .checked_add(size)
            .ok_or(CodecError::WrongSourceSize)?;
    }

    let dictionary = if let Some(path) = dictionary_path {
        let size = regular_file_size(path)?;
        if size > MEMORY_STEP as u64 {
            return Err(CliError::Policy(format!(
                "dictionary file {} too large",
                path.display()
            )));
        }
        let mut dictionary = zeroed_buffer(size as usize)?;
        read_sample_file(path, &mut dictionary, display, stdio)?;
        if dictionary.is_empty() {
            return Err(CliError::Policy("no data to bench".into()));
        }
        Some(dictionary)
    } else {
        None
    };
    let size = (find_max_memory(total_size.saturating_mul(3)) / 3) as u64;
    let size = size.min(total_size);
    if size < total_size {
        writeln!(
            stdio.stderr,
            "Not enough memory; testing {} MB only...",
            size / MB as u64
        )?;
        stdio.stderr.flush()?;
    }
    if size == 0 {
        return Err(CliError::Policy("no data to bench".into()));
    }

    let mut buffer = zeroed_buffer(size as usize)?;
    let mut remaining = buffer.as_mut_slice();
    let mut inputs: Vec<&[u8]> = Vec::new();
    inputs
        .try_reserve_exact(paths.len())
        .map_err(CodecError::from)?;
    for (path, file_size) in paths.iter().zip(sizes) {
        let available = remaining.len() as u64;
        let (part, rest) = remaining.split_at_mut(file_size.min(available) as usize);
        read_sample_file(path, part, display, stdio)?;
        inputs.push(part);
        remaining = rest;
        if file_size > available {
            inputs.resize(paths.len(), &[]);
            break;
        }
    }
    let name = if paths.len() == 1 {
        paths[0].to_string_lossy()
    } else {
        format!(" {} files", paths.len()).into()
    };
    benchmark_levels(
        &inputs,
        dictionary.as_deref(),
        command,
        display,
        stdio,
        &name,
    )
}

fn benchmark_synthetic(
    kind: SampleKind,
    command: &BenchCommand,
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
) -> CliResult<()> {
    let size = command
        .options
        .block_size
        .map_or(10_000_000, NonZeroUsize::get);
    let mut input = zeroed_buffer(size)?;
    generate_sample(&mut input, kind, 0)?;
    let name = match kind {
        SampleKind::Lorem => "Lorem ipsum".to_owned(),
        SampleKind::Bytes {
            match_probability, ..
        } => {
            format!("Synthetic {}%", (match_probability * 100.0) as u32)
        }
    };
    benchmark_levels(&[&input], None, command, display, stdio, &name)
}

pub fn benchmark(
    command: &BenchCommand,
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
    _trace: Option<&TraceSink>,
) -> CliResult<()> {
    match &command.input {
        BenchInput::Synthetic(kind) => benchmark_synthetic(*kind, command, display, stdio),
        BenchInput::Files {
            paths,
            dictionary,
            separate,
        } => {
            if !separate || paths.len() <= 1 {
                return benchmark_files(paths, dictionary.as_deref(), command, display, stdio);
            }
            let mut failed = 0;
            for path in paths {
                if let Err(error) = benchmark_files(
                    std::slice::from_ref(path),
                    dictionary.as_deref(),
                    command,
                    display,
                    stdio,
                ) {
                    failed += 1;
                    if display.level >= 1 {
                        writeln!(stdio.stderr, "{error}")?;
                        stdio.stderr.flush()?;
                    }
                }
            }
            match NonZeroUsize::new(failed) {
                Some(count) => Err(CliError::BatchFailed(count)),
                None => Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_benchmark_compresses_each_file_in_independent_blocks() {
        let first = [b'x'; 65];
        let second = [b'z'; 17];
        let options = BenchOptions {
            block_size: NonZeroUsize::new(32),
            time_budget: Duration::from_millis(1),
            ..BenchOptions::default()
        };
        let expected = [first.as_slice(), second.as_slice()]
            .into_iter()
            .flat_map(|file| file.chunks(32))
            .map(|block| {
                let mut dst = vec![0; compress_bound(block.len()).unwrap()];
                zstd_codec::compress(block, &mut dst, options.encoder.level).unwrap()
            })
            .sum();

        let result = benchmark_memory(&[&first, &second], None, &options).unwrap();
        assert_eq!(result.compressed_bytes, expected);
        assert_eq!(result.first_mismatch, None);
        assert!(result
            .compression_bytes_per_second
            .is_some_and(|speed| speed > 0));
        assert!(result
            .decompression_bytes_per_second
            .is_some_and(|speed| speed > 0));
        assert!(result
            .compression_memory_bytes
            .is_some_and(|memory| memory > 0));
    }

    #[test]
    fn caller_destination_retains_each_frame_and_rejects_insufficient_capacity() {
        let inputs = [
            b"abcdefghijklmnopqrstuvwxyz0123456789".as_slice(),
            b"second",
        ];
        let options = BenchOptions {
            block_size: NonZeroUsize::new(32),
            time_budget: Duration::from_millis(1),
            ..BenchOptions::default()
        };
        let blocks = || inputs.iter().flat_map(|input| input.chunks(32));
        let capacity = blocks()
            .map(|block| compress_bound(block.len()).unwrap())
            .sum::<usize>();
        let mut destination = vec![0xA5; capacity + 1];
        assert_eq!(
            benchmark_memory_into(&inputs, &mut destination[..capacity - 1], None, &options),
            Err(CodecError::DestinationTooSmall)
        );
        assert!(destination.iter().all(|&byte| byte == 0xA5));

        let result = benchmark_memory_into(&inputs, &mut destination, None, &options).unwrap();
        let mut remaining = destination.as_slice();
        let mut total_written = 0;
        for block in blocks() {
            let (slot, rest) = remaining.split_at(compress_bound(block.len()).unwrap());
            let frame_size = decode::frame_compressed_size(slot).unwrap();
            let mut decoded = [0; 32];
            let decoded_size = zstd_codec::decompress(&slot[..frame_size], &mut decoded).unwrap();
            assert_eq!(&decoded[..decoded_size], block);
            total_written += frame_size;
            remaining = rest;
        }
        assert_eq!(remaining, &[0xA5]);
        assert_eq!(result.compressed_bytes, total_written);
        assert_eq!(result.first_mismatch, None);
    }

    #[test]
    fn decode_only_uses_the_first_frame_but_requires_known_sizes_for_each_input() {
        let first = [0x28, 0xb5, 0x2f, 0xfd, 0x20, 1, 0x09, 0, 0, b'A'];
        let second = [0x28, 0xb5, 0x2f, 0xfd, 0x20, 2, 0x11, 0, 0, b'B', b'C'];
        let concatenated = [first.as_slice(), second.as_slice()].concat();
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut decoded = [0; 3];
        assert_eq!(
            decode_first_frame(&mut decoder, &concatenated, &mut decoded),
            Ok(1)
        );
        assert_eq!(decoded, [b'A', 0, 0]);

        let options = BenchOptions {
            mode: BenchMode::DecodeOnly,
            block_size: NonZeroUsize::new(32),
            time_budget: Duration::from_millis(1),
            ..BenchOptions::default()
        };
        let result = benchmark_memory(&[&concatenated, &second], None, &options).unwrap();
        assert_eq!(result.compressed_bytes, second.len());
        assert_eq!(result.compression_bytes_per_second, None);
        assert!(result
            .decompression_bytes_per_second
            .is_some_and(|speed| speed > 0));

        let mut destination = vec![0; concatenated.len() + second.len()];
        let result =
            benchmark_memory_into(&[&concatenated, &second], &mut destination, None, &options)
                .unwrap();
        assert_eq!(result.compressed_bytes, second.len());
        assert_eq!(destination, [concatenated.as_slice(), &second].concat());

        let unknown_size = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00, 0x09, 0, 0, b'A'];
        assert_eq!(
            benchmark_memory(&[&unknown_size], None, &options),
            Err(CodecError::UnsupportedFrameParameter)
        );
    }

    #[test]
    fn quiet_synthetic_benchmark_prints_the_inclusive_level_range() {
        let mut output = Vec::new();
        let mut diagnostics = Vec::new();
        let mut stdio = Stdio {
            stdin: &mut io::empty(),
            stdout: &mut output,
            stderr: &mut diagnostics,
            stdin_is_terminal: false,
            stdout_is_terminal: false,
            stderr_is_terminal: false,
        };
        let command = BenchCommand {
            input: BenchInput::Synthetic(SampleKind::Bytes {
                match_probability: 0.5,
                literal_probability: None,
            }),
            options: BenchOptions {
                mode: BenchMode::CompressOnly,
                encoder: EncoderOptions {
                    level: 1,
                    ..EncoderOptions::default()
                },
                block_size: NonZeroUsize::new(2_048),
                time_budget: Duration::from_millis(1),
            },
            last_level: Some(2),
        };
        let display = DisplayOptions {
            level: 1,
            ..DisplayOptions::default()
        };
        benchmark(&command, display, &mut stdio, None).unwrap();

        let output = String::from_utf8(output).unwrap();
        let rows: Vec<_> = output.lines().collect();
        assert_eq!(rows.len(), 3);
        assert!(rows[0].ends_with(": input 2048 bytes, 0 seconds, 2 KB blocks"));
        assert!(rows[1].starts_with("-1 ") && rows[2].starts_with("-2 "));
        assert!(rows[1..]
            .iter()
            .all(|row| row.ends_with("0.0 MB/s  Synthetic 50%")));
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn separate_file_benchmarks_keep_failures_when_other_files_succeed() {
        let package = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let manifest = package.join("Cargo.toml");
        let command = BenchCommand {
            input: BenchInput::Files {
                paths: vec![manifest.clone(), package, manifest.clone()],
                dictionary: Some(manifest),
                separate: true,
            },
            options: BenchOptions {
                mode: BenchMode::CompressOnly,
                time_budget: Duration::from_millis(1),
                ..BenchOptions::default()
            },
            last_level: None,
        };
        let mut output = Vec::new();
        let mut diagnostics = Vec::new();
        let mut stdio = Stdio {
            stdin: &mut io::empty(),
            stdout: &mut output,
            stderr: &mut diagnostics,
            stdin_is_terminal: false,
            stdout_is_terminal: false,
            stderr_is_terminal: false,
        };
        let display = DisplayOptions {
            level: 1,
            ..DisplayOptions::default()
        };
        let result = benchmark(&command, display, &mut stdio, None);
        assert!(matches!(result, Err(CliError::BatchFailed(count)) if count.get() == 1));
        let output = String::from_utf8(output).unwrap();
        assert_eq!(
            output
                .lines()
                .filter(|row| row.ends_with("Cargo.toml"))
                .count(),
            2
        );
        assert!(String::from_utf8(diagnostics)
            .unwrap()
            .contains("not a regular file"));
    }

    #[test]
    fn timed_state_normalizes_budgets_and_reset_starts_a_new_session() {
        let mut storage = std::mem::MaybeUninit::uninit();
        let state = TimedFnState::init_static(&mut storage, 0, 0);
        assert_eq!(
            (state.time_budget_ns, state.run_budget_ns),
            (1_000_000, 1_000_000)
        );
        state.time_spent_ns = state.time_budget_ns - 1;
        assert!(!state.is_completed());
        state.time_spent_ns += 1;
        assert!(state.is_completed());

        state.loops = 10;
        state.fastest_run.nanoseconds_per_run = 1.0;
        let initial_cool_time = state.cool_time;
        state.reset(2, 5);
        assert_eq!(
            (state.time_budget_ns, state.run_budget_ns),
            (2_000_000, 2_000_000)
        );
        assert!(!state.is_completed());
        assert_eq!(state.loops, 1);
        assert!(state.fastest_run.nanoseconds_per_run > state.run_budget_ns as f64);
        assert!(state.cool_time >= initial_cool_time);
    }

    #[test]
    fn timed_benchmark_accounts_for_an_accepted_run_but_not_for_a_callback_error() {
        let mut state = TimedFnState::new(1, 1);
        let initial_best = state.fastest_run;
        let blocks = [BenchBlock {
            source: b"a",
            destination_buffer: 0,
            destination_range: 0..0,
        }];
        let mut run = |fail: &mut bool, _: &[u8], _: &mut [u8]| {
            if *fail {
                return usize::MAX;
            }
            std::thread::sleep(Duration::from_millis(1));
            7
        };
        let mut reject_max = |result| result == usize::MAX;
        let mut params = BenchParams {
            bench_fn: &mut run,
            context: &mut false,
            init_fn: None,
            error_fn: Some(&mut reject_max),
            blocks: &blocks,
            destinations: &mut [&mut []],
            block_results: None,
        };

        let accepted = bench_timed_fn(&mut state, &mut params).unwrap();
        assert_eq!(accepted.sum_of_returns, 7);
        assert!(state.is_completed());
        assert_eq!(state.fastest_run, initial_best);
        let spent = state.time_spent_ns;
        let loops = state.loops;

        *params.context = true;
        assert_eq!(bench_timed_fn(&mut state, &mut params), Err(usize::MAX));
        assert_eq!((state.time_spent_ns, state.loops), (spent, loops));
    }

    #[test]
    fn overlapping_destinations_are_reborrowed_and_only_first_pass_is_classified() {
        let blocks = [
            BenchBlock {
                source: b"a",
                destination_buffer: 0,
                destination_range: 0..3,
            },
            BenchBlock {
                source: b"b",
                destination_buffer: 0,
                destination_range: 2..4,
            },
        ];
        let mut destination = [0; 5];
        let mut results = [0; 2];
        let mut calls = 0;
        let mut checked = Vec::new();
        let mut check = |result| {
            checked.push(result);
            result == usize::MAX
        };
        let mut run = |calls: &mut usize, source: &[u8], dst: &mut [u8]| {
            *calls += 1;
            if source == b"a" {
                if *calls == 1 {
                    assert_eq!(dst, &[0xE5; 3]);
                }
                dst[2] = 0x7E;
            } else {
                assert_eq!(dst, &[0x7E, 0xE5]);
                dst[0] = 0x4C;
            }
            if *calls <= 2 {
                dst.len()
            } else {
                usize::MAX
            }
        };

        let outcome = bench_function(
            &mut BenchParams {
                bench_fn: &mut run,
                context: &mut calls,
                init_fn: None,
                error_fn: Some(&mut check),
                blocks: &blocks,
                destinations: &mut [&mut destination],
                block_results: Some(&mut results),
            },
            2,
        );

        assert_eq!(extract_run_time(outcome).sum_of_returns, 5);
        assert_eq!(calls, 4);
        assert_eq!(checked, [3, 2]);
        assert_eq!(results, [3, 2]);
        assert_eq!(destination, [0xE5, 0xE5, 0x4C, 0xE5, 0]);
    }

    #[test]
    fn a_rejected_result_is_recorded_and_the_same_result_is_accepted_without_a_classifier() {
        let source = [1, 2, 3];
        let blocks = source.each_ref().map(|byte| BenchBlock {
            source: std::slice::from_ref(byte),
            destination_buffer: 0,
            destination_range: 0..0,
        });
        let mut results = [0; 3];
        let mut run = |calls: &mut usize, source: &[u8], _: &mut [u8]| {
            *calls += 1;
            match source[0] {
                2 => usize::MAX,
                byte => usize::from(byte),
            }
        };
        let mut reject_max = |result| result == usize::MAX;
        let mut params = BenchParams {
            bench_fn: &mut run,
            context: &mut 0,
            init_fn: None,
            error_fn: Some(&mut reject_max),
            blocks: &blocks,
            destinations: &mut [&mut []],
            block_results: Some(&mut results),
        };

        let outcome = bench_function(&mut params, 2);
        assert!(!is_successful_run_outcome(&outcome));
        assert_eq!(extract_error_result(outcome), usize::MAX);
        assert_eq!(*params.context, 2);
        assert_eq!(params.block_results.as_deref().unwrap(), [1, usize::MAX, 0]);

        params.error_fn = None;
        let outcome = bench_function(&mut params, 0);
        assert_eq!(extract_run_time(outcome).sum_of_returns, 3);
        assert_eq!(*params.context, 5);
        assert_eq!(results, [1, usize::MAX, 3]);
    }
}
