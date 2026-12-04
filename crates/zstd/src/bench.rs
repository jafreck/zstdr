use crate::{args::DisplayOptions, stdio::Stdio, trace::TraceSink, CliResult};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use zstd_codec::EncoderOptions;

const TIMELOOP_MICROSEC: u64 = 1_000_000;
const TIMELOOP_NANOSEC: u64 = TIMELOOP_MICROSEC * 1_000;
const KB: usize = 1 << 10;
const MB: usize = 1 << 20;
const GB: usize = 1 << 30;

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

fn is_successful_run_outcome(outcome: &RunOutcome) -> bool {
    outcome.is_ok()
}

fn extract_run_time(outcome: RunOutcome) -> RunTime {
    control!(outcome, Ok(run_time) => run_time)
}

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
    cool_time: Instant,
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
pub fn generate_sample(_dst: &mut [u8], _kind: SampleKind, _seed: u32) -> CliResult<()> {
    todo!()
}

/// One level; each slice is a distinct file. Time passes over in-memory blocks, not file I/O.
pub fn benchmark_memory(
    _inputs: &[&[u8]],
    _dictionary: Option<&[u8]>,
    _options: &BenchOptions,
) -> zstd_core::Result<BenchResult> {
    todo!()
}

pub fn benchmark(
    _command: &BenchCommand,
    _display: DisplayOptions,
    _stdio: &mut Stdio<'_>,
    _trace: Option<&TraceSink>,
) -> CliResult<()> {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;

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
