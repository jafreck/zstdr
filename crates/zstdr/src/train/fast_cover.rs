//! fastCover training with hashed d-mer frequencies.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::{
    cover, display_level, finalize_dictionary, total_sample_size, CodecError, DictionaryOptions,
    NotificationLevel, NotificationSink, OptimizedDictionary, Result, SearchOptions,
    MIN_DICTIONARY_SIZE,
};

const MAX_SAMPLES_SIZE: usize = if usize::BITS == 64 {
    u32::MAX as usize
} else {
    1 << 30
};
const MAX_F: u32 = 31;
const MAX_ACCEL: u32 = 10;
const DEFAULT_SPLIT_POINT: f64 = 0.75;
const DEFAULT_F: u32 = 20;
const DEFAULT_ACCEL: u32 = 1;
const REFRESH_INTERVAL: Duration = Duration::from_millis(150);

/// These settings remain fixed across candidates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tuning {
    /// Base-two logarithm of the number of frequency buckets, in 1..=31.
    /// Zero selects the default.
    pub frequency_log: u32,
    /// Counting and finalization acceleration, in 1..=10. Zero selects the default.
    pub acceleration: u32,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            frequency_log: DEFAULT_F,
            acceleration: DEFAULT_ACCEL,
        }
    }
}

impl Tuning {
    fn with_defaults(self) -> Self {
        Self {
            frequency_log: match self.frequency_log {
                0 => DEFAULT_F,
                f => f,
            },
            acceleration: match self.acceleration {
                0 => DEFAULT_ACCEL,
                accel => accel,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    /// fastCover supports only 6- and 8-byte d-mers.
    pub segments: cover::Parameters,
    pub tuning: Tuning,
}

struct Progress(Mutex<Instant>);

impl Progress {
    fn new() -> Self {
        Self(Mutex::new(Instant::now()))
    }

    fn update(
        &self,
        notify: Option<NotificationSink<'_>>,
        completed: usize,
        total: usize,
        debug_updates: bool,
    ) {
        let Some(notify) = notify else { return };
        let level = {
            let mut last = self.0.lock().expect("only the refresh timer is locked");
            let now = Instant::now();
            if now.duration_since(*last) > REFRESH_INTERVAL {
                *last = now;
                NotificationLevel::Progress
            } else if debug_updates {
                NotificationLevel::Debug
            } else {
                return;
            }
        };
        display_level(
            Some(notify),
            level,
            format_args!("\r{}%       ", completed as u128 * 100 / total as u128),
        );
    }

    fn clear(notify: Option<NotificationSink<'_>>) {
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!("\r{:79}\r", ""),
        );
    }
}

fn hash_bucket(window: &[u8], d: usize, f: u32) -> u32 {
    let word = u64::from_le_bytes(window[..8].try_into().expect("eight-byte d-mer lookahead"));
    let hash = if d == 6 {
        (word << 16).wrapping_mul(227_718_039_650_203)
    } else {
        word.wrapping_mul(0xCF1B_BCDC_B7A5_6463)
    };
    (hash >> (64 - f)) as u32
}

#[derive(Clone, Copy)]
struct Acceleration {
    finalize_percent: usize,
    skip: usize,
}

const ACCELERATION: [Acceleration; MAX_ACCEL as usize + 1] = {
    let percentages = [100, 100, 50, 34, 25, 20, 17, 14, 13, 11, 10];
    let mut table = [Acceleration {
        finalize_percent: 100,
        skip: 0,
    }; MAX_ACCEL as usize + 1];
    let mut i = 1;
    while i < table.len() {
        table[i] = Acceleration {
            finalize_percent: percentages[i],
            skip: i - 1,
        };
        i += 1;
    }
    table
};

#[derive(Clone, Copy)]
struct Bucket {
    frequency: u32,
    in_window: u16,
}

// Unseen buckets stay implicitly zero, even when f permits billions of buckets.
type Frequencies = HashMap<u32, Bucket>;

struct Context<'a> {
    bytes: Vec<u8>,
    training: &'a [&'a [u8]],
    testing: &'a [&'a [u8]],
    dmer_count: usize,
    frequencies: Frequencies,
    d: usize,
    f: u32,
    acceleration: Acceleration,
}

impl<'a> Context<'a> {
    fn new(
        samples: &'a [&'a [u8]],
        split_point: f64,
        d: NonZeroU32,
        tuning: Tuning,
        notify: Option<NotificationSink<'_>>,
    ) -> Result<Self> {
        let total = total_sample_size(samples)?;
        let d = d.get() as usize;
        let lookahead = d.max(8);
        if total < lookahead || total >= MAX_SAMPLES_SIZE {
            display_level(
                notify,
                NotificationLevel::Error,
                format_args!(
                    "Total samples size is too large ({} MB), maximum size is {} MB\n",
                    total >> 20,
                    MAX_SAMPLES_SIZE >> 20
                ),
            );
            return Err(CodecError::WrongSourceSize);
        }

        let (training, testing) = if split_point < 1.0 {
            samples.split_at((samples.len() as f64 * split_point) as usize)
        } else {
            (samples, samples)
        };
        if training.len() < 5 || testing.is_empty() {
            let (set, count) = if training.len() < 5 {
                ("training", training.len())
            } else {
                ("testing", testing.len())
            };
            display_level(
                notify,
                NotificationLevel::Error,
                format_args!("Total number of {set} samples is {count} and is invalid\n"),
            );
            return Err(CodecError::WrongSourceSize);
        }

        let training_size = total_sample_size(training)?;
        let test_size = if split_point < 1.0 {
            total - training_size
        } else {
            total
        };
        if training_size < lookahead {
            display_level(
                notify,
                NotificationLevel::Error,
                format_args!("Training samples need at least {lookahead} bytes\n"),
            );
            return Err(CodecError::WrongSourceSize);
        }
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!(
                "Training on {} samples of total size {training_size}\n",
                training.len()
            ),
        );
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!(
                "Testing on {} samples of total size {test_size}\n",
                testing.len()
            ),
        );

        let mut bytes = Vec::new();
        bytes.try_reserve_exact(training_size).inspect_err(|_| {
            display_level(
                notify,
                NotificationLevel::Error,
                format_args!("Failed to allocate scratch buffers\n"),
            )
        })?;
        for sample in training {
            bytes.extend_from_slice(sample);
        }
        let mut ctx = Self {
            bytes,
            training,
            testing,
            dmer_count: training_size - lookahead + 1,
            frequencies: Frequencies::new(),
            d,
            f: tuning.frequency_log,
            acceleration: ACCELERATION[tuning.acceleration as usize],
        };
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!("Computing frequencies\n"),
        );
        ctx.compute_frequencies(lookahead).inspect_err(|_| {
            display_level(
                notify,
                NotificationLevel::Error,
                format_args!("Failed to allocate frequency table\n"),
            )
        })?;
        Ok(ctx)
    }

    fn compute_frequencies(&mut self, lookahead: usize) -> Result<()> {
        for sample in self.training {
            for window in sample
                .windows(lookahead)
                .step_by(self.acceleration.skip + 1)
            {
                let index = hash_bucket(window, self.d, self.f);
                if let Some(bucket) = self.frequencies.get_mut(&index) {
                    bucket.frequency += 1;
                } else {
                    self.frequencies.try_reserve(1)?;
                    self.frequencies.insert(
                        index,
                        Bucket {
                            frequency: 1,
                            in_window: 0,
                        },
                    );
                }
            }
        }
        Ok(())
    }

    fn finalization_samples(&self) -> &[&[u8]] {
        let count = self.training.len() as u64 * self.acceleration.finalize_percent as u64 / 100;
        &self.training[..count as usize]
    }

    fn bucket_at(&self, position: usize) -> u32 {
        hash_bucket(&self.bytes[position..], self.d, self.f)
    }
}

fn select_segment(
    ctx: &Context<'_>,
    frequencies: &mut Frequencies,
    begin: usize,
    end: usize,
    k: usize,
) -> cover::Segment {
    let window = k - ctx.d + 1;
    let mut best = cover::Segment::default();
    let mut active = cover::Segment {
        begin,
        end: begin,
        score: 0,
    };

    while active.end < end {
        if let Some(bucket) = frequencies.get_mut(&ctx.bucket_at(active.end)) {
            if bucket.in_window == 0 {
                active.score = active.score.wrapping_add(bucket.frequency);
            }
            bucket.in_window = bucket.in_window.wrapping_add(1);
        }
        active.end += 1;
        if active.end - active.begin > window {
            if let Some(bucket) = frequencies.get_mut(&ctx.bucket_at(active.begin)) {
                bucket.in_window = bucket.in_window.wrapping_sub(1);
                if bucket.in_window == 0 {
                    active.score = active.score.wrapping_sub(bucket.frequency);
                }
            }
            active.begin += 1;
        }
        if active.score > best.score {
            best = active;
        }
    }

    for position in active.begin..end {
        if let Some(bucket) = frequencies.get_mut(&ctx.bucket_at(position)) {
            bucket.in_window = bucket.in_window.wrapping_sub(1);
        }
    }
    for position in best.begin..best.end {
        if let Some(bucket) = frequencies.get_mut(&ctx.bucket_at(position)) {
            bucket.frequency = 0;
        }
    }
    best
}

fn check_parameters(parameters: Parameters, max_size: usize, split_point: f64) -> bool {
    let Parameters { segments, tuning } = parameters;
    matches!(segments.d.get(), 6 | 8)
        && segments.d <= segments.k
        && segments.k.get() as usize <= max_size
        && (1..=MAX_F).contains(&tuning.frequency_log)
        && (1..=MAX_ACCEL).contains(&tuning.acceleration)
        && 0.0 < split_point
        && split_point <= 1.0
}

fn check_capacity_and_samples(
    samples: &[&[u8]],
    max_size: usize,
    notify: Option<NotificationSink<'_>>,
) -> Result<()> {
    if samples.is_empty() {
        display_level(
            notify,
            NotificationLevel::Error,
            format_args!("FASTCOVER must have at least one input file\n"),
        );
        return Err(CodecError::WrongSourceSize);
    }
    if max_size < MIN_DICTIONARY_SIZE {
        display_level(
            notify,
            NotificationLevel::Error,
            format_args!("dictBufferCapacity must be at least {MIN_DICTIONARY_SIZE}\n"),
        );
        return Err(CodecError::DestinationTooSmall);
    }
    Ok(())
}

fn build_dictionary(
    ctx: &Context<'_>,
    frequencies: &mut Frequencies,
    max_size: usize,
    k: NonZeroU32,
    notify: Option<NotificationSink<'_>>,
    progress: &Progress,
    debug_updates: bool,
) -> Result<Vec<u8>> {
    let epochs = cover::compute_epochs(max_size, ctx.dmer_count, k.get(), 1);
    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!(
            "Breaking content into {} epochs of size {}\n",
            epochs.count, epochs.size
        ),
    );
    let mut content = Vec::new();
    let mut zero_run = 0;
    for epoch in (0..epochs.count).cycle() {
        let begin = epoch * epochs.size;
        let segment = select_segment(
            ctx,
            frequencies,
            begin,
            begin + epochs.size,
            k.get() as usize,
        );
        if segment.score == 0 {
            zero_run += 1;
            if zero_run == 10 {
                break;
            }
            continue;
        }
        zero_run = 0;
        let size = (segment.end - segment.begin + ctx.d - 1).min(max_size - content.len());
        if size < ctx.d {
            break;
        }

        content.try_reserve(size).inspect_err(|_| {
            display_level(
                notify,
                NotificationLevel::Error,
                format_args!("Failed to allocate dictionary content\n"),
            )
        })?;
        // Grow from the back so the earliest picks end up at the smallest offsets.
        content.extend(
            ctx.bytes[segment.begin..segment.begin + size]
                .iter()
                .rev()
                .copied(),
        );
        progress.update(notify, content.len(), max_size, debug_updates);
        if content.len() == max_size {
            break;
        }
    }
    content.reverse();
    Progress::clear(notify);
    Ok(content)
}

fn try_parameters(
    ctx: &Context<'_>,
    max_size: usize,
    k: NonZeroU32,
    options: DictionaryOptions<'_>,
    progress: &Progress,
) -> Result<cover::ScoredDictionary> {
    let mut frequencies = Frequencies::new();
    frequencies
        .try_reserve(ctx.frequencies.len())
        .inspect_err(|_| {
            display_level(
                options.notify,
                NotificationLevel::Error,
                format_args!("Failed to allocate buffers: out of memory\n"),
            )
        })?;
    frequencies.extend(
        ctx.frequencies
            .iter()
            .map(|(&index, &bucket)| (index, bucket)),
    );
    let content = build_dictionary(
        ctx,
        &mut frequencies,
        max_size,
        k,
        options.notify,
        progress,
        false,
    )?;
    // The public optimizer always disables the shared shrinking pass.
    cover::select_dict(
        &content,
        max_size,
        ctx.finalization_samples(),
        ctx.testing,
        None,
        options,
    )
    .inspect_err(|_| {
        display_level(
            options.notify,
            NotificationLevel::Error,
            format_args!("Failed to select dictionary\n"),
        )
    })
}

fn run_trials(
    workers: usize,
    run: impl Fn(Parameters) + Sync,
    enqueue: impl FnOnce(&mut dyn FnMut(Parameters) -> Result<()>) -> Result<()>,
) -> Result<()> {
    if workers <= 1 {
        return enqueue(&mut |parameters| {
            run(parameters);
            Ok(())
        });
    }

    let (sender, receiver) = mpsc::sync_channel(1);
    let receiver = &Mutex::new(receiver);
    let run = &run;
    thread::scope(move |scope| {
        let sender = sender;
        for _ in 0..workers {
            thread::Builder::new()
                .spawn_scoped(scope, move || loop {
                    let job = receiver
                        .lock()
                        .expect("only job reception is locked")
                        .recv();
                    let Ok(parameters) = job else { break };
                    run(parameters);
                })
                .map_err(|_| CodecError::AllocationFailed)?;
        }
        enqueue(&mut |parameters| {
            sender
                .send(parameters)
                .map_err(|_| CodecError::WorkerFailed)
        })
    })
}

/// Trains once without a held-out set. Acceleration can reduce the number of
/// samples used for finalization.
pub fn train(
    samples: &[&[u8]],
    max_size: usize,
    parameters: Parameters,
    options: DictionaryOptions<'_>,
) -> Result<Vec<u8>> {
    let parameters = Parameters {
        tuning: parameters.tuning.with_defaults(),
        ..parameters
    };
    let split_point = 1.0;
    if !check_parameters(parameters, max_size, split_point) {
        display_level(
            options.notify,
            NotificationLevel::Error,
            format_args!("FASTCOVER parameters incorrect\n"),
        );
        return Err(CodecError::ParameterOutOfBounds);
    }
    check_capacity_and_samples(samples, max_size, options.notify)?;
    let mut ctx = Context::new(
        samples,
        split_point,
        parameters.segments.d,
        parameters.tuning,
        options.notify,
    )
    .inspect_err(|_| {
        display_level(
            options.notify,
            NotificationLevel::Error,
            format_args!("Failed to initialize context\n"),
        )
    })?;
    cover::warn_on_small_corpus(max_size, ctx.dmer_count, options.notify);
    display_level(
        options.notify,
        NotificationLevel::Progress,
        format_args!("Building dictionary\n"),
    );
    let mut frequencies = std::mem::take(&mut ctx.frequencies);
    let content = build_dictionary(
        &ctx,
        &mut frequencies,
        max_size,
        parameters.segments.k,
        options.notify,
        &Progress::new(),
        true,
    )?;
    let dictionary = finalize_dictionary(&content, ctx.finalization_samples(), max_size, options)?;
    display_level(
        options.notify,
        NotificationLevel::Progress,
        format_args!("Constructed dictionary of size {}\n", dictionary.len()),
    );
    Ok(dictionary)
}

/// Scores candidate dictionaries with the encoder. By default the first 75%
/// of samples train candidates and the remaining samples score them.
pub fn optimize(
    samples: &[&[u8]],
    max_size: usize,
    search: SearchOptions,
    tuning: Tuning,
    options: DictionaryOptions<'_>,
) -> Result<OptimizedDictionary<Parameters>> {
    let tuning = tuning.with_defaults();
    let split_point = match search.split_point {
        Some(split) if split <= 0.0 => DEFAULT_SPLIT_POINT,
        Some(split) => split,
        None => DEFAULT_SPLIT_POINT,
    };
    let default_ds = [NonZeroU32::new(6).unwrap(), NonZeroU32::new(8).unwrap()];
    let ds = search
        .d
        .as_ref()
        .map_or(default_ds.as_slice(), std::slice::from_ref);
    let min_k = search.k.map_or(50, NonZeroU32::get);
    let max_k = search.k.map_or(2000, NonZeroU32::get);
    let steps = search.steps.map_or(40, NonZeroU32::get);
    let step = ((max_k - min_k) / steps).max(1);
    let trials_per_d = (1 + (max_k - min_k) / step) as usize;
    let trials = trials_per_d * ds.len();

    let invalid = if !(0.0 < split_point && split_point <= 1.0) {
        Some("Incorrect splitPoint\n")
    } else if !(1..=MAX_ACCEL).contains(&tuning.acceleration) {
        Some("Incorrect accel\n")
    } else if min_k < ds[ds.len() - 1].get() {
        Some("Incorrect k\n")
    } else if !(1..=MAX_F).contains(&tuning.frequency_log) {
        Some("Incorrect f\n")
    } else {
        None
    };
    if let Some(message) = invalid {
        display_level(
            options.notify,
            NotificationLevel::Error,
            format_args!("{message}"),
        );
        return Err(CodecError::ParameterOutOfBounds);
    }
    check_capacity_and_samples(samples, max_size, options.notify)?;

    let reduced_notify = |level, message: &str| {
        if let Some(notify) = options.notify {
            let level = match level {
                NotificationLevel::Error => NotificationLevel::Progress,
                NotificationLevel::Progress => NotificationLevel::Detail,
                NotificationLevel::Detail => NotificationLevel::Debug,
                NotificationLevel::Debug => return,
            };
            notify(level, message);
        }
    };
    let worker_options = DictionaryOptions {
        notify: options
            .notify
            .map(|_| &reduced_notify as NotificationSink<'_>),
        ..options
    };
    let best = cover::Best::new();
    let progress = Progress::new();
    display_level(
        options.notify,
        NotificationLevel::Progress,
        format_args!("Trying {trials} different sets of parameters\n"),
    );
    let mut iteration = 0;
    for (i, &d) in ds.iter().enumerate() {
        display_level(
            options.notify,
            NotificationLevel::Detail,
            format_args!("d={d}\n"),
        );
        let ctx = Context::new(samples, split_point, d, tuning, worker_options.notify)
            .inspect_err(|_| {
                display_level(
                    options.notify,
                    NotificationLevel::Error,
                    format_args!("Failed to initialize context\n"),
                )
            })?;
        if i == 0 {
            cover::warn_on_small_corpus(max_size, ctx.dmer_count, options.notify);
        }
        run_trials(
            search.threads.min(trials_per_d),
            |parameters| {
                if let Ok(candidate) = try_parameters(
                    &ctx,
                    max_size,
                    parameters.segments.k,
                    worker_options,
                    &progress,
                ) {
                    best.consider(parameters, candidate);
                }
            },
            |enqueue| {
                for k in (min_k..=max_k).step_by(step as usize) {
                    display_level(
                        options.notify,
                        NotificationLevel::Detail,
                        format_args!("k={k}\n"),
                    );
                    let parameters = Parameters {
                        segments: cover::Parameters {
                            k: NonZeroU32::new(k).expect("search starts with a nonzero k"),
                            d,
                        },
                        tuning,
                    };
                    if !check_parameters(parameters, max_size, split_point) {
                        display_level(
                            worker_options.notify,
                            NotificationLevel::Error,
                            format_args!("FASTCOVER parameters incorrect\n"),
                        );
                        continue;
                    }
                    enqueue(parameters)?;
                    iteration += 1;
                    progress.update(options.notify, iteration, trials, true);
                }
                Ok(())
            },
        )?;
    }
    Progress::clear(options.notify);
    best.into_optimized(split_point)
}
