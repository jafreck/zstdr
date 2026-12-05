//! COVER training with exact d-mer counts.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zstd_codec::{
    dictionary::BorrowedCompressionDictionary,
    encode::{compress_bound, Encoder, EncoderOptions},
};
use zstd_core::DictionaryContentType;

use crate::{
    display_level, finalize_dictionary, total_sample_size, CodecError, DictionaryOptions,
    NotificationLevel, NotificationSink, OptimizedDictionary, Result, SearchOptions,
    MIN_DICTIONARY_SIZE,
};

const MAX_SAMPLES_SIZE: usize = if usize::BITS == 64 {
    u32::MAX as usize
} else {
    1 << 30
};
const DEFAULT_SPLIT_POINT: f64 = 1.0;
const REFRESH_INTERVAL: Duration = Duration::from_millis(150);

/// Segment size `k` and d-mer size `d` in bytes; `d <= k <= max_size`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    pub k: NonZeroU32,
    pub d: NonZeroU32,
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
        let elapsed = {
            let mut last = self.0.lock().expect("only the refresh timer is locked");
            let now = Instant::now();
            if now.duration_since(*last) > REFRESH_INTERVAL {
                *last = now;
                true
            } else {
                false
            }
        };
        if elapsed || debug_updates {
            let level = if elapsed {
                NotificationLevel::Progress
            } else {
                NotificationLevel::Debug
            };
            display_level(
                Some(notify),
                level,
                format_args!("\r{}%       ", completed as u128 * 100 / total as u128),
            );
        }
    }
}

fn clear_progress(notify: Option<NotificationSink<'_>>) {
    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!("\r{:79}\r", ""),
    );
}

struct Corpus<'a> {
    training: &'a [&'a [u8]],
    testing: &'a [&'a [u8]],
    bytes: Vec<u8>,
    offsets: Vec<usize>,
    test_size: usize,
}

impl<'a> Corpus<'a> {
    fn new(
        samples: &'a [&'a [u8]],
        split_point: f64,
        d: NonZeroU32,
        notify: Option<NotificationSink<'_>>,
    ) -> Result<Self> {
        let total = total_sample_size(samples)?;
        let lookahead = (d.get() as usize).max(8);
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
                format_args!("Total number of {set} samples is {count} and is invalid."),
            );
            return Err(CodecError::WrongSourceSize);
        }

        let training_size = if split_point < 1.0 {
            total_sample_size(training)?
        } else {
            total
        };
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

        let mut bytes = Vec::new();
        let mut offsets = Vec::new();
        bytes
            .try_reserve_exact(training_size)
            .and_then(|()| offsets.try_reserve_exact(training.len() + 1))
            .inspect_err(|_| {
                display_level(
                    notify,
                    NotificationLevel::Error,
                    format_args!("Failed to allocate scratch buffers\n"),
                )
            })?;
        offsets.push(0);
        for &sample in training {
            bytes.extend_from_slice(sample);
            offsets.push(bytes.len());
        }
        Ok(Self {
            training,
            testing,
            bytes,
            offsets,
            test_size,
        })
    }
}

struct DmerIndex {
    frequencies: Vec<u32>,
    at: Vec<u32>,
}

impl DmerIndex {
    fn new(
        corpus: &Corpus<'_>,
        d: NonZeroU32,
        notify: Option<NotificationSink<'_>>,
    ) -> Result<Self> {
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!(
                "Training on {} samples of total size {}\n",
                corpus.training.len(),
                corpus.bytes.len()
            ),
        );
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!(
                "Testing on {} samples of total size {}\n",
                corpus.testing.len(),
                corpus.test_size
            ),
        );

        let d = d.get() as usize;
        let count = corpus.bytes.len() - d.max(8) + 1;
        let mut suffix = Vec::new();
        let mut at = Vec::new();
        suffix
            .try_reserve_exact(count)
            .and_then(|()| at.try_reserve_exact(count))
            .inspect_err(|_| {
                display_level(
                    notify,
                    NotificationLevel::Error,
                    format_args!("Failed to allocate scratch buffers\n"),
                )
            })?;
        suffix.extend(0..count as u32);
        at.resize(count, 0);

        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!("Constructing partial suffix array\n"),
        );
        let compare = |a: u32, b: u32| compare_dmers(&corpus.bytes, d, a as usize, b as usize);
        // Breaking ties by original offset keeps each d-mer group in sample order.
        suffix.sort_unstable_by(|&a, &b| compare(a, b).then_with(|| a.cmp(&b)));
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!("Computing frequencies\n"),
        );
        let mut start = 0;
        while start < count {
            let mut end = start + 1;
            while end < count && compare(suffix[start], suffix[end]) == Ordering::Equal {
                end += 1;
            }
            suffix[start] =
                group_frequency(&suffix[start..end], &corpus.offsets, &mut at, start as u32);
            start = end;
        }
        Ok(Self {
            frequencies: suffix,
            at,
        })
    }
}

fn compare_dmers(bytes: &[u8], d: usize, left: usize, right: usize) -> Ordering {
    if d <= 8 {
        let mask = u64::MAX >> (64 - 8 * d);
        let word = |pos| {
            let chunk: [u8; 8] = bytes[pos..pos + 8].try_into().expect("indexed lookahead");
            u64::from_le_bytes(chunk) & mask
        };
        word(left).cmp(&word(right))
    } else {
        bytes[left..left + d].cmp(&bytes[right..right + d])
    }
}

fn group_frequency(group: &[u32], mut offsets: &[usize], at: &mut [u32], id: u32) -> u32 {
    let mut frequency = 0;
    let mut sample_end = 0;
    for (i, &position) in group.iter().enumerate() {
        let position = position as usize;
        at[position] = id;
        if position >= sample_end {
            frequency += 1;
            if i + 1 != group.len() {
                // COVER uses the first boundary >= position, including exact matches.
                let boundary = offsets.partition_point(|&offset| offset < position);
                sample_end = offsets[boundary];
                offsets = &offsets[boundary + 1..];
            }
        }
    }
    frequency
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Segment {
    pub(crate) begin: usize,
    pub(crate) end: usize,
    pub(crate) score: u32,
}

fn select_segment(
    at: &[u32],
    frequencies: &mut [u32],
    active: &mut HashMap<u32, u32>,
    begin: usize,
    end: usize,
    window: usize,
) -> Segment {
    active.clear();
    let mut best = Segment::default();
    let mut current = Segment {
        begin,
        end: begin,
        score: 0,
    };
    while current.end < end {
        let id = at[current.end];
        let occurrences = active.entry(id).or_default();
        if *occurrences == 0 {
            current.score = current.score.wrapping_add(frequencies[id as usize]);
        }
        *occurrences += 1;
        current.end += 1;

        if current.end - current.begin > window {
            let id = at[current.begin];
            let occurrences = active.get_mut(&id).expect("d-mer is in the active window");
            *occurrences -= 1;
            if *occurrences == 0 {
                active.remove(&id);
                current.score = current.score.wrapping_sub(frequencies[id as usize]);
            }
            current.begin += 1;
        }
        if current.score > best.score {
            best = current;
        }
    }

    if best.score != 0 {
        while frequencies[at[best.begin] as usize] == 0 {
            best.begin += 1;
        }
        while frequencies[at[best.end - 1] as usize] == 0 {
            best.end -= 1;
        }
        for &id in &at[best.begin..best.end] {
            frequencies[id as usize] = 0;
        }
    }
    best
}

fn check_parameters(parameters: Parameters, max_size: usize) -> Result<()> {
    if parameters.d > parameters.k || parameters.k.get() as usize > max_size {
        return Err(CodecError::ParameterOutOfBounds);
    }
    Ok(())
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
            format_args!("Cover must have at least one input file\n"),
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

pub(crate) fn warn_on_small_corpus(
    max_size: usize,
    dmer_count: usize,
    notify: Option<NotificationSink<'_>>,
) {
    let ratio = dmer_count as f64 / max_size as f64;
    if ratio < 10.0 {
        display_level(
            notify,
            NotificationLevel::Error,
            format_args!(
                "WARNING: The maximum dictionary size {} is too large compared to the source size {}! \
                 size(source)/size(dictionary) = {ratio:.6}, but it should be >= 10! \
                 This may lead to a subpar dictionary! We recommend training on sources at least \
                 10x, and preferably 100x the size of the dictionary! \n",
                max_size as u32, dmer_count as u32
            ),
        );
    }
}

pub(crate) struct Epochs {
    pub(crate) count: usize,
    pub(crate) size: usize,
}

pub(crate) fn compute_epochs(max_size: usize, dmers: usize, k: u32, passes: u32) -> Epochs {
    let minimum_size = k.wrapping_mul(10) as usize;
    let count = (max_size as u32 / k / passes).max(1) as usize;
    let size = dmers / count;
    if size >= minimum_size {
        Epochs { count, size }
    } else {
        let size = minimum_size.min(dmers);
        Epochs {
            count: (dmers / size.max(1)).max(1),
            size,
        }
    }
}

fn build_dictionary(
    bytes: &[u8],
    at: &[u32],
    frequencies: &mut [u32],
    max_size: usize,
    parameters: Parameters,
    notify: Option<NotificationSink<'_>>,
    progress: (&Progress, bool),
) -> Result<Vec<u8>> {
    let d = parameters.d.get() as usize;
    let window = parameters.k.get() as usize - d + 1;
    let mut active = HashMap::new();
    active
        .try_reserve(window.saturating_add(1).min(at.len()))
        .inspect_err(|_| {
            display_level(
                notify,
                NotificationLevel::Error,
                format_args!("Failed to allocate dmer map: out of memory\n"),
            )
        })?;
    let mut dictionary = Vec::new();
    dictionary.try_reserve_exact(max_size).inspect_err(|_| {
        display_level(
            notify,
            NotificationLevel::Error,
            format_args!("Failed to allocate buffers: out of memory\n"),
        )
    })?;
    dictionary.resize(max_size, 0);
    let mut tail = max_size;
    let epochs = compute_epochs(max_size, at.len(), parameters.k.get(), 4);
    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!(
            "Breaking content into {} epochs of size {}\n",
            epochs.count, epochs.size
        ),
    );

    let max_zero_run = (epochs.count >> 3).clamp(10, 100);
    let mut zero_run = 0;
    for epoch in (0..epochs.count).cycle() {
        if tail == 0 {
            break;
        }
        let begin = epoch * epochs.size;
        let segment = select_segment(
            at,
            frequencies,
            &mut active,
            begin,
            begin + epochs.size,
            window,
        );
        if segment.score == 0 {
            zero_run += 1;
            if zero_run >= max_zero_run {
                break;
            }
            continue;
        }
        zero_run = 0;
        let size = (segment.end - segment.begin + d - 1).min(tail);
        if size < d {
            break;
        }
        // The first selections go at the end, closest to the compression input.
        dictionary[tail - size..tail].copy_from_slice(&bytes[segment.begin..segment.begin + size]);
        tail -= size;
        progress
            .0
            .update(notify, max_size - tail, max_size, progress.1);
    }
    clear_progress(notify);
    if tail != 0 {
        dictionary.copy_within(tail.., 0);
        dictionary.truncate(max_size - tail);
    }
    Ok(dictionary)
}

/// Trains once on the full corpus without scoring alternative parameters.
pub fn train(
    samples: &[&[u8]],
    max_size: usize,
    parameters: Parameters,
    options: DictionaryOptions<'_>,
) -> Result<Vec<u8>> {
    let notify = options.notify;
    let progress = Progress::new();
    check_parameters(parameters, max_size).inspect_err(|_| {
        display_level(
            notify,
            NotificationLevel::Error,
            format_args!("Cover parameters incorrect\n"),
        )
    })?;
    check_capacity_and_samples(samples, max_size, notify)?;
    let corpus = Corpus::new(samples, DEFAULT_SPLIT_POINT, parameters.d, notify)?;
    let mut index = DmerIndex::new(&corpus, parameters.d, notify)?;
    warn_on_small_corpus(max_size, index.at.len(), notify);
    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!("Building dictionary\n"),
    );
    let content = build_dictionary(
        &corpus.bytes,
        &index.at,
        &mut index.frequencies,
        max_size,
        parameters,
        notify,
        (&progress, true),
    )?;
    let dictionary = finalize_dictionary(&content, samples, max_size, options)?;
    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!("Constructed dictionary of size {}\n", dictionary.len()),
    );
    Ok(dictionary)
}

fn check_total_compressed_size(
    samples: &[&[u8]],
    dictionary: &[u8],
    compression_level: i32,
) -> Result<usize> {
    let max_sample_size = samples.iter().map(|sample| sample.len()).max().unwrap_or(0);
    let capacity = compress_bound(max_sample_size)?;
    let mut dst = Vec::new();
    dst.try_reserve_exact(capacity)?;
    dst.resize(capacity, 0);

    let prepared = BorrowedCompressionDictionary::new(
        dictionary,
        DictionaryContentType::Auto,
        compression_level,
    )?;
    let mut encoder = Encoder::new(EncoderOptions::default())?;
    samples.iter().try_fold(dictionary.len(), |total, sample| {
        let size = encoder.compress_using_borrowed_dictionary(sample, &mut dst, &prepared)?;
        total.checked_add(size).ok_or(CodecError::WrongSourceSize)
    })
}

pub(crate) struct ScoredDictionary {
    dictionary: Vec<u8>,
    total_compressed_size: usize,
}

pub(crate) fn select_dict(
    content: &[u8],
    max_size: usize,
    training: &[&[u8]],
    testing: &[&[u8]],
    shrink_max_regression: Option<u32>,
    options: DictionaryOptions<'_>,
) -> Result<ScoredDictionary> {
    let finalize_and_score = |content: &[u8]| -> Result<ScoredDictionary> {
        let dictionary = finalize_dictionary(content, training, max_size, options)?;
        let total_compressed_size =
            check_total_compressed_size(testing, &dictionary, options.compression_level)?;
        Ok(ScoredDictionary {
            dictionary,
            total_compressed_size,
        })
    };
    let largest = finalize_and_score(content)?;
    if let Some(regression) = shrink_max_regression {
        let limit = largest.total_compressed_size as f64 * (1.0 + f64::from(regression) / 100.0);
        let mut size = MIN_DICTIONARY_SIZE;
        // A suffix must fit in the original raw content, not just the formatted dictionary.
        while size < largest.dictionary.len() && size <= content.len() {
            let candidate = finalize_and_score(&content[content.len() - size..])?;
            if candidate.total_compressed_size as f64 <= limit {
                return Ok(candidate);
            }
            let Some(next_size) = candidate.dictionary.len().checked_mul(2) else {
                break;
            };
            size = next_size;
        }
    }
    Ok(largest)
}

pub(crate) struct Best<P>(Mutex<Option<(P, ScoredDictionary)>>);

impl<P> Best<P> {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(None))
    }

    pub(crate) fn consider(&self, parameters: P, candidate: ScoredDictionary) {
        let mut best = self
            .0
            .lock()
            .expect("only completed trials update the winner");
        if best.as_ref().is_none_or(|(_, previous)| {
            candidate.total_compressed_size < previous.total_compressed_size
        }) {
            *best = Some((parameters, candidate));
        }
    }

    pub(crate) fn into_optimized(self, split_point: f64) -> Result<OptimizedDictionary<P>> {
        let (parameters, best) = self
            .0
            .into_inner()
            .map_err(|_| CodecError::WorkerFailed)?
            .ok_or(CodecError::Generic)?;
        Ok(OptimizedDictionary {
            dictionary: best.dictionary,
            parameters,
            split_point,
        })
    }
}

fn try_parameters(
    corpus: &Corpus<'_>,
    index: &DmerIndex,
    max_size: usize,
    parameters: Parameters,
    options: DictionaryOptions<'_>,
    progress: &Progress,
) -> Result<ScoredDictionary> {
    let mut frequencies = Vec::new();
    frequencies
        .try_reserve_exact(index.frequencies.len())
        .inspect_err(|_| {
            display_level(
                options.notify,
                NotificationLevel::Error,
                format_args!("Failed to allocate buffers: out of memory\n"),
            )
        })?;
    frequencies.extend_from_slice(&index.frequencies);
    let content = build_dictionary(
        &corpus.bytes,
        &index.at,
        &mut frequencies,
        max_size,
        parameters,
        options.notify,
        (progress, false),
    )?;
    // Both 1.5.7 optimizers leave shrinking disabled.
    select_dict(
        &content,
        max_size,
        corpus.training,
        corpus.testing,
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

    // One queued trial, with all borrows released before the next d-mer index is built.
    thread::scope(|scope| {
        let (sender, receiver) = mpsc::sync_channel(1);
        let receiver = Arc::new(Mutex::new(receiver));
        for _ in 0..workers {
            let receiver = Arc::clone(&receiver);
            let run = &run;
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
        drop(receiver);
        enqueue(&mut |parameters| {
            sender
                .send(parameters)
                .map_err(|_| CodecError::WorkerFailed)
        })
    })
}

/// Chooses the candidate minimizing dictionary bytes plus the sum of the
/// individually compressed test samples. The default split uses all samples twice.
pub fn optimize(
    samples: &[&[u8]],
    max_size: usize,
    search: SearchOptions,
    options: DictionaryOptions<'_>,
) -> Result<OptimizedDictionary<Parameters>> {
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

    if !(0.0 < split_point && split_point <= 1.0) || min_k < ds[ds.len() - 1].get() {
        display_level(
            options.notify,
            NotificationLevel::Error,
            format_args!("Incorrect parameters\n"),
        );
        return Err(CodecError::ParameterOutOfBounds);
    }
    check_capacity_and_samples(samples, max_size, options.notify)?;

    let reduced_notify = |level, message: &str| {
        if let Some(notify) = options.notify {
            let level = match level {
                NotificationLevel::Error => NotificationLevel::Progress,
                NotificationLevel::Progress => NotificationLevel::Detail,
                NotificationLevel::Detail | NotificationLevel::Debug => NotificationLevel::Debug,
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
    let progress = Progress::new();
    let best = Best::new();
    display_level(
        options.notify,
        NotificationLevel::Progress,
        format_args!("Trying {trials} different sets of parameters\n"),
    );
    let context_error = |_: &CodecError| {
        display_level(
            options.notify,
            NotificationLevel::Error,
            format_args!("Failed to initialize context\n"),
        )
    };
    let corpus = Corpus::new(samples, split_point, ds[0], worker_options.notify)
        .inspect_err(context_error)?;
    let mut iteration = 0;
    for (i, &d) in ds.iter().enumerate() {
        display_level(
            options.notify,
            NotificationLevel::Detail,
            format_args!("d={d}\n"),
        );
        let index = DmerIndex::new(&corpus, d, worker_options.notify).inspect_err(context_error)?;
        if i == 0 {
            warn_on_small_corpus(max_size, index.at.len(), options.notify);
        }

        run_trials(
            search.threads.min(trials_per_d),
            |parameters| {
                if let Ok(candidate) = try_parameters(
                    &corpus,
                    &index,
                    max_size,
                    parameters,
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
                        k: NonZeroU32::new(k).expect("search starts with a nonzero k"),
                        d,
                    };
                    if check_parameters(parameters, max_size).is_err() {
                        display_level(
                            worker_options.notify,
                            NotificationLevel::Error,
                            format_args!("Cover parameters incorrect\n"),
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
    clear_progress(options.notify);
    best.into_optimized(split_point)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parameters(k: u32, d: u32) -> Parameters {
        Parameters {
            k: NonZeroU32::new(k).unwrap(),
            d: NonZeroU32::new(d).unwrap(),
        }
    }

    #[test]
    fn dmer_groups_keep_reference_sample_boundary_counts() {
        let samples: &[&[u8]] = &[b"aaaa", b"", b"aaaa", b"aaaa", b"aaaa", b"bbbb"];
        let d = parameters(16, 1).d;
        let corpus = Corpus::new(samples, 0.9, d, None).unwrap();
        let index = DmerIndex::new(&corpus, d, None).unwrap();
        assert_eq!(corpus.testing, &[&b"bbbb"[..]]);
        assert_eq!(index.at, [0; 9]);
        assert_eq!(index.frequencies[0], 5);
    }

    #[test]
    fn sliding_window_scores_distinct_dmers_then_trims_consumed_edges() {
        let mut frequencies = [0, 7, 9];
        let at = [0, 1, 1, 0, 2, 0];
        let mut active = HashMap::new();
        let best = select_segment(&at, &mut frequencies, &mut active, 0, at.len(), 3);
        assert_eq!((best.begin, best.end, best.score), (2, 5, 16));
        assert_eq!(frequencies, [0, 0, 0]);

        frequencies[1] = 7;
        let best = select_segment(&at, &mut frequencies, &mut active, 0, at.len(), 3);
        assert_eq!((best.begin, best.end, best.score), (1, 2, 7));
    }

    #[test]
    fn dictionary_packs_earliest_selection_at_end_and_crops_last_segment() {
        let content = build_dictionary(
            b"abcdef",
            &[0, 1, 2, 3],
            &mut [9, 8, 4, 3],
            5,
            parameters(3, 2),
            None,
            (&Progress::new(), true),
        )
        .unwrap();
        assert_eq!(content, b"cdabc");
    }

    #[test]
    fn rejects_too_short_training_prefix_even_with_enough_total_bytes() {
        let samples: &[&[u8]] = &[b"a", b"b", b"c", b"d", b"e", b"held-out sample"];
        let search = SearchOptions {
            split_point: Some(0.9),
            ..SearchOptions::default()
        };
        assert_eq!(
            optimize(samples, 256, search, DictionaryOptions::default()),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn candidate_score_uses_prepared_dictionary_frame_sizes() -> Result<()> {
        use zstd_codec::{
            decode::probe_header,
            dictionary::CompressionDictionary,
            wire::{FrameFormat, FrameHeader, HeaderProbe},
        };

        let content = vec![b'a'; 128 * 1024];
        let large_sample = vec![b'b'; 600 * 1024];
        let small_sample = b"small held-out sample";
        let options = DictionaryOptions::default();
        let candidate = select_dict(
            &content,
            content.len(),
            &[],
            &[&large_sample, small_sample],
            None,
            options,
        )?;
        let prepared = CompressionDictionary::new(
            Arc::from(candidate.dictionary.as_slice()),
            DictionaryContentType::Auto,
            options.compression_level,
        )?;
        let mut encoder = Encoder::new(EncoderOptions::default())?;
        let mut dst = vec![0; compress_bound(large_sample.len())?];
        let large_size =
            encoder.compress_using_prepared_dictionary(&large_sample, &mut dst, &prepared)?;
        let HeaderProbe::Complete(FrameHeader::Standard { window_size, .. }) =
            probe_header(&dst[..large_size], FrameFormat::Standard)?
        else {
            panic!("expected a standard frame");
        };
        assert_eq!(window_size, 512 * 1024);
        let small_size =
            encoder.compress_using_prepared_dictionary(small_sample, &mut dst, &prepared)?;
        assert_eq!(
            candidate.total_compressed_size,
            candidate.dictionary.len() + large_size + small_size
        );
        Ok(())
    }

    #[test]
    fn workers_score_every_trial_and_keep_the_first_minimum() {
        let best = Best::new();
        let seen = Mutex::new(Vec::new());
        run_trials(
            3,
            |params| {
                let k = params.k.get();
                seen.lock().unwrap().push(k);
                best.consider(
                    params,
                    ScoredDictionary {
                        dictionary: vec![k as u8],
                        total_compressed_size: k.abs_diff(3) as usize + 1,
                    },
                );
            },
            |enqueue| (1..=5).try_for_each(|k| enqueue(parameters(k, 1))),
        )
        .unwrap();
        best.consider(
            parameters(6, 1),
            ScoredDictionary {
                dictionary: vec![6],
                total_compressed_size: 1,
            },
        );
        let mut seen = seen.into_inner().unwrap();
        seen.sort_unstable();
        assert_eq!(seen, [1, 2, 3, 4, 5]);
        let winner = best.into_optimized(1.0).unwrap();
        assert_eq!(winner.parameters, parameters(3, 1));
        assert_eq!(winner.dictionary, [3]);
    }
}
