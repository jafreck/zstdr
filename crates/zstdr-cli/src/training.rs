use crate::{util, CliError, CliResult};
use std::fmt;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zstdr::train::{
    cover, fast_cover, fast_cover::Tuning, CodecError, DictionaryOptions, NotificationLevel,
    NotificationSink, SearchOptions,
};

const KB: usize = 1 << 10;
const MB: usize = 1 << 20;
const GB: usize = 1 << 30;
const SAMPLESIZE_MAX: usize = 128 * KB;
const MEMMULT: usize = 11;
const COVER_MEMMULT: usize = 9;
const FASTCOVER_MEMMULT: usize = 1;
const MAX_MEMORY: usize = if usize::BITS == 32 {
    2 * GB - 64 * MB
} else {
    (512 * MB) << std::mem::size_of::<usize>()
};
const NOISE_LENGTH: usize = 32;
const MAX_SAMPLES_SIZE: usize = 2 * GB;
const REFRESH_RATE: Duration = Duration::from_micros(1_000_000 / 6);

/// COVER variants train directly with fixed k and d; otherwise they run the upstream search.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Trainer {
    Legacy {
        selectivity: Option<NonZeroU32>,
    },
    Cover(SearchOptions),
    FastCover {
        search: SearchOptions,
        tuning: Tuning,
    },
}

#[derive(Clone, Debug)]
pub struct TrainingJob {
    pub sample_files: Vec<PathBuf>,
    pub destination: PathBuf,
    pub trainer: Trainer,
    pub max_dictionary_size: usize,
    pub chunk_size: Option<NonZeroUsize>,
    pub memory_limit: Option<NonZeroUsize>,
}

fn display(
    notify: Option<NotificationSink<'_>>,
    level: NotificationLevel,
    args: fmt::Arguments<'_>,
) {
    if let Some(notify) = notify {
        if let Some(message) = args.as_str() {
            notify(level, message);
        } else {
            notify(level, &args.to_string());
        }
    }
}

fn io_at(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: Some(path.to_owned()),
        source,
    }
}

fn rand(seed: &mut u32) -> u32 {
    *seed = (seed.wrapping_mul(2_654_435_761) ^ 2_246_822_519).rotate_left(13);
    *seed >> 5
}

fn shuffle<T>(files: &mut [T]) {
    let mut seed = 0xFD2F_B528;
    for i in (1..files.len()).rev() {
        let j = rand(&mut seed) as usize % (i + 1);
        files.swap(i, j);
    }
}

fn find_max_mem(required: u64) -> zstdr::train::Result<usize> {
    const STEP: usize = 8 * MB;
    let mut probe = ((required / STEP as u64 + 2).min((MAX_MEMORY / STEP) as u64) as usize) * STEP;
    while probe != 0 {
        // Reserve without touching pages, as in the reference's allocation probe.
        if Vec::<u8>::new().try_reserve_exact(probe).is_ok() {
            return Ok(probe - STEP);
        }
        probe -= STEP;
    }
    Err(CodecError::AllocationFailed)
}

fn get_file_size(path: &Path) -> Option<i64> {
    i64::try_from(util::get_file_size(path)?).ok()
}

#[derive(Default)]
struct FileStats {
    total_size: i64,
    sample_count: i64,
    oversized_sample: bool,
}

fn file_stats(
    files: &[&Path],
    chunk_size: Option<NonZeroUsize>,
    notify: Option<NotificationSink<'_>>,
) -> FileStats {
    use NotificationLevel::{Debug, Detail};

    let mut stats = FileStats::default();
    for &path in files {
        // The reference counts unknown sizes as -1 in its estimate, but never loads them.
        let size = get_file_size(path).unwrap_or(-1);
        if size == 0 {
            display(
                notify,
                Detail,
                format_args!(
                    "Sample file '{}' has zero size, skipping...\n",
                    path.display()
                ),
            );
        } else if let Some(chunk) = chunk_size {
            let chunk = chunk.get() as u64;
            let count = if size < 0 {
                if chunk == 1 {
                    -1
                } else {
                    0
                }
            } else {
                (size as u64).div_ceil(chunk) as i64
            };
            stats.sample_count = stats.sample_count.saturating_add(count);
            stats.total_size = stats.total_size.saturating_add(size);
        } else {
            if size > SAMPLESIZE_MAX as i64 {
                stats.oversized_sample |= size > (2 * SAMPLESIZE_MAX) as i64;
                display(
                    notify,
                    Detail,
                    format_args!(
                        "Sample file '{}' is too large, limiting to {} KB\n",
                        path.display(),
                        SAMPLESIZE_MAX / KB
                    ),
                );
            }
            stats.sample_count = stats.sample_count.saturating_add(1);
            stats.total_size = stats
                .total_size
                .saturating_add(size.min(SAMPLESIZE_MAX as i64));
        }
    }
    display(
        notify,
        Debug,
        format_args!(
            "Found training data {} files, {} KB, {} samples\n",
            files.len(),
            stats.total_size / KB as i64,
            stats.sample_count
        ),
    );
    stats
}

fn load_files(
    files: &[&Path],
    chunk_size: Option<NonZeroUsize>,
    budget: usize,
    buffer_capacity: usize,
    sample_limit: usize,
    notify: Option<NotificationSink<'_>>,
) -> CliResult<(Vec<u8>, Vec<usize>)> {
    use NotificationLevel::{Debug, Progress};

    let mut data = Vec::new();
    let mut sizes = Vec::new();
    data.try_reserve_exact(buffer_capacity)
        .map_err(CodecError::from)?;
    sizes
        .try_reserve_exact(sample_limit.min(buffer_capacity))
        .map_err(CodecError::from)?;
    let chunk = chunk_size.map_or(SAMPLESIZE_MAX, NonZeroUsize::get) as u64;
    let mut last_update: Option<Instant> = None;
    for &path in files {
        if sizes.len() == sample_limit {
            break;
        }
        let Some(file_size) = get_file_size(path).filter(|&size| size > 0) else {
            continue;
        };
        let mut file = File::open(path).map_err(|error| io_at(path, error))?;
        let level = if last_update.is_none_or(|last| last.elapsed() > REFRESH_RATE) {
            last_update = Some(Instant::now());
            Progress
        } else {
            Debug
        };
        display(
            notify,
            level,
            format_args!("Loading {}...       \r", path.display()),
        );

        let mut remaining = file_size as u64;
        if remaining.min(chunk) > (budget - data.len()) as u64 {
            break;
        }
        while remaining != 0 && sizes.len() < sample_limit {
            let length = remaining.min(chunk) as usize;
            let offset = data.len();
            if length > budget - offset {
                break;
            }
            if length > buffer_capacity - offset {
                return Err(CodecError::AllocationFailed.into());
            }
            data.resize(offset + length, 0);
            file.read_exact(&mut data[offset..])
                .map_err(|error| io_at(path, error))?;
            sizes.push(length);
            remaining -= length as u64;
            if chunk_size.is_none() {
                break;
            }
        }
    }
    display(notify, Progress, format_args!("\r{:79}\r", ""));
    display(
        notify,
        Debug,
        format_args!(
            "Loaded {} KB total training data, {} nb samples \n",
            data.len() / KB,
            sizes.len()
        ),
    );
    Ok((data, sizes))
}

fn save_dict(path: &Path, dictionary: &[u8]) -> CliResult<()> {
    let output_error = |operation, error: io::Error| {
        io_at(
            path,
            io::Error::new(error.kind(), format!("{operation} dictionary: {error}")),
        )
    };
    let file = File::create(path).map_err(|error| output_error("create", error))?;
    let mut output = BufWriter::new(file);
    output
        .write_all(dictionary)
        .map_err(|error| output_error("write", error))?;
    output.flush().map_err(|error| output_error("flush", error))
}

fn train_dictionary(
    job: &TrainingJob,
    samples: &[&[u8]],
    options: DictionaryOptions<'_>,
    notification_level: Option<NotificationLevel>,
) -> zstdr::train::Result<Vec<u8>> {
    use NotificationLevel::Progress;

    let capacity = job.max_dictionary_size;
    match job.trainer {
        Trainer::Legacy { selectivity } => {
            // The upstream legacy trainer appends its own deterministic 32-byte guard band.
            // Its successful "no dictionary" result still writes an empty file.
            let dictionary = match notification_level {
                Some(level) => zstdr::train::train_legacy_with_notification_level(
                    samples,
                    capacity,
                    selectivity,
                    options,
                    level,
                ),
                None => zstdr::train::train_legacy(samples, capacity, selectivity, options),
            }?;
            Ok(dictionary.unwrap_or_default())
        }
        Trainer::Cover(search) => {
            if let (Some(k), Some(d)) = (search.k, search.d) {
                return cover::train(samples, capacity, cover::Parameters { k, d }, options);
            }
            let best = cover::optimize(samples, capacity, search, options)?;
            let cover::Parameters { k, d } = best.parameters;
            let steps = search.steps.map_or(40, NonZeroU32::get);
            let split = (best.split_point * 100.0) as u32;
            display(
                options.notify,
                Progress,
                format_args!("k={k}\nd={d}\nsteps={steps}\nsplit={split}\n"),
            );
            Ok(best.dictionary)
        }
        Trainer::FastCover { search, tuning } => {
            if let (Some(k), Some(d)) = (search.k, search.d) {
                let parameters = fast_cover::Parameters {
                    segments: cover::Parameters { k, d },
                    tuning,
                };
                return fast_cover::train(samples, capacity, parameters, options);
            }
            let best = fast_cover::optimize(samples, capacity, search, tuning, options)?;
            let cover::Parameters { k, d } = best.parameters.segments;
            let Tuning {
                frequency_log,
                acceleration,
            } = best.parameters.tuning;
            let steps = search.steps.map_or(40, NonZeroU32::get);
            let split = (best.split_point * 100.0) as u32;
            display(options.notify, Progress, format_args!(
                "k={k}\nd={d}\nf={frequency_log}\nsteps={steps}\nsplit={split}\naccel={acceleration}\n"));
            Ok(best.dictionary)
        }
    }
}

/// Loads samples in the reference's deterministic order, preserving each chunk's actual length.
/// The trainer receives slices, not paths. Save only after successful training and check the flush.
/// A notification sink alone does not select detail-only legacy validation.
pub fn train_from_files(job: &TrainingJob, options: DictionaryOptions<'_>) -> CliResult<()> {
    train_from_files_impl(job, options, None)
}

/// Trains with the caller's effective verbosity. Detail and above enable
/// legacy segment bounds validation, even without a notification sink.
pub fn train_from_files_with_notification_level(
    job: &TrainingJob,
    options: DictionaryOptions<'_>,
    notification_level: NotificationLevel,
) -> CliResult<()> {
    train_from_files_impl(job, options, Some(notification_level))
}

fn train_from_files_impl(
    job: &TrainingJob,
    options: DictionaryOptions<'_>,
    notification_level: Option<NotificationLevel>,
) -> CliResult<()> {
    use NotificationLevel::{Detail, Error, Progress};

    if job
        .chunk_size
        .is_some_and(|chunk| chunk.get() > SAMPLESIZE_MAX)
    {
        return Err(CliError::Usage(format!(
            "training chunk size must not exceed {SAMPLESIZE_MAX} bytes"
        )));
    }
    let filtered_sink = options
        .notify
        .zip(notification_level)
        .map(|(sink, max_level)| {
            move |level, message: &str| {
                if level <= max_level {
                    sink(level, message);
                }
            }
        });
    let notify: Option<NotificationSink<'_>> = match &filtered_sink {
        Some(sink) => Some(sink),
        None => options.notify,
    };
    display(notify, Detail, format_args!("Shuffling input files\n"));
    let mut files = Vec::new();
    files
        .try_reserve_exact(job.sample_files.len())
        .map_err(CodecError::from)?;
    files.extend(job.sample_files.iter().map(PathBuf::as_path));
    shuffle(&mut files);
    let stats = file_stats(&files, job.chunk_size, notify);
    let total_size = stats.total_size.max(0) as u64;
    let mut budget = if stats.total_size < 0 {
        stats.total_size as usize
    } else {
        let multiplier = match job.trainer {
            Trainer::Legacy { .. } => MEMMULT,
            Trainer::Cover(_) => COVER_MEMMULT,
            Trainer::FastCover { .. } => FASTCOVER_MEMMULT,
        };
        let max_memory = find_max_mem(total_size.saturating_mul(multiplier as u64))? / multiplier;
        total_size
            .min(max_memory as u64)
            .min(MAX_SAMPLES_SIZE as u64) as usize
    };
    if let Some(limit) = job.memory_limit {
        display(
            notify,
            Progress,
            format_args!(
                "!  Warning : setting manual memory limit for dictionary training data at {} MB \n",
                limit.get() / MB
            ),
        );
        budget = budget.min(limit.get());
    }
    let buffer_capacity = if stats.total_size < 0 && job.memory_limit.is_none() {
        // Adding the guard band to the wrapped size_t can yield a small allocation,
        // even though the logical loading limit remains large.
        (NOISE_LENGTH as u64)
            .checked_sub(stats.total_size.unsigned_abs())
            .ok_or(CodecError::AllocationFailed)? as usize
    } else {
        budget
    };
    if stats.oversized_sample {
        display(
            notify,
            Progress,
            format_args!(
                concat!(
                    "!  Warning : some sample(s) are very large \n",
                    "!  Note that dictionary is only useful for small samples. \n",
                    "!  As a consequence, only the first {} bytes of each sample are loaded \n"
                ),
                SAMPLESIZE_MAX
            ),
        );
    }
    if stats.sample_count < 5 {
        display(notify, Progress, format_args!(concat!(
            "!  Warning : nb of samples too low for proper processing ! \n",
            "!  Please provide _one file per sample_. \n",
            "!  Alternatively, split files into fixed-size blocks representative of samples, with -B# \n")));
        return Err(CliError::Policy("nb of samples too low".into()));
    }
    if total_size < (job.max_dictionary_size as u64).saturating_mul(8) {
        display(
            notify,
            Progress,
            format_args!(concat!(
                "!  Warning : data size of samples too small for target dictionary size \n",
                "!  Samples should be about 100x larger than target dictionary size \n"
            )),
        );
    }
    if (budget as u64) < total_size {
        display(
            notify,
            Error,
            format_args!(
                "Training samples set too large ({} MB); training on {} MB only...\n",
                total_size / MB as u64,
                budget / MB
            ),
        );
    }

    let sample_limit = usize::try_from(stats.sample_count).unwrap_or(usize::MAX);
    let (data, sizes) = load_files(
        &files,
        job.chunk_size,
        budget,
        buffer_capacity,
        sample_limit,
        notify,
    )?;
    let mut samples = Vec::new();
    samples
        .try_reserve_exact(sizes.len())
        .map_err(CodecError::from)?;
    let mut remaining = data.as_slice();
    for size in sizes {
        let (sample, rest) = remaining.split_at(size);
        samples.push(sample);
        remaining = rest;
    }
    let dictionary = train_dictionary(
        job,
        &samples,
        DictionaryOptions { notify, ..options },
        notification_level,
    )
    .inspect_err(|error| {
        display(
            notify,
            Error,
            format_args!("dictionary training failed : {error} \n"),
        );
    })?;
    display(
        notify,
        Progress,
        format_args!(
            "Save dictionary of size {} into file {} \n",
            dictionary.len(),
            job.destination.display()
        ),
    );
    save_dict(&job.destination, &dictionary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("zstd-train-{}-{unique}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, data: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, data).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            if let Ok(entries) = fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    let _ = fs::remove_file(entry.path());
                }
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn shuffle_matches_reference_file_order() {
        let mut files = [0, 1, 2, 3, 4, 5, 6, 7];
        shuffle(&mut files);
        assert_eq!(files, [4, 5, 2, 0, 6, 1, 7, 3]);
    }

    #[test]
    fn loading_preserves_short_chunks_and_reference_budget_cutoff() {
        let scratch = Scratch::new();
        let paths = [
            scratch.write("a", b"abcdefghi"),
            scratch.write("b", b"jk"),
            scratch.write("c", b"lmn"),
            scratch.write("d", b"o"),
        ];
        let files = paths.each_ref().map(PathBuf::as_path);
        let chunk = NonZeroUsize::new(4);
        let stats = file_stats(&files, chunk, None);
        assert_eq!((stats.total_size, stats.sample_count), (15, 6));
        let (data, sizes) = load_files(&files, chunk, 15, 15, 6, None).unwrap();
        assert_eq!(data, b"abcdefghijklmno");
        assert_eq!(sizes, [4, 4, 1, 2, 3, 1]);
        let (data, sizes) = load_files(&files, chunk, 7, 7, 6, None).unwrap();
        assert_eq!(data, b"abcdjk");
        assert_eq!(sizes, [4, 2]);
        assert!(matches!(
            load_files(&files, chunk, 15, 7, 6, None),
            Err(CliError::Codec(CodecError::AllocationFailed))
        ));
    }

    #[test]
    fn legacy_empty_result_replaces_destination_only_after_validation() {
        let scratch = Scratch::new();
        let mut job = TrainingJob {
            sample_files: vec![scratch.write("samples", b"abcdefghij")],
            destination: scratch.write("dictionary", b"old"),
            trainer: Trainer::Legacy { selectivity: None },
            max_dictionary_size: 256,
            chunk_size: NonZeroUsize::new(3),
            memory_limit: None,
        };
        assert!(matches!(
            train_from_files(&job, DictionaryOptions::default()),
            Err(CliError::Policy(_))
        ));
        assert_eq!(fs::read(&job.destination).unwrap(), b"old");

        job.chunk_size = NonZeroUsize::new(2);
        train_from_files(&job, DictionaryOptions::default()).unwrap();
        assert!(fs::read(&job.destination).unwrap().is_empty());
    }

    #[test]
    fn impossible_sample_allocation_does_not_replace_destination() {
        let scratch = Scratch::new();
        let mut job = TrainingJob {
            sample_files: vec![scratch.0.join("missing"); NOISE_LENGTH + 1],
            destination: scratch.write("dictionary", b"old"),
            trainer: Trainer::Legacy { selectivity: None },
            max_dictionary_size: 256,
            chunk_size: None,
            memory_limit: None,
        };
        assert!(matches!(
            train_from_files(&job, DictionaryOptions::default()),
            Err(CliError::Codec(CodecError::AllocationFailed))
        ));
        assert_eq!(fs::read(&job.destination).unwrap(), b"old");

        job.sample_files.pop();
        train_from_files(&job, DictionaryOptions::default()).unwrap();
        assert!(fs::read(&job.destination).unwrap().is_empty());
    }

    #[test]
    fn manual_limit_allows_loading_known_samples_with_a_negative_estimate() {
        let scratch = Scratch::new();
        let sample = [b'x'; 512];
        let mut sample_files = vec![scratch.0.join("missing"); sample.len() + NOISE_LENGTH + 1];
        sample_files.push(scratch.write("sample", &sample));
        let job = TrainingJob {
            sample_files,
            destination: scratch.write("dictionary", b"old"),
            trainer: Trainer::Legacy { selectivity: None },
            max_dictionary_size: zstdr::train::MIN_DICTIONARY_SIZE - 1,
            chunk_size: None,
            memory_limit: NonZeroUsize::new(sample.len()),
        };
        assert!(matches!(
            train_from_files(&job, DictionaryOptions::default()),
            Err(CliError::Codec(CodecError::DestinationTooSmall))
        ));
        assert_eq!(fs::read(&job.destination).unwrap(), b"old");
    }

    #[test]
    fn wrapped_allocation_preserves_cover_samples_that_fit() {
        let scratch = Scratch::new();
        let sample = [b'x'; NOISE_LENGTH - 1];
        let mut sample_files = vec![scratch.0.join("missing"); sample.len() + 1];
        sample_files.push(scratch.write("sample", &sample));
        let job = TrainingJob {
            sample_files,
            destination: scratch.write("dictionary", b"old"),
            trainer: Trainer::Cover(SearchOptions::default()),
            max_dictionary_size: zstdr::train::MIN_DICTIONARY_SIZE - 1,
            chunk_size: None,
            memory_limit: None,
        };
        assert!(matches!(
            train_from_files(&job, DictionaryOptions::default()),
            Err(CliError::Codec(CodecError::DestinationTooSmall))
        ));
        assert_eq!(fs::read(&job.destination).unwrap(), b"old");
    }

    #[test]
    fn explicit_legacy_detail_validates_segments_even_without_a_sink() {
        let scratch = Scratch::new();
        let guard_prefix = [
            0xe2, 0x33, 0xf7, 0x69, 0xdd, 0xe1, 0x89, 0x70, 0x05, 0xbc, 0x0f, 0x4f, 0xb7, 0xf3,
            0x6e, 0xd1,
        ];
        let prefix: Vec<u8> = (0..48).collect();
        let mut sample = vec![0xff; 512];
        for suffix in 1..=4 {
            sample.extend_from_slice(&prefix);
            sample.extend_from_slice(&guard_prefix[..15]);
            sample.push(guard_prefix[15] + suffix);
        }
        // The last occurrence matches the others by extending into the guard band.
        sample.extend_from_slice(&prefix);
        let job = TrainingJob {
            sample_files: vec![scratch.write("samples", &sample)],
            destination: scratch.write("dictionary", b"old"),
            trainer: Trainer::Legacy { selectivity: None },
            max_dictionary_size: 256,
            chunk_size: NonZeroUsize::new(128),
            memory_limit: None,
        };
        let options = DictionaryOptions::default();
        assert!(matches!(
            train_from_files_with_notification_level(&job, options, NotificationLevel::Progress),
            Err(CliError::Codec(CodecError::DictionaryCreationFailed))
        ));
        assert!(matches!(
            train_from_files_with_notification_level(&job, options, NotificationLevel::Detail),
            Err(CliError::Codec(CodecError::Generic))
        ));
        assert_eq!(fs::read(&job.destination).unwrap(), b"old");
    }
}
