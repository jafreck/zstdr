use crate::CliResult;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
use zstd_train::{fast_cover::Tuning, DictionaryOptions, SearchOptions};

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

/// Loads samples in the reference's deterministic order, preserving each chunk's actual length.
/// The trainer receives slices, not paths. Save only after successful training and check the flush.
pub fn train_from_files(_job: &TrainingJob, _options: DictionaryOptions<'_>) -> CliResult<()> {
    todo!()
}
