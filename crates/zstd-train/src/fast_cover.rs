//! fastCover training with hashed d-mer frequencies.

use crate::{cover, DictionaryOptions, OptimizedDictionary, Result, SearchOptions};

/// These settings remain fixed across candidates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tuning {
    /// Base-two logarithm of the number of frequency buckets, in 1..=31.
    pub frequency_log: u32,
    /// Counting and finalization acceleration, in 1..=10.
    pub acceleration: u32,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            frequency_log: 20,
            acceleration: 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    /// fastCover supports only 6- and 8-byte d-mers.
    pub segments: cover::Parameters,
    pub tuning: Tuning,
}

/// Trains once without a held-out set. Acceleration can reduce the number of
/// samples used for finalization.
pub fn train(
    _samples: &[&[u8]],
    _max_size: usize,
    _parameters: Parameters,
    _options: DictionaryOptions<'_>,
) -> Result<Vec<u8>> {
    todo!()
}

/// Scores candidate dictionaries with the encoder. By default the first 75%
/// of samples train candidates and the remaining samples score them.
pub fn optimize(
    _samples: &[&[u8]],
    _max_size: usize,
    _search: SearchOptions,
    _tuning: Tuning,
    _options: DictionaryOptions<'_>,
) -> Result<OptimizedDictionary<Parameters>> {
    todo!()
}
