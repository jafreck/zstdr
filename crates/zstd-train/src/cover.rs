//! COVER training with exact d-mer counts.

use std::num::NonZeroU32;

use crate::{DictionaryOptions, OptimizedDictionary, Result, SearchOptions};

/// Segment size `k` and d-mer size `d` in bytes; `d <= k <= max_size`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    pub k: NonZeroU32,
    pub d: NonZeroU32,
}

/// Trains once on the full corpus without scoring alternative parameters.
pub fn train(
    _samples: &[&[u8]],
    _max_size: usize,
    _parameters: Parameters,
    _options: DictionaryOptions<'_>,
) -> Result<Vec<u8>> {
    todo!()
}

/// Chooses the candidate minimizing dictionary bytes plus the sum of the
/// individually compressed test samples. The default split uses all samples twice.
pub fn optimize(
    _samples: &[&[u8]],
    _max_size: usize,
    _search: SearchOptions,
    _options: DictionaryOptions<'_>,
) -> Result<OptimizedDictionary<Parameters>> {
    todo!()
}
