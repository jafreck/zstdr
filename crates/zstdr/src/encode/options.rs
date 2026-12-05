use super::MAX_COMPRESSION_LEVEL;
use crate::wire::FrameFormat;
use crate::{
    CompressionParameters, FrameParameters, ParameterSwitch, Parameters, Result, Strategy,
    DEFAULT_COMPRESSION_LEVEL,
};

const DEDICATED_DICT_BUCKET_LOG: u32 = 2;
const MIN_HASH_LOG: u32 = 6;

pub(super) fn dedicated_dict_search_is_supported(params: &CompressionParameters) -> bool {
    matches!(
        params.strategy,
        Strategy::Greedy | Strategy::Lazy | Strategy::Lazy2
    ) && params.hash_log > params.chain_log
        && params.chain_log <= 24
}

pub(super) fn dedicated_dict_search_revert_cparams(params: &mut CompressionParameters) {
    if matches!(
        params.strategy,
        Strategy::Greedy | Strategy::Lazy | Strategy::Lazy2
    ) {
        params.hash_log = params
            .hash_log
            .wrapping_sub(DEDICATED_DICT_BUCKET_LOG)
            .max(MIN_HASH_LOG);
    }
}

pub(super) fn get_cparam_row_size(
    source_size: Option<u64>,
    dictionary_size: usize,
    attach_dictionary: bool,
) -> u64 {
    let dictionary_size = if attach_dictionary {
        0
    } else {
        dictionary_size as u64
    };
    match (source_size, dictionary_size) {
        (Some(size), dict) => size.wrapping_add(dict),
        (None, 0) => u64::MAX,
        // The upstream unknown-size sentinel is UINT64_MAX: -1 + dict + 500.
        (None, dict) => dict.wrapping_add(499),
    }
}

const fn preset(
    window_log: u32,
    chain_log: u32,
    hash_log: u32,
    search_log: u32,
    min_match: u32,
    target_length: u32,
    strategy: Strategy,
) -> CompressionParameters {
    CompressionParameters {
        window_log,
        chain_log,
        hash_log,
        search_log,
        min_match,
        target_length,
        strategy,
    }
}

// Each tier starts with the negative-level baseline, followed by levels 1–22.
pub(super) const DEFAULT_COMPRESSION_PARAMETERS: [[CompressionParameters;
    MAX_COMPRESSION_LEVEL as usize + 1]; 4] = {
    use Strategy::{BtLazy2, BtOpt, BtUltra, BtUltra2, DoubleFast, Fast, Greedy, Lazy, Lazy2};
    [
        // Default tier: larger than 256 KiB or unknown.
        [
            preset(19, 12, 13, 1, 6, 1, Fast),
            preset(19, 13, 14, 1, 7, 0, Fast),
            preset(20, 15, 16, 1, 6, 0, Fast),
            preset(21, 16, 17, 1, 5, 0, DoubleFast),
            preset(21, 18, 18, 1, 5, 0, DoubleFast),
            preset(21, 18, 19, 3, 5, 2, Greedy),
            preset(21, 18, 19, 3, 5, 4, Lazy),
            preset(21, 19, 20, 4, 5, 8, Lazy),
            preset(21, 19, 20, 4, 5, 16, Lazy2),
            preset(22, 20, 21, 4, 5, 16, Lazy2),
            preset(22, 21, 22, 5, 5, 16, Lazy2),
            preset(22, 21, 22, 6, 5, 16, Lazy2),
            preset(22, 22, 23, 6, 5, 32, Lazy2),
            preset(22, 22, 22, 4, 5, 32, BtLazy2),
            preset(22, 22, 23, 5, 5, 32, BtLazy2),
            preset(22, 23, 23, 6, 5, 32, BtLazy2),
            preset(22, 22, 22, 5, 5, 48, BtOpt),
            preset(23, 23, 22, 5, 4, 64, BtOpt),
            preset(23, 23, 22, 6, 3, 64, BtUltra),
            preset(23, 24, 22, 7, 3, 256, BtUltra2),
            preset(25, 25, 23, 7, 3, 256, BtUltra2),
            preset(26, 26, 24, 7, 3, 512, BtUltra2),
            preset(27, 27, 25, 9, 3, 999, BtUltra2),
        ],
        // Up to 256 KiB.
        [
            preset(18, 12, 13, 1, 5, 1, Fast),
            preset(18, 13, 14, 1, 6, 0, Fast),
            preset(18, 14, 14, 1, 5, 0, DoubleFast),
            preset(18, 16, 16, 1, 4, 0, DoubleFast),
            preset(18, 16, 17, 3, 5, 2, Greedy),
            preset(18, 17, 18, 5, 5, 2, Greedy),
            preset(18, 18, 19, 3, 5, 4, Lazy),
            preset(18, 18, 19, 4, 4, 4, Lazy),
            preset(18, 18, 19, 4, 4, 8, Lazy2),
            preset(18, 18, 19, 5, 4, 8, Lazy2),
            preset(18, 18, 19, 6, 4, 8, Lazy2),
            preset(18, 18, 19, 5, 4, 12, BtLazy2),
            preset(18, 19, 19, 7, 4, 12, BtLazy2),
            preset(18, 18, 19, 4, 4, 16, BtOpt),
            preset(18, 18, 19, 4, 3, 32, BtOpt),
            preset(18, 18, 19, 6, 3, 128, BtOpt),
            preset(18, 19, 19, 6, 3, 128, BtUltra),
            preset(18, 19, 19, 8, 3, 256, BtUltra),
            preset(18, 19, 19, 6, 3, 128, BtUltra2),
            preset(18, 19, 19, 8, 3, 256, BtUltra2),
            preset(18, 19, 19, 10, 3, 512, BtUltra2),
            preset(18, 19, 19, 12, 3, 512, BtUltra2),
            preset(18, 19, 19, 13, 3, 999, BtUltra2),
        ],
        // Up to 128 KiB.
        [
            preset(17, 12, 12, 1, 5, 1, Fast),
            preset(17, 12, 13, 1, 6, 0, Fast),
            preset(17, 13, 15, 1, 5, 0, Fast),
            preset(17, 15, 16, 2, 5, 0, DoubleFast),
            preset(17, 17, 17, 2, 4, 0, DoubleFast),
            preset(17, 16, 17, 3, 4, 2, Greedy),
            preset(17, 16, 17, 3, 4, 4, Lazy),
            preset(17, 16, 17, 3, 4, 8, Lazy2),
            preset(17, 16, 17, 4, 4, 8, Lazy2),
            preset(17, 16, 17, 5, 4, 8, Lazy2),
            preset(17, 16, 17, 6, 4, 8, Lazy2),
            preset(17, 17, 17, 5, 4, 8, BtLazy2),
            preset(17, 18, 17, 7, 4, 12, BtLazy2),
            preset(17, 18, 17, 3, 4, 12, BtOpt),
            preset(17, 18, 17, 4, 3, 32, BtOpt),
            preset(17, 18, 17, 6, 3, 256, BtOpt),
            preset(17, 18, 17, 6, 3, 128, BtUltra),
            preset(17, 18, 17, 8, 3, 256, BtUltra),
            preset(17, 18, 17, 10, 3, 512, BtUltra),
            preset(17, 18, 17, 5, 3, 256, BtUltra2),
            preset(17, 18, 17, 7, 3, 512, BtUltra2),
            preset(17, 18, 17, 9, 3, 512, BtUltra2),
            preset(17, 18, 17, 11, 3, 999, BtUltra2),
        ],
        // Up to 16 KiB.
        [
            preset(14, 12, 13, 1, 5, 1, Fast),
            preset(14, 14, 15, 1, 5, 0, Fast),
            preset(14, 14, 15, 1, 4, 0, Fast),
            preset(14, 14, 15, 2, 4, 0, DoubleFast),
            preset(14, 14, 14, 4, 4, 2, Greedy),
            preset(14, 14, 14, 3, 4, 4, Lazy),
            preset(14, 14, 14, 4, 4, 8, Lazy2),
            preset(14, 14, 14, 6, 4, 8, Lazy2),
            preset(14, 14, 14, 8, 4, 8, Lazy2),
            preset(14, 15, 14, 5, 4, 8, BtLazy2),
            preset(14, 15, 14, 9, 4, 8, BtLazy2),
            preset(14, 15, 14, 3, 4, 12, BtOpt),
            preset(14, 15, 14, 4, 3, 24, BtOpt),
            preset(14, 15, 14, 5, 3, 32, BtUltra),
            preset(14, 15, 15, 6, 3, 64, BtUltra),
            preset(14, 15, 15, 7, 3, 256, BtUltra),
            preset(14, 15, 15, 5, 3, 48, BtUltra2),
            preset(14, 15, 15, 6, 3, 128, BtUltra2),
            preset(14, 15, 15, 7, 3, 256, BtUltra2),
            preset(14, 15, 15, 8, 3, 256, BtUltra2),
            preset(14, 15, 15, 8, 3, 512, BtUltra2),
            preset(14, 15, 15, 9, 3, 512, BtUltra2),
            preset(14, 15, 15, 10, 3, 999, BtUltra2),
        ],
    ]
};

/// Requested overrides. An absent field is derived independently at frame start
/// from the level, pledge and dictionary, not set to a concrete zero.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SearchOverrides {
    pub window_log: Option<u32>,
    pub chain_log: Option<u32>,
    pub hash_log: Option<u32>,
    pub search_log: Option<u32>,
    pub min_match: Option<u32>,
    pub target_length: Option<u32>,
    pub strategy: Option<Strategy>,
}

impl From<CompressionParameters> for SearchOverrides {
    fn from(p: CompressionParameters) -> Self {
        Self {
            window_log: Some(p.window_log),
            chain_log: Some(p.chain_log),
            hash_log: Some(p.hash_log),
            search_log: Some(p.search_log),
            min_match: Some(p.min_match),
            target_length: Some(p.target_length),
            strategy: Some(p.strategy),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkerOptions {
    /// Zero selects the serial encoder. Jobs contribute to one ordered frame.
    pub workers: usize,
    pub job_size: Option<usize>,
    pub overlap_log: Option<u32>,
    pub rsyncable: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LongDistanceOptions {
    pub mode: ParameterSwitch,
    pub hash_log: Option<u32>,
    pub min_match: Option<u32>,
    pub bucket_size_log: Option<u32>,
    pub hash_rate_log: Option<u32>,
}

impl Default for LongDistanceOptions {
    fn default() -> Self {
        Self {
            mode: ParameterSwitch::Auto,
            hash_log: None,
            min_match: None,
            bucket_size_log: None,
            hash_rate_log: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockDelimiters {
    Implicit,
    Explicit,
}

/// Library defaults use the standard format, level 3, no checksum and no workers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EncoderOptions {
    pub level: i32,
    pub search: SearchOverrides,
    pub frame: FrameParameters,
    pub format: FrameFormat,
    /// A tuning hint, not a pledge or a value to write to the frame header.
    pub source_size_hint: Option<u64>,
    pub workers: WorkerOptions,
    pub long_distance: LongDistanceOptions,
    pub target_compressed_block_size: Option<usize>,
    pub pre_block_split_level: Option<u32>,
    pub row_match_finder: ParameterSwitch,
    pub literal_compression: ParameterSwitch,
    pub dedicated_dictionary_search: bool,
    pub block_delimiters: BlockDelimiters,
    pub validate_sequences: bool,
    pub sequence_producer_fallback: bool,
}

impl Default for EncoderOptions {
    fn default() -> Self {
        Self {
            level: DEFAULT_COMPRESSION_LEVEL,
            search: SearchOverrides::default(),
            frame: FrameParameters::default(),
            format: FrameFormat::Standard,
            source_size_hint: None,
            workers: WorkerOptions::default(),
            long_distance: LongDistanceOptions::default(),
            target_compressed_block_size: None,
            pre_block_split_level: None,
            row_match_finder: ParameterSwitch::Auto,
            literal_compression: ParameterSwitch::Auto,
            dedicated_dictionary_search: false,
            block_delimiters: BlockDelimiters::Implicit,
            validate_sequences: false,
            sequence_producer_fallback: false,
        }
    }
}

/// Selects concrete search settings and default frame flags; `None` is unknown size.
#[allow(
    dead_code,
    reason = "Private migration scaffold; the live implementation is in encode.rs"
)]
pub fn parameters_for_level(
    _level: i32,
    _source_size: Option<u64>,
    _dictionary_size: usize,
) -> Parameters {
    todo!()
}

/// Rejects invalid concrete settings rather than clamping them.
#[allow(
    dead_code,
    reason = "Private migration scaffold; the live implementation is in encode.rs"
)]
pub fn validate_parameters(_parameters: CompressionParameters) -> Result<()> {
    todo!()
}

/// Clamps first, then downsizes for the supplied source and dictionary sizes.
#[allow(
    dead_code,
    reason = "Private migration scaffold; the live implementation is in encode.rs"
)]
pub fn adjust_parameters(
    _parameters: CompressionParameters,
    _source_size: Option<u64>,
    _dictionary_size: usize,
) -> CompressionParameters {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{default_compression_level, max_compression_level, min_compression_level};

    #[test]
    fn reference_presets_preserve_level_and_size_tier_differences() {
        let default = default_compression_level() as usize;
        assert_eq!(default, 3);
        assert_eq!(min_compression_level(), -131_072);
        let max = max_compression_level() as usize;
        for (row, window_log, chain_log) in [(0, 21, 16), (1, 18, 16), (2, 17, 15), (3, 14, 14)] {
            let preset = DEFAULT_COMPRESSION_PARAMETERS[row][default];
            assert_eq!(
                (preset.window_log, preset.chain_log),
                (window_log, chain_log)
            );
            assert_eq!(preset.strategy, Strategy::DoubleFast);
            assert_eq!(
                DEFAULT_COMPRESSION_PARAMETERS[row][0].strategy,
                Strategy::Fast
            );
            let high = DEFAULT_COMPRESSION_PARAMETERS[row][max];
            assert_eq!(
                (high.strategy, high.target_length),
                (Strategy::BtUltra2, 999)
            );
        }
    }

    #[test]
    fn row_size_distinguishes_empty_unknown_and_attached_dictionary() {
        assert_eq!(get_cparam_row_size(Some(0), 100, false), 100);
        assert_eq!(get_cparam_row_size(Some(0), 100, true), 0);
        assert_eq!(get_cparam_row_size(None, 100, false), 599);
        assert_eq!(get_cparam_row_size(None, 100, true), u64::MAX);
        assert_eq!(get_cparam_row_size(None, 0, false), u64::MAX);
    }

    #[test]
    fn dedicated_dictionary_search_checks_strategy_and_table_limits() {
        for (strategy, hash_log, chain_log, supported, reverted_hash_log) in [
            (Strategy::Greedy, 25, 24, true, 23),
            (Strategy::Lazy, 26, 25, false, 24),
            (Strategy::Lazy2, 24, 24, false, 22),
            (Strategy::Greedy, 7, 6, true, 6),
            (Strategy::Fast, 25, 24, false, 25),
            (Strategy::BtLazy2, 25, 24, false, 25),
        ] {
            let mut params = preset(20, chain_log, hash_log, 4, 4, 0, strategy);
            assert_eq!(dedicated_dict_search_is_supported(&params), supported);
            let expected = CompressionParameters {
                hash_log: reverted_hash_log,
                ..params
            };
            dedicated_dict_search_revert_cparams(&mut params);
            assert_eq!(params, expected);
        }
    }
}
