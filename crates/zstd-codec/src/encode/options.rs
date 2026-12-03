use crate::wire::FrameFormat;
use crate::{
    CompressionParameters, FrameParameters, ParameterSwitch, Parameters, Result, Strategy,
    DEFAULT_COMPRESSION_LEVEL,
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
pub fn parameters_for_level(
    _level: i32,
    _source_size: Option<u64>,
    _dictionary_size: usize,
) -> Parameters {
    todo!()
}

/// Rejects invalid concrete settings rather than clamping them.
pub fn validate_parameters(_parameters: CompressionParameters) -> Result<()> {
    todo!()
}

/// Clamps first, then downsizes for the supplied source and dictionary sizes.
pub fn adjust_parameters(
    _parameters: CompressionParameters,
    _source_size: Option<u64>,
    _dictionary_size: usize,
) -> CompressionParameters {
    todo!()
}
