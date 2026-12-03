use std::{num::NonZeroUsize, ops::RangeInclusive};

use crate::pool::JobPool;
use crate::wire::{
    FrameFormat, FrameHeader, BLOCK_HEADER_SIZE, FRAME_CHECKSUM_SIZE, MAX_BLOCK_SIZE,
    MAX_FRAME_HEADER_SIZE, MIN_MATCH,
};
use crate::{CodecError, Result};

const VERSION_MAJOR: u32 = 1;
const VERSION_MINOR: u32 = 5;
const VERSION_RELEASE: u32 = 7;

// The crate-level constants replace the C runtime version queries.
const _: () = {
    assert!(
        crate::VERSION_NUMBER == VERSION_MAJOR * 10_000 + VERSION_MINOR * 100 + VERSION_RELEASE
    );
    assert!(matches!(crate::VERSION_STRING.as_bytes(), b"1.5.7"));
};

impl CodecError {
    /// Classifies a reference Zstandard `size_t` result, not a native Rust `Result`.
    pub const fn is_encoded_error(result: usize) -> bool {
        // The encoded maxCode sentinel itself is not an error.
        result > 0usize.wrapping_sub(120)
    }

    /// Returns the reference error identifier, or zero for a successful result.
    /// Unassigned identifiers in the reserved range are returned unchanged.
    pub const fn code_from_encoded_result(result: usize) -> u32 {
        if Self::is_encoded_error(result) {
            0usize.wrapping_sub(result) as u32
        } else {
            0
        }
    }

    /// Returns the reference diagnostic for an encoded result.
    pub fn name_from_encoded_result(result: usize) -> &'static str {
        Self::message_from_code(Self::code_from_encoded_result(result))
    }

    /// Returns the reference diagnostic for a numeric error identifier.
    pub fn message_from_code(code: u32) -> &'static str {
        if code == 0 {
            return "No error detected";
        }
        // Only C identifiers belong here; native-only errors use `message`.
        [
            Self::Generic,
            Self::UnknownPrefix,
            Self::UnsupportedVersion,
            Self::UnsupportedFrameParameter,
            Self::WindowTooLarge,
            Self::CorruptionDetected,
            Self::ChecksumMismatch,
            Self::InvalidLiteralsHeader,
            Self::CorruptedDictionary,
            Self::WrongDictionary,
            Self::DictionaryCreationFailed,
            Self::UnsupportedParameter,
            Self::UnsupportedParameterCombination,
            Self::ParameterOutOfBounds,
            Self::TableLogTooLarge,
            Self::MaxSymbolValueTooLarge,
            Self::MaxSymbolValueTooSmall,
            Self::CannotProduceUncompressedBlock,
            Self::StabilityConditionViolated,
            Self::WrongStage,
            Self::MissingInitialization,
            Self::AllocationFailed,
            Self::WorkspaceTooSmall,
            Self::DestinationTooSmall,
            Self::WrongSourceSize,
            Self::NullDestination,
            Self::NoProgressDestinationFull,
            Self::NoProgressInputEmpty,
            Self::FrameIndexTooLarge,
            Self::SeekableIo,
            Self::WrongDestinationBuffer,
            Self::WrongSourceBuffer,
            Self::SequenceProducerFailed,
            Self::InvalidExternalSequences,
        ]
        .into_iter()
        .find(|&error| error as u32 == code)
        .map_or("Unspecified error code", Self::message)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Strategy {
    Fast = 1,
    DoubleFast,
    Greedy,
    Lazy,
    Lazy2,
    BtLazy2,
    BtOpt,
    BtUltra,
    BtUltra2,
}

/// Concrete search parameters, not a level or a set of requested overrides.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompressionParameters {
    pub window_log: u32,
    pub chain_log: u32,
    pub hash_log: u32,
    pub search_log: u32,
    pub min_match: u32,
    pub target_length: u32,
    pub strategy: Strategy,
}

impl CompressionParameters {
    const MIN_WINDOW_LOG: u32 = 10;
    const MAX_WINDOW_LOG: u32 = if usize::BITS == 32 { 30 } else { 31 };
    const MAX_CHAIN_LOG: u32 = Self::MAX_WINDOW_LOG - 1;

    pub const WINDOW_LOG_RANGE: RangeInclusive<u32> = Self::MIN_WINDOW_LOG..=Self::MAX_WINDOW_LOG;
    pub const HASH_LOG_RANGE: RangeInclusive<u32> = 6..=30;
    pub const CHAIN_LOG_RANGE: RangeInclusive<u32> =
        *Self::HASH_LOG_RANGE.start()..=Self::MAX_CHAIN_LOG;
    pub const SEARCH_LOG_RANGE: RangeInclusive<u32> = 1..=Self::MAX_WINDOW_LOG - 1;
    pub const MIN_MATCH_RANGE: RangeInclusive<u32> = MIN_MATCH..=7;
    pub const TARGET_LENGTH_RANGE: RangeInclusive<u32> = 0..=MAX_BLOCK_SIZE as u32;
    pub const STRATEGY_RANGE: RangeInclusive<Strategy> = Strategy::Fast..=Strategy::BtUltra2;

    pub const MIN_BLOCK_SIZE_LIMIT: usize = 1 << 10;
    pub const BLOCK_SIZE_LIMIT_RANGE: RangeInclusive<usize> =
        Self::MIN_BLOCK_SIZE_LIMIT..=MAX_BLOCK_SIZE;
    /// Zero selects serial compression.
    pub const WORKER_COUNT_RANGE: RangeInclusive<usize> =
        0..=if usize::BITS == 32 { 64 } else { 256 };
    /// Requested job size in bytes. Zero selects the automatic size; the encoder
    /// can raise a nonzero request to satisfy its minimum size and overlap.
    pub const JOB_SIZE_RANGE: RangeInclusive<usize> = 0..=if usize::BITS == 32 {
        512 << 20
    } else {
        1024 << 20
    };
    pub const OVERLAP_LOG_RANGE: RangeInclusive<u32> = 0..=9;
    pub const LDM_HASH_LOG_RANGE: RangeInclusive<u32> = Self::HASH_LOG_RANGE;
    pub const LDM_MIN_MATCH_RANGE: RangeInclusive<u32> = 4..=4096;
    pub const LDM_BUCKET_SIZE_LOG_RANGE: RangeInclusive<u32> = 1..=8;
    pub const LDM_HASH_RATE_LOG_RANGE: RangeInclusive<u32> =
        0..=Self::MAX_WINDOW_LOG - *Self::HASH_LOG_RANGE.start();
    pub const TARGET_COMPRESSED_BLOCK_SIZE_RANGE: RangeInclusive<usize> = 1340..=MAX_BLOCK_SIZE;
    pub const SOURCE_SIZE_HINT_RANGE: RangeInclusive<u64> = 0..=i32::MAX as u64;
    pub const MAX_PRE_BLOCK_SPLIT_LEVEL: u32 = 6;
    pub const PRE_BLOCK_SPLIT_LEVEL_RANGE: RangeInclusive<u32> =
        0..=Self::MAX_PRE_BLOCK_SPLIT_LEVEL;

    /// Exclusive upper limit on the input to the one-shot compression bound.
    #[cfg(target_pointer_width = "32")]
    pub const MAX_INPUT_SIZE: usize = 0xFF00_FF00;
    #[cfg(target_pointer_width = "64")]
    pub const MAX_INPUT_SIZE: usize = 0xFF00_FF00_FF00_FF00;

    /// Worst-case output size for one-shot compression, independent of settings.
    /// Arbitrary stream flushes can exceed this bound.
    pub const fn compress_bound(source_size: usize) -> Result<usize> {
        if source_size >= Self::MAX_INPUT_SIZE {
            return Err(CodecError::WrongSourceSize);
        }

        let small_input_margin = MAX_BLOCK_SIZE.saturating_sub(source_size) >> 11;
        Ok(source_size + (source_size >> 8) + small_input_margin)
    }

    /// Validates concrete search settings. Unlike requested overrides, zero
    /// cannot ask the encoder to choose a valid log or match length.
    pub fn validate(self) -> Result<()> {
        if self
            .bounded_fields()
            .into_iter()
            .any(|(value, bounds)| !bounds.contains(&value))
        {
            return Err(CodecError::ParameterOutOfBounds);
        }
        Ok(())
    }

    fn bounded_fields(self) -> [(u32, RangeInclusive<u32>); 6] {
        [
            (self.window_log, Self::WINDOW_LOG_RANGE),
            (self.chain_log, Self::CHAIN_LOG_RANGE),
            (self.hash_log, Self::HASH_LOG_RANGE),
            (self.search_log, Self::SEARCH_LOG_RANGE),
            (self.min_match, Self::MIN_MATCH_RANGE),
            (self.target_length, Self::TARGET_LENGTH_RANGE),
        ]
    }

    /// Selects the reference preset for the level and effective size.
    /// `None` is unknown, while `Some(0)` denotes a known empty source.
    pub fn for_level(level: i32, source_size: Option<u64>, dictionary_size: usize) -> Self {
        let dictionary_size_u64 = dictionary_size as u64;
        let row_size = match source_size {
            Some(size) => size.wrapping_add(dictionary_size_u64),
            None if dictionary_size == 0 => u64::MAX,
            // In the reference, the unknown-size sentinel contributes -1.
            None => dictionary_size_u64.wrapping_add(499),
        };
        let size_class = if row_size <= 16 * 1024 {
            3
        } else if row_size <= 128 * 1024 {
            2
        } else if row_size <= 256 * 1024 {
            1
        } else {
            0
        };
        let presets = &COMPRESSION_PRESETS[size_class];
        let row = if level == 0 {
            crate::DEFAULT_COMPRESSION_LEVEL as usize
        } else {
            (level.max(0) as usize).min(presets.len() - 1)
        };
        let mut parameters = presets[row];
        if level < 0 {
            parameters.target_length = level.unsigned_abs().min(MAX_BLOCK_SIZE as u32);
        }
        parameters.resize_for_source(source_size, dictionary_size_u64)
    }

    /// Clamps the settings, then reduces table sizes for the source and dictionary.
    pub fn adjusted(self, source_size: Option<u64>, dictionary_size: usize) -> Self {
        let [window_log, chain_log, hash_log, search_log, min_match, target_length] =
            self.bounded_fields().map(|(value, bounds)| {
                // The reference bounds check interprets its unsigned fields as signed.
                if i32::try_from(value).is_err() {
                    *bounds.start()
                } else {
                    value.clamp(*bounds.start(), *bounds.end())
                }
            });
        Self {
            window_log,
            chain_log,
            hash_log,
            search_log,
            min_match,
            target_length,
            strategy: self.strategy,
        }
        .resize_for_source(source_size, dictionary_size as u64)
    }

    fn resize_for_source(mut self, source_size: Option<u64>, dictionary_size: u64) -> Self {
        let ceil_log2 = |size: u64| u64::BITS - size.saturating_sub(1).leading_zeros();
        if let Some(size) = source_size {
            let max_window_resize = 1u64 << (Self::MAX_WINDOW_LOG - 1);
            let combined_size = size.saturating_add(dictionary_size);
            if size <= max_window_resize && dictionary_size <= max_window_resize {
                let source_log = ceil_log2(combined_size).max(*Self::HASH_LOG_RANGE.start());
                self.window_log = self.window_log.min(source_log);
            }

            let window = 1u64 << self.window_log;
            // Dictionary history may extend beyond the window as long as part of it is still in range.
            let effective_log = if dictionary_size == 0 || combined_size <= window {
                self.window_log
            } else {
                ceil_log2(dictionary_size.saturating_add(window)).min(Self::MAX_WINDOW_LOG)
            };
            let binary_tree = u32::from(self.strategy >= Strategy::BtLazy2);
            self.hash_log = self.hash_log.min(effective_log + 1);
            self.chain_log = self.chain_log.min(effective_log + binary_tree);
        }

        self.window_log = self.window_log.max(Self::MIN_WINDOW_LOG);
        if (Strategy::Greedy..=Strategy::Lazy2).contains(&self.strategy) {
            // Auto reserves eight row-tag bits even before the row matcher is resolved.
            let row_log = self.search_log.clamp(4, 6);
            self.hash_log = self.hash_log.min(32 - 8 + row_log);
        }
        self
    }

    /// Largest input block allowed by the applied window and optional block limit.
    pub fn block_size(self, max_block_size: Option<usize>) -> Result<usize> {
        self.validate()?;
        let limit = max_block_size.unwrap_or(MAX_BLOCK_SIZE);
        if !Self::BLOCK_SIZE_LIMIT_RANGE.contains(&limit) {
            return Err(CodecError::ParameterOutOfBounds);
        }
        Ok(limit.min(1 << self.window_log))
    }
}

const fn preset(
    logs: [u32; 4],
    min_match: u32,
    target_length: u32,
    strategy: Strategy,
) -> CompressionParameters {
    let [window_log, chain_log, hash_log, search_log] = logs;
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

const COMPRESSION_PRESETS: [[CompressionParameters; 23]; 4] = {
    use Strategy::*;

    [
        // Greater than 256 KiB (or unknown without a dictionary).
        [
            preset([19, 12, 13, 1], 6, 1, Fast),
            preset([19, 13, 14, 1], 7, 0, Fast),
            preset([20, 15, 16, 1], 6, 0, Fast),
            preset([21, 16, 17, 1], 5, 0, DoubleFast),
            preset([21, 18, 18, 1], 5, 0, DoubleFast),
            preset([21, 18, 19, 3], 5, 2, Greedy),
            preset([21, 18, 19, 3], 5, 4, Lazy),
            preset([21, 19, 20, 4], 5, 8, Lazy),
            preset([21, 19, 20, 4], 5, 16, Lazy2),
            preset([22, 20, 21, 4], 5, 16, Lazy2),
            preset([22, 21, 22, 5], 5, 16, Lazy2),
            preset([22, 21, 22, 6], 5, 16, Lazy2),
            preset([22, 22, 23, 6], 5, 32, Lazy2),
            preset([22, 22, 22, 4], 5, 32, BtLazy2),
            preset([22, 22, 23, 5], 5, 32, BtLazy2),
            preset([22, 23, 23, 6], 5, 32, BtLazy2),
            preset([22, 22, 22, 5], 5, 48, BtOpt),
            preset([23, 23, 22, 5], 4, 64, BtOpt),
            preset([23, 23, 22, 6], 3, 64, BtUltra),
            preset([23, 24, 22, 7], 3, 256, BtUltra2),
            preset([25, 25, 23, 7], 3, 256, BtUltra2),
            preset([26, 26, 24, 7], 3, 512, BtUltra2),
            preset([27, 27, 25, 9], 3, 999, BtUltra2),
        ],
        // Up to 256 KiB.
        [
            preset([18, 12, 13, 1], 5, 1, Fast),
            preset([18, 13, 14, 1], 6, 0, Fast),
            preset([18, 14, 14, 1], 5, 0, DoubleFast),
            preset([18, 16, 16, 1], 4, 0, DoubleFast),
            preset([18, 16, 17, 3], 5, 2, Greedy),
            preset([18, 17, 18, 5], 5, 2, Greedy),
            preset([18, 18, 19, 3], 5, 4, Lazy),
            preset([18, 18, 19, 4], 4, 4, Lazy),
            preset([18, 18, 19, 4], 4, 8, Lazy2),
            preset([18, 18, 19, 5], 4, 8, Lazy2),
            preset([18, 18, 19, 6], 4, 8, Lazy2),
            preset([18, 18, 19, 5], 4, 12, BtLazy2),
            preset([18, 19, 19, 7], 4, 12, BtLazy2),
            preset([18, 18, 19, 4], 4, 16, BtOpt),
            preset([18, 18, 19, 4], 3, 32, BtOpt),
            preset([18, 18, 19, 6], 3, 128, BtOpt),
            preset([18, 19, 19, 6], 3, 128, BtUltra),
            preset([18, 19, 19, 8], 3, 256, BtUltra),
            preset([18, 19, 19, 6], 3, 128, BtUltra2),
            preset([18, 19, 19, 8], 3, 256, BtUltra2),
            preset([18, 19, 19, 10], 3, 512, BtUltra2),
            preset([18, 19, 19, 12], 3, 512, BtUltra2),
            preset([18, 19, 19, 13], 3, 999, BtUltra2),
        ],
        // Up to 128 KiB.
        [
            preset([17, 12, 12, 1], 5, 1, Fast),
            preset([17, 12, 13, 1], 6, 0, Fast),
            preset([17, 13, 15, 1], 5, 0, Fast),
            preset([17, 15, 16, 2], 5, 0, DoubleFast),
            preset([17, 17, 17, 2], 4, 0, DoubleFast),
            preset([17, 16, 17, 3], 4, 2, Greedy),
            preset([17, 16, 17, 3], 4, 4, Lazy),
            preset([17, 16, 17, 3], 4, 8, Lazy2),
            preset([17, 16, 17, 4], 4, 8, Lazy2),
            preset([17, 16, 17, 5], 4, 8, Lazy2),
            preset([17, 16, 17, 6], 4, 8, Lazy2),
            preset([17, 17, 17, 5], 4, 8, BtLazy2),
            preset([17, 18, 17, 7], 4, 12, BtLazy2),
            preset([17, 18, 17, 3], 4, 12, BtOpt),
            preset([17, 18, 17, 4], 3, 32, BtOpt),
            preset([17, 18, 17, 6], 3, 256, BtOpt),
            preset([17, 18, 17, 6], 3, 128, BtUltra),
            preset([17, 18, 17, 8], 3, 256, BtUltra),
            preset([17, 18, 17, 10], 3, 512, BtUltra),
            preset([17, 18, 17, 5], 3, 256, BtUltra2),
            preset([17, 18, 17, 7], 3, 512, BtUltra2),
            preset([17, 18, 17, 9], 3, 512, BtUltra2),
            preset([17, 18, 17, 11], 3, 999, BtUltra2),
        ],
        // Up to 16 KiB.
        [
            preset([14, 12, 13, 1], 5, 1, Fast),
            preset([14, 14, 15, 1], 5, 0, Fast),
            preset([14, 14, 15, 1], 4, 0, Fast),
            preset([14, 14, 15, 2], 4, 0, DoubleFast),
            preset([14, 14, 14, 4], 4, 2, Greedy),
            preset([14, 14, 14, 3], 4, 4, Lazy),
            preset([14, 14, 14, 4], 4, 8, Lazy2),
            preset([14, 14, 14, 6], 4, 8, Lazy2),
            preset([14, 14, 14, 8], 4, 8, Lazy2),
            preset([14, 15, 14, 5], 4, 8, BtLazy2),
            preset([14, 15, 14, 9], 4, 8, BtLazy2),
            preset([14, 15, 14, 3], 4, 12, BtOpt),
            preset([14, 15, 14, 4], 3, 24, BtOpt),
            preset([14, 15, 14, 5], 3, 32, BtUltra),
            preset([14, 15, 15, 6], 3, 64, BtUltra),
            preset([14, 15, 15, 7], 3, 256, BtUltra),
            preset([14, 15, 15, 5], 3, 48, BtUltra2),
            preset([14, 15, 15, 6], 3, 128, BtUltra2),
            preset([14, 15, 15, 7], 3, 256, BtUltra2),
            preset([14, 15, 15, 8], 3, 256, BtUltra2),
            preset([14, 15, 15, 8], 3, 512, BtUltra2),
            preset([14, 15, 15, 9], 3, 512, BtUltra2),
            preset([14, 15, 15, 10], 3, 999, BtUltra2),
        ],
    ]
};

impl JobPool {
    /// Creates a shared compression pool with direct handoff and no waiting queue.
    /// Destroying the last owner shuts the pool down and joins its workers.
    pub fn for_compression(workers: NonZeroUsize) -> Result<Self> {
        Self::new(workers, 0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameParameters {
    pub write_content_size: bool,
    pub write_checksum: bool,
    pub write_dictionary_id: bool,
}

impl Default for FrameParameters {
    fn default() -> Self {
        Self {
            write_content_size: true,
            write_checksum: false,
            write_dictionary_id: true,
        }
    }
}

impl FrameFormat {
    /// Number of input bytes needed to determine the header length.
    pub const fn header_prefix_size(self) -> usize {
        match self {
            Self::Standard => 5,
            Self::Magicless => 1,
        }
    }

    /// Minimum header length for a regular frame of this format.
    pub const fn min_header_size(self) -> usize {
        self.header_prefix_size() + 1
    }
}

impl FrameHeader {
    pub const SKIPPABLE_HEADER_SIZE: usize = 8;
    pub const DEFAULT_WINDOW_LOG_LIMIT: u32 = 27;
    /// Inclusive range for the streaming decoder's configured window ceiling, in bytes.
    pub const WINDOW_SIZE_LIMIT_RANGE: RangeInclusive<usize> =
        (1 << CompressionParameters::MIN_WINDOW_LOG)..=(1 << CompressionParameters::MAX_WINDOW_LOG);

    /// Reference ring-buffer sizing query for buffer-less decoding, not an
    /// allocation check. The window plus overhead wraps as an unsigned sum.
    /// A known content size can cap the required allocation, including at zero.
    pub fn minimum_decoding_buffer_size(
        window_size: u64,
        content_size: Option<u64>,
    ) -> Result<usize> {
        let block_size = window_size.min(MAX_BLOCK_SIZE as u64);
        // The reference sizing API includes 32 bytes of copy slack at both boundaries.
        let overhead = 2 * (block_size + 32);
        let needed = window_size
            .wrapping_add(overhead)
            .min(content_size.unwrap_or(u64::MAX));
        usize::try_from(needed).map_err(|_| CodecError::WindowTooLarge)
    }

    /// Extra buffer space for in-place decompression of a single frame, based
    /// on the original size and its block size limit (the smaller of the
    /// frame's window and [`MAX_BLOCK_SIZE`]).
    pub const fn decompression_margin_bound(
        original_size: usize,
        block_size: usize,
    ) -> Result<usize> {
        if block_size > MAX_BLOCK_SIZE || (block_size == 0 && original_size != 0) {
            return Err(CodecError::ParameterOutOfBounds);
        }

        let blocks = if original_size == 0 {
            0
        } else {
            original_size.div_ceil(block_size)
        };
        let fixed_margin = MAX_FRAME_HEADER_SIZE + FRAME_CHECKSUM_SIZE + block_size;
        let Some(block_headers) = blocks.checked_mul(BLOCK_HEADER_SIZE) else {
            return Err(CodecError::WrongSourceSize);
        };
        match block_headers.checked_add(fixed_margin) {
            Some(margin) => Ok(margin),
            None => Err(CodecError::WrongSourceSize),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    pub compression: CompressionParameters,
    pub frame: FrameParameters,
}

impl Parameters {
    /// Pairs the selected preset with the library's default frame flags.
    pub fn for_level(level: i32, source_size: Option<u64>, dictionary_size: usize) -> Self {
        Self {
            compression: CompressionParameters::for_level(level, source_size, dictionary_size),
            frame: FrameParameters::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParameterSwitch {
    Auto,
    Enable,
    Disable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DictionaryContentType {
    Auto,
    Raw,
    Full,
}

/// How a compressor uses a prepared dictionary's match tables.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DictionaryAttachPolicy {
    /// Let the compressor choose a policy.
    #[default]
    Auto,
    /// Search the prepared tables in place.
    Attach,
    /// Copy the prepared tables into the working context.
    Copy,
    /// Rebuild the working tables from the dictionary bytes.
    Reload,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResetDirective {
    Session,
    Parameters,
    SessionAndParameters,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndDirective {
    Continue,
    Flush,
    End,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamProgress<S> {
    pub consumed: usize,
    pub produced: usize,
    pub status: S,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeStatus {
    /// Lower bound on work left to flush; zero on Continue is not frame completion.
    Pending {
        remaining: usize,
    },
    Flushed,
    FrameFinished,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeStatus {
    InProgress {
        next_input_hint: usize,
    },
    /// One frame and its buffered output have been delivered; more input may follow.
    FrameFinished,
}

/// What a synchronous decoder expects next, independently of its byte count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NextInputType {
    FrameHeader,
    BlockHeader,
    Block,
    LastBlock,
    Checksum,
    SkippableFrame,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RepeatCode {
    One = 1,
    Two,
    Three,
}

/// Caller-facing distances and full lengths, not internal length/offset codes.
/// A zero offset and zero match length delimit a block after its trailing literals.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Sequence {
    pub offset: u32,
    pub literal_length: u32,
    pub match_length: u32,
    pub repeat: Option<RepeatCode>,
}

impl Sequence {
    /// Upper bound on the number of sequences, including block delimiters.
    pub const fn bound(source_size: usize) -> usize {
        let matches = source_size / MIN_MATCH as usize + 1;
        let delimiters = source_size / CompressionParameters::MIN_BLOCK_SIZE_LIMIT + 1;
        matches + delimiters
    }

    /// Fold block delimiters into the next match's literal length, dropping the
    /// final literal-only tail. Returns the length of the compacted prefix.
    pub fn merge_block_delimiters(sequences: &mut [Self]) -> usize {
        let mut written = 0;
        let mut pending_literals = 0u32;
        for read in 0..sequences.len() {
            let mut sequence = sequences[read];
            // The source sums literal lengths in an unsigned 32-bit field.
            sequence.literal_length = sequence.literal_length.wrapping_add(pending_literals);
            if sequence.offset == 0 && sequence.match_length == 0 {
                pending_literals = sequence.literal_length;
            } else {
                sequences[written] = sequence;
                written += 1;
                pending_literals = 0;
            }
        }
        written
    }
}

/// Eligibility of a previous entropy table; not a mode written to the stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepeatTable<T> {
    None,
    Check(T),
    Valid(T),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_error_queries_preserve_reserved_range_edges() {
        let sentinel = 0usize.wrapping_sub(120);
        assert!(!CodecError::is_encoded_error(sentinel));
        assert_eq!(CodecError::code_from_encoded_result(sentinel), 0);
        assert!(CodecError::is_encoded_error(sentinel + 1));
        assert_eq!(CodecError::code_from_encoded_result(sentinel + 1), 119);
        assert_eq!(
            CodecError::name_from_encoded_result(sentinel + 1),
            "Unspecified error code"
        );
        assert_eq!(CodecError::code_from_encoded_result(usize::MAX), 1);
    }

    #[test]
    fn error_diagnostics_distinguish_results_from_identifiers() {
        let checksum_code = 22;
        assert_eq!(
            CodecError::name_from_encoded_result(checksum_code),
            "No error detected"
        );
        let checksum_message = "Restored data doesn't match checksum";
        assert_eq!(
            CodecError::name_from_encoded_result(0usize.wrapping_sub(checksum_code)),
            checksum_message
        );
        assert_eq!(CodecError::message_from_code(22), checksum_message);
        assert_eq!(CodecError::message_from_code(120), "Unspecified error code");
        assert_eq!(CodecError::message_from_code(128), "Unspecified error code");
    }

    #[test]
    fn compression_bound_accounts_for_small_inputs_and_rejects_the_limit() {
        assert_eq!(CompressionParameters::compress_bound(0), Ok(64));
        assert_eq!(CompressionParameters::compress_bound(2048), Ok(2119));
        assert_eq!(CompressionParameters::compress_bound(131_072), Ok(131_584));
        assert!(
            CompressionParameters::compress_bound(CompressionParameters::MAX_INPUT_SIZE - 1)
                .is_ok()
        );
        assert_eq!(
            CompressionParameters::compress_bound(CompressionParameters::MAX_INPUT_SIZE),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn compression_presets_select_size_classes_and_clamp_levels() {
        let preset = |size| CompressionParameters::for_level(9, Some(size), 0);
        assert_eq!(preset(16 * 1024).strategy, Strategy::BtLazy2);
        assert_eq!(preset(16 * 1024 + 1).strategy, Strategy::Lazy2);
        assert_eq!(preset(128 * 1024).chain_log, 16);
        assert_eq!(preset(128 * 1024 + 1).chain_log, 18);
        assert_eq!(preset(256 * 1024).target_length, 8);
        assert_eq!(preset(256 * 1024 + 1).target_length, 16);
        assert_eq!(
            CompressionParameters::for_level(9, None, 16 * 1024 - 499).strategy,
            Strategy::BtLazy2
        );
        assert_eq!(
            CompressionParameters::for_level(i32::MIN, None, 0).target_length,
            128 * 1024
        );
        assert_eq!(
            CompressionParameters::for_level(i32::MAX, None, 0),
            CompressionParameters::for_level(22, None, 0)
        );

        let defaults = Parameters::for_level(0, None, 0);
        assert_eq!(
            defaults.compression,
            CompressionParameters::for_level(3, None, 0)
        );
        assert!(defaults.frame.write_content_size);
        assert!(!defaults.frame.write_checksum);
        assert!(defaults.frame.write_dictionary_id);
        assert_eq!(
            CompressionParameters::for_level(3, Some(0), 0).window_log,
            10
        );
        assert_eq!(defaults.compression.window_log, 21);
    }

    #[test]
    fn compression_preset_size_class_uses_wrapping_sum() {
        assert_eq!(
            CompressionParameters::for_level(9, Some(u64::MAX - 1), 2).strategy,
            Strategy::BtLazy2
        );
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            CompressionParameters::for_level(9, None, usize::MAX).strategy,
            Strategy::BtLazy2
        );
    }

    #[test]
    fn parameter_adjustment_rejects_or_clamps_then_accounts_for_dictionary_history() {
        let parameters = CompressionParameters {
            window_log: 10,
            chain_log: 50,
            hash_log: 30,
            search_log: 0,
            min_match: u32::MAX,
            target_length: 0,
            strategy: Strategy::BtLazy2,
        };
        assert_eq!(parameters.validate(), Err(CodecError::ParameterOutOfBounds));
        let without_dictionary = parameters.adjusted(Some(4096), 0);
        assert_eq!(
            (without_dictionary.chain_log, without_dictionary.hash_log),
            (11, 11)
        );
        let with_dictionary = parameters.adjusted(Some(4096), 1024);
        assert_eq!(
            (with_dictionary.chain_log, with_dictionary.hash_log),
            (12, 12)
        );
        assert_eq!(
            (with_dictionary.search_log, with_dictionary.min_match),
            (1, 3)
        );
        assert_eq!(with_dictionary.validate(), Ok(()));
        assert_eq!(with_dictionary.block_size(Some(4096)), Ok(1024));

        let row_parameters = CompressionParameters {
            strategy: Strategy::Lazy,
            ..parameters
        };
        assert_eq!(row_parameters.adjusted(None, 0).hash_log, 28);
    }

    #[test]
    fn concrete_compression_parameters_validate_each_field_independently() {
        let valid = CompressionParameters::for_level(3, None, 0);
        assert_eq!(valid.validate(), Ok(()));
        for invalid in [
            CompressionParameters {
                window_log: 9,
                ..valid
            },
            CompressionParameters {
                chain_log: 5,
                ..valid
            },
            CompressionParameters {
                hash_log: 31,
                ..valid
            },
            CompressionParameters {
                search_log: 0,
                ..valid
            },
            CompressionParameters {
                min_match: 8,
                ..valid
            },
            CompressionParameters {
                target_length: 128 * 1024 + 1,
                ..valid
            },
        ] {
            assert_eq!(
                invalid.validate(),
                Err(CodecError::ParameterOutOfBounds),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn compression_block_size_respects_the_configured_limit_and_window() {
        let large_window = CompressionParameters::for_level(3, None, 0);
        assert_eq!(large_window.block_size(None), Ok(128 * 1024));
        assert_eq!(large_window.block_size(Some(4096)), Ok(4096));
        assert_eq!(
            large_window.block_size(Some(1023)),
            Err(CodecError::ParameterOutOfBounds)
        );
        let small_window = CompressionParameters::for_level(3, Some(1024), 0);
        assert_eq!(small_window.block_size(Some(4096)), Ok(1024));
    }

    #[test]
    fn compression_pool_rejects_waiting_work_when_its_worker_is_busy() {
        use crate::pool::Admission;
        use std::{sync::mpsc, time::Duration};

        let pool = JobPool::for_compression(NonZeroUsize::MIN).unwrap();
        let (release, wait_for_release) = mpsc::channel::<()>();
        let (started, wait_for_start) = mpsc::channel();
        let (finished, wait_for_finish) = mpsc::channel();
        pool.submit(move || {
            started.send(()).unwrap();
            if wait_for_release.recv().is_ok() {
                finished.send(()).unwrap();
            }
        })
        .unwrap();

        wait_for_start.recv_timeout(Duration::from_secs(5)).unwrap();
        let waiting = pool.try_submit(|| {}).unwrap();
        assert!(matches!(waiting, Admission::Full(_)));
        release.send(()).unwrap();
        drop(pool);
        assert_eq!(wait_for_finish.try_recv(), Ok(()));
    }

    #[test]
    fn minimum_decoding_buffer_wraps_before_capping_by_content_size() {
        assert_eq!(
            FrameHeader::minimum_decoding_buffer_size(1024, None),
            Ok(3136)
        );
        assert_eq!(
            FrameHeader::minimum_decoding_buffer_size(1 << 20, None),
            Ok((1 << 20) + (2 << 17) + 64)
        );
        assert_eq!(
            FrameHeader::minimum_decoding_buffer_size(1024, Some(0)),
            Ok(0)
        );
        assert_eq!(
            FrameHeader::minimum_decoding_buffer_size(1024, Some(20)),
            Ok(20)
        );
        assert_eq!(
            FrameHeader::minimum_decoding_buffer_size(u64::MAX, None),
            Ok(262_207)
        );
        assert_eq!(
            FrameHeader::minimum_decoding_buffer_size(u64::MAX, Some(1 << 20)),
            Ok(262_207)
        );
    }

    #[test]
    fn decompression_margin_rounds_up_the_block_count() {
        assert_eq!(FrameHeader::decompression_margin_bound(0, 0), Ok(22));
        assert_eq!(
            FrameHeader::decompression_margin_bound(2048, 1024),
            Ok(1052)
        );
        assert_eq!(
            FrameHeader::decompression_margin_bound(2049, 1024),
            Ok(1055)
        );
        assert_eq!(
            FrameHeader::decompression_margin_bound(1, 0),
            Err(CodecError::ParameterOutOfBounds)
        );
        assert_eq!(
            FrameHeader::decompression_margin_bound(usize::MAX, 1),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn sequence_bound_accounts_for_matches_and_delimiters() {
        assert_eq!(Sequence::bound(0), 2);
        assert_eq!(Sequence::bound(1023), 343);
        assert_eq!(Sequence::bound(1024), 344);
        assert_eq!(Sequence::bound(1026), 345);
    }

    #[test]
    fn merge_delimiters_compacts_matches_and_drops_trailing_literals() {
        let delimiter = |literal_length| Sequence {
            literal_length,
            ..Sequence::default()
        };
        let matched = Sequence {
            offset: 4,
            literal_length: 1,
            match_length: 3,
            repeat: Some(RepeatCode::Two),
        };
        let mut sequences = [matched, delimiter(5), delimiter(7), matched, delimiter(9)];
        let len = Sequence::merge_block_delimiters(&mut sequences);
        assert_eq!(
            &sequences[..len],
            &[
                matched,
                Sequence {
                    literal_length: 13,
                    ..matched
                }
            ]
        );
        assert_eq!(Sequence::merge_block_delimiters(&mut [delimiter(9)]), 0);
    }
}
