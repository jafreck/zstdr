use std::ops::RangeInclusive;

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
    pub const PRE_BLOCK_SPLIT_LEVEL_RANGE: RangeInclusive<u32> = 0..=6;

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
