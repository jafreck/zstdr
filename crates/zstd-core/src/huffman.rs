//! Scalar Huffman tables. One versus four streams is a wire choice, not a CPU feature.

use std::mem::size_of;

use crate::{CodecError, RepeatTable, Result, Strategy};

pub const MAX_BLOCK_SIZE: usize = crate::wire::MAX_BLOCK_SIZE;
pub const DEFAULT_TABLE_LOG: u8 = 11;
pub const MAX_TABLE_LOG: u8 = 12;
pub const ABSOLUTE_MAX_TABLE_LOG: u8 = 12;
pub const MAX_SYMBOL_VALUE: u8 = u8::MAX;
pub const OPTIMAL_DEPTH_THRESHOLD: Strategy = Strategy::BtUltra;

const _: () = assert!(MAX_TABLE_LOG <= ABSOLUTE_MAX_TABLE_LOG);

/// Reference scratch sizes. Rust tables manage their own typed storage.
pub const WORKSPACE_SIZE: usize = (8 << 10) + 512;
pub const WORKSPACE_SIZE_U64: usize = WORKSPACE_SIZE / size_of::<u64>();
pub const CTABLE_WORKSPACE_SIZE_U32: usize = 4 * (MAX_SYMBOL_VALUE as usize + 1) + 192;
pub const CTABLE_WORKSPACE_SIZE: usize = CTABLE_WORKSPACE_SIZE_U32 * size_of::<u32>();
pub const DECOMPRESS_WORKSPACE_SIZE: usize = (2 << 10) + (1 << 9);
pub const DECOMPRESS_WORKSPACE_SIZE_U32: usize = DECOMPRESS_WORKSPACE_SIZE / size_of::<u32>();

pub const READ_STATS_WORKSPACE_SIZE_U32: usize = {
    let fse_table_size = 1 << 6;
    let build_bytes = size_of::<i16>() * MAX_TABLE_LOG as usize + fse_table_size + 8;
    let normalized_counts_words = (crate::fse::MAX_SYMBOL_VALUE as usize + 1) / 2;
    (1 + fse_table_size) + 1 + build_bytes.div_ceil(size_of::<u32>()) + normalized_counts_words + 1
};
pub const READ_STATS_WORKSPACE_SIZE: usize = READ_STATS_WORKSPACE_SIZE_U32 * size_of::<u32>();

pub const CTABLE_BOUND: usize = 129;

/// Payload bound when the incompressibility heuristic has prefiltered the input.
pub const fn block_bound(size: usize) -> usize {
    size.wrapping_add(size >> 8).wrapping_add(8)
}

/// Compression bound including room for the serialized table.
pub const fn compress_bound(size: usize) -> usize {
    CTABLE_BOUND.wrapping_add(block_bound(size))
}

/// Huffman and the other entropy codecs share the same typed error result.
pub const fn is_error<T>(result: &Result<T>) -> bool {
    result.is_err()
}

pub fn get_error_name<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "No error detected",
        Err(error) => error.message(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Streams {
    One,
    Four,
}

/// Weights in symbol order, including the final weight inferred by the reader.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Weights {
    pub table_log: u8,
    pub weights: Vec<u8>,
}

/// Accept nibble-packed or FSE-compressed weights; return header bytes consumed.
pub fn read_weights(_src: &[u8]) -> Result<(Weights, usize)> {
    todo!()
}

pub fn optimal_table_log(_counts: &[u32], _max_log: u8, _optimal_depth: bool) -> Result<u8> {
    todo!()
}

#[derive(Clone, Debug)]
pub struct EncodeTable {
    _private: (),
}

impl EncodeTable {
    pub fn from_counts(_counts: &[u32], _max_bits: u8) -> Result<Self> {
        todo!()
    }

    pub fn from_weights(_weights: &Weights) -> Result<Self> {
        todo!()
    }

    pub fn write_header(&self, _dst: &mut [u8]) -> Result<usize> {
        todo!()
    }

    pub fn bit_len(&self, _symbol: u8) -> Option<u8> {
        todo!()
    }

    /// Estimated payload bytes; None if any symbol in the histogram is absent.
    pub fn estimate_size(&self, _counts: &[u32]) -> Result<Option<usize>> {
        todo!()
    }

    /// Omits the table header. Four streams include the three jump lengths.
    pub fn encode_payload(
        &self,
        _streams: Streams,
        _src: &[u8],
        _dst: &mut [u8],
    ) -> Result<Option<usize>> {
        todo!()
    }
}

#[derive(Clone, Debug)]
pub struct DecodeTable {
    _private: (),
}

impl DecodeTable {
    pub fn from_weights(_weights: &Weights) -> Result<Self> {
        todo!()
    }

    /// Success means all streams ended correctly and exactly `dst.len()` bytes were produced.
    pub fn decode_payload(&self, _streams: Streams, _src: &[u8], _dst: &mut [u8]) -> Result<()> {
        todo!()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompressionOptions {
    pub max_table_log: u8,
    pub optimal_depth: bool,
    pub prefer_repeat: bool,
    pub suspect_incompressible: bool,
}

impl Default for CompressionOptions {
    fn default() -> Self {
        Self {
            max_table_log: DEFAULT_TABLE_LOG,
            optimal_depth: false,
            prefer_repeat: false,
            suspect_incompressible: false,
        }
    }
}

#[derive(Debug)]
pub enum CompressionOutcome {
    NotCompressed,
    Rle(u8),
    Reused {
        written: usize,
    },
    /// `written` includes the header. Install the candidate only if the block is emitted.
    NewTable {
        written: usize,
        table: EncodeTable,
    },
}

pub fn compress(
    _src: &[u8],
    _dst: &mut [u8],
    _streams: Streams,
    _previous: RepeatTable<&EncodeTable>,
    _options: CompressionOptions,
) -> Result<CompressionOutcome> {
    todo!()
}

/// Entries hold the little-endian symbol pair, bits consumed, and bytes emitted.
pub(crate) fn decode_4x2_symbol(
    stream: usize,
    decode_last_stream: bool,
    bits: &mut [u64; 4],
    output: &mut [&mut [u8]; 4],
    table: &[(u16, u8, u8)],
) -> Result<()> {
    if stream == 3 && !decode_last_stream {
        return Ok(());
    }

    let bit_container = &mut bits[stream];
    let index = (*bit_container >> (u64::BITS - u32::from(DEFAULT_TABLE_LOG))) as usize;
    let Some(&(sequence, consumed, emitted @ 1..=2)) = table.get(index) else {
        return Err(CodecError::CorruptionDetected);
    };
    let dst = &mut output[stream];
    let pair = dst.get_mut(..2).ok_or(CodecError::CorruptionDetected)?;
    pair.copy_from_slice(&sequence.to_le_bytes());
    *bit_container = bit_container.wrapping_shl(u32::from(consumed));
    // The second byte of a single-symbol entry is overwritten by the next lookup.
    *dst = std::mem::take(dst).split_at_mut(usize::from(emitted)).1;
    Ok(())
}

pub(crate) fn reload_4x2_stream(
    stream: usize,
    bits: &mut [u64; 4],
    input: &[u8],
    input_offsets: &mut [usize; 4],
    output: &mut [&mut [u8]; 4],
    table: &[(u16, u8, u8)],
) -> Result<()> {
    decode_4x2_symbol(3, true, bits, output, table)?;

    let consumed = bits[stream].trailing_zeros();
    let offset = input_offsets[stream]
        .checked_sub((consumed / 8) as usize)
        .ok_or(CodecError::CorruptionDetected)?;
    let word = input
        .get(offset..)
        .and_then(|remaining| remaining.first_chunk::<8>())
        .ok_or(CodecError::CorruptionDetected)?;
    input_offsets[stream] = offset;
    bits[stream] = (u64::from_le_bytes(*word) | 1) << (consumed % 8);
    Ok(())
}

struct AlgoTime {
    table_time: u32,
    decode_256_time: u32,
}

const ALGO_TIME: [[AlgoTime; 2]; 16] = {
    const fn time(table_time: u32, decode_256_time: u32) -> AlgoTime {
        AlgoTime {
            table_time,
            decode_256_time,
        }
    }

    [
        [time(0, 0), time(1, 1)],
        [time(0, 0), time(1, 1)],
        [time(150, 216), time(381, 119)],
        [time(170, 205), time(514, 112)],
        [time(177, 199), time(539, 110)],
        [time(197, 194), time(644, 107)],
        [time(221, 192), time(735, 107)],
        [time(256, 189), time(881, 106)],
        [time(359, 188), time(1167, 109)],
        [time(582, 187), time(1570, 114)],
        [time(688, 187), time(1712, 122)],
        [time(825, 186), time(1965, 136)],
        [time(976, 185), time(2131, 150)],
        [time(1180, 186), time(2070, 175)],
        [time(1377, 185), time(1731, 202)],
        [time(1412, 185), time(1695, 202)],
    ]
};

/// Returns true for X2 and false for X1. The output must be a nonempty Zstandard block.
pub fn select_decoder(dst_size: usize, compressed_size: usize) -> bool {
    debug_assert!((1..=crate::wire::MAX_BLOCK_SIZE).contains(&dst_size));
    let ratio = if compressed_size >= dst_size {
        15
    } else {
        compressed_size * 16 / dst_size
    };
    let chunks = (dst_size / 256) as u32;
    let [single, double] = &ALGO_TIME[ratio];
    let single_time = single.table_time + single.decode_256_time * chunks;
    let double_time = double.table_time + double.decode_256_time * chunks;
    // Bias toward the smaller X1 table to reduce cache eviction.
    double_time + (double_time >> 5) < single_time
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_bound_includes_fractional_overhead_and_table() {
        assert_eq!(compress_bound(255), 392);
        assert_eq!(compress_bound(256), 394);
        assert_eq!(compress_bound(MAX_BLOCK_SIZE), 131_721);
        assert_eq!(compress_bound(usize::MAX), (usize::MAX >> 8) + 136);
    }

    #[test]
    fn error_queries_distinguish_success_and_codec_failures() {
        let success = Ok(usize::MAX);
        assert!(!is_error(&success));
        assert_eq!(get_error_name(&success), "No error detected");

        let failure = Err::<usize, _>(CodecError::DestinationTooSmall);
        assert!(is_error(&failure));
        assert_eq!(get_error_name(&failure), "Destination buffer is too small");
    }
}
