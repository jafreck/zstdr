//! Scalar Huffman tables. One versus four streams is a wire choice, not a CPU feature.

use crate::{RepeatTable, Result};

pub const DEFAULT_TABLE_LOG: u8 = 11;
pub const MAX_TABLE_LOG: u8 = 12;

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
