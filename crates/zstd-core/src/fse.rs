//! Finite State Entropy table descriptions, interleavable states and byte payloads.

use crate::{
    bitstream::{BitWriter, ReverseBitReader},
    Result,
};

pub const MIN_TABLE_LOG: u8 = 5;
pub const MAX_TABLE_LOG: u8 = 12;

/// Indexed by symbol through the actual maximum. A -1 count reserves one
/// low-probability slot; the sum of absolute counts must equal `1 << table_log`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedCounts {
    pub table_log: u8,
    pub counts: Vec<i16>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Distribution {
    Rle(u8),
    Normalized(NormalizedCounts),
}

pub fn optimal_table_log(_max_log: u8, _src_len: usize, _max_symbol: u8) -> Result<u8> {
    todo!()
}

pub fn normalize_counts(
    _counts: &[u32],
    _table_log: u8,
    _use_low_probability_count: bool,
) -> Result<Distribution> {
    todo!()
}

/// Return the distribution and the exact number of header bytes consumed.
pub fn read_ncount(
    _src: &[u8],
    _max_symbol: u8,
    _max_table_log: u8,
) -> Result<(NormalizedCounts, usize)> {
    todo!()
}

pub fn write_ncount(_counts: &NormalizedCounts, _dst: &mut [u8]) -> Result<usize> {
    todo!()
}

#[derive(Clone, Debug)]
pub struct EncodeTable {
    _private: (),
}

impl EncodeTable {
    pub fn from_counts(_counts: &NormalizedCounts) -> Result<Self> {
        todo!()
    }

    pub fn rle(_symbol: u8) -> Self {
        todo!()
    }

    /// None means the symbol cannot be encoded by this table.
    pub fn max_bits(&self, _symbol: u8) -> Option<u8> {
        todo!()
    }

    /// Fixed-point cost with `accuracy_log` fractional bits; None if absent.
    pub fn bit_cost(&self, _symbol: u8, _accuracy_log: u8) -> Result<Option<u32>> {
        todo!()
    }

    /// The last symbol in decoding order seeds the state without emitting bits.
    pub fn start(&self, _last_symbol: u8) -> Result<EncodeState<'_>> {
        todo!()
    }

    /// Two-state payload only (no NCount); None if no payload could be stored.
    pub fn encode_payload(&self, _src: &[u8], _dst: &mut [u8]) -> Result<Option<usize>> {
        todo!()
    }
}

#[derive(Debug)]
pub struct EncodeState<'table> {
    _table: &'table EncodeTable,
}

impl EncodeState<'_> {
    pub fn encode_symbol(&mut self, _symbol: u8, _bits: &mut BitWriter<'_>) -> Result<()> {
        todo!()
    }

    pub fn flush(self, _bits: &mut BitWriter<'_>) -> Result<()> {
        todo!()
    }
}

#[derive(Clone, Debug)]
pub struct DecodeTable {
    _private: (),
}

impl DecodeTable {
    pub fn from_counts(_counts: &NormalizedCounts) -> Result<Self> {
        todo!()
    }

    pub fn rle(_symbol: u8) -> Self {
        todo!()
    }

    pub fn start(&self, _bits: &mut ReverseBitReader<'_>) -> Result<DecodeState<'_>> {
        todo!()
    }
}

#[derive(Debug)]
pub struct DecodeState<'table> {
    _table: &'table DecodeTable,
}

impl DecodeState<'_> {
    /// Inspection does not advance the state or consume any extra value bits.
    pub fn symbol(&self) -> u8 {
        todo!()
    }

    pub fn advance(&mut self, _bits: &mut ReverseBitReader<'_>) -> Result<()> {
        todo!()
    }
}

/// Decode an NCount header followed by its two-state payload into bounded output.
pub fn decompress(_src: &[u8], _dst: &mut [u8], _max_table_log: u8) -> Result<usize> {
    todo!()
}
