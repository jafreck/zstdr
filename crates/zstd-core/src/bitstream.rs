//! Low-bit-first emission and reverse reading of exact, end-marked payloads.

use crate::Result;

#[derive(Debug)]
pub struct BitWriter<'a> {
    _output: &'a mut [u8],
}

impl<'a> BitWriter<'a> {
    pub fn new(output: &'a mut [u8]) -> Self {
        Self { _output: output }
    }

    pub fn write_bits(&mut self, _value: u64, _width: u8) -> Result<()> {
        todo!()
    }

    /// Append the stop bit and report the total bytes written.
    pub fn finish(self) -> Result<usize> {
        todo!()
    }
}

#[derive(Clone, Debug)]
pub struct ReverseBitReader<'a> {
    _payload: &'a [u8],
}

impl<'a> ReverseBitReader<'a> {
    /// Excludes the stop bit; empty input or a missing marker is an error.
    pub fn new(_payload: &'a [u8]) -> Result<Self> {
        todo!()
    }

    pub fn remaining_bits(&self) -> usize {
        todo!()
    }

    /// Reads exactly `width` bits; zero-bit state transitions are valid.
    pub fn read_bits(&mut self, _width: u8) -> Result<u64> {
        todo!()
    }

    /// Huffman lookup only: pad missing low bits with zeros without consuming any.
    pub fn peek_padded(&self, _width: u8) -> Result<u64> {
        todo!()
    }
}
