//! Checked forward cursors. Use `from_le_bytes` / `from_be_bytes` with
//! `read_array`, and `to_le_bytes` / `to_be_bytes` with `write`.

use crate::Result;

#[derive(Clone, Debug)]
pub struct ByteReader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> ByteReader<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    pub fn position(&self) -> usize {
        self.position
    }

    pub fn remaining(&self) -> &'a [u8] {
        &self.input[self.position..]
    }

    pub fn take(&mut self, _len: usize) -> Result<&'a [u8]> {
        todo!()
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        todo!()
    }

    pub fn read_le_u24(&mut self) -> Result<u32> {
        todo!()
    }
}

#[derive(Debug)]
pub struct ByteWriter<'a> {
    output: &'a mut [u8],
    position: usize,
}

impl<'a> ByteWriter<'a> {
    pub fn new(output: &'a mut [u8]) -> Self {
        Self {
            output,
            position: 0,
        }
    }

    pub fn position(&self) -> usize {
        self.position
    }

    pub fn remaining(&self) -> usize {
        self.output.len() - self.position
    }

    pub fn write(&mut self, _bytes: &[u8]) -> Result<()> {
        todo!()
    }

    pub fn write_le_u24(&mut self, _value: u32) -> Result<()> {
        todo!()
    }
}
