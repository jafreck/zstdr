//! Checked forward cursors. Use `from_le_bytes` / `from_be_bytes` with
//! `read_array`, and `to_le_bytes` / `to_be_bytes` with `write`.

use crate::{CodecError, Result};

const _: () = assert!(matches!(usize::BITS, 32 | 64));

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

    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let bytes = self
            .remaining()
            .get(..len)
            .ok_or(CodecError::WrongSourceSize)?;
        self.position += len;
        Ok(bytes)
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.take(N)?);
        Ok(bytes)
    }

    pub fn read_le_u24(&mut self) -> Result<u32> {
        let [lo, mid, hi] = self.read_array()?;
        Ok(u32::from_le_bytes([lo, mid, hi, 0]))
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

    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let dst = self.output[self.position..]
            .get_mut(..bytes.len())
            .ok_or(CodecError::DestinationTooSmall)?;
        dst.copy_from_slice(bytes);
        self.position += bytes.len();
        Ok(())
    }

    pub fn write_le_u24(&mut self, value: u32) -> Result<()> {
        self.write(&value.to_le_bytes()[..3])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_from_unaligned_offsets_and_le24_at_end() {
        let mut reader = ByteReader::new(&[0, 0x12, 0x34, 0xef, 0xcd, 0xab]);
        assert_eq!(reader.take(1), Ok(&[0][..]));
        assert_eq!(u16::from_be_bytes(reader.read_array().unwrap()), 0x1234);
        assert_eq!(reader.read_le_u24(), Ok(0xab_cdef));
        assert_eq!(reader.position(), 6);
        assert!(reader.remaining().is_empty());
    }

    #[test]
    fn truncated_reads_leave_the_cursor_unchanged() {
        let mut reader = ByteReader::new(&[0, 0x12, 0x34]);
        reader.take(1).unwrap();
        assert_eq!(reader.take(usize::MAX), Err(CodecError::WrongSourceSize));
        assert_eq!(reader.read_le_u24(), Err(CodecError::WrongSourceSize));
        assert_eq!(reader.position(), 1);
        assert_eq!(reader.read_array::<2>(), Ok([0x12, 0x34]));
    }

    #[test]
    fn writes_only_low_three_bytes_and_preserves_output_on_failure() {
        let mut output = [0xff; 5];
        let mut writer = ByteWriter::new(&mut output);
        writer.write(&[0]).unwrap();
        writer.write_le_u24(0x1234_5678).unwrap();
        assert_eq!(writer.write_le_u24(0), Err(CodecError::DestinationTooSmall));
        assert_eq!(writer.position(), 4);
        assert_eq!(writer.remaining(), 1);
        assert_eq!(output, [0, 0x78, 0x56, 0x34, 0xff]);
    }
}
