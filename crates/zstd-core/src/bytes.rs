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

fn count_trailing_zeros32_fallback(value: u32) -> u32 {
    debug_assert_ne!(value, 0);
    const POSITIONS: [u32; 32] = [
        0, 1, 28, 2, 29, 14, 24, 3, 30, 22, 20, 15, 25, 17, 4, 8, 31, 27, 13, 23, 21, 19, 16, 7,
        26, 12, 18, 6, 11, 5, 10, 9,
    ];
    let lowest_bit = value & value.wrapping_neg();
    POSITIONS[(lowest_bit.wrapping_mul(0x077C_B531) >> 27) as usize]
}

/// Counts trailing zero bits in a nonzero word.
pub fn count_trailing_zeros32(value: u32) -> u32 {
    count_trailing_zeros32_fallback(value)
}

fn count_leading_zeros32_fallback(mut value: u32) -> u32 {
    debug_assert_ne!(value, 0);
    const POSITIONS: [u32; 32] = [
        0, 9, 1, 10, 13, 21, 2, 29, 11, 14, 16, 18, 22, 25, 3, 30, 8, 12, 20, 28, 15, 17, 24, 7,
        19, 27, 23, 6, 26, 5, 4, 31,
    ];
    // Fill the bits below the highest set bit before the De Bruijn lookup.
    for shift in [1, 2, 4, 8, 16] {
        value |= value >> shift;
    }
    31 - POSITIONS[(value.wrapping_mul(0x07C4_ACDD) >> 27) as usize]
}

/// Counts leading zero bits in a nonzero word.
pub fn count_leading_zeros32(value: u32) -> u32 {
    count_leading_zeros32_fallback(value)
}

/// Counts trailing zero bits in a nonzero word.
pub fn count_trailing_zeros64(value: u64) -> u32 {
    let low = value as u32;
    if low == 0 {
        u32::BITS + count_trailing_zeros32((value >> u32::BITS) as u32)
    } else {
        count_trailing_zeros32(low)
    }
}

/// Counts leading zero bits in a nonzero word.
pub fn count_leading_zeros64(value: u64) -> u32 {
    let high = (value >> u32::BITS) as u32;
    if high == 0 {
        u32::BITS + count_leading_zeros32(value as u32)
    } else {
        count_leading_zeros32(high)
    }
}

/// Returns the common prefix length in bytes for two unequal native words,
/// given their nonzero XOR.
pub fn nb_common_bytes(diff: usize) -> u32 {
    let zero_bits = match (usize::BITS, cfg!(target_endian = "little")) {
        (64, true) => count_trailing_zeros64(diff as u64),
        (64, false) => count_leading_zeros64(diff as u64),
        (_, true) => count_trailing_zeros32(diff as u32),
        (_, false) => count_leading_zeros32(diff as u32),
    };
    zero_bits / u8::BITS
}

/// Returns the zero-based index of the highest set bit in a nonzero word.
pub fn highbit32(value: u32) -> u32 {
    u32::BITS - 1 - count_leading_zeros32(value)
}

pub fn rotate_right_u64(value: u64, count: u32) -> u64 {
    debug_assert!(count < u64::BITS);
    value.rotate_right(count)
}

pub fn rotate_right_u32(value: u32, count: u32) -> u32 {
    debug_assert!(count < u32::BITS);
    value.rotate_right(count)
}

pub fn rotate_right_u16(value: u16, count: u32) -> u16 {
    debug_assert!(count < u16::BITS);
    value.rotate_right(count)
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
