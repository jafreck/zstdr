//! Low-bit-first emission and reverse reading of exact, end-marked payloads.

use crate::{CodecError, Result};

type BitContainer = usize;
const CONTAINER_BYTES: usize = std::mem::size_of::<BitContainer>();
const STREAM_ACCUMULATOR_MIN_32: u8 = 25;
const STREAM_ACCUMULATOR_MIN_64: u8 = 57;
const STREAM_ACCUMULATOR_MIN: u8 = if BitContainer::BITS == 32 {
    STREAM_ACCUMULATOR_MIN_32
} else {
    STREAM_ACCUMULATOR_MIN_64
};

fn lower_bits(value: u64, width: u8) -> u64 {
    if u32::from(width) == u64::BITS {
        value
    } else {
        value & ((1 << width) - 1)
    }
}

#[derive(Debug)]
pub struct BitWriter<'a> {
    output: &'a mut [u8],
    written: usize,
    pending: u8,
    pending_bits: u8,
}

impl<'a> BitWriter<'a> {
    pub fn new(output: &'a mut [u8]) -> Self {
        Self {
            output,
            written: 0,
            pending: 0,
            pending_bits: 0,
        }
    }

    pub fn write_bits(&mut self, value: u64, width: u8) -> Result<()> {
        if u32::from(width) > u64::BITS {
            return Err(CodecError::ParameterOutOfBounds);
        }
        if self.output.len() <= CONTAINER_BYTES {
            return Err(CodecError::DestinationTooSmall);
        }

        let total_bits = self.pending_bits + width;
        let whole_bytes = usize::from(total_bits / 8);
        let dst = self.output[self.written..]
            .get_mut(..usize::from(total_bits.div_ceil(8)))
            .ok_or(CodecError::DestinationTooSmall)?;

        // A full-width field can straddle nine bytes when a partial byte is pending.
        let bits =
            u128::from(self.pending) | (u128::from(lower_bits(value, width)) << self.pending_bits);
        let bytes = bits.to_le_bytes();
        dst[..whole_bytes].copy_from_slice(&bytes[..whole_bytes]);
        self.written += whole_bytes;
        self.pending = bytes[whole_bytes];
        self.pending_bits = total_bits % 8;
        Ok(())
    }

    /// Append the stop bit and report the total bytes written.
    pub fn finish(mut self) -> Result<usize> {
        self.write_bits(1, 1)?;
        // The reserved word is measured from the whole-byte cursor, before rounding up.
        if self.written >= self.output.len() - CONTAINER_BYTES {
            return Err(CodecError::DestinationTooSmall);
        }
        if self.pending_bits != 0 {
            self.output[self.written] = self.pending;
            self.written += 1;
        }
        Ok(self.written)
    }
}

#[derive(Clone, Debug)]
pub struct ReverseBitReader<'a> {
    payload: &'a [u8],
    remaining: Option<usize>,
}

impl<'a> ReverseBitReader<'a> {
    /// Excludes the stop bit; empty input or a missing marker is an error.
    pub fn new(payload: &'a [u8]) -> Result<Self> {
        let (&last, prefix) = payload.split_last().ok_or(CodecError::WrongSourceSize)?;
        let marker = last
            .checked_ilog2()
            .ok_or(if payload.len() < CONTAINER_BYTES {
                CodecError::CorruptionDetected
            } else {
                CodecError::Generic
            })?;
        let remaining = prefix
            .len()
            .checked_mul(8)
            .and_then(|bits| bits.checked_add(marker as usize))
            .ok_or(CodecError::WrongSourceSize)?;
        Ok(Self {
            payload,
            remaining: Some(remaining),
        })
    }

    pub fn remaining_bits(&self) -> usize {
        self.remaining.unwrap_or(0)
    }

    /// Reads exactly `width` bits; zero-bit state transitions are valid.
    pub fn read_bits(&mut self, width: u8) -> Result<u64> {
        self.read_bits_or_overflow(width)?
            .ok_or(CodecError::CorruptionDetected)
    }

    /// An FSE tail transition that first over-consumes returns `Ok(None)`.
    /// Further reads after overflow fail, even for zero bits.
    pub(crate) fn read_bits_or_overflow(&mut self, width: u8) -> Result<Option<u64>> {
        if u32::from(width) > u64::BITS {
            return Err(CodecError::ParameterOutOfBounds);
        }
        let remaining = self.remaining.ok_or(CodecError::CorruptionDetected)?;
        let Some(next) = remaining.checked_sub(usize::from(width)) else {
            self.remaining = None;
            return Ok(None);
        };
        let value = self.look_bits(remaining, width);
        self.remaining = Some(next);
        Ok(Some(value))
    }

    /// Huffman lookup only: pad missing low bits with zeros without consuming any.
    pub fn peek_padded(&self, width: u8) -> Result<u64> {
        if u32::from(width) > u64::BITS {
            return Err(CodecError::ParameterOutOfBounds);
        }
        let remaining = self.remaining.ok_or(CodecError::CorruptionDetected)?;
        let available = usize::from(width).min(remaining) as u8;
        if available == 0 {
            return Ok(0);
        }
        Ok(self.look_bits(remaining, available) << (width - available))
    }

    fn look_bits(&self, mut end: usize, mut width: u8) -> u64 {
        let mut value = 0;
        while width != 0 {
            // A word can hold this many bits even when the field starts seven bits into a byte.
            let count = width.min(STREAM_ACCUMULATOR_MIN);
            let start = end - usize::from(count);
            let bytes = &self.payload[start / 8..end.div_ceil(8)];
            let mut word = [0; CONTAINER_BYTES];
            word[..bytes.len()].copy_from_slice(bytes);
            let field = BitContainer::from_le_bytes(word) >> (start % 8);
            value = (value << count) | lower_bits(field as u64, count);
            end = start;
            width -= count;
        }
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_rejects_destinations_of_one_word_or_less() {
        let mut output = [0; CONTAINER_BYTES];
        for capacity in [0, CONTAINER_BYTES - 1, CONTAINER_BYTES] {
            let mut writer = BitWriter::new(&mut output[..capacity]);
            assert_eq!(
                writer.write_bits(0, 0),
                Err(CodecError::DestinationTooSmall)
            );
            assert_eq!(writer.finish(), Err(CodecError::DestinationTooSmall));
        }
    }

    #[test]
    fn writer_checks_the_reserved_boundary_after_appending_the_stop_bit() {
        let mut output = [0xff; CONTAINER_BYTES + 1];
        let mut writer = BitWriter::new(&mut output);
        writer.write_bits(0x2a, 6).unwrap();
        assert_eq!(writer.finish(), Ok(1));
        assert_eq!(output[0], 0x6a);
        assert_eq!(output[1..], [0xff; CONTAINER_BYTES]);

        let mut writer = BitWriter::new(&mut output);
        writer.write_bits(0x2a, 7).unwrap();
        assert_eq!(writer.finish(), Err(CodecError::DestinationTooSmall));
    }

    #[test]
    fn exact_read_overflow_is_sticky() {
        let mut reader = ReverseBitReader::new(&[0x0d]).unwrap();
        assert_eq!(reader.read_bits(3), Ok(5));
        assert_eq!(reader.read_bits(0), Ok(0));
        assert_eq!(reader.peek_padded(2), Ok(0));

        assert_eq!(reader.read_bits(1), Err(CodecError::CorruptionDetected));
        assert_eq!(reader.read_bits(0), Err(CodecError::CorruptionDetected));
        assert_eq!(reader.peek_padded(2), Err(CodecError::CorruptionDetected));
        assert_eq!(
            reader.read_bits_or_overflow(1),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn fse_tail_read_distinguishes_overflow_from_exact_reads_and_errors() {
        let mut reader = ReverseBitReader::new(&[0x03]).unwrap();
        assert_eq!(
            reader.read_bits_or_overflow(65),
            Err(CodecError::ParameterOutOfBounds)
        );
        assert_eq!(reader.read_bits_or_overflow(1), Ok(Some(1)));
        assert_eq!(reader.read_bits_or_overflow(0), Ok(Some(0)));
        assert_eq!(reader.read_bits_or_overflow(1), Ok(None));
        assert_eq!(
            reader.read_bits_or_overflow(0),
            Err(CodecError::CorruptionDetected)
        );

        let mut reader = ReverseBitReader::new(&[0x03]).unwrap();
        assert_eq!(reader.read_bits_or_overflow(2), Ok(None));
    }
}
