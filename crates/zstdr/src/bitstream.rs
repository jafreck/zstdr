//! Low-bit-first emission and reverse reading of exact, end-marked payloads.

use crate::{CodecError, Result};

type BitContainer = usize;
const CONTAINER_BYTES: usize = std::mem::size_of::<BitContainer>();

#[inline(always)]
fn lower_bits(value: u64, width: u8) -> u64 {
    if u32::from(width) == u64::BITS {
        value
    } else {
        value & ((1u64 << width) - 1)
    }
}

#[derive(Debug)]
pub struct BitWriter<'a> {
    output: &'a mut [u8],
    written: usize,
    container: u64,
    bit_pos: u32,
}

impl<'a> BitWriter<'a> {
    #[inline]
    pub fn new(output: &'a mut [u8]) -> Self {
        Self {
            output,
            written: 0,
            container: 0,
            bit_pos: 0,
        }
    }

    #[inline(always)]
    pub fn write_bits(&mut self, value: u64, width: u8) -> Result<()> {
        let w = u32::from(width);
        if w > u64::BITS {
            return Err(CodecError::ParameterOutOfBounds);
        }
        if self.output.len() <= CONTAINER_BYTES {
            return Err(CodecError::DestinationTooSmall);
        }
        let masked = lower_bits(value, width);
        let new_pos = self.bit_pos + w;
        if new_pos < 64 {
            self.container |= masked << self.bit_pos;
            self.bit_pos = new_pos;
            return Ok(());
        }
        self.flush_word(masked, new_pos)
    }

    /// Fast path for callers that already validated `width <= 56` and `output.len() > 8`.
    #[inline(always)]
    pub fn write_bits_fast(&mut self, value: u64, width: u8) -> Result<()> {
        debug_assert!(width <= 56);
        let w = u32::from(width);
        let masked = value & ((1u64 << w) - 1);
        let new_pos = self.bit_pos + w;
        if new_pos < 64 {
            self.container |= masked << self.bit_pos;
            self.bit_pos = new_pos;
            return Ok(());
        }
        self.flush_word(masked, new_pos)
    }

    #[inline(always)]
    pub fn from_raw(output: &'a mut [u8], written: usize, container: u64, bit_pos: u32) -> Self {
        Self {
            output,
            written,
            container,
            bit_pos,
        }
    }

    #[inline]
    fn flush_word(&mut self, masked: u64, new_pos: u32) -> Result<()> {
        let combined = self.container | (masked << self.bit_pos);
        let slot = self
            .output
            .get_mut(self.written..self.written + 8)
            .ok_or(CodecError::DestinationTooSmall)?;
        slot.copy_from_slice(&combined.to_le_bytes());
        self.written += 8;
        self.container = if self.bit_pos == 0 {
            0
        } else {
            masked >> (64 - self.bit_pos)
        };
        self.bit_pos = new_pos - 64;
        Ok(())
    }

    /// Append the stop bit and report the total bytes written.
    #[inline]
    pub fn finish(mut self) -> Result<usize> {
        self.write_bits(1, 1)?;
        let whole_bytes = (self.bit_pos / 8) as usize;
        let rem_bits = self.bit_pos % 8;
        let whole_cursor = self.written + whole_bytes;
        // The reserved word is measured from the whole-byte cursor, before rounding up.
        if whole_cursor >= self.output.len() - CONTAINER_BYTES {
            return Err(CodecError::DestinationTooSmall);
        }
        let tail_bytes = whole_bytes + usize::from(rem_bits != 0);
        if tail_bytes != 0 {
            let bytes = self.container.to_le_bytes();
            self.output[self.written..self.written + tail_bytes]
                .copy_from_slice(&bytes[..tail_bytes]);
        }
        Ok(self.written + tail_bytes)
    }
}

#[derive(Clone, Debug)]
pub struct ReverseBitReader<'a> {
    payload: &'a [u8],
    ptr: usize,
    container: u64,
    bits_consumed: u32,
    overflowed: bool,
}

impl<'a> ReverseBitReader<'a> {
    /// Excludes the stop bit; empty input or a missing marker is an error.
    #[inline]
    pub fn new(payload: &'a [u8]) -> Result<Self> {
        let (&last, _) = payload.split_last().ok_or(CodecError::WrongSourceSize)?;
        let marker = last
            .checked_ilog2()
            .ok_or(if payload.len() < CONTAINER_BYTES {
                CodecError::CorruptionDetected
            } else {
                CodecError::Generic
            })?;
        if payload.len() >= 8 {
            let ptr = payload.len() - 8;
            let window: [u8; 8] = payload[ptr..].try_into().unwrap();
            Ok(Self {
                payload,
                ptr,
                container: u64::from_le_bytes(window),
                bits_consumed: 8 - marker,
                overflowed: false,
            })
        } else {
            let mut buf = [0u8; 8];
            buf[..payload.len()].copy_from_slice(payload);
            let bits_consumed = ((8 - payload.len()) as u32) * 8 + (8 - marker);
            Ok(Self {
                payload,
                ptr: 0,
                container: u64::from_le_bytes(buf),
                bits_consumed,
                overflowed: false,
            })
        }
    }

    #[inline(always)]
    pub fn remaining_bits(&self) -> usize {
        if self.overflowed {
            0
        } else {
            self.ptr * 8 + (64 - self.bits_consumed) as usize
        }
    }

    /// Refill the 64-bit bit container from `payload` so at least 57 bits are
    /// buffered whenever 8+ bytes remain unread.
    #[inline(always)]
    pub fn refill(&mut self) {
        if self.overflowed {
            return;
        }
        let bytes_consumed = (self.bits_consumed >> 3) as usize;
        if self.ptr >= bytes_consumed {
            if bytes_consumed != 0 {
                self.ptr -= bytes_consumed;
                self.bits_consumed &= 7;
                let window: [u8; 8] = self.payload[self.ptr..self.ptr + 8].try_into().unwrap();
                self.container = u64::from_le_bytes(window);
            }
        } else if self.ptr != 0 {
            self.bits_consumed -= (self.ptr as u32) * 8;
            self.ptr = 0;
            let window: [u8; 8] = self.payload[..8].try_into().unwrap();
            self.container = u64::from_le_bytes(window);
        }
    }

    /// Fast refill when the caller already verified `self.ptr >= 8` and `!self.overflowed`.
    #[inline(always)]
    pub(crate) fn can_fast_refill(&self) -> bool {
        !self.overflowed && self.ptr >= 8
    }

    /// True when at least 16 unread bytes remain before the current 8-byte window,
    /// guaranteeing up to two consecutive `fast_window()` refills stay in bounds.
    #[inline(always)]
    pub fn can_fast_refill_wide(&self) -> bool {
        !self.overflowed && self.ptr >= 16
    }

    /// Refills and returns the left-aligned 64-bit bit window (at least 57 valid bits).
    #[inline(always)]
    pub fn fast_window(&mut self) -> u64 {
        let bytes_consumed = (self.bits_consumed >> 3) as usize;
        self.ptr -= bytes_consumed;
        self.bits_consumed &= 7;
        let window: [u8; 8] = self.payload[self.ptr..self.ptr + 8].try_into().unwrap();
        let container = u64::from_le_bytes(window);
        self.container = container;
        container << self.bits_consumed
    }

    #[inline(always)]
    pub fn advance_consumed(&mut self, bits: u32) {
        self.bits_consumed += bits;
    }

    #[inline(always)]
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    #[inline(always)]
    pub fn raw_state(&self) -> (usize, u64, u32, bool) {
        (
            self.ptr,
            self.container,
            self.bits_consumed,
            self.overflowed,
        )
    }

    #[inline(always)]
    pub fn set_raw_state(&mut self, ptr: usize, container: u64, bits_consumed: u32) {
        self.ptr = ptr;
        self.container = container;
        self.bits_consumed = bits_consumed;
    }

    /// Reads exactly `width` bits; zero-bit state transitions are valid.
    #[inline(always)]
    pub fn read_bits(&mut self, width: u8) -> Result<u64> {
        let w = u32::from(width);
        if w > u64::BITS {
            return Err(CodecError::ParameterOutOfBounds);
        }
        if self.overflowed {
            return Err(CodecError::CorruptionDetected);
        }
        if w == 0 {
            return Ok(0);
        }
        if self.bits_consumed + w <= 64 {
            let value = (self.container << self.bits_consumed) >> (64 - w);
            self.bits_consumed += w;
            return Ok(value);
        }
        self.read_bits_slow(w)?
            .ok_or(CodecError::CorruptionDetected)
    }

    /// Fast bit read for callers that know `width <= 56` and have called `refill()`.
    #[inline(always)]
    pub fn read_bits_fast(&mut self, width: u8) -> Result<u64> {
        debug_assert!(width <= 56);
        let w = u32::from(width);
        if w == 0 {
            return if self.overflowed {
                Err(CodecError::CorruptionDetected)
            } else {
                Ok(0)
            };
        }
        if !self.overflowed && self.bits_consumed + w <= 64 {
            let value = (self.container << self.bits_consumed) >> (64 - w);
            self.bits_consumed += w;
            return Ok(value);
        }
        self.read_bits_slow(w)?
            .ok_or(CodecError::CorruptionDetected)
    }

    /// An FSE tail transition that first over-consumes returns `Ok(None)`.
    /// Further reads after overflow fail, even for zero bits.
    #[inline(always)]
    pub(crate) fn read_bits_or_overflow(&mut self, width: u8) -> Result<Option<u64>> {
        let w = u32::from(width);
        if w > u64::BITS {
            return Err(CodecError::ParameterOutOfBounds);
        }
        if self.overflowed {
            return Err(CodecError::CorruptionDetected);
        }
        if w == 0 {
            return Ok(Some(0));
        }
        if self.bits_consumed + w <= 64 {
            let value = (self.container << self.bits_consumed) >> (64 - w);
            self.bits_consumed += w;
            return Ok(Some(value));
        }
        self.read_bits_slow(w)
    }

    #[cold]
    fn read_bits_slow(&mut self, w: u32) -> Result<Option<u64>> {
        if self.overflowed {
            return Err(CodecError::CorruptionDetected);
        }
        if self.remaining_bits() < w as usize {
            self.overflowed = true;
            return Ok(None);
        }
        self.refill();
        if self.bits_consumed + w <= 64 {
            let value = (self.container << self.bits_consumed) >> (64 - w);
            self.bits_consumed += w;
            return Ok(Some(value));
        }
        // Only reachable for widths > 56 when `bits_consumed` is 1..=7.
        let hi_w = 64 - self.bits_consumed;
        let hi = (self.container << self.bits_consumed) >> (64 - hi_w);
        self.bits_consumed = 64;
        self.refill();
        let lo_w = w - hi_w;
        let lo = (self.container << self.bits_consumed) >> (64 - lo_w);
        self.bits_consumed += lo_w;
        Ok(Some((hi << lo_w) | lo))
    }

    /// Huffman lookup only: pad missing low bits with zeros without consuming any.
    #[inline(always)]
    pub fn peek_padded(&self, width: u8) -> Result<u64> {
        let w = u32::from(width);
        if w > u64::BITS {
            return Err(CodecError::ParameterOutOfBounds);
        }
        if self.overflowed {
            return Err(CodecError::CorruptionDetected);
        }
        if w == 0 {
            return Ok(0);
        }
        if self.bits_consumed + w <= 64 || self.ptr == 0 {
            if self.bits_consumed == 64 {
                return Ok(0);
            }
            return Ok((self.container << self.bits_consumed) >> (64 - w));
        }
        Ok(self.peek_padded_slow(w))
    }

    #[cold]
    fn peek_padded_slow(&self, w: u32) -> u64 {
        let mut copy = self.clone();
        copy.refill();
        if copy.bits_consumed + w <= 64 || copy.ptr == 0 {
            if copy.bits_consumed == 64 {
                return 0;
            }
            return (copy.container << copy.bits_consumed) >> (64 - w);
        }
        let hi_w = 64 - copy.bits_consumed;
        let hi = (copy.container << copy.bits_consumed) >> (64 - hi_w);
        copy.bits_consumed = 64;
        copy.refill();
        let lo_w = w - hi_w;
        let lo = if copy.bits_consumed == 64 {
            0
        } else {
            (copy.container << copy.bits_consumed) >> (64 - lo_w)
        };
        (hi << lo_w) | lo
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
