// Derived from the Zstandard v0.6 reader and entropy code.
// Copyright (c) Yann Collet, Meta Platforms, Inc. and affiliates.
// Copyright (c) 2013-2016, Yann Collet.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice,
//    this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

use std::mem::size_of;

use zstd_core::{CodecError, DecodeStatus, Result, StreamProgress};

use crate::FrameSizeInfo;

const fn mem_32bits() -> bool {
    usize::BITS == 32
}

const fn mem_64bits() -> bool {
    usize::BITS == 64
}

const fn mem_is_little_endian() -> bool {
    cfg!(target_endian = "little")
}

fn mem_read16(src: &[u8]) -> Result<u16> {
    Ok(u16::from_ne_bytes(
        *src.first_chunk().ok_or(CodecError::WrongSourceSize)?,
    ))
}

fn mem_read32(src: &[u8]) -> Result<u32> {
    Ok(u32::from_ne_bytes(
        *src.first_chunk().ok_or(CodecError::WrongSourceSize)?,
    ))
}

fn mem_read64(src: &[u8]) -> Result<u64> {
    Ok(u64::from_ne_bytes(
        *src.first_chunk().ok_or(CodecError::WrongSourceSize)?,
    ))
}

fn mem_write16(dst: &mut [u8], value: u16) -> Result<()> {
    *dst.first_chunk_mut()
        .ok_or(CodecError::DestinationTooSmall)? = value.to_ne_bytes();
    Ok(())
}

const fn mem_swap32(value: u32) -> u32 {
    value.swap_bytes()
}

const fn mem_swap64(value: u64) -> u64 {
    value.swap_bytes()
}

fn mem_read_le16(src: &[u8]) -> Result<u16> {
    Ok(u16::from_le(mem_read16(src)?))
}

fn mem_write_le16(dst: &mut [u8], value: u16) -> Result<()> {
    mem_write16(dst, value.to_le())
}

fn mem_read_le32(src: &[u8]) -> Result<u32> {
    let value = mem_read32(src)?;
    Ok(if mem_is_little_endian() {
        value
    } else {
        mem_swap32(value)
    })
}

fn mem_read_le64(src: &[u8]) -> Result<u64> {
    let value = mem_read64(src)?;
    Ok(if mem_is_little_endian() {
        value
    } else {
        mem_swap64(value)
    })
}

const fn mem_read_le_usize(bytes: [u8; size_of::<usize>()]) -> usize {
    usize::from_le_bytes(bytes)
}

const FRAME_HEADER_SIZE_MIN: usize = 5;
const FRAME_HEADER_SIZE_MAX: usize = 13;
const BLOCK_SIZE_MAX: usize = 128 * 1024;
const DICTIONARY_MAGIC: u32 = 0xEC30_A436;
const REP_NUM: usize = 3;
const REP_INIT: usize = REP_NUM;
const REP_MOVE: usize = REP_NUM - 1;
const BIT7: u8 = 1 << 7;
const BIT6: u8 = 1 << 6;
const BIT5: u8 = 1 << 5;
const BIT4: u8 = 1 << 4;
const BIT1: u8 = 1 << 1;
const BIT0: u8 = 1;
const WINDOW_LOG_ABSOLUTE_MIN: u8 = 12;
const FCS_FIELD_SIZES: [usize; 4] = [0, 1, 2, 8];
const BLOCK_HEADER_SIZE: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum BlockType {
    Compressed = 0,
    Raw = 1,
    Rle = 2,
    End = 3,
}

const MIN_SEQUENCES_SIZE: usize = 1;
const MIN_CBLOCK_SIZE: usize = 2 + MIN_SEQUENCES_SIZE;
const HUFF_DTABLE_CAPACITY_LOG: u8 = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum LiteralEncoding {
    Huffman = 0,
    Precomputed = 1,
    Raw = 2,
    Rle = 3,
}

const LONG_NB_SEQ: usize = 0x7F00;
const MIN_MATCH: usize = 3;
const EQUAL_READ32: usize = 4;
const REP_CODE_START_VALUE: usize = 1;
const LITERAL_BITS: u8 = 8;
const MAX_LITERAL: u8 = u8::MAX >> (u8::BITS - LITERAL_BITS as u32);
const MAX_ML: usize = 52;
const MAX_LL: usize = 35;
const MAX_OFF: usize = 28;
const MAX_SEQ: usize = MAX_ML;
const ML_FSE_LOG: u8 = 9;
const LL_FSE_LOG: u8 = 9;
const OFF_FSE_LOG: u8 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum FseEncoding {
    Raw = 0,
    Rle = 1,
    Static = 2,
    Dynamic = 3,
}

const LL_BITS: [u8; MAX_LL + 1] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const LL_DEFAULT_NORM: [i16; MAX_LL + 1] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const LL_DEFAULT_NORM_LOG: u8 = 6;

const ML_BITS: [u8; MAX_ML + 1] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const ML_DEFAULT_NORM: [i16; MAX_ML + 1] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const ML_DEFAULT_NORM_LOG: u8 = 6;

const OF_DEFAULT_NORM: [i16; MAX_OFF + 1] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const OF_DEFAULT_NORM_LOG: u8 = 5;

const WILDCOPY_OVERLENGTH: usize = 8;

fn copy8(dst: &mut [u8], src: &[u8]) -> Result<()> {
    let src = src.first_chunk::<8>().ok_or(CodecError::WrongSourceSize)?;
    let dst = dst
        .first_chunk_mut::<8>()
        .ok_or(CodecError::DestinationTooSmall)?;
    *dst = *src;
    Ok(())
}

// Only the logical copy is visible to the decoder; no scratch padding is needed.
fn wildcopy(dst: &mut [u8], src: &[u8], len: usize) -> Result<()> {
    let src = src.get(..len).ok_or(CodecError::WrongSourceSize)?;
    let dst = dst.get_mut(..len).ok_or(CodecError::DestinationTooSmall)?;
    dst.copy_from_slice(src);
    Ok(())
}

// Bytes written earlier in the match become history for later bytes.
fn wildcopy_match(buffer: &mut [u8], dst: usize, offset: usize, len: usize) -> Result<()> {
    if offset == 0 || offset > dst {
        return Err(CodecError::CorruptionDetected);
    }
    let end = dst
        .checked_add(len)
        .filter(|&end| end <= buffer.len())
        .ok_or(CodecError::DestinationTooSmall)?;
    for index in dst..end {
        buffer[index] = buffer[index - offset];
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct Match {
    offset: u32,
    len: u32,
}

#[derive(Clone, Copy, Debug)]
struct OptimalMatch {
    price: u32,
    offset: u32,
    match_len: u32,
    literal_len: u32,
    repeats: [u32; REP_INIT],
}

#[derive(Debug)]
struct SequenceStats;

#[derive(Debug)]
struct SequenceStore {
    offsets: Vec<u32>,
    offset_codes: Vec<u8>,
    literals: Vec<u8>,
    literal_lengths: Vec<u16>,
    literal_length_codes: Vec<u8>,
    match_lengths: Vec<u16>,
    match_length_codes: Vec<u8>,
    long_length: Option<LongLength>,
    price_table: Vec<OptimalMatch>,
    match_table: Vec<Match>,
    match_length_freq: Vec<u32>,
    literal_length_freq: Vec<u32>,
    literal_freq: Vec<u32>,
    offset_code_freq: Vec<u32>,
    match_length_sum: u32,
    match_sum: u32,
    literal_length_sum: u32,
    literal_sum: u32,
    offset_code_sum: u32,
    log2_match_length_sum: u32,
    log2_match_sum: u32,
    log2_literal_length_sum: u32,
    log2_literal_sum: u32,
    log2_offset_code_sum: u32,
    factor: u32,
    cached_price: u32,
    cached_literals: std::ops::Range<usize>,
    stats: SequenceStats,
}

#[derive(Debug)]
enum LongLength {
    Literal(usize),
    Match(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum BitStreamStatus {
    Unfinished,
    EndOfBuffer,
    Completed,
    Overflow,
}

#[derive(Clone, Debug)]
struct BitStream<'a> {
    source: &'a [u8],
    container: usize,
    consumed: u32,
    offset: usize,
}

impl<'a> BitStream<'a> {
    const WORD_BYTES: usize = size_of::<usize>();

    fn new(source: &'a [u8]) -> Result<Self> {
        let last = *source.last().ok_or(CodecError::WrongSourceSize)?;
        if last == 0 {
            return Err(CodecError::Generic);
        }
        let offset = source.len().saturating_sub(Self::WORD_BYTES);
        let window = &source[offset..];
        let mut bytes = [0; Self::WORD_BYTES];
        bytes[..window.len()].copy_from_slice(window);
        Ok(Self {
            source,
            container: mem_read_le_usize(bytes),
            consumed: 8 - u32::from(last).ilog2() + 8 * (Self::WORD_BYTES - window.len()) as u32,
            offset,
        })
    }

    fn look_bits(&self, width: u8) -> usize {
        let mask = usize::BITS - 1;
        (self.container.wrapping_shl(self.consumed) >> 1) >> (mask - u32::from(width))
    }

    fn look_bits_fast(&self, width: u8) -> usize {
        self.container.wrapping_shl(self.consumed) >> (usize::BITS - u32::from(width))
    }

    fn skip_bits(&mut self, width: u8) {
        self.consumed += u32::from(width);
    }

    fn read_bits(&mut self, width: u8) -> usize {
        let value = self.look_bits(width);
        self.skip_bits(width);
        value
    }

    fn read_bits_fast(&mut self, width: u8) -> usize {
        let value = self.look_bits_fast(width);
        self.skip_bits(width);
        value
    }

    fn reload(&mut self) -> BitStreamStatus {
        if self.consumed > usize::BITS {
            return BitStreamStatus::Overflow;
        }
        if self.offset == 0 {
            return if self.consumed == usize::BITS {
                BitStreamStatus::Completed
            } else {
                BitStreamStatus::EndOfBuffer
            };
        }

        let requested = (self.consumed / 8) as usize;
        let rewind = requested.min(self.offset);
        self.offset -= rewind;
        self.consumed -= 8 * rewind as u32;
        // A nonzero starting offset implies that a full word fits at every refill.
        let mut bytes = [0; Self::WORD_BYTES];
        bytes.copy_from_slice(&self.source[self.offset..self.offset + Self::WORD_BYTES]);
        self.container = mem_read_le_usize(bytes);
        if rewind == requested {
            BitStreamStatus::Unfinished
        } else {
            BitStreamStatus::EndOfBuffer
        }
    }

    fn is_finished(&self) -> bool {
        self.offset == 0 && self.consumed == usize::BITS
    }
}

const FSE_NCOUNT_BOUND: usize = 512;
const FSE_MAX_MEMORY_USAGE: u8 = 14;
const FSE_DEFAULT_MEMORY_USAGE: u8 = 13;
const FSE_MAX_SYMBOL_VALUE: u8 = u8::MAX;
const FSE_MAX_TABLE_LOG: u8 = FSE_MAX_MEMORY_USAGE - 2;
const FSE_DEFAULT_TABLE_LOG: u8 = FSE_DEFAULT_MEMORY_USAGE - 2;
const FSE_MIN_TABLE_LOG: u8 = 5;
const FSE_ABSOLUTE_MAX_TABLE_LOG: u8 = 15;
const _: () = assert!(FSE_MAX_TABLE_LOG <= FSE_ABSOLUTE_MAX_TABLE_LOG);

const fn fse_compress_bound(size: usize) -> usize {
    size.wrapping_add(size >> 7).wrapping_add(FSE_NCOUNT_BOUND)
}

const fn fse_table_step(size: usize) -> usize {
    (size >> 1) + (size >> 3) + 3
}

fn read_fse_normalized_counts(src: &[u8], max_symbol: u8) -> Result<(Vec<i16>, u8, usize)> {
    if src.len() < 4 {
        return Err(CodecError::WrongSourceSize);
    }

    let table_log = (src[0] & 15) + FSE_MIN_TABLE_LOG;
    if table_log > FSE_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    let mut position = 4usize;
    let mut threshold = 1u32 << table_log;
    let mut remaining = threshold + 1;
    let mut width = usize::from(table_log);
    let mut previous_zero = false;
    let max_symbol = usize::from(max_symbol);
    let mut counts = Vec::new();
    counts.try_reserve_exact(max_symbol + 1)?;

    let peek = |position: usize| {
        let mut bytes = [0; 4];
        for (byte, input) in bytes.iter_mut().zip(src.iter().skip(position / 8)) {
            *byte = *input;
        }
        u32::from_le_bytes(bytes) >> (position % 8)
    };

    while remaining > 1 && counts.len() <= max_symbol {
        if previous_zero {
            let mut end = counts.len();
            loop {
                let repeat = (peek(position) & 3) as usize;
                position += 2;
                if position.div_ceil(8) > src.len() {
                    return Err(CodecError::WrongSourceSize);
                }
                end += repeat;
                if end > max_symbol {
                    return Err(CodecError::MaxSymbolValueTooSmall);
                }
                if repeat != 3 {
                    break;
                }
            }
            counts.resize(end, 0);
        }

        let bits = peek(position);
        let cutoff = (2 * threshold - 1) - remaining;
        let low = bits & (threshold - 1);
        let encoded_count = if low < cutoff {
            position += width;
            low
        } else {
            position += width + 1;
            let wide = bits & (2 * threshold - 1);
            if wide >= threshold {
                wide - cutoff
            } else {
                wide
            }
        };
        if position.div_ceil(8) > src.len() {
            return Err(CodecError::WrongSourceSize);
        }

        let count = i16::try_from(encoded_count as i32 - 1).map_err(|_| CodecError::Generic)?;
        remaining -= u32::from(count.unsigned_abs());
        counts.push(count);
        previous_zero = count == 0;
        while remaining < threshold {
            width -= 1;
            threshold >>= 1;
        }
    }

    if remaining != 1 {
        return Err(CodecError::Generic);
    }
    Ok((counts, table_log, position.div_ceil(8)))
}

#[derive(Clone, Copy, Debug, Default)]
struct FseEntry {
    new_state: u16,
    symbol: u8,
    bits: u8,
}

#[derive(Clone, Debug)]
struct FseTable {
    table_log: u8,
    fast_mode: bool,
    entries: Vec<FseEntry>,
}

impl FseTable {
    fn allocate_entries(table_log: u8) -> Result<Vec<FseEntry>> {
        let mut entries = Vec::new();
        entries.try_reserve_exact(1 << table_log.min(FSE_ABSOLUTE_MAX_TABLE_LOG))?;
        Ok(entries)
    }

    fn from_counts(counts: &[i16], table_log: u8) -> Result<Self> {
        if counts.len() > usize::from(FSE_MAX_SYMBOL_VALUE) + 1 {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }
        if table_log > FSE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        if table_log == 0 {
            return Err(CodecError::Generic);
        }

        let table_size = 1 << table_log;
        let step = fse_table_step(table_size);
        let mut entries = Self::allocate_entries(table_log)?;
        entries.resize(table_size, FseEntry::default());
        let mut next = [0; FSE_MAX_SYMBOL_VALUE as usize + 1];
        let mut unreserved = table_size;
        let mut total = 0;
        let mut fast_mode = true;
        for (symbol, &count) in counts.iter().enumerate() {
            let frequency = usize::from(count.unsigned_abs());
            total += frequency;
            if count < -1 || total > table_size {
                return Err(CodecError::Generic);
            }
            next[symbol] = frequency;
            if count == -1 {
                unreserved -= 1;
                entries[unreserved].symbol = symbol as u8;
            } else if frequency >= table_size / 2 {
                fast_mode = false;
            }
        }
        if total != table_size {
            return Err(CodecError::Generic);
        }
        // The two-entry spread step stays at slot zero.
        if table_size == 2 && unreserved > 1 {
            return Err(CodecError::Generic);
        }

        let mask = table_size - 1;
        let mut position = 0;
        for (symbol, &count) in counts.iter().enumerate() {
            for _ in 0..count {
                entries[position].symbol = symbol as u8;
                position = (position + step) & mask;
                while position >= unreserved {
                    position = (position + step) & mask;
                }
            }
        }
        if position != 0 {
            return Err(CodecError::Generic);
        }

        for entry in &mut entries {
            let state = &mut next[usize::from(entry.symbol)];
            entry.bits = table_log - state.ilog2() as u8;
            entry.new_state = ((*state << entry.bits) - table_size) as u16;
            *state += 1;
        }
        Ok(Self {
            table_log,
            fast_mode,
            entries,
        })
    }

    fn rle(symbol: u8) -> Result<Self> {
        let mut entries = Self::allocate_entries(0)?;
        entries.push(FseEntry {
            symbol,
            new_state: 0,
            bits: 0,
        });
        Ok(Self {
            table_log: 0,
            fast_mode: false,
            entries,
        })
    }

    fn raw(bits: u8) -> Result<Self> {
        if bits == 0 {
            return Err(CodecError::Generic);
        }
        if bits > FSE_ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        let mut entries = Self::allocate_entries(bits)?;
        entries.extend((0..1usize << bits).map(|symbol| FseEntry {
            new_state: 0,
            symbol: symbol as u8,
            bits,
        }));
        Ok(Self {
            table_log: bits,
            fast_mode: true,
            entries,
        })
    }

    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        if self.fast_mode {
            self.decode_payload::<true>(src, dst)
        } else {
            self.decode_payload::<false>(src, dst)
        }
    }

    fn decode_payload<const FAST: bool>(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        let mut bits = BitStream::new(src)?;
        let mut states = [
            FseState::start(self, &mut bits),
            FseState::start(self, &mut bits),
        ];
        let mut written = 0;
        'bulk: while bits.reload() == BitStreamStatus::Unfinished && dst.len() - written >= 4 {
            for pair in 0..2 {
                if pair == 1
                    && u32::from(FSE_MAX_TABLE_LOG) * 4 + 7 > usize::BITS
                    && bits.reload() != BitStreamStatus::Unfinished
                {
                    break 'bulk;
                }
                for state in &mut states {
                    dst[written] = state.decode_symbol::<FAST>(&mut bits);
                    written += 1;
                }
            }
        }

        // An overread, not an exact end, signals the final symbol from the other state.
        let mut current = 0;
        loop {
            if dst.len() - written < 2 {
                return Err(CodecError::DestinationTooSmall);
            }
            dst[written] = states[current].decode_symbol::<FAST>(&mut bits);
            written += 1;
            current ^= 1;
            if bits.reload() == BitStreamStatus::Overflow {
                dst[written] = states[current].symbol();
                return Ok(written + 1);
            }
        }
    }
}

#[derive(Debug)]
struct FseState<'table> {
    table: &'table FseTable,
    state: usize,
}

impl<'table> FseState<'table> {
    fn start(table: &'table FseTable, bits: &mut BitStream<'_>) -> Self {
        let state = bits.read_bits(table.table_log);
        bits.reload();
        Self { table, state }
    }

    fn symbol(&self) -> u8 {
        self.table.entries[self.state].symbol
    }

    fn advance(&mut self, bits: &mut BitStream<'_>) {
        let entry = self.table.entries[self.state];
        self.state = usize::from(entry.new_state) + bits.read_bits(entry.bits);
    }

    fn decode_symbol<const FAST: bool>(&mut self, bits: &mut BitStream<'_>) -> u8 {
        let entry = self.table.entries[self.state];
        let low = if FAST {
            bits.read_bits_fast(entry.bits)
        } else {
            bits.read_bits(entry.bits)
        };
        self.state = usize::from(entry.new_state) + low;
        entry.symbol
    }
}

fn fse_decompress(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (counts, table_log, header_size) = read_fse_normalized_counts(src, FSE_MAX_SYMBOL_VALUE)?;
    if header_size == src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    FseTable::from_counts(&counts, table_log)?.decompress(&src[header_size..], dst)
}

const HUF_CTABLE_BOUND: usize = 129;
const HUF_ABSOLUTE_MAX_TABLE_LOG: u8 = 16;
const HUF_MAX_TABLE_LOG: u8 = 12;
const HUF_DEFAULT_TABLE_LOG: u8 = HUF_MAX_TABLE_LOG;
const HUF_MAX_SYMBOL_VALUE: u8 = u8::MAX;
const HUF_RANK_COUNT: usize = HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1;
const _: () = assert!(HUF_MAX_TABLE_LOG <= HUF_ABSOLUTE_MAX_TABLE_LOG);

const fn huf_compress_bound(size: usize) -> usize {
    size.wrapping_add(size >> 8)
        .wrapping_add(8 + HUF_CTABLE_BOUND)
}

fn read_huf_stats(
    src: &[u8],
    weights: &mut [u8],
    ranks: &mut [u32; HUF_RANK_COUNT],
) -> Result<(usize, usize, u8)> {
    let (&header, payload) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
    let (payload_size, explicit_count) = match header {
        242..=255 => {
            const LENGTHS: [usize; 14] = [1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128];
            let count = LENGTHS[usize::from(header - 242)];
            if count >= weights.len() {
                return Err(CodecError::CorruptionDetected);
            }
            weights.fill(1);
            (0, count)
        }
        128..=241 => {
            let count = usize::from(header - 127);
            let size = count.div_ceil(2);
            let packed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            if count >= weights.len() {
                return Err(CodecError::CorruptionDetected);
            }
            for (pair, &byte) in weights[..count].chunks_mut(2).zip(packed) {
                pair[0] = byte >> 4;
                if let Some(low) = pair.get_mut(1) {
                    *low = byte & 15;
                }
            }
            (size, count)
        }
        _ => {
            let size = usize::from(header);
            let compressed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            let (_, explicit_weights) = weights
                .split_last_mut()
                .ok_or(CodecError::CorruptionDetected)?;
            (size, fse_decompress(compressed, explicit_weights)?)
        }
    };

    ranks.fill(0);
    let mut total = 0u32;
    for &weight in &weights[..explicit_count] {
        if weight >= HUF_ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::CorruptionDetected);
        }
        ranks[usize::from(weight)] += 1;
        total += (1u32 << weight) >> 1;
    }

    let table_log = total
        .checked_ilog2()
        .ok_or(CodecError::CorruptionDetected)? as u8
        + 1;
    if table_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::CorruptionDetected);
    }
    let rest = (1 << table_log) - total;
    if !rest.is_power_of_two() {
        return Err(CodecError::CorruptionDetected);
    }
    let last_weight = rest.ilog2() as u8 + 1;
    weights[explicit_count] = last_weight;
    ranks[usize::from(last_weight)] += 1;
    if ranks[1] < 2 || ranks[1] & 1 != 0 {
        return Err(CodecError::CorruptionDetected);
    }
    Ok((payload_size + 1, explicit_count + 1, table_log))
}

#[derive(Clone, Copy, Debug, Default)]
struct HufEntryX2 {
    byte: u8,
    bits: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct HufEntryX4 {
    sequence: [u8; 2],
    bits: u8,
    length: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct SortedSymbol {
    symbol: u8,
    weight: u8,
}

#[derive(Clone, Debug)]
struct HufTableX2 {
    table_log: u8,
    entries: Vec<HufEntryX2>,
}

impl HufTableX2 {
    fn read(src: &[u8], max_table_log: u8) -> Result<(Self, usize)> {
        let mut weights = [0; HUF_MAX_SYMBOL_VALUE as usize + 1];
        let mut ranks = [0; HUF_RANK_COUNT];
        let (read, symbols, table_log) = read_huf_stats(src, &mut weights, &mut ranks)?;
        if table_log > max_table_log {
            return Err(CodecError::TableLogTooLarge);
        }

        let mut rank_start = [0; HUF_RANK_COUNT];
        let mut next = 0;
        for weight in 1..=usize::from(table_log) {
            rank_start[weight] = next;
            next += (ranks[weight] as usize) << (weight - 1);
        }

        let size = 1 << table_log;
        let mut entries = Vec::new();
        entries.try_reserve_exact(size)?;
        entries.resize(size, HufEntryX2::default());
        for (symbol, &weight) in weights[..symbols].iter().enumerate() {
            if weight == 0 {
                continue;
            }
            let start = &mut rank_start[usize::from(weight)];
            let length = 1 << (weight - 1);
            entries[*start..*start + length].fill(HufEntryX2 {
                byte: symbol as u8,
                bits: table_log + 1 - weight,
            });
            *start += length;
        }

        Ok((Self { table_log, entries }, read))
    }

    fn decode_symbol(&self, bits: &mut BitStream<'_>) -> u8 {
        let entry = self.entries[bits.look_bits_fast(self.table_log)];
        bits.skip_bits(entry.bits);
        entry.byte
    }

    fn decode_stream(&self, bits: &mut BitStream<'_>, dst: &mut [u8]) -> usize {
        let batch = if mem_64bits() {
            4
        } else if HUF_MAX_TABLE_LOG <= 12 {
            2
        } else {
            1
        };
        let mut written = 0;
        while bits.reload() == BitStreamStatus::Unfinished && dst.len() - written >= 4 {
            for byte in &mut dst[written..written + batch] {
                *byte = self.decode_symbol(bits);
            }
            written += batch;
        }
        while bits.reload() == BitStreamStatus::Unfinished && written < dst.len() {
            dst[written] = self.decode_symbol(bits);
            written += 1;
        }
        for byte in &mut dst[written..] {
            *byte = self.decode_symbol(bits);
        }
        dst.len()
    }
}

fn huf_decompress1x2_using_dtable(dst: &mut [u8], src: &[u8], table: &HufTableX2) -> Result<usize> {
    let mut bits = BitStream::new(src)?;
    let written = table.decode_stream(&mut bits, dst);
    if !bits.is_finished() {
        return Err(CodecError::CorruptionDetected);
    }
    Ok(written)
}

fn huf_decompress1x2(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (table, header_size) = HufTableX2::read(src, HUF_MAX_TABLE_LOG)?;
    if header_size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    huf_decompress1x2_using_dtable(dst, &src[header_size..], &table)
}

fn huf_decompress_four(
    dst: &mut [u8],
    src: &[u8],
    decode_stream: impl Fn(&mut BitStream<'_>, &mut [u8]),
) -> Result<usize> {
    if src.len() < 10 {
        return Err(CodecError::CorruptionDetected);
    }
    let start2 = 6 + usize::from(mem_read_le16(src)?);
    let start3 = start2 + usize::from(mem_read_le16(&src[2..])?);
    let start4 = start3 + usize::from(mem_read_le16(&src[4..])?);
    if start4 > src.len() {
        return Err(CodecError::CorruptionDetected);
    }
    let mut streams = [
        BitStream::new(&src[6..start2])?,
        BitStream::new(&src[start2..start3])?,
        BitStream::new(&src[start3..start4])?,
        BitStream::new(&src[start4..])?,
    ];

    let size = dst.len();
    let segment_size = size.div_ceil(4);
    if segment_size * 3 > size {
        return Err(CodecError::CorruptionDetected);
    }
    let (first, rest) = dst.split_at_mut(segment_size);
    let (second, rest) = rest.split_at_mut(segment_size);
    let (third, fourth) = rest.split_at_mut(segment_size);
    for (stream, segment) in streams.iter_mut().zip([first, second, third, fourth]) {
        decode_stream(stream, segment);
    }
    if !streams.iter().all(BitStream::is_finished) {
        return Err(CodecError::CorruptionDetected);
    }
    Ok(size)
}

fn huf_decompress4x2_using_dtable(dst: &mut [u8], src: &[u8], table: &HufTableX2) -> Result<usize> {
    huf_decompress_four(dst, src, |bits, segment| {
        table.decode_stream(bits, segment);
    })
}

fn huf_decompress4x2(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (table, header_size) = HufTableX2::read(src, HUF_MAX_TABLE_LOG)?;
    if header_size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    huf_decompress4x2_using_dtable(dst, &src[header_size..], &table)
}

type RankValues = [[usize; HUF_RANK_COUNT]; HUF_ABSOLUTE_MAX_TABLE_LOG as usize];

fn huf_fill_dtable_x4_level2(
    entries: &mut [HufEntryX4],
    mut rank_values: [usize; HUF_RANK_COUNT],
    min_weight: usize,
    symbols: &[SortedSymbol],
    baseline: u8,
    first: HufEntryX4,
) {
    if min_weight > 1 {
        entries[..rank_values[min_weight]].fill(first);
    }

    for &SortedSymbol { symbol, weight } in symbols {
        let bits = baseline - weight;
        let length = entries.len() >> bits;
        let start = &mut rank_values[usize::from(weight)];
        entries[*start..*start + length].fill(HufEntryX4 {
            sequence: [first.sequence[0], symbol],
            bits: first.bits + bits,
            length: 2,
        });
        *start += length;
    }
}

fn huf_fill_dtable_x4(
    entries: &mut [HufEntryX4],
    table_log: u8,
    symbols: &[SortedSymbol],
    rank_start: &[usize; HUF_RANK_COUNT],
    rank_values: &RankValues,
    max_weight: u8,
    baseline: u8,
) {
    let mut first_rank_values = rank_values[0];
    let min_bits = baseline - max_weight;
    for &SortedSymbol { symbol, weight } in symbols {
        let bits = baseline - weight;
        let remaining_log = table_log - bits;
        let length = 1 << remaining_log;
        let start = &mut first_rank_values[usize::from(weight)];
        let group = &mut entries[*start..*start + length];
        let first = HufEntryX4 {
            sequence: [symbol, 0],
            bits,
            length: 1,
        };
        if remaining_log >= min_bits {
            let min_weight = usize::from(baseline.saturating_sub(remaining_log).max(1));
            huf_fill_dtable_x4_level2(
                group,
                rank_values[usize::from(bits)],
                min_weight,
                &symbols[rank_start[min_weight]..],
                baseline,
                first,
            );
        } else {
            group.fill(first);
        }
        *start += length;
    }
}

#[derive(Clone, Debug)]
struct HufTableX4 {
    table_log: u8,
    entries: Vec<HufEntryX4>,
}

const _: () = assert!(size_of::<HufEntryX4>() == size_of::<u32>());

fn huf_read_dtable_x4(src: &[u8], table_log: u8) -> Result<(HufTableX4, usize)> {
    if table_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    let mut weights = [0; HUF_MAX_SYMBOL_VALUE as usize + 1];
    let mut ranks = [0; HUF_RANK_COUNT];
    let (header_size, symbol_count, source_log) = read_huf_stats(src, &mut weights, &mut ranks)?;
    if source_log > table_log {
        return Err(CodecError::TableLogTooLarge);
    }
    let max_weight = (1..=source_log)
        .rev()
        .find(|&weight| ranks[usize::from(weight)] != 0)
        .ok_or(CodecError::CorruptionDetected)?;
    let baseline = source_log + 1;
    let mut rank_start = [0; HUF_RANK_COUNT];
    let mut rank_values = [[0; HUF_RANK_COUNT]; HUF_ABSOLUTE_MAX_TABLE_LOG as usize];
    let mut symbol_end = 0;
    let mut entry_end = 0;
    for weight in 1..=max_weight {
        let index = usize::from(weight);
        let count = ranks[index] as usize;
        rank_start[index] = symbol_end;
        rank_values[0][index] = entry_end;
        symbol_end += count;
        entry_end += count << (table_log - (baseline - weight));
    }

    let mut sorted = [SortedSymbol::default(); HUF_MAX_SYMBOL_VALUE as usize + 1];
    let mut next_slot = rank_start;
    for (symbol, &weight) in weights[..symbol_count].iter().enumerate() {
        if weight != 0 {
            let slot = &mut next_slot[usize::from(weight)];
            sorted[*slot] = SortedSymbol {
                symbol: symbol as u8,
                weight,
            };
            *slot += 1;
        }
    }

    let root_ranks = rank_values[0];
    let min_bits = usize::from(baseline - max_weight);
    let last_two_symbol_rank = usize::from(table_log) - min_bits;
    for (consumed, row) in rank_values
        .iter_mut()
        .enumerate()
        .take(last_two_symbol_rank + 1)
        .skip(min_bits)
    {
        for (start, root_start) in row.iter_mut().zip(root_ranks) {
            *start = root_start >> consumed;
        }
    }

    let size = 1 << table_log;
    let mut entries = Vec::new();
    entries.try_reserve_exact(size)?;
    entries.resize(size, HufEntryX4::default());
    huf_fill_dtable_x4(
        &mut entries,
        table_log,
        &sorted[..symbol_end],
        &rank_start,
        &rank_values,
        max_weight,
        baseline,
    );
    Ok((HufTableX4 { table_log, entries }, header_size))
}

impl HufTableX4 {
    fn decode_symbol(&self, bits: &mut BitStream<'_>, dst: &mut [u8]) -> usize {
        let entry = self.entries[bits.look_bits_fast(self.table_log)];
        let length = usize::from(entry.length);
        dst[..length].copy_from_slice(&entry.sequence[..length]);
        bits.skip_bits(entry.bits);
        length
    }

    fn decode_last_symbol(&self, bits: &mut BitStream<'_>, dst: &mut u8) {
        let entry = self.entries[bits.look_bits_fast(self.table_log)];
        *dst = entry.sequence[0];
        if entry.length == 1 {
            bits.skip_bits(entry.bits);
        } else if bits.consumed < usize::BITS {
            // A two-symbol lookup can include a second code from the padded bits.
            bits.consumed = (bits.consumed + u32::from(entry.bits)).min(usize::BITS);
        }
    }

    fn decode_stream(&self, bits: &mut BitStream<'_>, dst: &mut [u8]) {
        let batch = if mem_64bits() {
            4
        } else if HUF_MAX_TABLE_LOG <= 12 {
            2
        } else {
            1
        };
        let mut written = 0;
        // The C unrolling is bounded by the same number of lookups per word.
        // A prepared table may use a larger log than the default.
        let batch = batch.min(((usize::BITS - 7) / u32::from(self.table_log)) as usize);
        while bits.reload() == BitStreamStatus::Unfinished && dst.len() - written >= 8 {
            for _ in 0..batch {
                written += self.decode_symbol(bits, &mut dst[written..]);
            }
        }
        while bits.reload() == BitStreamStatus::Unfinished && dst.len() - written >= 2 {
            written += self.decode_symbol(bits, &mut dst[written..]);
        }
        while dst.len() - written >= 2 {
            written += self.decode_symbol(bits, &mut dst[written..]);
        }
        if let Some(last) = dst.get_mut(written) {
            self.decode_last_symbol(bits, last);
        }
    }
}

fn huf_decompress1x4_using_dtable(dst: &mut [u8], src: &[u8], table: &HufTableX4) -> Result<usize> {
    let mut bits = BitStream::new(src)?;
    table.decode_stream(&mut bits, dst);
    if !bits.is_finished() {
        return Err(CodecError::CorruptionDetected);
    }
    Ok(dst.len())
}

fn huf_decompress1x4(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (table, header_size) = huf_read_dtable_x4(src, HUF_MAX_TABLE_LOG)?;
    if header_size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    huf_decompress1x4_using_dtable(dst, &src[header_size..], &table)
}

fn huf_decompress4x4_using_dtable(dst: &mut [u8], src: &[u8], table: &HufTableX4) -> Result<usize> {
    huf_decompress_four(dst, src, |bits, segment| table.decode_stream(bits, segment))
}

fn huf_decompress4x4(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (table, header_size) = huf_read_dtable_x4(src, HUF_MAX_TABLE_LOG)?;
    if header_size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    huf_decompress4x4_using_dtable(dst, &src[header_size..], &table)
}

#[derive(Clone, Copy)]
struct AlgoTime {
    table_time: u32,
    decode_256_time: u32,
}

impl AlgoTime {
    const fn row(times: [(u32, u32); 3]) -> [Self; 3] {
        let [(t0, d0), (t1, d1), (t2, d2)] = times;
        [
            Self {
                table_time: t0,
                decode_256_time: d0,
            },
            Self {
                table_time: t1,
                decode_256_time: d1,
            },
            Self {
                table_time: t2,
                decode_256_time: d2,
            },
        ]
    }

    fn estimate(self, blocks: u32) -> u32 {
        self.table_time
            .wrapping_add(self.decode_256_time.wrapping_mul(blocks))
    }
}

// The third column is the reference's disabled four-symbol decoder.
const ALGO_TIME: [[AlgoTime; 3]; 16] = [
    AlgoTime::row([(0, 0), (1, 1), (2, 2)]),
    AlgoTime::row([(0, 0), (1, 1), (2, 2)]),
    AlgoTime::row([(38, 130), (1313, 74), (2151, 38)]),
    AlgoTime::row([(448, 128), (1353, 74), (2238, 41)]),
    AlgoTime::row([(556, 128), (1353, 74), (2238, 47)]),
    AlgoTime::row([(714, 128), (1418, 74), (2436, 53)]),
    AlgoTime::row([(883, 128), (1437, 74), (2464, 61)]),
    AlgoTime::row([(897, 128), (1515, 75), (2622, 68)]),
    AlgoTime::row([(926, 128), (1613, 75), (2730, 75)]),
    AlgoTime::row([(947, 128), (1729, 77), (3359, 77)]),
    AlgoTime::row([(1107, 128), (2083, 81), (4006, 84)]),
    AlgoTime::row([(1177, 128), (2379, 87), (4785, 88)]),
    AlgoTime::row([(1242, 128), (2415, 93), (5155, 84)]),
    AlgoTime::row([(1349, 128), (2644, 106), (5260, 106)]),
    AlgoTime::row([(1455, 128), (2422, 124), (4174, 124)]),
    AlgoTime::row([(722, 128), (1891, 145), (1936, 146)]),
];

type DecompressionAlgo = fn(&mut [u8], &[u8]) -> Result<usize>;

fn huf_decompress(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    if dst.is_empty() {
        return Err(CodecError::DestinationTooSmall);
    }
    if src.len() > dst.len() {
        return Err(CodecError::CorruptionDetected);
    }
    if src.len() == dst.len() {
        dst.copy_from_slice(src);
        return Ok(dst.len());
    }
    if let [byte] = src {
        dst.fill(*byte);
        return Ok(dst.len());
    }

    let ratio = (src.len() as u128 * 16 / dst.len() as u128) as usize;
    let blocks = (dst.len() >> 8) as u32;
    let [single, double, _] = ALGO_TIME[ratio].map(|time| time.estimate(blocks));
    let decoder: DecompressionAlgo = if double.wrapping_add(double >> 4) < single {
        huf_decompress4x4
    } else {
        huf_decompress4x2
    };
    decoder(dst, src)
}

fn copy4(dst: &mut [u8], src: &[u8]) -> Result<()> {
    let src = src.first_chunk::<4>().ok_or(CodecError::WrongSourceSize)?;
    let dst = dst
        .first_chunk_mut::<4>()
        .ok_or(CodecError::DestinationTooSmall)?;
    *dst = *src;
    Ok(())
}

pub(crate) const MAGIC: u32 = 0xFD2F_B526;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct FrameParams {
    pub(crate) frame_content_size: Option<u64>,
    pub(crate) window_log: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DecodeStage {
    FrameHeaderSize,
    FrameHeader,
    BlockHeader,
    Block(BlockType),
}

#[derive(Debug)]
pub(crate) struct DecodeContext {
    ll_table: Option<FseTable>,
    off_table: Option<FseTable>,
    ml_table: Option<FseTable>,
    huf_table_x4: Option<HufTableX4>,
    // Dictionary bytes precede the prefix in this buffer; its end is the
    // previous destination end in logical (not machine-address) coordinates.
    history: Vec<u8>,
    prefix_start: usize,
    expected: usize,
    header_size: usize,
    frame_params: FrameParams,
    stage: DecodeStage,
    repeat_tables: bool,
    // None selects the literal workspace; a range selects bytes in this block.
    literal_source: Option<std::ops::Range<usize>>,
    literal_size: usize,
    literal_buffer: Vec<u8>,
    header_buffer: [u8; FRAME_HEADER_SIZE_MAX],
}

pub(crate) const fn size_of_dctx() -> usize {
    size_of::<DecodeContext>()
}

impl DecodeContext {
    pub(crate) fn new() -> Self {
        Self {
            ll_table: None,
            off_table: None,
            ml_table: None,
            huf_table_x4: None,
            history: Vec::new(),
            prefix_start: 0,
            expected: FRAME_HEADER_SIZE_MIN,
            header_size: 0,
            frame_params: FrameParams::default(),
            stage: DecodeStage::FrameHeaderSize,
            repeat_tables: false,
            literal_source: None,
            literal_size: 0,
            literal_buffer: Vec::new(),
            header_buffer: [0; FRAME_HEADER_SIZE_MAX],
        }
    }

    pub(crate) fn decompress_begin(&mut self) {
        self.expected = FRAME_HEADER_SIZE_MIN;
        self.stage = DecodeStage::FrameHeaderSize;
        self.history.clear();
        self.prefix_start = 0;
        self.huf_table_x4 = None;
        self.repeat_tables = false;
    }

    pub(crate) fn copy_from_prepared(&mut self, prepared: &Self) -> Result<()> {
        self.history
            .try_reserve(prepared.history.len().saturating_sub(self.history.len()))?;
        self.history.clone_from(&prepared.history);
        self.prefix_start = prepared.prefix_start;
        self.ll_table.clone_from(&prepared.ll_table);
        self.off_table.clone_from(&prepared.off_table);
        self.ml_table.clone_from(&prepared.ml_table);
        self.huf_table_x4.clone_from(&prepared.huf_table_x4);
        self.expected = prepared.expected;
        self.header_size = prepared.header_size;
        self.frame_params = prepared.frame_params;
        self.stage = prepared.stage;
        self.repeat_tables = prepared.repeat_tables;
        self.literal_source.clone_from(&prepared.literal_source);
        self.literal_size = prepared.literal_size;
        Ok(())
    }
}

pub(crate) fn free_dctx(context: DecodeContext) {
    drop(context);
}

pub(crate) enum FrameHeader {
    NeedMore { total: usize },
    Parsed(FrameParams),
}

fn frame_header_size(src: &[u8]) -> Result<usize> {
    let descriptor = src
        .get(FRAME_HEADER_SIZE_MIN - 1)
        .ok_or(CodecError::WrongSourceSize)?;
    Ok(FRAME_HEADER_SIZE_MIN + FCS_FIELD_SIZES[usize::from(descriptor >> 6)])
}

pub(crate) fn get_frame_params(src: &[u8]) -> Result<FrameHeader> {
    if src.len() < FRAME_HEADER_SIZE_MIN {
        return Ok(FrameHeader::NeedMore {
            total: FRAME_HEADER_SIZE_MIN,
        });
    }
    if mem_read_le32(src)? != MAGIC {
        return Err(CodecError::UnknownPrefix);
    }
    let total = frame_header_size(src)?;
    if src.len() < total {
        return Ok(FrameHeader::NeedMore { total });
    }

    let descriptor = src[4];
    if descriptor & BIT5 != 0 {
        return Err(CodecError::UnsupportedFrameParameter);
    }
    let content_size = &src[FRAME_HEADER_SIZE_MIN..total];
    let frame_content_size = match content_size {
        [] => None,
        [size] => Some(u64::from(*size)),
        [_, _] => Some(u64::from(mem_read_le16(content_size)?) + 256),
        _ => Some(mem_read_le64(content_size)?),
    };
    Ok(FrameHeader::Parsed(FrameParams {
        frame_content_size,
        window_log: (descriptor & 15) + WINDOW_LOG_ABSOLUTE_MIN,
    }))
}

fn decode_frame_header(context: &mut DecodeContext, src: &[u8]) -> Result<()> {
    let FrameHeader::Parsed(params) = get_frame_params(src)? else {
        return Err(CodecError::WrongSourceSize);
    };
    context.frame_params = params;
    if mem_32bits() && params.window_log > 25 {
        return Err(CodecError::UnsupportedFrameParameter);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BlockProperties {
    block_type: BlockType,
    original_size: usize,
}

fn get_c_block_size(src: &[u8]) -> Result<(usize, BlockProperties)> {
    let &[first, middle, last] = src
        .first_chunk::<BLOCK_HEADER_SIZE>()
        .ok_or(CodecError::WrongSourceSize)?;
    let size = u32::from_be_bytes([0, first & 7, middle, last]) as usize;
    let (block_type, stored_size, original_size) = match first >> 6 {
        0 => (BlockType::Compressed, size, 0),
        1 => (BlockType::Raw, size, 0),
        2 => (BlockType::Rle, 1, size),
        _ => (BlockType::End, 0, 0),
    };
    Ok((
        stored_size,
        BlockProperties {
            block_type,
            original_size,
        },
    ))
}

fn copy_raw_block(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    wildcopy(dst, src, src.len())?;
    Ok(src.len())
}

fn decode_literals_block(context: &mut DecodeContext, src: &[u8]) -> Result<usize> {
    if src.len() < MIN_CBLOCK_SIZE {
        return Err(CodecError::CorruptionDetected);
    }
    let encoding = match src[0] >> 6 {
        0 => LiteralEncoding::Huffman,
        1 => LiteralEncoding::Precomputed,
        2 => LiteralEncoding::Raw,
        _ => LiteralEncoding::Rle,
    };
    let form = (src[0] >> 4) & 3;
    let low = usize::from(src[0] & 15);
    let second = usize::from(src[1]);
    let third = usize::from(src[2]);
    let (header_size, literal_size, stored_size) = match encoding {
        LiteralEncoding::Huffman | LiteralEncoding::Precomputed => {
            if encoding == LiteralEncoding::Precomputed {
                if form != 1 {
                    return Err(CodecError::CorruptionDetected);
                }
                if !context.repeat_tables {
                    return Err(CodecError::CorruptedDictionary);
                }
            } else if src.len() < 5 {
                return Err(CodecError::CorruptionDetected);
            }
            match form {
                0 | 1 => (3, (low << 6) | (second >> 2), ((second & 3) << 8) | third),
                2 => (
                    4,
                    (low << 10) | (second << 2) | (third >> 6),
                    ((third & 63) << 8) | usize::from(src[3]),
                ),
                _ => (
                    5,
                    (low << 14) | (second << 6) | (third >> 2),
                    ((third & 3) << 16) | (usize::from(src[3]) << 8) | usize::from(src[4]),
                ),
            }
        }
        LiteralEncoding::Raw | LiteralEncoding::Rle => {
            let (header_size, literal_size) = match form {
                0 | 1 => (1, usize::from(src[0] & 31)),
                2 => (2, (low << 8) | second),
                _ => (3, (low << 16) | (second << 8) | third),
            };
            let stored_size = if encoding == LiteralEncoding::Rle {
                1
            } else {
                literal_size
            };
            (header_size, literal_size, stored_size)
        }
    };

    let end = header_size + stored_size;
    let payload = src
        .get(header_size..end)
        .ok_or(CodecError::CorruptionDetected)?;
    let source = if encoding == LiteralEncoding::Raw {
        // A bounded slice does not need the C decoder's padded scratch copy.
        Some(header_size..end)
    } else {
        if literal_size > BLOCK_SIZE_MAX {
            return Err(CodecError::CorruptionDetected);
        }
        let literals = &mut context.literal_buffer;
        literals.try_reserve(literal_size.saturating_sub(literals.len()))?;
        literals.resize(literal_size, 0);
        let decoded = match encoding {
            LiteralEncoding::Huffman if form == 1 => huf_decompress1x2(literals, payload),
            LiteralEncoding::Huffman => huf_decompress(literals, payload),
            LiteralEncoding::Precomputed => {
                let table = context
                    .huf_table_x4
                    .as_ref()
                    .ok_or(CodecError::CorruptedDictionary)?;
                huf_decompress1x4_using_dtable(literals, payload, table)
            }
            LiteralEncoding::Rle => {
                literals.fill(payload[0]);
                Ok(literal_size)
            }
            LiteralEncoding::Raw => unreachable!(),
        };
        decoded.map_err(|_| CodecError::CorruptionDetected)?;
        None
    };
    context.literal_source = source;
    context.literal_size = literal_size;
    Ok(end)
}

fn read_seq_table(src: &[u8], max_symbol: u8, max_log: u8) -> Result<(FseTable, usize)> {
    let (counts, log, size) = read_fse_normalized_counts(src, max_symbol)?;
    if log > max_log {
        return Err(CodecError::TableLogTooLarge);
    }
    Ok((FseTable::from_counts(&counts, log)?, size))
}

fn build_seq_table(
    table: &mut Option<FseTable>,
    encoding: FseEncoding,
    src: &[u8],
    max_log: u8,
    default_norm: &[i16],
    default_log: u8,
    repeat_tables: bool,
) -> Result<usize> {
    let max_symbol = (default_norm.len() - 1) as u8;
    let (next, size) = match encoding {
        FseEncoding::Rle => {
            let symbol = *src.first().ok_or(CodecError::WrongSourceSize)?;
            if symbol > max_symbol {
                return Err(CodecError::CorruptionDetected);
            }
            (FseTable::rle(symbol)?, 1)
        }
        FseEncoding::Raw => (FseTable::from_counts(default_norm, default_log)?, 0),
        FseEncoding::Static => {
            return if repeat_tables && table.is_some() {
                Ok(0)
            } else {
                Err(CodecError::CorruptionDetected)
            };
        }
        FseEncoding::Dynamic => read_seq_table(src, max_symbol, max_log)?,
    };
    *table = Some(next);
    Ok(size)
}

fn decode_seq_headers(context: &mut DecodeContext, src: &[u8]) -> Result<(usize, usize)> {
    let (&first, rest) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
    let (count, mut position) = match first {
        0 => return Ok((0, 1)),
        1..=0x7f => (usize::from(first), 1),
        0xff => (LONG_NB_SEQ + usize::from(mem_read_le16(rest)?), 3),
        _ => (
            (usize::from(first - 0x80) << 8)
                | usize::from(*rest.first().ok_or(CodecError::WrongSourceSize)?),
            2,
        ),
    };
    if src.len() - position < 4 {
        return Err(CodecError::WrongSourceSize);
    }
    let descriptor = src[position];
    position += 1;
    let encoding = |shift: u32| match (descriptor >> shift) & 3 {
        0 => FseEncoding::Raw,
        1 => FseEncoding::Rle,
        2 => FseEncoding::Static,
        _ => FseEncoding::Dynamic,
    };

    for (table, shift, max_log, norm, default_log) in [
        (
            &mut context.ll_table,
            6,
            LL_FSE_LOG,
            LL_DEFAULT_NORM.as_slice(),
            LL_DEFAULT_NORM_LOG,
        ),
        (
            &mut context.off_table,
            4,
            OFF_FSE_LOG,
            OF_DEFAULT_NORM.as_slice(),
            OF_DEFAULT_NORM_LOG,
        ),
        (
            &mut context.ml_table,
            2,
            ML_FSE_LOG,
            ML_DEFAULT_NORM.as_slice(),
            ML_DEFAULT_NORM_LOG,
        ),
    ] {
        position += build_seq_table(
            table,
            encoding(shift),
            &src[position..],
            max_log,
            norm,
            default_log,
            context.repeat_tables,
        )
        .map_err(|_| CodecError::CorruptionDetected)?;
    }
    Ok((count, position))
}

struct Sequence {
    literal_len: usize,
    match_len: usize,
    offset: usize,
}

struct SequenceState<'src, 'table> {
    bits: BitStream<'src>,
    ll: FseState<'table>,
    off: FseState<'table>,
    ml: FseState<'table>,
    previous_offsets: [usize; REP_INIT],
}

fn decode_sequence(state: &mut SequenceState<'_, '_>) -> Sequence {
    const LL_BASE: [usize; MAX_LL + 1] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48,
        64, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000,
    ];
    const ML_BASE: [usize; MAX_ML + 1] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 34, 36, 38, 40, 44, 48, 56, 64, 80, 96, 0x80, 0x100, 0x200,
        0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000,
    ];
    const OF_BASE: [usize; MAX_OFF + 1] = [
        0, 1, 3, 7, 0xf, 0x1f, 0x3f, 0x7f, 0xff, 0x1ff, 0x3ff, 0x7ff, 0xfff, 0x1fff, 0x3fff,
        0x7fff, 0xffff, 0x1ffff, 0x3ffff, 0x7ffff, 0xfffff, 0x1fffff, 0x3fffff, 0x7fffff, 0xffffff,
        0x1ffffff, 0x3ffffff, 1, 1,
    ];

    let ll_code = usize::from(state.ll.symbol());
    let ml_code = usize::from(state.ml.symbol());
    let off_bits = state.off.symbol();
    let ll_bits = LL_BITS[ll_code];
    let ml_bits = ML_BITS[ml_code];

    let mut offset = 0;
    if off_bits != 0 {
        offset = OF_BASE[usize::from(off_bits)] + state.bits.read_bits(off_bits);
        if mem_32bits() {
            state.bits.reload();
        }
    }
    let previous = &mut state.previous_offsets;
    if offset < REP_NUM {
        if ll_code == 0 && offset <= 1 {
            offset = 1 - offset;
        }
        if offset != 0 {
            let distance = previous[offset];
            if offset != 1 {
                previous[2] = previous[1];
            }
            previous[1] = previous[0];
            previous[0] = distance;
        }
        offset = previous[0];
    } else {
        offset -= REP_MOVE;
        *previous = [offset, previous[0], previous[1]];
    }

    let match_len = ML_BASE[ml_code] + MIN_MATCH + state.bits.read_bits(ml_bits);
    if mem_32bits() && ml_bits + ll_bits > 24 {
        state.bits.reload();
    }
    let literal_len = LL_BASE[ll_code] + state.bits.read_bits(ll_bits);
    if mem_32bits()
        || ll_bits + ml_bits + off_bits > 64 - 7 - (LL_FSE_LOG + ML_FSE_LOG + OFF_FSE_LOG)
    {
        state.bits.reload();
    }
    state.ll.advance(&mut state.bits);
    state.ml.advance(&mut state.bits);
    if mem_32bits() {
        state.bits.reload();
    }
    state.off.advance(&mut state.bits);
    Sequence {
        literal_len,
        match_len,
        offset,
    }
}

fn exec_sequence(
    dst: &mut [u8],
    position: usize,
    sequence: Sequence,
    literals: &mut &[u8],
    history: &[u8],
) -> Result<usize> {
    let length = sequence.literal_len + sequence.match_len;
    if length > dst.len() - position {
        return Err(CodecError::DestinationTooSmall);
    }
    let (head, tail) = literals
        .split_at_checked(sequence.literal_len)
        .ok_or(CodecError::CorruptionDetected)?;
    let literal_end = position + head.len();
    // v0.6 rejects a sequence lacking this headroom even when its match fits.
    if dst.len() - literal_end < WILDCOPY_OVERLENGTH {
        return Err(CodecError::DestinationTooSmall);
    }
    dst[position..literal_end].copy_from_slice(head);
    *literals = tail;

    let mut match_dst = literal_end;
    let mut match_len = sequence.match_len;
    if sequence.offset > literal_end {
        let back = sequence.offset - literal_end;
        let start = history
            .len()
            .checked_sub(back)
            .ok_or(CodecError::CorruptionDetected)?;
        let from_history = match_len.min(back);
        dst[match_dst..match_dst + from_history]
            .copy_from_slice(&history[start..start + from_history]);
        match_dst += from_history;
        match_len -= from_history;
    }
    if match_len != 0 {
        wildcopy_match(dst, match_dst, sequence.offset, match_len)?;
    }
    Ok(length)
}

fn decompress_sequences(
    context: &mut DecodeContext,
    dst: &mut [u8],
    dst_start: usize,
    src: &[u8],
    seq_start: usize,
) -> Result<usize> {
    let (count, header_size) = decode_seq_headers(context, &src[seq_start..])?;
    context.repeat_tables = false;
    let mut literals = match &context.literal_source {
        Some(range) => &src[range.clone()],
        None => &context.literal_buffer[..context.literal_size],
    };
    let mut written = dst_start;
    if count != 0 {
        let mut bits = BitStream::new(&src[seq_start + header_size..])
            .map_err(|_| CodecError::CorruptionDetected)?;
        let (Some(ll), Some(off), Some(ml)) =
            (&context.ll_table, &context.off_table, &context.ml_table)
        else {
            return Err(CodecError::CorruptionDetected);
        };
        let mut state = SequenceState {
            ll: FseState::start(ll, &mut bits),
            off: FseState::start(off, &mut bits),
            ml: FseState::start(ml, &mut bits),
            bits,
            previous_offsets: [REP_CODE_START_VALUE; REP_INIT],
        };
        // State updates can overread after the last sequence, but not before the next one.
        for _ in 0..count {
            if state.bits.reload() == BitStreamStatus::Overflow {
                return Err(CodecError::CorruptionDetected);
            }
            let sequence = decode_sequence(&mut state);
            written += exec_sequence(dst, written, sequence, &mut literals, &context.history)?;
        }
    }
    let tail_size = copy_raw_block(&mut dst[written..], literals)?;
    Ok(written - dst_start + tail_size)
}

fn check_continuity(context: &mut DecodeContext, contiguous: bool) {
    if !contiguous {
        // Only the most recent prefix becomes the next segment's external history.
        context.history.drain(..context.prefix_start);
        context.prefix_start = context.history.len();
    }
}

fn decompress_block_internal(
    context: &mut DecodeContext,
    dst: &mut [u8],
    dst_start: usize,
    src: &[u8],
) -> Result<usize> {
    if src.len() >= BLOCK_SIZE_MAX {
        return Err(CodecError::WrongSourceSize);
    }
    let seq_start = decode_literals_block(context, src)?;
    decompress_sequences(context, dst, dst_start, src, seq_start)
}

impl DecodeContext {
    pub(crate) fn decompress_block(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        contiguous: bool,
    ) -> Result<usize> {
        check_continuity(self, contiguous);
        decompress_block_internal(self, dst, 0, src)
    }

    pub(crate) fn decompress_frame(&mut self, dst: &mut [u8], src: &[u8]) -> Result<usize> {
        if src.len() < FRAME_HEADER_SIZE_MIN + BLOCK_HEADER_SIZE {
            return Err(CodecError::WrongSourceSize);
        }
        let header_size = frame_header_size(src)?;
        if src.len() < header_size + BLOCK_HEADER_SIZE {
            return Err(CodecError::WrongSourceSize);
        }
        decode_frame_header(self, &src[..header_size])
            .map_err(|_| CodecError::CorruptionDetected)?;

        let mut remaining = &src[header_size..];
        let mut written = 0;
        loop {
            let (stored_size, properties) = get_c_block_size(remaining)?;
            let (payload, rest) = remaining[BLOCK_HEADER_SIZE..]
                .split_at_checked(stored_size)
                .ok_or(CodecError::WrongSourceSize)?;
            let decoded = match properties.block_type {
                BlockType::Compressed => decompress_block_internal(self, dst, written, payload),
                BlockType::Raw => copy_raw_block(&mut dst[written..], payload),
                BlockType::Rle => return Err(CodecError::Generic),
                BlockType::End if !rest.is_empty() => return Err(CodecError::WrongSourceSize),
                BlockType::End => return Ok(written),
            };
            // The one-shot v0.6 loop also stops on a zero-length data block.
            if stored_size == 0 {
                return Ok(written);
            }
            written += decoded?;
            remaining = rest;
        }
    }

    /// `contiguous` means the destination starts at the prepared context's logical end.
    pub(crate) fn decompress_using_prepared_dctx(
        &mut self,
        prepared: &Self,
        dst: &mut [u8],
        src: &[u8],
        contiguous: bool,
    ) -> Result<usize> {
        self.copy_from_prepared(prepared)?;
        check_continuity(self, contiguous);
        self.decompress_frame(dst, src)
    }
}

#[cfg(test)]
std::thread_local! {
    pub(super) static FAIL_NEXT_DICTIONARY_RESERVE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

fn ref_dict_content(context: &mut DecodeContext, content: &[u8]) -> Result<()> {
    let size = content.len();
    #[cfg(test)]
    let size = if FAIL_NEXT_DICTIONARY_RESERVE.replace(false) {
        usize::MAX
    } else {
        size
    };
    context.history.try_reserve(size)?;
    check_continuity(context, false);
    context.history.extend_from_slice(content);
    Ok(())
}

fn load_entropy(context: &mut DecodeContext, src: &[u8]) -> Result<usize> {
    let format_error = |error| match error {
        CodecError::AllocationFailed => error,
        _ => CodecError::CorruptedDictionary,
    };
    let (huf, mut position) =
        huf_read_dtable_x4(src, HUFF_DTABLE_CAPACITY_LOG).map_err(format_error)?;
    context.huf_table_x4 = Some(huf);
    for (table, max_symbol, max_log) in [
        (&mut context.off_table, MAX_OFF, OFF_FSE_LOG),
        (&mut context.ml_table, MAX_ML, ML_FSE_LOG),
        (&mut context.ll_table, MAX_LL, LL_FSE_LOG),
    ] {
        let (next, size) =
            read_seq_table(&src[position..], max_symbol as u8, max_log).map_err(format_error)?;
        *table = Some(next);
        position += size;
    }
    context.repeat_tables = true;
    Ok(position)
}

impl DecodeContext {
    pub(crate) fn insert_dictionary(&mut self, dictionary: &[u8]) -> Result<()> {
        let Some(formatted) = dictionary.strip_prefix(DICTIONARY_MAGIC.to_le_bytes().as_slice())
        else {
            return ref_dict_content(self, dictionary);
        };
        let entropy_size = load_entropy(self, formatted)?;
        ref_dict_content(self, &formatted[entropy_size..])
    }

    pub(crate) fn decompress_begin_using_dict(&mut self, dictionary: Option<&[u8]>) -> Result<()> {
        self.decompress_begin();
        if let Some(dictionary) = dictionary.filter(|bytes| !bytes.is_empty()) {
            self.insert_dictionary(dictionary)?;
        }
        Ok(())
    }

    pub(crate) fn decompress_using_dict(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        dictionary: Option<&[u8]>,
    ) -> Result<usize> {
        self.decompress_begin();
        if let Some(dictionary) = dictionary.filter(|bytes| !bytes.is_empty()) {
            match self.insert_dictionary(dictionary) {
                Ok(()) => {}
                // The v0.6 one-shot adapter lets the frame decide whether a dictionary is needed.
                Err(CodecError::CorruptedDictionary) => self.decompress_begin(),
                Err(error) => return Err(error),
            }
        }
        check_continuity(self, false);
        self.decompress_frame(dst, src)
    }

    pub(crate) fn decompress_dctx(&mut self, dst: &mut [u8], src: &[u8]) -> Result<usize> {
        self.decompress_using_dict(dst, src, None)
    }

    pub(crate) fn next_src_size_to_decompress(&self) -> usize {
        self.expected
    }

    pub(crate) fn decompress_continue(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        contiguous: bool,
    ) -> Result<usize> {
        if src.len() != self.expected {
            return Err(CodecError::WrongSourceSize);
        }
        if !dst.is_empty() {
            check_continuity(self, contiguous);
        }

        match self.stage {
            DecodeStage::FrameHeaderSize => {
                self.header_size = frame_header_size(src)?;
                self.header_buffer[..FRAME_HEADER_SIZE_MIN].copy_from_slice(src);
                self.expected = self.header_size - FRAME_HEADER_SIZE_MIN;
                if self.expected != 0 {
                    self.stage = DecodeStage::FrameHeader;
                    return Ok(0);
                }
            }
            DecodeStage::FrameHeader => {
                self.header_buffer[FRAME_HEADER_SIZE_MIN..self.header_size].copy_from_slice(src);
            }
            DecodeStage::BlockHeader => {
                let (size, properties) = get_c_block_size(src)?;
                self.expected = size;
                self.stage = if properties.block_type == BlockType::End {
                    DecodeStage::FrameHeaderSize
                } else {
                    DecodeStage::Block(properties.block_type)
                };
                return Ok(0);
            }
            DecodeStage::Block(block_type) => {
                let decoded = match block_type {
                    BlockType::Compressed => decompress_block_internal(self, dst, 0, src),
                    BlockType::Raw => copy_raw_block(dst, src),
                    BlockType::Rle => return Err(CodecError::Generic),
                    BlockType::End => Ok(0),
                };
                self.stage = DecodeStage::BlockHeader;
                self.expected = BLOCK_HEADER_SIZE;
                let written = decoded?;
                self.history.try_reserve(written)?;
                self.history.extend_from_slice(&dst[..written]);
                return Ok(written);
            }
        }

        let header = self.header_buffer;
        decode_frame_header(self, &header[..self.header_size])?;
        self.expected = BLOCK_HEADER_SIZE;
        self.stage = DecodeStage::BlockHeader;
        Ok(0)
    }
}

pub(crate) fn decompress(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    DecodeContext::new().decompress_dctx(dst, src)
}

pub(crate) fn find_frame_size_info_legacy(src: &[u8]) -> Result<FrameSizeInfo> {
    // Result replaces the C helper that writes error sentinels to both output fields.
    let header_size = frame_header_size(src)?;
    if mem_read_le32(src)? != MAGIC {
        return Err(CodecError::UnknownPrefix);
    }
    let mut remaining = src.get(header_size..).ok_or(CodecError::WrongSourceSize)?;
    let mut block_count = 0;
    loop {
        let (size, _) = get_c_block_size(remaining)?;
        remaining = remaining
            .get(BLOCK_HEADER_SIZE + size..)
            .ok_or(CodecError::WrongSourceSize)?;
        // The v0.6 scanner stops on any zero stored size, not just an end header.
        if size == 0 {
            return Ok(FrameSizeInfo {
                compressed_size: src.len() - remaining.len(),
                decompressed_bound: (block_count as u64)
                    .checked_mul(BLOCK_SIZE_MAX as u64)
                    .ok_or(CodecError::WrongSourceSize)?,
                block_count,
            });
        }
        block_count += 1;
    }
}

#[derive(Debug)]
enum BufferedStage {
    Init,
    LoadHeader,
    Read,
    Load,
    Flush,
}

#[derive(Debug)]
pub(crate) struct BufferedDecodeContext {
    decoder: DecodeContext,
    stage: BufferedStage,
    in_buffer: Vec<u8>,
    in_pos: usize,
    out_buffer: Vec<u8>,
    out_start: usize,
    out_end: usize,
    block_size: usize,
    header_buffer: [u8; FRAME_HEADER_SIZE_MAX],
    header_len: usize,
}

impl BufferedDecodeContext {
    pub(crate) fn new() -> Self {
        Self {
            decoder: DecodeContext::new(),
            stage: BufferedStage::Init,
            in_buffer: Vec::new(),
            in_pos: 0,
            out_buffer: Vec::new(),
            out_start: 0,
            out_end: 0,
            block_size: 0,
            header_buffer: [0; FRAME_HEADER_SIZE_MAX],
            header_len: 0,
        }
    }

    pub(crate) fn decompress_init(&mut self) -> Result<()> {
        self.reset(None)
    }

    pub(crate) fn reset(&mut self, dictionary: Option<&[u8]>) -> Result<()> {
        self.stage = BufferedStage::LoadHeader;
        self.header_len = 0;
        self.in_pos = 0;
        self.out_start = 0;
        self.out_end = 0;
        self.decoder.decompress_begin_using_dict(dictionary)
    }

    pub(crate) fn decode_step(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<StreamProgress<DecodeStatus>> {
        let mut consumed = 0;
        let mut produced = 0;
        let status = loop {
            let needed = self.decoder.next_src_size_to_decompress();
            let input = &src[consumed..];
            let written = match self.stage {
                BufferedStage::Init => return Err(CodecError::MissingInitialization),
                BufferedStage::LoadHeader => {
                    match get_frame_params(&self.header_buffer[..self.header_len])? {
                        FrameHeader::NeedMore { total } => {
                            let loaded = (total - self.header_len).min(input.len());
                            let end = self.header_len + loaded;
                            self.header_buffer[self.header_len..end]
                                .copy_from_slice(&input[..loaded]);
                            self.header_len = end;
                            consumed += loaded;
                            if end < total {
                                break DecodeStatus::InProgress {
                                    next_input_hint: total - end + BLOCK_HEADER_SIZE,
                                };
                            }
                        }
                        FrameHeader::Parsed(params) => {
                            let (first, rest) = self.header_buffer[..self.header_len]
                                .split_at(FRAME_HEADER_SIZE_MIN);
                            self.decoder.decompress_continue(&mut [], first, true)?;
                            if !rest.is_empty() {
                                self.decoder.decompress_continue(&mut [], rest, true)?;
                            }
                            check_continuity(&mut self.decoder, false);
                            let window = 1 << params.window_log;
                            self.block_size = BLOCK_SIZE_MAX.min(window);
                            if self.in_buffer.len() < self.block_size {
                                self.in_buffer
                                    .try_reserve_exact(self.block_size - self.in_buffer.len())?;
                                self.in_buffer.resize(self.block_size, 0);
                            }
                            let out_size = window + self.block_size + 2 * WILDCOPY_OVERLENGTH;
                            if self.out_buffer.len() < out_size {
                                self.out_buffer
                                    .try_reserve_exact(out_size - self.out_buffer.len())?;
                                self.out_buffer.resize(out_size, 0);
                            }
                            self.stage = BufferedStage::Read;
                        }
                    }
                    continue;
                }
                BufferedStage::Read if needed == 0 => {
                    self.stage = BufferedStage::Init;
                    break DecodeStatus::FrameFinished;
                }
                BufferedStage::Read if input.len() >= needed => {
                    consumed += needed;
                    self.decoder.decompress_continue(
                        &mut self.out_buffer[self.out_start..],
                        &input[..needed],
                        true,
                    )?
                }
                BufferedStage::Read | BufferedStage::Load => {
                    if matches!(self.stage, BufferedStage::Read) && input.is_empty() {
                        break DecodeStatus::InProgress {
                            next_input_hint: buffered_hint(needed, 0),
                        };
                    }
                    let pending = self
                        .in_buffer
                        .get_mut(self.in_pos..needed)
                        .ok_or(CodecError::CorruptionDetected)?;
                    let loaded = limit_copy(pending, input);
                    let end = self.in_pos + loaded;
                    self.in_pos = end;
                    consumed += loaded;
                    if end < needed {
                        self.stage = BufferedStage::Load;
                        break DecodeStatus::InProgress {
                            next_input_hint: buffered_hint(needed, end),
                        };
                    }
                    let written = self.decoder.decompress_continue(
                        &mut self.out_buffer[self.out_start..],
                        &self.in_buffer[..needed],
                        true,
                    )?;
                    self.in_pos = 0;
                    self.stage = BufferedStage::Read;
                    written
                }
                BufferedStage::Flush => {
                    let flushed = limit_copy(
                        &mut dst[produced..],
                        &self.out_buffer[self.out_start..self.out_end],
                    );
                    let end = self.out_start + flushed;
                    self.out_start = end;
                    produced += flushed;
                    if end < self.out_end {
                        break DecodeStatus::InProgress {
                            next_input_hint: buffered_hint(needed, 0),
                        };
                    }
                    self.stage = BufferedStage::Read;
                    if end + self.block_size > self.out_buffer.len() {
                        self.out_start = 0;
                        self.out_end = 0;
                        check_continuity(&mut self.decoder, false);
                    }
                    continue;
                }
            };
            if written != 0 {
                self.out_end = self.out_start + written;
                self.stage = BufferedStage::Flush;
            }
        };
        Ok(StreamProgress {
            consumed,
            produced,
            status,
        })
    }
}

fn limit_copy(dst: &mut [u8], src: &[u8]) -> usize {
    let len = dst.len().min(src.len());
    dst[..len].copy_from_slice(&src[..len]);
    len
}

fn buffered_hint(needed: usize, staged: usize) -> usize {
    let lookahead = if needed > BLOCK_HEADER_SIZE {
        BLOCK_HEADER_SIZE
    } else {
        0
    };
    needed + lookahead - staged
}

pub(crate) fn free_buffered_dctx(context: Option<BufferedDecodeContext>) {
    drop(context);
}

pub(crate) const fn buffered_is_error<T>(result: &Result<T>) -> bool {
    result.is_err()
}

pub(crate) fn buffered_error_name<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "No error detected",
        Err(error) => error.message(),
    }
}

pub(crate) const fn recommended_d_in_size() -> usize {
    BLOCK_SIZE_MAX + BLOCK_HEADER_SIZE
}

pub(crate) const fn recommended_d_out_size() -> usize {
    BLOCK_SIZE_MAX
}

#[cfg(test)]
mod frame_driver_tests {
    use super::*;

    // A long frame header, a two-byte raw block, then an offset-two match.
    const FRAME: &[u8] = &[
        0x26, 0xb5, 0x2f, 0xfd, 0x40, 5, 0x40, 0, 2, b'X', b'Y', 0, 0, 7, 0x80, 1, 0x54, 0, 2, 0,
        5, 0xc0, 0, 0,
    ];

    #[test]
    fn one_shot_and_frame_extent_have_distinct_trailing_input_rules() {
        let mut src = FRAME.to_vec();
        src.push(42);
        assert_eq!(
            find_frame_size_info_legacy(&src),
            Ok(FrameSizeInfo {
                compressed_size: FRAME.len(),
                decompressed_bound: 2 * BLOCK_SIZE_MAX as u64,
                block_count: 2,
            })
        );
        let mut dst = [0; 20];
        assert_eq!(decompress(&mut dst, FRAME), Ok(5));
        assert_eq!(&dst[..5], b"XYXYX");
        assert_eq!(decompress(&mut dst, &src), Err(CodecError::WrongSourceSize));
        assert_eq!(
            find_frame_size_info_legacy(&FRAME[..FRAME.len() - 1]),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn one_shot_ignores_corrupted_dictionary_but_still_checks_the_frame() {
        let mut decoder = DecodeContext::new();
        let mut dst = [0; 20];
        let malformed = DICTIONARY_MAGIC.to_le_bytes();
        assert_eq!(
            decoder.decompress_begin_using_dict(Some(&malformed)),
            Err(CodecError::CorruptedDictionary)
        );
        assert_eq!(
            decoder.decompress_using_dict(&mut dst, FRAME, Some(&malformed)),
            Ok(5)
        );
        assert_eq!(&dst[..5], b"XYXYX");

        let dictionary_frame = [&FRAME[..5], &[3], &FRAME[11..]].concat();
        assert_eq!(
            decoder.decompress_using_dict(&mut dst, &dictionary_frame, Some(b"XY")),
            Ok(3)
        );
        assert_eq!(&dst[..3], b"XYX");
        assert_eq!(
            decoder.decompress_using_dict(&mut dst, &dictionary_frame, Some(&malformed)),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn exact_requests_preserve_history_between_output_slices() {
        let mut decoder = DecodeContext::new();
        let mut dst = [0; 20];
        assert_eq!(
            decoder.decompress_continue(&mut dst, &FRAME[..4], false),
            Err(CodecError::WrongSourceSize)
        );
        let mut consumed = 0;
        let mut produced = Vec::new();
        for needed in [5, 1, 3, 2, 3, 7, 3] {
            assert_eq!(decoder.next_src_size_to_decompress(), needed);
            let end = consumed + needed;
            let written = decoder
                .decompress_continue(&mut dst, &FRAME[consumed..end], true)
                .unwrap();
            produced.extend_from_slice(&dst[..written]);
            consumed = end;
        }
        assert_eq!(decoder.next_src_size_to_decompress(), 0);
        assert_eq!(produced, b"XYXYX");
    }

    #[test]
    fn dictionary_history_is_used_and_cleared_on_reinitialization() {
        let frame = [&FRAME[..5], &[3], &FRAME[11..]].concat();
        let mut decoder = BufferedDecodeContext::new();
        let mut dst = [0; 20];
        decoder.reset(Some(b"XY")).unwrap();
        assert_eq!(
            decoder.decode_step(&frame, &mut dst),
            Ok(StreamProgress {
                consumed: frame.len(),
                produced: 3,
                status: DecodeStatus::FrameFinished,
            })
        );
        assert_eq!(&dst[..3], b"XYX");

        decoder.decompress_init().unwrap();
        assert_eq!(
            decoder.decode_step(&frame, &mut dst),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            decoder.reset(Some(&DICTIONARY_MAGIC.to_le_bytes())),
            Err(CodecError::CorruptedDictionary)
        );
    }

    #[test]
    fn buffered_decode_drains_tiny_outputs_before_leaving_the_next_frame_unread() {
        let mut decoder = BufferedDecodeContext::new();
        let mut byte = [0];
        assert_eq!(
            decoder.decode_step(FRAME, &mut byte),
            Err(CodecError::MissingInitialization)
        );
        decoder.decompress_init().unwrap();
        let mut src = FRAME.to_vec();
        src.push(42);
        let mut consumed = 0;
        let mut produced = Vec::new();
        for _ in 0..src.len() {
            let progress = decoder
                .decode_step(&src[consumed..consumed + 1], &mut byte)
                .unwrap();
            consumed += progress.consumed;
            produced.extend_from_slice(&byte[..progress.produced]);
            if progress.status == DecodeStatus::FrameFinished {
                assert_eq!(consumed, FRAME.len());
                assert_eq!(produced, b"XYXYX");
                return;
            }
        }
        panic!("buffered driver failed to finish");
    }

    #[test]
    fn buffered_decode_uses_recommended_sizes_for_a_maximum_raw_block() {
        let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
        let mut input = b"\x26\xb5\x2f\xfd\x05\x42\0\0".to_vec();
        input.extend_from_slice(&payload[..1]);
        let end_of_prefix = input.len();
        input.extend_from_slice(&payload[1..]);
        input.extend_from_slice(b"\xc0\0\0");

        let mut decoder = BufferedDecodeContext::new();
        decoder.decompress_init().unwrap();
        assert_eq!(
            decoder.decode_step(&input[..end_of_prefix], &mut []),
            Ok(StreamProgress {
                consumed: end_of_prefix,
                produced: 0,
                status: DecodeStatus::InProgress {
                    next_input_hint: recommended_d_in_size() - 1,
                },
            })
        );
        let mut output = vec![0; recommended_d_out_size()];
        assert_eq!(
            decoder.decode_step(&input[end_of_prefix..], &mut output),
            Ok(StreamProgress {
                consumed: input.len() - end_of_prefix,
                produced: payload.len(),
                status: DecodeStatus::FrameFinished,
            })
        );
        assert_eq!(output, payload);
        free_buffered_dctx(Some(decoder));
    }

    #[test]
    fn failed_staged_block_does_not_underflow_the_next_input_request() {
        let mut frame = FRAME.to_vec();
        frame[20] = 0; // Remove the sequence bitstream's end marker.
        let mut decoder = BufferedDecodeContext::new();
        decoder.decompress_init().unwrap();
        let mut dst = [0; 20];
        let progress = decoder.decode_step(&frame[..20], &mut dst).unwrap();
        assert_eq!(progress.consumed, 20);
        assert_eq!(
            decoder.decode_step(&frame[20..], &mut dst),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            decoder.decode_step(&[], &mut dst),
            Err(CodecError::CorruptionDetected)
        );

        decoder.decompress_init().unwrap();
        let progress = decoder.decode_step(FRAME, &mut dst).unwrap();
        assert_eq!(progress.status, DecodeStatus::FrameFinished);
        assert_eq!(&dst[..progress.produced], b"XYXYX");
    }
}
