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

use zstd_core::{CodecError, Result};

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
