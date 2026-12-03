// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) Yann Collet, Meta Platforms, Inc. and affiliates.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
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

//! Zstandard v0.5 format and entropy decoding primitives.

use zstd_core::{fse::NormalizedCounts, CodecError, Result};

pub(crate) const MAGIC: u32 = 0xFD2F_B525;
const WINDOW_LOG_MIN: u8 = 11;
const DICTIONARY_MAGIC: u32 = 0xEC30_A435;
const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;
const GIB: usize = 1 << 30;
const BLOCK_SIZE: usize = 128 * KIB;
const BLOCK_HEADER_SIZE: usize = 3;
const FRAME_HEADER_SIZE: usize = 5;

const BIT_7: u8 = 1 << 7;
const BIT_6: u8 = 1 << 6;
const BIT_5: u8 = 1 << 5;
const BIT_4: u8 = 1 << 4;
const BIT_1: u8 = 1 << 1;
const BIT_0: u8 = 1;

const MIN_MATCH: usize = 4;
const INITIAL_REPEAT_OFFSET: usize = 1;
const LITERAL_BITS: u8 = 8;
const MATCH_LENGTH_BITS: u8 = 7;
const LITERAL_LENGTH_BITS: u8 = 6;
const OFFSET_BITS: u8 = 5;
const MAX_LITERAL: u8 = u8::MAX >> (u8::BITS as u8 - LITERAL_BITS);
const MAX_MATCH_LENGTH_CODE: u8 = (1 << MATCH_LENGTH_BITS) - 1;
const MAX_LITERAL_LENGTH_CODE: u8 = (1 << LITERAL_LENGTH_BITS) - 1;
const MAX_OFFSET_CODE: u8 = (1 << OFFSET_BITS) - 1;
const MATCH_LENGTH_TABLE_LOG: u8 = 10;
const LITERAL_LENGTH_TABLE_LOG: u8 = 10;
const OFFSET_TABLE_LOG: u8 = 9;
const MAX_SEQUENCE_CODE: u8 = if MAX_LITERAL_LENGTH_CODE > MAX_MATCH_LENGTH_CODE {
    MAX_LITERAL_LENGTH_CODE
} else {
    MAX_MATCH_LENGTH_CODE
};
const HUF_TABLE_CAPACITY_LOG: u8 = 12;
const MIN_SEQUENCES_SIZE: usize = 1;
const MIN_COMPRESSED_BLOCK_SIZE: usize = 2 + MIN_SEQUENCES_SIZE;
const COPY_WIDTH: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum BlockType {
    Compressed = 0,
    Raw = 1,
    Rle = 2,
    End = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum LiteralsMode {
    Huffman = 0,
    DictionaryHuffman = 1,
    Raw = 2,
    Rle = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum FseEncoding {
    Raw = 0,
    Rle = 1,
    Static = 2,
    Dynamic = 3,
}

fn copy8(dst: &mut [u8], src: &[u8]) -> Result<()> {
    let dst = dst
        .get_mut(..COPY_WIDTH)
        .ok_or(CodecError::DestinationTooSmall)?;
    wildcopy(dst, src)
}

// The C fast path rounds up into padding; only the logical bytes are output.
fn wildcopy(dst: &mut [u8], src: &[u8]) -> Result<()> {
    dst.copy_from_slice(src.get(..dst.len()).ok_or(CodecError::CorruptionDetected)?);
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

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BitStreamStatus {
    Unfinished,
    EndOfBuffer,
    Completed,
    Overflow,
}

#[derive(Debug)]
struct BitStream<'a> {
    src: &'a [u8],
    word: usize,
    word_start: usize,
    consumed: u32,
}

impl<'a> BitStream<'a> {
    const WORD_BYTES: usize = std::mem::size_of::<usize>();

    fn new(src: &'a [u8]) -> Result<Self> {
        let last = *src.last().ok_or(CodecError::WrongSourceSize)?;
        let marker = last.checked_ilog2().ok_or(CodecError::Generic)?;
        let word_start = src.len().saturating_sub(Self::WORD_BYTES);
        let mut bytes = [0; Self::WORD_BYTES];
        let tail = &src[word_start..];
        bytes[..tail.len()].copy_from_slice(tail);
        Ok(Self {
            src,
            word: usize::from_le_bytes(bytes),
            word_start,
            consumed: 8 - marker + ((Self::WORD_BYTES - tail.len()) as u32) * 8,
        })
    }

    fn look_bits(&self, width: u8) -> usize {
        if width == 0 {
            0
        } else {
            self.look_bits_fast(width)
        }
    }

    fn look_bits_fast(&self, width: u8) -> usize {
        debug_assert!(width > 0 && u32::from(width) < usize::BITS);
        // v0.5 masks the word shift; reload reports an overrun separately.
        self.word.wrapping_shl(self.consumed) >> (usize::BITS - u32::from(width))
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
        if self.word_start == 0 {
            return if self.is_end() {
                BitStreamStatus::Completed
            } else {
                BitStreamStatus::EndOfBuffer
            };
        }

        let requested = (self.consumed / 8) as usize;
        let moved = requested.min(self.word_start);
        self.word_start -= moved;
        self.consumed -= (moved as u32) * 8;
        let bytes = &self.src[self.word_start..][..Self::WORD_BYTES];
        let mut word = [0; Self::WORD_BYTES];
        word.copy_from_slice(bytes);
        self.word = usize::from_le_bytes(word);
        if requested == moved {
            BitStreamStatus::Unfinished
        } else {
            BitStreamStatus::EndOfBuffer
        }
    }

    fn is_end(&self) -> bool {
        self.word_start == 0 && self.consumed == usize::BITS
    }
}

const FSE_MAX_MEMORY_USAGE: u8 = 14;
const FSE_DEFAULT_MEMORY_USAGE: u8 = 13;
const FSE_MAX_TABLE_LOG: u8 = FSE_MAX_MEMORY_USAGE - 2;
const FSE_DEFAULT_TABLE_LOG: u8 = FSE_DEFAULT_MEMORY_USAGE - 2;
const FSE_MIN_TABLE_LOG: u8 = 5;
const FSE_ABSOLUTE_MAX_TABLE_LOG: u8 = 15;
const FSE_MAX_SYMBOL: u8 = u8::MAX;
const _: () = assert!(FSE_MAX_TABLE_LOG <= FSE_ABSOLUTE_MAX_TABLE_LOG);

#[derive(Clone, Copy, Debug)]
struct FseEntry {
    symbol: u8,
    bits: u8,
    base: usize,
}

#[derive(Clone, Debug)]
struct FseDecodeTable {
    table_log: u8,
    fast_mode: bool,
    entries: Vec<FseEntry>,
}

fn fse_table_step(size: usize) -> usize {
    (size >> 1) + (size >> 3) + 3
}

impl FseDecodeTable {
    fn from_counts(counts: &NormalizedCounts) -> Result<Self> {
        let log = counts.table_log;
        if counts.counts.len() > usize::from(FSE_MAX_SYMBOL) + 1 {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }
        if log > FSE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        if log < FSE_MIN_TABLE_LOG {
            return Err(CodecError::Generic);
        }
        let size = 1usize << log;
        let mut slots = 0;
        let mut fast_mode = true;
        for &count in &counts.counts {
            if count < -1 {
                return Err(CodecError::Generic);
            }
            slots += usize::from(count.unsigned_abs());
            fast_mode &= count < (size / 2) as i16;
        }
        if slots != size {
            return Err(CodecError::Generic);
        }

        let mut entries = Vec::new();
        entries.try_reserve_exact(size)?;
        entries.resize(
            size,
            FseEntry {
                symbol: 0,
                bits: 0,
                base: 0,
            },
        );
        let mut next = [0; FSE_MAX_SYMBOL as usize + 1];
        let mut low_probability_start = size;
        for (symbol, &count) in counts.counts.iter().enumerate() {
            next[symbol] = usize::from(count.unsigned_abs());
            if count == -1 {
                low_probability_start -= 1;
                entries[low_probability_start].symbol = symbol as u8;
            }
        }

        let step = fse_table_step(size);
        let mask = size - 1;
        let mut position = 0;
        for (symbol, &count) in counts.counts.iter().enumerate() {
            for _ in 0..count {
                entries[position].symbol = symbol as u8;
                loop {
                    position = (position + step) & mask;
                    if position < low_probability_start {
                        break;
                    }
                }
            }
        }
        if position != 0 {
            return Err(CodecError::Generic);
        }

        for entry in &mut entries {
            let state = &mut next[usize::from(entry.symbol)];
            entry.bits = log - state.ilog2() as u8;
            entry.base = (*state << entry.bits) - size;
            *state += 1;
        }
        Ok(Self {
            table_log: log,
            fast_mode,
            entries,
        })
    }

    fn raw(width: u8) -> Result<Self> {
        if !(1..=u8::BITS as u8).contains(&width) {
            return Err(CodecError::Generic);
        }
        let mut entries = Vec::new();
        entries.try_reserve_exact(1 << width)?;
        entries.extend((0..1u16 << width).map(|symbol| FseEntry {
            symbol: symbol as u8,
            bits: width,
            base: 0,
        }));
        Ok(Self {
            table_log: width,
            fast_mode: true,
            entries,
        })
    }

    fn rle(symbol: u8) -> Result<Self> {
        let mut entries = Vec::new();
        entries.try_reserve_exact(1)?;
        entries.push(FseEntry {
            symbol,
            bits: 0,
            base: 0,
        });
        Ok(Self {
            table_log: 0,
            fast_mode: false,
            entries,
        })
    }

    fn start(&self, bits: &mut BitStream<'_>) -> FseState<'_> {
        let state = bits.read_bits(self.table_log);
        bits.reload();
        FseState { table: self, state }
    }
}

struct FseState<'a> {
    table: &'a FseDecodeTable,
    state: usize,
}

impl FseState<'_> {
    fn symbol(&self) -> u8 {
        self.table.entries[self.state].symbol
    }

    fn decode_symbol(&mut self, bits: &mut BitStream<'_>) -> u8 {
        let entry = self.table.entries[self.state];
        self.state = entry.base + bits.read_bits(entry.bits);
        entry.symbol
    }

    fn decode_symbol_fast(&mut self, bits: &mut BitStream<'_>) -> u8 {
        let entry = self.table.entries[self.state];
        self.state = entry.base + bits.read_bits_fast(entry.bits);
        entry.symbol
    }

    fn is_end(&self) -> bool {
        self.state == 0
    }
}

fn fse_read_ncount(src: &[u8], max_symbol: u8) -> Result<(NormalizedCounts, usize)> {
    if src.len() < 4 {
        return Err(CodecError::WrongSourceSize);
    }
    let table_log = (src[0] & 15) + FSE_MIN_TABLE_LOG;
    if table_log > FSE_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }

    // Lookahead is zero-padded, but a selected field must fit in the input.
    let peek = |position: usize| {
        let mut bytes = [0; 4];
        for (byte, &input) in bytes.iter_mut().zip(src.iter().skip(position / 8)) {
            *byte = input;
        }
        u32::from_le_bytes(bytes) >> (position % 8)
    };
    let max_symbol = usize::from(max_symbol);
    let mut counts = Vec::new();
    counts.try_reserve_exact(max_symbol + 1)?;
    let mut position = 4usize;
    let mut threshold = 1u32 << table_log;
    let mut remaining = threshold + 1;
    let mut previous_zero = false;

    while remaining > 1 {
        if counts.len() > max_symbol {
            return Err(CodecError::Generic);
        }
        if previous_zero {
            let mut end = counts.len();
            loop {
                let run = (peek(position) & 3) as usize;
                position += 2;
                if position.div_ceil(8) > src.len() {
                    return Err(CodecError::WrongSourceSize);
                }
                end += run;
                if end > max_symbol {
                    return Err(CodecError::MaxSymbolValueTooSmall);
                }
                if run < 3 {
                    break;
                }
            }
            counts.resize(end, 0);
        }

        let bits = peek(position);
        let cutoff = (2 * threshold - 1) - remaining;
        let low = bits & (threshold - 1);
        let width = threshold.ilog2() as usize;
        let encoded = if low < cutoff {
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
        let count = (encoded as i32 - 1) as i16;
        remaining -= u32::from(count.unsigned_abs());
        counts.push(count);
        previous_zero = count == 0;
        while remaining < threshold {
            threshold >>= 1;
        }
    }

    Ok((NormalizedCounts { table_log, counts }, position.div_ceil(8)))
}

fn fse_decompress_using_table(src: &[u8], dst: &mut [u8], table: &FseDecodeTable) -> Result<usize> {
    let mut bits = BitStream::new(src)?;
    let mut states = [table.start(&mut bits), table.start(&mut bits)];
    let mut written = 0;
    let mut turn = 0;
    loop {
        if bits.reload() == BitStreamStatus::Overflow || written == dst.len() {
            break;
        }
        let state = &mut states[turn];
        if bits.is_end() && (table.fast_mode || state.is_end()) {
            break;
        }
        dst[written] = if table.fast_mode {
            state.decode_symbol_fast(&mut bits)
        } else {
            state.decode_symbol(&mut bits)
        };
        written += 1;
        turn ^= 1;
    }

    if bits.is_end() && states.iter().all(FseState::is_end) {
        Ok(written)
    } else if written == dst.len() {
        Err(CodecError::DestinationTooSmall)
    } else {
        Err(CodecError::CorruptionDetected)
    }
}

fn fse_decompress(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (counts, header) = fse_read_ncount(src, FSE_MAX_SYMBOL)?;
    if header >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    let table = FseDecodeTable::from_counts(&counts)?;
    fse_decompress_using_table(&src[header..], dst, &table)
}

const HUF_ABSOLUTE_MAX_TABLE_LOG: u8 = 16;
const HUF_MAX_TABLE_LOG: u8 = 12;
const HUF_DEFAULT_TABLE_LOG: u8 = HUF_MAX_TABLE_LOG;
const HUF_SYMBOLS: usize = 256;
const HUF_RANKS: usize = HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1;
const _: () = assert!(HUF_MAX_TABLE_LOG <= HUF_ABSOLUTE_MAX_TABLE_LOG);

struct HufStats {
    weights: [u8; HUF_SYMBOLS],
    symbol_count: usize,
    rank_counts: [usize; HUF_RANKS],
    table_log: u8,
}

fn read_huf_stats(src: &[u8]) -> Result<(HufStats, usize)> {
    const EQUAL_WEIGHT_COUNTS: [usize; 14] = [1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128];

    let (&tag, payload) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
    let mut weights = [0; HUF_SYMBOLS];
    let (explicit_count, payload_size) = match tag {
        0..=127 => {
            let size = usize::from(tag);
            let compressed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            (
                fse_decompress(compressed, &mut weights[..HUF_SYMBOLS - 1])?,
                size,
            )
        }
        128..=241 => {
            let symbols = usize::from(tag) - 127;
            let size = symbols.div_ceil(2);
            let packed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            for (index, weight) in weights[..symbols].iter_mut().enumerate() {
                let byte = packed[index / 2];
                *weight = if index % 2 == 0 { byte >> 4 } else { byte & 15 };
            }
            (symbols, size)
        }
        _ => {
            let symbols = EQUAL_WEIGHT_COUNTS[usize::from(tag) - 242];
            weights[..symbols].fill(1);
            (symbols, 0)
        }
    };

    let mut rank_counts = [0; HUF_RANKS];
    let mut total = 0usize;
    for &weight in &weights[..explicit_count] {
        if weight >= HUF_ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::CorruptionDetected);
        }
        rank_counts[usize::from(weight)] += 1;
        total += (1usize << weight) >> 1;
    }
    let table_log = total
        .checked_ilog2()
        .map(|log| log as u8 + 1)
        .ok_or(CodecError::CorruptionDetected)?;
    if table_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::CorruptionDetected);
    }
    let rest = (1usize << table_log) - total;
    if !rest.is_power_of_two() {
        return Err(CodecError::CorruptionDetected);
    }
    let last = rest.ilog2() as u8 + 1;
    weights[explicit_count] = last;
    rank_counts[usize::from(last)] += 1;
    if rank_counts[1] < 2 || rank_counts[1] % 2 != 0 {
        return Err(CodecError::CorruptionDetected);
    }

    Ok((
        HufStats {
            weights,
            symbol_count: explicit_count + 1,
            rank_counts,
            table_log,
        },
        payload_size + 1,
    ))
}

#[derive(Clone, Copy, Debug)]
struct HufEntryX2 {
    byte: u8,
    bits: u8,
}

#[derive(Clone, Debug)]
struct HufTableX2 {
    log: u8,
    entries: Vec<HufEntryX2>,
}

impl HufTableX2 {
    fn from_stats(stats: &HufStats) -> Result<Self> {
        let mut starts = [0; HUF_RANKS];
        let mut next = 0;
        for (weight, start) in starts
            .iter_mut()
            .enumerate()
            .take(usize::from(stats.table_log) + 1)
            .skip(1)
        {
            *start = next;
            next += stats.rank_counts[weight] << (weight - 1);
        }

        let mut entries = Vec::new();
        entries.try_reserve_exact(next)?;
        entries.resize(next, HufEntryX2 { byte: 0, bits: 0 });
        for (symbol, &weight) in stats.weights[..stats.symbol_count].iter().enumerate() {
            if weight == 0 {
                continue;
            }
            let start = &mut starts[usize::from(weight)];
            let length = 1 << (weight - 1);
            entries[*start..*start + length].fill(HufEntryX2 {
                byte: symbol as u8,
                bits: stats.table_log + 1 - weight,
            });
            *start += length;
        }
        Ok(Self {
            log: stats.table_log,
            entries,
        })
    }

    fn read(src: &[u8], capacity_log: u8) -> Result<(Self, usize)> {
        let (stats, read) = read_huf_stats(src)?;
        if stats.table_log > capacity_log {
            return Err(CodecError::TableLogTooLarge);
        }
        Ok((Self::from_stats(&stats)?, read))
    }

    fn decode_symbol(&self, bits: &mut BitStream<'_>) -> u8 {
        let entry = self.entries[bits.look_bits_fast(self.log)];
        bits.skip_bits(entry.bits);
        entry.byte
    }

    fn decode_stream(&self, bits: &mut BitStream<'_>, dst: &mut [u8]) -> Result<()> {
        for byte in dst {
            if bits.reload() >= BitStreamStatus::Completed {
                return Err(CodecError::CorruptionDetected);
            }
            *byte = self.decode_symbol(bits);
        }
        if bits.is_end() {
            Ok(())
        } else {
            Err(CodecError::CorruptionDetected)
        }
    }

    fn decompress_1x(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        if dst.len() <= src.len() {
            return Err(CodecError::DestinationTooSmall);
        }
        let mut bits = BitStream::new(src)?;
        self.decode_stream(&mut bits, dst)?;
        Ok(dst.len())
    }

    fn decompress_4x(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        if src.len() < 10 {
            return Err(CodecError::CorruptionDetected);
        }
        let mut payload = &src[6..];
        let mut streams = [payload; 4];
        for (field, stream) in src[..6].chunks_exact(2).zip(&mut streams[..3]) {
            let length = usize::from(u16::from_le_bytes([field[0], field[1]]));
            let (head, tail) = payload
                .split_at_checked(length)
                .ok_or(CodecError::CorruptionDetected)?;
            *stream = head;
            payload = tail;
        }
        streams[3] = payload;
        let mut bits = [
            BitStream::new(streams[0])?,
            BitStream::new(streams[1])?,
            BitStream::new(streams[2])?,
            BitStream::new(streams[3])?,
        ];

        let size = dst.len();
        let segment = size.div_ceil(4);
        if segment * 3 > size {
            return Err(CodecError::CorruptionDetected);
        }
        let (first, rest) = dst.split_at_mut(segment);
        let (second, rest) = rest.split_at_mut(segment);
        let (third, fourth) = rest.split_at_mut(segment);
        for (output, stream) in [first, second, third, fourth].into_iter().zip(&mut bits) {
            self.decode_stream(stream, output)?;
        }
        Ok(size)
    }
}

fn decompress_huf_1x2(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (table, header) = HufTableX2::read(src, HUF_MAX_TABLE_LOG)?;
    if header >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    table.decompress_1x(&src[header..], dst)
}

fn decompress_huf_4x2(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (table, header) = HufTableX2::read(src, HUF_MAX_TABLE_LOG)?;
    if header >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    table.decompress_4x(&src[header..], dst)
}

#[derive(Clone, Copy, Debug)]
struct HufEntryX4 {
    sequence: [u8; 2],
    bits: u8,
    length: u8,
}

#[derive(Clone, Debug)]
struct HufTableX4 {
    log: u8,
    entries: Vec<HufEntryX4>,
}

impl HufTableX4 {
    fn read(src: &[u8], capacity_log: u8) -> Result<(Self, usize)> {
        if capacity_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        let (stats, read) = read_huf_stats(src)?;
        if stats.table_log > capacity_log {
            return Err(CodecError::TableLogTooLarge);
        }
        let single = HufTableX2::from_stats(&stats)?;
        let size = 1usize << capacity_log;
        let mut entries = Vec::new();
        entries.try_reserve_exact(size)?;
        // Replicate each first-symbol prefix and fill its suffix with an optional second code.
        for prefix in 0..size {
            let first = single.entries[prefix >> (capacity_log - single.log)];
            let remaining = capacity_log - first.bits;
            let suffix = prefix & ((1 << remaining) - 1);
            let next = if remaining < single.log {
                suffix << (single.log - remaining)
            } else {
                suffix >> (remaining - single.log)
            };
            let second = single.entries[next];
            entries.push(if second.bits <= remaining {
                HufEntryX4 {
                    sequence: [first.byte, second.byte],
                    bits: first.bits + second.bits,
                    length: 2,
                }
            } else {
                HufEntryX4 {
                    sequence: [first.byte, 0],
                    bits: first.bits,
                    length: 1,
                }
            });
        }
        Ok((
            Self {
                log: capacity_log,
                entries,
            },
            read,
        ))
    }

    fn decode_symbol(&self, bits: &mut BitStream<'_>) -> HufEntryX4 {
        let entry = self.entries[bits.look_bits_fast(self.log)];
        bits.skip_bits(entry.bits);
        entry
    }

    fn decode_last_symbol(&self, bits: &mut BitStream<'_>) -> u8 {
        let entry = self.entries[bits.look_bits_fast(self.log)];
        if entry.length == 1 {
            bits.skip_bits(entry.bits);
        } else if bits.consumed < usize::BITS {
            // The paired entry includes a second code, but only its first byte is needed.
            bits.skip_bits(entry.bits);
            bits.consumed = bits.consumed.min(usize::BITS);
        }
        entry.sequence[0]
    }

    // The C unroll macros select how many lookups fit between word reloads.
    const LOOKUPS_PER_RELOAD: usize = if usize::BITS == 64 {
        4
    } else if HUF_MAX_TABLE_LOG <= 12 {
        2
    } else {
        1
    };

    fn decode_stream(&self, bits: &mut BitStream<'_>, dst: &mut [u8]) {
        let mut written = 0;
        while bits.reload() == BitStreamStatus::Unfinished && dst.len() - written >= 8 {
            for _ in 0..Self::LOOKUPS_PER_RELOAD {
                let entry = self.decode_symbol(bits);
                let len = usize::from(entry.length);
                dst[written..written + len].copy_from_slice(&entry.sequence[..len]);
                written += len;
            }
        }

        while bits.reload() == BitStreamStatus::Unfinished && dst.len() - written >= 2 {
            let entry = self.decode_symbol(bits);
            let len = usize::from(entry.length);
            dst[written..written + len].copy_from_slice(&entry.sequence[..len]);
            written += len;
        }

        while dst.len() - written >= 2 {
            let entry = self.decode_symbol(bits);
            let len = usize::from(entry.length);
            dst[written..written + len].copy_from_slice(&entry.sequence[..len]);
            written += len;
        }
        if written < dst.len() {
            dst[written] = self.decode_last_symbol(bits);
        }
    }

    fn decompress_1x(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        let mut bits = BitStream::new(src)?;
        self.decode_stream(&mut bits, dst);
        if !bits.is_end() {
            return Err(CodecError::CorruptionDetected);
        }
        Ok(dst.len())
    }

    fn decompress_4x(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        if src.len() < 10 {
            return Err(CodecError::CorruptionDetected);
        }
        let mut payload = &src[6..];
        let mut streams = [payload; 4];
        for (field, stream) in src[..6].chunks_exact(2).zip(&mut streams[..3]) {
            let length = usize::from(u16::from_le_bytes([field[0], field[1]]));
            let (head, tail) = payload
                .split_at_checked(length)
                .ok_or(CodecError::CorruptionDetected)?;
            *stream = head;
            payload = tail;
        }
        streams[3] = payload;
        let mut bits = [
            BitStream::new(streams[0])?,
            BitStream::new(streams[1])?,
            BitStream::new(streams[2])?,
            BitStream::new(streams[3])?,
        ];

        let size = dst.len();
        let segment = size.div_ceil(4);
        if segment * 3 > size {
            return Err(CodecError::CorruptionDetected);
        }
        let (first, rest) = dst.split_at_mut(segment);
        let (second, rest) = rest.split_at_mut(segment);
        let (third, fourth) = rest.split_at_mut(segment);
        let mut outputs = [first, second, third, fourth];
        loop {
            // Reload all four streams even when one has already reached its tail.
            let statuses = bits.each_mut().map(BitStream::reload);
            if statuses != [BitStreamStatus::Unfinished; 4] || outputs[3].len() < 8 {
                break;
            }
            for _ in 0..Self::LOOKUPS_PER_RELOAD {
                for (stream, output) in bits.iter_mut().zip(&mut outputs) {
                    let entry = self.decode_symbol(stream);
                    let len = usize::from(entry.length);
                    let (head, tail) = std::mem::take(output)
                        .split_at_mut_checked(len)
                        .ok_or(CodecError::CorruptionDetected)?;
                    head.copy_from_slice(&entry.sequence[..len]);
                    *output = tail;
                }
            }
        }

        for (stream, output) in bits.iter_mut().zip(outputs) {
            self.decode_stream(stream, output);
        }
        if !bits.iter().all(BitStream::is_end) {
            return Err(CodecError::CorruptionDetected);
        }
        Ok(size)
    }
}

fn decompress_huf_1x4(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (table, header) = HufTableX4::read(src, HUF_MAX_TABLE_LOG)?;
    if header >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    table.decompress_1x(&src[header..], dst)
}

fn decompress_huf_4x4(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (table, header) = HufTableX4::read(src, HUF_MAX_TABLE_LOG)?;
    if header >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    table.decompress_4x(&src[header..], dst)
}

#[derive(Clone, Copy)]
struct AlgoTime {
    table_time: u32,
    decode_256_time: u32,
}

const HUF_ALGO_TIME: [[AlgoTime; 3]; 16] = {
    const fn time(table_time: u32, decode_256_time: u32) -> AlgoTime {
        AlgoTime {
            table_time,
            decode_256_time,
        }
    }
    [
        [time(0, 0), time(1, 1), time(2, 2)],
        [time(0, 0), time(1, 1), time(2, 2)],
        [time(38, 130), time(1313, 74), time(2151, 38)],
        [time(448, 128), time(1353, 74), time(2238, 41)],
        [time(556, 128), time(1353, 74), time(2238, 47)],
        [time(714, 128), time(1418, 74), time(2436, 53)],
        [time(883, 128), time(1437, 74), time(2464, 61)],
        [time(897, 128), time(1515, 75), time(2622, 68)],
        [time(926, 128), time(1613, 75), time(2730, 75)],
        [time(947, 128), time(1729, 77), time(3359, 77)],
        [time(1107, 128), time(2083, 81), time(4006, 84)],
        [time(1177, 128), time(2379, 87), time(4785, 88)],
        [time(1242, 128), time(2415, 93), time(5155, 84)],
        [time(1349, 128), time(2644, 106), time(5260, 106)],
        [time(1455, 128), time(2422, 124), time(4174, 124)],
        [time(722, 128), time(1891, 145), time(1936, 146)],
    ]
};

type HuffmanDecoder = fn(&[u8], &mut [u8]) -> Result<usize>;

fn decompress_huf(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    const DECODERS: [HuffmanDecoder; 2] = [decompress_huf_4x2, decompress_huf_4x4];

    if dst.is_empty() {
        return Err(CodecError::DestinationTooSmall);
    }
    if src.len() >= dst.len() {
        return Err(CodecError::CorruptionDetected);
    }
    if let [byte] = src {
        dst.fill(*byte);
        return Ok(dst.len());
    }

    let q = src.len().wrapping_mul(16) / dst.len();
    let blocks = (dst.len() >> 8) as u32;
    let mut time = HUF_ALGO_TIME[q].map(|algo| {
        algo.table_time
            .wrapping_add(algo.decode_256_time.wrapping_mul(blocks))
    });
    time[1] = time[1].wrapping_add(time[1] >> 4);
    time[2] = time[2].wrapping_add(time[2] >> 3);
    DECODERS[usize::from(time[1] < time[0])](src, dst)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BlockProperties {
    block_type: BlockType,
    original_size: usize,
}

fn copy4(dst: &mut [u8], src: &[u8]) -> Result<()> {
    let dst = dst.get_mut(..4).ok_or(CodecError::DestinationTooSmall)?;
    wildcopy(dst, src)
}

fn is_error<T>(result: &Result<T>) -> bool {
    result.is_err()
}

fn get_error_name<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "No error detected",
        Err(error) => error.message(),
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Strategy {
    #[default]
    Fast,
    Greedy,
    Lazy,
    Lazy2,
    BtLazy2,
    Opt,
    BtOpt,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Parameters {
    src_size: u64,
    pub(crate) window_log: u8,
    content_log: u32,
    hash_log: u32,
    search_log: u32,
    search_length: u32,
    target_length: u32,
    strategy: Strategy,
}

pub(crate) enum FrameParams {
    NeedMore { total: usize },
    Parsed(Parameters),
}

pub(crate) fn get_frame_params(src: &[u8]) -> Result<FrameParams> {
    let Some(header) = src.first_chunk::<FRAME_HEADER_SIZE>() else {
        return Ok(FrameParams::NeedMore {
            total: FRAME_HEADER_SIZE,
        });
    };
    if header[..4] != MAGIC.to_le_bytes() {
        return Err(CodecError::UnknownPrefix);
    }
    let descriptor = header[4];
    if descriptor >> 4 != 0 {
        return Err(CodecError::UnsupportedFrameParameter);
    }
    Ok(FrameParams::Parsed(Parameters {
        window_log: WINDOW_LOG_MIN + (descriptor & 15),
        ..Parameters::default()
    }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DecodeStage {
    GetFrameHeaderSize,
    DecodeFrameHeader,
    DecodeBlockHeader,
    DecompressBlock,
}

#[derive(Clone, Debug)]
pub(crate) struct DecoderContext {
    ll_table: Option<FseDecodeTable>,
    off_table: Option<FseDecodeTable>,
    ml_table: Option<FseDecodeTable>,
    huf_table_x4: Option<HufTableX4>,
    // Owned history replaces the C dictionary and previous-output pointer ranges.
    dictionary: Vec<u8>,
    history: Vec<u8>,
    expected: usize,
    header_size: usize,
    params: Parameters,
    block_type: BlockType,
    stage: DecodeStage,
    static_tables: bool,
    // Literal bytes and length are tracked together, without padded scratch or a self-pointer.
    literals: Vec<u8>,
    header: [u8; FRAME_HEADER_SIZE],
}

impl Default for DecoderContext {
    fn default() -> Self {
        Self {
            ll_table: None,
            off_table: None,
            ml_table: None,
            huf_table_x4: None,
            dictionary: Vec::new(),
            history: Vec::new(),
            expected: FRAME_HEADER_SIZE,
            header_size: 0,
            params: Parameters::default(),
            block_type: BlockType::End,
            stage: DecodeStage::GetFrameHeaderSize,
            static_tables: false,
            literals: Vec::new(),
            header: [0; FRAME_HEADER_SIZE],
        }
    }
}

impl DecoderContext {
    fn copy_prepared_from(&mut self, prepared: &Self) {
        self.ll_table.clone_from(&prepared.ll_table);
        self.off_table.clone_from(&prepared.off_table);
        self.ml_table.clone_from(&prepared.ml_table);
        self.huf_table_x4.clone_from(&prepared.huf_table_x4);
        self.dictionary.clone_from(&prepared.dictionary);
        self.history.clone_from(&prepared.history);
        self.expected = prepared.expected;
        self.header_size = prepared.header_size;
        self.params = prepared.params;
        self.block_type = prepared.block_type;
        self.stage = prepared.stage;
        self.static_tables = prepared.static_tables;
        self.literals.clear();
    }

    fn next_src_size(&self) -> usize {
        self.expected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcopy_match_expands_short_and_wide_overlaps_without_padding() {
        let mut short = *b"abc..........!";
        assert_eq!(wildcopy_match(&mut short, 3, 3, 10), Ok(()));
        assert_eq!(&short, b"abcabcabcabca!");

        let mut wide = *b"abcdefgh..........!";
        assert_eq!(wildcopy_match(&mut wide, 8, 8, 10), Ok(()));
        assert_eq!(&wide, b"abcdefghabcdefghab!");
    }

    #[test]
    fn wildcopy_match_rejects_bad_history_and_destination_before_writing() {
        let mut output = *b"abc.";
        for offset in [0, 4] {
            assert_eq!(
                wildcopy_match(&mut output, 3, offset, 1),
                Err(CodecError::CorruptionDetected)
            );
        }
        for len in [2, usize::MAX] {
            assert_eq!(
                wildcopy_match(&mut output, 3, 1, len),
                Err(CodecError::DestinationTooSmall)
            );
        }
        assert_eq!(&output, b"abc.");
    }

    #[test]
    fn reverse_stream_refills_from_the_tail_and_rejects_missing_marker() {
        let mut payload = [0; 2 * BitStream::WORD_BYTES + 1];
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte = index as u8 + 1;
        }
        let last = payload.len() - 1;
        payload[last] = 0b110;
        let mut bits = BitStream::new(&payload).unwrap();
        assert_eq!(bits.read_bits(2), 0b10);
        for &byte in payload[..last].iter().rev() {
            assert_ne!(bits.reload(), BitStreamStatus::Overflow);
            assert_eq!(bits.read_bits(8), usize::from(byte));
        }
        assert_eq!(bits.reload(), BitStreamStatus::Completed);
        bits.skip_bits(1);
        assert_eq!(bits.reload(), BitStreamStatus::Overflow);
        assert!(matches!(BitStream::new(&[0]), Err(CodecError::Generic)));
    }

    #[test]
    fn legacy_fse_interleaves_states_until_both_return_to_zero() {
        let compressed = [0x10, 0x3f, 0x8c, 0x11];
        let (counts, header) = fse_read_ncount(&compressed, FSE_MAX_SYMBOL).unwrap();
        assert_eq!(header, 2);
        assert_eq!(counts.counts, [16, 16]);
        let mut decoded = [0; 4];
        assert_eq!(fse_decompress(&compressed, &mut decoded), Ok(2));
        assert_eq!(decoded[..2], [1, 1]);
        assert_eq!(
            fse_decompress(&compressed, &mut decoded[..1]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            fse_decompress(&compressed[..3], &mut decoded),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn legacy_fse_tables_cover_sparse_counts_raw_symbols_and_rle() {
        let header = [0x10, 0x16, 0xfc, 0x00];
        let (counts, used) = fse_read_ncount(&header, 7).unwrap();
        assert_eq!(used, 3);
        assert_eq!(counts.counts, [0, 0, 0, 0, 0, 0, -1, 31]);
        assert!(matches!(
            fse_read_ncount(&header, 5),
            Err(CodecError::MaxSymbolValueTooSmall)
        ));
        let sparse = FseDecodeTable::from_counts(&counts).unwrap();
        let mut bits = BitStream::new(&[0x3f]).unwrap();
        let state = sparse.start(&mut bits);
        assert_eq!(state.symbol(), 6);
        assert_eq!(bits.reload(), BitStreamStatus::Completed);

        let raw = FseDecodeTable::raw(2).unwrap();
        let mut decoded = [0; 2];
        assert_eq!(
            fse_decompress_using_table(&[0x60, 1], &mut decoded, &raw),
            Ok(2)
        );
        assert_eq!(decoded, [1, 2]);

        let rle = FseDecodeTable::rle(7).unwrap();
        let mut bits = BitStream::new(&[1]).unwrap();
        let mut state = rle.start(&mut bits);
        assert_eq!(state.decode_symbol(&mut bits), 7);
        assert!(state.is_end() && bits.is_end());
    }

    #[test]
    fn legacy_huffman_headers_infer_the_last_weight_in_all_three_modes() {
        for header in [&[129, 0x11][..], &[4, 0x10, 0x3f, 0x8c, 0x11]] {
            let (stats, read) = read_huf_stats(header).unwrap();
            assert_eq!(read, header.len());
            assert_eq!(&stats.weights[..stats.symbol_count], &[1, 1, 2]);
        }
        let (stats, read) = read_huf_stats(&[244]).unwrap();
        assert_eq!(read, 1);
        assert_eq!(&stats.weights[..stats.symbol_count], &[1; 4]);
        assert!(matches!(
            read_huf_stats(&[129]),
            Err(CodecError::WrongSourceSize)
        ));
    }

    #[test]
    fn huffman_decodes_one_and_four_streams_and_checks_each_tail() {
        let mut output = [0; 8];
        assert_eq!(decompress_huf_1x2(&[242, 0x6a], &mut output[..6]), Ok(6));
        assert_eq!(output[..6], [1, 0, 1, 0, 1, 0]);

        let mut frame = [242, 1, 0, 1, 0, 1, 0, 0b110, 0b101, 0b111, 0b100];
        assert_eq!(decompress_huf_4x2(&frame, &mut output), Ok(8));
        assert_eq!(output, [1, 0, 0, 1, 1, 1, 0, 0]);
        frame[8] = 0b10;
        assert_eq!(
            decompress_huf_4x2(&frame, &mut output),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn paired_huffman_lookup_consumes_only_codes_that_fit() {
        let (table, header) = HufTableX4::read(&[129, 0x11], 3).unwrap();
        assert_eq!(header, 2);
        let mut bits = BitStream::new(&[0b1101]).unwrap();
        let pair = table.decode_symbol(&mut bits);
        assert_eq!(pair.length, 2);
        assert_eq!(pair.sequence, [2, 1]);
        assert!(bits.is_end());

        let (table, _) = HufTableX4::read(&[129, 0x11], 2).unwrap();
        let mut bits = BitStream::new(&[0b100]).unwrap();
        let single = table.decode_symbol(&mut bits);
        assert_eq!(single.length, 1);
        assert_eq!(single.sequence[0], 0);
        assert!(bits.is_end());
    }

    #[test]
    fn paired_huffman_tail_emits_only_the_remaining_byte() {
        let mut output = [0; 3];
        assert_eq!(decompress_huf_1x4(&[242, 0b1101], &mut output), Ok(3));
        assert_eq!(output, [1, 0, 1]);
        assert_eq!(
            decompress_huf_1x4(&[242, 0b111101], &mut output),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            decompress_huf_1x4(&[242], &mut output),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn paired_huffman_four_streams_refill_and_validate_independently() {
        let mut src = [0xff; 43];
        src[..7].copy_from_slice(&[242, 9, 0, 9, 0, 9, 0]);
        for marker in [15, 24, 33, 42] {
            src[marker] = 3;
        }
        let mut output = [0; 260];
        assert_eq!(decompress_huf_4x4(&src, &mut output), Ok(260));
        assert_eq!(output, [1; 260]);
        assert_eq!(decompress_huf(&src, &mut output), Ok(260));
        src[42] = 15;
        assert_eq!(
            decompress_huf_4x4(&src, &mut output),
            Err(CodecError::CorruptionDetected)
        );
        src[1] = 100;
        assert_eq!(
            decompress_huf_4x4(&src, &mut output),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn paired_huffman_preserves_stream_order_with_unequal_lengths() {
        // Header encodes 0 = 00, 1 = 01, 2 = 1. Stream four has a shorter output segment.
        let src = [
            129, 0x11, 2, 0, 1, 0, 2, 0, 0, 0x40, 0xff, 0x55, 0x55, 0x34, 0x06,
        ];
        let expected = [
            0, 0, 0, 0, 0, 0, 0, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 2, 0, 1, 2, 1, 0,
        ];
        let mut output = [0xff; 27];
        assert_eq!(decompress_huf_4x4(&src, &mut output), Ok(expected.len()));
        assert_eq!(output, expected);

        output.fill(0xff);
        assert_eq!(decompress_huf(&src, &mut output), Ok(expected.len()));
        assert_eq!(output, expected);
    }

    #[test]
    fn huffman_selector_validates_sizes_before_expanding_rle() {
        let mut output = [0xff; 4];
        assert_eq!(
            decompress_huf(&[7], &mut output[..0]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            decompress_huf(&[7], &mut output[..1]),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(output, [0xff; 4]);
        assert_eq!(decompress_huf(&[7], &mut output), Ok(4));
        assert_eq!(output, [7; 4]);
    }

    #[test]
    fn legacy_frame_params_distinguish_incomplete_and_invalid_headers() {
        let header = [0x25, 0xb5, 0x2f, 0xfd, 15];
        assert!(matches!(
            get_frame_params(&header[..4]),
            Ok(FrameParams::NeedMore { total: 5 })
        ));
        assert!(matches!(
            get_frame_params(&header),
            Ok(FrameParams::Parsed(Parameters { window_log: 26, .. }))
        ));
        assert!(matches!(
            get_frame_params(&[0x25, 0xb5, 0x2f, 0xfd, 16]),
            Err(CodecError::UnsupportedFrameParameter)
        ));
        assert!(matches!(
            get_frame_params(&[0x26, 0xb5, 0x2f, 0xfd, 15]),
            Err(CodecError::UnknownPrefix)
        ));
    }
}
