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

use crate::FrameSizeInfo;
use zstd_core::{fse::NormalizedCounts, CodecError, DecodeStatus, Result, StreamProgress};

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
        for (field, stream) in src[..6].as_chunks::<2>().0.iter().zip(&mut streams[..3]) {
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
        for (field, stream) in src[..6].as_chunks::<2>().0.iter().zip(&mut streams[..3]) {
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
    pub(crate) const fn size_of() -> usize {
        std::mem::size_of::<Self>()
    }

    pub(crate) fn decompress_begin(&mut self) {
        self.expected = FRAME_HEADER_SIZE;
        self.stage = DecodeStage::GetFrameHeaderSize;
        self.dictionary.clear();
        self.history.clear();
        self.huf_table_x4 = None;
        self.static_tables = false;
    }

    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn free(self) {
        drop(self);
    }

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

    fn decode_frame_header_part1(&mut self, src: &[u8]) -> Result<usize> {
        if src.len() != FRAME_HEADER_SIZE {
            return Err(CodecError::WrongSourceSize);
        }
        if src[..4] != MAGIC.to_le_bytes() {
            return Err(CodecError::UnknownPrefix);
        }
        self.header_size = FRAME_HEADER_SIZE;
        Ok(self.header_size)
    }

    fn decode_frame_header_part2(&mut self, src: &[u8]) -> Result<()> {
        if src.len() != self.header_size {
            return Err(CodecError::WrongSourceSize);
        }
        let FrameParams::Parsed(params) = get_frame_params(src)? else {
            return Err(CodecError::WrongSourceSize);
        };
        if usize::BITS == 32 && params.window_log > 25 {
            return Err(CodecError::UnsupportedFrameParameter);
        }
        self.params = params;
        Ok(())
    }

    fn check_continuity(&mut self, continues_prefix: bool) {
        if !continues_prefix {
            // A discontinuity retains only the immediately preceding prefix.
            std::mem::swap(&mut self.dictionary, &mut self.history);
            self.history.clear();
        }
    }

    fn decompress_block_internal(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        output_prefix: &[u8],
    ) -> Result<usize> {
        if src.len() >= BLOCK_SIZE {
            return Err(CodecError::WrongSourceSize);
        }
        let (literals, literal_size) = decode_literals_block(
            src,
            &mut self.literals,
            self.huf_table_x4.as_ref(),
            self.static_tables,
        )?;
        decompress_sequences(
            &src[literal_size..],
            dst,
            literals,
            [&self.dictionary, &self.history, output_prefix],
            [&mut self.ll_table, &mut self.off_table, &mut self.ml_table],
            self.static_tables,
        )
    }

    pub(crate) fn decompress_block(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        continues_prefix: bool,
    ) -> Result<usize> {
        self.check_continuity(continues_prefix);
        self.decompress_block_internal(src, dst, &[])
    }

    pub(crate) fn decompress_continue_dctx(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        if src.len() < FRAME_HEADER_SIZE + BLOCK_HEADER_SIZE {
            return Err(CodecError::WrongSourceSize);
        }
        let header_size = self.decode_frame_header_part1(&src[..FRAME_HEADER_SIZE])?;
        self.decode_frame_header_part2(&src[..header_size])?;
        let mut src = &src[header_size..];
        let mut written = 0;
        loop {
            let (payload_size, properties) = get_c_block_size(src)?;
            src = &src[BLOCK_HEADER_SIZE..];
            let (payload, rest) = src
                .split_at_checked(payload_size)
                .ok_or(CodecError::WrongSourceSize)?;
            match properties.block_type {
                BlockType::End => {
                    return if rest.is_empty() {
                        Ok(written)
                    } else {
                        Err(CodecError::WrongSourceSize)
                    };
                }
                // The C loop stops on a zero stored size before checking the decode result.
                BlockType::Compressed | BlockType::Raw if payload.is_empty() => return Ok(written),
                BlockType::Compressed => {
                    let (prefix, output) = dst.split_at_mut(written);
                    written += self.decompress_block_internal(payload, output, prefix)?;
                }
                BlockType::Raw => written += copy_raw_block(payload, &mut dst[written..])?,
                BlockType::Rle => return Err(CodecError::Generic),
            }
            src = rest;
        }
    }

    pub(crate) fn decompress_using_prepared_dctx(
        &mut self,
        prepared: &Self,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<usize> {
        self.copy_prepared_from(prepared);
        self.check_continuity(false);
        self.decompress_continue_dctx(src, dst)
    }

    pub(crate) fn next_src_size(&self) -> usize {
        self.expected
    }

    pub(crate) fn decompress_continue(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        continues_prefix: bool,
    ) -> Result<usize> {
        if src.len() != self.expected {
            return Err(CodecError::WrongSourceSize);
        }
        self.check_continuity(continues_prefix);

        match self.stage {
            DecodeStage::GetFrameHeaderSize | DecodeStage::DecodeFrameHeader => {
                if self.stage == DecodeStage::GetFrameHeaderSize {
                    let size = self.decode_frame_header_part1(src)?;
                    self.header.copy_from_slice(src);
                    if size > FRAME_HEADER_SIZE {
                        return Err(CodecError::Generic);
                    }
                    self.expected = 0;
                }
                let header = self.header;
                self.decode_frame_header_part2(&header[..self.header_size])?;
                self.expected = BLOCK_HEADER_SIZE;
                self.stage = DecodeStage::DecodeBlockHeader;
                Ok(0)
            }
            DecodeStage::DecodeBlockHeader => {
                let (size, properties) = get_c_block_size(src)?;
                if properties.block_type == BlockType::End {
                    self.expected = 0;
                    self.stage = DecodeStage::GetFrameHeaderSize;
                } else {
                    self.expected = size;
                    self.block_type = properties.block_type;
                    self.stage = DecodeStage::DecompressBlock;
                }
                Ok(0)
            }
            DecodeStage::DecompressBlock => {
                let decoded = match self.block_type {
                    BlockType::Compressed => self.decompress_block_internal(src, dst, &[]),
                    BlockType::Raw => copy_raw_block(src, dst),
                    BlockType::Rle => return Err(CodecError::Generic),
                    BlockType::End => Ok(0),
                };
                self.stage = DecodeStage::DecodeBlockHeader;
                self.expected = BLOCK_HEADER_SIZE;
                let written = decoded?;
                self.history.try_reserve(written)?;
                self.history.extend_from_slice(&dst[..written]);
                Ok(written)
            }
        }
    }

    pub(crate) fn decompress_begin_using_dict(&mut self, dictionary: Option<&[u8]>) -> Result<()> {
        self.decompress_begin();
        if let Some(dictionary) = dictionary.filter(|bytes| !bytes.is_empty()) {
            self.insert_dictionary(dictionary)
                .map_err(|error| map_decode_error(error, CodecError::CorruptedDictionary))?;
        }
        Ok(())
    }

    pub(crate) fn decompress_using_dict(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: Option<&[u8]>,
    ) -> Result<usize> {
        match self.decompress_begin_using_dict(dictionary) {
            // The v0.5 one-shot wrapper ignores dictionary parse errors; streaming init does not.
            Ok(()) | Err(CodecError::CorruptedDictionary) => {}
            Err(error) => return Err(error),
        }
        self.check_continuity(false);
        self.decompress_continue_dctx(src, dst)
    }

    pub(crate) fn decompress_dctx(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        self.decompress_using_dict(src, dst, None)
    }

    fn ref_dict_content(&mut self, content: &[u8]) -> Result<()> {
        self.check_continuity(false);
        self.history.try_reserve_exact(content.len())?;
        self.history.extend_from_slice(content);
        Ok(())
    }

    fn load_entropy(&mut self, src: &[u8]) -> Result<usize> {
        let dictionary_error = |error| map_decode_error(error, CodecError::CorruptedDictionary);
        let (huf, huf_size) =
            HufTableX4::read(src, HUF_TABLE_CAPACITY_LOG).map_err(dictionary_error)?;
        self.huf_table_x4 = Some(huf);
        let mut remaining = &src[huf_size..];
        for (table, max_symbol, max_log) in [
            (&mut self.off_table, MAX_OFFSET_CODE, OFFSET_TABLE_LOG),
            (
                &mut self.ml_table,
                MAX_MATCH_LENGTH_CODE,
                MATCH_LENGTH_TABLE_LOG,
            ),
            (
                &mut self.ll_table,
                MAX_LITERAL_LENGTH_CODE,
                LITERAL_LENGTH_TABLE_LOG,
            ),
        ] {
            let (decoded, size) =
                read_sequence_table(remaining, max_symbol, max_log).map_err(dictionary_error)?;
            *table = Some(decoded);
            remaining = &remaining[size..];
        }
        self.static_tables = true;
        Ok(src.len() - remaining.len())
    }

    pub(crate) fn insert_dictionary(&mut self, dictionary: &[u8]) -> Result<()> {
        if let Some(formatted) = dictionary.strip_prefix(DICTIONARY_MAGIC.to_le_bytes().as_slice())
        {
            let entropy_size = self.load_entropy(formatted)?;
            self.ref_dict_content(&formatted[entropy_size..])
        } else {
            self.ref_dict_content(dictionary)
        }
    }
}

fn get_c_block_size(src: &[u8]) -> Result<(usize, BlockProperties)> {
    let &[first, middle, last] = src
        .first_chunk::<BLOCK_HEADER_SIZE>()
        .ok_or(CodecError::WrongSourceSize)?;
    let size = (usize::from(first & 7) << 16) | (usize::from(middle) << 8) | usize::from(last);
    let (payload_size, block_type, original_size) = match first >> 6 {
        0 => (size, BlockType::Compressed, 0),
        1 => (size, BlockType::Raw, 0),
        2 => (1, BlockType::Rle, size),
        _ => (0, BlockType::End, 0),
    };
    Ok((
        payload_size,
        BlockProperties {
            block_type,
            original_size,
        },
    ))
}

fn copy_raw_block(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    dst.get_mut(..src.len())
        .ok_or(CodecError::DestinationTooSmall)?
        .copy_from_slice(src);
    Ok(src.len())
}

fn decode_literals_block<'a>(
    src: &'a [u8],
    scratch: &'a mut Vec<u8>,
    dictionary_table: Option<&HufTableX4>,
    static_tables: bool,
) -> Result<(&'a [u8], usize)> {
    let &[first, second, third] = src
        .first_chunk::<MIN_COMPRESSED_BLOCK_SIZE>()
        .ok_or(CodecError::CorruptionDetected)?;
    let [first, second, third] = [first, second, third].map(usize::from);
    let size_code = (first >> 4) & 3;
    let mode = match first >> 6 {
        0 => LiteralsMode::Huffman,
        1 => LiteralsMode::DictionaryHuffman,
        2 => LiteralsMode::Raw,
        _ => LiteralsMode::Rle,
    };
    match mode {
        LiteralsMode::Huffman | LiteralsMode::DictionaryHuffman => {
            let prepared_table = if mode == LiteralsMode::DictionaryHuffman {
                if size_code != 1 {
                    return Err(CodecError::CorruptionDetected);
                }
                Some(
                    dictionary_table
                        .filter(|_| static_tables)
                        .ok_or(CodecError::CorruptedDictionary)?,
                )
            } else {
                if src.len() < 5 {
                    return Err(CodecError::CorruptionDetected);
                }
                None
            };
            let (header_size, literal_size, compressed_size) = match size_code {
                0 | 1 => (
                    3,
                    ((first & 15) << 6) | (second >> 2),
                    ((second & 3) << 8) | third,
                ),
                2 => (
                    4,
                    ((first & 15) << 10) | (second << 2) | (third >> 6),
                    ((third & 63) << 8) | usize::from(src[3]),
                ),
                _ => (
                    5,
                    ((first & 15) << 14) | (second << 6) | (third >> 2),
                    ((third & 3) << 16) | (usize::from(src[3]) << 8) | usize::from(src[4]),
                ),
            };
            let end = header_size + compressed_size;
            let payload = src
                .get(header_size..end)
                .filter(|_| literal_size <= BLOCK_SIZE)
                .ok_or(CodecError::CorruptionDetected)?;
            scratch.clear();
            scratch.try_reserve_exact(literal_size)?;
            scratch.resize(literal_size, 0);
            let decoded = match prepared_table {
                Some(table) => table.decompress_1x(payload, scratch),
                None if size_code == 1 => decompress_huf_1x2(payload, scratch),
                None => decompress_huf(payload, scratch),
            };
            decoded.map_err(|error| map_decode_error(error, CodecError::CorruptionDetected))?;
            Ok((scratch, end))
        }
        LiteralsMode::Raw | LiteralsMode::Rle => {
            let (header_size, literal_size) = match size_code {
                0 | 1 => (1, first & 31),
                2 => (2, ((first & 15) << 8) | second),
                _ => (3, ((first & 15) << 16) | (second << 8) | third),
            };
            if mode == LiteralsMode::Raw {
                let end = header_size + literal_size;
                let literals = src
                    .get(header_size..end)
                    .ok_or(CodecError::CorruptionDetected)?;
                return Ok((literals, end));
            }
            let byte = *src
                .get(header_size)
                .filter(|_| literal_size <= BLOCK_SIZE)
                .ok_or(CodecError::CorruptionDetected)?;
            scratch.clear();
            scratch.try_reserve_exact(literal_size)?;
            scratch.resize(literal_size, byte);
            Ok((scratch, header_size + 1))
        }
    }
}

fn map_decode_error(error: CodecError, format_error: CodecError) -> CodecError {
    match error {
        CodecError::AllocationFailed => error,
        _ => format_error,
    }
}

struct SequenceHeaders<'a> {
    count: usize,
    dumps: std::ops::Range<usize>,
    bitstream: &'a [u8],
}

fn read_sequence_table(
    src: &[u8],
    max_symbol: u8,
    max_table_log: u8,
) -> Result<(FseDecodeTable, usize)> {
    let (counts, size) = fse_read_ncount(src, max_symbol)
        .map_err(|error| map_decode_error(error, CodecError::Generic))?;
    if counts.table_log > max_table_log {
        return Err(CodecError::CorruptionDetected);
    }
    Ok((FseDecodeTable::from_counts(&counts)?, size))
}

fn decode_seq_headers<'a>(
    src: &'a [u8],
    tables: [&mut Option<FseDecodeTable>; 3],
    static_tables: bool,
) -> Result<SequenceHeaders<'a>> {
    let count = usize::from(*src.first().ok_or(CodecError::WrongSourceSize)?);
    if count == 0 {
        return Ok(SequenceHeaders {
            count,
            dumps: 1..1,
            bitstream: &src[1..],
        });
    }
    let (count, count_size) = if count >= 128 {
        let low = *src.get(1).ok_or(CodecError::WrongSourceSize)?;
        (((count - 128) << 8) | usize::from(low), 2)
    } else {
        (count, 1)
    };
    let &[modes, size_byte] = src[count_size..]
        .first_chunk::<2>()
        .ok_or(CodecError::WrongSourceSize)?;
    let (dumps_start, dumps_length) = if modes & BIT_1 != 0 {
        let low = *src.get(count_size + 2).ok_or(CodecError::WrongSourceSize)?;
        (
            count_size + 3,
            usize::from(u16::from_be_bytes([size_byte, low])),
        )
    } else {
        (
            count_size + 2,
            (usize::from(modes & BIT_0) << 8) | usize::from(size_byte),
        )
    };
    let dumps_end = dumps_start + dumps_length;
    let mut remaining = src
        .get(dumps_end..)
        .filter(|tail| tail.len() >= 3)
        .ok_or(CodecError::WrongSourceSize)?;

    let settings = [
        (
            6,
            LITERAL_LENGTH_BITS,
            MAX_LITERAL_LENGTH_CODE,
            LITERAL_LENGTH_TABLE_LOG,
        ),
        (4, OFFSET_BITS, MAX_OFFSET_CODE, OFFSET_TABLE_LOG),
        (
            2,
            MATCH_LENGTH_BITS,
            MAX_MATCH_LENGTH_CODE,
            MATCH_LENGTH_TABLE_LOG,
        ),
    ];
    for (table, (shift, raw_bits, max_symbol, max_log)) in tables.into_iter().zip(settings) {
        let mode = match (modes >> shift) & 3 {
            0 => FseEncoding::Raw,
            1 => FseEncoding::Rle,
            2 => FseEncoding::Static,
            _ => FseEncoding::Dynamic,
        };
        *table = Some(match mode {
            FseEncoding::Raw => FseDecodeTable::raw(raw_bits)?,
            FseEncoding::Rle => {
                if remaining.len() < 2 {
                    return Err(CodecError::WrongSourceSize);
                }
                let mut symbol = remaining[0];
                remaining = &remaining[1..];
                if shift == 4 {
                    symbol &= max_symbol;
                }
                FseDecodeTable::rle(symbol)?
            }
            FseEncoding::Static => {
                if !static_tables || table.is_none() {
                    return Err(CodecError::CorruptionDetected);
                }
                continue;
            }
            FseEncoding::Dynamic => {
                let (table, used) = read_sequence_table(remaining, max_symbol, max_log)?;
                remaining = &remaining[used..];
                table
            }
        });
    }
    Ok(SequenceHeaders {
        count,
        dumps: dumps_start..dumps_end,
        bitstream: remaining,
    })
}

struct Sequence {
    literal_length: usize,
    match_length: usize,
    offset: usize,
}

struct SequenceState<'src, 'table> {
    bits: BitStream<'src>,
    literal_state: FseState<'table>,
    offset_state: FseState<'table>,
    match_state: FseState<'table>,
    previous_offset: usize,
    dumps_src: &'src [u8],
    dumps_position: usize,
    dumps_end: usize,
}

impl SequenceState<'_, '_> {
    fn extend_length(&mut self, code: u8, literal: bool) -> usize {
        let mut length = usize::from(code);
        let add = if literal || self.dumps_position < self.dumps_end {
            let byte = self.dumps_src[self.dumps_position];
            self.dumps_position += 1;
            byte
        } else {
            0
        };
        if add < u8::MAX {
            length += usize::from(add);
        } else if self.dumps_position + 2 <= self.dumps_end {
            let position = self.dumps_position;
            length = usize::from(u16::from_le_bytes([
                self.dumps_src[position],
                self.dumps_src[position + 1],
            ]));
            self.dumps_position += 2;
            if length & 1 != 0 && self.dumps_position < self.dumps_end {
                length |= usize::from(self.dumps_src[self.dumps_position]) << 16;
                self.dumps_position += 1;
            }
            length >>= 1;
        }
        // v0.5 clamps an exhausted cursor to the last byte, not one past it.
        self.dumps_position = self.dumps_position.min(self.dumps_end - 1);
        length
    }

    fn decode_sequence(&mut self, previous_offset: usize) -> Sequence {
        let literal_code = self.literal_state.symbol();
        let repeat = if literal_code == 0 {
            self.previous_offset
        } else {
            previous_offset
        };
        let literal_length = if literal_code == MAX_LITERAL_LENGTH_CODE {
            self.extend_length(literal_code, true)
        } else {
            usize::from(literal_code)
        };

        let offset_code = self.offset_state.symbol();
        let offset_bits = offset_code.saturating_sub(1);
        let offset_prefix = if (1..=26).contains(&offset_code) {
            1 << offset_bits
        } else {
            1
        };
        let offset = offset_prefix + self.bits.read_bits(offset_bits);
        if usize::BITS == 32 {
            self.bits.reload();
        }
        let offset = if offset_code == 0 { repeat } else { offset };
        if offset_code != 0 || literal_length == 0 {
            self.previous_offset = previous_offset;
        }
        self.offset_state.decode_symbol(&mut self.bits);
        self.literal_state.decode_symbol(&mut self.bits);
        if usize::BITS == 32 {
            self.bits.reload();
        }

        let match_code = self.match_state.decode_symbol(&mut self.bits);
        let match_length = if match_code == MAX_MATCH_LENGTH_CODE {
            self.extend_length(match_code, false)
        } else {
            usize::from(match_code)
        };
        Sequence {
            literal_length,
            match_length: match_length + MIN_MATCH,
            offset,
        }
    }
}

fn exec_sequence(
    dst: &mut [u8],
    written: usize,
    sequence: Sequence,
    literals: &mut &[u8],
    history: [&[u8]; 3],
) -> Result<usize> {
    let literal_end = written + sequence.literal_length;
    let match_end = literal_end + sequence.match_length;
    if match_end > dst.len() {
        return Err(CodecError::DestinationTooSmall);
    }
    let (literal_run, remaining) = literals
        .split_at_checked(sequence.literal_length)
        .ok_or(CodecError::CorruptionDetected)?;
    // The historical decoder requires this headroom even without padded copies.
    if dst.len() - literal_end < COPY_WIDTH {
        return Err(CodecError::DestinationTooSmall);
    }
    dst[written..literal_end].copy_from_slice(literal_run);
    *literals = remaining;

    let mut match_pos = literal_end;
    if sequence.offset > literal_end {
        let distance = sequence.offset - literal_end;
        let available: usize = history.iter().map(|segment| segment.len()).sum();
        let mut skip = available
            .checked_sub(distance)
            .ok_or(CodecError::CorruptionDetected)?;
        let history_end = literal_end + sequence.match_length.min(distance);
        for segment in history {
            if skip >= segment.len() {
                skip -= segment.len();
                continue;
            }
            let len = (segment.len() - skip).min(history_end - match_pos);
            dst[match_pos..match_pos + len].copy_from_slice(&segment[skip..skip + len]);
            match_pos += len;
            skip = 0;
            if match_pos == history_end {
                break;
            }
        }
    }
    if match_pos < match_end {
        wildcopy_match(dst, match_pos, sequence.offset, match_end - match_pos)?;
    }
    Ok(match_end)
}

fn decompress_sequences(
    src: &[u8],
    dst: &mut [u8],
    mut literals: &[u8],
    history: [&[u8]; 3],
    tables: [&mut Option<FseDecodeTable>; 3],
    static_tables: bool,
) -> Result<usize> {
    let [literal_table, offset_table, match_table] = tables;
    let headers = decode_seq_headers(
        src,
        [&mut *literal_table, &mut *offset_table, &mut *match_table],
        static_tables,
    )?;
    let mut written = 0;
    if headers.count != 0 {
        let mut bits = BitStream::new(headers.bitstream)
            .map_err(|error| map_decode_error(error, CodecError::CorruptionDetected))?;
        let [Some(literal_table), Some(offset_table), Some(match_table)] = [
            literal_table.as_ref(),
            offset_table.as_ref(),
            match_table.as_ref(),
        ] else {
            return Err(CodecError::CorruptionDetected);
        };
        let mut state = SequenceState {
            literal_state: literal_table.start(&mut bits),
            offset_state: offset_table.start(&mut bits),
            match_state: match_table.start(&mut bits),
            bits,
            previous_offset: INITIAL_REPEAT_OFFSET,
            dumps_src: src,
            dumps_position: headers.dumps.start,
            dumps_end: headers.dumps.end,
        };
        let mut offset = INITIAL_REPEAT_OFFSET;
        for _ in 0..headers.count {
            if state.bits.reload() > BitStreamStatus::Completed {
                return Err(CodecError::CorruptionDetected);
            }
            let sequence = state.decode_sequence(offset);
            offset = sequence.offset;
            written = exec_sequence(dst, written, sequence, &mut literals, history)?;
        }
    }
    let last = copy_raw_block(literals, &mut dst[written..])?;
    Ok(written + last)
}

pub(crate) fn decompress(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    DecoderContext::new().decompress_dctx(src, dst)
}

pub(crate) fn frame_size_info(src: &[u8]) -> Result<FrameSizeInfo> {
    // Result replaces the paired error code and ZSTD_CONTENTSIZE_ERROR outputs.
    let (header, mut remaining) = src
        .split_at_checked(FRAME_HEADER_SIZE)
        .ok_or(CodecError::WrongSourceSize)?;
    if header[..4] != MAGIC.to_le_bytes() {
        return Err(CodecError::UnknownPrefix);
    }

    let mut block_count = 0;
    loop {
        let (size, _) = get_c_block_size(remaining)?;
        remaining = remaining
            .get(BLOCK_HEADER_SIZE + size..)
            .ok_or(CodecError::WrongSourceSize)?;
        if size == 0 {
            return Ok(FrameSizeInfo {
                compressed_size: src.len() - remaining.len(),
                decompressed_bound: (block_count as u64).wrapping_mul(BLOCK_SIZE as u64),
                block_count,
            });
        }
        block_count += 1;
    }
}

const BUFFERED_BLOCK_HEADER_SIZE: usize = BLOCK_HEADER_SIZE;
const FRAME_HEADER_SIZE_MAX: usize = FRAME_HEADER_SIZE;

fn limit_copy(dst: &mut [u8], src: &[u8]) -> usize {
    let len = dst.len().min(src.len());
    dst[..len].copy_from_slice(&src[..len]);
    len
}

#[derive(Debug)]
enum BufferedStage {
    Init,
    ReadHeader,
    LoadHeader,
    DecodeHeader,
    Read,
    Load,
    Flush,
}

#[derive(Debug)]
pub(crate) struct BufferedDecoder {
    decoder: DecoderContext,
    params: Parameters,
    in_buf: Vec<u8>,
    in_pos: usize,
    out_buf: Vec<u8>,
    out_start: usize,
    out_end: usize,
    header_pos: usize,
    stage: BufferedStage,
    header: [u8; FRAME_HEADER_SIZE_MAX],
}

impl BufferedDecoder {
    pub(crate) fn new() -> Self {
        Self {
            decoder: DecoderContext::new(),
            params: Parameters::default(),
            in_buf: Vec::new(),
            in_pos: 0,
            out_buf: Vec::new(),
            out_start: 0,
            out_end: 0,
            header_pos: 0,
            stage: BufferedStage::Init,
            header: [0; FRAME_HEADER_SIZE_MAX],
        }
    }

    pub(crate) fn init(&mut self) -> Result<()> {
        self.init_dictionary(None)
    }

    pub(crate) fn init_dictionary(&mut self, dictionary: Option<&[u8]>) -> Result<()> {
        self.stage = BufferedStage::ReadHeader;
        self.header_pos = 0;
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
        fn input_hint(needed: usize, buffered: usize) -> usize {
            let lookahead = if needed > BUFFERED_BLOCK_HEADER_SIZE {
                BUFFERED_BLOCK_HEADER_SIZE
            } else {
                0
            };
            needed + lookahead - buffered
        }

        let mut consumed = 0;
        let mut produced = 0;
        let status = loop {
            match self.stage {
                BufferedStage::Init => return Err(CodecError::MissingInitialization),
                BufferedStage::ReadHeader | BufferedStage::LoadHeader => {
                    let fresh = matches!(self.stage, BufferedStage::ReadHeader);
                    let params = if fresh {
                        get_frame_params(src)?
                    } else {
                        consumed = limit_copy(&mut self.header[self.header_pos..], src);
                        self.header_pos += consumed;
                        get_frame_params(&self.header[..self.header_pos])?
                    };
                    match params {
                        FrameParams::NeedMore { total } => {
                            if fresh {
                                consumed = limit_copy(&mut self.header, src);
                                self.header_pos = consumed;
                                self.stage = BufferedStage::LoadHeader;
                            }
                            break DecodeStatus::InProgress {
                                next_input_hint: total - self.header_pos,
                            };
                        }
                        FrameParams::Parsed(params) => {
                            if fresh {
                                consumed = limit_copy(&mut self.header, src);
                            }
                            self.params = params;
                            self.stage = BufferedStage::DecodeHeader;
                        }
                    }
                }
                BufferedStage::DecodeHeader => {
                    let window_size = 1 << self.params.window_log;
                    for (buffer, size) in [
                        (&mut self.in_buf, BLOCK_SIZE),
                        (&mut self.out_buf, window_size),
                    ] {
                        if buffer.len() < size {
                            buffer.try_reserve_exact(size - buffer.len())?;
                            buffer.resize(size, 0);
                        }
                    }
                    self.decoder
                        .decompress_continue(&self.header, &mut self.out_buf, false)?;
                    self.stage = BufferedStage::Read;
                }
                BufferedStage::Read | BufferedStage::Load => {
                    let needed = self.decoder.next_src_size();
                    // The v0.5 buffered API finishes on zero demand, even for an empty block.
                    if needed == 0 {
                        self.stage = BufferedStage::Init;
                        break DecodeStatus::FrameFinished;
                    }
                    let input = &src[consumed..];
                    let available = if matches!(self.stage, BufferedStage::Read) {
                        input.get(..needed)
                    } else {
                        None
                    };
                    let block = if let Some(block) = available {
                        consumed += needed;
                        block
                    } else {
                        if input.is_empty() && matches!(self.stage, BufferedStage::Read) {
                            break DecodeStatus::InProgress {
                                next_input_hint: input_hint(needed, 0),
                            };
                        }
                        self.stage = BufferedStage::Load;
                        let pending = self
                            .in_buf
                            .get_mut(self.in_pos..needed)
                            .ok_or(CodecError::CorruptionDetected)?;
                        let loaded = limit_copy(pending, input);
                        self.in_pos += loaded;
                        consumed += loaded;
                        if self.in_pos < needed {
                            break DecodeStatus::InProgress {
                                next_input_hint: input_hint(needed, self.in_pos),
                            };
                        }
                        &self.in_buf[..needed]
                    };
                    let written = self.decoder.decompress_continue(
                        block,
                        &mut self.out_buf[self.out_start..],
                        true,
                    )?;
                    self.in_pos = 0;
                    self.stage = if written == 0 {
                        BufferedStage::Read
                    } else {
                        self.out_end = self.out_start + written;
                        BufferedStage::Flush
                    };
                }
                BufferedStage::Flush => {
                    let flushed = limit_copy(
                        &mut dst[produced..],
                        &self.out_buf[self.out_start..self.out_end],
                    );
                    produced += flushed;
                    self.out_start += flushed;
                    if self.out_start != self.out_end {
                        break DecodeStatus::InProgress {
                            next_input_hint: input_hint(self.decoder.next_src_size(), self.in_pos),
                        };
                    }
                    self.stage = BufferedStage::Read;
                    if self.out_buf.len() - self.out_start < BLOCK_SIZE {
                        self.out_start = 0;
                        self.out_end = 0;
                        self.decoder.check_continuity(false);
                    }
                }
            }
        };
        Ok(StreamProgress {
            consumed,
            produced,
            status,
        })
    }

    pub(crate) fn free(self) {
        drop(self);
    }
}

pub(crate) fn buffered_is_error<T>(result: &Result<T>) -> bool {
    is_error(result)
}

pub(crate) fn buffered_get_error_name<T>(result: &Result<T>) -> &'static str {
    get_error_name(result)
}

pub(crate) const fn recommended_input_size() -> usize {
    BLOCK_SIZE + BUFFERED_BLOCK_HEADER_SIZE
}

pub(crate) const fn recommended_output_size() -> usize {
    BLOCK_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_probe_stops_at_first_frame_without_validating_descriptor_or_payload() {
        let frame = [0x25, 0xb5, 0x2f, 0xfd, 0xff, 0x80, 0, 3, 42, 0xc0, 0, 0, 42];
        assert_eq!(
            frame_size_info(&frame),
            Ok(FrameSizeInfo {
                compressed_size: 12,
                decompressed_bound: BLOCK_SIZE as u64,
                block_count: 1,
            })
        );
        assert_eq!(
            frame_size_info(&frame[..11]),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn frame_probe_stops_before_counting_empty_data_blocks() {
        let extent = FRAME_HEADER_SIZE + 2 * BLOCK_HEADER_SIZE + 1;
        for block_type in [0x40, 0] {
            let frame = [
                0x25, 0xb5, 0x2f, 0xfd, 0, 0x40, 0, 1, b'Z', block_type, 0, 0, 42,
            ];
            let info = FrameSizeInfo {
                compressed_size: extent,
                decompressed_bound: BLOCK_SIZE as u64,
                block_count: 1,
            };
            assert_eq!(frame_size_info(&frame), Ok(info));
            assert_eq!(frame_size_info(&frame[..extent]), Ok(info));
            assert_eq!(
                frame_size_info(&frame[..extent - 1]),
                Err(CodecError::WrongSourceSize)
            );
        }
    }

    #[test]
    fn one_shot_and_exact_input_apply_their_own_dictionary_error_rules() {
        let frame = [0x25, 0xb5, 0x2f, 0xfd, 0, 0x40, 0, 1, b'Z', 0xc0, 0, 0];
        let invalid = DICTIONARY_MAGIC.to_le_bytes();
        let mut decoder = DecoderContext::new();
        let mut dst = [0];
        assert_eq!(
            decoder.decompress_begin_using_dict(Some(&invalid)),
            Err(CodecError::CorruptedDictionary)
        );
        assert_eq!(
            decoder.decompress_using_dict(&frame, &mut dst, Some(&invalid)),
            Ok(1)
        );
        assert_eq!(decompress(&frame, &mut dst), Ok(1));
        assert_eq!(dst, [b'Z']);

        decoder.decompress_begin_using_dict(None).unwrap();
        assert_eq!(
            decoder.decompress_continue(&frame[..4], &mut dst, false),
            Err(CodecError::WrongSourceSize)
        );
        for (src, next, written) in [
            (&frame[..5], 3, 0),
            (&frame[5..8], 1, 0),
            (&frame[8..9], 3, 1),
            (&frame[9..], 0, 0),
        ] {
            assert_eq!(decoder.next_src_size(), src.len());
            assert_eq!(
                decoder.decompress_continue(src, &mut dst, true),
                Ok(written)
            );
            assert_eq!(decoder.next_src_size(), next);
        }
    }

    #[test]
    fn one_shot_stops_at_empty_data_blocks_but_rejects_trailing_data_after_end() {
        let extent = FRAME_HEADER_SIZE + 2 * BLOCK_HEADER_SIZE + 1;
        let mut frame = [0x25, 0xb5, 0x2f, 0xfd, 0, 0x40, 0, 1, b'Z', 0, 0, 0, 42];
        let mut dst = [0; 2];
        for block_type in [0x40, 0] {
            frame[extent - BLOCK_HEADER_SIZE] = block_type;
            assert_eq!(decompress(&frame, &mut dst), Ok(1));
            assert_eq!(dst, [b'Z', 0]);
            assert_eq!(decompress(&frame[..extent], &mut dst), Ok(1));
        }
        frame[extent - BLOCK_HEADER_SIZE] = 0xc0;
        assert_eq!(decompress(&frame[..extent], &mut dst), Ok(1));
        assert_eq!(
            decompress(&frame, &mut dst),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn buffered_decoder_leaves_trailing_input_unread_after_an_empty_block() {
        let block_end = FRAME_HEADER_SIZE + BLOCK_HEADER_SIZE;
        for block_type in [0x40, 0] {
            let frame = [0x25, 0xb5, 0x2f, 0xfd, 0, block_type, 0, 0, 0xc0, 0, 0, 42];
            for split in [0, block_end - 1] {
                let mut decoder = BufferedDecoder::new();
                decoder.init().unwrap();

                if split != 0 {
                    let progress = decoder.decode_step(&frame[..split], &mut []).unwrap();
                    assert_eq!((progress.consumed, progress.produced), (split, 0));
                    assert!(matches!(
                        progress.status,
                        DecodeStatus::InProgress { next_input_hint: 1 }
                    ));
                }

                let progress = decoder.decode_step(&frame[split..], &mut []).unwrap();
                assert_eq!(
                    (progress.consumed, progress.produced),
                    (block_end - split, 0)
                );
                assert!(matches!(progress.status, DecodeStatus::FrameFinished));
                assert!(matches!(
                    decoder.decode_step(&frame[block_end..], &mut []),
                    Err(CodecError::MissingInitialization)
                ));
            }
        }
    }

    #[test]
    fn buffered_decoder_flushes_before_leaving_the_next_frame_unread() {
        let payload = [0x82, b'X', b'Z', 1, 0x54, 0, 1, 0xe2, 0, 2];
        let mut frame = MAGIC.to_le_bytes().to_vec();
        frame.extend([0, 0x40, 0, 2, b'a', b'b', 0, 0, payload.len() as u8]);
        frame.extend(payload);
        frame.extend([0xc0, 0, 0]);
        let frame_len = frame.len();
        frame.extend(MAGIC.to_le_bytes());

        let mut decoder = BufferedDecoder::new();
        assert!(matches!(
            decoder.decode_step(&frame, &mut []),
            Err(CodecError::MissingInitialization)
        ));
        decoder.init().unwrap();
        let mut cursor = 0;
        let mut decoded = Vec::new();
        for end in [2, 4, 6, 9] {
            let progress = decoder.decode_step(&frame[cursor..end], &mut []).unwrap();
            cursor += progress.consumed;
            assert_eq!(cursor, end);
            assert_eq!(progress.produced, 0);
        }
        for _ in 0..8 {
            let mut dst = [0];
            let progress = decoder.decode_step(&frame[cursor..], &mut dst).unwrap();
            cursor += progress.consumed;
            decoded.extend_from_slice(&dst[..progress.produced]);
            if matches!(progress.status, DecodeStatus::FrameFinished) {
                assert_eq!(cursor, frame_len);
                assert_eq!(decoded, b"abXbXbXZ");
                return;
            }
        }
        panic!("buffered frame did not finish");
    }

    #[test]
    fn buffered_dictionary_supplies_history_and_reports_initialization_errors() {
        let frame = b"\x25\xb5\x2f\xfd\0\0\0\x0a\x82XZ\x01\x54\0\x01\xe2\0\x02\xc0\0\0";
        let mut decoder = BufferedDecoder::new();
        let malformed = decoder.init_dictionary(Some(&DICTIONARY_MAGIC.to_le_bytes()));
        assert_eq!(malformed, Err(CodecError::CorruptedDictionary));
        assert!(buffered_is_error(&malformed));
        assert_eq!(
            buffered_get_error_name(&malformed),
            CodecError::CorruptedDictionary.message()
        );

        decoder.init_dictionary(Some(b"ab")).unwrap();
        let mut output = [0; 6];
        let decoded = decoder.decode_step(frame, &mut output);
        assert!(!buffered_is_error(&decoded));
        assert_eq!(buffered_get_error_name(&decoded), "No error detected");
        assert_eq!(
            decoded,
            Ok(StreamProgress {
                consumed: frame.len(),
                produced: output.len(),
                status: DecodeStatus::FrameFinished,
            })
        );
        assert_eq!(&output, b"XbXbXZ");

        decoder.init().unwrap();
        assert_eq!(
            decoder.decode_step(frame, &mut output),
            Err(CodecError::CorruptionDetected)
        );
        decoder.free();
    }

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

    #[test]
    fn one_shot_frame_matches_into_previous_block_and_requires_exact_end() {
        let payload = [0x82, b'X', b'Z', 1, 0x54, 0, 1, 0xe2, 0, 2];
        let mut frame = MAGIC.to_le_bytes().to_vec();
        frame.extend([0, 0x40, 0, 2, b'a', b'b', 0, 0, payload.len() as u8]);
        frame.extend(payload);
        frame.extend([0xc0, 0, 0]);

        let mut context = DecoderContext::new();
        let mut output = [0; 32];
        assert_eq!(context.decompress_continue_dctx(&frame, &mut output), Ok(8));
        assert_eq!(&output[..8], b"abXbXbXZ");
        assert_eq!(
            context.decompress_continue_dctx(&frame, &mut output[..8]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            context.decompress_continue_dctx(&frame[..frame.len() - 1], &mut output),
            Err(CodecError::WrongSourceSize)
        );
        frame.push(0);
        assert_eq!(
            context.decompress_continue_dctx(&frame, &mut output),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn block_decoder_handles_literal_rle_and_raw_and_dynamic_sequence_tables() {
        let mut context = DecoderContext::new();
        let mut output = [0; 160];
        assert_eq!(
            context.decompress_block(&[0xc5, b'R', 0], &mut output, false),
            Ok(5)
        );
        assert_eq!(&output[..5], b"RRRRR");

        let raw_tables = [0x82, b'A', b'B', 1, 0, 0, 0, 0x10, 4];
        assert_eq!(
            context.decompress_block(&raw_tables, &mut output, true),
            Ok(6)
        );
        assert_eq!(&output[..6], b"AAAAAB");

        // RLE literal/match tables, dynamic offsets, and a two-byte dumps size.
        let dynamic_offsets = [0x82, b'A', b'B', 1, 0x76, 0, 1, 2, 1, 0xf0, 3, 127, 0x20];
        assert_eq!(
            context.decompress_block(&dynamic_offsets, &mut output, true),
            Ok(135)
        );
        assert_eq!(&output[..134], &[b'A'; 134]);
        assert_eq!(output[134], b'B');
    }

    #[test]
    fn prepared_dictionary_supplies_static_tables_and_match_history() {
        let mut dictionary = DICTIONARY_MAGIC.to_le_bytes().to_vec();
        dictionary.extend([242, 0xf1, 7, 0xf0, 3, 0xf0, 3, b'x', b'y']);
        let mut prepared = DecoderContext::new();
        assert_eq!(prepared.insert_dictionary(&dictionary), Ok(()));

        let payload = [0x50, 24, 1, 0x6a, 1, 0xa8, 0, 0, 0, 1];
        let mut frame = MAGIC.to_le_bytes().to_vec();
        frame.extend([0, 0, 0, payload.len() as u8]);
        frame.extend(payload);
        frame.extend([0xc0, 0, 0]);
        let mut context = DecoderContext::new();
        let mut output = [0; 16];
        assert_eq!(
            context.decompress_using_prepared_dctx(&prepared, &frame, &mut output),
            Ok(10)
        );
        assert_eq!(&output[..4], b"yyyy");
        assert_eq!(&output[4..10], &[1, 0, 1, 0, 1, 0]);

        context.decompress_begin();
        assert_eq!(
            context.decompress_continue_dctx(&frame, &mut output),
            Err(CodecError::CorruptedDictionary)
        );
        assert_eq!(
            context.insert_dictionary(&dictionary[..5]),
            Err(CodecError::CorruptedDictionary)
        );
    }
}
