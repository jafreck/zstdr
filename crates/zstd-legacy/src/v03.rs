use crate::FrameSizeInfo;
use zstd_core::bitstream::ReverseBitReader;
use zstd_core::bytes::ByteReader;
use zstd_core::fse::{DecodeState, DecodeTable};
use zstd_core::{CodecError, Result};

/// Version-local context for v0.3 frames; not used by default legacy dispatch.
pub struct DecodeContext {
    ll_table: Option<SequenceTable>,
    offset_table: Option<SequenceTable>,
    ml_table: Option<SequenceTable>,
    // Both positions are relative to the same caller-provided output buffer.
    previous_dst_end: Option<usize>,
    base: Option<usize>,
    expected: usize,
    phase: DecodePhase,
    // An input offset for directly referenced literals; None selects the scratch buffer.
    lit_input_start: Option<usize>,
    lit_size: usize,
    lit_buffer: Vec<u8>,
}

enum DecodePhase {
    FrameHeader,
    BlockHeader,
    BlockPayload(BlockType),
}

enum SequenceTable {
    // Legacy raw tables use identity symbol order and cannot use normalized counts.
    Raw { bits: u8 },
    Fse(DecodeTable),
}

fn copy_uncompressed_block(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    dst.get_mut(..src.len())
        .ok_or(CodecError::DestinationTooSmall)?
        .copy_from_slice(src);
    Ok(src.len())
}

#[derive(Clone, Copy)]
struct Sequence {
    lit_length: usize,
    offset: usize,
    match_length: usize,
}

struct SequenceState<'input, 'table> {
    bits: ReverseBitReader<'input>,
    state_ll: SequenceSymbolState<'table>,
    state_offset: SequenceSymbolState<'table>,
    state_ml: SequenceSymbolState<'table>,
    prev_offset: usize,
    dumps: &'input [u8],
    dumps_pos: usize,
}

enum SequenceSymbolState<'table> {
    Raw { symbol: u8, bits: u8 },
    Fse(DecodeState<'table>),
}

// Legacy memory, bitstream, FSE, and Huffman routines derived from Zstandard.
//
// Copyright (c) Yann Collet, Meta Platforms, Inc. and affiliates.
// Copyright (c) 2013-2015 Yann Collet.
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

const ZSTD_VERSION_MAJOR: u32 = 0;
const ZSTD_VERSION_MINOR: u32 = 2;
const ZSTD_VERSION_RELEASE: u32 = 2;
const ZSTD_VERSION_NUMBER: u32 =
    ZSTD_VERSION_MAJOR * 10_000 + ZSTD_VERSION_MINOR * 100 + ZSTD_VERSION_RELEASE;
const ZSTD_MAGIC_NUMBER: u32 = 0xFD2F_B523;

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
    zstd_core::bytes::ByteReader::new(src)
        .read_array()
        .map(u16::from_ne_bytes)
}

fn mem_read32(src: &[u8]) -> Result<u32> {
    zstd_core::bytes::ByteReader::new(src)
        .read_array()
        .map(u32::from_ne_bytes)
}

fn mem_read64(src: &[u8]) -> Result<u64> {
    zstd_core::bytes::ByteReader::new(src)
        .read_array()
        .map(u64::from_ne_bytes)
}

fn mem_write16(dst: &mut [u8], value: u16) -> Result<()> {
    zstd_core::bytes::ByteWriter::new(dst).write(&value.to_ne_bytes())
}

fn mem_read_le16(src: &[u8]) -> Result<u16> {
    mem_read16(src).map(u16::from_le)
}

fn mem_write_le16(dst: &mut [u8], value: u16) -> Result<()> {
    mem_write16(dst, value.to_le())
}

fn mem_read_le24(src: &[u8]) -> Result<u32> {
    zstd_core::bytes::ByteReader::new(src).read_le_u24()
}

fn mem_read_le32(src: &[u8]) -> Result<u32> {
    mem_read32(src).map(u32::from_le)
}

fn mem_read_le64(src: &[u8]) -> Result<u64> {
    mem_read64(src).map(u64::from_le)
}

fn mem_read_le_usize(src: &[u8]) -> Result<usize> {
    zstd_core::bytes::ByteReader::new(src)
        .read_array()
        .map(usize::from_le_bytes)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BitStreamStatus {
    Unfinished,
    EndOfBuffer,
    Completed,
    Overflow,
}

struct LegacyBitStream<'a> {
    input: &'a [u8],
    container: usize,
    consumed: u32,
    offset: usize,
}

fn bit_highbit32(value: u32) -> u32 {
    u32::BITS - 1 - value.leading_zeros().min(u32::BITS - 1)
}

impl<'a> LegacyBitStream<'a> {
    const WORD_BYTES: usize = size_of::<usize>();

    fn new(input: &'a [u8]) -> Result<Self> {
        let last = *input.last().ok_or(CodecError::WrongSourceSize)?;
        if last == 0 {
            return Err(CodecError::Generic);
        }
        let offset = input.len().saturating_sub(Self::WORD_BYTES);
        let padding = Self::WORD_BYTES.saturating_sub(input.len());
        let container = if padding == 0 {
            mem_read_le_usize(&input[offset..])?
        } else {
            let mut word = [0; Self::WORD_BYTES];
            word[..input.len()].copy_from_slice(input);
            usize::from_le_bytes(word)
        };
        Ok(Self {
            input,
            container,
            consumed: 8 - bit_highbit32(u32::from(last)) + 8 * padding as u32,
            offset,
        })
    }

    fn look(&self, width: u32) -> usize {
        (self.container.wrapping_shl(self.consumed) >> 1)
            .wrapping_shr((usize::BITS - 1).wrapping_sub(width))
    }

    fn look_fast(&self, width: u32) -> usize {
        debug_assert!((1..usize::BITS).contains(&width));
        self.container.wrapping_shl(self.consumed) >> (usize::BITS - width)
    }

    fn skip(&mut self, width: u32) {
        self.consumed += width;
    }

    fn read(&mut self, width: u32) -> usize {
        let value = self.look(width);
        self.skip(width);
        value
    }

    fn read_fast(&mut self, width: u32) -> usize {
        let value = self.look_fast(width);
        self.skip(width);
        value
    }

    fn reload(&mut self) -> Result<BitStreamStatus> {
        if self.consumed > usize::BITS {
            return Ok(BitStreamStatus::Overflow);
        }
        if self.offset == 0 {
            return Ok(if self.is_finished() {
                BitStreamStatus::Completed
            } else {
                BitStreamStatus::EndOfBuffer
            });
        }

        let whole_bytes = (self.consumed / 8) as usize;
        let rewind = whole_bytes.min(self.offset);
        self.offset -= rewind;
        self.consumed -= (rewind * 8) as u32;
        self.container = mem_read_le_usize(&self.input[self.offset..])?;
        Ok(if rewind == whole_bytes {
            BitStreamStatus::Unfinished
        } else {
            BitStreamStatus::EndOfBuffer
        })
    }

    fn is_finished(&self) -> bool {
        self.offset == 0 && self.consumed == usize::BITS
    }
}

const FSE_NCOUNT_BOUND: usize = 512;
const FSE_MAX_MEMORY_USAGE: u8 = 14;
const FSE_DEFAULT_MEMORY_USAGE: u8 = 13;
const FSE_MAX_TABLE_LOG: u8 = FSE_MAX_MEMORY_USAGE - 2;
const FSE_DEFAULT_TABLE_LOG: u8 = FSE_DEFAULT_MEMORY_USAGE - 2;
const FSE_MIN_TABLE_LOG: u8 = 5;
const FSE_ABSOLUTE_MAX_TABLE_LOG: u8 = 15;
const FSE_MAX_SYMBOL_VALUE: u8 = u8::MAX;
const FSE_MAX_TABLE_SIZE: usize = 1 << FSE_MAX_TABLE_LOG;
const FSE_MAX_TABLE_SIZE_MASK: usize = FSE_MAX_TABLE_SIZE - 1;
const _: () = assert!(FSE_MAX_TABLE_LOG <= FSE_ABSOLUTE_MAX_TABLE_LOG);

const fn fse_block_bound(size: usize) -> usize {
    size + (size >> 7)
}

const fn fse_compress_bound(size: usize) -> usize {
    FSE_NCOUNT_BOUND + fse_block_bound(size)
}

const fn fse_ctable_size_u32(max_table_log: u8, max_symbol_value: u8) -> usize {
    1 + (1 << (max_table_log - 1)) + (max_symbol_value as usize + 1) * 2
}

const fn fse_dtable_size_u32(max_table_log: u8) -> usize {
    1 + (1 << max_table_log)
}

#[derive(Clone, Copy, Default)]
struct LegacyFseEntry {
    new_state: u16,
    symbol: u8,
    bits: u8,
}

struct LegacyFseTable {
    log: u8,
    fast: bool,
    entries: Vec<LegacyFseEntry>,
}

struct LegacyFseState<'a> {
    index: usize,
    table: &'a LegacyFseTable,
}

impl<'a> LegacyFseState<'a> {
    fn new(table: &'a LegacyFseTable, stream: &mut LegacyBitStream<'_>) -> Result<Self> {
        let index = stream.read(u32::from(table.log));
        stream.reload()?;
        Ok(Self { index, table })
    }

    fn decode_symbol(&mut self, stream: &mut LegacyBitStream<'_>, fast: bool) -> u8 {
        let entry = self.table.entries[self.index];
        let width = u32::from(entry.bits);
        let low = if fast {
            stream.read_fast(width)
        } else {
            stream.read(width)
        };
        self.index = usize::from(entry.new_state) + low;
        entry.symbol
    }

    fn is_finished(&self) -> bool {
        self.index == 0
    }
}

const fn fse_table_step(size: usize) -> usize {
    (size >> 1) + (size >> 3) + 3
}

fn fse_build_dtable(counts: &zstd_core::fse::NormalizedCounts) -> Result<LegacyFseTable> {
    let log = counts.table_log;
    if counts.counts.len() > usize::from(FSE_MAX_SYMBOL_VALUE) + 1 {
        return Err(CodecError::MaxSymbolValueTooLarge);
    }
    if log > FSE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    if log < FSE_MIN_TABLE_LOG {
        return Err(CodecError::Generic);
    }
    let size = 1usize << log;
    if counts.counts.iter().any(|&count| count < -1)
        || counts
            .counts
            .iter()
            .map(|count| usize::from(count.unsigned_abs()))
            .sum::<usize>()
            != size
    {
        return Err(CodecError::Generic);
    }

    let mut entries = Vec::new();
    entries.try_reserve_exact(size)?;
    entries.resize(size, LegacyFseEntry::default());
    let mut next = [0u32; FSE_MAX_SYMBOL_VALUE as usize + 1];
    let mut high = size;
    let mut fast = true;
    for (symbol, &count) in counts.counts.iter().enumerate() {
        next[symbol] = u32::from(count.unsigned_abs());
        if count == -1 {
            high -= 1;
            entries[high].symbol = symbol as u8;
        } else if count as usize >= size / 2 {
            fast = false;
        }
    }

    let mut position = 0;
    let step = fse_table_step(size);
    let mask = size - 1;
    for (symbol, &count) in counts.counts.iter().enumerate() {
        for _ in 0..count {
            entries[position].symbol = symbol as u8;
            position = (position + step) & mask;
            while position >= high {
                position = (position + step) & mask;
            }
        }
    }
    if position != 0 {
        return Err(CodecError::Generic);
    }
    for entry in &mut entries {
        let state = &mut next[usize::from(entry.symbol)];
        entry.bits = log - bit_highbit32(*state) as u8;
        entry.new_state = ((*state << entry.bits) - size as u32) as u16;
        *state += 1;
    }

    Ok(LegacyFseTable { log, fast, entries })
}

fn fse_read_ncount(
    src: &[u8],
    max_symbol: u8,
) -> Result<(zstd_core::fse::NormalizedCounts, usize)> {
    let log = (mem_read_le32(src)? as u8 & 15) + FSE_MIN_TABLE_LOG;
    if log > FSE_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }

    let peek = |position: usize| {
        let mut word = [0; 4];
        for (byte, &input) in word.iter_mut().zip(src.iter().skip(position / 8)) {
            *byte = input;
        }
        u32::from_le_bytes(word) >> (position % 8)
    };
    let limit = usize::from(max_symbol) + 1;
    let mut counts = Vec::new();
    counts.try_reserve_exact(limit)?;
    let mut position = 4usize;
    let mut threshold = 1u32 << log;
    let mut remaining = threshold + 1;
    let mut previous_zero = false;

    while remaining > 1 && counts.len() < limit {
        if previous_zero {
            let mut end = counts.len();
            loop {
                let run = (peek(position) & 3) as usize;
                position += 2;
                end += run;
                if end >= limit {
                    return Err(CodecError::MaxSymbolValueTooSmall);
                }
                if position.div_ceil(8) > src.len() {
                    return Err(CodecError::WrongSourceSize);
                }
                if run != 3 {
                    break;
                }
            }
            counts.resize(end, 0);
        }

        let bits = peek(position);
        let narrow = bits & (threshold - 1);
        let cutoff = 2 * threshold - 1 - remaining;
        position += threshold.ilog2() as usize;
        let encoded = if narrow < cutoff {
            narrow
        } else {
            position += 1;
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
        let count = i16::try_from(encoded as i32 - 1).map_err(|_| CodecError::Generic)?;
        remaining -= u32::from(count.unsigned_abs());
        counts.push(count);
        previous_zero = count == 0;
        if remaining > 1 && remaining < threshold {
            threshold = 1 << remaining.ilog2();
        }
    }

    if remaining != 1 {
        return Err(CodecError::Generic);
    }
    Ok((
        zstd_core::fse::NormalizedCounts {
            table_log: log,
            counts,
        },
        position.div_ceil(8),
    ))
}

fn fse_build_dtable_rle(symbol: u8) -> LegacyFseTable {
    LegacyFseTable {
        log: 0,
        fast: false,
        entries: vec![LegacyFseEntry {
            symbol,
            ..LegacyFseEntry::default()
        }],
    }
}

fn fse_build_dtable_raw(bits: u8) -> Result<LegacyFseTable> {
    if bits == 0 {
        return Err(CodecError::Generic);
    }
    if bits > FSE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    let size = 1 << bits;
    let mut entries = Vec::new();
    entries.try_reserve_exact(size)?;
    entries.extend((0..size).map(|symbol| LegacyFseEntry {
        new_state: 0,
        symbol: symbol as u8,
        bits,
    }));
    Ok(LegacyFseTable {
        log: bits,
        fast: true,
        entries,
    })
}

fn fse_decompress_using_dtable(
    dst: &mut [u8],
    src: &[u8],
    table: &LegacyFseTable,
) -> Result<usize> {
    let mut stream = LegacyBitStream::new(src)?;
    let mut first = LegacyFseState::new(table, &mut stream)?;
    let mut second = LegacyFseState::new(table, &mut stream)?;
    let mut written = 0;
    let fast = table.fast;
    let max_log = u32::from(FSE_MAX_TABLE_LOG);

    while stream.reload()? == BitStreamStatus::Unfinished && dst.len() - written >= 4 {
        dst[written] = first.decode_symbol(&mut stream, fast);
        if max_log * 2 + 7 > usize::BITS {
            stream.reload()?;
        }
        dst[written + 1] = second.decode_symbol(&mut stream, fast);
        written += 2;

        if max_log * 4 + 7 > usize::BITS && stream.reload()? != BitStreamStatus::Unfinished {
            break;
        }
        dst[written] = first.decode_symbol(&mut stream, fast);
        if max_log * 2 + 7 > usize::BITS {
            stream.reload()?;
        }
        dst[written + 1] = second.decode_symbol(&mut stream, fast);
        written += 2;
    }

    // v0.3 requires both terminal FSE states, not the later FSE overread sentinel.
    let mut states = [first, second];
    let mut current = 0;
    while stream.reload()? <= BitStreamStatus::Completed && written < dst.len() {
        let state = &mut states[current];
        if stream.is_finished() && (fast || state.is_finished()) {
            break;
        }
        dst[written] = state.decode_symbol(&mut stream, fast);
        written += 1;
        current ^= 1;
    }
    if stream.is_finished() && states.iter().all(LegacyFseState::is_finished) {
        Ok(written)
    } else if written == dst.len() {
        Err(CodecError::DestinationTooSmall)
    } else {
        Err(CodecError::CorruptionDetected)
    }
}

fn fse_decompress(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (counts, header) = fse_read_ncount(src, FSE_MAX_SYMBOL_VALUE)?;
    if header == src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    fse_decompress_using_dtable(dst, &src[header..], &fse_build_dtable(&counts)?)
}

const HUF_CTABLE_BOUND: usize = 129;
const HUF_ABSOLUTE_MAX_TABLE_LOG: u8 = 16;
const HUF_MAX_TABLE_LOG: u8 = 12;
const HUF_DEFAULT_TABLE_LOG: u8 = HUF_MAX_TABLE_LOG;
const HUF_MAX_SYMBOL_VALUE: u8 = u8::MAX;
const HUF_RANKS: usize = HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1;
const _: () = assert!(HUF_MAX_TABLE_LOG <= HUF_ABSOLUTE_MAX_TABLE_LOG);

const fn huf_block_bound(size: usize) -> usize {
    size + (size >> 8) + 8
}

const fn huf_compress_bound(size: usize) -> usize {
    HUF_CTABLE_BOUND + huf_block_bound(size)
}

#[derive(Clone, Copy, Default)]
struct HuffEntryX2 {
    byte: u8,
    bits: u8,
}

#[derive(Clone, Copy, Default)]
struct HuffEntryX4 {
    sequence: [u8; 2],
    bits: u8,
    len: u8,
}

#[derive(Clone, Copy)]
struct HuffSymbol {
    symbol: u8,
    weight: u8,
}

struct HuffmanTable<T> {
    log: u8,
    entries: Vec<T>,
}

fn huf_read_stats(
    src: &[u8],
    weights: &mut [u8],
) -> Result<([usize; HUF_RANKS], usize, u8, usize)> {
    let (&header, payload) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
    let (count, consumed) = match header {
        242..=255 => {
            const RUN_LENGTHS: [usize; 14] = [1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128];
            let count = RUN_LENGTHS[usize::from(header - 242)];
            if count >= weights.len() {
                return Err(CodecError::CorruptionDetected);
            }
            weights[..count].fill(1);
            (count, 1)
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
                if pair.len() == 2 {
                    pair[1] = byte & 15;
                }
            }
            (count, size + 1)
        }
        size => {
            let size = usize::from(size);
            let compressed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            let capacity = weights
                .len()
                .checked_sub(1)
                .ok_or(CodecError::CorruptionDetected)?;
            (
                fse_decompress(&mut weights[..capacity], compressed)?,
                size + 1,
            )
        }
    };

    let mut ranks = [0; HUF_RANKS];
    let mut total = 0u32;
    for &weight in &weights[..count] {
        if weight >= HUF_ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::CorruptionDetected);
        }
        ranks[usize::from(weight)] += 1;
        total += (1 << weight) >> 1;
    }
    if total == 0 {
        return Err(CodecError::CorruptionDetected);
    }
    let log = bit_highbit32(total) + 1;
    if log > u32::from(HUF_ABSOLUTE_MAX_TABLE_LOG) {
        return Err(CodecError::CorruptionDetected);
    }
    let missing = (1 << log) - total;
    if !missing.is_power_of_two() {
        return Err(CodecError::CorruptionDetected);
    }
    let last = (bit_highbit32(missing) + 1) as u8;
    weights[count] = last;
    ranks[usize::from(last)] += 1;
    if ranks[1] < 2 || ranks[1] % 2 != 0 {
        return Err(CodecError::CorruptionDetected);
    }
    Ok((ranks, count + 1, log as u8, consumed))
}

fn huf_rank_offsets(ranks: &[usize; HUF_RANKS], scale: u8) -> [usize; HUF_RANKS] {
    let mut offsets = [0; HUF_RANKS];
    let mut start = 0;
    for weight in 1..HUF_RANKS {
        offsets[weight] = start;
        start += ranks[weight] << (weight - 1 + usize::from(scale));
    }
    offsets
}

fn huf_read_dtable_x2(src: &[u8], max_log: u8) -> Result<(HuffmanTable<HuffEntryX2>, usize)> {
    let mut weights = [0; HUF_MAX_SYMBOL_VALUE as usize + 1];
    let (ranks, len, log, consumed) = huf_read_stats(src, &mut weights)?;
    if log > max_log {
        return Err(CodecError::TableLogTooLarge);
    }
    let mut offsets = huf_rank_offsets(&ranks, 0);
    let size = 1 << log;
    let mut entries = Vec::new();
    entries.try_reserve_exact(size)?;
    entries.resize(size, HuffEntryX2::default());
    for (symbol, &weight) in weights[..len].iter().enumerate().filter(|(_, w)| **w != 0) {
        let start = &mut offsets[usize::from(weight)];
        let end = *start + (1 << (weight - 1));
        entries[*start..end].fill(HuffEntryX2 {
            byte: symbol as u8,
            bits: log + 1 - weight,
        });
        *start = end;
    }
    Ok((HuffmanTable { log, entries }, consumed))
}

fn huf_decode_symbol_x2(stream: &mut LegacyBitStream<'_>, table: &HuffmanTable<HuffEntryX2>) -> u8 {
    let entry = table.entries[stream.look_fast(u32::from(table.log))];
    stream.skip(u32::from(entry.bits));
    entry.byte
}

fn huf_decode_stream_x2(
    dst: &mut [u8],
    stream: &mut LegacyBitStream<'_>,
    table: &HuffmanTable<HuffEntryX2>,
) -> Result<usize> {
    for byte in dst.iter_mut() {
        if stream.reload()? == BitStreamStatus::Overflow {
            return Err(CodecError::CorruptionDetected);
        }
        *byte = huf_decode_symbol_x2(stream, table);
    }
    Ok(dst.len())
}

fn huf_split_streams(src: &[u8]) -> Result<[LegacyBitStream<'_>; 4]> {
    if src.len() < 10 {
        return Err(CodecError::CorruptionDetected);
    }
    let first = 6 + usize::from(mem_read_le16(src)?);
    let second = first + usize::from(mem_read_le16(&src[2..])?);
    let third = second + usize::from(mem_read_le16(&src[4..])?);
    if third > src.len() {
        return Err(CodecError::CorruptionDetected);
    }
    Ok([
        LegacyBitStream::new(&src[6..first])?,
        LegacyBitStream::new(&src[first..second])?,
        LegacyBitStream::new(&src[second..third])?,
        LegacyBitStream::new(&src[third..])?,
    ])
}

fn huf_decompress4x2_using_dtable(
    dst: &mut [u8],
    src: &[u8],
    table: &HuffmanTable<HuffEntryX2>,
) -> Result<usize> {
    let mut streams = huf_split_streams(src)?;
    let len = dst.len();
    let segment = len.div_ceil(4);
    if 3 * segment > len {
        return Err(CodecError::CorruptionDetected);
    }
    let (first, rest) = dst.split_at_mut(segment);
    let (second, rest) = rest.split_at_mut(segment);
    let (third, fourth) = rest.split_at_mut(segment);
    for (output, stream) in [first, second, third, fourth].into_iter().zip(&mut streams) {
        huf_decode_stream_x2(output, stream, table)?;
    }
    if streams.iter().all(LegacyBitStream::is_finished) {
        Ok(len)
    } else {
        Err(CodecError::CorruptionDetected)
    }
}

fn huf_decompress4x2(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (table, header) = huf_read_dtable_x2(src, HUF_DEFAULT_TABLE_LOG)?;
    if header == src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    huf_decompress4x2_using_dtable(dst, &src[header..], &table)
}

fn huf_fill_dtable_x4_level2(
    entries: &mut [HuffEntryX4],
    sorted: &[HuffSymbol],
    origins: &[usize; HUF_RANKS],
    first: HuffEntryX4,
    available: u8,
    baseline: u8,
) {
    let min_weight = baseline.saturating_sub(available).max(1);
    let first_fit = sorted.partition_point(|entry| entry.weight < min_weight);
    let mut offsets = origins.map(|offset| offset >> first.bits);
    for &HuffSymbol { symbol, weight } in &sorted[first_fit..] {
        let bits = baseline - weight;
        let start = &mut offsets[usize::from(weight)];
        let end = *start + (1 << (available - bits));
        entries[*start..end].fill(HuffEntryX4 {
            sequence: [first.sequence[0], symbol],
            bits: first.bits + bits,
            len: 2,
        });
        *start = end;
    }
}

fn huf_fill_dtable_x4(
    entries: &mut [HuffEntryX4],
    sorted: &[HuffSymbol],
    origins: &[usize; HUF_RANKS],
    target_log: u8,
    baseline: u8,
    max_weight: u8,
) {
    let min_bits = baseline - max_weight;
    let mut offsets = *origins;
    for &HuffSymbol { symbol, weight } in sorted {
        let bits = baseline - weight;
        let available = target_log - bits;
        let start = &mut offsets[usize::from(weight)];
        let end = *start + (1 << available);
        let entries = &mut entries[*start..end];
        let first = HuffEntryX4 {
            sequence: [symbol, 0],
            bits,
            len: 1,
        };
        entries.fill(first);
        if available >= min_bits {
            huf_fill_dtable_x4_level2(entries, sorted, origins, first, available, baseline);
        }
        *start = end;
    }
}

fn huf_read_dtable_x4(src: &[u8], target_log: u8) -> Result<(HuffmanTable<HuffEntryX4>, usize)> {
    if target_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    let mut weights = [0; HUF_MAX_SYMBOL_VALUE as usize + 1];
    let (ranks, len, log, consumed) = huf_read_stats(src, &mut weights)?;
    if log > target_log {
        return Err(CodecError::TableLogTooLarge);
    }
    let mut sorted = Vec::new();
    sorted.try_reserve_exact(len)?;
    sorted.extend(
        weights[..len]
            .iter()
            .enumerate()
            .filter(|(_, weight)| **weight != 0)
            .map(|(symbol, &weight)| HuffSymbol {
                symbol: symbol as u8,
                weight,
            }),
    );
    sorted.sort_unstable_by_key(|entry| (entry.weight, entry.symbol));
    let max_weight = sorted.last().ok_or(CodecError::Generic)?.weight;
    let offsets = huf_rank_offsets(&ranks, target_log - log);
    let size = 1 << target_log;
    let mut entries = Vec::new();
    entries.try_reserve_exact(size)?;
    entries.resize(size, HuffEntryX4::default());
    huf_fill_dtable_x4(
        &mut entries,
        &sorted,
        &offsets,
        target_log,
        log + 1,
        max_weight,
    );
    Ok((
        HuffmanTable {
            log: target_log,
            entries,
        },
        consumed,
    ))
}

fn huf_decode_symbol_x4(
    dst: &mut [u8],
    stream: &mut LegacyBitStream<'_>,
    table: &HuffmanTable<HuffEntryX4>,
) -> usize {
    let entry = table.entries[stream.look_fast(u32::from(table.log))];
    let len = usize::from(entry.len);
    dst[..len].copy_from_slice(&entry.sequence[..len]);
    stream.skip(u32::from(entry.bits));
    len
}

fn huf_decode_last_symbol_x4(
    dst: &mut u8,
    stream: &mut LegacyBitStream<'_>,
    table: &HuffmanTable<HuffEntryX4>,
) {
    let entry = table.entries[stream.look_fast(u32::from(table.log))];
    *dst = entry.sequence[0];
    if entry.len == 1 {
        stream.skip(u32::from(entry.bits));
    } else if stream.consumed < usize::BITS {
        // The last output slot can use just the first symbol of a paired entry.
        stream.consumed = (stream.consumed + u32::from(entry.bits)).min(usize::BITS);
    }
}

fn huf_decode_stream_x4(
    dst: &mut [u8],
    stream: &mut LegacyBitStream<'_>,
    table: &HuffmanTable<HuffEntryX4>,
) -> Result<usize> {
    let batch = if mem_64bits() && u32::from(table.log) * 4 + 7 <= usize::BITS {
        4
    } else if mem_32bits() && table.log <= 12 {
        2
    } else {
        1
    };
    let mut written = 0;
    while stream.reload()? == BitStreamStatus::Unfinished && dst.len() - written >= 8 {
        for _ in 0..batch {
            written += huf_decode_symbol_x4(&mut dst[written..], stream, table);
        }
    }
    while stream.reload()? == BitStreamStatus::Unfinished && dst.len() - written >= 2 {
        written += huf_decode_symbol_x4(&mut dst[written..], stream, table);
    }
    while dst.len() - written >= 2 {
        written += huf_decode_symbol_x4(&mut dst[written..], stream, table);
    }
    if let Some(last) = dst.get_mut(written) {
        huf_decode_last_symbol_x4(last, stream, table);
        written += 1;
    }
    Ok(written)
}

fn huf_decompress4x4_using_dtable(
    dst: &mut [u8],
    src: &[u8],
    table: &HuffmanTable<HuffEntryX4>,
) -> Result<usize> {
    let mut streams = huf_split_streams(src)?;
    let len = dst.len();
    let segment = len.div_ceil(4);
    if 3 * segment > len {
        return Err(CodecError::CorruptionDetected);
    }

    let (first, rest) = dst.split_at_mut(segment);
    let (second, rest) = rest.split_at_mut(segment);
    let (third, fourth) = rest.split_at_mut(segment);
    for (output, stream) in [first, second, third, fourth].into_iter().zip(&mut streams) {
        huf_decode_stream_x4(output, stream, table)?;
    }

    if streams.iter().all(LegacyBitStream::is_finished) {
        Ok(len)
    } else {
        Err(CodecError::CorruptionDetected)
    }
}

fn huf_decompress4x4(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (table, header) = huf_read_dtable_x4(src, HUF_MAX_TABLE_LOG)?;
    let payload = src
        .get(header..)
        .filter(|payload| !payload.is_empty())
        .ok_or(CodecError::WrongSourceSize)?;
    huf_decompress4x4_using_dtable(dst, payload, &table)
}

#[derive(Clone, Copy)]
struct AlgoTime {
    table_time: u32,
    decode_256_time: u32,
}

impl AlgoTime {
    const fn new(table_time: u32, decode_256_time: u32) -> Self {
        Self {
            table_time,
            decode_256_time,
        }
    }
}

const ALGO_TIME: [[AlgoTime; 3]; 16] = {
    use AlgoTime as T;
    [
        [T::new(0, 0), T::new(1, 1), T::new(2, 2)],
        [T::new(0, 0), T::new(1, 1), T::new(2, 2)],
        [T::new(38, 130), T::new(1313, 74), T::new(2151, 38)],
        [T::new(448, 128), T::new(1353, 74), T::new(2238, 41)],
        [T::new(556, 128), T::new(1353, 74), T::new(2238, 47)],
        [T::new(714, 128), T::new(1418, 74), T::new(2436, 53)],
        [T::new(883, 128), T::new(1437, 74), T::new(2464, 61)],
        [T::new(897, 128), T::new(1515, 75), T::new(2622, 68)],
        [T::new(926, 128), T::new(1613, 75), T::new(2730, 75)],
        [T::new(947, 128), T::new(1729, 77), T::new(3359, 77)],
        [T::new(1107, 128), T::new(2083, 81), T::new(4006, 84)],
        [T::new(1177, 128), T::new(2379, 87), T::new(4785, 88)],
        [T::new(1242, 128), T::new(2415, 93), T::new(5155, 84)],
        [T::new(1349, 128), T::new(2644, 106), T::new(5260, 106)],
        [T::new(1455, 128), T::new(2422, 124), T::new(4174, 124)],
        [T::new(722, 128), T::new(1891, 145), T::new(1936, 146)],
    ]
};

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

    let ratio = (src.len() * 16) / dst.len();
    let units = (dst.len() >> 8) as u32;
    let [single, double, _quad] = ALGO_TIME[ratio].map(|time| {
        time.table_time
            .wrapping_add(time.decode_256_time.wrapping_mul(units))
    });
    // The quad-symbol estimate has no corresponding decoder in this version.
    let decode: DecompressionAlgo = if double.wrapping_add(double >> 4) < single {
        huf_decompress4x4
    } else {
        huf_decompress4x2
    };
    decode(dst, src)
}

// Legacy encoder setting; the v0.3 decoder has no hash workspace.
#[allow(dead_code)]
const ZSTD_MEMORY_USAGE: u8 = 17;
const BLOCK_SIZE: usize = 128 * 1024;
const FRAME_HEADER_SIZE: usize = 4;
const BLOCK_HEADER_SIZE: usize = 3;
const MIN_SEQUENCES_SIZE: usize = 2 + 2 + 3 + 1;
const MIN_COMPRESSED_BLOCK_SIZE: usize = 3 + MIN_SEQUENCES_SIZE;
const MIN_MATCH: usize = 4;
const LL_BITS: u8 = 6;
const OFFSET_BITS: u8 = 5;
const ML_BITS: u8 = 7;
const MAX_LL: u8 = (1 << LL_BITS) - 1;
const MAX_OFFSET: u8 = (1 << OFFSET_BITS) - 1;
const MAX_ML: u8 = (1 << ML_BITS) - 1;
const LL_FSE_LOG: u8 = 10;
const OFFSET_FSE_LOG: u8 = 9;
const ML_FSE_LOG: u8 = 10;

#[derive(Clone, Copy)]
enum BlockType {
    Compressed,
    Raw,
    Rle,
    End,
}

impl BlockType {
    fn from_tag(tag: u8) -> Self {
        match tag {
            0 => Self::Compressed,
            1 => Self::Raw,
            2 => Self::Rle,
            _ => Self::End,
        }
    }
}

struct BlockProperties {
    block_type: BlockType,
    // This is the original size for RLE blocks and the stored size otherwise.
    size: usize,
}

impl BlockProperties {
    fn payload_size(&self) -> usize {
        match self.block_type {
            BlockType::End => 0,
            BlockType::Rle => 1,
            BlockType::Compressed | BlockType::Raw => self.size,
        }
    }
}

fn get_block_properties(src: &[u8]) -> Result<BlockProperties> {
    let &[flags, high, low] = src
        .first_chunk::<BLOCK_HEADER_SIZE>()
        .ok_or(CodecError::WrongSourceSize)?;
    Ok(BlockProperties {
        block_type: BlockType::from_tag(flags >> 6),
        size: (usize::from(flags & 7) << 16) | usize::from(u16::from_be_bytes([high, low])),
    })
}

fn decompress_literals(dst: &mut [u8], src: &[u8]) -> Result<(usize, usize)> {
    let lit_size = ((mem_read_le32(src)? & 0x1f_ffff) >> 2) as usize;
    let compressed_size = ((mem_read_le32(&src[2..])? & 0xff_ffff) >> 5) as usize;
    let consumed = 5 + compressed_size;
    let literals = dst
        .get_mut(..lit_size)
        .ok_or(CodecError::CorruptionDetected)?;
    let payload = src.get(5..consumed).ok_or(CodecError::CorruptionDetected)?;
    huf_decompress(literals, payload).map_err(|_| CodecError::CorruptionDetected)?;
    Ok((consumed, lit_size))
}

fn decode_literals_block(ctx: &mut DecodeContext, src: &[u8]) -> Result<usize> {
    if src.len() < MIN_COMPRESSED_BLOCK_SIZE {
        return Err(CodecError::CorruptionDetected);
    }
    match src[0] & 3 {
        1 => {
            let size = ((mem_read_le32(src)? & 0xff_ffff) >> 2) as usize;
            if size > src.len() - MIN_COMPRESSED_BLOCK_SIZE {
                if size > BLOCK_SIZE || size > src.len() - 3 {
                    return Err(CodecError::CorruptionDetected);
                }
                // In v0.3 the scratch path copies from the header, not the payload.
                ctx.lit_buffer[..size].copy_from_slice(&src[..size]);
                ctx.lit_input_start = None;
            } else {
                ctx.lit_input_start = Some(3);
            }
            ctx.lit_size = size;
            Ok(size + 3)
        }
        2 => {
            let size = ((mem_read_le32(src)? & 0xff_ffff) >> 2) as usize;
            ctx.lit_buffer
                .get_mut(..size)
                .ok_or(CodecError::CorruptionDetected)?
                .fill(src[3]);
            ctx.lit_input_start = None;
            ctx.lit_size = size;
            Ok(4)
        }
        _ => {
            let (consumed, size) = decompress_literals(&mut ctx.lit_buffer, src)?;
            ctx.lit_input_start = None;
            ctx.lit_size = size;
            Ok(consumed)
        }
    }
}

fn decode_seq_headers<'a>(
    ctx: &mut DecodeContext,
    src: &'a [u8],
) -> Result<(u16, &'a [u8], &'a [u8])> {
    fn read_table(
        input: &mut ByteReader<'_>,
        mode: BlockType,
        bits: u8,
        max_symbol: u8,
        max_log: u8,
        rle_mask: u8,
    ) -> Result<SequenceTable> {
        match mode {
            BlockType::Raw => Ok(SequenceTable::Raw { bits }),
            BlockType::Rle => {
                if input.remaining().len() < 2 {
                    return Err(CodecError::WrongSourceSize);
                }
                let [symbol] = input.read_array()?;
                Ok(SequenceTable::Fse(DecodeTable::rle(symbol & rle_mask)))
            }
            BlockType::Compressed | BlockType::End => {
                let (counts, len) = fse_read_ncount(input.remaining(), max_symbol)
                    .map_err(|_| CodecError::Generic)?;
                if counts.table_log > max_log {
                    return Err(CodecError::CorruptionDetected);
                }
                input.take(len)?;
                Ok(SequenceTable::Fse(DecodeTable::from_counts(&counts)?))
            }
        }
    }

    if src.len() < 5 {
        return Err(CodecError::WrongSourceSize);
    }
    let count = mem_read_le16(src)?;
    let flags = src[2];
    let (dumps_start, dumps_len) = if flags & 2 != 0 {
        (5, u16::from_be_bytes([src[3], src[4]]))
    } else {
        (4, u16::from_be_bytes([flags & 1, src[3]]))
    };
    let mut input = ByteReader::new(&src[dumps_start..]);
    let dumps = input.take(usize::from(dumps_len))?;
    if input.remaining().len() < 3 {
        return Err(CodecError::WrongSourceSize);
    }

    ctx.ll_table = Some(read_table(
        &mut input,
        BlockType::from_tag(flags >> 6),
        LL_BITS,
        MAX_LL,
        LL_FSE_LOG,
        u8::MAX,
    )?);
    ctx.offset_table = Some(read_table(
        &mut input,
        BlockType::from_tag((flags >> 4) & 3),
        OFFSET_BITS,
        MAX_OFFSET,
        OFFSET_FSE_LOG,
        MAX_OFFSET,
    )?);
    ctx.ml_table = Some(read_table(
        &mut input,
        BlockType::from_tag((flags >> 2) & 3),
        ML_BITS,
        MAX_ML,
        ML_FSE_LOG,
        u8::MAX,
    )?);
    Ok((count, dumps, input.remaining()))
}

impl SequenceTable {
    fn start(&self, stream: &mut ReverseBitReader<'_>) -> Result<SequenceSymbolState<'_>> {
        match self {
            Self::Raw { bits } => Ok(SequenceSymbolState::Raw {
                symbol: stream.read_bits(*bits)? as u8,
                bits: *bits,
            }),
            Self::Fse(table) => Ok(SequenceSymbolState::Fse(table.start(stream)?)),
        }
    }
}

impl SequenceSymbolState<'_> {
    fn decode(&mut self, stream: &mut ReverseBitReader<'_>) -> Result<u8> {
        match self {
            Self::Raw { symbol, bits } => {
                let next = stream.read_bits(*bits)? as u8;
                Ok(std::mem::replace(symbol, next))
            }
            Self::Fse(state) => {
                let value = state.symbol();
                state.advance(stream)?;
                Ok(value)
            }
        }
    }
}

fn decode_sequence(state: &mut SequenceState<'_, '_>, last_offset: usize) -> Result<Sequence> {
    fn extend_length(length: u8, max: u8, dumps: &[u8], pos: &mut usize) -> Result<usize> {
        if length != max {
            return Ok(usize::from(length));
        }

        let mut length = usize::from(length);
        if let Some(&add) = dumps.get(*pos) {
            *pos += 1;
            if add != u8::MAX {
                length += usize::from(add);
            } else if let Some(bytes) = dumps.get(*pos..*pos + 3) {
                length = mem_read_le24(bytes)? as usize;
                *pos += 3;
            }
            // Legacy decoding keeps using the final dumps byte once exhausted.
            *pos = (*pos).min(dumps.len() - 1);
        }
        Ok(length)
    }

    let lit_code = state.state_ll.decode(&mut state.bits)?;
    let previous_offset = std::mem::replace(&mut state.prev_offset, last_offset);
    let repeat_offset = if lit_code == 0 {
        previous_offset
    } else {
        last_offset
    };
    let lit_length = extend_length(lit_code, MAX_LL, state.dumps, &mut state.dumps_pos)?;
    let offset_code = state.state_offset.decode(&mut state.bits)?;
    let offset = if offset_code == 0 {
        repeat_offset
    } else {
        let bits = offset_code - 1;
        // The last five slots in the reference prefix table are all 1.
        let prefix = if offset_code <= 26 { 1 << bits } else { 1 };
        prefix + state.bits.read_bits(bits)? as usize
    };
    let match_code = state.state_ml.decode(&mut state.bits)?;
    let match_length = extend_length(match_code, MAX_ML, state.dumps, &mut state.dumps_pos)?;
    Ok(Sequence {
        lit_length,
        offset,
        match_length: match_length + MIN_MATCH,
    })
}

fn exec_sequence(
    dst: &mut [u8],
    start: usize,
    base: usize,
    sequence: Sequence,
    literals: &mut &[u8],
) -> Result<usize> {
    let literal_end = start + sequence.lit_length;
    let match_end = literal_end + sequence.match_length;
    if match_end > dst.len() {
        return Err(CodecError::DestinationTooSmall);
    }
    let (prefix, rest) = literals
        .split_at_checked(sequence.lit_length)
        .ok_or(CodecError::CorruptionDetected)?;
    // Keep the v0.3 capacity rule without writing the wild-copy padding.
    if dst.len() - literal_end < 8 {
        return Err(CodecError::DestinationTooSmall);
    }
    let history = literal_end
        .checked_sub(base)
        .ok_or(CodecError::CorruptionDetected)?;
    if sequence.offset == 0 || sequence.offset > history as u32 as usize {
        return Err(CodecError::CorruptionDetected);
    }

    dst[start..literal_end].copy_from_slice(prefix);
    for pos in literal_end..match_end {
        dst[pos] = dst[pos - sequence.offset];
    }
    *literals = rest;
    Ok(match_end - start)
}

fn decompress_sequences(
    ctx: &mut DecodeContext,
    dst: &mut [u8],
    start: usize,
    base: usize,
    src: &[u8],
    literals_src: &[u8],
) -> Result<usize> {
    let (count, dumps, payload) = decode_seq_headers(ctx, src)?;
    let mut bits = ReverseBitReader::new(payload).map_err(|_| CodecError::CorruptionDetected)?;
    let mut state = SequenceState {
        state_ll: ctx
            .ll_table
            .as_ref()
            .ok_or(CodecError::MissingInitialization)?
            .start(&mut bits)?,
        state_offset: ctx
            .offset_table
            .as_ref()
            .ok_or(CodecError::MissingInitialization)?
            .start(&mut bits)?,
        state_ml: ctx
            .ml_table
            .as_ref()
            .ok_or(CodecError::MissingInitialization)?
            .start(&mut bits)?,
        bits,
        prev_offset: 4,
        dumps,
        dumps_pos: 0,
    };
    let mut literals = if let Some(offset) = ctx.lit_input_start {
        &literals_src[offset..offset + ctx.lit_size]
    } else {
        &ctx.lit_buffer[..ctx.lit_size]
    };
    let mut last_offset = state.prev_offset;
    let mut written = start;
    for _ in 0..count {
        let sequence = decode_sequence(&mut state, last_offset)?;
        last_offset = sequence.offset;
        written += exec_sequence(dst, written, base, sequence, &mut literals)?;
    }
    if state.bits.remaining_bits() != 0 {
        return Err(CodecError::CorruptionDetected);
    }
    written += copy_uncompressed_block(&mut dst[written..], literals)?;
    Ok(written - start)
}

fn decompress_block(
    ctx: &mut DecodeContext,
    dst: &mut [u8],
    start: usize,
    base: usize,
    src: &[u8],
) -> Result<usize> {
    let literal_size = decode_literals_block(ctx, src)?;
    let (literals_src, sequence_src) = src.split_at(literal_size);
    decompress_sequences(ctx, dst, start, base, sequence_src, literals_src)
}

/// Little-endian magic for v0.3 frames.
pub const MAGIC: u32 = ZSTD_MAGIC_NUMBER;

fn frame_payload(src: &[u8]) -> Result<&[u8]> {
    if src.len() < FRAME_HEADER_SIZE + BLOCK_HEADER_SIZE {
        return Err(CodecError::WrongSourceSize);
    }
    if mem_read_le32(src)? != MAGIC {
        return Err(CodecError::UnknownPrefix);
    }
    Ok(&src[FRAME_HEADER_SIZE..])
}

/// Finds the first frame's compressed extent and its size bound without decoding blocks.
pub fn frame_size_info(src: &[u8]) -> Result<FrameSizeInfo> {
    let mut input = frame_payload(src)?;
    let mut block_count = 0;
    loop {
        let payload_size = get_block_properties(input)?.payload_size();
        input = &input[BLOCK_HEADER_SIZE..];
        if payload_size == 0 {
            return Ok(FrameSizeInfo {
                compressed_size: src.len() - input.len(),
                decompressed_bound: (block_count as u64)
                    .checked_mul(BLOCK_SIZE as u64)
                    .ok_or(CodecError::WrongSourceSize)?,
                block_count,
            });
        }
        input = input
            .get(payload_size..)
            .ok_or(CodecError::WrongSourceSize)?;
        block_count += 1;
    }
}

/// Decodes a single v0.3 frame into `dst`.
pub fn decompress_frame(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    DecodeContext::new()?.decompress_frame(src, dst)
}

impl DecodeContext {
    pub fn new() -> Result<Self> {
        let mut lit_buffer = Vec::new();
        lit_buffer.try_reserve_exact(BLOCK_SIZE)?;
        lit_buffer.resize(BLOCK_SIZE, 0);
        Ok(Self {
            ll_table: None,
            offset_table: None,
            ml_table: None,
            previous_dst_end: None,
            base: None,
            expected: FRAME_HEADER_SIZE,
            phase: DecodePhase::FrameHeader,
            lit_input_start: None,
            lit_size: 0,
            lit_buffer,
        })
    }

    /// Decodes one frame, reusing this context's entropy and literal storage.
    pub fn decompress_frame(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        let mut input = frame_payload(src)?;
        let mut written = 0;
        loop {
            let block = get_block_properties(input)?;
            input = &input[BLOCK_HEADER_SIZE..];
            let (payload, rest) = input
                .split_at_checked(block.payload_size())
                .ok_or(CodecError::WrongSourceSize)?;

            match block.block_type {
                BlockType::End if !rest.is_empty() => return Err(CodecError::WrongSourceSize),
                BlockType::End => return Ok(written),
                BlockType::Rle => return Err(CodecError::Generic),
                // The one-shot C loop ends on any zero stored size.
                _ if payload.is_empty() => return Ok(written),
                BlockType::Raw => written += copy_uncompressed_block(&mut dst[written..], payload)?,
                BlockType::Compressed => {
                    written += decompress_block(self, dst, written, 0, payload)?
                }
            }
            input = rest;
        }
    }

    /// Starts a new exact-input stream and discards the previous output history.
    pub fn reset(&mut self) {
        self.expected = FRAME_HEADER_SIZE;
        self.phase = DecodePhase::FrameHeader;
        self.previous_dst_end = None;
        self.base = None;
    }

    pub fn next_src_size(&self) -> usize {
        self.expected
    }

    /// Supplies exactly `next_src_size()` bytes and returns the output byte count.
    /// To retain match history, pass the same logical output buffer on each step,
    /// including header steps, with `dst_start` just after the last output.
    /// Pass a new output segment with offset zero to discard earlier history.
    pub fn decode_step(&mut self, src: &[u8], dst: &mut [u8], dst_start: usize) -> Result<usize> {
        if src.len() != self.expected {
            return Err(CodecError::WrongSourceSize);
        }
        if dst_start > dst.len() {
            return Err(CodecError::DestinationTooSmall);
        }
        if self.previous_dst_end != Some(dst_start) {
            self.base = Some(dst_start);
        }

        match self.phase {
            DecodePhase::FrameHeader => {
                if mem_read_le32(src)? != MAGIC {
                    return Err(CodecError::UnknownPrefix);
                }
                self.phase = DecodePhase::BlockHeader;
                self.expected = BLOCK_HEADER_SIZE;
                Ok(0)
            }
            DecodePhase::BlockHeader => {
                let block = get_block_properties(src)?;
                self.expected = block.payload_size();
                self.phase = match block.block_type {
                    BlockType::End => DecodePhase::FrameHeader,
                    other => DecodePhase::BlockPayload(other),
                };
                Ok(0)
            }
            DecodePhase::BlockPayload(kind) => {
                let decoded = match kind {
                    BlockType::Rle => return Err(CodecError::Generic),
                    BlockType::End => Ok(0),
                    BlockType::Raw => copy_uncompressed_block(&mut dst[dst_start..], src),
                    BlockType::Compressed => {
                        decompress_block(self, dst, dst_start, self.base.unwrap_or(dst_start), src)
                    }
                };
                self.phase = DecodePhase::BlockHeader;
                self.expected = BLOCK_HEADER_SIZE;
                let written = decoded?;
                self.previous_dst_end = Some(dst_start + written);
                Ok(written)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        copy_uncompressed_block, decompress_frame, frame_size_info, fse_build_dtable_raw,
        fse_build_dtable_rle, fse_decompress, fse_decompress_using_dtable, fse_read_ncount,
        huf_decode_stream_x4, huf_decompress, huf_decompress4x2, huf_read_dtable_x4, mem_32bits,
        mem_64bits, mem_is_little_endian, mem_read16, mem_read32, mem_read64, mem_read_le16,
        mem_read_le24, mem_read_le32, mem_read_le64, mem_read_le_usize, mem_write16,
        mem_write_le16, BitStreamStatus, DecodeContext, LegacyBitStream, LegacyFseState,
    };
    use zstd_core::CodecError;

    #[test]
    fn huffman_selector_decodes_paired_entries_from_all_four_streams() {
        let mut src = vec![242, 1, 1, 1, 1, 1, 1];
        for byte in [0xaa, 0x55, 0x55, 0xaa] {
            src.extend([byte; 256]);
            src.push(1);
        }
        let mut dst = [0xff; 8192];
        assert_eq!(huf_decompress(&mut dst, &src), Ok(8192));
        for (stream, first) in dst.chunks_exact(2048).zip([1, 0, 0, 1]) {
            assert!(stream
                .chunks_exact(2)
                .all(|pair| pair == [first, 1 - first]));
        }
        *src.last_mut().unwrap() = 2;
        assert_eq!(
            huf_decompress(&mut dst, &src),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn frame_probe_skips_rle_payloads_but_one_shot_rejects_them() {
        let src = [0x23, 0xb5, 0x2f, 0xfd, 0x80, 0, 5, b'x', 0xc0, 0, 0, 0xff];
        let info = frame_size_info(&src).unwrap();
        assert_eq!(info.compressed_size, 11);
        assert_eq!(info.decompressed_bound, 131_072);
        assert_eq!(info.block_count, 1);
        assert_eq!(
            frame_size_info(&src[..10]),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(
            decompress_frame(&src, &mut [0; 8]),
            Err(CodecError::Generic)
        );
        assert_eq!(
            decompress_frame(&[0x23, 0xb5, 0x2f, 0xfd, 0xc0, 0, 0, 0xff], &mut []),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn compressed_block_decodes_raw_fse_tables_and_overlapping_matches() {
        let src = [
            0x23, 0xb5, 0x2f, 0xfd, 0, 0, 16, 0x11, 0, 0, b'a', b'b', b'c', b'd', 1, 0, 0x54, 0, 0,
            0, 0x40, 0x18, 0x44, 0xc0, 0, 0,
        ];
        let mut dst = [0; 12];
        assert_eq!(decompress_frame(&src, &mut dst), Ok(12));
        assert_eq!(&dst, b"abcdabcdabcd");
        assert_eq!(
            decompress_frame(&src, &mut dst[..11]),
            Err(CodecError::DestinationTooSmall)
        );
    }

    #[test]
    fn compressed_block_decodes_normalized_fse_and_long_match_lengths() {
        // Literal length 1 uses a normalized FSE table. RLE codes supply
        // offset 1 and the match escape, whose 24-bit extension is 12.
        let src = [
            0x23, 0xb5, 0x2f, 0xfd, 0, 0, 18, 6, 0, 0, b'x', 1, 0, 0x2a, 0, 4, 0xff, 12, 0, 0,
            0x10, 0x3f, 0xe1, 0x7f, 0x46, 0xc0, 0, 0,
        ];
        let mut dst = [0; 17];
        assert_eq!(decompress_frame(&src, &mut dst), Ok(17));
        assert_eq!(dst, [b'x'; 17]);
    }

    #[test]
    fn raw_literal_scratch_path_preserves_the_legacy_copy_origin() {
        let src = [
            0x23, 0xb5, 0x2f, 0xfd, 0, 0, 14, 0x11, 0, 0, b'a', b'b', b'c', b'd', 0, 0, 0x54, 0, 0,
            0, 4, 0xc0, 0, 0,
        ];
        let mut dst = [0; 4];
        assert_eq!(decompress_frame(&src, &mut dst), Ok(4));
        assert_eq!(dst, [0x11, 0, 0, b'a']);
    }

    #[test]
    fn exact_input_stream_keeps_only_contiguous_output_history() {
        let magic = [0x23, 0xb5, 0x2f, 0xfd];
        // No literals, one sequence: repeat distance 4 and match length 4.
        let match_block = [1, 0, 0, 1, 0, 0xa8, 0, 0, 0, 0, 1];
        let mut ctx = DecodeContext::new().unwrap();
        let mut dst = [0; 12];
        for keep_history in [true, false] {
            assert_eq!(ctx.next_src_size(), 4);
            assert_eq!(
                ctx.decode_step(&magic[..3], &mut dst, 0),
                Err(CodecError::WrongSourceSize)
            );
            assert_eq!(ctx.decode_step(&magic, &mut dst, 0), Ok(0));
            assert_eq!(ctx.next_src_size(), 3);
            assert_eq!(ctx.decode_step(&[0x40, 0, 4], &mut dst, 0), Ok(0));
            assert_eq!(ctx.next_src_size(), 4);
            assert_eq!(ctx.decode_step(b"abcd", &mut dst, 0), Ok(4));
            assert_eq!(ctx.decode_step(&[0, 0, 11], &mut dst, 4), Ok(0));
            assert_eq!(ctx.next_src_size(), match_block.len());
            if keep_history {
                assert_eq!(ctx.decode_step(&match_block, &mut dst, 4), Ok(4));
                assert_eq!(&dst[..8], b"abcdabcd");
            } else {
                assert_eq!(
                    ctx.decode_step(&match_block, &mut dst, 0),
                    Err(CodecError::CorruptionDetected)
                );
            }
            assert_eq!(ctx.next_src_size(), 3);
            assert_eq!(ctx.decode_step(&[0xc0, 0, 0], &mut dst, 8), Ok(0));
            assert_eq!(ctx.next_src_size(), 0);
            ctx.reset();
        }
    }

    #[test]
    fn raw_block_copies_only_the_payload_with_exact_or_spare_capacity() {
        let payload = [0x00, 0x7f, 0xff];
        for end in [4, 5] {
            let mut dst = [0xa5; 6];
            assert_eq!(copy_uncompressed_block(&mut dst[1..end], &payload), Ok(3));
            assert_eq!(dst, [0xa5, 0x00, 0x7f, 0xff, 0xa5, 0xa5]);
        }
    }

    #[test]
    fn raw_block_rejects_a_short_destination_without_copying_a_prefix() {
        let mut dst = [0xa5; 2];
        assert_eq!(
            copy_uncompressed_block(&mut dst, &[0x00, 0x7f, 0xff]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(dst, [0xa5; 2]);
    }

    #[test]
    fn empty_raw_block_leaves_the_destination_unchanged() {
        let mut dst = [0xa5];
        assert_eq!(copy_uncompressed_block(&mut dst, &[]), Ok(0));
        assert_eq!(dst, [0xa5]);
        assert_eq!(copy_uncompressed_block(&mut [], &[]), Ok(0));
    }

    #[test]
    fn memory_portability_probes_match_native_word_layout() {
        assert_eq!(mem_32bits(), size_of::<usize>() == 4);
        assert_eq!(mem_64bits(), size_of::<usize>() == 8);
        assert_eq!(mem_is_little_endian(), 1u32.to_ne_bytes()[0] == 1);
    }

    #[test]
    fn memory_reads_accept_offset_slices_and_reject_truncation() {
        let bytes = [0xee, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0xff];
        let src = &bytes[1..];
        assert_eq!(mem_read16(src), Ok(0x3412u16.to_le()));
        assert_eq!(mem_read32(src), Ok(0x7856_3412u32.to_le()));
        assert_eq!(mem_read64(src), Ok(0xf0de_bc9a_7856_3412u64.to_le()));
        assert_eq!(mem_read_le16(src), Ok(0x3412));
        assert_eq!(mem_read_le24(src), Ok(0x56_3412));
        assert_eq!(mem_read_le32(src), Ok(0x7856_3412));
        assert_eq!(mem_read_le64(src), Ok(0xf0de_bc9a_7856_3412));
        assert_eq!(
            mem_read_le_usize(src),
            Ok(0xf0de_bc9a_7856_3412u64 as usize)
        );

        assert_eq!(mem_read16(&src[..1]), Err(CodecError::WrongSourceSize));
        assert_eq!(mem_read32(&src[..3]), Err(CodecError::WrongSourceSize));
        assert_eq!(mem_read64(&src[..7]), Err(CodecError::WrongSourceSize));
        assert_eq!(mem_read_le24(&src[..2]), Err(CodecError::WrongSourceSize));
        assert_eq!(
            mem_read_le_usize(&src[..size_of::<usize>() - 1]),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn memory_writes_preserve_adjacent_bytes_and_fail_without_partial_writes() {
        let mut dst = [0xee; 4];
        mem_write16(&mut dst[1..], 0x1234).unwrap();
        let [first, second] = 0x1234u16.to_ne_bytes();
        assert_eq!(dst, [0xee, first, second, 0xee]);
        mem_write_le16(&mut dst[1..], 0xabcd).unwrap();
        assert_eq!(dst, [0xee, 0xcd, 0xab, 0xee]);
        assert_eq!(
            mem_write_le16(&mut dst[1..2], 0x1234),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(dst, [0xee, 0xcd, 0xab, 0xee]);
    }

    #[test]
    fn reverse_bitstream_distinguishes_end_marker_completion_and_overread() {
        assert!(matches!(
            LegacyBitStream::new(&[]),
            Err(CodecError::WrongSourceSize)
        ));
        assert!(matches!(
            LegacyBitStream::new(&[0x01, 0x00]),
            Err(CodecError::Generic)
        ));
        let mut stream = LegacyBitStream::new(&[0b0001_1010]).unwrap();
        assert!(matches!(
            stream.reload().unwrap(),
            BitStreamStatus::EndOfBuffer
        ));
        assert_eq!(stream.look(3), 0b101);
        assert_eq!(stream.read(0), 0);
        assert_eq!(stream.read_fast(3), 0b101);
        assert_eq!(stream.read(1), 0);
        assert!(matches!(
            stream.reload().unwrap(),
            BitStreamStatus::Completed
        ));
        stream.skip(1);
        assert!(matches!(
            stream.reload().unwrap(),
            BitStreamStatus::Overflow
        ));
    }

    #[test]
    fn reverse_bitstream_reloads_across_multiple_machine_words() {
        let mut input: Vec<u8> = (0..3 * size_of::<usize>() as u8).collect();
        input.push(1);
        let mut stream = LegacyBitStream::new(&input).unwrap();
        assert!(matches!(
            stream.reload().unwrap(),
            BitStreamStatus::Unfinished
        ));
        for &byte in input[..input.len() - 1].iter().rev() {
            assert_eq!(stream.read_fast(8), usize::from(byte));
            stream.reload().unwrap();
        }
        assert!(stream.is_finished());
    }

    #[test]
    fn fse_decodes_balanced_normalized_counts_and_checks_output_capacity() {
        // Two counts of 16 at log 5, followed by states 0 and 3 and two zero transitions.
        let src = [0x10, 0x3f, 0x0c, 0x10];
        let (counts, header) = fse_read_ncount(&src, 1).unwrap();
        assert_eq!(
            (counts.table_log, counts.counts.as_slice(), header),
            (5, &[16, 16][..], 2)
        );
        let mut dst = [0xff; 3];
        assert_eq!(fse_decompress(&mut dst, &src), Ok(2));
        assert_eq!(dst, [0, 1, 0xff]);
        assert_eq!(
            fse_decompress(&mut dst[..1], &src),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            fse_decompress(&mut dst, &src[..3]),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn fse_raw_table_decodes_interleaved_states_and_rejects_nonterminal_states() {
        let table = fse_build_dtable_raw(2).unwrap();
        let mut dst = [0xff; 5];
        assert_eq!(
            fse_decompress_using_dtable(&mut dst, &[0x90, 0x16], &table),
            Ok(4)
        );
        assert_eq!(dst, [1, 2, 2, 1, 0xff]);
        assert_eq!(
            fse_decompress_using_dtable(&mut dst, &[0x91, 0x16], &table),
            Err(CodecError::CorruptionDetected)
        );
        assert!(matches!(fse_build_dtable_raw(0), Err(CodecError::Generic)));
    }

    #[test]
    fn fse_rle_table_yields_its_symbol_without_reading_payload_bits() {
        let table = fse_build_dtable_rle(0x91);
        let mut stream = LegacyBitStream::new(&[1]).unwrap();
        let mut state = LegacyFseState::new(&table, &mut stream).unwrap();
        assert_eq!(state.decode_symbol(&mut stream, false), 0x91);
        assert!(state.is_finished());
        assert!(stream.is_finished());
    }

    #[test]
    fn huffman_x2_decodes_four_segments_and_requires_all_bits_to_be_consumed() {
        // Equal-weight symbols, three one-byte jump lengths, then the four streams.
        let mut src = [242, 1, 0, 1, 0, 1, 0, 0x06, 0x05, 0x07, 0x02];
        let mut dst = [0xff; 8];
        assert_eq!(huf_decompress4x2(&mut dst[..7], &src), Ok(7));
        assert_eq!(dst, [1, 0, 0, 1, 1, 1, 0, 0xff]);
        src[10] = 0x04;
        assert_eq!(
            huf_decompress4x2(&mut dst[..7], &src),
            Err(CodecError::CorruptionDetected)
        );
        src[1] = 0xff;
        assert_eq!(
            huf_decompress4x2(&mut dst[..7], &src),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn huffman_x4_decodes_mixed_lengths_into_an_odd_sized_output() {
        // Explicit weights 1, 1 and inferred weight 2 encode symbols as 00, 01, 1.
        let header = [129, 0x11];
        let (table, consumed) = huf_read_dtable_x4(&header, 4).unwrap();
        assert_eq!(consumed, header.len());
        let mut stream = LegacyBitStream::new(&[0x8d, 0x01]).unwrap();
        let mut dst = [0xff; 6];
        assert_eq!(
            huf_decode_stream_x4(&mut dst[..5], &mut stream, &table),
            Ok(5)
        );
        assert_eq!(dst, [2, 0, 1, 2, 1, 0xff]);
        assert!(stream.is_finished());
        assert!(matches!(
            huf_read_dtable_x4(&header, 1),
            Err(CodecError::TableLogTooLarge)
        ));
        assert!(matches!(
            huf_read_dtable_x4(&header[..1], 4),
            Err(CodecError::WrongSourceSize)
        ));
        assert!(matches!(
            huf_read_dtable_x4(&[129, 0x00], 4),
            Err(CodecError::CorruptionDetected)
        ));
    }
}
