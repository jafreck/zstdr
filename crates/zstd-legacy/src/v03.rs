use zstd_core::bitstream::ReverseBitReader;
use zstd_core::fse::{DecodeState, DecodeTable};
use zstd_core::wire::BlockType;
use zstd_core::{CodecError, Result};

struct DecodeContext {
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

#[cfg(test)]
mod tests {
    use super::{
        copy_uncompressed_block, fse_build_dtable_raw, fse_build_dtable_rle, fse_decompress,
        fse_decompress_using_dtable, fse_read_ncount, huf_decode_stream_x4, huf_decompress4x2,
        huf_read_dtable_x4, mem_32bits, mem_64bits, mem_is_little_endian, mem_read_le16,
        mem_read_le24, mem_read_le32, mem_read_le64, mem_read_le_usize, mem_read16, mem_read32,
        mem_read64, mem_write_le16, mem_write16, BitStreamStatus, LegacyBitStream, LegacyFseState,
    };
    use zstd_core::CodecError;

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
