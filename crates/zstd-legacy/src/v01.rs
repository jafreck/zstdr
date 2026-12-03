// Derived from zstd_v01.c, copyright (c) Yann Collet, Meta Platforms, Inc.
// and affiliates. Licensed under BSD-3-Clause OR GPL-2.0-only.

use zstd_core::{CodecError, Result};

use super::FrameSizeInfo;

const FSE_MAX_MEMORY_USAGE: u8 = 14;
const FSE_DEFAULT_MEMORY_USAGE: u8 = 13;
const FSE_MAX_TABLE_LOG: u8 = FSE_MAX_MEMORY_USAGE - 2;
const FSE_DEFAULT_TABLE_LOG: u8 = FSE_DEFAULT_MEMORY_USAGE - 2;
const FSE_MIN_TABLE_LOG: u8 = 5;
const FSE_ABSOLUTE_MAX_TABLE_LOG: u8 = 15;
const FSE_MAX_SYMBOL_VALUE: u8 = u8::MAX;
const FSE_MAX_TABLE_SIZE: usize = 1 << FSE_MAX_TABLE_LOG;

const HUF_MAX_SYMBOL_VALUE: usize = u8::MAX as usize;
const HUF_DEFAULT_TABLE_LOG: u8 = 12;
const HUF_MAX_TABLE_LOG: u8 = 12;
const HUF_ABSOLUTE_MAX_TABLE_LOG: u8 = 16;

const _: () = assert!(FSE_MAX_TABLE_LOG <= FSE_ABSOLUTE_MAX_TABLE_LOG);
const _: () = assert!(2 * FSE_MAX_TABLE_SIZE - 1 <= u16::MAX as usize);
const _: () = assert!(HUF_MAX_TABLE_LOG <= HUF_ABSOLUTE_MAX_TABLE_LOG);

struct FseSymbolCompressionTransform {
    delta_find_state: i32,
    delta_nb_bits: u32,
}

struct FseCTable {
    states: Vec<u16>,
    transforms: Vec<FseSymbolCompressionTransform>,
}

struct FseCStream<'a> {
    bit_container: usize,
    bit_position: u32,
    dst: &'a mut [u8],
    position: usize,
}

struct FseCState<'a> {
    value: isize,
    table: &'a FseCTable,
    state_log: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct FseDecodeEntry {
    new_state: u16,
    symbol: u8,
    bit_count: u8,
}

#[derive(Clone, Debug)]
struct FseDTableHeader {
    table_log: u8,
    fast_mode: bool,
}

#[derive(Clone, Debug)]
struct FseDTable {
    header: FseDTableHeader,
    entries: Vec<FseDecodeEntry>,
}

impl FseDTable {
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
        let table_size = 1usize << table_log;
        if counts.iter().any(|&count| count < -1)
            || counts
                .iter()
                .map(|&count| usize::from(count.unsigned_abs()))
                .sum::<usize>()
                != table_size
        {
            return Err(CodecError::Generic);
        }

        // The header is separate, so only the 2^table_log entries need storage.
        let mut entries = vec![FseDecodeEntry::default(); table_size];
        let mut symbol_next = [0u16; FSE_MAX_SYMBOL_VALUE as usize + 1];
        let mut positive_end = table_size;
        let mut fast_mode = true;
        for (symbol, &count) in counts.iter().enumerate() {
            if count == -1 {
                positive_end -= 1;
                entries[positive_end].symbol = symbol as u8;
                symbol_next[symbol] = 1;
            } else {
                fast_mode &= (count as usize) < table_size / 2;
                symbol_next[symbol] = count as u16;
            }
        }

        let table_mask = table_size - 1;
        let step = (table_size >> 1) + (table_size >> 3) + 3;
        let mut position = 0;
        for (symbol, &count) in counts.iter().enumerate() {
            for _ in 0..count {
                entries[position].symbol = symbol as u8;
                loop {
                    position = (position + step) & table_mask;
                    if position < positive_end {
                        break;
                    }
                }
            }
        }
        if position != 0 {
            return Err(CodecError::Generic);
        }

        for entry in &mut entries {
            let next = &mut symbol_next[usize::from(entry.symbol)];
            entry.bit_count = table_log - next.ilog2() as u8;
            entry.new_state = (*next << entry.bit_count) - table_size as u16;
            *next += 1;
        }
        Ok(Self {
            header: FseDTableHeader {
                table_log,
                fast_mode,
            },
            entries,
        })
    }

    fn rle(symbol: u8) -> Self {
        Self {
            header: FseDTableHeader {
                table_log: 0,
                fast_mode: false,
            },
            entries: vec![FseDecodeEntry {
                symbol,
                new_state: 0,
                bit_count: 0,
            }],
        }
    }

    fn raw(bit_count: u8) -> Result<Self> {
        if bit_count == 0 {
            return Err(CodecError::Generic);
        }
        if bit_count > FSE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        Ok(Self {
            header: FseDTableHeader {
                table_log: bit_count,
                fast_mode: true,
            },
            entries: (0..1usize << bit_count)
                .map(|symbol| FseDecodeEntry {
                    new_state: 0,
                    symbol: symbol as u8,
                    bit_count,
                })
                .collect(),
        })
    }
}

fn fse_read_ncount(src: &[u8], max_symbol: u8) -> Result<(Vec<i16>, u8, usize)> {
    let last_window = src
        .len()
        .checked_sub(4)
        .ok_or(CodecError::WrongSourceSize)?;
    let read_window = |offset: usize| {
        u32::from_le_bytes([
            src[offset],
            src[offset + 1],
            src[offset + 2],
            src[offset + 3],
        ])
    };
    let mut offset = 0;
    let mut bits = read_window(offset);
    let table_log = (bits as u8 & 15) + FSE_MIN_TABLE_LOG;
    if table_log > FSE_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    bits >>= 4;
    let mut used = 4;
    let mut threshold = 1u32 << table_log;
    let mut remaining = threshold + 1;
    let mut width = u32::from(table_log);
    let max_symbol = usize::from(max_symbol);
    let mut counts = Vec::with_capacity(max_symbol + 1);
    let mut previous_zero = false;

    while remaining > 1 && counts.len() <= max_symbol {
        if previous_zero {
            let mut end = counts.len();
            while bits & 0xffff == 0xffff {
                end += 24;
                if last_window - offset >= 2 {
                    offset += 2;
                    bits = read_window(offset) >> used;
                } else {
                    bits >>= 16;
                    used += 16;
                }
            }
            while bits & 3 == 3 {
                end += 3;
                bits >>= 2;
                used += 2;
            }
            end += (bits & 3) as usize;
            used += 2;
            if end > max_symbol {
                return Err(CodecError::MaxSymbolValueTooSmall);
            }
            counts.resize(end, 0);
            if (used / 8) as usize <= last_window - offset {
                offset += (used / 8) as usize;
                used %= 8;
                bits = read_window(offset) >> used;
            } else {
                bits >>= 2;
            }
        }

        let cutoff = 2 * threshold - 1 - remaining;
        let low = bits & (threshold - 1);
        let encoded = if low < cutoff {
            used += width;
            low
        } else {
            used += width + 1;
            let wide = bits & (2 * threshold - 1);
            if wide >= threshold {
                wide - cutoff
            } else {
                wide
            }
        };
        let count = (encoded as i32 - 1) as i16;
        remaining -= u32::from(count.unsigned_abs());
        counts.push(count);
        previous_zero = count == 0;
        while remaining < threshold {
            width -= 1;
            threshold >>= 1;
        }

        // At the end, keep the last four-byte window and count bits from it.
        let advance = ((used / 8) as usize).min(last_window - offset);
        offset += advance;
        used -= (advance * 8) as u32;
        bits = read_window(offset).wrapping_shr(used);
    }
    if remaining != 1 {
        return Err(CodecError::Generic);
    }
    let consumed = offset + used.div_ceil(8) as usize;
    if consumed > src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    Ok((counts, table_log, consumed))
}

const FSE_WORD_BYTES: usize = size_of::<usize>();

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum FseDStreamStatus {
    Unfinished,
    EndOfBuffer,
    Completed,
    TooFar,
}

struct FseDStream<'a> {
    source: &'a [u8],
    offset: usize,
    bit_container: usize,
    bits_consumed: u32,
}

impl<'a> FseDStream<'a> {
    fn new(source: &'a [u8]) -> Result<Self> {
        let last = *source.last().ok_or(CodecError::WrongSourceSize)?;
        let stop_bit = last.checked_ilog2().ok_or(CodecError::Generic)?;
        let offset = source.len().saturating_sub(FSE_WORD_BYTES);
        let mut word = [0; FSE_WORD_BYTES];
        let tail = &source[offset..];
        word[..tail.len()].copy_from_slice(tail);
        Ok(Self {
            source,
            offset,
            bit_container: usize::from_le_bytes(word),
            bits_consumed: 8 - stop_bit + 8 * (FSE_WORD_BYTES - tail.len()) as u32,
        })
    }

    fn look_bits(&self, width: u8) -> usize {
        // The extra shift makes the zero-bit FSE transition return zero.
        (self.bit_container.wrapping_shl(self.bits_consumed) >> 1)
            .wrapping_shr((usize::BITS - 1).wrapping_sub(u32::from(width)))
    }

    fn look_bits_fast(&self, width: u8) -> usize {
        self.bit_container
            .wrapping_shl(self.bits_consumed)
            .wrapping_shr(usize::BITS.wrapping_sub(u32::from(width)))
    }

    fn skip_bits(&mut self, width: u8) {
        self.bits_consumed += u32::from(width);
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

    fn reload(&mut self) -> FseDStreamStatus {
        if self.bits_consumed > usize::BITS {
            return FseDStreamStatus::TooFar;
        }
        if self.offset == 0 {
            return if self.is_finished() {
                FseDStreamStatus::Completed
            } else {
                FseDStreamStatus::EndOfBuffer
            };
        }

        let requested = (self.bits_consumed / 8) as usize;
        let moved = requested.min(self.offset);
        self.offset -= moved;
        self.bits_consumed -= 8 * moved as u32;
        let mut word = [0; FSE_WORD_BYTES];
        word.copy_from_slice(&self.source[self.offset..self.offset + FSE_WORD_BYTES]);
        self.bit_container = usize::from_le_bytes(word);
        if moved == requested {
            FseDStreamStatus::Unfinished
        } else {
            FseDStreamStatus::EndOfBuffer
        }
    }

    fn is_finished(&self) -> bool {
        self.offset == 0 && self.bits_consumed == usize::BITS
    }
}

struct FseDState<'a> {
    state: usize,
    table: &'a [FseDecodeEntry],
}

impl<'a> FseDState<'a> {
    fn new(stream: &mut FseDStream<'_>, table: &'a FseDTable) -> Self {
        let state = stream.read_bits(table.header.table_log);
        stream.reload();
        Self {
            state,
            table: &table.entries,
        }
    }

    fn decode_symbol(&mut self, stream: &mut FseDStream<'_>) -> u8 {
        let entry = self.table[self.state];
        self.state = usize::from(entry.new_state) + stream.read_bits(entry.bit_count);
        entry.symbol
    }

    fn decode_symbol_fast(&mut self, stream: &mut FseDStream<'_>) -> u8 {
        let entry = self.table[self.state];
        self.state = usize::from(entry.new_state) + stream.read_bits_fast(entry.bit_count);
        entry.symbol
    }

    fn is_finished(&self) -> bool {
        self.state == 0
    }
}

fn fse_decompress_using_table_generic<const FAST: bool>(
    dst: &mut [u8],
    src: &[u8],
    table: &FseDTable,
) -> Result<usize> {
    let mut stream = FseDStream::new(src)?;
    let mut states = [
        FseDState::new(&mut stream, table),
        FseDState::new(&mut stream, table),
    ];
    let decode = |state: &mut FseDState<'_>, stream: &mut FseDStream<'_>| {
        if FAST {
            state.decode_symbol_fast(stream)
        } else {
            state.decode_symbol(stream)
        }
    };
    let mut written = 0;
    'groups: while stream.reload() == FseDStreamStatus::Unfinished && dst.len() - written >= 4 {
        for i in 0..4 {
            dst[written] = decode(&mut states[i % 2], &mut stream);
            written += 1;
            if i % 2 == 0 && 2 * u32::from(FSE_MAX_TABLE_LOG) + 7 > usize::BITS {
                stream.reload();
            }
            if i == 1
                && 4 * u32::from(FSE_MAX_TABLE_LOG) + 7 > usize::BITS
                && stream.reload() > FseDStreamStatus::Unfinished
            {
                break 'groups;
            }
        }
    }

    // Both states must finish. The non-fast tail can still emit zero-bit symbols.
    let mut turn = 0;
    loop {
        let state = &mut states[turn];
        if stream.reload() == FseDStreamStatus::TooFar
            || written == dst.len()
            || (stream.is_finished() && (FAST || state.is_finished()))
        {
            break;
        }
        dst[written] = decode(state, &mut stream);
        written += 1;
        turn ^= 1;
    }

    if stream.is_finished() && states.iter().all(FseDState::is_finished) {
        Ok(written)
    } else if written == dst.len() {
        Err(CodecError::DestinationTooSmall)
    } else {
        Err(CodecError::CorruptionDetected)
    }
}

fn fse_decompress_using_table(dst: &mut [u8], src: &[u8], table: &FseDTable) -> Result<usize> {
    if table.header.fast_mode {
        fse_decompress_using_table_generic::<true>(dst, src, table)
    } else {
        fse_decompress_using_table_generic::<false>(dst, src, table)
    }
}

fn fse_decompress(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (counts, table_log, consumed) = fse_read_ncount(src, FSE_MAX_SYMBOL_VALUE)?;
    if consumed == src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    let table = FseDTable::from_counts(&counts, table_log)?;
    fse_decompress_using_table(dst, &src[consumed..], &table)
}

struct HufCompressionEntry {
    value: u16,
    bit_count: u8,
}

struct HufNode {
    count: u32,
    parent: u16,
    symbol: u8,
    bit_count: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct HufDecodeEntry {
    symbol: u8,
    bit_count: u8,
}

#[derive(Debug)]
struct HufDTable {
    table_log: u8,
    entries: Vec<HufDecodeEntry>,
}

impl HufDTable {
    fn read(src: &[u8], max_table_log: u8) -> Result<(Self, usize)> {
        let (&descriptor, payload) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
        let mut weights = [0; HUF_MAX_SYMBOL_VALUE + 1];
        let (weight_count, stored_size) = match descriptor {
            242..=255 => {
                const RLE_LENGTHS: [usize; 14] =
                    [1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128];
                let count = RLE_LENGTHS[usize::from(descriptor - 242)];
                weights[..count].fill(1);
                (count, 0)
            }
            128..=241 => {
                let count = usize::from(descriptor - 127);
                let size = count.div_ceil(2);
                let packed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
                for (i, weight) in weights[..count].iter_mut().enumerate() {
                    let byte = packed[i / 2];
                    *weight = if i % 2 == 0 { byte >> 4 } else { byte & 15 };
                }
                (count, size)
            }
            _ => {
                let size = usize::from(descriptor);
                let compressed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
                let count = fse_decompress(&mut weights[..HUF_MAX_SYMBOL_VALUE], compressed)?;
                (count, size)
            }
        };

        let mut ranks = [0usize; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1];
        let mut weight_total = 0usize;
        for &weight in &weights[..weight_count] {
            if weight >= HUF_ABSOLUTE_MAX_TABLE_LOG {
                return Err(CodecError::CorruptionDetected);
            }
            ranks[usize::from(weight)] += 1;
            weight_total += (1usize << weight) >> 1;
        }
        let table_log = (weight_total
            .checked_ilog2()
            .ok_or(CodecError::CorruptionDetected)?
            + 1) as u8;
        if table_log > max_table_log || table_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        let size = 1usize << table_log;
        let remainder = size - weight_total;
        if !remainder.is_power_of_two() {
            return Err(CodecError::CorruptionDetected);
        }
        let implied_weight = remainder.ilog2() as u8 + 1;
        weights[weight_count] = implied_weight;
        ranks[usize::from(implied_weight)] += 1;
        if ranks[1] < 2 || ranks[1] % 2 != 0 {
            return Err(CodecError::CorruptionDetected);
        }

        let mut next_rank = 0;
        for (i, rank) in ranks[1..=usize::from(table_log)].iter_mut().enumerate() {
            let count = *rank;
            *rank = next_rank;
            next_rank += count << i;
        }
        let mut entries = vec![HufDecodeEntry::default(); size];
        for (symbol, &weight) in weights[..=weight_count].iter().enumerate() {
            if weight == 0 {
                continue;
            }
            let start = &mut ranks[usize::from(weight)];
            let end = *start + (1usize << (weight - 1));
            entries[*start..end].fill(HufDecodeEntry {
                symbol: symbol as u8,
                bit_count: table_log + 1 - weight,
            });
            *start = end;
        }
        Ok((Self { table_log, entries }, stored_size + 1))
    }

    fn decode_symbol(&self, stream: &mut FseDStream<'_>) -> u8 {
        let entry = self.entries[stream.look_bits_fast(self.table_log)];
        stream.skip_bits(entry.bit_count);
        entry.symbol
    }
}

fn huf_decompress_using_table(dst: &mut [u8], src: &[u8], table: &HufDTable) -> Result<usize> {
    let (header, payload) = src.split_at_checked(6).ok_or(CodecError::WrongSourceSize)?;
    let lengths = [0, 2, 4].map(|i| usize::from(u16::from_le_bytes([header[i], header[i + 1]])));
    if lengths.iter().sum::<usize>() >= payload.len() {
        return Err(CodecError::WrongSourceSize);
    }

    let (first, rest) = payload.split_at(lengths[0]);
    let (second, rest) = rest.split_at(lengths[1]);
    let (third, fourth) = rest.split_at(lengths[2]);
    let mut streams = [
        FseDStream::new(first)?,
        FseDStream::new(second)?,
        FseDStream::new(third)?,
        FseDStream::new(fourth)?,
    ];

    let completed = FseDStreamStatus::Completed as u8;
    let mut status = streams[1].reload() as u8;
    let mut written = 0;
    while status < completed && dst.len() - written >= 16 {
        for (round, row) in dst[written..written + 16].chunks_exact_mut(4).enumerate() {
            for (byte, stream) in row.iter_mut().zip(&mut streams) {
                *byte = table.decode_symbol(stream);
                if usize::BITS == 32 && (round == 1 || (round != 3 && HUF_MAX_TABLE_LOG > 12)) {
                    stream.reload();
                }
            }
        }
        written += 16;
        // The v0.1 format uses the combined reload status of streams two through four.
        status = streams[1..]
            .iter_mut()
            .fold(0, |status, stream| status | stream.reload() as u8);
        streams[0].reload();
    }

    if status != completed {
        return Err(CodecError::CorruptionDetected);
    }
    let tail = &mut streams[0];
    while tail.reload() < FseDStreamStatus::Completed && written < dst.len() {
        dst[written] = table.decode_symbol(tail);
        written += 1;
    }
    if tail.is_finished() {
        Ok(written)
    } else if written == dst.len() {
        Err(CodecError::DestinationTooSmall)
    } else {
        Err(CodecError::CorruptionDetected)
    }
}

fn huf_decompress(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (table, consumed) = HufDTable::read(src, HUF_MAX_TABLE_LOG)?;
    if consumed >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    huf_decompress_using_table(dst, &src[consumed..], &table)
}

pub const MAGIC_NUMBER: u32 = 0xfd2f_b51e;
pub const MAGIC_NUMBER_LE: u32 = u32::from_le_bytes(MAGIC_NUMBER.to_be_bytes());

const KB: usize = 1 << 10;
const BLOCK_SIZE: usize = 128 * KB;
const BLOCK_HEADER_SIZE: usize = 3;
const FRAME_HEADER_SIZE: usize = 4;
const MIN_MATCH: usize = 4;
const ML_BITS: u8 = 7;
const LL_BITS: u8 = 6;
const OFF_BITS: u8 = 5;
const MAX_ML: u8 = (1 << ML_BITS) - 1;
const MAX_LL: u8 = (1 << LL_BITS) - 1;
const MAX_OFF: u8 = (1 << OFF_BITS) - 1;
const ML_FSE_LOG: u8 = 10;
const LL_FSE_LOG: u8 = 10;
const OFF_FSE_LOG: u8 = 9;

#[allow(dead_code)]
mod reference_constants {
    use super::{BLOCK_SIZE, MAX_LL, MAX_ML};

    pub(super) const ZSTD_MEMORY_USAGE: u8 = 17;
    pub(super) const ZSTD_UNALIGNED_ACCESS: bool = cfg!(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "aarch64"
    ));
    pub(super) const HASH_LOG: u8 = ZSTD_MEMORY_USAGE - 2;
    pub(super) const HASH_TABLE_SIZE: usize = 1 << HASH_LOG;
    pub(super) const HASH_MASK: usize = HASH_TABLE_SIZE - 1;
    pub(super) const KNUTH: u32 = 2_654_435_761;
    pub(super) const BIT7: u8 = 1 << 7;
    pub(super) const BIT6: u8 = 1 << 6;
    pub(super) const BIT5: u8 = 1 << 5;
    pub(super) const BIT4: u8 = 1 << 4;
    pub(super) const MB: usize = 1 << 20;
    pub(super) const GB: usize = 1 << 30;
    pub(super) const WORKPLACE_SIZE: usize = BLOCK_SIZE * 3;
    pub(super) const LIT_FSE_LOG: u8 = 11;
    pub(super) const MAX_SEQ: u8 = if MAX_LL < MAX_ML { MAX_ML } else { MAX_LL };
    pub(super) const LITERAL_NOENTROPY: u8 = 63;
    pub(super) const COMMAND_NOENTROPY: u8 = 7;
    pub(super) const VERSION_MAJOR: u32 = 0;
    pub(super) const VERSION_MINOR: u32 = 1;
    pub(super) const VERSION_RELEASE: u32 = 3;
    pub(super) const VERSION_NUMBER: u32 =
        VERSION_MAJOR * 10_000 + VERSION_MINOR * 100 + VERSION_RELEASE;
}

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
enum BlockType {
    Compressed = 0,
    Raw = 1,
    Rle = 2,
    End = 3,
}

struct BlockHeader {
    kind: BlockType,
    size: usize,
}

impl BlockHeader {
    fn read(src: &[u8]) -> Result<Self> {
        let [first, high, low, ..] = *src else {
            return Err(CodecError::WrongSourceSize);
        };
        let kind = match first >> 6 {
            0 => BlockType::Compressed,
            1 => BlockType::Raw,
            2 => BlockType::Rle,
            _ => BlockType::End,
        };
        let size = usize::from(low) | usize::from(high) << 8 | usize::from(first & 7) << 16;
        Ok(Self { kind, size })
    }

    fn stored_size(&self) -> usize {
        match self.kind {
            BlockType::Compressed | BlockType::Raw => self.size,
            BlockType::Rle => 1,
            BlockType::End => 0,
        }
    }
}

enum Literals<'a> {
    Input(&'a [u8]),
    Destination(std::ops::Range<usize>),
}

// Bytes a reference match copy can leave beyond its logical end.
#[derive(Default)]
struct MatchSpill {
    start: usize,
    // Near the end of the destination the eight-byte copy can round up
    // from a limit three bytes beyond the match.
    bytes: [Option<u8>; 10],
}

impl MatchSpill {
    fn get(&self, pos: usize) -> Option<u8> {
        pos.checked_sub(self.start)
            .and_then(|offset| self.bytes.get(offset).copied().flatten())
    }

    fn discard(&mut self, range: std::ops::Range<usize>) {
        for (i, byte) in self.bytes.iter_mut().enumerate() {
            if range.contains(&(self.start + i)) {
                *byte = None;
            }
        }
    }
}

impl Literals<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Input(bytes) => bytes.len(),
            Self::Destination(range) => range.len(),
        }
    }

    fn move_to(&mut self, dst: &mut [u8], pos: usize, len: usize, spill: &mut MatchSpill) {
        match self {
            Self::Input(bytes) => {
                let (prefix, rest) = bytes.split_at(len);
                dst[pos..pos + len].copy_from_slice(prefix);
                *bytes = rest;
            }
            Self::Destination(range) => {
                dst.copy_within(range.start..range.start + len, pos);
                for (i, &byte) in spill.bytes.iter().enumerate() {
                    if let Some(offset) = (spill.start + i).checked_sub(range.start) {
                        if let Some(byte) = byte.filter(|_| offset < len) {
                            dst[pos + offset] = byte;
                        }
                    }
                }
                range.start += len;
            }
        }
        spill.discard(pos..pos + len);
    }
}

fn copy_raw_block(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let out = dst
        .get_mut(..src.len())
        .ok_or(CodecError::DestinationTooSmall)?;
    out.copy_from_slice(src);
    Ok(src.len())
}

fn decompress_literals(
    dst: &mut [u8],
    start: usize,
    flags: u8,
    src: &[u8],
    spill: &mut MatchSpill,
) -> Result<std::ops::Range<usize>> {
    if src.len() <= 3 {
        return Err(CodecError::CorruptionDetected);
    }
    let size =
        (usize::from((flags >> 3) & 7) << 16) | usize::from(u16::from_be_bytes([src[0], src[1]]));
    if size > dst.len() - start {
        return Err(CodecError::DestinationTooSmall);
    }
    let tail = dst.len() - size;
    let written = huf_decompress(&mut dst[tail..], &src[2..]).map_err(|_| CodecError::Generic)?;
    spill.discard(tail..tail + written);
    Ok(tail..dst.len())
}

fn decode_literals_block<'a>(
    dst: &mut [u8],
    start: usize,
    src: &'a [u8],
    spill: &mut MatchSpill,
) -> Result<(Literals<'a>, &'a [u8])> {
    let (header, payload, rest) = take_block(src)?;
    let literals = match header.kind {
        BlockType::Raw => Literals::Input(payload),
        BlockType::Rle => {
            if header.size > dst.len() - start {
                return Err(CodecError::DestinationTooSmall);
            }
            let tail = dst.len() - header.size;
            dst[tail..].fill(payload[0]);
            spill.discard(tail..dst.len());
            Literals::Destination(tail..dst.len())
        }
        BlockType::Compressed => {
            Literals::Destination(decompress_literals(dst, start, src[0], payload, spill)?)
        }
        BlockType::End => return Err(CodecError::Generic),
    };
    Ok((literals, rest))
}

struct SeqHeaders<'a> {
    count: usize,
    dumps: &'a [u8],
    bits: &'a [u8],
    ll_table: FseDTable,
    off_table: FseDTable,
    ml_table: FseDTable,
}

impl<'a> SeqHeaders<'a> {
    fn read(src: &'a [u8]) -> Result<Self> {
        let [count_lo, count_hi, flags, dump_len_lo, dump_len_tail, ..] = *src else {
            return Err(CodecError::WrongSourceSize);
        };
        let count = usize::from(u16::from_le_bytes([count_lo, count_hi]));
        let (header_size, dump_len) = if flags & 2 != 0 {
            (5, u16::from_be_bytes([dump_len_lo, dump_len_tail]))
        } else {
            (4, u16::from_le_bytes([dump_len_lo, flags & 1]))
        };
        let (dumps, mut bits) = src[header_size..]
            .split_at_checked(usize::from(dump_len))
            .ok_or(CodecError::WrongSourceSize)?;
        if bits.len() < 3 {
            return Err(CodecError::WrongSourceSize);
        }

        let ll_table = Self::read_table(&mut bits, flags >> 6, LL_BITS, MAX_LL, LL_FSE_LOG)?;
        let off_table =
            Self::read_table(&mut bits, (flags >> 4) & 3, OFF_BITS, MAX_OFF, OFF_FSE_LOG)?;
        let ml_table = Self::read_table(&mut bits, (flags >> 2) & 3, ML_BITS, MAX_ML, ML_FSE_LOG)?;
        Ok(Self {
            count,
            dumps,
            bits,
            ll_table,
            off_table,
            ml_table,
        })
    }

    fn read_table(
        src: &mut &[u8],
        mode: u8,
        raw_bits: u8,
        max_symbol: u8,
        max_log: u8,
    ) -> Result<FseDTable> {
        if mode == BlockType::Rle as u8 {
            let [symbol, _, ..] = **src else {
                return Err(CodecError::WrongSourceSize);
            };
            *src = &src[1..];
            Ok(FseDTable::rle(symbol))
        } else if mode == BlockType::Raw as u8 {
            FseDTable::raw(raw_bits)
        } else {
            let (counts, log, consumed) =
                fse_read_ncount(src, max_symbol).map_err(|_| CodecError::Generic)?;
            if log > max_log {
                return Err(CodecError::CorruptionDetected);
            }
            *src = &src[consumed..];
            FseDTable::from_counts(&counts, log)
        }
    }
}

#[derive(Default)]
struct Sequence {
    literal_length: usize,
    offset: usize,
    match_length: usize,
}

struct SeqState<'a> {
    stream: FseDStream<'a>,
    ll_state: FseDState<'a>,
    off_state: FseDState<'a>,
    ml_state: FseDState<'a>,
    previous_offset: usize,
    dumps: &'a [u8],
}

impl SeqState<'_> {
    fn extended_length(&mut self, symbol: u8, maximum: u8) -> usize {
        let length = usize::from(symbol);
        if symbol != maximum {
            return length;
        }
        let Some((&extra, rest)) = self.dumps.split_first() else {
            return length;
        };
        self.dumps = rest;
        if extra != u8::MAX {
            return length + usize::from(extra);
        }
        if let [lo, mid, hi, tail @ ..] = rest {
            self.dumps = tail;
            u32::from_le_bytes([*lo, *mid, *hi, 0]) as usize
        } else {
            length
        }
    }

    fn decode_sequence(&mut self, seq: &mut Sequence) {
        let ll = self.ll_state.decode_symbol(&mut self.stream);
        let repeat_offset = if ll != 0 {
            seq.offset
        } else {
            self.previous_offset
        };
        self.previous_offset = seq.offset;
        let literal_length = self.extended_length(ll, MAX_LL);

        let offset_code = self.off_state.decode_symbol(&mut self.stream);
        if usize::BITS == 32 {
            self.stream.reload();
        }
        let nb_bits = offset_code.saturating_sub(1);
        let low_bits = self.stream.read_bits(nb_bits);
        if usize::BITS == 32 {
            self.stream.reload();
        }
        let offset = if offset_code == 0 {
            repeat_offset
        } else {
            1usize
                .wrapping_shl(u32::from(nb_bits))
                .wrapping_add(low_bits)
        };

        let ml = self.ml_state.decode_symbol(&mut self.stream);
        *seq = Sequence {
            literal_length,
            offset,
            match_length: self.extended_length(ml, MAX_ML) + MIN_MATCH,
        };
    }
}

fn exec_sequence(
    dst: &mut [u8],
    pos: usize,
    history_start: usize,
    seq: &Sequence,
    literals: &mut Literals<'_>,
    spill: &mut MatchSpill,
) -> Result<usize> {
    let len = seq.literal_length + seq.match_length;
    if len > dst.len() - pos {
        return Err(CodecError::DestinationTooSmall);
    }
    if seq.literal_length > literals.len() {
        return Err(CodecError::CorruptionDetected);
    }
    let match_start = pos + seq.literal_length;
    if match_start < history_start || seq.offset > (match_start - history_start) as u32 as usize {
        return Err(CodecError::CorruptionDetected);
    }
    if let Literals::Destination(range) = &literals {
        if range
            .start
            .checked_sub(pos)
            .is_some_and(|gap| seq.match_length > gap)
        {
            return Err(CodecError::DestinationTooSmall);
        }
    }

    literals.move_to(dst, pos, seq.literal_length, spill);
    if dst.len() - match_start < 8 {
        return Err(CodecError::DestinationTooSmall);
    }

    let end = pos + len;
    let seed: [u8; 4] = if seq.offset == 0 {
        std::array::from_fn(|i| spill.get(match_start + i).unwrap_or(dst[match_start + i]))
    } else {
        [0; 4]
    };
    for i in match_start..end {
        dst[i] = if seq.offset == 0 {
            seed[(i - match_start) % seed.len()]
        } else {
            let source = i - seq.offset;
            if source < match_start {
                spill.get(source).unwrap_or(dst[source])
            } else {
                dst[source]
            }
        };
    }
    spill.discard(match_start..end);

    // When the reference saves and restores the literal overlap, none of the
    // new speculative bytes survive. Otherwise cache only the rounded copy tail.
    let restores_tail = matches!(literals, Literals::Destination(range)
        if range.start.checked_sub(end).is_some_and(|gap| gap < 12));
    if !restores_tail {
        let copy_limit = if dst.len() - end < 16 - MIN_MATCH {
            dst.len() - 8
        } else {
            end
        };
        let copy_end = match_start + 8 * copy_limit.saturating_sub(match_start).div_ceil(8).max(1);
        let mut next = MatchSpill {
            start: end,
            ..MatchSpill::default()
        };
        for i in 0..next.bytes.len() {
            let pos = end + i;
            next.bytes[i] = if pos >= copy_end {
                spill.get(pos)
            } else if seq.offset == 0 {
                Some(seed[(pos - match_start) % seed.len()])
            } else {
                let source = pos - seq.offset;
                if source < match_start {
                    Some(spill.get(source).unwrap_or(dst[source]))
                } else if source < end {
                    Some(dst[source])
                } else {
                    next.bytes[source - end]
                }
            };
        }
        *spill = next;
    }
    Ok(len)
}

fn decompress_sequences(
    dst: &mut [u8],
    start: usize,
    history_start: usize,
    src: &[u8],
    mut literals: Literals<'_>,
    spill: &mut MatchSpill,
) -> Result<usize> {
    let headers = SeqHeaders::read(src)?;
    let mut stream = FseDStream::new(headers.bits).map_err(|_| CodecError::CorruptionDetected)?;
    let ll_state = FseDState::new(&mut stream, &headers.ll_table);
    let off_state = FseDState::new(&mut stream, &headers.off_table);
    let ml_state = FseDState::new(&mut stream, &headers.ml_table);
    let mut state = SeqState {
        stream,
        ll_state,
        off_state,
        ml_state,
        previous_offset: 1,
        dumps: headers.dumps,
    };

    let mut pos = start;
    let mut seq = Sequence::default();
    let mut remaining = headers.count;
    while state.stream.reload() <= FseDStreamStatus::Completed && remaining != 0 {
        remaining -= 1;
        state.decode_sequence(&mut seq);
        pos += exec_sequence(dst, pos, history_start, &seq, &mut literals, spill)?;
    }
    if !state.stream.is_finished() {
        return Err(CodecError::CorruptionDetected);
    }
    let tail = literals.len();
    if tail > dst.len() - pos {
        return Err(CodecError::DestinationTooSmall);
    }
    literals.move_to(dst, pos, tail, spill);
    Ok(pos + tail - start)
}

fn decompress_block(
    dst: &mut [u8],
    start: usize,
    history_start: usize,
    src: &[u8],
    spill: &mut MatchSpill,
) -> Result<usize> {
    let (literals, seq_src) = decode_literals_block(dst, start, src, spill)?;
    decompress_sequences(dst, start, history_start, seq_src, literals, spill)
}

fn check_magic(src: &[u8]) -> Result<()> {
    let [a, b, c, d, ..] = *src else {
        return Err(CodecError::WrongSourceSize);
    };
    if u32::from_be_bytes([a, b, c, d]) != MAGIC_NUMBER {
        return Err(CodecError::UnknownPrefix);
    }
    Ok(())
}

fn frame_body(src: &[u8]) -> Result<&[u8]> {
    if src.len() < FRAME_HEADER_SIZE + BLOCK_HEADER_SIZE {
        return Err(CodecError::WrongSourceSize);
    }
    check_magic(src)?;
    Ok(&src[FRAME_HEADER_SIZE..])
}

fn take_block(src: &[u8]) -> Result<(BlockHeader, &[u8], &[u8])> {
    let header = BlockHeader::read(src)?;
    let (payload, rest) = src[BLOCK_HEADER_SIZE..]
        .split_at_checked(header.stored_size())
        .ok_or(CodecError::WrongSourceSize)?;
    Ok((header, payload, rest))
}

fn decode_block_payload(
    kind: BlockType,
    src: &[u8],
    dst: &mut [u8],
    start: usize,
    history_start: usize,
    spill: &mut MatchSpill,
) -> Result<usize> {
    if start > dst.len() {
        return Err(CodecError::DestinationTooSmall);
    }
    match kind {
        BlockType::Compressed => decompress_block(dst, start, history_start, src, spill),
        BlockType::Raw => {
            let written = copy_raw_block(&mut dst[start..], src)?;
            spill.discard(start..start + written);
            Ok(written)
        }
        BlockType::Rle => Err(CodecError::Generic), // v0.1 only supports RLE for literals.
        BlockType::End => Ok(0),
    }
}

/// Decodes a v0.1 frame into `dst`, returning the number of bytes written.
pub fn decompress(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    decompress_frame_at(src, dst, 0, 0, &mut MatchSpill::default())
}

fn decompress_frame_at(
    src: &[u8],
    dst: &mut [u8],
    position: usize,
    history_start: usize,
    spill: &mut MatchSpill,
) -> Result<usize> {
    let mut input = frame_body(src)?;
    let mut pos = position;
    loop {
        let (header, payload, rest) = take_block(input)?;
        if payload.is_empty() {
            if matches!(header.kind, BlockType::End) && !rest.is_empty() {
                return Err(CodecError::WrongSourceSize);
            }
            // The one-shot v0.1 loop also stops at a zero-size raw or compressed block.
            return Ok(pos - position);
        }
        pos += decode_block_payload(header.kind, payload, dst, pos, history_start, spill)?;
        input = rest;
    }
}

/// Scans the first v0.1 frame without interpreting any block payload.
pub fn frame_size_info(src: &[u8]) -> Result<FrameSizeInfo> {
    let mut input = frame_body(src)?;
    let mut block_count = 0;
    loop {
        let (_, payload, rest) = take_block(input)?;
        input = rest;
        if payload.is_empty() {
            return Ok(FrameSizeInfo {
                compressed_size: src.len() - input.len(),
                decompressed_bound: (block_count as u64) * BLOCK_SIZE as u64,
                block_count,
            });
        }
        block_count += 1;
    }
}

#[derive(Debug)]
enum DecodeStage {
    FrameHeader { size: usize },
    BlockHeader,
    Block { kind: BlockType, size: usize },
}

impl Default for DecodeStage {
    fn default() -> Self {
        Self::FrameHeader {
            size: FRAME_HEADER_SIZE,
        }
    }
}

/// Exact-input streaming state for a v0.1 frame.
#[derive(Default)]
pub struct Dctx {
    stage: DecodeStage,
    destination: Option<String>,
    destination_origin: usize,
    previous_dst_end: Option<usize>,
    history_base: usize,
    history_start: usize,
    spill: MatchSpill,
}

impl std::fmt::Debug for Dctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dctx")
            .field("stage", &self.stage)
            .field("previous_dst_end", &self.previous_dst_end)
            .field("history_start", &self.history_start)
            .finish_non_exhaustive()
    }
}

impl Dctx {
    /// Creates a reset context. Dropping it releases its owned state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts a new frame and forgets the previous destination and history.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn decompress(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        self.decompress_at(src, dst, 0)
    }

    /// Decodes a frame at `position` and returns the count written there,
    /// without advancing the streaming cursor. To reuse history, pass the same
    /// destination slice origin as the stream, including its history bytes.
    pub fn decompress_at(&mut self, src: &[u8], dst: &mut [u8], position: usize) -> Result<usize> {
        if position > dst.len() {
            return Err(CodecError::DestinationTooSmall);
        }
        if self
            .destination
            .as_ref()
            .is_some_and(|id| *id == format!("{dst:p}"))
        {
            decompress_frame_at(src, dst, position, self.history_start, &mut self.spill)
        } else {
            decompress_frame_at(src, dst, position, position, &mut MatchSpill::default())
        }
    }

    /// Returns the exact input length of the next step, or zero at frame completion.
    /// A zero-length raw or compressed block also has an empty payload step.
    pub fn next_src_size_to_decompress(&self) -> usize {
        match self.stage {
            DecodeStage::FrameHeader { size } | DecodeStage::Block { size, .. } => size,
            DecodeStage::BlockHeader => BLOCK_HEADER_SIZE,
        }
    }

    /// Output starts at `position`. For a contiguous write, the part of `dst`
    /// before `position` can supply live history. A tail-only view is valid
    /// unless a match references history outside that view.
    pub fn decompress_continue(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        position: usize,
    ) -> Result<usize> {
        self.decompress_continue_with_input_size(src, src.len(), dst, position)
    }

    /// Like [`Self::decompress_continue`], with an explicit input length.
    /// After an end header, a declared size of zero lets the decoder check
    /// the next frame's magic if `src` supplies four readable bytes.
    pub fn decompress_continue_with_input_size(
        &mut self,
        src: &[u8],
        src_size: usize,
        dst: &mut [u8],
        position: usize,
    ) -> Result<usize> {
        if src_size != self.next_src_size_to_decompress() {
            return Err(CodecError::WrongSourceSize);
        }
        let read_size = match self.stage {
            DecodeStage::FrameHeader { .. } => FRAME_HEADER_SIZE,
            _ => src_size,
        };
        let src = src.get(..read_size).ok_or(CodecError::WrongSourceSize)?;
        if position > dst.len() {
            return Err(CodecError::DestinationTooSmall);
        }
        // Use a sized prefix to get an address token without slice metadata.
        // It is only a coordinate; all accesses still use the supplied slice.
        let prefix = dst.first_chunk::<0>().expect("an empty prefix always fits");
        let address = format!("{prefix:p}");
        let origin = address
            .strip_prefix("0x")
            .and_then(|hex| usize::from_str_radix(hex, 16).ok())
            .ok_or(CodecError::WrongDestinationBuffer)?;
        let write_start = origin
            .checked_add(position)
            .ok_or(CodecError::WrongDestinationBuffer)?;
        let contiguous = self.previous_dst_end == Some(write_start);
        if !contiguous {
            self.history_base = write_start;
            self.spill = MatchSpill::default();
        } else if self.destination_origin != origin {
            let spill_start = self.destination_origin + self.spill.start;
            let bytes = &mut self.spill.bytes;
            let clipped = origin.saturating_sub(spill_start).min(bytes.len());
            if clipped != 0 {
                let kept = bytes.len() - clipped;
                bytes.copy_within(clipped.., 0);
                bytes[kept..].fill(None);
            }
            self.spill.start = spill_start.saturating_sub(origin);
        }
        self.destination = Some(format!("{dst:p}"));
        self.destination_origin = origin;
        // Only expose history within this view, without moving the logical
        // base or clipping a forward base to the payload's write position.
        self.history_start = self.history_base.saturating_sub(origin);
        match self.stage {
            DecodeStage::FrameHeader { .. } => {
                check_magic(src)?;
                self.stage = DecodeStage::BlockHeader;
                Ok(0)
            }
            DecodeStage::BlockHeader => {
                let header = BlockHeader::read(src)?;
                self.stage = if matches!(header.kind, BlockType::End) {
                    DecodeStage::FrameHeader { size: 0 }
                } else {
                    DecodeStage::Block {
                        kind: header.kind,
                        size: header.stored_size(),
                    }
                };
                Ok(0)
            }
            // Unlike raw and compressed blocks, outer RLE leaves the payload
            // pending when rejected.
            DecodeStage::Block {
                kind: BlockType::Rle,
                ..
            } => Err(CodecError::Generic),
            DecodeStage::Block { kind, .. } => {
                let result = decode_block_payload(
                    kind,
                    src,
                    dst,
                    position,
                    self.history_start,
                    &mut self.spill,
                );
                self.stage = DecodeStage::BlockHeader;
                let written = result?;
                self.previous_dst_end = Some(write_start + written);
                Ok(written)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HISTORY_FRAME: [u8; 28] = [
        0xfd, 0x2f, 0xb5, 0x1e, 0x40, 0, 2, b'A', b'B', 0, 0, 13, 0x40, 0, 2, b'x', b'!', 1, 0,
        0xa8, 0, 1, 2, 0, 2, 0xc0, 0, 0,
    ];

    #[test]
    fn fse_decodes_a_normalized_header_and_both_states() {
        let input = [0x10, 0x3f, 0x1c, 0x24];
        assert_eq!(fse_read_ncount(&input, 255), Ok((vec![16, 16], 5, 2)));
        let mut out = [0; 3];
        assert_eq!(fse_decompress(&mut out, &input), Ok(3));
        assert_eq!(out, [1, 1, 1]);
        assert_eq!(
            fse_decompress(&mut out[..2], &input),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            fse_read_ncount(&[0x10, 0x06, 0, 0], 2),
            Err(CodecError::MaxSymbolValueTooSmall)
        );
        let table = FseDTable::from_counts(&[20, 11, -1], 5).unwrap();
        let rare = table.entries[31];
        assert_eq!((rare.symbol, rare.bit_count, rare.new_state), (2, 5, 0));
        assert_eq!(
            fse_decompress_using_table(&mut out, &[0x80, 0x06], &table),
            Ok(1)
        );
        assert_eq!(out[0], 0);
    }

    #[test]
    fn fse_raw_states_decode_across_word_refills() {
        let raw = FseDTable::raw(2).unwrap();
        let data = [0x50, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x15];
        let mut out = [0; 36];
        assert_eq!(fse_decompress_using_table(&mut out, &data, &raw), Ok(36));
        assert_eq!(out, [1; 36]);
        assert_eq!(
            fse_decompress_using_table(&mut out, &[0], &raw),
            Err(CodecError::Generic)
        );

        let rle = FseDTable::rle(b'Z');
        let mut stream = FseDStream::new(&[1]).unwrap();
        let mut state = FseDState::new(&mut stream, &rle);
        assert_eq!(state.decode_symbol(&mut stream), b'Z');
        assert!(stream.is_finished() && state.is_finished());
    }

    #[test]
    fn fse_decodes_the_highest_state_at_maximum_table_log() {
        // Counts [4095, -1]; initial states [4095, 0]; the rare symbol returns to state 0.
        let input = [0xe7, 0xff, 0x01, 0, 0, 0, 0xff, 0x1f];
        let mut out = [0xa5; 2];
        assert_eq!(fse_decompress(&mut out, &input), Ok(1));
        assert_eq!(out, [1, 0xa5]);
        assert_eq!(
            FseDTable::from_counts(&[8191, -1], 13).unwrap_err(),
            CodecError::TableLogTooLarge
        );
        assert_eq!(
            FseDTable::from_counts(&[0; 257], 12).unwrap_err(),
            CodecError::MaxSymbolValueTooLarge
        );
    }

    #[test]
    fn fse_rejects_a_finished_bitstream_with_an_unfinished_state() {
        let table = FseDTable::raw(2).unwrap();
        let mut out = [0xa5];
        // The stop bit is followed by the two initial states and no transition bits.
        assert_eq!(
            fse_decompress_using_table(&mut out, &[0b0001_0100], &table),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            fse_decompress_using_table(&mut out, &[0b0001_0000], &table),
            Ok(0)
        );
        assert_eq!(out, [0xa5]);
    }

    #[test]
    fn huffman_decodes_all_three_weight_description_formats() {
        let (packed, consumed) = HufDTable::read(&[130, 0x12, 0x10], HUF_MAX_TABLE_LOG).unwrap();
        assert_eq!(consumed, 3);
        let mut stream = FseDStream::new(&[0b0110_1001]).unwrap();
        assert_eq!(packed.decode_symbol(&mut stream), 3);
        assert_eq!(packed.decode_symbol(&mut stream), 1);
        assert_eq!(packed.decode_symbol(&mut stream), 2);
        assert!(stream.is_finished());

        let (rle, consumed) = HufDTable::read(&[242], HUF_MAX_TABLE_LOG).unwrap();
        assert_eq!(consumed, 1);
        let mut stream = FseDStream::new(&[0b101]).unwrap();
        assert_eq!(rle.decode_symbol(&mut stream), 0);
        assert_eq!(rle.decode_symbol(&mut stream), 1);
        assert!(stream.is_finished());

        let (fse, consumed) =
            HufDTable::read(&[4, 0x10, 0x3f, 0x1c, 0x24], HUF_MAX_TABLE_LOG).unwrap();
        assert_eq!(consumed, 5);
        let mut stream = FseDStream::new(&[0b0001_1011]).unwrap();
        assert_eq!([(); 2].map(|_| fse.decode_symbol(&mut stream)), [2, 3]);
        assert!(stream.is_finished());
    }

    #[test]
    fn huffman_rejects_truncation_and_invalid_implicit_weights() {
        assert_eq!(
            HufDTable::read(&[130, 0x12], HUF_MAX_TABLE_LOG).unwrap_err(),
            CodecError::WrongSourceSize
        );
        assert_eq!(
            HufDTable::read(&[129, 0x13], HUF_MAX_TABLE_LOG).unwrap_err(),
            CodecError::CorruptionDetected
        );
        assert_eq!(
            HufDTable::read(&[130, 0x12, 0x10], 2).unwrap_err(),
            CodecError::TableLogTooLarge
        );
    }

    #[test]
    fn huffman_decodes_shortest_and_longest_codes_at_maximum_table_log() {
        // The explicit weights sum to half the table; symbol 12 fills the other half.
        let header = [139, 0x11, 0x23, 0x45, 0x67, 0x89, 0xab];
        let (table, consumed) = HufDTable::read(&header, 12).unwrap();
        assert_eq!(consumed, header.len());
        let mut stream = FseDStream::new(&[1, 0x10, 0, 2]).unwrap();
        assert_eq!([(); 3].map(|_| table.decode_symbol(&mut stream)), [0, 12, 1]);
        assert!(stream.is_finished());
        assert_eq!(
            HufDTable::read(&header, 11).unwrap_err(),
            CodecError::TableLogTooLarge
        );
    }

    #[test]
    fn huffman_interleaves_four_streams_then_drains_the_first() {
        let data = [242, 1, 0, 1, 0, 1, 0, 0x5a, 0x1a, 0x13, 0x1c];
        let expected = [0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 1, 0];
        let mut out = [0; 18];
        assert_eq!(huf_decompress(&mut out, &data), Ok(18));
        assert_eq!(out, expected);
        assert_eq!(
            huf_decompress(&mut out[..17], &data),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            huf_decompress(&mut out[..15], &data),
            Err(CodecError::CorruptionDetected)
        );

        let frame = [
            0xfd, 0x2f, 0xb5, 0x1e, 0, 0, 24, 0, 0, 13, 0, 18, 242, 1, 0, 1, 0, 1, 0, 0x5a, 0x1a,
            0x13, 0x1c, 0, 0, 0xa8, 0, 0, 0, 0, 1, 0xc0, 0, 0,
        ];
        assert_eq!(decompress(&frame, &mut out), Ok(18));
        assert_eq!(out, expected);
    }

    #[test]
    fn huffman_four_stream_output_is_independent_of_weight_encoding() {
        // Four two-bit symbols per stream, in different orders in each lane.
        let streams = [2, 0, 2, 0, 2, 0, 0x1b, 1, 0x6c, 1, 0xb1, 1, 0xc6, 1];
        let expected = [0, 1, 2, 3, 1, 2, 3, 0, 2, 3, 0, 1, 3, 0, 1, 2];
        for weights in [&[244][..], &[130, 0x11, 0x10], &[4, 0x10, 0x3f, 0x1c, 0x24]] {
            let input = [weights, &streams].concat();
            let mut out = [0xa5; 17];
            assert_eq!(huf_decompress(&mut out, &input), Ok(expected.len()));
            assert_eq!(out[..expected.len()], expected);
            assert_eq!(out[expected.len()], 0xa5);
            assert_eq!(
                huf_decompress(&mut out, weights),
                Err(CodecError::WrongSourceSize)
            );
        }
    }

    #[test]
    fn frame_decodes_extended_literal_and_match_lengths() {
        let mut frame = vec![0xfd, 0x2f, 0xb5, 0x1e, 0, 0, 82, 0x40, 0, 65];
        frame.extend([b'q'; 65]);
        // Big-endian dump size; literal length is 63 + 2, match length is LE24(258) + 4.
        frame.extend([1, 0, 0xaa, 0, 5, 2, 255, 2, 1, 0, 63, 1, 127, 1]);
        frame.extend([0xc0, 0, 0]);

        let mut decoder = Dctx::new();
        let mut out = [0xa5; 328];
        assert_eq!(decoder.decompress(&frame, &mut out), Ok(327));
        assert_eq!(out[..327], [b'q'; 327]);
        assert_eq!(out[327], 0xa5);
        assert_eq!(
            decoder.decompress(&frame, &mut out[..326]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            frame_size_info(&frame[..frame.len() - 1]),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn streaming_checks_frame_magic_with_zero_input_demand_after_end() {
        let mut decoder = Dctx::new();
        let magic = MAGIC_NUMBER_LE.to_le_bytes();
        let mut out = [];
        assert_eq!(
            decoder.decompress_continue(&magic[..3], &mut out, 0),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(decoder.next_src_size_to_decompress(), 4);
        assert_eq!(decoder.decompress_continue(&magic, &mut out, 0), Ok(0));
        assert_eq!(decoder.next_src_size_to_decompress(), 3);
        assert_eq!(
            decoder.decompress_continue(&[0xc0, 0, 0], &mut out, 0),
            Ok(0)
        );
        assert_eq!(decoder.next_src_size_to_decompress(), 0);
        assert_eq!(
            decoder.decompress_continue(&magic, &mut out, 0),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(
            decoder.decompress_continue_with_input_size(&magic[..3], 0, &mut out, 0),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(
            decoder.decompress_continue_with_input_size(&[0; 4], 0, &mut out, 0),
            Err(CodecError::UnknownPrefix)
        );
        assert_eq!(decoder.next_src_size_to_decompress(), 0);
        assert_eq!(
            decoder.decompress_continue_with_input_size(&magic, 0, &mut out, 0),
            Ok(0)
        );
        assert_eq!(decoder.next_src_size_to_decompress(), 3);
        decoder.reset();
        assert_eq!(decoder.next_src_size_to_decompress(), 4);
    }

    #[test]
    fn streaming_payload_failures_preserve_the_reference_input_demand() {
        let mut decoder = Dctx::new();
        let mut out = [0; 1];
        let magic = MAGIC_NUMBER_LE.to_le_bytes();
        assert_eq!(
            decoder.decompress_continue(&[0; 4], &mut out, 0),
            Err(CodecError::UnknownPrefix)
        );
        assert_eq!(decoder.next_src_size_to_decompress(), 4);
        assert_eq!(decoder.decompress_continue(&magic, &mut out, 0), Ok(0));
        assert_eq!(
            decoder.decompress_continue(&[0x40, 0, 2], &mut out, 0),
            Ok(0)
        );
        assert_eq!(
            decoder.decompress_continue(b"AB", &mut out, 0),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(decoder.next_src_size_to_decompress(), 3);

        assert_eq!(
            decoder.decompress_continue(&[0x80, 0, 2], &mut out, 0),
            Ok(0)
        );
        assert_eq!(
            decoder.decompress_continue(b"A", &mut out, 0),
            Err(CodecError::Generic)
        );
        assert_eq!(decoder.next_src_size_to_decompress(), 1);
    }

    #[test]
    fn streaming_zero_length_raw_payload_is_not_an_end_header() {
        let mut decoder = Dctx::new();
        let mut out = [];
        let magic = MAGIC_NUMBER_LE.to_le_bytes();
        assert_eq!(decoder.decompress_continue(&magic, &mut out, 0), Ok(0));
        assert_eq!(
            decoder.decompress_continue(&[0x40, 0, 0], &mut out, 0),
            Ok(0)
        );
        assert_eq!(decoder.next_src_size_to_decompress(), 0);
        assert_eq!(decoder.decompress_continue(&[], &mut out, 0), Ok(0));
        assert_eq!(decoder.next_src_size_to_decompress(), 3);
    }

    #[test]
    fn frame_and_stream_expand_matches_from_previous_blocks() {
        let frame = HISTORY_FRAME;
        let mut out = [0; 16];
        assert_eq!(decompress(&frame, &mut out), Ok(8));
        assert_eq!(&out[..8], b"ABxBxBx!");
        assert_eq!(
            decompress(&frame, &mut out[..10]),
            Err(CodecError::DestinationTooSmall)
        );

        let mut trailing = frame.to_vec();
        trailing.push(0);
        assert_eq!(
            frame_size_info(&trailing),
            Ok(FrameSizeInfo {
                compressed_size: frame.len(),
                decompressed_bound: 256 * 1024,
                block_count: 2,
            })
        );
        assert_eq!(
            decompress(&trailing, &mut out),
            Err(CodecError::WrongSourceSize)
        );

        out.fill(0);
        let mut decoder = Dctx::new();
        let (mut read, mut written) = (0, 0);
        for expected in [4, 3, 2, 3, 13, 3] {
            assert_eq!(decoder.next_src_size_to_decompress(), expected);
            written += decoder
                .decompress_continue(&frame[read..read + expected], &mut out, written)
                .unwrap();
            read += expected;
        }
        assert_eq!(decoder.next_src_size_to_decompress(), 0);
        assert_eq!(&out[..written], b"ABxBxBx!");
        decoder.reset();
        assert_eq!(decoder.next_src_size_to_decompress(), 4);
    }

    #[test]
    fn context_one_shot_uses_only_the_active_history() {
        let frame = HISTORY_FRAME;
        let mut tail_frame = frame[..4].to_vec();
        tail_frame.extend_from_slice(&frame[9..]);
        let mut out = [b'.'; 24];
        let mut decoder = Dctx::new();
        for (input, expected) in [(&frame[..4], 0), (&frame[4..7], 0), (&frame[7..9], 2)] {
            assert_eq!(
                decoder.decompress_continue(input, &mut out, 4),
                Ok(expected)
            );
        }

        assert_eq!(decoder.decompress_at(&tail_frame, &mut out, 6), Ok(6));
        assert_eq!(&out[..12], b"....ABxBxBx!");
        assert_eq!(decoder.next_src_size_to_decompress(), 3);
        assert_eq!(
            decoder.decompress_at(&tail_frame, &mut out, 4),
            Err(CodecError::CorruptionDetected)
        );
        decoder.reset();
        assert_eq!(
            decoder.decompress_at(&tail_frame, &mut out, 6),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn streaming_rebases_history_across_contiguous_destination_views() {
        let frame = HISTORY_FRAME;
        for (header_origin, payload_origin, expected) in [
            (0, 0, Ok(6)),
            (6, 4, Ok(6)),
            (0, 5, Ok(6)),
            (0, 6, Err(CodecError::CorruptionDetected)),
        ] {
            let mut out = [b'.'; 24];
            let mut decoder = Dctx::new();
            for input in [&frame[..4], &frame[4..7], &frame[7..9]] {
                decoder.decompress_continue(input, &mut out, 4).unwrap();
            }
            assert_eq!(
                decoder.decompress_continue(
                    &frame[9..12],
                    &mut out[header_origin..],
                    6 - header_origin,
                ),
                Ok(0)
            );
            assert_eq!(
                decoder.decompress_continue(
                    &frame[12..25],
                    &mut out[payload_origin..],
                    6 - payload_origin,
                ),
                expected
            );
            assert_eq!(decoder.next_src_size_to_decompress(), BLOCK_HEADER_SIZE);
            if expected.is_ok() {
                assert_eq!(&out[..12], b"....ABxBxBx!");
            }
        }
    }

    #[test]
    fn streaming_tail_decodes_local_matches_without_crossing_a_forward_base() {
        // The first match in this block refers to its own first literal.
        let block = [0x80, 0, 2, b'x', 1, 0, 0x54, 0, 0, 0, 0, 0x42, 0x10];
        for (header_position, expected) in [(6, Ok(6)), (7, Err(CodecError::CorruptionDetected))] {
            let mut out = [b'.'; 24];
            let mut decoder = Dctx::new();
            for input in [
                &HISTORY_FRAME[..4],
                &HISTORY_FRAME[4..7],
                &HISTORY_FRAME[7..9],
            ] {
                decoder.decompress_continue(input, &mut out, 4).unwrap();
            }
            assert_eq!(
                decoder.decompress_continue(&[0, 0, 13], &mut out, header_position),
                Ok(0)
            );
            assert_eq!(
                decoder.decompress_continue(&block, &mut out[6..], 0),
                expected
            );
            assert_eq!(decoder.next_src_size_to_decompress(), BLOCK_HEADER_SIZE);
            if expected.is_ok() {
                assert_eq!(&out[..12], b"....ABxxxxxx");
            }
        }
    }

    #[test]
    fn streaming_discards_history_when_the_position_or_buffer_changes() {
        let frame = HISTORY_FRAME;
        for switch_buffer in [false, true] {
            let mut out = [b'.'; 24];
            let mut other = [b'.'; 24];
            let mut decoder = Dctx::new();
            for input in [&frame[..4], &frame[4..7], &frame[7..9]] {
                decoder.decompress_continue(input, &mut out, 4).unwrap();
            }
            decoder
                .decompress_continue(&frame[9..12], &mut out, 6)
                .unwrap();
            let (dst, position) = if switch_buffer {
                (&mut other, 6)
            } else {
                (&mut out, 7)
            };
            assert_eq!(
                decoder.decompress_continue(&frame[12..25], dst, position),
                Err(CodecError::CorruptionDetected)
            );
        }
    }

    #[test]
    fn short_matches_seed_zero_offset_without_writing_past_the_match() {
        let first = Sequence {
            literal_length: 0,
            offset: 3,
            match_length: 6,
        };
        let repeat = Sequence { offset: 0, ..first };
        for (mut literals, expected) in [
            (Literals::Input(&[]), b"ABCAAB"),
            (Literals::Destination(11..20), b"......"),
        ] {
            let mut out = [b'.'; 20];
            out[..3].copy_from_slice(b"ABC");
            let mut spill = MatchSpill::default();
            assert_eq!(
                exec_sequence(&mut out, 3, 0, &first, &mut literals, &mut spill),
                Ok(6)
            );
            assert_eq!(&out[..9], b"ABCABCABC");
            assert_eq!(&out[9..], b"...........");
            assert_eq!(
                exec_sequence(
                    &mut out,
                    9,
                    0,
                    &repeat,
                    &mut Literals::Input(&[]),
                    &mut spill
                ),
                Ok(6)
            );
            assert_eq!(&out[9..15], expected);
            assert_eq!(&out[15..], b".....");
        }
    }

    #[test]
    fn raw_sequence_tables_and_rle_literals_follow_their_own_modes() {
        let block = [0x80, 0, 2, b'x', 1, 0, 0x54, 0, 0, 0, 0, 0x42, 0x10];
        let mut out = [0; 16];
        assert_eq!(
            decompress_block(&mut out, 0, 0, &block, &mut MatchSpill::default()),
            Ok(6)
        );
        assert_eq!(&out[..6], b"xxxxxx");

        let outer_rle = [0xfd, 0x2f, 0xb5, 0x1e, 0x80, 0, 2, b'x', 0xc0, 0, 0];
        assert_eq!(decompress(&outer_rle, &mut out), Err(CodecError::Generic));
        assert_eq!(
            decompress(&outer_rle[..7], &mut out),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn normalized_sequence_table_and_repeat_offset_regenerate_matches() {
        let block = [0x40, 0, 1, b'Z', 2, 0, 0x28, 0, 0x10, 0x3f, 0, 0, 0x86];
        let mut out = [0; 16];
        out[0] = b'A';
        assert_eq!(
            decompress_block(&mut out, 1, 0, &block, &mut MatchSpill::default()),
            Ok(9)
        );
        assert_eq!(&out[..10], b"AAAAAZZZZZ");
    }
}
