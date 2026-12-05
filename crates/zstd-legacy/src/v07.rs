use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use zstd_core::fse::NormalizedCounts;
use zstd_core::wire::{FrameHeader, HeaderProbe, SKIPPABLE_MAGIC_MASK};
use zstd_core::{CodecError, DecodeStatus, Result, StreamProgress};

use crate::FrameSizeInfo;

const MAGIC_SKIPPABLE_START: u32 = zstd_core::wire::SKIPPABLE_MAGIC_START;
const WINDOW_LOG_MAX_32: u32 = 25;
const WINDOW_LOG_MAX_64: u32 = 27;
const WINDOW_LOG_MAX: u32 = if usize::BITS == 32 {
    WINDOW_LOG_MAX_32
} else {
    WINDOW_LOG_MAX_64
};
const WINDOW_LOG_MIN: u32 = 18;
const CHAIN_LOG_MAX: u32 = WINDOW_LOG_MAX + 1;
const CHAIN_LOG_MIN: u32 = 4;
const HASH_LOG_MAX: u32 = WINDOW_LOG_MAX;
const HASH_LOG_MIN: u32 = 12;
const HASH_LOG3_MAX: u32 = 17;
const SEARCH_LOG_MAX: u32 = WINDOW_LOG_MAX - 1;
const SEARCH_LOG_MIN: u32 = 1;
const SEARCH_LENGTH_MAX: u32 = 7;
const SEARCH_LENGTH_MIN: u32 = 3;
const TARGET_LENGTH_MIN: u32 = 4;
const TARGET_LENGTH_MAX: u32 = 999;

const FRAME_HEADER_SIZE_MIN: usize = 5;
const FRAME_HEADER_SIZE_MAX: usize = 18;
const SKIPPABLE_HEADER_SIZE: usize = 8;
const BLOCK_SIZE_ABSOLUTE_MAX: usize = 128 * 1024;

pub type AllocFunction = Arc<dyn Fn(usize) -> Result<Vec<u8>> + Send + Sync>;
pub type FreeFunction = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// Paired v0.7 storage hooks. The callbacks capture any caller state they need.
#[derive(Clone, Default)]
pub struct CustomMem {
    hooks: Option<(AllocFunction, FreeFunction)>,
}

impl CustomMem {
    pub fn new(allocate: Option<AllocFunction>, release: Option<FreeFunction>) -> Result<Self> {
        match (allocate, release) {
            (None, None) => Ok(Self::default()),
            (Some(allocate), Some(release)) => Ok(Self {
                hooks: Some((allocate, release)),
            }),
            _ => Err(CodecError::UnsupportedParameterCombination),
        }
    }

    pub fn allocate(&self, size: usize) -> Result<CustomAllocation> {
        let (bytes, release) = match &self.hooks {
            Some((allocate, release)) => (allocate(size)?, Some(Arc::clone(release))),
            None => (zstd_core::common::deps::malloc(size)?, None),
        };
        let allocation = CustomAllocation { bytes, release };
        if allocation.len() < size {
            return Err(CodecError::AllocationFailed);
        }
        Ok(allocation)
    }
}

/// Owned workspace returned to its release hook on drop, if it has one.
pub struct CustomAllocation {
    bytes: Vec<u8>,
    release: Option<FreeFunction>,
}

impl Deref for CustomAllocation {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl DerefMut for CustomAllocation {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl Drop for CustomAllocation {
    fn drop(&mut self) {
        if let Some(release) = &self.release {
            release(std::mem::take(&mut self.bytes));
        }
    }
}

const FSE_NCOUNT_BOUND: usize = 512;
const FSE_MAX_MEMORY_USAGE: u8 = 14;
const FSE_DEFAULT_MEMORY_USAGE: u8 = 13;
const FSE_MAX_SYMBOL_VALUE: u8 = u8::MAX;
const FSE_MAX_TABLE_LOG: u8 = FSE_MAX_MEMORY_USAGE - 2;
const FSE_MAX_TABLE_SIZE: usize = 1 << FSE_MAX_TABLE_LOG;
const FSE_MAX_TABLE_SIZE_MASK: usize = FSE_MAX_TABLE_SIZE - 1;
const FSE_DEFAULT_TABLE_LOG: u8 = FSE_DEFAULT_MEMORY_USAGE - 2;
const FSE_MIN_TABLE_LOG: u8 = 5;
const FSE_ABSOLUTE_MAX_TABLE_LOG: u8 = 15;

const HUF_BLOCK_SIZE_MAX: usize = BLOCK_SIZE_ABSOLUTE_MAX;
const HUF_ABSOLUTE_MAX_TABLE_LOG: u8 = 16;
const HUF_MAX_TABLE_LOG: u8 = 12;
const HUF_DEFAULT_TABLE_LOG: u8 = 11;
const HUF_MAX_SYMBOL_VALUE: u8 = u8::MAX;

const _: () = assert!(FSE_MAX_TABLE_LOG <= FSE_ABSOLUTE_MAX_TABLE_LOG);
const _: () = assert!(HUF_MAX_TABLE_LOG <= HUF_ABSOLUTE_MAX_TABLE_LOG);

const fn fse_block_bound(size: usize) -> usize {
    size + (size >> 7)
}

const fn huf_block_bound(size: usize) -> usize {
    size + (size >> 8) + 8
}

// The X2/X4 allocation macros describe C storage layouts, not wire formats.
// The core table owns both scalar lookups; legacy weight headers are read separately.
type HufDecodeTable = zstd_core::huffman::DecodeTable;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BitStreamStatus {
    Unfinished,
    EndOfBuffer,
    Completed,
    Overflow,
}

#[derive(Clone, Debug)]
struct BitStream<'a> {
    input: &'a [u8],
    window_start: usize,
    window: usize,
    consumed: u32,
}

impl<'a> BitStream<'a> {
    fn new(input: &'a [u8]) -> Result<Self> {
        let last = *input.last().ok_or(CodecError::WrongSourceSize)?;
        let marker = u32::from(last).checked_ilog2().ok_or(CodecError::Generic)?;
        let word_bytes = size_of::<usize>();
        let window_start = input.len().saturating_sub(word_bytes);
        let tail = &input[window_start..];
        let mut word = [0; size_of::<usize>()];
        word[..tail.len()].copy_from_slice(tail);
        Ok(Self {
            input,
            window_start,
            window: usize::from_le_bytes(word),
            consumed: 8 - marker + ((word_bytes - tail.len()) * 8) as u32,
        })
    }

    fn look_bits(&self, width: u32) -> usize {
        if width == 0 {
            0
        } else {
            self.look_bits_fast(width)
        }
    }

    fn look_bits_fast(&self, width: u32) -> usize {
        self.window
            .wrapping_shl(self.consumed)
            .wrapping_shr(usize::BITS.wrapping_sub(width))
    }

    fn skip_bits(&mut self, width: u32) {
        self.consumed += width;
    }

    fn read_bits(&mut self, width: u32) -> usize {
        let value = self.look_bits(width);
        self.skip_bits(width);
        value
    }

    fn read_bits_fast(&mut self, width: u32) -> usize {
        let value = self.look_bits_fast(width);
        self.skip_bits(width);
        value
    }

    fn reload(&mut self) -> BitStreamStatus {
        if self.consumed > usize::BITS {
            return BitStreamStatus::Overflow;
        }
        if self.window_start == 0 {
            return if self.is_finished() {
                BitStreamStatus::Completed
            } else {
                BitStreamStatus::EndOfBuffer
            };
        }

        let requested = (self.consumed / 8) as usize;
        let rewind = requested.min(self.window_start);
        self.window_start -= rewind;
        self.consumed -= (rewind * 8) as u32;
        let word = &self.input[self.window_start..][..size_of::<usize>()];
        self.window = usize::from_le_bytes(word.try_into().expect("one complete bitstream word"));
        if rewind == requested {
            BitStreamStatus::Unfinished
        } else {
            BitStreamStatus::EndOfBuffer
        }
    }

    fn is_finished(&self) -> bool {
        self.window_start == 0 && self.consumed == usize::BITS
    }
}

fn fse_read_ncount(src: &[u8], max_symbol: u8) -> Result<(NormalizedCounts, usize)> {
    let word_bytes = size_of::<u32>();
    let last_word = src
        .len()
        .checked_sub(word_bytes)
        .ok_or(CodecError::WrongSourceSize)?;
    let word_at = |offset: usize| {
        u32::from_le_bytes(
            src[offset..][..size_of::<u32>()]
                .try_into()
                .expect("count word"),
        )
    };
    let mut offset = 0;
    let mut bits = word_at(offset);
    let table_log = (bits & 15) as u8 + FSE_MIN_TABLE_LOG;
    if table_log > FSE_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }

    let mut counts = Vec::new();
    counts.try_reserve_exact(usize::from(max_symbol) + 1)?;
    let mut threshold = 1i32 << table_log;
    let mut remaining = threshold + 1;
    let mut width = usize::from(table_log) + 1;
    let mut consumed = 4;
    bits >>= consumed;

    while remaining > 1 && counts.len() <= usize::from(max_symbol) {
        if counts.last() == Some(&0) {
            let mut end = counts.len();
            while bits & 0xFFFF == 0xFFFF {
                end += 24;
                if end > usize::from(max_symbol) {
                    return Err(CodecError::MaxSymbolValueTooSmall);
                }
                if last_word - offset > 1 {
                    offset += 2;
                    bits = word_at(offset) >> consumed;
                } else {
                    bits >>= 16;
                    consumed += 16;
                }
            }
            while bits & 3 == 3 {
                end += 3;
                bits >>= 2;
                consumed += 2;
            }
            end += (bits & 3) as usize;
            consumed += 2;
            if end > usize::from(max_symbol) {
                return Err(CodecError::MaxSymbolValueTooSmall);
            }
            counts.resize(end, 0);
            if consumed / 8 <= last_word - offset {
                offset += consumed / 8;
                consumed %= 8;
                bits = word_at(offset) >> consumed;
            } else {
                bits >>= 2;
            }
        }

        let cutoff = (2 * threshold - 1 - remaining) as i16;
        let short = bits & (threshold - 1) as u32;
        let encoded = if short < cutoff as u32 {
            consumed += width - 1;
            short as i16
        } else {
            consumed += width;
            let full = (bits & (2 * threshold - 1) as u32) as i16;
            if i32::from(full) >= threshold {
                full - cutoff
            } else {
                full
            }
        };
        let count = encoded.wrapping_sub(1);
        counts.push(count);
        remaining -= i32::from(count.wrapping_abs());
        if remaining <= 0 {
            return Err(CodecError::Generic);
        }
        while remaining < threshold {
            width -= 1;
            threshold >>= 1;
        }

        // The last window stays anchored at the final four input bytes.
        let advance = (consumed / 8).min(last_word - offset);
        offset += advance;
        consumed -= advance * 8;
        bits = word_at(offset).wrapping_shr(consumed as u32);
    }
    if remaining != 1 {
        return Err(CodecError::Generic);
    }
    let header_size = offset + consumed.div_ceil(8);
    if header_size > src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    Ok((NormalizedCounts { table_log, counts }, header_size))
}

#[derive(Clone, Copy, Debug, Default)]
struct FseDecodeEntry {
    new_state: u16,
    symbol: u8,
    num_bits: u8,
}

#[derive(Clone, Debug)]
struct FseDecodeTable {
    table_log: u8,
    fast_mode: bool,
    entries: Vec<FseDecodeEntry>,
}

struct FseDecodeState<'a> {
    index: usize,
    table: &'a FseDecodeTable,
}

impl FseDecodeState<'_> {
    fn symbol(&self) -> u8 {
        self.table.entries[self.index].symbol
    }

    fn advance(&mut self, bits: &mut BitStream<'_>) {
        let entry = self.table.entries[self.index];
        self.index = usize::from(entry.new_state) + bits.read_bits(u32::from(entry.num_bits));
    }

    fn decode_symbol(&mut self, bits: &mut BitStream<'_>) -> u8 {
        let symbol = self.symbol();
        self.advance(bits);
        symbol
    }

    fn decode_symbol_fast(&mut self, bits: &mut BitStream<'_>) -> u8 {
        let entry = self.table.entries[self.index];
        self.index = usize::from(entry.new_state) + bits.read_bits_fast(u32::from(entry.num_bits));
        entry.symbol
    }
}

const fn fse_table_step(table_size: usize) -> usize {
    (table_size >> 1) + (table_size >> 3) + 3
}

impl FseDecodeTable {
    fn start(&self, bits: &mut BitStream<'_>) -> FseDecodeState<'_> {
        let index = bits.read_bits(u32::from(self.table_log));
        bits.reload();
        FseDecodeState { index, table: self }
    }

    fn from_counts(counts: &NormalizedCounts) -> Result<Self> {
        let table_log = counts.table_log;
        if counts.counts.len() > usize::from(FSE_MAX_SYMBOL_VALUE) + 1 {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }
        if table_log > FSE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        let table_size = 1 << table_log;
        let step = fse_table_step(table_size);
        if table_size < 2 || (step & 1 == 0 && table_size != 2) {
            return Err(CodecError::Generic);
        }

        let mut entries = Vec::new();
        entries.try_reserve_exact(table_size)?;
        entries.resize(table_size, FseDecodeEntry::default());
        let mut symbol_next = [0; FSE_MAX_SYMBOL_VALUE as usize + 1];
        let mut fast_mode = true;
        let mut positive_end = table_size;
        let mut total = 0;
        for (symbol, &count) in counts.counts.iter().enumerate() {
            let frequency = usize::from(count.unsigned_abs());
            total += frequency;
            if count < -1 || total > table_size {
                return Err(CodecError::Generic);
            }
            symbol_next[symbol] = frequency;
            if count == -1 {
                positive_end -= 1;
                entries[positive_end].symbol = symbol as u8;
            } else if frequency >= table_size / 2 {
                fast_mode = false;
            }
        }
        // The two-entry spread stays at slot zero, so slot one must
        // have been assigned to a low-probability symbol.
        if total != table_size || (table_size == 2 && positive_end > 1) {
            return Err(CodecError::Generic);
        }

        let mask = table_size - 1;
        let mut position = 0;
        for (symbol, &count) in counts.counts.iter().enumerate() {
            for _ in 0..count {
                entries[position].symbol = symbol as u8;
                loop {
                    position = (position + step) & mask;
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
            entry.num_bits = table_log - next.ilog2() as u8;
            entry.new_state = ((*next << entry.num_bits) - table_size) as u16;
            *next += 1;
        }
        Ok(Self {
            table_log,
            fast_mode,
            entries,
        })
    }

    fn decode_payload(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        self.decode_payload_generic(src, dst, self.fast_mode)
    }

    fn decode_payload_generic(&self, src: &[u8], dst: &mut [u8], fast: bool) -> Result<usize> {
        let mut bits = BitStream::new(src)?;
        let mut states = [self.start(&mut bits), self.start(&mut bits)];
        let mut written = 0;
        let decode = |state: &mut FseDecodeState<'_>, bits: &mut BitStream<'_>| {
            if fast {
                state.decode_symbol_fast(bits)
            } else {
                state.decode_symbol(bits)
            }
        };

        'bulk: while bits.reload() == BitStreamStatus::Unfinished && dst.len() - written >= 4 {
            for pair in 0..2 {
                if pair == 1
                    && 4 * u32::from(FSE_MAX_TABLE_LOG) + 7 > usize::BITS
                    && bits.reload() != BitStreamStatus::Unfinished
                {
                    break 'bulk;
                }
                for (i, state) in states.iter_mut().enumerate() {
                    dst[written] = decode(state, &mut bits);
                    written += 1;
                    if i == 0 && 2 * u32::from(FSE_MAX_TABLE_LOG) + 7 > usize::BITS {
                        bits.reload();
                    }
                }
            }
        }

        let mut current = 0;
        loop {
            if dst.len() - written < 2 {
                return Err(CodecError::DestinationTooSmall);
            }
            dst[written] = decode(&mut states[current], &mut bits);
            written += 1;
            current ^= 1;

            // An exact end may still allow zero-bit transitions. Only overflow
            // ends decoding with the other state's final symbol.
            if bits.reload() == BitStreamStatus::Overflow {
                dst[written] = states[current].symbol();
                return Ok(written + 1);
            }
        }
    }
}

fn fse_create_dtable(table_log: u32) -> Result<FseDecodeTable> {
    let mut entries = Vec::new();
    entries.try_reserve_exact(1 << table_log.min(u32::from(FSE_ABSOLUTE_MAX_TABLE_LOG)))?;
    Ok(FseDecodeTable {
        table_log: 0,
        fast_mode: false,
        entries,
    })
}

fn fse_free_dtable(table: FseDecodeTable) {
    drop(table);
}

fn fse_build_dtable_rle(table: &mut FseDecodeTable, symbol: u8) {
    table.entries.clear();
    table.entries.push(FseDecodeEntry {
        new_state: 0,
        symbol,
        num_bits: 0,
    });
    table.table_log = 0;
    table.fast_mode = false;
}

fn fse_build_dtable_raw(table: &mut FseDecodeTable, num_bits: u8) -> Result<()> {
    if num_bits == 0 {
        return Err(CodecError::Generic);
    }
    if num_bits > FSE_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }

    let size = 1usize << num_bits;
    table
        .entries
        .try_reserve_exact(size.saturating_sub(table.entries.len()))?;
    table.entries.clear();
    table.entries.extend((0..size).map(|state| FseDecodeEntry {
        new_state: 0,
        symbol: state as u8,
        num_bits,
    }));
    table.table_log = num_bits;
    table.fast_mode = true;
    Ok(())
}

fn fse_decompress(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    if src.len() < 2 {
        return Err(CodecError::WrongSourceSize);
    }
    let (counts, header_size) = fse_read_ncount(src, FSE_MAX_SYMBOL_VALUE)?;
    if header_size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    FseDecodeTable::from_counts(&counts)?.decode_payload(&src[header_size..], dst)
}

type HufRanks = [usize; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1];
type HufRankValues = [HufRanks; HUF_ABSOLUTE_MAX_TABLE_LOG as usize];

struct HufStats {
    weights: [u8; HUF_MAX_SYMBOL_VALUE as usize + 1],
    symbol_count: usize,
    ranks: HufRanks,
    table_log: u8,
}

impl HufStats {
    fn weights(&self) -> &[u8] {
        &self.weights[..self.symbol_count]
    }

    fn rank_offsets(&self, target_log: u8) -> HufRanks {
        let mut offsets = [0; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1];
        let scale = usize::from(target_log - self.table_log);
        let mut next = 0;
        for (index, offset) in offsets.iter_mut().enumerate().skip(1) {
            *offset = next;
            next += self.ranks[index] << (index - 1 + scale);
        }
        offsets
    }
}

fn huf_read_stats(src: &[u8]) -> Result<(HufStats, usize)> {
    const RLE_COUNTS: [usize; 14] = [1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128];

    let (&tag, payload) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
    let mut weights = [0; HUF_MAX_SYMBOL_VALUE as usize + 1];
    let (explicit, consumed) = match tag {
        242..=255 => {
            let count = RLE_COUNTS[usize::from(tag - 242)];
            weights[..count].fill(1);
            (count, 1)
        }
        128..=241 => {
            let count = usize::from(tag - 127);
            let size = count.div_ceil(2);
            let packed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            let unpacked = packed.iter().flat_map(|&byte| [byte >> 4, byte & 15]);
            for (weight, nibble) in weights[..count].iter_mut().zip(unpacked) {
                *weight = nibble;
            }
            (count, 1 + size)
        }
        _ => {
            let size = usize::from(tag);
            let payload = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            let capacity = weights.len() - 1; // Reserve the implied symbol.
            (fse_decompress(payload, &mut weights[..capacity])?, 1 + size)
        }
    };

    let mut ranks = [0; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1];
    let mut total = 0u32;
    for &weight in &weights[..explicit] {
        if weight >= HUF_ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::CorruptionDetected);
        }
        ranks[usize::from(weight)] += 1;
        total += (1 << weight) >> 1;
    }
    let table_log = total
        .checked_ilog2()
        .ok_or(CodecError::CorruptionDetected)? as u8
        + 1;
    if table_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::CorruptionDetected);
    }
    let missing = (1 << table_log) - total;
    if !missing.is_power_of_two() {
        return Err(CodecError::CorruptionDetected);
    }
    let last_weight = missing.ilog2() as u8 + 1;
    weights[explicit] = last_weight;
    ranks[usize::from(last_weight)] += 1;
    if ranks[1] < 2 || ranks[1] % 2 != 0 {
        return Err(CodecError::CorruptionDetected);
    }

    Ok((
        HufStats {
            weights,
            symbol_count: explicit + 1,
            ranks,
            table_log,
        },
        consumed,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HufLayout {
    X2,
    X4,
}

struct DTableDesc {
    max_table_log: u8,
    table_type: Option<HufLayout>,
    table_log: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct HufEntryX2 {
    byte: u8,
    num_bits: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct HufEntryX4 {
    sequence: [u8; 2],
    num_bits: u8,
    length: u8,
}

#[derive(Clone, Debug)]
enum HufEntries {
    Empty,
    X2 { log: u8, entries: Vec<HufEntryX2> },
    X4(Vec<HufEntryX4>),
}

// Keep the legacy capacity and layout: repeat literals specifically require X4.
#[derive(Clone, Debug)]
struct HufDTable {
    max_table_log: u8,
    entries: HufEntries,
}

impl HufDTable {
    fn new(max_table_log: u8) -> Self {
        Self {
            max_table_log,
            entries: HufEntries::Empty,
        }
    }
}

fn huf_get_dtable_desc(table: &HufDTable) -> DTableDesc {
    let (table_type, table_log) = match table.entries {
        HufEntries::Empty => (None, 0),
        HufEntries::X2 { log, .. } => (Some(HufLayout::X2), log),
        HufEntries::X4(_) => (Some(HufLayout::X4), table.max_table_log),
    };
    DTableDesc {
        max_table_log: table.max_table_log,
        table_type,
        table_log,
    }
}

fn huf_read_dtable_x2(table: &mut HufDTable, src: &[u8]) -> Result<usize> {
    let (stats, consumed) = huf_read_stats(src)?;
    let log = stats.table_log;
    if log > huf_get_dtable_desc(table).max_table_log.saturating_add(1) {
        return Err(CodecError::TableLogTooLarge);
    }

    let mut starts = stats.rank_offsets(log);
    let mut entries = Vec::new();
    entries.try_reserve_exact(1 << log)?;
    entries.resize(1 << log, HufEntryX2::default());
    for (symbol, &weight) in stats.weights().iter().enumerate() {
        if weight == 0 {
            continue;
        }
        let start = &mut starts[usize::from(weight)];
        let end = *start + (1 << (weight - 1));
        entries[*start..end].fill(HufEntryX2 {
            byte: symbol as u8,
            num_bits: log + 1 - weight,
        });
        *start = end;
    }
    table.entries = HufEntries::X2 { log, entries };
    Ok(consumed)
}

#[derive(Clone, Copy, Default)]
struct SortedSymbol {
    symbol: u8,
    weight: u8,
}

fn huf_fill_dtable_x4_level2(
    entries: &mut [HufEntryX4],
    sorted: &[SortedSymbol],
    mut starts: HufRanks,
    min_weight: usize,
    bits_baseline: u8,
    first: HufEntryX4,
) {
    entries[..starts[min_weight]].fill(first);
    let size_log = entries.len().ilog2() as u8;
    for &SortedSymbol { symbol, weight } in sorted {
        let bits = bits_baseline - weight;
        let start = &mut starts[usize::from(weight)];
        let end = *start + (1 << (size_log - bits));
        entries[*start..end].fill(HufEntryX4 {
            sequence: [first.sequence[0], symbol],
            num_bits: first.num_bits + bits,
            length: 2,
        });
        *start = end;
    }
}

fn huf_fill_dtable_x4(
    entries: &mut [HufEntryX4],
    sorted: &[SortedSymbol],
    rank_start: &HufRanks,
    rank_values: &HufRankValues,
    target_log: u8,
    bits_baseline: u8,
    max_weight: u8,
) {
    let min_bits = bits_baseline - max_weight;
    let mut starts = rank_values[0];
    for &SortedSymbol { symbol, weight } in sorted {
        let bits = bits_baseline - weight;
        let remaining_log = target_log - bits;
        let start = &mut starts[usize::from(weight)];
        let end = *start + (1 << remaining_log);
        let bucket = &mut entries[*start..end];
        let first = HufEntryX4 {
            sequence: [symbol, 0],
            num_bits: bits,
            length: 1,
        };
        if remaining_log >= min_bits {
            let min_weight = usize::from(bits_baseline.saturating_sub(remaining_log).max(1));
            huf_fill_dtable_x4_level2(
                bucket,
                &sorted[rank_start[min_weight]..],
                rank_values[usize::from(bits)],
                min_weight,
                bits_baseline,
                first,
            );
        } else {
            bucket.fill(first);
        }
        *start = end;
    }
}

fn huf_read_dtable_x4(table: &mut HufDTable, src: &[u8]) -> Result<usize> {
    let target_log = huf_get_dtable_desc(table).max_table_log;
    if target_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    let (stats, consumed) = huf_read_stats(src)?;
    if stats.table_log > target_log {
        return Err(CodecError::TableLogTooLarge);
    }

    let max_weight = stats
        .ranks
        .iter()
        .rposition(|&count| count != 0)
        .expect("validated Huffman tree contains weight-one symbols");
    let mut rank_start = [0; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1];
    let mut sorted_count = 0;
    for (weight, start) in rank_start
        .iter_mut()
        .enumerate()
        .take(max_weight + 1)
        .skip(1)
    {
        *start = sorted_count;
        sorted_count += stats.ranks[weight];
    }
    let mut positions = rank_start;
    let mut sorted = [SortedSymbol::default(); HUF_MAX_SYMBOL_VALUE as usize + 1];
    for (symbol, &weight) in stats.weights().iter().enumerate() {
        if weight != 0 {
            let pos = &mut positions[usize::from(weight)];
            sorted[*pos] = SortedSymbol {
                symbol: symbol as u8,
                weight,
            };
            *pos += 1;
        }
    }

    let bits_baseline = stats.table_log + 1;
    let min_bits = usize::from(bits_baseline) - max_weight;
    let base = stats.rank_offsets(target_log);
    let mut rank_values =
        [[0; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1]; HUF_ABSOLUTE_MAX_TABLE_LOG as usize];
    rank_values[0] = base;
    for (bits, ranks) in rank_values
        .iter_mut()
        .enumerate()
        .take(usize::from(target_log) - min_bits + 1)
        .skip(min_bits)
    {
        *ranks = base.map(|offset| offset >> bits);
    }
    let mut entries = Vec::new();
    entries.try_reserve_exact(1 << target_log)?;
    entries.resize(1 << target_log, HufEntryX4::default());
    huf_fill_dtable_x4(
        &mut entries,
        &sorted[..sorted_count],
        &rank_start,
        &rank_values,
        target_log,
        bits_baseline,
        max_weight as u8,
    );
    table.entries = HufEntries::X4(entries);
    Ok(consumed)
}

fn huf_decode_symbol_x2(bits: &mut BitStream<'_>, entries: &[HufEntryX2], log: u8) -> u8 {
    let entry = entries[bits.look_bits_fast(u32::from(log))];
    bits.skip_bits(u32::from(entry.num_bits));
    entry.byte
}

fn huf_decode_stream_x2(
    bits: &mut BitStream<'_>,
    dst: &mut [u8],
    entries: &[HufEntryX2],
    log: u8,
) -> Result<()> {
    for byte in dst {
        if bits.reload() == BitStreamStatus::Overflow {
            return Err(CodecError::CorruptionDetected);
        }
        *byte = huf_decode_symbol_x2(bits, entries, log);
    }
    Ok(())
}

fn huf_decode_symbol_x4(
    bits: &mut BitStream<'_>,
    dst: &mut [u8],
    entries: &[HufEntryX4],
    log: u8,
) -> usize {
    let entry = entries[bits.look_bits_fast(u32::from(log))];
    let length = usize::from(entry.length);
    dst[..length].copy_from_slice(&entry.sequence[..length]);
    bits.skip_bits(u32::from(entry.num_bits));
    length
}

fn huf_decode_last_symbol_x4(bits: &mut BitStream<'_>, entries: &[HufEntryX4], log: u8) -> u8 {
    let entry = entries[bits.look_bits_fast(u32::from(log))];
    let width = u32::from(entry.num_bits);
    if entry.length == 1 {
        bits.skip_bits(width);
    } else {
        // The v0.7 last-byte path clamps a two-symbol entry at the word boundary.
        bits.skip_bits(width.min(usize::BITS.saturating_sub(bits.consumed)));
    }
    entry.sequence[0]
}

fn huf_decode_stream_x4(
    bits: &mut BitStream<'_>,
    mut dst: &mut [u8],
    entries: &[HufEntryX4],
    log: u8,
) -> Result<()> {
    while dst.len() >= 2 {
        if bits.reload() == BitStreamStatus::Overflow {
            return Err(CodecError::CorruptionDetected);
        }
        let length = huf_decode_symbol_x4(bits, dst, entries, log);
        dst = &mut dst[length..];
    }
    if let [last] = dst {
        if bits.reload() == BitStreamStatus::Overflow {
            return Err(CodecError::CorruptionDetected);
        }
        *last = huf_decode_last_symbol_x4(bits, entries, log);
    }
    Ok(())
}

fn huf_decompress_one(
    src: &[u8],
    dst: &mut [u8],
    decode: impl FnOnce(&mut BitStream<'_>, &mut [u8]) -> Result<()>,
) -> Result<usize> {
    let mut bits = BitStream::new(src)?;
    decode(&mut bits, dst)?;
    bits.reload();
    if !bits.is_finished() {
        return Err(CodecError::CorruptionDetected);
    }
    Ok(dst.len())
}

fn huf_decompress_four(
    src: &[u8],
    dst: &mut [u8],
    decode: impl Fn(&mut BitStream<'_>, &mut [u8]) -> Result<()>,
) -> Result<usize> {
    let [a, b, c, d, e, f, rest @ ..] = src else {
        return Err(CodecError::CorruptionDetected);
    };
    if rest.len() < 4 {
        return Err(CodecError::CorruptionDetected);
    }
    let first = usize::from(u16::from_le_bytes([*a, *b]));
    let second = first + usize::from(u16::from_le_bytes([*c, *d]));
    let third = second + usize::from(u16::from_le_bytes([*e, *f]));
    if third > rest.len() {
        return Err(CodecError::CorruptionDetected);
    }
    let mut streams = [
        BitStream::new(&rest[..first])?,
        BitStream::new(&rest[first..second])?,
        BitStream::new(&rest[second..third])?,
        BitStream::new(&rest[third..])?,
    ];

    let size = dst.len();
    let segment = size.div_ceil(4);
    if segment * 3 > size {
        return Err(CodecError::CorruptionDetected);
    }
    let (a, dst) = dst.split_at_mut(segment);
    let (b, dst) = dst.split_at_mut(segment);
    let (c, d) = dst.split_at_mut(segment);
    for (bits, output) in streams.iter_mut().zip([a, b, c, d]) {
        decode(bits, output)?;
        bits.reload();
    }
    if !streams.iter().all(BitStream::is_finished) {
        return Err(CodecError::CorruptionDetected);
    }
    Ok(size)
}

fn huf_decompress1x2_using_dtable(src: &[u8], dst: &mut [u8], table: &HufDTable) -> Result<usize> {
    let HufEntries::X2 { log, entries } = &table.entries else {
        return Err(CodecError::Generic);
    };
    huf_decompress_one(src, dst, |bits, dst| {
        huf_decode_stream_x2(bits, dst, entries, *log)
    })
}

fn huf_decompress4x2_using_dtable(src: &[u8], dst: &mut [u8], table: &HufDTable) -> Result<usize> {
    let HufEntries::X2 { log, entries } = &table.entries else {
        return Err(CodecError::Generic);
    };
    huf_decompress_four(src, dst, |bits, dst| {
        huf_decode_stream_x2(bits, dst, entries, *log)
    })
}

fn huf_decompress1x4_using_dtable(src: &[u8], dst: &mut [u8], table: &HufDTable) -> Result<usize> {
    let HufEntries::X4(entries) = &table.entries else {
        return Err(CodecError::Generic);
    };
    let log = huf_get_dtable_desc(table).table_log;
    huf_decompress_one(src, dst, |bits, dst| {
        huf_decode_stream_x4(bits, dst, entries, log)
    })
}

fn huf_decompress4x4_using_dtable(src: &[u8], dst: &mut [u8], table: &HufDTable) -> Result<usize> {
    let HufEntries::X4(entries) = &table.entries else {
        return Err(CodecError::Generic);
    };
    let log = huf_get_dtable_desc(table).table_log;
    huf_decompress_four(src, dst, |bits, dst| {
        huf_decode_stream_x4(bits, dst, entries, log)
    })
}

fn huf_decompress1x_using_dtable(src: &[u8], dst: &mut [u8], table: &HufDTable) -> Result<usize> {
    match huf_get_dtable_desc(table).table_type {
        Some(HufLayout::X2) => huf_decompress1x2_using_dtable(src, dst, table),
        Some(HufLayout::X4) => huf_decompress1x4_using_dtable(src, dst, table),
        None => Err(CodecError::MissingInitialization),
    }
}

fn huf_decompress4x_using_dtable(src: &[u8], dst: &mut [u8], table: &HufDTable) -> Result<usize> {
    match huf_get_dtable_desc(table).table_type {
        Some(HufLayout::X2) => huf_decompress4x2_using_dtable(src, dst, table),
        Some(HufLayout::X4) => huf_decompress4x4_using_dtable(src, dst, table),
        None => Err(CodecError::MissingInitialization),
    }
}

fn huf_payload(src: &[u8], tree_size: usize) -> Result<&[u8]> {
    if tree_size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    Ok(&src[tree_size..])
}

fn huf_decompress1x2_dctx(src: &[u8], dst: &mut [u8], table: &mut HufDTable) -> Result<usize> {
    let tree_size = huf_read_dtable_x2(table, src)?;
    huf_decompress1x2_using_dtable(huf_payload(src, tree_size)?, dst, table)
}

fn huf_decompress4x2_dctx(src: &[u8], dst: &mut [u8], table: &mut HufDTable) -> Result<usize> {
    let tree_size = huf_read_dtable_x2(table, src)?;
    huf_decompress4x2_using_dtable(huf_payload(src, tree_size)?, dst, table)
}

fn huf_decompress1x4_dctx(src: &[u8], dst: &mut [u8], table: &mut HufDTable) -> Result<usize> {
    let tree_size = huf_read_dtable_x4(table, src)?;
    huf_decompress1x4_using_dtable(huf_payload(src, tree_size)?, dst, table)
}

fn huf_decompress4x4_dctx(src: &[u8], dst: &mut [u8], table: &mut HufDTable) -> Result<usize> {
    let tree_size = huf_read_dtable_x4(table, src)?;
    huf_decompress4x4_using_dtable(huf_payload(src, tree_size)?, dst, table)
}

fn huf_decompress1x2(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    huf_decompress1x2_dctx(src, dst, &mut HufDTable::new(HUF_MAX_TABLE_LOG - 1))
}

fn huf_decompress4x2(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    huf_decompress4x2_dctx(src, dst, &mut HufDTable::new(HUF_MAX_TABLE_LOG - 1))
}

fn huf_decompress1x4(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    huf_decompress1x4_dctx(src, dst, &mut HufDTable::new(HUF_MAX_TABLE_LOG))
}

fn huf_decompress4x4(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    huf_decompress4x4_dctx(src, dst, &mut HufDTable::new(HUF_MAX_TABLE_LOG))
}

struct HufAlgoTime {
    table_time: u32,
    decode_256_time: u32,
}

impl HufAlgoTime {
    const fn new(table_time: u32, decode_256_time: u32) -> Self {
        Self {
            table_time,
            decode_256_time,
        }
    }

    fn estimate(&self, groups: usize) -> u128 {
        u128::from(self.table_time) + u128::from(self.decode_256_time) * groups as u128
    }
}

fn huf_select_decoder(dst_size: usize, src_size: usize) -> HufLayout {
    const TIMES: [[HufAlgoTime; 2]; 16] = {
        use HufAlgoTime as T;
        [
            [T::new(0, 0), T::new(1, 1)],
            [T::new(0, 0), T::new(1, 1)],
            [T::new(38, 130), T::new(1313, 74)],
            [T::new(448, 128), T::new(1353, 74)],
            [T::new(556, 128), T::new(1353, 74)],
            [T::new(714, 128), T::new(1418, 74)],
            [T::new(883, 128), T::new(1437, 74)],
            [T::new(897, 128), T::new(1515, 75)],
            [T::new(926, 128), T::new(1613, 75)],
            [T::new(947, 128), T::new(1729, 77)],
            [T::new(1107, 128), T::new(2083, 81)],
            [T::new(1177, 128), T::new(2379, 87)],
            [T::new(1242, 128), T::new(2415, 93)],
            [T::new(1349, 128), T::new(2644, 106)],
            [T::new(1455, 128), T::new(2422, 124)],
            [T::new(722, 128), T::new(1891, 145)],
        ]
    };
    let ratio = (src_size as u128 * 16 / dst_size as u128) as usize;
    let groups = dst_size >> 8;
    let [x2, x4] = &TIMES[ratio];
    let double = x4.estimate(groups);
    if double + (double >> 3) < x2.estimate(groups) {
        HufLayout::X4
    } else {
        HufLayout::X2
    }
}

fn huf_decode_raw_or_rle(src: &[u8], dst: &mut [u8]) -> Result<bool> {
    if dst.is_empty() {
        return Err(CodecError::DestinationTooSmall);
    }
    if src.len() > dst.len() {
        return Err(CodecError::CorruptionDetected);
    }
    if src.len() == dst.len() {
        dst.copy_from_slice(src);
        return Ok(true);
    }
    if let [byte] = src {
        dst.fill(*byte);
        return Ok(true);
    }
    Ok(false)
}

fn huf_decompress(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    if huf_decode_raw_or_rle(src, dst)? {
        return Ok(dst.len());
    }
    match huf_select_decoder(dst.len(), src.len()) {
        HufLayout::X2 => huf_decompress4x2(src, dst),
        HufLayout::X4 => huf_decompress4x4(src, dst),
    }
}

fn huf_decompress4x_dctx(src: &[u8], dst: &mut [u8], table: &mut HufDTable) -> Result<usize> {
    if huf_decode_raw_or_rle(src, dst)? {
        return Ok(dst.len());
    }
    match huf_select_decoder(dst.len(), src.len()) {
        HufLayout::X2 => huf_decompress4x2_dctx(src, dst, table),
        HufLayout::X4 => huf_decompress4x4_dctx(src, dst, table),
    }
}

fn huf_decompress4x_huf_only(src: &[u8], dst: &mut [u8], table: &mut HufDTable) -> Result<usize> {
    if dst.is_empty() {
        return Err(CodecError::DestinationTooSmall);
    }
    if src.len() >= dst.len() || src.len() <= 1 {
        return Err(CodecError::CorruptionDetected);
    }
    huf_decompress4x_dctx(src, dst, table)
}

fn huf_decompress1x_dctx(src: &[u8], dst: &mut [u8], table: &mut HufDTable) -> Result<usize> {
    if huf_decode_raw_or_rle(src, dst)? {
        return Ok(dst.len());
    }
    match huf_select_decoder(dst.len(), src.len()) {
        HufLayout::X2 => huf_decompress1x2_dctx(src, dst, table),
        HufLayout::X4 => huf_decompress1x4_dctx(src, dst, table),
    }
}

fn get_error_name<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "No error detected",
        Err(error) => error.message(),
    }
}

pub(super) const MAGIC: u32 = 0xFD2F_B527;
const DICTIONARY_MAGIC: u32 = 0xEC30_A437;
const OPT_NUM: usize = 1 << 12;
const REP_NUM: usize = 3;
const REP_INIT: usize = REP_NUM;
const REP_MOVE: usize = REP_NUM - 1;
const REP_START_VALUE: [u32; REP_NUM] = [1, 4, 8];
const WINDOW_LOG_ABSOLUTE_MIN: u32 = 10;
const FCS_FIELD_SIZE: [usize; 4] = [0, 2, 4, 8];
const DID_FIELD_SIZE: [usize; 4] = [0, 1, 2, 4];
const BLOCK_HEADER_SIZE: usize = 3;
const MIN_SEQUENCES_SIZE: usize = 1;
const MIN_CBLOCK_SIZE: usize = 2 + MIN_SEQUENCES_SIZE;
const HUF_DTABLE_CAPACITY_LOG: u8 = 12;
const LONG_NB_SEQ: usize = 0x7F00;
const MIN_MATCH: usize = 3;
const EQUAL_READ32: usize = 4;
const LIT_BITS: u32 = 8;
const MAX_LIT: usize = (1 << LIT_BITS) - 1;
const MAX_ML: usize = 52;
const MAX_LL: usize = 35;
const MAX_OFF: usize = 28;
const MAX_SEQ: usize = MAX_ML;
const ML_FSE_LOG: u8 = 9;
const LL_FSE_LOG: u8 = 9;
const OFF_FSE_LOG: u8 = 8;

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
enum LiteralBlockType {
    Huffman = 0,
    Repeat = 1,
    Raw = 2,
    Rle = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum FseEncoding {
    Raw = 0,
    Rle = 1,
    Repeat = 2,
    Dynamic = 3,
}

const WILDCOPY_OVERLENGTH: usize = 8;

fn copy4(src: &[u8], dst: &mut [u8]) -> Result<()> {
    wildcopy(src, dst, 4)
}

fn copy8(src: &[u8], dst: &mut [u8]) -> Result<()> {
    wildcopy(src, dst, 8)
}

fn wildcopy(src: &[u8], dst: &mut [u8], length: usize) -> Result<()> {
    let src = src.get(..length).ok_or(CodecError::CorruptionDetected)?;
    let dst = dst
        .get_mut(..length)
        .ok_or(CodecError::DestinationTooSmall)?;
    dst.copy_from_slice(src);
    Ok(())
}

struct Stats;

struct Match {
    offset: u32,
    length: u32,
}

struct Optimal {
    price: u32,
    offset: u32,
    match_length: u32,
    literal_length: u32,
    repeat_offsets: [u32; REP_INIT],
}

enum LongSequenceLength {
    Literal(usize),
    Match(usize),
}

struct SeqStore {
    offsets: Vec<u32>,
    offset_codes: Vec<u8>,
    literals: Vec<u8>,
    literal_lengths: Vec<u16>,
    literal_length_codes: Vec<u8>,
    match_lengths: Vec<u16>,
    match_length_codes: Vec<u8>,
    long_length: Option<LongSequenceLength>,
    price_table: Vec<Optimal>,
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
    cached_literal_length: u32,
    cached_literals: Option<std::ops::Range<usize>>,
    stats: Stats,
}

const DEFAULT_CUSTOM_MEM: CustomMem = CustomMem { hooks: None };

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct FrameParams {
    content_size: Option<u64>,
    window_size: u32,
    dictionary_id: u32,
    checksum: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DecodeStage {
    GetFrameHeaderSize,
    DecodeFrameHeader,
    DecodeBlockHeader,
    DecompressBlock,
    DecodeSkippableHeader,
    SkipFrame,
}

pub(super) struct DecodeContext {
    ll_table: FseDecodeTable,
    off_table: FseDecodeTable,
    ml_table: FseDecodeTable,
    huf_table: HufDTable,
    // Two logical history ranges replace the C decoder's rebased pointers.
    dictionary: Option<Arc<Vec<u8>>>,
    prefix: Vec<u8>,
    expected: usize,
    repeat_offsets: [u32; REP_NUM],
    frame_params: FrameParams,
    block_type: BlockType,
    stage: DecodeStage,
    lit_entropy: bool,
    fse_entropy: bool,
    checksum_state: zstd_core::xxhash::Xxh64,
    header_size: usize,
    dictionary_id: u32,
    custom_mem: CustomMem,
    literal_size: usize,
    literal_buffer: Vec<u8>,
    header_buffer: [u8; FRAME_HEADER_SIZE_MAX],
    release_allocation: Option<FreeFunction>,
}

impl DecodeContext {
    fn dictionary_history(&self) -> &[u8] {
        self.dictionary.as_deref().map_or(&[], Vec::as_slice)
    }
}

// Lay out the fixed workspace in the single Vec<u8> supplied by CustomMem.
const LITERAL_WORKSPACE_LEN: usize = BLOCK_SIZE_ABSOLUTE_MAX + WILDCOPY_OVERLENGTH;
const TABLE_HEADER_LEN: usize = 4;
const TABLE_ENTRY_LEN: usize = 4;

const fn table_workspace_len(log: u8) -> usize {
    TABLE_HEADER_LEN + (1 << log) * TABLE_ENTRY_LEN
}

const HUF_TABLE_START: usize = LITERAL_WORKSPACE_LEN;
const LL_TABLE_START: usize = HUF_TABLE_START + table_workspace_len(HUF_DTABLE_CAPACITY_LOG);
const OFF_TABLE_START: usize = LL_TABLE_START + table_workspace_len(LL_FSE_LOG);
const ML_TABLE_START: usize = OFF_TABLE_START + table_workspace_len(OFF_FSE_LOG);
const HISTORY_START: usize = ML_TABLE_START + table_workspace_len(ML_FSE_LOG);
const WORKSPACE_LEN: usize = HISTORY_START + 3 * size_of::<usize>();

fn sizeof_dctx(_context: &DecodeContext) -> usize {
    estimate_dctx_size()
}

const fn estimate_dctx_size() -> usize {
    size_of::<DecodeContext>() + WORKSPACE_LEN
}

fn decompress_begin(context: &mut DecodeContext) {
    context.expected = FRAME_HEADER_SIZE_MIN;
    context.stage = DecodeStage::GetFrameHeaderSize;
    context.dictionary = None;
    context.prefix.clear();
    set_history_state(context, HistoryState::default());
    context.literal_buffer[HUF_TABLE_START..HUF_TABLE_START + TABLE_HEADER_LEN].fill(0);
    context.lit_entropy = false;
    context.fse_entropy = false;
    context.dictionary_id = 0;
    context.repeat_offsets = REP_START_VALUE;
}

fn create_dctx_advanced(custom_mem: CustomMem) -> Result<DecodeContext> {
    let mut allocation = custom_mem.allocate(WORKSPACE_LEN)?;
    let empty_table = || FseDecodeTable {
        table_log: 0,
        fast_mode: false,
        entries: Vec::new(),
    };
    let mut context = DecodeContext {
        ll_table: empty_table(),
        off_table: empty_table(),
        ml_table: empty_table(),
        huf_table: HufDTable::new(HUF_DTABLE_CAPACITY_LOG),
        dictionary: None,
        prefix: Vec::new(),
        expected: 0,
        repeat_offsets: [0; REP_NUM],
        frame_params: FrameParams::default(),
        block_type: BlockType::End,
        stage: DecodeStage::GetFrameHeaderSize,
        lit_entropy: false,
        fse_entropy: false,
        checksum_state: zstd_core::xxhash::Xxh64::new(0),
        header_size: 0,
        dictionary_id: 0,
        custom_mem,
        literal_size: 0,
        literal_buffer: std::mem::take(&mut allocation.bytes),
        header_buffer: [0; FRAME_HEADER_SIZE_MAX],
        release_allocation: allocation.release.take(),
    };
    decompress_begin(&mut context);
    Ok(context)
}

pub(super) fn create_dctx() -> Result<DecodeContext> {
    create_dctx_advanced(DEFAULT_CUSTOM_MEM)
}

fn free_dctx(context: Option<DecodeContext>) {
    drop(context);
}

impl Drop for DecodeContext {
    fn drop(&mut self) {
        if let Some(release) = &self.release_allocation {
            release(std::mem::take(&mut self.literal_buffer));
        }
    }
}

fn copy_dctx(dst: &mut DecodeContext, src: &DecodeContext) {
    dst.literal_buffer[HUF_TABLE_START..WORKSPACE_LEN]
        .copy_from_slice(&src.literal_buffer[HUF_TABLE_START..WORKSPACE_LEN]);
    dst.dictionary = src.dictionary.clone();
    dst.prefix.clone_from(&src.prefix);
    dst.expected = src.expected;
    dst.repeat_offsets = src.repeat_offsets;
    dst.frame_params = src.frame_params;
    dst.block_type = src.block_type;
    dst.stage = src.stage;
    dst.lit_entropy = src.lit_entropy;
    dst.fse_entropy = src.fse_entropy;
    dst.checksum_state = src.checksum_state.clone();
    dst.header_size = src.header_size;
    dst.dictionary_id = src.dictionary_id;
    dst.custom_mem = src.custom_mem.clone();
    dst.release_allocation = src.release_allocation.clone();
    dst.literal_size = src.literal_size;
}

fn frame_header_size(src: &[u8]) -> Result<usize> {
    let &descriptor = src
        .get(FRAME_HEADER_SIZE_MIN - 1)
        .ok_or(CodecError::WrongSourceSize)?;
    let single_segment = descriptor & 0x20 != 0;
    let dictionary_width = DID_FIELD_SIZE[usize::from(descriptor & 3)];
    let size_width = FCS_FIELD_SIZE[usize::from(descriptor >> 6)];
    Ok(FRAME_HEADER_SIZE_MIN
        + usize::from(!single_segment)
        + dictionary_width
        + size_width
        + usize::from(single_segment && size_width == 0))
}

pub(super) fn get_frame_params(src: &[u8]) -> Result<HeaderProbe> {
    if src.len() < FRAME_HEADER_SIZE_MIN {
        return Ok(HeaderProbe::NeedMore {
            required: FRAME_HEADER_SIZE_MIN,
        });
    }
    let magic = u32::from_le_bytes(src[..4].try_into().expect("frame magic"));
    if magic != MAGIC {
        if magic & SKIPPABLE_MAGIC_MASK != MAGIC_SKIPPABLE_START {
            return Err(CodecError::UnknownPrefix);
        }
        let Some(length) = src.get(4..SKIPPABLE_HEADER_SIZE) else {
            return Ok(HeaderProbe::NeedMore {
                required: SKIPPABLE_HEADER_SIZE,
            });
        };
        return Ok(HeaderProbe::Complete(FrameHeader::Skippable {
            variant: (magic & 0xF) as u8,
            payload_size: u32::from_le_bytes(length.try_into().expect("skippable length")),
        }));
    }

    let header_size = frame_header_size(src)?;
    if src.len() < header_size {
        return Ok(HeaderProbe::NeedMore {
            required: header_size,
        });
    }
    let descriptor = src[4];
    if descriptor & 0x08 != 0 {
        return Err(CodecError::UnsupportedFrameParameter);
    }
    let single_segment = descriptor & 0x20 != 0;
    let mut pos = FRAME_HEADER_SIZE_MIN;
    let window = if single_segment {
        None
    } else {
        let byte = src[pos];
        pos += 1;
        let log = u32::from(byte >> 3) + WINDOW_LOG_ABSOLUTE_MIN;
        if log > WINDOW_LOG_MAX {
            return Err(CodecError::UnsupportedFrameParameter);
        }
        let base = 1u32 << log;
        Some(base + (base >> 3) * u32::from(byte & 7))
    };

    let dictionary_width = DID_FIELD_SIZE[usize::from(descriptor & 3)];
    let mut id = [0; 4];
    id[..dictionary_width].copy_from_slice(&src[pos..pos + dictionary_width]);
    pos += dictionary_width;
    let size_width = header_size - pos;
    let content_size = if size_width == 0 {
        None
    } else {
        let mut size = [0; 8];
        size[..size_width].copy_from_slice(&src[pos..header_size]);
        Some(u64::from_le_bytes(size) + if size_width == 2 { 256 } else { 0 })
    };
    // v0.7 narrows the single-segment window to 32 bits before checking its limit.
    let window_size = window.unwrap_or_else(|| content_size.unwrap_or(0) as u32);
    if window_size > 1u32 << WINDOW_LOG_MAX {
        return Err(CodecError::UnsupportedFrameParameter);
    }
    Ok(HeaderProbe::Complete(FrameHeader::Standard {
        content_size,
        window_size: u64::from(window_size),
        block_size_max: BLOCK_SIZE_ABSOLUTE_MAX,
        header_size,
        dictionary_id: u32::from_le_bytes(id),
        checksum: descriptor & 4 != 0,
    }))
}

pub(super) fn get_decompressed_size(src: &[u8]) -> u64 {
    match get_frame_params(src) {
        Ok(HeaderProbe::Complete(FrameHeader::Standard { content_size, .. })) => {
            content_size.unwrap_or(0)
        }
        Ok(HeaderProbe::Complete(FrameHeader::Skippable { payload_size, .. })) => {
            u64::from(payload_size)
        }
        Ok(HeaderProbe::NeedMore { .. }) | Err(_) => 0,
    }
}

fn decode_frame_header(context: &mut DecodeContext, src: &[u8]) -> Result<()> {
    if src.len() >= FRAME_HEADER_SIZE_MIN {
        context.frame_params = FrameParams::default();
    }
    context.frame_params = match get_frame_params(src)? {
        HeaderProbe::Complete(FrameHeader::Standard {
            content_size,
            window_size,
            dictionary_id,
            checksum,
            ..
        }) => FrameParams {
            content_size,
            window_size: window_size as u32,
            dictionary_id,
            checksum,
        },
        HeaderProbe::Complete(FrameHeader::Skippable { payload_size, .. }) => FrameParams {
            content_size: Some(u64::from(payload_size)),
            ..FrameParams::default()
        },
        HeaderProbe::NeedMore { .. } => return Err(CodecError::WrongSourceSize),
    };
    if context.frame_params.dictionary_id != 0
        && context.frame_params.dictionary_id != context.dictionary_id
    {
        return Err(CodecError::WrongDictionary);
    }
    if context.frame_params.checksum {
        context.checksum_state.reset(0);
    }
    Ok(())
}

struct BlockProperties {
    block_type: BlockType,
    original_size: usize,
}

fn get_c_block_size(src: &[u8]) -> Result<(usize, BlockProperties)> {
    let &[first, middle, last, ..] = src else {
        return Err(CodecError::WrongSourceSize);
    };
    let size = usize::from(first & 7) << 16 | usize::from(middle) << 8 | usize::from(last);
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

fn copy_raw_block(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    dst.get_mut(..src.len())
        .ok_or(CodecError::DestinationTooSmall)?
        .copy_from_slice(src);
    Ok(src.len())
}

fn read_context_huf_stats(src: &[u8]) -> Result<(HufStats, usize)> {
    let (&tag, payload) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
    if tag >= 128 {
        return huf_read_stats(src);
    }

    let size = usize::from(tag);
    let payload = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
    let mut counts = [0; FSE_MAX_SYMBOL_VALUE as usize + 1];
    let (counts, log, header_size) =
        read_context_fse_counts(payload, &mut counts, FSE_MAX_TABLE_LOG)?;
    if header_size >= payload.len() {
        return Err(CodecError::WrongSourceSize);
    }
    let mut table = [0; table_workspace_len(FSE_MAX_TABLE_LOG)];
    build_context_fse_table(&mut table, counts, log)?;
    let mut bits = BitStream::new(&payload[header_size..])?;
    let mut states = [
        SequenceFseState::start(&table, &mut bits),
        SequenceFseState::start(&table, &mut bits),
    ];
    let mut weights = [0; HUF_MAX_SYMBOL_VALUE as usize + 1];
    let mut explicit = 0;
    loop {
        // Leave space for the other state's final symbol and the implied weight.
        if weights.len() - explicit < 3 {
            return Err(CodecError::DestinationTooSmall);
        }
        let current = explicit % 2;
        weights[explicit] = states[current].symbol();
        states[current].advance(&mut bits);
        explicit += 1;
        if bits.reload() == BitStreamStatus::Overflow {
            weights[explicit] = states[1 - current].symbol();
            explicit += 1;
            break;
        }
    }

    let corruption = CodecError::CorruptionDetected;
    let mut ranks = [0; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1];
    let mut total = 0u32;
    for &weight in &weights[..explicit] {
        if weight >= HUF_ABSOLUTE_MAX_TABLE_LOG {
            return Err(corruption);
        }
        ranks[usize::from(weight)] += 1;
        total += (1 << weight) >> 1;
    }
    let table_log = total.checked_ilog2().ok_or(corruption)? as u8 + 1;
    if table_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(corruption);
    }
    let missing = (1 << table_log) - total;
    if !missing.is_power_of_two() {
        return Err(corruption);
    }
    let last = missing.ilog2() as u8 + 1;
    weights[explicit] = last;
    ranks[usize::from(last)] += 1;
    if ranks[1] < 2 || ranks[1] % 2 != 0 {
        return Err(corruption);
    }
    Ok((
        HufStats {
            weights,
            symbol_count: explicit + 1,
            ranks,
            table_log,
        },
        size + 1,
    ))
}

// The custom allocation backs both Huffman layouts. X2 uses half-width entries.
fn build_context_huf_table(table: &mut [u8], src: &[u8], layout: HufLayout) -> Result<usize> {
    let (stats, consumed) = read_context_huf_stats(src)?;
    let double = layout == HufLayout::X4;
    let max_log = HUF_DTABLE_CAPACITY_LOG + u8::from(!double);
    if stats.table_log > max_log {
        return Err(CodecError::TableLogTooLarge);
    }

    let log = if double { max_log } else { stats.table_log };
    let mut starts = stats.rank_offsets(log);
    let (header, payload) = table.split_at_mut(TABLE_HEADER_LEN);
    header[..2].copy_from_slice(&[log, u8::from(double)]);
    let baseline = stats.table_log + 1;
    let width = if double { 4 } else { 2 };
    for (symbol, &weight) in stats.weights().iter().enumerate() {
        if weight == 0 {
            continue;
        }
        let start = &mut starts[usize::from(weight)];
        let end = *start + (1 << (log + weight - baseline));
        let entry = if double {
            [symbol as u8, 0, baseline - weight, 1]
        } else {
            [symbol as u8, baseline - weight, 0, 0]
        };
        for slot in payload[*start * width..end * width].chunks_exact_mut(width) {
            slot.copy_from_slice(&entry[..width]);
        }
        *start = end;
    }
    if double {
        let (entries, _) = payload.as_chunks_mut::<4>();
        let mask = entries.len() - 1;
        for index in 0..entries.len() {
            let [symbol, _, first_bits, _] = entries[index];
            // Combining entries leaves each slot's first symbol unchanged.
            let second = entries[(index << first_bits) & mask][0];
            let combined_bits = first_bits + baseline - stats.weights[usize::from(second)];
            if combined_bits <= log {
                entries[index] = [symbol, second, combined_bits, 2];
            }
        }
    }
    Ok(consumed)
}

fn decode_context_huf_literals(
    table: &[u8],
    src: &[u8],
    dst: &mut [u8],
    single_stream: bool,
) -> Result<usize> {
    let (header, entries) = table.split_at(TABLE_HEADER_LEN);
    let log = u32::from(header[0]);
    let double = header[1] != 0;
    let decode = |bits: &mut BitStream<'_>, mut dst: &mut [u8]| {
        while !dst.is_empty() {
            if bits.reload() == BitStreamStatus::Overflow {
                return Err(CodecError::CorruptionDetected);
            }
            let index = bits.look_bits_fast(log);
            if double {
                let [first, second, width, length] = entries.as_chunks::<4>().0[index];
                let count = usize::from(length).min(dst.len());
                let width = if count < usize::from(length) {
                    u32::from(width).min(usize::BITS.saturating_sub(bits.consumed))
                } else {
                    u32::from(width)
                };
                dst[..count].copy_from_slice(&[first, second][..count]);
                bits.skip_bits(width);
                dst = &mut dst[count..];
            } else {
                let [byte, width] = entries.as_chunks::<2>().0[index];
                dst[0] = byte;
                bits.skip_bits(u32::from(width));
                dst = &mut dst[1..];
            }
        }
        Ok(())
    };
    if single_stream {
        huf_decompress_one(src, dst, decode)
    } else {
        huf_decompress_four(src, dst, decode)
    }
}

fn decode_literals_block(context: &mut DecodeContext, src: &[u8]) -> Result<usize> {
    let corruption = CodecError::CorruptionDetected;
    if src.len() < MIN_CBLOCK_SIZE {
        return Err(corruption);
    }
    let [first, second, third] = [src[0], src[1], src[2]].map(usize::from);
    let kind = [
        LiteralBlockType::Huffman,
        LiteralBlockType::Repeat,
        LiteralBlockType::Raw,
        LiteralBlockType::Rle,
    ][first >> 6];
    let size_code = (first >> 4) & 3;
    let (size, consumed) = match kind {
        LiteralBlockType::Huffman | LiteralBlockType::Repeat => {
            let repeat = kind == LiteralBlockType::Repeat;
            if repeat {
                if size_code != 1 {
                    return Err(corruption);
                }
                if !context.lit_entropy {
                    return Err(CodecError::CorruptedDictionary);
                }
            } else if src.len() < 5 {
                return Err(corruption);
            }
            let (header, size, compressed) = match size_code {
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
            if size > BLOCK_SIZE_ABSOLUTE_MAX {
                return Err(corruption);
            }
            let consumed = header + compressed;
            let payload = src.get(header..consumed).ok_or(corruption)?;
            let (literals, tables) = context.literal_buffer.split_at_mut(HUF_TABLE_START);
            let table = &mut tables[..LL_TABLE_START - HUF_TABLE_START];
            let single_stream = size_code == 1;
            let data = if repeat {
                if table[1] == 0 {
                    return Err(corruption);
                }
                payload
            } else {
                let layout = if single_stream {
                    HufLayout::X2
                } else {
                    if compressed >= size || compressed <= 1 {
                        return Err(corruption);
                    }
                    huf_select_decoder(size, compressed)
                };
                let tree_size =
                    build_context_huf_table(table, payload, layout).map_err(|_| corruption)?;
                huf_payload(payload, tree_size).map_err(|_| corruption)?
            };
            decode_context_huf_literals(table, data, &mut literals[..size], single_stream)
                .map_err(|_| corruption)?;
            context.lit_entropy = true;
            (size, consumed)
        }
        LiteralBlockType::Raw | LiteralBlockType::Rle => {
            let (header, size) = match size_code {
                0 | 1 => (1, first & 31),
                2 => (2, ((first & 15) << 8) | second),
                _ => (3, ((first & 15) << 16) | (second << 8) | third),
            };
            if size > BLOCK_SIZE_ABSOLUTE_MAX {
                return Err(corruption);
            }
            let consumed = if kind == LiteralBlockType::Rle {
                let byte = *src.get(header).ok_or(corruption)?;
                context.literal_buffer[..size].fill(byte);
                header + 1
            } else {
                let end = header + size;
                let literals = src.get(header..end).ok_or(corruption)?;
                context.literal_buffer[..size].copy_from_slice(literals);
                end
            };
            (size, consumed)
        }
    };
    context.literal_size = size;
    Ok(consumed)
}

fn sequence_table_workspaces(workspace: &mut [u8]) -> [&mut [u8]; 3] {
    let (ll, rest) =
        workspace[LL_TABLE_START..HISTORY_START].split_at_mut(OFF_TABLE_START - LL_TABLE_START);
    let (off, ml) = rest.split_at_mut(ML_TABLE_START - OFF_TABLE_START);
    [ll, off, ml]
}

fn read_context_fse_counts<'a>(
    src: &[u8],
    counts: &'a mut [i16],
    max_log: u8,
) -> Result<(&'a [i16], u8, usize)> {
    if src.len() < 4 {
        return Err(CodecError::WrongSourceSize);
    }
    let log = (src[0] & 15) + FSE_MIN_TABLE_LOG;
    if log > max_log {
        return Err(CodecError::TableLogTooLarge);
    }
    let peek = |position: usize| {
        let mut word = [0; 4];
        for (byte, &input) in word.iter_mut().zip(src.iter().skip(position / 8)) {
            *byte = input;
        }
        u32::from_le_bytes(word) >> (position % 8)
    };
    let mut position = 4usize;
    let mut threshold = 1u32 << log;
    let mut remaining = threshold + 1;
    let mut symbols = 0;
    while remaining > 1 {
        if symbols > 0 && counts[symbols - 1] == 0 {
            loop {
                let run = peek(position) & 3;
                position += 2;
                let end = symbols + run as usize;
                counts
                    .get_mut(symbols..end)
                    .ok_or(CodecError::MaxSymbolValueTooSmall)?
                    .fill(0);
                symbols = end;
                if run != 3 {
                    break;
                }
            }
        }
        let count = counts
            .get_mut(symbols)
            .ok_or(CodecError::MaxSymbolValueTooSmall)?;
        let cutoff = 2 * threshold - 1 - remaining;
        let bits = peek(position);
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
        *count = encoded as i16 - 1;
        symbols += 1;
        remaining -= encoded.abs_diff(1);
        threshold = 1 << remaining.ilog2();
    }
    Ok((&counts[..symbols], log, position.div_ceil(8)))
}

fn build_context_fse_table(table: &mut [u8], counts: &[i16], log: u8) -> Result<()> {
    let table_size = 1 << log;
    let mut next = [0; FSE_MAX_SYMBOL_VALUE as usize + 1];
    let mut total = 0;
    for (symbol, &count) in counts.iter().enumerate() {
        if count < -1 {
            return Err(CodecError::CorruptionDetected);
        }
        next[symbol] = usize::from(count.unsigned_abs());
        total += next[symbol];
    }
    if total != table_size {
        return Err(CodecError::CorruptionDetected);
    }

    let (header, entries) = table.split_at_mut(TABLE_HEADER_LEN);
    let entries = &mut entries.as_chunks_mut::<4>().0[..table_size];
    let mut positive_end = table_size;
    for (symbol, &count) in counts.iter().enumerate() {
        if count == -1 {
            positive_end -= 1;
            entries[positive_end][2] = symbol as u8;
        }
    }
    let step = fse_table_step(table_size);
    let mask = table_size - 1;
    let mut index = 0;
    for (symbol, &count) in counts.iter().enumerate() {
        for _ in 0..count {
            entries[index][2] = symbol as u8;
            loop {
                index = (index + step) & mask;
                if index < positive_end {
                    break;
                }
            }
        }
    }
    for entry in entries {
        let state = &mut next[usize::from(entry[2])];
        let bits = log - state.ilog2() as u8;
        let base = ((*state << bits) - table_size) as u16;
        entry[..2].copy_from_slice(&base.to_le_bytes());
        entry[3] = bits;
        *state += 1;
    }
    header[0] = log;
    Ok(())
}

fn build_seq_table(
    table: &mut [u8],
    encoding: FseEncoding,
    src: &[u8],
    default_norm: &[i16],
    default_log: u8,
    max_log: u8,
    repeat_allowed: bool,
) -> Result<usize> {
    let max_symbol = (default_norm.len() - 1) as u8;
    match encoding {
        FseEncoding::Rle => {
            let &symbol = src.first().ok_or(CodecError::WrongSourceSize)?;
            if symbol > max_symbol {
                return Err(CodecError::CorruptionDetected);
            }
            table[0] = 0;
            table[TABLE_HEADER_LEN..TABLE_HEADER_LEN + TABLE_ENTRY_LEN]
                .copy_from_slice(&[0, 0, symbol, 0]);
            Ok(1)
        }
        FseEncoding::Raw => {
            build_context_fse_table(table, default_norm, default_log)?;
            Ok(0)
        }
        FseEncoding::Repeat => {
            if !repeat_allowed {
                return Err(CodecError::CorruptionDetected);
            }
            Ok(0)
        }
        FseEncoding::Dynamic => {
            let mut counts = [0; MAX_SEQ + 1];
            let (counts, log, size) =
                read_context_fse_counts(src, &mut counts[..=usize::from(max_symbol)], max_log)?;
            build_context_fse_table(table, counts, log)?;
            Ok(size)
        }
    }
}

fn decode_seq_headers(context: &mut DecodeContext, src: &[u8]) -> Result<(usize, usize)> {
    let short = CodecError::WrongSourceSize;
    let first = usize::from(*src.first().ok_or(short)?);
    let (count, mut pos) = match first {
        0 => return Ok((0, MIN_SEQUENCES_SIZE)),
        1..=0x7F => (first, 1),
        0xFF => {
            let bytes = src.get(1..3).ok_or(short)?;
            (
                LONG_NB_SEQ + usize::from(u16::from_le_bytes([bytes[0], bytes[1]])),
                3,
            )
        }
        _ => (
            ((first - 0x80) << 8) | usize::from(*src.get(1).ok_or(short)?),
            2,
        ),
    };
    if src.len() - pos < 4 {
        return Err(short);
    }
    let descriptor = src[pos];
    pos += 1;
    let modes = [
        FseEncoding::Raw,
        FseEncoding::Rle,
        FseEncoding::Repeat,
        FseEncoding::Dynamic,
    ];
    let modes_by_table = [
        (
            6,
            LL_DEFAULT_NORM.as_slice(),
            LL_DEFAULT_NORM_LOG,
            LL_FSE_LOG,
        ),
        (
            4,
            OF_DEFAULT_NORM.as_slice(),
            OF_DEFAULT_NORM_LOG,
            OFF_FSE_LOG,
        ),
        (
            2,
            ML_DEFAULT_NORM.as_slice(),
            ML_DEFAULT_NORM_LOG,
            ML_FSE_LOG,
        ),
    ];
    let tables = sequence_table_workspaces(&mut context.literal_buffer);
    for (table, (shift, default_norm, default_log, max_log)) in
        tables.into_iter().zip(modes_by_table)
    {
        let encoding = modes[usize::from((descriptor >> shift) & 3)];
        pos += build_seq_table(
            table,
            encoding,
            &src[pos..],
            default_norm,
            default_log,
            max_log,
            context.fse_entropy,
        )
        .map_err(|_| CodecError::CorruptionDetected)?;
    }
    Ok((count, pos))
}

struct Seq {
    literal_length: usize,
    match_length: usize,
    offset: usize,
}

struct SequenceFseState<'a> {
    entries: &'a [[u8; TABLE_ENTRY_LEN]],
    index: usize,
}

impl<'a> SequenceFseState<'a> {
    fn start(table: &'a [u8], bits: &mut BitStream<'_>) -> Self {
        let index = bits.read_bits(u32::from(table[0]));
        bits.reload();
        Self {
            entries: table[TABLE_HEADER_LEN..].as_chunks().0,
            index,
        }
    }

    fn symbol(&self) -> u8 {
        self.entries[self.index][2]
    }

    fn advance(&mut self, bits: &mut BitStream<'_>) {
        let [lo, hi, _, width] = self.entries[self.index];
        self.index = usize::from(u16::from_le_bytes([lo, hi])) + bits.read_bits(u32::from(width));
    }
}

struct SeqState<'a> {
    bits: BitStream<'a>,
    ll: SequenceFseState<'a>,
    offset: SequenceFseState<'a>,
    ml: SequenceFseState<'a>,
    previous_offsets: [usize; REP_INIT],
}

impl<'a> SeqState<'a> {
    fn new(context: &'a DecodeContext, src: &'a [u8]) -> Result<Self> {
        let mut bits = BitStream::new(src).map_err(|_| CodecError::CorruptionDetected)?;
        let workspace = &context.literal_buffer;
        let ll = SequenceFseState::start(&workspace[LL_TABLE_START..OFF_TABLE_START], &mut bits);
        let offset =
            SequenceFseState::start(&workspace[OFF_TABLE_START..ML_TABLE_START], &mut bits);
        let ml = SequenceFseState::start(&workspace[ML_TABLE_START..HISTORY_START], &mut bits);
        Ok(Self {
            bits,
            ll,
            offset,
            ml,
            previous_offsets: context.repeat_offsets.map(|offset| offset as usize),
        })
    }

    fn next_sequence(&mut self) -> Result<Seq> {
        if self.bits.reload() == BitStreamStatus::Overflow {
            return Err(CodecError::CorruptionDetected);
        }
        Ok(decode_sequence(self))
    }
}

fn decode_sequence(state: &mut SeqState<'_>) -> Seq {
    const LL_BASE: [usize; MAX_LL + 1] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48,
        64, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000,
    ];
    const ML_BASE: [usize; MAX_ML + 1] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
        27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 0x83, 0x103,
        0x203, 0x403, 0x803, 0x1003, 0x2003, 0x4003, 0x8003, 0x10003,
    ];
    let ll_code = usize::from(state.ll.symbol());
    let ml_code = usize::from(state.ml.symbol());
    let offset_bits = u32::from(state.offset.symbol());
    let ll_bits = u32::from(LL_BITS[ll_code]);
    let ml_bits = u32::from(ML_BITS[ml_code]);
    let bits = &mut state.bits;

    let offset_base = match offset_bits {
        0 => 0,
        1 => 1,
        _ => (1usize << offset_bits) - 3,
    };
    let mut offset = offset_base + bits.read_bits(offset_bits);
    if offset_bits != 0 && usize::BITS == 32 {
        bits.reload();
    }
    let previous = &mut state.previous_offsets;
    if offset_bits <= 1 {
        if ll_code == 0 && offset <= 1 {
            offset = 1 - offset;
        }
        let distance = previous[offset];
        previous[..=offset].rotate_right(1);
        offset = distance;
    } else {
        previous.rotate_right(1);
        previous[0] = offset;
    }

    let match_length = ML_BASE[ml_code] + bits.read_bits(ml_bits);
    if usize::BITS == 32 && ml_bits + ll_bits > 24 {
        bits.reload();
    }
    let literal_length = LL_BASE[ll_code] + bits.read_bits(ll_bits);
    let state_bits = u32::from(LL_FSE_LOG + ML_FSE_LOG + OFF_FSE_LOG);
    if usize::BITS == 32 || ll_bits + ml_bits + offset_bits > 64 - 7 - state_bits {
        bits.reload();
    }
    state.ll.advance(bits);
    state.ml.advance(bits);
    if usize::BITS == 32 {
        bits.reload();
    }
    state.offset.advance(bits);
    Seq {
        literal_length,
        match_length,
        offset,
    }
}

fn sequence_output_end(position: usize, capacity: usize, sequence: &Seq) -> Result<usize> {
    let length = sequence.literal_length + sequence.match_length;
    let remaining = capacity - position;
    if sequence.literal_length + WILDCOPY_OVERLENGTH > remaining || length > remaining {
        return Err(CodecError::DestinationTooSmall);
    }
    Ok(position + length)
}

fn sequence_match_index(history_end: usize, offset: usize) -> Result<usize> {
    if offset == 0 {
        return Err(CodecError::CorruptionDetected);
    }
    history_end
        .checked_sub(offset)
        .ok_or(CodecError::CorruptionDetected)
}

fn exec_sequence(
    dst: &mut [u8],
    position: usize,
    sequence: Seq,
    literals: &mut &[u8],
    dictionary: &[u8],
    [prefix, wrapped]: [&[u8]; 2],
) -> Result<usize> {
    let end = sequence_output_end(position, dst.len(), &sequence)?;
    let (sequence_literals, remaining) = literals
        .split_at_checked(sequence.literal_length)
        .ok_or(CodecError::CorruptionDetected)?;
    let match_start = position + sequence.literal_length;
    dst[position..match_start].copy_from_slice(sequence_literals);
    *literals = remaining;

    // History is dictionary, then the retained prefix, then this call's output.
    let wrap_start = dictionary.len() + prefix.len();
    let prefix_end = wrap_start + wrapped.len();
    let read_start = sequence_match_index(prefix_end + match_start, sequence.offset)?;
    for (read, write) in (read_start..).zip(match_start..end) {
        dst[write] = if read < dictionary.len() {
            dictionary[read]
        } else if read < wrap_start {
            prefix[read - dictionary.len()]
        } else if read < prefix_end {
            wrapped[read - wrap_start]
        } else {
            dst[read - prefix_end]
        };
    }
    Ok(end - position)
}

fn measure_sequence_output(
    context: &DecodeContext,
    capacity: usize,
    start: usize,
    count: usize,
    src: &[u8],
) -> Result<(usize, usize)> {
    let mut literals = context.literal_size;
    let mut position = start;
    let mut offsets = context.repeat_offsets.map(|offset| offset as usize);
    if count != 0 {
        let history_len = context.dictionary_history().len() + history_state(context).len;
        let mut state = SeqState::new(context, src)?;
        for _ in 0..count {
            let sequence = state.next_sequence()?;
            let end = sequence_output_end(position, capacity, &sequence)?;
            literals = literals
                .checked_sub(sequence.literal_length)
                .ok_or(CodecError::CorruptionDetected)?;
            sequence_match_index(
                history_len + position + sequence.literal_length,
                sequence.offset,
            )?;
            position = end;
        }
        offsets = state.previous_offsets;
    }
    if literals > capacity - position {
        return Err(CodecError::DestinationTooSmall);
    }
    Ok((position - start + literals, match_history_limit(offsets)))
}

fn decompress_sequences(
    context: &mut DecodeContext,
    dst: &mut [u8],
    start: usize,
    src: &[u8],
    retain_history: bool,
) -> Result<usize> {
    let (count, header_size) = decode_seq_headers(context, src)?;
    let src = &src[header_size..];
    if count != 0 {
        context.fse_entropy = true;
    }
    if retain_history {
        // Validate and size the block before reserving history or writing output.
        let (size, limit) = measure_sequence_output(context, dst.len(), start, count, src)?;
        reserve_history(context, size, limit)?;
    }
    let mut literals = &context.literal_buffer[..context.literal_size];
    let mut position = start;
    if count != 0 {
        let mut state = SeqState::new(context, src)?;
        let dictionary = context.dictionary_history();
        let prefix = history_slices(context);
        for _ in 0..count {
            position += exec_sequence(
                dst,
                position,
                state.next_sequence()?,
                &mut literals,
                dictionary,
                prefix,
            )?;
        }
        context.repeat_offsets = state.previous_offsets.map(|offset| offset as u32);
    }
    position += copy_raw_block(&mut dst[position..], literals)?;
    Ok(position - start)
}

#[derive(Default)]
struct HistoryState {
    head: usize,
    len: usize,
    // The active prefix is the tail of the ring; older bytes are the prior segment.
    prefix_len: usize,
}

fn history_state(context: &DecodeContext) -> HistoryState {
    let (words, _) = context.literal_buffer[HISTORY_START..WORKSPACE_LEN].as_chunks();
    let [head, len, prefix_len] = std::array::from_fn(|i| usize::from_ne_bytes(words[i]));
    HistoryState {
        head,
        len,
        prefix_len,
    }
}

fn set_history_state(context: &mut DecodeContext, history: HistoryState) {
    let (words, _) = context.literal_buffer[HISTORY_START..WORKSPACE_LEN].as_chunks_mut();
    for (word, value) in words
        .iter_mut()
        .zip([history.head, history.len, history.prefix_len])
    {
        *word = value.to_ne_bytes();
    }
}

fn history_slices(context: &DecodeContext) -> [&[u8]; 2] {
    let history = history_state(context);
    let (before, after) = context.prefix.split_at(history.head);
    let first = history.len.min(after.len());
    [&after[..first], &before[..history.len - first]]
}

fn check_continuity(context: &mut DecodeContext, contiguous: bool) {
    if !contiguous {
        // Drop the previous segment and relabel the active prefix in place.
        let mut history = history_state(context);
        let discard = history.len - history.prefix_len;
        if discard != 0 {
            history.head = (history.head + discard) % context.prefix.len();
        }
        history.len = history.prefix_len;
        history.prefix_len = 0;
        set_history_state(context, history);
    }
}

fn match_history_limit(offsets: [usize; REP_NUM]) -> usize {
    // Formatted dictionaries can seed repeat distances beyond the offset alphabet.
    let largest_offset = (1 << (MAX_OFF + 1)) - 4;
    offsets.into_iter().fold(largest_offset, usize::max)
}

fn reserve_history(context: &mut DecodeContext, incoming: usize, limit: usize) -> Result<()> {
    let mut history = history_state(context);
    let required = history.len.saturating_add(incoming).min(limit);
    let prefix = &mut context.prefix;
    if required > prefix.capacity() {
        let capacity = required.max(prefix.capacity().saturating_mul(2).min(limit));
        prefix.try_reserve_exact(capacity - prefix.len())?;
    }
    if required > prefix.len() {
        if history.head + history.len > prefix.len() {
            prefix.rotate_left(history.head);
            history.head = 0;
        }
        prefix.resize(required, 0);
        set_history_state(context, history);
    }
    Ok(())
}

fn append_history(context: &mut DecodeContext, incoming: &[u8], limit: usize) {
    let mut history = history_state(context);
    let prefix = &mut context.prefix;
    if prefix.is_empty() {
        return;
    }

    let incoming = &incoming[incoming.len().saturating_sub(limit)..];
    let tail = (history.head + history.len) % prefix.len();
    let first = incoming.len().min(prefix.len() - tail);
    prefix[tail..tail + first].copy_from_slice(&incoming[..first]);
    prefix[..incoming.len() - first].copy_from_slice(&incoming[first..]);
    let combined = history.len + incoming.len();
    history.len = combined.min(limit);
    history.head = (history.head + (combined - history.len)) % prefix.len();
    history.prefix_len = (history.prefix_len + incoming.len()).min(history.len);
    set_history_state(context, history);
}

fn decompress_block_internal(
    context: &mut DecodeContext,
    dst: &mut [u8],
    start: usize,
    src: &[u8],
    retain_history: bool,
) -> Result<usize> {
    if src.len() >= BLOCK_SIZE_ABSOLUTE_MAX {
        return Err(CodecError::WrongSourceSize);
    }
    let literals_size = decode_literals_block(context, src)?;
    decompress_sequences(context, dst, start, &src[literals_size..], retain_history)
}

fn decompress_block(
    context: &mut DecodeContext,
    dst: &mut [u8],
    src: &[u8],
    contiguous: bool,
) -> Result<usize> {
    check_continuity(context, contiguous);
    let written = decompress_block_internal(context, dst, 0, src, true)?;
    let limit = match_history_limit(context.repeat_offsets.map(|offset| offset as usize));
    append_history(context, &dst[..written], limit);
    Ok(written)
}

fn insert_block(context: &mut DecodeContext, block: &[u8], contiguous: bool) -> Result<usize> {
    check_continuity(context, contiguous);
    let limit = match_history_limit(context.repeat_offsets.map(|offset| offset as usize));
    reserve_history(context, block.len(), limit)?;
    append_history(context, block, limit);
    Ok(block.len())
}

fn generate_n_bytes(dst: &mut [u8], byte: u8, length: usize) -> Result<usize> {
    dst.get_mut(..length)
        .ok_or(CodecError::DestinationTooSmall)?
        .fill(byte);
    Ok(length)
}

pub(super) fn decompress_frame(
    context: &mut DecodeContext,
    dst: &mut [u8],
    src: &[u8],
) -> Result<usize> {
    let short = CodecError::WrongSourceSize;
    if src.len() < FRAME_HEADER_SIZE_MIN + BLOCK_HEADER_SIZE {
        return Err(short);
    }
    let header_size = frame_header_size(src)?;
    if src.len() < header_size + BLOCK_HEADER_SIZE {
        return Err(short);
    }
    decode_frame_header(context, &src[..header_size])
        .map_err(|_| CodecError::CorruptionDetected)?;
    let mut remaining = &src[header_size..];
    let mut written = 0;
    loop {
        let (size, properties) = get_c_block_size(remaining)?;
        remaining = &remaining[BLOCK_HEADER_SIZE..];
        let (payload, rest) = remaining.split_at_checked(size).ok_or(short)?;
        let decoded = match properties.block_type {
            BlockType::Compressed => {
                decompress_block_internal(context, dst, written, payload, false)?
            }
            BlockType::Raw => copy_raw_block(&mut dst[written..], payload)?,
            BlockType::Rle => {
                generate_n_bytes(&mut dst[written..], payload[0], properties.original_size)?
            }
            BlockType::End => {
                // Unlike the streaming decoder, v0.7 one-shot decoding does not compare the checksum.
                return if rest.is_empty() {
                    Ok(written)
                } else {
                    Err(short)
                };
            }
        };
        if context.frame_params.checksum {
            context
                .checksum_state
                .update(&dst[written..written + decoded]);
        }
        written += decoded;
        remaining = rest;
    }
}

fn decompress_using_prepared_dctx(
    context: &mut DecodeContext,
    prepared: &DecodeContext,
    dst: &mut [u8],
    src: &[u8],
) -> Result<usize> {
    copy_dctx(context, prepared);
    check_continuity(context, false);
    decompress_frame(context, dst, src)
}

fn ref_dict_content(context: &mut DecodeContext, dictionary: &[u8]) -> Result<()> {
    insert_block(context, dictionary, false)?;
    Ok(())
}

fn load_entropy(context: &mut DecodeContext, dictionary: &[u8]) -> Result<usize> {
    let corrupted = CodecError::CorruptedDictionary;
    let workspace = &mut context.literal_buffer;
    let mut pos = build_context_huf_table(
        &mut workspace[HUF_TABLE_START..LL_TABLE_START],
        dictionary,
        HufLayout::X4,
    )
    .map_err(|_| corrupted)?;
    let [ll, off, ml] = sequence_table_workspaces(workspace);
    let mut counts = [0; MAX_SEQ + 1];
    for (table, max_symbol, max_log) in [
        (off, MAX_OFF, OFF_FSE_LOG),
        (ml, MAX_ML, ML_FSE_LOG),
        (ll, MAX_LL, LL_FSE_LOG),
    ] {
        let (counts, log, size) =
            read_context_fse_counts(&dictionary[pos..], &mut counts[..=max_symbol], max_log)
                .map_err(|_| corrupted)?;
        build_context_fse_table(table, counts, log).map_err(|_| corrupted)?;
        pos += size;
    }
    let repeat_end = pos + REP_INIT * size_of::<u32>();
    let offsets = dictionary.get(pos..repeat_end).ok_or(corrupted)?;
    for (offset, bytes) in context
        .repeat_offsets
        .iter_mut()
        .zip(offsets.as_chunks::<4>().0)
    {
        *offset = u32::from_le_bytes(*bytes);
        if *offset == 0 || u64::from(*offset) >= dictionary.len() as u64 {
            return Err(corrupted);
        }
    }
    context.lit_entropy = true;
    context.fse_entropy = true;
    Ok(repeat_end)
}

pub(super) fn decompress_insert_dictionary(
    context: &mut DecodeContext,
    dictionary: &[u8],
) -> Result<()> {
    let [magic, id, ..] = dictionary.as_chunks::<4>().0 else {
        return ref_dict_content(context, dictionary);
    };
    if u32::from_le_bytes(*magic) != DICTIONARY_MAGIC {
        return ref_dict_content(context, dictionary);
    }
    context.dictionary_id = u32::from_le_bytes(*id);
    let entropy = &dictionary[8..];
    let size = load_entropy(context, entropy)?;
    ref_dict_content(context, &entropy[size..])
}

pub(super) fn decompress_begin_using_dict(
    context: &mut DecodeContext,
    dictionary: &[u8],
) -> Result<()> {
    decompress_begin(context);
    if !dictionary.is_empty() {
        decompress_insert_dictionary(context, dictionary)?;
    }
    Ok(())
}

pub(super) fn decompress_using_dict(
    context: &mut DecodeContext,
    dst: &mut [u8],
    src: &[u8],
    dictionary: &[u8],
) -> Result<usize> {
    match decompress_begin_using_dict(context, dictionary) {
        // v0.7 one-shot decoding uses the state left by a failed dictionary load.
        Ok(()) | Err(CodecError::CorruptedDictionary) => {}
        Err(error) => return Err(error),
    }
    check_continuity(context, false);
    decompress_frame(context, dst, src)
}

pub(super) fn decompress_dctx(
    context: &mut DecodeContext,
    dst: &mut [u8],
    src: &[u8],
) -> Result<usize> {
    decompress_using_dict(context, dst, src, &[])
}

pub(super) fn decompress(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    decompress_dctx(&mut create_dctx()?, dst, src)
}

pub(super) fn find_frame_size_info_legacy(src: &[u8]) -> Result<FrameSizeInfo> {
    if src.len() < FRAME_HEADER_SIZE_MIN + BLOCK_HEADER_SIZE {
        return Err(CodecError::WrongSourceSize);
    }
    let header_size = frame_header_size(src)?;
    if src[..4] != MAGIC.to_le_bytes() {
        return Err(CodecError::UnknownPrefix);
    }
    let mut remaining = src.get(header_size..).ok_or(CodecError::WrongSourceSize)?;
    let mut block_count = 0;
    loop {
        let (payload_size, properties) = get_c_block_size(remaining)?;
        remaining = &remaining[BLOCK_HEADER_SIZE..];
        if properties.block_type == BlockType::End {
            return Ok(FrameSizeInfo {
                compressed_size: src.len() - remaining.len(),
                decompressed_bound: (block_count as u64)
                    .checked_mul(BLOCK_SIZE_ABSOLUTE_MAX as u64)
                    .ok_or(CodecError::WrongSourceSize)?,
                block_count,
            });
        }
        remaining = remaining
            .get(payload_size..)
            .ok_or(CodecError::WrongSourceSize)?;
        block_count += 1;
    }
}

pub(super) fn next_src_size_to_decompress(context: &DecodeContext) -> usize {
    context.expected
}

pub(super) fn is_skip_frame(context: &DecodeContext) -> bool {
    context.stage == DecodeStage::SkipFrame
}

pub(super) fn decompress_continue(
    context: &mut DecodeContext,
    dst: &mut [u8],
    src: &[u8],
    contiguous: bool,
) -> Result<usize> {
    if src.len() != context.expected {
        return Err(CodecError::WrongSourceSize);
    }
    if !dst.is_empty() {
        check_continuity(context, contiguous);
    }

    match context.stage {
        DecodeStage::GetFrameHeaderSize => {
            if src.len() != FRAME_HEADER_SIZE_MIN {
                return Err(CodecError::WrongSourceSize);
            }
            context.header_buffer[..FRAME_HEADER_SIZE_MIN].copy_from_slice(src);
            let magic = u32::from_le_bytes(src[..4].try_into().expect("frame magic"));
            if magic & SKIPPABLE_MAGIC_MASK == MAGIC_SKIPPABLE_START {
                context.expected = SKIPPABLE_HEADER_SIZE - FRAME_HEADER_SIZE_MIN;
                context.stage = DecodeStage::DecodeSkippableHeader;
            } else {
                context.header_size = frame_header_size(src)?;
                context.expected = context.header_size - FRAME_HEADER_SIZE_MIN;
                context.stage = DecodeStage::DecodeFrameHeader;
            }
            Ok(0)
        }
        DecodeStage::DecodeFrameHeader => {
            context.header_buffer[FRAME_HEADER_SIZE_MIN..context.header_size].copy_from_slice(src);
            let header = context.header_buffer;
            decode_frame_header(context, &header[..context.header_size])?;
            context.expected = BLOCK_HEADER_SIZE;
            context.stage = DecodeStage::DecodeBlockHeader;
            Ok(0)
        }
        DecodeStage::DecodeBlockHeader => {
            let (size, properties) = get_c_block_size(src)?;
            if properties.block_type == BlockType::End {
                if context.frame_params.checksum {
                    let checksum = u32::from_be_bytes([0, src[0] & 0x3f, src[1], src[2]]);
                    let actual = ((context.checksum_state.digest() >> 11) & 0x3f_ffff) as u32;
                    if checksum != actual {
                        return Err(CodecError::ChecksumMismatch);
                    }
                }
                context.expected = 0;
                context.stage = DecodeStage::GetFrameHeaderSize;
            } else {
                context.expected = size;
                context.block_type = properties.block_type;
                context.stage = DecodeStage::DecompressBlock;
            }
            Ok(0)
        }
        DecodeStage::DecompressBlock => {
            let decoded = match context.block_type {
                BlockType::Compressed => decompress_block_internal(context, dst, 0, src, true),
                BlockType::Raw if src.len() > dst.len() => Err(CodecError::DestinationTooSmall),
                BlockType::Raw => {
                    let limit =
                        match_history_limit(context.repeat_offsets.map(|offset| offset as usize));
                    reserve_history(context, src.len(), limit)
                        .and_then(|()| copy_raw_block(dst, src))
                }
                BlockType::Rle => return Err(CodecError::Generic),
                BlockType::End => Ok(0),
            };
            context.stage = DecodeStage::DecodeBlockHeader;
            context.expected = BLOCK_HEADER_SIZE;
            let written = decoded?;
            let output = &dst[..written];
            let limit = match_history_limit(context.repeat_offsets.map(|offset| offset as usize));
            append_history(context, output, limit);
            if context.frame_params.checksum {
                context.checksum_state.update(output);
            }
            Ok(written)
        }
        DecodeStage::DecodeSkippableHeader => {
            context.header_buffer[FRAME_HEADER_SIZE_MIN..SKIPPABLE_HEADER_SIZE]
                .copy_from_slice(src);
            let size = context.header_buffer[4..SKIPPABLE_HEADER_SIZE]
                .try_into()
                .expect("skippable payload length");
            context.expected = u32::from_le_bytes(size) as usize;
            context.stage = DecodeStage::SkipFrame;
            Ok(0)
        }
        DecodeStage::SkipFrame => {
            context.expected = 0;
            context.stage = DecodeStage::GetFrameHeaderSize;
            Ok(0)
        }
    }
}

/// A prepared Zstandard v0.7 decompression dictionary.
///
/// The dictionary owns its history and can decode multiple frames without
/// reparsing the original dictionary bytes.
pub struct DDict {
    reference_context: DecodeContext,
    _dictionary: CustomAllocation,
    _allocation: CustomAllocation,
}

impl DDict {
    /// Prepares raw history or a formatted v0.7 dictionary for reuse.
    pub fn new(dictionary: &[u8]) -> Result<Self> {
        create_ddict(dictionary)
    }

    /// Decodes exactly one v0.7 frame into `dst` and returns the bytes written.
    ///
    /// ```
    /// use zstd_legacy::v07::DDict;
    ///
    /// let dictionary = DDict::new(&b"abcd".to_vec()).unwrap();
    /// let frame = b"\x27\xb5\x2f\xfd\x20\x08\0\0\x08\x81!\x01\x54\0\0\x04\x01\xc0\0\0";
    /// for _ in 0..2 {
    ///     let mut output = [0; 8];
    ///     let written = dictionary.decompress(frame, &mut output).unwrap();
    ///     assert_eq!(&output[..written], b"abcdabc!");
    /// }
    /// ```
    pub fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        decompress_using_ddict(&mut create_dctx()?, dst, src, self)
    }
}

fn create_ddict_advanced(dictionary: &[u8], custom_mem: CustomMem) -> Result<DDict> {
    let allocation = custom_mem.allocate(size_of::<DDict>());
    let content = custom_mem.allocate(dictionary.len());
    let reference = create_dctx_advanced(custom_mem);
    if let Some(error) = allocation
        .as_ref()
        .err()
        .or(content.as_ref().err())
        .or(reference.as_ref().err())
        .copied()
    {
        drop(content);
        drop(allocation);
        drop(reference);
        return Err(error);
    }

    let allocation = allocation?;
    let mut content = content?;
    let mut reference_context = reference?;
    let owned_bytes = &mut content[..dictionary.len()];
    owned_bytes.copy_from_slice(dictionary);
    if let Err(error) = decompress_begin_using_dict(&mut reference_context, owned_bytes) {
        drop(content);
        drop(allocation);
        drop(reference_context);
        return Err(error);
    }
    if !reference_context.prefix.is_empty() {
        // At initialization the ring is linear and contains only dictionary bytes.
        let history = std::mem::take(&mut reference_context.prefix);
        reference_context.dictionary = Some(Arc::new(history));
        set_history_state(&mut reference_context, HistoryState::default());
    }
    Ok(DDict {
        reference_context,
        _dictionary: content,
        _allocation: allocation,
    })
}

pub(super) fn create_ddict(dictionary: &[u8]) -> Result<DDict> {
    create_ddict_advanced(dictionary, DEFAULT_CUSTOM_MEM)
}

pub(super) fn free_ddict(dictionary: DDict) {
    drop(dictionary);
}

pub(super) fn decompress_using_ddict(
    context: &mut DecodeContext,
    dst: &mut [u8],
    src: &[u8],
    dictionary: &DDict,
) -> Result<usize> {
    decompress_using_prepared_dctx(context, &dictionary.reference_context, dst, src)
}

enum BufferedDecodeStage {
    Init,
    LoadHeader,
    Read,
    Load,
    Flush,
}

/// Buffered state for decoding a Zstandard v0.7 frame.
pub struct BufferedDecodeContext {
    decoder: DecodeContext,
    frame_params: FrameParams,
    stage: BufferedDecodeStage,
    input: Option<(CustomAllocation, usize)>,
    input_pos: usize,
    output: Option<(CustomAllocation, usize)>,
    output_start: usize,
    output_end: usize,
    output_contiguous: bool,
    block_size: usize,
    header: [u8; FRAME_HEADER_SIZE_MAX],
    header_len: usize,
    custom_mem: CustomMem,
    _allocation: CustomAllocation,
}

/// Creates a buffered decoder using the default allocator.
pub fn zbuff_create_dctx() -> Result<BufferedDecodeContext> {
    zbuff_create_dctx_advanced(DEFAULT_CUSTOM_MEM)
}

/// Creates a buffered decoder using caller-supplied storage hooks.
///
/// Initialize it with [`zbuff_decompress_init`] or
/// [`zbuff_decompress_init_dictionary`] before decoding. Dropping it releases
/// its allocations. Before allocating a stream buffer, the release hook
/// receives an empty `Vec` if there is no previous buffer to release.
///
/// ```
/// use std::sync::Arc;
/// use zstd_legacy::v07::{zbuff_create_dctx_advanced, zbuff_decompress_init, CustomMem};
///
/// let memory = CustomMem::new(
///     Some(Arc::new(|size| Ok(vec![0; size]))),
///     Some(Arc::new(drop)),
/// )?;
/// let mut decoder = zbuff_create_dctx_advanced(memory)?;
/// zbuff_decompress_init(&mut decoder)?;
/// # Ok::<(), zstd_core::CodecError>(())
/// ```
pub fn zbuff_create_dctx_advanced(custom_mem: CustomMem) -> Result<BufferedDecodeContext> {
    let allocation = custom_mem.allocate(size_of::<BufferedDecodeContext>())?;
    let decoder = create_dctx_advanced(custom_mem.clone())?;
    Ok(BufferedDecodeContext {
        decoder,
        frame_params: FrameParams::default(),
        stage: BufferedDecodeStage::Init,
        input: None,
        input_pos: 0,
        output: None,
        output_start: 0,
        output_end: 0,
        output_contiguous: false,
        block_size: 0,
        header: [0; FRAME_HEADER_SIZE_MAX],
        header_len: 0,
        custom_mem,
        _allocation: allocation,
    })
}

pub(super) fn zbuff_free_dctx(context: Option<BufferedDecodeContext>) {
    drop(context);
}

/// Starts a new frame using the given dictionary bytes.
pub fn zbuff_decompress_init_dictionary(
    context: &mut BufferedDecodeContext,
    dictionary: &[u8],
) -> Result<()> {
    context.stage = BufferedDecodeStage::LoadHeader;
    context.header_len = 0;
    context.input_pos = 0;
    context.output_start = 0;
    context.output_end = 0;
    context.output_contiguous = false;
    decompress_begin_using_dict(&mut context.decoder, dictionary)
}

/// Starts a new frame without a dictionary.
pub fn zbuff_decompress_init(context: &mut BufferedDecodeContext) -> Result<()> {
    zbuff_decompress_init_dictionary(context, &[])
}

fn zbuff_limit_copy(dst: &mut [u8], src: &[u8]) -> usize {
    let count = dst.len().min(src.len());
    dst[..count].copy_from_slice(&src[..count]);
    count
}

/// Decodes a chunk and reports how much input was consumed and output produced.
pub fn zbuff_decompress_continue(
    context: &mut BufferedDecodeContext,
    dst: &mut [u8],
    src: &[u8],
) -> Result<StreamProgress<DecodeStatus>> {
    use BufferedDecodeStage::{Flush, Init, Load, LoadHeader, Read};

    let mut consumed = 0;
    let mut produced = 0;
    loop {
        match context.stage {
            Init => return Err(CodecError::MissingInitialization),
            LoadHeader => {
                match get_frame_params(&context.header[..context.header_len])? {
                    HeaderProbe::NeedMore { required } => {
                        let needed = required - context.header_len;
                        let take = zbuff_limit_copy(
                            &mut context.header[context.header_len..required],
                            &src[consumed..],
                        );
                        context.header_len += take;
                        consumed += take;
                        if take < needed {
                            return Ok(StreamProgress {
                                consumed,
                                produced,
                                status: DecodeStatus::InProgress {
                                    next_input_hint: needed - take + BLOCK_HEADER_SIZE,
                                },
                            });
                        }
                        continue;
                    }
                    HeaderProbe::Complete(FrameHeader::Standard {
                        content_size,
                        window_size,
                        dictionary_id,
                        checksum,
                        ..
                    }) => {
                        context.frame_params = FrameParams {
                            content_size,
                            window_size: window_size as u32,
                            dictionary_id,
                            checksum,
                        };
                    }
                    HeaderProbe::Complete(FrameHeader::Skippable { payload_size, .. }) => {
                        context.frame_params = FrameParams {
                            content_size: Some(u64::from(payload_size)),
                            ..FrameParams::default()
                        };
                    }
                }
                let first = FRAME_HEADER_SIZE_MIN;
                decompress_continue(
                    &mut context.decoder,
                    &mut [],
                    &context.header[..first],
                    true,
                )?;
                if first < context.header_len {
                    decompress_continue(
                        &mut context.decoder,
                        &mut [],
                        &context.header[first..context.header_len],
                        true,
                    )?;
                }

                context.frame_params.window_size = context
                    .frame_params
                    .window_size
                    .max(1 << WINDOW_LOG_ABSOLUTE_MIN);
                let window_size = context.frame_params.window_size as usize;
                context.block_size = window_size.min(BLOCK_SIZE_ABSOLUTE_MAX);
                let output_size = window_size + context.block_size + WILDCOPY_OVERLENGTH * 2;
                for (buffer, size) in [
                    (&mut context.input, context.block_size),
                    (&mut context.output, output_size),
                ] {
                    if buffer.as_ref().map_or(0, |(_, len)| *len) < size {
                        if let Some((allocation, _)) = buffer.take() {
                            drop(allocation);
                        } else if let Some((_, release)) = &context.custom_mem.hooks {
                            release(Vec::new());
                        }
                        *buffer = Some((context.custom_mem.allocate(size)?, size));
                    }
                }
                context.stage = Read;
            }
            Read | Load => {
                let needed = next_src_size_to_decompress(&context.decoder);
                if needed == 0 {
                    context.stage = Init;
                    return Ok(StreamProgress {
                        consumed,
                        produced,
                        status: DecodeStatus::FrameFinished,
                    });
                }
                let remaining = &src[consumed..];
                let skipping = is_skip_frame(&context.decoder);
                let (output, output_size) =
                    context.output.as_mut().expect("allocated after header");
                let output = &mut output[context.output_start..*output_size];
                let (input, output) = if matches!(context.stage, Read) && remaining.len() >= needed
                {
                    consumed += needed;
                    let output = if skipping { &mut [][..] } else { output };
                    (&remaining[..needed], output)
                } else {
                    if matches!(context.stage, Read) && remaining.is_empty() {
                        break;
                    }
                    context.stage = Load;
                    let (staging, staging_size) =
                        context.input.as_mut().expect("allocated after header");
                    if needed > *staging_size || context.input_pos > needed {
                        return Err(CodecError::CorruptionDetected);
                    }
                    let take = zbuff_limit_copy(&mut staging[context.input_pos..needed], remaining);
                    consumed += take;
                    context.input_pos += take;
                    if context.input_pos < needed {
                        break;
                    }
                    (&staging[..needed], output)
                };
                let written = decompress_continue(
                    &mut context.decoder,
                    output,
                    input,
                    context.output_contiguous,
                )?;
                context.output_contiguous |= !output.is_empty();
                context.input_pos = 0;
                if written == 0 && !skipping {
                    context.stage = Read;
                } else {
                    context.output_end = context.output_start + written;
                    context.stage = Flush;
                }
            }
            Flush => {
                let (output, output_size) =
                    context.output.as_ref().expect("allocated after header");
                let pending = &output[context.output_start..context.output_end];
                let take = zbuff_limit_copy(&mut dst[produced..], pending);
                produced += take;
                context.output_start += take;
                if take < pending.len() {
                    break;
                }
                context.stage = Read;
                if context.output_start + context.block_size > *output_size {
                    context.output_start = 0;
                    context.output_end = 0;
                    // The next decode starts a new output span in the history ring.
                    context.output_contiguous = false;
                }
            }
        }
    }
    Ok(StreamProgress {
        consumed,
        produced,
        status: DecodeStatus::InProgress {
            next_input_hint: next_src_size_to_decompress(&context.decoder) - context.input_pos,
        },
    })
}

pub(super) fn zbuff_is_error<T>(result: &Result<T>) -> bool {
    result.is_err()
}

pub(super) fn zbuff_get_error_name<T>(result: &Result<T>) -> &'static str {
    get_error_name(result)
}

pub(super) const fn zbuff_recommended_d_in_size() -> usize {
    BLOCK_SIZE_ABSOLUTE_MAX + BLOCK_HEADER_SIZE
}

pub(super) const fn zbuff_recommended_d_out_size() -> usize {
    BLOCK_SIZE_ABSOLUTE_MAX
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn v07_buffered_decode_stages_input_and_drains_output_before_frame_end() {
        let frame = b"\x27\xb5\x2f\xfd\x20\x03\x40\0\x03abc\xc0\0\0trailing";
        let mut context = zbuff_create_dctx().unwrap();
        let mut dst = [0; 3];
        let uninitialized = zbuff_decompress_continue(&mut context, &mut dst, frame);
        assert!(zbuff_is_error(&uninitialized));
        assert_eq!(
            zbuff_get_error_name(&uninitialized),
            CodecError::MissingInitialization.message()
        );
        zbuff_decompress_init(&mut context).unwrap();
        for (src, output, consumed, produced, status) in [
            (
                0..2,
                0..3,
                2,
                0,
                DecodeStatus::InProgress { next_input_hint: 6 },
            ),
            (
                2..10,
                0..3,
                8,
                0,
                DecodeStatus::InProgress { next_input_hint: 2 },
            ),
            (
                10..frame.len(),
                0..1,
                2,
                1,
                DecodeStatus::InProgress { next_input_hint: 3 },
            ),
            (12..frame.len(), 1..3, 3, 2, DecodeStatus::FrameFinished),
        ] {
            let progress =
                zbuff_decompress_continue(&mut context, &mut dst[output], &frame[src]).unwrap();
            assert_eq!(
                (progress.consumed, progress.produced, progress.status),
                (consumed, produced, status)
            );
        }
        assert_eq!(&dst, b"abc");

        zbuff_decompress_init(&mut context).unwrap();
        let skip = b"\x50\x2a\x4d\x18\x01\0\0\0xtrailing";
        let progress = zbuff_decompress_continue(&mut context, &mut [], skip).unwrap();
        assert_eq!(progress.status, DecodeStatus::FrameFinished);
        assert_eq!((progress.consumed, progress.produced), (9, 0));
        zbuff_free_dctx(Some(context));
    }

    #[test]
    fn v07_buffered_decode_releases_before_allocating_stream_buffers() {
        #[derive(Debug, PartialEq, Eq)]
        enum Event {
            Allocate(usize),
            Release(usize),
        }
        use Event::{Allocate, Release};

        let events = Arc::new(Mutex::new(Vec::new()));
        let allocations = Arc::clone(&events);
        let releases = Arc::clone(&events);
        let memory = CustomMem::new(
            Some(Arc::new(move |size| {
                allocations.lock().unwrap().push(Allocate(size));
                Ok(vec![0; size])
            })),
            Some(Arc::new(move |bytes| {
                releases.lock().unwrap().push(Release(bytes.len()));
            })),
        )
        .unwrap();
        let mut context = zbuff_create_dctx_advanced(memory).unwrap();
        let mut frame = *b"\x27\xb5\x2f\xfd\0\0\x40\0\x03abc\xc0\0\0";
        let mut dst = [0; 3];
        for descriptor in [0, 0, 8] {
            frame[5] = descriptor;
            zbuff_decompress_init(&mut context).unwrap();
            let progress = zbuff_decompress_continue(&mut context, &mut dst, &frame).unwrap();
            assert_eq!(progress.status, DecodeStatus::FrameFinished);
            assert_eq!(&dst, b"abc");
        }
        drop(context);

        let context_size = size_of::<BufferedDecodeContext>();
        assert_eq!(
            *events.lock().unwrap(),
            [
                Allocate(context_size),
                Allocate(WORKSPACE_LEN),
                Release(0),
                Allocate(1_024),
                Release(0),
                Allocate(2_064),
                Release(1_024),
                Allocate(2_048),
                Release(2_064),
                Allocate(4_112),
                Release(WORKSPACE_LEN),
                Release(2_048),
                Release(4_112),
                Release(context_size),
            ]
        );
    }

    #[test]
    fn v07_buffered_dictionary_reset_discards_pending_output_and_history() {
        let frame = b"\x27\xb5\x2f\xfd\x20\x08\0\0\x08\x81!\x01\x54\0\0\x04\x01\xc0\0\0";
        let mut context = zbuff_create_dctx().unwrap();
        zbuff_decompress_init_dictionary(&mut context, b"abcd").unwrap();

        let mut first = [0; 1];
        let partial = zbuff_decompress_continue(&mut context, &mut first, frame).unwrap();
        assert_eq!(partial.consumed, frame.len() - 3);
        assert_eq!(partial.produced, 1);
        assert!(matches!(partial.status, DecodeStatus::InProgress { .. }));
        assert_eq!(&first, b"a");

        let mut output = [0; 8];
        zbuff_decompress_init_dictionary(&mut context, b"wxyz").unwrap();
        assert_eq!(
            zbuff_decompress_continue(&mut context, &mut output, frame),
            Ok(StreamProgress {
                consumed: frame.len(),
                produced: 8,
                status: DecodeStatus::FrameFinished,
            })
        );
        assert_eq!(&output, b"wxyzwxy!");

        zbuff_decompress_init(&mut context).unwrap();
        assert_eq!(
            zbuff_decompress_continue(&mut context, &mut output, frame),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn v07_advanced_buffered_decoder_releases_outer_allocation_on_failure() {
        let released = Arc::new(Mutex::new(Vec::new()));
        let releases = Arc::clone(&released);
        let memory = CustomMem::new(
            Some(Arc::new(|size| {
                if size == WORKSPACE_LEN {
                    Err(CodecError::AllocationFailed)
                } else {
                    Ok(vec![0; size])
                }
            })),
            Some(Arc::new(move |bytes| {
                releases.lock().unwrap().push(bytes.len())
            })),
        )
        .unwrap();

        assert!(matches!(
            zbuff_create_dctx_advanced(memory),
            Err(CodecError::AllocationFailed)
        ));
        assert_eq!(
            *released.lock().unwrap(),
            [size_of::<BufferedDecodeContext>()]
        );
    }

    #[test]
    fn v07_advanced_ddict_releases_owned_allocations() {
        let released = Arc::new(Mutex::new(Vec::new()));
        let releases = Arc::clone(&released);
        let memory = CustomMem::new(
            Some(Arc::new(|size| Ok(vec![0; size]))),
            Some(Arc::new(move |bytes| releases.lock().unwrap().push(bytes))),
        )
        .unwrap();
        let mut raw = *b"abcd";
        let dictionary = create_ddict_advanced(&raw, memory.clone()).unwrap();
        raw.fill(0);
        let mut context = create_dctx().unwrap();
        let mut dst = [0; 8];
        let frame = b"\x27\xb5\x2f\xfd\x20\x08\0\0\x08\x81!\x01\x54\0\0\x04\x01\xc0\0\0";
        assert_eq!(
            decompress_using_ddict(&mut context, &mut dst, frame, &dictionary),
            Ok(8)
        );
        assert_eq!(&dst, b"abcdabc!");
        free_ddict(dictionary);
        {
            let releases = released.lock().unwrap();
            assert_eq!(releases.len(), 3);
            assert_eq!(releases[0].len(), WORKSPACE_LEN);
            assert_eq!(releases[1], b"abcd");
            assert_eq!(releases[2].len(), size_of::<DDict>());
        }
        let invalid = [0x37, 0xa4, 0x30, 0xec, 0, 0, 0, 0];
        assert!(matches!(
            create_ddict_advanced(&invalid, memory),
            Err(CodecError::CorruptedDictionary)
        ));
        let releases = released.lock().unwrap();
        assert_eq!(releases.len(), 6);
        assert_eq!(releases[3], invalid);
    }

    #[test]
    fn v07_frame_extent_counts_rle_as_one_input_byte_and_stops_at_end() {
        let frame = b"\x27\xb5\x2f\xfd\x20\x03\x80\0\x03!\xc0\0\0trailing";
        assert_eq!(
            find_frame_size_info_legacy(frame),
            Ok(crate::FrameSizeInfo {
                compressed_size: 13,
                decompressed_bound: 128 * 1024,
                block_count: 1,
            })
        );
        assert_eq!(
            find_frame_size_info_legacy(&frame[..9]),
            Err(CodecError::WrongSourceSize)
        );
        let mut dst = [0; 3];
        assert_eq!(decompress(&mut dst, &frame[..13]), Ok(3));
        assert_eq!(&dst, b"!!!");
        assert_eq!(
            decompress(&mut dst, frame),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn v07_stream_retains_raw_history_and_checks_the_end_checksum() {
        let frame_start = [
            b"\x27\xb5\x2f\xfd\x24".as_slice(),
            &[12],
            b"\x40\0\x04",
            b"abcd",
            &[0, 0, 8],
            &[0x81, b'!', 1, 0x54, 0, 0, 4, 1],
        ];
        let mut context = create_dctx().unwrap();
        let mut dst = [0; 12];
        assert_eq!(
            decompress_continue(&mut context, &mut [], &frame_start[0][..4], true),
            Err(CodecError::WrongSourceSize)
        );
        let mut written = 0;
        for src in frame_start {
            assert_eq!(next_src_size_to_decompress(&context), src.len());
            written += decompress_continue(&mut context, &mut dst[written..], src, true).unwrap();
        }
        assert_eq!(&dst, b"abcdabcdabc!");
        let hash = zstd_core::xxhash::xxh64(&dst, 0);
        let [_, high, middle, low] = (((hash >> 11) as u32) & 0x3f_ffff).to_be_bytes();
        let end = [0xc0 | high, middle, low];
        assert_eq!(
            decompress_continue(&mut context, &mut [], &[end[0], end[1], end[2] ^ 1], true),
            Err(CodecError::ChecksumMismatch)
        );
        assert_eq!(
            decompress_continue(&mut context, &mut [], &end, true),
            Ok(0)
        );
        assert_eq!(next_src_size_to_decompress(&context), 0);
    }

    #[test]
    fn v07_stream_consumes_skippable_payload_and_rejects_rle_blocks() {
        let mut context = create_dctx().unwrap();
        for (src, next, skipping) in [
            (b"\x5f\x2a\x4d\x18\x02".as_slice(), 3, false),
            (b"\0\0\0", 2, true),
            (b"xx", 0, false),
        ] {
            assert_eq!(
                decompress_continue(&mut context, &mut [], src, false),
                Ok(0)
            );
            assert_eq!(next_src_size_to_decompress(&context), next);
            assert_eq!(is_skip_frame(&context), skipping);
        }
        decompress_begin_using_dict(&mut context, &[]).unwrap();
        for src in [b"\x27\xb5\x2f\xfd\x20".as_slice(), b"\x03", b"\x80\0\x03"] {
            assert_eq!(decompress_continue(&mut context, &mut [], src, true), Ok(0));
        }
        assert_eq!(
            decompress_continue(&mut context, &mut [0; 3], b"!", true),
            Err(CodecError::Generic)
        );
    }

    #[test]
    fn v07_prepared_dictionary_owns_history_and_can_be_reused() {
        let prepared = create_ddict(&Vec::from(b"abcd")).unwrap();
        let frame = [
            0x27, 0xb5, 0x2f, 0xfd, 0x20, 8, 0, 0, 8, 0x81, b'!', 1, 0x54, 0, 0, 4, 1, 0xc0, 0, 0,
        ];
        let mut context = create_dctx().unwrap();
        let mut dst = [0; 8];
        for _ in 0..2 {
            assert_eq!(
                decompress_using_ddict(&mut context, &mut dst, &frame, &prepared),
                Ok(8)
            );
            assert_eq!(&dst, b"abcdabc!");
            assert_eq!(context.prefix.capacity(), 0);
        }
        free_ddict(prepared);
        assert_eq!(
            decompress_using_dict(&mut context, &mut dst, &frame, b"abcd"),
            Ok(8)
        );
        assert_eq!(&dst, b"abcdabc!");
        assert_eq!(
            decompress_dctx(&mut context, &mut dst, &frame),
            Err(CodecError::CorruptionDetected)
        );
        let mut malformed = [0; 8];
        malformed[..4].copy_from_slice(&DICTIONARY_MAGIC.to_le_bytes());
        assert_eq!(
            decompress_using_dict(&mut context, &mut dst, &frame, &malformed),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn v07_only_one_shot_decoding_continues_past_malformed_dictionary() {
        let mut malformed = [0; 8];
        malformed[..4].copy_from_slice(&DICTIONARY_MAGIC.to_le_bytes());
        malformed[4] = 55;
        let mut context = create_dctx().unwrap();
        let mut dst = [0; 3];
        let raw_frame = b"\x27\xb5\x2f\xfd\x20\x03\x40\0\x03abc\xc0\0\0";

        assert_eq!(
            decompress_begin_using_dict(&mut context, &malformed),
            Err(CodecError::CorruptedDictionary)
        );
        assert!(matches!(
            create_ddict(&malformed),
            Err(CodecError::CorruptedDictionary)
        ));
        assert_eq!(
            decompress_using_dict(&mut context, &mut dst, raw_frame, &malformed),
            Ok(3)
        );
        assert_eq!(&dst, b"abc");

        let mut frame_with_id = *b"\x27\xb5\x2f\xfd\x21\x37\x03\x40\0\x03abc\xc0\0\0";
        assert_eq!(
            decompress_using_dict(&mut context, &mut dst, &frame_with_id, &malformed),
            Ok(3)
        );
        frame_with_id[5] = 54;
        assert_eq!(
            decompress_using_dict(&mut context, &mut dst, &frame_with_id, &malformed),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn v07_header_probes_distinguish_incomplete_empty_and_skippable() {
        let frame = [0x27, 0xb5, 0x2f, 0xfd, 0x67, 0x78, 0x56, 0x34, 0x12, 5, 0];
        assert!(matches!(
            get_frame_params(&frame[..4]),
            Ok(HeaderProbe::NeedMore { required: 5 })
        ));
        assert!(matches!(
            get_frame_params(&frame[..10]),
            Ok(HeaderProbe::NeedMore { required: 11 })
        ));
        assert!(matches!(
            get_frame_params(&frame),
            Ok(HeaderProbe::Complete(FrameHeader::Standard {
                content_size: Some(261),
                window_size: 261,
                dictionary_id: 0x1234_5678,
                checksum: true,
                ..
            }))
        ));
        let empty = [0x27, 0xb5, 0x2f, 0xfd, 0x20, 0];
        assert!(matches!(
            get_frame_params(&empty),
            Ok(HeaderProbe::Complete(FrameHeader::Standard {
                content_size: Some(0),
                ..
            }))
        ));
        let skippable = [0x5a, 0x2a, 0x4d, 0x18, 8, 0, 0, 0];
        assert!(matches!(
            get_frame_params(&skippable),
            Ok(HeaderProbe::Complete(FrameHeader::Skippable {
                variant: 10,
                payload_size: 8,
            }))
        ));
        assert_eq!(get_decompressed_size(&skippable), 8);
        assert_eq!(get_decompressed_size(&frame[..10]), 0);
    }

    #[test]
    fn v07_frame_decodes_mixed_blocks_with_repeated_tables_and_offsets() {
        let mut frame = vec![0x27, 0xb5, 0x2f, 0xfd, 0x24, 23];
        frame.extend_from_slice(b"\x40\0\x04abcd");
        frame.extend_from_slice(&[0, 0, 8, 0x81, b'!', 1, 0x54, 0, 0, 4, 1]);
        frame.extend_from_slice(&[0, 0, 7, 0x81, b'?', 1, 0xa8, 0, 0, 1]);
        frame.extend_from_slice(b"\x80\0\x03+\xc0\0\0");
        let mut context = create_dctx().unwrap();
        let mut dst = [0; 23];

        assert_eq!(decompress_frame(&mut context, &mut dst, &frame), Ok(23));
        assert_eq!(&dst, b"abcdabcdabc!!!!!!!!?+++");
        assert_eq!(
            context.checksum_state.digest(),
            zstd_core::xxhash::xxh64(&dst, 0)
        );
        decompress_begin(&mut context);
        assert_eq!(
            decompress_frame(&mut context, &mut dst[..22], &frame),
            Err(CodecError::DestinationTooSmall)
        );
        decompress_begin(&mut context);
        frame.push(0);
        assert_eq!(
            decompress_frame(&mut context, &mut dst, &frame),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn v07_sequence_tables_decode_default_and_dynamic_wire_modes() {
        let default_tables = [0x81, b'!', 1, 0, 0, 0, 2];
        let dynamic_tables = [
            0x81, b'!', 1, 0xfc, 0x10, 0x3f, 0x10, 0x3f, 0x10, 0x3f, 0, 0x1f, 0x80,
        ];
        let mut context = create_dctx().unwrap();
        let mut dst = [0; 8];
        for (src, expected) in [
            (default_tables.as_slice(), b"abc!".as_slice()),
            (dynamic_tables.as_slice(), b"abcd!".as_slice()),
        ] {
            decompress_begin(&mut context);
            insert_block(&mut context, b"abcd", false).unwrap();
            let written = decompress_block(&mut context, &mut dst, src, false).unwrap();
            assert_eq!(&dst[..written], expected);
        }
    }

    #[test]
    fn v07_prepared_dictionary_seeds_repeat_huffman_fse_and_history() {
        let mut dictionary = DICTIONARY_MAGIC.to_le_bytes().to_vec();
        dictionary.extend_from_slice(&55u32.to_le_bytes());
        dictionary.extend_from_slice(&[4, 0x10, 0x3f, 0x10, 0x06]);
        dictionary.extend_from_slice(&[0x10, 0x3f, 0x10, 0x3f, 0x10, 0x3f]);
        let repeat_start = dictionary.len();
        for offset in [1u32, 2, 8] {
            dictionary.extend_from_slice(&offset.to_le_bytes());
        }
        dictionary.extend_from_slice(b"abcd");
        let prepared = create_ddict(&dictionary).unwrap();
        let mut context = create_dctx().unwrap();
        let mut dst = [0; 8];
        let mut frame = vec![0x27, 0xb5, 0x2f, 0xfd, 0x21, 55, 7, 0, 0, 9];
        frame.extend_from_slice(&[0x50, 0x0c, 1, 0x1b, 1, 0xa8, 0, 0x1f, 0x80, 0xc0, 0, 0]);

        assert_eq!(
            decompress_using_ddict(&mut context, &mut dst, &frame, &prepared),
            Ok(7)
        );
        assert_eq!(&dst[..7], b"cdcd\x02\x01\x02");
        assert_eq!(prepared.reference_context.repeat_offsets, [1, 2, 8]);
        frame[5] = 54;
        assert_eq!(
            decompress_using_ddict(&mut context, &mut dst, &frame, &prepared),
            Err(CodecError::CorruptionDetected)
        );
        dictionary[repeat_start..repeat_start + 4].fill(0);
        assert_eq!(
            decompress_begin_using_dict(&mut context, &dictionary),
            Err(CodecError::CorruptedDictionary)
        );
    }

    #[test]
    fn v07_copied_context_releases_its_workspace_with_the_source_hook() {
        let released = Arc::new(Mutex::new(Vec::new()));
        let destination_releases = Arc::clone(&released);
        let destination_memory = CustomMem::new(
            Some(Arc::new(|size| Ok(vec![0x5a; size]))),
            Some(Arc::new(move |bytes| {
                destination_releases.lock().unwrap().push((0, bytes));
            })),
        )
        .unwrap();
        let source_releases = Arc::clone(&released);
        let source_memory = CustomMem::new(
            Some(Arc::new(|size| Ok(vec![0x7a; size]))),
            Some(Arc::new(move |bytes| {
                source_releases.lock().unwrap().push((1, bytes));
            })),
        )
        .unwrap();
        let mut context = create_dctx_advanced(destination_memory).unwrap();
        let mut prepared = create_dctx_advanced(source_memory).unwrap();
        insert_block(&mut prepared, b"abcd", false).unwrap();
        copy_dctx(&mut context, &prepared);
        let mut dst = [0; 8];
        let block = [0x81, b'!', 1, 0x54, 0, 0, 4, 1];
        assert_eq!(
            decompress_block(&mut context, &mut dst, &block, false),
            Ok(8)
        );
        assert_eq!(&dst, b"abcdabc!");
        let size = sizeof_dctx(&context);
        assert!(released.lock().unwrap().is_empty());
        free_dctx(Some(context));
        drop(prepared);
        let release_calls = released.lock().unwrap();
        let [(1, bytes), (1, original)] = release_calls.as_slice() else {
            panic!("the source hook should release each workspace once");
        };
        assert_eq!(size, size_of::<DecodeContext>() + bytes.len());
        assert_eq!(bytes.len(), WORKSPACE_LEN);
        assert_eq!(&bytes[..2], b"!Z");
        assert_eq!(
            &bytes[ML_TABLE_START + TABLE_HEADER_LEN..ML_TABLE_START + 2 * TABLE_ENTRY_LEN],
            &[0, 0, 4, 0]
        );
        assert_eq!(original[0], b'z');
    }

    #[test]
    fn v07_history_keeps_only_the_matchable_suffix_on_segment_changes() {
        let mut context = create_dctx().unwrap();
        let limit = 5;
        for bytes in [b"abc".as_slice(), b"def", b"ghi"] {
            reserve_history(&mut context, bytes.len(), limit).unwrap();
            append_history(&mut context, bytes, limit);
        }
        let mut dst = [0; 8];
        assert_eq!(
            exec_sequence(
                &mut dst,
                0,
                Seq {
                    literal_length: 0,
                    match_length: 7,
                    offset: 5,
                },
                &mut b"".as_slice(),
                context.dictionary_history(),
                history_slices(&context),
            ),
            Ok(7)
        );
        assert_eq!(&dst[..7], b"efghief");
        let storage = context.prefix.clone();
        check_continuity(&mut context, false);
        assert_eq!(context.prefix, storage);
        assert_eq!(history_slices(&context).concat(), b"efghi");
        reserve_history(&mut context, 2, limit).unwrap();
        append_history(&mut context, b"jk", limit);
        assert_eq!(history_slices(&context).concat(), b"ghijk");
        check_continuity(&mut context, false);
        assert_eq!(history_slices(&context).concat(), b"jk");
        reserve_history(&mut context, 8, limit).unwrap();
        append_history(&mut context, b"jklmnopq", limit);
        assert_eq!(history_slices(&context).concat(), b"mnopq");
    }

    #[test]
    fn v07_history_reserves_only_validated_block_output() {
        let mut context = create_dctx().unwrap();
        let mut dst = vec![0x5a; 1024 * 1024];
        let block = [0x81, b'!', 1, 0x54, 0, 0, 4, 1];
        assert_eq!(
            decompress_block(&mut context, &mut dst, &block, false),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(dst[0], 0x5a);
        assert_eq!(context.prefix.capacity(), 0);
        assert_eq!(
            decompress_block(&mut context, &mut dst, &[0x80, 0, 0], true),
            Ok(0)
        );
        assert_eq!(context.prefix.capacity(), 0);
        insert_block(&mut context, b"abcd", true).unwrap();
        assert_eq!(
            decompress_block(&mut context, &mut dst, &block, false),
            Ok(8)
        );
        assert_eq!(&dst[..8], b"abcdabc!");
        assert_eq!(history_slices(&context).concat(), b"abcdabcdabc!");
        assert!(context.prefix.capacity() < dst.len());
    }

    #[test]
    fn v07_workspace_decodes_huffman_literals_in_one_and_four_streams() {
        let single = [0x10, 0x0c, 2, 243, 0x1b, 0];
        let fse_weights = [0x10, 0x0c, 6, 4, 0x10, 0x3f, 0x10, 0x06, 0x1b, 0];
        let four = [
            0, 0x30, 11, 243, 1, 0, 1, 0, 1, 0, 0x34, 0x1b, 0x23, 0x40, 0,
        ];
        let mut context = create_dctx().unwrap();
        let mut dst = [0; 12];
        assert_eq!(
            decompress_block(&mut context, &mut dst, &single, false),
            Ok(3)
        );
        assert_eq!(dst[..3], [2, 1, 2]);
        assert_eq!(
            decompress_block(&mut context, &mut dst, &fse_weights, false),
            Ok(3)
        );
        assert_eq!(dst[..3], [2, 1, 2]);
        assert_eq!(
            decompress_block(&mut context, &mut dst, &four, true),
            Ok(12)
        );
        assert_eq!(dst, [2, 1, 0, 2, 1, 2, 0, 1, 2, 0, 0, 0]);
    }

    #[test]
    fn legacy_fse_decodes_counts_and_alternating_tail() {
        let src = [0x10, 0x3f, 0x10, 0x06];
        let mut dst = [0; 4];
        assert_eq!(fse_decompress(&src, &mut dst), Ok(2));
        assert_eq!(&dst[..2], &[1, 1]);
        assert_eq!(
            fse_decompress(&src, &mut dst[..1]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            fse_decompress(&src[..3], &mut dst),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn legacy_fse_decodes_alternating_symbols_across_bitstream_windows() {
        // Two equally frequent symbols. The initial states are 0 and 31;
        // each successive pair of transition bits (01) keeps them there.
        let src = [
            0x10, 0x3f, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x1f, 0x04,
        ];
        let mut dst = [0xff; 67];
        assert_eq!(fse_decompress(&src, &mut dst), Ok(66));
        assert!(dst[..66]
            .as_chunks::<2>()
            .0
            .iter()
            .all(|pair| pair == &[0, 1]));
        assert_eq!(dst[66], 0xff);
        assert_eq!(
            fse_decompress(&src, &mut dst[..65]),
            Err(CodecError::DestinationTooSmall)
        );
    }

    #[test]
    fn legacy_fse_raw_and_rle_tables_transition_differently() {
        let mut table = fse_create_dtable(2).unwrap();
        assert_eq!(
            fse_build_dtable_raw(&mut table, 0),
            Err(CodecError::Generic)
        );
        fse_build_dtable_raw(&mut table, 3).unwrap();
        let mut bits = BitStream::new(&[0x6a]).unwrap();
        let mut state = table.start(&mut bits);
        assert_eq!(state.decode_symbol_fast(&mut bits), 5);
        assert_eq!(state.symbol(), 2);
        assert!(bits.is_finished());

        fse_build_dtable_rle(&mut table, 37);
        let mut bits = BitStream::new(&[1]).unwrap();
        let mut state = table.start(&mut bits);
        assert_eq!(state.decode_symbol(&mut bits), 37);
        assert_eq!(state.decode_symbol(&mut bits), 37);
        assert!(bits.is_finished());
        fse_free_dtable(table);
    }

    #[test]
    fn legacy_huffman_infers_weights_in_all_three_header_modes() {
        for header in [&[243][..], &[129, 0x11], &[4, 0x10, 0x3f, 0x10, 0x06]] {
            let (stats, consumed) = huf_read_stats(header).unwrap();
            assert_eq!(consumed, header.len());
            assert_eq!(stats.weights(), &[1, 1, 2]);
            assert_eq!(stats.table_log, 2);
        }
        assert_eq!(
            huf_read_stats(&[128]).err(),
            Some(CodecError::WrongSourceSize)
        );
        assert_eq!(
            huf_read_stats(&[128, 0x20]).err(),
            Some(CodecError::CorruptionDetected)
        );
        assert_eq!(
            huf_read_stats(&[129, 0x13]).err(),
            Some(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn legacy_huffman_decodes_one_and_four_streams_with_both_layouts() {
        let mut one = [0; 3];
        for decode in [huf_decompress1x2, huf_decompress1x4] {
            assert_eq!(decode(&[243, 0x1b], &mut one), Ok(3));
            assert_eq!(one, [2, 1, 2]);
            assert_eq!(
                decode(&[243, 0x7f], &mut one),
                Err(CodecError::CorruptionDetected)
            );
        }

        let mut table = HufDTable::new(2);
        assert_eq!(huf_read_dtable_x4(&mut table, &[243]), Ok(1));
        assert_eq!(
            huf_decompress1x_using_dtable(&[0x34], &mut one, &table),
            Ok(3)
        );
        assert_eq!(one, [2, 1, 0]);

        let mut src = [243, 1, 0, 1, 0, 1, 0, 0x34, 0x1b, 0x23, 0x40];
        let mut four = [0; 12];
        for decode in [huf_decompress4x2, huf_decompress4x4, huf_decompress] {
            assert_eq!(decode(&src, &mut four), Ok(12));
            assert_eq!(four, [2, 1, 0, 2, 1, 2, 0, 1, 2, 0, 0, 0]);
        }
        src[2] = 0xff;
        assert_eq!(
            huf_decompress(&src, &mut four),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn legacy_huffman_reuses_either_layout_with_unequal_stream_lengths() {
        // Weights [1, 1, 0, 2] yield codes 00, 01, and 1 for symbols 0, 1, and 3.
        // The odd packed weight count leaves the low nibble of the last byte unused.
        let header = [130, 0x11, 0x0f];
        let src = [1, 0, 2, 0, 1, 0, 0x69, 0, 1, 0x5b, 3];
        let mut dst = [0xff; 13];
        let mut table = HufDTable::new(4);
        assert_eq!(
            huf_decompress4x_using_dtable(&src, &mut dst, &table),
            Err(CodecError::MissingInitialization)
        );

        for read_table in [huf_read_dtable_x2, huf_read_dtable_x4] {
            assert_eq!(read_table(&mut table, &header), Ok(header.len()));
            assert_eq!(
                huf_decompress4x_using_dtable(&src, &mut dst, &table),
                Ok(13)
            );
            assert_eq!(dst, [3, 1, 0, 3, 0, 0, 0, 0, 1, 3, 1, 3, 3]);
            assert_eq!(
                huf_decompress4x_using_dtable(&src, &mut dst[..12], &table),
                Err(CodecError::CorruptionDetected)
            );
        }
    }

    #[test]
    fn legacy_huffman_context_distinguishes_raw_rle_and_missing_payload() {
        let mut table = HufDTable::new(2);
        let mut dst = [0; 4];
        assert_eq!(
            huf_decompress1x_dctx(&[243, 0x34], &mut dst[..3], &mut table),
            Ok(3)
        );
        assert_eq!(dst[..3], [2, 1, 0]);
        assert_eq!(
            huf_decompress1x_dctx(&[1, 2, 3, 4], &mut dst, &mut table),
            Ok(4)
        );
        assert_eq!(dst, [1, 2, 3, 4]);
        assert_eq!(huf_decompress1x_dctx(&[0x42], &mut dst, &mut table), Ok(4));
        assert_eq!(dst, [0x42; 4]);
        assert_eq!(
            huf_decompress1x_using_dtable(&[0x34], &mut dst[..3], &table),
            Ok(3)
        );
        assert_eq!(dst[..3], [2, 1, 0]);

        for decode in [huf_decompress1x2_dctx, huf_decompress1x4_dctx] {
            assert_eq!(
                decode(&[243], &mut dst, &mut table),
                Err(CodecError::WrongSourceSize)
            );
        }
        let result = huf_decompress1x_dctx(&[], &mut [], &mut table);
        assert_eq!(get_error_name(&result), "Destination buffer is too small");
    }

    #[test]
    fn legacy_huffman_selects_and_reuses_the_double_symbol_table() {
        let [lo, hi] = 513u16.to_le_bytes();
        let mut src = vec![243, lo, hi, lo, hi, lo, hi];
        for _ in 0..4 {
            src.resize(src.len() + 512, 0xff);
            src.push(1);
        }
        let mut dst = vec![0; 16 * 1024];
        let mut table = HufDTable::new(HUF_DTABLE_CAPACITY_LOG);
        assert_eq!(
            huf_decompress4x_huf_only(&src, &mut dst, &mut table),
            Ok(16 * 1024)
        );
        assert!(dst.iter().all(|&byte| byte == 2));
        assert_eq!(
            huf_decompress1x2_using_dtable(&[0x1b], &mut dst[..3], &table),
            Err(CodecError::Generic)
        );
        assert_eq!(
            huf_decompress1x4_using_dtable(&[0x1b], &mut dst[..3], &table),
            Ok(3)
        );
        assert_eq!(&dst[..3], &[2, 1, 2]);

        assert_eq!(
            huf_decompress4x_huf_only(&[0x42], &mut dst[..3], &mut table),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            huf_decompress4x_dctx(&[0x42], &mut dst[..3], &mut table),
            Ok(3)
        );
        assert_eq!(&dst[..3], &[0x42; 3]);
        assert_eq!(
            huf_decompress1x4_using_dtable(&[0x1b], &mut dst[..3], &table),
            Ok(3)
        );
    }

    #[test]
    fn custom_memory_uses_defaults_or_requires_both_hooks() {
        let default = CustomMem::new(None, None).unwrap();
        assert_eq!(default.allocate(3).unwrap().len(), 3);
        let allocate = Arc::new(|_| panic!("unexpected allocation"));
        let release = Arc::new(|_| panic!("unexpected release"));
        assert!(matches!(
            CustomMem::new(Some(allocate), None),
            Err(CodecError::UnsupportedParameterCombination)
        ));
        assert!(matches!(
            CustomMem::new(None, Some(release)),
            Err(CodecError::UnsupportedParameterCombination)
        ));
    }

    #[test]
    fn custom_memory_returns_owned_storage_on_drop_and_short_allocation() {
        let pool = Arc::new(Mutex::new(Some(vec![7; 4])));
        let alloc_pool = Arc::clone(&pool);
        let free_pool = Arc::clone(&pool);
        let policy = CustomMem::new(
            Some(Arc::new(move |_| {
                alloc_pool
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or(CodecError::AllocationFailed)
            })),
            Some(Arc::new(move |bytes| {
                assert!(free_pool.lock().unwrap().replace(bytes).is_none());
            })),
        )
        .unwrap();

        assert!(matches!(
            policy.allocate(5),
            Err(CodecError::AllocationFailed)
        ));
        let mut bytes = policy.allocate(4).unwrap();
        assert!(matches!(
            policy.allocate(4),
            Err(CodecError::AllocationFailed)
        ));
        drop(policy);
        bytes[0] = 9;
        drop(bytes);
        assert_eq!(pool.lock().unwrap().as_deref(), Some(&[9, 7, 7, 7][..]));
    }

    #[test]
    fn fse_two_entry_tables_require_a_low_probability_slot() {
        let counts = |counts: &[i16]| NormalizedCounts {
            table_log: 1,
            counts: counts.to_vec(),
        };
        for (distribution, symbols, fast_mode) in
            [([-1, -1], [1, 0], true), ([1, -1], [0, 1], false)]
        {
            let table = FseDecodeTable::from_counts(&counts(&distribution)).unwrap();
            let entries: Vec<_> = table
                .entries
                .iter()
                .map(|entry| (entry.symbol, entry.num_bits, entry.new_state))
                .collect();
            assert_eq!(entries, symbols.map(|symbol| (symbol, 1, 0)));
            assert_eq!(table.fast_mode, fast_mode);
        }
        for distribution in [&[-1][..], &[1, 1], &[2]] {
            assert!(matches!(
                FseDecodeTable::from_counts(&counts(distribution)),
                Err(CodecError::Generic)
            ));
        }
    }
}
