use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use zstd_core::fse::NormalizedCounts;
use zstd_core::{CodecError, Result};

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
    dictionary: Arc<[u8]>,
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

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
        assert!(dst[..66].chunks_exact(2).all(|pair| pair == [0, 1]));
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
