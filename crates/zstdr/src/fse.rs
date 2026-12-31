//! Finite State Entropy table descriptions, interleavable states and byte payloads.

use crate::{
    bitstream::{BitWriter, ReverseBitReader},
    bytes::ByteWriter,
    CodecError, Result,
};

pub const VERSION_MAJOR: u32 = 0;
pub const VERSION_MINOR: u32 = 9;
pub const VERSION_RELEASE: u32 = 0;
pub const VERSION_STRING: &str = "0.9.0";
pub const VERSION_NUMBER: u32 = VERSION_MAJOR * 10_000 + VERSION_MINOR * 100 + VERSION_RELEASE;

pub const MAX_MEMORY_USAGE: u8 = 14;
pub const DEFAULT_MEMORY_USAGE: u8 = 13;
pub const MIN_TABLE_LOG: u8 = 5;
pub const MAX_TABLE_LOG: u8 = MAX_MEMORY_USAGE - 2;
pub const DEFAULT_TABLE_LOG: u8 = DEFAULT_MEMORY_USAGE - 2;
pub const ABSOLUTE_MAX_TABLE_LOG: u8 = 15;
pub const MAX_TABLE_SIZE: usize = 1 << MAX_TABLE_LOG;
pub const MAX_TABLE_SIZE_MASK: usize = MAX_TABLE_SIZE - 1;
pub const MAX_SYMBOL_VALUE: u8 = u8::MAX;
pub const NCOUNT_BOUND: usize = 512;

pub const fn version_number() -> u32 {
    VERSION_NUMBER
}

pub const fn block_bound(size: usize) -> usize {
    size.wrapping_add(size >> 7)
        .wrapping_add(4 + std::mem::size_of::<usize>())
}

pub const fn compress_bound(size: usize) -> usize {
    NCOUNT_BOUND.wrapping_add(block_bound(size))
}

/// Stride for spreading symbols through a power-of-two table.
pub const fn table_step(table_size: usize) -> usize {
    (table_size >> 1) + (table_size >> 3) + 3
}

/// Indexed by symbol through the actual maximum. A -1 count reserves one
/// low-probability slot; the sum of absolute counts must equal `1 << table_log`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedCounts {
    pub table_log: u8,
    pub counts: Vec<i16>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Distribution {
    Rle(u8),
    Normalized(NormalizedCounts),
}

fn min_table_log(src_len: u32, max_symbol: u8) -> u8 {
    let src_bits = src_len.ilog2() + 1;
    let symbol_bits = max_symbol.checked_ilog2().unwrap_or(0) + 2;
    src_bits.min(symbol_bits) as u8
}

pub(crate) fn optimal_table_log_internal(
    max_log: u8,
    src_len: usize,
    max_symbol: u8,
    minus: u32,
) -> Result<u8> {
    if src_len <= 1 {
        return Err(CodecError::WrongSourceSize);
    }
    let min_log_len = src_len as u32;
    let cap_len = (src_len - 1) as u32;
    if min_log_len == 0 || cap_len == 0 {
        return Err(CodecError::WrongSourceSize);
    }

    let max_log = if max_log == 0 {
        DEFAULT_TABLE_LOG
    } else {
        max_log
    };
    // For tiny inputs the reference's unsigned subtraction leaves the cap alone.
    let src_cap = cap_len.ilog2().wrapping_sub(minus);
    Ok((u32::from(max_log).min(src_cap) as u8)
        .max(min_table_log(min_log_len, max_symbol))
        .clamp(MIN_TABLE_LOG, MAX_TABLE_LOG))
}

pub fn optimal_table_log(max_log: u8, src_len: usize, max_symbol: u8) -> Result<u8> {
    optimal_table_log_internal(max_log, src_len, max_symbol, 2)
}

/// Normalize over the alphabet declared by `counts`, omitting trailing zeros
/// from the returned distribution.
pub fn normalize_counts(
    counts: &[u32],
    table_log: u8,
    use_low_probability_count: bool,
) -> Result<Distribution> {
    let table_log = if table_log == 0 {
        DEFAULT_TABLE_LOG
    } else {
        table_log
    };
    validate_encode_table_log(table_log)?;
    if counts.len() > usize::from(MAX_SYMBOL_VALUE) + 1 {
        return Err(CodecError::MaxSymbolValueTooLarge);
    }
    let last_nonzero = counts
        .iter()
        .rposition(|&count| count != 0)
        .ok_or(CodecError::WrongSourceSize)?;
    let declared_max_symbol = (counts.len() - 1) as u8;
    let total: u64 = counts.iter().map(|&count| u64::from(count)).sum();
    let src_len = u32::try_from(total).map_err(|_| CodecError::WrongSourceSize)?;
    if table_log < min_table_log(src_len, declared_max_symbol) {
        return Err(CodecError::Generic);
    }
    if let Some(symbol) = counts.iter().position(|&count| count == src_len) {
        return Ok(Distribution::Rle(symbol as u8));
    }

    const ROUND_TO_BEAT: [u64; 8] = [0, 473195, 504333, 520860, 550000, 700000, 750000, 830000];
    let low_probability = if use_low_probability_count { -1 } else { 1 };
    let scale = 62 - table_log;
    let step = (1u64 << 62) / total;
    let rounding_step = 1u64 << (scale - 20);
    let low_threshold = total >> table_log;
    let mut remaining = 1i32 << table_log;
    let mut largest = 0;
    let mut largest_probability = 0;
    let mut normalized = Vec::new();
    normalized.try_reserve_exact(counts.len())?;
    normalized.resize(counts.len(), 0);

    for (symbol, (&count, weight)) in counts.iter().zip(&mut normalized).enumerate() {
        let count = u64::from(count);
        if count == 0 {
            continue;
        }
        if count <= low_threshold {
            *weight = low_probability;
            remaining -= 1;
            continue;
        }

        let scaled = count * step;
        let mut probability = scaled >> scale;
        if probability < ROUND_TO_BEAT.len() as u64 {
            let remainder = scaled - (probability << scale);
            probability +=
                u64::from(remainder > rounding_step * ROUND_TO_BEAT[probability as usize]);
        }
        let probability = probability as i16;
        if probability > largest_probability {
            largest = symbol;
            largest_probability = probability;
        }
        *weight = probability;
        remaining -= i32::from(probability);
    }

    if -remaining >= i32::from(normalized[largest] >> 1) {
        normalize_secondary(&mut normalized, counts, table_log, total, low_probability)?;
    } else {
        normalized[largest] += remaining as i16;
    }
    normalized.truncate(last_nonzero + 1);
    Ok(Distribution::Normalized(NormalizedCounts {
        table_log,
        counts: normalized,
    }))
}

#[allow(
    clippy::manual_checked_ops,
    reason = "Zero-total counts use a separate redistribution algorithm"
)]
fn normalize_secondary(
    normalized: &mut [i16],
    counts: &[u32],
    table_log: u8,
    mut total: u64,
    low_probability: i16,
) -> Result<()> {
    const UNASSIGNED: i16 = -2;
    let table_size = 1u32 << table_log;
    let low_threshold = total >> table_log;
    let mut low_one = (total * 3) >> (table_log + 1);
    let mut distributed = 0;
    for (&count, weight) in counts.iter().zip(normalized.iter_mut()) {
        let count = u64::from(count);
        *weight = if count == 0 {
            0
        } else if count <= low_threshold {
            low_probability
        } else if count <= low_one {
            1
        } else {
            UNASSIGNED
        };
        if matches!(*weight, -1 | 1) {
            distributed += 1;
            total -= count;
        }
    }

    let mut remaining = table_size - distributed;
    if remaining == 0 {
        return Ok(());
    }
    if total / u64::from(remaining) > low_one {
        low_one = (total * 3) / (u64::from(remaining) * 2);
        for (&count, weight) in counts.iter().zip(normalized.iter_mut()) {
            if *weight == UNASSIGNED && u64::from(count) <= low_one {
                *weight = 1;
                distributed += 1;
                total -= u64::from(count);
            }
        }
        remaining = table_size - distributed;
    }

    if distributed as usize == counts.len() {
        let mut largest = 0;
        for (symbol, &count) in counts.iter().enumerate().skip(1) {
            if count > counts[largest] {
                largest = symbol;
            }
        }
        normalized[largest] += remaining as i16;
    } else if total == 0 {
        while remaining != 0 {
            for weight in normalized.iter_mut().filter(|weight| **weight > 0) {
                *weight += 1;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
    } else {
        let scale = 62 - table_log;
        let midpoint = (1u64 << (scale - 1)) - 1;
        let step = (((1u64 << scale) * u64::from(remaining)) + midpoint) / total;
        let mut position = midpoint;
        for (&count, weight) in counts.iter().zip(normalized) {
            if *weight == UNASSIGNED {
                let end = position + u64::from(count) * step;
                let assigned = (end >> scale) - (position >> scale);
                if assigned == 0 {
                    return Err(CodecError::Generic);
                }
                *weight = assigned as i16;
                position = end;
            }
        }
    }
    Ok(())
}

fn validate_encode_table_log(table_log: u8) -> Result<()> {
    match table_log {
        MIN_TABLE_LOG..=MAX_TABLE_LOG => Ok(()),
        ..MIN_TABLE_LOG => Err(CodecError::Generic),
        _ => Err(CodecError::TableLogTooLarge),
    }
}

/// Return the distribution and the exact number of header bytes consumed.
///
/// A count or zero-run field that extends past `src` returns
/// [`CodecError::CorruptionDetected`]. Unlike the C reader, this reader does
/// not wrap the bit offset in the final window and reuse already-read bits.
pub fn read_ncount(
    src: &[u8],
    max_symbol: u8,
    max_table_log: u8,
) -> Result<(NormalizedCounts, usize)> {
    let first = *src.first().ok_or(CodecError::CorruptionDetected)?;
    let table_log = (first & 0x0f) + MIN_TABLE_LOG;
    if table_log > ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }

    // Pad lookahead only; the selected field must fit in the actual input.
    let peek = |position: usize| {
        let mut word = [0; 4];
        for (byte, input) in word.iter_mut().zip(src.iter().skip(position / 8)) {
            *byte = *input;
        }
        u32::from_le_bytes(word) >> (position % 8)
    };

    let symbol_limit = usize::from(max_symbol) + 1;
    let mut counts = Vec::new();
    counts.try_reserve_exact(symbol_limit)?;
    let mut position: usize = 4;
    let mut threshold = 1u32 << table_log;
    let mut remaining = threshold + 1;
    let mut previous_zero = false;

    while remaining > 1 {
        if previous_zero {
            // A two-bit 3 continues the run; 0 through 2 terminate it.
            let mut end = counts.len();
            loop {
                let repeat = peek(position) & 3;
                position += 2;
                end += repeat as usize;
                if position.div_ceil(8) > src.len() || end >= symbol_limit {
                    return Err(CodecError::CorruptionDetected);
                }
                if repeat != 3 {
                    break;
                }
            }
            counts.resize(end, 0);
        }
        if counts.len() == symbol_limit {
            return Err(CodecError::CorruptionDetected);
        }

        let bits = peek(position);
        let cutoff = 2 * threshold - 1 - remaining;
        let low = bits & (threshold - 1);
        let width = threshold.ilog2() as usize;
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
            return Err(CodecError::CorruptionDetected);
        }

        // The encoded value is count + 1, and -1 consumes one table slot.
        remaining -= encoded_count.abs_diff(1);
        counts.push((encoded_count as i32 - 1) as i16);
        previous_zero = encoded_count == 1;
        if remaining > 1 && remaining < threshold {
            threshold = 1 << remaining.ilog2();
        }
    }

    if table_log > max_table_log {
        return Err(CodecError::TableLogTooLarge);
    }
    Ok((NormalizedCounts { table_log, counts }, position.div_ceil(8)))
}

/// Capacity sufficient to write an NCount header, including the final word.
pub const fn ncount_write_bound(max_symbol: u8, table_log: u8) -> usize {
    if max_symbol == 0 {
        NCOUNT_BOUND
    } else {
        (((max_symbol as usize + 1) * table_log as usize + 6) / 8) + 3
    }
}

pub fn write_ncount(counts: &NormalizedCounts, dst: &mut [u8]) -> Result<usize> {
    validate_encode_table_log(counts.table_log)?;
    if counts.counts.len() > usize::from(MAX_SYMBOL_VALUE) + 1 {
        return Err(CodecError::MaxSymbolValueTooLarge);
    }
    write_ncount_generic(counts, &mut ByteWriter::new(dst))
}

fn write_ncount_generic(counts: &NormalizedCounts, out: &mut ByteWriter<'_>) -> Result<usize> {
    let mut pending = u32::from(counts.table_log - MIN_TABLE_LOG);
    let mut pending_bits = 4;
    let mut threshold = 1i32 << counts.table_log;
    let mut remaining = threshold + 1;
    let mut width = u32::from(counts.table_log) + 1;
    let mut symbols = counts.counts.iter();
    let mut previous_zero = false;
    let mut flush_word = |pending: &mut u32| -> Result<()> {
        out.write(&(*pending as u16).to_le_bytes())?;
        *pending >>= 16;
        Ok(())
    };

    while remaining > 1 {
        let count = if previous_zero {
            let mut run = 0;
            let mut next = symbols.next();
            while next == Some(&0) {
                run += 1;
                next = symbols.next();
            }
            let Some(&next) = next else {
                break;
            };
            for _ in 0..run / 24 {
                pending |= 0xffff << pending_bits;
                flush_word(&mut pending)?;
            }
            run %= 24;
            for _ in 0..run / 3 {
                pending |= 3 << pending_bits;
                pending_bits += 2;
            }
            pending |= ((run % 3) as u32) << pending_bits;
            pending_bits += 2;
            if pending_bits > 16 {
                flush_word(&mut pending)?;
                pending_bits -= 16;
            }
            next
        } else if let Some(&next) = symbols.next() {
            next
        } else {
            break;
        };

        let count = i32::from(count);
        let cutoff = 2 * threshold - 1 - remaining;
        remaining -= count.abs();
        if count < -1 || remaining < 1 {
            return Err(CodecError::Generic);
        }
        let mut encoded = count + 1;
        if encoded >= threshold {
            encoded += cutoff;
        }
        pending |= (encoded as u32) << pending_bits;
        pending_bits += width - u32::from(encoded < cutoff);
        previous_zero = encoded == 1;
        while remaining < threshold {
            threshold >>= 1;
            width -= 1;
        }
        if pending_bits > 16 {
            flush_word(&mut pending)?;
            pending_bits -= 16;
        }
    }

    if remaining != 1 {
        return Err(CodecError::Generic);
    }
    // The reference requires a full final word even if it reports one byte.
    let written = out.position() + pending_bits.div_ceil(8) as usize;
    out.write(&(pending as u16).to_le_bytes())?;
    Ok(written)
}

#[derive(Clone, Debug)]
pub struct EncodeTable {
    table_log: u8,
    storage: EncodeTableStorage,
}

#[derive(Clone, Debug)]
enum EncodeTableStorage {
    Rle(u8),
    Normalized {
        states: Vec<u16>,
        transforms: Vec<Option<SymbolTransform>>,
        flat_transforms: Vec<FlatSymbolTransform>,
        valid_mask_64: u64,
    },
}

#[derive(Clone, Copy, Debug)]
struct SymbolTransform {
    delta_find_state: i32,
    delta_nb_bits: u32,
    first_state_index: u16,
}

impl SymbolTransform {
    #[inline(always)]
    fn next_state(self, states: &[u16], value: u32, width: u8) -> u32 {
        let index = (value >> width) as i32 + self.delta_find_state;
        u32::from(states[index as usize])
    }
}

#[cfg(feature = "unsafe-accel")]
pub use zstdr_accel::FlatSymbolTransform;

/// Flat FSE symbol transform for branch-free sequence encoding.
#[cfg(not(feature = "unsafe-accel"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct FlatSymbolTransform {
    pub delta_find_state: i32,
    pub delta_nb_bits: u32,
}

/// Pre-unpacked 64-symbol borrowed view of an [`EncodeTable`] covering all Zstd sequence alphabets
/// (`LL <= 35`, `OF <= 31`, `ML <= 52`, `table_log <= 9`), unifying RLE and normalized tables
/// with zero copying and fixed-size arrays so safe indexing has zero bounds checks.
#[derive(Clone, Copy, Debug)]
pub struct FlatEncodeTable<'a> {
    pub table_log: u8,
    pub states: &'a [u16; 512],
    pub transforms: &'a [FlatSymbolTransform; 64],
    pub valid_mask: u64,
}

static RLE_FLAT_STATES: [u16; 512] = [0; 512];
static RLE_FLAT_TRANSFORMS: [FlatSymbolTransform; 64] = [FlatSymbolTransform {
    delta_find_state: 0,
    delta_nb_bits: 0,
}; 64];

impl EncodeTable {
    /// Returns a zero-copy 64-symbol flat view of this table (when `table_log <= 9`).
    #[inline(always)]
    pub fn flat_64(&self) -> Option<FlatEncodeTable<'_>> {
        match &self.storage {
            EncodeTableStorage::Rle(rle_symbol) => {
                if *rle_symbol >= 64 {
                    return None;
                }
                Some(FlatEncodeTable {
                    table_log: 0,
                    states: &RLE_FLAT_STATES,
                    transforms: &RLE_FLAT_TRANSFORMS,
                    valid_mask: 1u64 << *rle_symbol,
                })
            }
            EncodeTableStorage::Normalized {
                states,
                flat_transforms,
                valid_mask_64,
                ..
            } => {
                if self.table_log > 9 {
                    return None;
                }
                let states: &[u16; 512] = states.get(..512)?.try_into().ok()?;
                let transforms: &[FlatSymbolTransform; 64] =
                    flat_transforms.get(..64)?.try_into().ok()?;
                Some(FlatEncodeTable {
                    table_log: self.table_log,
                    states,
                    transforms,
                    valid_mask: *valid_mask_64,
                })
            }
        }
    }

    /// Returns the initial raw state value for `last_symbol` (matching [`EncodeTable::start`]).
    #[inline(always)]
    pub fn start_value(&self, last_symbol: u8) -> Result<u32> {
        match &self.storage {
            EncodeTableStorage::Rle(rle_symbol) => {
                if *rle_symbol != last_symbol {
                    return Err(CodecError::ParameterOutOfBounds);
                }
                Ok(0)
            }
            EncodeTableStorage::Normalized {
                states, transforms, ..
            } => {
                let transform = transforms
                    .get(usize::from(last_symbol))
                    .copied()
                    .flatten()
                    .ok_or(CodecError::ParameterOutOfBounds)?;
                Ok(u32::from(states[usize::from(transform.first_state_index)]))
            }
        }
    }
}

impl EncodeTable {
    pub fn from_counts(counts: &NormalizedCounts) -> Result<Self> {
        let NormalizedCounts { table_log, counts } = counts;
        let table_log = *table_log;
        if table_log > ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        let table_size = 1 << table_log;
        let step = table_step(table_size);
        // Prepared tables need a full-cycle stride, independently of NCount.
        if table_size < 2 || step & 1 == 0 {
            return Err(CodecError::Generic);
        }
        if counts.len() > usize::from(MAX_SYMBOL_VALUE) + 1 {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }

        let mut table_symbols = Vec::new();
        table_symbols.try_reserve_exact(table_size)?;
        table_symbols.resize(table_size, 0u8);
        let mut cumulative = [0; MAX_SYMBOL_VALUE as usize + 1];
        let mut transforms = Vec::new();
        transforms.try_reserve_exact(counts.len())?;
        let mut unreserved = table_size;
        let mut total = 0;
        for (symbol, &count) in counts.iter().enumerate() {
            let frequency = u32::from(count.unsigned_abs());
            if count < -1 || total + frequency as usize > table_size {
                return Err(CodecError::Generic);
            }
            cumulative[symbol] = total;
            if count == -1 {
                unreserved -= 1;
                table_symbols[unreserved] = symbol as u8;
            }
            let transform = if frequency == 0 {
                None
            } else {
                let width = if frequency == 1 {
                    u32::from(table_log)
                } else {
                    u32::from(table_log) - (frequency - 1).ilog2()
                };
                Some(SymbolTransform {
                    delta_find_state: total as i32 - frequency as i32,
                    delta_nb_bits: (width << 16) - (frequency << width),
                    first_state_index: total as u16,
                })
            };
            transforms.push(transform);
            total += frequency as usize;
        }
        if total != table_size {
            return Err(CodecError::Generic);
        }

        let mask = table_size - 1;
        let mut position = 0;
        // The scalar stride covers the whole table, skipping its reserved tail.
        for (symbol, &count) in counts.iter().enumerate() {
            for _ in 0..count {
                table_symbols[position] = symbol as u8;
                loop {
                    position = (position + step) & mask;
                    if position < unreserved {
                        break;
                    }
                }
            }
        }

        let mut states = Vec::new();
        let states_len = table_size.max(512);
        states.try_reserve_exact(states_len)?;
        states.resize(states_len, 0);
        for (state, symbol) in table_symbols.into_iter().enumerate() {
            let index = &mut cumulative[usize::from(symbol)];
            states[*index] = (table_size + state) as u16;
            *index += 1;
        }
        let mut flat_transforms = Vec::new();
        let flat_len = transforms.len().max(64);
        flat_transforms.try_reserve_exact(flat_len)?;
        flat_transforms.resize(flat_len, FlatSymbolTransform::default());
        let mut valid_mask_64 = 0u64;
        for (sym, opt_t) in transforms.iter().enumerate().take(64) {
            if let Some(t) = opt_t {
                flat_transforms[sym] = FlatSymbolTransform {
                    delta_find_state: t.delta_find_state,
                    delta_nb_bits: t.delta_nb_bits,
                };
                valid_mask_64 |= 1u64 << sym;
            }
        }
        Ok(Self {
            table_log,
            storage: EncodeTableStorage::Normalized {
                states,
                transforms,
                flat_transforms,
                valid_mask_64,
            },
        })
    }

    pub const fn rle(symbol: u8) -> Self {
        Self {
            table_log: 0,
            storage: EncodeTableStorage::Rle(symbol),
        }
    }

    fn symbol_data(&self, symbol: u8) -> Option<(SymbolTransform, &[u16])> {
        match &self.storage {
            EncodeTableStorage::Rle(rle_symbol) => (*rle_symbol == symbol).then_some((
                SymbolTransform {
                    delta_find_state: 0,
                    delta_nb_bits: 0,
                    first_state_index: 0,
                },
                &[0, 0],
            )),
            EncodeTableStorage::Normalized {
                states, transforms, ..
            } => transforms
                .get(usize::from(symbol))
                .copied()
                .flatten()
                .map(|transform| (transform, states.as_slice())),
        }
    }

    /// None means the symbol cannot be encoded by this table.
    pub fn max_bits(&self, symbol: u8) -> Option<u8> {
        let (transform, _) = self.symbol_data(symbol)?;
        Some(transform.delta_nb_bits.div_ceil(1 << 16) as u8)
    }

    /// Fixed-point cost with `accuracy_log` fractional bits; None if absent.
    pub fn bit_cost(&self, symbol: u8, accuracy_log: u8) -> Result<Option<u32>> {
        if accuracy_log >= 31 - self.table_log {
            return Err(CodecError::ParameterOutOfBounds);
        }
        let Some((transform, _)) = self.symbol_data(symbol) else {
            return Ok(None);
        };
        if self.table_log == 0 {
            return Ok(Some(0));
        }
        let upper_bits = (transform.delta_nb_bits >> 16) + 1;
        let threshold = upper_bits << 16;
        let distance = threshold - (transform.delta_nb_bits + (1 << self.table_log));
        let fraction = (distance << accuracy_log) >> self.table_log;
        Ok(Some((upper_bits << accuracy_log) - fraction))
    }

    /// The last symbol in decoding order seeds the state without emitting bits.
    #[inline(always)]
    pub fn start(&self, last_symbol: u8) -> Result<EncodeState<'_>> {
        match &self.storage {
            EncodeTableStorage::Rle(rle_symbol) => {
                if *rle_symbol != last_symbol {
                    return Err(CodecError::ParameterOutOfBounds);
                }
                Ok(EncodeState {
                    states: &[],
                    transforms: &[],
                    rle_symbol: Some(*rle_symbol),
                    table_log: 0,
                    value: 0,
                })
            }
            EncodeTableStorage::Normalized {
                states, transforms, ..
            } => {
                let transform = transforms
                    .get(usize::from(last_symbol))
                    .copied()
                    .flatten()
                    .ok_or(CodecError::ParameterOutOfBounds)?;
                Ok(EncodeState {
                    states: states.as_slice(),
                    transforms: transforms.as_slice(),
                    rle_symbol: None,
                    table_log: self.table_log,
                    value: u32::from(states[usize::from(transform.first_state_index)]),
                })
            }
        }
    }

    /// Begin a state without seeding it with a symbol.
    #[inline(always)]
    pub fn start_unseeded(&self) -> EncodeState<'_> {
        match &self.storage {
            EncodeTableStorage::Rle(rle_symbol) => EncodeState {
                states: &[],
                transforms: &[],
                rle_symbol: Some(*rle_symbol),
                table_log: 0,
                value: 1,
            },
            EncodeTableStorage::Normalized {
                states, transforms, ..
            } => EncodeState {
                states: states.as_slice(),
                transforms: transforms.as_slice(),
                rle_symbol: None,
                table_log: self.table_log,
                value: 1 << self.table_log,
            },
        }
    }

    /// Two-state payload only (no NCount); None if no payload could be stored.
    pub fn encode_payload(&self, src: &[u8], dst: &mut [u8]) -> Result<Option<usize>> {
        if src.len() <= 2 || dst.len() <= std::mem::size_of::<usize>() {
            return Ok(None);
        }
        match self.encode_payload_inner(src, dst) {
            Ok(written) => Ok(Some(written)),
            Err(CodecError::DestinationTooSmall) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn encode_payload_inner(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        let mut bits = BitWriter::new(dst);
        let [prefix @ .., penultimate, last] = src else {
            return Err(CodecError::WrongSourceSize);
        };
        let (mut state1, mut state2, pairs) = if src.len() & 1 == 0 {
            (self.start(*penultimate)?, self.start(*last)?, prefix)
        } else {
            let (symbol, rest) = prefix.split_last().ok_or(CodecError::WrongSourceSize)?;
            let mut state1 = self.start(*last)?;
            let state2 = self.start(*penultimate)?;
            state1.encode_symbol(*symbol, &mut bits)?;
            (state1, state2, rest)
        };
        // The writer drains complete bytes as fields arrive, so no word-size
        // batching or separate fast flush is needed to preserve the bit order.
        for pair in pairs.rchunks_exact(2) {
            state2.encode_symbol(pair[1], &mut bits)?;
            state1.encode_symbol(pair[0], &mut bits)?;
        }
        state2.flush(&mut bits)?;
        state1.flush(&mut bits)?;
        bits.finish()
    }
}

#[derive(Debug)]
pub struct EncodeState<'table> {
    states: &'table [u16],
    transforms: &'table [Option<SymbolTransform>],
    rle_symbol: Option<u8>,
    table_log: u8,
    value: u32,
}

impl EncodeState<'_> {
    /// Transitions the FSE state and returns `(bits_value, bit_width)` to emit.
    #[inline(always)]
    pub fn step_bits(&mut self, symbol: u8) -> Result<(u64, u8)> {
        if let Some(rle) = self.rle_symbol {
            if rle != symbol {
                return Err(CodecError::ParameterOutOfBounds);
            }
            self.value = 0;
            return Ok((0, 0));
        }
        let transform = self
            .transforms
            .get(usize::from(symbol))
            .copied()
            .flatten()
            .ok_or(CodecError::ParameterOutOfBounds)?;
        let width = ((self.value + transform.delta_nb_bits) >> 16) as u8;
        let out = u64::from(self.value);
        self.value = transform.next_state(self.states, self.value, width);
        Ok((out, width))
    }

    #[inline(always)]
    pub fn flush_bits(self) -> (u64, u8) {
        (u64::from(self.value), self.table_log)
    }

    #[inline(always)]
    pub fn encode_symbol(&mut self, symbol: u8, bits: &mut BitWriter<'_>) -> Result<()> {
        let (out, width) = self.step_bits(symbol)?;
        bits.write_bits_fast(out, width)
    }

    #[inline(always)]
    pub fn flush(self, bits: &mut BitWriter<'_>) -> Result<()> {
        bits.write_bits_fast(u64::from(self.value), self.table_log)
    }
}

#[derive(Clone, Debug)]
pub struct DecodeTable {
    table_log: u8,
    entries: DecodeTableEntries,
}

#[derive(Clone, Debug)]
enum DecodeTableEntries {
    Rle(DecodeEntry),
    Normalized(Vec<DecodeEntry>),
}

#[derive(Clone, Copy, Debug)]
struct DecodeEntry {
    new_state: u16,
    symbol: u8,
    nb_bits: u8,
}

impl DecodeTable {
    pub fn from_counts(counts: &NormalizedCounts) -> Result<Self> {
        let table_log = counts.table_log;
        if counts.counts.len() > usize::from(MAX_SYMBOL_VALUE) + 1 {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }
        if table_log > MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }

        let table_size = 1 << table_log;
        let step = table_step(table_size);
        if table_size < 2 || step & 1 == 0 {
            return Err(CodecError::Generic);
        }
        let mut entries = Vec::new();
        entries.try_reserve_exact(table_size)?;
        entries.resize(
            table_size,
            DecodeEntry {
                new_state: 0,
                symbol: 0,
                nb_bits: 0,
            },
        );

        let mut symbol_next = [0; MAX_SYMBOL_VALUE as usize + 1];
        let mut unreserved = table_size;
        let mut total = 0;
        for (symbol, &count) in counts.counts.iter().enumerate() {
            let frequency = usize::from(count.unsigned_abs());
            total += frequency;
            if count < -1 || total > table_size {
                return Err(CodecError::Generic);
            }
            symbol_next[symbol] = frequency;
            if count == -1 {
                unreserved -= 1;
                entries[unreserved].symbol = symbol as u8;
            }
        }
        if total != table_size {
            return Err(CodecError::Generic);
        }

        let mask = table_size - 1;
        let mut position = 0;
        for (symbol, &count) in counts.counts.iter().enumerate() {
            for _ in 0..count {
                entries[position].symbol = symbol as u8;
                loop {
                    position = (position + step) & mask;
                    if position < unreserved {
                        break;
                    }
                }
            }
        }

        for entry in &mut entries {
            let next = &mut symbol_next[usize::from(entry.symbol)];
            entry.nb_bits = table_log - next.ilog2() as u8;
            entry.new_state = ((*next << entry.nb_bits) - table_size) as u16;
            *next += 1;
        }
        Ok(Self {
            table_log,
            entries: DecodeTableEntries::Normalized(entries),
        })
    }

    pub const fn rle(symbol: u8) -> Self {
        Self {
            table_log: 0,
            entries: DecodeTableEntries::Rle(DecodeEntry {
                new_state: 0,
                symbol,
                nb_bits: 0,
            }),
        }
    }

    #[inline(always)]
    pub fn table_log(&self) -> u8 {
        self.table_log
    }

    /// Maps each table cell `(symbol, new_state, nb_bits)` into `out`, returning the count filled.
    pub fn fill_mapped<T>(
        &self,
        out: &mut [T],
        mut f: impl FnMut(u8, u16, u8) -> Result<T>,
    ) -> Result<usize> {
        let entries = self.entries_slice();
        if entries.len() > out.len() {
            return Err(CodecError::TableLogTooLarge);
        }
        for (slot, entry) in out.iter_mut().zip(entries.iter()) {
            *slot = f(entry.symbol, entry.new_state, entry.nb_bits)?;
        }
        Ok(entries.len())
    }

    #[inline(always)]
    fn entries_slice(&self) -> &[DecodeEntry] {
        match &self.entries {
            DecodeTableEntries::Rle(entry) => std::slice::from_ref(entry),
            DecodeTableEntries::Normalized(entries) => entries.as_slice(),
        }
    }

    #[inline(always)]
    fn entry(&self, state: usize) -> DecodeEntry {
        self.entries_slice()[state]
    }

    #[inline(always)]
    pub fn start(&self, bits: &mut ReverseBitReader<'_>) -> Result<DecodeState<'_>> {
        let entries = self.entries_slice();
        let state = bits.read_bits(self.table_log)? as usize;
        Ok(DecodeState {
            entries,
            mask: entries.len() - 1,
            state,
        })
    }

    fn decode_payload(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        let mut bits = ReverseBitReader::new(src)?;
        let mut states = [self.start(&mut bits)?, self.start(&mut bits)?];
        let mut written = 0;

        // Keep the reference's bulk-to-tail boundary, including its writes to
        // short destinations. The reader itself does not need word refills.
        let word_bits = usize::BITS as usize;
        let mut has_previous_bytes = bits.remaining_bits() > word_bits;
        let mut refill = |bits: &ReverseBitReader<'_>| {
            let remaining = bits.remaining_bits();
            let unfinished = has_previous_bytes && remaining > word_bits - 8;
            has_previous_bytes = remaining > word_bits;
            unfinished
        };
        'bulk: while refill(&bits) && dst.len() - written >= 4 {
            for pair in 0..2 {
                if pair == 1 && 4 * usize::from(MAX_TABLE_LOG) + 7 > word_bits && !refill(&bits) {
                    break 'bulk;
                }
                for state in &mut states {
                    dst[written] = state.symbol();
                    state.advance(&mut bits)?;
                    written += 1;
                }
            }
        }

        let mut current = 0;
        loop {
            if dst.len() - written < 2 {
                return Err(CodecError::DestinationTooSmall);
            }
            let state = &mut states[current];
            let entry = self.entry(state.state);
            dst[written] = entry.symbol;
            written += 1;

            // Both the fast and zero-bit-capable C readers use this rule: only
            // an overread (not an exact end) emits the other state's final symbol.
            let Some(low_bits) = bits.read_bits_or_overflow(entry.nb_bits)? else {
                dst[written] = states[current ^ 1].symbol();
                return Ok(written + 1);
            };
            state.state = usize::from(entry.new_state) + low_bits as usize;
            current ^= 1;
        }
    }
}

#[derive(Debug)]
pub struct DecodeState<'table> {
    entries: &'table [DecodeEntry],
    mask: usize,
    state: usize,
}

impl DecodeState<'_> {
    /// Inspection does not advance the state or consume any extra value bits.
    #[inline(always)]
    pub fn symbol(&self) -> u8 {
        self.entries[self.state & self.mask].symbol
    }

    #[inline(always)]
    pub fn advance(&mut self, bits: &mut ReverseBitReader<'_>) -> Result<()> {
        let entry = self.entries[self.state & self.mask];
        let low_bits = bits.read_bits_fast(entry.nb_bits)? as usize;
        self.state = usize::from(entry.new_state) + low_bits;
        Ok(())
    }

    /// Test the terminal state independently of the bit reader.
    #[inline(always)]
    pub fn is_finished(&self) -> bool {
        self.state == 0
    }
}

/// Decode an NCount header followed by its two-state payload into bounded output.
pub fn decompress(src: &[u8], dst: &mut [u8], max_table_log: u8) -> Result<usize> {
    let (counts, header_size) =
        read_ncount(src, MAX_SYMBOL_VALUE, max_table_log.min(MAX_TABLE_LOG))?;
    DecodeTable::from_counts(&counts)?.decode_payload(&src[header_size..], dst)
}

fn huf_read_stats_body(
    src: &[u8],
    weights: &mut [u8],
    ranks: &mut [u32; crate::huffman::MAX_TABLE_LOG as usize + 1],
) -> Result<(usize, usize, u8)> {
    let (&header, payload) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
    let header = usize::from(header);
    let (payload_size, explicit_count) = if header >= 128 {
        let count = header - 127;
        let size = count.div_ceil(2);
        let packed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
        if count >= weights.len() {
            return Err(CodecError::CorruptionDetected);
        }
        for (&byte, pair) in packed.iter().zip(weights.as_chunks_mut::<2>().0) {
            pair[0] = byte >> 4;
            pair[1] = byte & 0x0f;
        }
        (size, count)
    } else {
        let compressed = payload.get(..header).ok_or(CodecError::WrongSourceSize)?;
        let (_, explicit_weights) = weights
            .split_last_mut()
            .ok_or(CodecError::CorruptionDetected)?;
        let (counts, count_size) = read_ncount(compressed, MAX_SYMBOL_VALUE, 6)?;

        // Match FSE_DECOMPRESS_WKSP_SIZE_U32 before allocating the Rust decode table.
        let table_size = 1usize << counts.table_log;
        let build_words = (2 * counts.counts.len() + table_size + 8).div_ceil(4);
        let normalized_counts_words = usize::from(MAX_SYMBOL_VALUE).div_ceil(2);
        let workspace_words = (1 + table_size) + 1 + build_words + normalized_counts_words + 1;
        if workspace_words > crate::huffman::READ_STATS_WORKSPACE_SIZE_U32 {
            return Err(CodecError::TableLogTooLarge);
        }

        let count = DecodeTable::from_counts(&counts)?
            .decode_payload(&compressed[count_size..], explicit_weights)?;
        (header, count)
    };

    ranks.fill(0);
    let mut weight_total = 0u32;
    for &weight in &weights[..explicit_count] {
        let rank = ranks
            .get_mut(usize::from(weight))
            .ok_or(CodecError::CorruptionDetected)?;
        *rank += 1;
        weight_total += (1u32 << weight) >> 1;
    }

    // The inferred weight must fill the gap to the strictly greater power of two.
    let table_log = u32::BITS - weight_total.leading_zeros();
    if table_log == 0 || table_log > u32::from(crate::huffman::MAX_TABLE_LOG) {
        return Err(CodecError::CorruptionDetected);
    }
    let rest = (1u32 << table_log) - weight_total;
    if !rest.is_power_of_two() {
        return Err(CodecError::CorruptionDetected);
    }
    let last_weight = rest.trailing_zeros() as u8 + 1;
    weights[explicit_count] = last_weight;
    ranks[usize::from(last_weight)] += 1;

    if ranks[1] < 2 || ranks[1] & 1 != 0 {
        return Err(CodecError::CorruptionDetected);
    }

    Ok((payload_size + 1, explicit_count + 1, table_log as u8))
}

fn huf_read_stats_body_default(
    src: &[u8],
    weights: &mut [u8],
    ranks: &mut [u32; crate::huffman::MAX_TABLE_LOG as usize + 1],
) -> Result<(usize, usize, u8)> {
    huf_read_stats_body(src, weights, ranks)
}

/// Read Huffman weights and ranks, returning bytes consumed, symbol count and table log.
pub(crate) fn huf_read_stats_wksp(
    src: &[u8],
    weights: &mut [u8],
    ranks: &mut [u32; crate::huffman::MAX_TABLE_LOG as usize + 1],
) -> Result<(usize, usize, u8)> {
    huf_read_stats_body_default(src, weights, ranks)
}

pub(crate) fn huf_read_stats(src: &[u8], weights: &mut [u8]) -> Result<(usize, usize, u8)> {
    let mut ranks = [0; crate::huffman::MAX_TABLE_LOG as usize + 1];
    huf_read_stats_wksp(src, weights, &mut ranks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huf_stats_reads_packed_weights_and_infers_the_final_weight() {
        for (src, expected, table_log, nonzero_ranks) in [
            ([130, 0x11, 0x0f, 0xff], &[1, 1, 0, 2][..], 2, [1, 2, 1]),
            ([131, 0x11, 0x22, 0xff], &[1, 1, 2, 2, 2][..], 3, [0, 2, 3]),
        ] {
            let symbols = expected.len();
            let mut weights = [0xff; 5];
            let mut ranks = [99; crate::huffman::MAX_TABLE_LOG as usize + 1];
            assert_eq!(
                huf_read_stats_wksp(&src, &mut weights[..symbols], &mut ranks),
                Ok((3, symbols, table_log))
            );
            assert_eq!(&weights[..symbols], expected);
            assert_eq!(&ranks[..3], &nonzero_ranks);
            assert!(ranks[3..].iter().all(|&rank| rank == 0));
        }
    }

    #[test]
    fn huf_stats_reads_fse_weights_with_space_reserved_for_the_inferred_weight() {
        // The FSE payload encodes [0, 1, 0, 1, 1]; 0xff starts the next field.
        let src = [4, 0x10, 0x3f, 0x27, 0x20, 0xff];
        let mut weights = [0xff; 6];
        let mut ranks = [99; crate::huffman::MAX_TABLE_LOG as usize + 1];
        assert_eq!(
            huf_read_stats_wksp(&src, &mut weights, &mut ranks),
            Ok((5, 6, 2))
        );
        assert_eq!(weights, [0, 1, 0, 1, 1, 1]);
        assert_eq!(&ranks[..2], &[2, 4]);
        assert!(ranks[2..].iter().all(|&rank| rank == 0));
        assert_eq!(
            huf_read_stats_wksp(&src, &mut weights[..5], &mut ranks),
            Err(CodecError::DestinationTooSmall)
        );
    }

    #[test]
    fn huf_stats_rejects_truncated_headers_and_invalid_trees() {
        let mut weights = [0; 5];
        let mut ranks = [0; crate::huffman::MAX_TABLE_LOG as usize + 1];
        for src in [&[][..], &[130, 0x11], &[4, 0x10, 0x3f, 0x27]] {
            assert_eq!(
                huf_read_stats_wksp(src, &mut weights, &mut ranks),
                Err(CodecError::WrongSourceSize),
                "{src:?}"
            );
        }
        for src in [
            &[128, 0x00][..],    // All weights are zero.
            &[128, 0xd0],        // Explicit weight exceeds the maximum.
            &[129, 0xcc],        // Implied table log exceeds the maximum.
            &[130, 0x12, 0x20],  // The missing weight would need to contribute 3.
            &[128, 0x20],        // No rank-one symbols.
            &[3, 0x10, 0x3f, 1], // FSE payload cannot initialize both states.
        ] {
            assert_eq!(
                huf_read_stats_wksp(src, &mut weights, &mut ranks),
                Err(CodecError::CorruptionDetected),
                "{src:?}"
            );
        }
        assert_eq!(
            huf_read_stats_wksp(&[129, 0x11], &mut weights[..2], &mut ranks),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn decompress_interleaves_odd_and_even_payloads() {
        let mut dst = [0xff; 6];
        for (src, expected) in [
            ([0x10, 0x3f, 0x4e, 0x40], &[0, 1, 0, 1, 1, 0][..]),
            ([0x10, 0x3f, 0x27, 0x20], &[0, 1, 0, 1, 1][..]),
        ] {
            let len = expected.len();
            assert_eq!(decompress(&src, &mut dst[..len], 5), Ok(len));
            assert_eq!(&dst[..len], expected);
            assert_eq!(
                decompress(&src, &mut dst[..len - 1], 5),
                Err(CodecError::DestinationTooSmall)
            );
        }
        assert_eq!(
            decompress(&[0x10, 0x3f, 1], &mut dst, 4),
            Err(CodecError::TableLogTooLarge)
        );
        assert_eq!(
            decompress(&[0x10, 0x3f, 1], &mut dst, 5),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            decompress(&[0x10, 0x3f], &mut dst, 5),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn decode_table_reserves_rare_symbols_and_supports_zero_bit_transitions() {
        let counts = NormalizedCounts {
            table_log: 5,
            counts: vec![-1, 0, 30, -1],
        };
        let table = DecodeTable::from_counts(&counts).unwrap();
        for (initial, symbol) in [(31, 0), (30, 3)] {
            let payload = [0x20 | initial];
            let mut reader = ReverseBitReader::new(&payload).unwrap();
            assert_eq!(table.start(&mut reader).unwrap().symbol(), symbol);
        }
        let mut reader = ReverseBitReader::new(&[0x22]).unwrap();
        let mut state = table.start(&mut reader).unwrap();
        assert_eq!(state.symbol(), 2);
        assert_eq!(state.advance(&mut reader), Ok(()));
        assert_eq!(state.symbol(), 2);
        assert_eq!(
            state.advance(&mut reader),
            Err(CodecError::CorruptionDetected)
        );
        assert!(matches!(
            DecodeTable::from_counts(&NormalizedCounts {
                table_log: 5,
                counts: vec![-2, 30],
            }),
            Err(CodecError::Generic)
        ));
    }

    #[test]
    fn decompress_handles_bulk_and_zero_bit_tail_transitions() {
        for (counts, mut src) in [
            (
                vec![8; 4],
                (0..129).map(|i| (i % 4) as u8).collect::<Vec<_>>(),
            ),
            (vec![-1, 0, 30, -1], vec![2; 2049]),
        ] {
            src[..4].copy_from_slice(&[0, 2, 3, 2]);
            let counts = NormalizedCounts {
                table_log: 5,
                counts,
            };
            let mut compressed = [0; 128];
            let header = write_ncount(&counts, &mut compressed).unwrap();
            let payload = EncodeTable::from_counts(&counts)
                .unwrap()
                .encode_payload(&src, &mut compressed[header..])
                .unwrap()
                .unwrap();
            let compressed = &compressed[..header + payload];
            let mut dst = vec![0xff; src.len()];
            assert_eq!(
                decompress(compressed, &mut dst[..4], 5),
                Err(CodecError::DestinationTooSmall)
            );
            assert_eq!(&dst[..4], &src[..4]);
            assert_eq!(decompress(compressed, &mut dst, 5), Ok(src.len()));
            assert_eq!(dst, src);
        }
    }

    #[test]
    fn normalization_keeps_rare_counts_and_redistributes_overfilled_tables() {
        assert_eq!(
            normalize_counts(&[100, 25, 1, 0], 5, true),
            Ok(Distribution::Normalized(NormalizedCounts {
                table_log: 5,
                counts: vec![25, 6, -1],
            }))
        );
        let mut skewed = [1; 16];
        skewed[..2].fill(1000);
        let mut expected = vec![1; 16];
        expected[..2].fill(9);
        assert_eq!(
            normalize_counts(&skewed, 5, false),
            Ok(Distribution::Normalized(NormalizedCounts {
                table_log: 5,
                counts: expected,
            }))
        );
        assert_eq!(
            normalize_counts(&[0, 100], 0, true),
            Ok(Distribution::Rle(1))
        );
        assert_eq!(optimal_table_log(0, 3, 2), Ok(DEFAULT_TABLE_LOG));
        assert_eq!(optimal_table_log(5, 65, 255), Ok(7));
    }

    #[test]
    fn normalization_uses_the_declared_alphabet_before_trimming() {
        let mut counts = [1; 23];
        counts[22] = 0;
        let mut expected = vec![1; 22];
        expected[..10].fill(2);
        assert_eq!(
            normalize_counts(&counts, 5, true),
            Ok(Distribution::Normalized(NormalizedCounts {
                table_log: 5,
                counts: expected,
            }))
        );

        let mut wide = [0; 33];
        wide[..2].copy_from_slice(&[40, 24]);
        assert!(normalize_counts(&wide[..2], 5, false).is_ok());
        assert_eq!(normalize_counts(&wide, 5, false), Err(CodecError::Generic));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn table_log_selection_narrows_both_source_lengths() {
        let wrap = 1usize << 32;
        assert_eq!(optimal_table_log(12, wrap + 65, 255), Ok(7));
        for size in [wrap, wrap + 1] {
            assert_eq!(
                optimal_table_log(12, size, 255),
                Err(CodecError::WrongSourceSize)
            );
        }
    }

    #[test]
    fn write_ncount_packs_zero_runs_and_requires_final_word_space() {
        let mut counts = vec![0; 37];
        counts.extend([31, -1]);
        let counts = NormalizedCounts {
            table_log: 5,
            counts,
        };
        let mut dst = vec![0; ncount_write_bound(38, 5)];
        assert_eq!(write_ncount(&counts, &mut dst), Ok(6));
        assert_eq!(&dst[..6], &[0x10, 0xfe, 0xff, 0xff, 0xf1, 0x01]);

        let counts = NormalizedCounts {
            table_log: 5,
            counts: vec![8; 4],
        };
        assert_eq!(
            write_ncount(&counts, &mut dst[..3]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(write_ncount(&counts, &mut dst[..4]), Ok(3));
        assert_eq!(&dst[..3], &[0x90, 0x52, 0x3e]);
    }

    #[test]
    fn encode_payload_interleaves_odd_and_even_inputs() {
        let table = EncodeTable::from_counts(&NormalizedCounts {
            table_log: 5,
            counts: vec![16, 16, 0],
        })
        .unwrap();
        let mut dst = [0; 32];
        for (src, expected) in [
            (&[0, 1, 0, 1, 1, 0][..], [0x4e, 0x40]),
            (&[0, 1, 0, 1, 1][..], [0x27, 0x20]),
        ] {
            assert_eq!(table.encode_payload(src, &mut dst), Ok(Some(2)));
            assert_eq!(&dst[..2], &expected);
            assert_eq!(
                table.encode_payload(src, &mut dst[..std::mem::size_of::<usize>() + 1]),
                Ok(None)
            );
        }
        assert_eq!(table.encode_payload(&[0, 1], &mut dst), Ok(None));
        assert_eq!(
            table.encode_payload(&[0, 1, 2], &mut dst),
            Err(CodecError::ParameterOutOfBounds)
        );
    }

    #[test]
    fn encode_table_reserves_the_tail_in_symbol_order() {
        let table = EncodeTable::from_counts(&NormalizedCounts {
            table_log: 5,
            counts: vec![-1, 0, 30, -1],
        })
        .unwrap();
        assert_eq!(table.start(0).unwrap().value, 63);
        assert_eq!(table.start(3).unwrap().value, 62);
        assert_eq!(table.max_bits(1), None);
        assert!(EncodeTable::from_counts(&NormalizedCounts {
            table_log: 5,
            counts: vec![10, 12],
        })
        .is_err());
    }

    #[test]
    fn prepared_encode_tables_can_exceed_the_ncount_write_limit() {
        let counts = NormalizedCounts {
            table_log: 13,
            counts: vec![4096, 4096],
        };
        let table = EncodeTable::from_counts(&counts).unwrap();
        assert_eq!(table.start(0).unwrap().value, 8192);
        assert_eq!(table.start(1).unwrap().value, 8193);
        assert_eq!(
            write_ncount(&counts, &mut [0; 16]),
            Err(CodecError::TableLogTooLarge)
        );
    }

    #[test]
    fn prepared_encode_tables_seed_both_symbols_at_log_15() {
        let balanced = EncodeTable::from_counts(&NormalizedCounts {
            table_log: 15,
            counts: vec![16384, 16384],
        })
        .unwrap();
        assert_eq!(balanced.start(0).unwrap().value, 32768);
        assert_eq!(balanced.start(1).unwrap().value, 32769);
        let mut dst = [0; 16];
        assert_eq!(balanced.encode_payload(&[0, 1, 0], &mut dst), Ok(Some(4)));
        assert_eq!(&dst[..4], &[0x02, 0x00, 0x00, 0x80]);

        let skewed = EncodeTable::from_counts(&NormalizedCounts {
            table_log: 15,
            counts: vec![24576, 8192],
        })
        .unwrap();
        assert_eq!(skewed.start(0).unwrap().value, 32768);
        assert_eq!(skewed.start(1).unwrap().value, 32772);
    }

    #[test]
    fn prepared_encode_tables_use_full_cycle_strides_below_the_ncount_minimum() {
        for (table_log, frequency, seeds) in [(2, 2, [4, 6]), (4, 8, [16, 18])] {
            let counts = NormalizedCounts {
                table_log,
                counts: vec![frequency; 2],
            };
            let table = EncodeTable::from_counts(&counts).unwrap();
            assert_eq!(table.start(0).unwrap().value, seeds[0]);
            assert_eq!(table.start(1).unwrap().value, seeds[1]);
            assert_eq!(
                write_ncount(&counts, &mut [0; 16]),
                Err(CodecError::Generic)
            );
        }
        for table_log in [0, 1, 3] {
            let counts = NormalizedCounts {
                table_log,
                counts: vec![1; 1 << table_log],
            };
            assert_eq!(
                EncodeTable::from_counts(&counts).unwrap_err(),
                CodecError::Generic
            );
        }
    }

    #[test]
    fn read_ncount_preserves_rare_symbols_and_consumed_length() {
        let expected = NormalizedCounts {
            table_log: 5,
            counts: vec![31, -1],
        };
        for input in [&[0xe0, 0x03][..], &[0xe0, 0xfb, 1, 2, 3, 4, 5, 6][..]] {
            assert_eq!(read_ncount(input, 255, 5), Ok((expected.clone(), 2)));
        }
    }

    #[test]
    fn read_ncount_expands_zero_runs_and_enforces_bounds() {
        // One zero, twelve three-zero extensions, then counts 31 and -1.
        let input = [0x10, 0xfe, 0xff, 0xff, 0xf1, 0x01];
        let mut counts = vec![0; 37];
        counts.extend([31, -1]);
        let expected = NormalizedCounts {
            table_log: 5,
            counts,
        };
        assert_eq!(read_ncount(&input, 38, 5), Ok((expected, 6)));
        for prefix in 0..input.len() {
            assert_eq!(
                read_ncount(&input[..prefix], 38, 5),
                Err(CodecError::CorruptionDetected)
            );
        }
        assert_eq!(
            read_ncount(&input, 36, 5),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            read_ncount(&input, 38, 4),
            Err(CodecError::TableLogTooLarge)
        );
        assert_eq!(
            read_ncount(&[0x0b], 255, 15),
            Err(CodecError::TableLogTooLarge)
        );
    }

    #[test]
    fn a_single_slot_symbol_seeds_and_transitions_in_reverse_bit_order() {
        // In the distribution [31, -1], symbol 1 occupies only the last slot.
        let encode_table = EncodeTable {
            table_log: 5,
            storage: EncodeTableStorage::Normalized {
                states: (32..64).collect(),
                transforms: vec![
                    Some(SymbolTransform {
                        delta_find_state: -31,
                        delta_nb_bits: (1 << 16) - 62,
                        first_state_index: 0,
                    }),
                    Some(SymbolTransform {
                        delta_find_state: 30,
                        delta_nb_bits: (5 << 16) - 32,
                        first_state_index: 31,
                    }),
                ],
                flat_transforms: Vec::new(),
                valid_mask_64: 0,
            },
        };
        assert_eq!(encode_table.max_bits(1), Some(5));
        assert_eq!(encode_table.bit_cost(1, 8), Ok(Some(5 << 8)));
        assert_eq!(encode_table.bit_cost(0, 8), Ok(Some(16)));
        assert_eq!(encode_table.bit_cost(2, 8), Ok(None));

        let mut output = [0; 16];
        let mut writer = BitWriter::new(&mut output);
        let mut state = encode_table.start(1).unwrap();
        state.encode_symbol(1, &mut writer).unwrap();
        state.flush(&mut writer).unwrap();
        let written = writer.finish().unwrap();
        assert_eq!(&output[..written], &[0xff, 0x07]);

        let decode_table = DecodeTable {
            table_log: 5,
            entries: DecodeTableEntries::Normalized(
                (0..32)
                    .map(|state| match state {
                        0 => DecodeEntry {
                            new_state: 30,
                            symbol: 0,
                            nb_bits: 1,
                        },
                        31 => DecodeEntry {
                            new_state: 0,
                            symbol: 1,
                            nb_bits: 5,
                        },
                        _ => DecodeEntry {
                            new_state: state - 1,
                            symbol: 0,
                            nb_bits: 0,
                        },
                    })
                    .collect(),
            ),
        };
        let mut reader = ReverseBitReader::new(&output[..written]).unwrap();
        let mut state = decode_table.start(&mut reader).unwrap();
        assert_eq!(state.symbol(), 1);
        assert_eq!(reader.remaining_bits(), 5);
        state.advance(&mut reader).unwrap();
        assert_eq!(state.symbol(), 1);
        assert_eq!(reader.remaining_bits(), 0);
        assert!(!state.is_finished());
        assert_eq!(
            state.advance(&mut reader),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn rle_states_do_not_consume_or_emit_bits() {
        // Const construction prevents either constructor from allocating.
        let encode_table = const { EncodeTable::rle(255) };
        let decode_table = const { DecodeTable::rle(255) };
        assert_eq!(encode_table.bit_cost(255, 8), Ok(Some(0)));
        assert_eq!(encode_table.start(255).unwrap().value, 0);
        assert_eq!(encode_table.max_bits(254), None);
        assert!(encode_table.start(254).is_err());

        let mut output = [0; 16];
        let mut writer = BitWriter::new(&mut output);
        let mut state = encode_table.start_unseeded();
        state.encode_symbol(255, &mut writer).unwrap();
        state.flush(&mut writer).unwrap();
        assert_eq!(writer.finish(), Ok(1));
        assert_eq!(output[0], 1);

        let mut reader = ReverseBitReader::new(&output[..1]).unwrap();
        let mut state = decode_table.start(&mut reader).unwrap();
        state.advance(&mut reader).unwrap();
        assert_eq!(state.symbol(), 255);
        assert!(state.is_finished());
        assert_eq!(reader.remaining_bits(), 0);
    }
}
