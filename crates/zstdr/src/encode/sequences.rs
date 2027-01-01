//! FSE table selection, descriptions, and the reverse sequence bitstream.

use crate::bitstream::BitWriter;
use crate::fse::{self, Distribution, EncodeTable, FlatSymbolTransform};
use crate::wire::{
    SequenceAlphabet, SymbolEncoding, LL_BITS, MAX_OFFSET_SYMBOL, MAX_SEQUENCE_SYMBOL, ML_BITS,
};
use crate::{CodecError, Result, Strategy};
use std::sync::OnceLock;

use super::{FseEncodingTable, SequenceDef};

// floor(256 * log2(256 / p)) for p in 1..256, with zero used for absent symbols.
const INVERSE_PROBABILITY_LOG_256: [u16; 256] = [
    0, 2048, 1792, 1642, 1536, 1453, 1386, 1329, 1280, 1236, 1197, 1162, 1130, 1100, 1073, 1047,
    1024, 1001, 980, 960, 941, 923, 906, 889, 874, 859, 844, 830, 817, 804, 791, 779, 768, 756,
    745, 734, 724, 714, 704, 694, 685, 676, 667, 658, 650, 642, 633, 626, 618, 610, 603, 595, 588,
    581, 574, 567, 561, 554, 548, 542, 535, 529, 523, 517, 512, 506, 500, 495, 489, 484, 478, 473,
    468, 463, 458, 453, 448, 443, 438, 434, 429, 424, 420, 415, 411, 407, 402, 398, 394, 390, 386,
    382, 377, 373, 370, 366, 362, 358, 354, 350, 347, 343, 339, 336, 332, 329, 325, 322, 318, 315,
    311, 308, 305, 302, 298, 295, 292, 289, 286, 282, 279, 276, 273, 270, 267, 264, 261, 258, 256,
    253, 250, 247, 244, 241, 239, 236, 233, 230, 228, 225, 222, 220, 217, 215, 212, 209, 207, 204,
    202, 199, 197, 194, 192, 190, 187, 185, 182, 180, 178, 175, 173, 171, 168, 166, 164, 162, 159,
    157, 155, 153, 151, 149, 146, 144, 142, 140, 138, 136, 134, 132, 130, 128, 126, 123, 121, 119,
    117, 115, 114, 112, 110, 108, 106, 104, 102, 100, 98, 96, 94, 93, 91, 89, 87, 85, 83, 82, 80,
    78, 76, 74, 73, 71, 69, 67, 66, 64, 62, 61, 59, 57, 55, 54, 52, 50, 49, 47, 46, 44, 42, 41, 39,
    37, 36, 34, 33, 31, 30, 28, 26, 25, 23, 22, 20, 19, 17, 16, 14, 13, 11, 10, 8, 7, 5, 4, 2, 1,
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum DefaultPolicy {
    Disallowed,
    Allowed,
}

fn get_fse_max_symbol_value(table: &EncodeTable) -> Option<u8> {
    // Sequence distributions end at their highest occupied symbol.
    (0..=MAX_SEQUENCE_SYMBOL)
        .rev()
        .find(|&symbol| table.max_bits(symbol).is_some())
}

fn use_low_prob_count(sequence_count: usize) -> bool {
    sequence_count >= 2048
}

fn ncount_cost(counts: &[u32], max_symbol: u8, total: usize, max_log: u8) -> Result<usize> {
    let table_log = fse::optimal_table_log(max_log, total, max_symbol)?;
    let Distribution::Normalized(norm) =
        fse::normalize_counts(counts, table_log, use_low_prob_count(total))?
    else {
        return Err(CodecError::Generic);
    };
    fse::write_ncount(&norm, &mut [0; fse::NCOUNT_BOUND])
}

fn entropy_cost(counts: &[u32], total: usize) -> usize {
    let mut cost = 0;
    for &count in counts.iter().filter(|&&count| count != 0) {
        debug_assert!((count as usize) < total);
        let probability = (256 * u64::from(count) / total as u64).max(1) as usize;
        cost += count as usize * usize::from(INVERSE_PROBABILITY_LOG_256[probability]);
    }
    cost >> 8
}

/// `counts` ends at the highest symbol in the histogram.
pub(super) fn fse_bit_cost(table: &EncodeTable, counts: &[u32]) -> Result<usize> {
    const ACCURACY_LOG: u8 = 8;
    let max = counts
        .len()
        .checked_sub(1)
        .ok_or(CodecError::WrongSourceSize)?;
    let max = u8::try_from(max).map_err(|_| CodecError::MaxSymbolValueTooLarge)?;
    if table.max_bits(max).is_none()
        && get_fse_max_symbol_value(table).is_none_or(|table_max| table_max < max)
    {
        return Err(CodecError::Generic);
    }

    let mut cost = 0;
    for (symbol, &count) in counts.iter().enumerate().filter(|(_, count)| **count != 0) {
        let bits = table
            .bit_cost(symbol as u8, ACCURACY_LOG)?
            .ok_or(CodecError::Generic)?;
        cost += count as usize * bits as usize;
    }
    Ok(cost >> ACCURACY_LOG)
}

pub(super) fn cross_entropy_cost(
    (table_log, weights): (u8, &[i16]),
    counts: &[u32],
) -> Result<usize> {
    let shift = 8u8
        .checked_sub(table_log)
        .ok_or(CodecError::ParameterOutOfBounds)?;
    let weights = weights
        .get(..counts.len())
        .ok_or(CodecError::MaxSymbolValueTooSmall)?;
    let mut cost = 0;
    for (&count, &weight) in counts.iter().zip(weights) {
        if count == 0 {
            continue;
        }
        let probability = (if weight == -1 { 1 } else { weight } as i32) << shift;
        if !(1..256).contains(&probability) {
            return Err(CodecError::Generic);
        }
        cost += count as usize * usize::from(INVERSE_PROBABILITY_LOG_256[probability as usize]);
    }
    Ok(cost >> 8)
}

/// Chooses a mode without changing the prior table; `build_ctable` returns the candidate.
pub(super) fn select_encoding_type(
    counts: &[u32],
    alphabet: SequenceAlphabet,
    previous: &FseEncodingTable,
    default_policy: DefaultPolicy,
    strategy: Strategy,
) -> Result<SymbolEncoding> {
    let max = counts
        .iter()
        .rposition(|&count| count != 0)
        .ok_or(CodecError::WrongSourceSize)?;
    if max > usize::from(alphabet.max_symbol()) {
        return Err(CodecError::MaxSymbolValueTooLarge);
    }
    let counts = &counts[..=max];
    let total = counts.iter().map(|&count| u64::from(count)).sum::<u64>();
    let total = usize::try_from(total).map_err(|_| CodecError::WrongSourceSize)?;
    let most_frequent = counts.iter().copied().max().unwrap_or(0) as usize;
    let default_allowed = default_policy == DefaultPolicy::Allowed;

    if most_frequent == total {
        return Ok(if default_allowed && total <= 2 {
            SymbolEncoding::Basic
        } else {
            SymbolEncoding::Rle
        });
    }

    if strategy < Strategy::Lazy {
        if default_allowed {
            if matches!(previous, FseEncodingTable::Valid(_)) && total < 1000 {
                return Ok(SymbolEncoding::Repeat);
            }
            let (log, _) = alphabet.predefined_model();
            let dynamic_min = ((1usize << log) * (10 - strategy as usize)) >> 3;
            if total < dynamic_min || most_frequent < (total >> (log - 1)) {
                return Ok(SymbolEncoding::Basic);
            }
        }
    } else {
        let basic = if default_allowed {
            Some(cross_entropy_cost(alphabet.predefined_model(), counts)?)
        } else {
            None
        };
        let repeat = match previous {
            FseEncodingTable::Empty | FseEncodingTable::CurrentOnly(_) => None,
            FseEncodingTable::Check(table) | FseEncodingTable::Valid(table) => {
                match fse_bit_cost(table, counts) {
                    Ok(cost) => Some(cost),
                    Err(CodecError::Generic) => None, // This table cannot encode the histogram.
                    Err(error) => return Err(error),
                }
            }
        };
        let compressed = 8 * ncount_cost(counts, max as u8, total, alphabet.max_table_log())?
            + entropy_cost(counts, total);
        // On a tie favor the predefined table, then the previous table.
        if basic.is_some_and(|cost| cost <= compressed && repeat.is_none_or(|r| cost <= r)) {
            return Ok(SymbolEncoding::Basic);
        }
        if repeat.is_some_and(|cost| cost <= compressed) {
            return Ok(SymbolEncoding::Repeat);
        }
    }
    Ok(SymbolEncoding::Compressed)
}

fn predefined_encode_table(alphabet: SequenceAlphabet) -> &'static EncodeTable {
    static LL: OnceLock<EncodeTable> = OnceLock::new();
    static OF: OnceLock<EncodeTable> = OnceLock::new();
    static ML: OnceLock<EncodeTable> = OnceLock::new();
    match alphabet {
        SequenceAlphabet::LiteralLength => LL.get_or_init(|| {
            EncodeTable::from_counts(&alphabet.predefined()).expect("predefined LL encode table")
        }),
        SequenceAlphabet::Offset => OF.get_or_init(|| {
            EncodeTable::from_counts(&alphabet.predefined()).expect("predefined OF encode table")
        }),
        SequenceAlphabet::MatchLength => ML.get_or_init(|| {
            EncodeTable::from_counts(&alphabet.predefined()).expect("predefined ML encode table")
        }),
    }
}

/// Returns the next table and the number of description bytes, not payload bytes.
pub(super) fn build_ctable(
    dst: &mut [u8],
    alphabet: SequenceAlphabet,
    encoding: SymbolEncoding,
    counts: &mut [u32],
    codes: &[u8],
    previous: &FseEncodingTable,
) -> Result<(FseEncodingTable, usize)> {
    match encoding {
        SymbolEncoding::Rle => {
            let &symbol = codes.first().ok_or(CodecError::WrongSourceSize)?;
            let byte = dst.first_mut().ok_or(CodecError::DestinationTooSmall)?;
            *byte = symbol;
            Ok((FseEncodingTable::CurrentOnly(EncodeTable::rle(symbol)), 1))
        }
        SymbolEncoding::Repeat => match previous {
            FseEncodingTable::Check(_) | FseEncodingTable::Valid(_) => Ok((previous.clone(), 0)),
            _ => Err(CodecError::Generic),
        },
        SymbolEncoding::Basic => {
            let table = predefined_encode_table(alphabet).clone();
            Ok((FseEncodingTable::CurrentOnly(table), 0))
        }
        SymbolEncoding::Compressed => {
            let max = counts
                .iter()
                .rposition(|&count| count != 0)
                .ok_or(CodecError::WrongSourceSize)?;
            if max > usize::from(alphabet.max_symbol()) {
                return Err(CodecError::MaxSymbolValueTooLarge);
            }
            let counts = &mut counts[..=max];
            let total = codes.len();
            let table_log = fse::optimal_table_log(alphabet.max_table_log(), total, max as u8)?;
            let &last = codes.last().ok_or(CodecError::WrongSourceSize)?;
            let last_count = counts
                .get_mut(usize::from(last))
                .filter(|count| **count != 0)
                .ok_or(CodecError::Generic)?;

            // The final code seeds the state, but it must still be representable.
            let mut coded = total;
            if *last_count > 1 {
                *last_count -= 1;
                coded -= 1;
            }
            if coded <= 1 {
                return Err(CodecError::WrongSourceSize);
            }
            let Distribution::Normalized(norm) =
                fse::normalize_counts(counts, table_log, use_low_prob_count(coded))?
            else {
                return Err(CodecError::Generic);
            };
            let written = fse::write_ncount(&norm, dst)?;
            let table = EncodeTable::from_counts(&norm)?;
            Ok((FseEncodingTable::Check(table), written))
        }
    }
}

#[cfg(not(feature = "unsafe-accel"))]
const LL_BITS_64: [u8; 64] = {
    let mut t = [0u8; 64];
    let mut i = 0;
    while i < LL_BITS.len() {
        t[i] = LL_BITS[i];
        i += 1;
    }
    t
};

#[cfg(not(feature = "unsafe-accel"))]
const ML_BITS_64: [u8; 64] = {
    let mut t = [0u8; 64];
    let mut i = 0;
    while i < ML_BITS.len() {
        t[i] = ML_BITS[i];
        i += 1;
    }
    t
};

#[cfg(not(feature = "unsafe-accel"))]
#[inline(always)]
fn mask_low_bits(val: u64, width: u32) -> u64 {
    val & ((1u64 << width) - 1)
}

#[inline(always)]
fn step_flat_fse(
    state: &mut u32,
    symbol: u8,
    transforms: &[FlatSymbolTransform; 64],
    states: &[u16; 512],
) -> (u64, u32) {
    let t = transforms[usize::from(symbol & 63)];
    let s = *state;
    let width = s.wrapping_add(t.delta_nb_bits) >> 16;
    let idx = ((s >> width) as i32).wrapping_add(t.delta_find_state) as usize;
    *state = u32::from(states[idx & 511]);
    (u64::from(s), width)
}

#[cfg(not(feature = "unsafe-accel"))]
#[inline(never)]
fn validate_sequence_codes(
    ll_codes: &[u8],
    of_codes: &[u8],
    ml_codes: &[u8],
    ll_valid: u64,
    of_valid: u64,
    ml_valid: u64,
) -> bool {
    let mut invalid = 0u64;
    for &c in ll_codes {
        invalid |= u64::from(c >= 64) | (((ll_valid >> (c & 63)) & 1) ^ 1);
    }
    for &c in of_codes {
        invalid |= u64::from(c >= 64) | (((of_valid >> (c & 63)) & 1) ^ 1);
    }
    for &c in ml_codes {
        invalid |= u64::from(c >= 64) | (((ml_valid >> (c & 63)) & 1) ^ 1);
    }
    invalid == 0
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn encode_sequences_tail(
    dst: &mut [u8],
    written: usize,
    container: u64,
    bit_pos: u32,
    sequences: &[SequenceDef],
    ll_table: &EncodeTable,
    of_table: &EncodeTable,
    ml_table: &EncodeTable,
    ll_codes: &[u8],
    of_codes: &[u8],
    ml_codes: &[u8],
    ll_state_val: u32,
    of_state_val: u32,
    ml_state_val: u32,
    remaining: usize,
) -> Result<usize> {
    let ll_flat = ll_table.flat_64();
    let of_flat = of_table.flat_64();
    let ml_flat = ml_table.flat_64();
    let mut bits = BitWriter::from_raw(dst, written, container, bit_pos);
    let mut ll_s = ll_state_val;
    let mut of_s = of_state_val;
    let mut ml_s = ml_state_val;
    if let (Some(ll_f), Some(of_f), Some(ml_f)) = (ll_flat, of_flat, ml_flat) {
        let ll_valid = ll_f.valid_mask & ((1u64 << LL_BITS.len()) - 1);
        let of_valid = of_f.valid_mask & ((1u64 << (usize::from(MAX_OFFSET_SYMBOL) + 1)) - 1);
        let ml_valid = ml_f.valid_mask & ((1u64 << ML_BITS.len()) - 1);
        for i in (0..remaining).rev() {
            let seq = sequences[i];
            let ll = ll_codes[i];
            let of = of_codes[i];
            let ml = ml_codes[i];
            if of >= 64 || (of_f.valid_mask >> of) & 1 == 0 {
                return Err(CodecError::ParameterOutOfBounds);
            }
            if ml >= 64 || (ml_f.valid_mask >> ml) & 1 == 0 {
                return Err(CodecError::ParameterOutOfBounds);
            }
            if ll >= 64 || (ll_f.valid_mask >> ll) & 1 == 0 {
                return Err(CodecError::ParameterOutOfBounds);
            }
            let (of_v, of_w) = step_flat_fse(&mut of_s, of, of_f.transforms, of_f.states);
            let (ml_v, ml_w) = step_flat_fse(&mut ml_s, ml, ml_f.transforms, ml_f.states);
            let (ll_v, ll_w) = step_flat_fse(&mut ll_s, ll, ll_f.transforms, ll_f.states);
            bits.write_bits_fast(of_v, of_w as u8)?;
            bits.write_bits_fast(ml_v, ml_w as u8)?;
            bits.write_bits_fast(ll_v, ll_w as u8)?;
            if (ll_valid >> ll) & 1 == 0 || (ml_valid >> ml) & 1 == 0 || (of_valid >> of) & 1 == 0 {
                return Err(CodecError::MaxSymbolValueTooLarge);
            }
            bits.write_bits_fast(u64::from(seq.literal_length), LL_BITS[usize::from(ll)])?;
            bits.write_bits_fast(u64::from(seq.match_length_base), ML_BITS[usize::from(ml)])?;
            bits.write_bits_fast(u64::from(seq.offset_base), of)?;
        }
        bits.write_bits_fast(u64::from(ml_s), ml_f.table_log)?;
        bits.write_bits_fast(u64::from(of_s), of_f.table_log)?;
        bits.write_bits_fast(u64::from(ll_s), ll_f.table_log)?;
        return bits.finish();
    }
    Err(CodecError::ParameterOutOfBounds)
}

#[cold]
#[inline(never)]
fn encode_sequences_slow(
    dst: &mut [u8],
    sequences: &[SequenceDef],
    literal_lengths: (&EncodeTable, &[u8]),
    offsets: (&EncodeTable, &[u8]),
    match_lengths: (&EncodeTable, &[u8]),
) -> Result<usize> {
    let (ll_table, ll_codes) = literal_lengths;
    let (of_table, of_codes) = offsets;
    let (ml_table, ml_codes) = match_lengths;
    let mut symbols = sequences
        .iter()
        .zip(ll_codes)
        .zip(of_codes)
        .zip(ml_codes)
        .rev();
    let Some((((last, &ll), &of), &ml)) = symbols.next() else {
        return Err(CodecError::WrongSourceSize);
    };
    let mut ml_state = ml_table.start(ml)?;
    let mut of_state = of_table.start(of)?;
    let mut ll_state = ll_table.start(ll)?;
    let &ll_bits = LL_BITS
        .get(usize::from(ll))
        .ok_or(CodecError::MaxSymbolValueTooLarge)?;
    let &ml_bits = ML_BITS
        .get(usize::from(ml))
        .ok_or(CodecError::MaxSymbolValueTooLarge)?;
    if of > MAX_OFFSET_SYMBOL {
        return Err(CodecError::MaxSymbolValueTooLarge);
    }
    let mut bits = BitWriter::new(dst);
    bits.write_bits_fast(u64::from(last.literal_length), ll_bits)?;
    bits.write_bits_fast(u64::from(last.match_length_base), ml_bits)?;
    bits.write_bits_fast(u64::from(last.offset_base), of)?;
    for (((seq, &ll), &of), &ml) in symbols {
        of_state.encode_symbol(of, &mut bits)?;
        ml_state.encode_symbol(ml, &mut bits)?;
        ll_state.encode_symbol(ll, &mut bits)?;
        let &ll_b = LL_BITS
            .get(usize::from(ll))
            .ok_or(CodecError::MaxSymbolValueTooLarge)?;
        let &ml_b = ML_BITS
            .get(usize::from(ml))
            .ok_or(CodecError::MaxSymbolValueTooLarge)?;
        if of > MAX_OFFSET_SYMBOL {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }
        bits.write_bits_fast(u64::from(seq.literal_length), ll_b)?;
        bits.write_bits_fast(u64::from(seq.match_length_base), ml_b)?;
        bits.write_bits_fast(u64::from(seq.offset_base), of)?;
    }
    ml_state.flush(&mut bits)?;
    of_state.flush(&mut bits)?;
    ll_state.flush(&mut bits)?;
    bits.finish()
}

pub(super) fn encode_sequences(
    dst: &mut [u8],
    sequences: &[SequenceDef],
    literal_lengths: (&EncodeTable, &[u8]),
    offsets: (&EncodeTable, &[u8]),
    match_lengths: (&EncodeTable, &[u8]),
) -> Result<usize> {
    let (ll_table, ll_codes) = literal_lengths;
    let (of_table, of_codes) = offsets;
    let (ml_table, ml_codes) = match_lengths;
    let n = sequences.len();
    if n == 0 || ll_codes.len() != n || of_codes.len() != n || ml_codes.len() != n {
        return Err(CodecError::WrongSourceSize);
    }
    if dst.len() <= std::mem::size_of::<usize>() {
        return Err(CodecError::DestinationTooSmall);
    }

    let (Some(ll_flat), Some(of_flat), Some(ml_flat)) =
        (ll_table.flat_64(), of_table.flat_64(), ml_table.flat_64())
    else {
        return encode_sequences_slow(dst, sequences, literal_lengths, offsets, match_lengths);
    };

    let ll_valid = ll_flat.valid_mask & ((1u64 << LL_BITS.len()) - 1);
    let of_valid = of_flat.valid_mask & ((1u64 << (usize::from(MAX_OFFSET_SYMBOL) + 1)) - 1);
    let ml_valid = ml_flat.valid_mask & ((1u64 << ML_BITS.len()) - 1);

    #[cfg(feature = "unsafe-accel")]
    {
        if dst.len() < 32 {
            return encode_sequences_slow(dst, sequences, literal_lengths, offsets, match_lengths);
        }
        let last_idx = n - 1;
        let last_ll = ll_codes[last_idx];
        let last_of = of_codes[last_idx];
        let last_ml = ml_codes[last_idx];
        let (Ok(ml_state), Ok(of_state), Ok(ll_state)) = (
            ml_table.start_value(last_ml),
            of_table.start_value(last_of),
            ll_table.start_value(last_ll),
        ) else {
            return encode_sequences_slow(dst, sequences, literal_lengths, offsets, match_lengths);
        };

        let out = zstdr_accel::encode_sequences_fast(
            dst,
            sequences,
            ll_codes,
            of_codes,
            ml_codes,
            ll_flat.transforms,
            ll_flat.states,
            ll_valid,
            of_flat.transforms,
            of_flat.states,
            of_valid,
            ml_flat.transforms,
            ml_flat.states,
            ml_valid,
            ll_state,
            of_state,
            ml_state,
        );
        if out.invalid {
            return encode_sequences_slow(dst, sequences, literal_lengths, offsets, match_lengths);
        }
        if out.remaining == 0 {
            let mut bits = BitWriter::from_raw(dst, out.written, out.container, out.bit_pos);
            bits.write_bits_fast(u64::from(out.ml_state), ml_flat.table_log)?;
            bits.write_bits_fast(u64::from(out.of_state), of_flat.table_log)?;
            bits.write_bits_fast(u64::from(out.ll_state), ll_flat.table_log)?;
            return bits.finish();
        }
        encode_sequences_tail(
            dst,
            out.written,
            out.container,
            out.bit_pos,
            sequences,
            ll_table,
            of_table,
            ml_table,
            ll_codes,
            of_codes,
            ml_codes,
            out.ll_state,
            out.of_state,
            out.ml_state,
            out.remaining,
        )
    }

    #[cfg(not(feature = "unsafe-accel"))]
    {
        if dst.len() < 32
            || !validate_sequence_codes(ll_codes, of_codes, ml_codes, ll_valid, of_valid, ml_valid)
        {
            return encode_sequences_slow(dst, sequences, literal_lengths, offsets, match_lengths);
        }

        let last_idx = n - 1;
        let last = sequences[last_idx];
        let last_ll = ll_codes[last_idx];
        let last_of = of_codes[last_idx];
        let last_ml = ml_codes[last_idx];

        let mut ml_state = ml_table.start_value(last_ml)?;
        let mut of_state = of_table.start_value(last_of)?;
        let mut ll_state = ll_table.start_value(last_ll)?;

        let dst_len = dst.len();
        let mut out = &mut dst[..];
        let mut container = 0u64;
        let mut bit_pos = 0u32;

        // Emit last sequence's extra bits first (`out.len() >= 32`).
        {
            let ll_b = u32::from(LL_BITS_64[usize::from(last_ll & 63)]);
            let ml_b = u32::from(ML_BITS_64[usize::from(last_ml & 63)]);
            let of_b = u32::from(last_of & 31);
            container |= mask_low_bits(u64::from(last.literal_length), ll_b) << bit_pos;
            bit_pos += ll_b;
            container |= mask_low_bits(u64::from(last.match_length_base), ml_b) << bit_pos;
            bit_pos += ml_b;
            out[..8].copy_from_slice(&container.to_le_bytes());
            let b = ((bit_pos >> 3) & 7) as usize;
            out = &mut out[b..];
            container >>= b * 8;
            bit_pos &= 7;
            container |= mask_low_bits(u64::from(last.offset_base), of_b) << bit_pos;
            bit_pos += of_b;
            out[..8].copy_from_slice(&container.to_le_bytes());
            let b = ((bit_pos >> 3) & 7) as usize;
            out = &mut out[b..];
            container >>= b * 8;
            bit_pos &= 7;
        }

        let ll_states = ll_flat.states;
        let of_states = of_flat.states;
        let ml_states = ml_flat.states;
        let ll_tr = ll_flat.transforms;
        let of_tr = of_flat.transforms;
        let ml_tr = ml_flat.transforms;

        let mut remaining = last_idx;
        let mut iter = sequences[..last_idx]
            .iter()
            .zip(&ll_codes[..last_idx])
            .zip(&of_codes[..last_idx])
            .zip(&ml_codes[..last_idx])
            .rev();

        while out.len() >= 32 {
            let Some((((&seq, &ll), &of), &ml)) = iter.next() else {
                let written = dst_len - out.len();
                let mut bits = BitWriter::from_raw(dst, written, container, bit_pos);
                bits.write_bits_fast(u64::from(ml_state), ml_flat.table_log)?;
                bits.write_bits_fast(u64::from(of_state), of_flat.table_log)?;
                bits.write_bits_fast(u64::from(ll_state), ll_flat.table_log)?;
                return bits.finish();
            };
            remaining -= 1;

            let (of_v, of_w) = step_flat_fse(&mut of_state, of, of_tr, of_states);
            let (ml_v, ml_w) = step_flat_fse(&mut ml_state, ml, ml_tr, ml_states);
            let (ll_v, ll_w) = step_flat_fse(&mut ll_state, ll, ll_tr, ll_states);

            // bit_pos <= 7 and of_w + ml_w + ll_w <= 8 + 9 + 9 = 26 -> total <= 33 < 64.
            container |= mask_low_bits(of_v, of_w) << bit_pos;
            bit_pos += of_w;
            container |= mask_low_bits(ml_v, ml_w) << bit_pos;
            bit_pos += ml_w;
            container |= mask_low_bits(ll_v, ll_w) << bit_pos;
            bit_pos += ll_w;

            let ll_b = u32::from(LL_BITS_64[usize::from(ll & 63)]);
            let ml_b = u32::from(ML_BITS_64[usize::from(ml & 63)]);
            let of_b = u32::from(of & 31);

            if bit_pos + ll_b + ml_b + of_b <= 63 {
                container |= mask_low_bits(u64::from(seq.literal_length), ll_b) << bit_pos;
                bit_pos += ll_b;
                container |= mask_low_bits(u64::from(seq.match_length_base), ml_b) << bit_pos;
                bit_pos += ml_b;
                container |= mask_low_bits(u64::from(seq.offset_base), of_b) << bit_pos;
                bit_pos += of_b;
            } else {
                if bit_pos + ll_b + ml_b > 63 {
                    out[..8].copy_from_slice(&container.to_le_bytes());
                    let b = ((bit_pos >> 3) & 7) as usize;
                    out = &mut out[b..];
                    container >>= b * 8;
                    bit_pos &= 7;
                }
                container |= mask_low_bits(u64::from(seq.literal_length), ll_b) << bit_pos;
                bit_pos += ll_b;
                container |= mask_low_bits(u64::from(seq.match_length_base), ml_b) << bit_pos;
                bit_pos += ml_b;
                if bit_pos + of_b > 63 {
                    out[..8].copy_from_slice(&container.to_le_bytes());
                    let b = ((bit_pos >> 3) & 7) as usize;
                    out = &mut out[b..];
                    container >>= b * 8;
                    bit_pos &= 7;
                }
                container |= mask_low_bits(u64::from(seq.offset_base), of_b) << bit_pos;
                bit_pos += of_b;
            }

            out[..8].copy_from_slice(&container.to_le_bytes());
            let b = ((bit_pos >> 3) & 7) as usize;
            out = &mut out[b..];
            container >>= b * 8;
            bit_pos &= 7;
        }

        let written = dst_len - out.len();
        encode_sequences_tail(
            dst, written, container, bit_pos, sequences, ll_table, of_table, ml_table, ll_codes,
            of_codes, ml_codes, ll_state, of_state, ml_state, remaining,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fse::NormalizedCounts;

    #[test]
    fn sequence_costs_account_for_skew_and_low_probability_symbols() {
        assert_eq!(entropy_cost(&[16, 8, 0, 8], 32), 48);
        assert!(!use_low_prob_count(2047));
        assert!(use_low_prob_count(2048));

        let norm = NormalizedCounts {
            table_log: 5,
            counts: vec![-1, 0, 15, 16],
        };
        let model = (norm.table_log, norm.counts.as_slice());
        assert_eq!(cross_entropy_cost(model, &[2, 0, 0, 8]), Ok(18));
        assert_eq!(
            cross_entropy_cost(model, &[2, 1, 0, 8]),
            Err(CodecError::Generic)
        );
        let table = EncodeTable::from_counts(&norm).unwrap();
        assert_eq!(fse_bit_cost(&table, &[2, 0, 0, 8]), Ok(18));
        for counts in [&[2, 1, 0, 8][..], &[0, 0, 0, 0, 1][..]] {
            assert_eq!(fse_bit_cost(&table, counts), Err(CodecError::Generic));
        }
    }

    #[test]
    fn encoding_selection_compares_prior_and_fresh_tables() {
        let alphabet = SequenceAlphabet::LiteralLength;
        let empty = FseEncodingTable::Empty;
        let previous = FseEncodingTable::Check(
            EncodeTable::from_counts(&NormalizedCounts {
                table_log: 5,
                counts: vec![16, 16],
            })
            .unwrap(),
        );
        for (counts, prior, policy, strategy, expected) in [
            (
                &[0, 2][..],
                &empty,
                DefaultPolicy::Allowed,
                Strategy::Fast,
                SymbolEncoding::Basic,
            ),
            (
                &[0, 2][..],
                &empty,
                DefaultPolicy::Disallowed,
                Strategy::Fast,
                SymbolEncoding::Rle,
            ),
            (
                &[1, 1][..],
                &empty,
                DefaultPolicy::Allowed,
                Strategy::Fast,
                SymbolEncoding::Basic,
            ),
            (
                &[1, 1][..],
                &empty,
                DefaultPolicy::Allowed,
                Strategy::Lazy,
                SymbolEncoding::Basic,
            ),
            (
                &[256, 256][..],
                &empty,
                DefaultPolicy::Disallowed,
                Strategy::Lazy,
                SymbolEncoding::Compressed,
            ),
            (
                &[256, 256][..],
                &previous,
                DefaultPolicy::Disallowed,
                Strategy::Lazy,
                SymbolEncoding::Repeat,
            ),
            (
                &[256, 0, 256][..],
                &previous,
                DefaultPolicy::Disallowed,
                Strategy::Lazy,
                SymbolEncoding::Compressed,
            ),
        ] {
            assert_eq!(
                select_encoding_type(counts, alphabet, prior, policy, strategy),
                Ok(expected)
            );
        }
        assert_eq!(
            select_encoding_type(
                &[0],
                alphabet,
                &empty,
                DefaultPolicy::Allowed,
                Strategy::Lazy
            ),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn encode_sequences_tail_handoff_and_invalid_code_fallback_match_slow_path() {
        let ll_table = EncodeTable::from_counts(&NormalizedCounts {
            table_log: 5,
            counts: vec![16, 16],
        })
        .unwrap();
        let of_table = EncodeTable::from_counts(&NormalizedCounts {
            table_log: 5,
            counts: vec![16, 16],
        })
        .unwrap();
        let ml_table = EncodeTable::from_counts(&NormalizedCounts {
            table_log: 5,
            counts: vec![16, 16],
        })
        .unwrap();

        let seqs = vec![
            SequenceDef {
                offset_base: 3,
                literal_length: 1,
                match_length_base: 1,
            };
            48
        ];
        let codes = vec![1u8; seqs.len()];

        // Full buffer vs tight buffer (forces fast path -> encode_sequences_tail handoff).
        let mut full_dst = vec![0u8; 256];
        let full_len = encode_sequences(
            &mut full_dst,
            &seqs,
            (&ll_table, &codes),
            (&of_table, &codes),
            (&ml_table, &codes),
        )
        .unwrap();

        // Tight destination (`full_len + 8 < full_len + 32`) triggers `out.remaining > 0`
        // tail handoff while still giving `BitWriter` its 8-byte flush margin.
        let mut tight_dst = vec![0u8; (full_len + 8).max(32)];
        let tight_len = encode_sequences(
            &mut tight_dst,
            &seqs,
            (&ll_table, &codes),
            (&of_table, &codes),
            (&ml_table, &codes),
        )
        .unwrap();
        assert_eq!(tight_len, full_len);
        assert_eq!(&tight_dst[..tight_len], &full_dst[..full_len]);

        // Out-of-table interior symbol triggers out.invalid -> encode_sequences_slow error.
        let mut bad_codes = codes.clone();
        bad_codes[5] = 2; // not present in ll_table (only symbols 0 and 1 have nonzero count)
        let mut err_dst = vec![0u8; 256];
        let slow_err = encode_sequences_slow(
            &mut err_dst,
            &seqs,
            (&ll_table, &bad_codes),
            (&of_table, &codes),
            (&ml_table, &codes),
        );
        assert_eq!(slow_err, Err(CodecError::ParameterOutOfBounds));
        assert_eq!(
            encode_sequences(
                &mut err_dst,
                &seqs,
                (&ll_table, &bad_codes),
                (&of_table, &codes),
                (&ml_table, &codes),
            ),
            slow_err
        );
    }
}
