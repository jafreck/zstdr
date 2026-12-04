// Copyright (c) Meta Platforms, Inc. and affiliates.
// SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-only

//! Binary-tree match search and fixed-point optimal block parsing.

use zstd_core::bitstream::{BitWriter, ReverseBitReader};
use zstd_core::RepeatTable;

use super::{
    count, count_2segments, hash3_bytes, hash_bytes, literal_length_code, match_length_code,
    new_rep, offset_to_offbase, reset_seq_store, BlockCompressor, CodecError, DictionaryMode,
    FseEncodingTable, MatchCandidate, MatchState, OptimalPosition, OptimalPrice, OptimalState,
    ParameterSwitch, RawSequenceStore, Repcodes, Result, SequenceAlphabet, SequenceStore, Strategy,
    Window, HASH_READ_SIZE, MAX_BLOCK_SIZE, MIN_MATCH, OPT_SIZE,
};

const LITFREQ_ADD: u32 = 2;
const MAX_PRICE: i32 = 1 << 30;
const PREDEF_THRESHOLD: usize = 8;
const BITCOST_ACCURACY: u32 = 8;
const BITCOST_MULTIPLIER: u32 = 1 << BITCOST_ACCURACY;
const OPT_NUM: usize = OPT_SIZE - 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Effort {
    Approximate,
    Ultra,
}

fn bit_weight(stat: u32) -> u32 {
    (stat + 1).ilog2() * BITCOST_MULTIPLIER
}

fn frac_weight(raw_stat: u32) -> u32 {
    let stat = raw_stat + 1;
    let high_bit = stat.ilog2();
    debug_assert!(high_bit + BITCOST_ACCURACY < 31);
    high_bit * BITCOST_MULTIPLIER + ((stat << BITCOST_ACCURACY) >> high_bit)
}

fn weight(stat: u32, effort: Effort) -> u32 {
    match effort {
        Effort::Approximate => bit_weight(stat),
        Effort::Ultra => frac_weight(stat),
    }
}

fn compressed_literals(opt: &OptimalState) -> bool {
    opt.literal_compression != ParameterSwitch::Disable
}

fn set_base_prices(opt: &mut OptimalState, effort: Effort) {
    if compressed_literals(opt) {
        opt.literal_base_price = weight(opt.literal_sum, effort);
    }
    opt.literal_length_base_price = weight(opt.literal_length_sum, effort);
    opt.match_length_base_price = weight(opt.match_length_sum, effort);
    opt.offset_base_price = weight(opt.offset_sum, effort);
}

#[derive(Clone, Copy)]
enum FrequencyBase {
    PreserveZeros,
    AtLeastOne,
}

fn downscale_stats(table: &mut [u32], shift: u32, base: FrequencyBase) -> u32 {
    table
        .iter_mut()
        .map(|frequency| {
            let minimum = match base {
                FrequencyBase::PreserveZeros => u32::from(*frequency != 0),
                FrequencyBase::AtLeastOne => 1,
            };
            *frequency = minimum + (*frequency >> shift);
            *frequency
        })
        .sum()
}

fn scale_stats(table: &mut [u32], log_target: u32) -> u32 {
    let sum: u32 = table.iter().sum();
    let factor = sum >> log_target;
    if factor <= 1 {
        sum
    } else {
        downscale_stats(table, factor.ilog2(), FrequencyBase::AtLeastOne)
    }
}

fn dictionary_frequencies(table: &FseEncodingTable, frequencies: &mut [u32]) -> Result<u32> {
    let table = match table {
        FseEncodingTable::Valid(table)
        | FseEncodingTable::Check(table)
        | FseEncodingTable::CurrentOnly(table) => table,
        FseEncodingTable::Empty => return Err(CodecError::CorruptedDictionary),
    };

    // The unseeded state writes the table log in bits. Absent symbols have a
    // synthetic cost of one more bit than that, not a cost of zero.
    let mut buffer = [0; size_of::<usize>() + 3];
    let mut writer = BitWriter::new(&mut buffer);
    table.start_unseeded().flush(&mut writer)?;
    let bytes = writer.finish()?;
    let absent_cost = ReverseBitReader::new(&buffer[..bytes])?.remaining_bits() + 1;
    if absent_cost > 10 {
        return Err(CodecError::CorruptedDictionary);
    }
    for (symbol, frequency) in frequencies.iter_mut().enumerate() {
        let bits = table
            .max_bits(symbol as u8)
            .map_or(absent_cost, usize::from);
        *frequency = if bits == 0 { 1 } else { 1 << (10 - bits) };
    }
    Ok(frequencies.iter().sum())
}

fn rescale_freqs(opt: &mut OptimalState, src: &[u8], effort: Effort) -> Result<()> {
    opt.price_type = OptimalPrice::Dynamic;
    let literals = compressed_literals(opt).then(|| {
        opt.literal_frequency
            .get_or_insert_with(|| Box::new([0; 256]))
            .as_mut()
    });

    if opt.literal_length_sum == 0 {
        opt.price_type = if src.len() <= PREDEF_THRESHOLD {
            OptimalPrice::Predefined
        } else {
            OptimalPrice::Dynamic
        };
        let dictionary = opt.symbol_costs.as_deref().and_then(|entropy| {
            if let RepeatTable::Valid(table) = &entropy.huffman.table {
                Some((table, &entropy.fse))
            } else {
                None
            }
        });
        if let Some((huffman, fse)) = dictionary {
            opt.price_type = OptimalPrice::Dynamic;
            if let Some(frequencies) = literals {
                for (symbol, frequency) in frequencies.iter_mut().enumerate() {
                    *frequency = match huffman.bit_len(symbol as u8) {
                        Some(bits @ 1..=11) => 1 << (11 - bits),
                        Some(0) | None => 1,
                        Some(_) => return Err(CodecError::CorruptedDictionary),
                    };
                }
                opt.literal_sum = frequencies.iter().sum();
            }
            opt.literal_length_sum =
                dictionary_frequencies(&fse.literal_length, &mut opt.literal_length_frequency)?;
            opt.match_length_sum =
                dictionary_frequencies(&fse.match_length, &mut opt.match_length_frequency)?;
            opt.offset_sum = dictionary_frequencies(&fse.offset, &mut opt.offset_frequency)?;
        } else {
            if let Some(frequencies) = literals {
                frequencies.fill(0);
                for &byte in src {
                    frequencies[usize::from(byte)] += 1;
                }
                opt.literal_sum = downscale_stats(frequencies, 8, FrequencyBase::PreserveZeros);
            }
            opt.literal_length_frequency.fill(1);
            opt.literal_length_frequency[..2].copy_from_slice(&[4, 2]);
            opt.literal_length_sum = opt.literal_length_frequency.iter().sum();
            opt.match_length_frequency.fill(1);
            opt.match_length_sum = opt.match_length_frequency.len() as u32;
            opt.offset_frequency.fill(1);
            opt.offset_frequency[..11].copy_from_slice(&[6, 2, 1, 1, 2, 3, 4, 4, 4, 3, 2]);
            opt.offset_sum = opt.offset_frequency.iter().sum();
        }
    } else {
        if let Some(frequencies) = literals {
            opt.literal_sum = scale_stats(frequencies, 12);
        }
        opt.literal_length_sum = scale_stats(&mut opt.literal_length_frequency, 11);
        opt.match_length_sum = scale_stats(&mut opt.match_length_frequency, 11);
        opt.offset_sum = scale_stats(&mut opt.offset_frequency, 11);
    }
    set_base_prices(opt, effort);
    Ok(())
}

fn raw_literals_cost(literals: &[u8], opt: &OptimalState, effort: Effort) -> i32 {
    if literals.is_empty() {
        return 0;
    }
    if !compressed_literals(opt) {
        return (literals.len() as u32 * 8 * BITCOST_MULTIPLIER) as i32;
    }
    if opt.price_type == OptimalPrice::Predefined {
        return (literals.len() as u32 * 6 * BITCOST_MULTIPLIER) as i32;
    }
    let frequencies = opt
        .literal_frequency
        .as_deref()
        .expect("compressed literals have initialized frequencies");
    let max_weight = opt.literal_base_price.saturating_sub(BITCOST_MULTIPLIER);
    literals
        .iter()
        .map(|&byte| {
            (opt.literal_base_price
                - weight(frequencies[usize::from(byte)], effort).min(max_weight)) as i32
        })
        .sum()
}

fn lit_length_price(length: u32, opt: &OptimalState, effort: Effort) -> i32 {
    if opt.price_type == OptimalPrice::Predefined {
        return weight(length, effort) as i32;
    }
    if length == MAX_BLOCK_SIZE as u32 {
        return BITCOST_MULTIPLIER as i32 + lit_length_price(length - 1, opt, effort);
    }
    let symbol = literal_length_code(length);
    let bits = SequenceAlphabet::LiteralLength
        .extra_bits(symbol)
        .expect("representable literal length");
    (u32::from(bits) * BITCOST_MULTIPLIER + opt.literal_length_base_price
        - weight(opt.literal_length_frequency[usize::from(symbol)], effort)) as i32
}

fn match_price(candidate: MatchCandidate, opt: &OptimalState, effort: Effort) -> i32 {
    let offset_code = candidate.offset_base.ilog2();
    let length_base = candidate.length - MIN_MATCH;
    if opt.price_type == OptimalPrice::Predefined {
        return (weight(length_base, effort) + (16 + offset_code) * BITCOST_MULTIPLIER) as i32;
    }
    let symbol = match_length_code(length_base);
    let bits = SequenceAlphabet::MatchLength
        .extra_bits(symbol)
        .expect("representable match length");
    let mut price = offset_code * BITCOST_MULTIPLIER + opt.offset_base_price
        - weight(opt.offset_frequency[offset_code as usize], effort);
    if effort == Effort::Approximate && offset_code >= 20 {
        price += (offset_code - 19) * 2 * BITCOST_MULTIPLIER;
    }
    price += u32::from(bits) * BITCOST_MULTIPLIER + opt.match_length_base_price
        - weight(opt.match_length_frequency[usize::from(symbol)], effort);
    (price + BITCOST_MULTIPLIER / 5) as i32
}

fn update_stats(opt: &mut OptimalState, literals: &[u8], candidate: MatchCandidate) {
    if compressed_literals(opt) {
        let frequencies = opt
            .literal_frequency
            .as_deref_mut()
            .expect("compressed literals have initialized frequencies");
        for &byte in literals {
            frequencies[usize::from(byte)] += LITFREQ_ADD;
        }
        opt.literal_sum += literals.len() as u32 * LITFREQ_ADD;
    }
    opt.literal_length_frequency[usize::from(literal_length_code(literals.len() as u32))] += 1;
    opt.literal_length_sum += 1;
    opt.offset_frequency[candidate.offset_base.ilog2() as usize] += 1;
    opt.offset_sum += 1;
    opt.match_length_frequency[usize::from(match_length_code(candidate.length - MIN_MATCH))] += 1;
    opt.match_length_sum += 1;
}

fn prefix_slice(window: &Window, start: u32, end: u32) -> &[u8] {
    let origin = window.next_index - window.prefix.len() as u64;
    &window.prefix[(u64::from(start) - origin) as usize..(u64::from(end) - origin) as usize]
}

struct MatchBytes<'a> {
    first: &'a [u8],
    second: &'a [u8],
}

impl MatchBytes<'_> {
    fn length(&self, input: &[u8], common: usize) -> usize {
        if common < self.first.len() {
            common + count_2segments(&input[common..], &self.first[common..], self.second)
        } else {
            common + count(&input[common..], &self.second[common - self.first.len()..])
        }
    }

    fn byte(&self, at: usize) -> u8 {
        if at < self.first.len() {
            self.first[at]
        } else {
            self.second[at - self.first.len()]
        }
    }

    fn starts_with_min_match(&self, input: &[u8], min_match: usize) -> bool {
        self.first.starts_with(&input[..min_match])
    }
}

fn window_match(window: &Window, index: u32, end: u32) -> MatchBytes<'_> {
    let boundary = window.dictionary_limit;
    if index < boundary {
        let remaining = (boundary - index) as usize;
        MatchBytes {
            first: &window.external_dictionary[window.external_dictionary.len() - remaining..],
            second: prefix_slice(window, boundary, end),
        }
    } else {
        MatchBytes {
            first: prefix_slice(window, index, end),
            second: &[],
        }
    }
}

struct AttachedDictionary<'a> {
    state: &'a MatchState,
    end: u32,
    prefix_boundary: u32,
}

impl<'a> AttachedDictionary<'a> {
    fn new(state: &'a MatchState, prefix_boundary: u32) -> Self {
        Self {
            state,
            end: state.window.next_index as u32,
            prefix_boundary,
        }
    }

    fn to_prefix_index(&self, index: u32) -> u32 {
        self.prefix_boundary - (self.end - index)
    }

    fn match_bytes(&self, index: u32, prefix: &'a [u8]) -> MatchBytes<'a> {
        MatchBytes {
            first: prefix_slice(&self.state.window, index, self.end),
            second: prefix,
        }
    }
}

fn insert_and_find_first_index_hash3(
    ms: &mut MatchState,
    next_to_update3: &mut u32,
    current: u32,
    end: u32,
) -> u32 {
    let hash_log = ms.hash_log3;
    for index in (*next_to_update3).max(ms.window.dictionary_limit)..current {
        let hash = hash3_bytes(prefix_slice(&ms.window, index, end), hash_log);
        ms.hash_table3[hash] = index;
    }
    *next_to_update3 = current;
    ms.hash_table3[hash3_bytes(prefix_slice(&ms.window, current, end), hash_log)]
}

fn tree_mask(ms: &MatchState) -> u32 {
    (1 << (ms.parameters.chain_log - 1)) - 1
}

fn walk_tree(
    ms: &mut MatchState,
    current: u32,
    end: u32,
    low: u32,
    hash_length: u32,
    mut observe: impl FnMut(u32, usize) -> bool,
) -> u32 {
    let input = prefix_slice(&ms.window, current, end);
    let hash = hash_bytes(input, ms.parameters.hash_log, hash_length);
    let mut candidate = std::mem::replace(&mut ms.hash_table[hash], current);
    let mask = tree_mask(ms);
    let tree_low = current.saturating_sub(mask);
    let mut link = [
        Some(2 * (current & mask) as usize),
        Some(2 * (current & mask) as usize + 1),
    ];
    let mut common = [0; 2];
    let mut remaining = 1u32 << ms.parameters.search_log;

    while remaining != 0 && candidate >= low {
        debug_assert!(candidate < current);
        let other = window_match(&ms.window, candidate, end);
        let length = other.length(input, common[0].min(common[1]));
        if observe(candidate, length) || length == input.len() {
            // Equal suffixes cannot be ordered. An unbeatable prefix match
            // also makes a search of the attached dictionary unnecessary.
            remaining = 0;
            break;
        }
        let side = usize::from(other.byte(length) >= input[length]);
        ms.chain_table[link[side].expect("live insertion link")] = candidate;
        if candidate <= tree_low {
            link[side] = None;
            break;
        }
        common[side] = length;
        let child = 2 * (candidate & mask) as usize + (1 - side);
        link[side] = Some(child);
        candidate = ms.chain_table[child];
        remaining -= 1;
    }
    for slot in link.into_iter().flatten() {
        ms.chain_table[slot] = 0;
    }
    remaining
}

fn insert_bt1(ms: &mut MatchState, current: u32, end: u32, target: u32, hash_length: u32) -> u32 {
    let low = ms
        .get_lowest_match_index(target, ms.parameters.window_log)
        .max(1);
    let mut best = HASH_READ_SIZE;
    let mut match_end = current + HASH_READ_SIZE as u32 + 1;
    walk_tree(ms, current, end, low, hash_length, |index, length| {
        if length > best {
            best = length;
            match_end = match_end.max(index + length as u32);
        }
        false
    });
    (best.saturating_sub(384).min(192) as u32).max(match_end - current - HASH_READ_SIZE as u32)
}

fn update_tree_internal(ms: &mut MatchState, target: u32, end: u32, hash_length: u32) {
    let mut index = ms.next_to_update.max(ms.window.dictionary_limit);
    while index < target {
        index += insert_bt1(ms, index, end, target, hash_length);
    }
    ms.next_to_update = target;
}

/// Preload the sorted tree up to `target` (exclusive) using registered prefix bytes.
pub(super) fn update_tree(ms: &mut MatchState, target: u32, end: u32) {
    debug_assert!(end - target >= HASH_READ_SIZE as u32);
    debug_assert!(!ms.window.has_ext_dict());
    update_tree_internal(ms, target, end, ms.parameters.min_match);
}

struct MatchFinder {
    mode: DictionaryMode,
    end: u32,
    hash_length: u32,
    min_match: usize,
    sufficient_length: usize,
    next_to_update3: u32,
}

struct OptLdm<'a> {
    store: &'a RawSequenceStore,
    position: usize,
    position_in_sequence: usize,
    candidate: Option<(std::ops::Range<usize>, u32)>,
}

impl<'a> OptLdm<'a> {
    fn new(store: &'a RawSequenceStore, block_size: usize) -> Self {
        let mut ldm = Self {
            store,
            position: store.position,
            position_in_sequence: store.position_in_sequence,
            candidate: None,
        };
        ldm.next_match(0, block_size);
        ldm
    }

    fn skip_raw_sequence_bytes(&mut self, bytes: usize) {
        let mut remaining = self.position_in_sequence + bytes;
        while let Some(sequence) = self.store.sequences.get(self.position) {
            if remaining == 0 {
                break;
            }
            let length = sequence.literal_length as usize + sequence.match_length as usize;
            if remaining < length {
                self.position_in_sequence = remaining;
                return;
            }
            remaining -= length;
            self.position += 1;
        }
        self.position_in_sequence = 0;
    }

    fn next_match(&mut self, position: usize, remaining: usize) {
        self.candidate = None;
        let Some(sequence) = self.store.sequences.get(self.position) else {
            return;
        };
        let literals = sequence.literal_length as usize;
        let literals_left = literals.saturating_sub(self.position_in_sequence);
        if literals_left >= remaining {
            self.skip_raw_sequence_bytes(remaining);
            return;
        }
        let match_left =
            sequence.match_length as usize - self.position_in_sequence.saturating_sub(literals);
        let consumed = (literals_left + match_left).min(remaining);
        self.candidate = Some((
            position + literals_left..position + consumed,
            sequence.offset,
        ));
        self.skip_raw_sequence_bytes(consumed);
    }

    fn maybe_add_match(
        &self,
        matches: &mut Vec<MatchCandidate>,
        position: usize,
        min_match: usize,
    ) {
        let Some((range, offset)) = &self.candidate else {
            return;
        };
        if !range.contains(&position) {
            return;
        }
        let length = range.end - position;
        if length >= min_match
            && matches.len() < OPT_NUM
            && matches
                .last()
                .is_none_or(|last| length > last.length as usize)
        {
            matches.push(MatchCandidate {
                offset_base: offset_to_offbase(*offset),
                length: length as u32,
            });
        }
    }

    fn process_candidate(
        &mut self,
        matches: &mut Vec<MatchCandidate>,
        position: usize,
        remaining: usize,
        min_match: usize,
    ) {
        if self.position >= self.store.sequences.len() {
            return;
        }
        if let Some((range, _)) = &self.candidate {
            if position >= range.end {
                self.skip_raw_sequence_bytes(position - range.end);
                self.next_match(position, remaining);
            }
        }
        self.maybe_add_match(matches, position, min_match);
    }
}

const UNREACHED: OptimalPosition = OptimalPosition {
    price: MAX_PRICE,
    offset: 0,
    match_length: 0,
    literal_length: 1,
    repeat_offsets: [0; super::REPEAT_OFFSET_COUNT],
};

fn priced_match(offset: u32, length: usize, price: i32) -> OptimalPosition {
    OptimalPosition {
        price,
        offset,
        match_length: length as u32,
        literal_length: 0,
        ..UNREACHED
    }
}

fn literal_length_increment(length: u32, opt: &OptimalState, effort: Effort) -> i32 {
    lit_length_price(length, opt, effort) - lit_length_price(length - 1, opt, effort)
}

#[derive(Clone, Copy)]
struct ParseBlock<'a> {
    src: &'a [u8],
    start: u32,
    end: u32,
    mode: DictionaryMode,
    effort: Effort,
}

fn parse_optimal_block(
    ms: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    opt: &mut OptimalState,
    block: ParseBlock<'_>,
) -> Result<usize> {
    let ParseBlock {
        src,
        start,
        end,
        mode,
        effort,
    } = block;
    let ldm_store = ms.ldm_sequences.clone();
    let empty_ldm = super::EMPTY_RAW_SEQUENCE_STORE;
    let mut ldm = OptLdm::new(ldm_store.as_deref().unwrap_or(&empty_ldm), src.len());
    let mut finder = MatchFinder::select(ms, mode, end);
    rescale_freqs(opt, src, effort)?;
    if src.len() <= HASH_READ_SIZE {
        return Ok(src.len());
    }
    if opt.prices.len() < OPT_SIZE {
        opt.prices.try_reserve_exact(OPT_SIZE - opt.prices.len())?;
        opt.prices.resize(OPT_SIZE, UNREACHED);
    }
    opt.matches.clear();
    opt.matches.try_reserve_exact(OPT_NUM + 1)?;

    let search_limit = src.len() - HASH_READ_SIZE;
    let min_match = finder.min_match;
    let mut pos = usize::from(start == ms.window.dictionary_limit);
    let mut anchor = 0;
    while pos < search_limit {
        let literal_length = (pos - anchor) as u32;
        finder.get_all_matches(
            ms,
            start + pos as u32,
            *reps,
            literal_length == 0,
            &mut opt.matches,
        );
        ldm.process_candidate(&mut opt.matches, pos, src.len() - pos, min_match);
        let Some(&longest) = opt.matches.last() else {
            pos += 1;
            continue;
        };
        opt.prices[0] = OptimalPosition {
            price: lit_length_price(literal_length, opt, effort),
            literal_length,
            repeat_offsets: *reps,
            ..UNREACHED
        };

        let (last_pos, last_stretch) = if longest.length as usize > finder.sufficient_length {
            (
                longest.length as usize,
                priced_match(longest.offset_base, longest.length as usize, 0),
            )
        } else {
            let mut horizon = longest.length as usize;
            for entry in &mut opt.prices[1..min_match] {
                *entry = UNREACHED;
            }
            let empty_literal_price = lit_length_price(0, opt, effort);
            let mut length = min_match;
            for &candidate in &opt.matches {
                while length <= candidate.length as usize {
                    let price = opt.prices[0].price
                        + empty_literal_price
                        + match_price(
                            MatchCandidate {
                                length: length as u32,
                                ..candidate
                            },
                            opt,
                            effort,
                        );
                    opt.prices[length] = priced_match(candidate.offset_base, length, price);
                    length += 1;
                }
            }
            opt.prices[horizon + 1] = UNREACHED;

            let mut relative = 0;
            let mut forced_match = None;
            while relative < horizon {
                relative += 1;
                let at = pos + relative;
                let previous = opt.prices[relative - 1];
                let litlen = previous.literal_length + 1;
                let price = previous.price
                    + raw_literals_cost(&src[at - 1..at], opt, effort)
                    + literal_length_increment(litlen, opt, effort);
                let displaced = opt.prices[relative];
                if price <= displaced.price {
                    opt.prices[relative] = OptimalPosition {
                        price,
                        literal_length: litlen,
                        ..previous
                    };
                    if effort == Effort::Ultra && displaced.literal_length == 0 && at < src.len() {
                        let first_literal = literal_length_increment(1, opt, effort);
                        if first_literal < 0 {
                            let literal = raw_literals_cost(&src[at..at + 1], opt, effort);
                            let after_match = displaced.price + literal + first_literal;
                            let after_literals =
                                price + literal + literal_length_increment(litlen + 1, opt, effort);
                            if after_match < after_literals
                                && after_match < opt.prices[relative + 1].price
                            {
                                let predecessor =
                                    opt.prices[relative - displaced.match_length as usize];
                                opt.prices[relative + 1] = OptimalPosition {
                                    price: after_match,
                                    literal_length: 1,
                                    repeat_offsets: new_rep(
                                        predecessor.repeat_offsets,
                                        displaced.offset,
                                        predecessor.literal_length == 0,
                                    ),
                                    ..displaced
                                };
                                horizon = horizon.max(relative + 1);
                            }
                        }
                    }
                }

                let mut selected = opt.prices[relative];
                if selected.literal_length == 0 {
                    let predecessor = opt.prices[relative - selected.match_length as usize];
                    selected.repeat_offsets = new_rep(
                        predecessor.repeat_offsets,
                        selected.offset,
                        predecessor.literal_length == 0,
                    );
                    opt.prices[relative].repeat_offsets = selected.repeat_offsets;
                }
                if at > search_limit {
                    continue;
                }
                if relative == horizon {
                    break;
                }
                if effort == Effort::Approximate
                    && opt.prices[relative + 1].price
                        <= selected.price + (BITCOST_MULTIPLIER / 2) as i32
                {
                    continue;
                }

                finder.get_all_matches(
                    ms,
                    start + at as u32,
                    selected.repeat_offsets,
                    selected.literal_length == 0,
                    &mut opt.matches,
                );
                ldm.process_candidate(&mut opt.matches, at, src.len() - at, min_match);
                let Some(&longest) = opt.matches.last() else {
                    continue;
                };
                let length = longest.length as usize;
                if length > finder.sufficient_length
                    || relative + length >= OPT_NUM
                    || at + length >= src.len()
                {
                    forced_match = Some((
                        relative + length,
                        priced_match(longest.offset_base, length, 0),
                    ));
                    break;
                }

                let base_price = selected.price + empty_literal_price;
                let mut first_length = min_match;
                for &candidate in &opt.matches {
                    let last_length = candidate.length as usize;
                    for length in (first_length..=last_length).rev() {
                        let destination = relative + length;
                        let price = base_price
                            + match_price(
                                MatchCandidate {
                                    length: length as u32,
                                    ..candidate
                                },
                                opt,
                                effort,
                            );
                        if destination > horizon || price < opt.prices[destination].price {
                            if destination > horizon {
                                opt.prices[horizon + 1..=destination].fill(UNREACHED);
                                horizon = destination;
                            }
                            opt.prices[destination] =
                                priced_match(candidate.offset_base, length, price);
                        } else if effort == Effort::Approximate {
                            break;
                        }
                    }
                    first_length = last_length + 1;
                }
                opt.prices[horizon + 1] = UNREACHED;
            }
            forced_match.unwrap_or((horizon, opt.prices[horizon]))
        };

        if last_stretch.match_length == 0 {
            pos += last_pos;
            continue;
        }

        let mut cursor = last_pos - last_stretch.match_length as usize;
        *reps = if last_stretch.literal_length == 0 {
            let before_match = opt.prices[cursor];
            new_rep(
                before_match.repeat_offsets,
                last_stretch.offset,
                before_match.literal_length == 0,
            )
        } else {
            cursor -= last_stretch.literal_length as usize;
            last_stretch.repeat_offsets
        };

        // Walk match-then-literal stretches backward; write literal-then-match
        // sequences in the same workspace above the unread predecessors.
        let path_end = cursor + 2;
        let mut path_start = path_end;
        opt.prices[path_end] = last_stretch;
        loop {
            let predecessor = opt.prices[cursor];
            opt.prices[path_start].literal_length = predecessor.literal_length;
            if predecessor.match_length == 0 {
                break;
            }
            path_start -= 1;
            opt.prices[path_start] = predecessor;
            cursor -= (predecessor.literal_length + predecessor.match_length) as usize;
        }

        for index in path_start..=path_end {
            let sequence = opt.prices[index];
            let literals_end = anchor + sequence.literal_length as usize;
            let literals = &src[anchor..literals_end];
            update_stats(
                opt,
                literals,
                MatchCandidate {
                    offset_base: sequence.offset,
                    length: sequence.match_length,
                },
            );
            store.store_seq(literals, sequence.offset, sequence.match_length as usize)?;
            anchor = literals_end + sequence.match_length as usize;
        }
        // Trailing literals from the winning stretch are not emitted here:
        // the next search starts at the end of the last stored match.
        pos = anchor;
        set_base_prices(opt, effort);
    }
    Ok(src.len() - anchor)
}

fn check_match_tables(ms: &MatchState) -> Result<()> {
    let hash_size = 1usize.checked_shl(ms.parameters.hash_log);
    let chain_size = 1usize.checked_shl(ms.parameters.chain_log);
    if ms.parameters.hash_log == 0
        || ms.parameters.chain_log == 0
        || hash_size.is_none_or(|size| ms.hash_table.len() < size)
        || chain_size.is_none_or(|size| ms.chain_table.len() < size)
    {
        return Err(CodecError::WorkspaceTooSmall);
    }
    Ok(())
}

fn compress_block_opt_generic(
    ms: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    block: ParseBlock<'_>,
) -> Result<usize> {
    // Keep the search tables and the price workspace separately borrowable.
    let mut opt = ms.optimal.take().ok_or(CodecError::MissingInitialization)?;
    let result = parse_optimal_block(ms, store, reps, &mut opt, block);
    ms.optimal = Some(opt);
    result
}

fn init_stats_ultra(
    ms: &mut MatchState,
    store: &mut SequenceStore,
    reps: Repcodes,
    block: &mut ParseBlock<'_>,
) -> Result<()> {
    let size = block.src.len() as u32;
    let new_end = block
        .end
        .checked_add(size)
        .ok_or(CodecError::FrameIndexTooLarge)?;
    let mut local_reps = reps;
    compress_block_opt_generic(ms, store, &mut local_reps, *block)?;
    reset_seq_store(store);

    // Move the logical prefix, not its bytes: all first-pass tree entries are
    // now older than the lowest valid index, but the prices remain trained.
    block.end = new_end;
    block.start += size;
    ms.window.next_index += u64::from(size);
    ms.window.dictionary_limit = block.start;
    ms.window.low_limit = block.start;
    ms.next_to_update = block.start;
    Ok(())
}

/// Parse a block at its logical window position, even when the registered
/// prefix already contains more input after the block.
pub(super) fn compress_block_at(
    ms: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    src: &[u8],
    start: u32,
    strategy: Strategy,
    mode: DictionaryMode,
) -> Result<usize> {
    if src.len() > MAX_BLOCK_SIZE {
        return Err(CodecError::WrongSourceSize);
    }
    let end = start
        .checked_add(src.len() as u32)
        .ok_or(CodecError::FrameIndexTooLarge)?;
    let prefix_origin = ms.window.next_index - ms.window.prefix.len() as u64;
    if start < ms.window.dictionary_limit
        || u64::from(start) < prefix_origin
        || u64::from(end) > ms.window.next_index
        || prefix_slice(&ms.window, start, end) != src
    {
        return Err(CodecError::WrongSourceBuffer);
    }
    if mode == DictionaryMode::DedicatedSearch || mode != ms.dict_mode() {
        return Err(CodecError::UnsupportedParameterCombination);
    }
    let effort = match strategy {
        Strategy::BtOpt => Effort::Approximate,
        Strategy::BtUltra | Strategy::BtUltra2 => Effort::Ultra,
        _ => return Err(CodecError::UnsupportedParameter),
    };
    if src.len() > HASH_READ_SIZE {
        check_match_tables(ms)?;
        if ms.parameters.min_match == 3
            && (ms.hash_log3 == 0
                || 1usize
                    .checked_shl(ms.hash_log3)
                    .is_none_or(|size| ms.hash_table3.len() < size))
        {
            return Err(CodecError::WorkspaceTooSmall);
        }
        if let Some(dict) = ms
            .dictionary_match_state
            .as_deref()
            .filter(|_| mode == DictionaryMode::Attached)
        {
            check_match_tables(dict)?;
            let dict_end = u32::try_from(dict.window.next_index)
                .map_err(|_| CodecError::FrameIndexTooLarge)?;
            if ms.get_lowest_match_index(end, ms.parameters.window_log)
                != ms.window.dictionary_limit
                || dict_end - dict.window.low_limit > ms.window.dictionary_limit
            {
                return Err(CodecError::WrongStage);
            }
        }
    }

    let mut block = ParseBlock {
        src,
        start,
        end,
        mode,
        effort,
    };
    if strategy == Strategy::BtUltra2
        && mode == DictionaryMode::None
        && ms
            .optimal
            .as_ref()
            .is_some_and(|opt| opt.literal_length_sum == 0)
        && store.sequences.is_empty()
        && ms.window.dictionary_limit == ms.window.low_limit
        && start == ms.window.dictionary_limit
        && src.len() > PREDEF_THRESHOLD
    {
        init_stats_ultra(ms, store, *reps, &mut block)?;
    }
    compress_block_opt_generic(ms, store, reps, block)
}

// Each callback takes the latest registered block. The encoder can instead
// pass an explicit index to compress_block_at when it registers a full segment.
fn compress_latest_block(
    ms: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    src: &[u8],
    strategy: Strategy,
    mode: DictionaryMode,
) -> Result<usize> {
    let start = ms
        .window
        .next_index
        .checked_sub(src.len() as u64)
        .and_then(|start| u32::try_from(start).ok())
        .ok_or(CodecError::FrameIndexTooLarge)?;
    compress_block_at(ms, store, reps, src, start, strategy, mode)
}

macro_rules! block_compressors {
        ($($name:ident: $strategy:ident, $mode:ident;)*) => {
            $(
                pub(super) fn $name(
                    ms: &mut MatchState, store: &mut SequenceStore, reps: &mut Repcodes, src: &[u8],
                ) -> Result<usize> {
                    compress_latest_block(ms, store, reps, src, Strategy::$strategy, DictionaryMode::$mode)
                }
            )*
        };
    }

block_compressors! {
    compress_block_btopt: BtOpt, None;
    compress_block_btopt_ext_dict: BtOpt, External;
    compress_block_btopt_dict_match_state: BtOpt, Attached;
    compress_block_btultra: BtUltra, None;
    compress_block_btultra_ext_dict: BtUltra, External;
    compress_block_btultra_dict_match_state: BtUltra, Attached;
    compress_block_btultra2: BtUltra2, None;
}

pub(super) fn select_block_compressor(
    strategy: Strategy,
    mode: DictionaryMode,
) -> Option<BlockCompressor> {
    Some(match (strategy, mode) {
        (Strategy::BtOpt, DictionaryMode::None) => compress_block_btopt,
        (Strategy::BtOpt, DictionaryMode::External) => compress_block_btopt_ext_dict,
        (Strategy::BtOpt, DictionaryMode::Attached) => compress_block_btopt_dict_match_state,
        (Strategy::BtUltra, DictionaryMode::None) => compress_block_btultra,
        (Strategy::BtUltra2, DictionaryMode::None) => compress_block_btultra2,
        (Strategy::BtUltra | Strategy::BtUltra2, DictionaryMode::External) => {
            compress_block_btultra_ext_dict
        }
        (Strategy::BtUltra | Strategy::BtUltra2, DictionaryMode::Attached) => {
            compress_block_btultra_dict_match_state
        }
        _ => return None,
    })
}

impl MatchFinder {
    fn select(ms: &MatchState, mode: DictionaryMode, end: u32) -> Self {
        Self {
            mode,
            end,
            hash_length: ms.parameters.min_match.clamp(3, 6),
            min_match: if ms.parameters.min_match == 3 { 3 } else { 4 },
            sufficient_length: (ms.parameters.target_length as usize).min(OPT_NUM - 1),
            next_to_update3: ms.next_to_update,
        }
    }

    fn get_all_matches(
        &mut self,
        ms: &mut MatchState,
        current: u32,
        reps: Repcodes,
        zero_literals: bool,
        matches: &mut Vec<MatchCandidate>,
    ) {
        matches.clear();
        if current < ms.next_to_update {
            return; // A previous match skipped this position.
        }
        update_tree_internal(ms, current, self.end, self.hash_length);
        self.insert_and_get_all_matches(ms, current, reps, zero_literals, matches);
    }

    fn insert_and_get_all_matches(
        &mut self,
        ms: &mut MatchState,
        current: u32,
        reps: Repcodes,
        zero_literals: bool,
        matches: &mut Vec<MatchCandidate>,
    ) {
        let window_low = ms.get_lowest_match_index(current, ms.parameters.window_log);
        let match_low = window_low.max(1);
        let input = prefix_slice(&ms.window, current, self.end);
        let boundary = ms.window.dictionary_limit;
        let attached = (self.mode == DictionaryMode::Attached).then(|| {
            AttachedDictionary::new(
                ms.dictionary_match_state
                    .as_deref()
                    .expect("attached dictionary"),
                window_low,
            )
        });
        let mut best = self.min_match - 1;

        let first = usize::from(zero_literals);
        for (code, offset) in reps
            .into_iter()
            .chain([reps[0].wrapping_sub(1)])
            .skip(first)
            .take(reps.len())
            .enumerate()
        {
            let Some(index) = current.checked_sub(offset).filter(|&i| i < current) else {
                continue;
            };
            let other = if index >= boundary && index >= window_low {
                window_match(&ms.window, index, self.end)
            } else if index < boundary && super::index_overlap_check(boundary, index) {
                match (&attached, self.mode) {
                    (Some(dict), _) if index < window_low => {
                        let distance = window_low - index;
                        if distance > dict.end - dict.state.window.low_limit {
                            continue;
                        }
                        dict.match_bytes(
                            dict.end - distance,
                            prefix_slice(&ms.window, boundary, self.end),
                        )
                    }
                    (_, DictionaryMode::External) if index >= window_low => {
                        window_match(&ms.window, index, self.end)
                    }
                    _ => continue,
                }
            } else {
                continue;
            };
            if other.starts_with_min_match(input, self.min_match) {
                let length = other.length(input, self.min_match);
                if length > best {
                    best = length;
                    matches.push(MatchCandidate {
                        offset_base: code as u32 + 1,
                        length: length as u32,
                    });
                    if length > self.sufficient_length || length == input.len() {
                        return;
                    }
                }
            }
        }

        if self.hash_length == 3 && best < 3 {
            let index =
                insert_and_find_first_index_hash3(ms, &mut self.next_to_update3, current, self.end);
            if (match_low..current).contains(&index) && current - index < 1 << 18 {
                let input = prefix_slice(&ms.window, current, self.end);
                let length = window_match(&ms.window, index, self.end).length(input, 0);
                if length >= 3 {
                    best = length;
                    matches.push(MatchCandidate {
                        offset_base: offset_to_offbase(current - index),
                        length: length as u32,
                    });
                    if length > self.sufficient_length || length == input.len() {
                        ms.next_to_update = current + 1;
                        return;
                    }
                }
            }
        }

        let mut match_end = current + HASH_READ_SIZE as u32 + 1;
        let mut record = |index, length| {
            if length <= best {
                return false;
            }
            best = length;
            match_end = match_end.max(index + length as u32);
            matches.push(MatchCandidate {
                offset_base: offset_to_offbase(current - index),
                length: length as u32,
            });
            length > OPT_NUM
        };
        let budget = walk_tree(
            ms,
            current,
            self.end,
            match_low,
            self.hash_length,
            &mut record,
        );
        if let Some(dict) = ms
            .dictionary_match_state
            .as_deref()
            .filter(|_| self.mode == DictionaryMode::Attached && budget != 0)
        {
            let dict = AttachedDictionary::new(dict, window_low);
            let input = prefix_slice(&ms.window, current, self.end);
            let prefix = prefix_slice(&ms.window, boundary, self.end);
            let hash = hash_bytes(input, dict.state.parameters.hash_log, self.hash_length);
            let mask = tree_mask(dict.state);
            let low = dict.state.window.low_limit;
            let tree_low = low.max(dict.end.saturating_sub(mask));
            let mut index = dict.state.hash_table[hash];
            let mut common = [0; 2];
            for _ in 0..budget {
                if index <= low {
                    break;
                }
                let other = dict.match_bytes(index, prefix);
                let length = other.length(input, common[0].min(common[1]));
                if record(dict.to_prefix_index(index), length)
                    || length == input.len()
                    || index <= tree_low
                {
                    break;
                }
                let side = usize::from(other.byte(length) >= input[length]);
                common[side] = length;
                index = dict.state.chain_table[2 * (index & mask) as usize + (1 - side)];
            }
        }
        ms.next_to_update = match_end - HASH_READ_SIZE as u32;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use zstd_core::{fse, huffman};

    use super::{
        super::{
            CompressionEntropyTables, CompressionParameters, RawSequence, INITIAL_REPEAT_OFFSETS,
            ROW_HASH_CACHE_SIZE, WINDOW_START_INDEX,
        },
        *,
    };

    fn match_state(min_match: u32) -> MatchState {
        MatchState {
            window: Window::default(),
            loaded_dictionary_end: None,
            next_to_update: WINDOW_START_INDEX,
            hash_log3: 8,
            row_hash_log: 0,
            tags: vec![],
            hash_cache: [0; ROW_HASH_CACHE_SIZE],
            hash_salt: 0,
            hash_salt_entropy: 0,
            hash_table: vec![0; 1 << 8],
            hash_table3: vec![0; 1 << 8],
            chain_table: vec![0; 1 << 9],
            force_non_contiguous: false,
            dedicated_dictionary_search: false,
            optimal: Some(Box::new(OptimalState {
                literal_frequency: None,
                literal_length_frequency: [0; 36],
                match_length_frequency: [0; 53],
                offset_frequency: [0; 32],
                matches: Vec::new(),
                prices: Vec::new(),
                literal_sum: 0,
                literal_length_sum: 0,
                match_length_sum: 0,
                offset_sum: 0,
                literal_base_price: 0,
                literal_length_base_price: 0,
                match_length_base_price: 0,
                offset_base_price: 0,
                price_type: OptimalPrice::Dynamic,
                symbol_costs: None,
                literal_compression: ParameterSwitch::Enable,
            })),
            dictionary_match_state: None,
            parameters: CompressionParameters {
                window_log: 12,
                chain_log: 9,
                hash_log: 8,
                search_log: 4,
                min_match,
                target_length: 64,
                strategy: Strategy::BtOpt,
            },
            ldm_sequences: None,
            prefetch_dictionary_tables: false,
            lazy_skipping: false,
        }
    }

    fn sequence_store() -> SequenceStore {
        SequenceStore {
            max_sequences: MAX_BLOCK_SIZE / MIN_MATCH as usize,
            max_literals: MAX_BLOCK_SIZE,
            ..SequenceStore::default()
        }
    }

    #[test]
    fn first_block_uses_dictionary_costs_even_for_short_input() {
        let mut ms = match_state(4);
        let opt = ms.optimal.as_deref_mut().unwrap();
        let mut entropy = CompressionEntropyTables::default();
        entropy.huffman.table =
            RepeatTable::Valid(huffman::EncodeTable::from_counts(&[1; 256], 11).unwrap());
        let table = fse::EncodeTable::from_counts(&fse::NormalizedCounts {
            table_log: 5,
            counts: vec![0, 12, 20],
        })
        .unwrap();
        entropy.fse.offset = FseEncodingTable::Check(table.clone());
        entropy.fse.literal_length = FseEncodingTable::Check(table.clone());
        entropy.fse.match_length = FseEncodingTable::Check(table);
        opt.symbol_costs = Some(Arc::new(entropy));
        rescale_freqs(opt, b"abc", Effort::Ultra).unwrap();
        assert_eq!(opt.price_type, OptimalPrice::Dynamic);
        assert_eq!(opt.literal_sum, 2048);
        assert_eq!(&opt.offset_frequency[..4], &[16, 256, 512, 16]);
        assert_eq!(
            raw_literals_cost(b"aa", opt, Effort::Ultra),
            2 * 8 * 256 - 64
        );
    }

    #[test]
    fn tree_lookup_finds_short_matches_and_skips_revisiting_positions() {
        let mut ms = match_state(3);
        let src = b"abcdefghiabcX0123456789";
        ms.window.update(src, true, None).unwrap();
        let start = WINDOW_START_INDEX;
        let mut finder = MatchFinder::select(&ms, DictionaryMode::None, start + src.len() as u32);
        let mut matches = Vec::new();
        finder.get_all_matches(
            &mut ms,
            start + 9,
            INITIAL_REPEAT_OFFSETS,
            false,
            &mut matches,
        );
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].length, 3);
        assert_eq!(matches[0].offset_base, offset_to_offbase(9));
        finder.get_all_matches(
            &mut ms,
            start + 9,
            INITIAL_REPEAT_OFFSETS,
            false,
            &mut matches,
        );
        assert!(matches.is_empty());
    }

    #[test]
    fn lookahead_emits_sequences_and_leaves_the_literal_tail() {
        let src = b"abcdefghijklmn?abcdefghijklmnr/qrstuvwxyz";
        for strategy in [Strategy::BtOpt, Strategy::BtUltra] {
            let mut ms = match_state(4);
            ms.window
                .update(&[src.as_slice(), b"future input"].concat(), true, None)
                .unwrap();
            let mut store = sequence_store();
            let mut reps = INITIAL_REPEAT_OFFSETS;
            let trailing = compress_block_at(
                &mut ms,
                &mut store,
                &mut reps,
                src,
                WINDOW_START_INDEX,
                strategy,
                DictionaryMode::None,
            )
            .unwrap();
            assert_eq!(trailing, src.len() - 29);
            assert_eq!(store.literals, &src[..15]);
            assert_eq!(store.sequences.len(), 1);
            assert_eq!(store.sequences[0].offset_base, offset_to_offbase(15));
            assert_eq!(store.sequence_length(0).unwrap().match_length, 14);
            assert_eq!(reps, [15, 1, 4]);
        }
    }

    #[test]
    fn matches_cross_both_dictionary_boundaries() {
        let dictionary = b"----0123456789";
        let src = b"012345678901234567890123456789";
        let mut prepared = match_state(4);
        prepared.window.update(dictionary, true, None).unwrap();
        let end = prepared.window.next_index as u32;
        update_tree(&mut prepared, end - HASH_READ_SIZE as u32, end);

        let mut attached = match_state(4);
        attached.window.next_index = u64::from(end);
        attached.window.clear();
        attached.window.update(src, true, None).unwrap();
        attached.loaded_dictionary_end = Some(end);
        attached.dictionary_match_state = Some(Arc::new(prepared));
        attached.parameters.target_length = 16;

        let mut external = match_state(4);
        external.window.update(dictionary, true, None).unwrap();
        update_tree(&mut external, end - HASH_READ_SIZE as u32, end);
        external.next_to_update = end;
        external.window.update(src, false, None).unwrap();
        external.loaded_dictionary_end = Some(end);
        external.parameters.target_length = 16;

        for (mut ms, mode) in [
            (attached, DictionaryMode::Attached),
            (external, DictionaryMode::External),
        ] {
            let mut store = sequence_store();
            let mut reps = INITIAL_REPEAT_OFFSETS;
            let compressor = select_block_compressor(Strategy::BtUltra2, mode).unwrap();
            assert_eq!(compressor(&mut ms, &mut store, &mut reps, src).unwrap(), 0);
            assert_eq!(store.literals, b"0");
            assert_eq!(store.sequences.len(), 1);
            assert_eq!(store.sequences[0].offset_base, offset_to_offbase(10));
            assert_eq!(store.sequence_length(0).unwrap().match_length, 29);
            assert_eq!(reps, [10, 1, 4]);
            assert_eq!(ms.window.dictionary_limit, end);
        }
    }

    #[test]
    fn ultra2_trains_once_and_does_not_commit_first_pass_sequences() {
        let src = b"abcdefgh".repeat(12);
        let mut ms = match_state(4);
        ms.window.update(&src, true, None).unwrap();
        let mut store = sequence_store();
        let mut reps = INITIAL_REPEAT_OFFSETS;
        assert_eq!(
            compress_block_btultra2(&mut ms, &mut store, &mut reps, &src).unwrap(),
            0
        );
        assert_eq!(
            ms.window.dictionary_limit,
            WINDOW_START_INDEX + src.len() as u32
        );
        assert_eq!(ms.optimal.as_ref().unwrap().literal_length_sum, 42);
        assert_eq!(store.literals, b"abcdefgh");
        assert_eq!(store.sequences.len(), 1);
        assert_eq!(store.sequences[0].offset_base, 3);
        assert_eq!(reps, [8, 1, 4]);

        reset_seq_store(&mut store);
        ms.window.update(&src, true, None).unwrap();
        let next_index = ms.window.next_index;
        assert_eq!(
            compress_block_btultra2(&mut ms, &mut store, &mut reps, &src).unwrap(),
            0
        );
        assert_eq!(ms.window.next_index, next_index);
        assert!(store.literals.is_empty());
    }

    #[test]
    fn ldm_candidate_clips_to_block_end_without_advancing_shared_cursor() {
        let store = RawSequenceStore {
            sequences: vec![RawSequence {
                offset: 100,
                literal_length: 5,
                match_length: 40,
            }],
            position: 0,
            position_in_sequence: 4,
            max_sequences: 1,
        };
        let mut ldm = OptLdm::new(&store, 10);
        let mut matches = Vec::new();
        ldm.process_candidate(&mut matches, 2, 8, 4);
        ldm.process_candidate(&mut matches, 6, 4, 4);
        ldm.process_candidate(&mut matches, 7, 3, 4);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].length, 8);
        assert_eq!(matches[0].offset_base, offset_to_offbase(100));
        assert_eq!(store.position_in_sequence, 4);
    }
}
