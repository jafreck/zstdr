//! Internal interface for the greedy and lazy match finders.

use super::MatchState;

/// Log2 of the number of entries per dedicated dictionary search bucket.
pub(super) const LAZY_DDSS_BUCKET_LOG: u32 = 2;
pub(super) const ROW_HASH_TAG_BITS: u32 = 8;

// The index arguments are logical positions in the match state's window.
#[cfg(test)]
#[allow(
    dead_code,
    reason = "Retain the upstream match-finder callback signature"
)]
pub(super) type InsertAndFindFirstIndex = fn(&mut MatchState, u32) -> u32;
#[cfg(test)]
#[allow(
    dead_code,
    reason = "Retain the upstream row-update callback signature"
)]
pub(super) type RowUpdate = fn(&mut MatchState, u32);
#[cfg(test)]
pub(super) type LoadDedicatedDictionary = fn(&mut MatchState, u32);

// Resolve the aliases at the selector, where the implementation module is in
// scope. All four strategies are enabled in the scalar build profile.
#[allow(
    unused_macros,
    reason = "Retain the upstream strategy dispatch template for match-finder parity"
)]
macro_rules! lazy_block_compressor {
    ($implementation:ident, $strategy:expr, $dictionary:expr, $row:expr) => {{
        use $crate::encode::{BlockCompressor, DictionaryMode, Strategy};

        let compressor: Option<BlockCompressor> = match ($strategy, $dictionary, $row) {
            (Strategy::Greedy, DictionaryMode::None, false) => {
                Some($implementation::compress_block_greedy)
            }
            (Strategy::Greedy, DictionaryMode::None, true) => {
                Some($implementation::compress_block_greedy_row)
            }
            (Strategy::Greedy, DictionaryMode::External, false) => {
                Some($implementation::compress_block_greedy_ext_dict)
            }
            (Strategy::Greedy, DictionaryMode::External, true) => {
                Some($implementation::compress_block_greedy_ext_dict_row)
            }
            (Strategy::Greedy, DictionaryMode::Attached, false) => {
                Some($implementation::compress_block_greedy_dict_match_state)
            }
            (Strategy::Greedy, DictionaryMode::Attached, true) => {
                Some($implementation::compress_block_greedy_dict_match_state_row)
            }
            (Strategy::Greedy, DictionaryMode::DedicatedSearch, false) => {
                Some($implementation::compress_block_greedy_dedicated_dict_search)
            }
            (Strategy::Greedy, DictionaryMode::DedicatedSearch, true) => {
                Some($implementation::compress_block_greedy_dedicated_dict_search_row)
            }

            (Strategy::Lazy, DictionaryMode::None, false) => {
                Some($implementation::compress_block_lazy)
            }
            (Strategy::Lazy, DictionaryMode::None, true) => {
                Some($implementation::compress_block_lazy_row)
            }
            (Strategy::Lazy, DictionaryMode::External, false) => {
                Some($implementation::compress_block_lazy_ext_dict)
            }
            (Strategy::Lazy, DictionaryMode::External, true) => {
                Some($implementation::compress_block_lazy_ext_dict_row)
            }
            (Strategy::Lazy, DictionaryMode::Attached, false) => {
                Some($implementation::compress_block_lazy_dict_match_state)
            }
            (Strategy::Lazy, DictionaryMode::Attached, true) => {
                Some($implementation::compress_block_lazy_dict_match_state_row)
            }
            (Strategy::Lazy, DictionaryMode::DedicatedSearch, false) => {
                Some($implementation::compress_block_lazy_dedicated_dict_search)
            }
            (Strategy::Lazy, DictionaryMode::DedicatedSearch, true) => {
                Some($implementation::compress_block_lazy_dedicated_dict_search_row)
            }

            (Strategy::Lazy2, DictionaryMode::None, false) => {
                Some($implementation::compress_block_lazy2)
            }
            (Strategy::Lazy2, DictionaryMode::None, true) => {
                Some($implementation::compress_block_lazy2_row)
            }
            (Strategy::Lazy2, DictionaryMode::External, false) => {
                Some($implementation::compress_block_lazy2_ext_dict)
            }
            (Strategy::Lazy2, DictionaryMode::External, true) => {
                Some($implementation::compress_block_lazy2_ext_dict_row)
            }
            (Strategy::Lazy2, DictionaryMode::Attached, false) => {
                Some($implementation::compress_block_lazy2_dict_match_state)
            }
            (Strategy::Lazy2, DictionaryMode::Attached, true) => {
                Some($implementation::compress_block_lazy2_dict_match_state_row)
            }
            (Strategy::Lazy2, DictionaryMode::DedicatedSearch, false) => {
                Some($implementation::compress_block_lazy2_dedicated_dict_search)
            }
            (Strategy::Lazy2, DictionaryMode::DedicatedSearch, true) => {
                Some($implementation::compress_block_lazy2_dedicated_dict_search_row)
            }

            (Strategy::BtLazy2, DictionaryMode::None, false) => {
                Some($implementation::compress_block_btlazy2)
            }
            (Strategy::BtLazy2, DictionaryMode::External, false) => {
                Some($implementation::compress_block_btlazy2_ext_dict)
            }
            (Strategy::BtLazy2, DictionaryMode::Attached, false) => {
                Some($implementation::compress_block_btlazy2_dict_match_state)
            }
            _ => None,
        };
        compressor
    }};
}

use super::{
    count, count_2segments, hash_bytes, hash_bytes_salted, index_overlap_check, offbase_is_offset,
    offbase_to_offset, offset_to_offbase, DictionaryMode, SequenceStore, Strategy, Window,
    DUBT_UNSORTED_MARK, HASH_READ_SIZE, REPCODE1_TO_OFFBASE, ROW_HASH_CACHE_SIZE, SEARCH_STRENGTH,
};
use crate::{CodecError, Result};
use std::ops::Range;

const LAZY_SKIPPING_STEP: u32 = 8;
const ROW_HASH_TAG_MASK: u32 = (1 << ROW_HASH_TAG_BITS) - 1;
const ROW_HASH_MAX_ENTRIES: usize = 64;
const ROW_HASH_CACHE_MASK: usize = ROW_HASH_CACHE_SIZE - 1;
const DDSS_BUCKET_SIZE: usize = 1 << LAZY_DDSS_BUCKET_LOG;
const DDSS_CACHE_SIZE: usize = DDSS_BUCKET_SIZE - 1;
const NO_MATCH_OFFBASE: u32 = 999_999_999;

#[derive(Clone, Copy)]
struct Match {
    length: usize,
    offbase: u32,
}

impl Match {
    fn new(length: usize) -> Self {
        Self {
            length,
            offbase: NO_MATCH_OFFBASE,
        }
    }

    fn consider(&mut self, length: usize, distance: u32) -> bool {
        if length <= self.length {
            return false;
        }
        self.length = length;
        self.offbase = offset_to_offbase(distance);
        true
    }

    fn gain(self, length_weight: i32) -> i32 {
        self.length as i32 * length_weight - high_bit(self.offbase)
    }
}

#[inline(always)]
fn high_bit(value: u32) -> i32 {
    debug_assert_ne!(value, 0);
    31 - value.leading_zeros() as i32
}

#[inline(always)]
fn prefix_at(window: &Window, index: u32) -> &[u8] {
    &window.prefix[(index - window.dictionary_limit) as usize..]
}

#[inline(always)]
fn external_at(window: &Window, index: u32) -> &[u8] {
    &window.external_dictionary[(index - window.low_limit) as usize..]
}

#[inline(always)]
fn prefix_input(window: &Window, current: u32, end: u32) -> &[u8] {
    &prefix_at(window, current)[..(end - current) as usize]
}

#[inline(always)]
fn same_four(input: &[u8], candidate: &[u8]) -> bool {
    input
        .first_chunk::<4>()
        .zip(candidate.first_chunk::<4>())
        .is_some_and(|(left, right)| u32::from_ne_bytes(*left) == u32::from_ne_bytes(*right))
}

#[inline(always)]
fn dictionary_match_length(input: &[u8], dictionary: &[u8], prefix: &[u8]) -> usize {
    if same_four(input, dictionary) {
        4 + count_2segments(&input[4..], &dictionary[4..], prefix)
    } else {
        0
    }
}

#[inline(always)]
fn chain_match_length(window: &Window, input: &[u8], index: u32, best: usize) -> usize {
    if index < window.dictionary_limit {
        dictionary_match_length(input, external_at(window, index), &window.prefix)
    } else {
        let candidate = prefix_at(window, index);
        let probe = best - 3;
        #[cfg(feature = "unsafe-accel")]
        {
            zstdr_accel::probe_and_count_match(input, candidate, probe)
        }
        #[cfg(not(feature = "unsafe-accel"))]
        if same_four(&input[probe..], &candidate[probe..]) {
            count(input, candidate)
        } else {
            0
        }
    }
}

fn attached_distance(current: u32, boundary: u32, dictionary: &Window, index: u32) -> u32 {
    // The rebased dictionary can start before logical index zero.
    (current - boundary) + (dictionary.next_index - u64::from(index)) as u32
}

fn attached_state(state: &MatchState) -> &MatchState {
    state
        .dictionary_match_state
        .as_deref()
        .expect("dictionary search requires prepared match state")
}

fn update_dubt(state: &mut MatchState, target: u32, min_match: u32) {
    let mask = (1 << (state.parameters.chain_log - 1)) - 1;
    for index in state.next_to_update.max(state.window.dictionary_limit)..target {
        let hash = hash_bytes(
            prefix_at(&state.window, index),
            state.parameters.hash_log,
            min_match,
        );
        let slot = tree_slot(index, mask);
        state.chain_table[slot] = std::mem::replace(&mut state.hash_table[hash], index);
        state.chain_table[slot + 1] = DUBT_UNSORTED_MARK;
    }
    state.next_to_update = target;
}

fn tree_slot(index: u32, mask: u32) -> usize {
    2 * (index & mask) as usize
}

struct TreePath {
    links: [Option<usize>; 2],
    common: [usize; 2],
    mask: u32,
    low: u32,
}

impl TreePath {
    fn new(current: u32, mask: u32, low: u32) -> Self {
        let slot = tree_slot(current, mask);
        Self {
            links: [Some(slot), Some(slot + 1)],
            common: [0; 2],
            mask,
            low,
        }
    }

    fn known(&self) -> usize {
        self.common[0].min(self.common[1])
    }

    fn link(&mut self, tree: &mut [u32], index: u32, length: usize, smaller: bool) -> Option<u32> {
        let side = usize::from(!smaller);
        tree[self.links[side].expect("open tree branch")] = index;
        if index <= self.low {
            self.links[side] = None;
            return None;
        }
        let child = tree_slot(index, self.mask) + (1 - side);
        self.links[side] = Some(child);
        self.common[side] = length;
        Some(tree[child])
    }

    fn finish(self, tree: &mut [u32]) {
        for slot in self.links.into_iter().flatten() {
            tree[slot] = 0;
        }
    }
}

/// Returns the common length and the match's first differing byte, if needed.
fn compare_tree(
    input: &[u8],
    segment: &[u8],
    continuation: &[u8],
    known: usize,
) -> (usize, Option<u8>) {
    let length = known
        + if known < segment.len() {
            count_2segments(&input[known..], &segment[known..], continuation)
        } else {
            count(&input[known..], &continuation[known - segment.len()..])
        };
    let next = if length == input.len() {
        None
    } else if length < segment.len() {
        Some(segment[length])
    } else {
        continuation.get(length - segment.len()).copied()
    };
    (length, next)
}

fn compare_local_tree(
    window: &Window,
    input: &[u8],
    current: u32,
    candidate: u32,
    known: usize,
) -> (usize, Option<u8>) {
    if candidate >= window.dictionary_limit {
        compare_tree(input, prefix_at(window, candidate), &[], known)
    } else {
        let continuation = if current >= window.dictionary_limit {
            window.prefix.as_slice()
        } else {
            &[]
        };
        compare_tree(input, external_at(window, candidate), continuation, known)
    }
}

fn insert_dubt1(state: &mut MatchState, current: u32, end: u32, comparisons: usize, low: u32) {
    let mask = (1 << (state.parameters.chain_log - 1)) - 1;
    let window = &state.window;
    let mut path = TreePath::new(current, mask, low);
    let mut candidate = state.chain_table[tree_slot(current, mask)];
    let window_low = window
        .low_limit
        .max(current.saturating_sub(1 << state.parameters.window_log));
    let input = if current >= window.dictionary_limit {
        prefix_input(window, current, end)
    } else {
        external_at(window, current)
    };
    for _ in 0..comparisons {
        if candidate <= window_low {
            break;
        }
        let (length, next) = compare_local_tree(window, input, current, candidate, path.known());
        let Some(byte) = next else { break };
        let Some(child) = path.link(
            &mut state.chain_table,
            candidate,
            length,
            byte < input[length],
        ) else {
            break;
        };
        candidate = child;
    }
    path.finish(&mut state.chain_table);
}

fn dubt_find_better_dict_match(
    state: &MatchState,
    current: u32,
    end: u32,
    mut best: Match,
    comparisons: usize,
    min_match: u32,
) -> Match {
    let dictionary = attached_state(state);
    let input = prefix_input(&state.window, current, end);
    let hash = hash_bytes(input, dictionary.parameters.hash_log, min_match);
    let mut candidate = dictionary.hash_table[hash];
    let mask = (1 << (dictionary.parameters.chain_log - 1)) - 1;
    let low = dictionary.window.low_limit;
    let tree_low = low.max((dictionary.window.next_index as u32).saturating_sub(mask));
    let mut common = [0; 2];
    for _ in 0..comparisons {
        if candidate <= low {
            break;
        }
        let (length, next) = compare_tree(
            input,
            prefix_at(&dictionary.window, candidate),
            &state.window.prefix,
            common[0].min(common[1]),
        );
        if length > best.length {
            let distance = attached_distance(
                current,
                state.window.low_limit,
                &dictionary.window,
                candidate,
            );
            if 4 * (length - best.length) as i32
                > high_bit(distance + 1) - high_bit(best.offbase + 1)
            {
                best.consider(length, distance);
            }
        }
        let Some(byte) = next else { break };
        if candidate <= tree_low {
            break;
        }
        let side = usize::from(byte >= input[length]);
        common[side] = length;
        candidate = dictionary.chain_table[tree_slot(candidate, mask) + (1 - side)];
    }
    best
}

fn dubt_find_best_match(
    state: &mut MatchState,
    current: u32,
    end: u32,
    min_match: u32,
    mode: DictionaryMode,
) -> Match {
    debug_assert_ne!(mode, DictionaryMode::DedicatedSearch);
    let hash = hash_bytes(
        prefix_at(&state.window, current),
        state.parameters.hash_log,
        min_match,
    );
    let root = state.hash_table[hash];
    let mut candidate = root;
    let mask = (1 << (state.parameters.chain_log - 1)) - 1;
    let tree_low = current.saturating_sub(mask);
    let window_low = state.get_lowest_match_index(current, state.parameters.window_log);
    let unsort_limit = tree_low.max(window_low);
    let mut attempts = 1usize << state.parameters.search_log;
    let mut remaining = attempts;
    let mut previous = 0;

    // Reverse the unsorted chain in place, then insert oldest to newest.
    while candidate > unsort_limit {
        let slot = tree_slot(candidate, mask);
        if state.chain_table[slot + 1] != DUBT_UNSORTED_MARK {
            break;
        }
        if remaining == 1 {
            state.chain_table[slot..slot + 2].fill(0);
            break;
        }
        state.chain_table[slot + 1] = previous;
        previous = candidate;
        candidate = state.chain_table[slot];
        remaining -= 1;
    }
    while previous != 0 {
        let next = state.chain_table[tree_slot(previous, mask) + 1];
        insert_dubt1(state, previous, end, remaining, unsort_limit);
        previous = next;
        remaining += 1;
    }

    let mut path = TreePath::new(current, mask, tree_low);
    let mut best = Match::new(0);
    let mut next_update = current + 1;
    let input = prefix_input(&state.window, current, end);
    state.hash_table[hash] = current;
    candidate = root;
    while attempts != 0 && candidate > window_low {
        let (length, next) =
            compare_local_tree(&state.window, input, current, candidate, path.known());
        if length > best.length {
            let distance = current - candidate;
            next_update =
                next_update.max((candidate + length as u32).saturating_sub(HASH_READ_SIZE as u32));
            if 4 * (length - best.length) as i32 > high_bit(distance + 1) - high_bit(best.offbase) {
                best.consider(length, distance);
            }
        }
        let Some(byte) = next else {
            if mode == DictionaryMode::Attached {
                attempts = 0;
            }
            break;
        };
        let Some(child) = path.link(
            &mut state.chain_table,
            candidate,
            length,
            byte < input[length],
        ) else {
            break;
        };
        candidate = child;
        attempts -= 1;
    }
    path.finish(&mut state.chain_table);
    if mode == DictionaryMode::Attached && attempts != 0 {
        best = dubt_find_better_dict_match(state, current, end, best, attempts, min_match);
    }
    state.next_to_update = next_update;
    best
}

fn bt_find_best_match(
    state: &mut MatchState,
    current: u32,
    end: u32,
    min_match: u32,
    mode: DictionaryMode,
) -> Match {
    if current < state.next_to_update {
        return Match::new(0);
    }
    update_dubt(state, current, min_match);
    dubt_find_best_match(state, current, end, min_match, mode)
}

pub(super) fn dedicated_dict_search_lazy_load_dictionary(state: &mut MatchState, target: u32) {
    let parameters = &state.parameters;
    let start = state.next_to_update;
    let chain_size = 1 << parameters.chain_log;
    let min_chain = start.max(target.saturating_sub(chain_size));
    let chain_limit = (1usize << parameters.search_log)
        .wrapping_sub(DDSS_CACHE_SIZE)
        .min(u8::MAX as usize);
    let hash_log = parameters.hash_log - LAZY_DDSS_BUCKET_LOG;
    let bucket_count = 1 << hash_log;
    let (heads, links) = state.hash_table.split_at_mut(bucket_count);
    let min_link = if (links.len() as u32) < target {
        target - links.len() as u32
    } else {
        start
    };

    for index in start..target {
        let hash = hash_bytes(
            prefix_at(&state.window, index),
            hash_log,
            parameters.min_match,
        );
        let previous = std::mem::replace(&mut heads[hash], index);
        if index >= min_link {
            links[(index - min_link) as usize] = previous;
        }
    }

    let mut chain_pos = 0;
    for head in heads {
        let mut index = *head;
        let mut cached = 0;
        let mut beyond_min_chain = 0;
        while index >= min_link && cached < DDSS_CACHE_SIZE {
            beyond_min_chain += usize::from(index < min_chain);
            index = links[(index - min_link) as usize];
            cached += 1;
        }

        let chain_start = chain_pos;
        if cached == DDSS_CACHE_SIZE {
            for _ in 0..chain_limit {
                if index == 0 {
                    break;
                }
                if index < min_chain {
                    beyond_min_chain += 1;
                    if beyond_min_chain > DDSS_CACHE_SIZE {
                        break;
                    }
                }
                state.chain_table[chain_pos] = index;
                chain_pos += 1;
                if index < min_link {
                    break;
                }
                index = links[(index - min_link) as usize];
            }
        }
        let count = chain_pos - chain_start;
        *head = if count == 0 {
            0
        } else {
            ((chain_start as u32) << 8) | count as u32
        };
    }

    // Expand the packed heads in reverse so a new bucket cannot overwrite an unread head.
    for hash in (0..bucket_count).rev() {
        let packed = state.hash_table[hash];
        let start = hash * DDSS_BUCKET_SIZE;
        state.hash_table[start..start + DDSS_CACHE_SIZE].fill(0);
        state.hash_table[start + DDSS_CACHE_SIZE] = packed;
    }
    for index in start..target {
        let hash = hash_bytes(
            prefix_at(&state.window, index),
            hash_log,
            parameters.min_match,
        );
        let start = hash * DDSS_BUCKET_SIZE;
        let cache = &mut state.hash_table[start..start + DDSS_CACHE_SIZE];
        cache.rotate_right(1);
        cache[0] = index;
    }
    state.next_to_update = target;
}

fn dedicated_dict_search_lazy_search(
    window: &Window,
    dictionary: &MatchState,
    current: u32,
    input: &[u8],
    min_match: u32,
    attempts: usize,
    mut best: Match,
) -> Match {
    let hash = hash_bytes(
        input,
        dictionary.parameters.hash_log - LAZY_DDSS_BUCKET_LOG,
        min_match,
    );
    let bucket = &dictionary.hash_table[hash * DDSS_BUCKET_SIZE..][..DDSS_BUCKET_SIZE];
    let probe = |index, best: &mut Match| {
        let length =
            dictionary_match_length(input, prefix_at(&dictionary.window, index), &window.prefix);
        length > best.length
            && best.consider(
                length,
                attached_distance(current, window.dictionary_limit, &dictionary.window, index),
            )
            && length == input.len()
    };
    let cache_limit = attempts.min(DDSS_CACHE_SIZE);
    for &candidate in &bucket[..cache_limit] {
        if candidate == 0 || probe(candidate, &mut best) {
            return best;
        }
    }
    let packed = bucket[DDSS_CACHE_SIZE];
    let chain_start = (packed >> 8) as usize;
    let chain_limit = (attempts - cache_limit).min((packed & 0xFF) as usize);
    for &candidate in &dictionary.chain_table[chain_start..chain_start + chain_limit] {
        if probe(candidate, &mut best) {
            break;
        }
    }
    best
}

fn next_in_chain(index: u32, mask: u32) -> usize {
    (index & mask) as usize
}

fn insert_and_find_first_index_internal(
    state: &mut MatchState,
    target: u32,
    min_match: u32,
    lazy_skipping: bool,
) -> u32 {
    let hash_log = state.parameters.hash_log;
    let mask = (1 << state.parameters.chain_log) - 1;
    for index in state.next_to_update.max(state.window.dictionary_limit)..target {
        let hash = hash_bytes(prefix_at(&state.window, index), hash_log, min_match);
        state.chain_table[next_in_chain(index, mask)] =
            std::mem::replace(&mut state.hash_table[hash], index);
        if lazy_skipping {
            break;
        }
    }
    state.next_to_update = target;
    state.hash_table[hash_bytes(prefix_at(&state.window, target), hash_log, min_match)]
}

pub(super) fn insert_and_find_first_index(state: &mut MatchState, target: u32) -> u32 {
    insert_and_find_first_index_internal(state, target, state.parameters.min_match, false)
}

fn hc_find_best_match(
    state: &mut MatchState,
    current: u32,
    end: u32,
    min_match: u32,
    mode: DictionaryMode,
) -> Match {
    let mut candidate =
        insert_and_find_first_index_internal(state, current, min_match, state.lazy_skipping);
    let window = &state.window;
    let input = prefix_input(window, current, end);
    let chain_size = 1 << state.parameters.chain_log;
    let chain_low = current.saturating_sub(chain_size);
    let window_low = state.get_lowest_match_index(current, state.parameters.window_log);
    let mut attempts = 1usize << state.parameters.search_log;
    let mut best = Match::new(3);
    while candidate >= window_low && attempts != 0 {
        let length = chain_match_length(window, input, candidate, best.length);
        if best.consider(length, current - candidate) && length == input.len() {
            break;
        }
        if candidate <= chain_low {
            break;
        }
        candidate = state.chain_table[next_in_chain(candidate, chain_size - 1)];
        attempts -= 1;
    }

    match mode {
        DictionaryMode::DedicatedSearch => dedicated_dict_search_lazy_search(
            window,
            attached_state(state),
            current,
            input,
            min_match,
            attempts,
            best,
        ),
        DictionaryMode::Attached => {
            let dictionary = attached_state(state);
            let dict_window = &dictionary.window;
            let dict_chain_size = 1 << dictionary.parameters.chain_log;
            let dict_chain_low = (dict_window.next_index as u32).saturating_sub(dict_chain_size);
            let hash = hash_bytes(input, dictionary.parameters.hash_log, min_match);
            let mut candidate = dictionary.hash_table[hash];
            for _ in 0..attempts {
                if candidate < dict_window.dictionary_limit {
                    break;
                }
                let length = dictionary_match_length(
                    input,
                    prefix_at(dict_window, candidate),
                    &window.prefix,
                );
                let distance =
                    attached_distance(current, window.dictionary_limit, dict_window, candidate);
                if best.consider(length, distance) && length == input.len() {
                    break;
                }
                if candidate <= dict_chain_low {
                    break;
                }
                candidate = dictionary.chain_table[next_in_chain(candidate, dict_chain_size - 1)];
            }
            best
        }
        DictionaryMode::None | DictionaryMode::External => best,
    }
}

type MatchMask = u64;

#[inline(always)]
fn row_next_index(head: &mut u8, mask: usize) -> usize {
    let next = usize::from(*head).wrapping_sub(1) & mask;
    let next = if next == 0 { mask } else { next };
    *head = next as u8;
    next
}

#[inline(always)]
fn row_hash(state: &MatchState, index: u32, min_match: u32) -> u32 {
    hash_bytes_salted(
        prefix_at(&state.window, index),
        state.row_hash_log + ROW_HASH_TAG_BITS,
        min_match,
        state.hash_salt,
    ) as u32
}

#[inline(always)]
fn row_fill_hash_cache(state: &mut MatchState, min_match: u32, index: u32, limit: u32) {
    let index = index.max(state.window.dictionary_limit);
    for (slot, position) in (index..=limit).take(ROW_HASH_CACHE_SIZE).enumerate() {
        let hash = row_hash(state, position, min_match);
        state.hash_cache[(index as usize + slot) & ROW_HASH_CACHE_MASK] = hash;
    }
}

#[inline(always)]
fn row_next_cached_hash(state: &mut MatchState, index: u32, min_match: u32) -> u32 {
    let next = row_hash(state, index + ROW_HASH_CACHE_SIZE as u32, min_match);
    std::mem::replace(
        &mut state.hash_cache[index as usize & ROW_HASH_CACHE_MASK],
        next,
    )
}

#[inline(always)]
fn row_start(hash: u32, row_log: u32) -> usize {
    ((hash >> ROW_HASH_TAG_BITS) as usize) << row_log
}

#[inline(always)]
fn row_insert(state: &mut MatchState, index: u32, hash: u32, row_log: u32) {
    let start = row_start(hash, row_log);
    let position = row_next_index(&mut state.tags[start], (1 << row_log) - 1);
    state.tags[start + position] = (hash & ROW_HASH_TAG_MASK) as u8;
    state.hash_table[start + position] = index;
}

#[inline(always)]
fn row_update_range(
    state: &mut MatchState,
    range: Range<u32>,
    min_match: u32,
    row_log: u32,
    use_cache: bool,
) {
    for index in range {
        let hash = if use_cache {
            row_next_cached_hash(state, index, min_match)
        } else {
            row_hash(state, index, min_match)
        };
        debug_assert_eq!(hash, row_hash(state, index, min_match));
        row_insert(state, index, hash, row_log);
    }
}

#[inline(always)]
fn row_update_internal(
    state: &mut MatchState,
    target: u32,
    min_match: u32,
    row_log: u32,
    use_cache: bool,
) {
    const SKIP_THRESHOLD: u32 = 384;
    const MATCH_HEAD_UPDATES: u32 = 96;
    const MATCH_TAIL_UPDATES: u32 = 32;

    let mut index = state.next_to_update.max(state.window.dictionary_limit);
    if use_cache && target.saturating_sub(index) > SKIP_THRESHOLD {
        row_update_range(
            state,
            index..index + MATCH_HEAD_UPDATES,
            min_match,
            row_log,
            true,
        );
        index = target - MATCH_TAIL_UPDATES;
        row_fill_hash_cache(state, min_match, index, target + 1);
    }
    row_update_range(state, index..target, min_match, row_log, use_cache);
    state.next_to_update = target;
}

pub(super) fn row_update(state: &mut MatchState, target: u32) {
    row_update_internal(
        state,
        target,
        state.parameters.min_match.min(6),
        state.parameters.search_log.clamp(4, 6),
        false,
    );
}

#[inline(always)]
fn swar_eq8(chunk: &[u8; 8], splat: u64) -> u64 {
    const MULT: u64 = 0x0102_0408_1020_4080;
    let x = u64::from_le_bytes(*chunk) ^ splat;
    let low7 = x & 0x7F7F_7F7F_7F7F_7F7F;
    let is_zero = !(low7.wrapping_add(0x7F7F_7F7F_7F7F_7F7F) | x) & 0x8080_8080_8080_8080;
    (is_zero >> 7).wrapping_mul(MULT) >> 56
}

#[inline(always)]
fn row_match_mask(tags: &[u8], tag: u8, head: usize) -> MatchMask {
    #[cfg(feature = "unsafe-accel")]
    if let Some(mask) = zstdr_accel::row_match_mask_simd(tags, tag, head) {
        return mask;
    }

    let splat = u64::from_ne_bytes([tag; 8]);
    let (chunks, _) = tags.as_chunks::<8>();
    let mut raw = 0u64;
    for (i, chunk) in chunks.iter().enumerate() {
        raw |= swar_eq8(chunk, splat) << (i * 8);
    }
    match tags.len() {
        16 => u64::from((raw as u16).rotate_right(head as u32)),
        32 => u64::from((raw as u32).rotate_right(head as u32)),
        64 => raw.rotate_right(head as u32),
        _ => {
            let (before_head, after_head) = tags.split_at(head);
            after_head
                .iter()
                .chain(before_head)
                .enumerate()
                .fold(0, |mask, (bit, &value)| {
                    mask | (u64::from(value == tag) << bit)
                })
        }
    }
}

#[inline(always)]
fn row_candidates(
    state: &MatchState,
    hash: u32,
    row_log: u32,
    low: u32,
    attempts: &mut usize,
    candidates: &mut [u32; ROW_HASH_MAX_ENTRIES],
) -> usize {
    let start = row_start(hash, row_log);
    let entries = 1 << row_log;
    let tags = &state.tags[start..start + entries];
    let head = usize::from(tags[0]) & (entries - 1);
    let mut mask = row_match_mask(tags, (hash & ROW_HASH_TAG_MASK) as u8, head);
    let mut found = 0;
    while mask != 0 && *attempts != 0 {
        let slot = (head + mask.trailing_zeros() as usize) & (entries - 1);
        mask &= mask - 1;
        if slot == 0 {
            continue;
        }
        let index = state.hash_table[start + slot];
        if index < low {
            break;
        }
        candidates[found] = index;
        found += 1;
        *attempts -= 1;
    }
    found
}

fn row_find_best_match(
    state: &mut MatchState,
    current: u32,
    end: u32,
    min_match: u32,
    mode: DictionaryMode,
    row_log: u32,
) -> Match {
    let search_log = state.parameters.search_log;
    let mut attempts = 1 << search_log.min(row_log);
    let window_low = state.get_lowest_match_index(current, state.parameters.window_log);
    let hash = if state.lazy_skipping {
        state.next_to_update = current;
        row_hash(state, current, min_match)
    } else {
        row_update_internal(state, current, min_match, row_log, true);
        row_next_cached_hash(state, current, min_match)
    };
    state.hash_salt_entropy = state.hash_salt_entropy.wrapping_add(hash);

    // Evaluate matches directly from the row tags/hash_table before inserting `current`,
    // avoiding the 256-byte `candidates` stack zero-initialization on every byte position.
    let mut best = Match::new(3);
    {
        let start = row_start(hash, row_log);
        let entries = 1usize << row_log;
        let tags = &state.tags[start..start + entries];
        let head = usize::from(tags[0]) & (entries - 1);
        let mut mask = row_match_mask(tags, (hash & ROW_HASH_TAG_MASK) as u8, head);
        let window = &state.window;
        let input = prefix_input(window, current, end);
        let mut full_match = false;
        while mask != 0 && attempts != 0 {
            let slot = (head + mask.trailing_zeros() as usize) & (entries - 1);
            mask &= mask - 1;
            if slot == 0 {
                continue;
            }
            let candidate = state.hash_table[start + slot];
            if candidate < window_low {
                break;
            }
            attempts -= 1;
            if !full_match {
                let length = chain_match_length(window, input, candidate, best.length);
                if best.consider(length, current - candidate) && length == input.len() {
                    full_match = true;
                }
            }
        }
    }
    row_insert(state, state.next_to_update, hash, row_log);
    state.next_to_update += 1;

    let window = &state.window;
    let input = prefix_input(window, current, end);
    match mode {
        DictionaryMode::DedicatedSearch => {
            let extra = if search_log > row_log {
                1 << (search_log - row_log)
            } else {
                0
            };
            dedicated_dict_search_lazy_search(
                window,
                attached_state(state),
                current,
                input,
                min_match,
                attempts + extra,
                best,
            )
        }
        DictionaryMode::Attached => {
            let dictionary = attached_state(state);
            let dict_window = &dictionary.window;
            let hash = hash_bytes(
                input,
                dictionary.row_hash_log + ROW_HASH_TAG_BITS,
                min_match,
            );
            let mut candidates = [0; ROW_HASH_MAX_ENTRIES];
            let found = row_candidates(
                dictionary,
                hash as u32,
                row_log,
                dict_window.dictionary_limit,
                &mut attempts,
                &mut candidates,
            );
            for &candidate in &candidates[..found] {
                let length = dictionary_match_length(
                    input,
                    prefix_at(dict_window, candidate),
                    &window.prefix,
                );
                let distance =
                    attached_distance(current, window.dictionary_limit, dict_window, candidate);
                if best.consider(length, distance) && length == input.len() {
                    break;
                }
            }
            best
        }
        DictionaryMode::None | DictionaryMode::External => best,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SearchMethod {
    HashChain,
    BinaryTree,
    RowHash,
}

fn search_max(
    state: &mut MatchState,
    current: u32,
    end: u32,
    method: SearchMethod,
    mode: DictionaryMode,
) -> Match {
    let min_match = state.parameters.min_match.clamp(4, 6);
    match method {
        SearchMethod::HashChain => hc_find_best_match(state, current, end, min_match, mode),
        SearchMethod::BinaryTree => bt_find_best_match(state, current, end, min_match, mode),
        SearchMethod::RowHash => row_find_best_match(
            state,
            current,
            end,
            min_match,
            mode,
            state.parameters.search_log.clamp(4, 6),
        ),
    }
}

#[inline(always)]
fn rep_match_length(state: &MatchState, input: &[u8], current: u32, distance: u32) -> usize {
    if distance == 0 {
        return 0;
    }
    let window = &state.window;
    let prefix_distance = current - window.dictionary_limit;
    if distance <= prefix_distance {
        dictionary_match_length(input, prefix_at(window, current - distance), &[])
    } else {
        let dictionary = attached_state(state);
        let from_end = u64::from(distance - prefix_distance);
        let index = (dictionary.window.next_index - from_end) as u32;
        dictionary_match_length(input, prefix_at(&dictionary.window, index), &window.prefix)
    }
}

#[inline(always)]
fn rep_match_length_no_dict(
    prefix: &[u8],
    origin: u32,
    current: u32,
    end: u32,
    distance: u32,
) -> usize {
    if distance == 0 {
        return 0;
    }
    let cur = (current - origin) as usize;
    let input = &prefix[cur..(end - origin) as usize];
    let candidate = &prefix[cur - distance as usize..];
    #[cfg(feature = "unsafe-accel")]
    {
        zstdr_accel::probe_and_count_match(input, candidate, 0)
    }
    #[cfg(not(feature = "unsafe-accel"))]
    if same_four(input, candidate) {
        4 + count(&input[4..], &candidate[4..])
    } else {
        0
    }
}

#[inline(always)]
fn rewind_match_no_dict(prefix: &[u8], origin: u32, anchor: u32, start: u32, distance: u32) -> u32 {
    let start_rel = (start - origin) as usize;
    let anchor_rel = (anchor - origin) as usize;
    let previous = &prefix[..start_rel - distance as usize];
    prefix[anchor_rel..start_rel]
        .iter()
        .rev()
        .zip(previous.iter().rev())
        .take_while(|(left, right)| left == right)
        .count() as u32
}

#[inline(always)]
fn row_hash_const<const MLS: u32>(
    prefix: &[u8],
    origin: u32,
    bits: u32,
    salt: u64,
    index: u32,
) -> u32 {
    hash_bytes_salted(&prefix[(index - origin) as usize..], bits, MLS, salt) as u32
}

#[inline(always)]
fn row_fill_hash_cache_const<const MLS: u32>(state: &mut MatchState, index: u32, limit: u32) {
    let origin = state.window.dictionary_limit;
    let index = index.max(origin);
    let bits = state.row_hash_log + ROW_HASH_TAG_BITS;
    let salt = state.hash_salt;
    let prefix = &state.window.prefix;
    for (slot, position) in (index..=limit).take(ROW_HASH_CACHE_SIZE).enumerate() {
        let hash = row_hash_const::<MLS>(prefix, origin, bits, salt, position);
        state.hash_cache[(index as usize + slot) & ROW_HASH_CACHE_MASK] = hash;
    }
}

#[inline(always)]
fn row_next_cached_hash_const<const MLS: u32>(state: &mut MatchState, index: u32) -> u32 {
    let origin = state.window.dictionary_limit;
    let bits = state.row_hash_log + ROW_HASH_TAG_BITS;
    let salt = state.hash_salt;
    let next = row_hash_const::<MLS>(
        &state.window.prefix,
        origin,
        bits,
        salt,
        index + ROW_HASH_CACHE_SIZE as u32,
    );
    std::mem::replace(
        &mut state.hash_cache[index as usize & ROW_HASH_CACHE_MASK],
        next,
    )
}

#[inline(always)]
fn row_insert_const<const ROW_LOG: u32>(state: &mut MatchState, index: u32, hash: u32) {
    let mask = (1usize << ROW_LOG) - 1;
    let start = ((hash >> ROW_HASH_TAG_BITS) as usize) << ROW_LOG;
    let position = row_next_index(&mut state.tags[start], mask);
    state.tags[start + position] = (hash & ROW_HASH_TAG_MASK) as u8;
    state.hash_table[start + position] = index;
}

#[inline(never)]
fn row_update_internal_const<const MLS: u32, const ROW_LOG: u32>(
    state: &mut MatchState,
    target: u32,
) {
    const SKIP_THRESHOLD: u32 = 384;
    const MATCH_HEAD_UPDATES: u32 = 96;
    const MATCH_TAIL_UPDATES: u32 = 32;

    let mut index = state.next_to_update.max(state.window.dictionary_limit);
    if target.saturating_sub(index) > SKIP_THRESHOLD {
        for pos in index..index + MATCH_HEAD_UPDATES {
            let hash = row_next_cached_hash_const::<MLS>(state, pos);
            row_insert_const::<ROW_LOG>(state, pos, hash);
        }
        index = target - MATCH_TAIL_UPDATES;
        row_fill_hash_cache_const::<MLS>(state, index, target + 1);
    }
    for pos in index..target {
        let hash = row_next_cached_hash_const::<MLS>(state, pos);
        row_insert_const::<ROW_LOG>(state, pos, hash);
    }
    state.next_to_update = target;
}

#[inline(never)]
fn row_find_best_match_no_dict<const MLS: u32, const ROW_LOG: u32>(
    state: &mut MatchState,
    current: u32,
    end: u32,
) -> Match {
    let entries = 1usize << ROW_LOG;
    let mask_idx = entries - 1;
    let search_log = state.parameters.search_log;
    let mut attempts = 1usize << search_log.min(ROW_LOG);
    let window_low = state.get_lowest_prefix_index(current, state.parameters.window_log);
    let origin = state.window.dictionary_limit;
    let hash = if state.lazy_skipping {
        state.next_to_update = current;
        let bits = state.row_hash_log + ROW_HASH_TAG_BITS;
        row_hash_const::<MLS>(&state.window.prefix, origin, bits, state.hash_salt, current)
    } else {
        if state.next_to_update != current {
            row_update_internal_const::<MLS, ROW_LOG>(state, current);
        }
        row_next_cached_hash_const::<MLS>(state, current)
    };
    state.hash_salt_entropy = state.hash_salt_entropy.wrapping_add(hash);

    let start = ((hash >> ROW_HASH_TAG_BITS) as usize) << ROW_LOG;
    let tag = (hash & ROW_HASH_TAG_MASK) as u8;
    let mut best = Match::new(3);
    let row_tags = &mut state.tags[start..start + entries];
    let row_table = &mut state.hash_table[start..start + entries];
    let head = usize::from(row_tags[0]) & mask_idx;
    let mut mask = row_match_mask(row_tags, tag, head);
    let prefix = &state.window.prefix;
    let cur_rel = (current - origin) as usize;
    let end_rel = (end - origin) as usize;
    let input = &prefix[cur_rel..end_rel];
    let mut full_match = false;
    while mask != 0 && attempts != 0 {
        let slot = (head + mask.trailing_zeros() as usize) & mask_idx;
        mask &= mask - 1;
        if slot == 0 {
            continue;
        }
        let candidate = row_table[slot];
        if candidate < window_low {
            break;
        }
        attempts -= 1;
        if !full_match {
            let cand_slice = &prefix[(candidate - origin) as usize..];
            let probe = best.length - 3;
            #[cfg(feature = "unsafe-accel")]
            let length = zstdr_accel::probe_and_count_match(input, cand_slice, probe);
            #[cfg(not(feature = "unsafe-accel"))]
            let length = if same_four(&input[probe..], &cand_slice[probe..]) {
                count(input, cand_slice)
            } else {
                0
            };
            if best.consider(length, current - candidate) && length == input.len() {
                full_match = true;
            }
        }
    }

    let next_head = {
        let next = head.wrapping_sub(1) & mask_idx;
        if next == 0 {
            mask_idx
        } else {
            next
        }
    };
    row_tags[0] = next_head as u8;
    row_tags[next_head] = tag;
    row_table[next_head] = state.next_to_update;
    state.next_to_update += 1;

    best
}

#[inline(never)]
fn compress_block_lazy_row_no_dict<const MLS: u32, const ROW_LOG: u32, const DEPTH: u8>(
    state: &mut MatchState,
    sequences: &mut SequenceStore,
    reps: &mut [u32; 3],
    source: Range<u32>,
) -> Result<usize> {
    let Range {
        start: block_start,
        end,
    } = source;
    let origin = state.window.dictionary_limit;
    if block_start < origin || block_start > end || u64::from(end) > state.window.next_index {
        return Err(CodecError::WrongSourceSize);
    }
    let available = (block_start - origin) as usize;
    let mut current = block_start.saturating_add(u32::from(available == 0));
    let mut anchor = block_start;
    let [mut first, mut second, _] = *reps;
    let mut saved = [0u32; 2];
    let low = state.get_lowest_prefix_index(current, state.parameters.window_log);
    let max_distance = current - low;
    if first > max_distance {
        saved[0] = std::mem::take(&mut first);
    }
    if second > max_distance {
        saved[1] = std::mem::take(&mut second);
    }

    state.lazy_skipping = false;
    let limit = end.saturating_sub((HASH_READ_SIZE + ROW_HASH_CACHE_SIZE) as u32);
    row_fill_hash_cache_const::<MLS>(state, state.next_to_update, limit);

    while current < limit {
        let mut start = current + 1;
        let mut best = Match {
            length: rep_match_length_no_dict(&state.window.prefix, origin, start, end, first),
            offbase: REPCODE1_TO_OFFBASE,
        };
        if best.length < 4 || DEPTH != 0 {
            let candidate = row_find_best_match_no_dict::<MLS, ROW_LOG>(state, current, end);
            if candidate.length > best.length {
                best = candidate;
                start = current;
            }
        }

        if best.length < 4 {
            let step = ((current - anchor) >> SEARCH_STRENGTH) + 1;
            current = current.saturating_add(step);
            state.lazy_skipping = step > LAZY_SKIPPING_STEP;
            continue;
        }

        'lookahead: loop {
            for delay in 1..=DEPTH {
                if current >= limit {
                    break 'lookahead;
                }
                current += 1;
                let rep =
                    rep_match_length_no_dict(&state.window.prefix, origin, current, end, first);
                let weight = i32::from(delay) + 2;
                if rep >= 4 && rep as i32 * weight > best.gain(weight) + 1 {
                    best = Match {
                        length: rep,
                        offbase: REPCODE1_TO_OFFBASE,
                    };
                    start = current;
                }

                let candidate = row_find_best_match_no_dict::<MLS, ROW_LOG>(state, current, end);
                let delay_cost = i32::from(delay) * 3 + 1;
                if candidate.length >= 4 && candidate.gain(4) > best.gain(4) + delay_cost {
                    best = candidate;
                    start = current;
                    continue 'lookahead;
                }
            }
            break;
        }

        if offbase_is_offset(best.offbase) {
            let distance = offbase_to_offset(best.offbase);
            let rewind =
                rewind_match_no_dict(&state.window.prefix, origin, anchor, start, distance);
            start -= rewind;
            best.length += rewind as usize;
            second = first;
            first = distance;
        }
        sequences.store_seq(
            &state.window.prefix[(anchor - origin) as usize..(start - origin) as usize],
            best.offbase,
            best.length,
        )?;
        current = start + best.length as u32;
        anchor = current;
        if state.lazy_skipping {
            row_fill_hash_cache_const::<MLS>(state, state.next_to_update, limit);
            state.lazy_skipping = false;
        }

        while current <= limit {
            let length =
                rep_match_length_no_dict(&state.window.prefix, origin, current, end, second);
            if length < 4 {
                break;
            }
            std::mem::swap(&mut first, &mut second);
            sequences.store_seq(&[], REPCODE1_TO_OFFBASE, length)?;
            current += length as u32;
            anchor = current;
        }
    }

    if saved[0] != 0 && first != 0 {
        saved[1] = saved[0];
    }
    reps[0] = if first != 0 { first } else { saved[0] };
    reps[1] = if second != 0 { second } else { saved[1] };
    Ok((end - anchor) as usize)
}

fn dispatch_lazy_row_no_dict(
    state: &mut MatchState,
    sequences: &mut SequenceStore,
    reps: &mut [u32; 3],
    source: Range<u32>,
    depth: u8,
) -> Result<usize> {
    let mls = state.parameters.min_match.clamp(4, 6);
    let row_log = state.parameters.search_log.clamp(4, 6);
    macro_rules! dispatch {
        ($d:literal) => {
            match (mls, row_log) {
                (4, 4) => {
                    compress_block_lazy_row_no_dict::<4, 4, $d>(state, sequences, reps, source)
                }
                (4, 5) => {
                    compress_block_lazy_row_no_dict::<4, 5, $d>(state, sequences, reps, source)
                }
                (4, 6) => {
                    compress_block_lazy_row_no_dict::<4, 6, $d>(state, sequences, reps, source)
                }
                (5, 4) => {
                    compress_block_lazy_row_no_dict::<5, 4, $d>(state, sequences, reps, source)
                }
                (5, 5) => {
                    compress_block_lazy_row_no_dict::<5, 5, $d>(state, sequences, reps, source)
                }
                (5, 6) => {
                    compress_block_lazy_row_no_dict::<5, 6, $d>(state, sequences, reps, source)
                }
                (6, 4) => {
                    compress_block_lazy_row_no_dict::<6, 4, $d>(state, sequences, reps, source)
                }
                (6, 5) => {
                    compress_block_lazy_row_no_dict::<6, 5, $d>(state, sequences, reps, source)
                }
                _ => compress_block_lazy_row_no_dict::<6, 6, $d>(state, sequences, reps, source),
            }
        };
    }
    match depth {
        0 => dispatch!(0),
        1 => dispatch!(1),
        _ => dispatch!(2),
    }
}

fn rewind_match(state: &MatchState, anchor: u32, start: u32, distance: u32) -> u32 {
    let window = &state.window;
    let prefix_distance = start - window.dictionary_limit;
    let previous = if distance <= prefix_distance {
        &window.prefix[..(prefix_distance - distance) as usize]
    } else {
        let dictionary = &attached_state(state).window;
        let length = dictionary.prefix.len() - (distance - prefix_distance) as usize;
        &dictionary.prefix[..length]
    };
    prefix_input(window, anchor, start)
        .iter()
        .rev()
        .zip(previous.iter().rev())
        .take_while(|(left, right)| left == right)
        .count() as u32
}

pub(super) fn compress_block_lazy_generic(
    state: &mut MatchState,
    sequences: &mut SequenceStore,
    reps: &mut [u32; 3],
    source: Range<u32>,
    method: SearchMethod,
    depth: u8,
    mode: DictionaryMode,
) -> Result<usize> {
    if mode == DictionaryMode::None
        && method == SearchMethod::RowHash
        && state.window.low_limit == state.window.dictionary_limit
        && depth <= 2
    {
        return dispatch_lazy_row_no_dict(state, sequences, reps, source, depth);
    }
    let Range {
        start: block_start,
        end,
    } = source;
    let prefix_start = state.window.dictionary_limit;
    if block_start < prefix_start || block_start > end || u64::from(end) > state.window.next_index {
        return Err(CodecError::WrongSourceSize);
    }
    let has_dictionary = matches!(
        mode,
        DictionaryMode::Attached | DictionaryMode::DedicatedSearch
    );
    let history = if has_dictionary {
        state
            .dictionary_match_state
            .as_ref()
            .ok_or(CodecError::WrongDictionary)?
            .window
            .prefix
            .len()
    } else {
        0
    };
    let available = (block_start - prefix_start) as usize + history;
    let mut current = block_start.saturating_add(u32::from(available == 0));
    let mut anchor = block_start;
    let [mut first, mut second, _] = *reps;
    let mut saved = [0; 2];
    if mode == DictionaryMode::None {
        let low = state.get_lowest_prefix_index(current, state.parameters.window_log);
        let max_distance = current - low;
        if first > max_distance {
            saved[0] = std::mem::take(&mut first);
        }
        if second > max_distance {
            saved[1] = std::mem::take(&mut second);
        }
    }
    if has_dictionary && (first as usize > available || second as usize > available) {
        return Err(CodecError::WrongDictionary);
    }

    state.lazy_skipping = false;
    let uses_rows = method == SearchMethod::RowHash;
    let margin = HASH_READ_SIZE + if uses_rows { ROW_HASH_CACHE_SIZE } else { 0 };
    let limit = end.saturating_sub(margin as u32);
    let min_match = state.parameters.min_match.clamp(4, 6);
    if uses_rows {
        row_fill_hash_cache(state, min_match, state.next_to_update, limit);
    }

    while current < limit {
        let mut start = current + 1;
        let mut best = Match {
            length: rep_match_length(state, prefix_input(&state.window, start, end), start, first),
            offbase: REPCODE1_TO_OFFBASE,
        };
        if best.length < 4 || depth != 0 {
            let candidate = search_max(state, current, end, method, mode);
            if candidate.length > best.length {
                best = candidate;
                start = current;
            }
        }

        if best.length < 4 {
            let step = ((current - anchor) >> SEARCH_STRENGTH) + 1;
            current = current.saturating_add(step);
            state.lazy_skipping = step > LAZY_SKIPPING_STEP;
            continue;
        }

        'lookahead: loop {
            for delay in 1..=depth {
                if current >= limit {
                    break 'lookahead;
                }
                current += 1;
                let rep = rep_match_length(
                    state,
                    prefix_input(&state.window, current, end),
                    current,
                    first,
                );
                let weight = i32::from(delay) + 2;
                if rep >= 4 && rep as i32 * weight > best.gain(weight) + 1 {
                    best = Match {
                        length: rep,
                        offbase: REPCODE1_TO_OFFBASE,
                    };
                    start = current;
                }

                let candidate = search_max(state, current, end, method, mode);
                let delay_cost = i32::from(delay) * 3 + 1;
                if candidate.length >= 4 && candidate.gain(4) > best.gain(4) + delay_cost {
                    best = candidate;
                    start = current;
                    continue 'lookahead;
                }
            }
            break;
        }

        if offbase_is_offset(best.offbase) {
            let distance = offbase_to_offset(best.offbase);
            let rewind = rewind_match(state, anchor, start, distance);
            start -= rewind;
            best.length += rewind as usize;
            second = first;
            first = distance;
        }
        sequences.store_seq(
            prefix_input(&state.window, anchor, start),
            best.offbase,
            best.length,
        )?;
        current = start + best.length as u32;
        anchor = current;
        if state.lazy_skipping {
            if uses_rows {
                row_fill_hash_cache(state, min_match, state.next_to_update, limit);
            }
            state.lazy_skipping = false;
        }

        while current <= limit {
            let length = rep_match_length(
                state,
                prefix_input(&state.window, current, end),
                current,
                second,
            );
            if length < 4 {
                break;
            }
            std::mem::swap(&mut first, &mut second);
            sequences.store_seq(&[], REPCODE1_TO_OFFBASE, length)?;
            current += length as u32;
            anchor = current;
        }
    }

    if saved[0] != 0 && first != 0 {
        saved[1] = saved[0];
    }
    reps[0] = if first != 0 { first } else { saved[0] };
    reps[1] = if second != 0 { second } else { saved[1] };
    Ok((end - anchor) as usize)
}

pub(super) fn compress_block_lazy_ext_dict_generic(
    state: &mut MatchState,
    sequences: &mut SequenceStore,
    reps: &mut [u32; 3],
    source: Range<u32>,
    method: SearchMethod,
    depth: u8,
) -> Result<usize> {
    let Range {
        start: block_start,
        end,
    } = source;
    let prefix_start = state.window.dictionary_limit;
    if block_start < prefix_start || block_start > end || u64::from(end) > state.window.next_index {
        return Err(CodecError::WrongSourceSize);
    }

    state.lazy_skipping = false;
    let uses_rows = method == SearchMethod::RowHash;
    let margin = HASH_READ_SIZE + if uses_rows { ROW_HASH_CACHE_SIZE } else { 0 };
    let Some(limit) = end.checked_sub(margin as u32) else {
        return Ok((end - block_start) as usize);
    };
    let min_match = state.parameters.min_match.clamp(4, 6);
    if uses_rows {
        row_fill_hash_cache(state, min_match, state.next_to_update, limit);
    }

    let rep_length = |state: &MatchState, current: u32, distance: u32| {
        let low = state.get_lowest_match_index(current, state.parameters.window_log);
        if distance == 0 || distance > current - low {
            return 0;
        }
        let index = current - distance;
        if !index_overlap_check(prefix_start, index) {
            return 0;
        }
        let window = &state.window;
        let input = prefix_input(window, current, end);
        if index < prefix_start {
            dictionary_match_length(input, external_at(window, index), &window.prefix)
        } else {
            dictionary_match_length(input, prefix_at(window, index), &[])
        }
    };

    let mut current = block_start.saturating_add(u32::from(block_start == prefix_start));
    let mut anchor = block_start;
    let [mut first, mut second, _] = *reps;
    while current < limit {
        let mut start = current + 1;
        let mut best = Match {
            length: rep_length(state, start, first),
            offbase: REPCODE1_TO_OFFBASE,
        };
        if depth != 0 || best.length < 4 {
            let candidate = search_max(state, current, end, method, DictionaryMode::External);
            if candidate.length > best.length {
                best = candidate;
                start = current;
            }
        }

        if best.length < 4 {
            let step = (current - anchor) >> SEARCH_STRENGTH;
            current = current.saturating_add(step + 1);
            state.lazy_skipping = step > LAZY_SKIPPING_STEP;
            continue;
        }

        'lookahead: loop {
            for delay in 1..=depth {
                if current >= limit {
                    break 'lookahead;
                }
                current += 1;
                let length = rep_length(state, current, first);
                let weight = i32::from(delay) + 2;
                if length >= 4 && length as i32 * weight > best.gain(weight) + 1 {
                    best = Match {
                        length,
                        offbase: REPCODE1_TO_OFFBASE,
                    };
                    start = current;
                }

                let candidate = search_max(state, current, end, method, DictionaryMode::External);
                let delay_cost = i32::from(delay) * 3 + 1;
                if candidate.length >= 4 && candidate.gain(4) > best.gain(4) + delay_cost {
                    best = candidate;
                    start = current;
                    continue 'lookahead;
                }
            }
            break;
        }

        if offbase_is_offset(best.offbase) {
            let distance = offbase_to_offset(best.offbase);
            let index = start - distance;
            let window = &state.window;
            // Backward extension must stay in the segment where the candidate started.
            let preceding = if index < prefix_start {
                &window.external_dictionary[..(index - window.low_limit) as usize]
            } else {
                &window.prefix[..(index - prefix_start) as usize]
            };
            let rewind = prefix_input(window, anchor, start)
                .iter()
                .rev()
                .zip(preceding.iter().rev())
                .take_while(|(left, right)| left == right)
                .count();
            start -= rewind as u32;
            best.length += rewind;
            second = first;
            first = distance;
        }

        sequences.store_seq(
            prefix_input(&state.window, anchor, start),
            best.offbase,
            best.length,
        )?;
        current = start + best.length as u32;
        anchor = current;
        if state.lazy_skipping {
            if uses_rows {
                row_fill_hash_cache(state, min_match, state.next_to_update, limit);
            }
            state.lazy_skipping = false;
        }

        while current <= limit {
            let length = rep_length(state, current, second);
            if length < 4 {
                break;
            }
            std::mem::swap(&mut first, &mut second);
            sequences.store_seq(&[], REPCODE1_TO_OFFBASE, length)?;
            current += length as u32;
            anchor = current;
        }
    }

    reps[0] = first;
    reps[1] = second;
    Ok((end - anchor) as usize)
}

// Only the slice callbacks, whose callers must pass the registered tail, infer a position.
fn registered_block_tail(window: &Window, src: &[u8]) -> Result<Range<u32>> {
    let end = u32::try_from(window.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
    if !window.prefix.ends_with(src) {
        return Err(CodecError::WrongSourceSize);
    }
    Ok(end - src.len() as u32..end)
}

pub(super) type RangeCompressor =
    fn(&mut MatchState, &mut SequenceStore, &mut [u32; 3], Range<u32>) -> Result<usize>;

macro_rules! block_compressors {
    (@parse External, $($arg:expr),+) => {
        compress_block_lazy_ext_dict_generic($($arg),+)
    };
    (@parse $dictionary:ident, $($arg:expr),+) => {
        compress_block_lazy_generic($($arg),+, DictionaryMode::$dictionary)
    };
    ($(
        ($strategy:ident, $row:literal, $method:ident, $depth:literal) {
            $($dictionary:ident => $name:ident),+ $(,)?
        }
    )+) => {
        mod indexed {
            use super::{
                compress_block_lazy_ext_dict_generic, compress_block_lazy_generic, DictionaryMode,
                MatchState, Range, Result, SearchMethod, SequenceStore,
            };

            $($(
                pub(super) fn $name(
                    state: &mut MatchState,
                    sequences: &mut SequenceStore,
                    reps: &mut [u32; 3],
                    source: Range<u32>,
                ) -> Result<usize> {
                    block_compressors!(@parse $dictionary,
                        state,
                        sequences,
                        reps,
                        source,
                        SearchMethod::$method,
                        $depth
                    )
                }
            )+)+
        }

        /// Select a parser for logical ranges in the registered prefix, including LDM literal gaps.
        pub(super) fn select_block_compressor_at(
            strategy: Strategy,
            dictionary: DictionaryMode,
            row: bool,
        ) -> Option<RangeCompressor> {
            match (strategy, dictionary, row) {
                $($(
                    (Strategy::$strategy, DictionaryMode::$dictionary, $row) => Some(indexed::$name),
                )+)+
                _ => None,
            }
        }

        $($(
            pub(super) fn $name(
                state: &mut MatchState,
                sequences: &mut SequenceStore,
                reps: &mut [u32; 3],
                src: &[u8],
            ) -> Result<usize> {
                let source = registered_block_tail(&state.window, src)?;
                indexed::$name(state, sequences, reps, source)
            }
        )+)+
    };
}

block_compressors! {
    (Greedy, false, HashChain, 0) {
        None => compress_block_greedy,
        External => compress_block_greedy_ext_dict,
        Attached => compress_block_greedy_dict_match_state,
        DedicatedSearch => compress_block_greedy_dedicated_dict_search,
    }
    (Greedy, true, RowHash, 0) {
        None => compress_block_greedy_row,
        External => compress_block_greedy_ext_dict_row,
        Attached => compress_block_greedy_dict_match_state_row,
        DedicatedSearch => compress_block_greedy_dedicated_dict_search_row,
    }
    (Lazy, false, HashChain, 1) {
        None => compress_block_lazy,
        External => compress_block_lazy_ext_dict,
        Attached => compress_block_lazy_dict_match_state,
        DedicatedSearch => compress_block_lazy_dedicated_dict_search,
    }
    (Lazy, true, RowHash, 1) {
        None => compress_block_lazy_row,
        External => compress_block_lazy_ext_dict_row,
        Attached => compress_block_lazy_dict_match_state_row,
        DedicatedSearch => compress_block_lazy_dedicated_dict_search_row,
    }
    (Lazy2, false, HashChain, 2) {
        None => compress_block_lazy2,
        External => compress_block_lazy2_ext_dict,
        Attached => compress_block_lazy2_dict_match_state,
        DedicatedSearch => compress_block_lazy2_dedicated_dict_search,
    }
    (Lazy2, true, RowHash, 2) {
        None => compress_block_lazy2_row,
        External => compress_block_lazy2_ext_dict_row,
        Attached => compress_block_lazy2_dict_match_state_row,
        DedicatedSearch => compress_block_lazy2_dedicated_dict_search_row,
    }
    (BtLazy2, false, BinaryTree, 2) {
        None => compress_block_btlazy2,
        External => compress_block_btlazy2_ext_dict,
        Attached => compress_block_btlazy2_dict_match_state,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{BlockCompressor, DictionaryMode, SequenceStore, Strategy};
    use super::*;
    use crate::{CompressionParameters, Result};

    #[allow(non_upper_case_globals)]
    mod implementation {
        use super::*;

        fn selected<const ID: usize>(
            _: &mut MatchState,
            _: &mut SequenceStore,
            _: &mut [u32; 3],
            _: &[u8],
        ) -> Result<usize> {
            Ok(ID)
        }

        macro_rules! callbacks {
            ($($name:ident = $id:literal),+ $(,)?) => {
                $(pub(super) const $name: BlockCompressor = selected::<$id>;)+
            };
        }

        callbacks! {
            compress_block_greedy = 1,
            compress_block_greedy_row = 2,
            compress_block_greedy_dict_match_state = 3,
            compress_block_greedy_dict_match_state_row = 4,
            compress_block_greedy_ext_dict = 0,
            compress_block_greedy_ext_dict_row = 0,
            compress_block_greedy_dedicated_dict_search = 0,
            compress_block_greedy_dedicated_dict_search_row = 0,
            compress_block_lazy = 0,
            compress_block_lazy_row = 0,
            compress_block_lazy_ext_dict = 0,
            compress_block_lazy_ext_dict_row = 0,
            compress_block_lazy_dict_match_state = 0,
            compress_block_lazy_dict_match_state_row = 0,
            compress_block_lazy_dedicated_dict_search = 0,
            compress_block_lazy_dedicated_dict_search_row = 0,
            compress_block_lazy2 = 0,
            compress_block_lazy2_row = 0,
            compress_block_lazy2_ext_dict = 0,
            compress_block_lazy2_ext_dict_row = 0,
            compress_block_lazy2_dict_match_state = 0,
            compress_block_lazy2_dict_match_state_row = 0,
            compress_block_lazy2_dedicated_dict_search = 0,
            compress_block_lazy2_dedicated_dict_search_row = 0,
            compress_block_btlazy2 = 0,
            compress_block_btlazy2_ext_dict = 0,
            compress_block_btlazy2_dict_match_state = 0,
        }
    }

    #[test]
    fn greedy_dispatch_selects_row_and_attached_dictionary_callbacks() {
        let mut state = MatchState {
            window: Default::default(),
            loaded_dictionary_end: None,
            next_to_update: 0,
            hash_log3: 0,
            row_hash_log: 0,
            tags: Vec::new(),
            hash_cache: Default::default(),
            hash_salt: 0,
            hash_salt_entropy: 0,
            hash_table: Vec::new(),
            hash_table3: Vec::new(),
            chain_table: Vec::new(),
            force_non_contiguous: false,
            dedicated_dictionary_search: false,
            optimal: None,
            dictionary_match_state: None,
            parameters: CompressionParameters::for_level(3, None, 0),
            ldm_sequences: None,
            prefetch_dictionary_tables: false,
            lazy_skipping: false,
        };
        for (dictionary, row, expected) in [
            (DictionaryMode::None, false, 1),
            (DictionaryMode::None, true, 2),
            (DictionaryMode::Attached, false, 3),
            (DictionaryMode::Attached, true, 4),
        ] {
            let compress =
                lazy_block_compressor!(implementation, Strategy::Greedy, dictionary, row)
                    .expect("greedy route");
            assert_eq!(
                compress(
                    &mut state,
                    &mut SequenceStore::default(),
                    &mut [1, 4, 8],
                    b""
                ),
                Ok(expected)
            );
        }
        assert!(lazy_block_compressor!(
            implementation,
            Strategy::Fast,
            DictionaryMode::None,
            false
        )
        .is_none());
    }

    fn match_state(src: &[u8]) -> MatchState {
        let parameters = CompressionParameters {
            hash_log: 10,
            chain_log: 8,
            search_log: 4,
            min_match: 4,
            ..CompressionParameters::for_level(9, None, 0)
        };
        let mut window = Window::default();
        window.update(src, true, None).unwrap();
        MatchState {
            next_to_update: window.dictionary_limit,
            window,
            loaded_dictionary_end: None,
            hash_log3: 0,
            row_hash_log: parameters.hash_log - parameters.search_log,
            tags: vec![0; 1 << parameters.hash_log],
            hash_cache: Default::default(),
            hash_salt: 0,
            hash_salt_entropy: 0,
            hash_table: vec![0; 1 << parameters.hash_log],
            hash_table3: Vec::new(),
            chain_table: vec![0; 1 << parameters.chain_log],
            force_non_contiguous: false,
            dedicated_dictionary_search: false,
            optimal: None,
            dictionary_match_state: None,
            parameters,
            ldm_sequences: None,
            prefetch_dictionary_tables: false,
            lazy_skipping: false,
        }
    }

    fn sequence_store() -> SequenceStore {
        SequenceStore {
            max_sequences: 256,
            max_literals: 4096,
            ..SequenceStore::default()
        }
    }

    #[test]
    fn greedy_lazy_and_tree_store_prefix_match_and_update_repeats() {
        let src = b"abcd".repeat(64);
        for compress in [
            compress_block_greedy as BlockCompressor,
            compress_block_lazy_row,
            compress_block_lazy2,
            compress_block_btlazy2,
        ] {
            let mut state = match_state(&src);
            let mut sequences = sequence_store();
            let mut reps = [1, 4, 8];
            assert_eq!(compress(&mut state, &mut sequences, &mut reps, &src), Ok(0));
            assert_eq!(sequences.literals, b"abcd");
            assert_eq!(sequences.sequences.len(), 1);
            assert_eq!(sequences.sequences[0].offset_base, offset_to_offbase(4));
            assert_eq!(sequences.sequence_length(0).unwrap().match_length, 252);
            assert_eq!(reps, [4, 1, 8]);
        }
    }

    #[test]
    fn prepared_dictionary_search_continues_into_prefix() {
        let src = b"Zabcdefgh".repeat(6);
        let dictionary = b"irrelevant-Zabcdefgh";
        for (compress, load) in [
            (
                compress_block_greedy_dict_match_state as BlockCompressor,
                (|state, target| {
                    insert_and_find_first_index(state, target);
                }) as LoadDedicatedDictionary,
            ),
            (compress_block_greedy_dict_match_state_row, row_update),
            (
                compress_block_greedy_dedicated_dict_search_row,
                dedicated_dict_search_lazy_load_dictionary,
            ),
            (compress_block_btlazy2_dict_match_state, |state, target| {
                // The prepared binary tree has a single root for this hash.
                let index = target - 1;
                let hash = hash_bytes(
                    prefix_at(&state.window, index),
                    state.parameters.hash_log,
                    4,
                );
                state.hash_table[hash] = index;
            }),
        ] {
            let mut state = match_state(&src);
            let mut prepared = match_state(dictionary);
            let target = prepared.window.next_index as u32 - HASH_READ_SIZE as u32;
            load(&mut prepared, target);
            state.dictionary_match_state = Some(std::sync::Arc::new(prepared));
            let mut sequences = sequence_store();
            let mut reps = [1, 4, 8];
            assert_eq!(compress(&mut state, &mut sequences, &mut reps, &src), Ok(0));
            assert!(sequences.literals.is_empty());
            assert_eq!(sequences.sequences.len(), 1);
            assert_eq!(sequences.sequences[0].offset_base, offset_to_offbase(9));
            assert_eq!(sequences.sequence_length(0).unwrap().match_length, 54);
        }
    }

    #[test]
    fn external_dictionary_parsers_rewind_and_continue_into_prefix() {
        let dictionary = b"unrelated--!abcdefgh";
        let src = b"!abcdefgh".repeat(12);
        for (strategy, row) in [
            (Strategy::Greedy, false),
            (Strategy::Greedy, true),
            (Strategy::Lazy, false),
            (Strategy::Lazy, true),
            (Strategy::Lazy2, false),
            (Strategy::Lazy2, true),
            (Strategy::BtLazy2, false),
        ] {
            let mut state = match_state(dictionary);
            let boundary = state.window.next_index as u32;
            let candidate = boundary - 8;
            if row {
                row_update(&mut state, candidate + 1);
            } else {
                let hash = hash_bytes(prefix_at(&state.window, candidate), 10, 4);
                state.hash_table[hash] = candidate;
            }
            state.window.update(&src, false, None).unwrap();
            state.next_to_update = boundary;
            let compress = select_block_compressor_at(strategy, DictionaryMode::External, row)
                .expect("external dictionary route");
            let mut sequences = sequence_store();
            let mut reps = [1, 4, 8];
            assert_eq!(
                compress(
                    &mut state,
                    &mut sequences,
                    &mut reps,
                    boundary..boundary + src.len() as u32,
                ),
                Ok(0)
            );
            assert!(sequences.literals.is_empty());
            assert_eq!(sequences.sequences.len(), 1);
            assert_eq!(sequences.sequences[0].offset_base, offset_to_offbase(9));
            assert_eq!(
                sequences.sequence_length(0).unwrap().match_length as usize,
                src.len()
            );
            assert_eq!(reps, [9, 1, 8]);
        }
    }

    #[test]
    fn external_dictionary_repeats_swap_offsets_and_leave_the_literal_tail() {
        let mut state = match_state(b"abcdWXYZrstu");
        let src = b"!!abcdWXYZabcd!!ab?0123456789#$%^&*()";
        state.next_to_update = state.window.next_index as u32;
        state.window.update(src, false, None).unwrap();
        let mut sequences = sequence_store();
        let mut reps = [14, 22, 8];
        assert_eq!(
            compress_block_greedy_ext_dict(&mut state, &mut sequences, &mut reps, src),
            Ok(src.len() - 18)
        );
        assert_eq!(sequences.literals, b"!!");
        assert_eq!(sequences.sequences.len(), 3);
        for (index, (literals, length)) in [(2, 8), (0, 4), (0, 4)].into_iter().enumerate() {
            assert_eq!(sequences.sequences[index].offset_base, REPCODE1_TO_OFFBASE);
            let sequence = sequences.sequence_length(index).unwrap();
            assert_eq!(
                (sequence.literal_length, sequence.match_length),
                (literals, length)
            );
        }
        assert_eq!(reps, [14, 22, 8]);
    }

    #[test]
    fn dedicated_dictionary_search_visits_packed_chain_after_cache() {
        let src = b"abcdMATCH-abcdefghijklmnopqrst";
        let dictionary = b"abcdMATCH-abcdwxyzabcdwxyzabcdwxyzabcdwxyz--------";
        let mut state = match_state(src);
        let mut prepared = match_state(dictionary);
        let target = prepared.window.next_index as u32 - HASH_READ_SIZE as u32;
        dedicated_dict_search_lazy_load_dictionary(&mut prepared, target);
        state.dictionary_match_state = Some(std::sync::Arc::new(prepared));
        let best = search_max(
            &mut state,
            2,
            src.len() as u32 + 2,
            SearchMethod::HashChain,
            DictionaryMode::DedicatedSearch,
        );
        assert_eq!(best.length, 14);
        assert_eq!(best.offbase, offset_to_offbase(dictionary.len() as u32));
    }

    #[test]
    fn selected_greedy_callback_uses_the_range_even_when_the_tail_matches() {
        let compress = select_block_compressor_at(Strategy::Greedy, DictionaryMode::None, false)
            .expect("greedy route");
        let mut span = b"abcdxabcd".to_vec();
        span.extend_from_slice(&[b'd'; 16]);
        for tail in [b"different tail".as_slice(), span.as_slice()] {
            let mut src = b"!".to_vec();
            src.extend_from_slice(&span);
            src.extend_from_slice(&[b'd'; 16]);
            src.extend_from_slice(tail);
            let mut state = match_state(&src);
            let mut sequences = sequence_store();
            let mut reps = [1, 4, 8];
            let start = state.window.dictionary_limit + 1;
            let range = start..start + span.len() as u32;
            assert_eq!(
                compress(&mut state, &mut sequences, &mut reps, range),
                Ok(0)
            );
            assert_eq!(sequences.literals, b"abcdx");
            assert_eq!(sequences.sequences.len(), 2);
            assert_eq!(sequences.sequences[0].offset_base, offset_to_offbase(5));
            assert_eq!(sequences.sequences[1].offset_base, REPCODE1_TO_OFFBASE);
            let repeat = sequences.sequence_length(1).unwrap();
            assert_eq!((repeat.literal_length, repeat.match_length), (0, 16));
            assert_eq!(reps, [1, 5, 8]);
        }
    }

    #[test]
    fn selected_lazy_and_tree_callbacks_stop_at_the_range_end() {
        let mut src = b"!".to_vec();
        src.extend_from_slice(&b"abcd".repeat(64));
        for (strategy, row) in [
            (Strategy::Lazy, true),
            (Strategy::Lazy2, false),
            (Strategy::BtLazy2, false),
        ] {
            let compress = select_block_compressor_at(strategy, DictionaryMode::None, row)
                .expect("lazy route");
            let mut state = match_state(&src);
            let mut sequences = sequence_store();
            let mut reps = [1, 4, 8];
            let start = state.window.dictionary_limit + 1;
            assert_eq!(
                compress(&mut state, &mut sequences, &mut reps, start..start + 128),
                Ok(0)
            );
            assert_eq!(sequences.literals, b"abcd");
            assert_eq!(sequences.sequences.len(), 1);
            assert_eq!(sequences.sequences[0].offset_base, offset_to_offbase(4));
            assert_eq!(sequences.sequence_length(0).unwrap().match_length, 124);
        }
    }
}
