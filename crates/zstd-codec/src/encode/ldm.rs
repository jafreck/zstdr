/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under both the BSD-style license (found in the
 * LICENSE file in the root directory of this source tree) and the GPLv2 (found
 * in the COPYING file in the root directory of this source tree).
 * You may select, at your option, one of the above-listed licenses.
 */

//! Long-distance match sampling, history tables, and raw sequence cursors.

use std::mem::size_of;
use std::sync::Arc;

use zstd_core::xxhash::xxh64;

use super::ldm_geartab::LDM_GEAR_TAB;
use super::{
    count, count_2segments, double_fast, fast, lazy, offset_to_offbase, opt, row_match_finder_used,
    update_rep, workspace, CodecError, CompressionParameters, DictionaryMode, DictionaryTableLoad,
    LdmEntry, LdmMatchCandidate, LdmParameters, LdmState, MatchState, ParameterSwitch, RawSequence,
    RawSequenceStore, Repcodes, Result, SequenceStore, Strategy, TableFillPurpose, CHUNKSIZE_MAX,
    EMPTY_RAW_SEQUENCE_STORE, HASH_READ_SIZE, MAX_BLOCK_SIZE,
};
use crate::wire::FrameHeader;

const LDM_BUCKET_SIZE_LOG: u32 = 4;
const LDM_MIN_MATCH_LENGTH: u32 = 64;
const LDM_HASH_RLOG: u32 = 7;

pub(super) const LDM_DEFAULT_WINDOW_LOG: u32 = FrameHeader::DEFAULT_WINDOW_LOG_LIMIT;

struct RollingHashState {
    rolling: u64,
    stop_mask: u64,
}

fn gear_step(hash: u64, byte: u8) -> u64 {
    (hash << 1).wrapping_add(LDM_GEAR_TAB[usize::from(byte)])
}

impl RollingHashState {
    fn new(params: &LdmParameters) -> Self {
        let bits = params.min_match_length.min(u64::BITS);
        let rate = params.hash_rate_log;
        let mask = (1u64 << rate) - 1;
        let stop_mask = if rate > 0 && rate <= bits {
            mask << (bits - rate)
        } else {
            mask
        };
        Self {
            rolling: u64::from(u32::MAX),
            stop_mask,
        }
    }

    fn reset_hash(&self, input: &[u8]) -> u64 {
        // The reference computes this hash locally without changing the saved state.
        input.iter().copied().fold(self.rolling, gear_step)
    }

    fn feed(&mut self, input: &[u8], splits: &mut [usize]) -> (usize, usize) {
        debug_assert!(!splits.is_empty());
        let mut num_splits = 0;
        let mut hash = self.rolling;
        for (index, &byte) in input.iter().enumerate() {
            hash = gear_step(hash, byte);
            if hash & self.stop_mask == 0 {
                let consumed = index + 1;
                splits[num_splits] = consumed;
                num_splits += 1;
                if num_splits == splits.len() {
                    self.rolling = hash;
                    return (consumed, num_splits);
                }
            }
        }
        self.rolling = hash;
        (input.len(), num_splits)
    }
}

pub(super) fn adjust_parameters(params: &mut LdmParameters, compression: &CompressionParameters) {
    let strategy = compression.strategy;
    let hash_log_range = CompressionParameters::LDM_HASH_LOG_RANGE;
    let max_bucket_log = *CompressionParameters::LDM_BUCKET_SIZE_LOG_RANGE.end();
    params.window_log = compression.window_log;
    if params.hash_rate_log == 0 {
        params.hash_rate_log = if params.hash_log > 0 {
            params.window_log.saturating_sub(params.hash_log)
        } else {
            LDM_HASH_RLOG - strategy as u32 / 3
        };
    }
    if params.hash_log == 0 {
        params.hash_log = params
            .window_log
            .wrapping_sub(params.hash_rate_log)
            .clamp(*hash_log_range.start(), *hash_log_range.end());
    }
    if params.min_match_length == 0 {
        params.min_match_length = if strategy >= Strategy::BtUltra {
            LDM_MIN_MATCH_LENGTH / 2
        } else {
            LDM_MIN_MATCH_LENGTH
        };
    }
    if params.bucket_size_log == 0 {
        params.bucket_size_log = (strategy as u32).clamp(LDM_BUCKET_SIZE_LOG, max_bucket_log);
    }
    params.bucket_size_log = params.bucket_size_log.min(params.hash_log);
}

pub(super) fn get_table_size(params: LdmParameters) -> usize {
    if params.mode != ParameterSwitch::Enable {
        return 0;
    }
    let entries = 1usize << params.hash_log;
    let buckets = entries >> params.bucket_size_log.min(params.hash_log);
    workspace::alloc_size(buckets).wrapping_add(workspace::alloc_size(
        entries.wrapping_mul(size_of::<LdmEntry>()),
    ))
}

pub(super) fn get_max_nb_seq(params: LdmParameters, max_chunk_size: usize) -> usize {
    if params.mode == ParameterSwitch::Enable {
        max_chunk_size / params.min_match_length as usize
    } else {
        0
    }
}

fn get_bucket(hash: u32, bucket_size_log: u32) -> usize {
    (hash as usize) << bucket_size_log
}

fn insert_entry(state: &mut LdmState, hash: u32, entry: LdmEntry, bucket_size_log: u32) {
    let bucket_offset = &mut state.bucket_offsets[hash as usize];
    let offset = usize::from(*bucket_offset);
    state.hash_table[get_bucket(hash, bucket_size_log) + offset] = entry;
    *bucket_offset = ((offset + 1) & ((1usize << bucket_size_log) - 1)) as u8;
}

fn count_backwards_match(input: &[u8], candidate: &[u8]) -> usize {
    input
        .iter()
        .rev()
        .zip(candidate.iter().rev())
        .take_while(|(left, right)| left == right)
        .count()
}

fn count_backwards_match_2segments(
    input: &[u8],
    candidate: &[u8],
    preceding_dictionary: &[u8],
) -> usize {
    let matched = count_backwards_match(input, candidate);
    if matched == candidate.len() {
        matched + count_backwards_match(&input[..input.len() - matched], preceding_dictionary)
    } else {
        matched
    }
}

pub(super) fn fill_fast_tables(state: &mut MatchState, end: u32) -> Result<()> {
    match state.parameters.strategy {
        Strategy::Fast => fast::fill_hash_table(
            state,
            end,
            DictionaryTableLoad::Fast,
            TableFillPurpose::Context,
        ),
        Strategy::DoubleFast => double_fast::fill_double_hash_table(
            state,
            end,
            DictionaryTableLoad::Fast,
            TableFillPurpose::Context,
        ),
        _ => Ok(()),
    }
}

pub(super) fn fill_hash_table(
    state: &mut LdmState,
    params: &LdmParameters,
    input_start: u32,
    input: &[u8],
) -> Result<()> {
    let size = u32::try_from(input.len()).map_err(|_| CodecError::FrameIndexTooLarge)?;
    input_start
        .checked_add(size)
        .ok_or(CodecError::FrameIndexTooLarge)?;

    let min_match = params.min_match_length as usize;
    let hash_mask = (1u32 << (params.hash_log - params.bucket_size_log)) - 1;
    let mut gear = RollingHashState::new(params);
    let mut ip = 0;
    while ip < input.len() {
        let (hashed, num_splits) = gear.feed(&input[ip..], &mut state.split_indices);
        for n in 0..num_splits {
            let end = ip + state.split_indices[n];
            if end >= min_match {
                let split = end - min_match;
                let hash = xxh64(&input[split..end], 0);
                let entry = LdmEntry {
                    offset: input_start + split as u32,
                    checksum: (hash >> 32) as u32,
                };
                insert_entry(
                    state,
                    hash as u32 & hash_mask,
                    entry,
                    params.bucket_size_log,
                );
            }
        }
        ip += hashed;
    }
    Ok(())
}

pub(super) fn limit_table_update(state: &mut MatchState, anchor: u32) {
    let gap = anchor.saturating_sub(state.next_to_update);
    if gap > 1024 {
        state.next_to_update = anchor - (gap - 1024).min(512);
    }
}

fn generate_sequences_internal(
    state: &mut LdmState,
    sequences: &mut RawSequenceStore,
    params: &LdmParameters,
    chunk_start: u32,
    input: &[u8],
) -> Result<usize> {
    let min_match = params.min_match_length as usize;
    if input.len() < min_match {
        return Ok(input.len());
    }

    let mut gear = RollingHashState::new(params);
    let _ = gear.reset_hash(&input[..min_match]);
    let mut ip = min_match;
    let mut anchor = 0;
    let limit = input.len().saturating_sub(HASH_READ_SIZE);
    let hash_mask = (1u32 << (params.hash_log - params.bucket_size_log)) - 1;
    let bucket_size = 1usize << params.bucket_size_log;

    while ip < limit {
        let (hashed, num_splits) = gear.feed(&input[ip..limit], &mut state.split_indices);
        for n in 0..num_splits {
            let end = ip + state.split_indices[n];
            let split_index = end - min_match;
            let digest = xxh64(&input[split_index..end], 0);
            let hash = digest as u32 & hash_mask;
            state.candidates[n] = LdmMatchCandidate {
                split_index,
                hash,
                checksum: (digest >> 32) as u32,
                bucket_start: get_bucket(hash, params.bucket_size_log),
            };
        }

        let mut next = ip + hashed;
        for n in 0..num_splits {
            let LdmMatchCandidate {
                split_index: split,
                hash,
                checksum,
                bucket_start,
            } = state.candidates[n];
            let new_entry = LdmEntry {
                offset: chunk_start + split as u32,
                checksum,
            };

            if split < anchor {
                insert_entry(state, hash, new_entry, params.bucket_size_log);
                continue;
            }

            let window = &state.window;
            let dictionary_limit = window.dictionary_limit;
            let ext_dict = window.has_ext_dict();
            let lowest_index = if ext_dict {
                window.low_limit
            } else {
                dictionary_limit
            };
            let input_after = &input[split..];
            let input_before = &input[anchor..split];
            let mut best = None;
            let mut best_len = 0;
            for entry in &state.hash_table[bucket_start..][..bucket_size] {
                if entry.checksum != checksum
                    || entry.offset <= lowest_index
                    || entry.offset >= new_entry.offset
                {
                    continue;
                }

                let forward;
                let backward;
                if entry.offset < dictionary_limit {
                    let index = (entry.offset - lowest_index) as usize;
                    let dictionary = &window.external_dictionary;
                    forward = count_2segments(input_after, &dictionary[index..], &window.prefix);
                    if forward < min_match {
                        continue;
                    }
                    backward = count_backwards_match(input_before, &dictionary[..index]);
                } else {
                    let index = (entry.offset - dictionary_limit) as usize;
                    let prefix = &window.prefix;
                    forward = count(input_after, &prefix[index..]);
                    if forward < min_match {
                        continue;
                    }
                    backward = if ext_dict {
                        count_backwards_match_2segments(
                            input_before,
                            &prefix[..index],
                            &window.external_dictionary,
                        )
                    } else {
                        count_backwards_match(input_before, &prefix[..index])
                    };
                }

                let total = forward + backward;
                if total > best_len {
                    best_len = total;
                    best = Some((entry.offset, forward, backward));
                }
            }

            if let Some((match_offset, forward, backward)) = best {
                if sequences.sequences.len() == sequences.max_sequences {
                    return Err(CodecError::DestinationTooSmall);
                }
                sequences.sequences.try_reserve(1)?;
                sequences.sequences.push(RawSequence {
                    offset: new_entry.offset - match_offset,
                    literal_length: (split - backward - anchor) as u32,
                    match_length: best_len as u32,
                });
                anchor = split + forward;
            }
            insert_entry(state, hash, new_entry, params.bucket_size_log);

            if anchor > next {
                // Skip later samples within a repetition that extends beyond the hashed batch.
                let _ = gear.reset_hash(&input[anchor - min_match..anchor]);
                next = anchor;
                break;
            }
        }
        ip = next;
    }
    Ok(input.len() - anchor)
}

fn reduce_table(table: &mut [LdmEntry], correction: u32) {
    for entry in table {
        entry.offset = entry.offset.saturating_sub(correction);
    }
}

/// Generates raw sequences for input already registered in the window. Keep
/// the source slice separate: enforcing distance can discard early chunk bytes
/// from match history even though they must still be scanned for splits.
pub(super) fn generate_sequences(
    state: &mut LdmState,
    sequences: &mut RawSequenceStore,
    params: &LdmParameters,
    input_start: u64,
    input: &[u8],
) -> Result<()> {
    const MAX_CHUNK_SIZE: usize = 1 << 20;
    const _: () = assert!(MAX_CHUNK_SIZE <= CHUNKSIZE_MAX as usize);

    if input_start
        .checked_add(input.len() as u64)
        .is_none_or(|end| end > state.window.next_index)
    {
        return Err(CodecError::WrongSourceSize);
    }
    debug_assert!(sequences.position <= sequences.sequences.len());
    debug_assert!(sequences.sequences.len() <= sequences.max_sequences);

    let mut chunk_start = input_start;
    let mut leftover = 0usize;
    let max_distance = 1u32 << params.window_log;
    for chunk in input.chunks(MAX_CHUNK_SIZE) {
        let previous_count = sequences.sequences.len();
        if previous_count == sequences.max_sequences {
            break;
        }
        let mut start = u32::try_from(chunk_start).map_err(|_| CodecError::FrameIndexTooLarge)?;
        let mut end = start
            .checked_add(chunk.len() as u32)
            .ok_or(CodecError::FrameIndexTooLarge)?;
        if state.window.need_overflow_correction(
            0,
            max_distance,
            state.loaded_dictionary_end,
            start,
            end,
        ) {
            let correction = state.window.correct_overflow(0, max_distance, start);
            reduce_table(&mut state.hash_table, correction);
            state.loaded_dictionary_end = None;
            start -= correction;
            end -= correction;
        }
        state.window.enforce_max_distance(
            end,
            max_distance,
            &mut state.loaded_dictionary_end,
            None,
        );

        let tail = generate_sequences_internal(state, sequences, params, start, chunk)?;
        if let Some(first) = sequences.sequences.get_mut(previous_count) {
            first.literal_length = first.literal_length.wrapping_add(leftover as u32);
            leftover = tail;
        } else {
            debug_assert_eq!(tail, chunk.len());
            leftover += chunk.len();
        }
        chunk_start = u64::from(end);
    }
    Ok(())
}

pub(super) fn skip_sequences(store: &mut RawSequenceStore, mut bytes: usize, min_match: u32) {
    while bytes > 0 && store.position < store.sequences.len() {
        let seq = &mut store.sequences[store.position];
        if bytes <= seq.literal_length as usize {
            seq.literal_length -= bytes as u32;
            return;
        }

        bytes -= seq.literal_length as usize;
        seq.literal_length = 0;
        if bytes < seq.match_length as usize {
            seq.match_length -= bytes as u32;
            if seq.match_length < min_match {
                let remaining = seq.match_length;
                store.position += 1;
                if let Some(next) = store.sequences.get_mut(store.position) {
                    next.literal_length = next.literal_length.wrapping_add(remaining);
                }
            }
            return;
        }
        bytes -= seq.match_length as usize;
        seq.match_length = 0;
        store.position += 1;
    }
}

pub(super) fn maybe_split_sequence(
    store: &mut RawSequenceStore,
    remaining: u32,
    min_match: u32,
) -> RawSequence {
    let mut sequence = store.sequences[store.position];
    debug_assert!(sequence.offset > 0);
    if remaining >= sequence.literal_length.wrapping_add(sequence.match_length) {
        store.position += 1;
        return sequence;
    }
    if remaining <= sequence.literal_length {
        sequence.offset = 0;
    } else {
        sequence.match_length = remaining - sequence.literal_length;
        if sequence.match_length < min_match {
            sequence.offset = 0;
        }
    }
    skip_sequences(store, remaining as usize, min_match);
    sequence
}

pub(super) fn skip_raw_seq_store_bytes(store: &mut RawSequenceStore, bytes: usize) {
    let mut pos = (store.position_in_sequence as u32).wrapping_add(bytes as u32);
    while pos != 0 && store.position < store.sequences.len() {
        let seq = store.sequences[store.position];
        let length = seq.literal_length.wrapping_add(seq.match_length);
        if pos < length {
            store.position_in_sequence = pos as usize;
            return;
        }
        pos -= length;
        store.position += 1;
    }
    store.position_in_sequence = 0;
}

/// Parse a block at its logical window position and return its trailing literal count.
pub(super) fn block_compress(
    raw: &mut RawSequenceStore,
    state: &mut MatchState,
    sequences: &mut SequenceStore,
    reps: &mut Repcodes,
    row_match_finder: ParameterSwitch,
    block_start: u32,
    src: &[u8],
) -> Result<usize> {
    if src.len() > MAX_BLOCK_SIZE {
        return Err(CodecError::WrongSourceSize);
    }
    let block_end = block_start
        .checked_add(src.len() as u32)
        .ok_or(CodecError::FrameIndexTooLarge)?;
    let start_in_prefix = state
        .window
        .next_index
        .checked_sub(u64::from(block_start))
        .and_then(|distance| {
            state
                .window
                .prefix
                .len()
                .checked_sub(distance.try_into().ok()?)
        });
    if block_start < state.window.dictionary_limit
        || start_in_prefix.and_then(|start| state.window.prefix.get(start..)?.get(..src.len()))
            != Some(src)
    {
        return Err(CodecError::WrongSourceBuffer);
    }

    let strategy = state.parameters.strategy;
    let dictionary = state.dict_mode();
    if strategy >= Strategy::BtOpt {
        // The optimal parser only borrows candidates. Move the store into its
        // shared field for this call so advancing the cursor doesn't copy the table.
        let previous = state
            .ldm_sequences
            .replace(Arc::new(std::mem::replace(raw, EMPTY_RAW_SEQUENCE_STORE)));
        let result = opt::compress_block_at(
            state,
            sequences,
            reps,
            src,
            block_start,
            strategy,
            dictionary,
        );
        let candidates = std::mem::replace(&mut state.ldm_sequences, previous)
            .and_then(Arc::into_inner)
            .expect("optimal parser does not retain the raw sequence store");
        *raw = candidates;
        let trailing = result?;
        skip_raw_seq_store_bytes(raw, src.len());
        return Ok(trailing);
    }

    let row = row_match_finder_used(strategy, row_match_finder);
    let parse = match (strategy, dictionary) {
        (Strategy::Fast | Strategy::DoubleFast, DictionaryMode::DedicatedSearch) => {
            return Err(CodecError::UnsupportedParameterCombination);
        }
        (Strategy::Fast | Strategy::DoubleFast, _) => None,
        _ => Some(
            lazy::select_block_compressor_at(strategy, dictionary, row)
                .ok_or(CodecError::UnsupportedParameterCombination)?,
        ),
    };
    let parse_gap =
        |state: &mut MatchState, sequences: &mut SequenceStore, reps: &mut Repcodes, start, end| {
            limit_table_update(state, start);
            fill_fast_tables(state, start)?;
            let range = start..end;
            match parse {
                Some(parse) => parse(state, sequences, reps, range),
                None if strategy == Strategy::Fast => {
                    fast::compress_block_fast_at(state, sequences, reps, range, dictionary)
                }
                None => double_fast::compress_block_double_fast_at(
                    state, sequences, reps, range, dictionary,
                ),
            }
        };

    let min_match = state.parameters.min_match;
    let mut pos = block_start;
    while raw.position < raw.sequences.len() && pos < block_end {
        let sequence = maybe_split_sequence(raw, block_end - pos, min_match);
        if sequence.offset == 0 {
            break;
        }

        let lit_end = pos + sequence.literal_length;
        let trailing = parse_gap(state, sequences, reps, pos, lit_end)?;
        let lit_end_in_block = (lit_end - block_start) as usize;
        let literals = &src[lit_end_in_block - trailing..lit_end_in_block];
        let offset_base = offset_to_offbase(sequence.offset);
        update_rep(reps, offset_base, literals.is_empty());
        sequences.store_seq(literals, offset_base, sequence.match_length as usize)?;
        pos = lit_end + sequence.match_length;
    }
    parse_gap(state, sequences, reps, pos, block_end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{
        reset_match_state, CompressionResetPolicy, Encoder, IndexResetPolicy, ResetTarget, Window,
        INITIAL_REPEAT_OFFSETS, LDM_BATCH_SIZE,
    };

    fn block_encoder(strategy: Strategy, input: &[u8]) -> (Encoder, u32) {
        let mut encoder =
            Encoder::new_with_fixed_workspace(Box::new([]), vec![0; 1 << 20].into_boxed_slice(), 0)
                .unwrap();
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        reset_match_state(
            state,
            &mut encoder.workspace,
            &CompressionParameters {
                window_log: 17,
                chain_log: 9,
                hash_log: 9,
                search_log: 5,
                min_match: 4,
                target_length: 16,
                strategy,
            },
            ParameterSwitch::Disable,
            CompressionResetPolicy::MakeClean,
            IndexResetPolicy::Reset,
            ResetTarget::Context,
        )
        .unwrap();
        let start = state.window.next_index as u32;
        state.window.update(input, true, None).unwrap();
        (encoder, start)
    }

    #[test]
    fn block_compress_rejects_a_mismatched_slice_without_consuming_the_candidate() {
        let src = b"abcdabcd";
        let (mut encoder, start) = block_encoder(Strategy::Fast, src);
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        let mut raw = RawSequenceStore {
            sequences: vec![RawSequence {
                offset: 4,
                literal_length: 4,
                match_length: 4,
            }],
            max_sequences: 1,
            ..EMPTY_RAW_SEQUENCE_STORE
        };
        let mut store = SequenceStore {
            max_sequences: 1,
            max_literals: src.len(),
            ..SequenceStore::default()
        };
        let mut reps = INITIAL_REPEAT_OFFSETS;

        assert_eq!(
            block_compress(
                &mut raw,
                state,
                &mut store,
                &mut reps,
                ParameterSwitch::Disable,
                start,
                b"abcdabce",
            ),
            Err(CodecError::WrongSourceBuffer)
        );
        assert_eq!(raw.position, 0);
        assert!(store.sequences.is_empty());
        assert_eq!(reps, INITIAL_REPEAT_OFFSETS);

        assert_eq!(
            block_compress(
                &mut raw,
                state,
                &mut store,
                &mut reps,
                ParameterSwitch::Disable,
                start,
                src,
            ),
            Ok(0)
        );
        assert_eq!(raw.position, 1);
        assert_eq!(store.literals, b"abcd");
        assert_eq!(store.sequence_length(0).unwrap().match_length, 4);
    }

    #[test]
    fn block_compress_forces_a_match_across_two_blocks_in_one_registered_prefix() {
        let src = b"abcdefghijklmnop!abcdefghijklmnop?";
        let (mut encoder, start) = block_encoder(Strategy::Fast, src);
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        let mut raw = RawSequenceStore {
            sequences: vec![RawSequence {
                offset: 17,
                literal_length: 17,
                match_length: 16,
            }],
            max_sequences: 1,
            ..EMPTY_RAW_SEQUENCE_STORE
        };
        let mut reps = INITIAL_REPEAT_OFFSETS;
        for (index, input, trailing) in [(0, &src[..25], 0), (25, &src[25..], 1)] {
            let mut store = SequenceStore {
                max_sequences: 4,
                max_literals: src.len(),
                ..SequenceStore::default()
            };
            assert_eq!(
                block_compress(
                    &mut raw,
                    state,
                    &mut store,
                    &mut reps,
                    ParameterSwitch::Disable,
                    start + index,
                    input,
                ),
                Ok(trailing)
            );
            assert_eq!(store.sequences.len(), 1);
            assert_eq!(store.sequences[0].offset_base, offset_to_offbase(17));
            assert_eq!(store.literals, if index == 0 { &src[..17] } else { &[] });
        }
        assert_eq!(raw.position, 1);
        assert_eq!(reps, [17, 17, INITIAL_REPEAT_OFFSETS[0]]);
    }

    #[test]
    fn block_compress_optimal_advances_the_raw_cursor_without_forcing_a_short_match() {
        let src = b"abcdabcd";
        let (mut encoder, start) = block_encoder(Strategy::BtOpt, src);
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        let mut raw = RawSequenceStore {
            sequences: vec![RawSequence {
                offset: 4,
                literal_length: 4,
                match_length: 4,
            }],
            max_sequences: 1,
            ..EMPTY_RAW_SEQUENCE_STORE
        };
        let mut store = SequenceStore::default();
        let mut reps = INITIAL_REPEAT_OFFSETS;
        assert_eq!(
            block_compress(
                &mut raw,
                state,
                &mut store,
                &mut reps,
                ParameterSwitch::Disable,
                start,
                &src[..6],
            ),
            Ok(6)
        );
        assert!(store.sequences.is_empty());
        assert_eq!(reps, INITIAL_REPEAT_OFFSETS);
        assert_eq!((raw.position, raw.position_in_sequence), (0, 6));
        assert_eq!(raw.sequences[0].match_length, 4);
    }

    fn parameters() -> LdmParameters {
        LdmParameters {
            mode: ParameterSwitch::Enable,
            hash_log: 10,
            bucket_size_log: 2,
            min_match_length: 4,
            hash_rate_log: 0,
            window_log: 10,
        }
    }

    fn state(params: LdmParameters) -> LdmState {
        LdmState {
            window: Window::default(),
            hash_table: vec![LdmEntry::default(); 1 << params.hash_log],
            loaded_dictionary_end: None,
            bucket_offsets: vec![0; 1 << (params.hash_log - params.bucket_size_log)],
            split_indices: [0; LDM_BATCH_SIZE],
            candidates: [LdmMatchCandidate::default(); LDM_BATCH_SIZE],
        }
    }

    #[test]
    fn gear_warmup_preserves_state_and_feed_stops_at_the_batch_limit() {
        let mut gear = RollingHashState::new(&parameters());
        let hash = gear.reset_hash(&[0]);
        assert_eq!(hash, 0xf5b8_f72e_5f77_775a);
        assert_eq!(gear.rolling, u64::from(u32::MAX));

        let mut splits = [0; 1];
        assert_eq!(gear.feed(&[0, 1], &mut splits), (1, 1));
        assert_eq!(splits, [1]);
        assert_eq!(gear.rolling, hash);
        let next = gear.reset_hash(&[1, 2]);
        assert_eq!(gear.feed(&[1, 2], &mut [0; 2]), (2, 2));
        assert_eq!(gear.rolling, next);
    }

    #[test]
    fn gear_sampling_reports_only_matching_positions_across_feeds() {
        let mut params = parameters();
        params.hash_rate_log = 1;
        params.min_match_length = 1;
        let mut gear = RollingHashState::new(&params);
        let mut splits = [0; 2];
        assert_eq!(gear.feed(&[5, 0, 7], &mut splits), (3, 1));
        assert_eq!(splits[0], 2);
        assert_eq!(gear.feed(&[5, 7, 1, 0, 0], &mut splits), (4, 2));
        assert_eq!(splits, [3, 4]);
    }

    #[test]
    fn generated_match_spans_dictionary_and_prefix() {
        let params = parameters();
        let mut state = state(params);
        let dictionary = b"xabcdefghijklmnop";
        let dict_start = state.window.next_index;
        state.window.update(dictionary, true, None).unwrap();
        let input_start = state.window.next_index;
        state.loaded_dictionary_end = Some(input_start as u32);
        fill_hash_table(&mut state, &params, dict_start as u32, dictionary).unwrap();

        let input = b"abcdefghijklmnopabcdefghijklmnop!";
        state.window.update(input, false, None).unwrap();
        let mut store = RawSequenceStore {
            max_sequences: get_max_nb_seq(params, input.len()),
            ..EMPTY_RAW_SEQUENCE_STORE
        };
        generate_sequences(&mut state, &mut store, &params, input_start, input).unwrap();
        assert_eq!(store.sequences.len(), 1);
        let seq = store.sequences[0];
        assert_eq!(
            (seq.literal_length, seq.match_length, seq.offset),
            (0, 32, 16)
        );
    }

    #[test]
    fn generation_reports_capacity_exhaustion_after_an_accepted_match() {
        let params = parameters();
        let mut state = state(params);
        let mut input = [b'a'; 192];
        input[96..].fill(b'b');
        let start = state.window.next_index;
        state.window.update(&input, true, None).unwrap();
        let mut store = RawSequenceStore {
            max_sequences: 1,
            ..EMPTY_RAW_SEQUENCE_STORE
        };
        assert_eq!(
            generate_sequences(&mut state, &mut store, &params, start, &input),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(store.sequences.len(), 1);
        let seq = store.sequences[0];
        assert_eq!(
            (seq.literal_length, seq.match_length, seq.offset),
            (1, 95, 1)
        );
    }

    #[test]
    fn splitting_folds_a_short_remainder_but_byte_skipping_keeps_records() {
        let first = RawSequence {
            offset: 20,
            literal_length: 3,
            match_length: 8,
        };
        let second = RawSequence {
            offset: 12,
            literal_length: 2,
            match_length: 6,
        };
        let mut store = RawSequenceStore {
            sequences: vec![first, second],
            max_sequences: 2,
            ..EMPTY_RAW_SEQUENCE_STORE
        };
        skip_raw_seq_store_bytes(&mut store, 9);
        assert_eq!((store.position, store.position_in_sequence), (0, 9));
        assert_eq!(store.sequences[0].match_length, 8);
        skip_raw_seq_store_bytes(&mut store, 2);
        assert_eq!((store.position, store.position_in_sequence), (1, 0));

        store.position = 0;
        let split = maybe_split_sequence(&mut store, 9, 4);
        assert_eq!(
            (split.offset, split.literal_length, split.match_length),
            (20, 3, 6)
        );
        assert_eq!(store.position, 1);
        assert_eq!(store.sequences[1].literal_length, 4);
    }
}
