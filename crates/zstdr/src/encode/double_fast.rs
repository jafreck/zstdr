// SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-only
// Copyright (c) Meta Platforms, Inc. and affiliates.

//! Double-fast match finding with separate long and short hash tables.

use std::ops::Range;

use super::{
    compare_packed_tags, count, count_2segments, hash_bytes, offset_to_offbase, write_tagged_index,
    CodecError, CompressionParameters, DictionaryMode, DictionaryTableLoad, MatchState, Repcodes,
    Result, SequenceStore, TableFillPurpose, Window, HASH_READ_SIZE, REPCODE1_TO_OFFBASE,
    SEARCH_STRENGTH, SHORT_CACHE_TAG_BITS,
};

#[derive(Clone, Copy)]
struct Segment<'a> {
    start: usize,
    bytes: &'a [u8],
}

impl<'a> Segment<'a> {
    fn ending_at(bytes: &'a [u8], end: u64) -> Result<Self> {
        let start = end
            .checked_sub(bytes.len() as u64)
            .ok_or(CodecError::WrongSourceBuffer)?;
        Ok(Self {
            start: usize::try_from(start).map_err(|_| CodecError::FrameIndexTooLarge)?,
            bytes,
        })
    }

    fn prefix(window: &'a Window, end: u32) -> Result<Self> {
        let prefix = Self::ending_at(&window.prefix, window.next_index)?;
        let length = (end as usize)
            .checked_sub(prefix.start)
            .ok_or(CodecError::WrongSourceBuffer)?;
        Ok(Self {
            bytes: prefix
                .bytes
                .get(..length)
                .ok_or(CodecError::WrongSourceBuffer)?,
            ..prefix
        })
    }

    fn for_block(window: &'a Window, source: &Range<u32>) -> Result<Self> {
        let prefix = Self::prefix(window, source.end)?;
        if source.start > source.end || prefix.get(source.start as usize).is_none() {
            return Err(CodecError::WrongSourceBuffer);
        }
        Ok(prefix)
    }

    #[inline(always)]
    fn end(self) -> usize {
        self.start + self.bytes.len()
    }

    #[inline(always)]
    fn get(self, index: usize) -> Option<&'a [u8]> {
        self.bytes.get(index.checked_sub(self.start)?..)
    }

    #[inline(always)]
    fn at(self, index: usize) -> &'a [u8] {
        &self.bytes[index - self.start..]
    }

    #[inline(always)]
    fn from(self, start: usize) -> Self {
        let start = start.max(self.start);
        Self {
            start,
            bytes: self.at(start),
        }
    }
}

#[derive(Clone, Copy)]
struct Candidate<'a> {
    segment: Segment<'a>,
    index: usize,
    distance: usize,
    continuation: &'a [u8],
}

impl<'a> Candidate<'a> {
    #[inline(always)]
    fn prefix(segment: Segment<'a>, index: usize, ip: usize) -> Option<Self> {
        (index < ip && index >= segment.start).then(|| Self {
            segment,
            index,
            distance: ip - index,
            continuation: &[],
        })
    }

    #[inline(always)]
    fn dictionary(
        segment: Segment<'a>,
        index: usize,
        prefix: Segment<'a>,
        ip: usize,
    ) -> Option<Self> {
        let remaining = segment.get(index)?.len();
        let distance = ip.checked_sub(prefix.start)? + remaining;
        Some(Self {
            segment,
            index,
            distance,
            continuation: prefix.bytes,
        })
    }

    #[inline(always)]
    fn matching(self, input: &[u8], width: usize) -> Option<Self> {
        let candidate = self.segment.get(self.index)?;
        let eq = match width {
            4 => candidate
                .first_chunk::<4>()
                .zip(input.first_chunk::<4>())
                .is_some_and(|(a, b)| u32::from_ne_bytes(*a) == u32::from_ne_bytes(*b)),
            8 => candidate
                .first_chunk::<8>()
                .zip(input.first_chunk::<8>())
                .is_some_and(|(a, b)| u64::from_ne_bytes(*a) == u64::from_ne_bytes(*b)),
            _ => candidate.get(..width) == input.get(..width),
        };
        eq.then_some(self)
    }

    #[inline(always)]
    fn length(self, input: &[u8], width: usize) -> usize {
        if self.continuation.is_empty() {
            width + count(&input[width..], self.segment.at(self.index + width))
        } else {
            width
                + count_2segments(
                    &input[width..],
                    self.segment.at(self.index + width),
                    self.continuation,
                )
        }
    }

    #[inline(always)]
    fn catch_up(
        self,
        prefix: Segment<'_>,
        ip: usize,
        anchor: usize,
        length: usize,
    ) -> (usize, usize) {
        let previous = &self.segment.bytes[..self.index - self.segment.start];
        let extra = prefix.at(anchor)[..ip - anchor]
            .iter()
            .rev()
            .zip(previous.iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        (ip - extra, length + extra)
    }
}

struct Tables<'a> {
    long: &'a mut [u32],
    short: &'a mut [u32],
    parameters: CompressionParameters,
}

impl Tables<'_> {
    #[inline(always)]
    fn long_hash(&self, bytes: &[u8]) -> usize {
        hash_bytes(bytes, self.parameters.hash_log, 8)
    }

    #[inline(always)]
    fn short_hash<const MLS: u32>(&self, bytes: &[u8]) -> usize {
        hash_bytes(bytes, self.parameters.chain_log, MLS)
    }

    #[inline(always)]
    fn insert<const MLS: u32>(&mut self, prefix: Segment<'_>, index: usize) {
        let bytes = prefix.at(index);
        let long = self.long_hash(bytes);
        let short = self.short_hash::<MLS>(bytes);
        self.long[long] = index as u32;
        self.short[short] = index as u32;
    }

    #[inline(always)]
    fn complement<const MLS: u32>(&mut self, prefix: Segment<'_>, current: usize, end: usize) {
        self.insert::<MLS>(prefix, current + 2);
        let long = self.long_hash(prefix.at(end - 2));
        let short = self.short_hash::<MLS>(prefix.at(end - 1));
        self.long[long] = (end - 2) as u32;
        self.short[short] = (end - 1) as u32;
    }
}

fn fill_tables<const TAG_BITS: u32>(
    state: &mut MatchState,
    end: u32,
    load: DictionaryTableLoad,
) -> Result<()> {
    let prefix = Segment::prefix(&state.window, end)?;
    let parameters = state.parameters;
    let extra = if load == DictionaryTableLoad::Full {
        2
    } else {
        0
    };
    let cursor = state.next_to_update as usize;
    let retained = cursor.max(prefix.start);
    let mut index = retained - (retained - cursor) % 3;

    // Load only complete groups of three positions, including in fast mode.
    while prefix.end().saturating_sub(index) >= HASH_READ_SIZE + 2 {
        if index >= retained {
            let short = hash_bytes(
                prefix.at(index),
                parameters.chain_log + TAG_BITS,
                parameters.min_match,
            );
            if TAG_BITS == 0 {
                state.chain_table[short] = index as u32;
            } else {
                write_tagged_index(&mut state.chain_table, short, index as u32);
            }
        }

        for position in index.max(retained)..=index + extra {
            let long = hash_bytes(prefix.at(position), parameters.hash_log + TAG_BITS, 8);
            if position == index || state.hash_table[long >> TAG_BITS] == 0 {
                if TAG_BITS == 0 {
                    state.hash_table[long] = position as u32;
                } else {
                    write_tagged_index(&mut state.hash_table, long, position as u32);
                }
            }
        }
        index += 3;
    }
    Ok(())
}

fn fill_double_hash_table_for_cdict(
    state: &mut MatchState,
    end: u32,
    load: DictionaryTableLoad,
) -> Result<()> {
    fill_tables::<SHORT_CACHE_TAG_BITS>(state, end, load)
}

fn fill_double_hash_table_for_cctx(
    state: &mut MatchState,
    end: u32,
    load: DictionaryTableLoad,
) -> Result<()> {
    fill_tables::<0>(state, end, load)
}

/// Seed tables up to a logical prefix index without advancing the update cursor.
pub(super) fn fill_double_hash_table(
    state: &mut MatchState,
    end: u32,
    load: DictionaryTableLoad,
    purpose: TableFillPurpose,
) -> Result<()> {
    match purpose {
        TableFillPurpose::Context => fill_double_hash_table_for_cctx(state, end, load),
        TableFillPurpose::PreparedDictionary => fill_double_hash_table_for_cdict(state, end, load),
    }
}

#[inline(always)]
fn prefix_match(
    prefix: Segment<'_>,
    index: usize,
    ip: usize,
    width: usize,
) -> Option<Candidate<'_>> {
    Candidate::prefix(prefix, index, ip)?.matching(prefix.at(ip), width)
}

#[inline(always)]
fn prefix_rep(prefix: Segment<'_>, ip: usize, offset: usize) -> Option<Candidate<'_>> {
    prefix_match(prefix, ip.checked_sub(offset)?, ip, 4)
}

#[cfg(feature = "unsafe-accel")]
fn compress_block_double_fast_no_dict_generic<const MLS: u32>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    let prefix = Segment::for_block(&state.window, &source)?;
    let block_start = source.start as usize;
    let block_len = prefix.end() - block_start;
    let seq_avail = store.max_sequences.saturating_sub(store.sequences.len());
    let lit_avail = store.max_literals.saturating_sub(store.literals.len());
    if block_len > super::MAX_BLOCK_SIZE
        || store.long_length != super::LongLength::None
        || seq_avail < block_len / 4
        || lit_avail < block_len
    {
        return compress_block_double_fast_no_dict_safe::<MLS>(state, store, reps, source);
    }
    let parameters = state.parameters;
    let hlog = parameters.hash_log;
    let clog = parameters.chain_log;
    if state.hash_table.len() < (1usize << hlog) || state.chain_table.len() < (1usize << clog) {
        return Err(CodecError::WorkspaceTooSmall);
    }
    let seq_need = block_len / 4;
    if store.sequences.capacity() - store.sequences.len() < seq_need {
        store.sequences.try_reserve(seq_need)?;
    }
    let lit_need = block_len + 16;
    if store.literals.capacity() - store.literals.len() < lit_need {
        store.literals.try_reserve(lit_need)?;
    }
    let lowest = state.get_lowest_prefix_index(source.end, parameters.window_log) as usize;
    let ip = block_start + usize::from(block_start == lowest);
    let max_rep = ip - state.get_lowest_prefix_index(ip as u32, parameters.window_log) as usize;
    let mut offsets = [reps[0] as usize, reps[1] as usize];
    let saved = offsets.map(|offset| if offset > max_rep { offset } else { 0 });
    for (offset, saved_offset) in offsets.iter_mut().zip(saved) {
        if saved_offset != 0 {
            *offset = 0;
        }
    }

    let (trailing, long_length) = zstdr_accel::compress_block_double_fast_no_dict::<MLS>(
        prefix.bytes,
        prefix.start,
        block_start,
        lowest,
        hlog,
        clog,
        &mut state.hash_table,
        &mut state.chain_table,
        &mut offsets,
        &mut store.sequences,
        &mut store.literals,
    );
    store.long_length = match long_length {
        zstdr_accel::RawLongLength::None => super::LongLength::None,
        zstdr_accel::RawLongLength::Literal(idx) => super::LongLength::Literal(idx),
        zstdr_accel::RawLongLength::Match(idx) => super::LongLength::Match(idx),
    };

    let saved_second = if saved[0] != 0 && offsets[0] != 0 {
        saved[0]
    } else {
        saved[1]
    };
    for (rep, (offset, saved)) in reps
        .iter_mut()
        .zip(offsets.into_iter().zip([saved[0], saved_second]))
    {
        *rep = if offset == 0 { saved } else { offset } as u32;
    }
    Ok(trailing)
}

#[cfg(not(feature = "unsafe-accel"))]
fn compress_block_double_fast_no_dict_generic<const MLS: u32>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    compress_block_double_fast_no_dict_safe::<MLS>(state, store, reps, source)
}

fn compress_block_double_fast_no_dict_safe<const MLS: u32>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    let prefix = Segment::for_block(&state.window, &source)?;
    let parameters = state.parameters;
    let lowest = state.get_lowest_prefix_index(source.end, parameters.window_log) as usize;
    let history = prefix.from(lowest);
    let mut anchor = source.start as usize;
    let mut ip = anchor + usize::from(anchor == lowest);
    let limit = prefix.end().saturating_sub(HASH_READ_SIZE);
    let max_rep = ip - state.get_lowest_prefix_index(ip as u32, parameters.window_log) as usize;
    let mut offsets = [reps[0] as usize, reps[1] as usize];
    let saved = offsets.map(|offset| if offset > max_rep { offset } else { 0 });
    for (offset, saved_offset) in offsets.iter_mut().zip(saved) {
        if saved_offset != 0 {
            *offset = 0;
        }
    }

    let mut tables = Tables {
        long: &mut state.hash_table,
        short: &mut state.chain_table,
        parameters,
    };
    const STEP_INCREMENT: usize = 1 << SEARCH_STRENGTH;

    'search: while ip < limit {
        let mut step = 1;
        let mut next_step = ip + STEP_INCREMENT;
        let mut next = ip + step;
        let mut long_hash = tables.long_hash(prefix.at(ip));
        let mut long_index = tables.long[long_hash] as usize;

        let (current, position, length, offbase) = loop {
            let short_hash = tables.short_hash::<MLS>(prefix.at(ip));
            let short_index = tables.short[short_hash] as usize;
            tables.long[long_hash] = ip as u32;
            tables.short[short_hash] = ip as u32;

            if let Some(rep) = prefix_rep(prefix, ip + 1, offsets[0]) {
                let length = rep.length(prefix.at(ip + 1), 4);
                break (ip, ip + 1, length, REPCODE1_TO_OFFBASE);
            }

            let next_hash = tables.long_hash(prefix.at(next));
            let (candidate, position, length) =
                if let Some(long) = prefix_match(history, long_index, ip, 8) {
                    (long, ip, long.length(prefix.at(ip), 8))
                } else {
                    let next_index = tables.long[next_hash] as usize;
                    if let Some(short) = prefix_match(history, short_index, ip, 4) {
                        let length = short.length(prefix.at(ip), 4);
                        let longer = (next_index > lowest)
                            .then_some(next_index)
                            .and_then(|index| prefix_match(history, index, next, 8))
                            .map(|long| (long, long.length(prefix.at(next), 8)));
                        match longer {
                            Some((long, long_length)) if long_length > length => {
                                (long, next, long_length)
                            }
                            _ => (short, ip, length),
                        }
                    } else {
                        if next >= next_step {
                            step += 1;
                            next_step += STEP_INCREMENT;
                        }
                        ip = next;
                        next += step;
                        if next > limit {
                            break 'search;
                        }
                        long_hash = next_hash;
                        long_index = next_index;
                        continue;
                    }
                };

            let (position, length) = candidate.catch_up(prefix, position, anchor, length);
            offsets = [candidate.distance, offsets[0]];
            if step < 4 {
                // This probe is before the end of even a four-byte match.
                tables.long[next_hash] = next as u32;
            }
            break (ip, position, length, offset_to_offbase(offsets[0] as u32));
        };

        store.store_seq(&prefix.at(anchor)[..position - anchor], offbase, length)?;
        ip = position + length;
        anchor = ip;
        if ip <= limit {
            tables.complement::<MLS>(prefix, current, ip);
            while ip <= limit {
                let Some(rep) = prefix_rep(prefix, ip, offsets[1]) else {
                    break;
                };
                let length = rep.length(prefix.at(ip), 4);
                offsets.swap(0, 1);
                tables.insert::<MLS>(prefix, ip);
                store.store_seq(&[], REPCODE1_TO_OFFBASE, length)?;
                ip += length;
                anchor = ip;
            }
        }
    }

    let saved_second = if saved[0] != 0 && offsets[0] != 0 {
        saved[0]
    } else {
        saved[1]
    };
    for (rep, (offset, saved)) in reps
        .iter_mut()
        .zip(offsets.into_iter().zip([saved[0], saved_second]))
    {
        *rep = if offset == 0 { saved } else { offset } as u32;
    }
    Ok(prefix.end() - anchor)
}

#[derive(Clone, Copy)]
enum DictionarySearch<'a> {
    Attached {
        segment: Segment<'a>,
        state: &'a MatchState,
    },
    External(Segment<'a>),
}

impl<'a> DictionarySearch<'a> {
    fn segment(self) -> Segment<'a> {
        match self {
            Self::Attached { segment, .. } | Self::External(segment) => segment,
        }
    }

    fn repeat(self, prefix: Segment<'a>, ip: usize, offset: usize) -> Option<Candidate<'a>> {
        let available = ip.checked_sub(prefix.start)?;
        if offset <= available {
            return prefix_rep(prefix, ip, offset);
        }
        let dictionary = self.segment();
        let index = dictionary.end().checked_sub(offset - available)?;
        // The initial four bytes must fit in one segment; extension can cross.
        Candidate::dictionary(dictionary, index, prefix, ip)?.matching(prefix.at(ip), 4)
    }

    fn lookup<const MLS: u32>(
        self,
        prefix: Segment<'a>,
        ip: usize,
        index: usize,
        width: usize,
    ) -> Option<Candidate<'a>> {
        match self {
            Self::External(dictionary) => {
                if index <= dictionary.start {
                    return None;
                }
                if index >= prefix.start {
                    prefix_match(prefix, index, ip, width)
                } else {
                    Candidate::dictionary(dictionary, index, prefix, ip)?
                        .matching(prefix.at(ip), width)
                }
            }
            Self::Attached { segment, state } => {
                if index > prefix.start || (width == 8 && index == prefix.start) {
                    let local = prefix_match(prefix, index, ip, width);
                    // A valid prefix short slot suppresses the dictionary short probe,
                    // even if the bytes at the prefix candidate did not match.
                    if width == 4 || local.is_some() {
                        return local;
                    }
                }
                let (table, log, key_width) = if width == 8 {
                    (&state.hash_table, state.parameters.hash_log, 8)
                } else {
                    (&state.chain_table, state.parameters.chain_log, MLS)
                };
                let hash = hash_bytes(prefix.at(ip), log + SHORT_CACHE_TAG_BITS, key_width);
                let packed = table[hash >> SHORT_CACHE_TAG_BITS];
                let index = (packed >> SHORT_CACHE_TAG_BITS) as usize;
                if index <= segment.start || !compare_packed_tags(packed as usize, hash) {
                    return None;
                }
                Candidate::dictionary(segment, index, prefix, ip)?.matching(prefix.at(ip), width)
            }
        }
    }
}

fn compress_with_dictionary<'a, const MLS: u32>(
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    mut tables: Tables<'_>,
    prefix: Segment<'a>,
    dictionary: DictionarySearch<'a>,
    start: usize,
) -> Result<usize> {
    if start < prefix.start {
        return Err(CodecError::WrongSourceBuffer);
    }
    let mut anchor = start;
    let mut ip =
        anchor + usize::from(anchor == prefix.start && dictionary.segment().bytes.is_empty());
    let limit = prefix.end().saturating_sub(HASH_READ_SIZE);
    let mut offsets = [reps[0] as usize, reps[1] as usize];

    while ip < limit {
        let current = ip;
        let long_hash = tables.long_hash(prefix.at(ip));
        let short_hash = tables.short_hash::<MLS>(prefix.at(ip));
        let long_index = tables.long[long_hash] as usize;
        let short_index = tables.short[short_hash] as usize;
        tables.long[long_hash] = ip as u32;
        tables.short[short_hash] = ip as u32;

        let (position, length, offbase) = if let Some(rep) =
            dictionary.repeat(prefix, ip + 1, offsets[0])
        {
            (
                ip + 1,
                rep.length(prefix.at(ip + 1), 4),
                REPCODE1_TO_OFFBASE,
            )
        } else {
            let (candidate, position, width) =
                if let Some(long) = dictionary.lookup::<MLS>(prefix, ip, long_index, 8) {
                    (long, ip, 8)
                } else if let Some(short) = dictionary.lookup::<MLS>(prefix, ip, short_index, 4) {
                    let next = ip + 1;
                    let next_hash = tables.long_hash(prefix.at(next));
                    let next_index = tables.long[next_hash] as usize;
                    tables.long[next_hash] = next as u32;
                    // Dictionary parsers take a long lookahead hit without a length comparison.
                    match dictionary.lookup::<MLS>(prefix, next, next_index, 8) {
                        Some(long) => (long, next, 8),
                        None => (short, ip, 4),
                    }
                } else {
                    ip += ((ip - anchor) >> SEARCH_STRENGTH) + 1;
                    continue;
                };
            let length = candidate.length(prefix.at(position), width);
            let (position, length) = candidate.catch_up(prefix, position, anchor, length);
            offsets = [candidate.distance, offsets[0]];
            (position, length, offset_to_offbase(offsets[0] as u32))
        };

        store.store_seq(&prefix.at(anchor)[..position - anchor], offbase, length)?;
        ip = position + length;
        anchor = ip;
        if ip <= limit {
            tables.complement::<MLS>(prefix, current, ip);
            while ip <= limit {
                let Some(rep) = dictionary.repeat(prefix, ip, offsets[1]) else {
                    break;
                };
                let length = rep.length(prefix.at(ip), 4);
                offsets.swap(0, 1);
                store.store_seq(&[], REPCODE1_TO_OFFBASE, length)?;
                tables.insert::<MLS>(prefix, ip);
                ip += length;
                anchor = ip;
            }
        }
    }

    reps[0] = offsets[0] as u32;
    reps[1] = offsets[1] as u32;
    Ok(prefix.end() - anchor)
}

fn compress_block_double_fast_dict_match_state_generic<const MLS: u32>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    let prepared = state
        .dictionary_match_state
        .as_deref()
        .ok_or(CodecError::WrongDictionary)?;
    let segment = Segment::ending_at(&prepared.window.prefix, prepared.window.next_index)?
        .from(prepared.window.dictionary_limit as usize);
    let dictionary = DictionarySearch::Attached {
        segment,
        state: prepared,
    };
    let parameters = state.parameters;
    let lowest = state.get_lowest_prefix_index(source.end, parameters.window_log);
    let prefix = Segment::for_block(&state.window, &source)?.from(lowest as usize);
    let tables = Tables {
        long: &mut state.hash_table,
        short: &mut state.chain_table,
        parameters,
    };
    compress_with_dictionary::<MLS>(
        store,
        reps,
        tables,
        prefix,
        dictionary,
        source.start as usize,
    )
}

fn compress_block_double_fast_ext_dict_generic<const MLS: u32>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    let parameters = state.parameters;
    let low = state.get_lowest_match_index(source.end, parameters.window_log);
    let boundary = state.window.dictionary_limit.max(low);
    if boundary == low {
        return compress_block_double_fast_no_dict_generic::<MLS>(state, store, reps, source);
    }

    let segment = Segment::ending_at(&state.window.external_dictionary, u64::from(boundary))?
        .from(low as usize);
    let prefix = Segment::for_block(&state.window, &source)?.from(boundary as usize);

    #[cfg(feature = "unsafe-accel")]
    {
        let block_start = source.start as usize;
        if block_start >= prefix.start
            && segment.end() == prefix.start
            && store.long_length == super::LongLength::None
        {
            let block_len = prefix.end() - block_start;
            let seq_avail = store.max_sequences.saturating_sub(store.sequences.len());
            let lit_avail = store.max_literals.saturating_sub(store.literals.len());
            let hlog = parameters.hash_log;
            let clog = parameters.chain_log;
            if block_len <= super::MAX_BLOCK_SIZE
                && seq_avail >= block_len / 4
                && lit_avail >= block_len
                && state.hash_table.len() >= (1usize << hlog)
                && state.chain_table.len() >= (1usize << clog)
            {
                let seq_need = block_len / 4;
                if store.sequences.capacity() - store.sequences.len() < seq_need {
                    store.sequences.try_reserve(seq_need)?;
                }
                let lit_need = block_len + 16;
                if store.literals.capacity() - store.literals.len() < lit_need {
                    store.literals.try_reserve(lit_need)?;
                }
                let mut offsets = [reps[0] as usize, reps[1] as usize];
                let (trailing, long_length) = zstdr_accel::compress_block_double_fast_ext_dict::<MLS>(
                    prefix.bytes,
                    prefix.start,
                    segment.bytes,
                    segment.start,
                    block_start,
                    hlog,
                    clog,
                    &mut state.hash_table,
                    &mut state.chain_table,
                    &mut offsets,
                    &mut store.sequences,
                    &mut store.literals,
                );
                store.long_length = match long_length {
                    zstdr_accel::RawLongLength::None => super::LongLength::None,
                    zstdr_accel::RawLongLength::Literal(idx) => super::LongLength::Literal(idx),
                    zstdr_accel::RawLongLength::Match(idx) => super::LongLength::Match(idx),
                };
                reps[0] = offsets[0] as u32;
                reps[1] = offsets[1] as u32;
                return Ok(trailing);
            }
        }
    }

    let dictionary = DictionarySearch::External(segment);
    let tables = Tables {
        long: &mut state.hash_table,
        short: &mut state.chain_table,
        parameters,
    };
    compress_with_dictionary::<MLS>(
        store,
        reps,
        tables,
        prefix,
        dictionary,
        source.start as usize,
    )
}

type RangeCompressor =
    fn(&mut MatchState, &mut SequenceStore, &mut Repcodes, Range<u32>) -> Result<usize>;

macro_rules! specialize {
    ($parser:ident, $min_match:expr) => {
        match $min_match {
            5 => $parser::<5>,
            6 => $parser::<6>,
            7 => $parser::<7>,
            _ => $parser::<4>,
        }
    };
}

/// Parse a logical subrange of the registered prefix, such as a literal gap in LDM.
pub(super) fn compress_block_double_fast_at(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
    mode: DictionaryMode,
) -> Result<usize> {
    let min_match = state.parameters.min_match;
    let parser: RangeCompressor = match mode {
        DictionaryMode::None => specialize!(compress_block_double_fast_no_dict_generic, min_match),
        DictionaryMode::Attached => {
            specialize!(
                compress_block_double_fast_dict_match_state_generic,
                min_match
            )
        }
        DictionaryMode::External => {
            specialize!(compress_block_double_fast_ext_dict_generic, min_match)
        }
        DictionaryMode::DedicatedSearch => return Err(CodecError::UnsupportedParameterCombination),
    };
    parser(state, store, reps, source)
}

fn compress_tail(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: &[u8],
    mode: DictionaryMode,
) -> Result<usize> {
    // The slice callback parses the just-registered suffix; interior callers use a range.
    let end = u32::try_from(state.window.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
    if !state.window.prefix.ends_with(source) {
        return Err(CodecError::WrongSourceBuffer);
    }
    let start = end - source.len() as u32;
    compress_block_double_fast_at(state, store, reps, start..end, mode)
}

pub(super) fn compress_block_double_fast(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: &[u8],
) -> Result<usize> {
    compress_tail(state, store, reps, source, DictionaryMode::None)
}

pub(super) fn compress_block_double_fast_dict_match_state(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: &[u8],
) -> Result<usize> {
    compress_tail(state, store, reps, source, DictionaryMode::Attached)
}

pub(super) fn compress_block_double_fast_ext_dict(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: &[u8],
) -> Result<usize> {
    compress_tail(state, store, reps, source, DictionaryMode::External)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::{BlockCompressor, WINDOW_START_INDEX};
    use super::*;

    fn match_state() -> MatchState {
        let parameters = CompressionParameters {
            hash_log: 8,
            chain_log: 8,
            min_match: 4,
            ..CompressionParameters::for_level(3, None, 0)
        };
        MatchState {
            window: Window::default(),
            loaded_dictionary_end: None,
            next_to_update: WINDOW_START_INDEX,
            hash_log3: 0,
            row_hash_log: 0,
            tags: Vec::new(),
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
            max_sequences: 8,
            max_literals: 64,
            ..SequenceStore::default()
        }
    }

    #[test]
    fn fast_and_full_loads_use_the_same_stride_but_only_full_fills_extra_long_slots() {
        let input = b"abcdefghijk";
        for (load, purpose) in [
            (DictionaryTableLoad::Fast, TableFillPurpose::Context),
            (
                DictionaryTableLoad::Full,
                TableFillPurpose::PreparedDictionary,
            ),
        ] {
            let mut state = match_state();
            state.window.update(input, true, None).unwrap();
            let start = state.next_to_update;
            let end = state.window.next_index as u32;
            fill_double_hash_table(&mut state, end, load, purpose).unwrap();
            assert_eq!(state.next_to_update, start);
            assert_eq!(
                state.chain_table.iter().filter(|&&slot| slot != 0).count(),
                1
            );
            if load == DictionaryTableLoad::Fast {
                let slot = hash_bytes(input, state.parameters.hash_log, 8);
                assert_eq!(state.hash_table[slot], start);
                assert_eq!(
                    state.hash_table.iter().filter(|&&slot| slot != 0).count(),
                    1
                );
            } else {
                for position in 0..3 {
                    let hash = hash_bytes(
                        &input[position..],
                        state.parameters.hash_log + SHORT_CACHE_TAG_BITS,
                        8,
                    );
                    let packed = state.hash_table[hash >> SHORT_CACHE_TAG_BITS];
                    assert_eq!(packed >> SHORT_CACHE_TAG_BITS, start + position as u32);
                    assert!(compare_packed_tags(packed as usize, hash));
                }
            }
        }
    }

    #[test]
    fn prefix_search_stores_a_repeat_then_an_immediate_zero_literal_repeat() {
        let input = b"!fgh!efgh!UVWXYZ1234";
        for use_subrange in [false, true] {
            let mut state = match_state();
            state.window.update(b"zabcdefgh", true, None).unwrap();
            let start = state.window.next_index as u32;
            state.window.update(input, true, None).unwrap();
            let mut store = sequence_store();
            let mut reps = [4, 9, 7];
            let tail = if use_subrange {
                let end = state.window.next_index as u32;
                state.window.update(b"later input", true, None).unwrap();
                compress_block_double_fast_at(
                    &mut state,
                    &mut store,
                    &mut reps,
                    start..end,
                    DictionaryMode::None,
                )
            } else {
                let parse: BlockCompressor = compress_block_double_fast;
                parse(&mut state, &mut store, &mut reps, input)
            };
            assert_eq!(tail, Ok(10));
            assert_eq!(store.literals, b"!");
            assert_eq!(store.sequences.len(), 2);
            assert_eq!(store.sequence_length(0).unwrap().match_length, 4);
            assert_eq!(store.sequence_length(1).unwrap().match_length, 5);
            assert_eq!(store.sequence_length(1).unwrap().literal_length, 0);
            assert!(store
                .sequences
                .iter()
                .all(|seq| seq.offset_base == REPCODE1_TO_OFFBASE));
            assert_eq!(reps, [9, 4, 7]);
        }
    }

    #[test]
    fn prefix_probe_accepts_a_match_at_the_lowest_index_even_after_external_dispatch() {
        let input = b"abcdefgh!123456789";
        let parsers: [BlockCompressor; 2] = [
            compress_block_double_fast,
            compress_block_double_fast_ext_dict,
        ];
        for parse in parsers {
            let mut state = match_state();
            state
                .window
                .update(b"abcdefghQRSTUVWX", true, None)
                .unwrap();
            let end = state.window.next_index as u32;
            fill_double_hash_table(
                &mut state,
                end,
                DictionaryTableLoad::Fast,
                TableFillPurpose::Context,
            )
            .unwrap();
            state.window.update(input, true, None).unwrap();
            let mut store = sequence_store();
            let mut reps = [1, 4, 8];
            assert_eq!(
                parse(&mut state, &mut store, &mut reps, input),
                Ok(input.len() - 8)
            );
            assert!(store.literals.is_empty());
            assert_eq!(store.sequences.len(), 1);
            assert_eq!(store.sequences[0].offset_base, offset_to_offbase(16));
        }
    }

    #[test]
    fn attached_and_external_matches_extend_from_the_dictionary_into_the_prefix() {
        let input = b"abcdefghabcdefgh!123456789";
        for attached in [false, true] {
            let mut state = match_state();
            state
                .window
                .update(b"01234567abcdefgh", true, None)
                .unwrap();
            let end = state.window.next_index as u32;
            let (mut state, parse): (MatchState, BlockCompressor) = if attached {
                state.parameters.hash_log += 1;
                state.hash_table.resize(1 << state.parameters.hash_log, 0);
                fill_double_hash_table(
                    &mut state,
                    end,
                    DictionaryTableLoad::Full,
                    TableFillPurpose::PreparedDictionary,
                )
                .unwrap();
                let mut live = match_state();
                live.dictionary_match_state = Some(Arc::new(state));
                live.loaded_dictionary_end = Some(live.window.dictionary_limit);
                live.window.update(input, true, None).unwrap();
                (live, compress_block_double_fast_dict_match_state)
            } else {
                fill_double_hash_table(
                    &mut state,
                    end,
                    DictionaryTableLoad::Full,
                    TableFillPurpose::Context,
                )
                .unwrap();
                state.window.update(input, false, None).unwrap();
                (state, compress_block_double_fast_ext_dict)
            };
            let mut store = sequence_store();
            let mut reps = [1, 4, 8];
            assert_eq!(
                parse(&mut state, &mut store, &mut reps, input),
                Ok(input.len() - 16)
            );
            assert!(store.literals.is_empty());
            assert_eq!(store.sequences.len(), 1);
            assert_eq!(store.sequence_length(0).unwrap().match_length, 16);
            assert_eq!(store.sequences[0].offset_base, offset_to_offbase(8));
            assert_eq!(reps, [8, 1, 8]);
        }
    }

    #[cfg(feature = "unsafe-accel")]
    #[test]
    fn ext_dict_accel_matches_safe_reference_across_mls_and_regimes() {
        fn check_mls<const MLS: u32>(dict: &[u8], input: &[u8], init_reps: Repcodes) {
            let mut safe_state = match_state();
            safe_state.parameters.min_match = MLS;
            safe_state.window.update(dict, true, None).unwrap();
            let end = safe_state.window.next_index as u32;
            fill_double_hash_table(
                &mut safe_state,
                end,
                DictionaryTableLoad::Full,
                TableFillPurpose::Context,
            )
            .unwrap();
            safe_state.window.update(input, false, None).unwrap();

            let mut accel_state = match_state();
            accel_state.parameters.min_match = MLS;
            accel_state.window.update(dict, true, None).unwrap();
            fill_double_hash_table(
                &mut accel_state,
                end,
                DictionaryTableLoad::Full,
                TableFillPurpose::Context,
            )
            .unwrap();
            accel_state.window.update(input, false, None).unwrap();

            let source_end = safe_state.window.next_index as u32;
            let source_start = source_end - input.len() as u32;
            let source = source_start..source_end;

            let make_store = || SequenceStore {
                max_sequences: (input.len() / 4).max(64),
                max_literals: input.len().max(64),
                ..SequenceStore::default()
            };

            // Safe reference path.
            let mut safe_store = make_store();
            let mut safe_reps = init_reps;
            let low =
                safe_state.get_lowest_match_index(source.end, safe_state.parameters.window_log);
            let boundary = safe_state.window.dictionary_limit.max(low);
            let segment =
                Segment::ending_at(&safe_state.window.external_dictionary, u64::from(boundary))
                    .unwrap()
                    .from(low as usize);
            let prefix = Segment::for_block(&safe_state.window, &source)
                .unwrap()
                .from(boundary as usize);
            let tables = Tables {
                long: &mut safe_state.hash_table,
                short: &mut safe_state.chain_table,
                parameters: safe_state.parameters,
            };
            let safe_trailing = compress_with_dictionary::<MLS>(
                &mut safe_store,
                &mut safe_reps,
                tables,
                prefix,
                DictionarySearch::External(segment),
                source.start as usize,
            )
            .unwrap();

            // Accel path via compress_block_double_fast_ext_dict_generic.
            let mut accel_store = make_store();
            let mut accel_reps = init_reps;
            let accel_trailing = compress_block_double_fast_ext_dict_generic::<MLS>(
                &mut accel_state,
                &mut accel_store,
                &mut accel_reps,
                source,
            )
            .unwrap();

            assert_eq!(accel_trailing, safe_trailing, "MLS={MLS} trailing mismatch");
            assert_eq!(accel_reps, safe_reps, "MLS={MLS} reps mismatch");
            assert_eq!(
                accel_store.long_length, safe_store.long_length,
                "MLS={MLS} long_length mismatch"
            );
            assert_eq!(
                accel_store.literals, safe_store.literals,
                "MLS={MLS} literals mismatch"
            );
            assert_eq!(
                accel_store.sequences.len(),
                safe_store.sequences.len(),
                "MLS={MLS} seq count mismatch"
            );
            for (a, s) in accel_store.sequences.iter().zip(&safe_store.sequences) {
                assert_eq!(
                    (a.offset_base, a.literal_length, a.match_length_base),
                    (s.offset_base, s.literal_length, s.match_length_base),
                    "MLS={MLS} seq mismatch"
                );
            }
            assert_eq!(accel_state.hash_table, safe_state.hash_table);
            assert_eq!(accel_state.chain_table, safe_state.chain_table);
        }

        // 1) Cross-segment dict->prefix matches, repeats, and backward catch-up.
        let dict = b"01234567abcdefghXYZ!abcdefghijklmnoPQRSTUVWX98765432";
        let input = b"ZabcdefghijklmnoPQRSTUVWXabcdefghabcdefgh!1234567890123456789";

        // 2) Exact overlap boundary: at ip = 0, p1_avail = 1; rep1 = 5 -> need = 4 (hit),
        //    rep1 = 4 -> need = 3 (must be rejected by ZSTD_index_overlap_check).
        let overlap_dict = b"01234567ABCD";
        let overlap_input = b"!ABCD!ABCD!ABCD!12345678";

        // 3) Incompressible data.
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        let mut incomp = vec![0u8; 4096];
        for b in &mut incomp {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (s >> 56) as u8;
        }

        // 4) Long-length (> 64 KiB) match crossing dict -> prefix and > 64 KiB literals.
        let long_dict = b"01234567AAAAAAAA";
        let mut long_match_input = vec![b'A'; 70_000];
        long_match_input.extend_from_slice(b"tail12345678");
        let mut long_lit_input = vec![0u8; 66_000];
        for (idx, b) in long_lit_input.iter_mut().enumerate() {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(idx as u64 | 1);
            *b = (s >> 56) as u8;
        }
        long_lit_input.extend_from_slice(b"01234567AAAAAAAA01234567AAAAAAAA");

        for (d, i, reps) in [
            (&dict[..], &input[..], [1, 4, 8]),
            (&dict[..], &input[..], [12, 20, 8]),
            (&overlap_dict[..], &overlap_input[..], [5, 4, 8]),
            (&overlap_dict[..], &overlap_input[..], [4, 5, 8]),
            (&dict[..], &incomp[..], [1, 4, 8]),
            (&dict[..], &b"short"[..], [1, 4, 8]),
            (&b"01234567"[..], &b"123456789"[..], [1, 4, 8]),
            (&long_dict[..], &long_match_input[..], [1, 4, 8]),
            (&long_dict[..], &long_lit_input[..], [1, 4, 8]),
        ] {
            check_mls::<4>(d, i, reps);
            check_mls::<5>(d, i, reps);
            check_mls::<6>(d, i, reps);
            check_mls::<7>(d, i, reps);
        }

        // Also test prefix.len() == 9 with an empty dictionary directly on zstdr_accel.
        let mut htab = vec![0u32; 1 << 8];
        let mut ctab = vec![0u32; 1 << 8];
        let mut seqs = Vec::with_capacity(16);
        let mut lits = Vec::with_capacity(32);
        let mut offsets = [1usize, 4usize];
        let (trailing, long_len) = zstdr_accel::compress_block_double_fast_ext_dict::<4>(
            b"123456789",
            16,
            &[],
            16,
            16,
            8,
            8,
            &mut htab,
            &mut ctab,
            &mut offsets,
            &mut seqs,
            &mut lits,
        );
        assert_eq!(trailing, 9);
        assert_eq!(long_len, zstdr_accel::RawLongLength::None);

        // Subrange (LDM gap) path: block_start > prefix.start with pre-populated store.
        let dict = b"01234567abcdefghXYZ!abcdefghijklmno";
        let prefix_head = b"HEAD_PREFIX_DATA_abcdefgh_";
        let gap = b"GAP_abcdefghijklmno_GAP_abcdefgh_END12345678";
        let mut full_prefix = Vec::new();
        full_prefix.extend_from_slice(prefix_head);
        full_prefix.extend_from_slice(gap);

        let mut safe_state = match_state();
        safe_state.window.update(dict, true, None).unwrap();
        let dict_end = safe_state.window.next_index as u32;
        fill_double_hash_table(
            &mut safe_state,
            dict_end,
            DictionaryTableLoad::Full,
            TableFillPurpose::Context,
        )
        .unwrap();
        safe_state.window.update(&full_prefix, false, None).unwrap();

        let mut accel_state = match_state();
        accel_state.window.update(dict, true, None).unwrap();
        fill_double_hash_table(
            &mut accel_state,
            dict_end,
            DictionaryTableLoad::Full,
            TableFillPurpose::Context,
        )
        .unwrap();
        accel_state
            .window
            .update(&full_prefix, false, None)
            .unwrap();

        let gap_end = safe_state.window.next_index as u32;
        let gap_start = gap_end - gap.len() as u32;
        let gap_range = gap_start..gap_end;

        let make_prepop_store = || {
            let mut st = SequenceStore {
                max_sequences: 64,
                max_literals: 256,
                ..SequenceStore::default()
            };
            st.store_seq(b"seed", offset_to_offbase(4), 4).unwrap();
            st
        };

        let mut safe_store = make_prepop_store();
        let mut safe_reps = [1, 4, 8];
        let low =
            safe_state.get_lowest_match_index(gap_range.end, safe_state.parameters.window_log);
        let boundary = safe_state.window.dictionary_limit.max(low);
        let segment =
            Segment::ending_at(&safe_state.window.external_dictionary, u64::from(boundary))
                .unwrap()
                .from(low as usize);
        let prefix = Segment::for_block(&safe_state.window, &gap_range)
            .unwrap()
            .from(boundary as usize);
        let tables = Tables {
            long: &mut safe_state.hash_table,
            short: &mut safe_state.chain_table,
            parameters: safe_state.parameters,
        };
        let safe_trailing = compress_with_dictionary::<4>(
            &mut safe_store,
            &mut safe_reps,
            tables,
            prefix,
            DictionarySearch::External(segment),
            gap_range.start as usize,
        )
        .unwrap();

        let mut accel_store = make_prepop_store();
        let mut accel_reps = [1, 4, 8];
        let accel_trailing = compress_block_double_fast_ext_dict_generic::<4>(
            &mut accel_state,
            &mut accel_store,
            &mut accel_reps,
            gap_range,
        )
        .unwrap();

        assert_eq!(accel_trailing, safe_trailing);
        assert_eq!(accel_reps, safe_reps);
        assert_eq!(accel_store.literals, safe_store.literals);
        assert_eq!(accel_store.sequences.len(), safe_store.sequences.len());
        for (a, s) in accel_store.sequences.iter().zip(&safe_store.sequences) {
            assert_eq!(
                (a.offset_base, a.literal_length, a.match_length_base),
                (s.offset_base, s.literal_length, s.match_length_base)
            );
        }
    }
}
