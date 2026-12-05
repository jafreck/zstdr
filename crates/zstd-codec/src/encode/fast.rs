//! Single-hash block parsing and dictionary table initialization.

use std::ops::Range;

use super::{
    compare_packed_tags, count, count_2segments, hash_bytes, offset_to_offbase, write_tagged_index,
    CodecError, DictionaryMode, DictionaryTableLoad, MatchState, Repcodes, Result, SequenceStore,
    TableFillPurpose, Window, HASH_READ_SIZE, REPCODE1_TO_OFFBASE, SEARCH_STRENGTH,
    SHORT_CACHE_TAG_BITS,
};
#[cfg(feature = "unsafe-accel")]
use super::{count_ptr, hash_ptr, read_u32_le};

fn prefix_until(window: &Window, end: u32) -> Result<&[u8]> {
    let origin = window
        .next_index
        .checked_sub(window.prefix.len() as u64)
        .ok_or(CodecError::WrongSourceBuffer)?;
    if origin > u64::from(window.dictionary_limit)
        || window.dictionary_limit > end
        || u64::from(end) > window.next_index
    {
        return Err(CodecError::WrongSourceBuffer);
    }
    let start = (u64::from(window.dictionary_limit) - origin) as usize;
    let end = (u64::from(end) - origin) as usize;
    window
        .prefix
        .get(start..end)
        .ok_or(CodecError::WrongSourceBuffer)
}

fn check_hash_table(table: &[u32], hash_log: u32, tagged: bool) -> Result<()> {
    let max_log = u32::BITS - if tagged { SHORT_CACHE_TAG_BITS } else { 0 };
    if !(1..=max_log).contains(&hash_log) {
        return Err(CodecError::TableLogTooLarge);
    }
    if table.len().checked_shr(hash_log).unwrap_or(0) == 0 {
        return Err(CodecError::WorkspaceTooSmall);
    }
    Ok(())
}

fn fill_table<const TAGGED: bool>(
    state: &mut MatchState,
    end: u32,
    load: DictionaryTableLoad,
) -> Result<()> {
    let prefix = prefix_until(&state.window, end)?;
    let origin = state.window.dictionary_limit;
    let start = state.next_to_update;
    let limit = end.saturating_sub(HASH_READ_SIZE as u32 + 1);
    if start >= limit {
        return Ok(());
    }
    if start < origin {
        return Err(CodecError::WrongSourceBuffer);
    }
    let hash_log = state.parameters.hash_log;
    let table = &mut state.hash_table;
    check_hash_table(table, hash_log, TAGGED)?;
    let tag_bits = if TAGGED { SHORT_CACHE_TAG_BITS } else { 0 };
    let entries = if load == DictionaryTableLoad::Full {
        3
    } else {
        1
    };
    let last_index = start + (limit - start - 1) / 3 * 3 + entries - 1;
    if TAGGED && last_index >= 1 << (u32::BITS - SHORT_CACHE_TAG_BITS) {
        return Err(CodecError::FrameIndexTooLarge);
    }
    for first in (start..limit).step_by(3) {
        for index in first..first + entries {
            let hash_and_tag = hash_bytes(
                &prefix[(index - origin) as usize..],
                hash_log + tag_bits,
                state.parameters.min_match,
            );
            if index == first || table[hash_and_tag >> tag_bits] == 0 {
                if TAGGED {
                    write_tagged_index(table, hash_and_tag, index);
                } else {
                    table[hash_and_tag] = index;
                }
            }
        }
    }
    Ok(())
}

fn fill_hash_table_for_cdict(
    state: &mut MatchState,
    end: u32,
    load: DictionaryTableLoad,
) -> Result<()> {
    fill_table::<true>(state, end, load)
}

fn fill_hash_table_for_cctx(
    state: &mut MatchState,
    end: u32,
    load: DictionaryTableLoad,
) -> Result<()> {
    fill_table::<false>(state, end, load)
}

pub(super) fn fill_hash_table(
    state: &mut MatchState,
    end: u32,
    load: DictionaryTableLoad,
    purpose: TableFillPurpose,
) -> Result<()> {
    match purpose {
        TableFillPurpose::Context => fill_hash_table_for_cctx(state, end, load),
        TableFillPurpose::PreparedDictionary => fill_hash_table_for_cdict(state, end, load),
    }
}

#[inline(always)]
fn match4_found<const USE_CMOV: bool>(current: &[u8], candidate: Option<&[u8]>) -> bool {
    if USE_CMOV {
        let word = candidate.and_then(<[u8]>::first_chunk::<4>);
        let candidate = word.unwrap_or(&[0x12, 0x34, 0x56, 0x78]);
        current
            .first_chunk::<4>()
            .is_some_and(|a| u32::from_ne_bytes(*a) == u32::from_ne_bytes(*candidate))
            && word.is_some()
    } else {
        let Some(word) = candidate.and_then(<[u8]>::first_chunk::<4>) else {
            return false;
        };
        current
            .first_chunk::<4>()
            .is_some_and(|a| u32::from_ne_bytes(*a) == u32::from_ne_bytes(*word))
    }
}

struct BlockInput<'a> {
    prefix: &'a [u8],
    origin: usize,
    start: usize,
    end: usize,
}

impl<'a> BlockInput<'a> {
    fn new(window: &'a Window, Range { start, end }: Range<u32>) -> Result<Self> {
        if start < window.dictionary_limit || start > end {
            return Err(CodecError::WrongSourceBuffer);
        }
        Ok(Self {
            prefix: prefix_until(window, end)?,
            origin: window.dictionary_limit as usize,
            start: start as usize,
            end: end as usize,
        })
    }

    #[inline(always)]
    fn at(&self, index: usize) -> &'a [u8] {
        &self.prefix[index - self.origin..]
    }
}

struct FastSearch<'a> {
    input: BlockInput<'a>,
    dictionary: &'a [u8],
    prefix_limit: usize,
    table: &'a mut [u32],
    store: &'a mut SequenceStore,
    hash_log: u32,
}

impl FastSearch<'_> {
    #[inline(always)]
    fn hash<const MLS: u32>(&self, index: usize) -> usize {
        hash_bytes(self.input.at(index), self.hash_log, MLS)
    }

    #[inline(always)]
    fn insert<const MLS: u32>(&mut self, index: usize) {
        let hash = self.hash::<MLS>(index);
        self.table[hash] = index as u32;
    }

    #[inline(always)]
    fn segment(&self, index: usize) -> Option<&[u8]> {
        if index < self.prefix_limit {
            let start = self.prefix_limit - self.dictionary.len();
            Some(&self.dictionary[index.checked_sub(start)?..])
        } else {
            Some(self.input.at(index))
        }
    }

    #[inline(always)]
    fn matches<const EXTERNAL: bool, const USE_CMOV: bool>(
        &self,
        current: usize,
        index: usize,
    ) -> bool {
        let candidate = if EXTERNAL {
            (index < current).then(|| self.segment(index)).flatten()
        } else {
            (index < current && index >= self.prefix_limit).then(|| self.input.at(index))
        };
        match4_found::<USE_CMOV>(self.input.at(current), candidate)
    }

    #[inline(always)]
    fn repeat_index<const SEGMENTED: bool>(&self, current: usize, distance: u32) -> Option<usize> {
        if distance == 0 {
            return None;
        }
        let index = current.checked_sub(distance as usize)?;
        let candidate = if SEGMENTED {
            self.segment(index)
        } else {
            (index >= self.input.origin).then(|| self.input.at(index))
        };
        match4_found::<false>(self.input.at(current), candidate).then_some(index)
    }

    #[inline(always)]
    fn match_length<const SEGMENTED: bool>(&self, current: usize, index: usize) -> usize {
        let remaining = self.input.at(current + 4);
        if SEGMENTED && index < self.prefix_limit {
            let start = self.prefix_limit - self.dictionary.len();
            4 + count_2segments(
                remaining,
                &self.dictionary[index - start + 4..],
                self.input.at(self.prefix_limit),
            )
        } else {
            4 + count(remaining, self.input.at(index + 4))
        }
    }

    #[inline(always)]
    fn extend_match<const SEGMENTED: bool>(
        &self,
        anchor: usize,
        current: usize,
        index: usize,
    ) -> (usize, usize) {
        let (segment, segment_index) = if SEGMENTED && index < self.prefix_limit {
            (
                self.dictionary,
                index - (self.prefix_limit - self.dictionary.len()),
            )
        } else {
            (self.input.at(self.prefix_limit), index - self.prefix_limit)
        };
        let backwards = self.input.at(anchor)[..current - anchor]
            .iter()
            .rev()
            .zip(segment[..segment_index].iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        (
            current - backwards,
            self.match_length::<SEGMENTED>(current, index) + backwards,
        )
    }

    #[inline(always)]
    fn store(&mut self, anchor: usize, start: usize, code: u32, length: usize) -> Result<()> {
        self.store
            .store_seq(&self.input.at(anchor)[..start - anchor], code, length)
    }

    #[inline(always)]
    fn finish_match<const MLS: u32, const SEGMENTED: bool>(
        &mut self,
        current: usize,
        mut end: usize,
        limit: usize,
        offsets: &mut [u32; 2],
    ) -> Result<usize> {
        if end <= limit {
            self.insert::<MLS>(current + 2);
            self.insert::<MLS>(end - 2);
        }
        while end <= limit {
            let Some(index) = self.repeat_index::<SEGMENTED>(end, offsets[1]) else {
                break;
            };
            let length = self.match_length::<SEGMENTED>(end, index);
            offsets.swap(0, 1);
            if !SEGMENTED {
                self.insert::<MLS>(end);
            }
            self.store(end, end, REPCODE1_TO_OFFBASE, length)?;
            if SEGMENTED {
                self.insert::<MLS>(end);
            }
            end += length;
        }
        Ok(end)
    }
}

#[cfg(feature = "unsafe-accel")]
fn compress_block_fast_no_dict_generic<const MLS: u32, const USE_CMOV: bool>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    let input = BlockInput::new(&state.window, source)?;
    let params = state.parameters;
    if params.window_log >= u32::BITS {
        return Err(CodecError::ParameterOutOfBounds);
    }
    let low = state.get_lowest_prefix_index(input.end as u32, params.window_log) as usize;
    if low > input.start {
        return Err(CodecError::WrongSourceSize);
    }
    let skip_first = input.start == low;
    let first = (input.start as u32).saturating_add(u32::from(skip_first));
    let rep_low = state.get_lowest_prefix_index(first, params.window_log);
    let max_rep = (first - rep_low) as usize;

    let hlog = params.hash_log;
    check_hash_table(&state.hash_table, hlog, false)?;

    let prefix = input.prefix;
    let origin = input.origin;
    let mut anchor = input.start;
    let mut ip0 = anchor + usize::from(skip_first);
    let limit = input.end.saturating_sub(HASH_READ_SIZE);
    let stride = params.target_length.max(1) as usize + 1;
    let step_increment = 1 << (SEARCH_STRENGTH - 1);
    let mut offsets = [reps[0], reps[1]];
    let mut saved = [0u32; 2];
    for (offset, saved) in offsets.iter_mut().zip(&mut saved) {
        if *offset as usize > max_rep {
            *saved = std::mem::take(offset);
        }
    }

    let base = prefix.as_ptr();
    let end_ptr = unsafe { base.add(prefix.len()) };
    let table_ptr = state.hash_table.as_mut_ptr();

    // SAFETY:
    // - `origin <= low <= ip0` and `ip3 < limit = input.end - 8`, so all 4- and 8-byte
    //   reads at `idx - origin` for `idx in origin..=limit` are within `prefix`.
    // - `check_hash_table` verified `state.hash_table.len() >= 1 << hlog`, and `hash_ptr`
    //   produces values `< 1 << hlog`.
    unsafe {
        'search: loop {
            let mut step = stride;
            let mut next_step = ip0 + step_increment;
            let mut ip1 = ip0 + 1;
            let mut ip2 = ip0 + step;
            let mut ip3 = ip2 + 1;
            if ip3 >= limit {
                break;
            }
            let mut hash0 = hash_ptr::<MLS>(base.add(ip0 - origin), hlog);
            let mut hash1 = hash_ptr::<MLS>(base.add(ip1 - origin), hlog);
            let mut index = *table_ptr.add(hash0) as usize;

            let (start, length, offbase) = loop {
                let rep0 = offsets[0] as usize;
                *table_ptr.add(hash0) = ip0 as u32;
                if rep0 != 0 {
                    if let Some(prev) = ip2.checked_sub(rep0) {
                        if prev >= origin
                            && read_u32_le(base.add(ip2 - origin))
                                == read_u32_le(base.add(prev - origin))
                        {
                            *table_ptr.add(hash1) = ip1 as u32;
                            let back = usize::from(
                                prev > origin
                                    && *base.add(ip2 - 1 - origin) == *base.add(prev - 1 - origin),
                            );
                            let len =
                                4 + count_ptr(
                                    base.add(ip2 - origin + 4),
                                    base.add(prev - origin + 4),
                                    end_ptr,
                                ) + back;
                            break (ip2 - back, len, REPCODE1_TO_OFFBASE);
                        }
                    }
                }

                if index >= low
                    && index < ip0
                    && read_u32_le(base.add(ip0 - origin)) == read_u32_le(base.add(index - origin))
                {
                    *table_ptr.add(hash1) = ip1 as u32;
                    let distance = (ip0 - index) as u32;
                    offsets = [distance, offsets[0]];
                    let mut back = 0usize;
                    while ip0 - back > anchor
                        && index - back > low
                        && *base.add(ip0 - back - 1 - origin)
                            == *base.add(index - back - 1 - origin)
                    {
                        back += 1;
                    }
                    let len =
                        4 + count_ptr(
                            base.add(ip0 - origin + 4),
                            base.add(index - origin + 4),
                            end_ptr,
                        ) + back;
                    break (ip0 - back, len, offset_to_offbase(distance));
                }

                index = *table_ptr.add(hash1) as usize;
                hash0 = hash1;
                hash1 = hash_ptr::<MLS>(base.add(ip2 - origin), hlog);
                (ip0, ip1, ip2) = (ip1, ip2, ip3);
                *table_ptr.add(hash0) = ip0 as u32;
                if index >= low
                    && index < ip0
                    && read_u32_le(base.add(ip0 - origin)) == read_u32_le(base.add(index - origin))
                {
                    if step <= 4 {
                        *table_ptr.add(hash1) = ip1 as u32;
                    }
                    let distance = (ip0 - index) as u32;
                    offsets = [distance, offsets[0]];
                    let mut back = 0usize;
                    while ip0 - back > anchor
                        && index - back > low
                        && *base.add(ip0 - back - 1 - origin)
                            == *base.add(index - back - 1 - origin)
                    {
                        back += 1;
                    }
                    let len =
                        4 + count_ptr(
                            base.add(ip0 - origin + 4),
                            base.add(index - origin + 4),
                            end_ptr,
                        ) + back;
                    break (ip0 - back, len, offset_to_offbase(distance));
                }

                index = *table_ptr.add(hash1) as usize;
                hash0 = hash1;
                hash1 = hash_ptr::<MLS>(base.add(ip2 - origin), hlog);
                (ip0, ip1) = (ip1, ip2);
                (ip2, ip3) = (ip0 + step, ip1 + step);
                if ip2 >= next_step {
                    step += 1;
                    next_step += step_increment;
                }
                if ip3 >= limit {
                    break 'search;
                }
            };

            store.store_seq(&prefix[anchor - origin..start - origin], offbase, length)?;
            let mut end = start + length;
            if end <= limit {
                *table_ptr.add(hash_ptr::<MLS>(base.add(ip0 + 2 - origin), hlog)) =
                    (ip0 + 2) as u32;
                *table_ptr.add(hash_ptr::<MLS>(base.add(end - 2 - origin), hlog)) =
                    (end - 2) as u32;
            }
            while end <= limit {
                let rep1 = offsets[1] as usize;
                if rep1 == 0 {
                    break;
                }
                let Some(prev) = end.checked_sub(rep1) else {
                    break;
                };
                if prev < origin
                    || read_u32_le(base.add(end - origin)) != read_u32_le(base.add(prev - origin))
                {
                    break;
                }
                let len = 4 + count_ptr(
                    base.add(end - origin + 4),
                    base.add(prev - origin + 4),
                    end_ptr,
                );
                offsets.swap(0, 1);
                *table_ptr.add(hash_ptr::<MLS>(base.add(end - origin), hlog)) = end as u32;
                store.store_seq(&[], REPCODE1_TO_OFFBASE, len)?;
                end += len;
            }
            anchor = end;
            ip0 = end;
        }
    }

    if saved[0] != 0 && offsets[0] != 0 {
        saved[1] = saved[0];
    }
    for ((rep, offset), saved) in reps.iter_mut().zip(offsets).zip(saved) {
        *rep = if offset == 0 { saved } else { offset };
    }
    Ok(input.end - anchor)
}

#[cfg(not(feature = "unsafe-accel"))]
fn compress_block_fast_no_dict_generic<const MLS: u32, const USE_CMOV: bool>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    compress_paired::<MLS, false, USE_CMOV>(state, store, reps, source)
}

fn compress_block_fast_ext_dict_generic<const MLS: u32>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    compress_paired::<MLS, true, false>(state, store, reps, source)
}

fn compress_paired<const MLS: u32, const EXTERNAL: bool, const USE_CMOV: bool>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    let input = BlockInput::new(&state.window, source.clone())?;
    let params = state.parameters;
    if params.window_log >= u32::BITS {
        return Err(CodecError::ParameterOutOfBounds);
    }
    let (prefix_limit, dictionary, max_rep, skip_first) = if EXTERNAL {
        let low = state.get_lowest_match_index(input.end as u32, params.window_log) as usize;
        if low >= input.origin {
            return compress_block_fast_at(state, store, reps, source, DictionaryMode::None);
        }
        let bytes = &state.window.external_dictionary;
        let offset = bytes
            .len()
            .checked_sub(input.origin - low)
            .ok_or(CodecError::WrongSourceBuffer)?;
        let bytes = &bytes[offset..];
        (input.origin, bytes, input.start - low, false)
    } else {
        let low = state.get_lowest_prefix_index(input.end as u32, params.window_log) as usize;
        if low > input.start {
            return Err(CodecError::WrongSourceSize);
        }
        let skip_first = input.start == low;
        let first = (input.start as u32).saturating_add(u32::from(skip_first));
        let rep_low = state.get_lowest_prefix_index(first, params.window_log);
        (low, &[][..], (first - rep_low) as usize, skip_first)
    };

    check_hash_table(&state.hash_table, params.hash_log, false)?;
    let mut anchor = input.start;
    let mut ip0 = anchor + usize::from(skip_first);
    let limit = input.end.saturating_sub(HASH_READ_SIZE);
    let stride = params.target_length.max(1) as usize + 1;
    let step_increment = 1 << (SEARCH_STRENGTH - 1);
    let mut search = FastSearch {
        input,
        dictionary,
        prefix_limit,
        table: &mut state.hash_table,
        store,
        hash_log: params.hash_log,
    };
    let mut offsets = [reps[0], reps[1]];
    let mut saved = [0; 2];
    for (offset, saved) in offsets.iter_mut().zip(&mut saved) {
        if *offset as usize > max_rep || EXTERNAL && *offset as usize == max_rep {
            *saved = std::mem::take(offset);
        }
    }

    'search: loop {
        let mut step = stride;
        let mut next_step = ip0 + step_increment;
        let mut ip1 = ip0 + 1;
        let mut ip2 = ip0 + step;
        let mut ip3 = ip2 + 1;
        if ip3 >= limit {
            break;
        }
        let mut hash0 = search.hash::<MLS>(ip0);
        let mut hash1 = search.hash::<MLS>(ip1);
        let mut index = search.table[hash0] as usize;

        // A repeat at the second pair's first position precedes both hash probes.
        let (start, length, offbase) = loop {
            // Only the external paired probe excludes the first prefix byte.
            let repeated = search
                .repeat_index::<EXTERNAL>(ip2, offsets[0])
                .filter(|&previous| !EXTERNAL || previous != prefix_limit);
            search.table[hash0] = ip0 as u32;
            if let Some(previous) = repeated {
                if !EXTERNAL {
                    search.table[hash1] = ip1 as u32;
                }
                let min_previous = if !EXTERNAL {
                    search.input.origin
                } else if previous < prefix_limit {
                    prefix_limit - dictionary.len()
                } else {
                    prefix_limit
                };
                // Catch-up must stay in the same backing segment.
                let backwards = previous > min_previous
                    && search.input.at(ip2 - 1).first()
                        == if EXTERNAL {
                            search.segment(previous - 1).and_then(|bytes| bytes.first())
                        } else {
                            search.input.at(previous - 1).first()
                        };
                let back = usize::from(backwards);
                break (
                    ip2 - back,
                    search.match_length::<EXTERNAL>(ip2, previous) + back,
                    REPCODE1_TO_OFFBASE,
                );
            }

            if search.matches::<EXTERNAL, USE_CMOV>(ip0, index) {
                if !EXTERNAL {
                    search.table[hash1] = ip1 as u32;
                }
                let distance = (ip0 - index) as u32;
                offsets = [distance, offsets[0]];
                let (start, length) = search.extend_match::<EXTERNAL>(anchor, ip0, index);
                break (start, length, offset_to_offbase(distance));
            }

            index = search.table[hash1] as usize;
            hash0 = hash1;
            hash1 = search.hash::<MLS>(ip2);
            (ip0, ip1, ip2) = (ip1, ip2, ip3);
            search.table[hash0] = ip0 as u32;
            if search.matches::<EXTERNAL, USE_CMOV>(ip0, index) {
                if !EXTERNAL && step <= 4 {
                    search.table[hash1] = ip1 as u32;
                }
                let distance = (ip0 - index) as u32;
                offsets = [distance, offsets[0]];
                let (start, length) = search.extend_match::<EXTERNAL>(anchor, ip0, index);
                break (start, length, offset_to_offbase(distance));
            }

            index = search.table[hash1] as usize;
            hash0 = hash1;
            hash1 = search.hash::<MLS>(ip2);
            (ip0, ip1) = (ip1, ip2);
            (ip2, ip3) = (ip0 + step, ip1 + step);
            if ip2 >= next_step {
                step += 1;
                next_step += step_increment;
            }
            if ip3 >= limit {
                break 'search;
            }
        };

        search.store(anchor, start, offbase, length)?;
        let end = start + length;
        if EXTERNAL && ip1 < end {
            search.table[hash1] = ip1 as u32;
        }
        anchor = search.finish_match::<MLS, EXTERNAL>(ip0, end, limit, &mut offsets)?;
        ip0 = anchor;
    }

    if saved[0] != 0 && offsets[0] != 0 {
        saved[1] = saved[0];
    }
    for ((rep, offset), saved) in reps.iter_mut().zip(offsets).zip(saved) {
        *rep = if offset == 0 { saved } else { offset };
    }
    Ok(search.input.end - anchor)
}

fn compress_block_fast_dict_match_state_generic<const MLS: u32>(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
) -> Result<usize> {
    let input = BlockInput::new(&state.window, source)?;
    let params = state.parameters;
    let dict = state
        .dictionary_match_state
        .as_deref()
        .ok_or(CodecError::MissingInitialization)?;
    let dict_end =
        u32::try_from(dict.window.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
    let index_delta = input
        .origin
        .checked_sub(dict_end as usize)
        .ok_or(CodecError::WrongSourceBuffer)?;
    let dictionary = prefix_until(&dict.window, dict_end)?;
    let max_distance = 1u32
        .checked_shl(params.window_log)
        .ok_or(CodecError::ParameterOutOfBounds)? as usize;
    if input.end - input.origin > max_distance {
        return Err(CodecError::WrongSourceSize);
    }
    let mut offsets = [reps[0], reps[1]];
    let available_history = input.start - input.origin + dictionary.len();
    if offsets
        .iter()
        .any(|&offset| offset as usize > available_history)
    {
        return Err(CodecError::CorruptedDictionary);
    }
    check_hash_table(&state.hash_table, params.hash_log, false)?;
    check_hash_table(&dict.hash_table, dict.parameters.hash_log, true)?;
    let dict_hash_bits = dict.parameters.hash_log + SHORT_CACHE_TAG_BITS;
    let stride = params.target_length.max(1) as usize;
    let step_increment = 1 << SEARCH_STRENGTH;
    let limit = input.end.saturating_sub(HASH_READ_SIZE);
    let prefix_limit = input.origin;
    let mut anchor = input.start;
    let mut ip1 = anchor + stride;
    let mut ip0 = anchor + usize::from(available_history == 0);
    let mut search = FastSearch {
        input,
        dictionary,
        prefix_limit,
        table: &mut state.hash_table,
        store,
        hash_log: params.hash_log,
    };
    let dict_hash = |bytes| hash_bytes(bytes, dict_hash_bits, MLS);
    let dict_entry = |hash| dict.hash_table[hash >> SHORT_CACHE_TAG_BITS];

    'search: while ip1 <= limit {
        let mut hash = search.hash::<MLS>(ip0);
        let mut hash_and_tag = dict_hash(search.input.at(ip0));
        let mut packed = dict_entry(hash_and_tag);
        let mut index = search.table[hash] as usize;
        let mut step = stride;
        let mut next_step = ip0 + step_increment;

        let (start, length, offbase) = loop {
            let next_hash = search.hash::<MLS>(ip1);
            let next_dict_hash = dict_hash(search.input.at(ip1));
            search.table[hash] = ip0 as u32;

            if let Some(previous) = search.repeat_index::<true>(ip0 + 1, offsets[0]) {
                let start = ip0 + 1;
                let length = search.match_length::<true>(start, previous);
                break (start, length, REPCODE1_TO_OFFBASE);
            }

            // A tagged dictionary hit only competes when there is no usable prefix index.
            if index <= prefix_limit && compare_packed_tags(packed as usize, hash_and_tag) {
                let dict_index = packed >> SHORT_CACHE_TAG_BITS;
                let previous = dict_index as usize + index_delta;
                if dict_index > dict.window.dictionary_limit
                    && previous < prefix_limit
                    && search.matches::<true, false>(ip0, previous)
                {
                    let distance = (ip0 - previous) as u32;
                    offsets = [distance, offsets[0]];
                    let (start, length) = search.extend_match::<true>(anchor, ip0, previous);
                    break (start, length, offset_to_offbase(distance));
                }
            }

            if index >= prefix_limit && search.matches::<false, true>(ip0, index) {
                let distance = (ip0 - index) as u32;
                offsets = [distance, offsets[0]];
                let (start, length) = search.extend_match::<true>(anchor, ip0, index);
                break (start, length, offset_to_offbase(distance));
            }

            hash_and_tag = next_dict_hash;
            packed = dict_entry(hash_and_tag);
            index = search.table[next_hash] as usize;
            if ip1 >= next_step {
                step += 1;
                next_step += step_increment;
            }
            ip0 = ip1;
            ip1 += step;
            if ip1 > limit {
                break 'search;
            }
            hash = next_hash;
        };

        search.store(anchor, start, offbase, length)?;
        anchor = search.finish_match::<MLS, true>(ip0, start + length, limit, &mut offsets)?;
        ip0 = anchor;
        ip1 = ip0 + stride;
    }

    reps[..2].copy_from_slice(&offsets);
    Ok(search.input.end - anchor)
}

macro_rules! gen_fast_fn {
        ($parser:ident($($arg:expr),+), $min_match:expr $(, $cmov:literal)?) => {
            match $min_match {
                5 => $parser::<5 $(, $cmov)?>($($arg),+),
                6 => $parser::<6 $(, $cmov)?>($($arg),+),
                7 => $parser::<7 $(, $cmov)?>($($arg),+),
                _ => $parser::<4 $(, $cmov)?>($($arg),+),
            }
        };
    }

pub(super) fn compress_block_fast_at(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: Range<u32>,
    mode: DictionaryMode,
) -> Result<usize> {
    let min_match = state.parameters.min_match;
    match mode {
        DictionaryMode::None if state.parameters.window_log < 19 => gen_fast_fn!(
            compress_block_fast_no_dict_generic(state, store, reps, source),
            min_match,
            true
        ),
        DictionaryMode::None => gen_fast_fn!(
            compress_block_fast_no_dict_generic(state, store, reps, source),
            min_match,
            false
        ),
        DictionaryMode::External => gen_fast_fn!(
            compress_block_fast_ext_dict_generic(state, store, reps, source),
            min_match
        ),
        DictionaryMode::Attached => gen_fast_fn!(
            compress_block_fast_dict_match_state_generic(state, store, reps, source),
            min_match
        ),
        DictionaryMode::DedicatedSearch => Err(CodecError::UnsupportedParameterCombination),
    }
}

fn compress_tail(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: &[u8],
    mode: DictionaryMode,
) -> Result<usize> {
    let end = u32::try_from(state.window.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
    if !state.window.prefix.ends_with(source) {
        return Err(CodecError::WrongSourceBuffer);
    }
    let start = (end as usize)
        .checked_sub(source.len())
        .ok_or(CodecError::WrongSourceBuffer)? as u32;
    compress_block_fast_at(state, store, reps, start..end, mode)
}

pub(super) fn compress_block_fast(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: &[u8],
) -> Result<usize> {
    compress_tail(state, store, reps, source, DictionaryMode::None)
}

pub(super) fn compress_block_fast_ext_dict(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: &[u8],
) -> Result<usize> {
    compress_tail(state, store, reps, source, DictionaryMode::External)
}

pub(super) fn compress_block_fast_dict_match_state(
    state: &mut MatchState,
    store: &mut SequenceStore,
    reps: &mut Repcodes,
    source: &[u8],
) -> Result<usize> {
    compress_tail(state, store, reps, source, DictionaryMode::Attached)
}

#[cfg(test)]
mod tests {
    use super::super::{BlockCompressor, ROW_HASH_CACHE_SIZE};
    use super::*;
    use crate::{CompressionParameters, Strategy};
    use std::sync::Arc;

    fn new_state() -> MatchState {
        let mut parameters = CompressionParameters::for_level(1, None, 0);
        parameters.strategy = Strategy::Fast;
        parameters.window_log = 18;
        parameters.hash_log = 6;
        parameters.min_match = 4;
        parameters.target_length = 0;
        let window = Window::default();
        MatchState {
            next_to_update: window.dictionary_limit,
            window,
            loaded_dictionary_end: None,
            hash_log3: 0,
            row_hash_log: 0,
            tags: Vec::new(),
            hash_cache: [0; ROW_HASH_CACHE_SIZE],
            hash_salt: 0,
            hash_salt_entropy: 0,
            hash_table: vec![0; 1 << parameters.hash_log],
            hash_table3: Vec::new(),
            chain_table: Vec::new(),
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
            max_sequences: 16,
            max_literals: 64,
            ..SequenceStore::default()
        }
    }

    #[test]
    fn fills_context_with_plain_stride_and_prepared_dict_with_tagged_extras() {
        let mut state = new_state();
        state.window.update(b"\0\0\0\0aaaaaa", true, None).unwrap();
        let end = state.window.next_index as u32;
        let start = state.next_to_update;
        fill_hash_table(
            &mut state,
            end,
            DictionaryTableLoad::Fast,
            TableFillPurpose::Context,
        )
        .unwrap();
        assert_eq!(state.hash_table[0], 2);
        assert_eq!(state.hash_table[4], 0);
        assert_eq!(state.next_to_update, start);
        state.hash_table.fill(0);
        fill_hash_table(
            &mut state,
            end,
            DictionaryTableLoad::Full,
            TableFillPurpose::PreparedDictionary,
        )
        .unwrap();
        assert_eq!(state.hash_table[0], 0x200);
        assert_eq!(state.hash_table[4], 0x340);
        assert_eq!(state.next_to_update, start);
    }

    #[test]
    fn prefix_specializations_find_the_same_overlapping_repeat() {
        let source = b"aaaaaaaaaaaaaaaaaaaaZ";
        for window_log in [18, 19] {
            for min_match in 3..=7 {
                let mut state = new_state();
                state.parameters.window_log = window_log;
                state.parameters.min_match = min_match;
                state.window.update(source, true, None).unwrap();
                let mut reps = [1, 4, 8];
                let mut store = sequence_store();
                assert_eq!(
                    compress_block_fast(&mut state, &mut store, &mut reps, source),
                    Ok(1)
                );
                assert_eq!(store.literals, b"aa");
                assert_eq!(store.sequences.len(), 1);
                assert_eq!(store.sequences[0].offset_base, REPCODE1_TO_OFFBASE);
                assert_eq!(store.sequence_length(0).unwrap().match_length, 18);
                assert_eq!(reps, [1, 4, 8]);
            }
        }
    }

    #[test]
    fn explicit_prefix_match_restores_the_first_disabled_repeat_in_second_place() {
        let source = b"abcdefghijklmnopabcdefghijklmnop!";
        let mut state = new_state();
        state.parameters.hash_log = 12;
        state.hash_table.resize(1 << state.parameters.hash_log, 0);
        let start = state.window.next_index as u32;
        state.window.update(source, true, None).unwrap();
        let end = state.window.next_index as u32;
        state.window.update(b"unused suffix", true, None).unwrap();
        let mut reps = [4, 8, 16];
        let mut store = sequence_store();
        assert_eq!(
            compress_block_fast_at(
                &mut state,
                &mut store,
                &mut reps,
                start..end,
                DictionaryMode::None,
            ),
            Ok(1)
        );
        assert_eq!(store.literals, b"abcdefghijklmnop");
        assert_eq!(store.sequences.len(), 1);
        assert_eq!(store.sequences[0].offset_base, offset_to_offbase(16));
        assert_eq!(store.sequence_length(0).unwrap().match_length, 16);
        assert_eq!(reps, [16, 4, 16]);
    }

    #[test]
    fn dictionary_modes_cross_the_split_and_emit_immediate_zero_literal_repeats() {
        for attached in [false, true] {
            let mut dict = new_state();
            dict.window
                .update(b"___abcdefghijklmnop", true, None)
                .unwrap();
            let end = dict.window.next_index as u32;
            let (load, purpose) = if attached {
                (
                    DictionaryTableLoad::Full,
                    TableFillPurpose::PreparedDictionary,
                )
            } else {
                (DictionaryTableLoad::Fast, TableFillPurpose::Context)
            };
            fill_hash_table(&mut dict, end, load, purpose).unwrap();

            let dict = Arc::new(dict);
            for (source, first_length) in [
                (&b"abcdefghijklmnopabcdefghijklmnop!"[..], 32),
                (&b"abcdefghijklmnopmnopmnop!"[..], 16),
            ] {
                let (mut state, parser): (_, BlockCompressor) = if attached {
                    let mut state = new_state();
                    state.window.next_index = u64::from(end);
                    state.window.low_limit = end;
                    state.window.dictionary_limit = end;
                    state.window.update(source, true, None).unwrap();
                    state.dictionary_match_state = Some(Arc::clone(&dict));
                    (state, compress_block_fast_dict_match_state)
                } else {
                    let mut state = new_state();
                    state.hash_table.clone_from(&dict.hash_table);
                    state
                        .window
                        .update(&dict.window.prefix, true, None)
                        .unwrap();
                    state.window.update(source, false, None).unwrap();
                    (state, compress_block_fast_ext_dict)
                };
                let mut store = sequence_store();
                let mut reps = [4, 1, 8];
                assert_eq!(parser(&mut state, &mut store, &mut reps, source), Ok(1));
                assert!(store.literals.is_empty());
                assert_eq!(store.sequences[0].offset_base, offset_to_offbase(16));
                assert_eq!(store.sequence_length(0).unwrap().match_length, first_length);
                if first_length == 16 {
                    assert_eq!(store.sequences.len(), 2);
                    assert_eq!(store.sequences[1].offset_base, REPCODE1_TO_OFFBASE);
                    assert_eq!(store.sequence_length(1).unwrap().match_length, 8);
                    assert_eq!(reps, [4, 16, 8]);
                } else {
                    assert_eq!(store.sequences.len(), 1);
                    assert_eq!(reps, [16, 4, 8]);
                }
            }
        }
    }

    #[test]
    fn external_paired_probe_rejects_repeat_at_prefix_start() {
        let source = b"abababababab";
        let mut state = new_state();
        state.window.update(b"xxxxxxxx", true, None).unwrap();
        state.window.update(source, false, None).unwrap();
        let mut reps = [2, 4, 8];
        let mut store = sequence_store();
        assert_eq!(
            compress_block_fast_ext_dict(&mut state, &mut store, &mut reps, source),
            Ok(source.len())
        );
        assert!(store.sequences.is_empty());
        assert!(store.literals.is_empty());
        assert_eq!(reps, [2, 4, 8]);
    }

    #[test]
    fn expired_external_dictionary_falls_back_to_the_prefix_parser() {
        let source = b"aaaaaaaaaaaaaaaaaaaaZ";
        let mut state = new_state();
        state.parameters.window_log = 10;
        state
            .window
            .update(b"___abcdefghijklmnop", true, None)
            .unwrap();
        state.window.update(&[b'X'; 1024], false, None).unwrap();
        state.window.update(source, true, None).unwrap();
        let mut reps = [1, 4, 8];
        let mut store = sequence_store();
        assert_eq!(
            compress_block_fast_ext_dict(&mut state, &mut store, &mut reps, source),
            Ok(1)
        );
        assert_eq!(store.literals, b"a");
        assert_eq!(store.sequences.len(), 1);
        assert_eq!(store.sequences[0].offset_base, REPCODE1_TO_OFFBASE);
        assert_eq!(store.sequence_length(0).unwrap().match_length, 19);
        assert_eq!(reps, [1, 4, 8]);
    }
}
