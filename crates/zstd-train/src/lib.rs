//! In-memory Zstandard dictionary training. Each input slice is one sample;
//! its length and its position in the corpus are significant. Training returns
//! formatted dictionary bytes, not a prepared compression or decompression context.
//!
//! Start with [`train`]. To choose segments explicitly or tune the search, use
//! [`cover`] or [`fast_cover`]. To supply your own history, use
//! [`finalize_dictionary`]. These APIs use Rust visibility rather than C
//! header guards or static/dynamic export macros.
//!
//! Operations that can fail return [`Result`]; use `is_err()` to check for
//! failure and [`CodecError`]'s `Display` implementation to describe it.
#![forbid(unsafe_code)]

use std::num::NonZeroU32;

pub mod cover;
pub mod fast_cover;

/// Validates the formatted header and returns the byte offset of the history.
pub use zstd_codec::dictionary::header_size as dictionary_header_size;
/// Reads the ID after checking length and magic only. A nonzero ID does not
/// imply that the entropy tables or history are valid.
pub use zstd_codec::dictionary::id as dictionary_id;
pub use zstd_core::{CodecError, Result};

/// Minimum output capacity for modern training and finalization.
pub const MIN_DICTIONARY_SIZE: usize = 256;
/// Minimum selected content for the legacy trainer, not for modern finalization.
pub const LEGACY_MIN_CONTENT_SIZE: usize = 128;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum NotificationLevel {
    Error = 1,
    Progress,
    Detail,
    Debug,
}

/// The caller controls filtering and presentation; workers may report concurrently.
pub type NotificationSink<'a> = &'a (dyn Fn(NotificationLevel, &str) + Sync);

#[derive(Clone, Copy)]
pub struct DictionaryOptions<'a> {
    /// Level used for sample statistics and candidate scoring; zero uses the codec default.
    pub compression_level: i32,
    /// `None` derives the ID from the original content, before padding or truncation.
    /// When choosing an explicit ID for public use, avoid the reserved ranges
    /// `1..=32767` and `2^31..=u32::MAX`.
    pub dictionary_id: Option<NonZeroU32>,
    /// `None` is silent. A sink can filter events by [`NotificationLevel`].
    /// Failures are returned regardless of notification settings.
    pub notify: Option<NotificationSink<'a>>,
}

impl Default for DictionaryOptions<'_> {
    fn default() -> Self {
        Self {
            compression_level: zstd_core::DEFAULT_COMPRESSION_LEVEL,
            dictionary_id: None,
            notify: None,
        }
    }
}

/// Settings shared by the COVER and fastCover parameter searches.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SearchOptions {
    /// Fix the segment size, or search the reference range of 50 to 2000 bytes.
    pub k: Option<NonZeroU32>,
    /// Fix the d-mer size, or try both 6 and 8 bytes.
    pub d: Option<NonZeroU32>,
    /// Number of steps across the segment-size range; `None` uses 40.
    pub steps: Option<NonZeroU32>,
    /// Candidate evaluations run serially for zero or one thread.
    pub threads: usize,
    /// Fraction of samples (not bytes) in the training prefix, in (0, 1].
    /// At 1, all samples are also scored. Defaults: COVER 1.0, fastCover 0.75.
    pub split_point: Option<f64>,
    /// Requested shrink tolerance in percent; `None` disables shrinking.
    /// The 1.5.7 public optimizers disable shrinking even when requested.
    pub shrink_max_regression: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OptimizedDictionary<P> {
    pub dictionary: Vec<u8>,
    /// Concrete parameters of the winning candidate, not the input search range.
    pub parameters: P,
    /// Effective training fraction after applying the algorithm's default.
    pub split_point: f64,
}

/// Uses single-threaded fastCover optimization with d=8, four search steps,
/// frequency log 20 and acceleration 1. Returns at most `max_size` bytes.
pub fn train(samples: &[&[u8]], max_size: usize) -> Result<Vec<u8>> {
    let search = SearchOptions {
        d: NonZeroU32::new(8),
        steps: NonZeroU32::new(4),
        ..SearchOptions::default()
    };
    fast_cover::optimize(
        samples,
        max_size,
        search,
        fast_cover::Tuning::default(),
        DictionaryOptions::default(),
    )
    .map(|optimized| optimized.dictionary)
}

/// Builds the entropy header from representative samples and caller-selected raw
/// content. Capacity must cover both `content.len()` and `MIN_DICTIONARY_SIZE`.
/// If the header crowds the content, 1.5.7 retains its prefix; any padding
/// needed for the initial repeat offsets precedes the retained bytes.
pub fn finalize_dictionary(
    _content: &[u8],
    _samples: &[&[u8]],
    _max_size: usize,
    _options: DictionaryOptions<'_>,
) -> Result<Vec<u8>> {
    todo!()
}

/// Uses suffix-array content selection. `None` selects the default selectivity
/// of 9. A corpus smaller than 512 bytes yields `Ok(None)`, not a training error.
pub fn train_legacy(
    _samples: &[&[u8]],
    _max_size: usize,
    _selectivity: Option<NonZeroU32>,
    _options: DictionaryOptions<'_>,
) -> Result<Option<Vec<u8>>> {
    todo!()
}

/// Legacy writer: the last `content_size` bytes of `buffer` hold the input
/// history. The returned length identifies the formatted prefix of `buffer`.
#[deprecated(note = "use finalize_dictionary for separate content and output")]
pub fn add_entropy_tables(
    _buffer: &mut [u8],
    _content_size: usize,
    _samples: &[&[u8]],
) -> Result<usize> {
    todo!()
}
pub mod divsufsort;

const KB: usize = 1 << 10;
const MB: usize = 1024 * KB;
const GB: usize = 1024 * MB;
const MIN_RATIO: u32 = 4;
const MAX_SAMPLES_SIZE: usize = 2000 * MB;
const MIN_SAMPLES_SIZE: usize = LEGACY_MIN_CONTENT_SIZE * MIN_RATIO as usize;
const DEFAULT_DICT_LIST_SIZE: usize = 10_000;
const NOISE_LENGTH: usize = 32;
const DEFAULT_SELECTIVITY: u32 = 9;
const LENGTH_LIMIT: usize = 64;
const MIN_MATCH_LENGTH: usize = 7;

fn display(notify: NotificationSink<'_>, level: NotificationLevel, args: std::fmt::Arguments<'_>) {
    if let Some(message) = args.as_str() {
        notify(level, message);
    } else {
        notify(level, &args.to_string());
    }
}

fn display_level(
    notify: Option<NotificationSink<'_>>,
    level: NotificationLevel,
    args: std::fmt::Arguments<'_>,
) {
    if let Some(notify) = notify {
        display(notify, level, args);
    }
}

fn clock_span(previous: std::time::Instant) -> std::time::Duration {
    previous.elapsed()
}

fn print_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&byte| match byte {
            32..=126 => char::from(byte),
            _ => '.',
        })
        .collect()
}

fn count_common_bytes(left: &[u8], right: &[u8]) -> usize {
    const WORD: usize = 8;
    let matched = WORD
        * left
            .chunks_exact(WORD)
            .zip(right.chunks_exact(WORD))
            .take_while(|(a, b)| a == b)
            .count();
    matched
        + left[matched..]
            .iter()
            .zip(&right[matched..])
            .take_while(|(a, b)| a == b)
            .count()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DictItem {
    pos: usize,
    length: usize,
    savings: u32,
}

fn init_dict_items(max_size: usize) -> Result<Vec<DictItem>> {
    let mut items = Vec::new();
    // The reference capacity includes a header slot, which Vec does not need.
    items.try_reserve_exact(max_size - 1)?;
    Ok(items)
}

fn analyze_pos(
    done_marks: &mut [bool],
    suffixes: &[i32],
    rank: usize,
    buffer: &[u8],
    min_ratio: u32,
    notify: Option<NotificationSink<'_>>,
) -> DictItem {
    debug_assert!(min_ratio >= MIN_RATIO);
    let position = |rank: usize| suffixes[rank] as usize;
    let mut pos = position(rank);
    done_marks[pos] = true;

    let pair = |offset: usize| buffer.get(pos + offset..pos + offset + 2);
    if let Some(pattern) = pair(4) {
        if (0..3).any(|offset| pair(offset) == pair(offset + 2)) {
            let mut end = 6;
            while pair(end) == Some(pattern) {
                end += 2;
            }
            if buffer.get(pos + end) == buffer.get(pos + end - 1) {
                end += 1;
            }
            let mark_end = (pos + end).min(done_marks.len());
            done_marks[pos + 1..mark_end].fill(true);
            return DictItem::default();
        }
    }

    let common =
        |pos: usize, rank: usize| count_common_bytes(&buffer[pos..], &buffer[position(rank)..]);
    // Explicit rank bounds replace the two synthetic suffixes in the C array.
    let mut start = rank;
    let mut end = rank + 1;
    while end < suffixes.len() && common(pos, end) >= MIN_MATCH_LENGTH {
        end += 1;
    }
    while start > 0 && common(pos, start - 1) >= MIN_MATCH_LENGTH {
        start -= 1;
    }
    if end - start < min_ratio as usize {
        for id in start..end {
            done_marks[position(id)] = true;
        }
        return DictItem::default();
    }

    display_level(
        notify,
        NotificationLevel::Debug,
        format_args!(
            "\nfound {:3} matches of length >= {} at pos {:7}  \n",
            end - start,
            MIN_MATCH_LENGTH,
            pos
        ),
    );

    // Keep the first largest contiguous run at each successive byte.
    let (mut refined_start, mut refined_end) = (start, end);
    for depth in MIN_MATCH_LENGTH.. {
        let next_byte = |id| buffer.get(position(id) + depth);
        let mut selected = refined_start..refined_start;
        let mut run_start = refined_start;
        for id in refined_start + 1..=refined_end {
            if id == refined_end || next_byte(id) != next_byte(run_start) {
                if id - run_start > selected.len() {
                    selected = run_start..id;
                }
                run_start = id;
            }
        }
        if selected.len() < min_ratio as usize {
            break;
        }
        refined_start = selected.start;
        refined_end = selected.end;
    }

    start = refined_start;
    pos = position(start);
    end = start + 1;
    let mut lengths = [0u32; LENGTH_LIMIT];
    // The candidate itself does not count towards this histogram.
    for id in start + 1..suffixes.len() {
        let length = common(pos, id).min(LENGTH_LIMIT - 1);
        lengths[length] += 1;
        if length < MIN_MATCH_LENGTH {
            break;
        }
        end = id + 1;
    }
    for id in (0..start).rev() {
        let length = common(pos, id).min(LENGTH_LIMIT - 1);
        lengths[length] += 1;
        if length < MIN_MATCH_LENGTH {
            break;
        }
        start = id;
    }

    let mut cumulative = 0;
    let Some(mut length) = (MIN_MATCH_LENGTH..LENGTH_LIMIT).rev().find(|&length| {
        cumulative += lengths[length];
        cumulative >= min_ratio
    }) else {
        return DictItem::default();
    };
    let last = buffer[pos + length - 1];
    while length >= MIN_MATCH_LENGTH && buffer[pos + length - 2] == last {
        length -= 1;
    }
    if length < MIN_MATCH_LENGTH {
        return DictItem::default();
    }
    let savings = (MIN_MATCH_LENGTH..=length).fold(0u32, |savings, length| {
        savings.wrapping_add(lengths[length].wrapping_mul((length - 3) as u32))
    });
    display_level(
        notify,
        NotificationLevel::Debug,
        format_args!(
        "Selected dict at position {pos}, of length {length} : saves {savings} (ratio: {:.2})  \n",
        f64::from(savings) / length as f64
    ),
    );

    for id in start..end {
        let matched = if id == refined_start {
            length
        } else {
            common(pos, id).min(length)
        };
        let mark_start = position(id);
        let mark_end = (mark_start + matched).min(done_marks.len());
        done_marks[mark_start..mark_end].fill(true);
    }
    DictItem {
        pos,
        length,
        savings,
    }
}

fn is_included(needle: &[u8], container: &[u8], length: usize) -> bool {
    needle
        .get(..length)
        .is_some_and(|prefix| container.starts_with(prefix))
}

fn try_merge(
    table: &mut [DictItem],
    item: DictItem,
    skip: Option<usize>,
    buffer: &[u8],
) -> Option<usize> {
    let item_end = item.pos + item.length;
    let bonus = (item.length / 8) as u32;
    let proportional = |added: usize| item.savings.wrapping_mul(added as u32) / item.length as u32;
    let rerank = |table: &mut [DictItem], index: usize| {
        let mut rank = index;
        let savings = table[index].savings;
        while rank > 0 && table[rank - 1].savings < savings {
            rank -= 1;
        }
        table[rank..=index].rotate_right(1);
        rank
    };

    for (index, existing) in table.iter_mut().enumerate() {
        if Some(index) != skip && existing.pos > item.pos && existing.pos <= item_end {
            let added = existing.pos - item.pos;
            existing.length += added;
            existing.pos = item.pos;
            existing.savings = existing
                .savings
                .wrapping_add(proportional(added))
                .wrapping_add(bonus);
            return Some(rerank(table, index));
        }
    }
    for (index, existing) in table.iter_mut().enumerate() {
        if Some(index) == skip {
            continue;
        }
        let existing_end = existing.pos + existing.length;
        if existing.pos < item.pos && existing_end >= item.pos {
            let added = item_end.saturating_sub(existing_end);
            existing.length += added;
            existing.savings = existing
                .savings
                .wrapping_add(bonus)
                .wrapping_add(proportional(added));
            return Some(rerank(table, index));
        }
        let content = &buffer[existing.pos..];
        let shifted = &buffer[item.pos + 1..];
        if is_included(content, shifted, 8) && is_included(content, shifted, existing.length) {
            let added = item.length.saturating_sub(existing.length).max(1);
            let savings = u64::from(item.savings) * added as u64 / item.length as u64;
            existing.pos = item.pos;
            existing.savings = existing.savings.wrapping_add(savings as u32);
            existing.length = item.length.min(existing.length + 1);
            return Some(index);
        }
    }
    None
}

fn remove_dict_item(table: &mut Vec<DictItem>, index: usize) -> DictItem {
    let tail = table.len() - 1;
    let old_tail = table[tail];
    table.remove(index.min(tail));
    old_tail
}

fn insert_dict_item(table: &mut Vec<DictItem>, max_size: usize, item: DictItem, buffer: &[u8]) {
    if let Some(mut index) = try_merge(table, item, None, buffer) {
        let mut merged = table[index];
        while let Some(next) = try_merge(table, merged, Some(index), buffer) {
            let old_tail = remove_dict_item(table, index);
            // Keep the pre-removal rank. The reference leaves the old tail in
            // place, so the next lookup may still see it just past the live items.
            index = next;
            merged = table.get(index).copied().unwrap_or(old_tail);
        }
        return;
    }

    if table.len() == max_size - 1 {
        table.pop();
    }
    let index = table
        .iter()
        .rposition(|existing| existing.savings >= item.savings)
        .map_or(0, |index| index + 1);
    table.insert(index, item);
}

fn dict_size(items: &[DictItem]) -> usize {
    items
        .iter()
        .fold(0u32, |size, item| size.wrapping_add(item.length as u32)) as usize
}

#[cfg(test)]
mod legacy_selection_tests {
    use super::*;

    #[test]
    fn tied_prefix_groups_keep_the_first_suffix_run_and_score_all_matches() {
        let corpus = b"abcdefgH0|abcdefgH1|abcdefgH2|abcdefgH3|abcdefgH4|\
                       abcdefgI0|abcdefgI1|abcdefgI2|abcdefgI3|abcdefgI4|";
        let mut suffixes = vec![0; corpus.len()];
        divsufsort::divsufsort(corpus, &mut suffixes).unwrap();
        let rank = suffixes.iter().position(|&pos| pos == 50).unwrap();
        let mut done = vec![false; corpus.len()];

        assert_eq!(
            analyze_pos(&mut done, &suffixes, rank, corpus, MIN_RATIO, None),
            DictItem {
                pos: 0,
                length: 8,
                savings: 40,
            }
        );
        assert!(done[..8].iter().all(|&mark| mark));
        assert!(done[50..57].iter().all(|&mark| mark));
        assert!(!done[57]);
    }

    #[test]
    fn trivial_two_byte_repetition_is_marked_without_selecting_content() {
        let corpus = b"ababababa!";
        let mut suffixes = vec![0; corpus.len()];
        divsufsort::divsufsort(corpus, &mut suffixes).unwrap();
        let rank = suffixes.iter().position(|&pos| pos == 0).unwrap();
        let mut done = vec![false; corpus.len()];

        assert_eq!(
            analyze_pos(&mut done, &suffixes, rank, corpus, MIN_RATIO, None),
            DictItem::default()
        );
        assert_eq!(
            done,
            [true, true, true, true, true, true, true, true, false, false]
        );
    }

    #[test]
    fn insertion_merges_adjacent_segments_on_both_sides() {
        let buffer: Vec<u8> = (0..64).collect();
        let max_size = 4;
        let mut items = init_dict_items(max_size).unwrap();
        for (pos, savings) in [(10, 100), (30, 20), (20, 40)] {
            insert_dict_item(
                &mut items,
                max_size,
                DictItem {
                    pos,
                    length: 10,
                    savings,
                },
                &buffer,
            );
        }
        assert_eq!(
            items,
            [DictItem {
                pos: 10,
                length: 30,
                savings: 163,
            }]
        );
        assert_eq!(dict_size(&items), 30);
    }
}
