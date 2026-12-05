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
use std::time::{Duration, Instant};

use zstd_codec::{
    dictionary::BorrowedCompressionDictionary,
    encode::{parameters_for_level, Encoder, EncoderOptions},
};
use zstd_core::{
    fse::{self, Distribution, NormalizedCounts},
    huffman,
    wire::{SequenceAlphabet, DICTIONARY_MAGIC, INITIAL_REPEAT_OFFSETS, MAX_BLOCK_SIZE},
    xxhash::xxh64,
    DictionaryContentType, DEFAULT_COMPRESSION_LEVEL,
};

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
    content: &[u8],
    samples: &[&[u8]],
    max_size: usize,
    options: DictionaryOptions<'_>,
) -> Result<Vec<u8>> {
    if max_size < content.len().max(MIN_DICTIONARY_SIZE) {
        return Err(CodecError::DestinationTooSmall);
    }

    let mut header = [0; HBUFFSIZE];
    header[..4].copy_from_slice(&DICTIONARY_MAGIC.to_le_bytes());
    header[4..DICTIONARY_PREFIX_SIZE]
        .copy_from_slice(&content_id(content, options.dictionary_id).to_le_bytes());
    display_statistics(options.notify);
    let entropy = analyze_entropy(content, samples, options)?;
    let header_size = DICTIONARY_PREFIX_SIZE
        + entropy.write(&mut header[DICTIONARY_PREFIX_SIZE..], options.notify)?;

    let min_content = max_rep(&INITIAL_REPEAT_OFFSETS);
    let available = max_size - header_size;
    if available < min_content {
        return Err(CodecError::DestinationTooSmall);
    }
    let retained = content.len().min(available);
    let padding = min_content.saturating_sub(retained);
    let mut dictionary = Vec::new();
    dictionary.try_reserve_exact(header_size + padding + retained)?;
    dictionary.extend_from_slice(&header[..header_size]);
    dictionary.resize(header_size + padding, 0);
    dictionary.extend_from_slice(&content[..retained]);
    Ok(dictionary)
}

/// Uses suffix-array content selection. `None` selects the default selectivity
/// of 9. A corpus smaller than 512 bytes yields `Ok(None)`, not a training error.
/// The sink filters diagnostics without enabling detail-only validation.
/// Use [`train_legacy_with_notification_level`] to request that validation.
pub fn train_legacy(
    samples: &[&[u8]],
    max_size: usize,
    selectivity: Option<NonZeroU32>,
    options: DictionaryOptions<'_>,
) -> Result<Option<Vec<u8>>> {
    train_legacy_impl(samples, max_size, selectivity, options, None)
}

/// Like [`train_legacy`], but only sends events at or below `notification_level`.
/// At [`NotificationLevel::Detail`] or higher, a reported segment outside the
/// original samples is an error, even if no sink is installed.
pub fn train_legacy_with_notification_level(
    samples: &[&[u8]],
    max_size: usize,
    selectivity: Option<NonZeroU32>,
    options: DictionaryOptions<'_>,
    notification_level: NotificationLevel,
) -> Result<Option<Vec<u8>>> {
    train_legacy_impl(
        samples,
        max_size,
        selectivity,
        options,
        Some(notification_level),
    )
}

fn train_legacy_impl(
    samples: &[&[u8]],
    max_size: usize,
    selectivity: Option<NonZeroU32>,
    options: DictionaryOptions<'_>,
    notification_level: Option<NotificationLevel>,
) -> Result<Option<Vec<u8>>> {
    let total = total_sample_size(samples)?;
    if total < MIN_SAMPLES_SIZE {
        return Ok(None);
    }

    let capacity = total
        .checked_add(NOISE_LENGTH)
        .ok_or(CodecError::AllocationFailed)?;
    let mut corpus = Vec::new();
    corpus.try_reserve_exact(capacity)?;
    for sample in samples {
        corpus.extend_from_slice(sample);
    }
    corpus.resize(capacity, 0);
    fill_noise(&mut corpus[total..]);
    let filtered_sink = options
        .notify
        .zip(notification_level)
        .map(|(sink, max_level)| {
            move |level, message: &str| {
                if level <= max_level {
                    sink(level, message);
                }
            }
        });
    let notify: Option<NotificationSink<'_>> = match &filtered_sink {
        Some(sink) => Some(sink),
        None => options.notify,
    };
    train_from_buffer_legacy(
        &corpus,
        total,
        samples,
        max_size,
        selectivity,
        DictionaryOptions { notify, ..options },
        notification_level,
    )
    .map(Some)
}

/// Legacy writer: the last `content_size` bytes of `buffer` hold the input
/// history. The returned length identifies the formatted prefix of `buffer`.
#[deprecated(note = "use finalize_dictionary for separate content and output")]
pub fn add_entropy_tables(
    buffer: &mut [u8],
    content_size: usize,
    samples: &[&[u8]],
) -> Result<usize> {
    add_entropy_tables_advanced(buffer, content_size, samples, DictionaryOptions::default())
}
pub mod divsufsort;

const KB: usize = 1 << 10;
const MB: usize = 1024 * KB;
#[cfg(test)]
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
            .as_chunks::<WORD>()
            .0
            .iter()
            .zip(right.as_chunks::<WORD>().0)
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

const MAX_REP_OFFSET: usize = 1024;
const OFFCODE_MAX: usize = 30;
const HBUFFSIZE: usize = 256;
const DICTIONARY_PREFIX_SIZE: usize = 8;

struct EntropyResources<'a> {
    dictionary: BorrowedCompressionDictionary<'a>,
    encoder: Encoder,
    sample_limit: usize,
}

struct EntropyStats {
    literals: [u32; 256],
    offset_codes: [u32; OFFCODE_MAX + 1],
    match_lengths: [u32; SequenceAlphabet::MatchLength.max_symbol() as usize + 1],
    literal_lengths: [u32; SequenceAlphabet::LiteralLength.max_symbol() as usize + 1],
    repeat_offsets: [u32; MAX_REP_OFFSET],
}

fn count_e_stats(
    resources: &mut EntropyResources<'_>,
    counts: &mut EntropyStats,
    sample: &[u8],
    notify: Option<NotificationSink<'_>>,
) {
    let sample = &sample[..sample.len().min(resources.sample_limit)];
    let stats = match resources
        .encoder
        .sample_statistics_with_borrowed_dictionary(sample, &resources.dictionary)
    {
        Ok(Some(stats)) => stats,
        Ok(None) => return,
        Err(error) => {
            display_level(
                notify,
                NotificationLevel::Detail,
                format_args!(
                    "warning : could not compress sample size {} : {error} \n",
                    sample.len()
                ),
            );
            return;
        }
    };

    for (counts, sample_counts) in [
        (&mut counts.literals[..], &stats.literal_counts[..]),
        (&mut counts.offset_codes[..], &stats.offset_code_counts[..]),
        (
            &mut counts.match_lengths[..],
            &stats.match_length_code_counts[..],
        ),
        (
            &mut counts.literal_lengths[..],
            &stats.literal_length_code_counts[..],
        ),
    ] {
        for (total, &count) in counts.iter_mut().zip(sample_counts) {
            *total = total.wrapping_add(count);
        }
    }
    if let Some(offsets) = stats.first_offsets {
        for (offset, weight) in offsets.into_iter().zip([3, 1]) {
            let index = if offset < MAX_REP_OFFSET as u32 {
                offset as usize
            } else {
                0
            };
            counts.repeat_offsets[index] = counts.repeat_offsets[index].wrapping_add(weight);
        }
    }
}

fn total_sample_size(samples: &[&[u8]]) -> Result<usize> {
    samples.iter().try_fold(0usize, |total, sample| {
        total
            .checked_add(sample.len())
            .ok_or(CodecError::WrongSourceSize)
    })
}

#[derive(Clone, Copy, Default)]
struct OffsetCount {
    offset: u32,
    count: u32,
}

fn insert_sort_count(
    table: &mut [OffsetCount; INITIAL_REPEAT_OFFSETS.len() + 1],
    entry: OffsetCount,
) {
    let index = table[..table.len() - 1]
        .iter()
        .position(|existing| existing.count < entry.count)
        .unwrap_or(table.len() - 1);
    table[index..].rotate_right(1);
    table[index] = entry;
}

fn flat_lit(counts: &mut [u32; 256]) {
    counts.fill(2);
    counts[0] = 4;
    counts[253] = 1;
    counts[254] = 1;
}

struct DictionaryEntropy {
    literals: huffman::EncodeTable,
    sequences: [NormalizedCounts; 3],
}

const SEQUENCE_COUNT_NAMES: [&str; 3] = ["offcodeCount", "matchLengthCount", "litLengthCount"];

impl DictionaryEntropy {
    fn write(&self, dst: &mut [u8], notify: Option<NotificationSink<'_>>) -> Result<usize> {
        let mut size = self.literals.write_header(dst).inspect_err(|_| {
            display_level(
                notify,
                NotificationLevel::Error,
                format_args!("HUF_writeCTable error \n"),
            );
        })?;

        for (counts, name) in self.sequences.iter().zip(SEQUENCE_COUNT_NAMES) {
            size += fse::write_ncount(counts, &mut dst[size..]).inspect_err(|_| {
                display_level(
                    notify,
                    NotificationLevel::Error,
                    format_args!("FSE_writeNCount error with {name} \n"),
                );
            })?;
        }

        let repeat_bytes = INITIAL_REPEAT_OFFSETS.len() * size_of::<u32>();
        let Some(repeats) = dst[size..].get_mut(..repeat_bytes) else {
            display_level(
                notify,
                NotificationLevel::Error,
                format_args!("not enough space to write RepOffsets \n"),
            );
            return Err(CodecError::DestinationTooSmall);
        };
        for (out, offset) in repeats
            .as_chunks_mut::<{ size_of::<u32>() }>()
            .0
            .iter_mut()
            .zip(INITIAL_REPEAT_OFFSETS)
        {
            out.copy_from_slice(&offset.to_le_bytes());
        }
        Ok(size + repeat_bytes)
    }
}

fn entropy_offset_max(content_size: usize) -> Result<usize> {
    // The reference takes the high bit after narrowing the extent to 32 bits.
    let offset_extent = (content_size as u32).wrapping_add(MAX_BLOCK_SIZE as u32);
    let offset_max = offset_extent
        .checked_ilog2()
        .ok_or(CodecError::DictionaryCreationFailed)? as usize;
    if offset_max > OFFCODE_MAX {
        return Err(CodecError::DictionaryCreationFailed);
    }
    Ok(offset_max)
}

fn analyze_entropy(
    content: &[u8],
    samples: &[&[u8]],
    options: DictionaryOptions<'_>,
) -> Result<DictionaryEntropy> {
    let offset_max = entropy_offset_max(content.len())?;
    let mut counts = EntropyStats {
        literals: [1; 256],
        offset_codes: [0; OFFCODE_MAX + 1],
        match_lengths: [1; SequenceAlphabet::MatchLength.max_symbol() as usize + 1],
        literal_lengths: [1; SequenceAlphabet::LiteralLength.max_symbol() as usize + 1],
        repeat_offsets: [0; MAX_REP_OFFSET],
    };
    counts.offset_codes[..=offset_max].fill(1);
    for offset in INITIAL_REPEAT_OFFSETS {
        counts.repeat_offsets[offset as usize] = 1;
    }

    if !samples.is_empty() {
        let average = total_sample_size(samples)? / samples.len();
        let level = match options.compression_level {
            0 => DEFAULT_COMPRESSION_LEVEL,
            level => level,
        };
        let params = parameters_for_level(level, Some(average as u64), content.len()).compression;
        let allocation_warning = |error: &CodecError| {
            if *error == CodecError::AllocationFailed {
                display_level(
                    options.notify,
                    NotificationLevel::Error,
                    format_args!("Not enough memory \n"),
                );
            }
        };
        let dictionary = BorrowedCompressionDictionary::with_parameters(
            content,
            DictionaryContentType::Raw,
            params,
        )
        .inspect_err(allocation_warning)?;
        let encoder = Encoder::new(EncoderOptions {
            level,
            ..EncoderOptions::default()
        })
        .inspect_err(allocation_warning)?;
        let mut resources = EntropyResources {
            dictionary,
            encoder,
            sample_limit: MAX_BLOCK_SIZE.min(1 << params.window_log),
        };
        for sample in samples {
            count_e_stats(&mut resources, &mut counts, sample, options.notify);
        }
    }

    let offsets = &counts.offset_codes[..=offset_max];
    if options.notify.is_some() {
        display_level(
            options.notify,
            NotificationLevel::Debug,
            format_args!("Offset Code Frequencies : \n"),
        );
        for (code, count) in offsets.iter().enumerate() {
            display_level(
                options.notify,
                NotificationLevel::Debug,
                format_args!("{code:2} :{count:7} \n"),
            );
        }
    }

    let build_literals = |histogram: &[u32; 256]| {
        huffman::EncodeTable::from_counts(histogram, huffman::DEFAULT_TABLE_LOG).inspect_err(|_| {
            display_level(
                options.notify,
                NotificationLevel::Error,
                format_args!(" HUF_buildCTable error \n"),
            );
        })
    };
    let mut literals = build_literals(&counts.literals)?;
    if (0..=u8::MAX)
        .filter_map(|symbol| literals.bit_len(symbol))
        .max()
        == Some(8)
    {
        display_level(
            options.notify,
            NotificationLevel::Progress,
            format_args!("warning : pathological dataset : literals are not compressible : samples are noisy or too regular \n"),
        );
        flat_lit(&mut counts.literals);
        literals = build_literals(&counts.literals)?;
    }

    let mut best = [OffsetCount::default(); INITIAL_REPEAT_OFFSETS.len() + 1];
    for (offset, &count) in counts.repeat_offsets.iter().enumerate().skip(1) {
        insert_sort_count(
            &mut best,
            OffsetCount {
                offset: offset as u32,
                count,
            },
        );
    }
    // Measure the most common first offsets, but keep the fixed wire values.
    let _best_offsets = best.map(|entry| entry.offset);

    let normalize = |histogram: &[u32], alphabet: SequenceAlphabet, name: &str| {
        fse::normalize_counts(histogram, alphabet.max_table_log(), true)
            .and_then(|distribution| match distribution {
                Distribution::Normalized(counts) => Ok(counts),
                Distribution::Rle(_) => Err(CodecError::DictionaryCreationFailed),
            })
            .inspect_err(|_| {
                display_level(
                    options.notify,
                    NotificationLevel::Error,
                    format_args!("FSE_normalizeCount error with {name} \n"),
                );
            })
    };
    let sequences = [
        normalize(offsets, SequenceAlphabet::Offset, SEQUENCE_COUNT_NAMES[0])?,
        normalize(
            &counts.match_lengths,
            SequenceAlphabet::MatchLength,
            SEQUENCE_COUNT_NAMES[1],
        )?,
        normalize(
            &counts.literal_lengths,
            SequenceAlphabet::LiteralLength,
            SEQUENCE_COUNT_NAMES[2],
        )?,
    ];
    Ok(DictionaryEntropy {
        literals,
        sequences,
    })
}

fn max_rep(repeats: &[u32; INITIAL_REPEAT_OFFSETS.len()]) -> usize {
    repeats
        .iter()
        .copied()
        .max()
        .expect("three initial repeat offsets") as usize
}

fn content_id(content: &[u8], explicit: Option<NonZeroU32>) -> u32 {
    explicit.map_or_else(
        || {
            const MIN_ID: u64 = 32768;
            (MIN_ID + xxh64(content, 0) % ((1 << 31) - MIN_ID)) as u32
        },
        NonZeroU32::get,
    )
}

fn display_statistics(notify: Option<NotificationSink<'_>>) {
    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!("\r{:70}\r", ""),
    );
    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!("statistics ... \n"),
    );
}

fn add_entropy_tables_advanced(
    buffer: &mut [u8],
    content_size: usize,
    samples: &[&[u8]],
    options: DictionaryOptions<'_>,
) -> Result<usize> {
    let content_start = buffer
        .len()
        .checked_sub(content_size)
        .ok_or(CodecError::WrongSourceSize)?;
    if buffer.len() < DICTIONARY_PREFIX_SIZE {
        return Err(CodecError::DestinationTooSmall);
    }
    display_statistics(options.notify);
    let entropy = analyze_entropy(&buffer[content_start..], samples, options)?;
    let header_size = DICTIONARY_PREFIX_SIZE
        + entropy.write(&mut buffer[DICTIONARY_PREFIX_SIZE..], options.notify)?;

    // The legacy writer hashes the tail after writing the tables, including any
    // bytes they overwrote. When they overlap the tail, keep its surviving suffix.
    buffer[..4].copy_from_slice(&DICTIONARY_MAGIC.to_le_bytes());
    let id = content_id(&buffer[content_start..], options.dictionary_id);
    buffer[4..DICTIONARY_PREFIX_SIZE].copy_from_slice(&id.to_le_bytes());
    if header_size < content_start {
        buffer.copy_within(content_start.., header_size);
    }
    Ok(header_size + content_size.min(buffer.len() - header_size))
}

fn display_update(
    notify: Option<NotificationSink<'_>>,
    last_update: &mut Instant,
    cursor: usize,
    len: usize,
) {
    if let Some(notify) = notify {
        if clock_span(*last_update) > Duration::from_millis(300) {
            *last_update = Instant::now();
            display(
                notify,
                NotificationLevel::Progress,
                format_args!("\r{:4.2} % \r", cursor as f64 / len as f64 * 100.0),
            );
        }
    }
}

fn fill_noise(bytes: &mut [u8]) {
    let mut acc = 2_654_435_761u32;
    for byte in bytes {
        acc = acc.wrapping_mul(2_246_822_519);
        *byte = (acc >> 21) as u8;
    }
}

fn train_buffer_legacy(
    items: &mut Vec<DictItem>,
    max_items: usize,
    corpus: &[u8],
    samples: &[&[u8]],
    total: usize,
    min_ratio: u32,
    notify: Option<NotificationSink<'_>>,
) -> Result<()> {
    let mut last_update = Instant::now();
    let mut len = total;
    let mut files = samples.len();
    let min_ratio = min_ratio.max(MIN_RATIO);
    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!("\r{:70}\r", ""),
    );
    if len > MAX_SAMPLES_SIZE {
        display_level(
            notify,
            NotificationLevel::Detail,
            format_args!(
                "sample set too large : reduced to {} MB ...\n",
                MAX_SAMPLES_SIZE / MB
            ),
        );
        while len > MAX_SAMPLES_SIZE {
            files -= 1;
            len -= samples[files].len();
        }
    }

    let mut suffixes = Vec::new();
    suffixes.try_reserve_exact(len)?;
    suffixes.resize(len, 0);
    let mut reverse = Vec::new();
    reverse.try_reserve_exact(len)?;
    reverse.resize(len, 0u32);
    let mut done = Vec::new();
    done.try_reserve_exact(len)?;
    done.resize(len, false);

    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!("sorting {files} files of total size {} MB ...\n", len / MB),
    );
    divsufsort::divsufsort(&corpus[..len], &mut suffixes)?;
    for (rank, &position) in suffixes.iter().enumerate() {
        reverse[position as usize] = rank as u32;
    }

    display_level(
        notify,
        NotificationLevel::Progress,
        format_args!("finding patterns ... \n"),
    );
    display_level(
        notify,
        NotificationLevel::Detail,
        format_args!("minimum ratio : {min_ratio} \n"),
    );
    let mut cursor = 0;
    while cursor < len {
        if done[cursor] {
            cursor += 1;
            continue;
        }
        let item = analyze_pos(
            &mut done,
            &suffixes,
            reverse[cursor] as usize,
            corpus,
            min_ratio,
            notify,
        );
        if item.length == 0 {
            cursor += 1;
        } else {
            insert_dict_item(items, max_items, item, corpus);
            cursor += item.length;
            display_update(notify, &mut last_update, cursor, len);
        }
    }
    Ok(())
}

fn train_from_buffer_legacy(
    corpus: &[u8],
    total: usize,
    samples: &[&[u8]],
    max_size: usize,
    selectivity: Option<NonZeroU32>,
    options: DictionaryOptions<'_>,
    notification_level: Option<NotificationLevel>,
) -> Result<Vec<u8>> {
    let nb_samples = u32::try_from(samples.len()).map_err(|_| CodecError::WrongSourceSize)?;
    let max_items = DEFAULT_DICT_LIST_SIZE.max(samples.len()).max(max_size / 16);
    let selectivity = selectivity.map_or(DEFAULT_SELECTIVITY, NonZeroU32::get);
    let min_rep = if selectivity > 30 {
        MIN_RATIO
    } else {
        nb_samples >> selectivity
    };
    let mut items = init_dict_items(max_items)?;
    if max_size < MIN_DICTIONARY_SIZE {
        return Err(CodecError::DestinationTooSmall);
    }
    if total < MIN_SAMPLES_SIZE {
        return Err(CodecError::DictionaryCreationFailed);
    }

    let notify = options.notify;
    // A sort/workspace failure leaves the list empty in the reference trainer.
    if let Err(error) = train_buffer_legacy(
        &mut items, max_items, corpus, samples, total, min_rep, notify,
    ) {
        display_level(
            notify,
            NotificationLevel::Error,
            format_args!("legacy pattern selection failed: {error}\n"),
        );
        return Err(CodecError::DictionaryCreationFailed);
    }
    let selected_size = dict_size(&items);
    let validate_details =
        notification_level.is_some_and(|level| level >= NotificationLevel::Detail);
    if validate_details || (notification_level.is_none() && notify.is_some()) {
        let original = &corpus[..total];
        let best_count = items.len().min(24);
        display_level(
            notify,
            NotificationLevel::Detail,
            format_args!(
                "\n {} segments found, of total size {selected_size} \n",
                items.len()
            ),
        );
        display_level(
            notify,
            NotificationLevel::Detail,
            format_args!("list {best_count} best segments \n"),
        );
        for (index, item) in items[..best_count].iter().enumerate() {
            let segment = item
                .pos
                .checked_add(item.length)
                .and_then(|end| original.get(item.pos..end));
            let Some(segment) = segment else {
                if validate_details {
                    return Err(CodecError::Generic);
                }
                display_level(
                    notify,
                    NotificationLevel::Detail,
                    format_args!("segment {} extends outside the samples \n", index + 1),
                );
                continue;
            };
            if let Some(notify) = notify {
                let bytes = &segment[..segment.len().min(40)];
                display(
                    notify,
                    NotificationLevel::Detail,
                    format_args!(
                        "{:3}:{:3} bytes at pos {:8}, savings {:7} bytes |{}| \n",
                        index + 1,
                        item.length,
                        item.pos,
                        item.savings,
                        print_hex(bytes),
                    ),
                );
            }
        }
    }

    if selected_size < LEGACY_MIN_CONTENT_SIZE {
        return Err(CodecError::DictionaryCreationFailed);
    }
    if selected_size < max_size / 4 {
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!("!  warning : selected content significantly smaller than requested ({selected_size} < {max_size}) \n"),
        );
        if total < max_size.saturating_mul(10) {
            display_level(
                notify,
                NotificationLevel::Progress,
                format_args!(
                    "!  consider increasing the number of samples (total size : {} MB)\n",
                    total / MB
                ),
            );
        }
        if min_rep > MIN_RATIO {
            display_level(
                notify,
                NotificationLevel::Progress,
                format_args!(
                    "!  consider increasing selectivity to produce larger dictionary (-s{}) \n",
                    selectivity + 1
                ),
            );
            display_level(
                notify,
                NotificationLevel::Progress,
                format_args!("!  note : larger dictionaries are not necessarily better, test its efficiency on samples \n"),
            );
        }
    }
    if selected_size > max_size.saturating_mul(3) && nb_samples > 2 * MIN_RATIO && selectivity > 1 {
        let mut proposed = (selectivity - 1).min(u32::BITS - 1);
        while nb_samples >> proposed <= MIN_RATIO {
            proposed -= 1;
        }
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!("!  note : calculated dictionary significantly larger than requested ({selected_size} > {max_size}) \n"),
        );
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!("!  consider increasing dictionary size, or produce denser dictionary (-s{proposed}) \n"),
        );
        display_level(
            notify,
            NotificationLevel::Progress,
            format_args!("!  always test dictionary efficiency on real samples \n"),
        );
    }

    let mut dictionary = Vec::new();
    dictionary.try_reserve_exact(max_size)?;
    dictionary.resize(max_size, 0);
    let mut start = max_size;
    for item in &items {
        let Some(next) = start.checked_sub(item.length) else {
            break;
        };
        let segment = corpus
            .get(item.pos..item.pos + item.length)
            .ok_or(CodecError::Generic)?;
        dictionary[next..start].copy_from_slice(segment);
        start = next;
    }

    let written = add_entropy_tables_advanced(&mut dictionary, max_size - start, samples, options)?;
    dictionary.truncate(written);
    Ok(dictionary)
}

#[cfg(test)]
mod dictionary_finalization_tests {
    use super::*;

    fn history_start(dictionary: &[u8]) -> usize {
        let (_, literals) = huffman::read_weights(&dictionary[8..]).unwrap();
        let mut start = 8 + literals;
        for alphabet in [
            SequenceAlphabet::Offset,
            SequenceAlphabet::MatchLength,
            SequenceAlphabet::LiteralLength,
        ] {
            let (_, size) = fse::read_ncount(
                &dictionary[start..],
                alphabet.max_symbol(),
                alphabet.max_table_log(),
            )
            .unwrap();
            start += size;
        }
        assert_eq!(
            &dictionary[start..start + 12],
            &[1, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0]
        );
        start + 12
    }

    #[test]
    fn finalization_preserves_the_prefix_and_hashes_the_untrimmed_content() {
        let content: [u8; MIN_DICTIONARY_SIZE] = std::array::from_fn(|i| i as u8);
        let dictionary =
            finalize_dictionary(&content, &[], content.len(), DictionaryOptions::default())
                .unwrap();
        let start = history_start(&dictionary);
        let history = &dictionary[start..];
        assert_eq!(dictionary.len(), content.len());
        assert_eq!(history, &content[..history.len()]);

        let mut changed = content;
        changed[content.len() - 1] ^= 1;
        let other = finalize_dictionary(&changed, &[], content.len(), DictionaryOptions::default())
            .unwrap();
        assert_eq!(&other[start..], history);
        assert_ne!(dictionary_id(&dictionary), dictionary_id(&other));
    }

    #[test]
    fn finalization_pads_before_short_content() {
        let options = DictionaryOptions {
            dictionary_id: NonZeroU32::new(123_456),
            ..DictionaryOptions::default()
        };
        let dictionary = finalize_dictionary(b"abc", &[], MIN_DICTIONARY_SIZE, options).unwrap();
        assert_eq!(dictionary_id(&dictionary), 123_456);
        assert_eq!(&dictionary[history_start(&dictionary)..], b"\0\0\0\0\0abc");
    }

    #[test]
    fn entropy_offset_limit_uses_the_reference_u32_extent() {
        let size_at_limit = 2 * GB - MAX_BLOCK_SIZE;
        assert_eq!(entropy_offset_max(size_at_limit - 1), Ok(30));
        assert_eq!(
            entropy_offset_max(size_at_limit),
            Err(CodecError::DictionaryCreationFailed)
        );

        let size_at_wrap = u32::MAX as usize - MAX_BLOCK_SIZE + 1;
        assert_eq!(
            entropy_offset_max(size_at_wrap),
            Err(CodecError::DictionaryCreationFailed)
        );
        assert_eq!(entropy_offset_max(size_at_wrap + 1), Ok(0));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(entropy_offset_max(4 * GB), Ok(17));
    }

    #[test]
    fn legacy_writer_retains_and_hashes_the_overlapping_tail() {
        let mut buffer = [b'x'; MIN_DICTIONARY_SIZE];
        let original_id = content_id(&buffer[16..], None);
        let size = add_entropy_tables_advanced(
            &mut buffer,
            MIN_DICTIONARY_SIZE - 16,
            &[],
            DictionaryOptions::default(),
        )
        .unwrap();
        assert_eq!(size, buffer.len());
        assert_eq!(dictionary_id(&buffer), content_id(&buffer[16..], None));
        assert_ne!(dictionary_id(&buffer), original_id);
        assert!(buffer[history_start(&buffer)..]
            .iter()
            .all(|&byte| byte == b'x'));
    }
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

    #[test]
    fn only_explicit_legacy_detail_reporting_rejects_a_guard_band_segment() {
        let mut noise = [0; NOISE_LENGTH];
        fill_noise(&mut noise);
        let prefix: Vec<u8> = (0..48).collect();
        let mut sample = vec![b'\xff'; MIN_SAMPLES_SIZE];
        for suffix in 1..=4 {
            sample.extend_from_slice(&prefix);
            sample.extend_from_slice(&noise[..15]);
            sample.push(noise[15].wrapping_add(suffix));
        }
        // The last occurrence matches the others only by continuing into the guard band.
        sample.extend_from_slice(&prefix);

        let events = std::sync::Mutex::new(Vec::new());
        let notify = |level, _: &str| events.lock().unwrap().push(level);
        let options = DictionaryOptions {
            notify: Some(&notify),
            ..DictionaryOptions::default()
        };
        let samples: &[&[u8]] = &[&sample];
        let baseline = train_legacy(
            samples,
            MIN_DICTIONARY_SIZE,
            None,
            DictionaryOptions::default(),
        );
        assert_eq!(baseline, Err(CodecError::DictionaryCreationFailed));
        assert_eq!(
            train_legacy_with_notification_level(
                samples,
                MIN_DICTIONARY_SIZE,
                None,
                options,
                NotificationLevel::Progress,
            ),
            baseline
        );
        let progress = std::mem::take(&mut *events.lock().unwrap());
        assert!(progress.contains(&NotificationLevel::Progress));
        assert!(progress
            .iter()
            .all(|&level| level <= NotificationLevel::Progress));

        assert_eq!(
            train_legacy_with_notification_level(
                samples,
                MIN_DICTIONARY_SIZE,
                None,
                options,
                NotificationLevel::Detail,
            ),
            Err(CodecError::Generic)
        );
        assert!(std::mem::take(&mut *events.lock().unwrap()).contains(&NotificationLevel::Detail));
        assert_eq!(
            train_legacy_with_notification_level(
                samples,
                MIN_DICTIONARY_SIZE,
                None,
                DictionaryOptions::default(),
                NotificationLevel::Detail,
            ),
            Err(CodecError::Generic)
        );

        assert_eq!(
            train_legacy(samples, MIN_DICTIONARY_SIZE, None, options),
            baseline
        );
        assert!(events.lock().unwrap().contains(&NotificationLevel::Detail));
    }

    #[test]
    fn legacy_training_distinguishes_short_samples_from_no_useful_segments() {
        let options = DictionaryOptions::default();
        let sample = [b'x'; MIN_SAMPLES_SIZE];
        assert_eq!(
            train_legacy(&[&sample[..MIN_SAMPLES_SIZE - 1]], 0, None, options),
            Ok(None)
        );
        assert_eq!(
            train_legacy(&[&sample], MIN_DICTIONARY_SIZE - 1, None, options),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            train_legacy(&[&sample], MIN_DICTIONARY_SIZE, None, options),
            Err(CodecError::DictionaryCreationFailed)
        );
    }
}
