use zstd_core::{histogram, wire::MAX_BLOCK_SIZE, CodecError, Result};

#[allow(dead_code)] // Defined by the reference but not used by either splitter.
const BLOCKSIZE_MIN: usize = 3500;
const THRESHOLD_PENALTY_RATE: u64 = 16;
const THRESHOLD_BASE: u64 = THRESHOLD_PENALTY_RATE - 2;
const THRESHOLD_PENALTY: u64 = 3;

const HASHLENGTH: usize = 2;
const HASHLOG_MAX: u32 = 10;
const HASHTABLESIZE: usize = 1 << HASHLOG_MAX;
const HASHMASK: usize = HASHTABLESIZE - 1;
const KNUTH: u32 = 0x9e37_79b9;
const CHUNK_SIZE: usize = 8 * 1024;
const SEGMENT_SIZE: usize = 512;
const SPLIT_BLOCK_WORKSPACE_SIZE: usize = 8208;

fn hash2(src: &[u8], hash_log: u32) -> usize {
    debug_assert!((8..=HASHLOG_MAX).contains(&hash_log));
    if hash_log == 8 {
        return usize::from(src[0]);
    }

    let word = u16::from_ne_bytes([src[0], src[1]]);
    let index = (u32::from(word).wrapping_mul(KNUTH) >> (32 - hash_log)) as usize;
    debug_assert!(index <= HASHMASK);
    index
}

struct Fingerprint<const N: usize = HASHTABLESIZE> {
    events: [u32; N],
    event_count: usize,
}

impl<const N: usize> Default for Fingerprint<N> {
    fn default() -> Self {
        Self {
            events: [0; N],
            event_count: 0,
        }
    }
}

#[derive(Default)]
pub(super) struct PresplitWorkspace {
    past: Fingerprint,
    current: Fingerprint,
}

const _: () = assert!(std::mem::size_of::<PresplitWorkspace>() <= SPLIT_BLOCK_WORKSPACE_SIZE);

fn add_events(fp: &mut Fingerprint, src: &[u8], sampling_rate: usize, hash_log: u32) {
    let samples = src.windows(HASHLENGTH);
    // The reference stores the floor even when the last partial stride is sampled.
    fp.event_count += samples.len() / sampling_rate;
    for window in samples.step_by(sampling_rate) {
        fp.events[hash2(window, hash_log)] += 1;
    }
}

fn record_fingerprint<const RATE: usize, const LOG: u32>(fp: &mut Fingerprint, src: &[u8]) {
    fp.events[..1 << LOG].fill(0);
    fp.event_count = 0;
    add_events(fp, src, RATE, LOG);
}

type RecordEvents = fn(&mut Fingerprint, &[u8]);

fn fp_distance<const N: usize>(first: &Fingerprint, second: &Fingerprint<N>, hash_log: u32) -> u64 {
    let bins = 1 << hash_log;
    first.events[..bins]
        .iter()
        .zip(&second.events[..bins])
        .map(|(&left, &right)| {
            let left = u64::from(left) * second.event_count as u64;
            let right = u64::from(right) * first.event_count as u64;
            left.abs_diff(right)
        })
        .sum()
}

fn compare_fingerprints(
    reference: &Fingerprint,
    current: &Fingerprint,
    penalty: u64,
    hash_log: u32,
) -> bool {
    debug_assert!(reference.event_count > 0 && current.event_count > 0);
    let threshold =
        reference.event_count as u64 * current.event_count as u64 * (THRESHOLD_BASE + penalty)
            / THRESHOLD_PENALTY_RATE;
    fp_distance(reference, current, hash_log) >= threshold
}

fn merge_events(acc: &mut Fingerprint, current: &Fingerprint) {
    for (total, &count) in acc.events.iter_mut().zip(&current.events) {
        *total += count;
    }
    acc.event_count += current.event_count;
}

#[allow(dead_code)] // Retained from the reference, which does not call either helper.
fn flush_events(workspace: &mut PresplitWorkspace) {
    workspace.past = std::mem::take(&mut workspace.current);
}

#[allow(dead_code)]
fn remove_events(acc: &mut Fingerprint, removed: &Fingerprint) {
    for (total, &count) in acc.events.iter_mut().zip(&removed.events) {
        debug_assert!(*total >= count);
        *total -= count;
    }
    acc.event_count -= removed.event_count;
}

fn split_block_by_chunks(src: &[u8], level: usize, workspace: &mut PresplitWorkspace) -> usize {
    const SAMPLERS: [(RecordEvents, u32); 4] = [
        (record_fingerprint::<43, 8>, 8),
        (record_fingerprint::<11, 9>, 9),
        (record_fingerprint::<5, 10>, 10),
        (record_fingerprint::<1, 10>, 10),
    ];
    let (record, hash_log) = SAMPLERS[level];
    let mut penalty = THRESHOLD_PENALTY;

    record(&mut workspace.past, &src[..CHUNK_SIZE]);
    for (index, chunk) in src.as_chunks::<CHUNK_SIZE>().0.iter().enumerate().skip(1) {
        record(&mut workspace.current, chunk);
        if compare_fingerprints(&workspace.past, &workspace.current, penalty, hash_log) {
            return index * CHUNK_SIZE;
        }
        merge_events(&mut workspace.past, &workspace.current);
        penalty = penalty.saturating_sub(1);
    }
    src.len()
}

fn split_block_from_borders(src: &[u8], workspace: &mut PresplitWorkspace) -> Result<usize> {
    const BYTE_LOG: u32 = 8;
    const BYTE_BINS: usize = 1 << BYTE_LOG;
    let len = src.len();
    histogram::add(
        workspace
            .past
            .events
            .first_chunk_mut::<BYTE_BINS>()
            .unwrap(),
        &src[..SEGMENT_SIZE],
    )?;
    histogram::add(
        workspace
            .current
            .events
            .first_chunk_mut::<BYTE_BINS>()
            .unwrap(),
        &src[len - SEGMENT_SIZE..],
    )?;
    workspace.past.event_count = SEGMENT_SIZE;
    workspace.current.event_count = SEGMENT_SIZE;
    if !compare_fingerprints(&workspace.past, &workspace.current, 0, BYTE_LOG) {
        return Ok(len);
    }

    // The C workspace overlays this histogram on unused bins of the border stats.
    let mut middle = Fingerprint::<BYTE_BINS>::default();
    let middle_start = (len - SEGMENT_SIZE) / 2;
    histogram::add(
        &mut middle.events,
        &src[middle_start..middle_start + SEGMENT_SIZE],
    )?;
    middle.event_count = SEGMENT_SIZE;
    let from_begin = fp_distance(&workspace.past, &middle, BYTE_LOG);
    let from_end = fp_distance(&workspace.current, &middle, BYTE_LOG);
    let min_distance = (SEGMENT_SIZE * SEGMENT_SIZE / 3) as u64;
    Ok(if from_begin.abs_diff(from_end) < min_distance {
        len / 2
    } else if from_begin > from_end {
        len / 4
    } else {
        3 * len / 4
    })
}

/// Returns the chosen boundary of a full block, or its length if not split.
pub(super) fn split_block(
    src: &[u8],
    level: u32,
    workspace: &mut PresplitWorkspace,
) -> Result<usize> {
    if src.len() != MAX_BLOCK_SIZE {
        return Err(CodecError::WrongSourceSize);
    }
    if level > 4 {
        return Err(CodecError::ParameterOutOfBounds);
    }

    *workspace = PresplitWorkspace::default();
    if level == 0 {
        split_block_from_borders(src, workspace)
    } else {
        Ok(split_block_by_chunks(src, (level - 1) as usize, workspace))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn border_sampling_locates_a_change_in_byte_distribution() {
        let mut workspace = PresplitWorkspace::default();
        let mut block = vec![b'a'; MAX_BLOCK_SIZE];
        assert_eq!(split_block(&block, 0, &mut workspace), Ok(MAX_BLOCK_SIZE));

        for boundary in [32 * 1024, 64 * 1024, 96 * 1024] {
            block[..boundary].fill(b'a');
            block[boundary..].fill(b'b');
            assert_eq!(split_block(&block, 0, &mut workspace), Ok(boundary));
        }
    }

    #[test]
    fn chunk_sampling_finds_the_first_changed_chunk_at_each_level() {
        let mut workspace = PresplitWorkspace::default();
        let boundary = 3 * 8 * 1024;
        let mut block = vec![0; MAX_BLOCK_SIZE];
        block[boundary..].fill(0xff);

        for level in 1..=4 {
            assert_eq!(split_block(&block, level, &mut workspace), Ok(boundary));
        }
        block.fill(0);
        assert_eq!(split_block(&block, 4, &mut workspace), Ok(MAX_BLOCK_SIZE));
    }

    #[test]
    fn two_byte_sampling_detects_changes_that_byte_histograms_miss() {
        let mut workspace = PresplitWorkspace::default();
        let chunk_size = 8 * 1024;
        let boundary = 3 * chunk_size;
        let mut block = vec![0; MAX_BLOCK_SIZE];
        for pair in block[..boundary].as_chunks_mut::<2>().0 {
            pair[1] = 1;
        }
        for chunk in block[boundary..].chunks_exact_mut(chunk_size) {
            chunk[chunk_size / 2..].fill(1);
        }

        assert_eq!(split_block(&block, 1, &mut workspace), Ok(MAX_BLOCK_SIZE));
        for level in 2..=4 {
            assert_eq!(split_block(&block, level, &mut workspace), Ok(boundary));
        }
    }

    #[test]
    fn presplit_rejects_non_full_blocks_and_unsupported_levels() {
        let mut workspace = PresplitWorkspace::default();
        let block = vec![0; MAX_BLOCK_SIZE + 1];
        for len in [MAX_BLOCK_SIZE - 1, MAX_BLOCK_SIZE + 1] {
            assert_eq!(
                split_block(&block[..len], 0, &mut workspace),
                Err(CodecError::WrongSourceSize)
            );
        }
        assert_eq!(
            split_block(&block[..MAX_BLOCK_SIZE], 5, &mut workspace),
            Err(CodecError::ParameterOutOfBounds)
        );
    }
}
