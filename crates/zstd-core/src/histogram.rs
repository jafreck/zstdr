use crate::{CodecError, Result};

const ALPHABET_SIZE: usize = 256;
const WORKSPACE_WORDS: usize = 1024;

/// Scratch storage with the required capacity and alignment. Initialize with
/// `[[0; 256]; 4]` and reuse across calls without clearing it.
pub type Workspace = [[u32; ALPHABET_SIZE]; WORKSPACE_WORDS / ALPHABET_SIZE];

enum InputCheck {
    TrustInput,
    CheckMaxSymbolValue(u8),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Histogram {
    pub counts: [u32; 256],
    pub max_symbol: u8,
    pub max_count: u32,
}

/// Reject symbols above the bound. Both maxima are zero for an empty input.
pub fn count(src: &[u8], max_symbol: u8) -> Result<Histogram> {
    let mut workspace = [[0; ALPHABET_SIZE]; WORKSPACE_WORDS / ALPHABET_SIZE];
    count_with_workspace(src, max_symbol, &mut workspace)
}

/// Accumulate into existing counts without clearing them, wrapping on overflow.
pub fn add(counts: &mut [u32; 256], src: &[u8]) -> Result<()> {
    for &byte in src {
        increment(&mut counts[usize::from(byte)]);
    }
    Ok(())
}

fn increment(count: &mut u32) {
    *count = count.wrapping_add(1);
}

fn count_simple(src: &[u8]) -> Result<Histogram> {
    let mut counts = [0; ALPHABET_SIZE];
    add(&mut counts, src)?;
    let max_count = counts.iter().copied().max().unwrap_or(0);
    Ok(Histogram {
        max_symbol: largest_symbol(&counts),
        counts,
        max_count,
    })
}

fn largest_symbol(counts: &[u32; ALPHABET_SIZE]) -> u8 {
    counts.iter().rposition(|&count| count != 0).unwrap_or(0) as u8
}

/// Like [`count`], using caller-provided scratch storage.
///
/// ```
/// use zstd_core::histogram::{count_fast_with_workspace, count_with_workspace, Workspace};
/// use zstd_core::CodecError;
///
/// let mut workspace: Workspace = [[0; 256]; 4];
/// let src = [42; 1500];
/// assert_eq!(
///     count_with_workspace(&src, 41, &mut workspace),
///     Err(CodecError::MaxSymbolValueTooSmall),
/// );
/// let histogram = count_fast_with_workspace(&[255; 1500], &mut workspace)?;
/// assert_eq!(histogram.counts[42], 0);
/// assert_eq!((histogram.max_symbol, histogram.max_count), (255, 1500));
/// # Ok::<(), CodecError>(())
/// ```
pub fn count_with_workspace(
    src: &[u8],
    max_symbol: u8,
    workspace: &mut Workspace,
) -> Result<Histogram> {
    if max_symbol < u8::MAX {
        count_parallel(src, InputCheck::CheckMaxSymbolValue(max_symbol), workspace)
    } else {
        count_fast_with_workspace(src, workspace)
    }
}

/// Count bytes using caller-provided scratch without imposing a symbol bound.
pub fn count_fast_with_workspace(src: &[u8], workspace: &mut Workspace) -> Result<Histogram> {
    if src.len() < 1500 {
        count_simple(src)
    } else {
        count_parallel(src, InputCheck::TrustInput, workspace)
    }
}

fn count_parallel(src: &[u8], check: InputCheck, workspace: &mut Workspace) -> Result<Histogram> {
    if src.is_empty() {
        return count_simple(src);
    }
    workspace.fill([0; ALPHABET_SIZE]);
    let [first, second, third, fourth] = workspace;

    // The reference leaves at least its final prefetched word to the scalar tail.
    let striped_len = src.len().saturating_sub(4) / 16 * 16;
    let (stripes, tail) = src.split_at(striped_len);
    for word in stripes.as_chunks::<4>().0 {
        increment(&mut first[usize::from(word[0])]);
        increment(&mut second[usize::from(word[1])]);
        increment(&mut third[usize::from(word[2])]);
        increment(&mut fourth[usize::from(word[3])]);
    }
    add(first, tail)?;

    let mut max_count = 0;
    for (symbol, count) in first.iter_mut().enumerate() {
        *count = count
            .wrapping_add(second[symbol])
            .wrapping_add(third[symbol])
            .wrapping_add(fourth[symbol]);
        max_count = max_count.max(*count);
    }
    let max_symbol = largest_symbol(first);
    if let InputCheck::CheckMaxSymbolValue(bound) = check {
        if max_symbol > bound {
            return Err(CodecError::MaxSymbolValueTooSmall);
        }
    }
    Ok(Histogram {
        counts: *first,
        max_symbol,
        max_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_matches_scalar_frequencies_across_stripe_and_dispatch_boundaries() {
        for len in [0, 1, 16, 19, 20, 33, 1499, 1500, 1517] {
            let src: Vec<_> = (0..len)
                .map(|i| [1, 23, 1, 7, 0, 1, 0, 42][i % 8])
                .collect();
            let mut expected = [0; ALPHABET_SIZE];
            for &byte in &src {
                expected[usize::from(byte)] += 1;
            }
            for bound in [42, u8::MAX] {
                let histogram = count(&src, bound).unwrap();
                assert_eq!(histogram.counts, expected);
                assert_eq!(histogram.max_symbol, src.iter().copied().max().unwrap_or(0));
                assert_eq!(histogram.max_count, expected.into_iter().max().unwrap());
            }
        }
    }

    #[test]
    fn bound_rejects_symbols_in_stripes_and_tail() {
        let mut src = [0; 20];
        for index in [0, 15, 19] {
            src[index] = 1;
            assert_eq!(count(&src, 0), Err(CodecError::MaxSymbolValueTooSmall));
            src[index] = 0;
        }
        assert_eq!(count(&src, 0).unwrap().max_count, 20);
    }

    #[test]
    fn add_preserves_existing_counts_and_continues_after_overflow() {
        let mut counts = [0; ALPHABET_SIZE];
        counts[8] = 3;
        counts[255] = u32::MAX - 1;
        add(&mut counts, &[8, 255, 8]).unwrap();
        assert_eq!(counts[8], 5);
        add(&mut counts, &[255, 8]).unwrap();
        assert_eq!(counts[255], 0);
        assert_eq!(counts[8], 6);
    }
}
