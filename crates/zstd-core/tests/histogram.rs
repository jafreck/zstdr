use zstd_core::histogram::{count_fast_with_workspace, count_with_workspace, Histogram, Workspace};
use zstd_core::CodecError;

#[test]
fn fast_workspace_counts_the_full_byte_range() {
    let alphabet: Vec<u8> = (0..=u8::MAX).collect();
    let mut workspace: Workspace = [[17; 256]; 4];

    for repetitions in [1, 6] {
        let input = alphabet.repeat(repetitions);
        assert_eq!(
            count_fast_with_workspace(&input, &mut workspace),
            Ok(Histogram {
                counts: [repetitions as u32; 256],
                max_symbol: u8::MAX,
                max_count: repetitions as u32,
            })
        );
    }
}

#[test]
fn checked_workspace_is_reusable_after_rejection_and_empty_input() {
    let mut workspace: Workspace = [[0; 256]; 4];
    assert_eq!(
        count_with_workspace(&[200; 1500], 199, &mut workspace),
        Err(CodecError::MaxSymbolValueTooSmall)
    );
    assert_eq!(
        count_with_workspace(&[], 0, &mut workspace),
        Ok(Histogram {
            counts: [0; 256],
            max_symbol: 0,
            max_count: 0,
        })
    );

    let mut counts = [0; 256];
    counts[0] = 19;
    counts[7] = 1;
    let mut input = [0; 20];
    input[15] = 7;
    assert_eq!(
        count_with_workspace(&input, 7, &mut workspace),
        Ok(Histogram {
            counts,
            max_symbol: 7,
            max_count: 19,
        })
    );
}
