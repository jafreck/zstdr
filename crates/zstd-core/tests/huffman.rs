use zstd_core::{huffman::select_decoder, wire::MAX_BLOCK_SIZE};

#[test]
fn decoder_selection_accounts_for_table_cost_and_cache_penalty() {
    // At ratio bucket 3, four chunks put X2 ahead by 28 before its 30-unit penalty.
    // The fifth complete chunk makes X2 cheaper even after the penalty.
    assert!(!select_decoder(1_279, 240));
    assert!(select_decoder(1_280, 240));
}

#[test]
fn decoder_selection_changes_at_a_quantized_ratio_boundary() {
    // For ten chunks, bucket 7 favors X2 and bucket 8 favors X1.
    assert!(select_decoder(2_560, 1_279));
    assert!(!select_decoder(2_560, 1_280));
}

#[test]
fn decoder_selection_handles_block_size_and_ratio_extremes() {
    assert!(!select_decoder(1, 0));
    assert!(!select_decoder(MAX_BLOCK_SIZE, MAX_BLOCK_SIZE / 16));

    let seven_eighths = MAX_BLOCK_SIZE * 7 / 8;
    assert!(select_decoder(MAX_BLOCK_SIZE, seven_eighths - 1));
    assert!(!select_decoder(MAX_BLOCK_SIZE, seven_eighths));
    assert!(!select_decoder(MAX_BLOCK_SIZE, MAX_BLOCK_SIZE));
    assert!(!select_decoder(MAX_BLOCK_SIZE, usize::MAX));
}
