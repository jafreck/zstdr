use zstd_core::{
    huffman::{
        block_bound, compress_bound, get_error_name, is_error, select_decoder, MAX_BLOCK_SIZE,
    },
    CodecError,
};

#[test]
fn payload_bound_excludes_table_space_and_steps_at_byte_boundaries() {
    for (input, payload, total) in [
        (0, 8, 137),
        (511, 520, 649),
        (512, 522, 651),
        (MAX_BLOCK_SIZE, 131_592, 131_721),
    ] {
        assert_eq!(block_bound(input), payload, "input size {input}");
        assert_eq!(compress_bound(input), total, "input size {input}");
    }
}

#[test]
fn error_queries_preserve_distinct_diagnostics_for_unit_results() {
    let success = Ok(());
    assert!(!is_error(&success));
    assert_eq!(get_error_name(&success), "No error detected");

    for error in [CodecError::CorruptionDetected, CodecError::TableLogTooLarge] {
        let failure = Err::<(), _>(error);
        assert!(is_error(&failure));
        assert_eq!(get_error_name(&failure), error.message());
    }
}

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
