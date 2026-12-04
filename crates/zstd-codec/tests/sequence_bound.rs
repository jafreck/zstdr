use zstd_codec::encode::sequence_bound;

#[test]
fn accounts_for_matches_and_block_delimiters_at_their_boundaries() {
    for (source_size, expected) in [
        (0, 2),
        (2, 2),
        (3, 3),
        (1023, 343),
        (1024, 344),
        (1026, 345),
    ] {
        assert_eq!(sequence_bound(source_size), expected, "{source_size} bytes");
    }
}

#[test]
fn accepts_source_sizes_at_the_limit_of_usize() {
    let largest = sequence_bound(usize::MAX);
    // This interval contains 1024 three-byte match slots and three delimiter slots.
    assert_eq!(largest - sequence_bound(usize::MAX - 3072), 1027);
}
