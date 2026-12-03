use zstd_core::xxhash::{version_number, xxh32, xxh32_hash_from_canonical, Xxh32, Xxh64};

#[test]
fn classic_state_operations_are_public_and_return_unit() {
    let update32: fn(&mut Xxh32, &[u8]) = Xxh32::update;
    let update64: fn(&mut Xxh64, &[u8]) = Xxh64::update;
    let reset32: fn(&mut Xxh32, u32) = Xxh32::reset;
    let reset64: fn(&mut Xxh64, u64) = Xxh64::reset;

    let mut state32 = Xxh32::new(1);
    let mut state64 = Xxh64::new(1);
    update32(&mut state32, b"prior input");
    update64(&mut state64, b"prior input");
    reset32(&mut state32, 0);
    reset64(&mut state64, 0);
    update32(&mut state32, b"");
    update64(&mut state64, b"");

    assert_eq!(state32.digest(), 0x02cc_5d05);
    assert_eq!(state64.digest(), 0xef46_db37_51d8_e999);
}

#[test]
fn version_query_reports_bundled_xxhash_release() {
    assert_eq!(version_number(), 802);
}

#[test]
fn xxh32_matches_reference_digests_for_empty_and_short_input() {
    assert_eq!(xxh32(b"", 0), 0x02cc_5d05);
    assert_eq!(xxh32(b"abc", 0), 0x32d1_53ff);
}

#[test]
fn xxh32_matches_reference_digest_at_aligned_and_unaligned_offsets() {
    #[repr(align(4))]
    struct Aligned([u8; 44]);

    let input = b"The quick brown fox jumps over the lazy dog";
    let mut buffer = Aligned([0; 44]);
    for offset in [0, 1] {
        let data = &mut buffer.0[offset..offset + input.len()];
        data.copy_from_slice(input);
        assert_eq!(xxh32(data, 0), 0xe85e_a4de, "input offset {offset}");
    }
}

#[test]
fn xxh32_canonical_read_preserves_big_endian_byte_order() {
    assert_eq!(
        xxh32_hash_from_canonical([0x80, 0x01, 0xfe, 0x7f]),
        0x8001_fe7f,
    );
}
