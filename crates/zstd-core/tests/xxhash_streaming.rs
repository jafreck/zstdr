use zstd_core::xxhash::{
    xxh32, xxh32_canonical_from_hash, xxh32_hash_from_canonical, xxh64, xxh64_canonical_from_hash,
    xxh64_hash_from_canonical, Xxh32, Xxh32Canonical, Xxh64, Xxh64Canonical,
};

#[test]
fn xxh32_streaming_digest_survives_snapshot_and_reset() {
    let input = b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ!";
    let mut state = Xxh32::new(0);
    assert_eq!(state.digest(), 0x02cc_5d05);
    state.update(&input[..3]);
    let snapshot = state.clone();
    let canonical: Xxh32Canonical = snapshot.digest().to_be_bytes();
    assert_eq!(canonical, [0x32, 0xd1, 0x53, 0xff]);

    state.update(&[]);
    state.update(&input[3..16]);
    state.update(&input[16..]);
    let mut contiguous = Xxh32::new(0);
    contiguous.update(input);
    assert_eq!(state.digest(), contiguous.digest());
    assert_eq!(snapshot.digest(), 0x32d1_53ff);

    state.reset(u32::MAX);
    state.update(input);
    let mut reseeded = Xxh32::new(u32::MAX);
    reseeded.update(input);
    assert_eq!(state.digest(), reseeded.digest());
    assert_ne!(state.digest(), contiguous.digest());
}

#[test]
fn xxh32_streaming_matches_one_shot_at_every_split() {
    let input = b"The quick brown fox jumps over the lazy dog";
    for seed in [0, u32::MAX] {
        let mut state = Xxh32::new(seed);
        for len in 0..=input.len() {
            let expected = xxh32(&input[..len], seed);
            for split in 0..=len {
                state.reset(seed);
                state.update(&input[..split]);
                state.update(&[]);
                assert_eq!(
                    state.digest(),
                    xxh32(&input[..split], seed),
                    "prefix at seed {seed:#x}, split {split}"
                );
                state.update(&input[split..len]);
                assert_eq!(
                    state.digest(),
                    expected,
                    "seed {seed:#x}, length {len}, split {split}"
                );
            }
        }
    }
}

#[test]
fn xxh32_canonical_encoding_of_reference_digest_is_big_endian() {
    let mut state = Xxh32::new(0);
    state.update(b"1234");
    state.update(b"56789");
    let expected = 0x937b_ad67;
    assert_eq!(xxh32(b"123456789", 0), expected);
    assert_eq!(state.digest(), expected);

    let bytes: Xxh32Canonical = xxh32_canonical_from_hash(state.digest());
    assert_eq!(bytes, [0x93, 0x7b, 0xad, 0x67]);
    assert_eq!(xxh32_hash_from_canonical(bytes), expected);
}

#[test]
fn xxh64_streaming_digest_survives_snapshot_and_reset() {
    let input = b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ!";
    let mut state = Xxh64::new(0);
    assert_eq!(state.digest(), 0xef46_db37_51d8_e999);
    state.update(&input[..3]);
    let snapshot = state.clone();
    let canonical: Xxh64Canonical = snapshot.digest().to_be_bytes();
    assert_eq!(canonical, [0x44, 0xbc, 0x2c, 0xf5, 0xad, 0x77, 0x09, 0x99]);

    state.update(&[]);
    state.update(&input[3..32]);
    state.update(&input[32..]);
    let mut contiguous = Xxh64::new(0);
    contiguous.update(input);
    assert_eq!(state.digest(), contiguous.digest());
    assert_eq!(snapshot.digest(), 0x44bc_2cf5_ad77_0999);

    state.reset(u64::MAX);
    state.update(input);
    let mut reseeded = Xxh64::new(u64::MAX);
    reseeded.update(input);
    assert_eq!(state.digest(), reseeded.digest());
    assert_ne!(state.digest(), contiguous.digest());
}

#[test]
fn xxh64_matches_reference_vectors_at_aligned_and_unaligned_offsets() {
    #[repr(align(8))]
    struct Aligned([u8; 44]);

    let vectors: [(&[u8], u64); 3] = [
        (b"", 0xef46_db37_51d8_e999),
        (b"abc", 0x44bc_2cf5_ad77_0999),
        (
            b"The quick brown fox jumps over the lazy dog",
            0x0b24_2d36_1fda_71bc,
        ),
    ];
    let mut buffer = Aligned([0; 44]);
    for (input, expected) in vectors {
        for offset in [0, 1] {
            let data = &mut buffer.0[offset..offset + input.len()];
            data.copy_from_slice(input);
            assert_eq!(
                xxh64(data, 0),
                expected,
                "length {}, offset {offset}",
                input.len()
            );

            let mut state = Xxh64::new(0);
            for chunk in data.chunks(7) {
                state.update(chunk);
            }
            assert_eq!(state.digest(), expected);
        }
    }
}

#[test]
fn xxh64_streaming_matches_one_shot_across_stripes_and_tails() {
    let input: [u8; 96] = std::array::from_fn(|i| (i as u8).wrapping_mul(157));
    for seed in [0, u64::MAX] {
        let mut state = Xxh64::new(seed);
        for len in 0..=input.len() {
            let expected = xxh64(&input[..len], seed);
            for split in 0..=len {
                state.reset(seed);
                state.update(&input[..split]);
                state.update(&[]);
                state.update(&input[split..len]);
                assert_eq!(
                    state.digest(),
                    expected,
                    "seed {seed:#x}, length {len}, split {split}"
                );
            }
        }
    }
}

#[test]
fn xxh64_canonical_encoding_preserves_all_bytes_in_big_endian_order() {
    let hash = 0x8001_fe7f_0234_ab00;
    let bytes: Xxh64Canonical = [0x80, 0x01, 0xfe, 0x7f, 0x02, 0x34, 0xab, 0x00];
    assert_eq!(xxh64_canonical_from_hash(hash), bytes);
    assert_eq!(xxh64_hash_from_canonical(bytes), hash);
}
