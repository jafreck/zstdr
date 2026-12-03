use zstd_core::xxhash::{
    xxh32, xxh32_canonical_from_hash, xxh32_hash_from_canonical, Xxh32, Xxh32Canonical, Xxh64,
    Xxh64Canonical,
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
