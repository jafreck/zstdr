use zstd_core::{common::deps::*, CodecError};

#[test]
fn memcpy_copies_only_the_source_length() {
    let mut dst = [9; 4];
    memcpy(&mut dst, &[1, 2]).unwrap();
    memcpy(&mut dst, &[]).unwrap();
    assert_eq!(dst, [1, 2, 9, 9]);
    assert!(matches!(
        memcpy(&mut dst, &[0; 5]),
        Err(CodecError::DestinationTooSmall)
    ));
    assert_eq!(dst, [1, 2, 9, 9]);
}

#[test]
fn memmove_handles_overlap_in_both_directions() {
    let mut right = *b"abcde";
    memmove(&mut right, 0..4, 1).unwrap();
    assert_eq!(&right, b"aabcd");

    let mut left = *b"abcde";
    memmove(&mut left, 1..5, 0).unwrap();
    memmove(&mut left, 5..5, 5).unwrap();
    assert_eq!(&left, b"bcdee");
}

#[test]
fn memmove_rejects_out_of_bounds_ranges_without_writing() {
    let mut bytes = *b"abcde";
    assert!(matches!(
        memmove(&mut bytes, 2..6, 0),
        Err(CodecError::WrongSourceSize)
    ));
    assert!(matches!(
        memmove(&mut bytes, 0..3, 3),
        Err(CodecError::DestinationTooSmall)
    ));
    assert_eq!(&bytes, b"abcde");
}

#[test]
fn memset_fills_only_the_requested_slice() {
    let mut bytes = [1, 2, 3, 4];
    memset(&mut bytes[1..3], 255);
    memset(&mut bytes[4..], 0);
    assert_eq!(bytes, [1, 255, 255, 4]);
}

#[test]
fn malloc_returns_writable_storage_that_can_be_freed() {
    let mut bytes = malloc(3).unwrap();
    bytes.copy_from_slice(b"abc");
    assert_eq!(bytes, b"abc");
    free(bytes);
    assert!(malloc(0).unwrap().is_empty());
    assert!(matches!(
        malloc(usize::MAX),
        Err(CodecError::AllocationFailed)
    ));
}

#[test]
fn calloc_zeroes_the_full_allocation_and_rejects_overflow() {
    assert_eq!(calloc(3, 2).unwrap(), [0; 6]);
    assert!(calloc(0, usize::MAX).unwrap().is_empty());
    assert!(matches!(
        calloc(usize::MAX, 2),
        Err(CodecError::AllocationFailed)
    ));
}

#[test]
fn div64_preserves_the_full_dividend_and_truncates() {
    assert_eq!(div64(u64::MAX, u32::MAX), 0x1_0000_0001);
    assert_eq!(div64((1 << 40) + 3, 4), 1 << 38);
    assert_eq!(div64(3, 4), 0);
}
