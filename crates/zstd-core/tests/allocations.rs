#![forbid(unsafe_code)]

use zstd_core::common::allocations::{custom_calloc, custom_free, custom_malloc, Allocation};
use zstd_core::CodecError;

#[test]
fn default_allocations_are_owned_and_calloc_is_zeroed() {
    let Allocation::Owned(mut bytes) = custom_malloc(3, None).unwrap() else {
        panic!("default malloc must return owned storage");
    };
    bytes.copy_from_slice(&[4, 5, 6]);
    custom_free(Some(Allocation::Owned(bytes)), None);

    let Allocation::Owned(bytes) = custom_calloc(5, None).unwrap() else {
        panic!("default calloc must return owned storage");
    };
    assert_eq!(bytes, [0; 5]);
    assert!(custom_malloc(0, None).unwrap().is_empty());
    assert!(custom_calloc(0, None).unwrap().is_empty());
}

#[test]
fn default_allocations_report_capacity_overflow() {
    assert_eq!(
        custom_malloc(usize::MAX, None).unwrap_err(),
        CodecError::AllocationFailed
    );
    assert_eq!(
        custom_calloc(usize::MAX, None).unwrap_err(),
        CodecError::AllocationFailed
    );
}

#[test]
fn custom_malloc_preserves_the_borrowed_buffer_for_the_release_hook() {
    let mut arena = [1, 2, 3, 4, 5];
    let mut region = Some(&mut arena[1..4]);
    let mut allocate = |size| {
        assert_eq!(size, 2);
        Ok(Allocation::Borrowed(region.take().unwrap()))
    };

    let mut bytes = custom_malloc(2, Some(&mut allocate)).unwrap();
    assert_eq!(&*bytes, &[2, 3, 4]);
    bytes[0] = 9;

    let mut release_calls = 0;
    custom_free(
        Some(bytes),
        Some(&mut |allocation| {
            release_calls += 1;
            let Allocation::Borrowed(bytes) = allocation else {
                panic!("release hook must receive borrowed storage");
            };
            assert_eq!(bytes, [9, 3, 4]);
            bytes[1] = 8;
        }),
    );
    assert_eq!(release_calls, 1);
    assert_eq!(arena, [1, 9, 8, 4, 5]);
}

#[test]
fn custom_calloc_clears_only_the_requested_prefix() {
    for (size, expected) in [(2, [0, 0, 9]), (0, [7, 8, 9])] {
        let mut allocate = |requested| {
            assert_eq!(requested, size);
            Ok(Allocation::Owned(vec![7, 8, 9]))
        };
        assert_eq!(
            &*custom_calloc(size, Some(&mut allocate)).unwrap(),
            &expected
        );
    }
}

#[test]
fn custom_allocations_reject_short_buffers_and_propagate_hook_errors() {
    let mut short = |_| Ok(Allocation::Owned(vec![7]));
    assert_eq!(
        custom_malloc(2, Some(&mut short)).unwrap_err(),
        CodecError::AllocationFailed
    );
    assert_eq!(
        custom_calloc(2, Some(&mut short)).unwrap_err(),
        CodecError::AllocationFailed
    );

    let mut fail = |_| Err(CodecError::WorkspaceTooSmall);
    assert_eq!(
        custom_malloc(2, Some(&mut fail)).unwrap_err(),
        CodecError::WorkspaceTooSmall
    );
    assert_eq!(
        custom_calloc(2, Some(&mut fail)).unwrap_err(),
        CodecError::WorkspaceTooSmall
    );
}

#[test]
fn custom_free_skips_absent_storage_and_leaves_unhooked_borrows_intact() {
    custom_free(None, Some(&mut |_| panic!("nothing to release")));

    let mut bytes = [4, 5, 6];
    custom_free(Some(Allocation::Borrowed(&mut bytes)), None);
    assert_eq!(bytes, [4, 5, 6]);
}
