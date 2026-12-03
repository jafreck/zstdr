use zstd_core::bytes::{
    count_leading_zeros32, count_leading_zeros64, count_trailing_zeros32, count_trailing_zeros64,
    highbit32, nb_common_bytes, rotate_right_u16, rotate_right_u32, rotate_right_u64,
};

#[test]
fn zero_counts_and_high_bit_for_32_bit_words() {
    for index in 0..u32::BITS {
        let bit = 1u32 << index;
        assert_eq!(count_trailing_zeros32(bit), index);
        assert_eq!(count_leading_zeros32(bit), 31 - index);
        assert_eq!(highbit32(bit), index);

        assert_eq!(count_trailing_zeros32(u32::MAX << index), index);
        assert_eq!(count_leading_zeros32(bit | (bit - 1)), 31 - index);
        assert_eq!(highbit32(bit | (bit - 1)), index);
    }
}

#[test]
fn zero_counts_for_64_bit_words_span_both_halves() {
    for index in 0..u64::BITS {
        let bit = 1u64 << index;
        assert_eq!(count_trailing_zeros64(bit), index);
        assert_eq!(count_leading_zeros64(bit), 63 - index);

        assert_eq!(count_trailing_zeros64(u64::MAX << index), index);
        assert_eq!(count_leading_zeros64(bit | (bit - 1)), 63 - index);
    }
}

#[test]
fn common_bytes_stops_at_the_first_difference_in_memory_order() {
    let original = [0x5a; std::mem::size_of::<usize>()];
    for prefix_len in 0..original.len() {
        for mask in [0x01, 0x80] {
            let mut other = original;
            other[prefix_len] ^= mask;
            let diff = usize::from_ne_bytes(original) ^ usize::from_ne_bytes(other);
            assert_eq!(nb_common_bytes(diff), prefix_len as u32);
        }
    }
}

#[test]
fn right_rotations_wrap_at_each_word_width() {
    for count in 0..u16::BITS {
        assert_eq!(rotate_right_u16(1, count), 1 << ((16 - count) % 16));
    }
    for count in 0..u32::BITS {
        assert_eq!(rotate_right_u32(1, count), 1 << ((32 - count) % 32));
    }
    for count in 0..u64::BITS {
        assert_eq!(rotate_right_u64(1, count), 1 << ((64 - count) % 64));
    }

    assert_eq!(rotate_right_u16(0xabcd, 4), 0xdabc);
    assert_eq!(rotate_right_u32(0x89ab_cdef, 12), 0xdef8_9abc);
    assert_eq!(
        rotate_right_u64(0x0123_4567_89ab_cdef, 12),
        0xdef0_1234_5678_9abc
    );
}

#[cfg(debug_assertions)]
#[test]
fn debug_builds_reject_zero_for_nonzero_word_operations() {
    for operation in [count_trailing_zeros32, count_leading_zeros32, highbit32] {
        assert!(std::panic::catch_unwind(|| operation(0)).is_err());
    }
    for operation in [count_trailing_zeros64, count_leading_zeros64] {
        assert!(std::panic::catch_unwind(|| operation(0)).is_err());
    }
    assert!(std::panic::catch_unwind(|| nb_common_bytes(0)).is_err());
}

#[cfg(debug_assertions)]
#[test]
fn debug_builds_reject_rotation_counts_at_the_word_width() {
    assert!(std::panic::catch_unwind(|| rotate_right_u16(1, u16::BITS)).is_err());
    assert!(std::panic::catch_unwind(|| rotate_right_u32(1, u32::BITS)).is_err());
    assert!(std::panic::catch_unwind(|| rotate_right_u64(1, u64::BITS)).is_err());
}
