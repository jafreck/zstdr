//! Compiler conventions for the safe scalar profile.
//!
//! Rust modules replace `ZSTD_COMPILER_H` and C static linkage. Use `#[inline]`
//! for `INLINE_KEYWORD`, `HINT_INLINE`, and `MEM_STATIC`, `#[inline(always)]`
//! for `FORCE_INLINE_ATTR` and `FORCE_INLINE_TEMPLATE`, and `#[inline(never)]`
//! for `FORCE_NOINLINE`. Use a local `#[allow(dead_code)]` when `UNUSED_ATTR`
//! is needed. `WIN_CDECL` has no native Rust equivalent in this profile.
//!
//! `TARGET_ATTRIBUTE`, `BMI2_TARGET_ATTRIBUTE`, and `ZSTD_ARCH_ARM_NEON` are
//! inactive. Omit `PREFETCH_L1`, `PREFETCH_L2`, `PREFETCH_AREA`, and
//! `DONT_VECTORIZE`: they are performance hints, not memory operations.
//! Keep the original conditions for `LIKELY` and `UNLIKELY`; use
//! `unreachable!()` for `ZSTD_UNREACHABLE`, never unchecked assumptions.
//!
//! `ZSTD_HAS_C_ATTRIBUTE` and `ZSTD_HAS_CPP_ATTRIBUTE` are C compiler queries.
//! Express `ZSTD_FALLTHROUGH` with shared control flow in Rust. Use
//! `core::mem::align_of` and `#[repr(align(N))]` for `ZSTD_ALIGNOF` and
//! `ZSTD_ALIGNED`. Explicit wrapping offsets replace
//! `ZSTD_ALLOW_POINTER_OVERFLOW_ATTR`; bounds still need checking before access.

pub const CACHELINE_SIZE: usize = 64;

#[inline]
pub const fn is_power2(value: usize) -> bool {
    // The C predicate also accepts zero.
    value == 0 || value.is_power_of_two()
}

#[inline]
pub const fn wrapped_ptr_diff(lhs: usize, rhs: usize) -> isize {
    lhs.wrapping_sub(rhs) as isize
}

#[inline]
pub const fn wrapped_ptr_add(offset: usize, add: isize) -> usize {
    offset.wrapping_add_signed(add)
}

#[inline]
pub const fn wrapped_ptr_sub(offset: usize, sub: isize) -> usize {
    offset.wrapping_sub(sub as usize)
}

#[inline]
pub fn maybe_null_ptr_add(offset: Option<usize>, add: isize) -> Option<usize> {
    if add > 0 {
        offset.map(|offset| offset.wrapping_add_signed(add))
    } else {
        offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_predicate_accepts_zero_and_powers_of_two() {
        assert!(is_power2(0));
        assert!(is_power2(1usize << (usize::BITS - 1)));
        assert!(!is_power2(3));
    }

    #[test]
    fn logical_offsets_wrap_at_word_boundaries() {
        assert_eq!(wrapped_ptr_diff(0, 1), -1);
        assert_eq!(wrapped_ptr_diff(0, usize::MAX), 1);
        assert_eq!(wrapped_ptr_add(usize::MAX, 1), 0);
        assert_eq!(wrapped_ptr_add(0, -1), usize::MAX);
        assert_eq!(wrapped_ptr_sub(0, 1), usize::MAX);
        assert_eq!(wrapped_ptr_sub(0, isize::MIN), 1usize << (usize::BITS - 1));
    }

    #[test]
    fn nullable_offsets_advance_only_for_positive_deltas() {
        assert_eq!(maybe_null_ptr_add(None, 0), None);
        assert_eq!(maybe_null_ptr_add(Some(4), 0), Some(4));
        assert_eq!(maybe_null_ptr_add(Some(4), -2), Some(4));
        assert_eq!(maybe_null_ptr_add(Some(4), 2), Some(6));
    }
}
