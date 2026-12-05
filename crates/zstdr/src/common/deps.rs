//! Safe equivalents of the C dependency helpers. Rust modules replace the
//! include guards; internal assertions use `debug_assert!` at the call site.

use std::ops::Range;

use crate::{CodecError, Result};

pub fn memcpy(dst: &mut [u8], src: &[u8]) -> Result<()> {
    dst.get_mut(..src.len())
        .ok_or(CodecError::DestinationTooSmall)?
        .copy_from_slice(src);
    Ok(())
}

pub fn memmove(bytes: &mut [u8], src: Range<usize>, dst: usize) -> Result<()> {
    let len = bytes
        .get(src.clone())
        .ok_or(CodecError::WrongSourceSize)?
        .len();
    if dst > bytes.len() - len {
        return Err(CodecError::DestinationTooSmall);
    }
    bytes.copy_within(src, dst);
    Ok(())
}

pub fn memset(dst: &mut [u8], value: u8) {
    dst.fill(value);
}

pub fn malloc(size: usize) -> Result<Vec<u8>> {
    // Safe Rust cannot expose uninitialized bytes as a slice.
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size)?;
    bytes.resize(size, 0);
    Ok(bytes)
}

pub fn calloc(count: usize, size: usize) -> Result<Vec<u8>> {
    malloc(
        count
            .checked_mul(size)
            .ok_or(CodecError::AllocationFailed)?,
    )
}

pub fn free(bytes: Vec<u8>) {
    drop(bytes);
}

pub fn div64(dividend: u64, divisor: u32) -> u64 {
    dividend / u64::from(divisor)
}
