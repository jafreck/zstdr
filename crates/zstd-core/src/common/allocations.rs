//! Fallible allocation helpers using owned or caller-managed buffers.
//! Rust modules and imports replace the C include and linkage switches.

use std::ops::{Deref, DerefMut};

use super::deps;
use crate::{CodecError, Result};

/// Initialized bytes owned by the allocation or lent by a custom allocator.
#[derive(Debug)]
pub enum Allocation<'a> {
    Owned(Vec<u8>),
    Borrowed(&'a mut [u8]),
}

impl Deref for Allocation<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::Borrowed(bytes) => bytes,
        }
    }
}

impl DerefMut for Allocation<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::Borrowed(bytes) => bytes,
        }
    }
}

type Allocate<'hook, 'a> = &'hook mut dyn FnMut(usize) -> Result<Allocation<'a>>;

/// A custom allocator captures any state it needs and returns at least `size`
/// initialized bytes. Their contents and storage are preserved.
pub fn custom_malloc<'a>(
    size: usize,
    allocate: Option<Allocate<'_, 'a>>,
) -> Result<Allocation<'a>> {
    let Some(allocate) = allocate else {
        return deps::malloc(size).map(Allocation::Owned);
    };
    let bytes = allocate(size)?;
    if bytes.len() < size {
        return Err(CodecError::AllocationFailed);
    }
    Ok(bytes)
}

/// Zeroes the requested portion of a custom buffer before returning it.
///
/// ```
/// use zstd_core::common::allocations::{custom_calloc, custom_free, Allocation};
///
/// let mut arena = [7; 6];
/// let mut region = Some(&mut arena[1..5]);
/// let mut allocate = |size| {
///     assert_eq!(size, 2);
///     Ok(Allocation::Borrowed(region.take().unwrap()))
/// };
/// let mut bytes = custom_calloc(2, Some(&mut allocate))?;
/// assert_eq!(&*bytes, &[0, 0, 7, 7]);
/// bytes[0] = 9;
/// custom_free(Some(bytes), Some(&mut |allocation| {
///     let Allocation::Borrowed(bytes) = allocation else {
///         panic!("expected the arena region");
///     };
///     assert_eq!(bytes, &[9, 0, 7, 7]);
///     bytes[1] = 8;
/// }));
/// assert_eq!(arena, [7, 9, 8, 7, 7, 7]);
/// # Ok::<(), zstd_core::CodecError>(())
/// ```
pub fn custom_calloc<'a>(
    size: usize,
    allocate: Option<Allocate<'_, 'a>>,
) -> Result<Allocation<'a>> {
    let Some(allocate) = allocate else {
        return deps::calloc(1, size).map(Allocation::Owned);
    };
    let mut bytes = custom_malloc(size, Some(allocate))?;
    deps::memset(&mut bytes[..size], 0);
    Ok(bytes)
}

/// Passes the allocation unchanged to the release hook, if present.
/// Without a hook, owned storage is freed and borrowed storage is not.
pub fn custom_free<'a>(
    bytes: Option<Allocation<'a>>,
    release: Option<&mut dyn FnMut(Allocation<'a>)>,
) {
    let Some(bytes) = bytes else {
        return;
    };
    if let Some(release) = release {
        release(bytes);
    } else if let Allocation::Owned(bytes) = bytes {
        deps::free(bytes);
    }
}
