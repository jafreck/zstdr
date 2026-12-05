//! Compile-time defaults for codec tracing.
//!
//! Rust modules replace the C include guard. The native port does not use
//! weak linkage, so there is no equivalent linkage attribute to apply.

/// Whether the codec uses weakly linked trace hooks.
pub const ZSTD_HAVE_WEAK_SYMBOLS: bool = false;

/// Whether codec trace hooks are enabled by default.
pub const ZSTD_TRACE: bool = ZSTD_HAVE_WEAK_SYMBOLS;
