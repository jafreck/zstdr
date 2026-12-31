//! Build capabilities for the stable, safe scalar port.
//!
//! Rust modules need no C include guard (`ZSTD_PORTABILITY_MACROS_H`).
//! There are no assembly symbols or entry points, so
//! `ZSTD_HIDE_ASM_FUNCTION` and `ZSTD_CET_ENDBRANCH` have no Rust equivalent.
#![allow(
    dead_code,
    reason = "Retain the upstream build-capability constants for the scalar port"
)]

// The configured build does not use sanitizer instrumentation.
pub(crate) const ZSTD_MEMORY_SANITIZER: bool = false;
pub(crate) const ZSTD_ADDRESS_SANITIZER: bool = false;
pub(crate) const ZSTD_DATAFLOW_SANITIZER: bool = false;

// These describe available codec paths, not the host CPU's capabilities.
pub(crate) const STATIC_BMI2: bool = false;
pub(crate) const DYNAMIC_BMI2: bool = false;
pub(crate) const ZSTD_ASM_SUPPORTED: bool = false;
pub(crate) const ZSTD_ENABLE_ASM_X86_64_BMI2: bool = false;
