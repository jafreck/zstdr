//! Zero-dependency native Rust Zstandard (`1.5.7`) frame compression and decompression.
//!
//! This crate enforces `#![forbid(unsafe_code)]` unconditionally. By default, the
//! `unsafe-accel` feature enables audited pointer and NEON/SSE2 SIMD hot-path kernels
//! quarantined in the minimal `zstdr-accel` leaf crate; disable default features for
//! zero `unsafe` across the entire dependency graph.
//!
//! # Quickstart
//!
//! ```rust
//! use zstd_codec::{compress, compress_bound, decompress, DEFAULT_COMPRESSION_LEVEL};
//!
//! # fn main() -> zstd_codec::Result<()> {
//! let input = b"Zstandard compression in pure native Rust with zero FFI.";
//! let mut compressed = vec![0u8; compress_bound(input.len())?];
//! let written = compress(input, &mut compressed, DEFAULT_COMPRESSION_LEVEL)?;
//!
//! let mut restored = vec![0u8; input.len()];
//! let produced = decompress(&compressed[..written], &mut restored)?;
//! assert_eq!(&restored[..produced], input);
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]

pub mod compat;
pub mod decode;
pub mod dictionary;
pub mod encode;

pub use decode::{decompress, Decoder, DecoderOptions};
pub use dictionary::{CompressionDictionary, DecompressionDictionary};
pub use encode::{compress, compress_bound, Encoder, EncoderOptions};
pub use zstd_core::{
    wire, CodecError, CompressionParameters, DecodeStatus, DictionaryContentType, EncodeStatus,
    EndDirective, FrameParameters, ParameterSwitch, Parameters, RepeatCode, ResetDirective, Result,
    Sequence, Strategy, StreamProgress, DEFAULT_COMPRESSION_LEVEL, VERSION_NUMBER, VERSION_STRING,
};
