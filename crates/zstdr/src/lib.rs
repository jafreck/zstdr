//! Zero-dependency native Rust Zstandard (`1.5.7`) compression, decompression,
//! legacy frame decoding, and dictionary training with zero FFI.
//!
//! This crate enforces `#![forbid(unsafe_code)]` unconditionally. By default, the
//! `unsafe-accel` feature enables audited pointer and NEON/SSE2 SIMD hot-path kernels
//! quarantined in the minimal `zstdr-accel` leaf crate; disable default features for
//! zero `unsafe` across the entire dependency graph.
//!
//! # Quickstart
//!
//! ```rust
//! use zstdr::{compress, compress_bound, decompress, DEFAULT_COMPRESSION_LEVEL};
//!
//! # fn main() -> zstdr::Result<()> {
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

mod api;
mod error;

pub mod bitstream;
pub mod bytes;
pub mod common;
pub mod compat;
pub mod decode;
pub mod dictionary;
pub mod encode;
pub mod fse;
pub mod histogram;
pub mod huffman;
pub mod legacy;
pub mod pool;
pub mod train;
pub mod wire;
pub mod xxhash;

pub use api::{
    CompressionParameters, DecodeStatus, DictionaryAttachPolicy, DictionaryContentType,
    EncodeStatus, EndDirective, FrameParameters, NextInputType, ParameterSwitch, Parameters,
    RepeatCode, RepeatTable, ResetDirective, Sequence, Strategy, StreamProgress,
};
pub use decode::{decompress, BorrowedDecodeStep, Decoder, DecoderOptions};
pub use dictionary::{CompressionDictionary, DecompressionDictionary};
pub use encode::{compress, compress_bound, Encoder, EncoderOptions};
pub use error::{CodecError, Result};

pub const VERSION_NUMBER: u32 = 10507;
pub const VERSION_STRING: &str = "1.5.7";
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;
