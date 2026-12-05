//! Pure native Rust Zstandard compression, decompression, legacy frame decoding,
//! and dictionary training with zero FFI.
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
pub use decode::{decompress, Decoder, DecoderOptions};
pub use dictionary::{CompressionDictionary, DecompressionDictionary};
pub use encode::{compress, compress_bound, Encoder, EncoderOptions};
pub use error::{CodecError, Result};

pub const VERSION_NUMBER: u32 = 10507;
pub const VERSION_STRING: &str = "1.5.7";
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;
