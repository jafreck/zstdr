//! Shared contracts and scalar primitives for the native Zstandard codec.
#![forbid(unsafe_code)]

mod api;
mod error;

pub mod bitstream;
pub mod bytes;
pub mod fse;
pub mod histogram;
pub mod huffman;
pub mod pool;
pub mod wire;
pub mod xxhash;

pub use api::DictionaryAttachPolicy;
pub use api::NextInputType;
pub use api::{
    CompressionParameters, DecodeStatus, DictionaryContentType, EncodeStatus, EndDirective,
    FrameParameters, ParameterSwitch, Parameters, RepeatCode, RepeatTable, ResetDirective,
    Sequence, Strategy, StreamProgress,
};
pub use error::{CodecError, Result};

pub const VERSION_NUMBER: u32 = 10507;
pub const VERSION_STRING: &str = "1.5.7";
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;
pub mod common;
