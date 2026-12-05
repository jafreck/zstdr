//! Slice-based Zstandard frame compression and decompression.
#![cfg_attr(not(feature = "unsafe-accel"), forbid(unsafe_code))]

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
