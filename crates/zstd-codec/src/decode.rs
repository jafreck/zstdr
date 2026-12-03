//! Modern and skippable frames, with standard-format dispatch to the v0.5-v0.7 readers.

use std::sync::Arc;

pub use zstd_legacy::LegacyVersion;

use crate::wire::{BlockHeader, FrameFormat, HeaderProbe, BLOCK_HEADER_SIZE, MAX_BLOCK_SIZE};
use crate::{
    DecodeStatus, DecompressionDictionary, DictionaryContentType, ResetDirective, Result,
    StreamProgress,
};

pub const RECOMMENDED_INPUT_SIZE: usize = MAX_BLOCK_SIZE + BLOCK_HEADER_SIZE;
pub const RECOMMENDED_OUTPUT_SIZE: usize = MAX_BLOCK_SIZE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    Standard,
    Skippable { variant: u8 },
    Legacy(LegacyVersion),
}

/// Recognizes the four-byte magic only. A shorter or unknown prefix returns `None`.
pub fn identify_frame(_src: &[u8]) -> Option<FrameKind> {
    todo!()
}

/// Probes a modern or skippable header. NeedMore is a total input size, not a delta.
pub fn probe_header(_src: &[u8], _format: FrameFormat) -> Result<HeaderProbe> {
    todo!()
}

pub fn block_header(_src: &[u8]) -> Result<BlockHeader> {
    todo!()
}

/// Inspects the first frame; a skippable frame produces `Some(0)`.
pub fn frame_content_size(_src: &[u8]) -> Result<Option<u64>> {
    todo!()
}

/// Scans the first complete frame, including any trailer. Trailing input is allowed.
pub fn frame_compressed_size(_src: &[u8]) -> Result<usize> {
    todo!()
}

/// Total declared size of a series of frames; `None` if a size is unknown.
pub fn decompressed_size(_src: &[u8]) -> Result<Option<u64>> {
    todo!()
}

/// Bound across frames, even when their headers omit the exact output length.
pub fn decompress_bound(_src: &[u8]) -> Result<u64> {
    todo!()
}

/// Returns the variant and a borrowed payload of the first complete skippable frame.
pub fn read_skippable_frame(_src: &[u8]) -> Result<(u8, &[u8])> {
    todo!()
}

/// Decodes the entire span of complete frames, returning the total bytes written.
pub fn decompress(_src: &[u8], _dst: &mut [u8]) -> Result<usize> {
    todo!()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecoderOptions {
    pub format: FrameFormat,
    /// Byte ceiling for streaming history. `None` selects the library limit.
    pub max_window_size: Option<usize>,
    /// Verify a checksum when present. Its trailer is consumed even if disabled.
    pub verify_checksum: bool,
    pub multiple_dictionaries: bool,
}

impl Default for DecoderOptions {
    fn default() -> Self {
        Self {
            format: FrameFormat::Standard,
            max_window_size: None,
            verify_checksum: true,
            multiple_dictionaries: false,
        }
    }
}

#[derive(Debug)]
pub struct Decoder {
    options: DecoderOptions,
    _legacy: Option<zstd_legacy::LegacyDecoder>,
}

impl Decoder {
    pub fn new(_options: DecoderOptions) -> Result<Self> {
        todo!()
    }

    pub fn options(&self) -> &DecoderOptions {
        &self.options
    }

    pub fn set_options(&mut self, _options: DecoderOptions) -> Result<()> {
        todo!()
    }

    /// Reset the session before reusing a decoder after a streaming error.
    pub fn reset(&mut self, _directive: ResetDirective) -> Result<()> {
        todo!()
    }

    pub fn load_dictionary(
        &mut self,
        _bytes: Arc<[u8]>,
        _kind: DictionaryContentType,
    ) -> Result<()> {
        todo!()
    }

    /// `None` detaches. In multiple-dictionary mode, register or replace by ID.
    pub fn set_dictionary(
        &mut self,
        _dictionary: Option<Arc<DecompressionDictionary>>,
    ) -> Result<()> {
        todo!()
    }

    /// Installs a one-frame prefix in place of a persistent dictionary.
    pub fn set_prefix(&mut self, _bytes: Arc<[u8]>, _kind: DictionaryContentType) -> Result<()> {
        todo!()
    }

    pub fn decompress(&mut self, _src: &[u8], _dst: &mut [u8]) -> Result<usize> {
        todo!()
    }

    /// Stops at one fully drained frame. Pass unread bytes to the next call;
    /// FrameFinished is not end-of-input. Skippable frames produce no output.
    pub fn decode_step(
        &mut self,
        _src: &[u8],
        _dst: &mut [u8],
    ) -> Result<StreamProgress<DecodeStatus>> {
        todo!()
    }
}
