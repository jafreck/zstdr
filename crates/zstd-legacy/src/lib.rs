//! Read-only support for Zstandard v0.5, v0.6, and v0.7 frames.
#![forbid(unsafe_code)]

use zstd_core::{DecodeStatus, Result, StreamProgress};

/// Historical readers enabled by `ZSTD_LEGACY_SUPPORT=5`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LegacyVersion {
    /// Little-endian magic `0xFD2F_B525`.
    V05 = 5,
    /// Little-endian magic `0xFD2F_B526`.
    V06 = 6,
    /// Little-endian magic `0xFD2F_B527`.
    V07 = 7,
}

/// Peeks at four bytes. A shorter prefix or any other magic returns `None`.
pub fn detect_version(_src: &[u8]) -> Option<LegacyVersion> {
    todo!()
}

/// Reads only the first header. No size field (always v0.5) gives `None`; an
/// explicit zero gives `Some(0)`. Incomplete or invalid headers are errors.
/// The C size-only compatibility query treats errors and zero as unknown.
pub fn frame_content_size(_src: &[u8]) -> Result<Option<u64>> {
    todo!()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameSizeInfo {
    /// Bytes from the magic through the end-block header, inclusive.
    pub compressed_size: usize,
    /// Upper bound of 128 KiB per non-end block, not a declared content size.
    pub decompressed_bound: u64,
    /// Number of blocks before the end marker.
    pub block_count: usize,
}

/// Scans the first complete frame, allowing trailing input. Success does not
/// validate the compressed payload or checksum.
pub fn frame_size_info(_src: &[u8]) -> Result<FrameSizeInfo> {
    todo!()
}

/// Decodes exactly one frame and returns the bytes written. Trailing input or
/// insufficient output capacity is an error. Supply dictionary bytes, not modern tables.
pub fn decompress_frame(_src: &[u8], _dst: &mut [u8], _dictionary: Option<&[u8]>) -> Result<usize> {
    todo!()
}

/// A buffered reader for one frame. It owns any dictionary history it retains.
#[derive(Debug)]
pub struct LegacyDecoder {
    _private: (),
}

impl LegacyDecoder {
    pub fn new(_version: LegacyVersion, _dictionary: Option<&[u8]>) -> Result<Self> {
        todo!()
    }

    /// Discards pending output, history and tables, even when reusing the same
    /// version. `None` starts the new frame without a dictionary.
    pub fn reset(&mut self, _version: LegacyVersion, _dictionary: Option<&[u8]>) -> Result<()> {
        todo!()
    }

    /// Input starts at the magic and may be split anywhere. Counts are per call;
    /// retain unconsumed input and supply more output space to drain buffered bytes.
    /// `FrameFinished` leaves the next frame unread and means all output was delivered.
    /// Reset before decoding another frame.
    pub fn decode_step(
        &mut self,
        _src: &[u8],
        _dst: &mut [u8],
    ) -> Result<StreamProgress<DecodeStatus>> {
        todo!()
    }
}
pub mod v01;
pub mod v02;
pub mod v03;
pub mod v04;
pub mod v05;
pub mod v06;
pub mod v07;
