//! Read-only support for Zstandard v0.5, v0.6, and v0.7 frames.
#![forbid(unsafe_code)]

use std::fmt;

use zstd_core::wire::{FrameHeader, HeaderProbe};
use zstd_core::{CodecError, DecodeStatus, Result, StreamProgress};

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
pub fn detect_version(src: &[u8]) -> Option<LegacyVersion> {
    match u32::from_le_bytes(*src.first_chunk()?) {
        v05::MAGIC => Some(LegacyVersion::V05),
        v06::MAGIC => Some(LegacyVersion::V06),
        v07::MAGIC => Some(LegacyVersion::V07),
        _ => None,
    }
}

/// Reads only the first header. No size field (always v0.5) gives `None`; an
/// explicit zero gives `Some(0)`. Incomplete or invalid headers are errors.
/// The C size-only compatibility query treats errors and zero as unknown.
pub fn frame_content_size(src: &[u8]) -> Result<Option<u64>> {
    if src.len() < size_of::<u32>() {
        return Err(CodecError::WrongSourceSize);
    }
    match detect_version(src).ok_or(CodecError::UnknownPrefix)? {
        LegacyVersion::V05 => match v05::get_frame_params(src)? {
            v05::FrameParams::Parsed(_) => Ok(None),
            v05::FrameParams::NeedMore { .. } => Err(CodecError::WrongSourceSize),
        },
        LegacyVersion::V06 => match v06::get_frame_params(src)? {
            v06::FrameHeader::Parsed(params) => Ok(params.frame_content_size),
            v06::FrameHeader::NeedMore { .. } => Err(CodecError::WrongSourceSize),
        },
        LegacyVersion::V07 => match v07::get_frame_params(src)? {
            HeaderProbe::Complete(FrameHeader::Standard { content_size, .. }) => Ok(content_size),
            HeaderProbe::Complete(FrameHeader::Skippable { .. }) => Err(CodecError::UnknownPrefix),
            HeaderProbe::NeedMore { .. } => Err(CodecError::WrongSourceSize),
        },
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameSizeInfo {
    /// Bytes from the magic through the terminating block header, inclusive.
    pub compressed_size: usize,
    /// Upper bound of 128 KiB per counted block, not a declared content size.
    pub decompressed_bound: u64,
    /// Number of blocks before the terminating header.
    pub block_count: usize,
}

/// Scans the first complete frame, allowing trailing input. Success does not
/// validate the compressed payload or checksum.
/// The v0.5 and v0.6 scanners also stop at a zero-sized stored block.
pub fn frame_size_info(src: &[u8]) -> Result<FrameSizeInfo> {
    let info = match detect_version(src).ok_or(CodecError::UnknownPrefix)? {
        LegacyVersion::V05 => v05::frame_size_info(src),
        LegacyVersion::V06 => v06::find_frame_size_info_legacy(src),
        LegacyVersion::V07 => v07::find_frame_size_info_legacy(src),
    }?;
    if info.compressed_size > src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    Ok(info)
}

/// Returns the compressed extent of the first frame, allowing trailing input.
pub fn frame_compressed_size(src: &[u8]) -> Result<usize> {
    Ok(frame_size_info(src)?.compressed_size)
}

/// Decodes exactly one frame and returns the bytes written. Trailing input or
/// insufficient output capacity is an error. Supply dictionary bytes, not modern tables.
/// Like the C reference, v0.5 and v0.6 may stop early at a zero-sized stored block.
pub fn decompress_frame(src: &[u8], dst: &mut [u8], dictionary: Option<&[u8]>) -> Result<usize> {
    match detect_version(src).ok_or(CodecError::UnknownPrefix)? {
        LegacyVersion::V05 => {
            v05::DecoderContext::new().decompress_using_dict(src, dst, dictionary)
        }
        LegacyVersion::V06 => v06::DecodeContext::new().decompress_using_dict(dst, src, dictionary),
        LegacyVersion::V07 => v07::decompress_using_dict(
            &mut v07::create_dctx()?,
            dst,
            src,
            dictionary.unwrap_or(&[]),
        ),
    }
}

/// A buffered reader for one frame. It owns any dictionary history it retains.
pub struct LegacyDecoder {
    stream: LegacyStream,
}

#[allow(
    clippy::large_enum_variant,
    reason = "Keep the v0.7 context inline to avoid an infallible heap allocation"
)]
enum LegacyStream {
    V05(v05::BufferedDecoder),
    V06(v06::BufferedDecodeContext),
    V07(v07::BufferedDecodeContext),
}

impl LegacyStream {
    fn new(version: LegacyVersion) -> Result<Self> {
        Ok(match version {
            LegacyVersion::V05 => Self::V05(v05::BufferedDecoder::new()),
            LegacyVersion::V06 => Self::V06(v06::BufferedDecodeContext::new()),
            LegacyVersion::V07 => Self::V07(v07::zbuff_create_dctx()?),
        })
    }

    fn version(&self) -> LegacyVersion {
        match self {
            Self::V05(_) => LegacyVersion::V05,
            Self::V06(_) => LegacyVersion::V06,
            Self::V07(_) => LegacyVersion::V07,
        }
    }

    fn init_dictionary(&mut self, dictionary: Option<&[u8]>) -> Result<()> {
        match self {
            Self::V05(context) => context.init_dictionary(dictionary),
            Self::V06(context) => context.reset(dictionary),
            Self::V07(context) => {
                v07::zbuff_decompress_init_dictionary(context, dictionary.unwrap_or(&[]))
            }
        }
    }

    fn init_dictionary_compat(&mut self, dictionary: Option<&[u8]>) -> Result<Option<CodecError>> {
        match self.init_dictionary(dictionary) {
            Ok(()) => Ok(None),
            Err(error @ CodecError::CorruptedDictionary) => Ok(Some(error)),
            Err(error) => Err(error),
        }
    }
}

impl fmt::Debug for LegacyDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyDecoder")
            .field("version", &self.stream.version())
            .finish_non_exhaustive()
    }
}

impl LegacyDecoder {
    pub fn new(version: LegacyVersion, dictionary: Option<&[u8]>) -> Result<Self> {
        let mut stream = LegacyStream::new(version)?;
        stream.init_dictionary(dictionary)?;
        Ok(Self { stream })
    }

    /// Starts a frame with the C legacy dispatcher's dictionary handling.
    /// A corrupt dictionary is reported separately so decoding can proceed with
    /// the state left by the versioned initializer. Other errors, including
    /// allocation failures, are returned directly.
    pub fn new_compat(
        version: LegacyVersion,
        dictionary: Option<&[u8]>,
    ) -> Result<(Self, Option<CodecError>)> {
        let mut stream = LegacyStream::new(version)?;
        let dictionary_error = stream.init_dictionary_compat(dictionary)?;
        Ok((Self { stream }, dictionary_error))
    }

    /// Discards pending output, history and tables, even when reusing the same
    /// version. `None` starts the new frame without a dictionary. Dictionary
    /// initialization errors are returned to the caller.
    pub fn reset(&mut self, version: LegacyVersion, dictionary: Option<&[u8]>) -> Result<()> {
        if self.stream.version() == version {
            self.stream.init_dictionary(dictionary)
        } else {
            *self = Self::new(version, dictionary)?;
            Ok(())
        }
    }

    /// Resets the decoder with the same dictionary handling as [`Self::new_compat`].
    /// Installs the requested version even if its dictionary is corrupt.
    pub fn reset_compat(
        &mut self,
        version: LegacyVersion,
        dictionary: Option<&[u8]>,
    ) -> Result<Option<CodecError>> {
        if self.stream.version() == version {
            self.stream.init_dictionary_compat(dictionary)
        } else {
            let (replacement, dictionary_error) = Self::new_compat(version, dictionary)?;
            *self = replacement;
            Ok(dictionary_error)
        }
    }

    /// Input starts at the magic and may be split anywhere. Counts are per call;
    /// retain unconsumed input and supply more output space to drain buffered bytes.
    /// `FrameFinished` leaves the next frame unread and means all output was delivered.
    /// Reset before decoding another frame.
    pub fn decode_step(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<StreamProgress<DecodeStatus>> {
        match &mut self.stream {
            LegacyStream::V05(context) => context.decode_step(src, dst),
            LegacyStream::V06(context) => context.decode_step(src, dst),
            LegacyStream::V07(context) => v07::zbuff_decompress_continue(context, dst, src),
        }
    }
}

// The v0.1-v0.4 reader files are inventory only under ZSTD_LEGACY_SUPPORT=5.
#[allow(
    dead_code,
    reason = "Retain upstream legacy entry points and entropy tables for parity tests"
)]
pub mod v05;
#[allow(
    dead_code,
    reason = "Retain upstream legacy entry points and entropy tables for parity tests"
)]
pub mod v06;
#[allow(
    dead_code,
    reason = "Retain upstream legacy entry points and entropy tables for parity tests"
)]
pub mod v07;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_init_propagates_dictionary_allocation_failure() {
        let version = LegacyVersion::V06;
        let dictionary = Some(b"raw dictionary".as_slice());

        v06::FAIL_NEXT_DICTIONARY_RESERVE.set(true);
        assert!(matches!(
            LegacyDecoder::new_compat(version, dictionary),
            Err(CodecError::AllocationFailed)
        ));

        let mut reused = LegacyDecoder::new(LegacyVersion::V05, None).unwrap();
        v06::FAIL_NEXT_DICTIONARY_RESERVE.set(true);
        assert_eq!(
            reused.reset_compat(version, dictionary),
            Err(CodecError::AllocationFailed)
        );

        reused.reset_compat(version, None).unwrap();
        v06::FAIL_NEXT_DICTIONARY_RESERVE.set(true);
        assert_eq!(
            reused.reset_compat(version, dictionary),
            Err(CodecError::AllocationFailed)
        );
    }

    #[test]
    fn compatibility_init_keeps_the_state_of_a_failed_dictionary_load() {
        let cases: [(LegacyVersion, &[u8], &[u8]); 3] = [
            (
                LegacyVersion::V05,
                b"\x35\xa4\x30\xec",
                b"\x25\xb5\x2f\xfd\0\x40\0\x01X\xc0\0\0",
            ),
            (
                LegacyVersion::V06,
                b"\x36\xa4\x30\xec",
                b"\x26\xb5\x2f\xfd\x40\x01\x40\0\x01X\xc0\0\0",
            ),
            (
                LegacyVersion::V07,
                b"\x37\xa4\x30\xec\x37\0\0\0",
                b"\x27\xb5\x2f\xfd\x21\x37\x01\x40\0\x01X\xc0\0\0",
            ),
        ];
        let mut reused = LegacyDecoder::new(LegacyVersion::V07, None).unwrap();
        for (version, dictionary, frame) in cases {
            let dictionary = Some(dictionary);
            assert!(matches!(
                LegacyDecoder::new(version, dictionary),
                Err(CodecError::CorruptedDictionary)
            ));

            let (mut fresh, warning) = LegacyDecoder::new_compat(version, dictionary).unwrap();
            assert_eq!(warning, Some(CodecError::CorruptedDictionary));
            let mut dst = [0];
            let progress = StreamProgress {
                consumed: frame.len(),
                produced: 1,
                status: DecodeStatus::FrameFinished,
            };
            assert_eq!(fresh.decode_step(frame, &mut dst), Ok(progress));
            assert_eq!(&dst, b"X");

            // First switch versions; then reset the same decoder after finishing a frame.
            for _ in 0..2 {
                assert_eq!(
                    reused.reset_compat(version, dictionary),
                    Ok(Some(CodecError::CorruptedDictionary))
                );
                dst = [0];
                assert_eq!(reused.decode_step(frame, &mut dst), Ok(progress));
                assert_eq!(&dst, b"X");
            }
        }
    }
}
