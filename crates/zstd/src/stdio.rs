use crate::{
    files::{Adaptation, LZ4_MAGIC_NUMBER},
    CliError, CliResult,
};
use std::io::{self, Read, Write};
use std::ops::RangeInclusive;
use zstd_codec::{
    decode, encode,
    wire::{FrameFormat, FRAME_MAGIC_SIZE},
    CodecError, DecodeStatus, Decoder, EncodeStatus, Encoder, EndDirective, ResetDirective,
};

/// Terminal properties belong to the supplied handles, not necessarily the process globals.
pub struct Stdio<'a> {
    pub stdin: &'a mut (dyn Read + Send),
    pub stdout: &'a mut (dyn Write + Send),
    pub stderr: &'a mut (dyn Write + Send),
    pub stdin_is_terminal: bool,
    pub stdout_is_terminal: bool,
    pub stderr_is_terminal: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TransferStats {
    pub input_bytes: u64,
    pub output_bytes: u64,
}

/// Writes one frame from a possibly non-seekable reader. `Some(0)` pledges an empty
/// input; `None` pledges no size. Complete short writes and drain the end directive.
pub fn compress_stream(
    encoder: &mut Encoder,
    input: &mut dyn Read,
    output: &mut dyn Write,
    pledged_size: Option<u64>,
    adaptive_levels: Option<RangeInclusive<i32>>,
) -> CliResult<TransferStats> {
    encoder.reset(ResetDirective::Session)?;
    encoder.set_pledged_size(pledged_size)?;

    let mut stats = TransferStats::default();
    let mut src = vec![0; encode::RECOMMENDED_INPUT_SIZE];
    let mut dst = vec![0; encode::RECOMMENDED_OUTPUT_SIZE];
    let mut adaptation = adaptive_levels.map(|levels| (Adaptation::new(), levels));
    let mut level = encoder.options().level;

    loop {
        let size = match input.read(&mut src) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        stats.input_bytes += size as u64;
        if pledged_size.is_some_and(|expected| {
            stats.input_bytes > expected || (size == 0 && stats.input_bytes != expected)
        }) {
            return Err(CodecError::WrongSourceSize.into());
        }

        // A first-call End infers a size. Start an unknown empty stream with Continue.
        let mut directive = if size == 0 && (stats.input_bytes != 0 || pledged_size.is_some()) {
            EndDirective::End
        } else {
            EndDirective::Continue
        };
        let mut remaining = &src[..size];
        loop {
            let available_to_flush = if adaptation.is_some() {
                encoder.to_flush_now()
            } else {
                0
            };
            let step = encoder.encode_step(remaining, &mut dst, directive)?;
            remaining = &remaining[step.consumed..];
            if step.produced != 0 {
                output.write_all(&dst[..step.produced])?;
                stats.output_bytes += step.produced as u64;
            }
            if step.status == EncodeStatus::FrameFinished {
                if directive != EndDirective::End || !remaining.is_empty() {
                    return Err(CodecError::WrongSourceSize.into());
                }
                output.flush()?;
                return Ok(stats);
            }
            if let Some((adaptation, levels)) = &mut adaptation {
                adaptation.update(
                    encoder,
                    available_to_flush,
                    step.consumed,
                    levels,
                    &mut level,
                )?;
            }
            if directive == EndDirective::Continue && remaining.is_empty() {
                if size != 0 {
                    break;
                }
                directive = EndDirective::End;
            } else if step.consumed == 0 && step.produced == 0 {
                return Err(CliError::Policy(
                    "Compression stream made no progress".into(),
                ));
            }
        }
    }
}

/// Preserves unread bytes across modern, skippable and supported legacy frames.
/// Frame end is not EOF. Empty input, truncation and recognized corruption are errors.
/// Magicless mode has no format probe, so it never passes input through.
pub fn decompress_stream(
    decoder: &mut Decoder,
    input: &mut dyn Read,
    output: &mut dyn Write,
    pass_through: bool,
) -> CliResult<TransferStats> {
    let magicless = decoder.options().format == FrameFormat::Magicless;
    let probe_size = if magicless { 1 } else { FRAME_MAGIC_SIZE };
    let mut stats = TransferStats::default();
    let mut src = vec![0; decode::RECOMMENDED_INPUT_SIZE];
    let mut dst = vec![0; decode::RECOMMENDED_OUTPUT_SIZE];
    let mut unread = 0..0;
    let mut needed = probe_size;
    let mut at_boundary = true;
    let mut eof = false;

    loop {
        if !eof && unread.len() < needed {
            src.copy_within(unread.clone(), 0);
            unread = 0..unread.len();
            while unread.end < needed {
                match input.read(&mut src[unread.end..]) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(size) => unread.end += size,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        }

        if at_boundary {
            if unread.is_empty() {
                if stats.input_bytes == 0 {
                    return Err(CodecError::WrongSourceSize.into());
                }
                break;
            }
            if !magicless {
                let data = &src[unread.clone()];
                match decode::identify_frame(data) {
                    Some(decode::FrameKind::Legacy(_)) if data.len() == FRAME_MAGIC_SIZE => {
                        // The codec's initial header probe needs one byte beyond legacy magic.
                        if eof {
                            return Err(CodecError::WrongSourceSize.into());
                        }
                        needed = FRAME_MAGIC_SIZE + 1;
                        continue;
                    }
                    Some(_) => {}
                    None => {
                        let unsupported = match data.first_chunk::<FRAME_MAGIC_SIZE>() {
                            Some([31, 139, ..]) => Some("gzip"),
                            Some([0xFD, 0x37, ..] | [0x5D, 0, ..]) => Some("xz/lzma"),
                            Some(magic) if u32::from_le_bytes(*magic) == LZ4_MAGIC_NUMBER => {
                                Some("lz4")
                            }
                            _ => None,
                        };
                        if let Some(format) = unsupported {
                            return Err(CliError::Policy(format!(
                                "{format} file cannot be uncompressed (format not supported)"
                            )));
                        }
                        if !pass_through {
                            return Err(CodecError::UnknownPrefix.into());
                        }
                        output.write_all(data)?;
                        let mut copied = data.len() as u64;
                        if !eof {
                            copied += io::copy(input, output)?;
                        }
                        stats.input_bytes += copied;
                        stats.output_bytes += copied;
                        break;
                    }
                }
            }
            decoder.reset(ResetDirective::Session)?;
        }

        let step = decoder.decode_step(&src[unread.clone()], &mut dst)?;
        unread.start += step.consumed;
        stats.input_bytes += step.consumed as u64;
        if step.produced != 0 {
            output.write_all(&dst[..step.produced])?;
            stats.output_bytes += step.produced as u64;
        }
        match step.status {
            DecodeStatus::FrameFinished => {
                at_boundary = true;
                needed = probe_size;
            }
            DecodeStatus::InProgress { next_input_hint } => {
                at_boundary = false;
                needed = next_input_hint.clamp(1, src.len());
                if step.consumed == 0 && step.produced == 0 {
                    if eof {
                        return Err(CodecError::WrongSourceSize.into());
                    }
                    if unread.len() == src.len() {
                        return Err(CliError::Policy(
                            "Decompression stream made no progress".into(),
                        ));
                    }
                    needed = needed.max(unread.len() + 1);
                }
            }
        }
    }

    output.flush()?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zstd_codec::{DecoderOptions, EncoderOptions};

    struct ShortReader<'a> {
        bytes: &'a [u8],
        interrupted: bool,
        max_read: usize,
    }

    impl Read for ShortReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let len = buf.len().min(self.max_read);
            self.bytes.read(&mut buf[..len])
        }
    }

    #[derive(Default)]
    struct ShortWriter {
        bytes: Vec<u8>,
        flushed: bool,
    }

    impl Write for ShortWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.write(&buf[..buf.len().min(7)])
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushed = true;
            Ok(())
        }
    }

    #[test]
    fn compress_stream_retries_short_io_and_drains_one_frame() -> CliResult<()> {
        // The partial worker job needs more than one output buffer at End.
        let mut source = vec![0; 2 * encode::RECOMMENDED_INPUT_SIZE];
        crate::datagen::gen_buffer(&mut source, 0.0, 0.0, 1);
        let mut input = ShortReader {
            bytes: &source,
            interrupted: false,
            max_read: 6001,
        };
        let mut output = ShortWriter::default();
        let mut options = EncoderOptions::default();
        options.frame.write_checksum = true;
        options.workers.workers = 2;
        let mut encoder = Encoder::new(options)?;
        let stats = compress_stream(&mut encoder, &mut input, &mut output, None, Some(1..=9))?;
        assert_eq!(stats.input_bytes, source.len() as u64);
        assert_eq!(stats.output_bytes, output.bytes.len() as u64);
        assert!(output.bytes.len() > encode::RECOMMENDED_OUTPUT_SIZE);
        assert!(output.flushed);
        assert_eq!(decode::frame_content_size(&output.bytes)?, None);
        assert_eq!(
            decode::frame_compressed_size(&output.bytes)?,
            output.bytes.len()
        );
        let mut decoded = vec![0; source.len()];
        assert_eq!(
            decode::decompress(&output.bytes, &mut decoded)?,
            source.len()
        );
        assert_eq!(decoded, source);
        Ok(())
    }

    #[test]
    fn compress_stream_distinguishes_empty_pledge_from_unknown() -> CliResult<()> {
        let mut encoder = Encoder::new(EncoderOptions::default())?;
        for (pledge, mut input) in [
            (None, b"".as_slice()),
            (Some(0), b"".as_slice()),
            (Some(3), b"abc".as_slice()),
        ] {
            let mut frame = Vec::new();
            let stats = compress_stream(&mut encoder, &mut input, &mut frame, pledge, None)?;
            assert_eq!(decode::frame_content_size(&frame)?, pledge);
            assert_eq!(
                decode::frame_compressed_size(&frame)?,
                stats.output_bytes as usize
            );
        }
        Ok(())
    }

    #[test]
    fn compress_stream_reports_size_and_write_errors() -> CliResult<()> {
        let mut encoder = Encoder::new(EncoderOptions::default())?;
        for pledge in [0, 2, 4] {
            let result = compress_stream(
                &mut encoder,
                &mut b"abc".as_slice(),
                &mut Vec::new(),
                Some(pledge),
                None,
            );
            assert!(matches!(
                result,
                Err(CliError::Codec(CodecError::WrongSourceSize))
            ));
        }
        let result = compress_stream(
            &mut encoder,
            &mut b"abc".as_slice(),
            &mut &mut [][..],
            None,
            None,
        );
        assert!(matches!(
            result,
            Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::WriteZero
        ));
        Ok(())
    }

    #[test]
    fn decompress_stream_preserves_read_ahead_across_frame_kinds() -> CliResult<()> {
        let first = b"\x28\xb5\x2f\xfd\x20\x0a\x51\0\0firstframe";
        let skippable = b"\x5f\x2a\x4d\x18\x03\0\0\0...";
        let legacy = b"\x27\xb5\x2f\xfd\x20\x01\x40\0\x01Z\xc0\0\0";
        let last = b"\x28\xb5\x2f\xfd\x20\x01\x09\0\0M";
        let frames = [first.as_slice(), skippable, legacy, last].concat();
        let mut decoder = Decoder::new(DecoderOptions::default())?;
        for max_read in [usize::MAX, 1] {
            let mut input = ShortReader {
                bytes: &frames,
                interrupted: false,
                max_read,
            };
            let mut output = ShortWriter::default();
            let stats = decompress_stream(&mut decoder, &mut input, &mut output, false)?;
            assert_eq!(output.bytes, b"firstframeZM");
            assert!(output.flushed);
            assert_eq!(stats.input_bytes, frames.len() as u64);
            assert_eq!(stats.output_bytes, output.bytes.len() as u64);
        }
        Ok(())
    }

    #[test]
    fn decompress_stream_copies_unrecognized_remainder_only_when_enabled() -> CliResult<()> {
        let frame = b"\x28\xb5\x2f\xfd\x20\x01\x09\0\0M";
        let raw = vec![b'X'; decode::RECOMMENDED_INPUT_SIZE + 1];
        let mut decoder = Decoder::new(DecoderOptions::default())?;
        for tail in [b"end".as_slice(), &raw] {
            let source = [frame.as_slice(), tail].concat();
            let mut output = Vec::new();
            let stats = decompress_stream(&mut decoder, &mut source.as_slice(), &mut output, true)?;
            assert_eq!(output, [b"M", tail].concat());
            assert_eq!(stats.input_bytes, source.len() as u64);
            assert_eq!(stats.output_bytes, output.len() as u64);
        }
        assert!(matches!(
            decompress_stream(&mut decoder, &mut raw.as_slice(), &mut Vec::new(), false),
            Err(CliError::Codec(CodecError::UnknownPrefix))
        ));
        Ok(())
    }

    #[test]
    fn decompress_stream_does_not_pass_through_invalid_frames() -> CliResult<()> {
        let mut decoder = Decoder::new(DecoderOptions::default())?;
        for mut source in [
            b"".as_slice(),
            b"\x28\xb5\x2f\xfd",
            b"\x27\xb5\x2f\xfd",
            b"\x5f\x2a\x4d\x18\x03\0\0\0.",
        ] {
            assert!(matches!(
                decompress_stream(&mut decoder, &mut source, &mut Vec::new(), true),
                Err(CliError::Codec(CodecError::WrongSourceSize))
            ));
        }
        let mut bad_checksum = b"\x28\xb5\x2f\xfd\x24\x01\x09\0\0M\0\0\0\0".as_slice();
        assert!(matches!(
            decompress_stream(&mut decoder, &mut bad_checksum, &mut Vec::new(), true),
            Err(CliError::Codec(CodecError::ChecksumMismatch))
        ));
        Ok(())
    }
}
