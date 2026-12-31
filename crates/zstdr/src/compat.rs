//! ZBUFF calling conventions on the same Encoder and Decoder, not a separate
//! codec. Step results keep consumed/produced counts even on error; the numeric
//! success hint depends on the operation. Buffer size hints are in `encode` and `decode`.
//! Use [`Encoder::create_cstream`] or [`Encoder::create_cstream_advanced`] to
//! create the compression context; Rust drops it when ownership ends.
//! Use [`Decoder::new`] to create the decompression context, or
//! [`Decoder::with_workspace_limit`] to bound its streaming buffers. Rust
//! manages allocation and release without C allocator callbacks.
//! The decoder's recommended [input](crate::decode::RECOMMENDED_INPUT_SIZE)
//! and [output](crate::decode::RECOMMENDED_OUTPUT_SIZE) sizes are capacity hints.

use std::{ops::Range, sync::Arc};

use crate::decode::StableOutput;
use crate::encode::StableInputBuffer;
use crate::{
    DecodeStatus, Decoder, DictionaryContentType, Encoder, EndDirective, Parameters, Result,
    StreamProgress,
};

/// Resets the session, sets the level, and clears or replaces the dictionary.
pub fn compress_init(
    encoder: &mut Encoder,
    level: i32,
    dictionary: Option<Arc<[u8]>>,
) -> Result<()> {
    match dictionary.as_deref() {
        Some(bytes) => encoder.init_cstream_using_dict(bytes, level),
        None => encoder.init_cstream(level),
    }
}

/// A zero pledge means unknown. The Rust frame flags are positive: to port a
/// ZBUFF call literally, set `write_dictionary_id` to its `noDictIDFlag != 0`.
pub fn compress_init_advanced(
    encoder: &mut Encoder,
    parameters: Parameters,
    pledged_size: u64,
    dictionary: Option<Arc<[u8]>>,
) -> Result<()> {
    encoder.reset_cstream(Some(pledged_size))?;
    encoder.set_compression_parameters(parameters.compression)?;
    encoder.set_frame_parameters(parameters.frame)?;
    encoder.load_dictionary_copy(
        dictionary.as_deref().unwrap_or_default(),
        DictionaryContentType::Auto,
    )
}

/// The hint is the preferred next input length, not pending compressed output.
/// For an encoder configured with stable input, use [`compress_continue_stable`].
pub fn compress_continue(
    encoder: &mut Encoder,
    src: &[u8],
    dst: &mut [u8],
) -> StreamProgress<Result<usize>> {
    encoder.compress_stream(src, dst)
}

/// Continues compression with stable input and returns the preferred next input length.
/// Retain the same buffer and the updated `input.start`; extend `input.end` to
/// expose appended bytes. Progress counts describe only this call.
pub fn compress_continue_stable(
    encoder: &mut Encoder,
    src: &StableInputBuffer,
    input: &mut Range<usize>,
    dst: &mut [u8],
) -> StreamProgress<Result<usize>> {
    let start = input.start;
    let mut produced = 0;
    let status = encoder
        .compress_stream2_appendable_args(src, input, dst, &mut produced, EndDirective::Continue)
        .map(|_| encoder.compress_stream_input_hint());
    StreamProgress {
        consumed: input.start.saturating_sub(start),
        produced,
        status,
    }
}

/// Zero pending means flushed; the frame remains open.
pub fn compress_flush(encoder: &mut Encoder, dst: &mut [u8]) -> StreamProgress<Result<usize>> {
    encoder.flush_stream(dst)
}

/// Zero pending means that the frame end has been delivered.
pub fn compress_end(encoder: &mut Encoder, dst: &mut [u8]) -> StreamProgress<Result<usize>> {
    encoder.end_stream(dst)
}

/// Returns the initial input size hint, after replacing or clearing the dictionary.
pub fn decompress_init(decoder: &mut Decoder, dictionary: Option<Arc<[u8]>>) -> Result<usize> {
    match dictionary.as_deref() {
        Some(bytes) => decoder.init_stream_using_dict(bytes),
        None => decoder.init_stream(),
    }
}

/// Zero means one frame fully drained; positive values are hints, not output sizes.
/// For stable output, use [`decompress_continue_stable`].
pub fn decompress_continue(
    decoder: &mut Decoder,
    src: &[u8],
    dst: &mut [u8],
) -> StreamProgress<Result<usize>> {
    decompress_continue_with(|consumed, produced| {
        decoder.decode_step_simple_args(src, consumed, dst, produced)
    })
}

/// Continues decompression with stable output, returning the same hint and
/// per-call counts as [`decompress_continue`].
///
/// Like ZBUFF, each call starts both cursors at zero. Retain the same output
/// buffer while a frame is in progress. To resume an unfinished frame after
/// producing output, use [`Decoder::decode_step_stable_simple_args`] with the
/// previous output position.
pub fn decompress_continue_stable(
    decoder: &mut Decoder,
    src: &[u8],
    dst: &mut StableOutput<'_>,
) -> StreamProgress<Result<usize>> {
    decompress_continue_with(|consumed, produced| {
        decoder.decode_step_stable_simple_args(src, consumed, dst, produced)
    })
}

fn decompress_continue_with(
    step: impl FnOnce(&mut usize, &mut usize) -> Result<DecodeStatus>,
) -> StreamProgress<Result<usize>> {
    let (mut consumed, mut produced) = (0, 0);
    let status = step(&mut consumed, &mut produced).map(|status| match status {
        DecodeStatus::FrameFinished => 0,
        DecodeStatus::InProgress { next_input_hint } => next_input_hint,
    });
    StreamProgress {
        consumed,
        produced,
        status,
    }
}

/// Reports whether a buffered operation failed. A positive stream hint is not an error.
pub fn is_error<T>(result: &Result<T>) -> bool {
    result.is_err()
}

/// Returns the shared codec diagnostic, or the compatibility message for success.
pub fn get_error_name<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "No error detected",
        Err(error) => error.message(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::{decompress, frame_content_size, DecoderOptions, DecoderParameter};
    use crate::encode::{
        parameters_for_level, EncoderParameter, RECOMMENDED_INPUT_SIZE, RECOMMENDED_OUTPUT_SIZE,
    };
    use crate::CodecError;

    const RAW_FRAME: &[u8] = b"\x28\xb5\x2f\xfd\x20\x03\x19\0\0abc";

    #[test]
    fn decompress_continue_reports_frame_end_only_after_draining() -> Result<()> {
        let input = [RAW_FRAME, RAW_FRAME].concat();
        let mut decoder = Decoder::new(DecoderOptions::default())?;
        assert_eq!(decompress_init(&mut decoder, None)?, 5);

        let mut dst = [0; 3];
        let first = decompress_continue(&mut decoder, &input, &mut dst[..1]);
        assert_eq!(first.status?, 1);
        assert_eq!((first.consumed, first.produced), (RAW_FRAME.len() - 1, 1));

        let last = decompress_continue(&mut decoder, &input[first.consumed..], &mut dst[1..]);
        assert_eq!(last.status?, 0);
        assert_eq!((last.consumed, last.produced), (1, 2));
        assert_eq!(&dst, b"abc");
        Ok(())
    }

    #[test]
    fn decompress_continue_stable_stops_at_each_complete_frame() -> Result<()> {
        let input = [RAW_FRAME, RAW_FRAME].concat();
        let mut decoder = Decoder::new(DecoderOptions::default())?;
        decoder.set_parameter(DecoderParameter::StableOutput, 1)?;
        let mut storage = [0; 3];
        let mut dst = StableOutput::new(&mut storage);

        for src in [&input[..], &input[RAW_FRAME.len()..]] {
            let step = decompress_continue_stable(&mut decoder, src, &mut dst);
            assert_eq!(step.status?, 0);
            assert_eq!((step.consumed, step.produced), (RAW_FRAME.len(), 3));
            assert_eq!(dst.written(), b"abc");
        }
        Ok(())
    }

    #[test]
    fn decompress_continue_stable_reports_hints_and_preserves_error_progress() -> Result<()> {
        let mut decoder = Decoder::new(DecoderOptions::default())?;
        decoder.set_parameter(DecoderParameter::StableOutput, 1)?;
        let mut storage = [0; 3];
        let mut dst = StableOutput::new(&mut storage);

        let first = decompress_continue_stable(&mut decoder, &RAW_FRAME[..2], &mut dst);
        assert_eq!(first.status?, 7);
        assert_eq!((first.consumed, first.produced), (2, 0));

        let failed = decompress_continue_stable(&mut decoder, b"\0", &mut dst);
        assert_eq!(failed.status, Err(CodecError::UnknownPrefix));
        assert_eq!((failed.consumed, failed.produced), (1, 0));
        Ok(())
    }

    #[test]
    fn decompress_init_propagates_dictionary_failure_and_can_restart() -> Result<()> {
        let mut decoder = Decoder::new(DecoderOptions::default())?;
        let partial = decompress_continue(&mut decoder, b"\x28\xb5", &mut []);
        assert!(partial.status? > 0);
        assert_eq!(partial.consumed, 2);

        let corrupt = Arc::from(&b"\x37\xa4\x30\xec\x01\0\0\0\0"[..]);
        assert_eq!(
            decompress_init(&mut decoder, Some(corrupt)),
            Err(CodecError::AllocationFailed)
        );
        assert_eq!(decompress_init(&mut decoder, None)?, 5);
        let skip = b"\x50\x2a\x4d\x18\0\0\0\0";
        let step = decompress_continue(&mut decoder, skip, &mut []);
        assert_eq!(step.status?, 0);
        assert_eq!((step.consumed, step.produced), (skip.len(), 0));
        Ok(())
    }

    #[test]
    fn continue_hints_at_input_and_flush_leaves_the_frame_open() -> Result<()> {
        let src = b"buffered input";
        let mut encoder = Encoder::create_cstream()?;
        compress_init(&mut encoder, 3, None)?;

        let step = compress_continue(&mut encoder, src, &mut []);
        assert_eq!((step.consumed, step.produced), (src.len(), 0));
        assert_eq!(step.status?, RECOMMENDED_INPUT_SIZE - src.len());

        let pending = compress_flush(&mut encoder, &mut []).status?;
        assert!(pending > 0);
        let mut frame = vec![0; RECOMMENDED_OUTPUT_SIZE];
        let flushed = compress_flush(&mut encoder, &mut frame);
        assert_eq!(flushed.status?, 0);
        assert_eq!(flushed.produced, pending);

        let pending = compress_end(&mut encoder, &mut []).status?;
        assert!(pending > 0);
        let ended = compress_end(&mut encoder, &mut frame[flushed.produced..]);
        assert_eq!(ended.status?, 0);
        assert_eq!(ended.produced, pending);

        let mut decoded = vec![0; src.len()];
        let written = decompress(&frame[..flushed.produced + ended.produced], &mut decoded)?;
        assert_eq!(&decoded[..written], src);
        Ok(())
    }

    #[test]
    fn stable_continue_reports_input_hints_and_per_call_progress() -> Result<()> {
        let src = vec![b'x'; RECOMMENDED_INPUT_SIZE + 19];
        let buffer = StableInputBuffer::default();
        let mut input = 0..buffer.append(&src[..19])?;
        let mut encoder = Encoder::create_cstream()?;
        compress_init(&mut encoder, 3, None)?;
        encoder.set_parameter(EncoderParameter::StableInput, 1)?;

        let step = compress_continue_stable(&mut encoder, &buffer, &mut input, &mut []);
        assert_eq!(step.status?, 0);
        assert_eq!((step.consumed, step.produced), (19, 0));
        assert_eq!(input.start, input.end);

        input.end = buffer.append(&src[19..])?;
        let mut frame = vec![0; RECOMMENDED_OUTPUT_SIZE];
        let step = compress_continue_stable(&mut encoder, &buffer, &mut input, &mut frame);
        assert_eq!(step.status?, RECOMMENDED_INPUT_SIZE - 19);
        assert_eq!(step.consumed, src.len() - 19);
        assert!(step.produced > 0);
        assert_eq!(input.start, input.end);

        let mut wrong_cursor = input.start - 1..input.end;
        let failed = compress_continue_stable(&mut encoder, &buffer, &mut wrong_cursor, &mut []);
        assert_eq!(failed.status, Err(CodecError::StabilityConditionViolated));
        assert_eq!((failed.consumed, failed.produced), (0, 0));

        let end = compress_end(&mut encoder, &mut frame[step.produced..]);
        assert_eq!(end.status?, 0);
        let mut decoded = vec![0; src.len()];
        let written = decompress(&frame[..step.produced + end.produced], &mut decoded)?;
        assert_eq!(&decoded[..written], src);
        Ok(())
    }

    #[test]
    fn advanced_init_maps_zero_pledge_to_unknown_even_with_content_size_enabled() -> Result<()> {
        let src = b"pledged input";
        let mut encoder = Encoder::create_cstream()?;
        let mut params = parameters_for_level(3, None, 0);
        params.frame.write_content_size = true;
        let mut frame = vec![0; RECOMMENDED_OUTPUT_SIZE];

        for (pledge, expected_size) in [(0, None), (src.len() as u64, Some(src.len() as u64))] {
            compress_init_advanced(&mut encoder, params, pledge, None)?;
            let step = compress_continue(&mut encoder, src, &mut frame);
            step.status?;
            assert_eq!(step.consumed, src.len());
            let end = compress_end(&mut encoder, &mut frame[step.produced..]);
            assert_eq!(end.status?, 0);
            assert_eq!(
                frame_content_size(&frame[..step.produced + end.produced])?,
                expected_size
            );
        }
        Ok(())
    }
}
