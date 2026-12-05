use std::sync::Arc;

use zstd_codec::decode::frame_compressed_size;
use zstd_codec::{
    compress, compress_bound, decompress, CodecError, CompressionDictionary, DecodeStatus, Decoder,
    DecompressionDictionary, DictionaryContentType, EncodeStatus, Encoder, EncoderOptions,
    EndDirective, FrameParameters, Result,
};

fn one_shot_frame(src: &[u8]) -> Result<Vec<u8>> {
    let mut frame = vec![0; compress_bound(src.len())?];
    let written = compress(src, &mut frame, 1)?;
    frame.truncate(written);
    Ok(frame)
}

fn encode_incrementally(encoder: &mut Encoder, src: &[u8]) -> Result<Vec<u8>> {
    let bound = compress_bound(src.len())?;
    let mut frame = Vec::new();
    for (i, chunk) in src.chunks(997).enumerate() {
        let mut unread = chunk;
        let mut out = [0; 31];
        while !unread.is_empty() {
            let size = [1, 7, 31][i % 3];
            let step = encoder.encode_step(unread, &mut out[..size], EndDirective::Continue)?;
            assert!(matches!(step.status, EncodeStatus::Pending { .. }));
            assert!(step.consumed != 0 || step.produced != 0, "encoder stalled");
            unread = &unread[step.consumed..];
            frame.extend_from_slice(&out[..step.produced]);
            assert!(frame.len() <= bound);
        }
    }

    let mut out = [0; 1];
    for retries in 0..=bound {
        let step = encoder.encode_step(&[], &mut out, EndDirective::End)?;
        assert_eq!(step.consumed, 0);
        frame.extend_from_slice(&out[..step.produced]);
        assert!(frame.len() <= bound);
        match step.status {
            EncodeStatus::FrameFinished => {
                assert!(retries > 0, "one-byte output never exercised a pending End");
                assert_eq!(frame_compressed_size(&frame)?, frame.len());
                return Ok(frame);
            }
            EncodeStatus::Pending { remaining } => {
                assert!(
                    remaining > 0,
                    "End yielded without reporting pending output"
                );
                assert_eq!(step.produced, out.len(), "End did not fill available space");
            }
            EncodeStatus::Flushed => panic!("End reported a flush instead of frame completion"),
        }
    }
    panic!("encoder never finished");
}

// Keep offering the unread part of each slice. At EOF, allow the decoder to
// drain buffered output before deciding whether it needs more input.
fn decode_until_boundary_or_eof(
    decoder: &mut Decoder,
    input: &[u8],
    input_chunk: usize,
    output_limit: usize,
) -> Result<(usize, Vec<u8>, DecodeStatus)> {
    let mut pos = 0;
    let mut end = 0;
    let mut decoded = Vec::new();
    let mut sizes = [1, 53, 211].into_iter().cycle();
    let mut out = [0; 211];
    loop {
        if pos == end {
            end = (pos + input_chunk).min(input.len());
        }
        let step = decoder.decode_step(&input[pos..end], &mut out[..sizes.next().unwrap()])?;
        assert!(step.consumed <= end - pos);
        pos += step.consumed;
        decoded.extend_from_slice(&out[..step.produced]);
        assert!(decoded.len() <= output_limit);
        match step.status {
            DecodeStatus::FrameFinished => return Ok((pos, decoded, step.status)),
            DecodeStatus::InProgress { next_input_hint } => assert!(next_input_hint > 0),
        }
        if step.consumed == 0 && step.produced == 0 {
            assert_eq!(pos, input.len(), "decoder stalled before EOF");
            return Ok((pos, decoded, step.status));
        }
    }
}

#[test]
fn one_shot_and_incremental_interoperate_for_empty_and_multiblock_inputs() -> Result<()> {
    let payload: Vec<u8> = (0..300_000).map(|i| (i / 4093 + i % 251) as u8).collect();
    for src in [&[][..], payload.as_slice()] {
        let frame = one_shot_frame(src)?;
        let mut decoder = Decoder::new(Default::default())?;
        let (consumed, decoded, status) =
            decode_until_boundary_or_eof(&mut decoder, &frame, 3, src.len())?;
        assert_eq!(status, DecodeStatus::FrameFinished);
        assert_eq!(consumed, frame.len());
        assert_eq!(decoded, src);

        let mut encoder = Encoder::new(Default::default())?;
        let frame = encode_incrementally(&mut encoder, src)?;
        let mut decoded = vec![0; src.len()];
        assert_eq!(decompress(&frame, &mut decoded)?, src.len());
        assert_eq!(decoded, src);
    }
    Ok(())
}

#[test]
fn incremental_decoder_preserves_unread_bytes_at_each_frame_boundary() -> Result<()> {
    let first = b"first frame".repeat(80);
    let second = b"distinct second frame".repeat(40);
    let mut frames = one_shot_frame(&first)?;
    let boundary = frames.len();
    frames.extend(one_shot_frame(&second)?);

    let mut decoder = Decoder::new(Default::default())?;
    let (consumed, decoded, status) =
        decode_until_boundary_or_eof(&mut decoder, &frames, frames.len(), first.len())?;
    assert_eq!(status, DecodeStatus::FrameFinished);
    assert_eq!(consumed, boundary);
    assert_eq!(decoded, first);

    let unread = &frames[consumed..];
    let (consumed, decoded, status) =
        decode_until_boundary_or_eof(&mut decoder, unread, unread.len(), second.len())?;
    assert_eq!(status, DecodeStatus::FrameFinished);
    assert_eq!(consumed, unread.len());
    assert_eq!(decoded, second);
    Ok(())
}

#[test]
fn one_shot_short_destinations_return_the_typed_error() -> Result<()> {
    let src = b"not enough destination space";
    let frame = one_shot_frame(src)?;
    let mut compressed = vec![0; frame.len() - 1];
    let mut decoded = vec![0; src.len() - 1];
    assert_eq!(
        compress(src, &mut compressed, 1),
        Err(CodecError::DestinationTooSmall)
    );
    assert_eq!(
        decompress(&frame, &mut decoded),
        Err(CodecError::DestinationTooSmall)
    );
    Ok(())
}

#[test]
fn truncated_checksum_leaves_incremental_decode_unfinished_at_eof() -> Result<()> {
    let src = b"all payload bytes can arrive before the checksum".repeat(20);
    let mut encoder = Encoder::new(EncoderOptions {
        frame: FrameParameters {
            write_checksum: true,
            ..Default::default()
        },
        ..Default::default()
    })?;
    let mut frame = vec![0; compress_bound(src.len())?];
    let written = encoder.compress(&src, &mut frame)?;
    let truncated = &frame[..written - 1];
    let mut decoder = Decoder::new(Default::default())?;
    let (consumed, decoded, status) =
        decode_until_boundary_or_eof(&mut decoder, truncated, 2, src.len())?;
    assert_eq!(consumed, truncated.len());
    assert_eq!(decoded, src);
    assert!(matches!(status, DecodeStatus::InProgress { .. }));

    let mut out = [0; 1];
    let step = decoder.decode_step(&frame[written - 1..written], &mut out)?;
    assert_eq!(step.status, DecodeStatus::FrameFinished);
    assert_eq!((step.consumed, step.produced), (1, 0));
    Ok(())
}

#[test]
fn prepared_dictionary_bridges_incremental_encode_and_one_shot_decode() -> Result<()> {
    let mut state = 0x1234_5678u32;
    let history: Arc<[u8]> = (0..4096)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    let src = &history[2048..];
    let kind = DictionaryContentType::Raw;
    let cdict = CompressionDictionary::new(history.clone(), kind, 1)?;
    let ddict = DecompressionDictionary::new(history.clone(), kind)?;
    let mut encoder = Encoder::new(Default::default())?;
    encoder.set_dictionary(Some(Arc::new(cdict)))?;
    let frame = encode_incrementally(&mut encoder, src)?;

    let mut decoded = vec![0; src.len()];
    assert!(decompress(&frame, &mut decoded).is_err());
    let mut decoder = Decoder::new(Default::default())?;
    decoder.set_dictionary(Some(Arc::new(ddict)))?;
    assert_eq!(decoder.decompress(&frame, &mut decoded)?, src.len());
    assert_eq!(decoded, src);
    Ok(())
}
