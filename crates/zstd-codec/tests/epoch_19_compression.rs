use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use zstd_codec::compat::{
    compress_continue, compress_continue_stable, compress_end, compress_flush, compress_init,
    compress_init_advanced,
};
use zstd_codec::decode::frame_content_size;
use zstd_codec::encode::{
    merge_block_delimiters, parameters_for_level, BlockDelimiters, EncoderAllocation,
    EncoderAllocator, EncoderParameter, StableInputBuffer,
};
use zstd_codec::{
    compress_bound, decompress, CodecError, Decoder, DecoderOptions, EncodeStatus, Encoder,
    EncoderOptions, EndDirective, Result, Sequence, StreamProgress,
};

fn assert_round_trip(frame: &[u8], expected: &[u8]) -> Result<()> {
    let mut decoded = vec![0; expected.len()];
    assert_eq!(decompress(frame, &mut decoded)?, expected.len());
    assert_eq!(decoded, expected);
    Ok(())
}

fn sequence(offset: u32, literal_length: u32, match_length: u32) -> Sequence {
    Sequence {
        offset,
        literal_length,
        match_length,
        repeat: None,
    }
}

#[test]
fn fixed_stream_cursors_preserve_prefix_and_reject_invalid_positions() -> Result<()> {
    let src: Arc<[u8]> = Arc::from(&b"skip:payload:ignore"[..]);
    let mut encoder = Encoder::create_cstream()?;
    let mut frame = vec![0xa5; compress_bound(src.len())?];
    let mut input = 5..12;
    let mut output = frame.len() + 1;
    assert_eq!(
        encoder.compress_stream2_simple_args(
            &src,
            &mut input,
            &mut frame,
            &mut output,
            EndDirective::End,
        ),
        Err(CodecError::DestinationTooSmall)
    );
    assert_eq!(input, 5..12);
    assert_eq!(output, frame.len() + 1);

    output = 3;
    let mut invalid = 5..src.len() + 1;
    assert_eq!(
        encoder.compress_stream2_simple_args(
            &src,
            &mut invalid,
            &mut frame,
            &mut output,
            EndDirective::End,
        ),
        Err(CodecError::WrongSourceSize)
    );
    assert_eq!(invalid.start, 5);
    assert_eq!(output, 3);

    assert_eq!(
        encoder.compress_stream2_simple_args(
            &src,
            &mut input,
            &mut frame,
            &mut output,
            EndDirective::End,
        )?,
        EncodeStatus::FrameFinished
    );
    assert_eq!(input, 12..12);
    assert_eq!(&frame[..3], &[0xa5; 3]);
    assert_round_trip(&frame[3..output], b"payload")
}

#[test]
fn one_shot_discards_unfinished_session_and_recovers_after_short_output() -> Result<()> {
    let src = b"fresh frame".repeat(80);
    let mut encoder = Encoder::create_cstream()?;
    let old = b"previous unfinished frame";
    let accepted = encoder.encode_step(old, &mut [], EndDirective::Continue)?;
    assert_eq!((accepted.consumed, accepted.produced), (old.len(), 0));
    assert_eq!(
        encoder.compress(&src, &mut []),
        Err(CodecError::DestinationTooSmall)
    );
    let mut frame = vec![0; compress_bound(src.len())?];
    let written = encoder.compress(&src, &mut frame)?;
    assert_eq!(
        frame_content_size(&frame[..written])?,
        Some(src.len() as u64)
    );
    assert_round_trip(&frame[..written], &src)
}

#[test]
fn generated_sequences_encode_multiple_blocks_with_or_without_delimiters() -> Result<()> {
    let src = b"abcdEFGH".repeat(18_000);
    let mut generator = Encoder::create_cstream()?;
    generator.set_parameter(EncoderParameter::TargetCompressedBlockSize, 1024)?;
    assert_eq!(
        generator.generate_sequences(&src),
        Err(CodecError::UnsupportedParameter)
    );
    generator.set_parameter(EncoderParameter::TargetCompressedBlockSize, 0)?;
    let mut sequences = generator.generate_sequences(&src)?;
    let delimiter = |seq: &Sequence| seq.offset == 0 && seq.match_length == 0;
    assert!(sequences.iter().filter(|seq| delimiter(seq)).count() >= 2);
    assert!(sequences.iter().any(|seq| seq.match_length != 0));
    assert_eq!(
        sequences
            .iter()
            .map(|seq| seq.literal_length as usize + seq.match_length as usize)
            .sum::<usize>(),
        src.len()
    );

    let mut frame = vec![0; compress_bound(src.len())?];
    for mode in [BlockDelimiters::Explicit, BlockDelimiters::Implicit] {
        if mode == BlockDelimiters::Implicit {
            let count = merge_block_delimiters(&mut sequences);
            sequences.truncate(count);
            assert!(!sequences.iter().any(delimiter));
        }
        let mut encoder = Encoder::new(EncoderOptions {
            block_delimiters: mode,
            ..EncoderOptions::default()
        })?;
        let written = encoder.compress_sequences(&src, &sequences, &mut frame)?;
        assert!(written < src.len() / 4);
        assert_round_trip(&frame[..written], &src)?;
    }
    Ok(())
}

#[test]
fn merging_consecutive_delimiters_carries_only_literals_before_a_match() {
    let mut sequences = [
        sequence(0, 3, 0),
        sequence(0, 2, 0),
        sequence(5, 1, 8),
        sequence(0, 7, 0),
    ];
    let count = merge_block_delimiters(&mut sequences);
    assert_eq!(&sequences[..count], &[sequence(5, 6, 8)]);
    assert_eq!(merge_block_delimiters(&mut [sequence(0, 7, 0)]), 0);
}

#[test]
fn literals_only_sequences_require_explicit_blocks_and_exact_input_totals() -> Result<()> {
    let literals = b"abcd";
    let src = literals.repeat(256);
    let sequences = [sequence(4, 4, 1020), Sequence::default()];
    let mut frame = vec![0; compress_bound(src.len())?];

    let mut implicit = Encoder::create_cstream()?;
    assert_eq!(
        implicit.compress_sequences_and_literals(&sequences, literals, src.len(), &mut frame),
        Err(CodecError::UnsupportedFrameParameter)
    );
    let explicit = EncoderOptions {
        block_delimiters: BlockDelimiters::Explicit,
        ..EncoderOptions::default()
    };
    let mut encoder = Encoder::new(explicit)?;
    for (sequences, literals, size) in [
        (&sequences[..1], &literals[..], src.len()),
        (&sequences[..], &literals[..3], src.len()),
        (&sequences[..], &literals[..], src.len() + 1),
    ] {
        assert_eq!(
            encoder.compress_sequences_and_literals(sequences, literals, size, &mut frame),
            Err(CodecError::InvalidExternalSequences)
        );
    }
    assert_eq!(
        encoder.compress_sequences(&src, &sequences[..1], &mut frame),
        Err(CodecError::InvalidExternalSequences)
    );

    let written =
        encoder.compress_sequences_and_literals(&sequences, literals, src.len(), &mut frame)?;
    assert!(written < src.len() / 4);
    assert_round_trip(&frame[..written], &src)
}

#[test]
fn advanced_one_shot_honors_frame_flags_and_validates_parameters() -> Result<()> {
    let src = b"advanced one-shot frame".repeat(64);
    let mut encoder = Encoder::create_cstream()?;
    let mut frame = vec![0; compress_bound(src.len())?];
    let mut params = parameters_for_level(3, Some(src.len() as u64), 0);
    params.frame.write_content_size = false;
    params.frame.write_checksum = true;
    let written = encoder.compress_advanced(&src, &mut frame, &[], params)?;
    assert_eq!(frame_content_size(&frame[..written])?, None);
    assert_round_trip(&frame[..written], &src)?;
    frame[written - 1] ^= 1;
    assert_eq!(
        decompress(&frame[..written], &mut vec![0; src.len()]),
        Err(CodecError::ChecksumMismatch)
    );

    params.compression.window_log = 0;
    assert_eq!(
        encoder.compress_advanced(&src, &mut frame, &[], params),
        Err(CodecError::ParameterOutOfBounds)
    );
    Ok(())
}

#[test]
fn compat_stable_flush_keeps_frame_open_and_end_drains_in_small_steps() -> Result<()> {
    let first = b"first segment";
    let second = b" and later input";
    let expected = [first.as_slice(), second.as_slice()].concat();
    let buffer = StableInputBuffer::default();
    let mut input = 0..buffer.append(first)?;
    let mut encoder = Encoder::create_cstream()?;
    compress_init(&mut encoder, 3, None)?;
    encoder.set_parameter(EncoderParameter::StableInput, 1)?;
    let step = compress_continue_stable(&mut encoder, &buffer, &mut input, &mut []);
    assert_eq!((step.consumed, step.produced), (first.len(), 0));
    assert_eq!(step.status?, 0);

    input.end = buffer.append(second)?;
    let mut frame = Vec::new();
    type Finalize = fn(&mut Encoder, &mut [u8]) -> StreamProgress<Result<usize>>;
    for (finalize, is_flush) in [
        (compress_flush as Finalize, true),
        (compress_end as Finalize, false),
    ] {
        let bound = compress_bound(expected.len())?;
        for attempt in 0..bound {
            let mut out = [0; 1];
            let step = finalize(&mut encoder, &mut out);
            if is_flush {
                assert_eq!(step.consumed, 0);
            }
            frame.extend_from_slice(&out[..step.produced]);
            if step.status? == 0 {
                assert!(step.produced > 0);
                break;
            }
            assert_eq!(step.produced, 1);
            assert!(attempt + 1 < bound, "frame did not drain");
        }
        if is_flush {
            let step = compress_continue_stable(&mut encoder, &buffer, &mut input, &mut []);
            step.status?;
            assert_eq!(step.consumed, second.len());
        }
    }
    assert_round_trip(&frame, &expected)
}

#[test]
fn compat_advanced_init_enforces_pledge_and_can_restart_after_error() -> Result<()> {
    let src = b"buffered pledge";
    let mut encoder = Encoder::create_cstream()?;
    let mut frame = vec![0; compress_bound(src.len())?];
    let params = parameters_for_level(3, None, 0);
    for (pledge, expected) in [
        (src.len() as u64 + 1, Err(CodecError::WrongSourceSize)),
        (src.len() as u64, Ok(0)),
    ] {
        compress_init_advanced(&mut encoder, params, pledge, None)?;
        let continued = compress_continue(&mut encoder, src, &mut []);
        continued.status?;
        assert_eq!((continued.consumed, continued.produced), (src.len(), 0));
        let end = compress_end(&mut encoder, &mut frame);
        assert_eq!(end.status, expected);
        if expected.is_ok() {
            assert_round_trip(&frame[..end.produced], src)?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct CountingAllocator {
    live: AtomicUsize,
}

impl EncoderAllocator for CountingAllocator {
    fn allocate(&self, size: usize) -> Result<(EncoderAllocation<'static>, usize)> {
        self.live.fetch_add(1, Ordering::Relaxed);
        Ok((EncoderAllocation::Owned(vec![0; size]), 0))
    }

    fn release(&self, _: EncoderAllocation<'static>) {
        assert!(self.live.fetch_sub(1, Ordering::Relaxed) > 0);
    }
}

#[test]
fn compat_dictionary_init_and_reinit_release_custom_context_storage() -> Result<()> {
    let mut state = 0x84f5_41c9u32;
    let dictionary: Arc<[u8]> = (0..4096)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect::<Vec<_>>()
        .into();
    let src = &dictionary[2048..];
    let allocator = Arc::new(CountingAllocator::default());
    let mut encoder = Encoder::create_cstream_advanced(Arc::clone(&allocator))?;
    assert!(allocator.live.load(Ordering::Relaxed) > 0);

    let mut frame = vec![0; compress_bound(src.len())?];
    for dict in [Some(Arc::clone(&dictionary)), None] {
        compress_init(&mut encoder, 3, dict.clone())?;
        let continued = compress_continue(&mut encoder, src, &mut frame);
        continued.status?;
        assert_eq!(continued.consumed, src.len());
        let end = compress_end(&mut encoder, &mut frame[continued.produced..]);
        assert_eq!(end.status?, 0);
        let frame = &frame[..continued.produced + end.produced];
        if dict.is_some() {
            let mut decoded = vec![0; src.len()];
            assert!(decompress(frame, &mut decoded).is_err());
            let mut decoder = Decoder::new(DecoderOptions::default())?;
            assert_eq!(
                decoder.decompress_using_dict(frame, &mut decoded, dict)?,
                src.len()
            );
            assert_eq!(decoded, src);
        } else {
            assert_round_trip(frame, src)?;
        }
    }
    encoder.free_cstream();
    assert_eq!(allocator.live.load(Ordering::Relaxed), 0);
    Ok(())
}
