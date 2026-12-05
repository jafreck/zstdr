#![forbid(unsafe_code)]

use zstd_core::{CodecError, DecodeStatus};
use zstd_legacy::{
    decompress_frame, detect_version, frame_compressed_size, frame_content_size, frame_size_info,
    FrameSizeInfo, LegacyDecoder, LegacyVersion,
};

const CASES: [(LegacyVersion, &[u8], Option<u64>); 3] = [
    (LegacyVersion::V05, b"\x25\xb5\x2f\xfd\0", None),
    (LegacyVersion::V06, b"\x26\xb5\x2f\xfd\x40\x06", Some(6)),
    (LegacyVersion::V07, b"\x27\xb5\x2f\xfd\x20\x06", Some(6)),
];

fn stored_frame(header: &[u8]) -> Vec<u8> {
    let mut frame = header.to_vec();
    frame.extend_from_slice(b"\x40\0\x02ab\x40\0\x04Cdef\xc0\0\0");
    frame
}

#[test]
fn probes_supported_versions_and_header_sizes_without_block_data() {
    for (version, header, size) in CASES {
        assert_eq!(detect_version(&header[..4]), Some(version));
        assert_eq!(frame_content_size(header), Ok(size), "{version:?}");

        for end in 0..header.len() {
            if end < 4 {
                assert_eq!(detect_version(&header[..end]), None);
            }
            assert_eq!(
                frame_content_size(&header[..end]),
                Err(CodecError::WrongSourceSize),
                "{version:?} at {end} bytes"
            );
        }
    }

    for magic in [
        b"\x24\xb5\x2f\xfd",
        b"\x28\xb5\x2f\xfd",
        b"\x50\x2a\x4d\x18",
        b"\xfd\x2f\xb5\x25",
    ] {
        assert_eq!(detect_version(magic), None);
        assert_eq!(frame_content_size(magic), Err(CodecError::UnknownPrefix));
        assert_eq!(frame_size_info(magic), Err(CodecError::UnknownPrefix));
        assert_eq!(frame_compressed_size(magic), Err(CodecError::UnknownPrefix));
        assert_eq!(
            decompress_frame(magic, &mut [], None),
            Err(CodecError::UnknownPrefix)
        );
    }

    for (unknown, zero) in [
        (
            b"\x26\xb5\x2f\xfd\0".as_slice(),
            b"\x26\xb5\x2f\xfd\x40\0".as_slice(),
        ),
        (
            b"\x27\xb5\x2f\xfd\0\0".as_slice(),
            b"\x27\xb5\x2f\xfd\x20\0".as_slice(),
        ),
    ] {
        assert_eq!(frame_content_size(unknown), Ok(None));
        assert_eq!(frame_content_size(zero), Ok(Some(0)));
    }
}

#[test]
fn scans_the_first_frame_but_one_shot_decoding_requires_its_exact_extent() {
    for (version, header, _) in CASES {
        let frame = stored_frame(header);
        let concatenated = [frame.as_slice(), frame.as_slice()].concat();
        assert_eq!(
            frame_size_info(&concatenated),
            Ok(FrameSizeInfo {
                compressed_size: frame.len(),
                decompressed_bound: 2 * 128 * 1024,
                block_count: 2,
            }),
            "{version:?}"
        );
        assert_eq!(frame_compressed_size(&concatenated), Ok(frame.len()));

        let mut dst = *b".......";
        assert_eq!(decompress_frame(&frame, &mut dst, None), Ok(6));
        assert_eq!(&dst, b"abCdef.");
        assert_eq!(
            decompress_frame(&frame, &mut dst[..5], None),
            Err(CodecError::DestinationTooSmall),
            "{version:?}"
        );
        let truncated = &frame[..frame.len() - 1];
        assert_eq!(frame_size_info(truncated), Err(CodecError::WrongSourceSize));
        assert_eq!(
            frame_compressed_size(truncated),
            Err(CodecError::WrongSourceSize)
        );
        for wrong_extent in [truncated, concatenated.as_slice()] {
            assert_eq!(
                decompress_frame(wrong_extent, &mut dst, None),
                Err(CodecError::WrongSourceSize),
                "{version:?}"
            );
        }
    }
}

#[test]
fn streaming_drains_output_without_consuming_the_next_frame() {
    let mut decoder = LegacyDecoder::new(LegacyVersion::V05, None).unwrap();
    for (version, header, _) in CASES {
        let frame = stored_frame(header);
        let concatenated = [frame.as_slice(), frame.as_slice()].concat();
        // Reset once after switching versions, then again with a header in flight.
        decoder.reset(version, None).unwrap();
        assert_eq!(
            decoder.decode_step(&frame[..1], &mut []).unwrap().consumed,
            1
        );
        decoder.reset(version, None).unwrap();

        let first = decoder.decode_step(&frame[..2], &mut []).unwrap();
        assert_eq!((first.consumed, first.produced), (2, 0), "{version:?}");
        assert!(matches!(first.status, DecodeStatus::InProgress { .. }));

        let mut consumed = first.consumed;
        let mut output = Vec::new();
        let mut finished = false;
        for _ in 0..=frame.len() {
            let mut dst = [0];
            let step = decoder
                .decode_step(&concatenated[consumed..], &mut dst)
                .unwrap();
            consumed += step.consumed;
            output.extend_from_slice(&dst[..step.produced]);
            assert!(consumed <= frame.len(), "{version:?} read the next frame");
            if step.status == DecodeStatus::FrameFinished {
                finished = true;
                break;
            }
            assert_ne!((step.consumed, step.produced), (0, 0), "{version:?}");
        }
        assert!(finished, "{version:?} did not finish");
        assert_eq!(consumed, frame.len(), "{version:?}");
        assert_eq!(output, b"abCdef", "{version:?}");
    }
}
