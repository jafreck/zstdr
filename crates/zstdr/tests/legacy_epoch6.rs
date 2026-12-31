#![forbid(unsafe_code)]

use zstdr::legacy::FrameSizeInfo;
#[cfg(any())]
use zstdr::wire;
use zstdr::{fse, CodecError, DecodeStatus, Result, StreamProgress};

// Keep pre-v0.5 reader coverage for inventory, outside ZSTD_LEGACY_SUPPORT=5.
#[cfg(any())]
use zstdr::legacy::{v01, v02, v03};
#[cfg(any())]
#[allow(dead_code)]
#[path = "../src/legacy/v04.rs"]
mod v04;
#[allow(dead_code)]
#[path = "../src/legacy/v05.rs"]
mod v05;

#[cfg(any())]
#[test]
fn v01_reset_discards_a_pending_payload_without_affecting_another_context() {
    let magic = [0xfd, 0x2f, 0xb5, 0x1e];
    let mut reset = v01::Dctx::new();
    let mut pending = v01::Dctx::new();
    let mut dst = *b"......";
    for context in [&mut reset, &mut pending] {
        assert_eq!(context.decompress_continue(&magic, &mut dst, 1), Ok(0));
        assert_eq!(
            context.decompress_continue(&[0x40, 0, 3], &mut dst, 1),
            Ok(0)
        );
    }

    reset.reset();
    assert_eq!(reset.next_src_size_to_decompress(), 4);
    assert_eq!(
        reset.decompress_continue(b"old", &mut dst, 1),
        Err(CodecError::WrongSourceSize)
    );
    assert_eq!(&dst, b"......");
    assert_eq!(pending.next_src_size_to_decompress(), 3);
    assert_eq!(pending.decompress_continue(b"old", &mut dst, 1), Ok(3));
    assert_eq!(&dst, b".old..");

    for (src, written, next) in [
        (magic.as_slice(), 0, 3),
        (&[0x40, 0, 2], 0, 2),
        (b"OK", 2, 3),
        (&[0xc0, 0, 0], 0, 0),
    ] {
        assert_eq!(reset.decompress_continue(src, &mut dst, 2), Ok(written));
        assert_eq!(reset.next_src_size_to_decompress(), next);
    }
    assert_eq!(&dst, b".oOK..");
}

#[cfg(any())]
type FrameDecoder = fn(&[u8], &mut [u8]) -> zstdr::Result<usize>;

#[cfg(any())]
#[test]
fn v02_through_v04_decode_huffman_lanes_with_a_shorter_fourth_lane() {
    const LANE: usize = 2048;
    const LITERALS: usize = 4 * LANE - 1;
    // Two one-bit symbols; the jump table gives the first three lane lengths.
    let mut huffman = vec![242, 1, 1, 1, 1, 1, 1];
    for byte in [0x00, 0xff, 0x00] {
        huffman.extend([byte; LANE / 8]);
        huffman.push(1);
    }
    huffman.extend([0xff; LANE / 8 - 1]);
    huffman.push(0xff); // High stop bit, then seven one-bits.

    let header = ((huffman.len() as u64) << 21) | ((LITERALS as u64) << 2);
    let mut block = header.to_le_bytes()[..5].to_vec();
    block.extend(&huffman);
    block.extend([0, 0, 0xa8, 0, 0, 0, 0, 1]); // No match sequences.
    let [high, low] = u16::try_from(block.len()).unwrap().to_be_bytes();

    let decoders: [(u8, FrameDecoder); 3] = [
        (0x22, v02::decompress),
        (0x23, v03::decompress_frame),
        (0x24, v04::decompress_frame),
    ];
    for (version, decompress) in decoders {
        let mut frame = vec![version, 0xb5, 0x2f, 0xfd];
        if version == 0x24 {
            frame.push(0); // v0.4 window descriptor.
        }
        frame.extend([0, high, low]);
        let first_lane_marker = frame.len() + 5 + 7 + LANE / 8;
        frame.extend(&block);
        frame.extend([0xc0, 0, 0]);

        let mut dst = vec![0xa5; LITERALS + 1];
        assert_eq!(decompress(&frame, &mut dst), Ok(LITERALS));
        for (lane, symbol) in dst[..LITERALS].chunks(LANE).zip([0, 1, 0, 1]) {
            assert!(lane.iter().all(|&value| value == symbol), "v{version:x}");
        }
        assert_eq!(dst[LITERALS], 0xa5);

        frame[first_lane_marker] = 2; // The first lane has one extra data bit.
        assert_eq!(
            decompress(&frame, &mut dst),
            Err(CodecError::CorruptionDetected),
            "v{version:x}"
        );
    }
}

#[test]
fn v05_raw_block_uses_the_high_size_bits_and_checks_output_capacity() {
    let mut context = v05::DecoderContext::new();
    let header = [0x25, 0xb5, 0x2f, 0xfd, 0];
    let block_header = [0x41, 0, 1];
    let mut payload = vec![b'x'; 65_537];
    payload[65_536] = b'y';
    let mut dst = vec![0xa5; payload.len() + 1];

    for capacity in [payload.len() - 1, dst.len()] {
        context.decompress_begin();
        assert_eq!(context.next_src_size(), header.len());
        assert_eq!(context.decompress_continue(&header, &mut [], true), Ok(0));
        assert_eq!(
            context.decompress_continue(&block_header, &mut [], true),
            Ok(0)
        );
        assert_eq!(context.next_src_size(), payload.len());
        let decoded = context.decompress_continue(&payload, &mut dst[..capacity], true);
        if capacity < payload.len() {
            assert_eq!(decoded, Err(CodecError::DestinationTooSmall));
            assert!(dst.iter().all(|&byte| byte == 0xa5));
        } else {
            assert_eq!(decoded, Ok(payload.len()));
            assert_eq!(&dst[..payload.len()], &payload);
            assert_eq!(dst[payload.len()], 0xa5);
            assert_eq!(
                context.decompress_continue(&[0xc0, 0, 0], &mut [], true),
                Ok(0)
            );
            assert_eq!(context.next_src_size(), 0);
        }
    }
    context.free();
}
