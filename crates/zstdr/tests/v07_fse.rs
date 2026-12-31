#![forbid(unsafe_code)]

use zstdr::legacy::FrameSizeInfo;
use zstdr::{common, fse, huffman, wire, xxhash, CodecError, DecodeStatus, Result, StreamProgress};

// Keep the v0.7 entropy helpers private, as in the v0.6 tests.
#[allow(dead_code)]
mod v07 {
    include!("../src/legacy/v07.rs");

    #[test]
    fn non_single_segment_header_keeps_window_and_wide_content_size_independent() {
        let size = 0x1_0000_0123u64;
        let mut header = vec![0x27, 0xb5, 0x2f, 0xfd, 0xc2, 0x13, 0x34, 0x12];
        header.extend(size.to_le_bytes());

        assert!(matches!(
            get_frame_params(&header[..15]),
            Ok(HeaderProbe::NeedMore { required: 16 })
        ));
        assert!(matches!(
            get_frame_params(&header),
            Ok(HeaderProbe::Complete(FrameHeader::Standard {
                content_size: Some(0x1_0000_0123),
                window_size: 5632,
                dictionary_id: 0x1234,
                header_size: 16,
                checksum: false,
                ..
            }))
        ));
        assert_eq!(get_decompressed_size(&header), size);

        header[4] |= 0x08; // Reserved descriptor bit.
        assert!(matches!(
            get_frame_params(&header),
            Err(CodecError::UnsupportedFrameParameter)
        ));
        assert_eq!(get_decompressed_size(&header), 0);
    }

    #[test]
    fn normalized_counts_read_zero_runs_without_consuming_the_payload() {
        // Log 5, five absent symbols, then all 32 slots assigned to symbol 5.
        let src = [0x10, 0xee, 0x07, 0xa5];
        let (counts, header_size) = fse_read_ncount(&src, 5).unwrap();
        assert_eq!(header_size, 3);
        assert_eq!(counts.table_log, 5);
        assert_eq!(counts.counts, [0, 0, 0, 0, 0, 32]);
        assert_eq!(
            fse_read_ncount(&src, 4).err(),
            Some(CodecError::MaxSymbolValueTooSmall)
        );
        assert_eq!(
            fse_read_ncount(&[0x0b, 0, 0, 0], u8::MAX).err(),
            Some(CodecError::TableLogTooLarge)
        );
    }

    #[test]
    fn fast_fse_decodes_low_probability_symbols_across_word_boundaries() {
        let table = FseDecodeTable::from_counts(&NormalizedCounts {
            table_log: 5,
            counts: vec![-1; 32],
        })
        .unwrap();
        // Each five-byte A5 group reads as eight five-bit states. Low-probability
        // symbols occupy the table in reverse order, so state 20 emits symbol 11.
        let mut src = [0xa5; 16];
        src[15] = 1;
        let mut dst = [0xff; 25];
        let expected = [11, 9, 13, 5, 20, 22, 18, 26].repeat(3);

        assert_eq!(table.decode_payload(&src, &mut dst), Ok(expected.len()));
        assert_eq!(&dst[..expected.len()], expected.as_slice());
        assert_eq!(dst[expected.len()], 0xff);
        assert_eq!(
            table.decode_payload(&src, &mut dst[..expected.len() - 1]),
            Err(CodecError::DestinationTooSmall)
        );
    }

    #[test]
    fn reverse_bitstream_reads_across_words_and_stops_at_the_marker() {
        let input = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0b1101];
        let mut bits = BitStream::new(&input).unwrap();
        assert_eq!(bits.look_bits(3), 0b101);
        assert_eq!(bits.read_bits(0), 0);
        assert_eq!(bits.read_bits(3), 0b101);
        for &byte in input[..8].iter().rev() {
            assert_ne!(bits.reload(), BitStreamStatus::Overflow);
            assert_eq!(bits.read_bits_fast(8), usize::from(byte));
        }
        assert_eq!(bits.reload(), BitStreamStatus::Completed);
        assert!(bits.is_finished());
        bits.skip_bits(1);
        assert_eq!(bits.reload(), BitStreamStatus::Overflow);
    }
}
