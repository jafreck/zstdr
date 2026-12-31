#![forbid(unsafe_code)]

use zstdr::legacy::FrameSizeInfo;
use zstdr::{CodecError, DecodeStatus, Result, StreamProgress};

// Keep the legacy helpers private and the production module unchanged.
#[allow(dead_code)]
mod v06 {
    include!("../src/legacy/v06.rs");

    #[test]
    fn prepared_copy_retains_dictionary_history_after_the_original_is_freed() {
        let mut prepared = DecodeContext::new();
        prepared.decompress_begin_using_dict(Some(b"XY")).unwrap();
        let mut decoder = DecodeContext::new();
        decoder.copy_from_prepared(&prepared).unwrap();
        free_dctx(prepared);

        let header = [0x26, 0xb5, 0x2f, 0xfd, 0xc0];
        let size = 3u64.to_le_bytes();
        let block = [0x80, 1, 0x54, 0, 2, 0, 5]; // Offset two; no literal bytes.
        let mut dst = [0xa5; 20]; // v0.6 requires sequence-copy headroom.
        for (src, next, written) in [
            (header.as_slice(), 8, 0),
            (&size, 3, 0),
            (&[0, 0, 7], 7, 0),
            (&block, 3, 3),
            (&[0xc0, 0, 0], 0, 0),
        ] {
            assert_eq!(decoder.next_src_size_to_decompress(), src.len());
            assert_eq!(
                decoder.decompress_continue(&mut dst, src, true),
                Ok(written)
            );
            assert_eq!(decoder.next_src_size_to_decompress(), next);
        }
        assert_eq!(&dst[..3], b"XYX");
        assert_eq!(dst[19], 0xa5);

        decoder.decompress_begin();
        let frame = [header.as_slice(), &size, &[0, 0, 7], &block, &[0xc0, 0, 0]].concat();
        assert_eq!(
            decoder.decompress_dctx(&mut dst, &frame),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn memory_io_reads_unaligned_fields_in_the_requested_byte_order() {
        let bytes = [0xff, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xff];
        let field = &bytes[1..];
        assert_eq!(mem_read16(field), Ok(u16::from_ne_bytes([0x01, 0x23])));
        assert_eq!(
            mem_read32(field),
            Ok(u32::from_ne_bytes([0x01, 0x23, 0x45, 0x67]))
        );
        assert_eq!(
            mem_read64(field),
            Ok(u64::from_ne_bytes([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
            ]))
        );
        assert_eq!(mem_read_le16(field), Ok(0x2301));
        assert_eq!(mem_read_le32(field), Ok(0x6745_2301));
        assert_eq!(mem_read_le64(field), Ok(0xefcd_ab89_6745_2301));
        assert_eq!(mem_read16(&field[..1]), Err(CodecError::WrongSourceSize));
        assert_eq!(mem_read_le32(&field[..3]), Err(CodecError::WrongSourceSize));
        assert_eq!(mem_read_le64(&field[..7]), Err(CodecError::WrongSourceSize));
    }

    #[test]
    fn memory_io_writes_only_the_selected_field() {
        let mut bytes = [0xff; 4];
        assert_eq!(mem_write16(&mut bytes[1..], 0x1234), Ok(()));
        assert_eq!(&bytes[1..3], &0x1234u16.to_ne_bytes());
        assert_eq!(mem_write_le16(&mut bytes[1..], 0xabcd), Ok(()));
        assert_eq!(bytes, [0xff, 0xcd, 0xab, 0xff]);
        assert_eq!(
            mem_write_le16(&mut bytes[1..2], 0),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(bytes, [0xff, 0xcd, 0xab, 0xff]);
    }

    #[test]
    fn copies_preserve_bytes_beyond_the_logical_output() {
        let mut dst = [b'.'; 9];
        assert_eq!(copy8(&mut dst, b"abcdefghX"), Ok(()));
        assert_eq!(&dst, b"abcdefgh.");
        assert_eq!(wildcopy(&mut dst[6..], b"XYZ", 2), Ok(()));
        assert_eq!(&dst, b"abcdefXY.");
        assert_eq!(
            wildcopy(&mut dst, b"X", 2),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(
            copy8(&mut dst[..7], b"abcdefgh"),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(&dst, b"abcdefXY.");

        let mut history = *b"ab......!";
        assert_eq!(wildcopy_match(&mut history, 2, 2, 6), Ok(()));
        assert_eq!(&history, b"abababab!");
        assert_eq!(
            wildcopy_match(&mut history, 2, 0, 1),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn bitstream_refills_and_reads_in_reverse_order() {
        let mut src = [0; size_of::<usize>() + 3];
        let (marker, payload) = src.split_last_mut().unwrap();
        *marker = 1;
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte = 0x80 + index as u8;
        }

        let mut bits = BitStream::new(&src).unwrap();
        assert_eq!(bits.reload(), BitStreamStatus::Unfinished);
        assert_eq!(bits.read_bits(0), 0);
        for expected in src[..src.len() - 1].iter().rev() {
            assert_ne!(bits.reload(), BitStreamStatus::Overflow);
            assert_eq!(bits.read_bits_fast(8), usize::from(*expected));
        }
        assert_eq!(bits.reload(), BitStreamStatus::Completed);
        assert!(bits.is_finished());
        bits.skip_bits(1);
        assert_eq!(bits.reload(), BitStreamStatus::Overflow);
    }

    #[test]
    fn bitstream_requires_a_nonzero_end_marker() {
        assert_eq!(
            BitStream::new(&[]).unwrap_err(),
            CodecError::WrongSourceSize
        );
        assert_eq!(BitStream::new(&[0x01, 0]).unwrap_err(), CodecError::Generic);
        let mut bits = BitStream::new(&[0b11_0101]).unwrap();
        assert_eq!(bits.reload(), BitStreamStatus::EndOfBuffer);
        assert_eq!(bits.look_bits(3), 0b101);
        assert_eq!(bits.read_bits(3), 0b101);
        assert_eq!(bits.read_bits(2), 0b01);
        assert!(bits.is_finished());
    }

    #[test]
    fn fse_decodes_normalized_counts_and_two_initial_states() {
        // Log 5, counts [16, 16], followed by an end marker and states 0 and 16.
        let src = [0x10, 0x3f, 0x10, 0x04];
        let (counts, log, header_size) = read_fse_normalized_counts(&src, u8::MAX).unwrap();
        assert_eq!((counts.as_slice(), log, header_size), (&[16, 16][..], 5, 2));
        let mut dst = [0xff; 3];
        assert_eq!(fse_decompress(&src, &mut dst), Ok(2));
        assert_eq!(dst, [0, 1, 0xff]);
        assert_eq!(
            fse_decompress(&src, &mut dst[..1]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            fse_decompress(&src[..3], &mut dst),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn fse_raw_table_advances_interleaved_states() {
        let table = FseTable::raw(2).unwrap();
        let mut dst = [0xff; 5];
        // After the marker, the initial states are 01 and 10; updates are 11 and 00.
        assert_eq!(table.decompress(&[0x6c, 0x01], &mut dst), Ok(4));
        assert_eq!(dst, [1, 2, 3, 0, 0xff]);

        let rle = FseTable::rle(b'Q').unwrap();
        let mut no_payload = BitStream::new(&[1]).unwrap();
        let mut state = FseState::start(&rle, &mut no_payload);
        assert_eq!(state.symbol(), b'Q');
        state.advance(&mut no_payload);
        assert_eq!(state.symbol(), b'Q');
        assert!(no_payload.is_finished());
    }

    #[test]
    fn huffman_x2_decodes_variable_length_codes_and_the_implied_symbol() {
        // Packed weights 1 and 1 imply a final weight 2: codes 00, 01 and 1.
        let (table, header_size) = HufTableX2::read(&[129, 0x11, 0x8d, 0x01], 2).unwrap();
        assert_eq!(header_size, 2);
        let mut bits = BitStream::new(&[0x8d, 0x01]).unwrap();
        let mut dst = [0xff; 5];
        assert_eq!(table.decode_stream(&mut bits, &mut dst), 5);
        assert_eq!(dst, [2, 0, 1, 2, 1]);
        assert!(bits.is_finished());

        let (table, header_size) = HufTableX2::read(&[242], 1).unwrap();
        assert_eq!(header_size, 1);
        let mut bits = BitStream::new(&[0b1_0110]).unwrap();
        assert_eq!(table.decode_stream(&mut bits, &mut dst[..4]), 4);
        assert_eq!(&dst[..4], &[0, 1, 1, 0]);
        assert!(bits.is_finished());
    }

    #[test]
    fn huffman_x2_reads_fse_weights_and_rejects_invalid_headers() {
        // FSE produces weights [0, 1]; the implied weight adds symbol 2.
        let (table, header_size) = HufTableX2::read(&[4, 0x10, 0x3f, 0x10, 0x04], 1).unwrap();
        assert_eq!(header_size, 5);
        let mut bits = BitStream::new(&[0b1_10]).unwrap();
        let mut dst = [0xff; 2];
        assert_eq!(table.decode_stream(&mut bits, &mut dst), 2);
        assert_eq!(dst, [2, 1]);
        assert!(bits.is_finished());

        assert_eq!(
            HufTableX2::read(&[129], 2).unwrap_err(),
            CodecError::WrongSourceSize
        );
        assert_eq!(
            HufTableX2::read(&[129, 0], 2).unwrap_err(),
            CodecError::CorruptionDetected
        );
        assert_eq!(
            HufTableX2::read(&[129, 0x11], 1).unwrap_err(),
            CodecError::TableLogTooLarge
        );
    }

    const MIXED_WEIGHTS: [u8; 2] = [129, 0x11];

    #[test]
    fn huffman_one_stream_decodes_an_odd_tail_with_both_table_layouts() {
        // Codes 1, 00, 01, 1, 01 in reverse-stream order, with a stop bit.
        let payload = [0x8d, 0x01];
        let src = [&MIXED_WEIGHTS[..], &payload].concat();
        let expected = [2, 0, 1, 2, 1, 0xff];
        for decode in [huf_decompress1x2 as DecompressionAlgo, huf_decompress1x4] {
            let mut dst = [0xff; 6];
            assert_eq!(decode(&mut dst[..5], &src), Ok(5));
            assert_eq!(dst, expected);
            assert_eq!(
                decode(&mut dst[..5], &MIXED_WEIGHTS),
                Err(CodecError::WrongSourceSize)
            );
            assert_eq!(
                decode(&mut dst[..2], &src),
                Err(CodecError::CorruptionDetected)
            );
        }

        // At log 3 only some pairs fit; at log 2 the table is narrower still.
        for log in [2, 3] {
            let (table, header_size) = huf_read_dtable_x4(&src, log).unwrap();
            assert_eq!(header_size, MIXED_WEIGHTS.len());
            let mut dst = [0xff; 6];
            assert_eq!(
                huf_decompress1x4_using_dtable(&mut dst[..5], &src[header_size..], &table),
                Ok(5)
            );
            assert_eq!(dst, expected);
        }
        for log in [1, HUF_ABSOLUTE_MAX_TABLE_LOG + 1] {
            assert_eq!(
                huf_read_dtable_x4(&src, log).unwrap_err(),
                CodecError::TableLogTooLarge
            );
        }
    }

    #[test]
    fn huffman_four_streams_preserve_segment_order_and_check_each_end() {
        // Stream byte lengths are 2, 1, 2, and 1; output lengths are 5, 5, 5, and 4.
        let payload = [2, 0, 1, 0, 2, 0, 0x8d, 0x01, 0x3f, 0x34, 0x02, 0x59];
        let src = [&MIXED_WEIGHTS[..], &payload].concat();
        let expected = [2, 0, 1, 2, 1, 2, 2, 2, 2, 2, 0, 1, 2, 1, 0, 1, 2, 0, 2];
        for decode in [
            huf_decompress4x2 as DecompressionAlgo,
            huf_decompress4x4,
            huf_decompress,
        ] {
            let mut dst = [0xff; 19];
            assert_eq!(decode(&mut dst, &src), Ok(dst.len()));
            assert_eq!(dst, expected);

            for (stream, start) in [6, 8, 9, 11].into_iter().enumerate() {
                let mut extra_byte = payload.to_vec();
                // Add unused bits to this reverse stream while keeping the jump table valid.
                extra_byte.insert(start, 0);
                if stream < 3 {
                    extra_byte[stream * 2] += 1;
                }
                let src = [&MIXED_WEIGHTS[..], &extra_byte].concat();
                assert_eq!(
                    decode(&mut dst, &src),
                    Err(CodecError::CorruptionDetected),
                    "stream {stream}"
                );
            }
        }
    }

    #[test]
    fn huffman_selector_handles_copy_rle_limits_and_large_compressed_blocks() {
        let mut dst = [0xff; 4];
        assert_eq!(huf_decompress(&mut dst, b"zstd"), Ok(4));
        assert_eq!(&dst, b"zstd");
        assert_eq!(huf_decompress(&mut dst, b"x"), Ok(4));
        assert_eq!(&dst, b"xxxx");
        assert_eq!(
            huf_decompress(&mut [], b"x"),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            huf_decompress(&mut dst, b"zstd!"),
            Err(CodecError::CorruptionDetected)
        );

        // Two one-bit symbols, each of the four streams encoding 4096 alternating bytes.
        // At this ratio and output size the selector favors the paired-symbol decoder.
        let mut src = vec![242, 1, 2, 1, 2, 1, 2];
        for pattern in [0x55, 0xaa, 0xaa, 0x55] {
            src.extend([pattern; 512]);
            src.push(1);
        }
        let mut dst = vec![0xff; 16_384];
        assert_eq!(huf_decompress(&mut dst, &src), Ok(dst.len()));
        for (segment, first) in dst.as_chunks::<4096>().0.iter().zip([0, 1, 1, 0]) {
            assert!(segment
                .as_chunks::<2>()
                .0
                .iter()
                .all(|pair| pair == &[first, 1 - first]));
        }
    }
}
