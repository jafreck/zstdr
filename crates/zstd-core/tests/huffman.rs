use zstd_core::{
    huffman::{
        block_bound, compress, compress_bound, get_error_name, is_error, read_weights,
        select_decoder, CompressionOptions, CompressionOutcome, DecodeTable, EncodeTable, Streams,
        Weights, MAX_BLOCK_SIZE,
    },
    CodecError, RepeatTable,
};

#[test]
fn payload_bound_excludes_table_space_and_steps_at_byte_boundaries() {
    for (input, payload, total) in [
        (0, 8, 137),
        (511, 520, 649),
        (512, 522, 651),
        (MAX_BLOCK_SIZE, 131_592, 131_721),
    ] {
        assert_eq!(block_bound(input), payload, "input size {input}");
        assert_eq!(compress_bound(input), total, "input size {input}");
    }
}

#[test]
fn error_queries_preserve_distinct_diagnostics_for_unit_results() {
    let success = Ok(());
    assert!(!is_error(&success));
    assert_eq!(get_error_name(&success), "No error detected");

    for error in [CodecError::CorruptionDetected, CodecError::TableLogTooLarge] {
        let failure = Err::<(), _>(error);
        assert!(is_error(&failure));
        assert_eq!(get_error_name(&failure), error.message());
    }
}

#[test]
fn decoder_selection_accounts_for_table_cost_and_cache_penalty() {
    // At ratio bucket 3, four chunks put X2 ahead by 28 before its 30-unit penalty.
    // The fifth complete chunk makes X2 cheaper even after the penalty.
    assert!(!select_decoder(1_279, 240));
    assert!(select_decoder(1_280, 240));
}

#[test]
fn decoder_selection_changes_at_a_quantized_ratio_boundary() {
    // For ten chunks, bucket 7 favors X2 and bucket 8 favors X1.
    assert!(select_decoder(2_560, 1_279));
    assert!(!select_decoder(2_560, 1_280));
}

#[test]
fn decoder_selection_handles_block_size_and_ratio_extremes() {
    assert!(!select_decoder(1, 0));
    assert!(!select_decoder(MAX_BLOCK_SIZE, MAX_BLOCK_SIZE / 16));

    let seven_eighths = MAX_BLOCK_SIZE * 7 / 8;
    assert!(select_decoder(MAX_BLOCK_SIZE, seven_eighths - 1));
    assert!(!select_decoder(MAX_BLOCK_SIZE, seven_eighths));
    assert!(!select_decoder(MAX_BLOCK_SIZE, MAX_BLOCK_SIZE));
    assert!(!select_decoder(MAX_BLOCK_SIZE, usize::MAX));
}

#[test]
fn packed_header_accepts_128_explicit_weights_and_infers_the_last() {
    let mut weights = Weights {
        table_log: 8,
        weights: vec![1; 128],
    };
    weights.weights.push(8);
    let table = EncodeTable::from_weights(&weights).unwrap();
    let mut header = [0; 66];
    assert_eq!(
        table.write_header(&mut header[..64]),
        Err(CodecError::DestinationTooSmall)
    );
    assert_eq!(table.write_header(&mut header), Ok(65));
    assert_eq!(header[0], 255);
    assert_eq!(&header[1..65], &[0x11; 64]);
    assert_eq!(
        read_weights(&header[..64]),
        Err(CodecError::WrongSourceSize)
    );
    assert_eq!(read_weights(&header), Ok((weights, 65)));
    assert_eq!(table.bit_len(127), Some(8));
    assert_eq!(table.bit_len(128), Some(1));
    assert_eq!(table.estimate_size(&[1; 129]), Ok(Some(128)));
}

#[test]
fn encoder_rejects_an_impossible_depth_and_symbols_missing_from_the_table() {
    assert_eq!(
        EncodeTable::from_counts(&[3, 2, 1], 1).unwrap_err(),
        CodecError::ParameterOutOfBounds
    );
    let table = EncodeTable::from_counts(&[3, 0, 1], 1).unwrap();
    assert_eq!(
        table.encode_payload(Streams::One, &[0, 2, 1], &mut [0; 32]),
        Err(CodecError::MaxSymbolValueTooSmall)
    );
}

#[test]
fn block_compression_reuses_a_table_when_a_new_header_would_not_pay_off() {
    let src = [0, 0, 1, 0, 0, 0, 3].repeat(23);
    let options = CompressionOptions::default();
    for streams in [Streams::One, Streams::Four] {
        let mut dst = vec![0; compress_bound(src.len())];
        let CompressionOutcome::NewTable { written, table } =
            compress(&src, &mut dst, streams, RepeatTable::None, options).unwrap()
        else {
            panic!("expected a compressed block with a new table");
        };
        let (_, header_size) = read_weights(&dst[..written]).unwrap();
        let mut decoded = vec![0; src.len()];
        let decoder =
            DecodeTable::decode_with_header(streams, &dst[..written], &mut decoded).unwrap();
        assert_eq!(decoded, src);

        let mut reused = vec![0; dst.len()];
        let CompressionOutcome::Reused {
            written: reused_size,
        } = compress(
            &src,
            &mut reused,
            streams,
            RepeatTable::Check(&table),
            options,
        )
        .unwrap()
        else {
            panic!("expected reuse without a new header");
        };
        assert_eq!(&reused[..reused_size], &dst[header_size..written]);
        decoded.fill(0xff);
        decoder
            .decode_payload(streams, &reused[..reused_size], &mut decoded)
            .unwrap();
        assert_eq!(decoded, src);
    }
}

#[test]
fn incompressibility_sampling_can_skip_an_otherwise_compressible_block() {
    let mut src = vec![0; 40_960];
    for position in 0..4096 {
        src[position] = position as u8;
        src[40_960 - 4096 + position] = position as u8;
    }
    let mut dst = vec![0x5a; compress_bound(src.len())];
    let options = CompressionOptions {
        suspect_incompressible: true,
        ..CompressionOptions::default()
    };
    assert!(matches!(
        compress(&src, &mut dst, Streams::Four, RepeatTable::None, options).unwrap(),
        CompressionOutcome::NotCompressed
    ));
    assert!(dst.iter().all(|&byte| byte == 0x5a));
    assert!(matches!(
        compress(
            &src,
            &mut dst,
            Streams::Four,
            RepeatTable::None,
            CompressionOptions::default()
        )
        .unwrap(),
        CompressionOutcome::NewTable { .. }
    ));
}

#[test]
fn fresh_single_stream_replaces_the_table_but_raw_and_rle_preserve_it() {
    let mut table = None;
    let mut dst = [0xff; 8];
    // Both trees use one-bit codes; the inferred symbol changes from 1 to 2.
    let bits = [0x96, 0x01];
    let first = [1, 0, 0, 1, 0, 1, 1, 0];
    DecodeTable::decode_one_x1(&mut table, &[128, 0x10, bits[0], bits[1]], &mut dst).unwrap();
    assert_eq!(dst, first);

    DecodeTable::decode_one(&mut table, b"raw data", &mut dst).unwrap();
    assert_eq!(&dst, b"raw data");
    DecodeTable::decode_one(&mut table, b"R", &mut dst).unwrap();
    assert_eq!(&dst, b"RRRRRRRR");
    table
        .as_ref()
        .unwrap()
        .decode_one_using_table(&bits, &mut dst)
        .unwrap();
    assert_eq!(dst, first);

    DecodeTable::decode_one(&mut table, &[129, 0x10, bits[0], bits[1]], &mut dst).unwrap();
    assert_eq!(dst, [2, 0, 0, 2, 0, 2, 2, 0]);
    assert_eq!(
        table.unwrap().decode_one_using_table(&bits, &mut dst[..7]),
        Err(CodecError::CorruptionDetected)
    );
}

#[test]
fn single_stream_dispatch_decodes_an_odd_output_with_x2() {
    let mut src = vec![128, 0x10];
    src.extend([0x96; 256]);
    src.push(0x03); // End marker followed by the first one-bit symbol.
    let mut expected = vec![1];
    expected.extend([1, 0, 0, 1, 0, 1, 1, 0].repeat(256));
    assert!(select_decoder(expected.len(), src.len()));

    let mut table = None;
    let mut dst = vec![0xff; expected.len()];
    assert_eq!(
        DecodeTable::decode_one(&mut table, &src, &mut []),
        Err(CodecError::DestinationTooSmall)
    );
    assert_eq!(
        DecodeTable::decode_one(&mut table, &src, &mut [0]),
        Err(CodecError::CorruptionDetected)
    );
    assert!(table.is_none());
    DecodeTable::decode_one(&mut table, &src, &mut dst).unwrap();
    assert_eq!(dst, expected);

    let table = table.unwrap();
    assert_eq!(
        table.decode_one_using_table(&src[2..], &mut dst[..expected.len() - 1]),
        Err(CodecError::CorruptionDetected)
    );
}

#[test]
fn single_stream_x1_installs_only_a_complete_tree_even_without_payload() {
    let (weights, _) = read_weights(&[128, 0x10]).unwrap();
    let mut table = Some(DecodeTable::from_weights(&weights).unwrap());
    let mut dst = [0xff];

    for (src, symbol) in [(&[129][..], 1), (&[129, 0x10], 2)] {
        assert_eq!(
            DecodeTable::decode_one_x1(&mut table, src, &mut dst),
            Err(CodecError::WrongSourceSize)
        );
        table
            .as_ref()
            .unwrap()
            .decode_one_using_table(&[0x03], &mut dst)
            .unwrap();
        assert_eq!(dst, [symbol]);
    }
}

#[test]
fn fresh_four_stream_decoder_reads_independent_reverse_streams() {
    for repetitions in [1, 64] {
        let stream_size = (repetitions as u16 + 1).to_le_bytes();
        let mut src = vec![128, 0x10];
        src.extend(stream_size.repeat(3));
        let mut expected = Vec::new();
        for (byte, symbols) in [
            (0x96, [1, 0, 0, 1, 0, 1, 1, 0]),
            (0x3c, [0, 0, 1, 1, 1, 1, 0, 0]),
            (0xa1, [1, 0, 1, 0, 0, 0, 0, 1]),
            (0x6d, [0, 1, 1, 0, 1, 1, 0, 1]),
        ] {
            src.extend(std::iter::repeat_n(byte, repetitions));
            src.push(1); // Each stream has its own end marker.
            expected.extend(symbols.repeat(repetitions));
        }

        assert_eq!(select_decoder(expected.len(), src.len()), repetitions == 64);
        let mut table = None;
        let mut dst = vec![0xff; expected.len()];
        DecodeTable::decode_four_huffman_only(&mut table, &src, &mut dst).unwrap();
        assert_eq!(dst, expected);

        dst.fill(0xff);
        let table = table.unwrap();
        table.decode_four_using_table(&src[2..], &mut dst).unwrap();
        assert_eq!(dst, expected);
        assert_eq!(
            table.decode_four_using_table(&src[2..], &mut dst[..expected.len() - 1]),
            Err(CodecError::CorruptionDetected)
        );
    }
}

#[test]
fn four_stream_huffman_only_decodes_when_input_and_output_sizes_match() {
    let src = [128, 0x10, 1, 0, 1, 0, 1, 0, 0x0c, 0x0a, 0x0b, 0x0d];
    let mut dst = [0xff; 12];
    DecodeTable::decode_four_huffman_only(&mut None, &src, &mut dst).unwrap();
    assert_eq!(dst, [1, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 1]);
}

#[test]
fn fresh_four_stream_decoder_requires_output_and_a_payload() {
    let mut table = None;
    let header = [128, 0x10];
    assert_eq!(
        DecodeTable::decode_four_huffman_only(&mut table, &header, &mut []),
        Err(CodecError::DestinationTooSmall)
    );
    assert_eq!(
        DecodeTable::decode_four_huffman_only(&mut table, &[], &mut [0; 8]),
        Err(CodecError::CorruptionDetected)
    );
    assert!(table.is_none());
    assert_eq!(
        DecodeTable::decode_four_huffman_only(&mut table, &header, &mut [0; 8]),
        Err(CodecError::WrongSourceSize)
    );
}
