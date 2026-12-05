use zstd_core::{
    bitstream::ReverseBitReader,
    fse::{
        block_bound, compress_bound, decompress, ncount_write_bound, normalize_counts,
        optimal_table_log, read_ncount, version_number, write_ncount, DecodeTable, Distribution,
        EncodeTable, NormalizedCounts, MAX_TABLE_LOG, VERSION_STRING,
    },
    huffman::{read_weights, Weights},
    CodecError,
};

#[test]
fn reports_the_upstream_version_and_compression_bounds() {
    assert_eq!(version_number(), 900);
    assert_eq!(VERSION_STRING, "0.9.0");

    let overhead = 4 + std::mem::size_of::<usize>();
    for (size, block_bytes) in [(0, 0), (127, 127), (128, 129)] {
        assert_eq!(block_bound(size), block_bytes + overhead);
        assert_eq!(compress_bound(size), block_bytes + overhead + 512);
    }
}

#[test]
fn table_log_selection_reduces_the_table_for_shorter_sources() {
    assert_eq!(optimal_table_log(12, 4096, 7), Ok(9));
    assert_eq!(optimal_table_log(8, 4096, 7), Ok(8));
    for size in [0, 1] {
        assert_eq!(
            optimal_table_log(12, size, 7),
            Err(CodecError::WrongSourceSize)
        );
    }
}

#[test]
fn normalized_histograms_round_trip_through_the_header_in_both_modes() {
    let mut histogram = [0; 40];
    histogram[0] = 400;
    histogram[1] = 100;
    histogram[38] = 1;
    let table_log = optimal_table_log(0, 501, 39).unwrap();
    assert_eq!(table_log, 7);

    for (use_low_probability_count, rare_weight) in [(false, 1), (true, -1)] {
        let Distribution::Normalized(counts) =
            normalize_counts(&histogram, table_log, use_low_probability_count).unwrap()
        else {
            panic!("a histogram with three nonzero counts is not RLE");
        };
        assert_eq!(counts.counts.len(), 39);
        assert_eq!(counts.counts[38], rare_weight);
        assert!(counts.counts[2..38].iter().all(|&count| count == 0));
        assert_eq!(
            counts
                .counts
                .iter()
                .map(|count| u32::from(count.unsigned_abs()))
                .sum::<u32>(),
            1 << table_log
        );

        let mut header = vec![0; ncount_write_bound(38, table_log)];
        let written = write_ncount(&counts, &mut header).unwrap();
        header.truncate(written);
        assert_eq!(
            read_ncount(&header, 38, table_log),
            Ok((counts.clone(), written))
        );
        header.extend_from_slice(b"payload");
        assert_eq!(read_ncount(&header, 38, table_log), Ok((counts, written)));
    }
}

#[test]
fn read_ncount_decodes_a_partial_zero_run_without_consuming_payload() {
    // At log 5, a zero count followed by repeat code 2 skips three symbols.
    let input = [0x10, 0x8c, 0x1f, 0xa5, 0x5a, 0xff, 0xff, 0xff];
    let expected = NormalizedCounts {
        table_log: 5,
        counts: vec![0, 0, 0, 16, 16],
    };
    assert_eq!(read_ncount(&input[..3], 4, 5), Ok((expected.clone(), 3)));
    assert_eq!(read_ncount(&input, 255, 5), Ok((expected, 3)));

    for max_symbol in [2, 3] {
        assert_eq!(
            read_ncount(&input, max_symbol, 5),
            Err(CodecError::CorruptionDetected)
        );
    }
}

#[test]
fn read_ncount_accepts_the_absolute_table_log_when_permitted() {
    let header = [0x1a, 0x00, 0xfc, 0xff, 0x03];
    assert_eq!(
        read_ncount(&header, 1, 15),
        Ok((
            NormalizedCounts {
                table_log: 15,
                counts: vec![16384, 16384],
            },
            header.len()
        ))
    );
    assert_eq!(
        read_ncount(&header, 1, 14),
        Err(CodecError::TableLogTooLarge)
    );
}

#[test]
fn normalization_rejects_empty_overflowing_and_oversized_histograms() {
    for histogram in [&[][..], &[0, 0], &[u32::MAX, 1]] {
        assert_eq!(
            normalize_counts(histogram, 5, true),
            Err(CodecError::WrongSourceSize)
        );
    }
    assert_eq!(
        normalize_counts(&[1; 257], 9, false),
        Err(CodecError::MaxSymbolValueTooLarge)
    );
}

#[test]
fn encoding_costs_distinguish_symbol_frequencies_and_absence() {
    let table = EncodeTable::from_counts(&NormalizedCounts {
        table_log: 5,
        counts: vec![16, 8, 0, 8],
    })
    .unwrap();
    assert_eq!(table.max_bits(0), Some(2));
    assert_eq!(table.max_bits(1), Some(3));
    assert_eq!(table.bit_cost(0, 4), Ok(Some(16)));
    assert_eq!(table.bit_cost(3, 4), Ok(Some(32)));
    assert_eq!(table.bit_cost(2, 4), Ok(None));
    assert_eq!(table.bit_cost(0, 26), Err(CodecError::ParameterOutOfBounds));
}

#[test]
fn count_header_bound_accommodates_the_full_byte_alphabet() {
    let counts = NormalizedCounts {
        table_log: 8,
        counts: vec![1; 256],
    };
    let mut dst = vec![0; ncount_write_bound(u8::MAX, counts.table_log)];
    let written = write_ncount(&counts, &mut dst).unwrap();
    assert_eq!(
        read_ncount(&dst[..written], u8::MAX, counts.table_log),
        Ok((counts, written))
    );
}

#[test]
fn count_header_and_encode_table_reject_incorrect_slot_totals() {
    for weights in [vec![16, 15, 0, 0], vec![16, 17]] {
        let counts = NormalizedCounts {
            table_log: 5,
            counts: weights,
        };
        assert_eq!(
            write_ncount(&counts, &mut [0; 32]),
            Err(CodecError::Generic)
        );
        assert_eq!(
            EncodeTable::from_counts(&counts).unwrap_err(),
            CodecError::Generic
        );
    }
}

#[test]
fn single_slot_symbols_encode_across_multiple_bytes() {
    let table = EncodeTable::from_counts(&NormalizedCounts {
        table_log: 5,
        counts: vec![31, -1],
    })
    .unwrap();
    let mut dst = [0; 64];
    // Every symbol contributes five set bits, including the two flushed states.
    let mut expected = [0xff; 13];
    expected[12] = 0x1f;
    for (len, expected) in [(19, &expected[..12]), (20, &expected[..])] {
        let src = vec![1; len];
        assert_eq!(
            table.encode_payload(&src, &mut dst),
            Ok(Some(expected.len()))
        );
        assert_eq!(&dst[..expected.len()], expected);
        let tight = std::mem::size_of::<usize>() + 1;
        assert_eq!(table.encode_payload(&src, &mut dst[..tight]), Ok(None));
    }
}

#[test]
fn rle_payload_only_emits_the_end_marker_for_its_symbol() {
    let table = EncodeTable::rle(u8::MAX);
    let mut dst = [0; 16];
    for len in [3, 8] {
        assert_eq!(
            table.encode_payload(&[u8::MAX; 8][..len], &mut dst),
            Ok(Some(1))
        );
        assert_eq!(dst[0], 1);
    }

    assert_eq!(
        table.encode_payload(&[0, u8::MAX, u8::MAX, u8::MAX], &mut dst),
        Err(CodecError::ParameterOutOfBounds)
    );
}

#[test]
fn decompress_decodes_a_reserved_symbol_before_and_at_the_end() {
    // Counts [31, -1]; the reverse stream starts in states 31 and 0.
    // Five transition bits take the first state back to 31. The second
    // state emits 0 and then exhausts the stream, leaving a final 1.
    let compressed = [0xe0, 0x03, 0x1f, 0xfc];
    let mut dst = [0xff; 5];
    assert_eq!(
        decompress(&compressed, &mut dst[..2], 5),
        Err(CodecError::DestinationTooSmall)
    );
    dst.fill(0xff);
    assert_eq!(decompress(&compressed, &mut dst, 5), Ok(3));
    assert_eq!(dst, [1, 0, 1, 0xff, 0xff]);
}

#[test]
fn decode_table_transitions_across_the_full_byte_alphabet() {
    let table = DecodeTable::from_counts(&NormalizedCounts {
        table_log: 8,
        counts: vec![-1; 256],
    })
    .unwrap();
    let mut bits = ReverseBitReader::new(&[0xff, 0x00, 0x01]).unwrap();
    let mut state = table.start(&mut bits).unwrap();
    assert_eq!(state.symbol(), u8::MAX);
    assert!(state.is_finished());
    state.advance(&mut bits).unwrap();
    assert_eq!(state.symbol(), 0);
    assert!(!state.is_finished());
    assert_eq!(
        state.advance(&mut bits),
        Err(CodecError::CorruptionDetected)
    );
}

#[test]
fn decode_table_rejects_invalid_alphabet_log_and_slot_totals() {
    for (table_log, counts, error) in [
        (5, vec![0; 257], CodecError::MaxSymbolValueTooLarge),
        (
            MAX_TABLE_LOG + 1,
            vec![4096; 2],
            CodecError::TableLogTooLarge,
        ),
        (5, vec![16, 15], CodecError::Generic),
        (5, vec![16, 17], CodecError::Generic),
    ] {
        assert_eq!(
            DecodeTable::from_counts(&NormalizedCounts { table_log, counts }).unwrap_err(),
            error
        );
    }
}

#[test]
fn huffman_weight_reader_accepts_fse_log_six_but_not_seven() {
    let explicit_weights = [0, 1, 1, 1, 0, 1];
    for log in [6, 7] {
        let counts = NormalizedCounts {
            table_log: log,
            counts: vec![1 << (log - 1); 2],
        };
        let mut header = [0xff; 32];
        let ncount_size = write_ncount(&counts, &mut header[1..]).unwrap();
        let payload_size = EncodeTable::from_counts(&counts)
            .unwrap()
            .encode_payload(&explicit_weights, &mut header[1 + ncount_size..])
            .unwrap()
            .unwrap();
        let size = 1 + ncount_size + payload_size;
        header[0] = (size - 1) as u8;
        assert_eq!(
            read_weights(&header[..size - 1]),
            Err(CodecError::WrongSourceSize)
        );
        if log == 6 {
            assert_eq!(
                read_weights(&header),
                Ok((
                    Weights {
                        table_log: 3,
                        weights: vec![0, 1, 1, 1, 0, 1, 3],
                    },
                    size
                ))
            );
        } else {
            assert_eq!(read_weights(&header), Err(CodecError::TableLogTooLarge));
        }
    }
}
