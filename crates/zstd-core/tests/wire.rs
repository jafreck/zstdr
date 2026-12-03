#![forbid(unsafe_code)]

use zstd_core::wire::{
    bounded, copy16, copy8, cpu_supports_bmi2, limit_copy, wild_copy, BlockHeader, BlockType,
    SequenceAlphabet, SymbolEncoding, WildCopyMode,
};
use zstd_core::CodecError;

#[test]
fn block_and_sequence_modes_keep_their_wire_codes() {
    let header = BlockHeader {
        last: true,
        block_type: BlockType::Rle,
        size: 37,
    };
    let word = (header.size << 3) | ((header.block_type as u32) << 1) | u32::from(header.last);
    assert_eq!(&word.to_le_bytes()[..3], &[0x2b, 0x01, 0x00]);
    assert_eq!(
        [BlockType::Raw, BlockType::Rle, BlockType::Compressed].map(|kind| kind as u8),
        [0, 1, 2]
    );

    let modes = [
        SymbolEncoding::Basic,
        SymbolEncoding::Rle,
        SymbolEncoding::Compressed,
        SymbolEncoding::Repeat,
    ];
    assert_eq!(modes.map(|mode| mode as u8), [0, 1, 2, 3]);
}

#[test]
fn predefined_sequence_models_keep_signed_low_probability_counts() {
    for (alphabet, max_log, default_log, first, low_probability_start) in [
        (SequenceAlphabet::LiteralLength, 9, 6, 4, 32),
        (SequenceAlphabet::MatchLength, 9, 6, 1, 46),
        (SequenceAlphabet::Offset, 8, 5, 1, 24),
    ] {
        assert_eq!(alphabet.max_table_log(), max_log);
        let model = alphabet.predefined();
        assert_eq!(model.table_log, default_log);
        assert_eq!(model.counts[0], first);
        assert!(model.counts[..low_probability_start].iter().all(|&n| n > 0));
        assert!(model.counts[low_probability_start..]
            .iter()
            .all(|&n| n == -1));
    }

    assert_eq!(SequenceAlphabet::LiteralLength.extra_bits(24), Ok(4));
    assert_eq!(SequenceAlphabet::MatchLength.extra_bits(42), Ok(5));
    assert_eq!(SequenceAlphabet::MatchLength.extra_bits(43), Ok(7));
}

#[test]
fn bounded_applies_the_upper_limit_before_the_lower_limit() {
    for (min, value, max, expected) in [(-4, -5, 3, -4), (-4, 0, 3, 0), (-4, 4, 3, 3), (3, 2, 1, 3)]
    {
        assert_eq!(bounded(min, value, max), expected);
    }
}

#[test]
fn fixed_and_limited_copies_leave_bytes_outside_the_destination_unchanged() {
    let mut buffer = *b"<........>";
    copy8((&mut buffer[1..9]).try_into().unwrap(), b"01234567");
    assert_eq!(&buffer, b"<01234567>");

    assert_eq!(limit_copy(&mut buffer[1..9], b"abc"), 3);
    assert_eq!(limit_copy(&mut buffer[1..9], b""), 0);
    assert_eq!(&buffer, b"<abc34567>");
}

#[test]
fn copy16_distinguishes_invalid_source_and_destination_spans() {
    let original = *b"..0123456789abcdef";
    let mut buffer = original;
    assert_eq!(copy16(&mut buffer, 0, 3), Err(CodecError::WrongSourceSize));
    assert_eq!(
        copy16(&mut buffer, 3, 0),
        Err(CodecError::DestinationTooSmall)
    );
    assert_eq!(buffer, original);

    copy16(&mut buffer, 0, 2).unwrap();
    assert_eq!(&buffer, b"0123456789abcdefef");
}

#[test]
fn wild_copy_enforces_mode_distances_even_when_spans_fit() {
    let original = *b"................0123456789abcdef";
    let mut buffer = original;
    for (dst, src, mode) in [
        (15, 0, WildCopyMode::NoOverlap),
        (7, 0, WildCopyMode::SourceBeforeDestination),
        (0, 16, WildCopyMode::SourceBeforeDestination),
    ] {
        assert_eq!(
            wild_copy(&mut buffer, dst, src, 2, mode),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(buffer, original);
    }

    wild_copy(&mut buffer, 0, 16, 0, WildCopyMode::NoOverlap).unwrap();
    assert_eq!(buffer, original);
    wild_copy(&mut buffer, 0, 16, 4, WildCopyMode::NoOverlap).unwrap();
    assert_eq!(&buffer, b"0123............0123456789abcdef");
}

#[test]
fn wire_dispatch_stays_scalar() {
    assert!(!cpu_supports_bmi2());
}
