use zstd_core::bitstream::{BitWriter, ReverseBitReader};
use zstd_core::CodecError;

#[test]
fn mixed_width_fields_match_the_wire_format_and_read_back_in_reverse() {
    let payload = [0xfd, 0x65];
    let mut output = [0; 16];
    let mut writer = BitWriter::new(&mut output);
    writer.write_bits(5, 3).unwrap();
    writer.write_bits(0xff, 6).unwrap();
    writer.write_bits(u64::MAX, 0).unwrap();
    writer.write_bits(0x12, 5).unwrap();
    let size = writer.finish().unwrap();
    assert_eq!(&output[..size], &payload);

    let mut reader = ReverseBitReader::new(&payload).unwrap();
    assert_eq!(reader.remaining_bits(), 14);
    assert_eq!(reader.peek_padded(8), Ok(0x97));
    assert_eq!(reader.read_bits(5), Ok(0x12));
    assert_eq!(reader.read_bits(6), Ok(0x3f));
    assert_eq!(reader.peek_padded(8), Ok(0xa0));
    assert_eq!(reader.remaining_bits(), 3);
    assert_eq!(reader.read_bits(3), Ok(5));
    assert_eq!(reader.remaining_bits(), 0);
}

#[test]
fn unaligned_full_width_field_survives_rejected_widths() {
    let value = 0xfedc_ba98_7654_3210;
    let payload = [0x35, 0x08, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0xff];
    let mut output = [0; 24];
    let mut writer = BitWriter::new(&mut output);
    writer.write_bits(0x35, 7).unwrap();
    assert_eq!(
        writer.write_bits(u64::MAX, 65),
        Err(CodecError::ParameterOutOfBounds)
    );
    writer.write_bits(value, 64).unwrap();
    let size = writer.finish().unwrap();
    assert_eq!(&output[..size], &payload);

    let mut reader = ReverseBitReader::new(&payload).unwrap();
    assert_eq!(reader.read_bits(65), Err(CodecError::ParameterOutOfBounds));
    assert_eq!(
        reader.peek_padded(65),
        Err(CodecError::ParameterOutOfBounds)
    );
    assert_eq!(reader.read_bits(64), Ok(value));
    assert_eq!(reader.remaining_bits(), 7);
    assert_eq!(reader.read_bits(7), Ok(0x35));
    assert_eq!(reader.remaining_bits(), 0);
}

#[test]
fn reader_distinguishes_empty_payload_from_a_missing_or_lone_stop_bit() {
    let mut reader = ReverseBitReader::new(&[1]).unwrap();
    assert_eq!(reader.remaining_bits(), 0);
    assert_eq!(reader.read_bits(0), Ok(0));
    assert_eq!(
        ReverseBitReader::new(&[]).unwrap_err(),
        CodecError::WrongSourceSize
    );

    let word_bytes = std::mem::size_of::<usize>();
    let mut payload = vec![0xff; word_bytes];
    payload[word_bytes - 2..].fill(0);
    assert_eq!(
        ReverseBitReader::new(&payload[..word_bytes - 1]).unwrap_err(),
        CodecError::CorruptionDetected
    );
    assert_eq!(
        ReverseBitReader::new(&payload).unwrap_err(),
        CodecError::Generic
    );
}
