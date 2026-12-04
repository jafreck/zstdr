use std::sync::Arc;

use zstd_codec::{
    compat::{decompress_continue, decompress_init},
    compress_bound, Decoder, DecoderOptions, Encoder, EncoderOptions, Result,
};

#[test]
fn dictionary_init_supplies_history_and_plain_init_clears_it() -> Result<()> {
    let payload =
        b"The quick brown fox jumps over the lazy dog. Pack my box with five dozen liquor jugs.";
    let dictionary: Arc<[u8]> = Arc::from(&payload[..]);
    let mut encoder = Encoder::new(EncoderOptions::default())?;
    let mut frame = vec![0; compress_bound(payload.len())?];
    let written = encoder.compress_using_dict(payload, &mut frame, &dictionary, 3)?;
    frame.truncate(written);

    let mut decoder = Decoder::new(DecoderOptions::default())?;
    assert!(decompress_init(&mut decoder, Some(dictionary))? > 0);
    let mut output = [0; 128];
    let decoded = decompress_continue(&mut decoder, &frame, &mut output);
    assert_eq!(decoded.status?, 0);
    assert_eq!(decoded.consumed, frame.len());
    assert_eq!(&output[..decoded.produced], payload);

    assert!(decompress_init(&mut decoder, None)? > 0);
    let missing_dictionary = decompress_continue(&mut decoder, &frame, &mut output);
    assert!(missing_dictionary.status.is_err());
    assert_eq!(missing_dictionary.produced, 0);
    Ok(())
}
