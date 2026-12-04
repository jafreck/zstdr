use zstd_train::{train, DictionaryOptions, Result};

const _: fn(&[&[u8]], usize) -> Result<Vec<u8>> = train;

#[test]
fn dictionary_options_default_to_codec_level_automatic_id_and_silence() {
    let options = DictionaryOptions::default();

    assert_eq!(
        options.compression_level,
        zstd_core::DEFAULT_COMPRESSION_LEVEL
    );
    assert_eq!(options.dictionary_id, None);
    assert!(options.notify.is_none());
}
