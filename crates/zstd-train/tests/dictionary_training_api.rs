use std::{num::NonZeroU32, sync::Mutex};

use zstd_train::{
    cover, train, train_legacy, train_legacy_with_notification_level, CodecError,
    DictionaryOptions, NotificationLevel, Result, SearchOptions,
};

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

fn patterned_corpus() -> Vec<Vec<u8>> {
    (0..8)
        .map(|index| {
            let mut sample: Vec<u8> = (0..64).collect();
            sample.push(192 + index);
            sample
        })
        .collect()
}

#[test]
fn legacy_training_reports_a_selected_segment_even_when_it_is_too_small_to_use() {
    let corpus = patterned_corpus();
    let samples: Vec<_> = corpus.iter().map(Vec::as_slice).collect();
    let events = Mutex::new(Vec::new());
    let notify = |level, message: &str| events.lock().unwrap().push((level, message.to_owned()));
    let options = DictionaryOptions {
        notify: Some(&notify),
        ..DictionaryOptions::default()
    };
    assert_eq!(
        train_legacy(&samples, 512, None, options),
        Err(CodecError::DictionaryCreationFailed)
    );
    let detailed = std::mem::take(&mut *events.lock().unwrap());
    assert!(detailed.iter().any(|(level, message)| {
        *level == NotificationLevel::Detail && message.contains("1 segments found")
    }));

    assert_eq!(
        train_legacy_with_notification_level(
            &samples,
            512,
            None,
            options,
            NotificationLevel::Progress,
        ),
        Err(CodecError::DictionaryCreationFailed)
    );
    let events = events.into_inner().unwrap();
    assert!(events.iter().any(|(level, message)| {
        *level == NotificationLevel::Progress && message.starts_with("finding patterns")
    }));
    assert!(events
        .iter()
        .all(|(level, _)| *level <= NotificationLevel::Progress));
}

#[test]
fn cover_defaults_to_training_and_scoring_on_the_whole_corpus() {
    let corpus = patterned_corpus();
    // Five samples meet the training minimum only if none are held out.
    let samples: Vec<_> = corpus[..5].iter().map(Vec::as_slice).collect();
    let search = SearchOptions {
        // The only candidate exceeds capacity, so scoring needs no codec.
        k: NonZeroU32::new(513),
        d: NonZeroU32::new(8),
        ..SearchOptions::default()
    };
    let events = Mutex::new(Vec::new());
    let notify = |level, message: &str| events.lock().unwrap().push((level, message.to_owned()));
    let options = DictionaryOptions {
        notify: Some(&notify),
        ..DictionaryOptions::default()
    };
    assert_eq!(
        cover::optimize(&samples, 512, search, options),
        Err(CodecError::Generic)
    );
    let diagnostics = std::mem::take(&mut *events.lock().unwrap());
    for phase in ["Training", "Testing"] {
        let prefix = format!("{phase} on 5 samples");
        assert!(diagnostics.iter().any(|(level, message)| {
            *level == NotificationLevel::Detail && message.starts_with(&prefix)
        }));
    }
    let held_out = SearchOptions {
        split_point: Some(0.8),
        ..search
    };
    assert_eq!(
        cover::optimize(&samples, 512, held_out, options),
        Err(CodecError::WrongSourceSize)
    );
}

#[test]
fn cover_reports_invalid_parameters_as_an_error() {
    let events = Mutex::new(Vec::new());
    let notify = |level, message: &str| events.lock().unwrap().push((level, message.to_owned()));
    let options = DictionaryOptions {
        notify: Some(&notify),
        ..DictionaryOptions::default()
    };
    let search = SearchOptions {
        split_point: Some(1.25),
        ..SearchOptions::default()
    };

    assert_eq!(
        cover::optimize(&[], 512, search, options),
        Err(CodecError::ParameterOutOfBounds)
    );
    let events = events.into_inner().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, NotificationLevel::Error);
    assert!(events[0].1.contains("parameters"));
}
