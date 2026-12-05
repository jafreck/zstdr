use std::{num::NonZeroU32, sync::Mutex};

use zstd_train::{
    cover, fast_cover, train, train_legacy, train_legacy_with_notification_level, CodecError,
    DictionaryOptions, NotificationLevel, Result, SearchOptions, MIN_DICTIONARY_SIZE,
};

type TrainFn = fn(&[&[u8]], usize) -> Result<Vec<u8>>;
const _: TrainFn = train;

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

#[test]
fn default_training_rejects_insufficient_samples_and_capacity() {
    let corpus = patterned_corpus();
    let samples: Vec<_> = corpus.iter().map(Vec::as_slice).collect();
    // At the default 75% split, six samples leave only four for training.
    assert_eq!(
        train(&samples[..6], MIN_DICTIONARY_SIZE),
        Err(CodecError::WrongSourceSize)
    );
    assert_eq!(
        train(&samples, MIN_DICTIONARY_SIZE - 1),
        Err(CodecError::DestinationTooSmall)
    );
}

#[test]
fn fast_cover_optimization_defaults_zero_tuning_and_holds_out_a_quarter() {
    let corpus = patterned_corpus();
    let samples: Vec<_> = corpus.iter().map(Vec::as_slice).collect();
    let search = SearchOptions {
        // Skip scoring: the only candidate exceeds the output capacity.
        k: NonZeroU32::new(513),
        d: NonZeroU32::new(8),
        ..SearchOptions::default()
    };
    let events = Mutex::new(Vec::new());
    let notify = |level, message: &str| events.lock().unwrap().push((level, message.to_owned()));
    let result = fast_cover::optimize(
        &samples,
        512,
        search,
        fast_cover::Tuning {
            frequency_log: 0,
            acceleration: 0,
        },
        DictionaryOptions {
            notify: Some(&notify),
            ..DictionaryOptions::default()
        },
    );
    assert_eq!(result, Err(CodecError::Generic));
    let events = events.into_inner().unwrap();
    for prefix in ["Training on 6 samples", "Testing on 2 samples"] {
        assert!(events.iter().any(|(level, message)| {
            *level == NotificationLevel::Detail && message.starts_with(prefix)
        }));
    }
}

#[test]
fn fast_cover_training_accepts_maximum_tuning_and_reports_out_of_range_values() {
    let tuning = fast_cover::Tuning {
        frequency_log: 31,
        acceleration: 10,
    };
    let parameters = fast_cover::Parameters {
        segments: cover::Parameters {
            k: NonZeroU32::new(64).unwrap(),
            d: NonZeroU32::new(6).unwrap(),
        },
        tuning,
    };
    assert_eq!(
        fast_cover::train(&[], 512, parameters, DictionaryOptions::default()),
        Err(CodecError::WrongSourceSize)
    );

    let events = Mutex::new(Vec::new());
    let notify = |level, message: &str| events.lock().unwrap().push((level, message.to_owned()));
    for tuning in [
        fast_cover::Tuning {
            frequency_log: 32,
            ..tuning
        },
        fast_cover::Tuning {
            acceleration: 11,
            ..tuning
        },
    ] {
        assert_eq!(
            fast_cover::train(
                &[],
                512,
                fast_cover::Parameters {
                    tuning,
                    ..parameters
                },
                DictionaryOptions {
                    notify: Some(&notify),
                    ..DictionaryOptions::default()
                },
            ),
            Err(CodecError::ParameterOutOfBounds)
        );
    }
    let events = events.into_inner().unwrap();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|(level, message)| {
        *level == NotificationLevel::Error && message.contains("parameters incorrect")
    }));
}

#[test]
#[allow(deprecated)]
fn legacy_entropy_writer_moves_tail_content_into_the_formatted_prefix() {
    let content: Vec<u8> = (0..128).collect();
    let mut buffer = [0xcc; 512];
    let start = buffer.len() - content.len();
    buffer[start..].copy_from_slice(&content);

    let written = zstd_train::add_entropy_tables(&mut buffer, content.len(), &[]).unwrap();
    let dictionary = &buffer[..written];
    assert!(written > content.len() + 8);
    assert!(written < start);
    assert_eq!(
        &dictionary[..4],
        &zstd_core::wire::DICTIONARY_MAGIC.to_le_bytes()
    );
    assert_ne!(&dictionary[4..8], &[0; 4]);
    assert!(dictionary.ends_with(&content));
}

#[test]
#[allow(deprecated)]
fn legacy_entropy_writer_rejects_out_of_bounds_content_and_short_output() {
    let mut buffer = [0; 7];
    assert_eq!(
        zstd_train::add_entropy_tables(&mut buffer, 8, &[]),
        Err(CodecError::WrongSourceSize)
    );
    assert_eq!(
        zstd_train::add_entropy_tables(&mut buffer, 0, &[]),
        Err(CodecError::DestinationTooSmall)
    );
}
