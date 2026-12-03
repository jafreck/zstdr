use zstd_core::{CodecError, Result};

#[test]
fn codec_errors_match_zstd_1_5_7_codes() {
    use CodecError::*;

    for (error, code) in [
        (Generic, 1),
        (UnknownPrefix, 10),
        (UnsupportedVersion, 12),
        (UnsupportedFrameParameter, 14),
        (WindowTooLarge, 16),
        (CorruptionDetected, 20),
        (ChecksumMismatch, 22),
        (InvalidLiteralsHeader, 24),
        (CorruptedDictionary, 30),
        (WrongDictionary, 32),
        (DictionaryCreationFailed, 34),
        (UnsupportedParameter, 40),
        (UnsupportedParameterCombination, 41),
        (ParameterOutOfBounds, 42),
        (TableLogTooLarge, 44),
        (MaxSymbolValueTooLarge, 46),
        (MaxSymbolValueTooSmall, 48),
        (CannotProduceUncompressedBlock, 49),
        (StabilityConditionViolated, 50),
        (WrongStage, 60),
        (MissingInitialization, 62),
        (AllocationFailed, 64),
        (WorkspaceTooSmall, 66),
        (DestinationTooSmall, 70),
        (WrongSourceSize, 72),
        (NullDestination, 74),
        (NoProgressDestinationFull, 80),
        (NoProgressInputEmpty, 82),
        (FrameIndexTooLarge, 100),
        (SeekableIo, 102),
        (WrongDestinationBuffer, 104),
        (WrongSourceBuffer, 105),
        (SequenceProducerFailed, 106),
        (InvalidExternalSequences, 107),
    ] {
        assert_eq!(error as u32, code, "{error:?}");
        let encoded = 0usize.wrapping_sub(code as usize);
        assert!(CodecError::is_encoded_error(encoded), "{error:?}");
        assert_eq!(CodecError::code_from_encoded_result(encoded), code);
        assert_eq!(
            CodecError::name_from_encoded_result(encoded),
            error.message()
        );
        assert_eq!(CodecError::message_from_code(code), error.message());
    }
}

#[test]
fn compatibility_queries_distinguish_success_from_unassigned_error_codes() {
    let sentinel = 0usize.wrapping_sub(120);
    for result in [0, 107, sentinel - 1, sentinel] {
        assert!(!CodecError::is_encoded_error(result), "{result}");
        assert_eq!(CodecError::code_from_encoded_result(result), 0);
        assert_eq!(
            CodecError::name_from_encoded_result(result),
            "No error detected"
        );
    }

    for code in [2, 108, 119] {
        let encoded = 0usize.wrapping_sub(code as usize);
        assert!(CodecError::is_encoded_error(encoded), "{code}");
        assert_eq!(CodecError::code_from_encoded_result(encoded), code);
        assert_eq!(
            CodecError::name_from_encoded_result(encoded),
            "Unspecified error code"
        );
        assert_eq!(
            CodecError::message_from_code(code),
            "Unspecified error code"
        );
    }

    assert_eq!(CodecError::message_from_code(0), "No error detected");
    assert_eq!(CodecError::message_from_code(257), "Unspecified error code");
}

#[test]
fn diagnostics_distinguish_related_failures() {
    for (error, expected) in [
        (CodecError::Generic, "Error (generic)"),
        (CodecError::UnknownPrefix, "Unknown frame descriptor"),
        (CodecError::UnsupportedVersion, "Version not supported"),
        (
            CodecError::UnsupportedFrameParameter,
            "Unsupported frame parameter",
        ),
        (
            CodecError::NoProgressDestinationFull,
            "Operation made no progress over multiple calls, due to output buffer being full",
        ),
        (
            CodecError::NoProgressInputEmpty,
            "Operation made no progress over multiple calls, due to input being empty",
        ),
    ] {
        assert_eq!(error.message(), expected);
    }
}

#[test]
fn successful_sizes_do_not_use_the_error_code_space() {
    fn advance(offset: Result<usize>) -> Result<usize> {
        Ok(offset?.saturating_add(1))
    }

    assert_eq!(advance(Ok(0)), Ok(1));
    assert_eq!(advance(Ok(usize::MAX)), Ok(usize::MAX));
    assert_eq!(
        advance(Err(CodecError::WrongSourceSize)),
        Err(CodecError::WrongSourceSize)
    );
}

#[test]
fn display_exposes_diagnostics_for_codec_and_native_errors() {
    for (error, expected) in [
        (CodecError::WrongDictionary, "Dictionary mismatch"),
        (
            CodecError::AllocationFailed,
            "Allocation error : not enough memory",
        ),
        (
            CodecError::WorkerFailed,
            "Worker could not start or terminated unexpectedly",
        ),
    ] {
        let public_error: &dyn std::error::Error = &error;
        assert_eq!(error.message(), expected);
        assert_eq!(public_error.to_string(), expected);
    }
}

#[test]
fn reservation_failure_converts_to_allocation_error() {
    let result: Result<()> = Vec::<u32>::new()
        .try_reserve(usize::MAX)
        .map_err(CodecError::from);
    assert_eq!(result, Err(CodecError::AllocationFailed));
}
