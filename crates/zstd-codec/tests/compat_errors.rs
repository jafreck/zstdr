use zstd_codec::{
    compat::{get_error_name, is_error},
    CodecError,
};

#[test]
fn buffered_success_hints_are_not_errors() {
    for hint in [0usize, 131_072] {
        let result = Ok(hint);
        assert!(!is_error(&result));
        assert_eq!(get_error_name(&result), "No error detected");
    }
}

#[test]
fn buffered_errors_preserve_the_codec_diagnostic() {
    for (error, message) in [
        (
            CodecError::DestinationTooSmall,
            "Destination buffer is too small",
        ),
        (CodecError::WrongSourceSize, "Src size is incorrect"),
    ] {
        let result = Err::<(), _>(error);
        assert!(is_error(&result));
        assert_eq!(get_error_name(&result), message);
    }
}
