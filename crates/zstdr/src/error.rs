use std::{collections::TryReserveError, fmt};

/// Codec operations return successful values as `Ok`, never as encoded error codes.
/// Use `?` to propagate a failure unchanged.
pub type Result<T> = std::result::Result<T, CodecError>;

/// Codec failures, never byte counts, size hints or end-of-frame indicators.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[repr(u8)]
pub enum CodecError {
    Generic = 1,
    UnknownPrefix = 10,
    UnsupportedVersion = 12,
    UnsupportedFrameParameter = 14,
    WindowTooLarge = 16,
    CorruptionDetected = 20,
    ChecksumMismatch = 22,
    InvalidLiteralsHeader = 24,
    CorruptedDictionary = 30,
    WrongDictionary = 32,
    DictionaryCreationFailed = 34,
    UnsupportedParameter = 40,
    UnsupportedParameterCombination = 41,
    ParameterOutOfBounds = 42,
    TableLogTooLarge = 44,
    MaxSymbolValueTooLarge = 46,
    MaxSymbolValueTooSmall = 48,
    CannotProduceUncompressedBlock = 49,
    StabilityConditionViolated = 50,
    WrongStage = 60,
    MissingInitialization = 62,
    AllocationFailed = 64,
    WorkspaceTooSmall = 66,
    DestinationTooSmall = 70,
    WrongSourceSize = 72,
    NullDestination = 74,
    NoProgressDestinationFull = 80,
    NoProgressInputEmpty = 82,
    FrameIndexTooLarge = 100,
    SeekableIo = 102,
    WrongDestinationBuffer = 104,
    WrongSourceBuffer = 105,
    SequenceProducerFailed = 106,
    InvalidExternalSequences = 107,
    /// A native worker could not start or terminated unexpectedly.
    WorkerFailed = 128,
}

impl CodecError {
    /// Returns the reference diagnostic for this codec failure, or the native
    /// diagnostic for [`Self::WorkerFailed`].
    pub fn message(self) -> &'static str {
        match self {
            Self::Generic => "Error (generic)",
            Self::UnknownPrefix => "Unknown frame descriptor",
            Self::UnsupportedVersion => "Version not supported",
            Self::UnsupportedFrameParameter => "Unsupported frame parameter",
            Self::WindowTooLarge => "Frame requires too much memory for decoding",
            Self::CorruptionDetected => "Data corruption detected",
            Self::ChecksumMismatch => "Restored data doesn't match checksum",
            Self::InvalidLiteralsHeader => {
                "Header of Literals' block doesn't respect format specification"
            }
            Self::CorruptedDictionary => "Dictionary is corrupted",
            Self::WrongDictionary => "Dictionary mismatch",
            Self::DictionaryCreationFailed => "Cannot create Dictionary from provided samples",
            Self::UnsupportedParameter => "Unsupported parameter",
            Self::UnsupportedParameterCombination => "Unsupported combination of parameters",
            Self::ParameterOutOfBounds => "Parameter is out of bound",
            Self::TableLogTooLarge => "tableLog requires too much memory : unsupported",
            Self::MaxSymbolValueTooLarge => "Unsupported max Symbol Value : too large",
            Self::MaxSymbolValueTooSmall => "Specified maxSymbolValue is too small",
            Self::CannotProduceUncompressedBlock => {
                "This mode cannot generate an uncompressed block"
            }
            Self::StabilityConditionViolated => {
                "pledged buffer stability condition is not respected"
            }
            Self::WrongStage => "Operation not authorized at current processing stage",
            Self::MissingInitialization => "Context should be init first",
            Self::AllocationFailed => "Allocation error : not enough memory",
            Self::WorkspaceTooSmall => "workSpace buffer is not large enough",
            Self::DestinationTooSmall => "Destination buffer is too small",
            Self::WrongSourceSize => "Src size is incorrect",
            Self::NullDestination => "Operation on NULL destination buffer",
            Self::NoProgressDestinationFull => {
                "Operation made no progress over multiple calls, due to output buffer being full"
            }
            Self::NoProgressInputEmpty => {
                "Operation made no progress over multiple calls, due to input being empty"
            }
            Self::FrameIndexTooLarge => "Frame index is too large",
            Self::SeekableIo => "An I/O error occurred when reading/seeking",
            Self::WrongDestinationBuffer => "Destination buffer is wrong",
            Self::WrongSourceBuffer => "Source buffer is wrong",
            Self::SequenceProducerFailed => {
                "Block-level external sequence producer returned an error code"
            }
            Self::InvalidExternalSequences => "External sequences are not valid",
            Self::WorkerFailed => "Worker could not start or terminated unexpectedly",
        }
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for CodecError {}

impl From<TryReserveError> for CodecError {
    fn from(_: TryReserveError) -> Self {
        Self::AllocationFailed
    }
}
