use std::{collections::TryReserveError, fmt};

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
    pub fn message(self) -> &'static str {
        todo!()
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
