#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Strategy {
    Fast = 1,
    DoubleFast,
    Greedy,
    Lazy,
    Lazy2,
    BtLazy2,
    BtOpt,
    BtUltra,
    BtUltra2,
}

/// Concrete search parameters, not a level or a set of requested overrides.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompressionParameters {
    pub window_log: u32,
    pub chain_log: u32,
    pub hash_log: u32,
    pub search_log: u32,
    pub min_match: u32,
    pub target_length: u32,
    pub strategy: Strategy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameParameters {
    pub write_content_size: bool,
    pub write_checksum: bool,
    pub write_dictionary_id: bool,
}

impl Default for FrameParameters {
    fn default() -> Self {
        Self {
            write_content_size: true,
            write_checksum: false,
            write_dictionary_id: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    pub compression: CompressionParameters,
    pub frame: FrameParameters,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParameterSwitch {
    Auto,
    Enable,
    Disable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DictionaryContentType {
    Auto,
    Raw,
    Full,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResetDirective {
    Session,
    Parameters,
    SessionAndParameters,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndDirective {
    Continue,
    Flush,
    End,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamProgress<S> {
    pub consumed: usize,
    pub produced: usize,
    pub status: S,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeStatus {
    /// Lower bound on work left to flush; zero on Continue is not frame completion.
    Pending {
        remaining: usize,
    },
    Flushed,
    FrameFinished,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeStatus {
    InProgress {
        next_input_hint: usize,
    },
    /// One frame and its buffered output have been delivered; more input may follow.
    FrameFinished,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RepeatCode {
    One = 1,
    Two,
    Three,
}

/// Caller-facing distances and full lengths, not internal length/offset codes.
/// A zero offset and zero match length delimit a block after its trailing literals.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Sequence {
    pub offset: u32,
    pub literal_length: u32,
    pub match_length: u32,
    pub repeat: Option<RepeatCode>,
}

/// Eligibility of a previous entropy table; not a mode written to the stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepeatTable<T> {
    None,
    Check(T),
    Valid(T),
}
