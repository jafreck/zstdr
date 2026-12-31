//! Process and file policy for the `zstd` executable.
#![forbid(unsafe_code)]

use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use zstd_core::CodecError;

pub mod args;
pub mod bench;
pub mod files;
pub mod stdio;
pub mod trace;
pub mod training;

#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Policy(String),
    Io {
        path: Option<PathBuf>,
        source: io::Error,
    },
    Codec(CodecError),
    /// Recoverable per-input errors have already been reported at the selected verbosity.
    BatchFailed(NonZeroUsize),
}

pub type CliResult<T> = Result<T, CliError>;

impl From<io::Error> for CliError {
    fn from(source: io::Error) -> Self {
        Self::Io { path: None, source }
    }
}

impl From<CodecError> for CliError {
    fn from(source: CodecError) -> Self {
        Self::Codec(source)
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) | Self::Policy(message) => f.write_str(message),
            Self::Io {
                path: Some(path),
                source,
            } => write!(f, "{}: {source}", path.display()),
            Self::Io { path: None, source } => fmt::Display::fmt(source, f),
            Self::Codec(source) => fmt::Display::fmt(source, f),
            Self::BatchFailed(count) => write!(f, "failed to process {count} input(s)"),
        }
    }
}

impl Error for CliError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Codec(source) => Some(source),
            _ => None,
        }
    }
}

/// Dispatches one invocation, including `argv[0]`. A quiet failure is still a nonzero exit.
pub fn run(argv: impl IntoIterator<Item = OsString>, stdio: &mut stdio::Stdio<'_>) -> ExitCode {
    args::run(argv, stdio)
}
pub mod datagen;
pub mod lorem;
pub mod platform;
pub mod timefn;
pub mod util;
pub mod verrsrc;
