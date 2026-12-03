use crate::{bench::BenchCommand, files::FileCommand, training::TrainingJob, CliResult};
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::num::NonZeroU32;
use std::path::PathBuf;
use zstd_core::ParameterSwitch;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisplayOptions {
    pub level: i32,
    pub progress: ParameterSwitch,
}

impl Default for DisplayOptions {
    fn default() -> Self {
        Self {
            level: 2,
            progress: ParameterSwitch::Auto,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Command {
    Process(FileCommand),
    List(Vec<PathBuf>),
    Benchmark(BenchCommand),
    Train {
        job: TrainingJob,
        compression_level: i32,
        dictionary_id: Option<NonZeroU32>,
    },
    Help {
        advanced: bool,
    },
    Version,
}

#[derive(Clone, Debug)]
pub struct Invocation {
    pub program_name: OsString,
    pub command: Command,
    pub display: DisplayOptions,
    pub trace_file: Option<PathBuf>,
}

/// Parses argv including the executable name. Invalid environment defaults warn on
/// stderr; explicit flags take precedence. Short options can be grouped; `--` ends options.
/// `-1`/`-3`/`-9` set the encoder level, `-d` selects decode, and `-D` loads a dictionary.
/// `-c`/`-o` select output independently of `-f` (force) and `-q` (verbosity).
/// Checksums default on: `--check` writes or verifies a present checksum, not a test command.
pub fn parse(
    _argv: impl IntoIterator<Item = OsString>,
    _zstd_clevel: Option<&OsStr>,
    _zstd_nbthreads: Option<&OsStr>,
    _stderr: &mut dyn Write,
) -> CliResult<Invocation> {
    todo!()
}
