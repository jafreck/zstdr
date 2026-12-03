use crate::{args::DisplayOptions, stdio::Stdio, trace::TraceSink, CliResult};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zstd_codec::{DecoderOptions, EncoderOptions, ParameterSwitch};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Input {
    Stdin,
    File(PathBuf),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Destination {
    /// Append `.zst` on compression, strip a recognized suffix on decode (`.tzst` to
    /// `.tar`), or select stdout for stdin. This does not force console output.
    Auto,
    Stdout,
    File(PathBuf),
    FlatDirectory(PathBuf),
    MirroredDirectory(PathBuf),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DictionaryFile {
    Dictionary(PathBuf),
    Prefix(PathBuf),
}

#[derive(Clone, Debug)]
pub enum FileMode {
    Compress {
        options: EncoderOptions,
        destination: Destination,
        /// Explicit pledge for an input whose size is not known from metadata.
        stream_size: Option<u64>,
        adaptive_levels: Option<RangeInclusive<i32>>,
    },
    Decompress {
        options: DecoderOptions,
        destination: Destination,
        sparse: ParameterSwitch,
    },
    /// Decode to a sink: never create an output file or remove the source.
    Test(DecoderOptions),
}

#[derive(Clone, Debug)]
pub struct FileCommand {
    pub mode: FileMode,
    /// Ordered operands after expansion. No operands selects stdin; an empty expansion does not.
    pub inputs: Vec<Input>,
    pub dictionary: Option<DictionaryFile>,
    pub force: bool,
    pub remove_source: bool,
    pub exclude_compressed: bool,
    /// Ordered, bounded file I/O jobs, independent of the encoder's worker count.
    pub async_io: bool,
    /// Auto copies unrecognized data only when `force` is set and the destination is stdout.
    pub pass_through: ParameterSwitch,
}

/// Reads a regular file, enforcing the caller's byte limit before allocation. The retained
/// bytes can be shared with a codec context; `-D` never invokes a trainer.
pub fn load_dictionary(_path: &Path, _max_bytes: usize) -> CliResult<Arc<[u8]>> {
    todo!()
}

/// A shared destination receives each input in order. Reject the same device/inode even
/// with force. Drain jobs and check flushes before cleanup. Remove only failed per-file
/// outputs; keep sources for stdout, test and shared output. Any failed input fails the batch.
pub fn process_files(
    _command: &FileCommand,
    _display: DisplayOptions,
    _stdio: &mut Stdio<'_>,
    _trace: Option<&TraceSink>,
) -> CliResult<()> {
    todo!()
}

/// Lists metadata of named, seekable inputs on stdout without verifying their payloads.
pub fn list_files(
    _paths: &[PathBuf],
    _display: DisplayOptions,
    _stdio: &mut Stdio<'_>,
) -> CliResult<()> {
    todo!()
}
