use crate::{args::DisplayOptions, stdio::Stdio, trace::TraceSink, CliResult};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;
use zstd_codec::EncoderOptions;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BenchMode {
    Both,
    CompressOnly,
    DecodeOnly,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SampleKind {
    Lorem,
    /// Probabilities are in [0, 1]; `None` uses the generator's default literal distribution.
    Bytes {
        match_probability: f64,
        literal_probability: Option<f64>,
    },
}

#[derive(Clone, Debug)]
pub enum BenchInput {
    Files {
        paths: Vec<PathBuf>,
        dictionary: Option<PathBuf>,
        separate: bool,
    },
    Synthetic(SampleKind),
}

#[derive(Clone, Debug)]
pub struct BenchOptions {
    pub mode: BenchMode,
    pub encoder: EncoderOptions,
    pub block_size: Option<NonZeroUsize>,
    /// Measured separately for each enabled codec direction.
    pub time_budget: Duration,
}

#[derive(Clone, Debug)]
pub struct BenchCommand {
    pub input: BenchInput,
    pub options: BenchOptions,
    /// Inclusive; absent means benchmark only `options.encoder.level`.
    pub last_level: Option<i32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BenchResult {
    pub compressed_bytes: usize,
    pub compression_bytes_per_second: Option<u64>,
    pub decompression_bytes_per_second: Option<u64>,
    pub compression_memory_bytes: Option<usize>,
    /// Byte offset of a round-trip mismatch, which is reported separately from codec errors.
    pub first_mismatch: Option<usize>,
}

/// Fills the destination reproducibly for a given generator, size and seed.
pub fn generate_sample(_dst: &mut [u8], _kind: SampleKind, _seed: u32) -> CliResult<()> {
    todo!()
}

/// One level; each slice is a distinct file. Time passes over in-memory blocks, not file I/O.
pub fn benchmark_memory(
    _inputs: &[&[u8]],
    _dictionary: Option<&[u8]>,
    _options: &BenchOptions,
) -> zstd_core::Result<BenchResult> {
    todo!()
}

pub fn benchmark(
    _command: &BenchCommand,
    _display: DisplayOptions,
    _stdio: &mut Stdio<'_>,
    _trace: Option<&TraceSink>,
) -> CliResult<()> {
    todo!()
}
