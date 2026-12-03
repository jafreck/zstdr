use crate::CliResult;
use std::io::{Read, Write};
use std::ops::RangeInclusive;
use zstd_codec::{Decoder, Encoder};

/// Terminal properties belong to the supplied handles, not necessarily the process globals.
pub struct Stdio<'a> {
    pub stdin: &'a mut (dyn Read + Send),
    pub stdout: &'a mut (dyn Write + Send),
    pub stderr: &'a mut (dyn Write + Send),
    pub stdin_is_terminal: bool,
    pub stdout_is_terminal: bool,
    pub stderr_is_terminal: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TransferStats {
    pub input_bytes: u64,
    pub output_bytes: u64,
}

/// Writes one frame from a possibly non-seekable reader. `Some(0)` pledges an empty
/// input; `None` pledges no size. Complete short writes and drain the end directive.
pub fn compress_stream(
    _encoder: &mut Encoder,
    _input: &mut dyn Read,
    _output: &mut dyn Write,
    _pledged_size: Option<u64>,
    _adaptive_levels: Option<RangeInclusive<i32>>,
) -> CliResult<TransferStats> {
    todo!()
}

/// Preserves unread bytes across modern, skippable and supported legacy frames.
/// Frame end is not EOF. Empty input, truncation and recognized corruption are errors.
pub fn decompress_stream(
    _decoder: &mut Decoder,
    _input: &mut dyn Read,
    _output: &mut dyn Write,
    _pass_through: bool,
) -> CliResult<TransferStats> {
    todo!()
}
