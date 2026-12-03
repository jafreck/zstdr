use std::fs::File;
use std::io::{self, BufWriter};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceMethod {
    Compress { level: i32, workers: usize },
    Decompress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceEvent {
    pub method: TraceMethod,
    pub streaming: bool,
    pub dictionary_bytes: u64,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
    pub elapsed: Duration,
}

pub struct TraceSink {
    _writer: Mutex<BufWriter<File>>,
}

impl TraceSink {
    /// Inactive hooks (the default on macOS) return `None` without opening a file.
    /// An active sink appends CSV, adding the header only if the path was not a regular file.
    pub fn open(_path: &Path) -> io::Result<Option<Self>> {
        todo!()
    }

    /// Serializes complete rows; neither stdout nor the compressed stream is a trace sink.
    pub fn record(&self, _event: &TraceEvent) -> io::Result<()> {
        todo!()
    }

    pub fn finish(self) -> io::Result<()> {
        todo!()
    }
}
