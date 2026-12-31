use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use zstdr::VERSION_NUMBER;

const CSV_HEADER: &str = concat!(
    "Algorithm, Version, Method, Mode, Level, Workers, Dictionary Size, Uncompressed Size, ",
    "Compressed Size, Duration Nanos, Compression Ratio, Speed MB/s"
);
// The reference enables hooks on these ELF targets, but not in the macOS profile.
const PLATFORM_TRACE_ENABLED: bool = cfg!(all(
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "illumos",
        target_os = "solaris",
    ),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
    ),
));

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
    writer: Mutex<BufWriter<File>>,
}

impl TraceSink {
    /// Inactive hooks (the default on macOS) return `None` without opening a file.
    /// An active sink appends CSV, adding the header only if the path was not a regular file.
    pub fn open(path: &Path) -> io::Result<Option<Self>> {
        if PLATFORM_TRACE_ENABLED {
            Self::open_active(path).map(Some)
        } else {
            Ok(None)
        }
    }

    fn open_active(path: &Path) -> io::Result<Self> {
        let write_header = match fs::metadata(path) {
            Ok(metadata) => !metadata.is_file(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => true,
            Err(error) => return Err(error),
        };
        let mut writer = BufWriter::new(OpenOptions::new().create(true).append(true).open(path)?);
        if write_header {
            writeln!(writer, "{CSV_HEADER}")?;
        }
        Ok(Self {
            writer: Mutex::new(writer),
        })
    }

    /// Serializes complete rows; neither stdout nor the compressed stream is a trace sink.
    pub fn record(&self, event: &TraceEvent) -> io::Result<()> {
        let (method, level, workers) = match event.method {
            TraceMethod::Compress { level, workers } => ("compress", level, workers),
            TraceMethod::Decompress => ("decompress", 0, 0),
        };
        let mode = if event.streaming {
            "streaming"
        } else {
            "single-pass"
        };
        let duration = event.elapsed.as_nanos();
        let ratio = event.uncompressed_bytes as f64 / event.compressed_bytes as f64;
        let speed = event.uncompressed_bytes as f64 * 1000.0 / duration as f64;
        let ratio = csv_float(ratio);
        let speed = csv_float(speed);
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("trace sink lock poisoned"))?;
        writeln!(
            writer,
            "zstd, {VERSION_NUMBER}, {method}, {mode}, {level}, {workers}, {}, {}, {}, {duration}, {ratio}, {speed}",
            event.dictionary_bytes,
            event.uncompressed_bytes,
            event.compressed_bytes,
        )
    }

    pub fn finish(self) -> io::Result<()> {
        self.writer
            .into_inner()
            .map_err(|_| io::Error::other("trace sink lock poisoned"))?
            .flush()
    }
}

fn csv_float(value: f64) -> String {
    if value.is_nan() {
        "nan".into()
    } else {
        format!("{value:.2}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TracePaths(PathBuf);

    impl TracePaths {
        fn new() -> io::Result<Self> {
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            let directory = std::env::temp_dir()
                .join(format!("zstd-trace-{}-{nonce}-{id}", std::process::id()));
            fs::create_dir(&directory)?;
            Ok(Self(directory))
        }
    }

    impl Drop for TracePaths {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join("trace.csv"));
            let _ = fs::remove_file(self.0.join("empty.csv"));
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn csv_appends_rows_and_only_adds_a_header_to_new_files() -> io::Result<()> {
        let paths = TracePaths::new()?;
        let path = paths.0.join("trace.csv");
        let empty_path = paths.0.join("empty.csv");
        let mut event = TraceEvent {
            method: TraceMethod::Compress {
                level: 9,
                workers: 4,
            },
            streaming: true,
            dictionary_bytes: 32,
            uncompressed_bytes: 10_000,
            compressed_bytes: 2_500,
            elapsed: Duration::from_nanos(10_000),
        };
        let sink = TraceSink::open_active(&path)?;
        sink.record(&event)?;
        sink.finish()?;

        event.method = TraceMethod::Decompress;
        event.streaming = false;
        let reopened = TraceSink::open_active(&path)?;
        reopened.record(&event)?;
        reopened.finish()?;
        assert_eq!(
                fs::read_to_string(path)?,
                format!(
                    "{CSV_HEADER}\nzstd, {VERSION_NUMBER}, compress, streaming, 9, 4, 32, 10000, 2500, 10000, 4.00, 1000.00\n\
                     zstd, {VERSION_NUMBER}, decompress, single-pass, 0, 0, 32, 10000, 2500, 10000, 4.00, 1000.00\n"
                )
            );
        File::create_new(&empty_path)?;
        let existing = TraceSink::open_active(&empty_path)?;
        existing.record(&event)?;
        existing.finish()?;
        assert!(fs::read_to_string(empty_path)?.starts_with("zstd, "));
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn inactive_trace_does_not_create_a_file() -> io::Result<()> {
        let paths = TracePaths::new()?;
        let path = paths.0.join("trace.csv");
        assert!(TraceSink::open(&path)?.is_none());
        assert!(!path.try_exists()?);
        Ok(())
    }
}
