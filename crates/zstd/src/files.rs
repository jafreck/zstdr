use crate::{args::DisplayOptions, stdio::Stdio, trace::TraceSink, CliResult};
use std::io::{self, Write};
use std::ops::RangeInclusive;
use std::panic::Location;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::Instant;
use zstd_codec::encode::{LongDistanceOptions, WorkerOptions};
use zstd_codec::FrameParameters;
use zstd_codec::{DecoderOptions, EncoderOptions, ParameterSwitch};

pub use crate::args::DisplayOptions as DisplayPreferences;
pub use zstd_codec::ParameterSwitch as ProgressSetting;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompressionType {
    Zstd,
    Gzip,
    Xz,
    Lzma,
    Lz4,
}

/// File I/O preferences before they are resolved into a command and codec options.
#[derive(Clone, Debug)]
pub struct FilePreferences {
    pub compression_type: CompressionType,
    pub sparse: ParameterSwitch,
    pub frame: FrameParameters,
    pub workers: WorkerOptions,
    pub adaptive_levels: Option<RangeInclusive<i32>>,
    pub row_match_finder: ParameterSwitch,
    pub long_distance: LongDistanceOptions,
    pub stream_size: Option<u64>,
    pub target_compressed_block_size: Option<usize>,
    pub source_size_hint: Option<u64>,
    pub test_mode: bool,
    pub literal_compression: ParameterSwitch,
    pub remove_source: bool,
    pub overwrite: bool,
    pub async_io: bool,
    pub memory_limit: Option<usize>,
    pub exclude_compressed: bool,
    pub patch_from: bool,
    pub allow_block_devices: bool,
    pub pass_through: ParameterSwitch,
    pub mmap_dictionary: ParameterSwitch,
}

/// Owned dictionary bytes carry their own length and need no allocator tag.
pub type DictionaryBuffer = Arc<[u8]>;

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

pub(crate) const KB: usize = 1 << 10;
pub(crate) const MB: usize = 1 << 20;
pub(crate) const GB: usize = 1 << 30;

const REFRESH_RATE_MICROS: u128 = 1_000_000 / 6;

/// File I/O display policy and progress timing for one invocation.
pub(crate) struct FileDisplay {
    prefs: DisplayOptions,
    last_update: Option<Instant>,
}

impl FileDisplay {
    pub(crate) fn new(prefs: DisplayOptions) -> Self {
        Self {
            prefs,
            last_update: None,
        }
    }

    pub(crate) fn display_level(
        &self,
        level: i32,
        stderr: &mut dyn Write,
        message: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.prefs.level >= level {
            message(stderr)?;
        }
        Ok(())
    }

    fn ready_for_update(&self, now: Instant) -> bool {
        self.prefs.level >= 4
            || self
                .last_update
                .is_none_or(|last| now.duration_since(last).as_micros() > REFRESH_RATE_MICROS)
    }

    pub(crate) fn delay_next_update(&mut self) {
        self.last_update = Some(Instant::now());
    }

    pub(crate) fn display_update(
        &mut self,
        level: i32,
        stderr: &mut dyn Write,
        message: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.prefs.level >= level
            && self.prefs.progress != ParameterSwitch::Disable
            && self.ready_for_update(Instant::now())
        {
            self.delay_next_update();
            message(stderr)?;
            if self.prefs.level >= 4 {
                stderr.flush()?;
            }
        }
        Ok(())
    }

    pub(crate) fn should_display_summary(&self) -> bool {
        self.prefs.level >= 2 || self.prefs.progress == ParameterSwitch::Enable
    }

    pub(crate) fn should_display_progress(&self) -> bool {
        self.prefs.progress != ParameterSwitch::Disable && self.should_display_summary()
    }

    pub(crate) fn display_progress(
        &self,
        stderr: &mut dyn Write,
        message: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.should_display_progress() {
            self.display_level(1, stderr, message)?;
        }
        Ok(())
    }

    pub(crate) fn display_update_progress(
        &mut self,
        stderr: &mut dyn Write,
        message: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.should_display_progress() {
            self.display_update(1, stderr, message)?;
        }
        Ok(())
    }

    pub(crate) fn display_summary(
        &self,
        stderr: &mut dyn Write,
        message: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.should_display_summary() {
            self.display_level(1, stderr, message)?;
        }
        Ok(())
    }

    #[track_caller]
    pub(crate) fn throw(
        &self,
        stderr: &mut dyn Write,
        code: i32,
        message: impl std::fmt::Display,
    ) -> ! {
        let caller = Location::caller();
        // A failed diagnostic must not replace the fatal exit status.
        let _ = self.display_level(1, stderr, |stderr| write!(stderr, "zstd: "));
        let _ = self.display_level(5, stderr, |stderr| {
            writeln!(
                stderr,
                "Error defined at {}, line {} : ",
                caller.file(),
                caller.line()
            )
        });
        let _ = self.display_level(1, stderr, |stderr| {
            writeln!(stderr, "error {code} : {message} ")
        });
        if self.prefs.level >= 1 {
            let _ = stderr.flush();
        }
        process::exit(code);
    }

    #[track_caller]
    pub(crate) fn check<T>(
        &self,
        stderr: &mut dyn Write,
        expression: &str,
        result: zstd_core::Result<T>,
    ) -> T {
        match result {
            Ok(value) => value,
            Err(error) => {
                let _ = self.display_level(5, stderr, |stderr| writeln!(stderr, "{expression} "));
                self.throw(stderr, 11, error);
            }
        }
    }
}

#[cfg(test)]
mod file_display_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn progress_and_summary_respect_verbosity_and_overrides() -> io::Result<()> {
        for (level, progress, expected) in [
            (0, ParameterSwitch::Enable, ""),
            (1, ParameterSwitch::Auto, ""),
            (1, ParameterSwitch::Enable, "progress update summary"),
            (2, ParameterSwitch::Auto, "progress update summary"),
            (4, ParameterSwitch::Disable, "summary"),
        ] {
            let mut display = FileDisplay::new(DisplayOptions { level, progress });
            let mut stderr = Vec::new();
            display.display_progress(&mut stderr, |out| write!(out, "progress "))?;
            display.display_update_progress(&mut stderr, |out| write!(out, "update "))?;
            display.display_summary(&mut stderr, |out| write!(out, "summary"))?;
            assert_eq!(stderr, expected.as_bytes());
        }
        Ok(())
    }

    #[test]
    fn refresh_is_strict_and_verbose_mode_bypasses_it() {
        let mut display = FileDisplay::new(DisplayOptions::default());
        let start = Instant::now();
        display.last_update = Some(start);
        assert!(!display.ready_for_update(start + Duration::from_micros(166_666)));
        assert!(display.ready_for_update(start + Duration::from_micros(166_667)));
        display.prefs.level = 4;
        assert!(display.ready_for_update(start));
    }

    #[test]
    fn verbose_updates_flush_buffered_diagnostics() -> io::Result<()> {
        let mut display = FileDisplay::new(DisplayOptions {
            level: 4,
            ..DisplayOptions::default()
        });
        let mut stderr = io::BufWriter::new(Vec::new());
        display.display_update_progress(&mut stderr, |out| write!(out, "first"))?;
        display.display_update_progress(&mut stderr, |out| write!(out, "second"))?;
        assert_eq!(stderr.get_ref(), b"firstsecond");
        Ok(())
    }
}
