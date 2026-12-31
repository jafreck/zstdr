use crate::{
    args::DisplayOptions,
    stdio::{Stdio, TransferStats},
    trace::{TraceEvent, TraceMethod, TraceSink},
    util, CliError, CliResult,
};
use std::backtrace::{Backtrace, BacktraceStatus};
use std::ffi::OsStr;
use std::fs::{self, File, FileTimes, Metadata, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::num::NonZeroUsize;
use std::ops::{Range, RangeInclusive};
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::panic::{self, Location};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{mpsc, Arc, Mutex, Once};
use std::thread;
use std::time::{Instant, SystemTime};
use zstd_codec::encode::{
    self, EncoderParameter, FrameProgression, LongDistanceOptions, WorkerOptions,
};
use zstd_codec::{
    decode, CodecError, CompressionParameters, DecodeStatus, Decoder, DecoderOptions,
    DictionaryContentType, EncodeStatus, Encoder, EncoderOptions, EndDirective, FrameParameters,
    ParameterSwitch, ResetDirective, Strategy,
};
use zstd_core::{
    wire::{FrameFormat, FrameHeader, HeaderProbe, MAX_BLOCK_SIZE, MAX_FRAME_HEADER_SIZE},
    StreamProgress,
};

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
    pub adaptive_mode: bool,
    pub adaptive_levels: RangeInclusive<i32>,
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

const OVERLAP_LOG_NOT_SET: Option<u32> = None;
const LDM_PARAM_NOT_SET: Option<u32> = None;
const DISPLAY_LEVEL_DEFAULT: i32 = 2;
const DEFAULT_ADAPT_LEVELS: RangeInclusive<i32> = -50..=encode::MAX_COMPRESSION_LEVEL;

impl Default for FilePreferences {
    fn default() -> Self {
        Self {
            compression_type: CompressionType::Zstd,
            sparse: if cfg!(target_os = "macos") {
                ParameterSwitch::Disable
            } else {
                ParameterSwitch::Auto
            },
            frame: FrameParameters {
                write_checksum: true,
                ..FrameParameters::default()
            },
            workers: WorkerOptions {
                workers: 1,
                overlap_log: OVERLAP_LOG_NOT_SET,
                ..WorkerOptions::default()
            },
            adaptive_mode: false,
            adaptive_levels: DEFAULT_ADAPT_LEVELS,
            row_match_finder: ParameterSwitch::Auto,
            long_distance: LongDistanceOptions {
                bucket_size_log: LDM_PARAM_NOT_SET,
                hash_rate_log: LDM_PARAM_NOT_SET,
                ..LongDistanceOptions::default()
            },
            stream_size: None,
            target_compressed_block_size: None,
            source_size_hint: None,
            test_mode: false,
            literal_compression: ParameterSwitch::Auto,
            remove_source: false,
            overwrite: false,
            async_io: true,
            memory_limit: None,
            exclude_compressed: false,
            patch_from: false,
            allow_block_devices: false,
            pass_through: ParameterSwitch::Auto,
            mmap_dictionary: ParameterSwitch::Auto,
        }
    }
}

impl FilePreferences {
    pub fn set_compression_type(&mut self, compression_type: CompressionType) {
        self.compression_type = compression_type;
    }

    pub fn enable_overwrite(&mut self) {
        self.overwrite = true;
    }

    pub fn set_sparse_write(&mut self, sparse: ParameterSwitch) {
        self.sparse = sparse;
    }

    pub fn set_dict_id_flag(&mut self, enabled: bool) {
        self.frame.write_dictionary_id = enabled;
    }

    pub fn set_checksum_flag(&mut self, enabled: bool) {
        self.frame.write_checksum = enabled;
    }

    pub fn set_remove_source(&mut self, enabled: bool) {
        self.remove_source = enabled;
    }

    pub fn set_memory_limit(&mut self, bytes: usize) {
        self.memory_limit = (bytes != 0).then_some(bytes);
    }

    pub fn set_worker_count(&mut self, workers: usize) {
        self.workers.workers = workers;
    }

    pub fn set_exclude_compressed(&mut self, enabled: bool) {
        self.exclude_compressed = enabled;
    }

    pub fn set_allow_block_devices(&mut self, enabled: bool) {
        self.allow_block_devices = enabled;
    }

    pub(crate) fn set_block_size(
        &mut self,
        size: usize,
        display: &FileDisplay,
        stderr: &mut dyn Write,
    ) -> io::Result<()> {
        if size != 0 && self.workers.workers == 0 {
            display.display_level(2, stderr, |out| {
                writeln!(out, "Setting block size is useless in single-thread mode ")
            })?;
        }
        self.workers.job_size = (size != 0).then_some(size);
        Ok(())
    }

    pub(crate) fn set_overlap_log(
        &mut self,
        log: Option<u32>,
        display: &FileDisplay,
        stderr: &mut dyn Write,
    ) -> io::Result<()> {
        if log.is_some_and(|log| log != 0) && self.workers.workers == 0 {
            display.display_level(2, stderr, |out| {
                writeln!(out, "Setting overlapLog is useless in single-thread mode ")
            })?;
        }
        self.workers.overlap_log = log;
        Ok(())
    }

    pub fn set_adaptive_mode(&mut self, enabled: bool) -> CliResult<()> {
        if enabled && self.workers.workers == 0 {
            return Err(CliError::Policy(
                "Adaptive mode is not compatible with single thread mode".into(),
            ));
        }
        self.adaptive_mode = enabled;
        Ok(())
    }

    pub fn set_row_match_finder(&mut self, mode: ParameterSwitch) {
        self.row_match_finder = mode;
    }

    pub fn set_rsyncable(&mut self, enabled: bool) -> CliResult<()> {
        if enabled && self.workers.workers == 0 {
            return Err(CliError::Policy(
                "Rsyncable mode is not compatible with single thread mode".into(),
            ));
        }
        self.workers.rsyncable = enabled;
        Ok(())
    }

    pub fn set_stream_size(&mut self, size: u64) {
        self.stream_size = (size != 0).then_some(size);
    }

    pub fn set_target_compressed_block_size(&mut self, size: usize) {
        self.target_compressed_block_size = (size != 0).then_some(size);
    }

    pub fn set_source_size_hint(&mut self, size: u64) {
        self.source_size_hint = (size != 0).then_some(size.min(i32::MAX as u64));
    }

    pub fn set_test_mode(&mut self, enabled: bool) {
        self.test_mode = enabled;
    }

    pub fn set_literal_compression(&mut self, mode: ParameterSwitch) {
        self.literal_compression = mode;
    }

    pub fn set_adapt_min(&mut self, min: i32) -> CliResult<()> {
        if min < encode::MIN_COMPRESSION_LEVEL {
            return Err(CodecError::ParameterOutOfBounds.into());
        }
        self.adaptive_levels = min..=*self.adaptive_levels.end();
        Ok(())
    }

    pub fn set_adapt_max(&mut self, max: i32) {
        self.adaptive_levels = *self.adaptive_levels.start()..=max;
    }

    pub fn set_long_distance_matching(&mut self, enabled: bool) {
        self.long_distance.mode = if enabled {
            ParameterSwitch::Enable
        } else {
            ParameterSwitch::Auto
        };
    }

    pub fn set_ldm_hash_log(&mut self, log: u32) {
        self.long_distance.hash_log = (log != 0).then_some(log);
    }

    pub fn set_ldm_min_match(&mut self, length: u32) {
        self.long_distance.min_match = (length != 0).then_some(length);
    }

    pub fn set_ldm_bucket_size_log(&mut self, log: Option<u32>) {
        self.long_distance.bucket_size_log = log;
    }

    pub fn set_ldm_hash_rate_log(&mut self, log: Option<u32>) {
        self.long_distance.hash_rate_log = log;
    }

    pub fn set_patch_from(&mut self, enabled: bool) {
        self.patch_from = enabled;
    }

    pub fn set_content_size(&mut self, enabled: bool) {
        self.frame.write_content_size = enabled;
    }

    pub fn set_async_io(&mut self, enabled: bool) {
        self.async_io = enabled;
    }

    pub fn set_pass_through(&mut self, enabled: bool) {
        self.pass_through = if enabled {
            ParameterSwitch::Enable
        } else {
            ParameterSwitch::Disable
        };
    }

    pub fn set_mmap_dictionary(&mut self, mode: ParameterSwitch) {
        self.mmap_dictionary = mode;
    }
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
pub fn load_dictionary(path: &Path, max_bytes: usize) -> CliResult<Arc<[u8]>> {
    let metadata = dictionary_file_stat(path)?;
    read_dictionary(path, &metadata, max_bytes)
}

/// A shared destination receives each input in order. Reject the same device/inode even
/// with force. Drain jobs and check flushes before cleanup. Remove only failed per-file
/// outputs; keep sources for stdout, test and shared output. Any failed input fails the batch.
pub fn process_files(
    command: &FileCommand,
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
    trace: Option<&TraceSink>,
) -> CliResult<()> {
    process_files_with_patch_memory_limit(command, display, stdio, trace, None, None)
}

pub(crate) fn process_files_with_patch_memory_limit(
    command: &FileCommand,
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
    trace: Option<&TraceSink>,
    patch_memory_limit: Option<usize>,
    stdout_fd: Option<BorrowedFd<'_>>,
) -> CliResult<()> {
    if let FileMode::Compress {
        options,
        destination,
        stream_size,
        adaptive_levels,
    } = &command.mode
    {
        let mut prefs = FilePreferences {
            frame: options.frame,
            workers: options.workers,
            long_distance: options.long_distance,
            row_match_finder: options.row_match_finder,
            literal_compression: options.literal_compression,
            target_compressed_block_size: options.target_compressed_block_size,
            overwrite: command.force,
            allow_block_devices: command.force,
            remove_source: command.remove_source,
            async_io: command.async_io,
            exclude_compressed: command.exclude_compressed,
            pass_through: command.pass_through,
            memory_limit: patch_memory_limit,
            patch_from: matches!(command.dictionary, Some(DictionaryFile::Prefix(_))),
            ..FilePreferences::default()
        };
        prefs.set_stream_size(stream_size.unwrap_or_default());
        prefs.set_source_size_hint(options.source_size_hint.unwrap_or_default());
        if let Some(levels) = adaptive_levels {
            prefs.set_adaptive_mode(true)?;
            prefs.set_adapt_min(*levels.start())?;
            prefs.set_adapt_max(*levels.end());
        }
        prefs.set_rsyncable(options.workers.rsyncable)?;
        if let [input] = command.inputs.as_slice() {
            return compress_filename(
                &mut prefs,
                input,
                destination,
                command.dictionary.as_ref(),
                *options,
                display,
                stdio,
                trace,
            );
        }
        return process_file_batch(
            command,
            destination,
            prefs,
            BatchMode::Compress(*options),
            display,
            stdio,
            trace,
            None,
        );
    }

    let (options, destination, sparse, test_mode) = match &command.mode {
        FileMode::Decompress {
            options,
            destination,
            sparse,
        } => (*options, destination, *sparse, false),
        FileMode::Test(options) => (*options, &Destination::Auto, ParameterSwitch::Disable, true),
        FileMode::Compress { .. } => unreachable!("compression handled above"),
    };
    let prefs = FilePreferences {
        overwrite: command.force,
        allow_block_devices: command.force,
        remove_source: command.remove_source,
        async_io: command.async_io,
        pass_through: command.pass_through,
        patch_from: matches!(command.dictionary, Some(DictionaryFile::Prefix(_))),
        memory_limit: options.max_window_size,
        sparse,
        test_mode,
        ..FilePreferences::default()
    };
    process_file_batch(
        command,
        destination,
        prefs,
        BatchMode::Decompress(options),
        display,
        stdio,
        trace,
        stdout_fd,
    )
}

/// Lists metadata of named, seekable inputs on stdout without verifying their payloads.
pub fn list_files(
    paths: &[PathBuf],
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
) -> CliResult<()> {
    if paths.iter().any(|path| path.as_os_str() == r"/*stdin*\") {
        return Err(CliError::Usage(
            "--list does not support reading from standard input".into(),
        ));
    }
    if paths.is_empty() {
        return Err(CliError::Usage(if stdio.stdin_is_terminal {
            "No files given".into()
        } else {
            "--list does not support reading from standard input\nNo files given".into()
        }));
    }
    let display = FileDisplay::new(display);
    if display.prefs.level <= 2 {
        writeln!(
            stdio.stdout,
            "Frames  Skips  Compressed  Uncompressed  Ratio  Check  Filename"
        )?;
    }
    let mut total = FileInfo {
        uses_check: true,
        ..FileInfo::default()
    };
    let mut failures = 0;
    for path in paths {
        if !list_file(&mut total, path, &display, stdio)? {
            failures += 1;
        }
    }
    if paths.len() > 1 && display.prefs.level <= 2 {
        writeln!(
            stdio.stdout,
            "----------------------------------------------------------------- "
        )?;
        display_info_row(
            &total,
            format!("{} files", total.files).as_bytes(),
            if total.uses_check { "XXH64" } else { "" },
            &display,
            stdio.stdout,
        )?;
    }
    stdio.stdout.flush()?;
    NonZeroUsize::new(failures).map_or(Ok(()), |count| Err(CliError::BatchFailed(count)))
}

pub(crate) const KB: usize = 1 << 10;
pub(crate) const MB: usize = 1 << 20;
pub(crate) const GB: usize = 1 << 30;

pub(crate) const LZ4_MAGIC_NUMBER: u32 = 0x184D_2204;
const ADAPT_WINDOW_LOG_DEFAULT: u32 = 23;
const DICT_SIZE_MAX: usize = 32 * MB;
const DEFAULT_FILE_PERMISSIONS: u32 = 0o666;
const TEMPORARY_FILE_PERMISSIONS: u32 = 0o600;

pub(crate) const NULL_DEVICE: &str = "/dev/null";
pub(crate) const LZMA_EXTENSION: &str = ".lzma";
pub(crate) const XZ_EXTENSION: &str = ".xz";
pub(crate) const TXZ_EXTENSION: &str = ".txz";
pub(crate) const GZ_EXTENSION: &str = ".gz";
pub(crate) const TGZ_EXTENSION: &str = ".tgz";
pub(crate) const ZSTD_EXTENSION: &str = ".zst";
pub(crate) const TZSTD_EXTENSION: &str = ".tzst";
pub(crate) const ZSTD_ALT_EXTENSION: &str = ".zstd";
pub(crate) const LZ4_EXTENSION: &str = ".lz4";
pub(crate) const TLZ4_EXTENSION: &str = ".tlz4";

// The native profile does not link optional format wrappers.
pub(crate) fn zlib_version() -> &'static str {
    "Unsupported"
}

pub(crate) fn lz4_version() -> &'static str {
    "Unsupported"
}

pub(crate) fn lzma_version() -> &'static str {
    "Unsupported"
}

/// Removes an unfinished regular output on scope exit or panic unwind.
/// Safe std does not expose an OS SIGINT hook; signal termination does not run Drop.
#[must_use]
struct OutputCleanup {
    path: PathBuf,
    device: u64,
    inode: u64,
    armed: bool,
}

impl OutputCleanup {
    fn arm(path: &Path, file: &File) -> io::Result<Option<Self>> {
        let metadata = file.metadata()?;
        Ok(metadata.is_file().then(|| Self {
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
            armed: true,
        }))
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn remove_unfinished(&self) -> io::Result<()> {
        match fs::symlink_metadata(&self.path) {
            Ok(metadata)
                if metadata.is_file()
                    && metadata.dev() == self.device
                    && metadata.ino() == self.inode =>
            {
                match fs::remove_file(&self.path) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                    result => result,
                }
            }
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

impl Drop for OutputCleanup {
    fn drop(&mut self) {
        if self.armed {
            if let Err(error) = self.remove_unfinished() {
                let _ = writeln!(
                    io::stderr().lock(),
                    "zstd: could not remove {}: {error}",
                    self.path.display()
                );
            }
        }
    }
}

/// Adds a native Rust panic backtrace without trying to intercept fatal OS signals.
pub(crate) fn add_abort_handler() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            previous(info);
            if Backtrace::capture().status() == BacktraceStatus::Disabled {
                let _ = writeln!(io::stderr().lock(), "{}", Backtrace::force_capture());
            }
        }));
    });
}

/// Mutable counters and I/O routing for a single file-processing invocation.
#[derive(Debug)]
struct FileContext {
    total_files: usize,
    has_stdin_input: bool,
    has_stdout_output: bool,
    current_file_index: usize,
    files_processed: usize,
    total_bytes_input: u64,
    total_bytes_output: u64,
}

impl Default for FileContext {
    fn default() -> Self {
        Self {
            total_files: 1,
            has_stdin_input: false,
            has_stdout_output: false,
            current_file_index: 0,
            files_processed: 0,
            total_bytes_input: 0,
            total_bytes_output: 0,
        }
    }
}

#[cfg(test)]
mod output_cleanup_tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn cleanup_removes_only_the_unfinished_output() -> io::Result<()> {
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("zstd-output-{}-{unique}", process::id()));
        fs::create_dir(&dir)?;
        let path = dir.join("output.zst");
        let moved = dir.join("moved.zst");

        let file = File::create_new(&path)?;
        let mut cleanup = OutputCleanup::arm(&path, &file)?.expect("regular output");
        cleanup.disarm();
        drop(cleanup);
        assert!(path.try_exists()?);

        let cleanup = OutputCleanup::arm(&path, &file)?.expect("regular output");
        fs::rename(&path, &moved)?;
        let replacement = File::create_new(&path)?;
        drop(cleanup);
        assert!(path.try_exists()?);

        drop(OutputCleanup::arm(&path, &replacement)?);
        assert!(!path.try_exists()?);
        fs::remove_file(moved)?;
        fs::remove_dir(dir)
    }
}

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
    #[allow(dead_code, reason = "Retain the upstream fatal diagnostic helper")]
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
    #[allow(dead_code, reason = "Retain the upstream checked diagnostic helper")]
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
    fn display_setters_update_progress_and_summary_independently() -> io::Result<()> {
        let mut display = FileDisplay::new(DisplayOptions {
            level: 1,
            progress: ProgressSetting::Auto,
        });
        let mut stderr = Vec::new();
        display.display_summary(&mut stderr, |out| write!(out, "hidden"))?;
        display.set_progress_setting(ProgressSetting::Enable);
        display.display_progress(&mut stderr, |out| write!(out, "progress "))?;
        display.set_progress_setting(ProgressSetting::Disable);
        display.display_progress(&mut stderr, |out| write!(out, "hidden"))?;
        display.set_notification_level(2);
        display.display_summary(&mut stderr, |out| write!(out, "summary"))?;
        assert_eq!(stderr, b"progress summary");
        Ok(())
    }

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

impl FileContext {
    fn set_has_stdout_output(&mut self, value: bool) {
        self.has_stdout_output = value;
    }

    fn set_total_files(&mut self, count: usize) {
        self.total_files = count;
    }

    fn determine_has_stdin_input(&mut self, inputs: &[Input]) {
        self.has_stdin_input |= inputs.contains(&Input::Stdin);
    }

    fn should_display_file_summary(&self, display: &FileDisplay) -> bool {
        self.total_files <= 1 || display.prefs.level >= 3
    }

    fn should_display_multiple_file_summary(&self) -> bool {
        self.files_processed >= 1 && self.total_files > 1
    }
}

impl FileDisplay {
    pub(crate) fn set_notification_level(&mut self, level: i32) {
        self.prefs.level = level;
    }

    pub(crate) fn set_progress_setting(&mut self, setting: ProgressSetting) {
        self.prefs.progress = setting;
    }
}

fn path_error(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: Some(path.to_owned()),
        source,
    }
}

fn remove_file(
    path: &Path,
    expected: Option<&Metadata>,
    display: &FileDisplay,
    stderr: &mut dyn Write,
) -> CliResult<()> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            if expected
                .is_some_and(|expected| !util::is_same_file_stat(path, path, expected, &metadata))
            {
                return Err(path_error(
                    path,
                    io::Error::other("file changed before removal"),
                ));
            }
            fs::remove_file(path).map_err(|error| path_error(path, error))?;
        }
        Ok(_) => display.display_level(2, stderr, |out| {
            writeln!(
                out,
                "zstd: Refusing to remove non-regular file {}",
                path.display()
            )
        })?,
        Err(_) => display.display_level(2, stderr, |out| {
            writeln!(
                out,
                "zstd: Failed to stat {} while trying to remove it",
                path.display()
            )
        })?,
    }
    Ok(())
}

enum OpenedSource {
    Stdin,
    File(File, Metadata),
}

impl OpenedSource {
    fn metadata(&self) -> Option<&Metadata> {
        match self {
            Self::Stdin => None,
            Self::File(_, metadata) => Some(metadata),
        }
    }
}

fn open_src_file(
    input: &Input,
    prefs: &FilePreferences,
    display: &FileDisplay,
    stderr: &mut dyn Write,
) -> CliResult<OpenedSource> {
    let Input::File(path) = input else {
        display.display_level(4, stderr, |out| writeln!(out, "Using stdin for input "))?;
        return Ok(OpenedSource::Stdin);
    };
    let check_type = |metadata: &Metadata| {
        let kind = metadata.file_type();
        if kind.is_file() || kind.is_fifo() || (prefs.allow_block_devices && kind.is_block_device())
        {
            Ok(())
        } else {
            Err(CliError::Policy(format!(
                "{} is not a regular file -- ignored",
                path.display()
            )))
        }
    };
    check_type(&fs::metadata(path).map_err(|error| path_error(path, error))?)?;
    let file = File::open(path).map_err(|error| path_error(path, error))?;
    let metadata = file.metadata().map_err(|error| path_error(path, error))?;
    check_type(&metadata)?;
    Ok(OpenedSource::File(file, metadata))
}

fn confirm(
    stdin: &mut dyn Read,
    stderr: &mut dyn Write,
    ctx: &FileContext,
    prompt: &str,
    abort: &str,
) -> CliResult<bool> {
    let confirmation =
        util::require_user_confirmation(stdin, stderr, prompt, abort, b"yY", ctx.has_stdin_input);
    if let Some(error) = confirmation.diagnostic_error.or(confirmation.input_error) {
        return Err(error.into());
    }
    Ok(confirmation.accepted)
}

fn open_dst_file(
    path: &Path,
    source: Option<(&Path, &Metadata)>,
    ctx: &FileContext,
    prefs: &FilePreferences,
    display: &FileDisplay,
    stdin: &mut dyn Read,
    stderr: &mut dyn Write,
) -> CliResult<(File, OutputKind, PathBuf)> {
    let same_source = |destination: &Metadata| {
        source.is_some_and(|(src, metadata)| {
            util::is_same_file_stat(src, path, metadata, destination)
        })
    };
    let refuse_same = || {
        CliError::Policy(
            "Refusing to open an output file which will overwrite the input file".into(),
        )
    };
    let existing = match fs::metadata(path) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(path_error(path, error)),
    };
    if existing.as_ref().is_some_and(same_source) {
        return Err(refuse_same());
    }
    let existed_as_regular_file = existing.as_ref().is_some_and(Metadata::is_file);
    if existed_as_regular_file {
        if path == Path::new(NULL_DEVICE) {
            return Err(CliError::Policy(format!(
                "{} is unexpectedly categorized as a regular file",
                path.display()
            )));
        }
        if !prefs.overwrite {
            let not_overwritten = || {
                CliError::Policy(format!(
                    "{} already exists; not overwritten",
                    path.display()
                ))
            };
            if display.prefs.level <= 1 {
                return Err(not_overwritten());
            }
            write!(stderr, "zstd: {} already exists; ", path.display())?;
            if !confirm(stdin, stderr, ctx, "overwrite (y/n) ? ", "Not overwritten ")? {
                return Err(not_overwritten());
            }
        }
        remove_file(path, existing.as_ref(), display, stderr)?;
    }
    let mut options = OpenOptions::new();
    let mode = if source.is_some_and(|(_, metadata)| metadata.is_file()) {
        TEMPORARY_FILE_PERMISSIONS
    } else {
        DEFAULT_FILE_PERMISSIONS
    };
    options.write(true).mode(mode);
    let mut opened_path = path.to_owned();
    if existing.is_none() {
        // Resolve a dangling link explicitly so its referent can still be created exclusively.
        // The initial metadata lookup rejects loops; bound this walk in case links change.
        for _ in 0..40 {
            match fs::symlink_metadata(&opened_path) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    let target =
                        fs::read_link(&opened_path).map_err(|error| path_error(path, error))?;
                    opened_path.set_file_name(target);
                }
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::NotFound => break,
                Err(error) => return Err(path_error(path, error)),
            }
        }
    }
    if existing.is_none() || existed_as_regular_file {
        // A path created during confirmation or between unlink and open is not ours to truncate.
        options.create_new(true);
    }
    let file = options
        .open(&opened_path)
        .map_err(|error| path_error(path, error))?;
    let actual = file.metadata().map_err(|error| path_error(path, error))?;
    if same_source(&actual) {
        return Err(refuse_same());
    }
    if actual.is_file() && existing.is_some() && !existed_as_regular_file {
        return Err(path_error(
            path,
            io::Error::other("output file changed before opening"),
        ));
    }
    Ok((
        file,
        OutputKind::NamedFile {
            existed_as_regular_file,
        },
        opened_path,
    ))
}

fn dictionary_file_stat(path: &Path) -> CliResult<Metadata> {
    let metadata = fs::metadata(path).map_err(|error| path_error(path, error))?;
    if !metadata.is_file() {
        return Err(CliError::Policy(format!(
            "Dictionary {} must be a regular file.",
            path.display()
        )));
    }
    Ok(metadata)
}

fn read_dictionary(path: &Path, metadata: &Metadata, limit: usize) -> CliResult<DictionaryBuffer> {
    let size = usize::try_from(metadata.len())
        .ok()
        .filter(|&size| size <= limit)
        .ok_or_else(|| {
            CliError::Policy(format!(
                "Dictionary file {} is too large (> {limit} bytes)",
                path.display()
            ))
        })?;
    let mut file = File::open(path).map_err(|error| path_error(path, error))?;
    let opened = file.metadata().map_err(|error| path_error(path, error))?;
    if !opened.is_file() || !util::is_same_file_stat(path, path, metadata, &opened) {
        return Err(path_error(
            path,
            io::Error::other("dictionary changed before opening"),
        ));
    }
    let mut bytes = allocate_io_buffer(size).map_err(|error| path_error(path, error))?;
    file.read_exact(&mut bytes)
        .map_err(|error| path_error(path, error))?;
    // Both original allocation modes use owned immutable bytes: safe std has no mmap.
    // Arc ownership also replaces explicit free/munmap and keeps the codec borrow valid.
    Ok(bytes.into())
}

fn extract_filename(path: &Path) -> &OsStr {
    let bytes = path.as_os_str().as_bytes();
    OsStr::from_bytes(bytes.rsplit(|&byte| byte == b'/').next().unwrap_or(bytes))
}

fn check_filename_collisions(
    paths: &[PathBuf],
    display: &FileDisplay,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    let mut names: Vec<_> = paths.iter().map(|path| extract_filename(path)).collect();
    names.sort_unstable_by(|a, b| util::compare_str(a, b));
    for pair in names.windows(2).filter(|pair| pair[0] == pair[1]) {
        display.display_level(2, stderr, |out| {
            writeln!(
                out,
                "WARNING: Two files have same filename: {}",
                pair[0].to_string_lossy()
            )
        })?;
    }
    Ok(())
}

fn create_filename_from_output_dir(path: &Path, directory: &Path) -> PathBuf {
    directory.join(extract_filename(path))
}

fn determine_compressed_name(input: &Input, directory: Option<&Path>, suffix: &str) -> Destination {
    let Input::File(path) = input else {
        return Destination::Stdout;
    };
    let mut result = directory
        .map(|dir| create_filename_from_output_dir(path, dir))
        .unwrap_or_else(|| path.clone())
        .into_os_string();
    result.push(suffix);
    Destination::File(result.into())
}

fn get_largest_file_size(inputs: &[Input]) -> Option<u64> {
    inputs.iter().try_fold(0, |largest, input| match input {
        Input::Stdin => None,
        Input::File(path) => util::get_file_size(path).map(|size| size.max(largest)),
    })
}

fn multi_files_concat_warning(
    ctx: &FileContext,
    prefs: &mut FilePreferences,
    destination: &Destination,
    display: &FileDisplay,
    display_level_cutoff: i32,
    stdio: &mut Stdio<'_>,
) -> CliResult<()> {
    if prefs.remove_source && (ctx.has_stdout_output || prefs.test_mode) {
        return Err(CliError::Policy(
            if ctx.has_stdout_output {
                "It's not allowed to remove input files when processed output is piped to stdout."
            } else {
                "Test mode shall not remove input files!"
            }
            .into(),
        ));
    }
    if prefs.test_mode || ctx.total_files <= 1 {
        return Ok(());
    }
    display.display_level(2, stdio.stderr, |out| match destination {
        Destination::Stdout => writeln!(
            out,
            "zstd: WARNING: all input files will be processed and concatenated into stdout. "
        ),
        Destination::File(path) => writeln!(
            out,
            "zstd: WARNING: all input files will be processed and concatenated into a single output file: {} ",
            path.display()
        ),
        _ => Ok(()),
    })?;
    if !matches!(destination, Destination::File(_) | Destination::Stdout) {
        return Ok(());
    }
    display.display_level(2, stdio.stderr, |out| {
        writeln!(
            out,
            "The concatenated output CANNOT regenerate original file names nor directory structure. "
        )
    })?;
    if prefs.remove_source {
        display.display_level(2, stdio.stderr, |out| {
            writeln!(
                out,
                "Since it's a destructive operation, input files will not be removed. "
            )
        })?;
        prefs.set_remove_source(false);
    }
    if ctx.has_stdout_output || prefs.overwrite {
        return Ok(());
    }
    if display.prefs.level <= display_level_cutoff
        || !confirm(
            stdio.stdin,
            stdio.stderr,
            ctx,
            "Proceed? (y/n): ",
            "Aborting...",
        )?
    {
        return Err(CliError::Policy(
            "Concatenating multiple processed inputs into a single output loses file metadata. Aborting.".into(),
        ));
    }
    Ok(())
}

fn highbit64(value: u64) -> u32 {
    value.ilog2()
}

fn adjust_memory_limit_for_patch(
    prefs: &mut FilePreferences,
    dictionary_size: u64,
    source_size: Option<u64>,
) -> CliResult<()> {
    let source_size = source_size.ok_or_else(|| {
        CliError::Policy("Using --patch-from with stdin requires --stream-size".into())
    })?;
    let max_size = (prefs.memory_limit.unwrap_or_default() as u64)
        .max(dictionary_size)
        .max(source_size);
    let max_window = 1u64 << CompressionParameters::WINDOW_LOG_RANGE.end();
    if max_size > max_window {
        return Err(CliError::Policy(format!(
            "Can't handle files larger than {} GB",
            max_window / GB as u64
        )));
    }
    prefs.set_memory_limit(max_size as usize);
    Ok(())
}

fn cycle_log(chain_log: u32, strategy: Strategy) -> u32 {
    debug_assert!(chain_log > 1);
    chain_log - u32::from(strategy >= Strategy::BtLazy2)
}

fn adjust_parameters_for_patch(
    prefs: &mut FilePreferences,
    options: &mut EncoderOptions,
    dictionary_size: u64,
    source_size: Option<u64>,
    display: &FileDisplay,
    stderr: &mut dyn Write,
) -> CliResult<()> {
    adjust_memory_limit_for_patch(prefs, dictionary_size, source_size)?;
    let file_log = source_size
        .filter(|&size| size != 0)
        .map_or(1, |size| highbit64(size) + 1);
    let parameters =
        encode::parameters_for_level(options.level, source_size, dictionary_size as usize)
            .compression;
    let range = CompressionParameters::WINDOW_LOG_RANGE;
    if file_log > *range.end() {
        display.display_level(1, stderr, |out| {
            writeln!(
                out,
                "Max window log exceeded by file (compression ratio will suffer)"
            )
        })?;
    }
    options.search.window_log = Some(file_log.clamp(*range.start(), *range.end()));
    if file_log > cycle_log(parameters.chain_log, parameters.strategy) {
        if prefs.long_distance.mode != ParameterSwitch::Enable {
            display.display_level(2, stderr, |out| {
                writeln!(out, "long mode automatically triggered")
            })?;
        }
        prefs.set_long_distance_matching(true);
    }
    if parameters.strategy >= Strategy::BtOpt {
        display.display_level(4, stderr, |out| {
            writeln!(out, "[Optimal parser notes] Consider the following to improve patch size at the cost of speed:")?;
            writeln!(out, "- Set a larger targetLength (e.g. --zstd=targetLength=4096)")?;
            writeln!(out, "- Set a larger chainLog (e.g. --zstd=chainLog={})", CompressionParameters::CHAIN_LOG_RANGE.end())?;
            writeln!(out, "- Set a larger LDM hashLog (e.g. --zstd=ldmHashLog={})", CompressionParameters::LDM_HASH_LOG_RANGE.end())?;
            writeln!(out, "- Set a smaller LDM rateLog (e.g. --zstd=ldmHashRateLog={})", CompressionParameters::LDM_HASH_RATE_LOG_RANGE.start())?;
            writeln!(out, "Also consider playing around with searchLog and hashLog")
        })?;
    }
    Ok(())
}

struct CompressionResources<'io> {
    dictionary: Option<(PathBuf, Metadata)>,
    dictionary_bytes: u64,
    encoder: Encoder,
    write: WritePool<'io>,
    read: ReadPool<'io>,
}

impl<'io> CompressionResources<'io> {
    fn new(
        scope: &'io thread::Scope<'io, '_>,
        prefs: &mut FilePreferences,
        dictionary: Option<&DictionaryFile>,
        max_source_size: Option<u64>,
        mut options: EncoderOptions,
        display: &FileDisplay,
        stderr: &mut dyn Write,
    ) -> CliResult<Self> {
        display.display_level(6, stderr, |out| writeln!(out, "FIO_createCResources "))?;
        let dictionary = dictionary
            .map(|dictionary| {
                let path = match dictionary {
                    DictionaryFile::Dictionary(path) | DictionaryFile::Prefix(path) => path,
                };
                dictionary_file_stat(path).map(|metadata| (path.to_owned(), metadata))
            })
            .transpose()?;
        let dictionary_bytes = dictionary.as_ref().map_or(0, |(_, stat)| stat.len());
        if prefs.patch_from {
            adjust_parameters_for_patch(
                prefs,
                &mut options,
                dictionary_bytes,
                prefs.stream_size.or(max_source_size),
                display,
                stderr,
            )?;
        }

        if prefs.adaptive_mode
            && prefs.long_distance.mode != ParameterSwitch::Enable
            && options.search.window_log.is_none_or(|log| log == 0)
        {
            options.search.window_log = Some(ADAPT_WINDOW_LOG_DEFAULT);
        }
        options.frame = prefs.frame;
        options.workers = prefs.workers;
        options.long_distance = prefs.long_distance;
        options.row_match_finder = prefs.row_match_finder;
        options.literal_compression = prefs.literal_compression;
        options.source_size_hint = prefs.source_size_hint;
        options.target_compressed_block_size = prefs.target_compressed_block_size;
        options.dedicated_dictionary_search = true;
        display.display_level(5, stderr, |out| {
            writeln!(out, "set nb workers = {} ", options.workers.workers)
        })?;
        if let Some(log) = options.workers.overlap_log {
            display.display_level(3, stderr, |out| writeln!(out, "set overlapLog = {log} "))?;
        }

        let mut encoder = Encoder::new(options)?;
        if let Some((path, stat)) = &dictionary {
            display.display_level(4, stderr, |out| {
                writeln!(out, "Loading {} as dictionary ", path.display())
            })?;
            let limit = if prefs.patch_from {
                prefs.memory_limit.unwrap_or_default()
            } else {
                DICT_SIZE_MAX
            };
            let bytes = read_dictionary(path, stat, limit)?;
            if prefs.patch_from {
                encoder.set_prefix(bytes, DictionaryContentType::Raw)?;
            } else {
                encoder.load_dictionary(bytes, DictionaryContentType::Auto)?;
            }
        }

        Ok(Self {
            encoder,
            dictionary,
            dictionary_bytes,
            write: WritePool::new(
                scope,
                prefs.async_io,
                prefs.sparse,
                prefs.test_mode,
                encode::RECOMMENDED_OUTPUT_SIZE,
            )?,
            read: ReadPool::new(scope, prefs.async_io, encode::RECOMMENDED_INPUT_SIZE)?,
        })
    }

    fn finish(self) -> io::Result<()> {
        let write = self.write.free();
        write.and(self.read.free())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpeedChange {
    NoChange,
    Slower,
    Faster,
}

pub(crate) struct Adaptation {
    last_update: Instant,
    previous_update: Option<FrameProgression>,
    previous_correction: Option<FrameProgression>,
    change: SpeedChange,
    flush_waiting: bool,
    input_presented: u64,
    input_blocked: u64,
    last_job: u32,
}

impl Adaptation {
    pub(crate) fn new() -> Self {
        Self {
            last_update: Instant::now(),
            previous_update: None,
            previous_correction: None,
            change: SpeedChange::NoChange,
            flush_waiting: false,
            input_presented: 0,
            input_blocked: 0,
            last_job: 0,
        }
    }

    pub(crate) fn update(
        &mut self,
        encoder: &mut Encoder,
        available_to_flush: usize,
        consumed: usize,
        levels: &RangeInclusive<i32>,
        level: &mut i32,
    ) -> CliResult<()> {
        self.input_presented += 1;
        self.input_blocked += u64::from(consumed == 0);
        self.flush_waiting |= available_to_flush == 0;
        if self.last_update.elapsed().as_micros() <= REFRESH_RATE_MICROS {
            return Ok(());
        }
        self.last_update = Instant::now();
        let progress = encoder.frame_progression();
        let workers = encoder.options().workers.workers;
        if progress.current_job_id > 1 {
            let previous = self.previous_update.replace(progress);
            let produced = progress.produced - previous.map_or(0, |p| p.produced);
            let flushed = progress.flushed - previous.map_or(0, |p| p.flushed);
            if (progress.consumed == previous.map_or(0, |p| p.consumed)
                && progress.active_workers == 0)
                || (produced > flushed * 9 / 8 && !self.flush_waiting)
            {
                self.change = SpeedChange::Slower;
            }
            self.flush_waiting = false;
        }
        if progress.current_job_id <= self.last_job {
            return Ok(());
        }
        if progress.current_job_id as usize > workers + 1 {
            if self.input_blocked == 0 {
                self.change = SpeedChange::Slower;
            } else if self.change == SpeedChange::NoChange {
                let previous = self.previous_correction.replace(progress);
                let produced = progress.produced - previous.map_or(0, |p| p.produced);
                let flushed = progress.flushed - previous.map_or(0, |p| p.flushed);
                let ingested = progress.ingested - previous.map_or(0, |p| p.ingested);
                let consumed = progress.consumed - previous.map_or(0, |p| p.consumed);
                if self.input_blocked > self.input_presented / 8
                    && flushed * 33 / 32 > produced
                    && ingested * 33 / 32 > consumed
                {
                    self.change = SpeedChange::Faster;
                }
            }
            self.input_blocked = 0;
            self.input_presented = 0;
        }

        match self.change {
            SpeedChange::Slower => {
                *level = (*level + 1)
                    .min(encode::MAX_COMPRESSION_LEVEL)
                    .min(*levels.end());
                *level += i32::from(*level == 0);
            }
            SpeedChange::Faster => {
                *level = (*level - 1).max(*levels.start());
                *level -= i32::from(*level == 0);
            }
            SpeedChange::NoChange => {}
        }
        if self.change != SpeedChange::NoChange {
            encoder.set_parameter(EncoderParameter::CompressionLevel, *level)?;
        }
        self.change = SpeedChange::NoChange;
        self.last_job = progress.current_job_id;
        Ok(())
    }
}

const COMPRESSED_FILE_EXTENSIONS: &[&str] = &[
    ZSTD_EXTENSION,
    TZSTD_EXTENSION,
    GZ_EXTENSION,
    TGZ_EXTENSION,
    LZMA_EXTENSION,
    XZ_EXTENSION,
    TXZ_EXTENSION,
    LZ4_EXTENSION,
    TLZ4_EXTENSION,
    ".7z",
    ".aa3",
    ".aac",
    ".aar",
    ".ace",
    ".alac",
    ".ape",
    ".apk",
    ".apng",
    ".arc",
    ".archive",
    ".arj",
    ".ark",
    ".asf",
    ".avi",
    ".avif",
    ".ba",
    ".br",
    ".bz2",
    ".cab",
    ".cdx",
    ".chm",
    ".cr2",
    ".divx",
    ".dmg",
    ".dng",
    ".docm",
    ".docx",
    ".dotm",
    ".dotx",
    ".dsft",
    ".ear",
    ".eftx",
    ".emz",
    ".eot",
    ".epub",
    ".f4v",
    ".flac",
    ".flv",
    ".gho",
    ".gif",
    ".gifv",
    ".gnp",
    ".iso",
    ".jar",
    ".jpeg",
    ".jpg",
    ".jxl",
    ".lz",
    ".lzh",
    ".m4a",
    ".m4v",
    ".mkv",
    ".mov",
    ".mp2",
    ".mp3",
    ".mp4",
    ".mpa",
    ".mpc",
    ".mpe",
    ".mpeg",
    ".mpg",
    ".mpl",
    ".mpv",
    ".msi",
    ".odp",
    ".ods",
    ".odt",
    ".ogg",
    ".ogv",
    ".otp",
    ".ots",
    ".ott",
    ".pea",
    ".png",
    ".pptx",
    ".qt",
    ".rar",
    ".s7z",
    ".sfx",
    ".sit",
    ".sitx",
    ".sqx",
    ".svgz",
    ".swf",
    ".tbz2",
    ".tib",
    ".tlz",
    ".vob",
    ".war",
    ".webm",
    ".webp",
    ".wma",
    ".wmv",
    ".woff",
    ".woff2",
    ".wvl",
    ".xlsx",
    ".xpi",
    ".xps",
    ".zip",
    ".zipx",
    ".zoo",
    ".zpaq",
];

impl CompressionType {
    fn suffix(self) -> &'static str {
        match self {
            Self::Zstd => ZSTD_EXTENSION,
            Self::Gzip => GZ_EXTENSION,
            Self::Xz => XZ_EXTENSION,
            Self::Lzma => LZMA_EXTENSION,
            Self::Lz4 => LZ4_EXTENSION,
        }
    }
}

fn display_compression_parameters(
    prefs: &FilePreferences,
    display: &FileDisplay,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    display.display_level(4, stderr, |out| {
        write!(out, "--format={}", prefs.compression_type.suffix())?;
        write!(
            out,
            "{}{}{} --block-size={}",
            match prefs.sparse {
                ParameterSwitch::Auto => "",
                ParameterSwitch::Enable => " --sparse",
                ParameterSwitch::Disable => " --no-sparse",
            },
            if prefs.frame.write_dictionary_id {
                ""
            } else {
                " --no-dictID"
            },
            if prefs.frame.write_checksum {
                ""
            } else {
                " --no-check"
            },
            prefs.workers.job_size.unwrap_or_default(),
        )?;
        if prefs.adaptive_mode {
            let levels = &prefs.adaptive_levels;
            write!(out, " --adapt=min={},max={}", levels.start(), levels.end())?;
        }
        write!(
            out,
            "{}{}",
            match prefs.row_match_finder {
                ParameterSwitch::Auto => "",
                ParameterSwitch::Enable => " --row-match-finder",
                ParameterSwitch::Disable => " --no-row-match-finder",
            },
            if prefs.workers.rsyncable {
                " --rsyncable"
            } else {
                ""
            },
        )?;
        if let Some(size) = prefs.stream_size {
            write!(out, " --stream-size={}", size as u32)?;
        }
        if let Some(size) = prefs.source_size_hint {
            write!(out, " --size-hint={size}")?;
        }
        if let Some(size) = prefs.target_compressed_block_size {
            write!(out, " --target-compressed-block-size={}", size as u32)?;
        }
        writeln!(
            out,
            "{} --memory={} --threads={}{} --{}content-size",
            match prefs.literal_compression {
                ParameterSwitch::Auto => "",
                ParameterSwitch::Enable => " --compress-literals",
                ParameterSwitch::Disable => " --no-compress-literals",
            },
            prefs.memory_limit.unwrap_or(128 * MB),
            prefs.workers.workers,
            if prefs.exclude_compressed {
                " --exclude-compressed"
            } else {
                ""
            },
            if prefs.frame.write_content_size {
                ""
            } else {
                "no-"
            },
        )
    })
}

fn human_size(size: u64, display: &FileDisplay, width: usize, suffix_width: usize) -> String {
    let util::HumanReadableSize {
        value,
        precision,
        suffix,
    } = if display.prefs.level < 4 {
        util::make_human_readable_size(size)
    } else if size < 1 << 53 {
        util::HumanReadableSize {
            value: size as f64,
            precision: 0,
            suffix: " B",
        }
    } else {
        util::HumanReadableSize {
            value: size as f64 / MB as f64,
            precision: 2,
            suffix: " MiB",
        }
    };
    format!("{value:>width$.precision$}{suffix:>suffix_width$}")
}

fn display_compression_progress(
    display: &mut FileDisplay,
    stderr: &mut dyn Write,
    ctx: &FileContext,
    input_name: &str,
    file_size: Option<u64>,
    level: i32,
    progress: FrameProgression,
) -> io::Result<()> {
    let verbose = display.prefs.level >= 3;
    let consumed = human_size(
        progress.consumed,
        display,
        if verbose { 5 } else { 6 },
        if verbose { 0 } else { 4 },
    );
    let produced = human_size(progress.produced, display, 5, 0);
    let buffered = human_size(
        progress.ingested.saturating_sub(progress.consumed),
        display,
        5,
        0,
    );
    let total = file_size.map(|size| human_size(size, display, 6, 4));
    let ratio = progress.produced as f64 / progress.consumed.max(1) as f64 * 100.0;
    display.display_update_progress(stderr, |out| {
        write!(out, "\r{:79}\r", "")?;
        if verbose {
            write!(
                out,
                "(L{level}) Buffered:{buffered} - Consumed:{consumed} - Compressed:{produced} => {ratio:.2}% "
            )?;
        } else {
            if ctx.total_files > 1 {
                write!(out, "Compress: {}/{} files. Current: ", ctx.current_file_index + 1, ctx.total_files)?;
                let bytes = input_name.as_bytes();
                if bytes.len() > 18 {
                    write!(out, "...{} ", String::from_utf8_lossy(&bytes[bytes.len() - 15..]))?;
                } else {
                    write!(out, "{input_name:>18} ")?;
                }
            }
            write!(out, "Read:{consumed} ")?;
            if let Some(total) = total {
                write!(out, "/{total}")?;
            }
            write!(out, " ==> {ratio:2.0}%")?;
        }
        Ok(())
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep typed I/O and policy borrows separate"
)]
fn compress_zstd_frame(
    resources: &mut CompressionResources<'_>,
    prefs: &FilePreferences,
    ctx: &FileContext,
    input_name: &str,
    file_size: Option<u64>,
    mut level: i32,
    display: &mut FileDisplay,
    stderr: &mut dyn Write,
) -> CliResult<TransferStats> {
    display.display_level(6, stderr, |out| {
        writeln!(out, "compression using zstd format ")
    })?;
    let encoder = &mut resources.encoder;
    encoder.reset(ResetDirective::Session)?;
    let pledge = file_size.or(prefs.stream_size);
    encoder.set_pledged_size(pledge)?;
    display.display_level(4, stderr, |out| {
        let window_log = match encoder.options().search.window_log {
            Some(log) if log != 0 => log,
            _ if prefs.long_distance.mode == ParameterSwitch::Enable => {
                FrameHeader::DEFAULT_WINDOW_LOG_LIMIT
            }
            _ => {
                encode::parameters_for_level(level, file_size, 0)
                    .compression
                    .window_log
            }
        };
        let window_size = (1u64 << window_log).min(pledge.unwrap_or(u64::MAX)).max(1);
        writeln!(
            out,
            "Decompression will require {} of memory",
            human_size(window_size, display, 0, 0)
        )
    })?;

    let mut stats = TransferStats::default();
    let mut adaptation = prefs.adaptive_mode.then(Adaptation::new);
    let mut job = resources.write.acquire_job()?;
    loop {
        let added = resources.read.fill_buffer(encode::RECOMMENDED_INPUT_SIZE)?;
        stats.input_bytes += added as u64;
        display.display_level(6, stderr, |out| {
            writeln!(out, "fread {added} bytes from source ")
        })?;
        let end = resources.read.buffer().is_empty() || file_size == Some(stats.input_bytes);
        // On first-call End the encoder derives its own pledge from the empty input.
        let empty_unknown_input = file_size.is_none() && end && stats.input_bytes == 0;
        if let Some(expected) = pledge.filter(|_| !empty_unknown_input) {
            if (end && stats.input_bytes != expected) || stats.input_bytes > expected {
                return Err(CliError::Policy(format!(
                    "Read error : Incomplete read : {} / {expected} B",
                    stats.input_bytes
                )));
            }
        }
        let directive = if end {
            EndDirective::End
        } else {
            EndDirective::Continue
        };
        while end || !resources.read.buffer().is_empty() {
            let to_flush = encoder.to_flush_now();
            // encode_step replaces C's input/output buffer structs with slices and deltas.
            let StreamProgress {
                consumed,
                produced,
                status,
            } = encoder.encode_step(resources.read.buffer(), &mut job.buffer, directive)?;
            resources.read.consume_bytes(consumed);
            if produced != 0 {
                job.used_buffer_size = produced;
                job = resources.write.enqueue_and_reacquire_write_job(job)?;
                stats.output_bytes += produced as u64;
            }
            let finished = status == EncodeStatus::FrameFinished;
            if finished {
                if !end || !resources.read.buffer().is_empty() {
                    return Err(CodecError::WrongSourceSize.into());
                }
            } else if let Some(adaptation) = &mut adaptation {
                adaptation.update(
                    encoder,
                    to_flush,
                    consumed,
                    &prefs.adaptive_levels,
                    &mut level,
                )?;
            }
            if display.should_display_progress() && display.ready_for_update(Instant::now()) {
                display_compression_progress(
                    display,
                    stderr,
                    ctx,
                    input_name,
                    file_size,
                    level,
                    encoder.frame_progression(),
                )?;
            }
            if finished {
                resources.write.release_io_job(job);
                resources.write.sparse_write_end()?;
                return Ok(stats);
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep typed I/O and policy borrows separate"
)]
fn compress_filename_internal(
    resources: &mut CompressionResources<'_>,
    prefs: &FilePreferences,
    ctx: &mut FileContext,
    input_name: &str,
    output_name: &str,
    file_size: Option<u64>,
    level: i32,
    display: &mut FileDisplay,
    stderr: &mut dyn Write,
    trace: Option<&TraceSink>,
) -> CliResult<()> {
    let start = Instant::now();
    display.display_level(5, stderr, |out| {
        writeln!(
            out,
            "{input_name}: {} bytes ",
            file_size.unwrap_or(u64::MAX)
        )
    })?;
    let unsupported_format = |name, feature| {
        CliError::Policy(format!(
            "{input_name}: file cannot be compressed as {name} (zstd compiled without {feature}) -- ignored"
        ))
    };
    let stats = match prefs.compression_type {
        CompressionType::Zstd => compress_zstd_frame(
            resources, prefs, ctx, input_name, file_size, level, display, stderr,
        )?,
        CompressionType::Gzip => return Err(unsupported_format("gzip", "ZSTD_GZCOMPRESS")),
        CompressionType::Xz | CompressionType::Lzma => {
            return Err(unsupported_format("xz/lzma", "ZSTD_LZMACOMPRESS"));
        }
        CompressionType::Lz4 => return Err(unsupported_format("lz4", "ZSTD_LZ4COMPRESS")),
    };
    ctx.total_bytes_input += stats.input_bytes;
    ctx.total_bytes_output += stats.output_bytes;
    display.display_progress(stderr, |out| write!(out, "\r{:79}\r", ""))?;
    if ctx.should_display_file_summary(display) {
        display.display_summary(stderr, |out| {
            let input_size = human_size(stats.input_bytes, display, 6, 0);
            let output_size = human_size(stats.output_bytes, display, 6, 0);
            if stats.input_bytes == 0 {
                writeln!(out, "{input_name:<20} :  ({input_size} => {output_size}, {output_name}) ")
            } else {
                let ratio = stats.output_bytes as f64 / stats.input_bytes as f64 * 100.0;
                writeln!(
                    out,
                    "{input_name:<20} :{ratio:6.2}%   ({input_size} => {output_size}, {output_name}) "
                )
            }
        })?;
    }
    let elapsed = start.elapsed();
    // Stable std measures elapsed wall time, not the process CPU time used by clock().
    display.display_level(4, stderr, |out| {
        writeln!(
            out,
            "{input_name:<20} : Completed in {:.2} sec",
            elapsed.as_secs_f64()
        )
    })?;
    if let Some(trace) = trace {
        trace.record(&TraceEvent {
            method: TraceMethod::Compress {
                level,
                workers: prefs.workers.workers,
            },
            streaming: true,
            dictionary_bytes: resources.dictionary_bytes,
            uncompressed_bytes: stats.input_bytes,
            compressed_bytes: stats.output_bytes,
            elapsed,
        })?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep typed I/O and policy borrows separate"
)]
fn compress_filename_dst_file<'io>(
    resources: &mut CompressionResources<'io>,
    prefs: &FilePreferences,
    ctx: &mut FileContext,
    input: &Input,
    source: OpenedSource,
    destination: &Destination,
    level: i32,
    display: &mut FileDisplay,
    stdin: &'io mut (dyn Read + Send),
    stdout: &'io mut (dyn Write + Send),
    stderr: &mut dyn Write,
    trace: Option<&TraceSink>,
) -> CliResult<()> {
    let (src_file, src_metadata) = match source {
        OpenedSource::Stdin => (None, None),
        OpenedSource::File(file, metadata) => (Some(file), Some(metadata)),
    };
    let input_path = match input {
        Input::Stdin => None,
        Input::File(path) => Some(path.as_path()),
    };
    let regular_source = src_metadata.as_ref().filter(|metadata| metadata.is_file());
    let output_path = match destination {
        Destination::Stdout => None,
        Destination::File(path) => Some(path.as_path()),
        _ => {
            return Err(CliError::Policy(
                "Unresolved compression destination".into(),
            ))
        }
    };

    let owns_destination = resources.write.target().is_none() && !prefs.test_mode;
    let mut cleanup = None;
    let mut metadata_handle = None;
    if owns_destination {
        if let Some(path) = output_path {
            display.display_level(6, stderr, |out| {
                writeln!(
                    out,
                    "FIO_compressFilename_dstFile: opening dst: {} ",
                    path.display()
                )
            })?;
            let (file, kind, opened_path) = open_dst_file(
                path,
                input_path.zip(src_metadata.as_ref()),
                ctx,
                prefs,
                display,
                stdin,
                stderr,
            )?;
            cleanup =
                OutputCleanup::arm(&opened_path, &file).map_err(|error| path_error(path, error))?;
            if prefs.sparse == ParameterSwitch::Auto
                && matches!(
                    kind,
                    OutputKind::NamedFile {
                        existed_as_regular_file: false
                    }
                )
            {
                display.display_level(4, stderr, |out| {
                    writeln!(
                        out,
                        "Sparse File Support is disabled when output is not a file "
                    )
                })?;
            }
            if regular_source.is_some() && cleanup.is_some() {
                metadata_handle = Some(file.try_clone().map_err(|error| path_error(path, error))?);
            }
            resources.write.set_file(Some(file), kind)?;
        } else {
            display.display_level(4, stderr, |out| writeln!(out, "Using stdout for output "))?;
            if prefs.sparse == ParameterSwitch::Auto {
                display.display_level(4, stderr, |out| {
                    writeln!(
                        out,
                        "Sparse File Support is automatically disabled on stdout ; try --sparse "
                    )
                })?;
            }
            resources.write.set_stdout(stdout)?;
        }
    }

    let input_name = input_path.map_or_else(|| r"/*stdin*\".into(), Path::to_string_lossy);
    let output_name = output_path.map_or_else(|| r"/*stdout*\".into(), Path::to_string_lossy);
    let processing = match src_file {
        Some(file) => resources.read.set_file(Some(file)),
        None => resources.read.set_stdin(stdin),
    }
    .map_err(|error| CliError::Io {
        path: input_path.map(Path::to_owned),
        source: error,
    })
    .and_then(|()| {
        compress_filename_internal(
            resources,
            prefs,
            ctx,
            &input_name,
            &output_name,
            regular_source.map(Metadata::len),
            level,
            display,
            stderr,
            trace,
        )
    });

    let close_output = if owns_destination {
        resources.write.close_file().map_err(|error| CliError::Io {
            path: output_path.map(Path::to_owned),
            source: error,
        })
    } else {
        Ok(())
    };
    let close_input = resources.read.close_file().map_err(|error| CliError::Io {
        path: input_path.map(Path::to_owned),
        source: error,
    });
    processing.and(close_output).and(close_input)?;

    if let (Some(path), Some(file), Some(metadata)) = (output_path, metadata_handle, regular_source)
    {
        let updated = util::set_fd_stat(Some(&file), path, metadata);
        let times = metadata.modified().and_then(|modified| {
            file.set_times(
                FileTimes::new()
                    .set_accessed(SystemTime::now())
                    .set_modified(modified),
            )
        });
        if !matches!(updated, Ok(0)) || times.is_err() {
            display.display_level(4, stderr, |out| {
                writeln!(
                    out,
                    "zstd: could not copy all metadata to {}",
                    path.display()
                )
            })?;
        }
    }
    if let Some(cleanup) = &mut cleanup {
        cleanup.disarm();
    }
    Ok(())
}

fn verify_compression_source(
    path: &Path,
    metadata: &Metadata,
    dictionary: Option<&(PathBuf, Metadata)>,
) -> CliResult<()> {
    if metadata.is_dir() {
        return Err(CliError::Policy(format!(
            "{} is a directory -- ignored",
            path.display()
        )));
    }
    if dictionary.is_some_and(|(dictionary_path, dictionary_stat)| {
        util::is_same_file_stat(path, dictionary_path, metadata, dictionary_stat)
    }) {
        return Err(CliError::Policy(format!(
            "cannot use {} as an input file and dictionary",
            path.display()
        )));
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep typed I/O and policy borrows separate"
)]
fn compress_filename_src_file<'io>(
    resources: &mut CompressionResources<'io>,
    prefs: &FilePreferences,
    ctx: &mut FileContext,
    input: &Input,
    destination: &Destination,
    level: i32,
    display: &mut FileDisplay,
    stdio: &'io mut Stdio<'_>,
    trace: Option<&TraceSink>,
) -> CliResult<()> {
    if let Input::File(path) = input {
        if let Ok(metadata) = fs::metadata(path) {
            verify_compression_source(path, &metadata, resources.dictionary.as_ref())?;
        }
        if prefs.exclude_compressed && util::is_compressed_file(path, COMPRESSED_FILE_EXTENSIONS) {
            display.display_level(4, stdio.stderr, |out| {
                writeln!(out, "File is already compressed : {} ", path.display())
            })?;
            return Ok(());
        }
    }
    let source = open_src_file(input, prefs, display, stdio.stderr)?;
    if let (Input::File(path), Some(metadata)) = (input, source.metadata()) {
        verify_compression_source(path, metadata, resources.dictionary.as_ref())?;
    }
    let source_metadata = source.metadata().cloned();
    let threaded = prefs.async_io
        && source_metadata
            .as_ref()
            .and_then(util::get_file_size_stat)
            .is_none_or(|size| size >= 3 * MAX_BLOCK_SIZE as u64);
    resources.read.set_async(threaded)?;
    resources.write.set_async(threaded)?;

    let remove_source = prefs.remove_source && !ctx.has_stdout_output && !prefs.test_mode;
    compress_filename_dst_file(
        resources,
        prefs,
        ctx,
        input,
        source,
        destination,
        level,
        display,
        &mut *stdio.stdin,
        &mut *stdio.stdout,
        stdio.stderr,
        trace,
    )?;
    ctx.files_processed += 1;
    if let Input::File(path) = input {
        if remove_source {
            remove_file(path, source_metadata.as_ref(), display, stdio.stderr)?;
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep typed I/O and policy borrows separate"
)]
fn compress_filename(
    prefs: &mut FilePreferences,
    input: &Input,
    destination: &Destination,
    dictionary: Option<&DictionaryFile>,
    options: EncoderOptions,
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
    trace: Option<&TraceSink>,
) -> CliResult<()> {
    let mut ctx = FileContext::default();
    let inputs = std::slice::from_ref(input);
    ctx.set_total_files(inputs.len());
    ctx.determine_has_stdin_input(inputs);
    let suffix = prefs.compression_type.suffix();
    let resolved = match destination {
        Destination::Auto => determine_compressed_name(input, None, suffix),
        Destination::FlatDirectory(dir) => determine_compressed_name(input, Some(dir), suffix),
        Destination::MirroredDirectory(root) => match input {
            Input::Stdin => Destination::Stdout,
            Input::File(path) => {
                let dir = util::create_mirrored_dest_dir_name(path, root).ok_or_else(|| {
                    CliError::Policy(format!("Cannot mirror input path {}", path.display()))
                })?;
                util::mirror_source_files_directories(std::slice::from_ref(path), root);
                determine_compressed_name(input, Some(&dir), suffix)
            }
        },
        other => other.clone(),
    };
    ctx.set_has_stdout_output(matches!(resolved, Destination::Stdout));
    let mut file_display = FileDisplay::new(DisplayOptions::default());
    file_display.set_notification_level(display.level);
    file_display.set_progress_setting(display.progress);
    if let Some(size) = prefs.workers.job_size {
        prefs.set_block_size(size, &file_display, stdio.stderr)?;
    }
    if prefs.workers.overlap_log.is_some() {
        prefs.set_overlap_log(prefs.workers.overlap_log, &file_display, stdio.stderr)?;
    }
    multi_files_concat_warning(
        &ctx,
        prefs,
        &resolved,
        &file_display,
        DISPLAY_LEVEL_DEFAULT,
        stdio,
    )?;
    display_compression_parameters(prefs, &file_display, stdio.stderr)?;
    thread::scope(|scope| {
        let mut resources = CompressionResources::new(
            scope,
            prefs,
            dictionary,
            get_largest_file_size(inputs),
            options,
            &file_display,
            stdio.stderr,
        )?;
        let result = compress_filename_src_file(
            &mut resources,
            prefs,
            &mut ctx,
            input,
            &resolved,
            options.level,
            &mut file_display,
            stdio,
            trace,
        );
        result.and(resources.finish().map_err(CliError::from))
    })
}

#[derive(Clone, Copy)]
enum BatchMode {
    Compress(EncoderOptions),
    Decompress(DecoderOptions),
}

struct InputFailure {
    error: CliError,
    reported: bool,
}

impl From<CliError> for InputFailure {
    fn from(error: CliError) -> Self {
        Self {
            error,
            reported: false,
        }
    }
}

impl From<io::Error> for InputFailure {
    fn from(error: io::Error) -> Self {
        Self::from(CliError::from(error))
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "Avoid a new allocation for per-batch codec resources"
)]
enum BatchResources<'io> {
    Compress(CompressionResources<'io>, i32),
    Decompress(DecompressionResources<'io>),
}

impl<'io> BatchResources<'io> {
    fn write(&mut self) -> &mut WritePool<'io> {
        match self {
            Self::Compress(resources, _) => &mut resources.write,
            Self::Decompress(resources) => &mut resources.write,
        }
    }

    fn finish(self) -> io::Result<()> {
        match self {
            Self::Compress(resources, _) => resources.finish(),
            Self::Decompress(resources) => resources.finish(),
        }
    }
}

// Each pool binding keeps its stream borrow until the worker has drained it.
// Independent slots allow successive bindings to borrow the same process streams.
struct StreamSlot<'a, T: ?Sized>(&'a Mutex<&'a mut T>);

impl<T: Read + ?Sized> Read for StreamSlot<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("Input stream poisoned"))?
            .read(buf)
    }
}

impl<T: Write + ?Sized> Write for StreamSlot<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("Output stream poisoned"))?
            .write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("Output stream poisoned"))?
            .flush()
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep typed I/O and policy borrows separate"
)]
fn process_file_batch(
    command: &FileCommand,
    destination: &Destination,
    mut prefs: FilePreferences,
    mode: BatchMode,
    display: DisplayOptions,
    stdio: &mut Stdio<'_>,
    trace: Option<&TraceSink>,
    stdout_fd: Option<BorrowedFd<'_>>,
) -> CliResult<()> {
    let inputs = &command.inputs;
    if inputs.is_empty() {
        return Err(CliError::Policy("No input files to process".into()));
    }
    let mut ctx = FileContext::default();
    ctx.set_total_files(inputs.len());
    ctx.determine_has_stdin_input(inputs);
    ctx.set_has_stdout_output(
        !prefs.test_mode
            && match destination {
                Destination::Stdout => true,
                Destination::File(_) => false,
                // In a multi-input batch, stdin's implicit stdout is not a shared destination.
                Destination::Auto
                | Destination::FlatDirectory(_)
                | Destination::MirroredDirectory(_) => inputs.len() == 1 && ctx.has_stdin_input,
            },
    );
    let mut display = FileDisplay::new(display);
    let shared = inputs.len() > 1
        && !prefs.test_mode
        && matches!(destination, Destination::Stdout | Destination::File(_));
    let paths = if matches!(
        destination,
        Destination::FlatDirectory(_) | Destination::MirroredDirectory(_)
    ) {
        inputs
            .iter()
            .filter_map(|input| match input {
                Input::File(path) => Some(path.clone()),
                Input::Stdin => None,
            })
            .collect()
    } else {
        Vec::new()
    };

    let stdin = Mutex::new(&mut *stdio.stdin);
    let stdout = Mutex::new(&mut *stdio.stdout);
    let stderr = Mutex::new(&mut *stdio.stderr);
    let mut slots: Vec<_> = (0..=inputs.len())
        .map(|_| (StreamSlot(&stdin), StreamSlot(&stdout), StreamSlot(&stderr)))
        .collect();
    let mut file_stdio = slots.iter_mut().map(|(input, output, diagnostics)| Stdio {
        stdin: input,
        stdout: output,
        stderr: diagnostics,
        stdin_is_terminal: stdio.stdin_is_terminal,
        stdout_is_terminal: stdio.stdout_is_terminal,
        stderr_is_terminal: stdio.stderr_is_terminal,
    });
    let mut batch_stdio = file_stdio.next().expect("batch has a control stream slot");
    let mut file_stdio: Vec<_> = file_stdio.collect();

    thread::scope(|scope| {
        let mut resources = match mode {
            BatchMode::Compress(options) => {
                if let Some(size) = prefs.workers.job_size {
                    prefs.set_block_size(size, &display, batch_stdio.stderr)?;
                }
                if prefs.workers.overlap_log.is_some() {
                    prefs.set_overlap_log(
                        prefs.workers.overlap_log,
                        &display,
                        batch_stdio.stderr,
                    )?;
                }
                display_compression_parameters(&prefs, &display, batch_stdio.stderr)?;
                BatchResources::Compress(
                    CompressionResources::new(
                        scope,
                        &mut prefs,
                        command.dictionary.as_ref(),
                        get_largest_file_size(inputs),
                        options,
                        &display,
                        batch_stdio.stderr,
                    )?,
                    options.level,
                )
            }
            BatchMode::Decompress(options) => {
                BatchResources::Decompress(DecompressionResources::new(
                    scope,
                    &mut prefs,
                    options,
                    command.dictionary.as_ref(),
                    &display,
                    batch_stdio.stderr,
                )?)
            }
        };
        resources.write().stdout_fd = stdout_fd;
        multi_files_concat_warning(&ctx, &mut prefs, destination, &display, 1, &mut batch_stdio)?;
        let shared_output = if shared {
            match destination {
                Destination::File(path) => {
                    if inputs.iter().any(|input| {
                        matches!(input, Input::File(source)
                        if source == path || util::is_same_file(source, path))
                    }) {
                        return Err(CliError::Policy(
                            "Refusing to open an output file which will overwrite an input file"
                                .into(),
                        ));
                    }
                    let (file, kind, _) = open_dst_file(
                        path,
                        None,
                        &ctx,
                        &prefs,
                        &display,
                        batch_stdio.stdin,
                        batch_stdio.stderr,
                    )?;
                    let stat = file.metadata().map_err(|error| path_error(path, error))?;
                    resources.write().set_file(Some(file), kind)?;
                    Some((path.as_path(), stat))
                }
                Destination::Stdout => {
                    resources.write().set_stdout(&mut *batch_stdio.stdout)?;
                    None
                }
                _ => unreachable!("shared destination must already be resolved"),
            }
        } else {
            if let Destination::MirroredDirectory(root) = destination {
                util::mirror_source_files_directories(&paths, root);
            }
            None
        };

        let mut failures = 0;
        let entries = inputs.iter().zip(&mut file_stdio).enumerate();
        let processing = (|| {
            for (index, (input, stdio)) in entries {
                ctx.current_file_index = index;
                let before = ctx.files_processed;
                let resolved = match (input, &shared_output) {
                    // Check the opened destination too, including a newly created referent.
                    (Input::File(source), Some((path, stat)))
                        if fs::metadata(source).is_ok_and(|src_stat| {
                            util::is_same_file_stat(source, path, &src_stat, stat)
                        }) =>
                    {
                        Err(CliError::Policy(format!(
                            "Refusing to use {} as both input and output",
                            source.display()
                        )))
                    }
                    _ => resolve_batch_destination(input, destination, &prefs, mode),
                };
                let result = match resolved {
                    Ok(resolved) => match &mut resources {
                        BatchResources::Compress(resources, level) => compress_filename_src_file(
                            resources,
                            &prefs,
                            &mut ctx,
                            input,
                            &resolved,
                            *level,
                            &mut display,
                            stdio,
                            trace,
                        )
                        .map_err(InputFailure::from),
                        BatchResources::Decompress(resources) => decompress_filename_src_file(
                            resources,
                            &prefs,
                            &mut ctx,
                            input,
                            &resolved,
                            &mut display,
                            stdio,
                            trace,
                        ),
                    },
                    Err(error) => Err(error.into()),
                };
                match result {
                    Ok(()) => ctx.files_processed = before + 1,
                    Err(failure) if inputs.len() == 1 => return Err(failure.error),
                    Err(InputFailure { error, reported }) => {
                        ctx.files_processed = before;
                        failures += 1;
                        if !reported {
                            display.display_level(1, batch_stdio.stderr, |out| {
                                writeln!(out, "zstd: {error}")
                            })?;
                        }

                        let write = resources.write();
                        write.base.drain()?;
                        // The encoder can return while holding its scratch job. Restore that slot
                        // before rebinding the pool to the next independent output.
                        while write.base.available_jobs.len() < write.base.total_io_jobs {
                            write
                                .base
                                .available_jobs
                                .push(IoJob::new(write.base.job_buffer_size)?);
                        }
                        if shared {
                            write.sparse_write_end()?;
                        } else if write.target().is_some() {
                            write.close_file()?;
                        }
                    }
                }
            }
            Ok(())
        })();

        let finish = resources.finish().map_err(CliError::from);
        processing.and(finish)?;
        if matches!(destination, Destination::FlatDirectory(_)) {
            check_filename_collisions(&paths, &display, batch_stdio.stderr)?;
        }
        if ctx.should_display_multiple_file_summary() {
            display.display_progress(batch_stdio.stderr, |out| write!(out, "\r{:79}\r", ""))?;
            display.display_summary(batch_stdio.stderr, |out| match mode {
                BatchMode::Compress(_) => {
                    let input_size = human_size(ctx.total_bytes_input, &display, 6, 4);
                    let output_size = human_size(ctx.total_bytes_output, &display, 6, 4);
                    let count = ctx.files_processed;
                    if ctx.total_bytes_input == 0 {
                        writeln!(out, "{count:3} files compressed : ({input_size} => {output_size})")
                    } else {
                        let ratio = ctx.total_bytes_output as f64 / ctx.total_bytes_input as f64 * 100.0;
                        writeln!(out, "{count:3} files compressed : {ratio:.2}% ({input_size} => {output_size})")
                    }
                }
                BatchMode::Decompress(_) => writeln!(
                    out, "{} files decompressed : {:6} bytes total ", ctx.files_processed, ctx.total_bytes_output,
                ),
            })?;
        }
        NonZeroUsize::new(failures).map_or(Ok(()), |count| Err(CliError::BatchFailed(count)))
    })
}

fn resolve_batch_destination(
    input: &Input,
    destination: &Destination,
    prefs: &FilePreferences,
    mode: BatchMode,
) -> CliResult<Destination> {
    if prefs.test_mode {
        return Ok(Destination::Auto);
    }
    let directory = match (destination, input) {
        (Destination::File(_) | Destination::Stdout, _) => return Ok(destination.clone()),
        (_, Input::Stdin) => return Ok(Destination::Stdout),
        (Destination::Auto, _) => None,
        (Destination::FlatDirectory(dir), _) => Some(dir.clone()),
        (Destination::MirroredDirectory(root), Input::File(path)) => Some(
            util::create_mirrored_dest_dir_name(path, root).ok_or_else(|| {
                CliError::Policy(format!(
                    "--output-dir-mirror cannot process '{}' into '{}'",
                    path.display(),
                    root.display()
                ))
            })?,
        ),
    };
    match mode {
        BatchMode::Compress(_) => Ok(determine_compressed_name(
            input,
            directory.as_deref(),
            prefs.compression_type.suffix(),
        )),
        BatchMode::Decompress(_) => determine_decompressed_name(input, directory.as_deref()),
    }
}

struct DecompressionResources<'io> {
    decoder: Decoder,
    dictionary_bytes: u64,
    write: WritePool<'io>,
    read: ReadPool<'io>,
}

impl<'io> DecompressionResources<'io> {
    fn new(
        scope: &'io thread::Scope<'io, '_>,
        prefs: &mut FilePreferences,
        mut options: DecoderOptions,
        dictionary: Option<&DictionaryFile>,
        display: &FileDisplay,
        stderr: &mut dyn Write,
    ) -> CliResult<Self> {
        let dictionary = dictionary
            .map(|dictionary| {
                let path = match dictionary {
                    DictionaryFile::Dictionary(path) | DictionaryFile::Prefix(path) => path,
                };
                dictionary_file_stat(path).map(|metadata| (path, metadata))
            })
            .transpose()?;
        let dictionary_bytes = dictionary.as_ref().map_or(0, |(_, stat)| stat.len());
        prefs
            .memory_limit
            .get_or_insert(1 << FrameHeader::DEFAULT_WINDOW_LOG_LIMIT);
        if prefs.patch_from {
            adjust_memory_limit_for_patch(prefs, dictionary_bytes, Some(0))?;
        }
        options.max_window_size = prefs.memory_limit;

        let mut decoder = Decoder::new(options)?;
        decoder.reset(ResetDirective::Session)?;
        if let Some((path, stat)) = dictionary {
            display.display_level(4, stderr, |out| {
                writeln!(out, "Loading {} as dictionary ", path.display())
            })?;
            let limit = if prefs.patch_from {
                prefs.memory_limit.expect("patch window limit was set")
            } else {
                DICT_SIZE_MAX
            };
            let bytes = read_dictionary(path, &stat, limit)?;
            if prefs.patch_from {
                decoder.set_prefix(bytes, DictionaryContentType::Raw)?;
            } else {
                decoder.load_dictionary(bytes, DictionaryContentType::Auto)?;
            }
        }

        Ok(Self {
            decoder,
            dictionary_bytes,
            write: WritePool::new(
                scope,
                prefs.async_io,
                prefs.sparse,
                prefs.test_mode,
                decode::RECOMMENDED_OUTPUT_SIZE,
            )?,
            read: ReadPool::new(scope, prefs.async_io, decode::RECOMMENDED_INPUT_SIZE)?,
        })
    }

    fn finish(self) -> io::Result<()> {
        let write = self.write.free();
        write.and(self.read.free())
    }
}

fn pass_through(resources: &mut DecompressionResources<'_>) -> io::Result<()> {
    let block_size = (64 * KB)
        .min(decode::RECOMMENDED_INPUT_SIZE)
        .min(decode::RECOMMENDED_OUTPUT_SIZE);
    loop {
        resources.read.fill_buffer(block_size)?;
        let input = resources.read.buffer();
        let size = input.len().min(block_size);
        if size == 0 {
            return resources.write.sparse_write_end();
        }
        let mut job = resources.write.acquire_job()?;
        job.buffer[..size].copy_from_slice(&input[..size]);
        job.used_buffer_size = size;
        resources.write.base.enqueue_job(job)?;
        resources.read.consume_bytes(size);
    }
}

fn display_window_error(
    header: &[u8],
    format: FrameFormat,
    limit: usize,
    input_name: &str,
    display: &FileDisplay,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    let max_log = CompressionParameters::WINDOW_LOG_RANGE.end();
    if let Ok(HeaderProbe::Complete(FrameHeader::Standard { window_size, .. })) =
        decode::probe_header(header, format)
    {
        let log = u64::BITS - window_size.saturating_sub(1).leading_zeros();
        display.display_level(1, stderr, |out| {
            writeln!(
                out,
                "{input_name} : Window size larger than maximum : {window_size} > {limit} "
            )
        })?;
        if log <= *max_log {
            return display.display_level(1, stderr, |out| {
                let mb = window_size.div_ceil(MB as u64);
                writeln!(out, "{input_name} : Use --long={log} or --memory={mb}MB ")
            });
        }
    }
    display.display_level(1, stderr, |out| {
        writeln!(
            out,
            "{input_name} : Window log larger than ZSTD_WINDOWLOG_MAX={max_log}; not supported "
        )
    })
}

fn decompress_zstd_frame(
    resources: &mut DecompressionResources<'_>,
    ctx: &FileContext,
    input_name: &str,
    already_decoded: u64,
    display: &mut FileDisplay,
    stderr: &mut dyn Write,
    trace: Option<&TraceSink>,
) -> Result<u64, InputFailure> {
    let start = Instant::now();
    resources
        .decoder
        .reset(ResetDirective::Session)
        .map_err(CliError::from)?;
    resources.read.fill_buffer(MAX_FRAME_HEADER_SIZE)?;
    let mut header = [0; MAX_FRAME_HEADER_SIZE];
    let header_size = resources.read.buffer().len().min(header.len());
    header[..header_size].copy_from_slice(&resources.read.buffer()[..header_size]);
    let mut decoded = 0;
    let mut compressed = 0;
    loop {
        let mut job = resources.write.acquire_job()?;
        let StreamProgress {
            consumed,
            produced,
            status,
        } = match resources
            .decoder
            .decode_step(resources.read.buffer(), &mut job.buffer)
        {
            Ok(progress) => progress,
            Err(error) => {
                resources.write.release_io_job(job);
                display.display_level(1, stderr, |out| {
                    writeln!(out, "{input_name} : Decoding error (36) : {error} ")
                })?;
                if error == CodecError::WindowTooLarge {
                    let options = resources.decoder.options();
                    display_window_error(
                        &header[..header_size],
                        options.format,
                        options.max_window_size.expect("CLI window limit was set"),
                        input_name,
                        display,
                        stderr,
                    )?;
                }
                return Err(InputFailure {
                    error: error.into(),
                    reported: true,
                });
            }
        };
        if produced == 0 {
            resources.write.release_io_job(job);
        } else {
            job.used_buffer_size = produced;
            resources.write.base.enqueue_job(job)?;
        }
        let short = if display.prefs.level < 3 {
            input_name.len().saturating_sub(20)
        } else {
            0
        };
        display.display_update_progress(stderr, |out| {
            let name = String::from_utf8_lossy(&input_name.as_bytes()[short..]);
            let size = util::make_human_readable_size(already_decoded + decoded);
            if ctx.total_files > 1 {
                write!(
                    out,
                    "\rDecompress: {:2}/{:2} files. Current: {name} : {:.*}{}...    ",
                    ctx.current_file_index + 1,
                    ctx.total_files,
                    size.precision,
                    size.value,
                    size.suffix
                )
            } else {
                write!(
                    out,
                    "\r{name:<20.20} : {:.*}{}...     ",
                    size.precision, size.value, size.suffix
                )
            }
        })?;
        decoded += produced as u64;
        compressed += consumed as u64;
        resources.read.consume_bytes(consumed);
        match status {
            DecodeStatus::FrameFinished => {
                resources.write.sparse_write_end()?;
                if let Some(trace) = trace {
                    trace.record(&TraceEvent {
                        method: TraceMethod::Decompress,
                        streaming: true,
                        dictionary_bytes: resources.dictionary_bytes,
                        uncompressed_bytes: decoded,
                        compressed_bytes: compressed,
                        elapsed: start.elapsed(),
                    })?;
                }
                return Ok(decoded);
            }
            DecodeStatus::InProgress { next_input_hint } => {
                let request = next_input_hint.clamp(1, decode::RECOMMENDED_INPUT_SIZE);
                if resources.read.fill_buffer(request)? == 0 && consumed == 0 && produced == 0 {
                    return Err(CliError::Policy(format!(
                        "{input_name} : Read error (39) : premature end"
                    ))
                    .into());
                }
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep typed I/O and policy borrows separate"
)]
fn decompress_frames(
    resources: &mut DecompressionResources<'_>,
    prefs: &FilePreferences,
    ctx: &mut FileContext,
    destination: &Destination,
    input_name: &str,
    display: &mut FileDisplay,
    stderr: &mut dyn Write,
    trace: Option<&TraceSink>,
) -> Result<(), InputFailure> {
    let allow_pass_through = match prefs.pass_through {
        ParameterSwitch::Enable => true,
        ParameterSwitch::Disable => false,
        ParameterSwitch::Auto => prefs.overwrite && *destination == Destination::Stdout,
    };
    let mut saw_frame = false;
    let mut decoded = 0;
    loop {
        resources.read.fill_buffer(4)?;
        let data = resources.read.buffer();
        if data.is_empty() {
            if !saw_frame {
                return Err(
                    CliError::Policy(format!("{input_name}: unexpected end of file")).into(),
                );
            }
            break;
        }
        let Some(magic) = data.first_chunk::<4>() else {
            if allow_pass_through {
                return Ok(pass_through(resources)?);
            }
            return Err(CliError::Policy(format!("{input_name}: unknown header")).into());
        };
        if decode::identify_frame(data).is_some() {
            decoded +=
                decompress_zstd_frame(resources, ctx, input_name, decoded, display, stderr, trace)?;
            saw_frame = true;
            continue;
        }
        let foreign = match magic {
            [31, 139, ..] => Some(("gzip", "HAVE_ZLIB")),
            [0xFD, 0x37, ..] | [0x5D, 0, ..] => Some(("xz/lzma", "HAVE_LZMA")),
            _ if u32::from_le_bytes(*magic) == LZ4_MAGIC_NUMBER => Some(("lz4", "HAVE_LZ4")),
            _ => None,
        };
        if let Some((format, feature)) = foreign {
            return Err(CliError::Policy(format!(
                "{input_name}: {format} file cannot be uncompressed (zstd compiled without {feature}) -- ignored"
            )).into());
        }
        if allow_pass_through {
            return Ok(pass_through(resources)?);
        }
        return Err(CliError::Policy(format!("{input_name}: unsupported format")).into());
    }

    ctx.total_bytes_output += decoded;
    display.display_progress(stderr, |out| write!(out, "\r{:79}\r", ""))?;
    if ctx.should_display_file_summary(display) {
        display.display_summary(stderr, |out| {
            writeln!(out, "{input_name:<20}: {decoded} bytes ")
        })?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep typed I/O and policy borrows separate"
)]
fn decompress_filename_dst_file<'io>(
    resources: &mut DecompressionResources<'io>,
    prefs: &FilePreferences,
    ctx: &mut FileContext,
    source: Option<(&Path, &Metadata)>,
    file: OpenedSource,
    destination: &Destination,
    display: &mut FileDisplay,
    stdin: &'io mut (dyn Read + Send),
    stdout: &'io mut (dyn Write + Send),
    stderr: &mut dyn Write,
    trace: Option<&TraceSink>,
) -> Result<(), InputFailure> {
    let owns_destination = resources.write.target().is_none() && !prefs.test_mode;
    let mut managed_output = None;
    if owns_destination {
        match destination {
            Destination::Stdout => resources.write.set_stdout(stdout)?,
            Destination::File(path) => {
                let (file, kind, opened_path) =
                    open_dst_file(path, source, ctx, prefs, display, stdin, stderr)?;
                let cleanup = OutputCleanup::arm(&opened_path, &file)
                    .map_err(|error| path_error(path, error))?;
                let metadata_handle =
                    if cleanup.is_some() && source.is_some_and(|(_, stat)| stat.is_file()) {
                        Some(file.try_clone().map_err(|error| path_error(path, error))?)
                    } else {
                        None
                    };
                managed_output = Some((path, cleanup, metadata_handle));
                resources.write.set_file(Some(file), kind)?;
            }
            _ => {
                return Err(CliError::Policy("Unresolved decompression destination".into()).into());
            }
        }
    }

    let input_name = source.map_or_else(|| r"/*stdin*\".into(), |(path, _)| path.to_string_lossy());
    let attach = match file {
        OpenedSource::Stdin => resources.read.set_stdin(stdin),
        OpenedSource::File(file, _) => resources.read.set_file(Some(file)),
    };
    let processing = (|| {
        attach.map_err(|error| match source {
            Some((path, _)) => path_error(path, error),
            None => error.into(),
        })?;
        decompress_frames(
            resources,
            prefs,
            ctx,
            destination,
            &input_name,
            display,
            stderr,
            trace,
        )
    })();
    let close = if owns_destination {
        resources
            .write
            .close_file()
            .map_err(|source| match destination {
                Destination::File(path) => path_error(path, source),
                _ => source.into(),
            })
    } else {
        Ok(())
    };
    processing?;
    close?;
    if let Some((path, mut cleanup, file)) = managed_output {
        if let (Some(file), Some((_, stat))) = (file, source) {
            let updated = util::set_fd_stat(Some(&file), path, stat);
            let times = stat.modified().and_then(|modified| {
                file.set_times(
                    FileTimes::new()
                        .set_accessed(SystemTime::now())
                        .set_modified(modified),
                )
            });
            if !matches!(updated, Ok(0)) || times.is_err() {
                display.display_level(4, stderr, |out| {
                    writeln!(
                        out,
                        "zstd: could not copy all metadata to {}",
                        path.display()
                    )
                })?;
            }
        }
        if let Some(cleanup) = &mut cleanup {
            cleanup.disarm();
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep typed I/O and policy borrows separate"
)]
fn decompress_filename_src_file<'io>(
    resources: &mut DecompressionResources<'io>,
    prefs: &FilePreferences,
    ctx: &mut FileContext,
    input: &Input,
    destination: &Destination,
    display: &mut FileDisplay,
    stdio: &'io mut Stdio<'_>,
    trace: Option<&TraceSink>,
) -> Result<(), InputFailure> {
    let path = match input {
        Input::File(path) => Some(path.as_path()),
        Input::Stdin => None,
    };
    if let Some(path) = path.filter(|path| path.is_dir()) {
        return Err(
            CliError::Policy(format!("{} is a directory -- ignored", path.display())).into(),
        );
    }
    let source = open_src_file(input, prefs, display, stdio.stderr)?;
    let metadata = source.metadata().cloned();
    let threaded = prefs.async_io
        && metadata
            .as_ref()
            .and_then(util::get_file_size_stat)
            .is_none_or(|size| size >= 3 * MAX_BLOCK_SIZE as u64);
    resources.read.set_async(threaded)?;
    resources.write.set_async(threaded)?;

    let processing = decompress_filename_dst_file(
        resources,
        prefs,
        ctx,
        path.zip(metadata.as_ref()),
        source,
        destination,
        display,
        &mut *stdio.stdin,
        &mut *stdio.stdout,
        stdio.stderr,
        trace,
    );
    let close = resources.read.close_file().map_err(|source| match path {
        Some(path) => path_error(path, source),
        None => source.into(),
    });
    processing?;
    close?;
    if let Some(path) = path
        .filter(|_| prefs.remove_source && !prefs.test_mode && *destination != Destination::Stdout)
    {
        remove_file(path, metadata.as_ref(), display, stdio.stderr)?;
    }
    Ok(())
}

const DECOMPRESSION_SUFFIXES: &[&str] = &[ZSTD_EXTENSION, TZSTD_EXTENSION, ZSTD_ALT_EXTENSION];
const DECOMPRESSION_SUFFIX_HINT: &str = ".zst/.tzst";

fn determine_decompressed_name(input: &Input, directory: Option<&Path>) -> CliResult<Destination> {
    let Input::File(path) = input else {
        return Ok(Destination::Stdout);
    };
    let bytes = path.as_os_str().as_bytes();
    let suffix = DECOMPRESSION_SUFFIXES.iter().copied()
        .find(|suffix| bytes.len() > suffix.len() && bytes.ends_with(suffix.as_bytes()))
        .ok_or_else(|| CliError::Policy(format!(
            "{}: unknown suffix ({DECOMPRESSION_SUFFIX_HINT} expected). Can't derive the output file name. Specify it with -o dstFileName. Ignoring.",
            path.display()
        )))?;
    let result = directory.map_or_else(
        || path.clone(),
        |dir| create_filename_from_output_dir(path, dir),
    );
    let result = result.as_os_str().as_bytes();
    let extension = if suffix == TZSTD_EXTENSION {
        b".tar".as_slice()
    } else {
        b""
    };
    let stem = &result[..result.len() - suffix.len()];
    Ok(Destination::File(
        OsStr::from_bytes(&[stem, extension].concat()).into(),
    ))
}

#[derive(Default)]
struct FileInfo {
    decompressed_size: u64,
    compressed_size: u64,
    window_size: u64,
    frames: usize,
    skippable: usize,
    decompressed_unknown: bool,
    uses_check: bool,
    checksum: [u8; 4],
    files: usize,
    dictionary_id: u32,
}

impl FileInfo {
    fn add(&mut self, info: &Self) {
        self.frames += info.frames;
        self.skippable += info.skippable;
        self.compressed_size = self.compressed_size.wrapping_add(info.compressed_size);
        self.decompressed_size = self.decompressed_size.wrapping_add(info.decompressed_size);
        self.decompressed_unknown |= info.decompressed_unknown;
        self.uses_check &= info.uses_check;
        self.files += info.files;
    }

    fn ratio(&self) -> f64 {
        if self.compressed_size == 0 {
            0.0
        } else {
            self.decompressed_size as f64 / self.compressed_size as f64
        }
    }
}

enum InfoError {
    Frame(String),
    NotZstd { incomplete: bool },
    File(CliError),
    Truncated { position: u64 },
    Diagnostics(io::Error),
}

fn analyze_frames(
    info: &mut FileInfo,
    file: &mut (impl Read + Seek),
    stderr: &mut dyn Write,
) -> Result<(), InfoError> {
    loop {
        let frame_start = file
            .stream_position()
            .map_err(|error| InfoError::Frame(error.to_string()))?;
        let mut header = [0; MAX_FRAME_HEADER_SIZE];
        let mut len = 0;
        while len < header.len() {
            match file.read(&mut header[len..]) {
                Ok(0) => break,
                Ok(count) => len += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(InfoError::Frame(format!(
                        "Error while reading frame header: {error}"
                    )))
                }
            }
        }
        if len == 0 && info.compressed_size != 0 {
            return if frame_start == info.compressed_size {
                Ok(())
            } else {
                Err(InfoError::Truncated {
                    position: frame_start,
                })
            };
        }
        if len < 5 {
            return Err(InfoError::NotZstd { incomplete: true });
        }
        let kind = decode::identify_frame(&header[..len]);
        if !matches!(
            kind,
            Some(decode::FrameKind::Standard | decode::FrameKind::Skippable { .. })
        ) {
            return Err(InfoError::NotZstd { incomplete: false });
        }
        match decode::probe_header(&header[..len], FrameFormat::Standard) {
            Ok(HeaderProbe::Complete(FrameHeader::Skippable { payload_size, .. })) => {
                let delta = 8 + i64::from(payload_size) - len as i64;
                file.seek_relative(delta).map_err(|error| {
                    InfoError::Frame(format!(
                        "Error: could not find end of skippable frame: {error}"
                    ))
                })?;
                info.skippable += 1;
            }
            Ok(HeaderProbe::Complete(FrameHeader::Standard {
                content_size,
                window_size,
                header_size,
                dictionary_id,
                checksum,
                ..
            })) => {
                match content_size {
                    Some(size) if size < u64::MAX - 1 => {
                        info.decompressed_size = info.decompressed_size.wrapping_add(size);
                    }
                    _ => info.decompressed_unknown = true,
                }
                if info.dictionary_id != 0 && info.dictionary_id != dictionary_id {
                    write!(stderr, "WARNING: File contains multiple frames with different dictionary IDs. Showing dictID 0 instead")
                        .map_err(InfoError::Diagnostics)?;
                    info.dictionary_id = 0;
                } else {
                    info.dictionary_id = dictionary_id;
                }
                info.window_size = window_size;
                file.seek_relative(header_size as i64 - len as i64)
                    .map_err(|error| {
                        InfoError::Frame(format!(
                            "Error: could not move to end of frame header: {error}"
                        ))
                    })?;
                loop {
                    let mut block = [0; 3];
                    file.read_exact(&mut block).map_err(|error| {
                        InfoError::Frame(format!("Error while reading block header: {error}"))
                    })?;
                    let block = u32::from_le_bytes([block[0], block[1], block[2], 0]);
                    let payload_size = match (block >> 1) & 3 {
                        1 => 1,
                        3 => return Err(InfoError::Frame("Error: unsupported block type".into())),
                        _ => i64::from(block >> 3),
                    };
                    file.seek_relative(payload_size).map_err(|error| {
                        InfoError::Frame(format!("Error: could not skip to end of block: {error}"))
                    })?;
                    if block & 1 == 1 {
                        break;
                    }
                }
                if checksum {
                    info.uses_check = true;
                    file.read_exact(&mut info.checksum).map_err(|error| {
                        InfoError::Frame(format!("Error: could not read checksum: {error}"))
                    })?;
                }
                info.frames += 1;
            }
            Ok(HeaderProbe::NeedMore { .. }) | Err(_) => {
                if kind == Some(decode::FrameKind::Standard) {
                    info.decompressed_unknown = true;
                }
                return Err(InfoError::Frame(
                    "Error: could not decode frame header".into(),
                ));
            }
        }
    }
}

fn get_file_info(
    info: &mut FileInfo,
    path: &Path,
    stderr: &mut dyn Write,
) -> Result<(), InfoError> {
    let not_regular = || {
        InfoError::File(CliError::Policy(format!(
            "Error : {} is not a file",
            path.display()
        )))
    };
    match fs::metadata(path) {
        Ok(stat) if stat.is_file() => (),
        Ok(_) => return Err(not_regular()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(not_regular()),
        Err(error) => return Err(InfoError::File(path_error(path, error))),
    }
    let file = File::open(path).map_err(|error| InfoError::File(path_error(path, error)))?;
    let stat = file
        .metadata()
        .map_err(|error| InfoError::File(path_error(path, error)))?;
    if !stat.is_file() {
        return Err(not_regular());
    }
    info.compressed_size = stat.len();
    info.files = 1;
    analyze_frames(info, &mut io::BufReader::new(file), stderr)
}

fn display_info_row(
    info: &FileInfo,
    label: &[u8],
    check: &str,
    display: &FileDisplay,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let frames = info.frames + info.skippable;
    let skips = info.skippable;
    let compressed = human_size(info.compressed_size, display, 6, 4);
    if info.decompressed_unknown {
        write!(
            stdout,
            "{frames:6}  {skips:5}  {compressed}                       {check:>5}  "
        )?;
    } else {
        let decompressed = human_size(info.decompressed_size, display, 8, 4);
        write!(
            stdout,
            "{frames:6}  {skips:5}  {compressed}  {decompressed}  {:5.3}  {check:>5}  ",
            info.ratio(),
        )?;
    }
    stdout.write_all(label)?;
    writeln!(stdout)
}

fn display_info(
    info: &FileInfo,
    path: &Path,
    display: &FileDisplay,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let check = if info.uses_check { "XXH64" } else { "None" };
    let label = path.as_os_str().as_bytes();
    if display.prefs.level <= 2 {
        return display_info_row(info, label, check, display, stdout);
    }
    stdout.write_all(label)?;
    stdout.write_all(b" \n")?;
    writeln!(stdout, "# Zstandard Frames: {}", info.frames)?;
    if info.skippable != 0 {
        writeln!(stdout, "# Skippable Frames: {}", info.skippable)?;
    }
    writeln!(stdout, "DictID: {}", info.dictionary_id)?;
    let show_size = |stdout: &mut dyn Write, field, size| {
        let human = human_size(size, display, 0, 0);
        writeln!(stdout, "{field}: {human} ({size} B)")
    };
    show_size(stdout, "Window Size", info.window_size)?;
    show_size(stdout, "Compressed Size", info.compressed_size)?;
    if !info.decompressed_unknown {
        show_size(stdout, "Decompressed Size", info.decompressed_size)?;
        writeln!(stdout, "Ratio: {:.4}", info.ratio())?;
    }
    if info.uses_check && info.frames == 1 {
        writeln!(
            stdout,
            "Check: {check} {:08x}",
            u32::from_le_bytes(info.checksum)
        )?;
    } else {
        writeln!(stdout, "Check: {check}")?;
    }
    writeln!(stdout)
}

fn list_file(
    total: &mut FileInfo,
    path: &Path,
    display: &FileDisplay,
    stdio: &mut Stdio<'_>,
) -> CliResult<bool> {
    let mut info = FileInfo::default();
    let success = match get_file_info(&mut info, path, stdio.stderr) {
        Ok(()) => true,
        Err(InfoError::Frame(error)) => {
            display.display_level(1, stdio.stderr, |out| {
                writeln!(out, "{error} \nError while parsing \"{}\" ", path.display())
            })?;
            false
        }
        Err(InfoError::Diagnostics(error)) => return Err(error.into()),
        Err(error) => {
            match error {
                InfoError::NotZstd { incomplete } => {
                    if incomplete {
                        display.display_level(1, stdio.stderr, |out| {
                            writeln!(out, "Error: reached end of file with incomplete frame ")
                        })?;
                    }
                    stdio.stdout.write_all(b"File \"")?;
                    stdio.stdout.write_all(path.as_os_str().as_bytes())?;
                    stdio.stdout.write_all(b"\" not compressed by zstd \n")?;
                }
                InfoError::File(error) => {
                    display.display_level(1, stdio.stderr, |out| writeln!(out, "{error} "))?
                }
                InfoError::Truncated { position } => {
                    display.display_level(1, stdio.stderr, |out| {
                        writeln!(out, "Error: seeked to position {position}, which is beyond file size of {}\n ", info.compressed_size)
                    })?;
                    stdio.stdout.write_all(b"File \"")?;
                    stdio.stdout.write_all(path.as_os_str().as_bytes())?;
                    stdio.stdout.write_all(b"\" is truncated \n")?;
                }
                _ => unreachable!("other status handled above"),
            }
            if display.prefs.level > 2 {
                writeln!(stdio.stdout)?;
            }
            return Ok(false);
        }
    };
    display_info(&info, path, display, stdio.stdout)?;
    total.add(&info);
    Ok(success)
}

#[cfg(test)]
mod batch_file_tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn with_directory(test: impl FnOnce(&Path) -> CliResult<()>) -> CliResult<()> {
        static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
        let time = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("zstd-batch-{}-{time}-{sequence}", process::id()));
        fs::create_dir(&dir)?;
        let result = test(&dir);
        for entry in fs::read_dir(&dir)? {
            fs::remove_file(entry?.path())?;
        }
        fs::remove_dir(dir)?;
        result
    }

    fn operate(
        input: &[u8],
        level: i32,
        run: impl FnOnce(DisplayOptions, &mut Stdio<'_>) -> CliResult<()>,
    ) -> (CliResult<()>, Vec<u8>, String) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let result = run(
            DisplayOptions {
                level,
                progress: ParameterSwitch::Disable,
            },
            &mut Stdio {
                stdin: &mut Cursor::new(input),
                stdout: &mut stdout,
                stderr: &mut stderr,
                stdin_is_terminal: false,
                stdout_is_terminal: false,
                stderr_is_terminal: false,
            },
        );
        (result, stdout, String::from_utf8(stderr).unwrap())
    }

    fn command(mode: FileMode, inputs: Vec<Input>) -> FileCommand {
        FileCommand {
            mode,
            inputs,
            dictionary: None,
            force: true,
            remove_source: false,
            exclude_compressed: false,
            async_io: true,
            pass_through: ParameterSwitch::Auto,
        }
    }

    fn raw_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = zstd_core::wire::FRAME_MAGIC.to_le_bytes().to_vec();
        frame.extend([0x20, u8::try_from(payload.len()).unwrap()]);
        let block = ((payload.len() as u32) << 3) | 1;
        frame.extend(&block.to_le_bytes()[..3]);
        frame.extend(payload);
        frame
    }

    #[test]
    fn compression_batch_retains_order_and_continues_after_an_input_error() -> CliResult<()> {
        with_directory(|dir| {
            let first = dir.join("first");
            let last = dir.join("last");
            fs::write(&first, b"first")?;
            fs::write(&last, b"last")?;
            let inputs = vec![
                Input::File(first),
                Input::File(dir.join("missing")),
                Input::File(last),
            ];
            let command = command(
                FileMode::Compress {
                    destination: Destination::Stdout,
                    options: EncoderOptions::default(),
                    stream_size: None,
                    adaptive_levels: None,
                },
                inputs,
            );
            let (result, compressed, stderr) = operate(b"", 2, |display, stdio| {
                process_files(&command, display, stdio, None)
            });
            assert!(matches!(result, Err(CliError::BatchFailed(count)) if count.get() == 1));
            assert!(stderr.contains("2 files compressed"));
            let mut plain = [0; 9];
            assert_eq!(decode::decompress(&compressed, &mut plain)?, plain.len());
            assert_eq!(&plain, b"firstlast");
            Ok(())
        })
    }

    #[test]
    fn mixed_compression_batch_removes_named_source_and_writes_stdin_to_stdout() -> CliResult<()> {
        with_directory(|dir| {
            let named = dir.join("named");
            fs::write(&named, b"named")?;
            let mut command = command(
                FileMode::Compress {
                    destination: Destination::Auto,
                    options: EncoderOptions::default(),
                    stream_size: None,
                    adaptive_levels: None,
                },
                vec![Input::Stdin, Input::File(named.clone())],
            );
            command.remove_source = true;
            let (result, stdout, _) = operate(b"piped", 1, |display, stdio| {
                process_files(&command, display, stdio, None)
            });
            result?;
            assert!(!named.try_exists()?);
            let named_frame = fs::read(dir.join("named.zst"))?;
            for (frame, expected) in [(&stdout, b"piped"), (&named_frame, b"named")] {
                let mut plain = [0; 5];
                assert_eq!(decode::decompress(frame, &mut plain)?, plain.len());
                assert_eq!(&plain, expected);
            }
            Ok(())
        })
    }

    #[test]
    fn empty_inputs_produce_separate_frames_and_a_summary_without_ratio() -> CliResult<()> {
        with_directory(|dir| {
            let first = dir.join("first");
            let second = dir.join("second");
            fs::write(&first, [])?;
            fs::write(&second, [])?;
            let command = command(
                FileMode::Compress {
                    destination: Destination::FlatDirectory(dir.to_owned()),
                    options: EncoderOptions::default(),
                    stream_size: None,
                    adaptive_levels: None,
                },
                vec![Input::File(first), Input::File(second)],
            );
            let (result, stdout, stderr) = operate(b"", 2, |display, stdio| {
                process_files(&command, display, stdio, None)
            });
            result?;
            assert!(stdout.is_empty());
            let summary = stderr.trim();
            assert!(summary.starts_with("2 files compressed : ("));
            assert_eq!(summary.lines().count(), 1);
            assert!(!summary.contains('%'));
            for name in ["first.zst", "second.zst"] {
                let frame = fs::read(dir.join(name))?;
                assert_eq!(decode::frame_content_size(&frame)?, Some(0));
                assert_eq!(decode::decompress(&frame, &mut [])?, 0);
            }
            Ok(())
        })
    }

    #[test]
    fn decoder_reuses_the_loaded_dictionary_for_concatenated_frames() -> CliResult<()> {
        with_directory(|dir| {
            let dictionary = dir.join("dictionary");
            let bytes: Vec<u8> = (0..4096)
                .scan(1u32, |state, _| {
                    *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    Some((*state >> 24) as u8)
                })
                .collect();
            fs::write(&dictionary, &bytes)?;
            let mut compress = command(
                FileMode::Compress {
                    destination: Destination::Stdout,
                    options: EncoderOptions::default(),
                    stream_size: None,
                    adaptive_levels: None,
                },
                vec![Input::Stdin],
            );
            compress.dictionary = Some(DictionaryFile::Dictionary(dictionary.clone()));
            let (result, frame, _) = operate(&bytes, 1, |display, stdio| {
                process_files(&compress, display, stdio, None)
            });
            result?;

            let frames = frame.repeat(2);
            let mut decompress = command(
                FileMode::Decompress {
                    destination: Destination::Stdout,
                    options: DecoderOptions::default(),
                    sparse: ParameterSwitch::Disable,
                },
                vec![Input::Stdin],
            );
            let run = |command: &FileCommand| {
                operate(&frames, 1, |display, stdio| {
                    process_files(command, display, stdio, None)
                })
            };
            assert!(run(&decompress).0.is_err());

            decompress.dictionary = Some(DictionaryFile::Dictionary(dictionary));
            let (result, output, _) = run(&decompress);
            result?;
            assert_eq!(output, bytes.repeat(2));

            let missing = dir.join("missing");
            decompress.dictionary = Some(DictionaryFile::Dictionary(missing.clone()));
            let (result, output, _) = run(&decompress);
            assert!(matches!(
                result,
                Err(CliError::Io { path: Some(path), source })
                    if path == missing && source.kind() == io::ErrorKind::NotFound
            ));
            assert!(output.is_empty());
            Ok(())
        })
    }

    #[test]
    fn pass_through_copies_multiple_buffers_and_a_short_tail() -> CliResult<()> {
        let input = b"plain data with \0 binary bytes\n".repeat(12_001);
        let mut command = command(
            FileMode::Decompress {
                destination: Destination::Stdout,
                options: DecoderOptions::default(),
                sparse: ParameterSwitch::Disable,
            },
            vec![Input::Stdin],
        );
        let run = |command: &FileCommand| {
            operate(&input, 1, |display, stdio| {
                process_files(command, display, stdio, None)
            })
        };
        for async_io in [false, true] {
            command.async_io = async_io;
            command.pass_through = ParameterSwitch::Auto;
            let (result, output, _) = run(&command);
            result?;
            assert_eq!(output, input);

            command.pass_through = ParameterSwitch::Disable;
            let (result, output, _) = run(&command);
            assert!(
                matches!(result, Err(CliError::Policy(message)) if message.contains("unsupported format"))
            );
            assert!(output.is_empty());
        }
        Ok(())
    }

    #[test]
    fn decompression_handles_read_ahead_and_passes_through_only_unknown_input() -> CliResult<()> {
        let mut frames = raw_frame(b"before");
        frames.extend(zstd_core::wire::SKIPPABLE_MAGIC_START.to_le_bytes());
        let skip_size = (2 * decode::RECOMMENDED_INPUT_SIZE + 1) as u32;
        frames.extend(skip_size.to_le_bytes());
        frames.resize(frames.len() + skip_size as usize, 0);
        frames.extend(raw_frame(b"after"));
        let command = command(
            FileMode::Decompress {
                destination: Destination::Stdout,
                options: DecoderOptions::default(),
                sparse: ParameterSwitch::Disable,
            },
            vec![Input::Stdin],
        );
        let run = |input: &[u8]| {
            operate(input, 1, |display, stdio| {
                process_files(&command, display, stdio, None)
            })
        };
        let (result, output, _) = run(&frames);
        result?;
        assert_eq!(output, b"beforeafter");

        frames.extend(b"tail");
        let (result, output, _) = run(&frames);
        result?;
        assert_eq!(output, b"beforeaftertail");
        assert!(run(&[]).0.is_err());
        assert!(run(&[31, 139, 0, 0]).0.is_err());
        assert!(run(&raw_frame(b"truncated")[..10]).0.is_err());
        Ok(())
    }

    #[test]
    fn listing_skips_rle_payloads_and_reports_truncated_files() -> CliResult<()> {
        with_directory(|dir| {
            let named = dir.join("data.zst");
            let truncated = dir.join("truncated.zst");
            let mut data = zstd_core::wire::FRAME_MAGIC.to_le_bytes().to_vec();
            // A checksummed single-segment frame whose RLE block regenerates 100 bytes.
            data.extend([0x24, 100, 0x23, 3, 0, b'x', 0x78, 0x56, 0x34, 0x12]);
            data.extend(zstd_core::wire::SKIPPABLE_MAGIC_START.to_le_bytes());
            data.extend(8u32.to_le_bytes());
            fs::write(&truncated, &data)?;
            data.extend([0; 8]);
            fs::write(&named, data)?;
            let (result, stdout, _) = operate(b"", 3, |display, stdio| {
                list_files(&[named, truncated], display, stdio)
            });
            assert!(matches!(result, Err(CliError::BatchFailed(count)) if count.get() == 1));
            let output = String::from_utf8(stdout).unwrap();
            assert!(output.contains("# Zstandard Frames: 1\n# Skippable Frames: 1\n"));
            assert!(output.contains("Decompressed Size: 100 B (100 B)"));
            assert!(output.contains("Check: XXH64 12345678"));
            assert!(output.contains("truncated.zst\" is truncated"));
            Ok(())
        })
    }

    #[test]
    fn mixed_decode_batch_removes_only_successful_named_sources() -> CliResult<()> {
        with_directory(|dir| {
            let bad = dir.join("bad.zst");
            let good = dir.join("good.tzst");
            fs::write(&bad, &raw_frame(b"truncated")[..10])?;
            fs::write(&good, raw_frame(b"archive"))?;
            let run = |destination| {
                let mut command = command(
                    FileMode::Decompress {
                        destination,
                        options: DecoderOptions::default(),
                        sparse: ParameterSwitch::Auto,
                    },
                    vec![
                        Input::File(bad.clone()),
                        Input::Stdin,
                        Input::File(good.clone()),
                    ],
                );
                command.remove_source = true;
                operate(&raw_frame(b"piped"), 1, |display, stdio| {
                    process_files(&command, display, stdio, None)
                })
            };
            let (result, stdout, _) = run(Destination::Stdout);
            assert!(
                matches!(result, Err(CliError::Policy(message)) if message.contains("piped to stdout"))
            );
            assert!(stdout.is_empty());
            assert!(good.try_exists()?);

            let (result, stdout, _) = run(Destination::Auto);
            assert!(matches!(result, Err(CliError::BatchFailed(count)) if count.get() == 1));
            assert_eq!(stdout, b"piped");
            assert!(bad.try_exists()?);
            assert!(!dir.join("bad").try_exists()?);
            assert!(!good.try_exists()?);
            assert_eq!(fs::read(dir.join("good.tar"))?, b"archive");
            Ok(())
        })
    }

    #[test]
    fn batch_reports_window_limit_errors_once_and_continues() -> CliResult<()> {
        with_directory(|dir| {
            let oversized = dir.join("oversized.zst");
            let window = (128u32 << 20) + 1;
            let mut header = zstd_core::wire::FRAME_MAGIC.to_le_bytes().to_vec();
            header.push(0xa0); // Single segment with a four-byte content size.
            header.extend(window.to_le_bytes());
            fs::write(&oversized, header)?;

            for max_window_size in [None, Some(MB)] {
                let command = command(
                    FileMode::Decompress {
                        destination: Destination::Auto,
                        options: DecoderOptions {
                            max_window_size,
                            ..DecoderOptions::default()
                        },
                        sparse: ParameterSwitch::Disable,
                    },
                    vec![Input::File(oversized.clone()), Input::Stdin],
                );
                let (result, stdout, stderr) = operate(&raw_frame(b"next"), 1, |display, stdio| {
                    process_files(&command, display, stdio, None)
                });
                assert!(matches!(result, Err(CliError::BatchFailed(count)) if count.get() == 1));
                assert_eq!(stdout, b"next");
                assert!(!dir.join("oversized").try_exists()?);
                let limit = max_window_size.unwrap_or(128 * MB);
                assert!(stderr.contains(&format!(
                    "Window size larger than maximum : {window} > {limit}"
                )));
                assert_eq!(
                    stderr
                        .matches(&CodecError::WindowTooLarge.to_string())
                        .count(),
                    1
                );
            }
            Ok(())
        })
    }

    #[test]
    fn decompression_progress_excludes_the_current_step() -> CliResult<()> {
        let command = command(
            FileMode::Decompress {
                destination: Destination::Stdout,
                options: DecoderOptions::default(),
                sparse: ParameterSwitch::Disable,
            },
            vec![Input::Stdin],
        );
        let mut frames = raw_frame(b"first");
        frames.extend(raw_frame(b"second"));
        let (result, stdout, stderr) = operate(&frames, 4, |mut display, stdio| {
            display.progress = ParameterSwitch::Enable;
            process_files(&command, display, stdio, None)
        });
        result?;
        assert_eq!(stdout, b"firstsecond");
        assert!(stderr.contains(" : 0 B..."));
        assert!(stderr.contains(" : 5 B..."));
        assert!(stderr.contains("11 bytes"));
        Ok(())
    }

    #[test]
    fn compact_and_verbose_listing_keep_filename_bytes() -> io::Result<()> {
        let name = b"data-\xff.zst";
        let path = Path::new(OsStr::from_bytes(name));
        let info = FileInfo {
            frames: 1,
            ..FileInfo::default()
        };
        for level in [2, 3] {
            let display = FileDisplay::new(DisplayOptions {
                level,
                ..DisplayOptions::default()
            });
            let mut stdout = Vec::new();
            display_info(&info, path, &display, &mut stdout)?;
            assert!(stdout.windows(name.len()).any(|bytes| bytes == name));
        }
        Ok(())
    }
}

#[cfg(test)]
mod compression_file_tests {
    use super::*;
    use std::io::Cursor;
    use zstd_codec::decode;

    fn command(input: Input, destination: Destination, stream_size: Option<u64>) -> FileCommand {
        FileCommand {
            mode: FileMode::Compress {
                options: EncoderOptions {
                    frame: FilePreferences::default().frame,
                    ..EncoderOptions::default()
                },
                destination,
                stream_size,
                adaptive_levels: None,
            },
            inputs: vec![input],
            dictionary: None,
            force: false,
            remove_source: false,
            exclude_compressed: false,
            async_io: true,
            pass_through: ParameterSwitch::Auto,
        }
    }

    fn run_compression(command: &FileCommand, input: &[u8]) -> CliResult<Vec<u8>> {
        let mut stdout = Vec::new();
        process_files(
            command,
            DisplayOptions {
                level: 1,
                progress: ParameterSwitch::Disable,
            },
            &mut Stdio {
                stdin: &mut Cursor::new(input),
                stdout: &mut stdout,
                stderr: &mut Vec::new(),
                stdin_is_terminal: false,
                stdout_is_terminal: false,
                stderr_is_terminal: false,
            },
            None,
        )?;
        Ok(stdout)
    }

    fn verify_frame(frame: &[u8], data: &[u8]) -> CliResult<()> {
        let mut decoded = vec![0; data.len()];
        assert_eq!(decode::decompress(frame, &mut decoded)?, data.len());
        assert_eq!(decoded, data);
        Ok(())
    }

    #[test]
    fn new_file_preferences_enable_cli_framing_without_search_overrides() {
        let prefs = FilePreferences::default();
        assert_eq!(prefs.compression_type, CompressionType::Zstd);
        assert!(prefs.frame.write_checksum && prefs.frame.write_dictionary_id);
        assert!(!prefs.overwrite && !prefs.remove_source);
        assert_eq!(prefs.workers.workers, 1);
        assert_eq!(prefs.workers.overlap_log, None);
        assert_eq!(prefs.long_distance.bucket_size_log, None);
        assert_eq!(prefs.long_distance.hash_rate_log, None);
        assert_eq!(prefs.pass_through, ParameterSwitch::Auto);

        let ctx = FileContext::default();
        let display = FileDisplay::new(DisplayOptions {
            level: 1,
            progress: ProgressSetting::Auto,
        });
        assert!(ctx.should_display_file_summary(&display));
        assert!(!ctx.should_display_multiple_file_summary());
    }

    #[test]
    fn patch_limits_and_batch_summary_policy_follow_file_sizes() -> CliResult<()> {
        let mut prefs = FilePreferences::default();
        let mut options = EncoderOptions::default();
        let mut display = FileDisplay::new(DisplayOptions {
            level: DISPLAY_LEVEL_DEFAULT,
            progress: ParameterSwitch::Auto,
        });
        let mut stderr = Vec::new();
        assert!(adjust_memory_limit_for_patch(&mut prefs, 0, None).is_err());
        adjust_parameters_for_patch(
            &mut prefs,
            &mut options,
            4096,
            Some(1024),
            &display,
            &mut stderr,
        )?;
        assert_eq!(prefs.memory_limit, Some(4096));
        assert_eq!(options.search.window_log, Some(11));

        let mut ctx = FileContext::default();
        ctx.set_total_files(2);
        assert!(!ctx.should_display_file_summary(&display));
        assert!(!ctx.should_display_multiple_file_summary());
        ctx.files_processed = 1;
        assert!(ctx.should_display_multiple_file_summary());
        display.set_notification_level(3);
        assert!(ctx.should_display_file_summary(&display));
        stderr.clear();
        check_filename_collisions(&["a/input".into(), "b/input".into()], &display, &mut stderr)?;
        assert_eq!(stderr, b"WARNING: Two files have same filename: input\n");
        Ok(())
    }

    #[test]
    fn adaptive_bounds_survive_updates_while_disabled() -> CliResult<()> {
        let mut prefs = FilePreferences::default();
        let display = FileDisplay::new(DisplayOptions {
            level: 4,
            progress: ParameterSwitch::Disable,
        });
        let mut stderr = Vec::new();
        prefs.set_adapt_min(-7)?;
        prefs.set_adapt_max(9);
        prefs.set_adaptive_mode(true)?;
        display_compression_parameters(&prefs, &display, &mut stderr)?;
        assert!(String::from_utf8_lossy(&stderr).contains("--adapt=min=-7,max=9"));

        prefs.set_adaptive_mode(false)?;
        prefs.set_adapt_max(5);
        stderr.clear();
        display_compression_parameters(&prefs, &display, &mut stderr)?;
        assert!(!String::from_utf8_lossy(&stderr).contains("--adapt="));

        prefs.set_adaptive_mode(true)?;
        stderr.clear();
        display_compression_parameters(&prefs, &display, &mut stderr)?;
        assert!(String::from_utf8_lossy(&stderr).contains("--adapt=min=-7,max=5"));
        Ok(())
    }

    #[test]
    fn empty_pledged_stdin_finishes_with_a_progress_update() -> CliResult<()> {
        let command = command(Input::Stdin, Destination::Stdout, Some(5));
        let mut frame = Vec::new();
        let mut stderr = Vec::new();
        process_files(
            &command,
            DisplayOptions {
                level: 4,
                progress: ParameterSwitch::Auto,
            },
            &mut Stdio {
                stdin: &mut io::empty(),
                stdout: &mut frame,
                stderr: &mut stderr,
                stdin_is_terminal: false,
                stdout_is_terminal: false,
                stderr_is_terminal: false,
            },
            None,
        )?;
        assert_eq!(decode::frame_content_size(&frame)?, Some(0));
        assert!(String::from_utf8_lossy(&stderr).contains("Buffered:"));
        verify_frame(&frame, b"")
    }

    #[test]
    fn streamed_compression_drains_async_output_and_checks_the_pledge() -> CliResult<()> {
        let data = b"abcdef01234567".repeat(MAX_BLOCK_SIZE / 4);
        let pledged = command(Input::Stdin, Destination::Stdout, Some(data.len() as u64));
        let frame = run_compression(&pledged, &data)?;
        assert_eq!(decode::frame_content_size(&frame)?, Some(data.len() as u64));
        verify_frame(&frame, &data)?;

        assert!(run_compression(&pledged, &data[..data.len() - 1]).is_err());
        let unpledged = command(Input::Stdin, Destination::Stdout, None);
        let frame = run_compression(&unpledged, &data)?;
        assert_eq!(decode::frame_content_size(&frame)?, None);
        verify_frame(&frame, &data)
    }

    #[test]
    fn file_compression_protects_aliases_and_removes_only_successful_sources() -> CliResult<()> {
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("zstd-compression-{}-{unique}", process::id()));
        fs::create_dir(&directory)?;
        let source = directory.join("source");
        let destination = directory.join("destination.zst");
        let data = b"content that must survive a failed compression";
        fs::write(&source, data)?;
        fs::hard_link(&source, &destination)?;

        let mut named = command(
            Input::File(source.clone()),
            Destination::File(destination.clone()),
            None,
        );
        named.force = true;
        named.remove_source = true;
        assert!(matches!(
            run_compression(&named, &[]),
            Err(CliError::Policy(_))
        ));
        assert_eq!(fs::read(&source)?, data);
        assert_eq!(fs::read(&destination)?, data);
        fs::remove_file(&destination)?;

        let truncated = command(
            Input::Stdin,
            Destination::File(destination.clone()),
            Some(2),
        );
        assert!(run_compression(&truncated, b"x").is_err());
        assert!(!destination.try_exists()?);

        let intermediate = directory.join("intermediate.zst");
        let referent = directory.join("referent.zst");
        std::os::unix::fs::symlink("intermediate.zst", &destination)?;
        std::os::unix::fs::symlink("referent.zst", &intermediate)?;
        assert!(matches!(
            run_compression(&truncated, b"x"),
            Err(CliError::Policy(_))
        ));
        assert!(!referent.try_exists()?);
        let through_link = command(Input::Stdin, Destination::File(destination.clone()), None);
        run_compression(&through_link, data)?;
        assert_eq!(fs::read_link(&destination)?, Path::new("intermediate.zst"));
        assert_eq!(fs::read_link(&intermediate)?, Path::new("referent.zst"));
        let frame = fs::read(&referent)?;
        verify_frame(&frame, data)?;
        assert!(matches!(
            run_compression(&through_link, b"must not replace output"),
            Err(CliError::Policy(_))
        ));
        assert_eq!(fs::read(&referent)?, frame);
        fs::remove_file(referent)?;
        fs::remove_file(intermediate)?;
        fs::remove_file(&destination)?;

        fs::set_permissions(&source, std::os::unix::fs::PermissionsExt::from_mode(0o640))?;
        let modified = fs::metadata(&source)?.modified()?;
        assert!(run_compression(&named, &[])?.is_empty());
        assert!(!source.try_exists()?);
        assert_eq!(fs::metadata(&destination)?.mode() & 0o777, 0o640);
        assert_eq!(fs::metadata(&destination)?.modified()?, modified);
        assert!(load_dictionary(&destination, 1).is_err());
        let frame = load_dictionary(&destination, 1024)?;
        verify_frame(&frame, data)?;

        fs::remove_file(destination)?;
        fs::remove_dir(directory)?;
        Ok(())
    }
}

const MAX_IO_JOBS: usize = 10;

pub(crate) const fn aio_supported() -> bool {
    // The configured profile always includes native Rust threads.
    true
}

fn fwrite_sparse(
    output: &mut JobOutput<'_>,
    buffer: &[u8],
    sparse: bool,
    mut skips: u64,
) -> io::Result<u64> {
    if !sparse {
        output.writer().write_all(buffer)?;
        return Ok(0);
    }

    if skips > GB as u64 {
        output.seek_relative(GB as i64)?;
        skips -= GB as u64;
    }

    let word_size = std::mem::size_of::<usize>();
    let (words, tail) = buffer.split_at(buffer.len() / word_size * word_size);
    let word_segments = words.chunks(32 * KB).map(|segment| {
        let leading = segment
            .chunks_exact(word_size)
            .take_while(|word| word.iter().all(|&byte| byte == 0))
            .count()
            * word_size;
        (leading, &segment[leading..])
    });
    let tail_leading = tail.iter().take_while(|&&byte| byte == 0).count();
    for (leading, data) in
        word_segments.chain(std::iter::once((tail_leading, &tail[tail_leading..])))
    {
        skips += leading as u64;
        if !data.is_empty() {
            output.seek_relative(skips as i64).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("Sparse skip error; try --no-sparse: {error}"),
                )
            })?;
            output.writer().write_all(data)?;
            skips = 0;
        }
    }
    Ok(skips)
}

fn fwrite_sparse_end(output: &mut JobOutput<'_>, skips: u64) -> io::Result<()> {
    if skips != 0 {
        // Seeking does not extend the file until its last byte is written.
        output.seek_relative((skips - 1) as i64)?;
        output.writer().write_all(&[0])?;
    }
    Ok(())
}

struct IoJob {
    buffer: Vec<u8>,
    used_buffer_size: usize,
    offset: u64,
}

impl IoJob {
    fn new(buffer_size: usize) -> io::Result<Self> {
        Ok(Self {
            buffer: allocate_io_buffer(buffer_size)?,
            used_buffer_size: 0,
            offset: 0,
        })
    }

    fn bytes(&self) -> &[u8] {
        &self.buffer[..self.used_buffer_size]
    }
}

fn allocate_io_buffer(size: usize) -> io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(size)
        .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
    buffer.resize(size, 0);
    Ok(buffer)
}

type IoError = Arc<io::Error>;
type ExecuteIoJob<'io, S> = fn(&mut S, Option<&IoTarget<'io>>, &mut IoJob) -> io::Result<()>;
type PendingIoJob<'io, S> = (Arc<IoBinding<'io, S>>, IoJob);
type FinishedIoJob = (IoJob, Option<IoError>);

fn shared_io_error(error: IoError) -> io::Error {
    io::Error::new(error.kind(), error)
}

enum IoTarget<'io> {
    File(File),
    Stdin(Mutex<&'io mut (dyn Read + Send)>),
    Stdout(Mutex<&'io mut (dyn Write + Send)>),
}

impl IoTarget<'_> {
    #[cfg(test)]
    fn file(&self) -> Option<&File> {
        match self {
            Self::File(file) => Some(file),
            _ => None,
        }
    }

    fn with_reader<T>(&self, read: impl FnOnce(&mut dyn Read) -> io::Result<T>) -> io::Result<T> {
        match self {
            Self::File(file) => {
                let mut file = file;
                read(&mut file)
            }
            Self::Stdin(stdin) => {
                let mut stdin = stdin
                    .lock()
                    .map_err(|_| io::Error::other("I/O input stream poisoned"))?;
                read(&mut **stdin)
            }
            Self::Stdout(_) => Err(io::Error::other("Output stream cannot be read")),
        }
    }

    fn with_writer<T>(&self, write: impl FnOnce(JobOutput<'_>) -> io::Result<T>) -> io::Result<T> {
        match self {
            Self::File(file) => write(JobOutput::File(file)),
            Self::Stdout(stdout) => {
                let mut stdout = stdout
                    .lock()
                    .map_err(|_| io::Error::other("I/O output stream poisoned"))?;
                write(JobOutput::Stream(&mut **stdout))
            }
            Self::Stdin(_) => Err(io::Error::other("Input stream cannot be written")),
        }
    }
}

enum JobOutput<'a> {
    File(&'a File),
    Stream(&'a mut dyn Write),
}

impl JobOutput<'_> {
    fn writer(&mut self) -> &mut dyn Write {
        match self {
            Self::File(file) => file,
            Self::Stream(stream) => *stream,
        }
    }

    fn seek_relative(&mut self, offset: i64) -> io::Result<()> {
        match self {
            Self::File(file) => file.seek_relative(offset),
            Self::Stream(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Sparse output requires a seekable destination",
            )),
        }
    }
}

struct IoBinding<'io, S> {
    target: Option<IoTarget<'io>>,
    state: Mutex<Result<S, IoError>>,
}

impl<'io, S> IoBinding<'io, S> {
    fn new(target: Option<IoTarget<'io>>, state: S) -> Self {
        Self {
            target,
            state: Mutex::new(Ok(state)),
        }
    }

    fn with_state<T>(
        &self,
        operation: impl FnOnce(&mut S, Option<&IoTarget<'io>>) -> io::Result<T>,
    ) -> Result<T, IoError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| Arc::new(io::Error::other("I/O worker state poisoned")))?;
        let current = state.as_mut().map_err(|error| Arc::clone(error))?;
        match operation(current, self.target.as_ref()) {
            Ok(value) => Ok(value),
            Err(error) => {
                let error = Arc::new(error);
                *state = Err(Arc::clone(&error));
                Err(error)
            }
        }
    }
}

struct IoWorker<'io, S> {
    jobs: mpsc::SyncSender<PendingIoJob<'io, S>>,
    finished: mpsc::Receiver<FinishedIoJob>,
    thread: thread::ScopedJoinHandle<'io, ()>,
}

impl<'io, S: Send + 'io> IoWorker<'io, S> {
    fn new(scope: &'io thread::Scope<'io, '_>, execute: ExecuteIoJob<'io, S>) -> io::Result<Self> {
        // Leave one buffer with the single worker and one with the caller.
        let (jobs, queue) = mpsc::sync_channel::<PendingIoJob<'io, S>>(MAX_IO_JOBS - 2);
        let (done, finished) = mpsc::channel();
        let thread =
            thread::Builder::new()
                .name("zstd-io".into())
                .spawn_scoped(scope, move || {
                    for (binding, mut job) in queue {
                        let error = binding
                            .with_state(|state, target| execute(state, target, &mut job))
                            .err();
                        if done.send((job, error)).is_err() {
                            break;
                        }
                    }
                })?;
        Ok(Self {
            jobs,
            finished,
            thread,
        })
    }
}

struct IoPool<'io, S> {
    worker: Option<IoWorker<'io, S>>,
    thread_pool_active: bool,
    binding: Arc<IoBinding<'io, S>>,
    execute: ExecuteIoJob<'io, S>,
    available_jobs: Vec<IoJob>,
    completed_jobs: Vec<IoJob>,
    keep_completed: bool,
    total_io_jobs: usize,
    job_buffer_size: usize,
    in_flight: usize,
    failure: Option<IoError>,
}

impl<'io, S> IoPool<'io, S> {
    fn new(
        scope: &'io thread::Scope<'io, '_>,
        async_io: bool,
        job_buffer_size: usize,
        state: S,
        execute: ExecuteIoJob<'io, S>,
        keep_completed: bool,
    ) -> io::Result<Self>
    where
        S: Send + 'io,
    {
        let thread_pool_active = async_io && aio_supported();
        let total_io_jobs = if thread_pool_active { MAX_IO_JOBS } else { 2 };
        let mut available_jobs = Vec::with_capacity(total_io_jobs);
        for _ in 0..total_io_jobs {
            available_jobs.push(IoJob::new(job_buffer_size)?);
        }
        let worker = thread_pool_active
            .then(|| IoWorker::new(scope, execute))
            .transpose()?;
        Ok(Self {
            worker,
            thread_pool_active,
            binding: Arc::new(IoBinding::new(None, state)),
            execute,
            available_jobs,
            completed_jobs: Vec::with_capacity(if keep_completed { total_io_jobs } else { 0 }),
            keep_completed,
            total_io_jobs,
            job_buffer_size,
            in_flight: 0,
            failure: None,
        })
    }

    fn active_worker(&self) -> Option<&IoWorker<'io, S>> {
        self.worker.as_ref().filter(|_| self.thread_pool_active)
    }

    fn check_failure(&self) -> io::Result<()> {
        match &self.failure {
            Some(error) => Err(shared_io_error(Arc::clone(error))),
            None => Ok(()),
        }
    }

    fn release_job(&mut self, job: IoJob) {
        debug_assert!(self.available_jobs.len() < self.total_io_jobs);
        self.available_jobs.push(job);
    }

    fn finish_job(&mut self, (job, error): FinishedIoJob) {
        if let Some(error) = error {
            self.failure.get_or_insert(error);
            self.release_job(job);
        } else if self.keep_completed {
            self.completed_jobs.push(job);
        } else {
            self.release_job(job);
        }
    }

    fn receive_job(&mut self) -> io::Result<()> {
        debug_assert!(self.in_flight > 0);
        let finished = self
            .active_worker()
            .expect("queued jobs require an active worker")
            .finished
            .recv()
            .map_err(|_| io::Error::other("I/O worker stopped before completing its jobs"))?;
        self.in_flight -= 1;
        self.finish_job(finished);
        Ok(())
    }

    fn drain(&mut self) -> io::Result<()> {
        while self.in_flight != 0 {
            self.receive_job()?;
        }
        Ok(())
    }

    fn join(&mut self) -> io::Result<()> {
        self.drain()?;
        self.check_failure()
    }

    fn set_threaded(&mut self, threaded: bool) -> io::Result<()> {
        if self.thread_pool_active != threaded {
            self.join()?;
            self.thread_pool_active = threaded;
        }
        Ok(())
    }

    fn acquire_job(&mut self) -> io::Result<IoJob> {
        if self.available_jobs.is_empty() && self.in_flight != 0 {
            self.receive_job()?;
        }
        self.check_failure()?;
        let mut job = self
            .available_jobs
            .pop()
            .ok_or_else(|| io::Error::other("No I/O job buffers are available"))?;
        job.used_buffer_size = 0;
        job.offset = 0;
        Ok(job)
    }

    fn set_target(&mut self, target: Option<IoTarget<'io>>, state: S) -> io::Result<()> {
        self.drain()?;
        if self.available_jobs.len() != self.total_io_jobs {
            return Err(io::Error::other(
                "Cannot change I/O targets while holding job buffers",
            ));
        }
        let result = self.check_failure();
        self.binding = Arc::new(IoBinding::new(
            if result.is_ok() { target } else { None },
            state,
        ));
        self.failure = None;
        result
    }

    fn target(&self) -> Option<&IoTarget<'io>> {
        self.binding.target.as_ref()
    }

    fn enqueue_job(&mut self, mut job: IoJob) -> io::Result<()> {
        if let Err(error) = self.check_failure() {
            self.release_job(job);
            return Err(error);
        }
        if let Some(worker) = self.active_worker() {
            if let Err(mpsc::SendError((_, job))) =
                worker.jobs.send((Arc::clone(&self.binding), job))
            {
                self.release_job(job);
                return Err(io::Error::other(
                    "I/O worker stopped before accepting a job",
                ));
            }
            self.in_flight += 1;
        } else {
            let error = self
                .binding
                .with_state(|state, target| (self.execute)(state, target, &mut job))
                .err();
            self.finish_job((job, error));
        }
        self.check_failure()
    }
}

impl<S> Drop for IoPool<'_, S> {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            drop(worker.jobs);
            if worker.thread.join().is_err() {
                let _ = writeln!(io::stderr().lock(), "zstd: I/O worker panicked");
            }
        }
    }
}

#[derive(Clone, Copy)]
enum WriteMode {
    Test,
    Dense,
    Sparse,
}

struct WriteState {
    mode: WriteMode,
    stored_skips: u64,
}

impl WriteState {
    fn new(mode: WriteMode) -> Self {
        Self {
            mode,
            stored_skips: 0,
        }
    }
}

enum OutputKind {
    NamedFile { existed_as_regular_file: bool },
    Stdout,
}

struct WritePool<'io> {
    base: IoPool<'io, WriteState>,
    sparse: ParameterSwitch,
    test_mode: bool,
    stdout_fd: Option<BorrowedFd<'io>>,
}

impl<'io> WritePool<'io> {
    fn new(
        scope: &'io thread::Scope<'io, '_>,
        async_io: bool,
        sparse: ParameterSwitch,
        test_mode: bool,
        job_buffer_size: usize,
    ) -> io::Result<Self> {
        let mode = if test_mode {
            WriteMode::Test
        } else {
            WriteMode::Dense
        };
        Ok(Self {
            base: IoPool::new(
                scope,
                async_io,
                job_buffer_size,
                WriteState::new(mode),
                Self::execute_write_job,
                false,
            )?,
            sparse,
            test_mode,
            stdout_fd: None,
        })
    }

    fn acquire_job(&mut self) -> io::Result<IoJob> {
        if self.target().is_none() && !self.test_mode {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "No output target set",
            ));
        }
        self.base.acquire_job()
    }

    fn enqueue_and_reacquire_write_job(&mut self, job: IoJob) -> io::Result<IoJob> {
        self.base.enqueue_job(job)?;
        self.acquire_job()
    }

    fn sparse_write_end(&mut self) -> io::Result<()> {
        self.base.join()?;
        self.base
            .binding
            .with_state(|state, target| {
                if state.stored_skips != 0 {
                    let target =
                        target.ok_or_else(|| io::Error::other("No sparse output target set"))?;
                    target.with_writer(|mut output| {
                        fwrite_sparse_end(&mut output, state.stored_skips)
                    })?;
                    state.stored_skips = 0;
                }
                Ok(())
            })
            .map_err(shared_io_error)
    }

    fn set_file(&mut self, file: Option<File>, kind: OutputKind) -> io::Result<()> {
        self.set_output(file.map(IoTarget::File), kind)
    }

    fn set_stdout(&mut self, stdout: &'io mut (dyn Write + Send)) -> io::Result<()> {
        if let (ParameterSwitch::Enable, Some(fd)) = (self.sparse, self.stdout_fd) {
            // Duplicate the inherited descriptor so its current file offset is preserved.
            let file = File::from(fd.try_clone_to_owned()?);
            if file.metadata()?.is_file() {
                stdout.flush()?;
                return self.set_file(Some(file), OutputKind::Stdout);
            }
        }
        self.set_output(
            Some(IoTarget::Stdout(Mutex::new(stdout))),
            OutputKind::Stdout,
        )
    }

    fn set_output(&mut self, target: Option<IoTarget<'io>>, kind: OutputKind) -> io::Result<()> {
        self.base.drain()?;
        if self.base.failure.is_none() {
            let skips = self
                .base
                .binding
                .with_state(|state, _| Ok(state.stored_skips))
                .map_err(shared_io_error)?;
            if skips != 0 {
                return Err(io::Error::other(
                    "Finish sparse writes before changing output targets",
                ));
            }
        }
        let mode = if self.test_mode {
            WriteMode::Test
        } else {
            match (self.sparse, kind) {
                (ParameterSwitch::Enable, _) => WriteMode::Sparse,
                (
                    ParameterSwitch::Auto,
                    OutputKind::NamedFile {
                        existed_as_regular_file: true,
                    },
                ) if !cfg!(target_os = "macos") => WriteMode::Sparse,
                _ => WriteMode::Dense,
            }
        };
        self.base.set_target(target, WriteState::new(mode))
    }

    fn target(&self) -> Option<&IoTarget<'io>> {
        self.base.target()
    }

    fn release_io_job(&mut self, job: IoJob) {
        self.base.release_job(job);
    }

    fn close_file(&mut self) -> io::Result<()> {
        let end = self.sparse_write_end();
        let flush = match self.target() {
            Some(target) => target.with_writer(|mut output| output.writer().flush()),
            None => Ok(()),
        };
        let mode = if self.test_mode {
            WriteMode::Test
        } else {
            WriteMode::Dense
        };
        // Dropping the owned File closes it; safe std exposes no separate close result.
        let close = self.base.set_target(None, WriteState::new(mode));
        end.and(flush).and(close)
    }

    fn execute_write_job(
        state: &mut WriteState,
        target: Option<&IoTarget<'_>>,
        job: &mut IoJob,
    ) -> io::Result<()> {
        if matches!(state.mode, WriteMode::Test) {
            return Ok(());
        }
        let target = target.ok_or_else(|| io::Error::other("No output target set"))?;
        let data = job.buffer.get(..job.used_buffer_size).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Write size exceeds I/O job buffer",
            )
        })?;
        state.stored_skips = target.with_writer(|mut output| {
            fwrite_sparse(
                &mut output,
                data,
                matches!(state.mode, WriteMode::Sparse),
                state.stored_skips,
            )
        })?;
        Ok(())
    }

    fn free(mut self) -> io::Result<()> {
        self.close_file()
    }

    fn set_async(&mut self, enabled: bool) -> io::Result<()> {
        self.base.set_threaded(enabled)
    }
}

impl Drop for WritePool<'_> {
    fn drop(&mut self) {
        if self.target().is_some() {
            if let Err(error) = self.close_file() {
                let _ = writeln!(io::stderr().lock(), "zstd: {error}");
            }
        }
    }
}

struct ReadPool<'io> {
    base: IoPool<'io, bool>,
    next_read_offset: u64,
    waiting_on_offset: u64,
    current_job_held: Option<IoJob>,
    coalesce_buffer: Vec<u8>,
    src_buffer: Range<usize>,
    src_buffer_coalesced: bool,
}

impl<'io> ReadPool<'io> {
    fn new(
        scope: &'io thread::Scope<'io, '_>,
        async_io: bool,
        job_buffer_size: usize,
    ) -> io::Result<Self> {
        let coalesce_size = job_buffer_size.checked_mul(2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Read buffer size overflow")
        })?;
        Ok(Self {
            base: IoPool::new(
                scope,
                async_io,
                job_buffer_size,
                false,
                Self::execute_read_job,
                true,
            )?,
            next_read_offset: 0,
            waiting_on_offset: 0,
            current_job_held: None,
            coalesce_buffer: allocate_io_buffer(coalesce_size)?,
            src_buffer: 0..0,
            src_buffer_coalesced: true,
        })
    }

    fn release_all_completed_jobs(&mut self) {
        self.base
            .available_jobs
            .append(&mut self.base.completed_jobs);
    }

    fn find_next_waiting_offset_completed_job(&mut self) -> Option<IoJob> {
        let index = self
            .base
            .completed_jobs
            .iter()
            .position(|job| job.offset == self.waiting_on_offset)?;
        Some(self.base.completed_jobs.swap_remove(index))
    }

    fn num_reads_in_flight(&self) -> usize {
        self.base.in_flight
    }

    fn get_next_completed_job(&mut self) -> io::Result<Option<IoJob>> {
        loop {
            self.base.check_failure()?;
            if let Some(job) = self.find_next_waiting_offset_completed_job() {
                self.waiting_on_offset += job.used_buffer_size as u64;
                return Ok(Some(job));
            }
            if self.num_reads_in_flight() == 0 {
                return Ok(None);
            }
            self.base.receive_job()?;
        }
    }

    fn execute_read_job(
        reached_eof: &mut bool,
        target: Option<&IoTarget<'_>>,
        job: &mut IoJob,
    ) -> io::Result<()> {
        if *reached_eof {
            return Ok(());
        }
        let target = target.ok_or_else(|| io::Error::other("No input target set"))?;
        target.with_reader(|input| {
            while job.used_buffer_size < job.buffer.len() {
                match input.read(&mut job.buffer[job.used_buffer_size..]) {
                    Ok(0) => {
                        *reached_eof = true;
                        break;
                    }
                    Ok(size) => job.used_buffer_size += size,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        })
    }

    fn enqueue_read(&mut self) -> io::Result<()> {
        let mut job = self.base.acquire_job()?;
        job.offset = self.next_read_offset;
        self.next_read_offset += job.buffer.len() as u64;
        self.base.enqueue_job(job)
    }

    fn start_reading(&mut self) -> io::Result<()> {
        while !self.base.available_jobs.is_empty() {
            self.enqueue_read()?;
        }
        Ok(())
    }

    fn set_file(&mut self, file: Option<File>) -> io::Result<()> {
        self.set_input(file.map(IoTarget::File))
    }

    fn set_stdin(&mut self, stdin: &'io mut (dyn Read + Send)) -> io::Result<()> {
        self.set_input(Some(IoTarget::Stdin(Mutex::new(stdin))))
    }

    fn set_input(&mut self, target: Option<IoTarget<'io>>) -> io::Result<()> {
        self.base.drain()?;
        self.release_all_completed_jobs();
        if let Some(job) = self.current_job_held.take() {
            self.base.release_job(job);
        }
        self.next_read_offset = 0;
        self.waiting_on_offset = 0;
        self.src_buffer = 0..0;
        self.src_buffer_coalesced = true;
        self.base.set_target(target, false)?;
        if self.target().is_some() {
            self.start_reading()?;
        }
        Ok(())
    }

    fn target(&self) -> Option<&IoTarget<'io>> {
        self.base.target()
    }

    fn buffer(&self) -> &[u8] {
        if self.src_buffer_coalesced {
            &self.coalesce_buffer[self.src_buffer.clone()]
        } else {
            &self
                .current_job_held
                .as_ref()
                .expect("read buffer borrows a held job")
                .bytes()[self.src_buffer.clone()]
        }
    }

    fn free(mut self) -> io::Result<()> {
        if self.target().is_some() {
            self.close_file()?;
        }
        Ok(())
    }

    fn consume_bytes(&mut self, n: usize) {
        assert!(n <= self.src_buffer.len());
        self.src_buffer.start += n;
    }

    fn release_current_held_and_get_next(&mut self) -> io::Result<()> {
        if let Some(job) = self.current_job_held.take() {
            self.base.release_job(job);
            self.enqueue_read()?;
        }
        self.current_job_held = self.get_next_completed_job()?;
        Ok(())
    }

    fn fill_buffer(&mut self, n: usize) -> io::Result<usize> {
        let remaining = self.src_buffer.len();
        if remaining >= n.min(self.base.job_buffer_size) {
            return Ok(0);
        }

        // Preserve the unread tail before returning the held job to the pool.
        if remaining != 0 {
            if self.src_buffer_coalesced {
                self.coalesce_buffer.copy_within(self.src_buffer.clone(), 0);
            } else {
                let job = self
                    .current_job_held
                    .as_ref()
                    .expect("read buffer borrows a held job");
                self.coalesce_buffer[..remaining]
                    .copy_from_slice(&job.bytes()[self.src_buffer.clone()]);
            }
        }
        self.src_buffer = 0..remaining;
        self.src_buffer_coalesced = true;

        self.release_current_held_and_get_next()?;
        let Some(job) = &self.current_job_held else {
            return Ok(0);
        };
        let added = job.used_buffer_size;
        if remaining != 0 {
            self.coalesce_buffer[remaining..remaining + added].copy_from_slice(job.bytes());
        } else {
            self.src_buffer_coalesced = false;
        }
        self.src_buffer.end += added;
        Ok(added)
    }

    #[cfg(test)]
    fn consume_and_refill(&mut self) -> io::Result<usize> {
        self.consume_bytes(self.src_buffer.len());
        self.fill_buffer(self.base.job_buffer_size)
    }

    fn close_file(&mut self) -> io::Result<()> {
        // Detaching drains the jobs and drops the owned File; std has no fallible close.
        self.set_file(None)
    }

    fn set_async(&mut self, enabled: bool) -> io::Result<()> {
        self.base.set_threaded(enabled)
    }
}

#[cfg(test)]
mod aio_tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::fd::AsFd;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::SystemTime;

    fn scratch_file() -> io::Result<File> {
        static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_nanos();
        let sequence = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zstd-aio-{}-{unique}-{sequence}", process::id()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        fs::remove_file(path)?;
        Ok(file)
    }

    #[test]
    fn sparse_jobs_preserve_order_and_extend_the_final_hole() -> io::Result<()> {
        thread::scope(|scope| {
            let buffer_size = 32 * KB + 3;
            let mut pool =
                WritePool::new(scope, true, ParameterSwitch::Enable, false, buffer_size)?;
            let mut output = scratch_file()?;
            pool.set_file(
                Some(output.try_clone()?),
                OutputKind::NamedFile {
                    existed_as_regular_file: false,
                },
            )?;
            let mut job = pool.acquire_job()?;
            let mut expected = Vec::new();
            for value in 0..24 {
                job.buffer.fill(0);
                job.buffer[buffer_size - 1] = value;
                job.used_buffer_size = buffer_size;
                expected.extend_from_slice(job.bytes());
                job = pool.enqueue_and_reacquire_write_job(job)?;
            }
            pool.set_async(false)?;
            job.buffer[..7].fill(0);
            job.used_buffer_size = 7;
            expected.extend_from_slice(job.bytes());
            job = pool.enqueue_and_reacquire_write_job(job)?;
            pool.release_io_job(job);
            pool.free()?;

            output.rewind()?;
            let mut actual = Vec::new();
            output.read_to_end(&mut actual)?;
            assert_eq!(actual, expected);
            Ok(())
        })
    }

    #[test]
    fn read_jobs_stop_at_short_eof_and_reset_on_file_change() -> io::Result<()> {
        thread::scope(|scope| {
            for threaded in [false, true] {
                let mut first = scratch_file()?;
                first.write_all(b"abcdefghij")?;
                first.rewind()?;
                let mut pool = ReadPool::new(scope, threaded, 4)?;
                pool.set_file(Some(first))?;
                assert!(pool.target().and_then(IoTarget::file).is_some());
                for (offset, expected) in [(0, &b"abcd"[..]), (4, &b"efgh"[..]), (8, &b"ij"[..])] {
                    let job = pool.get_next_completed_job()?.expect("next read job");
                    assert_eq!(job.offset, offset);
                    assert_eq!(job.bytes(), expected);
                    pool.base.release_job(job);
                    pool.enqueue_read()?;
                }
                assert!(pool.get_next_completed_job()?.is_none());
                let mut second = scratch_file()?;
                second.write_all(b"xy")?;
                second.rewind()?;
                pool.set_file(Some(second))?;
                let job = pool.get_next_completed_job()?.expect("rebound read job");
                pool.src_buffer = 0..job.used_buffer_size;
                pool.src_buffer_coalesced = false;
                pool.current_job_held = Some(job);
                assert_eq!(pool.buffer(), b"xy");
                pool.set_file(None)?;
                assert!(pool.target().is_none());
            }
            Ok(())
        })
    }

    #[test]
    fn read_pool_coalesces_unread_bytes_and_reports_only_new_bytes() -> io::Result<()> {
        thread::scope(|scope| {
            for threaded in [false, true] {
                let mut input = scratch_file()?;
                input.write_all(b"abcdefghijklmnopqr")?;
                input.rewind()?;

                let mut pool = ReadPool::new(scope, threaded, 4)?;
                pool.set_file(Some(input))?;
                assert_eq!(pool.fill_buffer(0)?, 0);
                assert_eq!(pool.fill_buffer(usize::MAX)?, 4);
                assert_eq!(pool.buffer(), b"abcd");
                assert_eq!(pool.fill_buffer(usize::MAX)?, 0);

                pool.set_async(false)?;
                pool.consume_bytes(2);
                assert_eq!(pool.fill_buffer(4)?, 4);
                assert_eq!(pool.buffer(), b"cdefgh");

                pool.set_async(threaded)?;
                pool.consume_bytes(5);
                assert_eq!(pool.fill_buffer(4)?, 4);
                assert_eq!(pool.buffer(), b"hijkl");

                assert_eq!(pool.consume_and_refill()?, 4);
                assert_eq!(pool.buffer(), b"mnop");
                pool.consume_bytes(3);
                assert_eq!(pool.fill_buffer(4)?, 2);
                assert_eq!(pool.buffer(), b"pqr");
                assert_eq!(pool.fill_buffer(4)?, 0);
                assert_eq!(pool.buffer(), b"pqr");
                assert_eq!(pool.consume_and_refill()?, 0);
                assert!(pool.buffer().is_empty());

                pool.close_file()?;
                assert!(pool.target().is_none());
                assert!(pool.buffer().is_empty());
                pool.set_file(Some(scratch_file()?))?;
                pool.free()?;
            }
            Ok(())
        })
    }

    #[test]
    fn worker_write_errors_surface_when_drained() -> io::Result<()> {
        thread::scope(|scope| {
            let mut pool = WritePool::new(scope, true, ParameterSwitch::Disable, false, 1)?;
            pool.set_file(
                Some(File::open(NULL_DEVICE)?),
                OutputKind::NamedFile {
                    existed_as_regular_file: false,
                },
            )?;
            let mut job = pool.acquire_job()?;
            job.used_buffer_size = 1;
            let job = pool.enqueue_and_reacquire_write_job(job)?;
            pool.release_io_job(job);
            assert!(pool.close_file().is_err());
            assert!(pool.target().is_none());
            Ok(())
        })
    }

    #[test]
    fn sparse_policy_distinguishes_named_files_from_redirected_stdout() -> io::Result<()> {
        thread::scope(|scope| {
            for (sparse, kind, expect_hole) in [
                (
                    ParameterSwitch::Auto,
                    OutputKind::NamedFile {
                        existed_as_regular_file: true,
                    },
                    !cfg!(target_os = "macos"),
                ),
                (
                    ParameterSwitch::Auto,
                    OutputKind::NamedFile {
                        existed_as_regular_file: false,
                    },
                    false,
                ),
                (ParameterSwitch::Auto, OutputKind::Stdout, false),
                (ParameterSwitch::Enable, OutputKind::Stdout, true),
            ] {
                let output = scratch_file()?;
                let mut pool = WritePool::new(scope, true, sparse, false, 8)?;
                pool.set_file(Some(output.try_clone()?), kind)?;
                let mut job = pool.acquire_job()?;
                job.used_buffer_size = 8;
                let job = pool.enqueue_and_reacquire_write_job(job)?;
                pool.release_io_job(job);
                pool.base.join()?;
                assert_eq!(output.metadata()?.len(), if expect_hole { 0 } else { 8 });
                pool.close_file()?;
                assert_eq!(output.metadata()?.len(), 8);
            }
            Ok(())
        })
    }

    struct WorkerStream<T> {
        stream: T,
        caller: thread::ThreadId,
    }

    impl<T: Read> Read for WorkerStream<T> {
        fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
            assert_ne!(thread::current().id(), self.caller);
            let len = data.len().min(2);
            self.stream.read(&mut data[..len])
        }
    }

    impl<T: Write> Write for WorkerStream<T> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            assert_ne!(thread::current().id(), self.caller);
            self.stream.write(&data[..data.len().min(2)])
        }

        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }

    #[test]
    fn stdio_streams_use_the_async_job_queues() -> io::Result<()> {
        let expected = b"\0\0abcd\0efghijklmnopqrstuvwxyz0123456789\0\0\0\0";
        let caller = thread::current().id();
        let mut stdin = WorkerStream {
            stream: &expected[..],
            caller,
        };
        let mut stdout = WorkerStream {
            stream: Vec::new(),
            caller,
        };
        let stdio = Stdio {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut io::sink(),
            stdin_is_terminal: false,
            stdout_is_terminal: false,
            stderr_is_terminal: false,
        };
        thread::scope(|scope| -> io::Result<()> {
            let mut reads = ReadPool::new(scope, true, 4)?;
            let mut writes = WritePool::new(scope, true, ParameterSwitch::Auto, false, 4)?;
            assert!(reads.target().is_none());
            assert!(writes.target().is_none());
            reads.set_stdin(stdio.stdin)?;
            writes.set_stdout(stdio.stdout)?;
            assert!(matches!(reads.target(), Some(IoTarget::Stdin(_))));
            assert!(matches!(writes.target(), Some(IoTarget::Stdout(_))));
            let mut write_job = writes.acquire_job()?;
            while let Some(read_job) = reads.get_next_completed_job()? {
                write_job.buffer[..read_job.used_buffer_size].copy_from_slice(read_job.bytes());
                write_job.used_buffer_size = read_job.used_buffer_size;
                write_job = writes.enqueue_and_reacquire_write_job(write_job)?;
                reads.base.release_job(read_job);
                reads.enqueue_read()?;
            }
            writes.release_io_job(write_job);
            reads.set_file(None)?;
            writes.close_file()?;
            assert!(reads.target().is_none());
            assert!(writes.target().is_none());
            Ok(())
        })?;
        assert_eq!(stdout.stream, expected);
        Ok(())
    }

    #[test]
    fn explicit_sparse_stdout_preserves_inherited_file_offset() -> io::Result<()> {
        let output = scratch_file()?;
        let mut stdout = &output;
        stdout.write_all(b"prefix")?;

        thread::scope(|scope| -> io::Result<()> {
            let mut pool = WritePool::new(scope, true, ParameterSwitch::Enable, false, 8)?;
            pool.stdout_fd = Some(output.as_fd());
            pool.set_stdout(&mut stdout)?;
            let mut job = pool.acquire_job()?;
            job.used_buffer_size = 8;
            let job = pool.enqueue_and_reacquire_write_job(job)?;
            pool.release_io_job(job);
            pool.base.join()?;
            assert_eq!(output.metadata()?.len(), b"prefix".len() as u64);
            pool.close_file()
        })?;

        stdout.write_all(b"suffix")?;
        stdout.rewind()?;
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"prefix\0\0\0\0\0\0\0\0suffix");
        Ok(())
    }

    #[test]
    fn explicit_sparse_stdout_reports_missing_seek() -> io::Result<()> {
        let mut stdout = Vec::new();
        thread::scope(|scope| -> io::Result<()> {
            let mut pool = WritePool::new(scope, true, ParameterSwitch::Enable, false, 4)?;
            pool.set_stdout(&mut stdout)?;
            let mut job = pool.acquire_job()?;
            job.used_buffer_size = 4;
            let job = pool.enqueue_and_reacquire_write_job(job)?;
            pool.release_io_job(job);
            assert_eq!(
                pool.close_file().unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            Ok(())
        })?;
        assert!(stdout.is_empty());
        Ok(())
    }
}
