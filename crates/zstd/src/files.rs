use crate::{args::DisplayOptions, stdio::Stdio, trace::TraceSink, CliResult};
use std::backtrace::{Backtrace, BacktraceStatus};
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::ops::{Range, RangeInclusive};
use std::os::unix::fs::MetadataExt;
use std::panic::{self, Location};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{mpsc, Arc, Mutex, Once};
use std::thread;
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
    use std::time::SystemTime;

    fn scratch_file() -> io::Result<File> {
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("zstd-aio-{}-{unique}", process::id()));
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
