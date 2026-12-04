//! Unix CLI helpers. Module visibility, owned names, and native Rust I/O
//! replace the C header guard, storage macros, and forward declarations.

use crate::platform::{self, PLATFORM_POSIX_VERSION};
use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::TryReserveError;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, FileTimes, Metadata, Permissions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{chown, fchown, DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::Relaxed};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type FileStat = Metadata;
pub const PATH_SEP: char = std::path::MAIN_SEPARATOR;
pub const HAS_CREATE_FILE_LIST: bool =
    cfg!(target_os = "linux") || PLATFORM_POSIX_VERSION >= 200_112;
pub const HAS_MIRROR_FILE_LIST: bool = HAS_CREATE_FILE_LIST;
pub const LIST_SIZE_INCREASE: usize = 8 * 1024;
pub const MAX_FILE_OF_FILE_NAMES_SIZE: usize = 50 * (1 << 20);
const HAVE_FCHMOD: bool = PLATFORM_POSIX_VERSION >= 199_309;
const ZSTD_USE_UTIMENSAT: bool = PLATFORM_POSIX_VERSION >= 200_809 || cfg!(target_os = "freebsd");

macro_rules! control {
    ($condition:expr) => {
        if !$condition {
            let _ = display_level(1, |out| {
                write!(
                    out,
                    "Error : {}, {} : {}",
                    file!(),
                    line!(),
                    stringify!($condition)
                )
            });
            process::exit(1);
        }
    };
}

/// Each path owns its bytes; the vector tracks the table size and capacity.
#[derive(Debug, Default)]
pub struct FileNamesTable {
    pub file_names: Vec<PathBuf>,
}

pub static UTIL_DISPLAY_LEVEL: AtomicI32 = AtomicI32::new(0);
static TRACE_FILE_STAT: AtomicBool = AtomicBool::new(false);
thread_local! {
    static TRACE_DEPTH: Cell<usize> = const { Cell::new(0) };
}

fn display(stderr: &mut dyn Write, message: fmt::Arguments<'_>) -> io::Result<()> {
    stderr.write_fmt(message)
}

pub fn display_level(
    level: i32,
    message: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    if UTIL_DISPLAY_LEVEL.load(Relaxed) >= level {
        message(&mut io::stderr().lock())?;
    }
    Ok(())
}

pub fn trace_file_stat() {
    TRACE_FILE_STAT.store(true, Relaxed);
}

struct StatTrace(Option<usize>);

fn trace_call(message: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> StatTrace {
    let depth = TRACE_FILE_STAT.load(Relaxed).then(|| {
        let depth = TRACE_DEPTH.get();
        let mut stderr = io::stderr().lock();
        // Diagnostic failures must not change the result of a metadata operation.
        let _ = write!(stderr, "Trace:FileStat: {:depth$}> ", "")
            .and_then(|()| message(&mut stderr))
            .and_then(|()| stderr.write_all(b"\n"));
        TRACE_DEPTH.set(depth + 1);
        depth
    });
    StatTrace(depth)
}

impl StatTrace {
    fn finish(self, result: i32) {
        if let Some(depth) = self.0 {
            let _ = writeln!(
                io::stderr().lock(),
                "Trace:FileStat: {:depth$}< {result}",
                ""
            );
        }
    }
}

impl Drop for StatTrace {
    fn drop(&mut self) {
        if let Some(depth) = self.0 {
            TRACE_DEPTH.set(depth);
        }
    }
}

pub fn realloc<T>(mut buffer: Vec<T>, capacity: usize) -> Result<Vec<T>, TryReserveError> {
    if capacity == 0 {
        return Ok(Vec::new());
    }
    buffer.truncate(capacity);
    // Taking ownership drops the old buffer too if the reservation fails.
    buffer.try_reserve_exact(capacity - buffer.len())?;
    Ok(buffer)
}

pub fn seek(file: &mut impl Seek, offset: SeekFrom) -> io::Result<u64> {
    file.seek(offset)
}

pub fn sleep(seconds: u32) {
    thread::sleep(Duration::from_secs(u64::from(seconds)));
}

pub fn sleep_milli(milliseconds: u64) -> io::Result<()> {
    if platform::ZSTD_NANOSLEEP_SUPPORT {
        // The reference puts the whole interval in tv_nsec with tv_sec = 0.
        let nanos = milliseconds.wrapping_mul(1_000_000);
        if nanos >= 1_000_000_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid nanosecond interval",
            ));
        }
        thread::sleep(Duration::from_nanos(nanos));
    }
    Ok(())
}

pub fn set_realtime_priority() -> io::Result<()> {
    if !platform::ZSTD_SETPRIORITY_SUPPORT {
        return Ok(());
    }
    // std has no process-priority setter. The positional priority is absolute
    // on macOS, unlike renice's -n increment form.
    let output = Command::new("/usr/bin/renice")
        .args(["-20", "-p"])
        .arg(process::id().to_string())
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "renice exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim_end()
        )))
    }
}

/// The answer is independent of any errors reading input or printing diagnostics.
#[derive(Debug)]
#[must_use]
pub struct Confirmation {
    pub accepted: bool,
    pub input_error: Option<io::Error>,
    /// The first diagnostic write or flush error, if any.
    pub diagnostic_error: Option<io::Error>,
}

pub fn require_user_confirmation(
    stdin: &mut dyn Read,
    stderr: &mut dyn Write,
    prompt: &str,
    abort_message: &str,
    acceptable_letters: &[u8],
    has_stdin_input: bool,
) -> Confirmation {
    if has_stdin_input {
        return Confirmation {
            accepted: false,
            input_error: None,
            diagnostic_error: display(
                stderr,
                format_args!("stdin is an input - not proceeding.\n"),
            )
            .err(),
        };
    }

    let mut diagnostic_error = display(stderr, format_args!("{prompt}"))
        .and_then(|()| stderr.flush())
        .err();
    let mut input_error = None;
    let mut read_byte = || {
        let mut byte = [0];
        match stdin.read(&mut byte) {
            Ok(0) => None,
            Ok(_) => Some(byte[0]),
            Err(error) => {
                // getchar reports EOF on a read error, but retain the error for callers.
                input_error = Some(error);
                None
            }
        }
    };
    let mut current = read_byte();
    // strchr also matches the C string terminator and treats EOF as 0xff.
    let first = current.unwrap_or(0xff);
    let accepted = first == 0
        || acceptable_letters
            .iter()
            .take_while(|&&letter| letter != 0)
            .any(|&letter| letter == first);
    if !accepted {
        let abort_error = display(stderr, format_args!("{abort_message} \n")).err();
        diagnostic_error = diagnostic_error.or(abort_error);
    }
    while current.is_some_and(|byte| byte != b'\n') {
        current = read_byte();
    }
    Confirmation {
        accepted,
        input_error,
        diagnostic_error,
    }
}

pub fn fstat(file: Option<&File>, path: &Path) -> io::Result<FileStat> {
    let trace = trace_call(|out| {
        write!(out, "UTIL_stat({}, ", file.map_or(-1, AsRawFd::as_raw_fd))?;
        out.write_all(path.as_os_str().as_encoded_bytes())?;
        out.write_all(b")")
    });
    let result = match file {
        Some(file) => file.metadata(),
        None => fs::metadata(path),
    };
    trace.finish(i32::from(result.is_ok()));
    result
}

pub fn stat(path: &Path) -> io::Result<FileStat> {
    fstat(None, path)
}

pub fn is_regular_file(path: &Path) -> bool {
    let trace = trace_call(|out| write_trace_path(out, b"UTIL_isRegularFile(", path));
    let regular = stat(path).is_ok_and(|metadata| is_regular_file_stat(&metadata));
    trace.finish(i32::from(regular));
    regular
}

pub fn is_regular_file_stat(metadata: &FileStat) -> bool {
    metadata.is_file()
}

fn write_trace_path(out: &mut dyn Write, prefix: &[u8], path: &Path) -> io::Result<()> {
    out.write_all(prefix)?;
    out.write_all(path.as_os_str().as_encoded_bytes())?;
    out.write_all(b")")
}

pub fn chmod(path: &Path, metadata: Option<&FileStat>, mode: u32) -> io::Result<()> {
    fchmod(None, path, metadata, mode)
}

pub fn fchmod(
    file: Option<&File>,
    path: &Path,
    metadata: Option<&FileStat>,
    mode: u32,
) -> io::Result<()> {
    let trace = trace_call(|out| {
        out.write_all(b"UTIL_chmod(")?;
        out.write_all(path.as_os_str().as_encoded_bytes())?;
        // printf's octal alternate form uses a leading zero, not Rust's "0o".
        let permissions = if mode == 0 {
            "0".into()
        } else {
            format!("0{mode:o}")
        };
        write!(out, ", {permissions:>4})")
    });
    let regular = match metadata {
        Some(metadata) => is_regular_file_stat(metadata),
        None => fstat(file, path).is_ok_and(|metadata| is_regular_file_stat(&metadata)),
    };
    if !regular {
        // The reference treats a failed lookup or a non-regular file as a no-op.
        trace.finish(0);
        return Ok(());
    }

    let permissions = Permissions::from_mode(mode);
    let result = if let Some(file) = file.filter(|_| HAVE_FCHMOD) {
        let trace = trace_call(|out| out.write_all(b"fchmod"));
        let result = file.set_permissions(permissions);
        trace.finish(if result.is_ok() { 0 } else { -1 });
        result
    } else {
        let trace = trace_call(|out| out.write_all(b"chmod"));
        let result = fs::set_permissions(path, permissions);
        trace.finish(if result.is_ok() { 0 } else { -1 });
        result
    };
    trace.finish(if result.is_ok() { 0 } else { -1 });
    result
}

pub fn utime(path: &Path, source: &FileStat) -> io::Result<()> {
    let trace = trace_call(|out| write_trace_path(out, b"UTIL_utime(", path));
    let result = (|| {
        // std sets times on a handle, so unlike the C pathname API this
        // requires the destination to be openable.
        let open = |write: bool| {
            let mut options = File::options();
            options.read(!write).write(write);
            // Opening a FIFO just to set its timestamps must not wait for a peer.
            #[cfg(target_vendor = "apple")]
            {
                use std::os::unix::fs::OpenOptionsExt;
                const O_NONBLOCK: i32 = 0x0004;
                options.custom_flags(O_NONBLOCK);
            }
            options.open(path)
        };
        let file = match open(false) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => open(true)?,
            result => result?,
        };
        let timestamp = |time: SystemTime| {
            if ZSTD_USE_UTIMENSAT {
                return Ok(time);
            }
            // utime uses whole seconds, rounded down even before the epoch.
            let nanos = match time.duration_since(UNIX_EPOCH) {
                Ok(duration) => duration.subsec_nanos(),
                Err(error) => (1_000_000_000 - error.duration().subsec_nanos()) % 1_000_000_000,
            };
            time.checked_sub(Duration::from_nanos(u64::from(nanos)))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "timestamp out of range"))
        };
        file.set_times(
            FileTimes::new()
                .set_accessed(timestamp(SystemTime::now())?)
                .set_modified(timestamp(source.modified()?)?),
        )
    })();
    trace.finish(if result.is_ok() { 0 } else { -1 });
    result
}

pub fn set_file_stat(path: &Path, source: &FileStat) -> io::Result<u8> {
    set_fd_stat(None, path, source)
}

/// Returns the number of failed updates after validating the destination.
pub fn set_fd_stat(file: Option<&File>, path: &Path, source: &FileStat) -> io::Result<u8> {
    let trace = trace_call(|out| {
        write!(
            out,
            "UTIL_setFileStat({}, ",
            file.map_or(-1, AsRawFd::as_raw_fd)
        )?;
        out.write_all(path.as_os_str().as_encoded_bytes())?;
        out.write_all(b")")
    });
    let destination = match fstat(file, path) {
        Ok(metadata) if is_regular_file_stat(&metadata) => metadata,
        Ok(_) => {
            trace.finish(-1);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        Err(error) => {
            trace.finish(-1);
            return Err(error);
        }
    };
    let change_owner = |uid, gid| match file.filter(|_| PLATFORM_POSIX_VERSION >= 200_809) {
        Some(file) => fchown(file, uid, gid),
        None => chown(path, uid, gid),
    };

    // Apply the group first and the owner last, without copying set-ID bits.
    let mut failures = u8::from(change_owner(None, Some(source.gid())).is_err());
    failures += u8::from(fchmod(file, path, Some(&destination), source.mode() & 0o777).is_err());
    failures += u8::from(change_owner(Some(source.uid()), None).is_err());
    trace.finish(i32::from(failures));
    Ok(failures)
}

pub fn is_directory(path: &Path) -> bool {
    let trace = trace_call(|out| write_trace_path(out, b"UTIL_isDirectory(", path));
    let directory = stat(path).is_ok_and(|metadata| is_directory_stat(&metadata));
    trace.finish(i32::from(directory));
    directory
}

pub fn is_directory_stat(metadata: &FileStat) -> bool {
    let trace = trace_call(|out| out.write_all(b"UTIL_isDirectoryStat()"));
    let directory = metadata.is_dir();
    trace.finish(i32::from(directory));
    directory
}

pub fn compare_str(left: &OsStr, right: &OsStr) -> Ordering {
    left.as_encoded_bytes().cmp(right.as_encoded_bytes())
}

pub fn is_same_file(left: &Path, right: &Path) -> bool {
    let trace = trace_call(|out| {
        out.write_all(b"UTIL_isSameFile(")?;
        out.write_all(left.as_os_str().as_encoded_bytes())?;
        out.write_all(b", ")?;
        out.write_all(right.as_os_str().as_encoded_bytes())?;
        out.write_all(b")")
    });
    let same = stat(left).is_ok_and(|left_stat| {
        stat(right).is_ok_and(|right_stat| is_same_file_stat(left, right, &left_stat, &right_stat))
    });
    trace.finish(i32::from(same));
    same
}

pub fn is_same_file_stat(
    left_path: &Path,
    right_path: &Path,
    left: &FileStat,
    right: &FileStat,
) -> bool {
    let trace = trace_call(|out| {
        out.write_all(b"UTIL_isSameFileStat(")?;
        out.write_all(left_path.as_os_str().as_encoded_bytes())?;
        out.write_all(b", ")?;
        out.write_all(right_path.as_os_str().as_encoded_bytes())?;
        out.write_all(b")")
    });
    let same = left.dev() == right.dev() && left.ino() == right.ino();
    trace.finish(i32::from(same));
    same
}

pub fn is_fifo(path: &Path) -> bool {
    let trace = trace_call(|out| write_trace_path(out, b"UTIL_isFIFO(", path));
    let fifo = PLATFORM_POSIX_VERSION >= 200_112
        && stat(path).is_ok_and(|metadata| is_fifo_stat(&metadata));
    trace.finish(i32::from(fifo));
    fifo
}

pub fn is_fifo_stat(metadata: &FileStat) -> bool {
    PLATFORM_POSIX_VERSION >= 200_112 && metadata.file_type().is_fifo()
}

pub fn is_block_dev_stat(metadata: &FileStat) -> bool {
    PLATFORM_POSIX_VERSION >= 200_112 && metadata.file_type().is_block_device()
}

pub fn is_link(path: &Path) -> bool {
    let trace = trace_call(|out| write_trace_path(out, b"UTIL_isLink(", path));
    let link = PLATFORM_POSIX_VERSION >= 200_112
        && fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_symlink());
    trace.finish(i32::from(link));
    link
}

static FAKE_STDIN_IS_CONSOLE: AtomicBool = AtomicBool::new(false);
static FAKE_STDOUT_IS_CONSOLE: AtomicBool = AtomicBool::new(false);
static FAKE_STDERR_IS_CONSOLE: AtomicBool = AtomicBool::new(false);

/// Standard streams carry the terminal observation provided by `Stdio`.
pub enum ConsoleStream<'a> {
    Stdin(bool),
    Stdout(bool),
    Stderr(bool),
    File(&'a File),
}

pub fn is_console(stream: ConsoleStream<'_>) -> bool {
    let trace = trace_call(|out| {
        let fd = match stream {
            ConsoleStream::Stdin(_) => 0,
            ConsoleStream::Stdout(_) => 1,
            ConsoleStream::Stderr(_) => 2,
            ConsoleStream::File(file) => file.as_raw_fd(),
        };
        write!(out, "UTIL_isConsole({fd})")
    });
    let console = match stream {
        ConsoleStream::Stdin(terminal) => FAKE_STDIN_IS_CONSOLE.load(Relaxed) || terminal,
        ConsoleStream::Stdout(terminal) => FAKE_STDOUT_IS_CONSOLE.load(Relaxed) || terminal,
        ConsoleStream::Stderr(terminal) => FAKE_STDERR_IS_CONSOLE.load(Relaxed) || terminal,
        ConsoleStream::File(file) => platform::is_console(file),
    };
    trace.finish(i32::from(console));
    console
}

pub fn fake_stdin_is_console() {
    FAKE_STDIN_IS_CONSOLE.store(true, Relaxed);
}

pub fn fake_stdout_is_console() {
    FAKE_STDOUT_IS_CONSOLE.store(true, Relaxed);
}

pub fn fake_stderr_is_console() {
    FAKE_STDERR_IS_CONSOLE.store(true, Relaxed);
}

pub fn get_file_size(path: &Path) -> Option<u64> {
    let trace = trace_call(|out| write_trace_path(out, b"UTIL_getFileSize(", path));
    let size = stat(path)
        .ok()
        .and_then(|metadata| get_file_size_stat(&metadata));
    trace.finish(size.map_or(-1, |size| size as i32));
    size.filter(|&size| size != u64::MAX)
}

pub fn get_file_size_stat(metadata: &FileStat) -> Option<u64> {
    is_regular_file_stat(metadata).then_some(metadata.len())
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HumanReadableSize {
    pub value: f64,
    pub precision: usize,
    pub suffix: &'static str,
}

pub fn make_human_readable_size(size: u64) -> HumanReadableSize {
    if UTIL_DISPLAY_LEVEL.load(Relaxed) > 3 {
        return if size >= 1 << 53 {
            HumanReadableSize {
                value: size as f64 / (1 << 20) as f64,
                precision: 2,
                suffix: " MiB",
            }
        } else {
            HumanReadableSize {
                value: size as f64,
                precision: 0,
                suffix: " B",
            }
        };
    }

    const UNITS: [(u32, &str); 7] = [
        (60, " EiB"),
        (50, " PiB"),
        (40, " TiB"),
        (30, " GiB"),
        (20, " MiB"),
        (10, " KiB"),
        (0, " B"),
    ];
    let (shift, suffix) = UNITS
        .into_iter()
        .find(|&(shift, _)| size >> shift != 0)
        .unwrap_or((0, " B"));
    let value = size as f64 / (1u64 << shift) as f64;
    let precision = if value >= 100.0 || value as u64 == size {
        0
    } else if value >= 10.0 {
        1
    } else if value > 1.0 {
        2
    } else {
        3
    };
    HumanReadableSize {
        value,
        precision,
        suffix,
    }
}

pub fn get_total_file_size(paths: &[PathBuf]) -> Option<u64> {
    let trace = trace_call(|out| write!(out, "UTIL_getTotalFileSize({})", paths.len()));
    let total = paths.iter().try_fold(0u64, |total, path| {
        Some(total.wrapping_add(get_file_size(path)?))
    });
    trace.finish(total.map_or(-1, |size| size as i32));
    total.filter(|&size| size != u64::MAX)
}

/// Reads at most one bufferful, strips LF, and includes the terminating NUL
/// in the returned length. An empty line therefore consumes one output byte.
pub(crate) fn read_line_from_file(
    dst: &mut [u8],
    file: &mut impl BufRead,
) -> io::Result<Option<usize>> {
    let Some(limit) = dst.len().checked_sub(1) else {
        return Ok(None);
    };
    if limit == 0 {
        dst[0] = 0;
        return Ok(None);
    }
    let mut copied = 0;
    while copied < limit {
        let available = match file.fill_buf() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if available.is_empty() {
            break;
        }
        let bytes = &available[..available.len().min(limit - copied)];
        let newline = bytes.iter().position(|&byte| byte == b'\n');
        let count = newline.map_or(bytes.len(), |index| index + 1);
        dst[copied..copied + count].copy_from_slice(&bytes[..count]);
        file.consume(count);
        copied += count;
        if newline.is_some() {
            break;
        }
    }

    if copied == 0 {
        return Ok(None);
    }
    dst[copied] = 0;
    let mut length = dst[..copied]
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(copied);
    if length == 0 {
        return Ok(None);
    }
    if dst[length - 1] == b'\n' {
        length -= 1;
    }
    dst[length] = 0;
    Ok(Some(length + 1))
}

pub(crate) fn read_lines_from_file(dst: &mut [u8], path: &Path) -> io::Result<usize> {
    let file = File::open(path).inspect_err(|error| {
        let _ = display_level(1, |out| {
            writeln!(out, "zstd:util:readLinesFromFile: {error}")
        });
    })?;
    // Dropping the read-only handle closes it; std does not expose close errors.
    Ok(read_filename_list(dst, BufReader::new(file)))
}

fn read_filename_list(dst: &mut [u8], mut file: impl BufRead) -> usize {
    let mut count = 0;
    let mut pos = 0;
    // Like fgets in the reference, a read error ends the list without counting the partial entry.
    while let Ok(Some(length)) = read_line_from_file(&mut dst[pos..], &mut file) {
        pos += length;
        count += 1;
    }
    count
}

pub(crate) fn assemble_file_names_table2(
    mut file_names: Vec<PathBuf>,
    table_capacity: usize,
) -> FileNamesTable {
    let additional = table_capacity.saturating_sub(file_names.len());
    control!(file_names.try_reserve_exact(additional).is_ok());
    FileNamesTable { file_names }
}

pub fn create_file_names_table_from_file_name(path: &Path) -> io::Result<FileNamesTable> {
    let metadata = stat(path)?;
    let size = get_file_size_stat(&metadata)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"))?;
    if size > MAX_FILE_OF_FILE_NAMES_SIZE as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file of filenames exceeds the size limit",
        ));
    }

    let capacity = size as usize + 1;
    let mut buffer = Vec::new();
    control!(buffer.try_reserve_exact(capacity).is_ok());
    buffer.resize(capacity, 0);
    let count = read_lines_from_file(&mut buffer, path)?;
    if count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file of filenames contains no entries",
        ));
    }

    let mut names = Vec::new();
    control!(names.try_reserve_exact(count).is_ok());
    names.extend(
        buffer
            .split(|&byte| byte == 0)
            .take(count)
            .map(|name| PathBuf::from(OsStr::from_bytes(name))),
    );
    Ok(assemble_file_names_table(names))
}

pub fn assemble_file_names_table(file_names: Vec<PathBuf>) -> FileNamesTable {
    let len = file_names.len();
    assemble_file_names_table2(file_names, len)
}

pub fn free_file_names_table(table: Option<FileNamesTable>) {
    drop(table);
}

pub fn allocate_file_names_table(capacity: usize) -> Result<FileNamesTable, TryReserveError> {
    let mut file_names = Vec::new();
    file_names.try_reserve_exact(capacity)?;
    Ok(FileNamesTable { file_names })
}

pub fn search_file_names_table(table: &FileNamesTable, name: &Path) -> Option<usize> {
    table
        .file_names
        .iter()
        .position(|entry| entry.as_os_str() == name.as_os_str())
}

pub fn ref_filename(table: &mut FileNamesTable, filename: impl Into<PathBuf>) {
    assert!(table.file_names.len() < table.file_names.capacity());
    table.file_names.push(filename.into());
}

pub fn merge_file_names_table(
    mut first: FileNamesTable,
    mut second: FileNamesTable,
) -> FileNamesTable {
    control!(first
        .file_names
        .try_reserve_exact(second.file_names.len())
        .is_ok());
    first.file_names.append(&mut second.file_names);
    first
}

fn prepare_file_list(
    dir: &Path,
    follow_links: bool,
    append: &mut impl FnMut(PathBuf) -> io::Result<()>,
) -> io::Result<()> {
    if !HAS_CREATE_FILE_LIST {
        let _ = display_level(1, |out| {
            writeln!(
                out,
                "Directory {} ignored (compiled without _WIN32 or _POSIX_C_SOURCE) ",
                dir.display()
            )
        });
        return Ok(());
    }

    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            let _ = display_level(1, |out| {
                write!(out, "Cannot open directory '")?;
                out.write_all(dir.as_os_str().as_bytes())?;
                writeln!(out, "': {error}")
            });
            return Ok(());
        }
    };
    for entry in entries {
        let entry = entry.inspect_err(|error| {
            let _ = display_level(1, |out| {
                write!(out, "readdir(")?;
                out.write_all(dir.as_os_str().as_bytes())?;
                writeln!(out, ") error: {error} ")
            });
        })?;
        // readdir's caller appends a separator even if the input already ends in one.
        let mut path = dir.as_os_str().to_os_string();
        path.push("/");
        path.push(entry.file_name());
        let path = PathBuf::from(path);
        if !follow_links && is_link(&path) {
            let _ = display_level(2, |out| {
                write!(out, "Warning : ")?;
                out.write_all(path.as_os_str().as_bytes())?;
                writeln!(out, " is a symbolic link, ignoring")
            });
        } else if is_directory(&path) {
            prepare_file_list(&path, follow_links, append)?;
        } else {
            append(path)?;
        }
    }
    Ok(())
}

pub fn is_compressed_file(path: &Path, extensions: &[&str]) -> bool {
    let extension = get_file_extension(path);
    extensions.iter().any(|suffix| extension == *suffix)
}

pub fn get_file_extension(path: &Path) -> &OsStr {
    let bytes = path.as_os_str().as_bytes();
    // The reference scans the whole pathname, not just its last component.
    match bytes.iter().rposition(|&byte| byte == b'.') {
        Some(index) if index != 0 => OsStr::from_bytes(&bytes[index..]),
        _ => OsStr::new(""),
    }
}

fn pathname_has_2_dots(pathname: &Path) -> bool {
    pathname
        .as_os_str()
        .as_bytes()
        .split(|&byte| byte == PATH_SEP as u8)
        .any(|component| component == b"..")
}

fn is_file_name_valid_for_mirrored_output(filename: &Path) -> bool {
    !pathname_has_2_dots(filename)
}

const DIR_DEFAULT_MODE: u32 = 0o755;

fn get_dir_mode(dir: &Path) -> u32 {
    match stat(dir) {
        Ok(metadata) if is_directory_stat(&metadata) => metadata.mode(),
        result => {
            let _ = (|| {
                let mut out = io::stderr().lock();
                match result {
                    Ok(_) => {
                        out.write_all(b"zstd: expected directory: ")?;
                        out.write_all(dir.as_os_str().as_bytes())?;
                        writeln!(out)
                    }
                    Err(error) => {
                        out.write_all(b"zstd: failed to get DIR stats ")?;
                        out.write_all(dir.as_os_str().as_bytes())?;
                        writeln!(out, ": {error}")
                    }
                }
            })();
            DIR_DEFAULT_MODE
        }
    }
}

fn make_dir(dir: &Path, mode: u32) -> io::Result<()> {
    match fs::DirBuilder::new().mode(mode).create(dir) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result.inspect_err(|error| {
            let _ = (|| {
                let mut out = io::stderr().lock();
                out.write_all(b"zstd: failed to create DIR ")?;
                out.write_all(dir.as_os_str().as_bytes())?;
                writeln!(out, ": {error}")
            })();
        }),
    }
}

fn convert_pathname_to_dir_name(pathname: &Path) -> &Path {
    let bytes = pathname.as_os_str().as_bytes();
    // Keep the lexical prefix, including any repeated separators before the last one.
    match bytes.iter().rposition(|&byte| byte == PATH_SEP as u8) {
        Some(index) => Path::new(OsStr::from_bytes(&bytes[..index])),
        None => Path::new("."),
    }
}

fn trim_leading_root_char(pathname: &[u8]) -> &[u8] {
    pathname.strip_prefix(&[PATH_SEP as u8]).unwrap_or(pathname)
}

fn trim_leading_current_dir(pathname: &[u8]) -> &[u8] {
    pathname
        .strip_prefix(&[b'.', PATH_SEP as u8])
        .unwrap_or(pathname)
}

fn trim_path(pathname: &Path) -> &[u8] {
    trim_leading_root_char(trim_leading_current_dir(pathname.as_os_str().as_bytes()))
}

fn join_dirs(first: &Path, second: &[u8]) -> PathBuf {
    // Path::join would replace the output root if the suffix still began with '/'.
    let mut buffer = first.as_os_str().as_bytes().to_vec();
    if !buffer.is_empty() && !buffer.ends_with(&[PATH_SEP as u8]) {
        buffer.push(PATH_SEP as u8);
    }
    buffer.extend_from_slice(second);
    PathBuf::from(OsString::from_vec(buffer))
}

pub fn create_mirrored_dest_dir_name(src_file: &Path, out_dir_root: &Path) -> Option<PathBuf> {
    if !is_file_name_valid_for_mirrored_output(src_file) {
        return None;
    }
    let pathname = join_dirs(out_dir_root, trim_path(src_file));
    Some(convert_pathname_to_dir_name(&pathname).to_path_buf())
}

fn mirror_src_dir(src_dir: &Path, out_dir: &Path) -> io::Result<()> {
    let new_dir = join_dirs(out_dir, trim_path(src_dir));
    make_dir(&new_dir, get_dir_mode(src_dir))
}

fn mirror_src_dir_recursive(src_dir: &Path, out_dir: &Path) -> io::Result<()> {
    let bytes = src_dir.as_os_str().as_bytes();
    let mut start = bytes.len() - trim_leading_current_dir(bytes).len();
    for (index, &byte) in bytes.iter().enumerate().skip(start) {
        if byte == PATH_SEP as u8 {
            if index != start {
                mirror_src_dir(Path::new(OsStr::from_bytes(&bytes[..index])), out_dir)?;
            }
            start = index + 1;
        }
    }
    mirror_src_dir(src_dir, out_dir)
}

fn make_mirrored_dest_dirs_with_same_src_dir_mode<'a>(
    src_dirs: impl IntoIterator<Item = &'a Path>,
    out_dir: &Path,
) {
    for src_dir in src_dirs {
        // A failed prefix stops this chain, but independent chains still run.
        let _ = mirror_src_dir_recursive(src_dir, out_dir);
    }
}

fn first_is_parent_or_same_dir_of_second(first: &[u8], second: &[u8]) -> bool {
    second
        .strip_prefix(first)
        .is_some_and(|rest| rest.is_empty() || rest[0] == PATH_SEP as u8)
}

fn compare_dir(first: &Path, second: &Path) -> Ordering {
    trim_path(first).cmp(trim_path(second))
}

fn make_unique_mirrored_dest_dirs(src_dirs: &mut [&Path], out_dir: &Path) {
    src_dirs.sort_by(|first, second| compare_dir(first, second));
    // Keep the last member of each run of equal directories or adjacent descendants.
    let unique_dirs = src_dirs
        .windows(2)
        .filter_map(|pair| {
            (!first_is_parent_or_same_dir_of_second(trim_path(pair[0]), trim_path(pair[1])))
                .then_some(pair[0])
        })
        .chain(src_dirs.last().copied());
    make_mirrored_dest_dirs_with_same_src_dir_mode(unique_dirs, out_dir);
}

fn make_mirrored_dest_dirs(src_files: &mut [&Path], out_dir: &Path) {
    for src_file in src_files.iter_mut() {
        *src_file = convert_pathname_to_dir_name(src_file);
    }
    make_unique_mirrored_dest_dirs(src_files, out_dir);
}

pub fn mirror_source_files_directories(input_names: &[PathBuf], out_dir: &Path) {
    let mut src_files: Vec<_> = input_names
        .iter()
        .map(PathBuf::as_path)
        .filter(|name| is_file_name_valid_for_mirrored_output(name))
        .collect();
    if !src_files.is_empty() {
        let _ = make_dir(out_dir, DIR_DEFAULT_MODE);
        make_mirrored_dest_dirs(&mut src_files, out_dir);
    }
}

pub fn create_expanded_fnt(
    input_names: &[PathBuf],
    follow_links: bool,
) -> io::Result<FileNamesTable> {
    let mut file_names = Vec::new();
    let mut remaining = LIST_SIZE_INCREASE;
    let mut append = |path: PathBuf| {
        let len = path.as_os_str().as_bytes().len() + 1;
        // The POSIX buffer grows at most once per filename, even if it still won't fit.
        if len > remaining {
            remaining += LIST_SIZE_INCREASE;
        }
        if len <= remaining {
            file_names.try_reserve(1).map_err(io::Error::other)?;
            file_names.push(path);
            remaining -= len;
        }
        Ok(())
    };
    for path in input_names {
        if is_directory(path) {
            prepare_file_list(path, follow_links, &mut append)?;
        } else {
            append(path.clone())?;
        }
    }
    // Even an empty expansion has space for an added stdin entry.
    file_names.try_reserve_exact(1).map_err(io::Error::other)?;
    let capacity = file_names.len() + 1;
    Ok(assemble_file_names_table2(file_names, capacity))
}

pub fn expand_fnt(table: &mut FileNamesTable, follow_links: bool) -> io::Result<()> {
    *table = create_expanded_fnt(&table.file_names, follow_links)?;
    Ok(())
}

pub fn create_fnt_from_ro_table(file_names: &[PathBuf]) -> Result<FileNamesTable, TryReserveError> {
    let mut table = allocate_file_names_table(file_names.len())?;
    table.file_names.extend_from_slice(file_names);
    Ok(assemble_file_names_table(table.file_names))
}

pub fn count_cores(logical: bool) -> usize {
    // As in the CLI reference, the first request determines the cached count.
    static COUNT: OnceLock<usize> = OnceLock::new();
    *COUNT.get_or_init(|| {
        #[cfg(target_os = "macos")]
        {
            // std does not expose physical topology; use the OS utility rather than FFI.
            let key = if logical {
                "hw.logicalcpu"
            } else {
                "hw.physicalcpu"
            };
            let count = (|| {
                let output = Command::new("/usr/sbin/sysctl")
                    .args(["-i", "-n", key])
                    .output()?;
                if !output.status.success() {
                    return Err(io::Error::other(
                        String::from_utf8_lossy(&output.stderr).trim_end(),
                    ));
                }
                let value = std::str::from_utf8(&output.stdout)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
                    .trim();
                if value.is_empty() {
                    // -i suppresses the missing-key error, which maps to one core.
                    return Ok(1);
                }
                value
                    .parse()
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
            })();
            match count {
                Ok(count) => count,
                Err(error) => {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "zstd: can't get number of cpus: {error}"
                    );
                    process::exit(1);
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = logical;
            thread::available_parallelism().map_or(1, usize::from)
        }
    })
}

pub fn count_physical_cores() -> usize {
    count_cores(false)
}

pub fn count_logical_cores() -> usize {
    count_cores(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingStderr {
        writes_before_failure: usize,
        fail_flush: bool,
    }

    impl Write for FailingStderr {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.writes_before_failure == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.writes_before_failure -= 1;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn confirmation_drains_the_line_despite_diagnostic_errors() {
        for (mut stdin, writes_before_failure, fail_flush, accepted) in [
            (&b"yes\nnext\n"[..], 0, false, true),
            (&b"yes\nnext\n"[..], 1, true, true),
            (&b"no\nnext\n"[..], 1, false, false),
        ] {
            let mut stderr = FailingStderr {
                writes_before_failure,
                fail_flush,
            };
            let outcome =
                require_user_confirmation(&mut stdin, &mut stderr, "prompt", "abort", b"y", false);
            assert_eq!(outcome.accepted, accepted);
            assert_eq!(stdin, b"next\n");
            assert!(outcome.input_error.is_none());
            assert_eq!(
                outcome.diagnostic_error.unwrap().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
    }

    struct FailingInput(io::ErrorKind);

    impl Read for FailingInput {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
    }

    #[test]
    fn filename_list_read_error_keeps_only_completed_entries() {
        let input = &b"first\nsecond\npartial"[..];
        let reader = BufReader::new(input.chain(FailingInput(io::ErrorKind::ConnectionReset)));
        let expected = b"first\0second\0";
        let mut dst = [0; 32];
        assert_eq!(read_filename_list(&mut dst, reader), 2);
        assert_eq!(&dst[..expected.len()], expected);
    }

    #[test]
    fn filename_list_open_error_is_reported() {
        let error = read_lines_from_file(&mut [0; 1], Path::new("")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn confirmation_preserves_the_eof_decision_on_input_errors() {
        for (prefix, kind, accepted) in [
            (&b""[..], io::ErrorKind::UnexpectedEof, false),
            (&b"yes"[..], io::ErrorKind::ConnectionReset, true),
        ] {
            let mut stdin = prefix.chain(FailingInput(kind));
            let mut stderr = Vec::new();
            let outcome =
                require_user_confirmation(&mut stdin, &mut stderr, "prompt", "abort", b"y", false);
            assert_eq!(outcome.accepted, accepted);
            assert_eq!(outcome.input_error.unwrap().kind(), kind);
            assert!(outcome.diagnostic_error.is_none());
            let expected: &[u8] = if accepted {
                b"prompt"
            } else {
                b"promptabort \n"
            };
            assert_eq!(stderr, expected);
        }
    }

    #[test]
    fn confirmation_does_not_read_stdin_reserved_for_data() {
        let mut stdin = &b"yes\n"[..];
        let mut stderr = FailingStderr {
            writes_before_failure: 0,
            fail_flush: false,
        };
        let outcome =
            require_user_confirmation(&mut stdin, &mut stderr, "prompt", "abort", b"y", true);
        assert!(!outcome.accepted);
        assert_eq!(stdin, b"yes\n");
        assert!(outcome.input_error.is_none());
        assert_eq!(
            outcome.diagnostic_error.unwrap().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
