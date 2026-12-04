//! Unix CLI helpers. Module visibility, owned names, and native Rust I/O
//! replace the C header guard, storage macros, and forward declarations.

use crate::platform::{self, PLATFORM_POSIX_VERSION};
use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::TryReserveError;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, fchown, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering::Relaxed};
use std::thread;
use std::time::Duration;

pub type FileStat = Metadata;
pub const PATH_SEP: char = std::path::MAIN_SEPARATOR;
pub const HAS_CREATE_FILE_LIST: bool =
    cfg!(target_os = "linux") || PLATFORM_POSIX_VERSION >= 200_112;
pub const HAS_MIRROR_FILE_LIST: bool = HAS_CREATE_FILE_LIST;
pub const LIST_SIZE_INCREASE: usize = 8 * 1024;
pub const MAX_FILE_OF_FILE_NAMES_SIZE: usize = 50 * (1 << 20);
const HAVE_FCHMOD: bool = PLATFORM_POSIX_VERSION >= 199_309;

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

pub fn is_directory_stat(metadata: &FileStat) -> bool {
    let trace = trace_call(|out| out.write_all(b"UTIL_isDirectoryStat()"));
    let directory = metadata.is_dir();
    trace.finish(i32::from(directory));
    directory
}

pub fn compare_str(left: &OsStr, right: &OsStr) -> Ordering {
    left.as_encoded_bytes().cmp(right.as_encoded_bytes())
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
