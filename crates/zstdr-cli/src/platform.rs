//! Host capabilities for the Unix/macOS CLI.
//!
//! Unix streams already use binary I/O, and sparse files require no mode switch.
//! Native modules and `std` replace the C include guards and feature-test macros.

use std::io::IsTerminal;

pub const IS_64_BIT: bool = cfg!(target_pointer_width = "64");

/// POSIX version selected by the reference for the target's default build.
pub const PLATFORM_POSIX_VERSION: u32 = if cfg!(any(
    target_vendor = "apple",
    target_os = "aix",
    target_os = "dragonfly",
    target_os = "illumos",
    target_os = "netbsd",
    target_os = "solaris",
)) {
    200_112
} else if cfg!(any(
    target_os = "android",
    target_os = "cygwin",
    target_os = "freebsd",
    target_os = "haiku",
    target_os = "hurd",
    target_os = "linux",
    target_os = "openbsd",
    target_os = "redox",
)) {
    200_809
} else if cfg!(unix) {
    1
} else {
    0
};

pub fn is_console(stream: &(impl IsTerminal + ?Sized)) -> bool {
    stream.is_terminal()
}

pub const ZSTD_SPARSE_DEFAULT: bool = !cfg!(target_os = "macos");

pub const ZSTD_START_SYMBOLLIST_FRAME: usize = if cfg!(target_os = "linux") {
    2
} else if cfg!(target_os = "macos") {
    4
} else {
    0
};

pub const ZSTD_SETPRIORITY_SUPPORT: bool = PLATFORM_POSIX_VERSION >= 200_112;

pub const ZSTD_NANOSLEEP_SUPPORT: bool = (cfg!(target_os = "linux")
    && PLATFORM_POSIX_VERSION >= 199_309)
    || PLATFORM_POSIX_VERSION >= 200_112;
