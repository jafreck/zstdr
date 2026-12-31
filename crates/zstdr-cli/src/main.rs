#![forbid(unsafe_code)]

use std::io::{self, IsTerminal};
use std::os::fd::AsFd;
use std::process::ExitCode;
use zstdr_cli::stdio::Stdio;

fn main() -> ExitCode {
    let (mut stdin, stdout, mut stderr) = (io::stdin(), io::stdout(), io::stderr());
    let mut output = &stdout;
    let mut streams = Stdio {
        stdin_is_terminal: stdin.is_terminal(),
        stdout_is_terminal: stdout.is_terminal(),
        stderr_is_terminal: stderr.is_terminal(),
        stdin: &mut stdin,
        stdout: &mut output,
        stderr: &mut stderr,
    };
    zstdr_cli::args::run_with_stdout_fd(std::env::args_os(), &mut streams, Some(stdout.as_fd()))
}
