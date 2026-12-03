#![forbid(unsafe_code)]

use std::io::{self, IsTerminal};
use std::process::ExitCode;
use zstd::stdio::Stdio;

fn main() -> ExitCode {
    let (mut stdin, mut stdout, mut stderr) = (io::stdin(), io::stdout(), io::stderr());
    let mut streams = Stdio {
        stdin_is_terminal: stdin.is_terminal(),
        stdout_is_terminal: stdout.is_terminal(),
        stderr_is_terminal: stderr.is_terminal(),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    zstd::run(std::env::args_os(), &mut streams)
}
