use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zstdr_cli::args::{self, Command as CliCommand};
use zstdr_cli::files::FileMode;
use zstdr_cli::trace::{TraceEvent, TraceMethod, TraceSink};
use zstdr_cli::CliResult;

#[test]
fn malformed_environment_defaults_warn_and_fall_back() -> CliResult<()> {
    let mut diagnostics = Vec::new();
    let invocation = args::parse(
        ["zstd", "--no-progress"].map(OsString::from),
        Some(OsStr::new("4294967296")),
        Some(OsStr::new("-2")),
        &mut diagnostics,
    )?;
    let CliCommand::Process(command) = invocation.command else {
        panic!("expected processing command");
    };
    let FileMode::Compress { options, .. } = command.mode else {
        panic!("expected compression");
    };
    assert_eq!(options.level, 3);
    assert!((1..=4).contains(&options.workers.workers));
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(diagnostics.contains("ZSTD_CLEVEL=4294967296: numeric value too large"));
    assert!(diagnostics.contains("ZSTD_NBTHREADS=-2: not a valid unsigned value"));
    Ok(())
}

#[test]
fn ultra_preserves_levels_above_the_normal_limit() -> CliResult<()> {
    for (flag, expected_level) in [("-T1", 19), ("--ultra", 20)] {
        let mut diagnostics = Vec::new();
        let invocation = args::parse(
            ["zstd", "-20", flag].map(OsString::from),
            None,
            Some(OsStr::new("1")),
            &mut diagnostics,
        )?;
        let CliCommand::Process(command) = invocation.command else {
            panic!("expected processing command");
        };
        let FileMode::Compress { options, .. } = command.mode else {
            panic!("expected compression");
        };
        assert_eq!(options.level, expected_level);
        assert_eq!(
            String::from_utf8(diagnostics)
                .unwrap()
                .contains("reduced to 19"),
            expected_level == 19
        );
    }
    Ok(())
}

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zstd"));
    command
        .env_remove("ZSTD_CLEVEL")
        .env_remove("ZSTD_NBTHREADS");
    command
}

#[test]
fn help_and_version_write_to_stdout_and_exit_early() -> io::Result<()> {
    let short = cli().args(["-h", "--bad"]).output()?;
    let full = cli().arg("--help").output()?;
    let version = cli().arg("--version").output()?;
    for output in [&short, &full, &version] {
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
    }
    let short = String::from_utf8(short.stdout).unwrap();
    let full = String::from_utf8(full.stdout).unwrap();
    assert!(short.contains("Usage: zstd "));
    assert!(!short.contains("Advanced options:"));
    assert!(full.contains("Advanced options:"));
    assert!(full.contains("--trace LOG"));
    let banner = format!(
        "*** Zstandard CLI ({}-bit) v1.5.7, by Yann Collet ***\n",
        usize::BITS
    );
    assert!(full.starts_with(&banner));
    assert_eq!(version.stdout, banner.as_bytes());
    Ok(())
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zstd-args-trace-{}-{nonce}-{id}",
            std::process::id()
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("trace.csv"));
        let _ = fs::remove_dir(&self.0);
    }
}

fn filter(command: &mut Command, input: &[u8]) -> io::Result<Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    write?;
    Ok(output)
}

#[test]
fn traced_round_trip_keeps_diagnostics_out_of_binary_stdout() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("trace.csv");
    let plaintext = b"Traces must not change the bytes emitted to stdout.\n";
    let compressed = filter(
        cli().args(["-1cT1", "--check", "--trace"]).arg(&path),
        plaintext,
    )?;
    let decoded = filter(
        cli().args(["-dc", "--check", "--trace"]).arg(&path),
        &compressed.stdout,
    )?;
    assert_eq!(decoded.stdout, plaintext);
    if cfg!(target_os = "macos") {
        assert!(!path.try_exists()?);
    } else if path.try_exists()? {
        let csv = fs::read_to_string(path)?;
        let mut rows = csv.lines();
        assert!(rows
            .next()
            .unwrap()
            .starts_with("Algorithm, Version, Method,"));
        assert_eq!(
            rows.map(|row| row.split(", ").nth(2).unwrap())
                .collect::<Vec<_>>(),
            ["compress", "decompress"]
        );
    } else {
        assert!(
            TraceSink::open(&path)?.is_none(),
            "active CLI tracing did not create its log"
        );
    }
    Ok(())
}

#[test]
fn trace_open_handles_directory_paths_and_zero_metrics() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("trace.csv");
    let Some(sink) = TraceSink::open(&path)? else {
        assert!(TraceSink::open(&scratch.0)?.is_none());
        assert!(!path.try_exists()?);
        return Ok(());
    };
    assert!(TraceSink::open(&scratch.0).is_err());
    sink.record(&TraceEvent {
        method: TraceMethod::Decompress,
        streaming: false,
        dictionary_bytes: 0,
        uncompressed_bytes: 0,
        compressed_bytes: 0,
        elapsed: Duration::ZERO,
    })?;
    sink.finish()?;
    assert!(fs::read_to_string(path)?
        .lines()
        .last()
        .unwrap()
        .ends_with(", 0, 0, 0, 0, nan, nan"));
    Ok(())
}
