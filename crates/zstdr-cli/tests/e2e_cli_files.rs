use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("zstd-e2e-cli-files-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn cli(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zstd"));
        command
            .current_dir(&self.0)
            .env_remove("ZSTD_CLEVEL")
            .env_remove("ZSTD_NBTHREADS")
            .stdin(Stdio::null())
            .args(args);
        command
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn binary_payload() -> Vec<u8> {
    let mut state = 0x1234_5678u32;
    (0..100_003)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "zstd exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn failure(output: &Output, diagnostic: &str) {
    assert!(!output.status.success(), "zstd unexpectedly succeeded");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(diagnostic), "unexpected stderr: {stderr}");
}

fn pipe(mut command: Command, input: &[u8], delayed: bool) -> io::Result<Vec<u8>> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    thread::scope(|scope| {
        // Drain output while feeding stdin so neither pipe can block the other.
        let producer = scope.spawn(move || {
            if delayed {
                stdin.write_all(&input[..1])?;
                thread::sleep(Duration::from_millis(25));
                stdin.write_all(&input[1..3])?;
                thread::sleep(Duration::from_millis(25));
                stdin.write_all(&input[3..])
            } else {
                stdin.write_all(input)
            }
        });
        let output = child.wait_with_output();
        let sent = producer.join().expect("stdin writer panicked");
        let stdout = success(output?);
        sent?;
        Ok(stdout)
    })
}

fn assert_frame(stdout: &[u8]) {
    assert!(
        stdout.starts_with(b"\x28\xb5\x2f\xfd"),
        "missing frame magic"
    );
}

#[test]
fn round_trips_delayed_binary_pipes_at_levels_one_and_three() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let source = binary_payload();
    for level in ["-1", "-3"] {
        let compressed = pipe(scratch.cli(&[level, "-c"]), &source, true)?;
        assert_frame(&compressed);
        let decoded = pipe(scratch.cli(&["-d", "-c", "-"]), &compressed, true)?;
        assert!(
            decoded == source,
            "{level}: decoded stdout differs from stdin"
        );
    }
    Ok(())
}

#[test]
fn round_trips_level_nine_and_empty_files_without_removing_sources() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let source = binary_payload();
    fs::write(scratch.0.join("original.bin"), &source)?;
    let compressed = scratch
        .cli(&["-9", "-q", "-o", "explicit.zst", "original.bin"])
        .output()?;
    assert!(
        compressed.stderr.is_empty(),
        "quiet compression wrote to stderr"
    );
    assert!(success(compressed).is_empty());
    let archive = fs::read(scratch.0.join("explicit.zst"))?;
    assert_frame(&archive);
    assert!(success(
        scratch
            .cli(&["-d", "-q", "-o", "decoded.bin", "explicit.zst"])
            .output()?
    )
    .is_empty());
    assert!(fs::read(scratch.0.join("decoded.bin"))? == source);
    assert!(fs::read(scratch.0.join("original.bin"))? == source);
    assert!(fs::read(scratch.0.join("explicit.zst"))? == archive);

    fs::write(scratch.0.join("empty"), [])?;
    assert!(success(scratch.cli(&["empty"]).output()?).is_empty());
    let empty_archive = fs::read(scratch.0.join("empty.zst"))?;
    assert_frame(&empty_archive);
    assert!(fs::read(scratch.0.join("empty"))?.is_empty());

    // Let default decode naming create a fresh file rather than overwrite the original.
    fs::create_dir(scratch.0.join("extract"))?;
    fs::copy(
        scratch.0.join("empty.zst"),
        scratch.0.join("extract/empty.zst"),
    )?;
    assert!(success(scratch.cli(&["-d", "extract/empty.zst"]).output()?).is_empty());
    assert!(fs::read(scratch.0.join("extract/empty"))?.is_empty());
    assert_eq!(
        fs::read(scratch.0.join("extract/empty.zst"))?,
        empty_archive
    );
    Ok(())
}

#[test]
fn noninteractive_overwrite_requires_force() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let source = b"replacement payload\0\xff";
    let existing = b"keep this existing destination";
    fs::write(scratch.0.join("source"), source)?;
    fs::write(scratch.0.join("destination.zst"), existing)?;

    let args = ["-o", "destination.zst", "source"];
    let refused = scratch.cli(&args).output()?;
    failure(&refused, "already exists");
    assert!(refused.stdout.is_empty());
    assert_eq!(fs::read(scratch.0.join("destination.zst"))?, existing);

    assert!(success(scratch.cli(&args).arg("-f").output()?).is_empty());
    let decoded = success(scratch.cli(&["-d", "-c", "destination.zst"]).output()?);
    assert_eq!(decoded, source);
    assert_eq!(fs::read(scratch.0.join("source"))?, source);
    Ok(())
}

#[test]
fn force_cannot_overwrite_a_hard_link_to_the_input() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let source = scratch.0.join("source");
    let alias = scratch.0.join("alias.zst");
    let bytes = b"both names must keep these bytes\0\xff";
    fs::write(&source, bytes)?;
    fs::hard_link(&source, &alias)?;
    let inode = fs::metadata(&source)?.ino();

    let refused = scratch.cli(&["-f", "-o", "alias.zst", "source"]).output()?;
    failure(&refused, "overwrite the input file");
    assert!(refused.stdout.is_empty());
    for path in [source, alias] {
        assert_eq!(fs::read(&path)?, bytes);
        assert_eq!(fs::metadata(path)?.ino(), inode);
    }
    Ok(())
}

#[test]
fn batch_stdout_preserves_input_order_and_reports_missing_inputs() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let first = b"first operand\0\xff";
    let second = b"second operand\n\x80\x00";
    fs::write(scratch.0.join("z-first"), first)?;
    fs::write(scratch.0.join("a-second"), second)?;

    let compressed = success(scratch.cli(&["-c", "z-first", "a-second"]).output()?);
    assert_frame(&compressed);
    let decoded = pipe(scratch.cli(&["-d", "-c"]), &compressed, false)?;
    assert_eq!(decoded, [first.as_slice(), second.as_slice()].concat());

    let partial = scratch.cli(&["-c", "missing-input", "a-second"]).output()?;
    failure(&partial, "missing-input");
    assert_eq!(
        pipe(scratch.cli(&["-d", "-c"]), &partial.stdout, false)?,
        second
    );
    Ok(())
}
