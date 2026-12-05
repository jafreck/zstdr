use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zstd_codec::{DecodeStatus, Decoder, DecoderOptions};

// Reference Zstandard CLI v1.5.7: -3 -qc --stream-size=<plaintext length>,
// with --check except for WORLD, which was produced with --no-check.
const HELLO: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x24, 0x05, 0x29, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o', 0xa3, 0x6d,
    0x9f, 0x88,
];
const WORLD: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x06, 0x31, 0x00, 0x00, b'w', b'o', b'r', b'l', b'd', b'!',
];
// 270,000 copies of 'x': compressed, RLE, RLE.
const REPEATED_BYTE: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0xa4, 0xb0, 0x1e, 0x04, 0x00, 0x54, 0x00, 0x00, 0x10, 0x78, 0x78, 0x01,
    0x00, 0xfb, 0xff, 0x39, 0xc0, 0x02, 0x02, 0x00, 0x10, 0x78, 0x83, 0xf5, 0x00, 0x78, 0x91, 0xde,
    0xf9, 0x8f,
];
// 90,000 copies of "abc": three compressed blocks.
const REPEATED_WORD: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0xa4, 0xb0, 0x1e, 0x04, 0x00, 0x5c, 0x00, 0x00, 0x18, 0x61, 0x62, 0x63,
    0x01, 0x00, 0xfa, 0xff, 0xe6, 0x6e, 0x08, 0x4c, 0x00, 0x00, 0x08, 0x63, 0x01, 0x00, 0xfc, 0xff,
    0x39, 0x10, 0x02, 0x45, 0x00, 0x00, 0x08, 0x62, 0x01, 0x00, 0xac, 0xde, 0x03, 0x21, 0x09, 0x34,
    0x10, 0x1d,
];
const SKIPPABLE: &[u8] = b"\x5a\x2a\x4d\x18\x04\x00\x00\x00skip";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let path = std::env::temp_dir().join(format!(
            "zstd-modern-frames-{}-{}-{id}",
            std::process::id(),
            now.as_nanos()
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
        let path = self.0.join(name);
        fs::write(&path, bytes)?;
        Ok(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn zstd(args: &[&str], input: &Path) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_zstd"))
        .env_remove("ZSTD_CLEVEL")
        .env_remove("ZSTD_NBTHREADS")
        .args(args)
        .arg(input)
        .output()
}

fn assert_success(output: &Output, case: &str) {
    assert!(
        output.status.success(),
        "{case}: {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn wrong_checksum() -> Vec<u8> {
    let mut frame = HELLO.to_vec();
    *frame.last_mut().unwrap() ^= 1;
    frame
}

#[test]
fn decodes_reference_blocks_and_accepts_optional_checksums() -> io::Result<()> {
    let scratch = Scratch::new()?;
    for (name, frame, plaintext) in [
        ("raw-checked.zst", HELLO, b"hello".to_vec()),
        ("raw-unchecked.zst", WORLD, b"world!".to_vec()),
        ("rle-and-compressed.zst", REPEATED_BYTE, vec![b'x'; 270_000]),
        (
            "multiple-compressed.zst",
            REPEATED_WORD,
            b"abc".repeat(90_000),
        ),
    ] {
        let input = scratch.write(name, frame)?;
        let output = zstd(&["-dqc", "--check"], &input)?;
        assert_success(&output, name);
        assert!(output.stdout == plaintext, "{name}: decoded bytes differ");
    }
    Ok(())
}

#[test]
fn decodes_across_fragmented_data_and_skippable_frame_boundaries() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let stream = [HELLO, SKIPPABLE, WORLD].concat();
    let input = scratch.write("concatenated.zst", &stream)?;
    let output = zstd(&["-dqc", "--check"], &input)?;
    assert_success(&output, "concatenated stream");
    assert_eq!(output.stdout, b"helloworld!");

    // Force splits inside the checksum and both following magics. Pipe writes
    // would not guarantee that the decoder actually sees these boundaries.
    let skip_end = HELLO.len() + SKIPPABLE.len();
    let chunks = [HELLO.len() - 1, HELLO.len() + 2, skip_end + 2, stream.len()];
    let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
    let mut offset = 0;
    let mut finished = Vec::new();
    let mut frame_output = Vec::new();
    for end in chunks {
        while offset < end {
            let mut buffer = [0; 16];
            let progress = decoder
                .decode_step(&stream[offset..end], &mut buffer)
                .unwrap();
            assert!(progress.consumed != 0 || progress.produced != 0);
            offset += progress.consumed;
            frame_output.extend_from_slice(&buffer[..progress.produced]);
            if progress.status == DecodeStatus::FrameFinished {
                finished.push((offset, std::mem::take(&mut frame_output)));
            }
        }
    }
    assert_eq!(
        finished,
        [
            (HELLO.len(), b"hello".to_vec()),
            (skip_end, Vec::new()),
            (stream.len(), b"world!".to_vec()),
        ]
    );
    Ok(())
}

#[test]
fn check_writes_reference_checksum_trailer() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let input = scratch.write("plaintext", b"hello")?;
    let output = zstd(&["-qc", "--check"], &input)?;
    assert_success(&output, "compress with --check");
    assert_eq!(&output.stdout[..4], b"\x28\xb5\x2f\xfd");
    assert_ne!(output.stdout[4] & 4, 0, "checksum flag not set");
    // Seed-zero XXH64("hello") = 0x26c7827d889f6da3.
    assert!(output.stdout.ends_with(&[0xa3, 0x6d, 0x9f, 0x88]));
    Ok(())
}

#[test]
fn quiet_decode_rejects_damage_and_removes_per_file_output() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let valid = scratch.write("valid.zst", HELLO)?;
    let output = zstd(&["-dq", "--check"], &valid)?;
    assert_success(&output, "per-file decode");
    assert_eq!(fs::read(scratch.0.join("valid"))?, b"hello");

    for (name, frame) in [
        ("truncated", &HELLO[..HELLO.len() - 5]),
        ("checksum", wrong_checksum().as_slice()),
    ] {
        let input = scratch.write(&format!("{name}.zst"), frame)?;
        let output = zstd(&["-dq", "--check"], &input)?;
        assert!(
            output.status.code().is_some_and(|code| code > 0),
            "{name}: {}",
            output.status
        );
        assert_eq!(
            fs::symlink_metadata(scratch.0.join(name))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound,
            "{name}: failed decode left its destination behind"
        );
    }

    let stream = [wrong_checksum().as_slice(), WORLD].concat();
    let input = scratch.write("ignored-checksum.zst", &stream)?;
    let output = zstd(&["-dqc", "--no-check"], &input)?;
    assert_success(&output, "decode with checksum verification disabled");
    assert_eq!(output.stdout, b"helloworld!");
    Ok(())
}

#[test]
fn test_mode_validates_without_emitting_plaintext() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let valid = scratch.write("valid.zst", HELLO)?;
    let output = zstd(&["-tq"], &valid)?;
    assert_success(&output, "test a valid frame");
    assert!(output.stdout.is_empty());

    let invalid = scratch.write("invalid.zst", &wrong_checksum())?;
    let output = zstd(&["-tq"], &invalid)?;
    assert!(
        output.status.code().is_some_and(|code| code > 0),
        "{}",
        output.status
    );
    assert!(output.stdout.is_empty());
    Ok(())
}
