use std::io::Write;
use std::process::{Command, Output, Stdio};

// Checked against the Zstandard 1.5.7 C CLI; v0.4 was checked with
// ZSTD_LEGACY_SUPPORT=4. The v0.7 compressed block contains RLE literals.
const V04: &[u8] = b"\x24\xb5\x2f\xfd\0\x40\0\x0dv0.4 payload\n\xc0\0\0";
const V05: &[u8] = b"\x25\xb5\x2f\xfd\0\x40\0\x0dv0.5 payload\n\xc0\0\0";
const V06: &[u8] = b"\x26\xb5\x2f\xfd\x40\x0d\x40\0\x0dv0.6 payload\n\xc0\0\0";
const V07: &[u8] = b"\x27\xb5\x2f\xfd\x20\x10\0\0\x03\xd07\0\xc0\0\0";

fn decode(input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zstd"))
        .args(["-d", "-c", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start zstd");
    // These fixtures and their outputs are small enough to fit in the pipes.
    let written = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().expect("wait for zstd");
    written.expect("write fixture to zstd stdin");
    output
}

fn assert_decodes(case: &str, frame: &[u8], expected: &[u8]) {
    let output = decode(frame);
    assert!(
        output.status.success(),
        "{case}: zstd exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, expected, "{case}");
}

#[test]
fn decodes_each_enabled_legacy_version() {
    assert_decodes("v0.5", V05, b"v0.5 payload\n");
    assert_decodes("v0.6", V06, b"v0.6 payload\n");
    assert_decodes("v0.7", V07, b"7777777777777777");
}

#[test]
fn decodes_mixed_frames_in_order_on_one_pipe() {
    let before = b"\x28\xb5\x2f\xfd\x20\x07\x39\0\0before\n";
    let after = b"\x28\xb5\x2f\xfd\x20\x06\x31\0\0after\n";
    let mut stream = before.to_vec();
    stream.extend_from_slice(V07);
    stream.extend_from_slice(&0x184D_2A5Bu32.to_le_bytes());
    // Even bytes that form a valid legacy frame must be ignored inside the skip.
    stream.extend_from_slice(&u32::try_from(V05.len()).unwrap().to_le_bytes());
    stream.extend_from_slice(V05);
    stream.extend_from_slice(after);

    assert_decodes("mixed stream", &stream, b"before\n7777777777777777after\n");
}

#[test]
fn rejects_truncated_and_disabled_legacy_frames_without_force() {
    for (case, frame) in [
        ("truncated v0.6 end marker", &V06[..V06.len() - 1]),
        ("disabled v0.4", V04),
    ] {
        let output = decode(frame);
        assert!(
            output.status.code().is_some_and(|code| code != 0),
            "{case}: expected a nonzero exit code, got {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
