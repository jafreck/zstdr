use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zstd_codec::{decode::get_dict_id_from_frame, dictionary};

const RAW_PLAINTEXT: &[u8] =
    b"event=notification recipient=work-queue priority=normal processed=true";
const FORMATTED_PLAINTEXT: &[u8] =
    b"sed_ms=297\nservice=download request=000c-0004 regioservice=metad";
const FORMATTED_ID: u32 = 12345;

// Reference Zstandard 1.5.7: `-3 -D <dict> -c` with plaintext on stdin.
// RAW_PLAINTEXT doubles as the raw history; the formatted dictionary was trained
// on synthetic logs with --train-fastcover=k=64,d=8,f=12,accel=1 --maxdict=256.
const RAW_FRAME: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x3d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x93, 0xa0, 0x01, 0x08,
    0xc0, 0x6a, 0x03, 0xa7,
];
const FORMATTED_FRAME: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x06, 0x58, 0x39, 0x30, 0x3d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1d, 0xa4,
    0x00, 0x04, 0xe5, 0xff, 0xb3, 0x3f,
];
const FORMATTED_DICTIONARY: &[u8; 256] = &[
    0x37, 0xa4, 0x30, 0xec, 0x39, 0x30, 0x00, 0x00, 0x1b, 0x10, 0xd8, 0x0a, 0x0a, 0xe9, 0x0c, 0xc3,
    0x30, 0x0c, 0xc3, 0xac, 0xce, 0xb5, 0xc6, 0x9e, 0xc1, 0x65, 0x29, 0xa5, 0x94, 0x32, 0x49, 0x99,
    0x01, 0x05, 0xce, 0x06, 0xe3, 0x08, 0x00, 0x80, 0x01, 0x7c, 0x40, 0x2f, 0x01, 0x00, 0x00, 0x04,
    0xa0, 0x81, 0x03, 0x12, 0x06, 0x43, 0x7e, 0x1c, 0x06, 0x70, 0x0e, 0x16, 0x1b, 0x9a, 0x04, 0x40,
    0x71, 0x01, 0x34, 0x20, 0xc0, 0x2a, 0x21, 0x94, 0x42, 0x40, 0x01, 0xec, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xf4, 0x2e, 0xb1, 0x76, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08,
    0x00, 0x00, 0x00, 0x74, 0x75, 0x73, 0x3d, 0x32, 0x30, 0x30, 0x20, 0x65, 0x6c, 0x61, 0x70, 0x73,
    0x65, 0x64, 0x5f, 0x6d, 0x73, 0x3d, 0x34, 0x39, 0x35, 0x0a, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63,
    0x65, 0x3d, 0x6d, 0x65, 0x74, 0x61, 0x64, 0x61, 0x74, 0x61, 0x20, 0x72, 0x65, 0x71, 0x75, 0x65,
    0x73, 0x74, 0x3d, 0x30, 0x30, 0x31, 0x34, 0x2d, 0x30, 0x30, 0x30, 0x36, 0x20, 0x72, 0x65, 0x67,
    0x69, 0x6f, 0x6e, 0x61, 0x74, 0x75, 0x73, 0x3d, 0x32, 0x30, 0x31, 0x20, 0x65, 0x6c, 0x61, 0x70,
    0x73, 0x65, 0x64, 0x5f, 0x6d, 0x73, 0x3d, 0x32, 0x39, 0x37, 0x0a, 0x73, 0x65, 0x72, 0x76, 0x69,
    0x63, 0x65, 0x3d, 0x64, 0x6f, 0x77, 0x6e, 0x6c, 0x6f, 0x61, 0x64, 0x20, 0x72, 0x65, 0x71, 0x75,
    0x65, 0x73, 0x74, 0x3d, 0x30, 0x30, 0x30, 0x63, 0x2d, 0x30, 0x30, 0x30, 0x34, 0x20, 0x72, 0x65,
    0x67, 0x69, 0x6f, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x3d, 0x6d, 0x65, 0x74, 0x61, 0x64,
];

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let path = std::env::temp_dir().join(format!(
            "zstd-e2e-dicts-{}-{}-{id}",
            std::process::id(),
            now.as_nanos()
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        fs::write(self.0.join(name), bytes)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zstd"));
        command
            .current_dir(&self.0)
            .env_remove("ZSTD_CLEVEL")
            .env_remove("ZSTD_NBTHREADS");
        command
    }

    fn run(&self, args: &[&str]) -> io::Result<Output> {
        self.command().args(args).output()
    }

    #[track_caller]
    fn round_trip(&self, dict: &str, plaintext: &[u8], expected_id: u32) -> io::Result<()> {
        self.write("input", plaintext)?;
        let frame = success(self.run(&["-3", "-c", "-D", dict, "input"])?);
        assert_eq!(get_dict_id_from_frame(&frame), expected_id);
        self.write("encoded.zst", &frame)?;
        let recovered = success(self.run(&["-d", "-c", "-D", dict, "encoded.zst"])?);
        assert_eq!(recovered, plaintext);
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[track_caller]
fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[track_caller]
fn rejected(output: Output) -> String {
    assert!(
        matches!(output.status.code(), Some(code) if code != 0),
        "expected rejection, got {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty(), "unexpected output on failure");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn loads_raw_history_for_reference_and_native_frames() -> io::Result<()> {
    let scratch = Scratch::new()?;
    scratch.write("raw.dict", RAW_PLAINTEXT)?;
    scratch.write("reference.zst", RAW_FRAME)?;
    assert_eq!(
        success(scratch.run(&["-d", "-c", "-D", "raw.dict", "reference.zst"])?),
        RAW_PLAINTEXT
    );
    rejected(scratch.run(&["-d", "-c", "reference.zst"])?);
    scratch.round_trip("raw.dict", RAW_PLAINTEXT, 0)
}

#[test]
fn loads_formatted_dictionary_and_enforces_frame_dictionary_id() -> io::Result<()> {
    let scratch = Scratch::new()?;
    scratch.write("full.dict", FORMATTED_DICTIONARY)?;
    scratch.write("reference.zst", FORMATTED_FRAME)?;
    assert_eq!(
        success(scratch.run(&["-d", "-c", "-D", "full.dict", "reference.zst"])?),
        FORMATTED_PLAINTEXT
    );

    // Change only the ID so the alternate dictionary retains valid tables and history.
    let wrong_id = FORMATTED_ID + 1;
    let mut wrong = FORMATTED_DICTIONARY.to_vec();
    wrong[4..8].copy_from_slice(&wrong_id.to_le_bytes());
    scratch.write("wrong.dict", &wrong)?;
    let missing = rejected(scratch.run(&["-d", "-c", "reference.zst"])?);
    let mismatch = rejected(scratch.run(&["-d", "-c", "-D", "wrong.dict", "reference.zst"])?);
    for diagnostic in [missing, mismatch] {
        assert!(diagnostic.contains("Dictionary mismatch"), "{diagnostic}");
    }

    scratch.round_trip("wrong.dict", FORMATTED_PLAINTEXT, wrong_id)?;
    scratch.round_trip("full.dict", FORMATTED_PLAINTEXT, FORMATTED_ID)
}

#[test]
fn rejects_unreadable_dictionary_and_conflicting_patch_option() -> io::Result<()> {
    let scratch = Scratch::new()?;
    scratch.write("input", RAW_PLAINTEXT)?;
    scratch.write("raw.dict", RAW_PLAINTEXT)?;
    scratch.write("prefix", b"separate patch history")?;
    let missing = rejected(scratch.run(&["-c", "-D", "missing.dict", "input"])?);
    assert!(missing.contains("missing.dict"), "{missing}");

    let conflict =
        rejected(scratch.run(&["-c", "-D", "raw.dict", "--patch-from=prefix", "input"])?);
    assert!(
        conflict.contains("-D") && conflict.contains("--patch-from"),
        "{conflict}"
    );
    Ok(())
}

fn sample(index: usize) -> String {
    use std::fmt::Write;

    let mut text = String::new();
    for row in 0..12 {
        let service = ["upload", "download", "metadata"][(index + row) % 3];
        let region = ["east", "west"][(index + row / 2) % 2];
        let status = [200, 201, 404][(index + row / 3) % 3];
        let elapsed = (index * 17 + row * 31) % 997;
        writeln!(
            text,
            "service={service} request={index:04x}-{row:04x} region={region} status={status} elapsed_ms={elapsed:03}"
        )
        .unwrap();
    }
    text
}

#[test]
fn trains_formatted_dictionary_and_uses_it_on_held_out_input() -> io::Result<()> {
    const TRAINED_ID: u32 = 23456;
    let scratch = Scratch::new()?;
    let mut train = scratch.command();
    train.args([
        "--train-fastcover=k=64,d=8,f=12,accel=1",
        "--maxdict=256",
        &format!("--dictID={TRAINED_ID}"),
        "-o",
        "trained.dict",
    ]);
    for index in 0..32 {
        let name = format!("sample-{index:02}.txt");
        scratch.write(&name, sample(index).as_bytes())?;
        train.arg(name);
    }
    success(train.output()?);

    let trained = fs::read(scratch.0.join("trained.dict"))?;
    assert_eq!(dictionary::id(&trained), TRAINED_ID);
    assert!(trained.len() <= 256);
    scratch.round_trip("trained.dict", sample(32).as_bytes(), TRAINED_ID)
}
