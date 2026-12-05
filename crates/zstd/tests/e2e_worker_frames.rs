use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use zstd_codec::decode::{frame_compressed_size, probe_header};
use zstd_core::wire::{FrameFormat, FrameHeader, HeaderProbe, FRAME_CHECKSUM_SIZE};
use zstd_core::xxhash::xxh64;

const JOB_SIZE: usize = 512 * 1024;
const BOUNDARY_MATCH_SIZE: usize = 16 * 1024;
const WORKERS: &[&str] = &[
    "-T2",
    "--block-size=512KiB",
    "--zstd=windowLog=19,overlapLog=6",
];

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        loop {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "zstd-e2e-worker-frames-{}-{id}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        fs::write(self.0.join(name), bytes)
    }

    fn run(&self, args: &[&str]) -> io::Result<Output> {
        Command::new(env!("CARGO_BIN_EXE_zstd"))
            .current_dir(&self.0)
            .env_remove("ZSTD_CLEVEL")
            .env_remove("ZSTD_NBTHREADS")
            .arg("-q")
            .args(args)
            .output()
    }

    fn stdout(&self, args: &[&str]) -> io::Result<Vec<u8>> {
        let output = self.run(args)?;
        assert!(
            output.status.success(),
            "zstd {args:?} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(output.stdout)
    }

    fn compress(&self, input: &[u8], options: &[&str]) -> io::Result<Vec<u8>> {
        self.write("input", input)?;
        let mut args = vec!["-3", "--check", "--content-size", "-c"];
        args.extend_from_slice(options);
        args.push("input");
        self.stdout(&args)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn noise(mut state: u32, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn multi_job_input() -> Vec<u8> {
    // Distinct, mostly incompressible sections require multiple output writes.
    // Each later job starts with a match in the preceding job's overlap.
    let mut input = noise(0xa4d3_8e51, JOB_SIZE);
    for (seed, len) in [(0x5329_941b, JOB_SIZE), (0x12b8_77b5, 192 * 1024 + 37)] {
        let boundary = input.len();
        input.extend(noise(seed, len));
        input.copy_within(boundary - BOUNDARY_MATCH_SIZE..boundary, boundary);
    }
    input
}

fn assert_one_checksummed_frame(frame: &[u8], input: &[u8]) -> FrameHeader {
    let HeaderProbe::Complete(
        header @ FrameHeader::Standard {
            content_size,
            dictionary_id,
            checksum,
            ..
        },
    ) = probe_header(frame, FrameFormat::Standard).expect("valid frame header")
    else {
        panic!("expected a complete modern data frame");
    };
    assert_eq!(content_size, Some(input.len() as u64));
    assert_eq!(dictionary_id, 0, "no formatted dictionary was supplied");
    assert!(checksum, "frame must advertise its checksum");
    assert_eq!(
        frame_compressed_size(frame).expect("complete first frame"),
        frame.len(),
        "no second frame or trailing bytes"
    );
    assert_eq!(
        &frame[frame.len() - FRAME_CHECKSUM_SIZE..],
        &(xxh64(input, 0) as u32).to_le_bytes(),
        "the single trailer must checksum the full plaintext in order"
    );
    header
}

#[test]
fn workers_write_one_ordered_frame_with_one_checksum() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let input = multi_job_input();
    let mut frame = scratch.compress(&input, WORKERS)?;
    assert_one_checksummed_frame(&frame, &input);
    scratch.write("worker.zst", &frame)?;
    assert!(scratch.stdout(&["-d", "--check", "-c", "worker.zst"])? == input);

    *frame.last_mut().unwrap() ^= 1;
    scratch.write("bad-checksum.zst", &frame)?;
    let bad_checksum = scratch.run(&["-t", "--check", "bad-checksum.zst"])?;
    assert!(!bad_checksum.status.success(), "accepted a bad checksum");
    Ok(())
}

#[test]
fn dictionary_backed_worker_frame_decodes_through_final_drain() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let mut input = multi_job_input();
    let dictionary = noise(0x4f9c_2065, 64 * 1024);
    let history = &dictionary[16 * 1024..];
    input[..history.len()].copy_from_slice(history);
    scratch.write("history.dict", &dictionary)?;

    let mut options = WORKERS.to_vec();
    options.extend(["-D", "history.dict"]);
    let frame = scratch.compress(&input, &options)?;
    assert_one_checksummed_frame(&frame, &input);
    scratch.write("dictionary-worker.zst", &frame)?;
    let decoded = scratch.stdout(&[
        "-d",
        "--check",
        "-c",
        "-D",
        "history.dict",
        "dictionary-worker.zst",
    ])?;
    assert!(
        decoded == input,
        "dictionary-backed output differs from input"
    );

    let no_dictionary = scratch.run(&["-t", "--check", "dictionary-worker.zst"])?;
    assert!(
        !no_dictionary.status.success(),
        "fixture did not require dictionary history"
    );
    Ok(())
}

#[test]
fn small_regular_file_preserves_scalar_output_semantics_with_workers_requested() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let input = noise(0x6db9_291f, JOB_SIZE / 2 + 19);
    let worker_requested = scratch.compress(&input, &["-T2"])?;
    let scalar = scratch.compress(&input, &["--single-thread"])?;
    assert_eq!(
        assert_one_checksummed_frame(&worker_requested, &input),
        assert_one_checksummed_frame(&scalar, &input),
        "small-file fallback must preserve scalar frame metadata"
    );
    for (name, frame) in [("fallback.zst", worker_requested), ("scalar.zst", scalar)] {
        scratch.write(name, &frame)?;
        let decoded = scratch.stdout(&["-d", "--check", "-c", name])?;
        assert!(decoded == input, "{name} decoded to different plaintext");
    }
    Ok(())
}
