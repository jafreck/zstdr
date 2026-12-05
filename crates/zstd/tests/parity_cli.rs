#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch(PathBuf);

impl Scratch {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.path(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&p, bytes).expect("write scratch file");
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rust_cli() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zstd"))
}

fn find_c_cli() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("ZSTD_REF_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
        panic!("ZSTD_REF_BIN set to non-existent path: {}", p.display());
    }
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent()?.parent()?;
    let candidate = workspace_root.join("target/parity-ref/zstd-ref-opt");
    candidate.is_file().then_some(candidate)
}

fn find_c_driver() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("ZSTD_REF_DRIVER") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
        panic!("ZSTD_REF_DRIVER set to non-existent path: {}", p.display());
    }
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent()?.parent()?;
    let candidate = workspace_root.join("target/parity-ref/c_ref_driver-opt");
    candidate.is_file().then_some(candidate)
}

fn run_bin(bin: &Path, cwd: &Path, args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    run_bin_with_env(bin, cwd, args, stdin_data, &[])
}

fn run_bin_with_env(
    bin: &Path,
    cwd: &Path,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .env_remove("ZSTD_CLEVEL")
        .env_remove("ZSTD_NBTHREADS")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    if let Some(data) = stdin_data {
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn cli");
        let mut stdin = child.stdin.take().expect("piped stdin");
        let data_owned = data.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&data_owned));
        let out = child.wait_with_output().expect("wait cli");
        let _ = writer.join().expect("stdin writer join");
        out
    } else {
        cmd.stdin(Stdio::null());
        cmd.output().expect("run cli")
    }
}

fn structured_payload(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.max(1);
    let phrases: &[&[u8]] = &[
        b"timestamp=2026-12-05T08:00:00Z service=zstd-parity level=info status=200\n",
        b"fn encode_frame(src: &[u8], level: i32) -> Result<Vec<u8>> { Ok(Vec::new()) }\n",
        b"{\"id\":42,\"kind\":\"record\",\"tags\":[\"alpha\",\"beta\",\"gamma\"],\"ok\":true}\n",
        b"aaaaabbbbbcccccdddddeeeeefffff01234567890123456789\n",
    ];
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        if state.is_multiple_of(6) {
            for _ in 0..24 {
                if out.len() == len {
                    break;
                }
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                out.push((state >> 24) as u8);
            }
        } else {
            let p = phrases[(state as usize) % phrases.len()];
            let take = p.len().min(len - out.len());
            out.extend_from_slice(&p[..take]);
        }
    }
    out
}

fn training_samples(count: usize, seed_base: u32) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut s = format!(
                "record_id={i:04} region=us-west-{} service=telemetry status={} latency_ms={} ",
                i % 4,
                if i % 7 == 0 { 500 } else { 200 },
                (i * 17) % 300
            )
            .into_bytes();
            s.extend_from_slice(&structured_payload(
                1200,
                seed_base.wrapping_add(i as u32 * 31),
            ));
            s
        })
        .collect()
}

fn assert_ok(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_flag_matrix_env_precedence_and_file_policies() {
    let s = Scratch::new("zstd-cli-matrix");
    let rust = rust_cli();
    let data = structured_payload(150_000, 0x1001);
    s.write("input.bin", &data);

    // 1. Version & help
    let ver = run_bin(&rust, &s.0, &["--version"], None);
    assert_ok(&ver, "--version");
    assert!(String::from_utf8_lossy(&ver.stdout).contains("1.5.7"));
    let help = run_bin(&rust, &s.0, &["-h"], None);
    assert_ok(&help, "-h");
    let adv_help = run_bin(&rust, &s.0, &["-H"], None);
    assert_ok(&adv_help, "-H");
    assert!(adv_help.stdout.len() >= help.stdout.len());

    // 2. ZSTD_CLEVEL default vs explicit flag override
    let env_c = run_bin_with_env(
        &rust,
        &s.0,
        &["-qc", "--single-thread", "input.bin"],
        None,
        &[("ZSTD_CLEVEL", "9")],
    );
    assert_ok(&env_c, "ZSTD_CLEVEL=9");
    let explicit_9 = run_bin(
        &rust,
        &s.0,
        &["-9", "-qc", "--single-thread", "input.bin"],
        None,
    );
    assert_ok(&explicit_9, "-9");
    assert_eq!(
        env_c.stdout, explicit_9.stdout,
        "ZSTD_CLEVEL=9 must match -9"
    );

    let override_c = run_bin_with_env(
        &rust,
        &s.0,
        &["-1", "-qc", "--single-thread", "input.bin"],
        None,
        &[("ZSTD_CLEVEL", "9")],
    );
    assert_ok(&override_c, "-1 overrides ZSTD_CLEVEL");
    let explicit_1 = run_bin(
        &rust,
        &s.0,
        &["-1", "-qc", "--single-thread", "input.bin"],
        None,
    );
    assert_ok(&explicit_1, "-1");
    assert_eq!(override_c.stdout, explicit_1.stdout);

    // 3. ZSTD_NBTHREADS respected and overridden by --single-thread
    let env_t = run_bin_with_env(
        &rust,
        &s.0,
        &["-3", "-qc", "input.bin"],
        None,
        &[("ZSTD_NBTHREADS", "2")],
    );
    assert_ok(&env_t, "ZSTD_NBTHREADS=2");
    let dec = run_bin(&rust, &s.0, &["-dqc"], Some(&env_t.stdout));
    assert_ok(&dec, "decode ZSTD_NBTHREADS=2");
    assert_eq!(dec.stdout, data);

    // 4. Overwrite policy (-f vs no -f), -k vs --rm, -t, -l
    let out_zst = s.path("out.zst");
    assert_ok(
        &run_bin(
            &rust,
            &s.0,
            &["-3", "-q", "input.bin", "-o", "out.zst"],
            None,
        ),
        "initial compress",
    );
    assert!(s.path("input.bin").exists(), "default keeps source");
    assert!(out_zst.exists());

    let no_force = run_bin(
        &rust,
        &s.0,
        &["-3", "-q", "input.bin", "-o", "out.zst"],
        None,
    );
    assert!(
        !no_force.status.success(),
        "must refuse overwrite without -f"
    );
    let with_force = run_bin(
        &rust,
        &s.0,
        &["-3", "-qf", "input.bin", "-o", "out.zst"],
        None,
    );
    assert_ok(&with_force, "overwrite with -f");

    assert_ok(&run_bin(&rust, &s.0, &["-t", "out.zst"], None), "-t valid");
    let list = run_bin(&rust, &s.0, &["-l", "out.zst"], None);
    assert_ok(&list, "-l valid");
    assert!(String::from_utf8_lossy(&list.stdout).contains("out.zst"));

    // --rm removes source
    s.write("rm_me.bin", b"remove after compress");
    assert_ok(
        &run_bin(&rust, &s.0, &["-3", "-q", "--rm", "rm_me.bin"], None),
        "--rm compress",
    );
    assert!(!s.path("rm_me.bin").exists());
    assert!(s.path("rm_me.bin.zst").exists());

    // 5. Recursive, --output-dir-flat, --output-dir-mirror, --filelist, --exclude-compressed
    s.write(
        "tree/a/one.txt",
        b"first tree file payload ".repeat(50).as_slice(),
    );
    s.write(
        "tree/b/two.txt",
        b"second tree file payload ".repeat(50).as_slice(),
    );
    fs::create_dir_all(s.path("flat_out")).unwrap();
    fs::create_dir_all(s.path("mirror_out")).unwrap();

    assert_ok(
        &run_bin(
            &rust,
            &s.0,
            &["-r", "-q", "--output-dir-flat", "flat_out", "tree"],
            None,
        ),
        "--output-dir-flat",
    );
    assert!(s.path("flat_out/one.txt.zst").exists());
    assert!(s.path("flat_out/two.txt.zst").exists());

    assert_ok(
        &run_bin(
            &rust,
            &s.0,
            &["-r", "-q", "--output-dir-mirror", "mirror_out", "tree"],
            None,
        ),
        "--output-dir-mirror",
    );
    assert!(s.path("mirror_out/tree/a/one.txt.zst").exists());
    assert!(s.path("mirror_out/tree/b/two.txt.zst").exists());

    s.write("list.txt", b"tree/a/one.txt\ntree/b/two.txt\n");
    fs::create_dir_all(s.path("flist_out")).unwrap();
    assert_ok(
        &run_bin(
            &rust,
            &s.0,
            &[
                "-q",
                "--filelist=list.txt",
                "--output-dir-flat",
                "flist_out",
            ],
            None,
        ),
        "--filelist",
    );
    assert!(s.path("flist_out/one.txt.zst").exists());
    assert!(s.path("flist_out/two.txt.zst").exists());

    // --exclude-compressed skips .zst files
    let excl = run_bin(
        &rust,
        &s.0,
        &["-r", "-q", "--exclude-compressed", "flat_out"],
        None,
    );
    assert_ok(&excl, "--exclude-compressed");
    assert!(!s.path("flat_out/one.txt.zst.zst").exists());

    // 6. --pass-through vs --no-pass-through on non-zstd bytes
    let raw_bytes = b"plain uncompressed text";
    let pt = run_bin(&rust, &s.0, &["-d", "-f", "-c"], Some(raw_bytes));
    assert_ok(&pt, "-dfc pass-through");
    assert_eq!(pt.stdout, raw_bytes);
    let no_pt = run_bin(
        &rust,
        &s.0,
        &["-d", "-f", "-c", "--no-pass-through"],
        Some(raw_bytes),
    );
    assert!(
        !no_pt.status.success(),
        "--no-pass-through must reject plain text"
    );

    // 7. --show-default-cparams
    let show_cp = run_bin(
        &rust,
        &s.0,
        &["-3", "--show-default-cparams", "-c", "input.bin"],
        None,
    );
    assert_ok(&show_cp, "--show-default-cparams");

    // 8. Invalid CLI flags fail cleanly
    for bad in [
        &["--definitely-not-a-flag"][..],
        &["--fast=0"][..],
        &["--zstd=unknownParam=1"][..],
        &["--zstd=strategy=99"][..],
        &["-o"][..],
    ] {
        let out = run_bin(&rust, &s.0, bad, None);
        assert!(
            !out.status.success(),
            "invalid args {bad:?} unexpectedly succeeded"
        );
    }
}

#[test]
fn differential_cli_levels_and_bit_parity_against_c_zstd() {
    let Some(c_bin) = find_c_cli() else {
        eprintln!(
            "skipping differential_cli_levels_and_bit_parity_against_c_zstd (zstd-ref not built)"
        );
        return;
    };
    let rust = rust_cli();
    let s = Scratch::new("zstd-cli-diff-levels");
    let payload = structured_payload(180_000, 0x2026_1570);
    s.write("payload.bin", &payload);

    // Exhaustive CLI positive levels 1..=22 (--ultra for 20..=22) + negative --fast levels
    let mut specs: Vec<(String, Vec<String>)> = vec![
        ("fast-1000".into(), vec!["--fast=1000".into()]),
        ("fast-50".into(), vec!["--fast=50".into()]),
        ("fast-5".into(), vec!["--fast=5".into()]),
        ("fast-1".into(), vec!["--fast=1".into()]),
    ];
    for lvl in 1..=19 {
        specs.push((format!("level-{lvl}"), vec![format!("-{lvl}")]));
    }
    for lvl in 20..=22 {
        specs.push((
            format!("ultra-{lvl}"),
            vec!["--ultra".into(), format!("-{lvl}")],
        ));
    }

    for (label, level_flags) in specs {
        let mut args: Vec<&str> = level_flags.iter().map(String::as_str).collect();
        args.extend([
            "--single-thread",
            "--check",
            "--content-size",
            "-qc",
            "payload.bin",
        ]);

        let c_out = run_bin(&c_bin, &s.0, &args, None);
        assert_ok(&c_out, &format!("C {label}"));
        let r_out = run_bin(&rust, &s.0, &args, None);
        assert_ok(&r_out, &format!("Rust {label}"));

        // Bidirectional decode
        let c_to_r = run_bin(
            &rust,
            &s.0,
            &["-dqc", "--no-pass-through"],
            Some(&c_out.stdout),
        );
        assert_ok(&c_to_r, &format!("C->Rust decode {label}"));
        assert_eq!(c_to_r.stdout, payload, "C->Rust bytes mismatch on {label}");

        let r_to_c = run_bin(
            &c_bin,
            &s.0,
            &["-dqc", "--no-pass-through"],
            Some(&r_out.stdout),
        );
        assert_ok(&r_to_c, &format!("Rust->C decode {label}"));
        assert_eq!(r_to_c.stdout, payload, "Rust->C bytes mismatch on {label}");

        // Bit-for-bit compressed frame identity
        assert_eq!(
            r_out.stdout,
            c_out.stdout,
            "Compressed output diverged on {label} (rust={}B, c={}B)",
            r_out.stdout.len(),
            c_out.stdout.len()
        );
    }
}

#[test]
fn differential_cli_flags_mt_ldm_zstd_params_and_patch_from() {
    let Some(c_bin) = find_c_cli() else {
        eprintln!("skipping differential_cli_flags_mt_ldm_zstd_params_and_patch_from");
        return;
    };
    let rust = rust_cli();
    let s = Scratch::new("zstd-cli-diff-flags");

    // Multi-job (> 1 MiB) input with distant repeats for MT + LDM
    let mut big = structured_payload(128_000, 0xaaaa);
    big.extend_from_slice(&structured_payload(1_000_000, 0xbbbb));
    let copy = big[..128_000].to_vec();
    big.extend_from_slice(&copy);
    s.write("big.bin", &big);

    // Prefix file for --patch-from
    let prefix = structured_payload(65_536, 0xcccc);
    let mut patched = prefix.clone();
    patched.extend_from_slice(b"\n-- appended delta --\n");
    patched.extend_from_slice(&prefix[1024..4096]);
    s.write("prefix.bin", &prefix);
    s.write("patched.bin", &patched);

    let flag_cases: Vec<(&str, Vec<&str>, bool)> = vec![
        ("no-check-no-content-size", vec!["-3", "--single-thread", "--no-check", "--no-content-size", "-qc", "big.bin"], true),
        ("no-compress-literals", vec!["-5", "--single-thread", "--no-compress-literals", "-qc", "big.bin"], true),
        ("compress-literals", vec!["-1", "--single-thread", "--compress-literals", "-qc", "big.bin"], true),
        ("no-row-match-finder", vec!["-6", "--single-thread", "--no-row-match-finder", "-qc", "big.bin"], true),
        ("ldm-default", vec!["-3", "--single-thread", "--long", "-qc", "big.bin"], true),
        ("ldm-custom", vec!["-3", "--single-thread", "--long=22", "--zstd=lhlog=20,lmml=64,lblog=3,lhrlog=2", "-qc", "big.bin"], true),
        ("mt-T2", vec!["-3", "-T2", "--block-size=512K", "-qc", "big.bin"], false),
        ("mt-T4-rsyncable", vec!["-3", "-T4", "--rsyncable", "-qc", "big.bin"], false),
        ("target-cblock-size", vec!["-4", "--single-thread", "--target-compressed-block-size=16K", "-qc", "big.bin"], true),
        ("zstd-custom-strategy-greedy", vec!["--single-thread", "--zstd=wlog=19,clog=16,hlog=17,slog=3,mml=5,tlen=2,strat=3", "-qc", "big.bin"], true),
        ("zstd-custom-strategy-btlazy2", vec!["--single-thread", "--zstd=windowLog=19,chainLog=17,hashLog=17,searchLog=4,minMatch=5,targetLength=16,strategy=6", "-qc", "big.bin"], true),
    ];

    for (name, args, expect_bit_identical) in flag_cases {
        let c_out = run_bin(&c_bin, &s.0, &args, None);
        assert_ok(&c_out, &format!("C {name}"));
        let r_out = run_bin(&rust, &s.0, &args, None);
        assert_ok(&r_out, &format!("Rust {name}"));

        let c_to_r = run_bin(
            &rust,
            &s.0,
            &["-dqc", "--no-pass-through"],
            Some(&c_out.stdout),
        );
        assert_ok(&c_to_r, &format!("C->Rust {name}"));
        assert_eq!(c_to_r.stdout, big, "C->Rust bytes mismatch on {name}");

        let r_to_c = run_bin(
            &c_bin,
            &s.0,
            &["-dqc", "--no-pass-through"],
            Some(&r_out.stdout),
        );
        assert_ok(&r_to_c, &format!("Rust->C {name}"));
        assert_eq!(r_to_c.stdout, big, "Rust->C bytes mismatch on {name}");

        if expect_bit_identical {
            assert_eq!(
                r_out.stdout,
                c_out.stdout,
                "Bit-for-bit divergence on {name} (rust={}B, c={}B)",
                r_out.stdout.len(),
                c_out.stdout.len()
            );
        }
    }

    // --patch-from bidirectional interop
    let patch_args = [
        "--patch-from=prefix.bin",
        "-3",
        "--single-thread",
        "-qc",
        "patched.bin",
    ];
    let c_patch = run_bin(&c_bin, &s.0, &patch_args, None);
    assert_ok(&c_patch, "C --patch-from");
    let r_patch = run_bin(&rust, &s.0, &patch_args, None);
    assert_ok(&r_patch, "Rust --patch-from");
    let c_to_r = run_bin(
        &rust,
        &s.0,
        &["-dqc", "--patch-from=prefix.bin"],
        Some(&c_patch.stdout),
    );
    assert_ok(&c_to_r, "C->Rust --patch-from");
    assert_eq!(c_to_r.stdout, patched);
    let r_to_c = run_bin(
        &c_bin,
        &s.0,
        &["-dqc", "--patch-from=prefix.bin"],
        Some(&r_patch.stdout),
    );
    assert_ok(&r_to_c, "Rust->C --patch-from");
    assert_eq!(r_to_c.stdout, patched);

    // Corrupted checksum rejected by BOTH CLIs with nonzero exit
    let valid = run_bin(&c_bin, &s.0, &["-3", "--check", "-qc", "prefix.bin"], None);
    assert_ok(&valid, "C valid frame");
    let mut bad = valid.stdout.clone();
    *bad.last_mut().unwrap() ^= 1;
    let c_bad = run_bin(&c_bin, &s.0, &["-dqc", "--no-pass-through"], Some(&bad));
    let r_bad = run_bin(&rust, &s.0, &["-dqc", "--no-pass-through"], Some(&bad));
    assert!(!c_bad.status.success());
    assert!(!r_bad.status.success());
}

#[test]
fn differential_dictionary_training_cli_and_lib_interop() {
    let Some(c_bin) = find_c_cli() else {
        eprintln!("skipping differential_dictionary_training_cli_and_lib_interop");
        return;
    };
    let rust = rust_cli();
    let s = Scratch::new("zstd-dict-parity");

    let samples = training_samples(24, 0x9001);
    let mut sample_names = Vec::new();
    for (i, sample) in samples.iter().enumerate() {
        let name = format!("samples/s{i:02}.dat");
        s.write(&name, sample);
        sample_names.push(name);
    }
    let held_out = training_samples(1, 0x9999).pop().unwrap();
    s.write("held_out.dat", &held_out);

    // 1. CLI dictionary training (default fastCover, COVER, legacy) in BOTH directions
    let trainers: &[(&str, &[&str])] = &[
        ("default", &["--train", "--maxdict=8192", "--dictID=424242"]),
        (
            "fastcover",
            &[
                "--train-fastcover=k=64,d=8,steps=4,f=14,accel=1",
                "--maxdict=8192",
                "--dictID=424243",
            ],
        ),
        (
            "cover",
            &[
                "--train-cover=k=64,d=8,steps=4",
                "--maxdict=8192",
                "--dictID=424244",
            ],
        ),
        (
            "legacy",
            &["--train-legacy=s=9", "--maxdict=8192", "--dictID=424245"],
        ),
    ];

    for &(algo, train_flags) in trainers {
        let r_dict = format!("r_{algo}.dict");
        let c_dict = format!("c_{algo}.dict");

        let mut r_args: Vec<&str> = train_flags.to_vec();
        r_args.extend(["-q", "-o", &r_dict]);
        r_args.extend(sample_names.iter().map(String::as_str));
        assert_ok(
            &run_bin(&rust, &s.0, &r_args, None),
            &format!("Rust train {algo}"),
        );

        let mut c_args: Vec<&str> = train_flags.to_vec();
        c_args.extend(["-q", "-o", &c_dict]);
        c_args.extend(sample_names.iter().map(String::as_str));
        assert_ok(
            &run_bin(&c_bin, &s.0, &c_args, None),
            &format!("C train {algo}"),
        );

        // Verify both dictionaries compress held-out sample and cross-decode in all 4 combinations:
        // (Rust dict / C dict) x (Rust enc -> C dec, C enc -> Rust dec)
        for dict_name in [&r_dict, &c_dict] {
            let r_comp = run_bin(
                &rust,
                &s.0,
                &[
                    "-3",
                    "--single-thread",
                    "-D",
                    dict_name,
                    "-qc",
                    "held_out.dat",
                ],
                None,
            );
            assert_ok(&r_comp, &format!("Rust enc with {dict_name}"));
            let c_comp = run_bin(
                &c_bin,
                &s.0,
                &[
                    "-3",
                    "--single-thread",
                    "-D",
                    dict_name,
                    "-qc",
                    "held_out.dat",
                ],
                None,
            );
            assert_ok(&c_comp, &format!("C enc with {dict_name}"));

            let r_to_c = run_bin(
                &c_bin,
                &s.0,
                &["-dqc", "-D", dict_name],
                Some(&r_comp.stdout),
            );
            assert_ok(&r_to_c, &format!("Rust->C dec with {dict_name}"));
            assert_eq!(r_to_c.stdout, held_out);

            let c_to_r = run_bin(
                &rust,
                &s.0,
                &["-dqc", "-D", dict_name],
                Some(&c_comp.stdout),
            );
            assert_ok(&c_to_r, &format!("C->Rust dec with {dict_name}"));
            assert_eq!(c_to_r.stdout, held_out);

            // Both encoders given the same dictionary should produce identical compressed bytes!
            assert_eq!(
                r_comp.stdout, c_comp.stdout,
                "Dictionary compressed bytes diverged for {dict_name}"
            );
        }
    }

    // 2. Library-level zstd_train <-> C libzstd ZDICT_finalizeDictionary cross-interop
    if let Some(driver) = find_c_driver() {
        let sample_slices: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
        let raw_content = &samples[0][..512];
        s.write("raw_content.bin", raw_content);

        let r_fin = zstd_train::finalize_dictionary(
            raw_content,
            &sample_slices,
            4096,
            zstd_train::DictionaryOptions {
                compression_level: 3,
                dictionary_id: std::num::NonZeroU32::new(777_777),
                notify: None,
            },
        )
        .expect("rust finalize_dictionary");
        s.write("r_fin.dict", &r_fin);

        let mut c_fin_cmd = Command::new(&driver);
        c_fin_cmd
            .current_dir(&s.0)
            .args([
                "train",
                "--algo",
                "finalize",
                "--max-dict",
                "4096",
                "--level",
                "3",
                "--dict-id",
                "777777",
                "--content",
                "raw_content.bin",
                "--out",
                "c_fin.dict",
            ])
            .args(&sample_names);
        let out = c_fin_cmd.output().expect("c finalize");
        assert_ok(&out, "C ZDICT_finalizeDictionary");
        let c_fin = fs::read(s.path("c_fin.dict")).expect("read c_fin.dict");
        assert_eq!(
            zstd_train::dictionary_id(&r_fin),
            zstd_train::dictionary_id(&c_fin)
        );

        // Cross-use finalized dictionaries in zstd_codec and c_ref_driver
        let c_enc_out = Command::new(&driver)
            .current_dir(&s.0)
            .args([
                "compress",
                "--level",
                "3",
                "--dict",
                "r_fin.dict",
                "held_out.dat",
                "c_using_r_fin.zst",
            ])
            .output()
            .expect("c compress with rust finalized dict");
        assert_ok(&c_enc_out, "C compress with Rust finalized dict");
        let frame = fs::read(s.path("c_using_r_fin.zst")).unwrap();
        let mut dec = zstd_codec::Decoder::new(zstd_codec::DecoderOptions::default()).unwrap();
        dec.load_dictionary(r_fin.into(), zstd_codec::DictionaryContentType::Full)
            .unwrap();
        let mut restored = vec![0u8; held_out.len()];
        let n = dec.decompress(&frame, &mut restored).unwrap();
        assert_eq!(&restored[..n], &held_out[..]);
    }
}
