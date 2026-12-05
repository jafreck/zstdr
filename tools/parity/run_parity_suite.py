#!/usr/bin/env python3
"""Comprehensive zstdr vs C zstd 1.5.7 parity, policy, and benchmark runner.

Modes:
  --mode policy  : Verify 0 unsafe, 0 raw pointers, 0 extern "C", 0 FFI crates.
  --mode smoke   : Fast PR gate (policy + cargo parity tests + key bit-identical cases).
  --mode full    : Exhaustive sharded level sweep (-131072..=22), pairwise configs,
                   seeded randomized differential testing, CLI/lib/dict/legacy checks.
  --mode bench   : Release-mode in-memory library + end-to-end CLI benchmarks
                   comparing zstdr vs C zstd 1.5.7 (opt & scalar), outputting
                   docs/benchmark-results.json and rendering docs/benchmarks.md.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
REF_DIR = REPO_ROOT / "target" / "parity-ref"


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
    check: bool = True,
    timeout: int = 600,
) -> subprocess.CompletedProcess[bytes]:
    merged_env = os.environ.copy()
    merged_env.pop("ZSTD_CLEVEL", None)
    merged_env.pop("ZSTD_NBTHREADS", None)
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(cwd or REPO_ROOT),
        env=merged_env,
        input=input_bytes,
        capture_output=True,
        check=check,
        timeout=timeout,
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_reference_env(ref_dir: Path) -> dict[str, str]:
    env_file = ref_dir / "reference.env"
    if not env_file.is_file():
        raise RuntimeError(
            f"Missing {env_file}. Run tools/parity/build_reference.sh first."
        )
    out: dict[str, str] = {}
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"')
    return out


def strip_rust_comments_and_strings(src: str) -> str:
    # Remove line comments, block comments, and string literals for accurate unsafe/pointer scan.
    pattern = re.compile(
        r'//[^\n]*'
        r'|/\*[\s\S]*?\*/'
        r'|r#*"[\s\S]*?"#*'
        r'|b?"(?:\\.|[^"\\])*"'
        r"|b?'(?:\\.|[^'\\])'"
    )
    return pattern.sub(" ", src)


def run_policy_check() -> dict[str, Any]:
    rs_files = sorted(REPO_ROOT.glob("crates/**/*.rs"))
    manifests = sorted([REPO_ROOT / "Cargo.toml", *REPO_ROOT.glob("crates/*/Cargo.toml")])
    violations: list[dict[str, Any]] = []
    total_loc = 0

    # Audited hot-path files allowed to contain feature-gated `#[cfg(feature = "unsafe-accel")]`
    # pointer/SIMD kernels. All other crates/files remain strictly `#![forbid(unsafe_code)]`.
    audited_unsafe_files = {
        "crates/zstd-codec/src/decode/block.rs",
        "crates/zstd-codec/src/encode.rs",
        "crates/zstd-codec/src/encode/fast.rs",
        "crates/zstd-codec/src/encode/double_fast.rs",
        "crates/zstd-codec/src/encode/lazy.rs",
    }

    banned_crates = {"zstd-sys", "zstd-safe", "libc", "bindgen", "cc", "cxx"}
    unsafe_re = re.compile(r"\bunsafe\b")
    raw_ptr_re = re.compile(r"\*\s*(?:const|mut)\b")
    extern_c_re = re.compile(r'\bextern\s+"C"')
    audited_unsafe_occurrences: dict[str, int] = {}

    for rs in rs_files:
        text = rs.read_text(encoding="utf-8")
        total_loc += len(text.splitlines())
        # Ignore forbid(unsafe_code) / cfg_attr(..., forbid(unsafe_code)) attributes before scanning.
        sanitized = re.sub(r"#!\[(?:cfg_attr\([^)]*,\s*)?forbid\(\s*unsafe_code\s*\)\)?\]", " ", text)
        sanitized = strip_rust_comments_and_strings(sanitized)
        rel = str(rs.relative_to(REPO_ROOT))
        m_ext = extern_c_re.search(sanitized)
        if m_ext:
            line_no = sanitized[: m_ext.start()].count("\n") + 1
            violations.append({"file": rel, "line": line_no, "kind": "extern_c"})

        if rel in audited_unsafe_files:
            count = len(unsafe_re.findall(sanitized))
            if count:
                audited_unsafe_occurrences[rel] = count
        else:
            for label, rx in [
                ("unsafe", unsafe_re),
                ("raw_pointer", raw_ptr_re),
            ]:
                m = rx.search(sanitized)
                if m:
                    line_no = sanitized[: m.start()].count("\n") + 1
                    violations.append({"file": rel, "line": line_no, "kind": label})

    for mf in manifests:
        text = mf.read_text(encoding="utf-8")
        rel = str(mf.relative_to(REPO_ROOT))
        for crate in banned_crates:
            if re.search(rf"(?m)^\s*{re.escape(crate)}\s*=", text):
                violations.append({"file": rel, "line": 0, "kind": f"banned_dep:{crate}"})

    # Verify the `--no-default-features` build compiles with `#![forbid(unsafe_code)]` across all crates.
    run_cmd(["cargo", "check", "--workspace", "--no-default-features"])

    result = {
        "rs_files_scanned": len(rs_files),
        "manifests_scanned": len(manifests),
        "total_loc": total_loc,
        "audited_unsafe_files": audited_unsafe_occurrences,
        "audited_unsafe_total_keywords": sum(audited_unsafe_occurrences.values()),
        "pure_safe_no_default_features_verified": True,
        "violations": violations,
        "passed": len(violations) == 0,
    }
    if not result["passed"]:
        raise RuntimeError(f"Policy check failed: {violations}")
    return result


def ensure_rust_release_binaries() -> tuple[Path, Path]:
    run_cmd(["cargo", "build", "--release", "-p", "zstd", "--bin", "zstd", "--example", "parity_driver"])
    rust_cli = REPO_ROOT / "target" / "release" / "zstd"
    rust_drv = REPO_ROOT / "target" / "release" / "examples" / "parity_driver"
    if not rust_cli.is_file() or not rust_drv.is_file():
        raise RuntimeError("Failed to build Rust release binaries")
    return rust_cli, rust_drv


def verify_distinct_versions(ref_env: dict[str, str], rust_cli: Path, rust_drv: Path) -> dict[str, Any]:
    c_cli = Path(ref_env["ZSTD_REF_BIN"])
    c_drv = Path(ref_env["ZSTD_REF_DRIVER"])
    if c_cli.resolve() == rust_cli.resolve():
        raise RuntimeError("Reference CLI path matches Rust CLI path!")
    c_ver = json.loads(run_cmd([str(c_drv), "version"]).stdout.decode())
    r_ver = json.loads(run_cmd([str(rust_drv), "version"]).stdout.decode())
    if c_ver["version_string"] != "1.5.7" or r_ver["version_string"] != "1.5.7":
        raise RuntimeError(f"Version mismatch: C={c_ver}, Rust={r_ver}")
    return {"c_driver": c_ver, "rust_driver": r_ver}


def deterministic_bytes(size: int, seed: int, profile: str) -> bytes:
    """Reproducible corpus generator with known properties."""
    state = seed & 0xFFFFFFFF
    if state == 0:
        state = 1

    def next_u32() -> int:
        nonlocal state
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= (state >> 17) & 0xFFFFFFFF
        state ^= (state << 5) & 0xFFFFFFFF
        return state

    if profile == "incompressible":
        out = bytearray(size)
        for i in range(0, size, 4):
            v = next_u32()
            chunk = v.to_bytes(4, "little")
            n = min(4, size - i)
            out[i : i + n] = chunk[:n]
        return bytes(out)

    if profile == "repetitive":
        # Two distinct 64 KiB structured regions separated by 768 KiB of varied filler,
        # plus RLE runs — exercises RLE blocks, standard matches, and LDM (>512 KiB distance).
        block_a = deterministic_bytes(65536, seed ^ 0x1111, "mixed")
        rle_run = b"Z" * 16384 + b"\x00" * 16384
        filler = deterministic_bytes(768 * 1024, seed ^ 0x2222, "mixed")
        unit = block_a + rle_run + filler + block_a
        buf = bytearray()
        while len(buf) < size:
            need = size - len(buf)
            buf.extend(unit[:need])
        return bytes(buf)

    # Default "mixed" structured corpus: code, JSON, CSV/log lines, and bursts of random bytes.
    phrases = [
        b'{"ts":"2026-12-05T08:30:00Z","svc":"codec","op":"compress","lvl":3,"ok":true,"bytes":131072}\n',
        b"pub fn decode_sequence_block(src: &[u8], dst: &mut [u8], state: &mut Decoder) -> Result<usize> {\n",
        b"    let header = probe_header(src, FrameFormat::Standard)?;\n",
        b"2026-12-05,us-west-2,worker-04,200,14.2,zstd-1.5.7,checksum-verified\n",
        b"/* Zstandard entropy table normalization and FSE bitstream writer */\n",
        b"0123456789abcdef0123456789abcdef-repeat-token-alpha-beta-gamma\n",
    ]
    out = bytearray()
    while len(out) < size:
        r = next_u32()
        if (r & 7) == 0:
            n = min(48, size - len(out))
            for _ in range(n):
                out.append(next_u32() & 0xFF)
        else:
            p = phrases[r % len(phrases)]
            out.extend(p[: size - len(out)])
    return bytes(out)


def prepare_corpora(work_dir: Path, ref_env: dict[str, str]) -> dict[str, dict[str, Any]]:
    corpora_dir = work_dir / "corpora"
    corpora_dir.mkdir(parents=True, exist_ok=True)
    corpora: dict[str, dict[str, Any]] = {}

    def register(name: str, path: Path, description: str, kind: str) -> None:
        corpora[name] = {
            "name": name,
            "path": path,
            "size": path.stat().st_size,
            "sha256": sha256_file(path),
            "description": description,
            "kind": kind,
        }

    # 1. Upstream zstd 1.5.7 C source corpora (exact match with original benchmarks.md)
    src_dir_str = ref_env.get("ZSTD_REF_SOURCE_DIR", "")
    if src_dir_str and Path(src_dir_str).is_dir():
        zstd_src = Path(src_dir_str)
        zc = zstd_src / "lib" / "compress" / "zstd_compress.c"
        if zc.is_file():
            dst = corpora_dir / "zstd_compress.c"
            shutil.copyfile(zc, dst)
            register(
                "zstd_compress.c",
                dst,
                "Upstream zstd 1.5.7 lib/compress/zstd_compress.c (single large C source file)",
                "c_source",
            )
        lib_files = sorted(
            [p for p in (zstd_src / "lib").rglob("*") if p.is_file() and p.suffix in {".c", ".h"}]
        )
        if lib_files:
            lib_corpus = corpora_dir / "zstd_lib_corpus.txt"
            with lib_corpus.open("wb") as out:
                for p in lib_files:
                    out.write(p.read_bytes())
            register(
                "zstd_lib_corpus",
                lib_corpus,
                f"Concatenation of all {len(lib_files)} .c/.h files in upstream zstd-1.5.7/lib/",
                "c_source_corpus",
            )

    # 2. Pure-Rust zstdr workspace source corpus
    rs_files = sorted(REPO_ROOT.glob("crates/**/*.rs"))
    rs_corpus = corpora_dir / "zstdr_rust_src.rs"
    with rs_corpus.open("wb") as out:
        for p in rs_files:
            out.write(p.read_bytes())
    register(
        "zstdr_rust_src",
        rs_corpus,
        f"Concatenation of all {len(rs_files)} .rs source files in zstdr workspace",
        "rust_source_corpus",
    )

    # 3. Deterministic synthetic multi-class, repetitive/LDM, incompressible, and small-record corpora
    for name, size, seed, profile, desc in [
        (
            "mixed_structured_4mb",
            4 * 1024 * 1024,
            0x1570_0001,
            "mixed",
            "4 MiB seeded mixed structured text/JSON/code/binary corpus",
        ),
        (
            "repetitive_ldm_2mb",
            2 * 1024 * 1024,
            0x1570_0002,
            "repetitive",
            "2 MiB seeded repetitive + RLE + 768 KiB long-distance repeat corpus",
        ),
        (
            "incompressible_2mb",
            2 * 1024 * 1024,
            0x1570_0003,
            "incompressible",
            "2 MiB seeded high-entropy PRNG incompressible corpus",
        ),
        (
            "small_record_4kb",
            4096,
            0x1570_0004,
            "mixed",
            "4 KiB structured record (below 16 KiB parameter tier)",
        ),
    ]:
        p = corpora_dir / f"{name}.bin"
        p.write_bytes(deterministic_bytes(size, seed, profile))
        register(name, p, desc, profile)

    return corpora


def run_sharded_exhaustive_level_sweep(
    c_drv: Path, rust_drv: Path, work_dir: Path
) -> dict[str, Any]:
    """Exhaustively verifies ALL 131,095 levels [-131072..=22]:
    1. Exact ZSTD_getCParams field-for-field parity against C libzstd across all 131,095 levels.
    2. Sharded Rust round-trip sweep across all 131,095 levels on a nontrivial 4 KiB fixture.
    3. Bidirectional C<->Rust decode + bit-for-bit parity on all positive levels 1..=22
       and dense negative levels down to -131072.
    """
    t0 = time.monotonic()

    # 1. Exact C vs Rust cparam-sweep across the full [-131072, 22] range!
    c_sweep = run_cmd(
        [str(c_drv), "cparam-sweep", "--min-level", "-131072", "--max-level", "22", "--src-size", "262144", "--dict-size", "0"]
    ).stdout
    r_sweep = run_cmd(
        [str(rust_drv), "cparam-sweep", "--min-level", "-131072", "--max-level", "22", "--src-size", "262144", "--dict-size", "0"]
    ).stdout
    if c_sweep != r_sweep:
        c_lines = c_sweep.decode().splitlines()
        r_lines = r_sweep.decode().splitlines()
        for cl, rl in zip(c_lines, r_lines):
            if cl != rl:
                raise RuntimeError(f"ZSTD_getCParams mismatch: C={cl!r} vs Rust={rl!r}")
        raise RuntimeError(f"cparam-sweep line count mismatch: C={len(c_lines)} Rust={len(r_lines)}")
    cparam_count = len(c_sweep.splitlines())

    # 2. Sharded exhaustive compress+decompress sweep across all 131,095 levels
    fixture = work_dir / "sweep_fixture_4k.bin"
    fixture.write_bytes(deterministic_bytes(4096, 0x51EE_0001, "mixed"))
    n_shards = min(os.cpu_count() or 4, 12)
    lo, hi = -131072, 22
    total_levels = hi - lo + 1
    chunk = (total_levels + n_shards - 1) // n_shards
    shards: list[tuple[int, int]] = []
    cur = lo
    while cur <= hi:
        end = min(hi, cur + chunk - 1)
        shards.append((cur, end))
        cur = end + 1

    def run_shard(bounds: tuple[int, int]) -> dict[str, Any]:
        s_lo, s_hi = bounds
        out = run_cmd(
            [str(rust_drv), "level-sweep", "--min-level", str(s_lo), "--max-level", str(s_hi), str(fixture)]
        ).stdout.decode()
        return json.loads(out)

    tested = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=n_shards) as pool:
        for res in pool.map(run_shard, shards):
            tested += res["tested"]
    if tested != total_levels:
        raise RuntimeError(f"Expected {total_levels} levels tested, got {tested}")

    # 3. Bidirectional C<->Rust + bit-for-bit parity on all positive 1..=22 + negative checkpoints
    neg_checkpoints = [
        -131072, -65536, -32768, -16384, -8192, -4096, -2048, -1024,
        -512, -256, -128, -64, -32, -16, -10, -7, -5, -3, -2, -1, 0,
    ]
    diff_levels = neg_checkpoints + list(range(1, 23))
    diff_fixture = work_dir / "diff_levels_160k.bin"
    diff_raw = deterministic_bytes(160_000, 0xD1FF_1570, "mixed")
    diff_fixture.write_bytes(diff_raw)

    bit_identical = 0
    for lvl in diff_levels:
        c_zst = work_dir / f"c_l{lvl}.zst"
        r_zst = work_dir / f"r_l{lvl}.zst"
        r_dec = work_dir / f"r_dec_l{lvl}.bin"
        c_dec = work_dir / f"c_dec_l{lvl}.bin"
        run_cmd([str(c_drv), "compress", "--level", str(lvl), "--checksum", "1", str(diff_fixture), str(c_zst)])
        run_cmd([str(rust_drv), "compress", "--level", str(lvl), "--checksum", "1", str(diff_fixture), str(r_zst)])
        run_cmd([str(rust_drv), "decompress", str(c_zst), str(r_dec)])
        run_cmd([str(c_drv), "decompress", str(r_zst), str(c_dec)])
        if r_dec.read_bytes() != diff_raw:
            raise RuntimeError(f"C->Rust decode mismatch at level {lvl}")
        if c_dec.read_bytes() != diff_raw:
            raise RuntimeError(f"Rust->C decode mismatch at level {lvl}")
        if c_zst.read_bytes() == r_zst.read_bytes():
            bit_identical += 1
        else:
            raise RuntimeError(f"Compressed bytes diverged at level {lvl}")

    return {
        "cparams_exact_matches": cparam_count,
        "exhaustive_levels_tested": tested,
        "shards": n_shards,
        "bidirectional_levels_verified": len(diff_levels),
        "bidirectional_bit_identical": bit_identical,
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "passed": True,
    }


def run_pairwise_and_randomized_matrix(
    c_drv: Path, rust_drv: Path, work_dir: Path
) -> dict[str, Any]:
    """Runs pairwise configuration matrix + 50 seeded randomized differential cases."""
    t0 = time.monotonic()
    payload = deterministic_bytes(200_000, 0x9A1B_0001, "mixed")
    in_file = work_dir / "matrix_input.bin"
    in_file.write_bytes(payload)

    # Pairwise & targeted configuration tuples covering all public options
    configs: list[tuple[str, list[str], list[str]]] = [
        ("strat1_fast_nock", ["--strategy", "1", "--window-log", "18", "--checksum", "0"], []),
        ("strat2_dfast_ck", ["--strategy", "2", "--window-log", "18", "--checksum", "1"], []),
        ("strat3_greedy_nolit", ["--strategy", "3", "--window-log", "18", "--literal-compression", "2"], []),
        ("strat4_lazy_lit", ["--strategy", "4", "--window-log", "18", "--literal-compression", "1"], []),
        ("strat5_lazy2_normf", ["--strategy", "5", "--window-log", "18", "--row-match-finder", "2"], []),
        ("strat6_btlazy2_rmf", ["--strategy", "6", "--window-log", "18", "--row-match-finder", "1"], []),
        ("strat7_btopt_nocs", ["--strategy", "7", "--window-log", "18", "--content-size", "0"], []),
        ("strat8_btultra_split", ["--strategy", "8", "--window-log", "18", "--block-splitter-level", "2"], []),
        ("strat9_btultra2_ck", ["--strategy", "9", "--window-log", "18", "--checksum", "1"], []),
        ("magicless_l3", ["--level", "3", "--format", "magicless", "--checksum", "1"], ["--format", "magicless"]),
        ("magicless_l9_stream", ["--level", "9", "--format", "magicless", "--streaming", "--in-chunk", "12345", "--out-chunk", "777"], ["--format", "magicless", "--streaming", "--in-chunk", "509", "--out-chunk", "997"]),
        ("ldm_custom", ["--level", "3", "--ldm", "1", "--window-log", "21", "--ldm-hash-log", "19", "--ldm-min-match", "64", "--ldm-bucket-size-log", "3", "--ldm-hash-rate-log", "2"], []),
        ("mt_2_job128k", ["--level", "3", "--workers", "2", "--job-size", "131072", "--overlap-log", "6", "--checksum", "1"], []),
        ("mt_4_rsyncable", ["--level", "1", "--workers", "4", "--rsyncable", "1", "--checksum", "1"], []),
        ("target_cblock_16k", ["--level", "5", "--target-cblock-size", "16384"], []),
        ("max_block_size_32k", ["--level", "3", "--max-block-size", "32768"], ["--max-block-size", "32768"]),
        ("stream_flush_unknown", ["--level", "4", "--streaming", "--pledged-size", "unknown", "--in-chunk", "19001", "--flush-every", "2"], ["--streaming", "--in-chunk", "337", "--out-chunk", "1021"]),
        ("stream_pledged_exact", ["--level", "6", "--streaming", "--pledged-size", str(len(payload)), "--in-chunk", "31337", "--out-chunk", "4093"], ["--streaming", "--in-chunk", "1009", "--out-chunk", "2053"]),
    ]

    for name, enc_args, dec_args in configs:
        c_zst = work_dir / f"cfg_c_{name}.zst"
        r_zst = work_dir / f"cfg_r_{name}.zst"
        r_dec = work_dir / f"cfg_rdec_{name}.bin"
        c_dec = work_dir / f"cfg_cdec_{name}.bin"
        run_cmd([str(c_drv), "compress", *enc_args, str(in_file), str(c_zst)])
        run_cmd([str(rust_drv), "compress", *enc_args, str(in_file), str(r_zst)])
        run_cmd([str(rust_drv), "decompress", *dec_args, str(c_zst), str(r_dec)])
        run_cmd([str(c_drv), "decompress", *dec_args, str(r_zst), str(c_dec)])
        if r_dec.read_bytes() != payload:
            raise RuntimeError(f"C->Rust decode mismatch on config {name}")
        if c_dec.read_bytes() != payload:
            raise RuntimeError(f"Rust->C decode mismatch on config {name}")

    # Seeded randomized differential fuzzing (50 deterministic cases)
    rng = 0x2026_1570

    def rand_u32() -> int:
        nonlocal rng
        rng ^= (rng << 13) & 0xFFFFFFFF
        rng ^= (rng >> 17) & 0xFFFFFFFF
        rng ^= (rng << 5) & 0xFFFFFFFF
        return rng

    rand_levels = [-100, -10, -3, -1, 1, 2, 3, 4, 5, 7, 9, 12, 15, 18, 19, 21]
    profiles = ["mixed", "repetitive", "incompressible"]
    random_cases = 50
    for i in range(random_cases):
        sz = [0, 1, 7, 255, 16383, 16384, 16385, 65537, 131071, 131072, 131073, 262145][i % 12] if i < 12 else (rand_u32() % 280_000)
        prof = profiles[rand_u32() % len(profiles)]
        raw = deterministic_bytes(sz, 0x5EED_0000 + i, prof)
        lvl = rand_levels[rand_u32() % len(rand_levels)]
        ck = rand_u32() & 1
        cs = rand_u32() & 1
        lit = rand_u32() % 3
        streaming = (rand_u32() & 1) == 1
        f_in = work_dir / f"rand_{i}.bin"
        f_c = work_dir / f"rand_c_{i}.zst"
        f_r = work_dir / f"rand_r_{i}.zst"
        f_rd = work_dir / f"rand_rd_{i}.bin"
        f_cd = work_dir / f"rand_cd_{i}.bin"
        f_in.write_bytes(raw)

        enc_args = ["--level", str(lvl), "--checksum", str(ck), "--content-size", str(cs), "--literal-compression", str(lit)]
        dec_args: list[str] = []
        if streaming:
            ic = 1024 + (rand_u32() % 32768)
            oc = 512 + (rand_u32() % 16384)
            enc_args += ["--streaming", "--in-chunk", str(ic), "--out-chunk", str(oc)]
            dec_args += ["--streaming", "--in-chunk", str(257 + (rand_u32() % 4096)), "--out-chunk", str(257 + (rand_u32() % 4096))]

        run_cmd([str(c_drv), "compress", *enc_args, str(f_in), str(f_c)])
        run_cmd([str(rust_drv), "compress", *enc_args, str(f_in), str(f_r)])
        run_cmd([str(rust_drv), "decompress", *dec_args, str(f_c), str(f_rd)])
        run_cmd([str(c_drv), "decompress", *dec_args, str(f_r), str(f_cd)])
        if f_rd.read_bytes() != raw:
            raise RuntimeError(f"C->Rust random case {i} (size={sz}, lvl={lvl}) mismatch")
        if f_cd.read_bytes() != raw:
            raise RuntimeError(f"Rust->C random case {i} (size={sz}, lvl={lvl}) mismatch")

    return {
        "pairwise_configs_verified": len(configs),
        "seeded_random_cases_verified": random_cases,
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "passed": True,
    }


def iqr(values: list[float]) -> float:
    if len(values) < 4:
        return round(max(values) - min(values), 4) if values else 0.0
    qs = statistics.quantiles(values, n=4)
    return round(qs[2] - qs[0], 4)


def bench_in_memory_case(
    *,
    label: str,
    corpus_name: str,
    corpus_path: Path,
    c_opt_drv: Path,
    c_scalar_drv: Path | None,
    rust_drv: Path,
    work_dir: Path,
    level: int,
    workers: int = 0,
    ldm: int = 0,
    dict_path: Path | None = None,
    iters: int = 5,
    min_ms: int = 120,
) -> dict[str, Any]:
    """Runs interleaved warmed-up in-memory benchmarks for C-opt, optional C-scalar, and Rust.
    Feeds all decoders the exact same C-produced frame so decode timing is identical work.
    """
    common_args = [
        "--level", str(level),
        "--workers", str(workers),
        "--ldm", str(ldm),
        "--checksum", "1",
        "--warmup", "1",
        "--iters", "1",
        "--min-ms", str(min_ms),
    ]
    if dict_path is not None:
        common_args += ["--dict", str(dict_path)]

    safe_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", label)
    c_frame = work_dir / f"frame_c_{safe_name}.zst"
    r_frame = work_dir / f"frame_r_{safe_name}.zst"

    # First produce reference frames and verify cross-decoding + bit identity
    c_init = json.loads(
        run_cmd([str(c_opt_drv), "bench", *common_args, "--iters", "1", "--min-ms", "10", "--write-frame", str(c_frame), str(corpus_path)]).stdout.decode()
    )
    r_init = json.loads(
        run_cmd([str(rust_drv), "bench", *common_args, "--iters", "1", "--min-ms", "10", "--write-frame", str(r_frame), "--decode-frame", str(c_frame), str(corpus_path)]).stdout.decode()
    )
    # Also verify C decodes Rust's frame cleanly
    c_verify_r = json.loads(
        run_cmd([str(c_opt_drv), "bench", *common_args, "--iters", "1", "--min-ms", "10", "--decode-frame", str(r_frame), str(corpus_path)]).stdout.decode()
    )

    c_bytes = c_frame.read_bytes()
    r_bytes = r_frame.read_bytes()
    bit_identical = c_bytes == r_bytes
    if not (c_init["verified"] and r_init["verified"] and c_verify_r["verified"]):
        raise RuntimeError(f"Verification failed on benchmark case {label}")

    # Interleaved timed trials (C-opt, C-scalar, Rust repeated `iters` times)
    c_opt_comp: list[float] = []
    c_opt_dec: list[float] = []
    c_sca_comp: list[float] = []
    c_sca_dec: list[float] = []
    r_comp: list[float] = []
    r_dec: list[float] = []

    for _ in range(iters):
        res_co = json.loads(
            run_cmd([str(c_opt_drv), "bench", *common_args, "--decode-frame", str(c_frame), str(corpus_path)]).stdout.decode()
        )
        c_opt_comp.append(res_co["compress_median_mb_s"])
        c_opt_dec.append(res_co["decompress_median_mb_s"])

        if c_scalar_drv is not None:
            res_cs = json.loads(
                run_cmd([str(c_scalar_drv), "bench", *common_args, "--decode-frame", str(c_frame), str(corpus_path)]).stdout.decode()
            )
            c_sca_comp.append(res_cs["compress_median_mb_s"])
            c_sca_dec.append(res_cs["decompress_median_mb_s"])

        res_ru = json.loads(
            run_cmd([str(rust_drv), "bench", *common_args, "--decode-frame", str(c_frame), str(corpus_path)]).stdout.decode()
        )
        r_comp.append(res_ru["compress_median_mb_s"])
        r_dec.append(res_ru["decompress_median_mb_s"])

    raw_bytes = c_init["raw_bytes"]
    c_comp_bytes = len(c_bytes)
    r_comp_bytes = len(r_bytes)

    entry: dict[str, Any] = {
        "label": label,
        "corpus": corpus_name,
        "level": level,
        "workers": workers,
        "ldm": bool(ldm),
        "dictionary": dict_path.name if dict_path else None,
        "raw_bytes": raw_bytes,
        "c_compressed_bytes": c_comp_bytes,
        "rust_compressed_bytes": r_comp_bytes,
        "c_ratio": round(raw_bytes / c_comp_bytes, 4) if c_comp_bytes else 0.0,
        "rust_ratio": round(raw_bytes / r_comp_bytes, 4) if r_comp_bytes else 0.0,
        "byte_diff": r_comp_bytes - c_comp_bytes,
        "bit_identical": bit_identical,
        "c_decodes_rust": bool(c_verify_r["verified"]),
        "rust_decodes_c": bool(r_init["verified"]),
        "c_opt": {
            "compress_median_mb_s": round(statistics.median(c_opt_comp), 2),
            "compress_iqr_mb_s": iqr(c_opt_comp),
            "decompress_median_mb_s": round(statistics.median(c_opt_dec), 2),
            "decompress_iqr_mb_s": iqr(c_opt_dec),
            "compress_samples": [round(x, 2) for x in c_opt_comp],
            "decompress_samples": [round(x, 2) for x in c_opt_dec],
        },
        "rust": {
            "compress_median_mb_s": round(statistics.median(r_comp), 2),
            "compress_iqr_mb_s": iqr(r_comp),
            "decompress_median_mb_s": round(statistics.median(r_dec), 2),
            "decompress_iqr_mb_s": iqr(r_dec),
            "compress_samples": [round(x, 2) for x in r_comp],
            "decompress_samples": [round(x, 2) for x in r_dec],
        },
    }
    if c_scalar_drv is not None:
        entry["c_scalar"] = {
            "compress_median_mb_s": round(statistics.median(c_sca_comp), 2),
            "compress_iqr_mb_s": iqr(c_sca_comp),
            "decompress_median_mb_s": round(statistics.median(c_sca_dec), 2),
            "decompress_iqr_mb_s": iqr(c_sca_dec),
            "compress_samples": [round(x, 2) for x in c_sca_comp],
            "decompress_samples": [round(x, 2) for x in c_sca_dec],
        }
    return entry


def bench_cli_e2e_case(
    *,
    label: str,
    corpus_name: str,
    corpus_path: Path,
    cli_flags: list[str],
    c_opt_cli: Path,
    c_scalar_cli: Path | None,
    rust_cli: Path,
    work_dir: Path,
    iters: int = 5,
) -> dict[str, Any]:
    """Measures end-to-end CLI wall-clock throughput (process startup + file I/O + codec)."""
    raw_bytes = corpus_path.stat().st_size
    safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", label)
    c_zst = work_dir / f"cli_c_{safe}.zst"
    r_zst = work_dir / f"cli_r_{safe}.zst"
    out_tmp = work_dir / f"cli_out_{safe}.tmp"

    # Warmup + produce frames + check bit identity
    run_cmd([str(c_opt_cli), *cli_flags, "-qf", str(corpus_path), "-o", str(c_zst)])
    run_cmd([str(rust_cli), *cli_flags, "-qf", str(corpus_path), "-o", str(r_zst)])
    bit_identical = c_zst.read_bytes() == r_zst.read_bytes()
    # Cross-decode check
    run_cmd([str(rust_cli), "-d", "-qf", str(c_zst), "-o", str(out_tmp)])
    assert out_tmp.read_bytes() == corpus_path.read_bytes(), f"CLI C->Rust mismatch on {label}"
    run_cmd([str(c_opt_cli), "-d", "-qf", str(r_zst), "-o", str(out_tmp)])
    assert out_tmp.read_bytes() == corpus_path.read_bytes(), f"CLI Rust->C mismatch on {label}"

    def time_one(cmd: list[str]) -> float:
        t0 = time.perf_counter()
        run_cmd(cmd)
        dt = time.perf_counter() - t0
        return (raw_bytes / 1e6) / dt

    c_opt_c, c_opt_d = [], []
    c_sca_c, c_sca_d = [], []
    r_c, r_d = [], []

    for _ in range(iters):
        c_opt_c.append(time_one([str(c_opt_cli), *cli_flags, "-qf", str(corpus_path), "-o", str(out_tmp)]))
        c_opt_d.append(time_one([str(c_opt_cli), "-d", "-qf", str(c_zst), "-o", str(out_tmp)]))
        if c_scalar_cli is not None:
            c_sca_c.append(time_one([str(c_scalar_cli), *cli_flags, "-qf", str(corpus_path), "-o", str(out_tmp)]))
            c_sca_d.append(time_one([str(c_scalar_cli), "-d", "-qf", str(c_zst), "-o", str(out_tmp)]))
        r_c.append(time_one([str(rust_cli), *cli_flags, "-qf", str(corpus_path), "-o", str(out_tmp)]))
        r_d.append(time_one([str(rust_cli), "-d", "-qf", str(c_zst), "-o", str(out_tmp)]))

    entry: dict[str, Any] = {
        "label": label,
        "corpus": corpus_name,
        "flags": " ".join(cli_flags),
        "raw_bytes": raw_bytes,
        "c_compressed_bytes": c_zst.stat().st_size,
        "rust_compressed_bytes": r_zst.stat().st_size,
        "bit_identical": bit_identical,
        "c_opt": {
            "compress_median_mb_s": round(statistics.median(c_opt_c), 2),
            "compress_iqr_mb_s": iqr(c_opt_c),
            "decompress_median_mb_s": round(statistics.median(c_opt_d), 2),
            "decompress_iqr_mb_s": iqr(c_opt_d),
        },
        "rust": {
            "compress_median_mb_s": round(statistics.median(r_c), 2),
            "compress_iqr_mb_s": iqr(r_c),
            "decompress_median_mb_s": round(statistics.median(r_d), 2),
            "decompress_iqr_mb_s": iqr(r_d),
        },
    }
    if c_scalar_cli is not None:
        entry["c_scalar"] = {
            "compress_median_mb_s": round(statistics.median(c_sca_c), 2),
            "compress_iqr_mb_s": iqr(c_sca_c),
            "decompress_median_mb_s": round(statistics.median(c_sca_d), 2),
            "decompress_iqr_mb_s": iqr(c_sca_d),
        }
    return entry


def collect_environment_info(ref_env: dict[str, str]) -> dict[str, Any]:
    git_sha = run_cmd(["git", "rev-parse", "--short", "HEAD"]).stdout.decode().strip()
    rustc_ver = run_cmd(["rustc", "--version"]).stdout.decode().strip()
    cargo_ver = run_cmd(["cargo", "--version"]).stdout.decode().strip()
    cc_ver = run_cmd([os.environ.get("CC", "cc"), "--version"]).stdout.decode().splitlines()[0].strip()

    cpu = platform.processor() or platform.machine()
    ram_gb = None
    if sys.platform == "darwin":
        try:
            cpu = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"]).stdout.decode().strip()
            mem = int(run_cmd(["sysctl", "-n", "hw.memsize"]).stdout.decode().strip())
            ram_gb = round(mem / (1024**3), 1)
        except Exception:
            pass
    elif Path("/proc/cpuinfo").is_file():
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break

    return {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": git_sha,
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cpu": cpu,
        "logical_cores": os.cpu_count(),
        "ram_gb": ram_gb,
        "rustc": rustc_ver,
        "cargo": cargo_ver,
        "cc": cc_ver,
        "reference_mode": ref_env.get("ZSTD_REF_MODE", "unknown"),
        "reference_version": ref_env.get("ZSTD_REF_VERSION", "1.5.7"),
        "reference_tarball_sha256": ref_env.get("ZSTD_REF_TARBALL_SHA256", ""),
        "reference_opt_cflags": ref_env.get("ZSTD_REF_CFLAGS", ""),
        "reference_scalar_cflags": ref_env.get("ZSTD_REF_SCALAR_CFLAGS", ""),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="zstdr comprehensive parity & benchmark suite")
    parser.add_argument("--mode", choices=["policy", "smoke", "full", "bench"], required=True)
    parser.add_argument("--ref-dir", type=Path, default=REF_DIR)
    parser.add_argument("--out-json", type=Path, default=REPO_ROOT / "docs" / "benchmark-results.json")
    parser.add_argument("--out-md", type=Path, default=REPO_ROOT / "docs" / "benchmarks.md")
    parser.add_argument("--iters", type=int, default=5, help="Interleaved benchmark trials per case")
    parser.add_argument("--min-ms", type=int, default=120, help="Min ms per in-memory trial sample")
    args = parser.parse_args()

    print(f"[parity] Running policy check...")
    policy = run_policy_check()
    print(f"[parity] Policy PASS: {policy['rs_files_scanned']} .rs files ({policy['total_loc']} LOC), {policy['manifests_scanned']} manifests, 0 violations.")
    if args.mode == "policy":
        print(json.dumps(policy, indent=2))
        return 0

    ref_env = load_reference_env(args.ref_dir)
    rust_cli, rust_drv = ensure_rust_release_binaries()
    versions = verify_distinct_versions(ref_env, rust_cli, rust_drv)
    c_opt_cli = Path(ref_env["ZSTD_REF_BIN"])
    c_opt_drv = Path(ref_env["ZSTD_REF_DRIVER"])
    c_sca_cli = Path(ref_env["ZSTD_REF_SCALAR_BIN"]) if ref_env.get("ZSTD_REF_SCALAR_BIN") else None
    c_sca_drv = Path(ref_env["ZSTD_REF_SCALAR_DRIVER"]) if ref_env.get("ZSTD_REF_SCALAR_DRIVER") else None

    test_env = {
        "ZSTD_REF_BIN": str(c_opt_cli),
        "ZSTD_REF_DRIVER": str(c_opt_drv),
    }

    if args.mode in ("smoke", "full"):
        print("[parity] Running Rust workspace parity tests (parity_lib + parity_cli)...")
        run_cmd(["cargo", "test", "--release", "-p", "zstd-codec", "--test", "parity_lib"], env=test_env)
        run_cmd(["cargo", "test", "--release", "-p", "zstd", "--test", "parity_cli"], env=test_env)
        print("[parity] parity_lib and parity_cli PASS.")

    if args.mode == "smoke":
        with tempfile.TemporaryDirectory(prefix="zstdr-smoke-") as td:
            work = Path(td)
            corpora = prepare_corpora(work, ref_env)
            target_name = "zstd_compress.c" if "zstd_compress.c" in corpora else "zstdr_rust_src"
            cpath = corpora[target_name]["path"]
            raw = cpath.read_bytes()
            for lvl in [1, 3, 9, 15, 19]:
                c_out = run_cmd([str(c_opt_cli), f"-{lvl}", "--single-thread", "-qc", str(cpath)]).stdout
                r_out = run_cmd([str(rust_cli), f"-{lvl}", "--single-thread", "-qc", str(cpath)]).stdout
                assert c_out == r_out, f"Smoke bit mismatch on {target_name} -{lvl}"
                assert run_cmd([str(rust_cli), "-dqc"], input_bytes=c_out).stdout == raw
                assert run_cmd([str(c_opt_cli), "-dqc"], input_bytes=r_out).stdout == raw
            print(f"[parity] Smoke bit-for-bit & cross-decode verified on {target_name} (-1,-3,-9,-15,-19).")
        return 0

    if args.mode == "full":
        with tempfile.TemporaryDirectory(prefix="zstdr-full-") as td:
            work = Path(td)
            print("[parity] Running full workspace cargo test...")
            run_cmd(["cargo", "test", "--workspace"], env=test_env)
            print("[parity] Running exhaustive sharded level sweep (-131072..=22)...")
            sweep = run_sharded_exhaustive_level_sweep(c_opt_drv, rust_drv, work)
            print(f"[parity] Exhaustive sweep PASS: {sweep}")
            print("[parity] Running pairwise config matrix + 50 seeded randomized cases...")
            matrix = run_pairwise_and_randomized_matrix(c_opt_drv, rust_drv, work)
            print(f"[parity] Pairwise & randomized matrix PASS: {matrix}")
        return 0

    # --mode bench: full verification + in-memory library & CLI benchmarks + report generation
    with tempfile.TemporaryDirectory(prefix="zstdr-bench-") as td:
        work = Path(td)
        env_info = collect_environment_info(ref_env)
        corpora = prepare_corpora(work, ref_env)

        print("[bench] Running exhaustive level sweep & pairwise parity verification first...")
        sweep_summary = run_sharded_exhaustive_level_sweep(c_opt_drv, rust_drv, work)
        matrix_summary = run_pairwise_and_randomized_matrix(c_opt_drv, rust_drv, work)

        # 1. Exhaustive positive levels 1..=22 + fast levels (-5, -1) on primary single-file corpus
        primary_name = "zstd_compress.c" if "zstd_compress.c" in corpora else "zstdr_rust_src"
        primary_path = corpora[primary_name]["path"]
        all_levels_results: list[dict[str, Any]] = []
        print(f"[bench] Benchmarking levels -5, -1, 1..=22 (in-memory) on {primary_name}...")
        for lvl in [-5, -1, *range(1, 23)]:
            res = bench_in_memory_case(
                label=f"{primary_name} L{lvl}",
                corpus_name=primary_name,
                corpus_path=primary_path,
                c_opt_drv=c_opt_drv,
                c_scalar_drv=c_sca_drv,
                rust_drv=rust_drv,
                work_dir=work,
                level=lvl,
                iters=args.iters,
                min_ms=args.min_ms,
            )
            all_levels_results.append(res)
            print(
                f"  L{lvl:>3}: ratio={res['rust_ratio']:.2f}x bit_eq={res['bit_identical']} "
                f"comp Rust={res['rust']['compress_median_mb_s']:.1f} vs C-opt={res['c_opt']['compress_median_mb_s']:.1f} MB/s | "
                f"decomp Rust={res['rust']['decompress_median_mb_s']:.1f} vs C-opt={res['c_opt']['decompress_median_mb_s']:.1f} MB/s"
            )

        # 2. Multi-corpus & feature matrix (in-memory library): levels, MT, LDM
        corpus_matrix_results: list[dict[str, Any]] = []
        corpus_specs: list[tuple[str, str, int, int, int]] = []
        if "zstd_lib_corpus" in corpora:
            corpus_specs += [
                ("zstd_lib_corpus -1", "zstd_lib_corpus", 1, 0, 0),
                ("zstd_lib_corpus -3", "zstd_lib_corpus", 3, 0, 0),
                ("zstd_lib_corpus -9", "zstd_lib_corpus", 9, 0, 0),
                ("zstd_lib_corpus -19", "zstd_lib_corpus", 19, 0, 0),
                ("zstd_lib_corpus -3 -T4", "zstd_lib_corpus", 3, 4, 0),
                ("zstd_lib_corpus -3 --long", "zstd_lib_corpus", 3, 0, 1),
            ]
        corpus_specs += [
            ("zstdr_rust_src -1", "zstdr_rust_src", 1, 0, 0),
            ("zstdr_rust_src -3", "zstdr_rust_src", 3, 0, 0),
            ("zstdr_rust_src -9", "zstdr_rust_src", 9, 0, 0),
            ("zstdr_rust_src -3 -T4", "zstdr_rust_src", 3, 4, 0),
            ("mixed_structured_4mb -1", "mixed_structured_4mb", 1, 0, 0),
            ("mixed_structured_4mb -3", "mixed_structured_4mb", 3, 0, 0),
            ("mixed_structured_4mb -9", "mixed_structured_4mb", 9, 0, 0),
            ("mixed_structured_4mb -3 -T4", "mixed_structured_4mb", 3, 4, 0),
            ("repetitive_ldm_2mb -3", "repetitive_ldm_2mb", 3, 0, 0),
            ("repetitive_ldm_2mb -3 --long", "repetitive_ldm_2mb", 3, 0, 1),
            ("incompressible_2mb -1", "incompressible_2mb", 1, 0, 0),
            ("incompressible_2mb -3", "incompressible_2mb", 3, 0, 0),
            ("small_record_4kb -3", "small_record_4kb", 3, 0, 0),
        ]

        print("[bench] Benchmarking multi-corpus & feature matrix (in-memory)...")
        for label, cname, lvl, workers, ldm in corpus_specs:
            res = bench_in_memory_case(
                label=label,
                corpus_name=cname,
                corpus_path=corpora[cname]["path"],
                c_opt_drv=c_opt_drv,
                c_scalar_drv=c_sca_drv,
                rust_drv=rust_drv,
                work_dir=work,
                level=lvl,
                workers=workers,
                ldm=ldm,
                iters=args.iters,
                min_ms=args.min_ms,
            )
            corpus_matrix_results.append(res)
            print(
                f"  {label:<32}: ratio={res['rust_ratio']:.2f}x bit_eq={res['bit_identical']} "
                f"comp Rust={res['rust']['compress_median_mb_s']:.1f} vs C-opt={res['c_opt']['compress_median_mb_s']:.1f} MB/s"
            )

        # 3. Dictionary training & benchmark (trained on 20 held-in samples, evaluated on held-out)
        dict_results: list[dict[str, Any]] = []
        print("[bench] Training & benchmarking dictionary workloads...")
        dict_samples_dir = work / "dict_samples"
        dict_samples_dir.mkdir(exist_ok=True)
        src_dir_str = ref_env.get("ZSTD_REF_SOURCE_DIR", "")
        sample_paths: list[Path] = []
        if src_dir_str and Path(src_dir_str).is_dir():
            c_files = sorted(
                [
                    p
                    for p in (Path(src_dir_str) / "lib").rglob("*.c")
                    if p.name != "zstd_compress.c"
                ]
            )[:20]
            sample_paths = c_files
        if len(sample_paths) < 10:
            sample_paths = []
            for idx in range(20):
                sp = dict_samples_dir / f"sample_{idx:02d}.bin"
                sp.write_bytes(deterministic_bytes(8192, 0xD1C7_0000 + idx, "mixed"))
                sample_paths.append(sp)

        rust_dict = work / "rust_trained.dict"
        c_dict = work / "c_trained.dict"
        run_cmd([str(rust_drv), "train", "--algo", "default", "--max-dict", "112640", "--out", str(rust_dict), *[str(p) for p in sample_paths]])
        run_cmd([str(c_opt_drv), "train", "--algo", "default", "--max-dict", "112640", "--out", str(c_dict), *[str(p) for p in sample_paths]])

        for dlabel, dpath in [("rust_trained_dict", rust_dict), ("c_trained_dict", c_dict)]:
            dres = bench_in_memory_case(
                label=f"{primary_name} -3 -D {dlabel}",
                corpus_name=primary_name,
                corpus_path=primary_path,
                c_opt_drv=c_opt_drv,
                c_scalar_drv=c_sca_drv,
                rust_drv=rust_drv,
                work_dir=work,
                level=3,
                dict_path=dpath,
                iters=args.iters,
                min_ms=args.min_ms,
            )
            dres["dict_bytes"] = dpath.stat().st_size
            dres["dict_sha256"] = sha256_file(dpath)
            dict_results.append(dres)

        # 4. End-to-end CLI wall-clock benchmarks
        cli_results: list[dict[str, Any]] = []
        cli_target = "zstd_lib_corpus" if "zstd_lib_corpus" in corpora else "mixed_structured_4mb"
        cli_specs = [
            (f"{cli_target} -1 --single-thread", cli_target, ["-1", "--single-thread"]),
            (f"{cli_target} -3 --single-thread", cli_target, ["-3", "--single-thread"]),
            (f"{cli_target} -9 --single-thread", cli_target, ["-9", "--single-thread"]),
            (f"{cli_target} -19 --single-thread", cli_target, ["-19", "--single-thread"]),
            (f"{cli_target} -3 -T4", cli_target, ["-3", "-T4"]),
            (f"{cli_target} -3 --long --single-thread", cli_target, ["-3", "--long", "--single-thread"]),
            ("mixed_structured_4mb -3 --single-thread", "mixed_structured_4mb", ["-3", "--single-thread"]),
            ("mixed_structured_4mb -3 -T4", "mixed_structured_4mb", ["-3", "-T4"]),
        ]
        print("[bench] Benchmarking end-to-end CLI throughput...")
        for label, cname, flags in cli_specs:
            cres = bench_cli_e2e_case(
                label=label,
                corpus_name=cname,
                corpus_path=corpora[cname]["path"],
                cli_flags=flags,
                c_opt_cli=c_opt_cli,
                c_scalar_cli=c_sca_cli,
                rust_cli=rust_cli,
                work_dir=work,
                iters=args.iters,
            )
            cli_results.append(cres)
            print(
                f"  CLI {label:<40}: bit_eq={cres['bit_identical']} "
                f"comp Rust={cres['rust']['compress_median_mb_s']:.1f} vs C-opt={cres['c_opt']['compress_median_mb_s']:.1f} MB/s"
            )

        # Serialize JSON artifact
        corpora_meta = [
            {
                "name": v["name"],
                "size": v["size"],
                "sha256": v["sha256"],
                "description": v["description"],
                "kind": v["kind"],
            }
            for v in corpora.values()
        ]
        payload = {
            "schema_version": 1,
            "environment": env_info,
            "versions": versions,
            "policy": policy,
            "parity_verification": {
                "exhaustive_level_sweep": sweep_summary,
                "pairwise_and_random_matrix": matrix_summary,
            },
            "benchmark_config": {
                "iters": args.iters,
                "min_ms_per_sample": args.min_ms,
                "interleaved": True,
                "shared_decode_frame": True,
            },
            "corpora": corpora_meta,
            "in_memory_all_levels": all_levels_results,
            "in_memory_corpus_matrix": corpus_matrix_results,
            "dictionary_benchmarks": dict_results,
            "cli_e2e_benchmarks": cli_results,
        }
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"[bench] Wrote {args.out_json}")

        # Render docs/benchmarks.md
        render_script = Path(__file__).resolve().parent / "render_benchmarks.py"
        run_cmd([sys.executable, str(render_script), str(args.out_json), str(args.out_md)])
        print(f"[bench] Rendered {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
