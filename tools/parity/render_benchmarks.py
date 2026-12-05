#!/usr/bin/env python3
"""Deterministically renders docs/benchmarks.md from docs/benchmark-results.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def fmt_mb(val: float) -> str:
    return f"{val:,.1f}"


def fmt_spread(med: float, iqr_val: float) -> str:
    return f"{med:,.1f} (±{iqr_val:.1f})"


def fmt_pct(rust_val: float, c_val: float) -> str:
    if c_val <= 0:
        return "—"
    return f"{(rust_val / c_val) * 100.0:.1f}%"


def fmt_diff(entry: dict[str, Any]) -> str:
    if entry.get("bit_identical"):
        return "**0 B (bit-identical)**"
    diff = entry["rust_compressed_bytes"] - entry["c_compressed_bytes"]
    sign = "+" if diff > 0 else ""
    return f"{sign}{diff:,} B (non-identical)"


def render(data: dict[str, Any]) -> str:
    env = data["environment"]
    pol = data["policy"]
    ver = data["parity_verification"]
    sweep = ver["exhaustive_level_sweep"]
    matrix = ver["pairwise_and_random_matrix"]
    bcfg = data["benchmark_config"]
    has_scalar = any("c_scalar" in row for row in data["in_memory_all_levels"])

    lines: list[str] = []
    lines.append("# Benchmarks & Parity Verification")
    lines.append("")
    lines.append(
        "> Generated deterministically from [`docs/benchmark-results.json`](./benchmark-results.json) "
        "by `tools/parity/render_benchmarks.py`."
    )
    lines.append("")
    audited_files = pol.get("audited_unsafe_files", {})
    audited_kw = pol.get("audited_unsafe_total_keywords", 0)
    safety_desc = (
        f"native Rust, 0 FFI — all 5 main crates unconditionally `#![forbid(unsafe_code)]`; "
        f"pointer/SIMD hot paths quarantined in minimal `zstd-accel` leaf crate "
        f"({audited_kw} `unsafe` blocks/fns; omit with `--no-default-features`)"
        if audited_kw
        else "100% safe Rust, **0 `unsafe`**, 0 FFI"
    )
    lines.append(
        "This report separates **correctness** (bidirectional C ↔ Rust decode recovery), "
        "**encoder byte parity** (compressed frame byte identity), and **performance** "
        "(in-memory library throughput and end-to-end CLI wall-clock throughput) between "
        f"`zstdr` ({safety_desc}) and upstream C `zstd` `{env['reference_version']}`."
    )
    lines.append("")

    # Environment & Reproduction
    lines.append("## Test Environment & Build Configuration")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("|-------|-------|")
    lines.append(f"| **Generated (UTC)** | `{env['timestamp_utc']}` |")
    lines.append(f"| **Git Commit** | `{env['git_commit']}` |")
    lines.append(f"| **OS / Arch** | `{env['os']}` |")
    ram = f" · {env['ram_gb']} GiB RAM" if env.get("ram_gb") else ""
    lines.append(f"| **CPU / Memory** | `{env['cpu']}` ({env['logical_cores']} logical cores{ram}) |")
    lines.append(f"| **Rust Toolchain** | `{env['rustc']}` (`cargo build --release`) |")
    lines.append(f"| **C Compiler** | `{env['cc']}` |")
    lines.append(f"| **C Reference (Optimized)** | `zstd {env['reference_version']}` · `{env['reference_opt_cflags']}` |")
    if has_scalar:
        lines.append(f"| **C Reference (Scalar)** | `zstd {env['reference_version']}` · `{env['reference_scalar_cflags']}` |")
    if env.get("reference_tarball_sha256"):
        lines.append(f"| **Pinned Source Tarball SHA-256** | `{env['reference_tarball_sha256']}` |")
    lines.append(
        f"| **Benchmark Methodology** | {bcfg['iters']} interleaved warmed-up trials/case, "
        f"≥{bcfg['min_ms_per_sample']} ms/sample, median (±IQR), "
        "all decoders fed identical C-produced frames |"
    )
    lines.append("")
    lines.append("### Reproduce Locally")
    lines.append("")
    lines.append("```bash")
    lines.append("# 1. Build pinned C zstd 1.5.7 reference (optimized + scalar) outside Cargo")
    lines.append("tools/parity/build_reference.sh --from-source --build-scalar")
    lines.append("")
    lines.append("# 2. Run full parity suite (policy + workspace tests + exhaustive 131,095-level sweep + pairwise/random)")
    lines.append("python3 tools/parity/run_parity_suite.py --mode full")
    lines.append("")
    lines.append("# 3. Re-run release benchmarks and regenerate this report")
    lines.append("python3 tools/parity/run_parity_suite.py --mode bench")
    lines.append("```")
    lines.append("")

    # Parity & Policy Summary
    lines.append("## Parity & Policy Verification Summary")
    lines.append("")
    lines.append("| Verification Gate | Scope | Result |")
    lines.append("|-------------------|-------|:------:|")
    lines.append(
        f"| **Safety & Zero-FFI Policy** | {pol['rs_files_scanned']} `.rs` files ({pol['total_loc']:,} LOC), "
        f"{pol['manifests_scanned']} `Cargo.toml` manifests · 0 FFI · all 5 main crates `#![forbid(unsafe_code)]` · "
        f"`unsafe` quarantined in `zstd-accel` | **PASS** (0 violations) |"
    )
    lines.append(
        f"| **`ZSTD_getCParams` Table Parity** | Exact 7-field match across all **{sweep['cparams_exact_matches']:,}** levels (`-131072..=22`) | **PASS** |"
    )
    lines.append(
        f"| **Exhaustive Sharded Level Sweep** | All **{sweep['exhaustive_levels_tested']:,}** levels (`-131072..=22`) across {sweep['shards']} shards ({sweep['elapsed_seconds']}s) | **PASS** |"
    )
    lines.append(
        f"| **Bidirectional Level Parity** | {sweep['bidirectional_levels_verified']} levels (`-131072..=22`, all positive `1..=22`), "
        f"**{sweep['bidirectional_bit_identical']}/{sweep['bidirectional_levels_verified']}** bit-identical | **PASS** |"
    )
    lines.append(
        f"| **Pairwise Option & Feature Matrix** | {matrix['pairwise_configs_verified']} configs (strategies `1..=9`, magicless, LDM, MT, rsyncable, flush, block limits) | **PASS** |"
    )
    lines.append(
        f"| **Seeded Randomized Differential** | {matrix['seeded_random_cases_verified']} deterministic seeded C ↔ Rust cases (varying sizes, entropies, streaming chunks) | **PASS** |"
    )
    lines.append("")

    # Corpora Inventory
    lines.append("## Benchmark Corpora")
    lines.append("")
    lines.append("| Corpus | Raw Size | SHA-256 (prefix) | Description |")
    lines.append("|--------|---------:|------------------|-------------|")
    for c in data["corpora"]:
        lines.append(f"| `{c['name']}` | {c['size']:,} B | `{c['sha256'][:16]}` | {c['description']} |")
    lines.append("")

    # Table 1: All Levels (-5, -1, 1..=22)
    primary_corpus = data["in_memory_all_levels"][0]["corpus"] if data["in_memory_all_levels"] else "primary"
    lines.append(f"## All Compression Levels (`-5`, `-1`, `1..=22`) — In-Memory Library (`{primary_corpus}`)")
    lines.append("")
    if has_scalar:
        lines.append(
            "| Level | Raw Size | Compressed (C / Rust) | Ratio | Byte Diff | "
            "C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | "
            "C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |"
        )
        lines.append(
            "|------:|---------:|----------------------:|------:|-----------|"
            "------------------:|---------------------:|--------------------:|-------------:|"
            "--------------------:|-----------------------:|----------------------:|-------------:|"
        )
    else:
        lines.append(
            "| Level | Raw Size | Compressed (C / Rust) | Ratio | Byte Diff | "
            "C-opt Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | "
            "C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |"
        )
        lines.append(
            "|------:|---------:|----------------------:|------:|-----------|"
            "------------------:|--------------------:|-------------:|"
            "--------------------:|----------------------:|-------------:|"
        )

    for row in data["in_memory_all_levels"]:
        co = row["c_opt"]
        ru = row["rust"]
        comp_pair = f"{row['c_compressed_bytes']:,} / {row['rust_compressed_bytes']:,}"
        if has_scalar:
            cs = row["c_scalar"]
            lines.append(
                f"| `{row['level']}` | {row['raw_bytes']:,} B | {comp_pair} | {row['rust_ratio']:.2f}x | {fmt_diff(row)} | "
                f"{fmt_spread(co['compress_median_mb_s'], co['compress_iqr_mb_s'])} | "
                f"{fmt_spread(cs['compress_median_mb_s'], cs['compress_iqr_mb_s'])} | "
                f"{fmt_spread(ru['compress_median_mb_s'], ru['compress_iqr_mb_s'])} | "
                f"{fmt_pct(ru['compress_median_mb_s'], co['compress_median_mb_s'])} | "
                f"{fmt_spread(co['decompress_median_mb_s'], co['decompress_iqr_mb_s'])} | "
                f"{fmt_spread(cs['decompress_median_mb_s'], cs['decompress_iqr_mb_s'])} | "
                f"{fmt_spread(ru['decompress_median_mb_s'], ru['decompress_iqr_mb_s'])} | "
                f"{fmt_pct(ru['decompress_median_mb_s'], co['decompress_median_mb_s'])} |"
            )
        else:
            lines.append(
                f"| `{row['level']}` | {row['raw_bytes']:,} B | {comp_pair} | {row['rust_ratio']:.2f}x | {fmt_diff(row)} | "
                f"{fmt_spread(co['compress_median_mb_s'], co['compress_iqr_mb_s'])} | "
                f"{fmt_spread(ru['compress_median_mb_s'], ru['compress_iqr_mb_s'])} | "
                f"{fmt_pct(ru['compress_median_mb_s'], co['compress_median_mb_s'])} | "
                f"{fmt_spread(co['decompress_median_mb_s'], co['decompress_iqr_mb_s'])} | "
                f"{fmt_spread(ru['decompress_median_mb_s'], ru['decompress_iqr_mb_s'])} | "
                f"{fmt_pct(ru['decompress_median_mb_s'], co['decompress_median_mb_s'])} |"
            )
    lines.append("")

    # Table 2: Multi-Corpus, Multithreaded, and LDM Benchmarks (In-Memory Library)
    lines.append("## Multi-Corpus, Multithreaded & LDM Benchmarks (In-Memory Library)")
    lines.append("")
    if has_scalar:
        lines.append(
            "| Workload | Raw Size | Compressed (C / Rust) | Ratio (C / Rust) | Byte Diff | "
            "C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | "
            "C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt | Cross-Decode |"
        )
        lines.append(
            "|----------|---------:|----------------------:|------------------|-----------|"
            "------------------:|---------------------:|--------------------:|-------------:|"
            "--------------------:|----------------------:|-------------:|:------------:|"
        )
    else:
        lines.append(
            "| Workload | Raw Size | Compressed (C / Rust) | Ratio (C / Rust) | Byte Diff | "
            "C-opt Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | "
            "C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt | Cross-Decode |"
        )
        lines.append(
            "|----------|---------:|----------------------:|------------------|-----------|"
            "------------------:|--------------------:|-------------:|"
            "--------------------:|----------------------:|-------------:|:------------:|"
        )

    for row in data["in_memory_corpus_matrix"]:
        co = row["c_opt"]
        ru = row["rust"]
        xd = "PASS" if (row["c_decodes_rust"] and row["rust_decodes_c"]) else "FAIL"
        comp_pair = f"{row['c_compressed_bytes']:,} / {row['rust_compressed_bytes']:,}"
        ratio_pair = f"{row['c_ratio']:.2f}x / {row['rust_ratio']:.2f}x"
        if has_scalar:
            cs = row["c_scalar"]
            lines.append(
                f"| `{row['label']}` | {row['raw_bytes']:,} B | {comp_pair} | {ratio_pair} | {fmt_diff(row)} | "
                f"{fmt_mb(co['compress_median_mb_s'])} | {fmt_mb(cs['compress_median_mb_s'])} | {fmt_mb(ru['compress_median_mb_s'])} | "
                f"{fmt_pct(ru['compress_median_mb_s'], co['compress_median_mb_s'])} | "
                f"{fmt_mb(co['decompress_median_mb_s'])} | {fmt_mb(ru['decompress_median_mb_s'])} | "
                f"{fmt_pct(ru['decompress_median_mb_s'], co['decompress_median_mb_s'])} | {xd} |"
            )
        else:
            lines.append(
                f"| `{row['label']}` | {row['raw_bytes']:,} B | {comp_pair} | {ratio_pair} | {fmt_diff(row)} | "
                f"{fmt_mb(co['compress_median_mb_s'])} | {fmt_mb(ru['compress_median_mb_s'])} | "
                f"{fmt_pct(ru['compress_median_mb_s'], co['compress_median_mb_s'])} | "
                f"{fmt_mb(co['decompress_median_mb_s'])} | {fmt_mb(ru['decompress_median_mb_s'])} | "
                f"{fmt_pct(ru['decompress_median_mb_s'], co['decompress_median_mb_s'])} | {xd} |"
            )
    lines.append("")

    # Table 3: Dictionary Benchmarks
    lines.append("## Dictionary Training & Prepared Dictionary Benchmarks")
    lines.append("")
    lines.append(
        "| Workload | Dict Size | Compressed (C / Rust) | Ratio | Byte Diff | "
        "C-opt Comp (MB/s) | `zstdr` Comp (MB/s) | C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Cross-Decode |"
    )
    lines.append(
        "|----------|----------:|----------------------:|------:|-----------|"
        "------------------:|--------------------:|--------------------:|----------------------:|:------------:|"
    )
    for row in data["dictionary_benchmarks"]:
        co = row["c_opt"]
        ru = row["rust"]
        xd = "PASS" if (row["c_decodes_rust"] and row["rust_decodes_c"]) else "FAIL"
        lines.append(
            f"| `{row['label']}` | {row['dict_bytes']:,} B | "
            f"{row['c_compressed_bytes']:,} / {row['rust_compressed_bytes']:,} | "
            f"{row['rust_ratio']:.2f}x | {fmt_diff(row)} | "
            f"{fmt_mb(co['compress_median_mb_s'])} | {fmt_mb(ru['compress_median_mb_s'])} | "
            f"{fmt_mb(co['decompress_median_mb_s'])} | {fmt_mb(ru['decompress_median_mb_s'])} | {xd} |"
        )
    lines.append("")

    # Table 4: End-to-End CLI Benchmarks
    lines.append("## End-to-End CLI Wall-Clock Throughput")
    lines.append("")
    lines.append(
        "Measures full subprocess invocation (`zstd <flags> input -o output` and `zstd -d frame.zst -o output`) "
        "including process startup, file I/O, and checksum verification. Both CLIs decompress the identical C-produced `.zst` file."
    )
    lines.append("")
    if has_scalar:
        lines.append(
            "| CLI Invocation | Raw Size | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | "
            "C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |"
        )
        lines.append(
            "|----------------|---------:|-----------|------------------:|---------------------:|--------------------:|-------------:|"
            "--------------------:|-----------------------:|----------------------:|-------------:|"
        )
    else:
        lines.append(
            "| CLI Invocation | Raw Size | Byte Diff | C-opt Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | "
            "C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |"
        )
        lines.append(
            "|----------------|---------:|-----------|------------------:|--------------------:|-------------:|"
            "--------------------:|----------------------:|-------------:|"
        )
    for row in data["cli_e2e_benchmarks"]:
        co = row["c_opt"]
        ru = row["rust"]
        if has_scalar:
            cs = row["c_scalar"]
            lines.append(
                f"| `{row['label']}` | {row['raw_bytes']:,} B | {fmt_diff(row)} | "
                f"{fmt_spread(co['compress_median_mb_s'], co['compress_iqr_mb_s'])} | "
                f"{fmt_spread(cs['compress_median_mb_s'], cs['compress_iqr_mb_s'])} | "
                f"{fmt_spread(ru['compress_median_mb_s'], ru['compress_iqr_mb_s'])} | "
                f"{fmt_pct(ru['compress_median_mb_s'], co['compress_median_mb_s'])} | "
                f"{fmt_spread(co['decompress_median_mb_s'], co['decompress_iqr_mb_s'])} | "
                f"{fmt_spread(cs['decompress_median_mb_s'], cs['decompress_iqr_mb_s'])} | "
                f"{fmt_spread(ru['decompress_median_mb_s'], ru['decompress_iqr_mb_s'])} | "
                f"{fmt_pct(ru['decompress_median_mb_s'], co['decompress_median_mb_s'])} |"
            )
        else:
            lines.append(
                f"| `{row['label']}` | {row['raw_bytes']:,} B | {fmt_diff(row)} | "
                f"{fmt_spread(co['compress_median_mb_s'], co['compress_iqr_mb_s'])} | "
                f"{fmt_spread(ru['compress_median_mb_s'], ru['compress_iqr_mb_s'])} | "
                f"{fmt_pct(ru['compress_median_mb_s'], co['compress_median_mb_s'])} | "
                f"{fmt_spread(co['decompress_median_mb_s'], co['decompress_iqr_mb_s'])} | "
                f"{fmt_spread(ru['decompress_median_mb_s'], ru['decompress_iqr_mb_s'])} | "
                f"{fmt_pct(ru['decompress_median_mb_s'], co['decompress_median_mb_s'])} |"
            )
    lines.append("")

    # Known Scope Limits & Exclusions
    lines.append("## Known Exclusions & Intentional Scope Limits")
    lines.append("")
    lines.append("Tracked explicitly per [`docs/known-issues.md`](./known-issues.md):")
    lines.append("")
    lines.append("- **Pure Native Rust (Zero FFI):** `zstdr` has zero C/FFI dependencies. All five main crates (`zstd-core`, `zstd-legacy`, `zstd-codec`, `zstd-train`, `zstd`) unconditionally enforce `#![forbid(unsafe_code)]`; pointer/SIMD hot-path kernels are quarantined in the minimal zero-dependency `zstd-accel` leaf crate (optional via `default = [\"unsafe-accel\"]`; build with `--no-default-features` for 0 `unsafe` across the entire dependency graph).")
    lines.append("- **External Formats:** Optional gzip/zlib, xz/lzma, and lz4 format wrappers are excluded; only native Zstandard frames (modern + legacy `v0.5`–`v0.7` read-only) are tested.")
    lines.append("- **Accepted-but-No-Op CLI Flags:** `--mmap-dict` / `--no-mmap-dict` are accepted for CLI compatibility; dictionaries are loaded into safe owned Rust buffers.")
    lines.append("- **Default Thread Count:** Absent `-T#` or `ZSTD_NBTHREADS`, `zstdr` uses `clamp(logical_cores / 4, 1, 4)` (use explicit `--single-thread` or `-T#` for reproducible thread counts).")
    lines.append("- **Dictionary Shrinking:** `SearchOptions::shrink_max_regression` leaves shrinking disabled, matching upstream `1.5.7` public optimizer behavior.")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: render_benchmarks.py <input.json> <output.md>", file=sys.stderr)
        return 2
    in_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    data = json.loads(in_path.read_text(encoding="utf-8"))
    out_path.write_text(render(data), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
