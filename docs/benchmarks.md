# Benchmarks & Compatibility Verification

This document records verified compression-ratio comparisons and C ↔ Rust interoperability results between the reference C `zstd` `1.5.7` binary and `zstdr` (pure safe Rust, **zero `unsafe` code**).

> **Note on throughput numbers:** Release-build throughput benchmarks (MB/s compression and decompression) will be added in a subsequent update.

---

## Compression Ratio & Bit-for-Bit Parity

Tested side-by-side against the reference C `zstd` `1.5.7` binary using real C source files from the upstream Zstandard repository:

- **`zstd_compress.c`**: `345,541` bytes (single large source file)
- **Full `lib/` corpus**: `3,185,399` bytes (concatenation of all 89 `.c`/`.h` files under `zstd-1.5.7/lib/`)

| Test Case | Raw Size | C `zstd` 1.5.7 | `zstdr` (Safe Rust) | Compression Ratio (C / Rust) | Compressed Byte Diff | C ← Rust Decode | Rust ← C Decode |
|-----------|---------:|---------------:|--------------------:|------------------------------|----------------------|:---------------:|:---------------:|
| `zstd_compress.c` `-1` *(fast)* | 345,541 B | 81,522 B | 81,522 B | 4.24x / 4.24x | **0 B (bit-identical)** | PASS | PASS |
| `zstd_compress.c` `-3` *(dfast)* | 345,541 B | 75,967 B | 75,967 B | 4.55x / 4.55x | **0 B (bit-identical)** | PASS | PASS |
| `zstd_compress.c` `-9` *(lazy2)* | 345,541 B | 66,146 B | 66,146 B | 5.22x / 5.22x | **0 B (bit-identical)** | PASS | PASS |
| `zstd_compress.c` `-15` *(btlazy2)* | 345,541 B | 64,075 B | 64,075 B | 5.39x / 5.39x | **0 B (bit-identical)** | PASS | PASS |
| `zstd_compress.c` `-19` *(btultra / opt)* | 345,541 B | 60,261 B | 60,261 B | 5.73x / 5.73x | **0 B (bit-identical)** | PASS | PASS |
| `lib/` corpus `-3` | 3,185,399 B | 569,787 B | 569,787 B | 5.59x / 5.59x | **0 B (bit-identical)** | PASS | PASS |
| `lib/` corpus `-3 -T4` *(multithreaded)* | 3,185,399 B | 569,787 B | 569,787 B | 5.59x / 5.59x | **0 B (bit-identical)** | PASS | PASS |
| `lib/` corpus `-3 --long` *(LDM)* | 3,185,399 B | 559,703 B | 559,703 B | 5.69x / 5.69x | **0 B (bit-identical)** | PASS | PASS |

### Dictionary Training & Interoperability

- **Rust `--train` → Rust `-D -3` → C `-D -d`:** Trained a `112,640 B` dictionary across 20 C source samples using `zstdr --train`, compressed `zstd_compress.c` (`345,541 B`) down to **`75,279 B`** (**4.59x**), and verified byte-for-byte decompression with reference C `zstd -D -d` (**PASS**).
- **C `--train` → C/Rust `-D -3` ↔ Rust/C `-D -d`:** Verified bidirectional dictionary round-trips in the automated differential oracle (**PASS**).

### Automated Differential & Policy Oracle

During Phase 5 of the [AAMF](https://github.com/jafreck/AAMF) migration pipeline, both executable oracles passed on the first attempt:

- **Safety & Dependency Policy (`--policy`):** Scanned 91 `.rs` files and 6 `Cargo.toml` files — **0 violations** (zero `unsafe`, zero raw pointers, zero FFI, zero wrapper crates).
- **Differential Interoperability (`--differential`):** Passed across 5 frame fixtures (`empty`, `small-ascii`, `repetitive-64k`, `incompressible-64k`, `multiblock-256k`) at levels `-1`, `-3`, and `-9`, streaming `stdin`/`stdout` (`96 KiB`), dictionary round-trips (`-D`), compression ratio bounds, and 4 malformed/corrupted-checksum inputs (clean non-zero exit with zero panics).

---

## Performance / Throughput Benchmarks

*Status: **Pending** — this section will be updated with release-build (`cargo build --release`) single-threaded and multi-threaded compression/decompression throughput (MB/s) comparisons against C `zstd` 1.5.7 (scalar and SIMD/BMI2 builds).*

| Workload | Level | C `zstd` 1.5.7 Compress (MB/s) | `zstdr` Compress (MB/s) | C `zstd` 1.5.7 Decompress (MB/s) | `zstdr` Decompress (MB/s) |
|----------|-------|-------------------------------:|------------------------:|---------------------------------:|--------------------------:|
| Silesia / C source corpus | `-1` | *TBD* | *TBD* | *TBD* | *TBD* |
| Silesia / C source corpus | `-3` | *TBD* | *TBD* | *TBD* | *TBD* |
| Silesia / C source corpus | `-9` | *TBD* | *TBD* | *TBD* | *TBD* |
| Silesia / C source corpus | `-19` | *TBD* | *TBD* | *TBD* | *TBD* |
| Silesia / C source corpus | `-3 -T4` | *TBD* | *TBD* | *TBD* | *TBD* |
