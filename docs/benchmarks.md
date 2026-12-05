# Benchmarks & Parity Verification

> Generated deterministically from [`docs/benchmark-results.json`](./benchmark-results.json) by `tools/parity/render_benchmarks.py`.

This report separates **correctness** (bidirectional C ↔ Rust decode recovery), **encoder byte parity** (compressed frame byte identity), and **performance** (in-memory library throughput and end-to-end CLI wall-clock throughput) between `zstdr` (native Rust, 0 FFI — all 5 main crates unconditionally `#![forbid(unsafe_code)]`; pointer/SIMD hot paths quarantined in minimal `zstd-accel` leaf crate (11 `unsafe` blocks/fns; omit with `--no-default-features`)) and upstream C `zstd` `1.5.7`.

## Test Environment & Build Configuration

| Field | Value |
|-------|-------|
| **Generated (UTC)** | `2026-12-05T19:51:42Z` |
| **Git Commit** | `58995bb` |
| **OS / Arch** | `Darwin 25.6.0 (arm64)` |
| **CPU / Memory** | `Apple M2 Max` (12 logical cores · 64.0 GiB RAM) |
| **Rust Toolchain** | `rustc 1.100.1 (20ddd0171 2026-11-25)` (`cargo build --release`) |
| **C Compiler** | `Apple clang version 21.0.0 (clang-2100.4.1.1)` |
| **C Reference (Optimized)** | `zstd 1.5.7` · `-O3 (upstream zstd 1.5.7 source)` |
| **C Reference (Scalar)** | `zstd 1.5.7` · `-O3 -DZSTD_DISABLE_ASM=1 -DDYNAMIC_BMI2=0` |
| **Pinned Source Tarball SHA-256** | `eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3` |
| **Benchmark Methodology** | 5 interleaved warmed-up trials/case, ≥120 ms/sample, median (±IQR), all decoders fed identical C-produced frames |

### Reproduce Locally

```bash
# 1. Build pinned C zstd 1.5.7 reference (optimized + scalar) outside Cargo
tools/parity/build_reference.sh --from-source --build-scalar

# 2. Run full parity suite (policy + workspace tests + exhaustive 131,095-level sweep + pairwise/random)
python3 tools/parity/run_parity_suite.py --mode full

# 3. Re-run release benchmarks and regenerate this report
python3 tools/parity/run_parity_suite.py --mode bench
```

## Parity & Policy Verification Summary

| Verification Gate | Scope | Result |
|-------------------|-------|:------:|
| **Safety & Zero-FFI Policy** | 101 `.rs` files (81,944 LOC), 7 `Cargo.toml` manifests · 0 FFI · all 5 main crates `#![forbid(unsafe_code)]` · `unsafe` quarantined in `zstd-accel` | **PASS** (0 violations) |
| **`ZSTD_getCParams` Table Parity** | Exact 7-field match across all **131,095** levels (`-131072..=22`) | **PASS** |
| **Exhaustive Sharded Level Sweep** | All **131,095** levels (`-131072..=22`) across 12 shards (2.53s) | **PASS** |
| **Bidirectional Level Parity** | 43 levels (`-131072..=22`, all positive `1..=22`), **43/43** bit-identical | **PASS** |
| **Pairwise Option & Feature Matrix** | 18 configs (strategies `1..=9`, magicless, LDM, MT, rsyncable, flush, block limits) | **PASS** |
| **Seeded Randomized Differential** | 50 deterministic seeded C ↔ Rust cases (varying sizes, entropies, streaming chunks) | **PASS** |

## Benchmark Corpora

| Corpus | Raw Size | SHA-256 (prefix) | Description |
|--------|---------:|------------------|-------------|
| `zstd_compress.c` | 345,541 B | `10c315ae609d49b2` | Upstream zstd 1.5.7 lib/compress/zstd_compress.c (single large C source file) |
| `zstd_lib_corpus` | 3,185,399 B | `284c10dc643d8409` | Concatenation of all 89 .c/.h files in upstream zstd-1.5.7/lib/ |
| `zstdr_rust_src` | 2,881,038 B | `f855eb8ae6b30f8f` | Concatenation of all 101 .rs source files in zstdr workspace |
| `mixed_structured_4mb` | 4,194,304 B | `d52a3706e7f8a933` | 4 MiB seeded mixed structured text/JSON/code/binary corpus |
| `repetitive_ldm_2mb` | 2,097,152 B | `e3f91f5aa9b4279b` | 2 MiB seeded repetitive + RLE + 768 KiB long-distance repeat corpus |
| `incompressible_2mb` | 2,097,152 B | `f44a35f6463dee11` | 2 MiB seeded high-entropy PRNG incompressible corpus |
| `small_record_4kb` | 4,096 B | `7a7e36eb65faf85e` | 4 KiB structured record (below 16 KiB parameter tier) |

## All Compression Levels (`-5`, `-1`, `1..=22`) — In-Memory Library (`zstd_compress.c`)

| Level | Raw Size | Compressed (C / Rust) | Ratio | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |
|------:|---------:|----------------------:|------:|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|-----------------------:|----------------------:|-------------:|
| `-5` | 345,541 B | 113,699 / 113,699 | 3.04x | **0 B (bit-identical)** | 565.8 (±5.1) | 567.2 (±12.3) | 482.7 (±33.2) | 85.3% | 1,940.8 (±38.3) | 1,941.0 (±78.5) | 1,640.3 (±25.9) | 84.5% |
| `-1` | 345,541 B | 94,611 / 94,611 | 3.65x | **0 B (bit-identical)** | 520.0 (±3.5) | 519.6 (±6.4) | 441.3 (±5.5) | 84.9% | 1,840.4 (±11.7) | 1,846.3 (±7.8) | 1,571.4 (±26.1) | 85.4% |
| `1` | 345,541 B | 81,522 / 81,522 | 4.24x | **0 B (bit-identical)** | 493.2 (±5.4) | 491.4 (±18.9) | 418.9 (±8.3) | 84.9% | 1,729.5 (±24.3) | 1,726.5 (±12.4) | 1,411.7 (±12.0) | 81.6% |
| `2` | 345,541 B | 80,597 / 80,597 | 4.29x | **0 B (bit-identical)** | 441.7 (±2.7) | 442.8 (±50.4) | 372.7 (±10.3) | 84.4% | 1,609.8 (±23.9) | 1,599.6 (±17.7) | 1,330.9 (±29.3) | 82.7% |
| `3` | 345,541 B | 75,967 / 75,967 | 4.55x | **0 B (bit-identical)** | 417.2 (±39.6) | 420.2 (±16.7) | 347.8 (±5.6) | 83.3% | 1,664.2 (±186.1) | 1,670.6 (±10.0) | 1,394.9 (±13.7) | 83.8% |
| `4` | 345,541 B | 75,861 / 75,861 | 4.55x | **0 B (bit-identical)** | 407.2 (±9.4) | 412.9 (±5.8) | 358.4 (±6.6) | 88.0% | 1,666.2 (±38.7) | 1,674.5 (±22.2) | 1,375.3 (±24.7) | 82.5% |
| `5` | 345,541 B | 70,397 / 70,397 | 4.91x | **0 B (bit-identical)** | 179.9 (±3.1) | 177.8 (±3.9) | 150.6 (±2.8) | 83.7% | 1,687.3 (±46.1) | 1,703.8 (±32.3) | 1,407.1 (±41.9) | 83.4% |
| `6` | 345,541 B | 67,971 / 67,971 | 5.08x | **0 B (bit-identical)** | 127.4 (±13.6) | 126.1 (±3.0) | 108.5 (±1.3) | 85.1% | 1,799.5 (±69.7) | 1,789.3 (±23.2) | 1,454.5 (±22.7) | 80.8% |
| `7` | 345,541 B | 66,896 / 66,896 | 5.17x | **0 B (bit-identical)** | 111.0 (±6.9) | 110.0 (±8.7) | 95.2 (±4.9) | 85.7% | 1,847.1 (±42.9) | 1,839.4 (±13.3) | 1,482.0 (±40.9) | 80.2% |
| `8` | 345,541 B | 66,146 / 66,146 | 5.22x | **0 B (bit-identical)** | 85.6 (±3.0) | 85.0 (±7.7) | 74.4 (±1.3) | 87.0% | 1,895.2 (±45.2) | 1,897.2 (±37.1) | 1,514.5 (±31.8) | 79.9% |
| `9` | 345,541 B | 66,146 / 66,146 | 5.22x | **0 B (bit-identical)** | 85.2 (±7.5) | 90.5 (±7.5) | 74.8 (±2.1) | 87.8% | 1,885.0 (±41.7) | 1,881.8 (±29.3) | 1,515.9 (±31.2) | 80.4% |
| `10` | 345,541 B | 65,493 / 65,493 | 5.28x | **0 B (bit-identical)** | 70.2 (±4.7) | 68.0 (±3.0) | 63.8 (±1.8) | 90.9% | 1,927.3 (±20.7) | 1,927.5 (±42.3) | 1,524.2 (±46.1) | 79.1% |
| `11` | 345,541 B | 64,988 / 64,988 | 5.32x | **0 B (bit-identical)** | 57.4 (±2.8) | 57.2 (±1.7) | 52.2 (±0.9) | 90.9% | 1,938.3 (±56.1) | 1,941.4 (±32.3) | 1,540.8 (±39.0) | 79.5% |
| `12` | 345,541 B | 64,988 / 64,988 | 5.32x | **0 B (bit-identical)** | 56.5 (±1.4) | 56.2 (±1.2) | 51.8 (±1.0) | 91.6% | 1,931.6 (±37.5) | 1,929.8 (±55.8) | 1,541.5 (±25.1) | 79.8% |
| `13` | 345,541 B | 64,575 / 64,575 | 5.35x | **0 B (bit-identical)** | 23.7 (±1.7) | 23.6 (±1.4) | 18.1 (±1.7) | 76.3% | 1,909.7 (±50.5) | 1,905.2 (±65.9) | 1,535.7 (±29.4) | 80.4% |
| `14` | 345,541 B | 64,160 / 64,160 | 5.39x | **0 B (bit-identical)** | 19.9 (±2.2) | 18.8 (±3.8) | 14.3 (±3.3) | 72.2% | 2,012.6 (±55.1) | 1,993.6 (±275.4) | 1,578.7 (±208.1) | 78.4% |
| `15` | 345,541 B | 64,075 / 64,075 | 5.39x | **0 B (bit-identical)** | 17.1 (±0.6) | 17.0 (±3.8) | 12.3 (±4.8) | 72.2% | 2,013.2 (±85.6) | 2,006.8 (±1811.4) | 1,570.3 (±126.1) | 78.0% |
| `16` | 345,541 B | 61,277 / 61,277 | 5.64x | **0 B (bit-identical)** | 11.0 (±2.5) | 11.3 (±3.9) | 7.5 (±0.6) | 68.3% | 1,978.0 (±165.0) | 1,910.6 (±399.2) | 1,512.7 (±276.7) | 76.5% |
| `17` | 345,541 B | 60,794 / 60,794 | 5.68x | **0 B (bit-identical)** | 12.2 (±0.4) | 12.5 (±0.5) | 7.6 (±0.3) | 62.0% | 2,025.2 (±15.8) | 2,026.5 (±19.2) | 1,615.4 (±8.8) | 79.8% |
| `18` | 345,541 B | 60,464 / 60,464 | 5.71x | **0 B (bit-identical)** | 8.7 (±0.4) | 8.8 (±0.2) | 5.0 (±0.2) | 57.3% | 1,955.2 (±36.1) | 1,944.9 (±15.9) | 1,574.1 (±33.8) | 80.5% |
| `19` | 345,541 B | 60,261 / 60,261 | 5.73x | **0 B (bit-identical)** | 5.6 (±0.1) | 5.6 (±0.4) | 3.1 (±0.1) | 55.8% | 1,965.5 (±25.0) | 1,979.5 (±38.7) | 1,604.7 (±26.5) | 81.6% |
| `20` | 345,541 B | 60,261 / 60,261 | 5.73x | **0 B (bit-identical)** | 5.0 (±2.1) | 5.0 (±0.8) | 2.8 (±0.3) | 56.0% | 1,889.5 (±150.2) | 1,906.0 (±119.0) | 1,502.0 (±58.9) | 79.5% |
| `21` | 345,541 B | 60,258 / 60,258 | 5.73x | **0 B (bit-identical)** | 4.8 (±0.5) | 4.9 (±0.3) | 2.7 (±0.2) | 55.4% | 1,903.1 (±51.5) | 1,912.0 (±47.1) | 1,511.4 (±40.0) | 79.4% |
| `22` | 345,541 B | 60,260 / 60,260 | 5.73x | **0 B (bit-identical)** | 5.0 (±0.5) | 5.1 (±0.4) | 2.8 (±0.1) | 56.8% | 1,907.1 (±52.9) | 1,913.8 (±32.5) | 1,542.8 (±25.0) | 80.9% |

## Multi-Corpus, Multithreaded & LDM Benchmarks (In-Memory Library)

| Workload | Raw Size | Compressed (C / Rust) | Ratio (C / Rust) | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt | Cross-Decode |
|----------|---------:|----------------------:|------------------|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|----------------------:|-------------:|:------------:|
| `zstd_lib_corpus -1` | 3,185,399 B | 643,988 / 643,988 | 4.95x / 4.95x | **0 B (bit-identical)** | 607.3 | 607.6 | 461.2 | 75.9% | 1,924.4 | 1,587.6 | 82.5% | PASS |
| `zstd_lib_corpus -3` | 3,185,399 B | 569,242 / 569,242 | 5.60x / 5.60x | **0 B (bit-identical)** | 489.7 | 492.6 | 386.9 | 79.0% | 1,938.9 | 1,586.9 | 81.8% | PASS |
| `zstd_lib_corpus -9` | 3,185,399 B | 472,387 / 472,387 | 6.74x / 6.74x | **0 B (bit-identical)** | 110.0 | 109.2 | 90.1 | 81.9% | 2,162.5 | 1,688.5 | 78.1% | PASS |
| `zstd_lib_corpus -19` | 3,185,399 B | 415,885 / 415,885 | 7.66x / 7.66x | **0 B (bit-identical)** | 6.0 | 5.7 | 3.5 | 57.7% | 2,216.1 | 1,753.5 | 79.1% | PASS |
| `zstd_lib_corpus -3 -T4` | 3,185,399 B | 568,920 / 568,920 | 5.60x / 5.60x | **0 B (bit-identical)** | 472.5 | 475.7 | 400.5 | 84.8% | 1,965.8 | 1,607.0 | 81.7% | PASS |
| `zstd_lib_corpus -3 --long` | 3,185,399 B | 553,214 / 553,214 | 5.76x / 5.76x | **0 B (bit-identical)** | 342.5 | 343.7 | 281.0 | 82.0% | 2,023.2 | 1,651.6 | 81.6% | PASS |
| `zstdr_rust_src -1` | 2,881,038 B | 672,816 / 672,816 | 4.28x / 4.28x | **0 B (bit-identical)** | 517.3 | 519.3 | 408.5 | 79.0% | 1,718.4 | 1,408.5 | 82.0% | PASS |
| `zstdr_rust_src -3` | 2,881,038 B | 605,786 / 605,786 | 4.76x / 4.76x | **0 B (bit-identical)** | 434.4 | 435.2 | 360.9 | 83.1% | 1,713.4 | 1,423.8 | 83.1% | PASS |
| `zstdr_rust_src -9` | 2,881,038 B | 500,507 / 500,507 | 5.76x / 5.76x | **0 B (bit-identical)** | 101.2 | 101.4 | 81.5 | 80.5% | 1,973.2 | 1,559.5 | 79.0% | PASS |
| `zstdr_rust_src -3 -T4` | 2,881,038 B | 605,786 / 605,786 | 4.76x / 4.76x | **0 B (bit-identical)** | 410.0 | 412.0 | 358.0 | 87.3% | 1,708.8 | 1,416.2 | 82.9% | PASS |
| `mixed_structured_4mb -1` | 4,194,304 B | 456,726 / 456,726 | 9.18x / 9.18x | **0 B (bit-identical)** | 1,852.0 | 1,866.0 | 1,081.6 | 58.4% | 5,477.0 | 4,161.5 | 76.0% | PASS |
| `mixed_structured_4mb -3` | 4,194,304 B | 458,573 / 458,573 | 9.15x / 9.15x | **0 B (bit-identical)** | 1,453.4 | 1,441.2 | 815.7 | 56.1% | 5,342.7 | 4,169.5 | 78.0% | PASS |
| `mixed_structured_4mb -9` | 4,194,304 B | 428,860 / 428,860 | 9.78x / 9.78x | **0 B (bit-identical)** | 326.1 | 329.2 | 294.0 | 90.1% | 6,838.3 | 5,959.3 | 87.1% | PASS |
| `mixed_structured_4mb -3 -T4` | 4,194,304 B | 458,573 / 458,573 | 9.15x / 9.15x | **0 B (bit-identical)** | 1,309.2 | 1,310.0 | 869.8 | 66.4% | 5,471.2 | 4,283.5 | 78.3% | PASS |
| `repetitive_ldm_2mb -3` | 2,097,152 B | 94,503 / 94,503 | 22.19x / 22.19x | **0 B (bit-identical)** | 2,866.6 | 2,872.0 | 1,958.9 | 68.3% | 7,911.7 | 5,691.1 | 71.9% | PASS |
| `repetitive_ldm_2mb -3 --long` | 2,097,152 B | 91,578 / 91,578 | 22.90x / 22.90x | **0 B (bit-identical)** | 817.4 | 817.4 | 551.2 | 67.4% | 8,758.6 | 6,385.3 | 72.9% | PASS |
| `incompressible_2mb -1` | 2,097,152 B | 2,097,214 / 2,097,214 | 1.00x / 1.00x | **0 B (bit-identical)** | 5,990.2 | 5,858.9 | 3,099.0 | 51.7% | 12,052.8 | 12,615.9 | 104.7% | PASS |
| `incompressible_2mb -3` | 2,097,152 B | 2,097,213 / 2,097,213 | 1.00x / 1.00x | **0 B (bit-identical)** | 5,724.0 | 5,785.9 | 4,862.4 | 84.9% | 12,014.4 | 12,596.5 | 104.8% | PASS |
| `small_record_4kb -3` | 4,096 B | 700 / 700 | 5.85x / 5.85x | **0 B (bit-identical)** | 663.0 | 658.0 | 493.5 | 74.4% | 1,790.6 | 690.5 | 38.6% | PASS |

## Dictionary Training & Prepared Dictionary Benchmarks

| Workload | Dict Size | Compressed (C / Rust) | Ratio | Byte Diff | C-opt Comp (MB/s) | `zstdr` Comp (MB/s) | C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Cross-Decode |
|----------|----------:|----------------------:|------:|-----------|------------------:|--------------------:|--------------------:|----------------------:|:------------:|
| `zstd_compress.c -3 -D rust_trained_dict` | 112,640 B | 74,179 / 74,179 | 4.66x | **0 B (bit-identical)** | 368.8 | 255.6 | 1,476.6 | 1,100.9 | PASS |
| `zstd_compress.c -3 -D c_trained_dict` | 112,640 B | 74,179 / 74,179 | 4.66x | **0 B (bit-identical)** | 368.9 | 255.7 | 1,481.5 | 1,104.5 | PASS |

## End-to-End CLI Wall-Clock Throughput

Measures full subprocess invocation (`zstd <flags> input -o output` and `zstd -d frame.zst -o output`) including process startup, file I/O, and checksum verification. Both CLIs decompress the identical C-produced `.zst` file.

| CLI Invocation | Raw Size | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |
|----------------|---------:|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|-----------------------:|----------------------:|-------------:|
| `zstd_lib_corpus -1 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 348.9 (±15.3) | 353.5 (±77.5) | 279.4 (±12.3) | 80.1% | 565.1 (±37.7) | 575.4 (±91.1) | 469.7 (±18.6) | 83.1% |
| `zstd_lib_corpus -3 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 306.9 (±3.1) | 304.9 (±9.2) | 241.1 (±4.0) | 78.5% | 577.8 (±13.5) | 574.5 (±22.7) | 432.3 (±19.4) | 74.8% |
| `zstd_lib_corpus -9 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 99.9 (±4.0) | 99.1 (±3.3) | 79.0 (±4.2) | 79.1% | 523.7 (±74.7) | 564.9 (±78.0) | 417.8 (±42.7) | 79.8% |
| `zstd_lib_corpus -19 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 5.8 (±0.5) | 6.0 (±0.9) | 3.4 (±0.4) | 58.5% | 480.0 (±45.7) | 501.8 (±23.8) | 401.9 (±39.4) | 83.7% |
| `zstd_lib_corpus -3 -T4` | 3,185,399 B | **0 B (bit-identical)** | 301.7 (±10.9) | 302.9 (±11.9) | 248.3 (±9.7) | 82.3% | 578.6 (±25.6) | 591.6 (±37.8) | 439.0 (±6.3) | 75.9% |
| `zstd_lib_corpus -3 --long --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 240.2 (±10.8) | 237.5 (±3.3) | 184.2 (±2.5) | 76.7% | 593.3 (±68.3) | 595.5 (±64.3) | 452.2 (±30.0) | 76.2% |
| `mixed_structured_4mb -3 --single-thread` | 4,194,304 B | **0 B (bit-identical)** | 576.4 (±34.4) | 579.8 (±8.6) | 378.3 (±2.0) | 65.6% | 899.8 (±34.8) | 888.6 (±19.4) | 732.6 (±7.5) | 81.4% |
| `mixed_structured_4mb -3 -T4` | 4,194,304 B | **0 B (bit-identical)** | 601.2 (±22.1) | 606.7 (±27.2) | 443.0 (±12.5) | 73.7% | 887.3 (±63.5) | 908.8 (±32.4) | 737.1 (±53.2) | 83.1% |

## Known Exclusions & Intentional Scope Limits

Tracked explicitly per [`docs/known-issues.md`](./known-issues.md):

- **Pure Native Rust (Zero FFI):** `zstdr` has zero C/FFI dependencies. All five main crates (`zstd-core`, `zstd-legacy`, `zstd-codec`, `zstd-train`, `zstd`) unconditionally enforce `#![forbid(unsafe_code)]`; pointer/SIMD hot-path kernels are quarantined in the minimal zero-dependency `zstd-accel` leaf crate (optional via `default = ["unsafe-accel"]`; build with `--no-default-features` for 0 `unsafe` across the entire dependency graph).
- **External Formats:** Optional gzip/zlib, xz/lzma, and lz4 format wrappers are excluded; only native Zstandard frames (modern + legacy `v0.5`–`v0.7` read-only) are tested.
- **Accepted-but-No-Op CLI Flags:** `--mmap-dict` / `--no-mmap-dict` are accepted for CLI compatibility; dictionaries are loaded into safe owned Rust buffers.
- **Default Thread Count:** Absent `-T#` or `ZSTD_NBTHREADS`, `zstdr` uses `clamp(logical_cores / 4, 1, 4)` (use explicit `--single-thread` or `-T#` for reproducible thread counts).
- **Dictionary Shrinking:** `SearchOptions::shrink_max_regression` leaves shrinking disabled, matching upstream `1.5.7` public optimizer behavior.
