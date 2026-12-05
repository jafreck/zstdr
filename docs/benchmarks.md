# Benchmarks & Parity Verification

> Generated deterministically from [`docs/benchmark-results.json`](./benchmark-results.json) by `tools/parity/render_benchmarks.py`.

This report separates **correctness** (bidirectional C ↔ Rust decode recovery), **encoder byte parity** (compressed frame byte identity), and **performance** (in-memory library throughput and end-to-end CLI wall-clock throughput) between `zstdr` (native Rust, 0 FFI, 5 audited `unsafe-accel` hot-path files (12 `unsafe` blocks/fns; `--no-default-features` builds with `#![forbid(unsafe_code)]` across all crates)) and upstream C `zstd` `1.5.7`.

## Test Environment & Build Configuration

| Field | Value |
|-------|-------|
| **Generated (UTC)** | `2026-12-05T10:59:56Z` |
| **Git Commit** | `0c17fb2` |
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
| **Safety & Zero-FFI Policy** | 100 `.rs` files (80,607 LOC), 6 `Cargo.toml` manifests · 0 FFI · 4/5 crates `#![forbid(unsafe_code)]` · `--no-default-features` 100% `#![forbid(unsafe_code)]` | **PASS** (0 violations) |
| **`ZSTD_getCParams` Table Parity** | Exact 7-field match across all **131,095** levels (`-131072..=22`) | **PASS** |
| **Exhaustive Sharded Level Sweep** | All **131,095** levels (`-131072..=22`) across 12 shards (2.32s) | **PASS** |
| **Bidirectional Level Parity** | 43 levels (`-131072..=22`, all positive `1..=22`), **43/43** bit-identical | **PASS** |
| **Pairwise Option & Feature Matrix** | 18 configs (strategies `1..=9`, magicless, LDM, MT, rsyncable, flush, block limits) | **PASS** |
| **Seeded Randomized Differential** | 50 deterministic seeded C ↔ Rust cases (varying sizes, entropies, streaming chunks) | **PASS** |

## Benchmark Corpora

| Corpus | Raw Size | SHA-256 (prefix) | Description |
|--------|---------:|------------------|-------------|
| `zstd_compress.c` | 345,541 B | `10c315ae609d49b2` | Upstream zstd 1.5.7 lib/compress/zstd_compress.c (single large C source file) |
| `zstd_lib_corpus` | 3,185,399 B | `284c10dc643d8409` | Concatenation of all 89 .c/.h files in upstream zstd-1.5.7/lib/ |
| `zstdr_rust_src` | 2,833,448 B | `9ef1acf47e13e40a` | Concatenation of all 100 .rs source files in zstdr workspace |
| `mixed_structured_4mb` | 4,194,304 B | `d52a3706e7f8a933` | 4 MiB seeded mixed structured text/JSON/code/binary corpus |
| `repetitive_ldm_2mb` | 2,097,152 B | `e3f91f5aa9b4279b` | 2 MiB seeded repetitive + RLE + 768 KiB long-distance repeat corpus |
| `incompressible_2mb` | 2,097,152 B | `f44a35f6463dee11` | 2 MiB seeded high-entropy PRNG incompressible corpus |
| `small_record_4kb` | 4,096 B | `7a7e36eb65faf85e` | 4 KiB structured record (below 16 KiB parameter tier) |

## All Compression Levels (`-5`, `-1`, `1..=22`) — In-Memory Library (`zstd_compress.c`)

| Level | Raw Size | Compressed (C / Rust) | Ratio | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |
|------:|---------:|----------------------:|------:|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|-----------------------:|----------------------:|-------------:|
| `-5` | 345,541 B | 113,699 / 113,699 | 3.04x | **0 B (bit-identical)** | 593.8 (±4.7) | 593.2 (±2.8) | 435.4 (±1.4) | 73.3% | 2,023.3 (±13.8) | 2,028.2 (±13.9) | 1,567.8 (±11.9) | 77.5% |
| `-1` | 345,541 B | 94,611 / 94,611 | 3.65x | **0 B (bit-identical)** | 539.9 (±4.6) | 542.1 (±2.6) | 399.2 (±3.0) | 73.9% | 1,908.2 (±7.8) | 1,908.1 (±17.8) | 1,489.9 (±5.5) | 78.1% |
| `1` | 345,541 B | 81,522 / 81,522 | 4.24x | **0 B (bit-identical)** | 515.4 (±3.9) | 516.3 (±3.1) | 380.1 (±2.9) | 73.7% | 1,810.6 (±9.7) | 1,804.3 (±10.9) | 1,371.9 (±9.4) | 75.8% |
| `2` | 345,541 B | 80,597 / 80,597 | 4.29x | **0 B (bit-identical)** | 463.3 (±3.3) | 464.7 (±2.0) | 351.7 (±1.7) | 75.9% | 1,670.2 (±9.7) | 1,671.5 (±5.8) | 1,283.9 (±5.2) | 76.9% |
| `3` | 345,541 B | 75,967 / 75,967 | 4.55x | **0 B (bit-identical)** | 438.8 (±1.9) | 441.5 (±5.3) | 326.7 (±2.4) | 74.5% | 1,734.4 (±7.1) | 1,735.6 (±168.5) | 1,327.1 (±6.8) | 76.5% |
| `4` | 345,541 B | 75,861 / 75,861 | 4.55x | **0 B (bit-identical)** | 438.0 (±2.7) | 439.9 (±2.0) | 342.4 (±4.7) | 78.2% | 1,728.9 (±7.6) | 1,732.2 (±5.5) | 1,328.9 (±7.4) | 76.9% |
| `5` | 345,541 B | 70,397 / 70,397 | 4.91x | **0 B (bit-identical)** | 197.4 (±1.6) | 197.4 (±1.5) | 138.3 (±0.7) | 70.0% | 1,773.0 (±14.2) | 1,769.2 (±7.2) | 1,351.3 (±9.7) | 76.2% |
| `6` | 345,541 B | 67,971 / 67,971 | 5.08x | **0 B (bit-identical)** | 141.8 (±2.4) | 141.4 (±2.7) | 98.9 (±1.4) | 69.8% | 1,885.2 (±24.8) | 1,877.5 (±26.5) | 1,436.1 (±20.2) | 76.2% |
| `7` | 345,541 B | 66,896 / 66,896 | 5.17x | **0 B (bit-identical)** | 124.9 (±3.3) | 125.9 (±0.5) | 87.8 (±12.7) | 70.3% | 1,931.2 (±23.0) | 1,935.1 (±29.2) | 1,468.9 (±12.2) | 76.1% |
| `8` | 345,541 B | 66,146 / 66,146 | 5.22x | **0 B (bit-identical)** | 100.7 (±1.4) | 100.4 (±2.1) | 70.0 (±1.6) | 69.4% | 1,977.9 (±20.7) | 1,978.4 (±8.7) | 1,492.4 (±19.2) | 75.5% |
| `9` | 345,541 B | 66,146 / 66,146 | 5.22x | **0 B (bit-identical)** | 98.9 (±1.7) | 99.2 (±1.8) | 68.9 (±0.6) | 69.6% | 1,963.6 (±28.3) | 1,983.1 (±30.8) | 1,487.9 (±10.4) | 75.8% |
| `10` | 345,541 B | 65,493 / 65,493 | 5.28x | **0 B (bit-identical)** | 77.8 (±1.3) | 77.8 (±1.9) | 58.3 (±0.4) | 74.9% | 1,993.0 (±33.4) | 1,996.8 (±13.3) | 1,507.2 (±7.2) | 75.6% |
| `11` | 345,541 B | 64,988 / 64,988 | 5.32x | **0 B (bit-identical)** | 62.2 (±0.8) | 62.1 (±1.3) | 46.9 (±0.7) | 75.3% | 2,040.0 (±32.0) | 2,046.4 (±33.1) | 1,527.5 (±174.0) | 74.9% |
| `12` | 345,541 B | 64,988 / 64,988 | 5.32x | **0 B (bit-identical)** | 62.0 (±1.1) | 62.2 (±1.3) | 47.0 (±1.1) | 75.8% | 2,026.7 (±32.4) | 2,047.1 (±28.3) | 1,527.2 (±24.3) | 75.4% |
| `13` | 345,541 B | 64,575 / 64,575 | 5.35x | **0 B (bit-identical)** | 28.0 (±0.6) | 28.6 (±1.0) | 21.7 (±1.1) | 77.5% | 2,018.3 (±28.0) | 2,035.9 (±40.4) | 1,519.1 (±34.0) | 75.3% |
| `14` | 345,541 B | 64,160 / 64,160 | 5.39x | **0 B (bit-identical)** | 23.4 (±1.2) | 22.8 (±0.9) | 17.5 (±0.6) | 74.9% | 2,066.0 (±47.3) | 2,064.3 (±25.8) | 1,552.0 (±30.5) | 75.1% |
| `15` | 345,541 B | 64,075 / 64,075 | 5.39x | **0 B (bit-identical)** | 20.0 (±1.1) | 20.6 (±1.1) | 14.7 (±0.6) | 73.5% | 2,063.3 (±8.6) | 2,058.7 (±39.5) | 1,535.2 (±162.3) | 74.4% |
| `16` | 345,541 B | 61,277 / 61,277 | 5.64x | **0 B (bit-identical)** | 12.3 (±0.8) | 12.5 (±0.5) | 7.9 (±0.3) | 64.4% | 1,993.8 (±31.9) | 1,992.0 (±32.9) | 1,500.7 (±20.9) | 75.3% |
| `17` | 345,541 B | 60,794 / 60,794 | 5.68x | **0 B (bit-identical)** | 11.0 (±0.2) | 11.0 (±0.4) | 6.9 (±0.1) | 62.7% | 1,961.9 (±22.9) | 1,960.8 (±21.3) | 1,456.1 (±32.8) | 74.2% |
| `18` | 345,541 B | 60,464 / 60,464 | 5.71x | **0 B (bit-identical)** | 8.1 (±0.3) | 7.7 (±0.4) | 4.6 (±0.2) | 57.1% | 1,918.6 (±11.5) | 1,947.1 (±163.5) | 1,450.5 (±23.7) | 75.6% |
| `19` | 345,541 B | 60,261 / 60,261 | 5.73x | **0 B (bit-identical)** | 5.1 (±0.1) | 5.2 (±0.1) | 2.8 (±0.1) | 55.4% | 1,934.7 (±17.4) | 1,940.0 (±31.4) | 1,453.3 (±13.7) | 75.1% |
| `20` | 345,541 B | 60,261 / 60,261 | 5.73x | **0 B (bit-identical)** | 5.2 (±0.2) | 5.1 (±0.2) | 2.8 (±0.1) | 54.5% | 1,945.0 (±22.8) | 1,936.9 (±18.8) | 1,454.0 (±28.3) | 74.8% |
| `21` | 345,541 B | 60,258 / 60,258 | 5.73x | **0 B (bit-identical)** | 5.0 (±0.5) | 5.1 (±0.1) | 2.8 (±0.1) | 55.0% | 1,934.4 (±23.3) | 1,945.4 (±13.0) | 1,442.7 (±9.4) | 74.6% |
| `22` | 345,541 B | 60,260 / 60,260 | 5.73x | **0 B (bit-identical)** | 5.0 (±0.2) | 5.0 (±0.1) | 2.8 (±0.0) | 55.1% | 1,946.1 (±19.3) | 1,955.7 (±13.6) | 1,451.8 (±7.7) | 74.6% |

## Multi-Corpus, Multithreaded & LDM Benchmarks (In-Memory Library)

| Workload | Raw Size | Compressed (C / Rust) | Ratio (C / Rust) | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt | Cross-Decode |
|----------|---------:|----------------------:|------------------|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|----------------------:|-------------:|:------------:|
| `zstd_lib_corpus -1` | 3,185,399 B | 643,988 / 643,988 | 4.95x / 4.95x | **0 B (bit-identical)** | 611.4 | 614.2 | 405.7 | 66.4% | 1,954.9 | 1,478.3 | 75.6% | PASS |
| `zstd_lib_corpus -3` | 3,185,399 B | 569,242 / 569,242 | 5.60x / 5.60x | **0 B (bit-identical)** | 486.5 | 488.4 | 341.1 | 70.1% | 1,928.8 | 1,446.5 | 75.0% | PASS |
| `zstd_lib_corpus -9` | 3,185,399 B | 472,387 / 472,387 | 6.74x / 6.74x | **0 B (bit-identical)** | 111.2 | 111.5 | 74.2 | 66.7% | 2,189.1 | 1,608.1 | 73.5% | PASS |
| `zstd_lib_corpus -19` | 3,185,399 B | 415,885 / 415,885 | 7.66x / 7.66x | **0 B (bit-identical)** | 5.4 | 5.4 | 3.1 | 57.2% | 2,197.8 | 1,634.3 | 74.4% | PASS |
| `zstd_lib_corpus -3 -T4` | 3,185,399 B | 568,920 / 568,920 | 5.60x / 5.60x | **0 B (bit-identical)** | 462.0 | 467.5 | 345.8 | 74.8% | 1,929.6 | 1,454.6 | 75.4% | PASS |
| `zstd_lib_corpus -3 --long` | 3,185,399 B | 553,214 / 553,214 | 5.76x / 5.76x | **0 B (bit-identical)** | 335.1 | 337.1 | 251.0 | 74.9% | 1,976.7 | 1,491.0 | 75.4% | PASS |
| `zstdr_rust_src -1` | 2,833,448 B | 662,690 / 662,690 | 4.28x / 4.28x | **0 B (bit-identical)** | 509.3 | 509.3 | 348.6 | 68.4% | 1,686.0 | 1,259.1 | 74.7% | PASS |
| `zstdr_rust_src -3` | 2,833,448 B | 596,559 / 596,559 | 4.75x / 4.75x | **0 B (bit-identical)** | 422.9 | 424.3 | 308.5 | 73.0% | 1,687.9 | 1,260.9 | 74.7% | PASS |
| `zstdr_rust_src -9` | 2,833,448 B | 493,064 / 493,064 | 5.75x / 5.75x | **0 B (bit-identical)** | 96.0 | 94.2 | 62.6 | 65.2% | 1,949.9 | 1,437.7 | 73.7% | PASS |
| `zstdr_rust_src -3 -T4` | 2,833,448 B | 596,559 / 596,559 | 4.75x / 4.75x | **0 B (bit-identical)** | 407.2 | 406.4 | 311.2 | 76.4% | 1,691.9 | 1,263.1 | 74.7% | PASS |
| `mixed_structured_4mb -1` | 4,194,304 B | 456,726 / 456,726 | 9.18x / 9.18x | **0 B (bit-identical)** | 1,853.8 | 1,848.0 | 988.9 | 53.3% | 5,410.2 | 4,184.9 | 77.4% | PASS |
| `mixed_structured_4mb -3` | 4,194,304 B | 458,573 / 458,573 | 9.15x / 9.15x | **0 B (bit-identical)** | 1,463.4 | 1,465.5 | 722.7 | 49.4% | 5,402.2 | 4,205.5 | 77.8% | PASS |
| `mixed_structured_4mb -9` | 4,194,304 B | 428,860 / 428,860 | 9.78x / 9.78x | **0 B (bit-identical)** | 289.2 | 292.1 | 208.6 | 72.2% | 6,833.8 | 5,877.2 | 86.0% | PASS |
| `mixed_structured_4mb -3 -T4` | 4,194,304 B | 458,573 / 458,573 | 9.15x / 9.15x | **0 B (bit-identical)** | 1,277.7 | 1,286.6 | 745.2 | 58.3% | 5,376.9 | 4,163.3 | 77.4% | PASS |
| `repetitive_ldm_2mb -3` | 2,097,152 B | 94,503 / 94,503 | 22.19x / 22.19x | **0 B (bit-identical)** | 2,794.9 | 2,810.7 | 1,704.8 | 61.0% | 7,881.2 | 5,703.2 | 72.4% | PASS |
| `repetitive_ldm_2mb -3 --long` | 2,097,152 B | 91,578 / 91,578 | 22.90x / 22.90x | **0 B (bit-identical)** | 809.3 | 808.0 | 527.0 | 65.1% | 8,762.6 | 6,557.6 | 74.8% | PASS |
| `incompressible_2mb -1` | 2,097,152 B | 2,097,214 / 2,097,214 | 1.00x / 1.00x | **0 B (bit-identical)** | 6,028.2 | 5,995.6 | 2,986.9 | 49.5% | 11,816.3 | 11,911.6 | 100.8% | PASS |
| `incompressible_2mb -3` | 2,097,152 B | 2,097,213 / 2,097,213 | 1.00x / 1.00x | **0 B (bit-identical)** | 5,784.1 | 5,668.7 | 4,756.1 | 82.2% | 11,832.5 | 11,903.3 | 100.6% | PASS |
| `small_record_4kb -3` | 4,096 B | 700 / 700 | 5.85x / 5.85x | **0 B (bit-identical)** | 645.5 | 643.9 | 493.1 | 76.4% | 1,735.7 | 682.5 | 39.3% | PASS |

## Dictionary Training & Prepared Dictionary Benchmarks

| Workload | Dict Size | Compressed (C / Rust) | Ratio | Byte Diff | C-opt Comp (MB/s) | `zstdr` Comp (MB/s) | C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Cross-Decode |
|----------|----------:|----------------------:|------:|-----------|------------------:|--------------------:|--------------------:|----------------------:|:------------:|
| `zstd_compress.c -3 -D rust_trained_dict` | 112,640 B | 74,179 / 74,179 | 4.66x | **0 B (bit-identical)** | 362.8 | 242.6 | 1,453.4 | 1,117.0 | PASS |
| `zstd_compress.c -3 -D c_trained_dict` | 112,640 B | 74,179 / 74,179 | 4.66x | **0 B (bit-identical)** | 364.8 | 242.6 | 1,455.7 | 1,117.1 | PASS |

## End-to-End CLI Wall-Clock Throughput

Measures full subprocess invocation (`zstd <flags> input -o output` and `zstd -d frame.zst -o output`) including process startup, file I/O, and checksum verification. Both CLIs decompress the identical C-produced `.zst` file.

| CLI Invocation | Raw Size | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |
|----------------|---------:|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|-----------------------:|----------------------:|-------------:|
| `zstd_lib_corpus -1 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 316.1 (±20.0) | 324.6 (±36.0) | 241.2 (±6.4) | 76.3% | 490.2 (±63.7) | 480.9 (±12.3) | 408.4 (±15.2) | 83.3% |
| `zstd_lib_corpus -3 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 275.1 (±14.1) | 275.1 (±15.2) | 198.3 (±9.3) | 72.1% | 479.0 (±30.3) | 459.1 (±69.8) | 387.5 (±27.6) | 80.9% |
| `zstd_lib_corpus -9 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 93.2 (±2.2) | 91.7 (±2.3) | 62.2 (±1.7) | 66.7% | 454.9 (±36.6) | 458.5 (±31.1) | 386.8 (±19.9) | 85.0% |
| `zstd_lib_corpus -19 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 5.3 (±0.1) | 5.2 (±0.1) | 3.0 (±0.1) | 57.5% | 465.3 (±13.0) | 467.6 (±36.8) | 377.7 (±33.6) | 81.2% |
| `zstd_lib_corpus -3 -T4` | 3,185,399 B | **0 B (bit-identical)** | 268.2 (±16.4) | 269.6 (±8.0) | 208.7 (±6.5) | 77.8% | 503.5 (±55.8) | 471.2 (±36.1) | 387.5 (±9.1) | 77.0% |
| `zstd_lib_corpus -3 --long --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 213.4 (±9.9) | 215.7 (±22.1) | 159.6 (±3.1) | 74.8% | 485.7 (±46.8) | 487.1 (±96.9) | 406.6 (±34.4) | 83.7% |
| `mixed_structured_4mb -3 --single-thread` | 4,194,304 B | **0 B (bit-identical)** | 515.2 (±15.0) | 516.8 (±29.9) | 334.3 (±20.2) | 64.9% | 792.3 (±51.2) | 782.7 (±53.8) | 655.1 (±50.1) | 82.7% |
| `mixed_structured_4mb -3 -T4` | 4,194,304 B | **0 B (bit-identical)** | 532.0 (±22.7) | 544.4 (±36.4) | 366.2 (±4.4) | 68.8% | 778.5 (±70.4) | 803.0 (±74.5) | 652.1 (±45.8) | 83.8% |

## Known Exclusions & Intentional Scope Limits

Tracked explicitly per [`docs/known-issues.md`](./known-issues.md):

- **Pure Native Rust (Zero FFI):** `zstdr` has zero C/FFI dependencies. Four of five crates (`zstd-core`, `zstd-legacy`, `zstd-train`, `zstd`) unconditionally enforce `#![forbid(unsafe_code)]`; `zstd-codec` isolates small audited pointer/SIMD hot-path kernels behind the default `unsafe-accel` feature (disable with `--no-default-features` for a 100% `#![forbid(unsafe_code)]` build).
- **External Formats:** Optional gzip/zlib, xz/lzma, and lz4 format wrappers are excluded; only native Zstandard frames (modern + legacy `v0.5`–`v0.7` read-only) are tested.
- **Accepted-but-No-Op CLI Flags:** `--mmap-dict` / `--no-mmap-dict` are accepted for CLI compatibility; dictionaries are loaded into safe owned Rust buffers.
- **Default Thread Count:** Absent `-T#` or `ZSTD_NBTHREADS`, `zstdr` uses `clamp(logical_cores / 4, 1, 4)` (use explicit `--single-thread` or `-T#` for reproducible thread counts).
- **Dictionary Shrinking:** `SearchOptions::shrink_max_regression` leaves shrinking disabled, matching upstream `1.5.7` public optimizer behavior.
