# Benchmarks & Parity Verification

> Generated deterministically from [`docs/benchmark-results.json`](./benchmark-results.json) by `tools/parity/render_benchmarks.py`.

This report separates **correctness** (bidirectional C ↔ Rust decode recovery), **encoder byte parity** (compressed frame byte identity), and **performance** (in-memory library throughput and end-to-end CLI wall-clock throughput) between `zstdr` (100% safe Rust, **0 `unsafe`**, 0 FFI) and upstream C `zstd` `1.5.7`.

## Test Environment & Build Configuration

| Field | Value |
|-------|-------|
| **Generated (UTC)** | `2026-12-05T10:17:54Z` |
| **Git Commit** | `e56a7b6` |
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
| **Safety & Zero-FFI Policy** | 100 `.rs` files (79,434 LOC), 6 `Cargo.toml` manifests | **PASS** (0 violations) |
| **`ZSTD_getCParams` Table Parity** | Exact 7-field match across all **131,095** levels (`-131072..=22`) | **PASS** |
| **Exhaustive Sharded Level Sweep** | All **131,095** levels (`-131072..=22`) across 12 shards (2.44s) | **PASS** |
| **Bidirectional Level Parity** | 43 levels (`-131072..=22`, all positive `1..=22`), **43/43** bit-identical | **PASS** |
| **Pairwise Option & Feature Matrix** | 18 configs (strategies `1..=9`, magicless, LDM, MT, rsyncable, flush, block limits) | **PASS** |
| **Seeded Randomized Differential** | 50 deterministic seeded C ↔ Rust cases (varying sizes, entropies, streaming chunks) | **PASS** |

## Benchmark Corpora

| Corpus | Raw Size | SHA-256 (prefix) | Description |
|--------|---------:|------------------|-------------|
| `zstd_compress.c` | 345,541 B | `10c315ae609d49b2` | Upstream zstd 1.5.7 lib/compress/zstd_compress.c (single large C source file) |
| `zstd_lib_corpus` | 3,185,399 B | `284c10dc643d8409` | Concatenation of all 89 .c/.h files in upstream zstd-1.5.7/lib/ |
| `zstdr_rust_src` | 2,787,831 B | `067bdcca72ca3ca0` | Concatenation of all 100 .rs source files in zstdr workspace |
| `mixed_structured_4mb` | 4,194,304 B | `d52a3706e7f8a933` | 4 MiB seeded mixed structured text/JSON/code/binary corpus |
| `repetitive_ldm_2mb` | 2,097,152 B | `e3f91f5aa9b4279b` | 2 MiB seeded repetitive + RLE + 768 KiB long-distance repeat corpus |
| `incompressible_2mb` | 2,097,152 B | `f44a35f6463dee11` | 2 MiB seeded high-entropy PRNG incompressible corpus |
| `small_record_4kb` | 4,096 B | `7a7e36eb65faf85e` | 4 KiB structured record (below 16 KiB parameter tier) |

## All Compression Levels (`-5`, `-1`, `1..=22`) — In-Memory Library (`zstd_compress.c`)

| Level | Raw Size | Compressed (C / Rust) | Ratio | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |
|------:|---------:|----------------------:|------:|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|-----------------------:|----------------------:|-------------:|
| `-5` | 345,541 B | 113,699 / 113,699 | 3.04x | **0 B (bit-identical)** | 574.2 (±10.0) | 577.4 (±2.7) | 384.8 (±3.1) | 67.0% | 1,964.2 (±18.7) | 1,965.2 (±26.8) | 1,104.8 (±11.6) | 56.2% |
| `-1` | 345,541 B | 94,611 / 94,611 | 3.65x | **0 B (bit-identical)** | 526.4 (±14.5) | 524.3 (±7.1) | 342.2 (±2.2) | 65.0% | 1,847.1 (±13.6) | 1,849.6 (±21.4) | 1,089.4 (±5.8) | 59.0% |
| `1` | 345,541 B | 81,522 / 81,522 | 4.24x | **0 B (bit-identical)** | 504.2 (±9.7) | 503.4 (±8.1) | 332.4 (±6.3) | 65.9% | 1,756.3 (±51.2) | 1,755.6 (±29.7) | 1,008.3 (±17.1) | 57.4% |
| `2` | 345,541 B | 80,597 / 80,597 | 4.29x | **0 B (bit-identical)** | 446.7 (±6.6) | 448.9 (±3.7) | 314.5 (±2.8) | 70.4% | 1,613.9 (±12.2) | 1,625.6 (±18.8) | 941.2 (±3.7) | 58.3% |
| `3` | 345,541 B | 75,967 / 75,967 | 4.55x | **0 B (bit-identical)** | 423.8 (±3.0) | 423.6 (±2.4) | 293.5 (±3.8) | 69.3% | 1,687.3 (±16.6) | 1,688.9 (±9.3) | 958.8 (±5.2) | 56.8% |
| `4` | 345,541 B | 75,861 / 75,861 | 4.55x | **0 B (bit-identical)** | 420.9 (±11.8) | 419.5 (±5.7) | 304.0 (±3.0) | 72.2% | 1,697.6 (±42.2) | 1,693.4 (±20.0) | 955.4 (±9.2) | 56.3% |
| `5` | 345,541 B | 70,397 / 70,397 | 4.91x | **0 B (bit-identical)** | 182.7 (±5.7) | 182.1 (±2.3) | 119.3 (±3.2) | 65.3% | 1,721.5 (±36.7) | 1,722.3 (±25.9) | 970.2 (±19.7) | 56.4% |
| `6` | 345,541 B | 67,971 / 67,971 | 5.08x | **0 B (bit-identical)** | 130.9 (±1.6) | 131.4 (±4.1) | 87.0 (±1.6) | 66.5% | 1,825.6 (±18.8) | 1,819.1 (±21.9) | 1,005.9 (±9.0) | 55.1% |
| `7` | 345,541 B | 66,896 / 66,896 | 5.17x | **0 B (bit-identical)** | 116.4 (±1.5) | 117.4 (±2.8) | 76.1 (±0.7) | 65.3% | 1,859.5 (±20.4) | 1,862.6 (±16.9) | 1,014.8 (±8.9) | 54.6% |
| `8` | 345,541 B | 66,146 / 66,146 | 5.22x | **0 B (bit-identical)** | 93.2 (±3.5) | 93.8 (±3.1) | 60.5 (±1.3) | 64.9% | 1,893.4 (±24.9) | 1,897.7 (±41.2) | 1,019.5 (±10.2) | 53.8% |
| `9` | 345,541 B | 66,146 / 66,146 | 5.22x | **0 B (bit-identical)** | 92.0 (±3.2) | 94.9 (±4.0) | 60.2 (±3.8) | 65.4% | 1,888.3 (±58.8) | 1,924.4 (±53.3) | 1,029.3 (±26.8) | 54.5% |
| `10` | 345,541 B | 65,493 / 65,493 | 5.28x | **0 B (bit-identical)** | 72.1 (±1.6) | 73.0 (±1.4) | 50.1 (±1.2) | 69.4% | 1,906.9 (±35.9) | 1,916.2 (±18.1) | 1,021.2 (±9.8) | 53.6% |
| `11` | 345,541 B | 64,988 / 64,988 | 5.32x | **0 B (bit-identical)** | 58.9 (±1.0) | 58.8 (±1.3) | 37.3 (±1.4) | 63.4% | 1,930.2 (±40.2) | 1,936.5 (±39.5) | 1,020.2 (±17.0) | 52.9% |
| `12` | 345,541 B | 64,988 / 64,988 | 5.32x | **0 B (bit-identical)** | 59.1 (±1.3) | 58.6 (±0.4) | 37.4 (±1.0) | 63.2% | 1,950.2 (±33.6) | 1,948.5 (±24.3) | 1,038.4 (±28.7) | 53.2% |
| `13` | 345,541 B | 64,575 / 64,575 | 5.35x | **0 B (bit-identical)** | 26.2 (±0.4) | 26.1 (±1.1) | 19.7 (±0.8) | 75.4% | 1,937.2 (±42.2) | 1,939.3 (±24.8) | 1,020.6 (±3.4) | 52.7% |
| `14` | 345,541 B | 64,160 / 64,160 | 5.39x | **0 B (bit-identical)** | 21.3 (±0.6) | 21.1 (±0.9) | 15.6 (±0.5) | 73.3% | 1,974.8 (±29.3) | 1,955.1 (±20.0) | 1,021.7 (±14.7) | 51.7% |
| `15` | 345,541 B | 64,075 / 64,075 | 5.39x | **0 B (bit-identical)** | 18.7 (±0.6) | 18.9 (±0.6) | 13.6 (±0.3) | 72.9% | 1,954.5 (±32.1) | 1,954.9 (±11.0) | 1,026.5 (±9.0) | 52.5% |
| `16` | 345,541 B | 61,277 / 61,277 | 5.64x | **0 B (bit-identical)** | 11.2 (±0.2) | 11.3 (±0.3) | 7.0 (±0.2) | 62.7% | 1,914.2 (±35.4) | 1,920.4 (±37.1) | 1,002.9 (±23.3) | 52.4% |
| `17` | 345,541 B | 60,794 / 60,794 | 5.68x | **0 B (bit-identical)** | 10.1 (±0.3) | 10.1 (±0.2) | 6.2 (±0.1) | 61.5% | 1,868.3 (±210.3) | 1,879.0 (±14.3) | 997.5 (±11.4) | 53.4% |
| `18` | 345,541 B | 60,464 / 60,464 | 5.71x | **0 B (bit-identical)** | 7.3 (±0.3) | 7.2 (±0.4) | 4.3 (±0.0) | 58.0% | 1,853.6 (±27.6) | 1,838.7 (±17.8) | 980.0 (±3.4) | 52.9% |
| `19` | 345,541 B | 60,261 / 60,261 | 5.73x | **0 B (bit-identical)** | 4.8 (±0.2) | 4.8 (±0.1) | 2.7 (±0.1) | 55.1% | 1,854.2 (±42.5) | 1,885.9 (±31.9) | 1,013.0 (±27.4) | 54.6% |
| `20` | 345,541 B | 60,261 / 60,261 | 5.73x | **0 B (bit-identical)** | 4.8 (±0.2) | 4.7 (±0.1) | 2.6 (±0.1) | 54.7% | 1,848.7 (±31.7) | 1,858.6 (±27.1) | 997.5 (±15.5) | 54.0% |
| `21` | 345,541 B | 60,258 / 60,258 | 5.73x | **0 B (bit-identical)** | 4.7 (±0.1) | 4.6 (±0.1) | 2.6 (±0.0) | 54.9% | 1,858.1 (±28.0) | 1,863.6 (±32.2) | 994.6 (±5.5) | 53.5% |
| `22` | 345,541 B | 60,260 / 60,260 | 5.73x | **0 B (bit-identical)** | 4.6 (±0.1) | 4.6 (±0.2) | 2.5 (±0.6) | 54.5% | 1,848.3 (±23.1) | 1,847.8 (±563.0) | 998.9 (±64.8) | 54.0% |

## Multi-Corpus, Multithreaded & LDM Benchmarks (In-Memory Library)

| Workload | Raw Size | Compressed (C / Rust) | Ratio (C / Rust) | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt | Cross-Decode |
|----------|---------:|----------------------:|------------------|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|----------------------:|-------------:|:------------:|
| `zstd_lib_corpus -1` | 3,185,399 B | 643,988 / 643,988 | 4.95x / 4.95x | **0 B (bit-identical)** | 577.7 | 579.9 | 339.5 | 58.8% | 1,861.4 | 1,085.5 | 58.3% | PASS |
| `zstd_lib_corpus -3` | 3,185,399 B | 569,242 / 569,242 | 5.60x / 5.60x | **0 B (bit-identical)** | 458.6 | 463.4 | 305.3 | 66.6% | 1,845.1 | 1,010.5 | 54.8% | PASS |
| `zstd_lib_corpus -9` | 3,185,399 B | 472,387 / 472,387 | 6.74x / 6.74x | **0 B (bit-identical)** | 100.9 | 100.5 | 64.3 | 63.7% | 2,105.2 | 1,086.7 | 51.6% | PASS |
| `zstd_lib_corpus -19` | 3,185,399 B | 415,885 / 415,885 | 7.66x / 7.66x | **0 B (bit-identical)** | 4.9 | 4.9 | 2.9 | 58.5% | 2,102.2 | 1,117.6 | 53.2% | PASS |
| `zstd_lib_corpus -3 -T4` | 3,185,399 B | 568,920 / 568,920 | 5.60x / 5.60x | **0 B (bit-identical)** | 450.0 | 454.8 | 321.9 | 71.5% | 1,833.1 | 1,009.4 | 55.1% | PASS |
| `zstd_lib_corpus -3 --long` | 3,185,399 B | 553,214 / 553,214 | 5.76x / 5.76x | **0 B (bit-identical)** | 321.3 | 318.6 | 228.4 | 71.1% | 1,896.3 | 1,030.2 | 54.3% | PASS |
| `zstdr_rust_src -1` | 2,787,831 B | 653,975 / 653,975 | 4.26x / 4.26x | **0 B (bit-identical)** | 486.6 | 484.7 | 297.9 | 61.2% | 1,625.7 | 935.3 | 57.5% | PASS |
| `zstdr_rust_src -3` | 2,787,831 B | 588,366 / 588,366 | 4.74x / 4.74x | **0 B (bit-identical)** | 403.7 | 402.6 | 268.8 | 66.6% | 1,625.7 | 856.2 | 52.7% | PASS |
| `zstdr_rust_src -9` | 2,787,831 B | 485,248 / 485,248 | 5.75x / 5.75x | **0 B (bit-identical)** | 88.6 | 87.2 | 54.8 | 61.8% | 1,878.8 | 944.6 | 50.3% | PASS |
| `zstdr_rust_src -3 -T4` | 2,787,831 B | 588,353 / 588,353 | 4.74x / 4.74x | **0 B (bit-identical)** | 294.6 | 344.1 | 199.8 | 67.8% | 1,531.0 | 773.7 | 50.5% | PASS |
| `mixed_structured_4mb -1` | 4,194,304 B | 456,726 / 456,726 | 9.18x / 9.18x | **0 B (bit-identical)** | 1,621.7 | 1,677.6 | 700.1 | 43.2% | 4,613.1 | 2,764.9 | 59.9% | PASS |
| `mixed_structured_4mb -3` | 4,194,304 B | 458,573 / 458,573 | 9.15x / 9.15x | **0 B (bit-identical)** | 1,374.4 | 1,386.7 | 628.8 | 45.8% | 5,176.5 | 2,775.1 | 53.6% | PASS |
| `mixed_structured_4mb -9` | 4,194,304 B | 428,860 / 428,860 | 9.78x / 9.78x | **0 B (bit-identical)** | 254.1 | 261.1 | 157.0 | 61.8% | 6,448.4 | 3,642.8 | 56.5% | PASS |
| `mixed_structured_4mb -3 -T4` | 4,194,304 B | 458,573 / 458,573 | 9.15x / 9.15x | **0 B (bit-identical)** | 1,210.8 | 1,257.3 | 671.0 | 55.4% | 5,172.4 | 2,745.5 | 53.1% | PASS |
| `repetitive_ldm_2mb -3` | 2,097,152 B | 94,503 / 94,503 | 22.19x / 22.19x | **0 B (bit-identical)** | 2,692.8 | 2,658.2 | 1,491.3 | 55.4% | 7,511.0 | 5,009.7 | 66.7% | PASS |
| `repetitive_ldm_2mb -3 --long` | 2,097,152 B | 91,578 / 91,578 | 22.90x / 22.90x | **0 B (bit-identical)** | 755.3 | 759.9 | 473.9 | 62.7% | 8,277.0 | 5,794.4 | 70.0% | PASS |
| `incompressible_2mb -1` | 2,097,152 B | 2,097,214 / 2,097,214 | 1.00x / 1.00x | **0 B (bit-identical)** | 5,965.6 | 5,652.3 | 2,618.9 | 43.9% | 11,408.3 | 11,208.8 | 98.3% | PASS |
| `incompressible_2mb -3` | 2,097,152 B | 2,097,213 / 2,097,213 | 1.00x / 1.00x | **0 B (bit-identical)** | 5,547.6 | 5,568.5 | 4,136.9 | 74.6% | 11,417.1 | 11,177.0 | 97.9% | PASS |
| `small_record_4kb -3` | 4,096 B | 700 / 700 | 5.85x / 5.85x | **0 B (bit-identical)** | 614.0 | 614.4 | 418.5 | 68.2% | 1,665.1 | 576.4 | 34.6% | PASS |

## Dictionary Training & Prepared Dictionary Benchmarks

| Workload | Dict Size | Compressed (C / Rust) | Ratio | Byte Diff | C-opt Comp (MB/s) | `zstdr` Comp (MB/s) | C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Cross-Decode |
|----------|----------:|----------------------:|------:|-----------|------------------:|--------------------:|--------------------:|----------------------:|:------------:|
| `zstd_compress.c -3 -D rust_trained_dict` | 112,640 B | 74,179 / 74,179 | 4.66x | **0 B (bit-identical)** | 348.2 | 227.0 | 1,438.6 | 829.8 | PASS |
| `zstd_compress.c -3 -D c_trained_dict` | 112,640 B | 74,179 / 74,179 | 4.66x | **0 B (bit-identical)** | 333.6 | 220.1 | 1,335.7 | 837.8 | PASS |

## End-to-End CLI Wall-Clock Throughput

Measures full subprocess invocation (`zstd <flags> input -o output` and `zstd -d frame.zst -o output`) including process startup, file I/O, and checksum verification. Both CLIs decompress the identical C-produced `.zst` file.

| CLI Invocation | Raw Size | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |
|----------------|---------:|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|-----------------------:|----------------------:|-------------:|
| `zstd_lib_corpus -1 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 322.9 (±12.1) | 320.0 (±71.9) | 226.4 (±13.4) | 70.1% | 504.8 (±22.6) | 520.6 (±32.1) | 383.9 (±27.0) | 76.0% |
| `zstd_lib_corpus -3 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 268.7 (±7.0) | 261.8 (±18.1) | 187.8 (±5.9) | 69.9% | 466.0 (±31.9) | 462.9 (±55.9) | 349.0 (±26.7) | 74.9% |
| `zstd_lib_corpus -9 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 86.0 (±2.6) | 86.2 (±2.0) | 52.4 (±2.8) | 60.9% | 432.3 (±17.8) | 449.3 (±37.2) | 346.9 (±21.3) | 80.2% |
| `zstd_lib_corpus -19 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 4.6 (±0.5) | 4.6 (±0.5) | 2.8 (±0.1) | 59.7% | 443.8 (±122.3) | 428.9 (±34.5) | 358.0 (±24.9) | 80.7% |
| `zstd_lib_corpus -3 -T4` | 3,185,399 B | **0 B (bit-identical)** | 264.3 (±11.7) | 269.0 (±9.5) | 196.4 (±11.2) | 74.3% | 464.5 (±46.1) | 489.0 (±26.9) | 360.1 (±20.0) | 77.5% |
| `zstd_lib_corpus -3 --long --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 209.9 (±14.7) | 215.6 (±7.1) | 152.3 (±9.2) | 72.6% | 481.5 (±21.1) | 477.3 (±32.1) | 378.4 (±26.0) | 78.6% |
| `mixed_structured_4mb -3 --single-thread` | 4,194,304 B | **0 B (bit-identical)** | 486.6 (±15.3) | 498.2 (±18.1) | 305.7 (±21.6) | 62.8% | 777.3 (±36.7) | 777.9 (±47.5) | 565.3 (±40.0) | 72.7% |
| `mixed_structured_4mb -3 -T4` | 4,194,304 B | **0 B (bit-identical)** | 520.6 (±12.3) | 518.9 (±24.2) | 346.2 (±20.2) | 66.5% | 768.4 (±73.2) | 747.8 (±93.2) | 593.1 (±55.7) | 77.2% |

## Known Exclusions & Intentional Scope Limits

Tracked explicitly per [`docs/known-issues.md`](./known-issues.md):

- **Pure Safe Scalar Rust:** `zstdr` contains zero `unsafe` code, zero SIMD intrinsics, and zero hand-written assembly (unlike C `zstd`, which uses assembly Huffman decoders and SIMD/BMI2 helpers on supported targets).
- **External Formats:** Optional gzip/zlib, xz/lzma, and lz4 format wrappers are excluded; only native Zstandard frames (modern + legacy `v0.5`–`v0.7` read-only) are tested.
- **Accepted-but-No-Op CLI Flags:** `--mmap-dict` / `--no-mmap-dict` are accepted for CLI compatibility; dictionaries are loaded into safe owned Rust buffers.
- **Default Thread Count:** Absent `-T#` or `ZSTD_NBTHREADS`, `zstdr` uses `clamp(logical_cores / 4, 1, 4)` (use explicit `--single-thread` or `-T#` for reproducible thread counts).
- **Dictionary Shrinking:** `SearchOptions::shrink_max_regression` leaves shrinking disabled, matching upstream `1.5.7` public optimizer behavior.
