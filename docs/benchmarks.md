# Benchmarks & Parity Verification

> Generated deterministically from [`docs/benchmark-results.json`](./benchmark-results.json) by `tools/parity/render_benchmarks.py`.

This report separates **correctness** (bidirectional C ↔ Rust decode recovery), **encoder byte parity** (compressed frame byte identity), and **performance** (in-memory library throughput and end-to-end CLI wall-clock throughput) between `zstdr` (100% safe Rust, **0 `unsafe`**, 0 FFI) and upstream C `zstd` `1.5.7`.

## Test Environment & Build Configuration

| Field | Value |
|-------|-------|
| **Generated (UTC)** | `2026-12-05T08:54:44Z` |
| **Git Commit** | `41509b5` |
| **OS / Arch** | `Darwin 25.6.0 (arm64)` |
| **CPU / Memory** | `Apple M2 Max` (12 logical cores · 64.0 GiB RAM) |
| **Rust Toolchain** | `rustc 1.93.1 (01f6ddf75 2026-02-11)` (`cargo build --release`) |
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
| **Safety & Zero-FFI Policy** | 100 `.rs` files (78,335 LOC), 6 `Cargo.toml` manifests | **PASS** (0 violations) |
| **`ZSTD_getCParams` Table Parity** | Exact 7-field match across all **131,095** levels (`-131072..=22`) | **PASS** |
| **Exhaustive Sharded Level Sweep** | All **131,095** levels (`-131072..=22`) across 12 shards (2.37s) | **PASS** |
| **Bidirectional Level Parity** | 43 levels (`-131072..=22`, all positive `1..=22`), **43/43** bit-identical | **PASS** |
| **Pairwise Option & Feature Matrix** | 18 configs (strategies `1..=9`, magicless, LDM, MT, rsyncable, flush, block limits) | **PASS** |
| **Seeded Randomized Differential** | 50 deterministic seeded C ↔ Rust cases (varying sizes, entropies, streaming chunks) | **PASS** |

## Benchmark Corpora

| Corpus | Raw Size | SHA-256 (prefix) | Description |
|--------|---------:|------------------|-------------|
| `zstd_compress.c` | 345,541 B | `10c315ae609d49b2` | Upstream zstd 1.5.7 lib/compress/zstd_compress.c (single large C source file) |
| `zstd_lib_corpus` | 3,185,399 B | `284c10dc643d8409` | Concatenation of all 89 .c/.h files in upstream zstd-1.5.7/lib/ |
| `zstdr_rust_src` | 2,751,983 B | `d214e657fc0586c4` | Concatenation of all 100 .rs source files in zstdr workspace |
| `mixed_structured_4mb` | 4,194,304 B | `d52a3706e7f8a933` | 4 MiB seeded mixed structured text/JSON/code/binary corpus |
| `repetitive_ldm_2mb` | 2,097,152 B | `e3f91f5aa9b4279b` | 2 MiB seeded repetitive + RLE + 768 KiB long-distance repeat corpus |
| `incompressible_2mb` | 2,097,152 B | `f44a35f6463dee11` | 2 MiB seeded high-entropy PRNG incompressible corpus |
| `small_record_4kb` | 4,096 B | `7a7e36eb65faf85e` | 4 KiB structured record (below 16 KiB parameter tier) |

## All Compression Levels (`-5`, `-1`, `1..=22`) — In-Memory Library (`zstd_compress.c`)

| Level | Raw Size | Compressed (C / Rust) | Ratio | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |
|------:|---------:|----------------------:|------:|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|-----------------------:|----------------------:|-------------:|
| `-5` | 345,541 B | 113,699 / 113,699 | 3.04x | **0 B (bit-identical)** | 599.7 (±7.5) | 605.1 (±11.7) | 204.8 (±4.2) | 34.2% | 2,031.6 (±32.0) | 2,027.1 (±23.2) | 199.0 (±3.0) | 9.8% |
| `-1` | 345,541 B | 94,611 / 94,611 | 3.65x | **0 B (bit-identical)** | 546.3 (±18.0) | 549.7 (±42.3) | 184.2 (±4.6) | 33.7% | 1,920.4 (±40.6) | 1,942.0 (±83.7) | 177.8 (±3.4) | 9.3% |
| `1` | 345,541 B | 81,522 / 81,522 | 4.24x | **0 B (bit-identical)** | 512.6 (±37.3) | 514.5 (±17.5) | 171.1 (±3.1) | 33.4% | 1,809.6 (±67.7) | 1,814.9 (±42.3) | 187.6 (±5.8) | 10.4% |
| `2` | 345,541 B | 80,597 / 80,597 | 4.29x | **0 B (bit-identical)** | 471.1 (±5.5) | 473.7 (±6.0) | 163.8 (±2.8) | 34.8% | 1,666.7 (±9.0) | 1,674.0 (±33.8) | 161.2 (±3.2) | 9.7% |
| `3` | 345,541 B | 75,967 / 75,967 | 4.55x | **0 B (bit-identical)** | 440.9 (±6.5) | 441.2 (±5.5) | 164.1 (±2.1) | 37.2% | 1,731.5 (±44.2) | 1,738.0 (±35.0) | 164.1 (±2.3) | 9.5% |
| `4` | 345,541 B | 75,861 / 75,861 | 4.55x | **0 B (bit-identical)** | 446.0 (±8.7) | 443.7 (±6.5) | 169.2 (±3.9) | 37.9% | 1,738.6 (±48.7) | 1,734.9 (±35.6) | 165.6 (±1.6) | 9.5% |
| `5` | 345,541 B | 70,397 / 70,397 | 4.91x | **0 B (bit-identical)** | 197.0 (±4.4) | 196.5 (±3.5) | 78.9 (±0.7) | 40.1% | 1,744.9 (±60.4) | 1,763.3 (±27.0) | 170.8 (±1.7) | 9.8% |
| `6` | 345,541 B | 67,971 / 67,971 | 5.08x | **0 B (bit-identical)** | 143.2 (±1.4) | 142.2 (±5.1) | 58.8 (±3.4) | 41.1% | 1,852.3 (±44.1) | 1,843.2 (±140.7) | 179.9 (±5.5) | 9.7% |
| `7` | 345,541 B | 66,896 / 66,896 | 5.17x | **0 B (bit-identical)** | 123.4 (±14.6) | 126.2 (±3.2) | 53.0 (±2.3) | 43.0% | 1,881.9 (±47.3) | 1,876.8 (±14.3) | 184.4 (±1.1) | 9.8% |
| `8` | 345,541 B | 66,146 / 66,146 | 5.22x | **0 B (bit-identical)** | 96.7 (±4.4) | 97.2 (±1.2) | 40.2 (±1.1) | 41.6% | 1,935.3 (±58.1) | 1,918.7 (±44.4) | 188.6 (±12.7) | 9.7% |
| `9` | 345,541 B | 66,146 / 66,146 | 5.22x | **0 B (bit-identical)** | 98.5 (±2.4) | 97.5 (±24.3) | 41.2 (±2.3) | 41.8% | 1,913.0 (±89.7) | 1,934.0 (±348.0) | 193.6 (±9.5) | 10.1% |
| `10` | 345,541 B | 65,493 / 65,493 | 5.28x | **0 B (bit-identical)** | 78.1 (±0.8) | 77.2 (±1.5) | 34.0 (±1.0) | 43.5% | 1,999.7 (±24.5) | 1,998.3 (±36.8) | 199.7 (±3.1) | 10.0% |
| `11` | 345,541 B | 64,988 / 64,988 | 5.32x | **0 B (bit-identical)** | 60.7 (±1.3) | 60.7 (±1.2) | 26.4 (±0.9) | 43.5% | 1,975.0 (±62.7) | 2,004.1 (±55.8) | 200.8 (±1.9) | 10.2% |
| `12` | 345,541 B | 64,988 / 64,988 | 5.32x | **0 B (bit-identical)** | 59.6 (±1.5) | 58.7 (±2.6) | 25.6 (±1.2) | 42.9% | 1,938.5 (±44.6) | 1,951.8 (±50.5) | 194.9 (±5.0) | 10.1% |
| `13` | 345,541 B | 64,575 / 64,575 | 5.35x | **0 B (bit-identical)** | 26.9 (±0.8) | 26.4 (±0.8) | 20.1 (±0.8) | 74.7% | 1,917.5 (±72.1) | 1,947.2 (±65.8) | 195.7 (±7.7) | 10.2% |
| `14` | 345,541 B | 64,160 / 64,160 | 5.39x | **0 B (bit-identical)** | 21.7 (±2.1) | 22.1 (±4.2) | 17.0 (±1.9) | 78.6% | 1,975.5 (±20.5) | 1,987.9 (±146.5) | 201.7 (±25.1) | 10.2% |
| `15` | 345,541 B | 64,075 / 64,075 | 5.39x | **0 B (bit-identical)** | 21.5 (±0.6) | 21.0 (±1.3) | 15.2 (±1.3) | 70.5% | 2,012.1 (±40.7) | 2,008.6 (±27.9) | 204.2 (±3.2) | 10.1% |
| `16` | 345,541 B | 61,277 / 61,277 | 5.64x | **0 B (bit-identical)** | 12.7 (±0.5) | 12.8 (±0.5) | 7.8 (±0.3) | 61.0% | 1,946.5 (±20.0) | 1,967.0 (±24.0) | 200.3 (±0.6) | 10.3% |
| `17` | 345,541 B | 60,794 / 60,794 | 5.68x | **0 B (bit-identical)** | 11.5 (±1.8) | 11.5 (±0.7) | 7.0 (±0.2) | 60.8% | 1,922.2 (±39.5) | 1,921.3 (±23.6) | 195.1 (±3.3) | 10.1% |
| `18` | 345,541 B | 60,464 / 60,464 | 5.71x | **0 B (bit-identical)** | 7.6 (±0.8) | 7.4 (±0.1) | 4.0 (±0.1) | 53.0% | 1,865.0 (±62.0) | 1,860.1 (±37.7) | 187.3 (±2.4) | 10.0% |
| `19` | 345,541 B | 60,261 / 60,261 | 5.73x | **0 B (bit-identical)** | 5.2 (±0.7) | 4.9 (±0.5) | 2.4 (±0.2) | 45.8% | 1,901.7 (±273.6) | 1,854.5 (±79.0) | 186.3 (±9.3) | 9.8% |
| `20` | 345,541 B | 60,261 / 60,261 | 5.73x | **0 B (bit-identical)** | 4.7 (±0.3) | 4.8 (±0.4) | 2.4 (±0.1) | 50.2% | 1,808.8 (±162.7) | 1,845.2 (±23.6) | 182.8 (±9.6) | 10.1% |
| `21` | 345,541 B | 60,258 / 60,258 | 5.73x | **0 B (bit-identical)** | 4.5 (±1.2) | 4.3 (±0.4) | 2.2 (±0.1) | 47.8% | 1,827.4 (±158.6) | 1,833.4 (±81.7) | 181.1 (±4.4) | 9.9% |
| `22` | 345,541 B | 60,260 / 60,260 | 5.73x | **0 B (bit-identical)** | 4.6 (±0.3) | 4.6 (±0.2) | 2.3 (±0.1) | 49.7% | 1,844.7 (±61.4) | 1,857.0 (±28.0) | 185.5 (±1.8) | 10.1% |

## Multi-Corpus, Multithreaded & LDM Benchmarks (In-Memory Library)

| Workload | Raw Size | Compressed (C / Rust) | Ratio (C / Rust) | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt | Cross-Decode |
|----------|---------:|----------------------:|------------------|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|----------------------:|-------------:|:------------:|
| `zstd_lib_corpus -1` | 3,185,399 B | 643,988 / 643,988 | 4.95x / 4.95x | **0 B (bit-identical)** | 592.9 | 590.0 | 187.7 | 31.7% | 1,880.3 | 215.7 | 11.5% | PASS |
| `zstd_lib_corpus -3` | 3,185,399 B | 569,242 / 569,242 | 5.60x / 5.60x | **0 B (bit-identical)** | 449.9 | 463.6 | 171.9 | 38.2% | 1,865.6 | 186.3 | 10.0% | PASS |
| `zstd_lib_corpus -9` | 3,185,399 B | 472,387 / 472,387 | 6.74x / 6.74x | **0 B (bit-identical)** | 100.9 | 104.0 | 48.2 | 47.8% | 2,092.3 | 236.8 | 11.3% | PASS |
| `zstd_lib_corpus -19` | 3,185,399 B | 415,885 / 415,885 | 7.66x / 7.66x | **0 B (bit-identical)** | 5.0 | 4.8 | 2.5 | 50.3% | 2,130.9 | 240.4 | 11.3% | PASS |
| `zstd_lib_corpus -3 -T4` | 3,185,399 B | 568,920 / 568,920 | 5.60x / 5.60x | **0 B (bit-identical)** | 421.1 | 428.6 | 173.7 | 41.2% | 1,804.1 | 184.0 | 10.2% | PASS |
| `zstd_lib_corpus -3 --long` | 3,185,399 B | 553,214 / 553,214 | 5.76x / 5.76x | **0 B (bit-identical)** | 320.0 | 320.1 | 148.6 | 46.4% | 1,888.2 | 194.7 | 10.3% | PASS |
| `zstdr_rust_src -1` | 2,751,983 B | 647,110 / 647,110 | 4.25x / 4.25x | **0 B (bit-identical)** | 480.2 | 475.6 | 142.2 | 29.6% | 1,581.1 | 169.6 | 10.7% | PASS |
| `zstdr_rust_src -3` | 2,751,983 B | 581,818 / 581,818 | 4.73x / 4.73x | **0 B (bit-identical)** | 392.6 | 393.7 | 151.2 | 38.5% | 1,572.7 | 156.8 | 10.0% | PASS |
| `zstdr_rust_src -9` | 2,751,983 B | 480,125 / 480,125 | 5.73x / 5.73x | **0 B (bit-identical)** | 81.0 | 85.6 | 35.3 | 43.6% | 1,775.1 | 186.6 | 10.5% | PASS |
| `zstdr_rust_src -3 -T4` | 2,751,983 B | 581,818 / 581,818 | 4.73x / 4.73x | **0 B (bit-identical)** | 396.9 | 388.9 | 153.5 | 38.7% | 1,594.5 | 152.8 | 9.6% | PASS |
| `mixed_structured_4mb -1` | 4,194,304 B | 456,726 / 456,726 | 9.18x / 9.18x | **0 B (bit-identical)** | 1,734.2 | 1,732.6 | 587.6 | 33.9% | 5,155.2 | 1,062.8 | 20.6% | PASS |
| `mixed_structured_4mb -3` | 4,194,304 B | 458,573 / 458,573 | 9.15x / 9.15x | **0 B (bit-identical)** | 1,383.9 | 1,375.3 | 481.0 | 34.8% | 5,117.9 | 1,042.2 | 20.4% | PASS |
| `mixed_structured_4mb -9` | 4,194,304 B | 428,860 / 428,860 | 9.78x / 9.78x | **0 B (bit-identical)** | 265.1 | 256.0 | 111.3 | 42.0% | 6,455.1 | 1,646.2 | 25.5% | PASS |
| `mixed_structured_4mb -3 -T4` | 4,194,304 B | 458,573 / 458,573 | 9.15x / 9.15x | **0 B (bit-identical)** | 1,241.6 | 1,257.0 | 521.8 | 42.0% | 5,168.6 | 1,045.4 | 20.2% | PASS |
| `repetitive_ldm_2mb -3` | 2,097,152 B | 94,503 / 94,503 | 22.19x / 22.19x | **0 B (bit-identical)** | 2,618.9 | 2,567.8 | 1,146.1 | 43.8% | 6,809.2 | 2,257.4 | 33.2% | PASS |
| `repetitive_ldm_2mb -3 --long` | 2,097,152 B | 91,578 / 91,578 | 22.90x / 22.90x | **0 B (bit-identical)** | 761.0 | 760.7 | 444.7 | 58.4% | 8,251.3 | 2,902.7 | 35.2% | PASS |
| `incompressible_2mb -1` | 2,097,152 B | 2,097,214 / 2,097,214 | 1.00x / 1.00x | **0 B (bit-identical)** | 5,778.3 | 5,776.1 | 2,615.8 | 45.3% | 11,539.8 | 11,328.8 | 98.2% | PASS |
| `incompressible_2mb -3` | 2,097,152 B | 2,097,213 / 2,097,213 | 1.00x / 1.00x | **0 B (bit-identical)** | 5,609.1 | 5,675.5 | 4,345.3 | 77.5% | 11,663.4 | 11,647.9 | 99.9% | PASS |
| `small_record_4kb -3` | 4,096 B | 700 / 700 | 5.85x / 5.85x | **0 B (bit-identical)** | 626.4 | 620.9 | 262.9 | 42.0% | 1,711.4 | 328.1 | 19.2% | PASS |

## Dictionary Training & Prepared Dictionary Benchmarks

| Workload | Dict Size | Compressed (C / Rust) | Ratio | Byte Diff | C-opt Comp (MB/s) | `zstdr` Comp (MB/s) | C-opt Decomp (MB/s) | `zstdr` Decomp (MB/s) | Cross-Decode |
|----------|----------:|----------------------:|------:|-----------|------------------:|--------------------:|--------------------:|----------------------:|:------------:|
| `zstd_compress.c -3 -D rust_trained_dict` | 112,640 B | 74,179 / 74,179 | 4.66x | **0 B (bit-identical)** | 358.0 | 131.9 | 1,422.9 | 159.3 | PASS |
| `zstd_compress.c -3 -D c_trained_dict` | 112,640 B | 74,179 / 74,179 | 4.66x | **0 B (bit-identical)** | 351.2 | 128.2 | 1,420.0 | 156.6 | PASS |

## End-to-End CLI Wall-Clock Throughput

Measures full subprocess invocation (`zstd <flags> input -o output` and `zstd -d frame.zst -o output`) including process startup, file I/O, and checksum verification. Both CLIs decompress the identical C-produced `.zst` file.

| CLI Invocation | Raw Size | Byte Diff | C-opt Comp (MB/s) | C-scalar Comp (MB/s) | `zstdr` Comp (MB/s) | Rust / C-opt | C-opt Decomp (MB/s) | C-scalar Decomp (MB/s) | `zstdr` Decomp (MB/s) | Rust / C-opt |
|----------------|---------:|-----------|------------------:|---------------------:|--------------------:|-------------:|--------------------:|-----------------------:|----------------------:|-------------:|
| `zstd_lib_corpus -1 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 341.7 (±26.9) | 350.0 (±16.4) | 152.4 (±3.0) | 44.6% | 585.9 (±22.9) | 597.8 (±26.0) | 168.0 (±1.7) | 28.7% |
| `zstd_lib_corpus -3 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 289.0 (±12.8) | 289.5 (±6.7) | 140.0 (±0.9) | 48.4% | 539.8 (±31.9) | 545.3 (±44.3) | 149.9 (±4.5) | 27.8% |
| `zstd_lib_corpus -9 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 97.4 (±8.5) | 97.4 (±6.4) | 44.3 (±6.0) | 45.5% | 503.0 (±63.8) | 496.1 (±138.4) | 166.7 (±9.4) | 33.1% |
| `zstd_lib_corpus -19 --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 5.8 (±0.8) | 5.7 (±0.5) | 2.9 (±0.2) | 51.0% | 478.3 (±119.1) | 487.4 (±115.3) | 175.4 (±7.1) | 36.7% |
| `zstd_lib_corpus -3 -T4` | 3,185,399 B | **0 B (bit-identical)** | 289.4 (±13.1) | 292.6 (±7.7) | 147.5 (±4.1) | 51.0% | 568.6 (±24.8) | 568.1 (±35.9) | 155.1 (±3.5) | 27.3% |
| `zstd_lib_corpus -3 --long --single-thread` | 3,185,399 B | **0 B (bit-identical)** | 235.2 (±2.2) | 237.2 (±5.5) | 124.3 (±1.4) | 52.9% | 594.2 (±28.6) | 582.8 (±27.4) | 160.6 (±3.0) | 27.0% |
| `mixed_structured_4mb -3 --single-thread` | 4,194,304 B | **0 B (bit-identical)** | 565.6 (±12.6) | 569.3 (±19.0) | 281.2 (±6.7) | 49.7% | 907.7 (±44.1) | 896.8 (±86.9) | 494.9 (±17.8) | 54.5% |
| `mixed_structured_4mb -3 -T4` | 4,194,304 B | **0 B (bit-identical)** | 568.4 (±20.4) | 575.0 (±17.0) | 331.3 (±5.4) | 58.3% | 893.8 (±38.1) | 886.0 (±33.4) | 481.0 (±13.1) | 53.8% |

## Known Exclusions & Intentional Scope Limits

Tracked explicitly per [`docs/known-issues.md`](./known-issues.md):

- **Pure Safe Scalar Rust:** `zstdr` contains zero `unsafe` code, zero SIMD intrinsics, and zero hand-written assembly (unlike C `zstd`, which uses assembly Huffman decoders and SIMD/BMI2 helpers on supported targets).
- **External Formats:** Optional gzip/zlib, xz/lzma, and lz4 format wrappers are excluded; only native Zstandard frames (modern + legacy `v0.5`–`v0.7` read-only) are tested.
- **Accepted-but-No-Op CLI Flags:** `--mmap-dict` / `--no-mmap-dict` are accepted for CLI compatibility; dictionaries are loaded into safe owned Rust buffers.
- **Default Thread Count:** Absent `-T#` or `ZSTD_NBTHREADS`, `zstdr` uses `clamp(logical_cores / 4, 1, 4)` (use explicit `--single-thread` or `-T#` for reproducible thread counts).
- **Dictionary Shrinking:** `SearchOptions::shrink_max_regression` leaves shrinking disabled, matching upstream `1.5.7` public optimizer behavior.
