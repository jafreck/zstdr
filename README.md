# zstdr

[![Crates.io](https://img.shields.io/crates/v/zstdr.svg)](https://crates.io/crates/zstdr)
[![docs.rs](https://docs.rs/zstdr-codec/badge.svg)](https://docs.rs/zstdr-codec)
[![CI](https://github.com/jafreck/zstdr/actions/workflows/ci.yml/badge.svg)](https://github.com/jafreck/zstdr/actions/workflows/ci.yml)
[![Parity](https://github.com/jafreck/zstdr/actions/workflows/parity.yml/badge.svg)](https://github.com/jafreck/zstdr/actions/workflows/parity.yml)
[![Release](https://github.com/jafreck/zstdr/actions/workflows/release.yml/badge.svg)](https://github.com/jafreck/zstdr/actions/workflows/release.yml)
[![MSRV 1.97+](https://img.shields.io/badge/rustc-1.97+-orange.svg)](Cargo.toml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

A zero-dependency, native Rust port of the **[Zstandard (`zstd`)](https://github.com/facebook/zstd) 1.5.7** compression library and CLI, with zero FFI and zero C wrapper crates.

- **Zero FFI & quarantined `unsafe`:** Built on Rust `std` alone with 0 `extern "C"` and 0 external runtime dependencies. All five main crates (`zstdr-core`, `zstdr-legacy`, `zstdr-codec`, `zstdr-train`, `zstdr`) unconditionally enforce `#![forbid(unsafe_code)]`; audited pointer and NEON/SSE2 SIMD hot-path kernels are isolated in the optional [`crates/zstd-accel`](crates/zstd-accel) leaf crate (`--no-default-features` builds with 0 `unsafe` across the entire dependency graph).
- **Full Zstandard 1.5.7 codec & CLI:** Supports all compression levels (`-131072..=22`), all match-finding strategies (fast, double-fast, lazy, lazy2, binary-tree lazy2, optimal/ultra), FSE and Huffman entropy coding (1-stream and 4-stream), XXH64 checksums, streaming I/O, multithreaded compression (`-T`), long-distance matching (`--long`), dictionary training (`COVER`, `fastCover`, `divsufsort` via `--train`) and prepared dictionaries (`-D`), and read-only legacy frame decoding (`v0.5`–`v0.7`).
- **Bit-for-bit C `zstd` 1.5.7 parity:** Produces bit-for-bit identical compressed frames to upstream C `zstd` `1.5.7` across all positive levels (`1..=22`), negative fast levels, multithreaded (`-T4`), LDM (`--long`), and dictionary workflows, with full bidirectional C ↔ Rust interoperability.
- **Fast native performance:** Reaches **~83–92% of C `zstd`** compression throughput across levels `-5..=12` and **~80–85%** decompression throughput on Apple Silicon.

## Quickstart

Requires Rust `>= 1.97` (2021 edition).

### CLI

Install the native Rust `zstd` CLI from crates.io or build from source:

```sh
cargo install zstdr --locked
# or build from source:
cargo build --release --locked
```

Compress, decompress, verify, or train dictionaries:

```sh
zstd -3 input.txt -o input.txt.zst
zstd -d input.txt.zst -o restored.txt
zstd --test input.txt.zst
zstd --train -o corpus.dict samples/*
```

### Library

Compression and decompression APIs live in `zstdr-codec` (imported as `zstd_codec` — not the unrelated C-binding `zstd` crate):

```sh
cargo add zstdr-codec --rename zstd-codec
```

```rust
use zstd_codec::{compress, compress_bound, decompress, DEFAULT_COMPRESSION_LEVEL};

fn main() -> zstd_codec::Result<()> {
    let input = b"Zstandard compression in pure native Rust with zero FFI.";
    let mut compressed = vec![0u8; compress_bound(input.len())?];
    let written = compress(input, &mut compressed, DEFAULT_COMPRESSION_LEVEL)?;

    let mut restored = vec![0u8; input.len()];
    let produced = decompress(&compressed[..written], &mut restored)?;
    assert_eq!(&restored[..produced], input);
    Ok(())
}
```

For a 100% safe build with zero `unsafe` anywhere in the dependency graph, disable default features:

```toml
[dependencies]
zstd-codec = { package = "zstdr-codec", version = "0.1.0", default-features = false }
```

See [docs.rs/zstdr-codec](https://docs.rs/zstdr-codec) and [`docs/api-reference.md`](docs/api-reference.md) for streaming, dictionaries, and training APIs.

## Workspace Layout

| Crate | Path | Responsibility |
| --- | --- | --- |
| `zstdr-accel` | [`crates/zstd-accel`](crates/zstd-accel) | Optional zero-dependency leaf crate quarantining audited pointer & NEON/SSE2 SIMD hot-path kernels |
| `zstdr-core` | [`crates/zstd-core`](crates/zstd-core) | Shared wire types, error codes, bitstreams, xxHash32/64, scalar FSE & Huffman codecs, and worker job queues |
| `zstdr-legacy` | [`crates/zstd-legacy`](crates/zstd-legacy) | Read-only historical Zstandard frame dispatcher and `v0.5`–`v0.7` decoders |
| `zstdr-codec` | [`crates/zstd-codec`](crates/zstd-codec) | Modern frame encoder/decoder, match finders, prepared dictionaries, multithreaded worker coordinator, and ZBUFF adapters |
| `zstdr-train` | [`crates/zstd-train`](crates/zstd-train) | In-memory dictionary training (`COVER`, `fastCover`, and `divsufsort`) |
| `zstdr` | [`crates/zstd`](crates/zstd) | `zstd` CLI binary, file/stdio streaming I/O, benchmarking, synthetic data generators, and trace logging |

## Migration Provenance

`zstdr` was migrated autonomously from upstream C [facebook/zstd](https://github.com/facebook/zstd) `v1.5.7` (114 C/header files across `lib/` and `programs/`) using **[AAMF — Autonomous Agent Migration Framework](https://github.com/jafreck/AAMF)** with SCIP-based code intelligence, then tuned with quarantined acceleration kernels in `zstdr-accel`.

| Metric | Value |
| --- | --- |
| Upstream baseline | [facebook/zstd](https://github.com/facebook/zstd) `v1.5.7` (114 C/H files) |
| Initial AAMF migration output | 5 crates, 91 `.rs` files (75,533 LOC), 734 tests, `0` `unsafe` |
| Current workspace | 6 crates, 101 `.rs` files (~82k LOC), 752 tests (`5` crates `#![forbid(unsafe_code)]`, optional `zstdr-accel`) |
| Migration execution | 140 / 140 tasks across 28 sync-epochs, 947 agent calls (`gpt-6.2-sol` & `gpt-6.2-astra`), 24h 26m wall time |
| Token usage | 594.3M total (533.7M cached input / 53.8M uncached input / 6.8M output; ~$323 est. public API cost) |
| Verification | 752 Rust tests (including doctests) + **131,095-level** exhaustive sweep (`-131072..=22`) + 18 pairwise configs + 50 seeded randomized C ↔ Rust checks |

<details>
<summary>Detailed AAMF token breakdown by model and agent role</summary>

#### Token Breakdown by Model (Phases 2–6, including retries)

| Model | Invocations | Uncached Input | Cached Input | Output | Total Tokens |
| --- | ---: | ---: | ---: | ---: | ---: |
| `gpt-6.2-sol` | 874 | 48,846,653 | 487,571,387 | 5,661,286 | 542,079,326 |
| `gpt-6.2-astra` | 73 | 4,992,599 | 46,139,721 | 1,110,580 | 52,242,900 |
| **Total** | **947** | **53,839,252** | **533,711,108** | **6,771,866** | **594,322,226** |

*Accepted-checkpoint total excluding rolled-back attempts: 586,367,665 tokens. Estimated cost assumes $2.00 / 1M uncached input, $0.20 / 1M cached input, and $16.00 / 1M output.*

#### Agents Used (11 specialized roles)

| Agent | Phase(s) | Invocations | Total Tokens | Role |
| --- | --- | ---: | ---: | --- |
| `knowledge-builder` | 2 | 29 | 27,613,000 | Built chunked architectural & module documentation from the SCIP index |
| `migration-planner` | 3 | 1 | 614,049 | Designed the 5-crate workspace topology and migration strategy |
| `adjudicator` | 3 | 1 | 81,521 | Evaluated competing architecture strategies and finalized layering |
| `interface-contract-designer` | 3 | 5 | 3,938,712 | Authored and compiled cross-crate Rust API contracts |
| `code-migrator` | 4, 5 | 263 | 232,543,248 | Translated all 140 dependency-ordered C tasks into safe Rust |
| `parity-verifier` | 4 | 322 | 127,734,578 | Audited each migrated task for behavioral parity against C |
| `parity-failure-resolver` | 4, 5 | 204 | 125,856,711 | Diagnosed and repaired parity, build, and test failures |
| `test-writer` | 4, 6 | 90 | 36,036,620 | Authored unit tests and 6 end-to-end test suites |
| `final-parity-checker` | 5 | 30 | 38,658,485 | Performed parallel per-crate post-migration parity audits |
| `e2e-test-crafter` | 6 | 1 | 419,799 | Planned the 6 end-to-end integration test suites |
| `documentation-writer` | 6 | 1 | 825,503 | Generated the guides under `docs/` |

</details>

## Benchmarks

Benchmarks compare `zstdr` (`cargo build --release`) against pinned upstream C **`zstd` `1.5.7`** (`-O3`, built outside Cargo with zero FFI) across 5 interleaved warmed-up trials per case (≥120 ms/sample, median reported) on an Apple M2 Max (12 cores, 64 GiB RAM, macOS arm64, `rustc 1.100.1`, `Apple clang 21.0.0`). All decoders are fed identical C-produced frames, and every workload below produces **0 B (bit-identical)** compressed output and passes bidirectional cross-decode.

### In-Memory Library — Selected Levels (`zstd_compress.c`, 345.5 KB)

| Level | Ratio | Byte Diff | C-opt Comp | `zstdr` Comp | Rust / C | C-opt Decomp | `zstdr` Decomp | Rust / C |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `-5` | 3.04× | **0 B** | 565.8 MB/s | 482.7 MB/s | 85.3% | 1,940.8 MB/s | 1,640.3 MB/s | 84.5% |
| `-1` | 3.65× | **0 B** | 520.0 MB/s | 441.3 MB/s | 84.9% | 1,840.4 MB/s | 1,571.4 MB/s | 85.4% |
| `1` | 4.24× | **0 B** | 493.2 MB/s | 418.9 MB/s | 84.9% | 1,729.5 MB/s | 1,411.7 MB/s | 81.6% |
| `3` | 4.55× | **0 B** | 417.2 MB/s | 347.8 MB/s | 83.3% | 1,664.2 MB/s | 1,394.9 MB/s | 83.8% |
| `9` | 5.22× | **0 B** | 85.2 MB/s | 74.8 MB/s | 87.8% | 1,885.0 MB/s | 1,515.9 MB/s | 80.4% |
| `12` | 5.32× | **0 B** | 56.5 MB/s | 51.8 MB/s | 91.6% | 1,931.6 MB/s | 1,541.5 MB/s | 79.8% |
| `19` | 5.73× | **0 B** | 5.6 MB/s | 3.1 MB/s | 55.8% | 1,965.5 MB/s | 1,604.7 MB/s | 81.6% |

### Multi-Corpus, Multithreaded, LDM & CLI (`zstd_lib_corpus`, 3.19 MB)

| Workload | Ratio | Byte Diff | C-opt Comp | `zstdr` Comp | Rust / C | C-opt Decomp | `zstdr` Decomp | Rust / C |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Library `-3` | 5.60× | **0 B** | 489.7 MB/s | 386.9 MB/s | 79.0% | 1,938.9 MB/s | 1,586.9 MB/s | 81.8% |
| Library `-3 -T4` | 5.60× | **0 B** | 472.5 MB/s | 400.5 MB/s | 84.8% | 1,965.8 MB/s | 1,607.0 MB/s | 81.7% |
| Library `-3 --long` | 5.76× | **0 B** | 342.5 MB/s | 281.0 MB/s | 82.0% | 2,023.2 MB/s | 1,651.6 MB/s | 81.6% |
| End-to-end CLI `-3 -T4` | 5.60× | **0 B** | 301.7 MB/s | 248.3 MB/s | 82.3% | 578.6 MB/s | 439.0 MB/s | 75.9% |

See [`docs/benchmarks.md`](docs/benchmarks.md) (generated from [`docs/benchmark-results.json`](docs/benchmark-results.json)) for all 24 tested levels (`-5`, `-1`, `1..=22`), 7 corpora, dictionary benchmarks, and C-scalar comparisons. To reproduce locally:

```sh
tools/parity/build_reference.sh --from-source --build-scalar
python3 tools/parity/run_parity_suite.py --mode full   # policy + tests + 131,095-level sweep + pairwise/random
python3 tools/parity/run_parity_suite.py --mode bench  # regenerate docs/benchmarks.md
```

## Documentation & Contributing

- [Architecture Guide](docs/architecture-guide.md) · [API Reference](docs/api-reference.md) · [Developer Guide](docs/developer-guide.md)
- [Benchmarks & Parity](docs/benchmarks.md) · [Migration Summary](docs/migration-summary.md) · [Decision Log](docs/decision-log.md) · [Known Issues](docs/known-issues.md)
- [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

Licensed under the **3-Clause BSD License** (`BSD-3-Clause`), matching upstream Zstandard. See [LICENSE](LICENSE) for the full text and [NOTICE](NOTICE) for upstream Zstandard, xxHash, FiniteStateEntropy, and `libdivsufsort` copyright attributions.
