# zstdr

Pure **native Rust** port of the [Zstandard (`zstd`)](https://github.com/facebook/zstd) compression library and CLI (`v1.5.7`), with **zero FFI**, zero `extern "C"`, and zero C wrapper crates.

Across all positive compression levels (`1..=22`), negative fast levels (`--fast`), multithreaded compression (`-T4`), long-distance matching (`--long`), and dictionary workflows (`--train` / `-D`), `zstdr` produces **bit-for-bit identical compressed output** to the reference C `zstd` 1.5.7 binary and passes full bidirectional C ↔ Rust decompression interoperability.

---

## Highlights

- **Zero FFI & quarantined `unsafe`:** Verified deterministically across every `.rs` file and `Cargo.toml` manifest — 0 `extern "C"`, 0 C-wrapper/FFI crates (`zstd-sys`, `libc`, `bindgen`, `cc`), and **all 5 main crates** (`zstd-core`, `zstd-legacy`, `zstd-codec`, `zstd-train`, `zstd`) unconditionally enforce `#![forbid(unsafe_code)]`. All pointer/SIMD hot paths are quarantined in the minimal zero-dependency [`crates/zstd-accel`](./crates/zstd-accel) leaf crate (`cargo build --release --no-default-features` omits it for 0 `unsafe` across the entire dependency graph).
- **Full Zstandard 1.5.7 codec & CLI:**
  - All match-finding strategies (fast, double-fast, lazy, lazy2, binary-tree lazy2, optimal / ultra parsers)
  - FSE and Huffman entropy coding (including 4-stream and 1-stream layouts) and XXH64 checksums
  - Streaming compression & decompression, multithreaded compression (`-T`), and long-distance matching (`--long`)
  - Dictionary training (`COVER`, `fastCover`, `divsufsort` via `--train`) and prepared dictionary compression/decompression (`-D`)
  - Legacy frame decoding (`v0.5`–`v0.7`)
- **Comprehensive C ↔ Rust parity & benchmark suite:** 740+ automated Rust tests (including library and CLI differential suites), an exhaustive sharded `131,095`-level sweep (`-131072..=22`), pairwise configuration & seeded randomized differential testing, and release-build in-memory & CLI throughput benchmarks against pinned C `zstd` 1.5.7.

---

## Workspace Layout

| Crate | Path | Responsibility |
|-------|------|----------------|
| `zstd-accel` | [`crates/zstd-accel`](./crates/zstd-accel) | Optional zero-dependency leaf crate quarantining audited pointer & NEON/SSE2 SIMD hot-path kernels |
| `zstd-core` | [`crates/zstd-core`](./crates/zstd-core) | Shared wire types, error codes, bitstreams, xxHash64, scalar FSE & Huffman codecs, and worker job queues |
| `zstd-legacy` | [`crates/zstd-legacy`](./crates/zstd-legacy) | Historical Zstandard frame dispatcher and `v0.5`–`v0.7` decoders |
| `zstd-codec` | [`crates/zstd-codec`](./crates/zstd-codec) | Modern frame encoder/decoder, match finders, prepared dictionaries, multithreaded worker coordinator, and ZBUFF adapters |
| `zstd-train` | [`crates/zstd-train`](./crates/zstd-train) | In-memory dictionary training (`COVER`, `fastCover`, and `divsufsort`) |
| `zstd` | [`crates/zstd`](./crates/zstd) | `zstd` CLI binary, file/stdio streaming I/O, benchmarking, synthetic data generators, and trace logging |

---

## Quick Start

```bash
# Build all crates and the `zstd` CLI binary
cargo build --release

# Run the full workspace test suite (734 tests)
cargo test

# Compress and decompress with the native Rust CLI
./target/release/zstd -3 input.txt -o input.txt.zst
./target/release/zstd -d input.txt.zst -o restored.txt
```

---

## Benchmarks & Compatibility

See [`docs/benchmarks.md`](./docs/benchmarks.md) (generated from [`docs/benchmark-results.json`](./docs/benchmark-results.json)) for verified C `zstd` 1.5.7 (optimized and scalar builds) vs. `zstdr` compression ratios, bit-for-bit compressed output comparisons across all positive levels (`1..=22`) and fast levels, bidirectional C ↔ Rust interoperability results, and release-build in-memory library & end-to-end CLI throughput benchmarks.

```bash
# Build the pinned C zstd 1.5.7 reference (outside Cargo, zero FFI)
tools/parity/build_reference.sh --from-source --build-scalar

# Run the full parity suite (policy + workspace tests + 131,095-level sweep + pairwise/random)
python3 tools/parity/run_parity_suite.py --mode full

# Re-run release benchmarks and regenerate docs/benchmarks.md
python3 tools/parity/run_parity_suite.py --mode bench
```

Additional generated documentation lives in [`docs/`](./docs):
- [Architecture Guide](./docs/architecture-guide.md)
- [API Reference](./docs/api-reference.md)
- [Developer Guide](./docs/developer-guide.md)
- [Migration Summary](./docs/migration-summary.md)
- [Decision Log](./docs/decision-log.md)
- [Known Issues](./docs/known-issues.md)

---

## How This Implementation Was Generated

`zstdr` was generated autonomously from the C Zstandard `1.5.7` source (114 C/header files across `lib/` and `programs/`) using **[AAMF — Autonomous Agent Migration Framework](https://github.com/jafreck/AAMF)** with SCIP-based code intelligence (`@jafreck/lore`) and shadow-Git transactional verification.

### Migration Summary

| Metric | Value |
|--------|-------|
| **Migration Framework** | [jafreck/AAMF](https://github.com/jafreck/AAMF) |
| **Upstream Reference** | [facebook/zstd](https://github.com/facebook/zstd) `v1.5.7` (114 C/H files) |
| **Output** | 5 Rust crates, 91 `.rs` files (75,533 LOC), 734 tests, **0 `unsafe`** |
| **Migration Tasks** | 140 / 140 completed across 28 sync-epochs |
| **Total Agent Invocations** | 947 (`gpt-6.2-sol` & `gpt-6.2-astra` via Copilot CLI) |
| **Migration Cost (Tokens)** | **594,322,226 total tokens** across all invocations (`53,839,252` uncached input · `533,711,108` cached input · `6,771,866` output; 90.8% input cache hit rate) |
| **Estimated Public API Cost** | `~$323` *(estimated from token counts at $2.00 / 1M uncached input, $0.20 / 1M cached input, $16.00 / 1M output)* |
| **Cumulative Wall Time** | `24h 26m 14s` across resumable checkpoints |
| **Black-Box Verification** | Passed `--policy` (0 safety/FFI violations) and `--differential` (bidirectional C ↔ Rust interop) on first attempt |

### Migration Cost (Token Breakdown by Model)

All token counts below include every agent invocation across Phases 2–6 (including retries and rolled-back transactions):

| Model | Invocations | Uncached Input | Cached Input | Output | Total Tokens |
|-------|------------:|---------------:|-------------:|-------:|-------------:|
| `gpt-6.2-sol` | 874 | 48,846,653 | 487,571,387 | 5,661,286 | 542,079,326 |
| `gpt-6.2-astra` | 73 | 4,992,599 | 46,139,721 | 1,110,580 | 52,242,900 |
| **Total** | **947** | **53,839,252** | **533,711,108** | **6,771,866** | **594,322,226** |

> *Estimated total cost assuming public API pricing ($2.00 / 1M uncached input, $0.20 / 1M cached input, $16.00 / 1M output): **~$323** (`~$286` `gpt-6.2-sol` + `~$37` `gpt-6.2-astra`). Accepted-checkpoint total excluding rolled-back attempts: 586,367,665 tokens.*

### Agents Used

AAMF orchestrated **11 specialized agent roles** across Phases 2–6 (Phases 0, 1, and 8 are deterministic runtime phases):

| Agent | Phase(s) | Invocations | Total Tokens | Role |
|-------|----------|------------:|-------------:|------|
| `knowledge-builder` | 2 | 29 | 27,613,000 | Built chunked architectural & module documentation from the Lore SCIP index |
| `migration-planner` | 3 | 1 | 614,049 | Designed the 5-crate workspace topology and migration strategy |
| `adjudicator` | 3 | 1 | 81,521 | Evaluated competing architecture strategies and finalized the layering decision |
| `interface-contract-designer` | 3 | 5 | 3,938,712 | Authored and compiled cross-crate Rust API contracts before Phase 4 fan-out |
| `code-migrator` | 4, 5 | 263 | 232,543,248 | Translated all 140 dependency-ordered C tasks into safe Rust |
| `parity-verifier` | 4 | 322 | 127,734,578 | Audited each migrated task for behavioral parity against the C reference |
| `parity-failure-resolver` | 4, 5 | 204 | 125,856,711 | Diagnosed and repaired parity, build, and test failures at serial barriers |
| `test-writer` | 4, 6 | 90 | 36,036,620 | Authored unit tests per epoch-unit and 6 end-to-end test suites |
| `final-parity-checker` | 5 | 30 | 38,658,485 | Performed parallel per-crate post-migration parity audits until convergence |
| `e2e-test-crafter` | 6 | 1 | 419,799 | Planned the 6 end-to-end integration test suites |
| `documentation-writer` | 6 | 1 | 825,503 | Generated the 6 guides under [`docs/`](./docs) |

---

## Related Projects

| Project | Description |
|---------|-------------|
| [facebook/zstd](https://github.com/facebook/zstd) | Upstream C Zstandard `1.5.7` reference implementation |
| [jafreck/AAMF](https://github.com/jafreck/AAMF) | Autonomous Agent Migration Framework that generated this port |
| [jafreck/lz4r](https://github.com/jafreck/lz4r) | Native Rust LZ4 port also migrated with AAMF |
