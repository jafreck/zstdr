# zstdr

Pure **native Rust** port of the [Zstandard (`zstd`)](https://github.com/facebook/zstd) compression library and CLI (`v1.5.7`), with **zero FFI**, zero `extern "C"`, and zero C wrapper crates.

Across all positive compression levels (`1..=22`), negative fast levels (`--fast`), multithreaded compression (`-T4`), long-distance matching (`--long`), and dictionary workflows (`--train` / `-D`), `zstdr` produces **bit-for-bit identical compressed output** to the reference C `zstd` 1.5.7 binary and passes full bidirectional C ↔ Rust decompression interoperability.

---

## Highlights

- **Zero FFI & quarantined `unsafe`:** Verified deterministically across every `.rs` file and `Cargo.toml` manifest — 0 `extern "C"`, 0 C-wrapper/FFI crates (`zstd-sys`, `libc`, `bindgen`, `cc`), and **both main crates** (`zstdr` and `zstdr-cli`) unconditionally enforce `#![forbid(unsafe_code)]`. All pointer/SIMD hot paths are quarantined in the minimal zero-dependency [`crates/zstdr-accel`](./crates/zstdr-accel) leaf crate (`cargo build --release --no-default-features` omits it for 0 `unsafe` across the entire dependency graph).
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
| `zstdr-accel` | [`crates/zstdr-accel`](./crates/zstdr-accel) | Optional zero-dependency leaf crate quarantining audited pointer & NEON/SSE2 SIMD hot-path kernels |
| `zstdr` | [`crates/zstdr`](./crates/zstdr) | Unified `#![forbid(unsafe_code)]` Rust library: modern encoder/decoder, streaming, multithreaded compression, prepared dictionaries, legacy (`v0.5`–`v0.7`) readers, dictionary training (`COVER`, `fastCover`, `divsufsort`), and wire/entropy primitives |
| `zstdr-cli` | [`crates/zstdr-cli`](./crates/zstdr-cli) | `zstd` CLI binary (`#![forbid(unsafe_code)]`), file/stdio streaming I/O, benchmarking, synthetic data generators, and trace logging |

---

## Quick Start

### As a Rust library

Add `zstdr` to your project:

```bash
cargo add zstdr
```

Or in `Cargo.toml` (add `default-features = false` for 0 `unsafe` across the entire dependency graph):

```toml
[dependencies]
zstdr = "0.2.0"
```

```rust
use zstdr::{compress, compress_bound, decompress, Result};

fn round_trip(input: &[u8]) -> Result<Vec<u8>> {
    let mut compressed = vec![0; compress_bound(input.len())?];
    let written = compress(input, &mut compressed, 3)?;
    let mut restored = vec![0; input.len()];
    let produced = decompress(&compressed[..written], &mut restored)?;
    restored.truncate(produced);
    Ok(restored)
}
```

### As a CLI (`zstd`)

Install from crates.io (the executable is named `zstd`):

```bash
cargo install zstdr-cli --locked
```

Or download a prebuilt Unix/macOS binary archive from [GitHub Releases](https://github.com/jafreck/zstdr/releases).

### Building from source

```bash
# Build all crates and the `zstd` CLI binary
cargo build --release

# Run the full workspace test suite
cargo test --workspace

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

## Publishing & GitHub Releases

`main` requires pull requests, passing **Policy, Workspace Tests & Differential
Smoke** with an up-to-date branch, and resolved review conversations. No approval
is required for solo maintenance. Administrators are subject to these rules;
force pushes and branch deletion are disabled.

The [release workflow](./.github/workflows/release.yml) is manually dispatched
from `main` and deploys through the main-only `crates-io` environment. It verifies
workspace tests and registry-ready packages, builds prebuilt Unix/macOS `zstd`
CLI binaries (`x86_64`/`aarch64` Linux and macOS), publishes missing crate
versions in dependency order (`zstdr-accel` -> `zstdr` -> `zstdr-cli`), and
creates a GitHub release `v<workspace version>` with generated release notes,
`.crate` source archives, prebuilt CLI tarballs, and `SHA256SUMS.txt`. No
long-lived publishing token is stored in GitHub.

### One-time bootstrap (per new crate)

crates.io trusted publishing requires existing crates, so any newly introduced
crate (such as `zstdr-cli` in `0.2.0`) needs an initial authenticated upload
from the maintainer's Cargo account:

1. Merge the release setup through a passing pull request and check out clean,
   current `main`. Use current stable Cargo with workspace publishing support.
2. Run `cargo login` locally (never paste the token into an issue or chat), then
   `python3 tools/release.py publish`. Cargo verifies the packaged builds and
   waits for each dependency to appear in the registry index. The helper skips
   versions already published, so interrupted uploads can be resumed.
3. In crates.io settings for **each** of `zstdr-accel`, `zstdr`, and
   `zstdr-cli`, add a GitHub trusted publisher with owner **jafreck**,
   repository **zstdr**, workflow **release.yml**, and environment
   **crates-io**.
4. Run `gh workflow run release.yml --repo jafreck/zstdr --ref main`. This skips
   already-published crate versions and creates the GitHub release with crate
   archives and prebuilt CLI binaries.

> *Note:* The `0.1.0` internal crates (`zstdr-core`, `zstdr-legacy`,
> `zstdr-codec`, `zstdr-train`) were consolidated into `zstdr` starting in
> `0.2.0` and are no longer published separately.

See the [crates.io trusted publishing documentation](https://crates.io/docs/trusted-publishing).
The workflow fails explicitly if authentication, packaging, or publishing fails;
it does not create a success release after a failed publish.

### Subsequent releases

Update `[workspace.package].version` and every internal dependency's `version`
requirement, regenerate `Cargo.lock` with `cargo generate-lockfile`, and merge a
passing pull request. Validate locally with:

```sh
python3 -m unittest discover -s tools -p test_release.py
python3 tools/release.py check
cargo publish --workspace --locked --dry-run
```

Dispatch the workflow from `main` to publish using short-lived OIDC credentials
and create the matching GitHub release. A failed partial publish can be retried;
already-published versions are not re-uploaded. Do not move release tags or reuse
published versions for changed code.

## License

BSD-3-Clause; see [LICENSE](./LICENSE). The upstream Meta/Facebook Zstandard
copyright and license notices are retained in every published crate.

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
