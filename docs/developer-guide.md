# Developer guide

**Zstandard reference:** `1.5.7` · **Workspace version:** `0.1.0` · **MSRV:** Rust `1.97`

Use Rust `>= 1.97` (2021 edition) with Cargo on Unix/macOS. There are six local workspace members, zero external runtime dependencies, and no C compiler, native Zstandard library, or build-time configuration required. By default, `unsafe-accel` enables audited pointer/SIMD hot-path kernels in the leaf crate `zstd-accel`; pass `--no-default-features` to build with 0 `unsafe` across the entire dependency graph.

## Build and test

From the workspace root (the directory containing `Cargo.toml`):

```sh
cargo build --locked
./target/debug/zstd --version
cargo test --workspace --locked
```

Build with `cargo build --release --locked` for performance work (`target/release/zstd`). Use `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked` for Rust API docs. To focus on library streaming and CLI frame tests:

```sh
cargo test -p zstdr-codec --test e2e_public_streams
cargo test -p zstdr --test e2e_cli_files --test e2e_modern_frames \
  --test e2e_legacy_frames --test e2e_dictionaries --test e2e_worker_frames
```

## Use the CLI

```sh
# Use a directory where the output names do not already exist.
./target/debug/zstd -3 --check -o sample.zst sample.txt
./target/debug/zstd -d -o restored.txt sample.zst
./target/debug/zstd --test sample.zst
printf '%s\n' 'example' | ./target/debug/zstd -1 -c | ./target/debug/zstd -dc

# With an existing dictionary:
./target/debug/zstd -9 -D corpus.dict -o item.zst item.txt
./target/debug/zstd -d -D corpus.dict -o item.restored item.zst
```

| Flag or setting | Behavior |
| --- | --- |
| `-1`, `-3`, `-9` | Compression levels. Level 3 is the normal default; `ZSTD_CLEVEL` can supply a default when no level flag is given. |
| `-d`, `-c`, `-o FILE` | Decode, write data to stdout, or select a destination file, respectively. No inputs or `-` selects stdin. Source files are kept by default. Multiple inputs sent to one compressed output produce successive frames. |
| `-f`, `-q` | Force permits overwriting an existing destination but does not permit self-overwrite, including hard links. On decode to stdout it also allows unrecognized bytes to pass through by default; use `--no-pass-through` to disable that behavior. Quiet reduces diagnostics on stderr; twice can suppress errors, but failure still exits nonzero. |
| `-D FILE`, `--train` | Use existing raw/formatted dictionary bytes, or train a new formatted dictionary from sample files. For example, `./target/debug/zstd --train -o corpus.dict samples/*`. Each file is a separate sample. |
| `--check`, `--no-check`, `--test` | Enable/disable writing checksums during compression or verifying a present checksum during decompression. The CLI default is on. `--test` validates without emitting plaintext; `--check` alone does not select test mode. |
| `-T#`, `ZSTD_NBTHREADS`, `--single-thread` | An explicit `-T#` sets compression thread selection (`-T0` detects cores); otherwise the environment can supply a compression worker count. With neither, the implementation uses logical cores divided by four, clamped to `1..=4`. `--single-thread` selects the serial path. Encoder workers do not enable parallel decode. |

Use `--help` for more options, with the exceptions listed in [known issues](known-issues.md). For scripts, distinguish binary stdout from diagnostics and inspect the exit status; partial output from a failed decode is not a validated result.

## Development workflow

Registry package names are `zstdr` and `zstdr-*`; source directories, Rust library names (`zstd`, `zstd_codec`, etc.), and the `zstd` executable are unchanged.

Before opening a pull request, run the full local verification suite:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy --workspace --all-targets --no-default-features --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
cargo test --workspace --locked
python3 tools/parity/run_parity_suite.py --mode policy
```

Private helpers used only by parity tests are gated with `#[cfg(test)]`. Intentionally retained upstream compatibility scaffolding has scoped, reasoned lint allowances; allocation-sensitive public results and CLI resources are not boxed just to satisfy size/style lints.

Keep wire and entropy changes in `zstd-core`, frame behavior in `zstd-codec` or `zstd-legacy`, audited pointer/SIMD hot paths strictly in `zstd-accel`, and filesystem policy in `zstd`. For new frame behavior, use focused tests in the owning crate and include fragmented input, short output, or checked error cases where relevant. Keep the local path dependency graph acyclic and do not add FFI, C wrappers, external codec dependencies, or `unsafe` code outside `zstd-accel`.

When comparing wire behavior, use a separately built C reference outside the target build (`tools/parity/build_reference.sh --from-source`). Verify both C encode → Rust decode and Rust encode → C decode, comparing restored bytes, compressed output parity, and frame metadata. Keep the reference executable distinct from `target/debug/zstd`; the port never invokes it as a fallback.

## Publishing & GitHub Releases

`main` requires pull requests, passing **Policy, Workspace Tests & Differential Smoke** with an up-to-date branch, and resolved review conversations. Force pushes and branch deletion are disabled.

The [release workflow](../.github/workflows/release.yml) is manually dispatched from `main` and deploys through the main-only `crates-io` environment using crates.io Trusted Publishing (short-lived OIDC credentials; no long-lived token is stored in GitHub). It verifies formatting, clippy, docs, policy, workspace tests, and registry-ready packages, publishes missing versions in dependency order via [`tools/release.py`](../tools/release.py), and creates a GitHub release `v<workspace version>` with generated release notes and all six `.crate` source archives.

To cut a new release:

1. Update `[workspace.package].version` in root `Cargo.toml`, update every internal dependency `version` requirement across `crates/*/Cargo.toml`, update [`CHANGELOG.md`](../CHANGELOG.md), and regenerate `Cargo.lock` with `cargo generate-lockfile`.
2. Validate locally before opening the release PR:

   ```sh
   python3 -m unittest discover -s tools -p test_release.py
   python3 tools/release.py check
   cargo publish --workspace --locked --dry-run
   ```

3. Merge the passing pull request into `main`, then dispatch the release workflow:

   ```sh
   gh workflow run release.yml --repo jafreck/zstdr --ref main
   ```

A failed partial publish can be retried; already-published crate versions are skipped automatically. Do not move release tags or reuse published versions for changed code.

See the [architecture guide](architecture-guide.md) for module ownership and the [API reference](api-reference.md) for buffer and recovery contracts.
