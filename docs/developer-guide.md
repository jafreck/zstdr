# Developer guide

**Date:** 2026-12-05 (UTC) · **Migration version:** `0.1.0` (Zstandard reference `1.5.7`)

Use a current stable Rust toolchain with Cargo on Unix/macOS. The workspace uses Rust 2021 and does not declare a minimum supported Rust version. There are five local workspace members, no registry runtime dependencies, and no C compiler, native Zstandard library, or build-time configuration required. The `safe-rust-scalar-default` profile describes built-in behavior, not a Cargo feature to enable.

## Build and test

From the workspace root (the directory containing `Cargo.toml`):

```sh
cargo build
./target/debug/zstd --version
cargo test --workspace
```

Build with `cargo build --release` for performance work; that binary is `target/release/zstd`. Use `cargo doc --workspace --no-deps` for Rust API docs. To focus on library streaming and then CLI frame tests:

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

Registry package names are `zstdr` and `zstdr-*`; source directories, Rust
library names (`zstd`, `zstd_codec`, etc.), and the `zstd` executable are
unchanged. See the [release instructions](../README.md#publishing--github-releases)
for publishing and version updates.

Before committing, run `cargo fmt --all -- --check` and
`cargo clippy --workspace --all-targets -- -D warnings`. Private helpers used
only by parity tests are gated with `#[cfg(test)]`. Intentionally retained
upstream compatibility scaffolding has scoped, reasoned lint allowances;
allocation-sensitive public results and CLI resources are not boxed just to
satisfy size/style lints.

Keep wire and entropy changes in `zstd-core`, frame behavior in `zstd-codec` or `zstd-legacy`, and filesystem policy in `zstd`. For new frame behavior, use focused tests in the owning crate and include fragmented input, short output, or checked error cases where relevant. Use standard Rust types, checked offsets, and explicit endian conversions. Keep the local path dependency graph acyclic and do not add FFI, C wrappers, external codec dependencies, or unsafe code.

When comparing wire behavior, use a separately built C reference outside the target build. Verify both C encode → Rust decode and Rust encode → C decode, comparing plaintext and required frame metadata. Keep the reference executable distinct from `target/debug/zstd`; the port never invokes it as a fallback. See the [architecture guide](architecture-guide.md) for module ownership and the [API reference](api-reference.md) for buffer and recovery contracts.
