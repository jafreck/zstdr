# Contributing to `zstdr`

Thank you for your interest in contributing to `zstdr`.

## Prerequisites

- **Rust** `>= 1.97` (2021 edition, with `rustfmt` and `clippy`)
- **Python 3** and a C compiler (optional — only needed to build the pinned C `zstd 1.5.7` reference outside Cargo for differential parity and benchmark runs)

## Engineering Standards

- **Zero FFI and zero external runtime dependencies:** Do not introduce `extern "C"`, C `-sys` wrappers, or third-party dependencies.
- **Quarantined `unsafe`:** All five main crates (`zstd-core`, `zstd-legacy`, `zstd-codec`, `zstd-train`, `zstd`) must unconditionally keep `#![forbid(unsafe_code)]`. Any audited pointer or SIMD optimization belongs strictly in `crates/zstd-accel` behind the optional `unsafe-accel` feature, and `--no-default-features` must remain 100% safe and passing.
- **Zstandard 1.5.7 wire compatibility:** Preserve bidirectional C ↔ Rust interoperability and bit-for-bit compressed output parity against pinned upstream C `zstd` `1.5.7`.
- **Formatting and lints:** Every change must pass `cargo fmt`, `cargo clippy`, `cargo doc`, `cargo test`, and the safety/zero-FFI policy check with zero warnings.

## Local Verification

Run the checks enforced by CI before opening a pull request:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy --workspace --all-targets --no-default-features --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
cargo test --workspace --locked
python3 tools/parity/run_parity_suite.py --mode policy
python3 -m unittest discover -s tools -p test_release.py
python3 tools/release.py check
cargo package --workspace --locked
```

To run the live C `zstd 1.5.7` differential parity smoke suite locally:

```sh
tools/parity/build_reference.sh --from-source
python3 tools/parity/run_parity_suite.py --mode smoke
```

See [`docs/developer-guide.md`](docs/developer-guide.md) for crate ownership, test targets, and release procedures.

## Pull Request Process

1. Branch from `main` with a focused change and matching unit or differential tests.
2. Ensure all CI checks (`Format`, `Clippy`, `Docs`, `MSRV`, `Cargo Package`, and `Policy, Workspace Tests & Differential Smoke`) pass.
3. Open a pull request describing the motivation, wire-compatibility impact, and verification performed.
