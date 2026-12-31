# Changelog

All notable changes to `zstdr` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Workspace crate versions follow independent SemVer decoupled from the upstream
Zstandard reference version (`zstd_core::VERSION_STRING`, currently `1.5.7`).

## [Unreleased]

### Added
- `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, and upstream attribution `NOTICE`.
- GitHub Actions CI workflow (`Format`, `Clippy` default and `--no-default-features`, `Docs`, `MSRV 1.97`, macOS check, and `Cargo Package`), Dependabot configuration, and issue/PR templates.
- Declared workspace MSRV (`rust-version = "1.97"`), crates.io metadata (`documentation`, `keywords`, `categories`), and crate-level quickstart doctests.

### Changed
- Streamlined `README.md` with badges, Rust library quickstart, concise migration provenance, and inline benchmark highlights, moving maintainer release steps into `docs/developer-guide.md`.
- Removed duplicate `license-file` manifest field (eliminating Cargo manifest warnings) while bundling `LICENSE` in each published crate.
- Fixed broken rustdoc intra-doc link in `zstdr`, removed unused private `todo!()` scaffolding stubs in `zstd-codec`, and fixed a parallel temp-file naming race in `zstdr` async I/O unit tests.
- Updated `docs/` (`architecture-guide.md`, `developer-guide.md`, `known-issues.md`) to reflect the 6-crate workspace with optional `zstd-accel` and MSRV 1.97.

## [0.1.0] - 2026-12-05

Initial release tracking upstream **Zstandard `1.5.7`**.

### Added
- Zero-dependency native Rust port of Zstandard `1.5.7` across 6 workspace crates (`zstdr-accel`, `zstdr-core`, `zstdr-legacy`, `zstdr-codec`, `zstdr-train`, and `zstdr` shipping the `zstd` CLI).
- Unconditional `#![forbid(unsafe_code)]` across all 5 main crates, with pointer and NEON/SSE2 SIMD hot-path kernels quarantined in the optional zero-dependency `zstdr-accel` leaf crate (`--no-default-features` builds with 0 `unsafe` across the entire dependency graph).
- Full codec and CLI support: all match-finding strategies across levels `-131072..=22`, FSE and Huffman entropy coding, XXH64 checksums, streaming I/O, multithreaded compression (`-T`), long-distance matching (`--long`), dictionary training (`COVER`, `fastCover`, `divsufsort`) and prepared dictionaries (`-D`), and read-only legacy `v0.5`–`v0.7` frame decoding.
- Comprehensive C `zstd 1.5.7` differential parity and benchmark suite (`tools/parity/`), achieving bit-for-bit identical output across all positive levels `1..=22`, negative fast levels, multithreaded, LDM, and dictionary workloads, at ~83–92% of C `zstd` throughput across levels `-5..=12`.
- Automated crates.io Trusted Publishing and GitHub Release workflow.

[Unreleased]: https://github.com/jafreck/zstdr/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/jafreck/zstdr/releases/tag/v0.1.0
