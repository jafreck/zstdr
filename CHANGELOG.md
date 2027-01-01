# Changelog

All notable changes to `zstdr` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Workspace crate versions follow independent SemVer decoupled from the upstream
Zstandard reference version (`zstdr::VERSION_STRING`, currently `1.5.7`).

## [Unreleased]

## [0.3.0] - 2026-12-31

### Added
- **Zero-copy borrowed-slice streaming decode API (`zstdr`):** Added `Decoder::decode_step_borrowed`, `Decoder::pending_output`, `Decoder::consume_output`, and `BorrowedDecodeStep`, allowing callers to read decoded blocks directly from the decoder's internal ring buffer without an extra copy across modern, concatenated, dictionary, magicless, skippable, and legacy (`v0.5`–`v0.7`) frames.

### Performance
- **Accelerated 4-stream Huffman decode, prefix sequence execution, and entropy encoding (`zstdr-accel`, `zstdr`):** Added `huf_decompress_4x1_fast`, `huf_decompress_4x2_fast`, `run_fast_sequences_with_prefix`, `huf_compress_1x_fast`, and `encode_sequences_fast` kernels while keeping `zstdr` `#![forbid(unsafe_code)]`.
- **O(1) sliding window trimming, incompressible zero-copy fast path, and `double_fast` acceleration (`zstdr`, `zstdr-accel`):** Replaced per-block window `Vec::drain` memmoves with lazy-compacting `WindowBuf`, added a zero-copy all-literals fast path for incompressible blocks, accelerated external-dictionary `double_fast` match finding (`compress_block_double_fast_ext_dict`), and added bounded multithreaded input pre-reservation.

### Changed
- Pinned GitHub Actions workflow actions to full commit SHAs.

## [0.2.1] - 2026-12-31

### Performance
- **Zero-`memmove` circular decode ring buffer (`zstdr`):** Replaced the per-256 KiB `copy_within` window compaction in `retain_stream_history()` with a safe 3-way `split_at_mut` circular wrap, eliminating ~320 MiB of redundant `memmove` traffic on 20 MiB streaming frames (~20% faster streaming decompression with bit-for-bit C `zstd 1.5.7` parity).
- **Eliminate per-block and per-job staging buffer zero-filling (`zstdr`):** Avoid zero-filling `output_buffer` on every fallback streaming block in `compress_stream_generic()` and reuse pooled `encoder.output_buffer` across MT worker jobs.

## [0.2.0] - 2026-12-30

### Breaking Changes
- **Consolidated 6 crates into 3 crates (`0.2.0`):**
  - `zstdr` (`crates/zstdr`) is now the unified `#![forbid(unsafe_code)]` Rust library combining modern encoding/decoding, streaming, multithreaded compression, prepared dictionaries, legacy (`v0.5`–`v0.7`) readers (`zstdr::legacy`), dictionary training (`zstdr::train`), and wire/entropy primitives (`cargo add zstdr` + `use zstdr::{compress, decompress, ...};`).
  - `zstdr-cli` (`crates/zstdr-cli`) now provides the `zstd` CLI binary (`cargo install zstdr-cli --locked`).
  - `zstdr-accel` (`crates/zstdr-accel`) remains the optional zero-dependency leaf crate quarantining audited pointer/SIMD hot paths.
  - The internal `0.1.0` crates (`zstdr-core`, `zstdr-legacy`, `zstdr-codec`, `zstdr-train`) are folded into `zstdr` and are no longer published separately.

### Added
- Prebuilt CLI binary archives (`x86_64`/`aarch64` Linux & macOS) and `SHA256SUMS.txt` in GitHub Releases via `.github/workflows/release.yml`.
- `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, and upstream attribution `NOTICE`.
- GitHub Actions CI workflow (`Format`, `Clippy` default and `--no-default-features`, `Docs`, `MSRV 1.97`, macOS check, and `Cargo Package`), Dependabot configuration, and issue/PR templates.
- Declared workspace MSRV (`rust-version = "1.97"`), crates.io metadata (`documentation`, `keywords`, `categories`), and crate-level quickstart doctests.

### Changed
- Streamlined `README.md` with badges, Rust library and CLI quickstarts, concise migration provenance, and inline benchmark highlights, moving maintainer release steps into `docs/developer-guide.md`.
- Removed duplicate `license-file` manifest field (eliminating Cargo manifest warnings) while bundling `LICENSE` in each published crate.
- Fixed broken rustdoc intra-doc link in `zstdr-cli`, removed unused private `todo!()` scaffolding stubs in `zstdr`, and fixed a parallel temp-file naming race in `zstdr-cli` async I/O unit tests.
- Updated `docs/` (`architecture-guide.md`, `api-reference.md`, `developer-guide.md`, `known-issues.md`) to reflect the 3-crate `0.2.0` workspace and MSRV `1.97`.

## [0.1.0] - 2026-12-05

Initial release tracking upstream **Zstandard `1.5.7`**.

### Added
- Zero-dependency native Rust port of Zstandard `1.5.7` across 6 workspace crates (`zstdr-accel`, `zstdr-core`, `zstdr-legacy`, `zstdr-codec`, `zstdr-train`, and `zstdr` shipping the `zstd` CLI).
- Unconditional `#![forbid(unsafe_code)]` across all 5 main crates, with pointer and NEON/SSE2 SIMD hot-path kernels quarantined in the optional zero-dependency `zstdr-accel` leaf crate (`--no-default-features` builds with 0 `unsafe` across the entire dependency graph).
- Full codec and CLI support: all match-finding strategies across levels `-131072..=22`, FSE and Huffman entropy coding, XXH64 checksums, streaming I/O, multithreaded compression (`-T`), long-distance matching (`--long`), dictionary training (`COVER`, `fastCover`, `divsufsort`) and prepared dictionaries (`-D`), and read-only legacy `v0.5`–`v0.7` frame decoding.
- Comprehensive C `zstd 1.5.7` differential parity and benchmark suite (`tools/parity/`), achieving bit-for-bit identical output across all positive levels `1..=22`, negative fast levels, multithreaded, LDM, and dictionary workloads, at ~83–92% of C `zstd` throughput across levels `-5..=12`.
- Automated crates.io Trusted Publishing and GitHub Release workflow.

[Unreleased]: https://github.com/jafreck/zstdr/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/jafreck/zstdr/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/jafreck/zstdr/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/jafreck/zstdr/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jafreck/zstdr/releases/tag/v0.1.0
