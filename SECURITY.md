# Security Policy

## Supported Versions

Security fixes are applied to the latest published `zstdr` workspace release on `main` (currently `0.1.x`, tracking Zstandard `1.5.7`).

## Security Architecture

- **Zero FFI & zero third-party dependencies:** `zstdr` compiles from Rust `std` alone with no C/C++ toolchain, FFI bindings, or external runtime crates.
- **Quarantined `unsafe`:** All five main crates (`zstdr-core`, `zstdr-legacy`, `zstdr-codec`, `zstdr-train`, `zstdr`) unconditionally enforce `#![forbid(unsafe_code)]`. Audited pointer and NEON/SSE2 SIMD hot-path kernels are isolated in the minimal leaf crate `zstdr-accel` and can be disabled completely with `--no-default-features` for 0 `unsafe` across the entire dependency graph.
- **Bounded decoding:** Frame headers, window sizes (`DecoderOptions::max_window_size`), entropy tables, and legacy `v0.5`–`v0.7` readers validate bounds and reject malformed or oversized inputs without panicking.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities (such as memory safety issues in `zstdr-accel`, decoder panics/DoS, unbounded allocations, or infinite loops on untrusted frames or dictionaries).

Instead, report vulnerabilities privately via [GitHub Security Advisories](https://github.com/jafreck/zstdr/security/advisories/new). Include:

- A minimal reproducer (compressed frame/dictionary bytes or API/CLI invocation)
- The affected `zstdr` crate(s), version, and whether `unsafe-accel` is enabled
- Expected vs. observed behavior

You can expect an acknowledgment within 5 business days and a coordinated fix and release once confirmed.
