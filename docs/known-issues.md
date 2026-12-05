# Known issues and scope limits

**Date:** 2026-12-05 (UTC) · **Migration version:** `0.1.0` (Zstandard reference `1.5.7`)

## Observed gaps

| Item | Current behavior |
| --- | --- |
| Dictionary mapping flags | `--mmap-dict` and `--no-mmap-dict` are accepted but ignored by the [argument parser](../crates/zstd/src/args.rs). The [CLI file layer](../crates/zstd/src/files.rs) reads dictionary bytes into buffers instead. Do not rely on the help text promising memory mapping. |
| Reported default thread count | `--help` describes `-T#` as defaulting to 1. The actual compression fallback, absent a flag or `ZSTD_NBTHREADS`, is logical cores divided by four, clamped to `1..=4`. Use an explicit setting for reproducible worker selection. |
| Private encoder scaffolding | [`encode/options.rs`](../crates/zstd-codec/src/encode/options.rs) contains three `todo!()` bodies: `parameters_for_level`, `validate_parameters`, and `adjust_parameters`. The `options` module is private, and these helpers are not re-exported. The public implementations live in [`encode.rs`](../crates/zstd-codec/src/encode.rs); do not wire the private stubs back in. |
| Dictionary shrinking | The public COVER and fastCover optimizers accept a shrink request but leave shrinking disabled, matching the 1.5.7 behavior documented in `SearchOptions`. Do not assume the result was shrunk to the requested regression tolerance. |

## Intentional exclusions

- Legacy v0.1-v0.4 are not dispatched by this profile; their files are present for inventory. Legacy v0.5-v0.7 are read-only. The legacy dictionary **trainer** is a separate feature that produces formatted dictionaries, not historical frames.
- Optional gzip/zlib, xz/lzma, and lz4 wrappers and Windows-specific integration are outside the selected profile. Some parser branches recognize external format names; recognition is not codec support. Force or pass-through modes can copy unfamiliar bytes without decoding them.
- There is no native ABI, FFI, assembler, SIMD/intrinsics, dynamic CPU dispatch, or multi-threaded decoding. Scalar code can have different performance characteristics; Huffman four-stream wire data remains supported.
- XXH64 frame checksums detect accidental changes, not malicious tampering. Decoding with checks disabled consumes a present trailer without validating it.

See the [migration summary](migration-summary.md) for the verification scope and the [API reference](api-reference.md) for partial-output and error handling.
