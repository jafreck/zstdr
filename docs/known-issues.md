# Known issues and scope limits

**Zstandard reference:** `1.5.7` · **Workspace version:** `0.2.0`

## Observed gaps

| Item | Current behavior |
| --- | --- |
| Dictionary mapping flags | `--mmap-dict` and `--no-mmap-dict` are accepted but ignored by the [argument parser](../crates/zstdr-cli/src/args.rs). The [CLI file layer](../crates/zstdr-cli/src/files.rs) reads dictionary bytes into safe owned buffers instead. Do not rely on the help text promising memory mapping. |
| Reported default thread count | `--help` describes `-T#` as defaulting to 1. The actual compression fallback, absent a flag or `ZSTD_NBTHREADS`, is logical cores divided by four, clamped to `1..=4`. Use an explicit setting (`--single-thread` or `-T#`) for reproducible worker selection. |
| Dictionary shrinking | The public COVER and fastCover optimizers accept a shrink request (`SearchOptions::shrink_max_regression`) but leave shrinking disabled, matching the 1.5.7 public optimizer behavior. Do not assume the result was shrunk to the requested regression tolerance. |

## Intentional exclusions

- Legacy v0.1–v0.4 are not dispatched by this profile; their files are present for inventory. Legacy v0.5–v0.7 are read-only. The legacy dictionary **trainer** is a separate feature that produces formatted dictionaries, not historical frames.
- Optional gzip/zlib, xz/lzma, and lz4 wrappers and Windows-specific integration are outside the selected profile. Some parser branches recognize external format names; recognition is not codec support. Force or pass-through modes can copy unfamiliar bytes without decoding them.
- There is no C ABI, FFI, external assembler, or multi-threaded decoding. Optional NEON/SSE2 SIMD and pointer hot-path kernels are quarantined in the zero-dependency `zstdr-accel` leaf crate (disable with `--no-default-features` for 100% scalar safe Rust); Huffman four-stream wire data is supported in both modes.
- XXH64 frame checksums detect accidental corruption, not malicious tampering. Decoding with checks disabled consumes a present trailer without validating it.

See the [migration summary](migration-summary.md) for the verification scope and the [API reference](api-reference.md) for partial-output and error handling.
