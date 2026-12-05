# Migration summary

**Date:** 2026-12-05 (UTC) · **Migration version:** `0.1.0` (Zstandard reference `1.5.7`)

Zstandard 1.5.7 was migrated from C into a five-member Cargo workspace with native Rust libraries and a `zstd` executable. The migration preserves the Zstandard wire format and recognizable codec algorithms, not the C ABI, source layout, or memory layout.

## Migration record

The AAMF progress report records **140/140 migration tasks complete** at the documentation handoff. Indexing, dependency analysis, knowledge-base construction, planning, iterative migration, and the final parity verification phase are recorded as complete. Phase 6 (end-to-end testing and documentation) is in progress in that snapshot; idiomatic refactoring and completion are still pending. These are runtime milestones, not a claim that every C option or untested input is identical.

The adjudication chose to establish the shared format layer before the process boundary: get byte and bit access, entropy tables, and checksums in place before relying on them in frame handling, dictionaries, training, and the CLI. The [decision log](decision-log.md) records the trade-off and the evidence expected for interoperability.

| Source pattern | Target mapping and reason |
| --- | --- |
| C pointer pairs, workspace overlays, and unaligned reads | Checked slices and offsets, typed buffers, and explicit endian conversions. Preserve wire fields and history semantics without reproducing pointer layouts. |
| C `size_t` results that can encode failures, lengths, or hints | `Result<T, CodecError>`, explicit stream statuses, and independent consumed/produced counts. Zero-byte success is not necessarily a frame boundary. |
| C contexts and dictionary references | Rust contexts own mutable state. Prepared dictionary bytes/tables are immutable; ownership, shared storage, or a borrow makes the lifetime explicit. |
| Scalar, intrinsic, assembly, and CPU-dispatched hot paths | Scalar Rust, including both Huffman wire layouts. CPU specialization is not required for compatibility. |
| C pool and thread synchronization | Bounded jobs with `std::thread` and `std::sync`; the codec drains by job order. File I/O uses separate resources. |
| Legacy magic dispatch and deprecated ZBUFF entry points | v0.5-v0.7 route to historical readers; ZBUFF-style interfaces adapt current contexts without defining a separate format. |
| Header/export macros and native build flags | Cargo workspace members and Rust visibility. No C ABI, FFI, native build inputs, or wrapped codec dependencies. |

## Observable differences and verification scope

Rust callers use typed errors and ownership rather than the C API and its allocators. The scalar-only profile does not promise C throughput or byte-for-byte identical compressed output. Compare decoded data and frame metadata when assessing compatibility. The library does not write a checksum by default; the CLI writes and verifies one by default, and accepts frames that have no checksum. The configured scope is Unix/macOS with historical decode only and no optional external format wrappers.

The workspace contains public stream tests and CLI end-to-end cases for files and pipes, reference modern and legacy frames, checksums, raw and formatted dictionaries, training, and worker output. A native round trip alone cannot establish cross-implementation parity. The migration plan calls for independent C-to-Rust and Rust-to-C checks at levels 1, 3, and 9, including compressed multi-block, dictionary, and checksum cases.

See [known issues](known-issues.md) for implementation gaps and the [developer guide](developer-guide.md) for the workspace test commands.
