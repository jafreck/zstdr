# Architecture guide

**Date:** 2026-12-05 (UTC) · **Migration version:** `0.1.0` (Zstandard reference `1.5.7`)

The workspace implements Zstandard in safe, native Rust. The codec owns frame state; the caller owns I/O. The `zstd` executable uses the same codec as library consumers and adds file, pipe, and process policy.

## Workspace boundaries

```mermaid
graph TD
    CLI["zstdr-cli: zstd CLI and file/stdio I/O"] --> Lib["zstdr: unified safe Rust library"]
    Lib -. "optional unsafe-accel" .-> Accel["zstdr-accel: audited pointer & SIMD kernels"]
```

Arrows point to dependencies. The library crate names in Rust use underscores.

| Member | Where to look |
| --- | --- |
| [`zstdr-accel`](../crates/zstdr-accel/src/lib.rs) | Minimal zero-dependency leaf crate quarantining audited pointer and NEON/SSE2 SIMD hot-path kernels. Optional via `default = ["unsafe-accel"]`. |
| [`zstdr`](../crates/zstdr/src/lib.rs) | Unified `#![forbid(unsafe_code)]` library: `encode` (parameter resolution, match finding, block selection, encoder jobs), `decode` (frame dispatch, window/history management, block reconstruction), `dictionary` (prepared immutable state), `compat` (ZBUFF adapters), `legacy` (v0.5–v0.7 historical readers), `train` (COVER, fastCover, divsufsort dictionary training), and low-level wire/entropy primitives (`wire`, `fse`, `huffman`, `xxhash`, `bitstream`, `bytes`, `histogram`, `pool`). |
| [`zstdr-cli`](../crates/zstdr-cli/src/lib.rs) | `zstd` executable (`#![forbid(unsafe_code)]`): `args` selects the operation, `files` and `stdio` manage data and diagnostics, and `training`, `bench`, and `trace` handle the associated CLI operations. |

## Frame data flow

```mermaid
graph LR
    Input["Plaintext"] --> Search["Applied parameters and match finder"]
    Search --> Choice["Literals and sequences: choose raw, RLE, or compressed"]
    Choice --> Frame["Header, blocks, optional checksum"]
    Frame --> Dispatch["Identify and dispatch frame"]
    Dispatch --> Modern["Modern decode: block reconstruction and integrity"]
    Dispatch --> Old["Versioned legacy reader"]
    Dispatch --> Skip["Skip payload: no plaintext"]
    Modern --> Output["Plaintext"]
    Old --> Output
```

- **Encoding:** Resolve level and overrides at frame start, taking size and dictionary information into account. A match finder produces literals and sequences; the block writer decides how to store them. A rejected compression candidate does not install its entropy tables or repeat offsets. Raw and RLE blocks still contribute bytes to history.
- **Decoding:** Select the dictionary, reconstruct raw, RLE, or compressed blocks, and retain valid history and tables within the frame. Compressed blocks use Huffman literals and FSE sequence tables where the wire modes require them. Forward match copies can read bytes just produced. An optional trailer holds the low 32 bits of seed-zero XXH64 over the plaintext. Streaming reports a frame boundary only after pending output is delivered.
- **Ownership:** A prepared dictionary retains immutable backing bytes and derived state; each context owns its mutable history, offsets, and cursors. A one-frame prefix is not a persistent dictionary. Historical readers use original dictionary bytes rather than modern prepared tables.
- **Parallelism:** Encoder jobs can finish out of order, but their output is drained by job ID into one frame. Job overlap provides prefix history; checksum accounting follows input order. Small known inputs may use the serial path. CLI I/O workers are separate from codec workers.

See the [API reference](api-reference.md) for caller contracts and the [decision log](decision-log.md) for why these boundaries were chosen.
