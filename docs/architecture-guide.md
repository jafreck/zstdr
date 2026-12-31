# Architecture guide

**Zstandard reference:** `1.5.7` · **Workspace version:** `0.1.0`

The workspace implements Zstandard in native Rust with zero FFI and zero external runtime dependencies. The codec owns frame state; the caller owns I/O. The `zstd` executable uses the same codec as library consumers and adds file, pipe, and process policy. All five main crates unconditionally enforce `#![forbid(unsafe_code)]`; optional pointer and NEON/SSE2 SIMD hot-path kernels are quarantined in the minimal `zstd-accel` leaf crate (disable with `--no-default-features` for zero `unsafe` across the entire dependency graph).

## Workspace boundaries

```mermaid
graph TD
    CLI["zstd (zstdr): CLI and I/O"] --> Codec["zstd-codec (zstdr-codec): modern frames and public contexts"]
    CLI --> Train["zstd-train (zstdr-train): dictionary construction"]
    CLI --> Core["zstd-core (zstdr-core): shared contracts and scalar primitives"]
    Train --> Codec
    Train --> Core
    Codec --> Core
    Codec --> Legacy["zstd-legacy (zstdr-legacy): historical readers"]
    Codec -. "optional (unsafe-accel)" .-> Accel["zstd-accel (zstdr-accel): quarantined SIMD/pointer kernels"]
    Legacy --> Core
```

Arrows point to dependencies. Registry package names are `zstdr` and `zstdr-*`; Rust library crate names use `zstd` and `zstd_*`.

| Member | Where to look |
| --- | --- |
| [`zstd-accel`](../crates/zstd-accel/src/lib.rs) | Optional zero-dependency leaf crate quarantining audited pointer and NEON/SSE2 SIMD hot-path kernels for match finding and sequence execution. Omitted when `--no-default-features` is set. |
| [`zstd-core`](../crates/zstd-core/src/lib.rs) | Wire types, typed errors, checked byte and bit cursors, histograms, scalar FSE, Huffman, XXH32/XXH64, and a bounded work pool. Encoding and decoding share entropy table descriptions. |
| [`zstd-codec`](../crates/zstd-codec/src/lib.rs) | `encode` owns parameter resolution, match finding, block selection, and encoder jobs. `decode` owns frame dispatch, window and history management, and block reconstruction. `dictionary` prepares reusable immutable state. `compat` adapts the current codec to ZBUFF calling conventions. |
| [`zstd-legacy`](../crates/zstd-legacy/src/lib.rs) | Identifies v0.5, v0.6, and v0.7 by magic and dispatches to version-specific sizing and decoding. These readers do not use the modern block decoder. |
| [`zstd-train`](../crates/zstd-train/src/lib.rs) | Selects dictionary history with COVER, fastCover, or suffix-array training, and builds formatted dictionaries. It uses the encoder for scoring and statistics; loading a dictionary does not invoke training. |
| [`zstd`](../crates/zstd/src/lib.rs) | `args` selects the operation, `files` and `stdio` manage data and diagnostics, and `training`, `bench`, and `trace` handle the associated CLI operations. |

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
