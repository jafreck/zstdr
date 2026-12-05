# Migration decision log

**Date:** 2026-12-05 (UTC) · **Migration version:** `0.1.0` (Zstandard reference `1.5.7`)

| Decision | Rationale and consequence |
| --- | --- |
| Establish shared wire primitives before the CLI | The adjudication chose format-first over an earlier runnable CLI. Both dictionary loaders and the sequence table builder rely on the same FSE count descriptions; independent primitive vectors help isolate a shared defect. This delays the first process-level test, so pipes, short writes, and failure status need explicit coverage once the CLI is usable. |
| Use five members organized by responsibility | A source call-graph cluster is not a Cargo package boundary. Keep reusable primitives in core, versioned readers in legacy, modern state and its encoder coordinator in codec, training as a codec consumer, and process policy in the binary. Loading a dictionary never pulls in training. |
| Preserve wire and algorithm behavior, not C memory or ABI contracts | Checked slices, typed workspaces, explicit byte order, and scalar code keep the port auditable and safe. The trade-off is giving up C-specific fast paths and C-callable interfaces, not omitting wire features such as four-stream Huffman. |
| Separate configuration, frame state, and progress | Prepared dictionaries can be shared; frame cursors, history updates and repeat state cannot. An uncommitted candidate must not update tables/offsets visible to the decoder. Separate statuses stop callers from confusing a drained flush, a completed frame, and EOF. |
| Keep worker scheduling below the frame boundary | Jobs own private encoder state and overlap history. Serial ordering of output and checksum accounting keeps jobs within one frame rather than turning parallel compression into concatenation. I/O and file policy remain in the CLI. |
| Keep the C reference independent | A shared error can survive a Rust-to-Rust round trip. The C implementation is for the external oracle only. Check interoperability in both directions and compare restored bytes and wire semantics instead of requiring identical compressed bytes for every setting. |

The [architecture guide](architecture-guide.md) shows how these decisions appear in code. See [known issues](known-issues.md) for deviations and limits.
