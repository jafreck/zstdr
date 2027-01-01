# API reference

**Zstandard reference:** `1.5.7` · **Workspace version:** `0.2.1`

Use `zstdr` for frames, dictionary training (`zstdr::train`), and historical decoding (`zstdr::legacy`). Public module and method inventories are available through `cargo doc --workspace --no-deps`; this guide covers the main integration contracts.

## Whole-buffer operations

| Rust API | Contract |
| --- | --- |
| `compress_bound(source_size: usize) -> Result<usize>` | Destination capacity for one-pass compression of that many source bytes. Not a bound for streams with repeated flushes. |
| `compress(src: &[u8], dst: &mut [u8], level: i32) -> Result<usize>` | Writes one frame. Returns the byte count in `dst`; use only that prefix. Level 3 is the default, and level 0 selects it. |
| `decompress(src: &[u8], dst: &mut [u8]) -> Result<usize>` | Takes the entire span of complete frames, including concatenated frames, and returns the total plaintext bytes written. A skippable frame adds no bytes. The caller provides destination space. |
| `Encoder::new(options: EncoderOptions) -> Result<Encoder>` / `Decoder::new(options: DecoderOptions) -> Result<Decoder>` | Construct reusable contexts for configured one-shot calls or incremental processing. Their `compress` and `decompress` methods take source and destination slices without a level argument. |

```rust
use zstdr::{compress, compress_bound, decompress, Result};

fn round_trip(input: &[u8]) -> Result<Vec<u8>> {
    let mut compressed = vec![0; compress_bound(input.len())?];
    let written = compress(input, &mut compressed, 3)?;
    let mut restored = vec![0; input.len()];
    let produced = decompress(&compressed[..written], &mut restored)?;
    restored.truncate(produced);
    Ok(restored)
}
```

`EncoderOptions` defaults to standard frames, level 3, no workers, and no checksum. The default frame flags write the content size when known and the dictionary ID when applicable. Set `options.frame.write_checksum = true` to emit a checksum. `DecoderOptions` defaults to standard frames, checksum verification when present, and a library limit on streaming history. `max_window_size` is a streaming history ceiling, not a total output limit. Magicless mode requires explicit configuration.

## Incremental operations

| Method | Return value |
| --- | --- |
| `Encoder::encode_step(&mut self, src: &[u8], dst: &mut [u8], directive: EndDirective) -> Result<StreamProgress<EncodeStatus>>` | `Continue` feeds input, `Flush` drains without closing the frame, and `End` closes and drains it. Retry with the same directive until `Flushed` or `FrameFinished` respectively. `Pending { remaining }` is a lower bound on remaining work/output, not bytes written; zero on `Continue` does not finish the frame. |
| `Decoder::decode_step(&mut self, src: &[u8], dst: &mut [u8]) -> Result<StreamProgress<DecodeStatus>>` | `InProgress { next_input_hint }` is a hint, not an output count or a required chunk size. `FrameFinished` means one frame and its pending output have been delivered, not EOF. |
| `Decoder::decode_step_borrowed(&mut self, src: &[u8]) -> Result<BorrowedDecodeStep<'_>>` | Zero-copy streaming step returning `output: &[u8]` borrowed directly from the internal ring buffer. Inspect buffered bytes with `Decoder::pending_output` and release them with `Decoder::consume_output`. Repeated calls without consuming pending output eventually return `CodecError::NoProgressDestinationFull`. `FrameFinished` is reported only after all pending output for that frame has been consumed (`output.is_empty()`). Rejects `StableOutput` mode with `CodecError::WrongDestinationBuffer`. |
| `Encoder::set_pledged_size(&mut self, size: Option<u64>) -> Result<()>` | Set the exact source length before starting a stream with `Continue`. `None` (or the reserved `u64::MAX`) is unknown; `Some(0)` pledges an empty input. Starting with `End` uses the supplied input length. `EncoderOptions::source_size_hint` only tunes parameter selection. |

On success, advance input by `progress.consumed` and take only `dst[..progress.produced]`. Resubmit unread input with fresh output space. A decoder can need an empty-input call to drain; if it still needs input and cannot progress at EOF, the frame is incomplete. After `FrameFinished`, send any unread bytes to the next decode step. For stable buffers use the cursor-based stable APIs (`compress_stream2_simple_args` or `compress_stream2_appendable_args` on the encoder, `decode_step_stable_simple_args` with `StableOutput` on the decoder).

For example, finish an already-fed encoder and collect its remaining output:

```rust
use zstdr::{EncodeStatus, Encoder, EndDirective, Result};

fn finish(encoder: &mut Encoder, frame: &mut Vec<u8>) -> Result<()> {
    let mut dst = [0; 4096];
    loop {
        let step = encoder.encode_step(&[], &mut dst, EndDirective::End)?;
        frame.extend_from_slice(&dst[..step.produced]);
        if step.status == EncodeStatus::FrameFinished {
            return Ok(());
        }
    }
}
```

`compat` provides ZBUFF-style adapters over these contexts. Its step results put the numeric hint or error in `StreamProgress<Result<usize>>`, preserving counts even on error. Compression continue returns a preferred input length; zero on flush/end means the respective operation is drained. Decompression continue returns zero at a fully drained frame boundary. Do not treat positive hints as errors.

## Frame queries and dictionaries

| API | Contract |
| --- | --- |
| `decode::probe_header(src: &[u8], format: wire::FrameFormat) -> Result<wire::HeaderProbe>` | On a partial valid prefix, `NeedMore { required }` gives the total prefix length needed, not additional bytes. `Complete` returns standard or skippable header metadata. |
| `decode::frame_content_size(src: &[u8]) -> Result<Option<u64>>` | First-frame plaintext size, when known; for modern frames `Some(0)` distinguishes empty output from unknown size. A skippable frame returns `Some(0)`. Historical size queries can normalize zero or invalid/incomplete historical headers to unknown; use `zstdr::legacy::frame_content_size` for the stricter historical query. |
| `decode::frame_compressed_size(src: &[u8]) -> Result<usize>` | Compressed extent of the first complete frame; later input is allowed. Size scanning is not full decompression or integrity validation. `decode::decompressed_size(src: &[u8]) -> Result<Option<u64>>` sums declared sizes, stopping at the first unknown size without scanning the rest of the input. |
| `CompressionDictionary::new(bytes: Arc<[u8]>, kind: DictionaryContentType, level: i32) -> Result<Self>` / `DecompressionDictionary::new(bytes: Arc<[u8]>, kind: DictionaryContentType) -> Result<Self>` | Prepare immutable encoding or decoding state from shared bytes. Attach with the respective context's `set_dictionary(Some(Arc::new(prepared)))`; `None` detaches. |
| `dictionary::id(bytes: &[u8]) -> u32` / `dictionary::header_size(bytes: &[u8]) -> Result<usize>` | `id` peeks at magic and ID without validating tables. `header_size` validates a formatted dictionary header and returns the history offset. |

Both contexts can load bytes directly with `load_dictionary` (shared `Arc<[u8]>`) or `load_dictionary_copy` (borrowed input copied into context storage). `Raw` uses bytes only as history; `Full` requires a formatted dictionary; `Auto` detects the format and does not retry a recognized malformed dictionary as raw. A nonzero advertised frame ID must match. Use `set_prefix` for one frame rather than a sticky dictionary. Change dictionaries between sessions.

## Training and historical decoding

- `zstdr::train::train(samples: &[&[u8]], max_size: usize) -> Result<Vec<u8>>` runs the default single-threaded fastCover search. Pass representative samples as separate slices in order. The result is formatted dictionary bytes, not an attached context. The modern minimum capacity is `MIN_DICTIONARY_SIZE` (256 bytes).
- `zstdr::train::finalize_dictionary(content: &[u8], samples: &[&[u8]], max_size: usize, options: DictionaryOptions<'_>) -> Result<Vec<u8>>` builds the formatted header for caller-selected history. Options set the compression level for statistics, an optional nonzero ID, and an optional notification sink. `cover::optimize` and `fast_cover::optimize` return `OptimizedDictionary<Parameters>` for their algorithm, including winning settings and the effective split. `train_legacy` returns `Ok(None)` for a corpus smaller than 512 bytes.
- `zstdr::legacy::detect_version(src: &[u8]) -> Option<LegacyVersion>` peeks at the first four bytes. `zstdr::legacy::decompress_frame(src: &[u8], dst: &mut [u8], dictionary: Option<&[u8]>) -> Result<usize>` decodes exactly one historical frame and accepts dictionary bytes, not modern prepared tables. Use `LegacyDecoder` for buffered version-specific decoding, or `zstdr::Decoder` for automatic dispatch in a standard stream.

## Errors and recovery

`Result<T>` uses the non-exhaustive `CodecError` enum. Handle variants such as `DestinationTooSmall`, `WrongSourceSize`, `CorruptionDetected`, `ChecksumMismatch`, `WrongDictionary`, `WindowTooLarge`, and `WrongStage`; use `Display` for diagnostics. Some adapters preserve their original error mapping: for example, `Decoder::load_dictionary` and `load_dictionary_copy` map a failed preparation with `CorruptedDictionary` to `AllocationFailed`. Use `DecompressionDictionary::new` to diagnose preparation directly.

Errors do not guarantee rollback of context state or output writes. Do not treat bytes from a failed call as a successful result. Reset a failed streaming context with `ResetDirective::Session` before reuse. That reset retains parameters and sticky dictionaries; `SessionAndParameters` also restores defaults and clears dictionary configuration.

For process flags, examples, and exit behavior, see the [developer guide](developer-guide.md).
