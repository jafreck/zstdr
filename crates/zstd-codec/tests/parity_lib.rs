#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use zstd_codec::compat;
use zstd_codec::decode::{
    decompress_bound, frame_compressed_size, frame_content_size, probe_header,
    read_skippable_frame, DecoderParameter,
};
use zstd_codec::encode::{
    parameters_for_level, validate_parameters, write_skippable_frame, EncoderParameter,
    LongDistanceOptions, WorkerOptions, MAX_COMPRESSION_LEVEL, MIN_COMPRESSION_LEVEL,
};
use zstd_codec::{
    compress, compress_bound, decompress, CodecError, CompressionDictionary, DecodeStatus, Decoder,
    DecoderOptions, DecompressionDictionary, DictionaryContentType, EncodeStatus, Encoder,
    EncoderOptions, EndDirective, FrameParameters, ParameterSwitch, ResetDirective, Result,
    Strategy,
};
use zstd_core::wire::{FrameFormat, FrameHeader, HeaderProbe};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_c_driver() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("ZSTD_REF_DRIVER") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
        panic!("ZSTD_REF_DRIVER set to non-existent path: {}", p.display());
    }
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent()?.parent()?;
    let candidate = workspace_root.join("target/parity-ref/c_ref_driver-opt");
    candidate.is_file().then_some(candidate)
}

fn structured_corpus(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.max(1);
    let phrases: &[&[u8]] = &[
        b"function compress_block(input, level, window_log) -> Result<usize> {\n",
        b"    let mut state = EncoderState::with_capacity(131072);\n",
        b"    // Repeated structured telemetry record: status=200 region=us-west-2 latency_ms=14\n",
        b"    {\"event\":\"frame\",\"codec\":\"zstd\",\"version\":\"1.5.7\",\"checksum\":true}\n",
        b"    0123456789abcdef0123456789abcdef0123456789abcdef\n",
    ];
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        if state.is_multiple_of(5) {
            // Inject some incompressible bytes mixed with structured phrases.
            for _ in 0..32 {
                if out.len() == len {
                    break;
                }
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                out.push((state >> 24) as u8);
            }
        } else {
            let phrase = phrases[(state as usize) % phrases.len()];
            let take = phrase.len().min(len - out.len());
            out.extend_from_slice(&phrase[..take]);
        }
    }
    out
}

fn encode_with_options(src: &[u8], opts: EncoderOptions) -> Result<Vec<u8>> {
    let mut enc = Encoder::new(opts)?;
    let mut dst = vec![0u8; compress_bound(src.len())?];
    let n = enc.compress(src, &mut dst)?;
    dst.truncate(n);
    Ok(dst)
}

fn decode_with_options(frame: &[u8], expected_len: usize, opts: DecoderOptions) -> Result<Vec<u8>> {
    let mut dec = Decoder::new(opts)?;
    let mut dst = vec![0u8; expected_len];
    let n = dec.decompress(frame, &mut dst)?;
    dst.truncate(n);
    Ok(dst)
}

#[test]
fn round_trips_all_positive_and_representative_negative_levels_and_tier_boundaries() -> Result<()> {
    // 1. All positive levels 0..=22 and representative negative fast levels on a multi-block payload.
    let payload = structured_corpus(200_000, 0x1570_cafe);
    let mut levels: Vec<i32> = vec![
        MIN_COMPRESSION_LEVEL,
        -10_000,
        -1_000,
        -100,
        -20,
        -10,
        -5,
        -2,
        -1,
        0,
    ];
    levels.extend(1..=MAX_COMPRESSION_LEVEL);

    for level in levels {
        let opts = EncoderOptions {
            level,
            frame: FrameParameters {
                write_checksum: true,
                write_content_size: true,
                ..FrameParameters::default()
            },
            ..EncoderOptions::default()
        };

        let frame = encode_with_options(&payload, opts)?;
        assert_eq!(frame_content_size(&frame)?, Some(payload.len() as u64));
        assert_eq!(frame_compressed_size(&frame)?, frame.len());

        let decoded = decode_with_options(&frame, payload.len(), DecoderOptions::default())?;
        assert_eq!(decoded, payload, "level {level} round-trip mismatch");
    }

    // 2. Sizes straddling all 4 zstd cparam tier boundaries (16 KiB, 128 KiB, 256 KiB).
    let tier_sizes = [
        0, 1, 16_383, 16_384, 16_385, 131_071, 131_072, 131_073, 262_143, 262_144, 262_145,
    ];
    for &size in &tier_sizes {
        let data = structured_corpus(size, 0xabcd_0001 ^ (size as u32));
        for level in [-5, 1, 3, 9, 16] {
            let mut dst = vec![0u8; compress_bound(size)?];
            let n = compress(&data, &mut dst, level)?;
            let mut out = vec![0u8; size];
            let m = decompress(&dst[..n], &mut out)?;
            assert_eq!(m, size, "size={size} level={level} length mismatch");
            assert_eq!(out, data, "size={size} level={level} bytes mismatch");
        }
    }
    Ok(())
}

#[test]
fn validates_encoder_and_decoder_parameter_bounds_and_switches() -> Result<()> {
    use zstd_codec::decode::parameter_bounds as d_bounds;
    use zstd_codec::encode::parameter_bounds as e_bounds;

    let enc_params = [
        EncoderParameter::CompressionLevel,
        EncoderParameter::WindowLog,
        EncoderParameter::HashLog,
        EncoderParameter::ChainLog,
        EncoderParameter::SearchLog,
        EncoderParameter::MinMatch,
        EncoderParameter::TargetLength,
        EncoderParameter::Strategy,
        EncoderParameter::ContentSizeFlag,
        EncoderParameter::ChecksumFlag,
        EncoderParameter::DictionaryIdFlag,
        EncoderParameter::Workers,
        EncoderParameter::JobSize,
        EncoderParameter::OverlapLog,
        EncoderParameter::DedicatedDictionarySearch,
        EncoderParameter::LongDistanceMatching,
        EncoderParameter::LdmHashLog,
        EncoderParameter::LdmMinMatch,
        EncoderParameter::LdmBucketSizeLog,
        EncoderParameter::LdmHashRateLog,
        EncoderParameter::Rsyncable,
        EncoderParameter::ForceMaxWindow,
        EncoderParameter::Format,
        EncoderParameter::DictionaryAttachment,
        EncoderParameter::LiteralCompression,
        EncoderParameter::TargetCompressedBlockSize,
        EncoderParameter::SourceSizeHint,
        EncoderParameter::StableInput,
        EncoderParameter::StableOutput,
        EncoderParameter::BlockDelimiters,
        EncoderParameter::ValidateSequences,
        EncoderParameter::SplitAfterSequences,
        EncoderParameter::BlockSplitterLevel,
        EncoderParameter::RowMatchFinder,
        EncoderParameter::DeterministicRefPrefix,
        EncoderParameter::PrefetchDictionaryTables,
        EncoderParameter::SequenceProducerFallback,
        EncoderParameter::MaxBlockSize,
        EncoderParameter::RepcodeResolution,
    ];

    let mut encoder = Encoder::new(EncoderOptions::default())?;
    for param in enc_params {
        let bounds = e_bounds(param);
        assert!(
            bounds.start() <= bounds.end(),
            "invalid bounds for {param:?}"
        );
        let is_clamped = matches!(
            param,
            EncoderParameter::CompressionLevel
                | EncoderParameter::Workers
                | EncoderParameter::OverlapLog
                | EncoderParameter::JobSize
                | EncoderParameter::Rsyncable
        );
        let is_bool_normalized = matches!(
            param,
            EncoderParameter::ContentSizeFlag
                | EncoderParameter::ChecksumFlag
                | EncoderParameter::DictionaryIdFlag
                | EncoderParameter::ForceMaxWindow
                | EncoderParameter::DedicatedDictionarySearch
        );
        if let Some(above) = bounds.end().checked_add(1) {
            if is_bool_normalized {
                assert_eq!(encoder.set_parameter(param, above), Ok(1));
            } else if is_clamped {
                assert!(encoder.set_parameter(param, above).is_ok());
            } else {
                assert_eq!(
                    encoder.set_parameter(param, above),
                    Err(CodecError::ParameterOutOfBounds),
                    "{param:?} accepted out-of-bounds high value {above}"
                );
            }
        }
        if let Some(below) = bounds.start().checked_sub(1) {
            let invalid = if param == EncoderParameter::TargetCompressedBlockSize
                || (below == 0
                    && !matches!(
                        param,
                        EncoderParameter::CompressionLevel | EncoderParameter::TargetLength
                    )) {
                -1
            } else {
                below
            };
            if is_bool_normalized {
                assert_eq!(
                    encoder.set_parameter(param, invalid),
                    Ok(i32::from(invalid != 0))
                );
            } else if is_clamped {
                assert!(encoder.set_parameter(param, invalid).is_ok());
            } else if param == EncoderParameter::TargetCompressedBlockSize {
                // Non-zero values below minimum clamp up to minimum; negative values fail.
                assert_eq!(encoder.set_parameter(param, below), Ok(*bounds.start()));
            } else {
                assert_eq!(
                    encoder.set_parameter(param, invalid),
                    Err(CodecError::ParameterOutOfBounds),
                    "{param:?} accepted out-of-bounds low value {invalid}"
                );
            }
        }
    }

    let dec_params = [
        DecoderParameter::WindowLogMax,
        DecoderParameter::Format,
        DecoderParameter::StableOutput,
        DecoderParameter::IgnoreChecksum,
        DecoderParameter::MultipleDictionaries,
        DecoderParameter::DisableHuffmanAssembly,
        DecoderParameter::MaxBlockSize,
    ];
    let mut decoder = Decoder::new(DecoderOptions::default())?;
    for param in dec_params {
        let bounds = d_bounds(param);
        assert!(bounds.start() <= bounds.end());
        if let Some(above) = bounds.end().checked_add(1) {
            assert_eq!(
                decoder.set_parameter(param, above),
                Err(CodecError::ParameterOutOfBounds),
                "{param:?} accepted out-of-bounds high {above}"
            );
        }
        if let Some(below) = bounds.start().checked_sub(1) {
            let invalid = if below == 0 { -1 } else { below };
            assert_eq!(
                decoder.set_parameter(param, invalid),
                Err(CodecError::ParameterOutOfBounds),
                "{param:?} accepted out-of-bounds low {invalid}"
            );
        }
    }

    // Validate parameters_for_level output passes validate_parameters across all levels.
    for level in [-100, -1, 0, 1, 3, 9, 15, 19, 22] {
        let p = parameters_for_level(level, Some(262_144), 0);
        validate_parameters(p.compression)?;
    }

    Ok(())
}

#[test]
fn exercises_all_strategies_switches_ldm_workers_and_magicless() -> Result<()> {
    let payload = structured_corpus(180_000, 0x55aa_1234);

    // Every match-finding strategy 1..=9
    for strategy in [
        Strategy::Fast,
        Strategy::DoubleFast,
        Strategy::Greedy,
        Strategy::Lazy,
        Strategy::Lazy2,
        Strategy::BtLazy2,
        Strategy::BtOpt,
        Strategy::BtUltra,
        Strategy::BtUltra2,
    ] {
        let mut opts = EncoderOptions::default();
        opts.search.strategy = Some(strategy);
        opts.search.window_log = Some(18);
        opts.frame.write_checksum = true;
        let frame = encode_with_options(&payload, opts)?;
        let decoded = decode_with_options(&frame, payload.len(), DecoderOptions::default())?;
        assert_eq!(decoded, payload, "strategy {strategy:?} mismatch");
    }

    // Literal compression & row match finder switches + target compressed block size + pre-split
    for lit in [
        ParameterSwitch::Auto,
        ParameterSwitch::Enable,
        ParameterSwitch::Disable,
    ] {
        for rmf in [
            ParameterSwitch::Auto,
            ParameterSwitch::Enable,
            ParameterSwitch::Disable,
        ] {
            let opts = EncoderOptions {
                level: 5,
                literal_compression: lit,
                row_match_finder: rmf,
                target_compressed_block_size: Some(16_384),
                pre_block_split_level: Some(2),
                source_size_hint: Some(payload.len() as u64),
                ..EncoderOptions::default()
            };
            let frame = encode_with_options(&payload, opts)?;
            let decoded = decode_with_options(&frame, payload.len(), DecoderOptions::default())?;
            assert_eq!(decoded, payload, "lit={lit:?} rmf={rmf:?} mismatch");
        }
    }

    // Magicless format
    let magicless_enc = EncoderOptions {
        format: FrameFormat::Magicless,
        frame: FrameParameters {
            write_checksum: true,
            ..FrameParameters::default()
        },
        ..EncoderOptions::default()
    };
    let magicless = encode_with_options(&payload, magicless_enc)?;
    assert!(!magicless.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]));
    assert!(decode_with_options(&magicless, payload.len(), DecoderOptions::default()).is_err());
    let magicless_dec = DecoderOptions {
        format: FrameFormat::Magicless,
        ..DecoderOptions::default()
    };
    assert_eq!(
        decode_with_options(&magicless, payload.len(), magicless_dec)?,
        payload
    );

    // Long-distance matching on payload with distant identical chunks
    let mut ldm_payload = structured_corpus(64_000, 0x1111);
    ldm_payload.extend_from_slice(&structured_corpus(320_000, 0x2222));
    let prefix_copy = ldm_payload[..64_000].to_vec();
    ldm_payload.extend_from_slice(&prefix_copy);
    let ldm_opts = EncoderOptions {
        level: 3,
        search: zstd_codec::encode::SearchOverrides {
            window_log: Some(22),
            ..Default::default()
        },
        long_distance: LongDistanceOptions {
            mode: ParameterSwitch::Enable,
            hash_log: Some(20),
            min_match: Some(64),
            bucket_size_log: Some(3),
            hash_rate_log: Some(2),
        },
        ..EncoderOptions::default()
    };
    let ldm_frame = encode_with_options(&ldm_payload, ldm_opts)?;
    assert_eq!(
        decode_with_options(&ldm_frame, ldm_payload.len(), DecoderOptions::default())?,
        ldm_payload
    );

    // Multi-worker parallel compression with explicit job size, overlap, and rsyncable
    let mt_payload = structured_corpus(1_200_000, 0x7788_99aa);
    for rsyncable in [false, true] {
        let mt_opts = EncoderOptions {
            level: 3,
            frame: FrameParameters {
                write_checksum: true,
                ..FrameParameters::default()
            },
            workers: WorkerOptions {
                workers: 2,
                job_size: Some(512 * 1024),
                overlap_log: Some(6),
                rsyncable,
            },
            ..EncoderOptions::default()
        };
        let frame = encode_with_options(&mt_payload, mt_opts)?;
        assert_eq!(
            decode_with_options(&frame, mt_payload.len(), DecoderOptions::default())?,
            mt_payload,
            "workers=2 rsyncable={rsyncable} mismatch"
        );
    }

    Ok(())
}

#[test]
fn streaming_flush_skippable_zbuff_and_error_recovery() -> Result<()> {
    let payload = structured_corpus(90_000, 0x4242);

    // 1. Streaming with Flush, tiny buffers, and explicit pledged size
    let opts = EncoderOptions {
        level: 3,
        frame: FrameParameters {
            write_checksum: true,
            write_content_size: true,
            ..FrameParameters::default()
        },
        ..EncoderOptions::default()
    };
    let mut enc = Encoder::new(opts)?;
    enc.set_pledged_size(Some(payload.len() as u64))?;

    let mut frame = Vec::new();
    let mut out = [0u8; 37];
    for (idx, chunk) in payload.chunks(4093).enumerate() {
        let mut slice = chunk;
        let directive = if idx % 3 == 2 {
            EndDirective::Flush
        } else {
            EndDirective::Continue
        };
        loop {
            let step = enc.encode_step(slice, &mut out, directive)?;
            slice = &slice[step.consumed..];
            frame.extend_from_slice(&out[..step.produced]);
            match directive {
                EndDirective::Continue if slice.is_empty() => break,
                EndDirective::Flush if slice.is_empty() && step.status == EncodeStatus::Flushed => {
                    break
                }
                _ => {}
            }
        }
    }
    loop {
        let step = enc.encode_step(&[], &mut out, EndDirective::End)?;
        frame.extend_from_slice(&out[..step.produced]);
        if step.status == EncodeStatus::FrameFinished {
            break;
        }
    }

    // Interleave all 16 skippable variants (0..=15) around two frames
    let mut stream = Vec::new();
    for variant in 0u8..=15 {
        let note = format!("skip-{variant}");
        let mut buf = vec![0u8; note.len() + 8];
        let n = write_skippable_frame(variant, note.as_bytes(), &mut buf)?;
        assert_eq!(read_skippable_frame(&buf[..n])?, (variant, note.as_bytes()));
        stream.extend_from_slice(&buf[..n]);
        if variant == 7 {
            stream.extend_from_slice(&frame);
        }
    }
    stream.extend_from_slice(&frame);

    let bound = decompress_bound(&stream)?;
    assert_eq!(bound, (payload.len() * 2) as u64);
    let mut dec = Decoder::new(DecoderOptions::default())?;
    let mut restored = vec![0u8; bound as usize];
    let n = dec.decompress(&stream, &mut restored)?;
    assert_eq!(n, payload.len() * 2);
    assert_eq!(&restored[..payload.len()], &payload[..]);
    assert_eq!(&restored[payload.len()..], &payload[..]);

    // 2. ZBUFF compat adapter round-trip
    let mut zenc = Encoder::new(EncoderOptions::default())?;
    compat::compress_init(&mut zenc, 3, None)?;
    let mut zframe = Vec::new();
    let mut zout = [0u8; 256];
    let mut pos = 0;
    while pos < payload.len() {
        let end = (pos + 2048).min(payload.len());
        let mut slice = &payload[pos..end];
        while !slice.is_empty() {
            let step = compat::compress_continue(&mut zenc, slice, &mut zout);
            assert!(!compat::is_error(&step.status));
            slice = &slice[step.consumed..];
            zframe.extend_from_slice(&zout[..step.produced]);
        }
        pos = end;
    }
    loop {
        let step = compat::compress_end(&mut zenc, &mut zout);
        let rem = step.status?;
        zframe.extend_from_slice(&zout[..step.produced]);
        if rem == 0 {
            break;
        }
    }
    let mut zdec = Decoder::new(DecoderOptions::default())?;
    compat::decompress_init(&mut zdec, None)?;
    let mut zrestored = Vec::new();
    let mut zpos = 0;
    while zpos < zframe.len() {
        let step = compat::decompress_continue(&mut zdec, &zframe[zpos..], &mut zout);
        let hint = step.status?;
        zpos += step.consumed;
        zrestored.extend_from_slice(&zout[..step.produced]);
        if hint == 0 && zpos == zframe.len() {
            break;
        }
    }
    assert_eq!(zrestored, payload);

    // 3. Corruption, window-limit, checksum-ignore, and context reset recovery
    let mut bad_ck = frame.clone();
    *bad_ck.last_mut().unwrap() ^= 0xff;
    let mut dec_checked = Decoder::new(DecoderOptions::default())?;
    assert_eq!(
        dec_checked.decompress(&bad_ck, &mut restored[..payload.len()]),
        Err(CodecError::ChecksumMismatch)
    );
    // Recover via ResetDirective::Session and decode valid frame
    dec_checked.reset(ResetDirective::Session)?;
    assert_eq!(
        dec_checked.decompress(&frame, &mut restored[..payload.len()])?,
        payload.len()
    );

    // Ignore checksum allows corrupted trailer
    let mut dec_ignore = Decoder::new(DecoderOptions {
        verify_checksum: false,
        ..DecoderOptions::default()
    })?;
    assert_eq!(
        dec_ignore.decompress(&bad_ck, &mut restored[..payload.len()])?,
        payload.len()
    );

    // Window limit rejection
    let mut big_win_opts = EncoderOptions::default();
    big_win_opts.search.window_log = Some(20);
    big_win_opts.frame.write_content_size = false;
    let big_win_frame = encode_with_options(&structured_corpus(300_000, 0x9999), big_win_opts)?;
    let mut small_win_dec = Decoder::new(DecoderOptions {
        max_window_size: Some(1 << 14),
        ..DecoderOptions::default()
    })?;
    let mut small_out = [0u8; 4096];
    let mut saw_win_err = false;
    let mut off = 0;
    while off < big_win_frame.len() {
        match small_win_dec.decode_step(&big_win_frame[off..], &mut small_out) {
            Err(CodecError::WindowTooLarge) => {
                saw_win_err = true;
                break;
            }
            Ok(step) => {
                off += step.consumed;
                if step.status == DecodeStatus::FrameFinished {
                    break;
                }
            }
            Err(other) => panic!("expected WindowTooLarge, got {other:?}"),
        }
    }
    assert!(saw_win_err, "decoder failed to enforce max_window_size");

    // Prefix is single-frame only; sticky dictionary persists across Session reset, cleared by SessionAndParameters
    let dict: Arc<[u8]> = structured_corpus(8192, 0x3333).into();
    let sample = dict[2048..6144].to_vec();
    let mut penc = Encoder::new(EncoderOptions::default())?;
    penc.set_prefix(Arc::clone(&dict), DictionaryContentType::Raw)?;
    let mut pframe1 = vec![0u8; compress_bound(sample.len())?];
    let n1 = penc.compress(&sample, &mut pframe1)?;
    pframe1.truncate(n1);
    let mut pframe2 = vec![0u8; compress_bound(sample.len())?];
    let n2 = penc.compress(&sample, &mut pframe2)?;
    pframe2.truncate(n2);
    // Frame 1 needs prefix; Frame 2 must decode WITHOUT prefix!
    let mut pdec = Decoder::new(DecoderOptions::default())?;
    let mut pout = vec![0u8; sample.len()];
    assert!(pdec.decompress(&pframe1, &mut pout).is_err());
    pdec.reset(ResetDirective::Session)?;
    pdec.set_prefix(Arc::clone(&dict), DictionaryContentType::Raw)?;
    assert_eq!(pdec.decompress(&pframe1, &mut pout)?, sample.len());
    assert_eq!(pout, sample);
    // Frame 2 decodes standalone
    let mut standalone = Decoder::new(DecoderOptions::default())?;
    assert_eq!(standalone.decompress(&pframe2, &mut pout)?, sample.len());
    assert_eq!(pout, sample);

    // Prepared CDict / DDict + ResetDirective::Session vs SessionAndParameters
    let cdict = Arc::new(CompressionDictionary::new(
        Arc::clone(&dict),
        DictionaryContentType::Raw,
        3,
    )?);
    let ddict = Arc::new(DecompressionDictionary::new(
        Arc::clone(&dict),
        DictionaryContentType::Raw,
    )?);
    let mut denc = Encoder::new(EncoderOptions::default())?;
    denc.set_dictionary(Some(cdict))?;
    let mut dframe = vec![0u8; compress_bound(sample.len())?];
    let dn = denc.compress(&sample, &mut dframe)?;
    dframe.truncate(dn);
    let mut ddec = Decoder::new(DecoderOptions::default())?;
    ddec.set_dictionary(Some(ddict))?;
    assert_eq!(ddec.decompress(&dframe, &mut pout)?, sample.len());
    assert_eq!(pout, sample);
    ddec.reset(ResetDirective::Session)?;
    assert_eq!(ddec.decompress(&dframe, &mut pout)?, sample.len());
    ddec.reset(ResetDirective::SessionAndParameters)?;
    assert!(ddec.decompress(&dframe, &mut pout).is_err());

    // Overlapping repeat matches (offset < match_len) ending at exact destination boundary.
    for period in [1usize, 2, 3, 5, 7, 8, 13, 21, 37] {
        let pattern: Vec<u8> = (0..period).map(|i| b'a' + (i as u8 % 26)).collect();
        let mut repeated = Vec::with_capacity(period * 80);
        for _ in 0..80 {
            repeated.extend_from_slice(&pattern);
        }
        let mut frame = vec![0u8; compress_bound(repeated.len())?];
        let written = compress(&repeated, &mut frame, 3)?;
        let mut exact_dst = vec![0u8; repeated.len()];
        let decoded = decompress(&frame[..written], &mut exact_dst)?;
        assert_eq!(decoded, repeated.len());
        assert_eq!(exact_dst, repeated, "overlapping repeat period={period}");
    }

    Ok(())
}

#[test]
fn cparams_exact_parity_with_c_reference() {
    let Some(driver) = find_c_driver() else {
        eprintln!("skipping cparams_exact_parity_with_c_reference (c_ref_driver not built)");
        return;
    };

    for &src_size in &[0u64, 1024, 16_384, 65_536, 131_072, 200_000, 1_000_000] {
        for &dict_size in &[0usize, 16_384, 112_640] {
            let output = Command::new(&driver)
                .args([
                    "cparam-sweep",
                    "--min-level",
                    "-20",
                    "--max-level",
                    "22",
                    "--src-size",
                    &src_size.to_string(),
                    "--dict-size",
                    &dict_size.to_string(),
                ])
                .output()
                .expect("run c_ref_driver cparam-sweep");
            assert!(
                output.status.success(),
                "cparam-sweep failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).expect("utf8");
            for line in stdout.lines() {
                let cols: Vec<i64> = line
                    .split('\t')
                    .map(|c| c.parse::<i64>().expect("int"))
                    .collect();
                assert_eq!(cols.len(), 8);
                let level = cols[0] as i32;
                let rust_p =
                    parameters_for_level(level, (src_size != 0).then_some(src_size), dict_size)
                        .compression;
                assert_eq!(
                    (
                        rust_p.window_log as i64,
                        rust_p.chain_log as i64,
                        rust_p.hash_log as i64,
                        rust_p.search_log as i64,
                        rust_p.min_match as i64,
                        rust_p.target_length as i64,
                        rust_p.strategy as i64,
                    ),
                    (
                        cols[1], cols[2], cols[3], cols[4], cols[5], cols[6], cols[7]
                    ),
                    "ZSTD_getCParams mismatch at level={level} src_size={src_size} dict_size={dict_size}"
                );
            }
        }
    }
}

#[test]
fn bidirectional_lib_levels_and_configs_with_c_reference() -> Result<()> {
    let Some(driver) = find_c_driver() else {
        eprintln!(
            "skipping bidirectional_lib_levels_and_configs_with_c_reference (c_ref_driver not built)"
        );
        return Ok(());
    };

    let tmp = TempDir::new("zstd-lib-parity");
    let payload = structured_corpus(200_000, 0x1570_beef);
    let in_path = tmp.path("input.bin");
    fs::write(&in_path, &payload).expect("write input");

    // 1. All positive levels 1..=22 + negative fast levels
    let mut levels = vec![-131_072, -1_000, -100, -10, -5, -1, 0];
    levels.extend(1..=22);

    for level in levels {
        let c_out = tmp.path(&format!("c_l{level}.zst"));
        let r_out = tmp.path(&format!("r_l{level}.zst"));
        let c_dec = tmp.path(&format!("c_dec_l{level}.bin"));

        let st = Command::new(&driver)
            .args([
                "compress",
                "--level",
                &level.to_string(),
                "--checksum",
                "1",
                "--content-size",
                "1",
            ])
            .arg(&in_path)
            .arg(&c_out)
            .output()
            .expect("c compress");
        assert!(
            st.status.success(),
            "C compress level={level} failed: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        let c_frame = fs::read(&c_out).expect("read c frame");

        let opts = EncoderOptions {
            level,
            frame: FrameParameters {
                write_checksum: true,
                write_content_size: true,
                ..FrameParameters::default()
            },
            ..EncoderOptions::default()
        };
        let r_frame = encode_with_options(&payload, opts)?;
        fs::write(&r_out, &r_frame).expect("write r frame");

        // C -> Rust decode
        let dec_from_c = decode_with_options(&c_frame, payload.len(), DecoderOptions::default())?;
        assert_eq!(dec_from_c, payload, "C -> Rust mismatch at level {level}");

        // Rust -> C decode
        let st_dec = Command::new(&driver)
            .arg("decompress")
            .arg(&r_out)
            .arg(&c_dec)
            .output()
            .expect("c decompress");
        assert!(
            st_dec.status.success(),
            "Rust -> C decode failed at level {level}: {}",
            String::from_utf8_lossy(&st_dec.stderr)
        );
        assert_eq!(
            fs::read(&c_dec).expect("read c dec"),
            payload,
            "Rust -> C bytes mismatch at level {level}"
        );

        // Header metadata parity
        let HeaderProbe::Complete(FrameHeader::Standard {
            content_size,
            checksum,
            ..
        }) = probe_header(&c_frame, FrameFormat::Standard)?
        else {
            panic!("expected standard header");
        };
        assert_eq!(content_size, Some(payload.len() as u64));
        assert!(checksum);
        assert_eq!(
            r_frame,
            c_frame,
            "Bit-for-bit compressed frame divergence at level {level} (rust={}B, c={}B)",
            r_frame.len(),
            c_frame.len()
        );
    }

    // 2. Configuration matrix: strategies, format, flags, LDM, workers, streaming+flush, raw dict
    struct Case<'a> {
        name: &'a str,
        c_args: Vec<&'a str>,
        enc_opts: EncoderOptions,
        magicless: bool,
        streaming: bool,
    }

    let cases = vec![
        Case {
            name: "no_checksum_no_content_size",
            c_args: vec!["--level", "3", "--checksum", "0", "--content-size", "0"],
            enc_opts: EncoderOptions {
                level: 3,
                frame: FrameParameters {
                    write_content_size: false,
                    write_checksum: false,
                    write_dictionary_id: true,
                },
                ..EncoderOptions::default()
            },
            magicless: false,
            streaming: false,
        },
        Case {
            name: "magicless_checked",
            c_args: vec!["--level", "3", "--checksum", "1", "--format", "magicless"],
            enc_opts: EncoderOptions {
                level: 3,
                format: FrameFormat::Magicless,
                frame: FrameParameters {
                    write_content_size: true,
                    write_checksum: true,
                    write_dictionary_id: true,
                },
                ..EncoderOptions::default()
            },
            magicless: true,
            streaming: false,
        },
        Case {
            name: "literal_compression_disabled",
            c_args: vec!["--level", "5", "--literal-compression", "2"],
            enc_opts: EncoderOptions {
                level: 5,
                literal_compression: ParameterSwitch::Disable,
                ..EncoderOptions::default()
            },
            magicless: false,
            streaming: false,
        },
        Case {
            name: "ldm_enabled",
            c_args: vec!["--level", "3", "--ldm", "1", "--window-log", "22"],
            enc_opts: EncoderOptions {
                level: 3,
                search: zstd_codec::encode::SearchOverrides {
                    window_log: Some(22),
                    ..Default::default()
                },
                long_distance: LongDistanceOptions {
                    mode: ParameterSwitch::Enable,
                    ..Default::default()
                },
                ..EncoderOptions::default()
            },
            magicless: false,
            streaming: false,
        },
        Case {
            name: "mt_workers_2_rsyncable",
            c_args: vec![
                "--level",
                "3",
                "--workers",
                "2",
                "--job-size",
                "131072",
                "--rsyncable",
                "1",
            ],
            enc_opts: EncoderOptions {
                level: 3,
                workers: WorkerOptions {
                    workers: 2,
                    job_size: Some(131_072),
                    overlap_log: None,
                    rsyncable: true,
                },
                ..EncoderOptions::default()
            },
            magicless: false,
            streaming: false,
        },
        Case {
            name: "target_compressed_block_size",
            c_args: vec!["--level", "4", "--target-cblock-size", "16384"],
            enc_opts: EncoderOptions {
                level: 4,
                target_compressed_block_size: Some(16_384),
                ..EncoderOptions::default()
            },
            magicless: false,
            streaming: false,
        },
        Case {
            name: "streaming_flush_unknown_size",
            c_args: vec![
                "--level",
                "3",
                "--streaming",
                "--pledged-size",
                "unknown",
                "--in-chunk",
                "16384",
                "--flush-every",
                "2",
            ],
            enc_opts: EncoderOptions {
                level: 3,
                ..EncoderOptions::default()
            },
            magicless: false,
            streaming: true,
        },
    ];

    for case in cases {
        let c_out = tmp.path(&format!("c_{}.zst", case.name));
        let r_out = tmp.path(&format!("r_{}.zst", case.name));
        let c_dec = tmp.path(&format!("c_dec_{}.bin", case.name));

        let st = Command::new(&driver)
            .arg("compress")
            .args(&case.c_args)
            .arg(&in_path)
            .arg(&c_out)
            .output()
            .expect("c compress case");
        assert!(
            st.status.success(),
            "C compress {} failed: {}",
            case.name,
            String::from_utf8_lossy(&st.stderr)
        );
        let c_frame = fs::read(&c_out).expect("read c frame");

        let r_frame = if case.streaming {
            let mut enc = Encoder::new(case.enc_opts)?;
            let mut out = Vec::new();
            let mut tmp_buf = [0u8; 4096];
            for (idx, chunk) in payload.chunks(16_384).enumerate() {
                let mut s = chunk;
                let dir = if idx % 2 == 1 {
                    EndDirective::Flush
                } else {
                    EndDirective::Continue
                };
                loop {
                    let step = enc.encode_step(s, &mut tmp_buf, dir)?;
                    s = &s[step.consumed..];
                    out.extend_from_slice(&tmp_buf[..step.produced]);
                    if s.is_empty()
                        && (dir == EndDirective::Continue || step.status == EncodeStatus::Flushed)
                    {
                        break;
                    }
                }
            }
            loop {
                let step = enc.encode_step(&[], &mut tmp_buf, EndDirective::End)?;
                out.extend_from_slice(&tmp_buf[..step.produced]);
                if step.status == EncodeStatus::FrameFinished {
                    break;
                }
            }
            out
        } else {
            encode_with_options(&payload, case.enc_opts)?
        };
        fs::write(&r_out, &r_frame).expect("write r frame");

        let dec_opts = DecoderOptions {
            format: if case.magicless {
                FrameFormat::Magicless
            } else {
                FrameFormat::Standard
            },
            ..DecoderOptions::default()
        };
        let dec_from_c = decode_with_options(&c_frame, payload.len(), dec_opts)?;
        assert_eq!(dec_from_c, payload, "C -> Rust mismatch on {}", case.name);

        let mut c_dec_cmd = Command::new(&driver);
        c_dec_cmd.arg("decompress");
        if case.magicless {
            c_dec_cmd.args(["--format", "magicless"]);
        }
        if case.streaming {
            c_dec_cmd.args(["--streaming", "--in-chunk", "1021", "--out-chunk", "733"]);
        }
        let st_dec = c_dec_cmd
            .arg(&r_out)
            .arg(&c_dec)
            .output()
            .expect("c decompress case");
        assert!(
            st_dec.status.success(),
            "Rust -> C decode failed on {}: {}",
            case.name,
            String::from_utf8_lossy(&st_dec.stderr)
        );
        assert_eq!(
            fs::read(&c_dec).expect("read c dec"),
            payload,
            "Rust -> C bytes mismatch on {}",
            case.name
        );
    }

    Ok(())
}
