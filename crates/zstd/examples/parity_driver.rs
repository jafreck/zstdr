#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::num::NonZeroU32;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zstd_codec::decode::{frame_compressed_size, probe_header};
use zstd_codec::encode::{
    parameters_for_level, EncoderParameter, LongDistanceOptions, WorkerOptions,
    MAX_COMPRESSION_LEVEL, MIN_COMPRESSION_LEVEL,
};
use zstd_codec::{
    compress_bound, DecodeStatus, Decoder, DecoderOptions, DictionaryContentType, EncodeStatus,
    Encoder, EncoderOptions, EndDirective,
};
use zstd_core::wire::{FrameFormat, FrameHeader, HeaderProbe};
use zstd_core::{
    ParameterSwitch, Strategy, DEFAULT_COMPRESSION_LEVEL, VERSION_NUMBER, VERSION_STRING,
};
use zstd_train::{cover, fast_cover, DictionaryOptions, SearchOptions};

fn die(msg: &str) -> ! {
    eprintln!("parity_driver error: {msg}");
    std::process::exit(2);
}

fn die_codec(ctx: &str, err: zstd_codec::CodecError) -> ! {
    eprintln!("parity_driver codec error ({ctx}): {err}");
    std::process::exit(1);
}

fn parse_i32(val: &str, flag: &str) -> i32 {
    val.parse::<i32>()
        .unwrap_or_else(|_| die(&format!("invalid i32 for {flag}: {val}")))
}

fn parse_u32(val: &str, flag: &str) -> u32 {
    val.parse::<u32>()
        .unwrap_or_else(|_| die(&format!("invalid u32 for {flag}: {val}")))
}

fn parse_u64(val: &str, flag: &str) -> u64 {
    val.parse::<u64>()
        .unwrap_or_else(|_| die(&format!("invalid u64 for {flag}: {val}")))
}

fn parse_usize(val: &str, flag: &str) -> usize {
    val.parse::<usize>()
        .unwrap_or_else(|_| die(&format!("invalid usize for {flag}: {val}")))
}

fn parse_switch(val: i32, flag: &str) -> ParameterSwitch {
    match val {
        0 => ParameterSwitch::Auto,
        1 => ParameterSwitch::Enable,
        2 => ParameterSwitch::Disable,
        _ => die(&format!("invalid switch for {flag}: {val}")),
    }
}

fn parse_dict_type(val: &str) -> DictionaryContentType {
    match val {
        "auto" => DictionaryContentType::Auto,
        "raw" => DictionaryContentType::Raw,
        "full" => DictionaryContentType::Full,
        _ => die("invalid --dict-type (expected auto|raw|full)"),
    }
}

fn parse_format(val: &str) -> FrameFormat {
    match val {
        "standard" => FrameFormat::Standard,
        "magicless" => FrameFormat::Magicless,
        _ => die("invalid --format (expected standard|magicless)"),
    }
}

fn parse_strategy(val: u32) -> Option<Strategy> {
    match val {
        0 => None,
        1 => Some(Strategy::Fast),
        2 => Some(Strategy::DoubleFast),
        3 => Some(Strategy::Greedy),
        4 => Some(Strategy::Lazy),
        5 => Some(Strategy::Lazy2),
        6 => Some(Strategy::BtLazy2),
        7 => Some(Strategy::BtOpt),
        8 => Some(Strategy::BtUltra),
        9 => Some(Strategy::BtUltra2),
        _ => die(&format!("invalid strategy: {val}")),
    }
}

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
    }
}

fn cmd_version() {
    println!(
        "{{\"version_number\":{VERSION_NUMBER},\"version_string\":\"{VERSION_STRING}\",\"min_level\":{MIN_COMPRESSION_LEVEL},\"max_level\":{MAX_COMPRESSION_LEVEL},\"default_level\":{DEFAULT_COMPRESSION_LEVEL}}}"
    );
}

fn cmd_cparams(args: &[String]) {
    let mut level = DEFAULT_COMPRESSION_LEVEL;
    let mut src_size: u64 = 0;
    let mut dict_size: usize = 0;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--level" if i + 1 < args.len() => {
                i += 1;
                level = parse_i32(&args[i], "--level");
            }
            "--src-size" if i + 1 < args.len() => {
                i += 1;
                src_size = parse_u64(&args[i], "--src-size");
            }
            "--dict-size" if i + 1 < args.len() => {
                i += 1;
                dict_size = parse_usize(&args[i], "--dict-size");
            }
            other => die(&format!("unknown cparams arg: {other}")),
        }
        i += 1;
    }
    let p = parameters_for_level(level, (src_size != 0).then_some(src_size), dict_size).compression;
    println!(
        "{{\"level\":{level},\"src_size\":{src_size},\"dict_size\":{dict_size},\"window_log\":{},\"chain_log\":{},\"hash_log\":{},\"search_log\":{},\"min_match\":{},\"target_length\":{},\"strategy\":{}}}",
        p.window_log,
        p.chain_log,
        p.hash_log,
        p.search_log,
        p.min_match,
        p.target_length,
        p.strategy as u32
    );
}

fn cmd_cparam_sweep(args: &[String]) {
    let mut min_level = -10;
    let mut max_level = 22;
    let mut src_size: u64 = 0;
    let mut dict_size: usize = 0;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--min-level" if i + 1 < args.len() => {
                i += 1;
                min_level = parse_i32(&args[i], "--min-level");
            }
            "--max-level" if i + 1 < args.len() => {
                i += 1;
                max_level = parse_i32(&args[i], "--max-level");
            }
            "--src-size" if i + 1 < args.len() => {
                i += 1;
                src_size = parse_u64(&args[i], "--src-size");
            }
            "--dict-size" if i + 1 < args.len() => {
                i += 1;
                dict_size = parse_usize(&args[i], "--dict-size");
            }
            other => die(&format!("unknown cparam-sweep arg: {other}")),
        }
        i += 1;
    }
    for lvl in min_level..=max_level {
        let p =
            parameters_for_level(lvl, (src_size != 0).then_some(src_size), dict_size).compression;
        println!(
            "{lvl}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            p.window_log,
            p.chain_log,
            p.hash_log,
            p.search_log,
            p.min_match,
            p.target_length,
            p.strategy as u32
        );
    }
}

fn cmd_level_sweep(args: &[String]) {
    let mut min_level = -10;
    let mut max_level = 22;
    let mut step: i32 = 1;
    let mut in_path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--min-level" if i + 1 < args.len() => {
                i += 1;
                min_level = parse_i32(&args[i], "--min-level");
            }
            "--max-level" if i + 1 < args.len() => {
                i += 1;
                max_level = parse_i32(&args[i], "--max-level");
            }
            "--step" if i + 1 < args.len() => {
                i += 1;
                step = parse_i32(&args[i], "--step").max(1);
            }
            other if !other.starts_with('-') => in_path = Some(other.to_owned()),
            other => die(&format!("unknown level-sweep arg: {other}")),
        }
        i += 1;
    }
    let path = in_path.unwrap_or_else(|| die("level-sweep requires <in_file>"));
    let src = fs::read(&path).unwrap_or_else(|e| die(&format!("cannot read {path}: {e}")));
    let cap = compress_bound(src.len()).unwrap_or_else(|e| die_codec("compress_bound", e));
    let mut comp = vec![0u8; cap];
    let mut decomp = vec![0u8; src.len()];
    let mut encoder =
        Encoder::new(EncoderOptions::default()).unwrap_or_else(|e| die_codec("Encoder::new", e));
    let mut decoder =
        Decoder::new(DecoderOptions::default()).unwrap_or_else(|e| die_codec("Decoder::new", e));

    let mut tested: u64 = 0;
    let mut lvl = min_level;
    while lvl <= max_level {
        let opts = EncoderOptions {
            level: lvl,
            frame: zstd_codec::FrameParameters {
                write_checksum: true,
                ..Default::default()
            },
            ..EncoderOptions::default()
        };
        encoder
            .set_options(opts)
            .unwrap_or_else(|e| die_codec(&format!("set_options({lvl})"), e));
        let written = encoder
            .compress(&src, &mut comp)
            .unwrap_or_else(|e| die_codec(&format!("compress({lvl})"), e));
        let decoded = decoder
            .decompress(&comp[..written], &mut decomp)
            .unwrap_or_else(|e| die_codec(&format!("decompress({lvl})"), e));
        if decoded != src.len() || decomp[..decoded] != src[..] {
            die(&format!("round-trip mismatch at level {lvl}"));
        }
        tested += 1;
        match lvl.checked_add(step) {
            Some(next) => lvl = next,
            None => break,
        }
    }
    println!(
        "{{\"min_level\":{min_level},\"max_level\":{max_level},\"step\":{step},\"tested\":{tested},\"passed\":{tested}}}"
    );
}

fn cmd_compress(args: &[String]) {
    let mut opts = EncoderOptions::default();
    let mut extra_params: Vec<(EncoderParameter, i32)> = Vec::new();
    let mut dict_path: Option<String> = None;
    let mut prefix_path: Option<String> = None;
    let mut dict_type = DictionaryContentType::Auto;
    let mut pledged_size: Option<Option<u64>> = None;
    let mut streaming = false;
    let mut in_chunk: usize = 0;
    let mut out_chunk: usize = 0;
    let mut flush_every: usize = 0;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--level" if i + 1 < args.len() => {
                i += 1;
                opts.level = parse_i32(&args[i], "--level");
            }
            "--window-log" if i + 1 < args.len() => {
                i += 1;
                let v = parse_u32(&args[i], "--window-log");
                opts.search.window_log = (v != 0).then_some(v);
            }
            "--chain-log" if i + 1 < args.len() => {
                i += 1;
                let v = parse_u32(&args[i], "--chain-log");
                opts.search.chain_log = (v != 0).then_some(v);
            }
            "--hash-log" if i + 1 < args.len() => {
                i += 1;
                let v = parse_u32(&args[i], "--hash-log");
                opts.search.hash_log = (v != 0).then_some(v);
            }
            "--search-log" if i + 1 < args.len() => {
                i += 1;
                let v = parse_u32(&args[i], "--search-log");
                opts.search.search_log = (v != 0).then_some(v);
            }
            "--min-match" if i + 1 < args.len() => {
                i += 1;
                let v = parse_u32(&args[i], "--min-match");
                opts.search.min_match = (v != 0).then_some(v);
            }
            "--target-length" if i + 1 < args.len() => {
                i += 1;
                let v = parse_u32(&args[i], "--target-length");
                opts.search.target_length = (v != 0).then_some(v);
            }
            "--strategy" if i + 1 < args.len() => {
                i += 1;
                opts.search.strategy = parse_strategy(parse_u32(&args[i], "--strategy"));
            }
            "--checksum" if i + 1 < args.len() => {
                i += 1;
                opts.frame.write_checksum = parse_i32(&args[i], "--checksum") != 0;
            }
            "--content-size" if i + 1 < args.len() => {
                i += 1;
                opts.frame.write_content_size = parse_i32(&args[i], "--content-size") != 0;
            }
            "--dict-id" if i + 1 < args.len() => {
                i += 1;
                opts.frame.write_dictionary_id = parse_i32(&args[i], "--dict-id") != 0;
            }
            "--workers" if i + 1 < args.len() => {
                i += 1;
                opts.workers.workers = parse_usize(&args[i], "--workers");
            }
            "--job-size" if i + 1 < args.len() => {
                i += 1;
                let v = parse_usize(&args[i], "--job-size");
                opts.workers.job_size = (v != 0).then_some(v);
            }
            "--overlap-log" if i + 1 < args.len() => {
                i += 1;
                opts.workers.overlap_log = Some(parse_u32(&args[i], "--overlap-log"));
            }
            "--ldm" if i + 1 < args.len() => {
                i += 1;
                opts.long_distance.mode = parse_switch(parse_i32(&args[i], "--ldm"), "--ldm");
            }
            "--ldm-hash-log" if i + 1 < args.len() => {
                i += 1;
                let v = parse_u32(&args[i], "--ldm-hash-log");
                opts.long_distance.hash_log = (v != 0).then_some(v);
            }
            "--ldm-min-match" if i + 1 < args.len() => {
                i += 1;
                let v = parse_u32(&args[i], "--ldm-min-match");
                opts.long_distance.min_match = (v != 0).then_some(v);
            }
            "--ldm-bucket-size-log" if i + 1 < args.len() => {
                i += 1;
                opts.long_distance.bucket_size_log =
                    Some(parse_u32(&args[i], "--ldm-bucket-size-log"));
            }
            "--ldm-hash-rate-log" if i + 1 < args.len() => {
                i += 1;
                opts.long_distance.hash_rate_log = Some(parse_u32(&args[i], "--ldm-hash-rate-log"));
            }
            "--rsyncable" if i + 1 < args.len() => {
                i += 1;
                opts.workers.rsyncable = parse_i32(&args[i], "--rsyncable") != 0;
            }
            "--literal-compression" if i + 1 < args.len() => {
                i += 1;
                opts.literal_compression = parse_switch(
                    parse_i32(&args[i], "--literal-compression"),
                    "--literal-compression",
                );
            }
            "--row-match-finder" if i + 1 < args.len() => {
                i += 1;
                opts.row_match_finder = parse_switch(
                    parse_i32(&args[i], "--row-match-finder"),
                    "--row-match-finder",
                );
            }
            "--target-cblock-size" if i + 1 < args.len() => {
                i += 1;
                let v = parse_usize(&args[i], "--target-cblock-size");
                opts.target_compressed_block_size = (v != 0).then_some(v);
            }
            "--src-size-hint" if i + 1 < args.len() => {
                i += 1;
                let v = parse_u64(&args[i], "--src-size-hint");
                opts.source_size_hint = (v != 0).then_some(v);
            }
            "--format" if i + 1 < args.len() => {
                i += 1;
                opts.format = parse_format(&args[i]);
            }
            "--force-max-window" if i + 1 < args.len() => {
                i += 1;
                extra_params.push((
                    EncoderParameter::ForceMaxWindow,
                    parse_i32(&args[i], "--force-max-window"),
                ));
            }
            "--max-block-size" if i + 1 < args.len() => {
                i += 1;
                extra_params.push((
                    EncoderParameter::MaxBlockSize,
                    parse_i32(&args[i], "--max-block-size"),
                ));
            }
            "--dedicated-dict-search" if i + 1 < args.len() => {
                i += 1;
                opts.dedicated_dictionary_search =
                    parse_i32(&args[i], "--dedicated-dict-search") != 0;
            }
            "--block-splitter-level" if i + 1 < args.len() => {
                i += 1;
                opts.pre_block_split_level = Some(parse_u32(&args[i], "--block-splitter-level"));
            }
            "--dict" if i + 1 < args.len() => {
                i += 1;
                dict_path = Some(args[i].clone());
            }
            "--dict-type" if i + 1 < args.len() => {
                i += 1;
                dict_type = parse_dict_type(&args[i]);
            }
            "--prefix" if i + 1 < args.len() => {
                i += 1;
                prefix_path = Some(args[i].clone());
            }
            "--pledged-size" if i + 1 < args.len() => {
                i += 1;
                pledged_size = Some(if args[i] == "unknown" {
                    None
                } else {
                    Some(parse_u64(&args[i], "--pledged-size"))
                });
            }
            "--streaming" => streaming = true,
            "--in-chunk" if i + 1 < args.len() => {
                i += 1;
                in_chunk = parse_usize(&args[i], "--in-chunk");
            }
            "--out-chunk" if i + 1 < args.len() => {
                i += 1;
                out_chunk = parse_usize(&args[i], "--out-chunk");
            }
            "--flush-every" if i + 1 < args.len() => {
                i += 1;
                flush_every = parse_usize(&args[i], "--flush-every");
            }
            other if !other.starts_with('-') => pos.push(other.to_owned()),
            other => die(&format!("unknown compress arg: {other}")),
        }
        i += 1;
    }
    if pos.len() != 2 {
        die("compress requires <in_file> <out_file>");
    }

    let mut encoder = Encoder::new(opts).unwrap_or_else(|e| die_codec("Encoder::new", e));
    for (p, v) in extra_params {
        encoder
            .set_parameter(p, v)
            .unwrap_or_else(|e| die_codec("set_parameter", e));
    }
    if let Some(dp) = dict_path {
        let dict_bytes: Arc<[u8]> = fs::read(&dp)
            .unwrap_or_else(|e| die(&format!("cannot read {dp}: {e}")))
            .into();
        encoder
            .load_dictionary(dict_bytes, dict_type)
            .unwrap_or_else(|e| die_codec("load_dictionary", e));
    }
    if let Some(pp) = prefix_path {
        let pref_bytes: Arc<[u8]> = fs::read(&pp)
            .unwrap_or_else(|e| die(&format!("cannot read {pp}: {e}")))
            .into();
        encoder
            .set_prefix(pref_bytes, dict_type)
            .unwrap_or_else(|e| die_codec("set_prefix", e));
    }

    let src = fs::read(&pos[0]).unwrap_or_else(|e| die(&format!("cannot read {}: {e}", pos[0])));
    let out = if !streaming {
        let cap = compress_bound(src.len()).unwrap_or_else(|e| die_codec("compress_bound", e));
        let mut dst = vec![0u8; cap];
        let n = encoder
            .compress(&src, &mut dst)
            .unwrap_or_else(|e| die_codec("compress", e));
        dst.truncate(n);
        dst
    } else {
        if let Some(pledge) = pledged_size {
            encoder
                .set_pledged_size(pledge)
                .unwrap_or_else(|e| die_codec("set_pledged_size", e));
        }
        let ic = if in_chunk > 0 {
            in_chunk
        } else {
            zstd_codec::encode::RECOMMENDED_INPUT_SIZE
        };
        let oc = if out_chunk > 0 {
            out_chunk
        } else {
            zstd_codec::encode::RECOMMENDED_OUTPUT_SIZE
        };
        let mut out_tmp = vec![0u8; oc];
        let mut out_all = Vec::new();
        let mut offset = 0usize;
        let mut chunks_since_flush = 0usize;
        while offset < src.len() {
            let end = (offset + ic).min(src.len());
            let mut slice = &src[offset..end];
            chunks_since_flush += 1;
            let directive = if flush_every > 0 && chunks_since_flush >= flush_every {
                chunks_since_flush = 0;
                EndDirective::Flush
            } else {
                EndDirective::Continue
            };
            loop {
                let step = encoder
                    .encode_step(slice, &mut out_tmp, directive)
                    .unwrap_or_else(|e| die_codec("encode_step", e));
                slice = &slice[step.consumed..];
                out_all.extend_from_slice(&out_tmp[..step.produced]);
                match directive {
                    EndDirective::Continue => {
                        if slice.is_empty() {
                            break;
                        }
                    }
                    EndDirective::Flush => {
                        if slice.is_empty() && step.status == EncodeStatus::Flushed {
                            break;
                        }
                    }
                    EndDirective::End => unreachable!(),
                }
            }
            offset = end;
        }
        loop {
            let step = encoder
                .encode_step(&[], &mut out_tmp, EndDirective::End)
                .unwrap_or_else(|e| die_codec("encode_step end", e));
            out_all.extend_from_slice(&out_tmp[..step.produced]);
            if step.status == EncodeStatus::FrameFinished {
                break;
            }
        }
        out_all
    };

    fs::write(&pos[1], &out).unwrap_or_else(|e| die(&format!("cannot write {}: {e}", pos[1])));
}

fn cmd_decompress(args: &[String]) {
    let mut opts = DecoderOptions::default();
    let mut max_block_size: Option<i32> = None;
    let mut dict_path: Option<String> = None;
    let mut prefix_path: Option<String> = None;
    let mut dict_type = DictionaryContentType::Auto;
    let mut streaming = false;
    let mut in_chunk: usize = 0;
    let mut out_chunk: usize = 0;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                i += 1;
                opts.format = parse_format(&args[i]);
            }
            "--window-log-max" if i + 1 < args.len() => {
                i += 1;
                let wlog = parse_u32(&args[i], "--window-log-max");
                opts.max_window_size = Some(1usize << wlog);
            }
            "--ignore-checksum" if i + 1 < args.len() => {
                i += 1;
                opts.verify_checksum = parse_i32(&args[i], "--ignore-checksum") == 0;
            }
            "--max-block-size" if i + 1 < args.len() => {
                i += 1;
                max_block_size = Some(parse_i32(&args[i], "--max-block-size"));
            }
            "--dict" if i + 1 < args.len() => {
                i += 1;
                dict_path = Some(args[i].clone());
            }
            "--dict-type" if i + 1 < args.len() => {
                i += 1;
                dict_type = parse_dict_type(&args[i]);
            }
            "--prefix" if i + 1 < args.len() => {
                i += 1;
                prefix_path = Some(args[i].clone());
            }
            "--streaming" => streaming = true,
            "--in-chunk" if i + 1 < args.len() => {
                i += 1;
                in_chunk = parse_usize(&args[i], "--in-chunk");
            }
            "--out-chunk" if i + 1 < args.len() => {
                i += 1;
                out_chunk = parse_usize(&args[i], "--out-chunk");
            }
            other if !other.starts_with('-') => pos.push(other.to_owned()),
            other => die(&format!("unknown decompress arg: {other}")),
        }
        i += 1;
    }
    if pos.len() != 2 {
        die("decompress requires <in_file> <out_file>");
    }

    let mut decoder = Decoder::new(opts).unwrap_or_else(|e| die_codec("Decoder::new", e));
    if let Some(mbs) = max_block_size {
        decoder
            .set_parameter(zstd_codec::decode::DecoderParameter::MaxBlockSize, mbs)
            .unwrap_or_else(|e| die_codec("MaxBlockSize", e));
    }
    if let Some(dp) = dict_path {
        let dict_bytes: Arc<[u8]> = fs::read(&dp)
            .unwrap_or_else(|e| die(&format!("cannot read {dp}: {e}")))
            .into();
        decoder
            .load_dictionary(dict_bytes, dict_type)
            .unwrap_or_else(|e| die_codec("load_dictionary", e));
    }
    if let Some(pp) = prefix_path {
        let pref_bytes: Arc<[u8]> = fs::read(&pp)
            .unwrap_or_else(|e| die(&format!("cannot read {pp}: {e}")))
            .into();
        decoder
            .set_prefix(pref_bytes, dict_type)
            .unwrap_or_else(|e| die_codec("set_prefix", e));
    }

    let src = fs::read(&pos[0]).unwrap_or_else(|e| die(&format!("cannot read {}: {e}", pos[0])));
    let out = if !streaming {
        if let Ok(bound) = zstd_codec::decode::decompress_bound(&src) {
            let mut dst = vec![0u8; bound as usize];
            let n = decoder
                .decompress(&src, &mut dst)
                .unwrap_or_else(|e| die_codec("decompress", e));
            dst.truncate(n);
            dst
        } else {
            decode_stream(&mut decoder, &src, in_chunk, out_chunk)
        }
    } else {
        decode_stream(&mut decoder, &src, in_chunk, out_chunk)
    };
    fs::write(&pos[1], &out).unwrap_or_else(|e| die(&format!("cannot write {}: {e}", pos[1])));
}

fn decode_stream(decoder: &mut Decoder, src: &[u8], in_chunk: usize, out_chunk: usize) -> Vec<u8> {
    let ic = if in_chunk > 0 {
        in_chunk
    } else {
        zstd_codec::decode::RECOMMENDED_INPUT_SIZE
    };
    let oc = if out_chunk > 0 {
        out_chunk
    } else {
        zstd_codec::decode::RECOMMENDED_OUTPUT_SIZE
    };
    let mut out_tmp = vec![0u8; oc];
    let mut out_all = Vec::new();
    let mut offset = 0usize;
    let mut last_finished = src.is_empty();
    while offset < src.len() {
        let end = (offset + ic).min(src.len());
        let mut slice = &src[offset..end];
        while !slice.is_empty() {
            let step = decoder
                .decode_step(slice, &mut out_tmp)
                .unwrap_or_else(|e| die_codec("decode_step", e));
            if step.consumed == 0 && step.produced == 0 {
                die("decode_step stalled");
            }
            slice = &slice[step.consumed..];
            out_all.extend_from_slice(&out_tmp[..step.produced]);
            last_finished = step.status == DecodeStatus::FrameFinished;
        }
        offset = end;
    }
    if !last_finished {
        loop {
            let step = decoder
                .decode_step(&[], &mut out_tmp)
                .unwrap_or_else(|e| die_codec("decode_step drain", e));
            out_all.extend_from_slice(&out_tmp[..step.produced]);
            if step.status == DecodeStatus::FrameFinished {
                break;
            }
            if step.produced == 0 {
                eprintln!("parity_driver codec error (decode_step): truncated frame");
                std::process::exit(1);
            }
        }
    }
    out_all
}

fn cmd_frame_info(args: &[String]) {
    let mut fmt = FrameFormat::Standard;
    let mut path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                i += 1;
                fmt = parse_format(&args[i]);
            }
            other if !other.starts_with('-') => path = Some(other.to_owned()),
            other => die(&format!("unknown frame-info arg: {other}")),
        }
        i += 1;
    }
    let path = path.unwrap_or_else(|| die("frame-info requires <in_file>"));
    let buf = fs::read(&path).unwrap_or_else(|e| die(&format!("cannot read {path}: {e}")));
    let header = match probe_header(&buf, fmt).unwrap_or_else(|e| die_codec("probe_header", e)) {
        HeaderProbe::Complete(h) => h,
        HeaderProbe::NeedMore { .. } => die("incomplete frame header"),
    };
    let comp_size = if fmt == FrameFormat::Standard {
        frame_compressed_size(&buf).unwrap_or_else(|e| die_codec("frame_compressed_size", e))
    } else {
        buf.len()
    };
    match header {
        FrameHeader::Standard {
            content_size,
            window_size,
            block_size_max,
            header_size,
            dictionary_id,
            checksum,
        } => {
            let cs = content_size.map_or_else(|| "null".to_owned(), |v| v.to_string());
            println!(
                "{{\"is_skippable\":false,\"content_size\":{cs},\"window_size\":{window_size},\"block_size_max\":{block_size_max},\"header_size\":{header_size},\"dict_id\":{dictionary_id},\"checksum\":{checksum},\"compressed_size\":{comp_size}}}"
            );
        }
        FrameHeader::Skippable {
            variant,
            payload_size,
        } => {
            println!(
                "{{\"is_skippable\":true,\"content_size\":{payload_size},\"window_size\":0,\"block_size_max\":0,\"header_size\":8,\"dict_id\":{variant},\"checksum\":false,\"compressed_size\":{comp_size}}}"
            );
        }
    }
}

fn cmd_train(args: &[String]) {
    let mut algo = "default".to_owned();
    let mut out_path: Option<String> = None;
    let mut content_path: Option<String> = None;
    let mut max_dict: usize = 112_640;
    let mut level: i32 = 3;
    let mut dict_id: u32 = 0;
    let mut k: u32 = 0;
    let mut d: u32 = 0;
    let mut steps: u32 = 0;
    let mut f: u32 = 0;
    let mut accel: u32 = 0;
    let mut selectivity: u32 = 0;
    let mut sample_paths: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--algo" if i + 1 < args.len() => {
                i += 1;
                algo = args[i].clone();
            }
            "--out" if i + 1 < args.len() => {
                i += 1;
                out_path = Some(args[i].clone());
            }
            "--content" if i + 1 < args.len() => {
                i += 1;
                content_path = Some(args[i].clone());
            }
            "--max-dict" if i + 1 < args.len() => {
                i += 1;
                max_dict = parse_usize(&args[i], "--max-dict");
            }
            "--level" if i + 1 < args.len() => {
                i += 1;
                level = parse_i32(&args[i], "--level");
            }
            "--dict-id" if i + 1 < args.len() => {
                i += 1;
                dict_id = parse_u32(&args[i], "--dict-id");
            }
            "--k" if i + 1 < args.len() => {
                i += 1;
                k = parse_u32(&args[i], "--k");
            }
            "--d" if i + 1 < args.len() => {
                i += 1;
                d = parse_u32(&args[i], "--d");
            }
            "--steps" if i + 1 < args.len() => {
                i += 1;
                steps = parse_u32(&args[i], "--steps");
            }
            "--f" if i + 1 < args.len() => {
                i += 1;
                f = parse_u32(&args[i], "--f");
            }
            "--accel" if i + 1 < args.len() => {
                i += 1;
                accel = parse_u32(&args[i], "--accel");
            }
            "--selectivity" if i + 1 < args.len() => {
                i += 1;
                selectivity = parse_u32(&args[i], "--selectivity");
            }
            other if !other.starts_with('-') => sample_paths.push(other.to_owned()),
            other => die(&format!("unknown train arg: {other}")),
        }
        i += 1;
    }
    let out_path = out_path.unwrap_or_else(|| die("train requires --out"));
    if sample_paths.is_empty() {
        die("train requires at least one sample");
    }
    let bufs: Vec<Vec<u8>> = sample_paths
        .iter()
        .map(|p| fs::read(p).unwrap_or_else(|e| die(&format!("cannot read {p}: {e}"))))
        .collect();
    let slices: Vec<&[u8]> = bufs.iter().map(Vec::as_slice).collect();
    let dict_opts = DictionaryOptions {
        compression_level: level,
        dictionary_id: NonZeroU32::new(dict_id),
        notify: None,
    };
    let search = SearchOptions {
        k: NonZeroU32::new(k),
        d: NonZeroU32::new(d),
        steps: NonZeroU32::new(steps),
        ..SearchOptions::default()
    };

    let dict = match algo.as_str() {
        "default" => zstd_train::train(&slices, max_dict)
            .unwrap_or_else(|e| die_codec("zstd_train::train", e)),
        "fastcover" => {
            fast_cover::optimize(
                &slices,
                max_dict,
                search,
                fast_cover::Tuning {
                    frequency_log: f,
                    acceleration: accel,
                },
                dict_opts,
            )
            .unwrap_or_else(|e| die_codec("fast_cover::optimize", e))
            .dictionary
        }
        "cover" => {
            cover::optimize(&slices, max_dict, search, dict_opts)
                .unwrap_or_else(|e| die_codec("cover::optimize", e))
                .dictionary
        }
        "legacy" => {
            zstd_train::train_legacy(&slices, max_dict, NonZeroU32::new(selectivity), dict_opts)
                .unwrap_or_else(|e| die_codec("train_legacy", e))
                .unwrap_or_else(|| die("train_legacy returned None (corpus < 512 bytes)"))
        }
        "finalize" => {
            let cp = content_path.unwrap_or_else(|| die("finalize requires --content"));
            let content = fs::read(&cp).unwrap_or_else(|e| die(&format!("cannot read {cp}: {e}")));
            zstd_train::finalize_dictionary(&content, &slices, max_dict, dict_opts)
                .unwrap_or_else(|e| die_codec("finalize_dictionary", e))
        }
        other => die(&format!("unknown --algo: {other}")),
    };
    fs::write(&out_path, &dict).unwrap_or_else(|e| die(&format!("cannot write {out_path}: {e}")));
    let id = zstd_train::dictionary_id(&dict);
    println!("{{\"dict_size\":{},\"dict_id\":{id}}}", dict.len());
}

fn cmd_bench(args: &[String]) {
    let mut level = 3i32;
    let mut workers = 0usize;
    let mut ldm = 0i32;
    let mut window_log = 0u32;
    let mut checksum = 1i32;
    let mut warmup = 1usize;
    let mut iters = 5usize;
    let mut min_ms = 150u64;
    let mut dict_path: Option<String> = None;
    let mut decode_frame_path: Option<String> = None;
    let mut write_frame_path: Option<String> = None;
    let mut in_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--level" if i + 1 < args.len() => {
                i += 1;
                level = parse_i32(&args[i], "--level");
            }
            "--workers" if i + 1 < args.len() => {
                i += 1;
                workers = parse_usize(&args[i], "--workers");
            }
            "--ldm" if i + 1 < args.len() => {
                i += 1;
                ldm = parse_i32(&args[i], "--ldm");
            }
            "--window-log" if i + 1 < args.len() => {
                i += 1;
                window_log = parse_u32(&args[i], "--window-log");
            }
            "--checksum" if i + 1 < args.len() => {
                i += 1;
                checksum = parse_i32(&args[i], "--checksum");
            }
            "--warmup" if i + 1 < args.len() => {
                i += 1;
                warmup = parse_usize(&args[i], "--warmup");
            }
            "--iters" if i + 1 < args.len() => {
                i += 1;
                iters = parse_usize(&args[i], "--iters").max(1);
            }
            "--min-ms" if i + 1 < args.len() => {
                i += 1;
                min_ms = parse_u64(&args[i], "--min-ms");
            }
            "--dict" if i + 1 < args.len() => {
                i += 1;
                dict_path = Some(args[i].clone());
            }
            "--decode-frame" if i + 1 < args.len() => {
                i += 1;
                decode_frame_path = Some(args[i].clone());
            }
            "--write-frame" if i + 1 < args.len() => {
                i += 1;
                write_frame_path = Some(args[i].clone());
            }
            other if !other.starts_with('-') => in_path = Some(other.to_owned()),
            other => die(&format!("unknown bench arg: {other}")),
        }
        i += 1;
    }

    let in_path = in_path.unwrap_or_else(|| die("bench requires <in_file>"));
    let src = fs::read(&in_path).unwrap_or_else(|e| die(&format!("cannot read {in_path}: {e}")));
    let dict_bytes: Option<Arc<[u8]>> = dict_path.map(|p| {
        fs::read(&p)
            .unwrap_or_else(|e| die(&format!("cannot read {p}: {e}")))
            .into()
    });

    let mut enc_opts = EncoderOptions {
        level,
        frame: zstd_codec::FrameParameters {
            write_checksum: checksum != 0,
            ..Default::default()
        },
        workers: WorkerOptions {
            workers,
            ..WorkerOptions::default()
        },
        ..EncoderOptions::default()
    };
    if ldm > 0 {
        enc_opts.long_distance = LongDistanceOptions {
            mode: ParameterSwitch::Enable,
            ..LongDistanceOptions::default()
        };
        if window_log == 0 {
            window_log = 27;
        }
    }
    if window_log > 0 {
        enc_opts.search.window_log = Some(window_log);
    }

    let mut encoder = Encoder::new(enc_opts).unwrap_or_else(|e| die_codec("Encoder::new", e));
    let mut decoder =
        Decoder::new(DecoderOptions::default()).unwrap_or_else(|e| die_codec("Decoder::new", e));
    if let Some(dict) = dict_bytes {
        encoder
            .load_dictionary(Arc::clone(&dict), DictionaryContentType::Auto)
            .unwrap_or_else(|e| die_codec("encoder.load_dictionary", e));
        decoder
            .load_dictionary(dict, DictionaryContentType::Auto)
            .unwrap_or_else(|e| die_codec("decoder.load_dictionary", e));
    }

    let dst_cap = compress_bound(src.len()).unwrap_or_else(|e| die_codec("compress_bound", e));
    let mut comp = vec![0u8; dst_cap];
    let mut decomp = vec![0u8; src.len()];

    let mut comp_len = 0usize;
    for _ in 0..warmup.max(1) {
        comp_len = encoder
            .compress(&src, &mut comp)
            .unwrap_or_else(|e| die_codec("compress warmup", e));
    }
    if let Some(wf) = write_frame_path {
        fs::write(&wf, &comp[..comp_len])
            .unwrap_or_else(|e| die(&format!("cannot write {wf}: {e}")));
    }

    let min_dur = Duration::from_millis(min_ms);
    let mut c_samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        let mut reps = 0u64;
        let elapsed = loop {
            comp_len = encoder
                .compress(&src, &mut comp)
                .unwrap_or_else(|e| die_codec("compress bench", e));
            reps += 1;
            let e = start.elapsed();
            if e >= min_dur {
                break e;
            }
        };
        let mb_s = (src.len() as f64 * reps as f64) / (elapsed.as_secs_f64() * 1e6);
        c_samples.push(mb_s);
    }

    let ext_frame = decode_frame_path
        .map(|p| fs::read(&p).unwrap_or_else(|e| die(&format!("cannot read {p}: {e}"))));
    let dec_src: &[u8] = match ext_frame.as_deref() {
        Some(f) => f,
        None => &comp[..comp_len],
    };

    let mut verified = true;
    for _ in 0..warmup.max(1) {
        let n = decoder
            .decompress(dec_src, &mut decomp)
            .unwrap_or_else(|e| die_codec("decompress warmup", e));
        if n != src.len() || decomp[..n] != src[..] {
            verified = false;
        }
    }

    let mut d_samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        let mut reps = 0u64;
        let elapsed = loop {
            let _ = decoder
                .decompress(dec_src, &mut decomp)
                .unwrap_or_else(|e| die_codec("decompress bench", e));
            reps += 1;
            let e = start.elapsed();
            if e >= min_dur {
                break e;
            }
        };
        let mb_s = (src.len() as f64 * reps as f64) / (elapsed.as_secs_f64() * 1e6);
        d_samples.push(mb_s);
    }

    let c_med = median(&c_samples);
    let d_med = median(&d_samples);
    let ratio = if comp_len > 0 {
        src.len() as f64 / comp_len as f64
    } else {
        0.0
    };

    let fmt_vec = |v: &[f64]| -> String {
        v.iter()
            .map(|x| format!("{x:.4}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    println!(
        "{{\"raw_bytes\":{},\"compressed_bytes\":{comp_len},\"ratio\":{ratio:.6},\"verified\":{verified},\"compress_median_mb_s\":{c_med:.4},\"decompress_median_mb_s\":{d_med:.4},\"compress_samples_mb_s\":[{}],\"decompress_samples_mb_s\":[{}]}}",
        src.len(),
        fmt_vec(&c_samples),
        fmt_vec(&d_samples)
    );
    if !verified {
        std::process::exit(1);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        die("usage: parity_driver <version|cparams|cparam-sweep|level-sweep|compress|decompress|frame-info|train|bench> ...");
    }
    match args[1].as_str() {
        "version" => cmd_version(),
        "cparams" => cmd_cparams(&args[2..]),
        "cparam-sweep" => cmd_cparam_sweep(&args[2..]),
        "level-sweep" => cmd_level_sweep(&args[2..]),
        "compress" => cmd_compress(&args[2..]),
        "decompress" => cmd_decompress(&args[2..]),
        "frame-info" => cmd_frame_info(&args[2..]),
        "train" => cmd_train(&args[2..]),
        "bench" => cmd_bench(&args[2..]),
        other => die(&format!("unknown subcommand: {other}")),
    }
    ExitCode::SUCCESS
}
