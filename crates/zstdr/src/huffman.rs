//! Scalar Huffman tables. One versus four streams is a wire choice, not a CPU feature.

use std::mem::size_of;

use crate::{
    bitstream::{BitWriter, ReverseBitReader},
    fse, histogram, CodecError, RepeatTable, Result, Strategy,
};

const SYMBOL_COUNT: usize = MAX_SYMBOL_VALUE as usize + 1;
const MAX_WEIGHT_FSE_LOG: u8 = 6;
const RANK_TABLE_SIZE: usize = 192;
const LOG_BUCKET_BEGIN: usize = RANK_TABLE_SIZE - 2 - u32::BITS as usize;
const LOG_BUCKET_CUTOFF: usize = LOG_BUCKET_BEGIN + LOG_BUCKET_BEGIN.ilog2() as usize;

pub const MAX_BLOCK_SIZE: usize = crate::wire::MAX_BLOCK_SIZE;
pub const DEFAULT_TABLE_LOG: u8 = 11;
pub const MAX_TABLE_LOG: u8 = 12;
pub const ABSOLUTE_MAX_TABLE_LOG: u8 = 12;
pub const MAX_SYMBOL_VALUE: u8 = u8::MAX;
pub const OPTIMAL_DEPTH_THRESHOLD: Strategy = Strategy::BtUltra;

const _: () = assert!(MAX_TABLE_LOG <= ABSOLUTE_MAX_TABLE_LOG);

/// Reference scratch sizes. Rust tables manage their own typed storage.
pub const WORKSPACE_SIZE: usize = (8 << 10) + 512;
pub const WORKSPACE_SIZE_U64: usize = WORKSPACE_SIZE / size_of::<u64>();
pub const CTABLE_WORKSPACE_SIZE_U32: usize = 4 * (MAX_SYMBOL_VALUE as usize + 1) + 192;
pub const CTABLE_WORKSPACE_SIZE: usize = CTABLE_WORKSPACE_SIZE_U32 * size_of::<u32>();
pub const DECOMPRESS_WORKSPACE_SIZE: usize = (2 << 10) + (1 << 9);
pub const DECOMPRESS_WORKSPACE_SIZE_U32: usize = DECOMPRESS_WORKSPACE_SIZE / size_of::<u32>();

pub const READ_STATS_WORKSPACE_SIZE_U32: usize = {
    let fse_table_size = 1 << 6;
    let build_bytes = size_of::<i16>() * MAX_TABLE_LOG as usize + fse_table_size + 8;
    let normalized_counts_words = (crate::fse::MAX_SYMBOL_VALUE as usize).div_ceil(2);
    (1 + fse_table_size) + 1 + build_bytes.div_ceil(size_of::<u32>()) + normalized_counts_words + 1
};
pub const READ_STATS_WORKSPACE_SIZE: usize = READ_STATS_WORKSPACE_SIZE_U32 * size_of::<u32>();

pub const CTABLE_BOUND: usize = 129;

/// Payload bound when the incompressibility heuristic has prefiltered the input.
pub const fn block_bound(size: usize) -> usize {
    size.wrapping_add(size >> 8).wrapping_add(8)
}

/// Compression bound including room for the serialized table.
pub const fn compress_bound(size: usize) -> usize {
    CTABLE_BOUND.wrapping_add(block_bound(size))
}

/// Huffman and the other entropy codecs share the same typed error result.
pub const fn is_error<T>(result: &Result<T>) -> bool {
    result.is_err()
}

pub fn get_error_name<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "No error detected",
        Err(error) => error.message(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Streams {
    One,
    Four,
}

/// Weights in symbol order, including the final weight inferred by the reader.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Weights {
    pub table_log: u8,
    pub weights: Vec<u8>,
}

/// Accept nibble-packed or FSE-compressed weights; return header bytes consumed.
pub fn read_weights(src: &[u8]) -> Result<(Weights, usize)> {
    let mut scratch = [0; SYMBOL_COUNT];
    let (consumed, symbols, table_log) = fse::huf_read_stats(src, &mut scratch)?;
    let mut weights = Vec::new();
    weights.try_reserve_exact(symbols)?;
    weights.extend_from_slice(&scratch[..symbols]);
    Ok((Weights { table_log, weights }, consumed))
}

/// The heuristic uses the full alphabet declared by `counts`, including trailing zeros.
pub fn optimal_table_log(counts: &[u32], max_log: u8, optimal_depth: bool) -> Result<u8> {
    let alphabet_size = counts.len();
    let counts = table_counts(counts)?;
    let max_log = check_table_log(max_log)?;
    let total: u64 = counts.iter().map(|&count| u64::from(count)).sum();
    if total < 2 {
        return Err(CodecError::WrongSourceSize);
    }

    if !optimal_depth {
        let total = usize::try_from(total).map_err(|_| CodecError::WrongSourceSize)?;
        let max_symbol = (alphabet_size - 1) as u8;
        return fse::optimal_table_log_internal(max_log, total, max_symbol, 1);
    }

    let cardinality = counts.iter().filter(|&&count| count != 0).count();
    let min_log = cardinality.ilog2() as u8 + 1;
    let mut best_log = max_log;
    let mut best_size = usize::MAX - 1;
    let mut header = [0; fse::NCOUNT_BOUND + SYMBOL_COUNT];
    for guess in min_log..=max_log {
        let table = EncodeTable::from_counts(counts, guess)?;
        if table.table_log < guess && guess > min_log {
            break;
        }
        let header_size = match table.write_header(&mut header) {
            Ok(size) => size,
            // Some depths produce weights that fit neither header representation.
            Err(CodecError::Generic) => continue,
            Err(error) => return Err(error),
        };
        let size = header_size + table.estimate_size(counts)?.ok_or(CodecError::Generic)?;
        if size > best_size + 1 {
            break;
        }
        if size < best_size {
            best_size = size;
            best_log = guess;
        }
    }
    Ok(best_log)
}

#[cfg(feature = "unsafe-accel")]
use zstdr_accel::HufCode as Code;

#[cfg(not(feature = "unsafe-accel"))]
#[derive(Clone, Copy, Debug, Default)]
struct Code {
    value: u16,
    bits: u8,
}

#[derive(Clone, Debug)]
pub struct EncodeTable {
    table_log: u8,
    symbol_count: usize,
    codes: [Code; SYMBOL_COUNT],
}

fn table_counts(counts: &[u32]) -> Result<&[u32]> {
    if counts.len() > SYMBOL_COUNT {
        return Err(CodecError::MaxSymbolValueTooLarge);
    }
    let last = counts
        .iter()
        .rposition(|&count| count != 0)
        .ok_or(CodecError::MaxSymbolValueTooSmall)?;
    Ok(&counts[..=last])
}

fn check_table_log(log: u8) -> Result<u8> {
    match log {
        0 => Ok(DEFAULT_TABLE_LOG),
        1..=MAX_TABLE_LOG => Ok(log),
        _ => Err(CodecError::TableLogTooLarge),
    }
}

impl EncodeTable {
    pub fn from_counts(counts: &[u32], max_bits: u8) -> Result<Self> {
        let counts = table_counts(counts)?;
        let max_bits = if max_bits == 0 {
            DEFAULT_TABLE_LOG
        } else {
            max_bits
        };
        let leaves = counts.iter().filter(|&&count| count != 0).count();
        if leaves < 2 {
            return Err(CodecError::MaxSymbolValueTooSmall);
        }
        if leaves > 1 << max_bits.min(MAX_TABLE_LOG) {
            return Err(CodecError::ParameterOutOfBounds);
        }

        let mut nodes = Vec::new();
        // Sorting includes zero counts; the tree then has one fewer parent than leaves.
        nodes.try_reserve_exact(counts.len().max(2 * leaves - 1))?;
        nodes.resize(counts.len(), Node::default());
        sort_nodes(counts, &mut nodes);
        nodes.truncate(leaves);
        build_tree(&mut nodes, leaves);
        if nodes[leaves - 1].bits.min(max_bits) > MAX_TABLE_LOG {
            return Err(CodecError::Generic);
        }
        let table_log = limit_height(&mut nodes[..leaves], max_bits);
        let mut lengths = [0; SYMBOL_COUNT];
        for node in &nodes[..leaves] {
            lengths[usize::from(node.symbol)] = node.bits;
        }
        Self::from_lengths(table_log, &lengths[..counts.len()])
    }

    pub fn from_weights(weights: &Weights) -> Result<Self> {
        let Weights { table_log, weights } = weights;
        let table_log = *table_log;
        if table_log > MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        if weights.len() > SYMBOL_COUNT {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }
        if table_log == 0 || weights.last().is_none_or(|&weight| weight == 0) {
            return Err(CodecError::CorruptionDetected);
        }
        let mut lengths = [0; SYMBOL_COUNT];
        let mut total = 0u32;
        let mut rank_one = 0;
        for (&weight, length) in weights.iter().zip(&mut lengths) {
            if weight == 0 {
                continue;
            }
            if weight > table_log {
                return Err(CodecError::CorruptionDetected);
            }
            *length = table_log + 1 - weight;
            total += 1 << (weight - 1);
            rank_one += usize::from(weight == 1);
        }
        if total != 1 << table_log || rank_one < 2 || rank_one % 2 != 0 {
            return Err(CodecError::CorruptionDetected);
        }
        Self::from_lengths(table_log, &lengths[..weights.len()])
    }

    fn from_lengths(table_log: u8, lengths: &[u8]) -> Result<Self> {
        let mut per_length = [0u16; MAX_TABLE_LOG as usize + 1];
        for &bits in lengths {
            per_length[usize::from(bits)] += 1;
        }
        let mut next = [0; MAX_TABLE_LOG as usize + 1];
        let mut value = 0;
        // Zstandard assigns the longest codes first, then walks towards the root.
        for bits in (1..=usize::from(table_log)).rev() {
            next[bits] = value;
            value = (value + per_length[bits]) >> 1;
        }
        let mut codes = [Code::default(); SYMBOL_COUNT];
        for (slot, &bits) in codes.iter_mut().zip(lengths.iter()) {
            if bits != 0 {
                let value = &mut next[usize::from(bits)];
                *slot = Code {
                    value: *value,
                    bits,
                };
                *value += 1;
            }
        }
        Ok(Self {
            table_log,
            symbol_count: lengths.len(),
            codes,
        })
    }

    pub fn write_header(&self, dst: &mut [u8]) -> Result<usize> {
        let (prefix, payload) = dst
            .split_first_mut()
            .ok_or(CodecError::DestinationTooSmall)?;
        let mut weights = [0; SYMBOL_COUNT - 1];
        let weights = &mut weights[..self.symbol_count - 1];
        for (weight, code) in weights.iter_mut().zip(&self.codes[..self.symbol_count]) {
            if code.bits != 0 {
                *weight = self.table_log + 1 - code.bits;
            }
        }

        if let Some(size) = compress_weights(weights, payload)? {
            if size > 1 && size < weights.len() / 2 {
                *prefix = size as u8;
                return Ok(size + 1);
            }
        }

        if weights.len() > 128 {
            return Err(CodecError::Generic);
        }
        let size = weights.len().div_ceil(2);
        let payload = payload
            .get_mut(..size)
            .ok_or(CodecError::DestinationTooSmall)?;
        *prefix = (127 + weights.len()) as u8;
        for (byte, pair) in payload.iter_mut().zip(weights.chunks(2)) {
            *byte = (pair[0] << 4) | pair.get(1).copied().unwrap_or(0);
        }
        Ok(size + 1)
    }

    #[inline(always)]
    pub fn bit_len(&self, symbol: u8) -> Option<u8> {
        let bits = self.codes[usize::from(symbol)].bits;
        (bits != 0).then_some(bits)
    }

    /// Estimated payload bytes; None if any symbol in the histogram is absent.
    pub fn estimate_size(&self, counts: &[u32]) -> Result<Option<usize>> {
        if counts.len() > SYMBOL_COUNT {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }
        let mut bits = 0u64;
        for (symbol, &count) in counts.iter().enumerate().filter(|&(_, count)| *count != 0) {
            let Some(length) = self.bit_len(symbol as u8) else {
                return Ok(None);
            };
            bits += u64::from(length) * u64::from(count);
        }
        let bytes = usize::try_from(bits / 8).map_err(|_| CodecError::WrongSourceSize)?;
        Ok(Some(bytes))
    }

    /// Omits the table header. Four streams include the three jump lengths.
    pub fn encode_payload(
        &self,
        streams: Streams,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<Option<usize>> {
        if streams == Streams::One {
            return self.encode_stream(src, dst);
        }

        const JUMP_BYTES: usize = 3 * size_of::<u16>();
        if src.len() < 12 || dst.len() < JUMP_BYTES + 3 + 8 {
            return Ok(None);
        }
        let segment = src.len().div_ceil(4);
        let (jumps, payload) = dst.split_at_mut(JUMP_BYTES);
        let mut written = 0;
        for index in 0..4 {
            let input = &src[index * segment..if index == 3 {
                src.len()
            } else {
                (index + 1) * segment
            }];
            let Some(size) = self.encode_stream(input, &mut payload[written..])? else {
                return Ok(None);
            };
            let Ok(size16) = u16::try_from(size) else {
                return Ok(None);
            };
            if index < 3 {
                jumps[index * 2..][..2].copy_from_slice(&size16.to_le_bytes());
            }
            written += size;
        }
        Ok(Some(JUMP_BYTES + written))
    }

    fn encode_stream(&self, src: &[u8], dst: &mut [u8]) -> Result<Option<usize>> {
        if dst.len() <= size_of::<usize>() {
            return Ok(None);
        }
        let codes = &self.codes;
        #[cfg(feature = "unsafe-accel")]
        let (written, container, bit_pos, idx) =
            match zstdr_accel::huf_compress_1x_fast(codes, src, dst) {
                zstdr_accel::HufCompressStep::Done {
                    written,
                    container,
                    bit_pos,
                    remaining,
                } => (written, container, bit_pos, remaining),
                zstdr_accel::HufCompressStep::MissingSymbol => {
                    return Err(CodecError::MaxSymbolValueTooSmall);
                }
            };
        #[cfg(not(feature = "unsafe-accel"))]
        let (written, container, bit_pos, idx) = {
            let mut written = 0usize;
            let mut container = 0u64;
            let mut bit_pos = 0u32;
            let mut idx = src.len();
            let safe_limit = dst.len().saturating_sub(16);

            // Fast 4-symbol batched loop: each Huffman code is <= 12 bits, so after
            // flushing whole bytes (leaving bit_pos <= 7), 4 codes (<= 48 bits)
            // always fit in `container` (7 + 48 = 55 <= 64) with one 8-byte store.
            while idx >= 4 && written <= safe_limit {
                let c0 = codes[usize::from(src[idx - 1])];
                let c1 = codes[usize::from(src[idx - 2])];
                let c2 = codes[usize::from(src[idx - 3])];
                let c3 = codes[usize::from(src[idx - 4])];
                if (c0.bits == 0) | (c1.bits == 0) | (c2.bits == 0) | (c3.bits == 0) {
                    return Err(CodecError::MaxSymbolValueTooSmall);
                }
                container |= u64::from(c0.value) << bit_pos;
                bit_pos += u32::from(c0.bits);
                container |= u64::from(c1.value) << bit_pos;
                bit_pos += u32::from(c1.bits);
                container |= u64::from(c2.value) << bit_pos;
                bit_pos += u32::from(c2.bits);
                container |= u64::from(c3.value) << bit_pos;
                bit_pos += u32::from(c3.bits);

                dst[written..written + 8].copy_from_slice(&container.to_le_bytes());
                let bytes = (bit_pos >> 3) as usize;
                written += bytes;
                container >>= bytes * 8;
                bit_pos &= 7;
                idx -= 4;
            }
            (written, container, bit_pos, idx)
        };

        let mut writer = BitWriter::from_raw(dst, written, container, bit_pos);
        for &symbol in src[..idx].iter().rev() {
            let code = codes[usize::from(symbol)];
            if code.bits == 0 {
                return Err(CodecError::MaxSymbolValueTooSmall);
            }
            match writer.write_bits_fast(u64::from(code.value), code.bits) {
                Ok(()) => {}
                Err(CodecError::DestinationTooSmall) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        match writer.finish() {
            Ok(size) => Ok(Some(size)),
            Err(CodecError::DestinationTooSmall) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

fn compress_weights(weights: &[u8], dst: &mut [u8]) -> Result<Option<usize>> {
    if weights.len() <= 1 {
        return Ok(None);
    }
    let hist = histogram::count(weights, MAX_TABLE_LOG)?;
    if hist.max_count <= 1 || hist.max_count as usize == weights.len() {
        return Ok(None);
    }
    let log = fse::optimal_table_log(MAX_WEIGHT_FSE_LOG, weights.len(), hist.max_symbol)?;
    let counts = &hist.counts[..=usize::from(hist.max_symbol)];
    let fse::Distribution::Normalized(normalized) = fse::normalize_counts(counts, log, false)?
    else {
        return Ok(None);
    };
    let header = fse::write_ncount(&normalized, dst)?;
    let table = fse::EncodeTable::from_counts(&normalized)?;
    Ok(table
        .encode_payload(weights, &mut dst[header..])?
        .map(|payload| header + payload))
}

#[derive(Clone, Copy, Default)]
struct Node {
    count: u64,
    parent: usize,
    symbol: u8,
    bits: u8,
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    start: usize,
    next: usize,
}

fn count_bucket(count: u32) -> usize {
    if count < LOG_BUCKET_CUTOFF as u32 {
        count as usize + 1
    } else {
        LOG_BUCKET_BEGIN + count.ilog2() as usize + 1
    }
}

fn sort_nodes(counts: &[u32], nodes: &mut [Node]) {
    let mut buckets = [Bucket::default(); RANK_TABLE_SIZE];
    for &count in counts {
        buckets[count_bucket(count)].next += 1;
    }
    let mut start = 0;
    for bucket in buckets.iter_mut().rev() {
        let size = bucket.next;
        *bucket = Bucket { start, next: start };
        start += size;
    }
    for (symbol, &count) in counts.iter().enumerate() {
        let bucket = &mut buckets[count_bucket(count)];
        nodes[bucket.next] = Node {
            count: u64::from(count),
            symbol: symbol as u8,
            ..Node::default()
        };
        bucket.next += 1;
    }
    // Keep the reference tie order, including the partitioner's ordering in large buckets.
    for bucket in &buckets[LOG_BUCKET_CUTOFF..] {
        if bucket.next - bucket.start > 1 {
            sort_bucket(&mut nodes[bucket.start..bucket.next]);
        }
    }
    debug_assert!(nodes.windows(2).all(|pair| pair[0].count >= pair[1].count));
}

fn sort_bucket(mut nodes: &mut [Node]) {
    if nodes.len() <= 8 {
        for index in 1..nodes.len() {
            let mut first = index;
            while first > 0 && nodes[first - 1].count < nodes[index].count {
                first -= 1;
            }
            nodes[first..=index].rotate_right(1);
        }
        return;
    }
    while nodes.len() > 1 {
        let last = nodes.len() - 1;
        let pivot = nodes[last].count;
        let mut split = 0;
        for index in 0..last {
            if nodes[index].count > pivot {
                nodes.swap(split, index);
                split += 1;
            }
        }
        nodes.swap(split, last);
        let (left, pivot_and_right) = nodes.split_at_mut(split);
        let right = &mut pivot_and_right[1..];
        if left.len() < right.len() {
            sort_bucket(left);
            nodes = right;
        } else {
            sort_bucket(right);
            nodes = left;
        }
    }
}

fn take_smallest(nodes: &[Node], leaves: &mut usize, next_parent: &mut usize) -> usize {
    if *leaves > 0
        && (*next_parent == nodes.len() || nodes[*leaves - 1].count < nodes[*next_parent].count)
    {
        *leaves -= 1;
        *leaves
    } else {
        let index = *next_parent;
        *next_parent += 1;
        index
    }
}

fn build_tree(nodes: &mut Vec<Node>, leaves: usize) {
    let mut remaining_leaves = leaves;
    let mut next_parent = leaves;
    while remaining_leaves + nodes.len() - next_parent > 1 {
        let a = take_smallest(nodes, &mut remaining_leaves, &mut next_parent);
        let b = take_smallest(nodes, &mut remaining_leaves, &mut next_parent);
        let parent = nodes.len();
        nodes[a].parent = parent;
        nodes[b].parent = parent;
        nodes.push(Node {
            count: nodes[a].count + nodes[b].count,
            ..Node::default()
        });
    }
    for index in (0..nodes.len() - 1).rev() {
        nodes[index].bits = nodes[nodes[index].parent].bits + 1;
    }
}

fn limit_height(leaves: &mut [Node], limit: u8) -> u8 {
    let largest = leaves[leaves.len() - 1].bits;
    if largest <= limit {
        return largest;
    }

    // After clipping, compute the surplus directly in units of a longest code.
    let mut cost = -(1i32 << limit);
    let mut last = [None; MAX_TABLE_LOG as usize + 1];
    for (index, node) in leaves.iter_mut().enumerate() {
        node.bits = node.bits.min(limit);
        let rank = usize::from(limit - node.bits);
        last[rank] = Some(index);
        cost += 1 << rank;
    }

    while cost > 0 {
        let mut rank = cost.ilog2() as usize + 1;
        while rank > 1 {
            if let Some(high) = last[rank] {
                if last[rank - 1].is_none_or(|low| leaves[high].count <= 2 * leaves[low].count) {
                    break;
                }
            }
            rank -= 1;
        }
        while last[rank].is_none() {
            rank += 1;
        }
        let index = last[rank].expect("selected a populated Huffman rank");
        cost -= 1 << (rank - 1);
        leaves[index].bits += 1;

        last[rank - 1].get_or_insert(index);
        last[rank] = index
            .checked_sub(1)
            .filter(|&prev| leaves[prev].bits == limit - rank as u8);
    }

    // If repayment overshot, transfer the most frequent full-depth codes to rank one.
    while cost < 0 {
        let index = match last[1] {
            Some(index) => index + 1,
            None => leaves.partition_point(|node| node.bits < limit),
        };
        leaves[index].bits -= 1;
        last[1] = Some(index);
        cost += 1;
    }
    limit
}

const DECODER_FAST_TABLE_LOG: u8 = DEFAULT_TABLE_LOG;

#[cfg(feature = "unsafe-accel")]
use zstdr_accel::{HufDoubleEntry as DoubleDecodeEntry, HufSingleEntry as SingleDecodeEntry};

#[cfg(not(feature = "unsafe-accel"))]
#[derive(Clone, Copy, Debug, Default)]
struct SingleDecodeEntry {
    symbol: u8,
    bits: u8,
}

#[cfg(not(feature = "unsafe-accel"))]
#[derive(Clone, Copy, Debug, Default)]
struct DoubleDecodeEntry {
    seq: u16,
    bits: u8,
    emitted: u8,
}

#[cfg(feature = "unsafe-accel")]
#[derive(Clone, Debug)]
enum DecodeTableStorage {
    Fast {
        single: zstdr_accel::HufFastSingleTable,
        double: Option<zstdr_accel::HufFastDoubleTable>,
    },
    Wide {
        single: Vec<SingleDecodeEntry>,
        double: Vec<DoubleDecodeEntry>,
    },
}

#[derive(Clone, Debug)]
pub struct DecodeTable {
    log: u8,
    #[cfg(feature = "unsafe-accel")]
    storage: DecodeTableStorage,
    #[cfg(not(feature = "unsafe-accel"))]
    single: Vec<SingleDecodeEntry>,
    #[cfg(not(feature = "unsafe-accel"))]
    double: Vec<DoubleDecodeEntry>,
}

impl DecodeTable {
    #[inline(always)]
    fn single_entries(&self) -> &[SingleDecodeEntry] {
        #[cfg(feature = "unsafe-accel")]
        match &self.storage {
            DecodeTableStorage::Fast { single, .. } => single.as_slice(),
            DecodeTableStorage::Wide { single, .. } => single,
        }
        #[cfg(not(feature = "unsafe-accel"))]
        &self.single
    }

    #[inline(always)]
    fn double_entries(&self) -> &[DoubleDecodeEntry] {
        #[cfg(feature = "unsafe-accel")]
        match &self.storage {
            DecodeTableStorage::Fast { double, .. } => {
                double.as_ref().map_or(&[], |d| d.as_slice())
            }
            DecodeTableStorage::Wide { double, .. } => double,
        }
        #[cfg(not(feature = "unsafe-accel"))]
        &self.double
    }

    #[inline(always)]
    fn has_double(&self) -> bool {
        !self.double_entries().is_empty()
    }

    pub fn from_weights(weights: &Weights) -> Result<Self> {
        Self::from_weights_with_mode(weights, true)
    }

    pub(crate) fn from_weights_with_mode(weights: &Weights, build_double: bool) -> Result<Self> {
        let depth = weights.table_log;
        if depth > MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        if weights.weights.len() > SYMBOL_COUNT {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }
        if depth == 0 || weights.weights.last().is_none_or(|&weight| weight == 0) {
            return Err(CodecError::CorruptionDetected);
        }

        #[cfg(feature = "unsafe-accel")]
        if depth <= DECODER_FAST_TABLE_LOG {
            let single = zstdr_accel::HufFastSingleTable::from_weights(depth, &weights.weights)
                .map_err(|err| match err {
                    zstdr_accel::HufFastTableError::InvalidWeights => {
                        CodecError::CorruptionDetected
                    }
                    zstdr_accel::HufFastTableError::AllocationFailed => {
                        CodecError::AllocationFailed
                    }
                })?;
            let double = if build_double {
                Some(
                    zstdr_accel::HufFastDoubleTable::from_single(&single)
                        .ok_or(CodecError::AllocationFailed)?,
                )
            } else {
                None
            };
            return Ok(Self {
                log: DECODER_FAST_TABLE_LOG,
                storage: DecodeTableStorage::Fast { single, double },
            });
        }

        let mut counts = [0usize; MAX_TABLE_LOG as usize + 1];
        for &weight in &weights.weights {
            if weight > depth {
                return Err(CodecError::CorruptionDetected);
            }
            counts[usize::from(weight)] += 1;
        }
        if counts[1] < 2 || counts[1] % 2 != 0 {
            return Err(CodecError::CorruptionDetected);
        }

        let log = depth.max(DECODER_FAST_TABLE_LOG);
        let scale = log - depth;
        let mut starts = [0; MAX_TABLE_LOG as usize + 1];
        let mut end = 0;
        // Rank offsets include the rescale to `log`, without moving the weights themselves.
        for weight in 1..=usize::from(depth) {
            starts[weight] = end;
            end += counts[weight] << (weight - 1 + usize::from(scale));
        }
        if end != 1 << log {
            return Err(CodecError::CorruptionDetected);
        }

        let mut single = Vec::new();
        single.try_reserve_exact(end)?;
        single.resize(end, SingleDecodeEntry { symbol: 0, bits: 0 });
        for (symbol, &weight) in weights.weights.iter().enumerate() {
            if weight == 0 {
                continue;
            }
            let bits = depth + 1 - weight;
            let start = &mut starts[usize::from(weight)];
            let next = *start + (1 << (log - bits));
            single[*start..next].fill(SingleDecodeEntry {
                symbol: symbol as u8,
                bits,
            });
            *start = next;
        }

        let mut double = Vec::new();
        if build_double {
            double.try_reserve_exact(end)?;
            double.resize(end, DoubleDecodeEntry::default());
            let mask = end - 1;
            for index in 0..end {
                let first = single[index];
                // Drop the first code. The remaining prefix indexes the same canonical ranks.
                let second = single[(index << first.bits) & mask];
                double[index] = if second.bits <= log - first.bits {
                    DoubleDecodeEntry {
                        seq: u16::from_le_bytes([first.symbol, second.symbol]),
                        bits: first.bits + second.bits,
                        emitted: 2,
                    }
                } else {
                    DoubleDecodeEntry {
                        seq: u16::from(first.symbol),
                        bits: first.bits,
                        emitted: 1,
                    }
                };
            }
        }
        Ok(Self {
            log,
            #[cfg(feature = "unsafe-accel")]
            storage: DecodeTableStorage::Wide { single, double },
            #[cfg(not(feature = "unsafe-accel"))]
            single,
            #[cfg(not(feature = "unsafe-accel"))]
            double,
        })
    }

    /// Success means all streams ended correctly and exactly `dst.len()` bytes were produced.
    pub fn decode_payload(&self, streams: Streams, src: &[u8], dst: &mut [u8]) -> Result<()> {
        match streams {
            Streams::One => self.decode_one_using_table(src, dst),
            Streams::Four => self.decode_four_using_table(src, dst),
        }
    }

    /// Decode raw, RLE, or Huffman single-stream data. Raw and RLE leave the table intact.
    pub fn decode_one(table: &mut Option<Self>, src: &[u8], dst: &mut [u8]) -> Result<()> {
        if dst.is_empty() {
            return Err(CodecError::DestinationTooSmall);
        }
        if src.len() > dst.len() {
            return Err(CodecError::CorruptionDetected);
        }
        if src.len() == dst.len() {
            dst.copy_from_slice(src);
            return Ok(());
        }
        if let [symbol] = src {
            dst.fill(*symbol);
            return Ok(());
        }
        if prefer_double(dst.len(), src.len()) {
            let (table, payload) = Self::read_for_decode(table, src, true)?;
            table.decode_one_using_table(payload, dst)
        } else {
            Self::decode_one_x1(table, src, dst)
        }
    }

    /// Decode one stream without reading another tree.
    ///
    /// The stream must be fully consumed. If an X2 lookup finds a pair for the
    /// last output byte, only that byte's code is consumed.
    pub fn decode_one_using_table(&self, src: &[u8], dst: &mut [u8]) -> Result<()> {
        self.decode_with_layout(Streams::One, src, dst, self.has_double())
    }

    /// Read a fresh tree and decode one stream using the single-symbol layout.
    pub fn decode_one_x1(table: &mut Option<Self>, src: &[u8], dst: &mut [u8]) -> Result<()> {
        let (table, payload) = Self::read_for_decode(table, src, false)?;
        table.decode_one_using_table(payload, dst)
    }

    /// Decode four streams and their jump table without reading another tree.
    ///
    /// Each stream must be fully consumed when its output segment is filled.
    /// Unlike the reference scalar fast path, unused bits are a corruption error.
    pub fn decode_four_using_table(&self, src: &[u8], dst: &mut [u8]) -> Result<()> {
        self.decode_with_layout(Streams::Four, src, dst, self.has_double())
    }

    /// Decode a fresh tree and four Huffman streams, with no raw or RLE shortcuts.
    ///
    /// Applies the same exact stream-end checks as [`Self::decode_four_using_table`].
    pub fn decode_four_huffman_only(
        table: &mut Option<Self>,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<()> {
        if dst.is_empty() {
            return Err(CodecError::DestinationTooSmall);
        }
        if src.is_empty() {
            return Err(CodecError::CorruptionDetected);
        }
        let (table, payload) =
            Self::read_for_decode(table, src, prefer_double(dst.len(), src.len()))?;
        table.decode_four_using_table(payload, dst)
    }

    fn read_for_decode<'table, 'src>(
        table: &'table mut Option<Self>,
        src: &'src [u8],
        double: bool,
    ) -> Result<(&'table Self, &'src [u8])> {
        let (weights, header_size) = read_weights(src)?;
        let built = Self::from_weights_with_mode(&weights, double)?;
        // A valid tree replaces the previous table even when its payload is invalid.
        let table = table.insert(built);
        let payload = src
            .get(header_size..)
            .filter(|payload| !payload.is_empty())
            .ok_or(CodecError::WrongSourceSize)?;
        Ok((table, payload))
    }

    /// Decode a Huffman tree header and its payload, returning the table for repeat blocks.
    pub fn decode_with_header(streams: Streams, src: &[u8], dst: &mut [u8]) -> Result<Self> {
        let (weights, header_size) = read_weights(src)?;
        let double = prefer_double(dst.len(), src.len());
        let table = Self::from_weights_with_mode(&weights, double)?;
        let payload = src
            .get(header_size..)
            .filter(|payload| !payload.is_empty())
            .ok_or(CodecError::WrongSourceSize)?;
        table.decode_with_layout(streams, payload, dst, double)?;
        Ok(table)
    }

    fn decode_with_layout(
        &self,
        streams: Streams,
        src: &[u8],
        dst: &mut [u8],
        double: bool,
    ) -> Result<()> {
        if streams == Streams::One {
            return self.decode_stream(&mut ReverseBitReader::new(src)?, dst, double);
        }

        const JUMP_BYTES: usize = 3 * size_of::<u16>();
        if src.len() < JUMP_BYTES + 4 || dst.len() < 6 {
            return Err(CodecError::CorruptionDetected);
        }
        let segment = dst.len().div_ceil(4);
        let (jumps, payload) = src.split_at(JUMP_BYTES);
        let lengths = [0, 2, 4].map(|i| usize::from(u16::from_le_bytes([jumps[i], jumps[i + 1]])));
        if lengths.iter().sum::<usize>() > payload.len() || 3 * segment > dst.len() {
            return Err(CodecError::CorruptionDetected);
        }
        let (input1, payload) = payload.split_at(lengths[0]);
        let (input2, payload) = payload.split_at(lengths[1]);
        let (input3, input4) = payload.split_at(lengths[2]);
        let mut readers = [
            ReverseBitReader::new(input1)?,
            ReverseBitReader::new(input2)?,
            ReverseBitReader::new(input3)?,
            ReverseBitReader::new(input4)?,
        ];

        let (out1, dst) = dst.split_at_mut(segment);
        let (out2, dst) = dst.split_at_mut(segment);
        let (out3, out4) = dst.split_at_mut(segment);
        let mut outputs = [out1, out2, out3, out4];
        if cfg!(all(target_endian = "little", target_pointer_width = "64"))
            && self.log == DECODER_FAST_TABLE_LOG
            && [input1, input2, input3, input4]
                .iter()
                .all(|input| input.len() >= size_of::<u64>())
        {
            self.decode_fast_batches(&mut readers, &mut outputs, double)?;
        }
        for (reader, output) in readers.iter_mut().zip(outputs) {
            self.decode_stream(reader, output, double)?;
        }
        Ok(())
    }

    fn decode_stream(
        &self,
        reader: &mut ReverseBitReader<'_>,
        mut dst: &mut [u8],
        double: bool,
    ) -> Result<()> {
        let single_entries = self.single_entries();
        let double_entries = self.double_entries();
        let double = double && !double_entries.is_empty();
        if self.log == DECODER_FAST_TABLE_LOG {
            if double {
                if let Ok(table) =
                    <&[DoubleDecodeEntry; 1 << DECODER_FAST_TABLE_LOG]>::try_from(double_entries)
                {
                    let mut pos = 0usize;
                    while pos + 10 <= dst.len() && reader.can_fast_refill() {
                        let mut window = reader.fast_window();
                        let mut consumed = 0u32;
                        for _ in 0..5 {
                            let entry = table[(window >> 53) as usize];
                            dst[pos..pos + 2].copy_from_slice(&entry.seq.to_le_bytes());
                            pos += usize::from(entry.emitted);
                            window <<= entry.bits;
                            consumed += u32::from(entry.bits);
                        }
                        reader.advance_consumed(consumed);
                    }
                    dst = &mut dst[pos..];
                }
            } else if let Ok(table) =
                <&[SingleDecodeEntry; 1 << DECODER_FAST_TABLE_LOG]>::try_from(single_entries)
            {
                let mut pos = 0usize;
                while pos + 5 <= dst.len() && reader.can_fast_refill() {
                    let mut window = reader.fast_window();
                    let mut consumed = 0u32;
                    for slot in &mut dst[pos..pos + 5] {
                        let entry = table[(window >> 53) as usize];
                        *slot = entry.symbol;
                        window <<= entry.bits;
                        consumed += u32::from(entry.bits);
                    }
                    pos += 5;
                    reader.advance_consumed(consumed);
                }
                dst = &mut dst[pos..];
            }
        }

        if double {
            let mut pos = 0usize;
            while pos + 2 <= dst.len() {
                reader.refill();
                let index = reader.peek_padded(self.log)? as usize;
                let entry = double_entries[index];
                reader.read_bits_fast(entry.bits)?;
                if entry.emitted == 2 {
                    dst[pos..pos + 2].copy_from_slice(&entry.seq.to_le_bytes());
                    pos += 2;
                } else {
                    dst[pos] = entry.seq as u8;
                    pos += 1;
                }
            }
            dst = &mut dst[pos..];
        }
        // Unlike the reference X2 tail, do not consume the second code of a pair
        // when only one output byte remains.
        for byte in dst {
            reader.refill();
            let index = reader.peek_padded(self.log)? as usize;
            let entry = single_entries[index];
            reader.read_bits_fast(entry.bits)?;
            *byte = entry.symbol;
        }
        // Unlike the reference four-stream fast wrappers, require input exhaustion
        // as well as a full output segment.
        if reader.remaining_bits() != 0 {
            return Err(CodecError::CorruptionDetected);
        }
        Ok(())
    }

    fn decode_fast_batches(
        &self,
        readers: &mut [ReverseBitReader<'_>; 4],
        outputs: &mut [&mut [u8]; 4],
        double: bool,
    ) -> Result<()> {
        #[cfg(feature = "unsafe-accel")]
        if let DecodeTableStorage::Fast {
            single,
            double: fast_double,
        } = &self.storage
        {
            let [r0, r1, r2, r3] = readers;
            let (p0, c0, b0, o0) = r0.raw_state();
            let (p1, c1, b1, o1) = r1.raw_state();
            let (p2, c2, b2, o2) = r2.raw_state();
            let (p3, c3, b3, o3) = r3.raw_state();
            if !(o0 | o1 | o2 | o3) {
                let mut ptrs = [p0, p1, p2, p3];
                let mut containers = [c0, c1, c2, c3];
                let mut bits = [b0, b1, b2, b3];
                let srcs = [r0.payload(), r1.payload(), r2.payload(), r3.payload()];
                let [out0, out1, out2, out3] = outputs;
                let written = if double {
                    fast_double.as_ref().map(|table| {
                        zstdr_accel::huf_decompress_4x2_fast(
                            table,
                            srcs,
                            &mut ptrs,
                            &mut containers,
                            &mut bits,
                            [out0, out1, out2, out3],
                        )
                    })
                } else {
                    Some(zstdr_accel::huf_decompress_4x1_fast(
                        single,
                        srcs,
                        &mut ptrs,
                        &mut containers,
                        &mut bits,
                        [out0, out1, out2, out3],
                    ))
                };
                if let Some([w0, w1, w2, w3]) = written {
                    r0.set_raw_state(ptrs[0], containers[0], bits[0]);
                    r1.set_raw_state(ptrs[1], containers[1], bits[1]);
                    r2.set_raw_state(ptrs[2], containers[2], bits[2]);
                    r3.set_raw_state(ptrs[3], containers[3], bits[3]);
                    *out0 = &mut std::mem::take(out0)[w0..];
                    *out1 = &mut std::mem::take(out1)[w1..];
                    *out2 = &mut std::mem::take(out2)[w2..];
                    *out3 = &mut std::mem::take(out3)[w3..];
                    return Ok(());
                }
            }
        }

        const TABLE_LEN: usize = 1 << DECODER_FAST_TABLE_LOG;
        let [r0, r1, r2, r3] = readers;
        let [out0, out1, out2, out3] = outputs;
        let (mut p0, mut p1, mut p2, mut p3) = (0usize, 0usize, 0usize, 0usize);

        if double {
            let Ok(table) = <&[DoubleDecodeEntry; TABLE_LEN]>::try_from(self.double_entries())
            else {
                return Ok(());
            };
            let lim0 = out0.len().saturating_sub(10);
            let lim1 = out1.len().saturating_sub(10);
            let lim2 = out2.len().saturating_sub(10);
            let lim3 = out3.len().saturating_sub(10);
            while p0 <= lim0
                && p1 <= lim1
                && p2 <= lim2
                && p3 <= lim3
                && r0.can_fast_refill()
                && r1.can_fast_refill()
                && r2.can_fast_refill()
                && r3.can_fast_refill()
            {
                let mut w0 = r0.fast_window();
                let mut w1 = r1.fast_window();
                let mut w2 = r2.fast_window();
                let mut w3 = r3.fast_window();
                let (mut c0, mut c1, mut c2, mut c3) = (0u32, 0u32, 0u32, 0u32);
                // 5 X2 lookups consume at most 5 * 11 = 55 <= 57 valid bits per stream.
                for _ in 0..5 {
                    let e0 = table[(w0 >> 53) as usize];
                    let e1 = table[(w1 >> 53) as usize];
                    let e2 = table[(w2 >> 53) as usize];
                    let e3 = table[(w3 >> 53) as usize];
                    out0[p0..p0 + 2].copy_from_slice(&e0.seq.to_le_bytes());
                    out1[p1..p1 + 2].copy_from_slice(&e1.seq.to_le_bytes());
                    out2[p2..p2 + 2].copy_from_slice(&e2.seq.to_le_bytes());
                    out3[p3..p3 + 2].copy_from_slice(&e3.seq.to_le_bytes());
                    p0 += usize::from(e0.emitted);
                    p1 += usize::from(e1.emitted);
                    p2 += usize::from(e2.emitted);
                    p3 += usize::from(e3.emitted);
                    w0 <<= e0.bits;
                    w1 <<= e1.bits;
                    w2 <<= e2.bits;
                    w3 <<= e3.bits;
                    c0 += u32::from(e0.bits);
                    c1 += u32::from(e1.bits);
                    c2 += u32::from(e2.bits);
                    c3 += u32::from(e3.bits);
                }
                r0.advance_consumed(c0);
                r1.advance_consumed(c1);
                r2.advance_consumed(c2);
                r3.advance_consumed(c3);
            }
        } else {
            let Ok(table) = <&[SingleDecodeEntry; TABLE_LEN]>::try_from(self.single_entries())
            else {
                return Ok(());
            };
            let lim0 = out0.len().saturating_sub(5);
            let lim1 = out1.len().saturating_sub(5);
            let lim2 = out2.len().saturating_sub(5);
            let lim3 = out3.len().saturating_sub(5);
            while p0 <= lim0
                && p1 <= lim1
                && p2 <= lim2
                && p3 <= lim3
                && r0.can_fast_refill()
                && r1.can_fast_refill()
                && r2.can_fast_refill()
                && r3.can_fast_refill()
            {
                let mut w0 = r0.fast_window();
                let mut w1 = r1.fast_window();
                let mut w2 = r2.fast_window();
                let mut w3 = r3.fast_window();
                let (mut c0, mut c1, mut c2, mut c3) = (0u32, 0u32, 0u32, 0u32);
                for k in 0..5 {
                    let e0 = table[(w0 >> 53) as usize];
                    let e1 = table[(w1 >> 53) as usize];
                    let e2 = table[(w2 >> 53) as usize];
                    let e3 = table[(w3 >> 53) as usize];
                    out0[p0 + k] = e0.symbol;
                    out1[p1 + k] = e1.symbol;
                    out2[p2 + k] = e2.symbol;
                    out3[p3 + k] = e3.symbol;
                    w0 <<= e0.bits;
                    w1 <<= e1.bits;
                    w2 <<= e2.bits;
                    w3 <<= e3.bits;
                    c0 += u32::from(e0.bits);
                    c1 += u32::from(e1.bits);
                    c2 += u32::from(e2.bits);
                    c3 += u32::from(e3.bits);
                }
                p0 += 5;
                p1 += 5;
                p2 += 5;
                p3 += 5;
                r0.advance_consumed(c0);
                r1.advance_consumed(c1);
                r2.advance_consumed(c2);
                r3.advance_consumed(c3);
            }
        }

        *out0 = &mut std::mem::take(out0)[p0..];
        *out1 = &mut std::mem::take(out1)[p1..];
        *out2 = &mut std::mem::take(out2)[p2..];
        *out3 = &mut std::mem::take(out3)[p3..];
        Ok(())
    }
}

pub(crate) fn prefer_double(dst_size: usize, src_size: usize) -> bool {
    (1..=MAX_BLOCK_SIZE).contains(&dst_size) && select_decoder(dst_size, src_size)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompressionOptions {
    pub max_table_log: u8,
    pub optimal_depth: bool,
    pub prefer_repeat: bool,
    pub suspect_incompressible: bool,
}

impl Default for CompressionOptions {
    fn default() -> Self {
        Self {
            max_table_log: DEFAULT_TABLE_LOG,
            optimal_depth: false,
            prefer_repeat: false,
            suspect_incompressible: false,
        }
    }
}

#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "Keep the public result and its entropy table allocation-free"
)]
pub enum CompressionOutcome {
    NotCompressed,
    Rle(u8),
    Reused {
        written: usize,
    },
    /// `written` includes the header. Install the candidate only if the block is emitted.
    NewTable {
        written: usize,
        table: EncodeTable,
    },
}

pub fn compress(
    src: &[u8],
    dst: &mut [u8],
    streams: Streams,
    previous: RepeatTable<&EncodeTable>,
    options: CompressionOptions,
) -> Result<CompressionOutcome> {
    compress_bounded(src, dst, streams, MAX_SYMBOL_VALUE, previous, options)
}

/// Count input with a caller-supplied symbol bound. A preferred, already-valid
/// repeat table can still bypass histogram counting.
pub fn compress_bounded(
    src: &[u8],
    dst: &mut [u8],
    streams: Streams,
    max_symbol: u8,
    previous: RepeatTable<&EncodeTable>,
    options: CompressionOptions,
) -> Result<CompressionOutcome> {
    if src.is_empty() || dst.is_empty() {
        return Ok(CompressionOutcome::NotCompressed);
    }
    if src.len() > MAX_BLOCK_SIZE {
        return Err(CodecError::WrongSourceSize);
    }
    let max_log = check_table_log(options.max_table_log)?;
    if options.prefer_repeat {
        if let RepeatTable::Valid(table) = previous {
            return reuse_table(table, streams, src, dst);
        }
    }

    const SAMPLE_SIZE: usize = 4096;
    const SAMPLE_RATIO: usize = 10;
    const _: () = assert!(SAMPLE_RATIO >= 2);
    if options.suspect_incompressible && src.len() >= SAMPLE_SIZE * SAMPLE_RATIO {
        let first = histogram::count(&src[..SAMPLE_SIZE], max_symbol)?;
        let last = histogram::count(&src[src.len() - SAMPLE_SIZE..], max_symbol)?;
        if (first.max_count + last.max_count) as usize <= ((2 * SAMPLE_SIZE) >> 7) + 4 {
            return Ok(CompressionOutcome::NotCompressed);
        }
    }

    let hist = histogram::count(src, max_symbol)?;
    let largest = hist.max_count as usize;
    if largest == src.len() {
        dst[0] = src[0];
        return Ok(CompressionOutcome::Rle(src[0]));
    }
    if largest <= (src.len() >> 7) + 4 {
        return Ok(CompressionOutcome::NotCompressed);
    }
    let counts = &hist.counts[..=usize::from(hist.max_symbol)];
    let previous = match previous {
        RepeatTable::None => None,
        RepeatTable::Check(table) => table.estimate_size(counts)?.map(|size| (table, size)),
        RepeatTable::Valid(table) => Some((
            table,
            table
                .estimate_size(counts)?
                .ok_or(CodecError::MaxSymbolValueTooSmall)?,
        )),
    };
    if options.prefer_repeat {
        if let Some((table, _)) = previous {
            return reuse_table(table, streams, src, dst);
        }
    }

    let log = optimal_table_log(counts, max_log, options.optimal_depth)?;
    let table = EncodeTable::from_counts(counts, log)?;
    let header = table.write_header(dst)?;
    let header_too_large = header + 12 >= src.len();
    if let Some((old_table, old_size)) = previous {
        let new_size = table.estimate_size(counts)?.ok_or(CodecError::Generic)?;
        if old_size <= header + new_size || header_too_large {
            return reuse_table(old_table, streams, src, dst);
        }
    }
    if header_too_large {
        return Ok(CompressionOutcome::NotCompressed);
    }

    Ok(
        match table.encode_payload(streams, src, &mut dst[header..])? {
            Some(size) if header + size < src.len() - 1 => CompressionOutcome::NewTable {
                written: header + size,
                table,
            },
            _ => CompressionOutcome::NotCompressed,
        },
    )
}

fn reuse_table(
    table: &EncodeTable,
    streams: Streams,
    src: &[u8],
    dst: &mut [u8],
) -> Result<CompressionOutcome> {
    Ok(match table.encode_payload(streams, src, dst)? {
        Some(written) if written < src.len() - 1 => CompressionOutcome::Reused { written },
        _ => CompressionOutcome::NotCompressed,
    })
}

/// Entries hold the little-endian symbol pair, bits consumed, and bytes emitted.
#[cfg(test)]
#[allow(
    dead_code,
    reason = "Retain the upstream four-stream symbol helper for parity tests"
)]
pub(crate) fn decode_4x2_symbol(
    stream: usize,
    decode_last_stream: bool,
    bits: &mut [u64; 4],
    output: &mut [&mut [u8]; 4],
    table: &[(u16, u8, u8)],
) -> Result<()> {
    if stream == 3 && !decode_last_stream {
        return Ok(());
    }

    let bit_container = &mut bits[stream];
    let index = (*bit_container >> (u64::BITS - u32::from(DEFAULT_TABLE_LOG))) as usize;
    let Some(&(sequence, consumed, emitted @ 1..=2)) = table.get(index) else {
        return Err(CodecError::CorruptionDetected);
    };
    let dst = &mut output[stream];
    let pair = dst.get_mut(..2).ok_or(CodecError::CorruptionDetected)?;
    pair.copy_from_slice(&sequence.to_le_bytes());
    *bit_container = bit_container.wrapping_shl(u32::from(consumed));
    // The second byte of a single-symbol entry is overwritten by the next lookup.
    *dst = std::mem::take(dst).split_at_mut(usize::from(emitted)).1;
    Ok(())
}

struct AlgoTime {
    table_time: u32,
    decode_256_time: u32,
}

const ALGO_TIME: [[AlgoTime; 2]; 16] = {
    const fn time(table_time: u32, decode_256_time: u32) -> AlgoTime {
        AlgoTime {
            table_time,
            decode_256_time,
        }
    }

    [
        [time(0, 0), time(1, 1)],
        [time(0, 0), time(1, 1)],
        [time(150, 216), time(381, 119)],
        [time(170, 205), time(514, 112)],
        [time(177, 199), time(539, 110)],
        [time(197, 194), time(644, 107)],
        [time(221, 192), time(735, 107)],
        [time(256, 189), time(881, 106)],
        [time(359, 188), time(1167, 109)],
        [time(582, 187), time(1570, 114)],
        [time(688, 187), time(1712, 122)],
        [time(825, 186), time(1965, 136)],
        [time(976, 185), time(2131, 150)],
        [time(1180, 186), time(2070, 175)],
        [time(1377, 185), time(1731, 202)],
        [time(1412, 185), time(1695, 202)],
    ]
};

/// Returns true for X2 and false for X1. The output must be a nonempty Zstandard block.
pub fn select_decoder(dst_size: usize, compressed_size: usize) -> bool {
    debug_assert!((1..=crate::wire::MAX_BLOCK_SIZE).contains(&dst_size));
    let ratio = if compressed_size >= dst_size {
        15
    } else {
        compressed_size * 16 / dst_size
    };
    let chunks = (dst_size / 256) as u32;
    let [single, double] = &ALGO_TIME[ratio];
    let single_time = single.table_time + single.decode_256_time * chunks;
    let double_time = double.table_time + double.decode_256_time * chunks;
    // Bias toward the smaller X1 table to reduce cache eviction.
    double_time + (double_time >> 5) < single_time
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_tree_and_single_stream_then_reuse_the_table() -> Result<()> {
        let mut dst = [0; 5];
        let table =
            DecodeTable::decode_with_header(Streams::One, &[130, 0x11, 0, 0x1b, 0x01], &mut dst)?;
        assert_eq!(dst, [0, 1, 3, 1, 3]);
        assert!(matches!(
            DecodeTable::decode_with_header(Streams::One, &[130, 0x11, 0], &mut dst),
            Err(CodecError::WrongSourceSize)
        ));

        for double in [false, true] {
            let mut last = [0];
            table.decode_with_layout(Streams::One, &[0x03], &mut last, double)?;
            assert_eq!(last, [3]);
            for byte in [0x01, 0x02, 0x07] {
                assert_eq!(
                    table.decode_with_layout(Streams::One, &[byte], &mut last, double),
                    Err(CodecError::CorruptionDetected)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn decode_full_depth_codes_and_reject_incomplete_weight_ranks() -> Result<()> {
        let mut weights = Weights {
            table_log: 12,
            weights: vec![1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        };
        let table = DecodeTable::from_weights(&weights)?;
        let mut dst = [u8::MAX];
        for double in [false, true] {
            table.decode_with_layout(Streams::One, &[0, 0x10], &mut dst, double)?;
            assert_eq!(dst, [0]);
        }

        weights.weights.remove(2);
        assert!(matches!(
            DecodeTable::from_weights(&weights),
            Err(CodecError::CorruptionDetected)
        ));
        Ok(())
    }

    #[test]
    fn decode_four_streams_checks_jumps_and_all_four_ends() -> Result<()> {
        let table = DecodeTable::from_weights(&Weights {
            table_log: 1,
            weights: vec![1, 1],
        })?;
        let mut dst = [0; 6];
        table.decode_payload(Streams::Four, &[1, 0, 1, 0, 1, 0, 4, 5, 6, 1], &mut dst)?;
        assert_eq!(dst, [0, 0, 0, 1, 1, 0]);

        for src in [
            [5, 0, 1, 0, 1, 0, 4, 5, 6, 1], // Jump beyond the payload.
            [1, 0, 1, 0, 1, 0, 8, 5, 6, 1], // Extra bits in the first stream.
            [1, 0, 1, 0, 1, 0, 4, 5, 6, 2], // Extra bits in the empty output segment.
        ] {
            assert_eq!(
                table.decode_payload(Streams::Four, &src, &mut dst),
                Err(CodecError::CorruptionDetected)
            );
        }
        Ok(())
    }

    #[test]
    fn decode_four_stream_batches_match_scalar_tails() -> Result<()> {
        let weights = Weights {
            table_log: 2,
            weights: vec![1, 1, 0, 2],
        };
        let table = DecodeTable::from_weights(&weights)?;
        let encoder = EncodeTable::from_weights(&weights)?;
        let expected = [0, 1, 3, 1, 3].repeat(73);
        let mut payload = vec![0; expected.len()];
        let written = encoder
            .encode_payload(Streams::Four, &expected, &mut payload)?
            .expect("encode all four streams");
        payload.truncate(written);
        let fourth_start = 6 + payload[..6]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| usize::from(u16::from_le_bytes([pair[0], pair[1]])))
            .sum::<usize>();
        let mut extended = payload.clone();
        extended.insert(fourth_start, 0);

        for double in [false, true] {
            let mut dst = vec![0; expected.len()];
            table.decode_with_layout(Streams::Four, &payload, &mut dst, double)?;
            assert_eq!(dst, expected);
            assert_eq!(
                table.decode_with_layout(Streams::Four, &extended, &mut dst, double),
                Err(CodecError::CorruptionDetected)
            );
        }
        Ok(())
    }

    #[test]
    fn compression_bound_includes_fractional_overhead_and_table() {
        assert_eq!(compress_bound(255), 392);
        assert_eq!(compress_bound(256), 394);
        assert_eq!(compress_bound(MAX_BLOCK_SIZE), 131_721);
        assert_eq!(compress_bound(usize::MAX), (usize::MAX >> 8) + 136);
    }

    #[test]
    fn error_queries_distinguish_success_and_codec_failures() {
        let success = Ok(usize::MAX);
        assert!(!is_error(&success));
        assert_eq!(get_error_name(&success), "No error detected");

        let failure = Err::<usize, _>(CodecError::DestinationTooSmall);
        assert!(is_error(&failure));
        assert_eq!(get_error_name(&failure), "Destination buffer is too small");
    }

    #[test]
    fn canonical_codes_match_packed_header_and_reverse_payload() -> Result<()> {
        let mut dst = [0; 32];
        let table = EncodeTable::from_counts(&[1, 1, 0, 3, 0], 12)?;
        let size = table.write_header(&mut dst)?;
        assert_eq!(&dst[..size], &[130, 0x11, 0]);
        let (weights, consumed) = read_weights(&dst)?;
        assert_eq!(consumed, size);
        assert_eq!(weights.weights, [1, 1, 0, 2]);
        assert_eq!(weights.table_log, 2);
        let reconstructed = EncodeTable::from_weights(&weights)?;

        for table in [table, reconstructed] {
            assert_eq!(table.bit_len(2), None);
            assert_eq!(table.estimate_size(&[1, 1, 1, 3])?, None);
            let size = table.encode_payload(Streams::One, &[0, 1, 3, 1, 3], &mut dst)?;
            assert_eq!(size, Some(2));
            assert_eq!(&dst[..2], &[0x1b, 0x01]);
        }
        Ok(())
    }

    #[test]
    fn length_limit_redistributes_codes_and_depth_search_counts_header() -> Result<()> {
        let counts = [1, 1, 2, 3, 5, 8, 13, 21];
        for (counts, expected) in [
            (&counts[..], &[4, 4, 4, 4, 4, 4, 3, 1][..]),
            // Moving the most frequent symbol down a rank overshoots; restore three units.
            (
                &[1, 1, 2, 2, 2, 2, 2, 2, 2, 17],
                &[4, 4, 3, 3, 3, 4, 4, 4, 4, 2],
            ),
        ] {
            let table = EncodeTable::from_counts(counts, 4)?;
            let lengths: Vec<_> = table.codes[..table.symbol_count]
                .iter()
                .map(|code| code.bits)
                .collect();
            assert_eq!(lengths, expected);
        }
        assert_eq!(optimal_table_log(&counts, 7, true)?, 5);
        Ok(())
    }

    #[test]
    fn heuristic_depth_uses_the_declared_alphabet() {
        let mut counts = [0; 256];
        counts[..2].copy_from_slice(&[96, 32]);
        assert_eq!(optimal_table_log(&counts, 12, false), Ok(8));
        assert_eq!(optimal_table_log(&counts[..2], 12, false), Ok(5));
    }

    #[test]
    fn standalone_table_checks_effective_depth() -> Result<()> {
        for cap in [13, u8::MAX] {
            let table = EncodeTable::from_counts(&[1, 1], cap)?;
            assert_eq!(table.bit_len(0), Some(1));
            assert_eq!(table.bit_len(1), Some(1));
        }

        let skewed = [1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610];
        assert!(matches!(
            EncodeTable::from_counts(&skewed, 13),
            Err(CodecError::Generic)
        ));
        Ok(())
    }

    #[test]
    fn bucket_boundary_preserves_reference_order_for_equal_counts() -> Result<()> {
        let small = EncodeTable::from_counts(&[163; 9], 12)?;
        let large = EncodeTable::from_counts(&[164; 9], 12)?;
        assert_eq!((small.bit_len(6), small.bit_len(8)), (Some(3), Some(4)));
        assert_eq!((large.bit_len(6), large.bit_len(8)), (Some(4), Some(3)));
        assert_eq!(small.bit_len(7), large.bit_len(7));
        Ok(())
    }

    #[test]
    fn sparse_alphabet_uses_fse_weights_through_symbol_255() -> Result<()> {
        let mut counts = [0; 256];
        for index in [0, 63, 127, 255] {
            counts[index] = 50;
        }
        let table = EncodeTable::from_counts(&counts, 12)?;
        let mut dst = [0; CTABLE_BOUND];
        let size = table.write_header(&mut dst)?;
        assert!(dst[0] < 128);
        let (weights, consumed) = read_weights(&dst)?;
        assert_eq!(consumed, size);
        assert_eq!(weights.table_log, 2);
        assert_eq!(weights.weights.len(), counts.len());
        assert!(weights
            .weights
            .iter()
            .zip(counts)
            .all(|(&weight, count)| weight == u8::from(count > 0)));
        Ok(())
    }

    #[test]
    fn four_stream_jump_lengths_exclude_the_header_and_split_odd_inputs() -> Result<()> {
        let table = EncodeTable::from_counts(&[1, 1], 1)?;
        let src = [0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 1, 1, 1];
        let mut dst = [0; 18];
        assert_eq!(
            table.encode_payload(Streams::Four, &src, &mut dst[..16])?,
            None
        );
        assert_eq!(
            table.encode_payload(Streams::Four, &src, &mut dst)?,
            Some(10)
        );
        assert_eq!(&dst[..10], &[1, 0, 1, 0, 1, 0, 0x15, 0x18, 0x13, 0x03]);
        assert_eq!(
            table.encode_payload(Streams::One, &[0; 7], &mut dst[..size_of::<usize>() + 1])?,
            None
        );
        Ok(())
    }

    #[test]
    fn bounded_compression_rejects_symbols_above_the_bound() -> Result<()> {
        let mut dst = [0; 32];
        let options = CompressionOptions::default();
        for streams in [Streams::One, Streams::Four] {
            assert!(matches!(
                compress_bounded(&[2; 4], &mut dst, streams, 1, RepeatTable::None, options),
                Err(CodecError::MaxSymbolValueTooSmall)
            ));
            assert!(matches!(
                compress_bounded(&[2; 4], &mut dst, streams, 2, RepeatTable::None, options)?,
                CompressionOutcome::Rle(2)
            ));
        }
        Ok(())
    }

    #[test]
    fn block_compression_checks_repeat_coverage_before_reusing() -> Result<()> {
        let src = [0, 0, 0, 1, 0, 0, 0, 3].repeat(20);
        let mut dst = [0; 256];
        let missing_symbol = EncodeTable::from_counts(&[1, 1], 1)?;
        let options = CompressionOptions {
            prefer_repeat: true,
            ..CompressionOptions::default()
        };
        let CompressionOutcome::NewTable { written, table } = compress(
            &src,
            &mut dst,
            Streams::One,
            RepeatTable::Check(&missing_symbol),
            options,
        )?
        else {
            panic!("expected a new table for the larger alphabet");
        };
        let (_, header_size) = read_weights(&dst[..written])?;
        assert!(matches!(
            compress(&src, &mut dst, Streams::One, RepeatTable::Check(&table), options)?,
            CompressionOutcome::Reused { written: size } if size == written - header_size
        ));
        assert!(matches!(
            compress(&[42; 4], &mut dst, Streams::One, RepeatTable::None, options)?,
            CompressionOutcome::Rle(42)
        ));
        assert_eq!(dst[0], 42);
        Ok(())
    }
}
