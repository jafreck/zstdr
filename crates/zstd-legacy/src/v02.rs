// Derived from Zstandard v0.2 and its bundled FSE and Huff0 decoders.
// Copyright (c) Yann Collet, Meta Platforms, Inc. and affiliates.
// Copyright (c) 2013-2015 Yann Collet.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice,
//    this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

use zstd_core::bitstream::ReverseBitReader;
use zstd_core::fse::{DecodeState, DecodeTable, NormalizedCounts};
use zstd_core::wire::BlockType;
use zstd_core::{CodecError, Result};

struct ZstdV02Dctx {
    ll_table: Option<DecodeTable>,
    off_table: Option<DecodeTable>,
    ml_table: Option<DecodeTable>,
    // Positions in the driver's logical output buffer, not destination addresses.
    previous_dst_end: Option<usize>,
    base: Option<usize>,
    expected: usize,
    block_type: Option<BlockType>,
    phase: u8,
    // Raw literals may refer to a range in the current input block. None means scratch.
    literal_input_start: Option<usize>,
    lit_size: usize,
    lit_buffer: Vec<u8>,
}

fn copy_uncompressed_block(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let output = dst
        .get_mut(..src.len())
        .ok_or(CodecError::DestinationTooSmall)?;
    output.copy_from_slice(src);
    Ok(src.len())
}

#[derive(Clone, Copy, Default)]
struct Sequence {
    lit_length: usize,
    offset: usize,
    match_length: usize,
}

struct SequenceState<'input, 'table> {
    bitstream: ReverseBitReader<'input>,
    state_ll: DecodeState<'table>,
    state_offb: DecodeState<'table>,
    state_ml: DecodeState<'table>,
    prev_offset: usize,
    dumps: &'input [u8],
}

const ZSTD_VERSION_MAJOR: u32 = 0;
const ZSTD_VERSION_MINOR: u32 = 2;
const ZSTD_VERSION_RELEASE: u32 = 2;
const ZSTD_VERSION_NUMBER: u32 =
    ZSTD_VERSION_MAJOR * 10_000 + ZSTD_VERSION_MINOR * 100 + ZSTD_VERSION_RELEASE;
const ZSTD_MAGIC_NUMBER: u32 = 0xFD2F_B522;

const fn mem_32bits() -> bool {
    usize::BITS == 32
}

const fn mem_64bits() -> bool {
    usize::BITS == 64
}

const fn mem_is_little_endian() -> bool {
    cfg!(target_endian = "little")
}

fn read_bytes<const N: usize>(src: &[u8]) -> Result<[u8; N]> {
    src.first_chunk()
        .copied()
        .ok_or(CodecError::WrongSourceSize)
}

fn read_ne16(src: &[u8]) -> Result<u16> {
    Ok(u16::from_ne_bytes(read_bytes(src)?))
}

fn read_ne32(src: &[u8]) -> Result<u32> {
    Ok(u32::from_ne_bytes(read_bytes(src)?))
}

fn read_ne64(src: &[u8]) -> Result<u64> {
    Ok(u64::from_ne_bytes(read_bytes(src)?))
}

fn write_ne16(dst: &mut [u8], value: u16) -> Result<()> {
    *dst.first_chunk_mut()
        .ok_or(CodecError::DestinationTooSmall)? = value.to_ne_bytes();
    Ok(())
}

fn read_le16(src: &[u8]) -> Result<u16> {
    Ok(u16::from_le_bytes(read_bytes(src)?))
}

fn write_le16(dst: &mut [u8], value: u16) -> Result<()> {
    *dst.first_chunk_mut()
        .ok_or(CodecError::DestinationTooSmall)? = value.to_le_bytes();
    Ok(())
}

fn read_le24(src: &[u8]) -> Result<u32> {
    let [lo, mid, hi] = read_bytes(src)?;
    Ok(u32::from_le_bytes([lo, mid, hi, 0]))
}

fn read_le32(src: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(read_bytes(src)?))
}

fn read_le64(src: &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(read_bytes(src)?))
}

fn read_le_usize(src: &[u8]) -> Result<usize> {
    Ok(usize::from_le_bytes(read_bytes(src)?))
}

fn bit_init_dstream(src: &[u8]) -> Result<ReverseBitReader<'_>> {
    // Both v0.2 initialization paths use Generic for a missing stop bit.
    if src.last() == Some(&0) {
        return Err(CodecError::Generic);
    }
    ReverseBitReader::new(src)
}

const FSE_MAX_MEMORY_USAGE: u8 = 14;
const FSE_DEFAULT_MEMORY_USAGE: u8 = 13;
const FSE_MAX_TABLE_LOG: u8 = FSE_MAX_MEMORY_USAGE - 2;
const FSE_DEFAULT_TABLE_LOG: u8 = FSE_DEFAULT_MEMORY_USAGE - 2;
const FSE_MIN_TABLE_LOG: u8 = 5;
const FSE_ABSOLUTE_MAX_TABLE_LOG: u8 = 15;
const FSE_MAX_SYMBOL: u8 = u8::MAX;
const FSE_NCOUNT_BOUND: usize = 512;

const _: () = assert!(FSE_MAX_TABLE_LOG <= FSE_ABSOLUTE_MAX_TABLE_LOG);

const fn fse_block_bound(size: usize) -> usize {
    size + (size >> 7)
}

const fn fse_compress_bound(size: usize) -> usize {
    FSE_NCOUNT_BOUND + fse_block_bound(size)
}

enum FseTable {
    Coded { table: DecodeTable, fast: bool },
    Raw { bits: u8 },
}

impl FseTable {
    fn from_counts(counts: &NormalizedCounts) -> Result<Self> {
        if counts.table_log > FSE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        let table = DecodeTable::from_counts(counts)?;
        let half = 1 << (counts.table_log - 1);
        let fast = counts.counts.iter().all(|&count| count < half);
        Ok(Self::Coded { table, fast })
    }

    fn rle(symbol: u8) -> Self {
        Self::Coded {
            table: DecodeTable::rle(symbol),
            fast: false,
        }
    }

    fn raw(bits: u8) -> Result<Self> {
        if !(1..=8).contains(&bits) {
            return Err(CodecError::Generic);
        }
        Ok(Self::Raw { bits })
    }

    fn start(&self, reader: &mut ReverseBitReader<'_>) -> Result<FseState<'_>> {
        match self {
            Self::Coded { table, .. } => Ok(FseState::Coded(table.start(reader)?)),
            Self::Raw { bits } => Ok(FseState::Raw {
                bits: *bits,
                symbol: reader.read_bits(*bits)? as u8,
            }),
        }
    }

    fn fast(&self) -> bool {
        match self {
            Self::Coded { fast, .. } => *fast,
            Self::Raw { .. } => true,
        }
    }
}

enum FseState<'table> {
    Coded(DecodeState<'table>),
    Raw { bits: u8, symbol: u8 },
}

impl FseState<'_> {
    fn symbol(&self) -> u8 {
        match self {
            Self::Coded(state) => state.symbol(),
            Self::Raw { symbol, .. } => *symbol,
        }
    }

    fn advance(&mut self, reader: &mut ReverseBitReader<'_>) -> Result<()> {
        match self {
            Self::Coded(state) => state.advance(reader),
            Self::Raw { bits, symbol } => {
                *symbol = reader.read_bits(*bits)? as u8;
                Ok(())
            }
        }
    }

    fn is_finished(&self) -> bool {
        match self {
            Self::Coded(state) => state.is_finished(),
            Self::Raw { symbol, .. } => *symbol == 0,
        }
    }
}

fn fse_read_ncount(src: &[u8], max_symbol: u8) -> Result<(NormalizedCounts, usize)> {
    if src.len() < 4 {
        return Err(CodecError::WrongSourceSize);
    }
    let table_log = (src[0] & 15) + FSE_MIN_TABLE_LOG;
    if table_log > FSE_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    // A truncated token reports WrongSourceSize before its padded bits can
    // affect symbol bounds or normalization.
    let peek = |position: usize| {
        let mut bytes = [0; 4];
        for (byte, &input) in bytes.iter_mut().zip(src.iter().skip(position / 8)) {
            *byte = input;
        }
        u32::from_le_bytes(bytes) >> (position % 8)
    };

    let limit = usize::from(max_symbol) + 1;
    let mut counts = Vec::with_capacity(limit);
    let mut position = 4usize;
    let mut threshold = 1u32 << table_log;
    let mut remaining = threshold + 1;
    while remaining > 1 && counts.len() < limit {
        if counts.last() == Some(&0) {
            let mut end = counts.len();
            loop {
                let run = peek(position) & 3;
                position += 2;
                if position.div_ceil(8) > src.len() {
                    return Err(CodecError::WrongSourceSize);
                }
                end += run as usize;
                if end >= limit {
                    return Err(CodecError::MaxSymbolValueTooSmall);
                }
                if run != 3 {
                    break;
                }
            }
            counts.resize(end, 0);
        }

        let cutoff = 2 * threshold - 1 - remaining;
        let bits = peek(position);
        let low = bits & (threshold - 1);
        position += threshold.ilog2() as usize;
        let encoded = if low < cutoff {
            low
        } else {
            position += 1;
            let wide = bits & (2 * threshold - 1);
            if wide >= threshold {
                wide - cutoff
            } else {
                wide
            }
        };
        if position.div_ceil(8) > src.len() {
            return Err(CodecError::WrongSourceSize);
        }
        let count = (encoded as i32 - 1) as i16;
        counts.push(count);
        remaining -= u32::from(count.unsigned_abs());
        if remaining > 1 && remaining < threshold {
            threshold = 1 << remaining.ilog2();
        }
    }
    if remaining != 1 {
        return Err(CodecError::Generic);
    }
    Ok((NormalizedCounts { table_log, counts }, position.div_ceil(8)))
}

fn fse_decompress_using_table(dst: &mut [u8], src: &[u8], table: &FseTable) -> Result<usize> {
    let mut bits = bit_init_dstream(src)?;
    let mut states = [table.start(&mut bits)?, table.start(&mut bits)?];
    let mut written = 0;

    // Unlike modern FSE, v0.2 requires an exact bitstream end and two zero
    // states. Only the slow path may finish with zero-bit transitions.
    loop {
        let state = &mut states[written % 2];
        if written == dst.len()
            || (bits.remaining_bits() == 0 && (table.fast() || state.is_finished()))
        {
            break;
        }
        dst[written] = state.symbol();
        written += 1;
        if let Err(error) = state.advance(&mut bits) {
            return Err(if written == dst.len() {
                CodecError::DestinationTooSmall
            } else {
                error
            });
        }
    }
    if bits.remaining_bits() == 0 && states.iter().all(FseState::is_finished) {
        Ok(written)
    } else if written == dst.len() {
        Err(CodecError::DestinationTooSmall)
    } else {
        Err(CodecError::CorruptionDetected)
    }
}

fn fse_decompress(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (counts, size) = fse_read_ncount(src, FSE_MAX_SYMBOL)?;
    if size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    let table = FseTable::from_counts(&counts)?;
    fse_decompress_using_table(dst, &src[size..], &table)
}

const HUF_ABSOLUTE_MAX_TABLE_LOG: u8 = 16;
const HUF_MAX_TABLE_LOG: u8 = 12;
const HUF_DEFAULT_TABLE_LOG: u8 = HUF_MAX_TABLE_LOG;
const HUF_MAX_SYMBOL: u8 = u8::MAX;
const HUF_CTABLE_BOUND: usize = 129;

const _: () = assert!(HUF_MAX_TABLE_LOG <= HUF_ABSOLUTE_MAX_TABLE_LOG);

const fn huf_block_bound(size: usize) -> usize {
    size + (size >> 8) + 8
}

const fn huf_compress_bound(size: usize) -> usize {
    HUF_CTABLE_BOUND + huf_block_bound(size)
}

struct HuffmanStats {
    weights: Vec<u8>,
    ranks: [usize; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1],
    table_log: u8,
}

fn huf_read_stats(src: &[u8]) -> Result<(HuffmanStats, usize)> {
    let (&tag, payload) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
    let (mut weights, consumed) = match tag {
        242..=255 => {
            let lengths = [1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128];
            (vec![1; lengths[usize::from(tag - 242)]], 1)
        }
        128..=241 => {
            let count = usize::from(tag - 127);
            let packed_size = count.div_ceil(2);
            let packed = payload
                .get(..packed_size)
                .ok_or(CodecError::WrongSourceSize)?;
            let weights = packed
                .iter()
                .flat_map(|&byte| [byte >> 4, byte & 15])
                .take(count)
                .collect();
            (weights, 1 + packed_size)
        }
        _ => {
            let size = usize::from(tag);
            let compressed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            let mut weights = vec![0; usize::from(HUF_MAX_SYMBOL)];
            let written = fse_decompress(&mut weights, compressed)?;
            weights.truncate(written);
            (weights, 1 + size)
        }
    };

    let mut ranks = [0; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1];
    let mut total = 0u32;
    for &weight in &weights {
        if weight >= HUF_ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::CorruptionDetected);
        }
        ranks[usize::from(weight)] += 1;
        total += (1 << weight) >> 1;
    }

    let table_log = total
        .checked_ilog2()
        .ok_or(CodecError::CorruptionDetected)? as u8
        + 1;
    if table_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::CorruptionDetected);
    }
    let rest = (1 << table_log) - total;
    if !rest.is_power_of_two() {
        return Err(CodecError::CorruptionDetected);
    }
    let last = (rest.ilog2() + 1) as u8;
    weights.push(last);
    ranks[usize::from(last)] += 1;
    if ranks[1] < 2 || ranks[1] % 2 != 0 {
        return Err(CodecError::CorruptionDetected);
    }
    Ok((
        HuffmanStats {
            weights,
            ranks,
            table_log,
        },
        consumed,
    ))
}

struct HuffmanTable<T> {
    log: u8,
    entries: Vec<T>,
}

#[derive(Clone, Copy, Default)]
struct HuffmanEntryX2 {
    symbol: u8,
    bits: u8,
}

impl HuffmanTable<HuffmanEntryX2> {
    fn from_stats(stats: &HuffmanStats) -> Self {
        let log = stats.table_log;
        let mut rank_start = [0; HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1];
        let mut start = 0;
        for (shift, (rank, count)) in rank_start[1..]
            .iter_mut()
            .zip(&stats.ranks[1..])
            .enumerate()
        {
            *rank = start;
            start += count << shift;
        }

        let mut entries = vec![HuffmanEntryX2::default(); 1 << log];
        for (symbol, &weight) in stats.weights.iter().enumerate() {
            if weight == 0 {
                continue;
            }
            let start = &mut rank_start[usize::from(weight)];
            let end = *start + (1 << (weight - 1));
            entries[*start..end].fill(HuffmanEntryX2 {
                symbol: symbol as u8,
                bits: log + 1 - weight,
            });
            *start = end;
        }
        Self { log, entries }
    }
}

fn huf_read_dtable_x2(src: &[u8], max_log: u8) -> Result<(HuffmanTable<HuffmanEntryX2>, usize)> {
    let (stats, consumed) = huf_read_stats(src)?;
    if stats.table_log > max_log {
        return Err(CodecError::TableLogTooLarge);
    }
    Ok((HuffmanTable::from_stats(&stats), consumed))
}

fn huf_decode_symbol_x2(
    reader: &mut ReverseBitReader<'_>,
    table: &HuffmanTable<HuffmanEntryX2>,
) -> Result<u8> {
    let entry = table.entries[reader.peek_padded(table.log)? as usize];
    reader.read_bits(entry.bits)?;
    Ok(entry.symbol)
}

fn huf_decode_stream_x2(
    dst: &mut [u8],
    reader: &mut ReverseBitReader<'_>,
    table: &HuffmanTable<HuffmanEntryX2>,
) -> Result<()> {
    for symbol in dst {
        *symbol = huf_decode_symbol_x2(reader, table)?;
    }
    Ok(())
}

/// Destination contents are unspecified on error.
fn huf_decompress4x2_using_dtable(
    dst: &mut [u8],
    src: &[u8],
    table: &HuffmanTable<HuffmanEntryX2>,
) -> Result<usize> {
    if src.len() < 10 {
        return Err(CodecError::CorruptionDetected);
    }
    let end1 = 6 + usize::from(read_le16(src)?);
    let end2 = end1 + usize::from(read_le16(&src[2..])?);
    let end3 = end2 + usize::from(read_le16(&src[4..])?);
    if end3 > src.len() {
        return Err(CodecError::CorruptionDetected);
    }
    let mut streams = [
        bit_init_dstream(&src[6..end1])?,
        bit_init_dstream(&src[end1..end2])?,
        bit_init_dstream(&src[end2..end3])?,
        bit_init_dstream(&src[end3..])?,
    ];

    let segment_size = dst.len().div_ceil(4);
    let split = 3 * segment_size;
    if split > dst.len() {
        return Err(CodecError::CorruptionDetected);
    }
    let (first, last) = dst.split_at_mut(split);
    let (a, first) = first.split_at_mut(segment_size);
    let (b, c) = first.split_at_mut(segment_size);
    for (segment, reader) in [a, b, c, last].into_iter().zip(&mut streams) {
        huf_decode_stream_x2(segment, reader, table)?;
    }
    if streams.iter().any(|reader| reader.remaining_bits() != 0) {
        return Err(CodecError::CorruptionDetected);
    }
    Ok(dst.len())
}

fn huf_decompress4x2(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (table, size) = huf_read_dtable_x2(src, HUF_MAX_TABLE_LOG)?;
    if size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    huf_decompress4x2_using_dtable(dst, &src[size..], &table)
}

#[derive(Clone, Copy)]
struct HuffmanEntryX4 {
    symbols: [u8; 2],
    len: usize,
    bits: u8,
    first_bits: u8,
}

fn huf_read_dtable_x4(src: &[u8], target_log: u8) -> Result<(HuffmanTable<HuffmanEntryX4>, usize)> {
    if target_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    let (stats, consumed) = huf_read_stats(src)?;
    if stats.table_log > target_log {
        return Err(CodecError::TableLogTooLarge);
    }
    let single = HuffmanTable::<HuffmanEntryX2>::from_stats(&stats);
    let padding = target_log - single.log;
    let size = 1 << target_log;
    let mask = size - 1;

    // Each wider prefix encodes one symbol and may contain a second complete
    // code. Compose the canonical first-level lookups instead of sorting ranks
    // and laying out a second set of ranges.
    let entries = (0..size)
        .map(|prefix| {
            let first = single.entries[prefix >> padding];
            let suffix = ((prefix << first.bits) & mask) >> padding;
            let second = single.entries[suffix];
            let first_bits = first.bits;
            let (len, bits) = if second.bits <= target_log - first_bits {
                (2, first_bits + second.bits)
            } else {
                (1, first_bits)
            };
            HuffmanEntryX4 {
                symbols: [first.symbol, second.symbol],
                len,
                bits,
                first_bits,
            }
        })
        .collect();
    Ok((
        HuffmanTable {
            log: target_log,
            entries,
        },
        consumed,
    ))
}

fn huf_decode_symbol_x4(
    dst: &mut [u8],
    reader: &mut ReverseBitReader<'_>,
    table: &HuffmanTable<HuffmanEntryX4>,
) -> Result<usize> {
    let entry = table.entries[reader.peek_padded(table.log)? as usize];
    if dst.len() < entry.len {
        return Err(CodecError::DestinationTooSmall);
    }
    reader.read_bits(entry.bits)?;
    dst[..entry.len].copy_from_slice(&entry.symbols[..entry.len]);
    Ok(entry.len)
}

fn huf_decode_last_symbol_x4(
    dst: &mut u8,
    reader: &mut ReverseBitReader<'_>,
    table: &HuffmanTable<HuffmanEntryX4>,
) -> Result<()> {
    let entry = table.entries[reader.peek_padded(table.log)? as usize];
    let remaining = reader.remaining_bits();
    // Unlike the C v0.2 tail, reject an incomplete first code even if the
    // padded lookup selected a two-symbol entry.
    if remaining < usize::from(entry.first_bits) {
        return Err(CodecError::CorruptionDetected);
    }
    // An X4 entry may include a second code from zero-padded lookahead. As
    // in the legacy tail, consume at most the real bits and emit only one byte.
    reader.read_bits(usize::from(entry.bits).min(remaining) as u8)?;
    *dst = entry.symbols[0];
    Ok(())
}

fn huf_decode_stream_x4(
    mut dst: &mut [u8],
    reader: &mut ReverseBitReader<'_>,
    table: &HuffmanTable<HuffmanEntryX4>,
) -> Result<()> {
    while dst.len() >= 2 {
        let written = huf_decode_symbol_x4(dst, reader, table)?;
        dst = &mut dst[written..];
    }
    if let Some(last) = dst.first_mut() {
        huf_decode_last_symbol_x4(last, reader, table)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_block_copy_writes_only_the_payload() {
        let payload = [0x00, 0x7f, 0xff];
        let mut dst = [0x55; 5];

        assert_eq!(copy_uncompressed_block(&mut dst[1..], &payload), Ok(3));
        assert_eq!(dst, [0x55, 0x00, 0x7f, 0xff, 0x55]);
        assert_eq!(copy_uncompressed_block(&mut dst[1..4], &payload), Ok(3));
    }

    #[test]
    fn raw_block_copy_rejects_a_short_destination_without_writing() {
        let mut dst = [0x55; 2];

        assert_eq!(
            copy_uncompressed_block(&mut dst, &[0x00, 0x7f, 0xff]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(dst, [0x55; 2]);
    }

    #[test]
    fn raw_block_copy_accepts_an_empty_payload() {
        let mut dst = [0x55];

        assert_eq!(copy_uncompressed_block(&mut dst, &[]), Ok(0));
        assert_eq!(dst, [0x55]);
        assert_eq!(copy_uncompressed_block(&mut [], &[]), Ok(0));
    }

    #[test]
    fn little_endian_access_accepts_unaligned_and_exact_width_slices() {
        let mut bytes = [0xff, 0x34, 0x12, 0x56, 0xff];
        assert_eq!(read_le24(&bytes[1..4]), Ok(0x56_1234));
        assert_eq!(read_le24(&bytes[1..3]), Err(CodecError::WrongSourceSize));
        assert_eq!(write_le16(&mut bytes[1..], 0xabcd), Ok(()));
        assert_eq!(bytes, [0xff, 0xcd, 0xab, 0x56, 0xff]);
        assert_eq!(
            write_le16(&mut bytes[..1], 0),
            Err(CodecError::DestinationTooSmall)
        );
    }

    #[test]
    fn little_endian_reads_use_the_requested_width() {
        let bytes = [0xee, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xee];
        let input = &bytes[1..];
        assert_eq!(read_le16(input), Ok(0x2301));
        assert_eq!(read_le32(input), Ok(0x6745_2301));
        assert_eq!(read_le64(input), Ok(0xefcd_ab89_6745_2301));
        let word = if cfg!(target_pointer_width = "32") {
            0x6745_2301
        } else {
            0xefcd_ab89_6745_2301u64 as usize
        };
        assert_eq!(read_le_usize(input), Ok(word));

        assert_eq!(read_le16(&input[..1]), Err(CodecError::WrongSourceSize));
        assert_eq!(read_le32(&input[..3]), Err(CodecError::WrongSourceSize));
        assert_eq!(read_le64(&input[..7]), Err(CodecError::WrongSourceSize));
        let short_word = &input[..std::mem::size_of::<usize>() - 1];
        assert_eq!(read_le_usize(short_word), Err(CodecError::WrongSourceSize));
    }

    #[test]
    fn native_endian_access_respects_slice_boundaries() {
        let mut bytes = [0xee; 10];
        let value = 0xefcd_ab89_6745_2301u64;
        bytes[1..9].copy_from_slice(&value.to_ne_bytes());
        assert_eq!(read_ne64(&bytes[1..]), Ok(value));
        let (expected16, expected32) = if cfg!(target_endian = "little") {
            (0x2301, 0x6745_2301)
        } else {
            (0xefcd, 0xefcd_ab89)
        };
        assert_eq!(read_ne16(&bytes[1..3]), Ok(expected16));
        assert_eq!(read_ne32(&bytes[1..5]), Ok(expected32));
        assert_eq!(read_ne16(&bytes[..1]), Err(CodecError::WrongSourceSize));
        assert_eq!(read_ne32(&bytes[..3]), Err(CodecError::WrongSourceSize));
        assert_eq!(read_ne64(&bytes[..7]), Err(CodecError::WrongSourceSize));

        assert_eq!(write_ne16(&mut bytes[1..], 0x9876), Ok(()));
        assert_eq!(bytes[1..3], 0x9876u16.to_ne_bytes());
        assert_eq!(bytes[3..9], value.to_ne_bytes()[2..]);
        assert_eq!([bytes[0], bytes[9]], [0xee; 2]);
        assert_eq!(
            write_ne16(&mut bytes[..1], 0),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(bytes[0], 0xee);
    }

    #[test]
    fn legacy_bitstream_reads_backwards_and_distinguishes_marker_errors() {
        for size in [2, std::mem::size_of::<usize>() + 1] {
            let mut input = vec![0x96; size];
            input[size - 1] = 0b110;
            let mut bits = bit_init_dstream(&input).unwrap();
            assert_eq!(bits.read_bits(2), Ok(0b10));
            for _ in 1..size {
                assert_eq!(bits.read_bits(8), Ok(0x96));
            }
            assert_eq!(bits.remaining_bits(), 0);

            input[size - 1] = 0;
            assert!(matches!(bit_init_dstream(&input), Err(CodecError::Generic)));
        }
        assert!(matches!(
            bit_init_dstream(&[]),
            Err(CodecError::WrongSourceSize)
        ));
    }

    #[test]
    fn legacy_fse_requires_both_states_to_finish_at_the_stop_bit() {
        let mut dst = [0xff; 4];
        let src = [0x10, 0x3f, 0, 0x10];
        assert_eq!(fse_read_ncount(&src, 1).unwrap().0.counts, [16, 16]);
        assert_eq!(fse_decompress(&mut dst, &src), Ok(2));
        assert_eq!(dst, [0, 0, 0xff, 0xff]);
        assert_eq!(
            fse_decompress(&mut dst[..1], &src),
            Err(CodecError::DestinationTooSmall)
        );

        let raw = FseTable::raw(2).unwrap();
        assert_eq!(fse_decompress_using_table(&mut dst, &[0x60], &raw), Ok(1));
        assert_eq!(dst[0], 2);
        assert_eq!(
            fse_decompress_using_table(&mut dst, &[0x54], &raw),
            Err(CodecError::CorruptionDetected)
        );

        let slow = FseTable::from_counts(&NormalizedCounts {
            table_log: 5,
            counts: vec![24, 8],
        })
        .unwrap();
        // State 11 consumes no bits and reaches zero while state 0 is done.
        assert_eq!(
            fse_decompress_using_table(&mut dst, &[0x60, 0x05], &slow),
            Ok(1)
        );
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn legacy_fse_reports_truncation_before_normalization_failure() {
        let header = [0; 5];
        assert!(matches!(
            fse_read_ncount(&header[..4], 6),
            Err(CodecError::WrongSourceSize)
        ));
        assert!(matches!(
            fse_read_ncount(&header, 6),
            Err(CodecError::Generic)
        ));
    }

    #[test]
    fn legacy_fse_count_header_expands_zero_runs_within_the_symbol_limit() {
        // Table log 5, one zero count followed by two skipped symbols and count 32.
        let header = [0x10, 0xfc, 0x01, 0x00];
        let (counts, consumed) = fse_read_ncount(&header, 3).unwrap();
        assert_eq!(counts.table_log, 5);
        assert_eq!(counts.counts, [0, 0, 0, 32]);
        assert_eq!(consumed, 3);
        assert!(matches!(
            fse_read_ncount(&header, 2),
            Err(CodecError::MaxSymbolValueTooSmall)
        ));
    }

    #[test]
    fn huffman_legacy_headers_and_four_stream_ends() {
        let mut src = [128, 0x10, 1, 0, 1, 0, 1, 0, 6, 5, 4, 7];
        let mut dst = [0; 8];
        let expected = [1, 0, 0, 1, 0, 0, 1, 1];
        assert_eq!(huf_decompress4x2(&mut dst, &src), Ok(8));
        assert_eq!(dst, expected);

        src[1] = 242;
        assert_eq!(huf_decompress4x2(&mut dst, &src[1..]), Ok(8));
        assert_eq!(dst, expected);

        let (stats, consumed) = huf_read_stats(&[4, 0x10, 0x3f, 0x8c, 0x11]).unwrap();
        assert_eq!(consumed, 5);
        assert_eq!(stats.weights, [1, 1, 2]);

        src[11] = 15; // Extra bits after the fourth output segment.
        assert_eq!(
            huf_decompress4x2(&mut dst, &src[1..]),
            Err(CodecError::CorruptionDetected)
        );
        src[11] = 0;
        assert_eq!(
            huf_decompress4x2(&mut dst, &src[1..]),
            Err(CodecError::Generic)
        );
    }

    #[test]
    fn huffman_x4_accepts_a_lone_odd_tail_without_another_code() {
        let header = [130, 0x12, 0x10];
        let src = [0x13, 0x06];
        for log in [3, HUF_MAX_TABLE_LOG] {
            let (table, size) = huf_read_dtable_x4(&header, log).unwrap();
            assert_eq!(size, header.len());
            let mut reader = bit_init_dstream(&src).unwrap();
            let mut dst = [0; 5];
            huf_decode_stream_x4(&mut dst, &mut reader, &table).unwrap();
            assert_eq!(dst, [3, 0, 1, 2, 3]);
            assert_eq!(reader.remaining_bits(), 0);
        }
    }

    #[test]
    fn huffman_packed_weights_ignore_padding_and_enforce_table_log_limits() {
        let header = [130, 0x10, 0x1f];
        let (table, consumed) = huf_read_dtable_x2(&header, 2).unwrap();
        assert_eq!(consumed, header.len());
        // Codes 00, 01 and 1 map to symbols 0, 2 and 3.
        let mut reader = bit_init_dstream(&[0b10_0011]).unwrap();
        let mut dst = [0xff; 3];
        huf_decode_stream_x2(&mut dst, &mut reader, &table).unwrap();
        assert_eq!(dst, [0, 2, 3]);
        assert_eq!(reader.remaining_bits(), 0);

        assert!(matches!(
            huf_read_dtable_x2(&header, 1),
            Err(CodecError::TableLogTooLarge)
        ));
        assert!(matches!(
            huf_read_dtable_x4(&header, 1),
            Err(CodecError::TableLogTooLarge)
        ));
        assert!(matches!(
            huf_read_stats(&header[..2]),
            Err(CodecError::WrongSourceSize)
        ));
    }

    #[test]
    fn huffman_x4_rejects_an_incomplete_first_code_at_the_odd_tail() {
        let (table, _) = huf_read_dtable_x4(&[130, 0x12, 0x10], HUF_MAX_TABLE_LOG).unwrap();
        // The last bit is 0, not the valid one-bit code 1. Padding selects
        // a pair of three-bit codes, but neither code is complete.
        let mut reader = bit_init_dstream(&[0x12, 0x06]).unwrap();
        let mut dst = [0; 5];
        assert_eq!(
            huf_decode_stream_x4(&mut dst, &mut reader, &table),
            Err(CodecError::CorruptionDetected)
        );
    }
}
