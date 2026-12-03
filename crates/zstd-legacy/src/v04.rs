//! Version-local API and state for the v0.4 reader, inactive in the default profile.

use crate::FrameSizeInfo;
use zstd_core::bitstream::ReverseBitReader;
use zstd_core::fse::{DecodeState, DecodeTable, NormalizedCounts};
use zstd_core::wire::{BLOCK_HEADER_SIZE, MAX_BLOCK_SIZE};
use zstd_core::{CodecError, Result};
#[cfg(any())]
use zstd_core::{DecodeStatus, StreamProgress};

pub(crate) const MAGIC: u32 = 0xFD2F_B524;
const FRAME_HEADER_SIZE_MAX: usize = 5;

#[derive(Clone, Copy, Default)]
enum DirectStage {
    #[default]
    GetFrameHeaderSize,
    DecodeFrameHeader,
    DecodeBlockHeader,
    DecompressBlock,
}

#[derive(Clone, Copy)]
enum BlockType {
    Compressed,
    Raw,
    Rle,
    End,
}

pub(crate) struct Decoder {
    literal_table: Option<DecodeTable>,
    offset_table: Option<DecodeTable>,
    match_table: Option<DecodeTable>,
    // Logical indices into history, not addresses into caller-owned slices.
    // External history of length base - v_base ends at dict_end; the
    // current prefix occupies base..previous_dst_end.
    history: Vec<u8>,
    previous_dst_end: usize,
    base: usize,
    v_base: usize,
    dict_end: usize,
    expected: usize,
    header_size: usize,
    window_log: u8,
    block_type: Option<BlockType>,
    stage: DirectStage,
    literals: Vec<u8>,
    lit_size: usize,
    header_buffer: [u8; FRAME_HEADER_SIZE_MAX],
}

impl Decoder {
    pub(crate) fn new() -> Self {
        Self {
            literal_table: None,
            offset_table: None,
            match_table: None,
            history: Vec::new(),
            previous_dst_end: 0,
            base: 0,
            v_base: 0,
            dict_end: 0,
            expected: FRAME_HEADER_SIZE_MAX,
            header_size: 0,
            window_log: 0,
            block_type: None,
            stage: DirectStage::GetFrameHeaderSize,
            literals: Vec::new(),
            lit_size: 0,
            header_buffer: [0; FRAME_HEADER_SIZE_MAX],
        }
    }

    pub(crate) fn reset(&mut self) {
        self.expected = FRAME_HEADER_SIZE_MAX;
        self.stage = DirectStage::GetFrameHeaderSize;
        self.history.clear();
        self.previous_dst_end = 0;
        self.base = 0;
        self.v_base = 0;
        self.dict_end = 0;
    }

    pub(crate) fn next_src_size(&self) -> usize {
        self.expected
    }

    // The configured profile excludes v0.4. Keep driver-backed entry points
    // inactive until the version-local decode drivers are migrated.
    #[cfg(any())]
    pub(crate) fn decompress_frame(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        decompress_using_dict(self, src, dst, None)
    }

    #[cfg(any())]
    pub(crate) fn decode_step(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        decompress_continue(self, src, dst)
    }
}

#[cfg(any())]
pub(crate) fn decompress_frame(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    Decoder::new().decompress_frame(src, dst)
}

fn copy_raw_block(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let output = dst
        .get_mut(..src.len())
        .ok_or(CodecError::DestinationTooSmall)?;
    output.copy_from_slice(src);
    Ok(src.len())
}

pub(crate) fn frame_size_info(src: &[u8]) -> Result<FrameSizeInfo> {
    let frame_header = src
        .first_chunk::<FRAME_HEADER_SIZE_MAX>()
        .ok_or(CodecError::WrongSourceSize)?;
    let [m0, m1, m2, m3, _] = *frame_header;
    if u32::from_le_bytes([m0, m1, m2, m3]) != MAGIC {
        return Err(CodecError::UnknownPrefix);
    }

    let mut remaining = &src[FRAME_HEADER_SIZE_MAX..];
    let mut block_count = 0;
    loop {
        let (&[flags, high, low], after_header) = remaining
            .split_first_chunk::<BLOCK_HEADER_SIZE>()
            .ok_or(CodecError::WrongSourceSize)?;
        let payload_size = match flags >> 6 {
            3 => 0,
            2 => 1,
            _ => usize::from(flags & 7) << 16 | usize::from(u16::from_be_bytes([high, low])),
        };
        // The size-only C scanner stops on any zero stored size, even if
        // the block type is not End. It also ignores the window descriptor.
        if payload_size == 0 {
            return Ok(FrameSizeInfo {
                compressed_size: src.len() - after_header.len(),
                decompressed_bound: (block_count as u64) * (MAX_BLOCK_SIZE as u64),
                block_count,
            });
        }
        remaining = after_header
            .get(payload_size..)
            .ok_or(CodecError::WrongSourceSize)?;
        block_count += 1;
    }
}

#[derive(Clone, Copy)]
struct Sequence {
    lit_length: usize,
    offset: usize,
    match_length: usize,
}

struct SequenceState<'src, 'table> {
    bits: ReverseBitReader<'src>,
    literal_state: DecodeState<'table>,
    offset_state: DecodeState<'table>,
    match_state: DecodeState<'table>,
    prev_offset: usize,
    dumps: &'src [u8],
}

#[derive(Clone, Copy)]
enum BufferedStage {
    Init,
    ReadHeader,
    LoadHeader,
    DecodeHeader,
    Read,
    Load,
    Flush,
}

pub(crate) struct BufferedDecoder<'dict> {
    decoder: Decoder,
    window_log: u8,
    in_buf: Vec<u8>,
    in_pos: usize,
    out_buf: Vec<u8>,
    out_start: usize,
    out_end: usize,
    header_pos: usize,
    dictionary: &'dict [u8],
    stage: BufferedStage,
    header_buffer: [u8; FRAME_HEADER_SIZE_MAX],
}

impl<'dict> BufferedDecoder<'dict> {
    pub(crate) fn new() -> Self {
        Self {
            decoder: Decoder::new(),
            window_log: 0,
            in_buf: Vec::new(),
            in_pos: 0,
            out_buf: Vec::new(),
            out_start: 0,
            out_end: 0,
            header_pos: 0,
            dictionary: &[],
            stage: BufferedStage::Init,
            header_buffer: [0; FRAME_HEADER_SIZE_MAX],
        }
    }

    pub(crate) fn init(&mut self) {
        self.stage = BufferedStage::ReadHeader;
        self.header_pos = 0;
        self.in_pos = 0;
        self.out_start = 0;
        self.out_end = 0;
        self.dictionary = &[];
        self.decoder.reset();
    }

    pub(crate) fn set_dictionary(&mut self, dictionary: &'dict [u8]) {
        self.dictionary = dictionary;
    }

    #[cfg(any())]
    pub(crate) fn decode_step(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<StreamProgress<DecodeStatus>> {
        buffered_decompress_continue(self, src, dst)
    }
}

pub(crate) fn is_error<T>(result: &Result<T>) -> bool {
    result.is_err()
}

pub(crate) fn error_name<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "No error detected",
        Err(error) => error.message(),
    }
}

pub(crate) const fn recommended_input_size() -> usize {
    MAX_BLOCK_SIZE + BLOCK_HEADER_SIZE
}

pub(crate) const fn recommended_output_size() -> usize {
    MAX_BLOCK_SIZE
}

const WINDOW_LOG_ABSOLUTE_MIN: u8 = 11;
const BIT7: u8 = 1 << 7;
const BIT6: u8 = 1 << 6;
const BIT5: u8 = 1 << 5;
const BIT4: u8 = 1 << 4;
const IS_RAW: u8 = 1;
const IS_RLE: u8 = 1 << 1;
const MIN_MATCH: usize = 4;
const REP_CODE_START_VALUE: usize = 4;
const ML_BITS: u8 = 7;
const LL_BITS: u8 = 6;
const OFF_BITS: u8 = 5;
const MAX_ML: u8 = (1 << ML_BITS) - 1;
const MAX_LL: u8 = (1 << LL_BITS) - 1;
const MAX_OFF: u8 = (1 << OFF_BITS) - 1;
const ML_FSE_LOG: u8 = 10;
const LL_FSE_LOG: u8 = 10;
const OFF_FSE_LOG: u8 = 9;
const MAX_SEQ: u8 = if MAX_LL > MAX_ML { MAX_LL } else { MAX_ML };
const MIN_SEQUENCES_SIZE: usize = 2 + 2 + 3 + 1;
const MIN_CBLOCK_SIZE: usize = 3 + MIN_SEQUENCES_SIZE;
const CONTENT_SIZE_ERROR: u64 = u64::MAX - 1;

#[derive(Clone, Copy)]
enum Strategy {
    Fast,
    Greedy,
    Lazy,
    Lazy2,
    BtLazy2,
}

struct Parameters {
    src_size: Option<u64>,
    window_log: u32,
    content_log: u32,
    hash_log: u32,
    search_log: u32,
    search_length: u32,
    strategy: Strategy,
}

const fn is_32_bit() -> bool {
    usize::BITS == 32
}

const fn is_64_bit() -> bool {
    usize::BITS == 64
}

const fn is_little_endian() -> bool {
    cfg!(target_endian = "little")
}

fn read_u16(src: &[u8]) -> Result<u16> {
    src.first_chunk()
        .copied()
        .map(u16::from_ne_bytes)
        .ok_or(CodecError::WrongSourceSize)
}

fn read_u32(src: &[u8]) -> Result<u32> {
    src.first_chunk()
        .copied()
        .map(u32::from_ne_bytes)
        .ok_or(CodecError::WrongSourceSize)
}

fn read_u64(src: &[u8]) -> Result<u64> {
    src.first_chunk()
        .copied()
        .map(u64::from_ne_bytes)
        .ok_or(CodecError::WrongSourceSize)
}

fn write_u16(dst: &mut [u8], value: u16) -> Result<()> {
    *dst.first_chunk_mut()
        .ok_or(CodecError::DestinationTooSmall)? = value.to_ne_bytes();
    Ok(())
}

fn read_le16(src: &[u8]) -> Result<u16> {
    read_u16(src).map(u16::from_le)
}

fn write_le16(dst: &mut [u8], value: u16) -> Result<()> {
    write_u16(dst, value.to_le())
}

fn read_le24(src: &[u8]) -> Result<u32> {
    let &[lo, mid, hi] = src.first_chunk().ok_or(CodecError::WrongSourceSize)?;
    Ok(u32::from_le_bytes([lo, mid, hi, 0]))
}

fn read_le32(src: &[u8]) -> Result<u32> {
    read_u32(src).map(u32::from_le)
}

fn read_le64(src: &[u8]) -> Result<u64> {
    read_u64(src).map(u64::from_le)
}

fn read_le_word(src: &[u8]) -> Result<usize> {
    src.first_chunk()
        .copied()
        .map(usize::from_le_bytes)
        .ok_or(CodecError::WrongSourceSize)
}

fn copy8(dst: &mut [u8; 8], src: &[u8; 8]) {
    *dst = *src;
}

fn wildcopy(dst: &mut [u8], src: &[u8], len: usize) -> Result<()> {
    // The reference rounds up into padding; only the requested bytes are data.
    let src = src.get(..len).ok_or(CodecError::WrongSourceSize)?;
    let dst = dst.get_mut(..len).ok_or(CodecError::DestinationTooSmall)?;
    dst.copy_from_slice(src);
    Ok(())
}

const WORD_BYTES: usize = core::mem::size_of::<usize>();

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BitStreamStatus {
    Unfinished,
    EndOfBuffer,
    Completed,
    Overflow,
}

struct BitStream<'a> {
    src: &'a [u8],
    word: usize,
    consumed: u32,
    word_start: usize,
}

fn highbit32(value: u32) -> u32 {
    u32::BITS - 1 - value.leading_zeros()
}

impl<'a> BitStream<'a> {
    fn new(src: &'a [u8]) -> Result<Self> {
        let last = *src.last().ok_or(CodecError::WrongSourceSize)?;
        if last == 0 {
            return Err(CodecError::Generic);
        }
        let word_start = src.len().saturating_sub(WORD_BYTES);
        let mut consumed = 8 - highbit32(u32::from(last));
        let word = if src.len() >= WORD_BYTES {
            read_le_word(&src[word_start..])?
        } else {
            let mut word = [0; WORD_BYTES];
            word[..src.len()].copy_from_slice(src);
            consumed += ((WORD_BYTES - src.len()) * 8) as u32;
            usize::from_le_bytes(word)
        };
        Ok(Self {
            src,
            word,
            consumed,
            word_start,
        })
    }

    fn look(&self, width: u8) -> usize {
        if width == 0 {
            0
        } else {
            self.look_nonzero(width)
        }
    }

    fn look_nonzero(&self, width: u8) -> usize {
        self.word.wrapping_shl(self.consumed) >> (usize::BITS - u32::from(width))
    }

    fn skip(&mut self, width: u8) {
        self.consumed += u32::from(width);
    }

    fn read(&mut self, width: u8) -> usize {
        let value = self.look(width);
        self.skip(width);
        value
    }

    fn read_nonzero(&mut self, width: u8) -> usize {
        let value = self.look_nonzero(width);
        self.skip(width);
        value
    }

    fn reload(&mut self) -> Result<BitStreamStatus> {
        if self.consumed > usize::BITS {
            return Ok(BitStreamStatus::Overflow);
        }
        if self.word_start == 0 {
            return Ok(if self.is_finished() {
                BitStreamStatus::Completed
            } else {
                BitStreamStatus::EndOfBuffer
            });
        }

        let requested = (self.consumed / 8) as usize;
        let rewind = requested.min(self.word_start);
        self.word_start -= rewind;
        self.consumed -= (rewind * 8) as u32;
        self.word = read_le_word(&self.src[self.word_start..])?;
        Ok(if rewind < requested {
            BitStreamStatus::EndOfBuffer
        } else {
            BitStreamStatus::Unfinished
        })
    }

    fn is_finished(&self) -> bool {
        self.word_start == 0 && self.consumed == usize::BITS
    }
}

const FSE_NCOUNT_BOUND: usize = 512;
const FSE_MAX_MEMORY_USAGE: u8 = 14;
const FSE_DEFAULT_MEMORY_USAGE: u8 = 13;
const FSE_MAX_SYMBOL_VALUE: u8 = u8::MAX;
const FSE_MAX_TABLE_LOG: u8 = FSE_MAX_MEMORY_USAGE - 2;
const FSE_MAX_TABLE_SIZE: usize = 1 << FSE_MAX_TABLE_LOG;
const FSE_MAX_TABLE_SIZE_MASK: usize = FSE_MAX_TABLE_SIZE - 1;
const FSE_DEFAULT_TABLE_LOG: u8 = FSE_DEFAULT_MEMORY_USAGE - 2;
const FSE_MIN_TABLE_LOG: u8 = 5;
const FSE_ABSOLUTE_MAX_TABLE_LOG: u8 = 15;
const _: () = assert!(FSE_MAX_TABLE_LOG <= FSE_ABSOLUTE_MAX_TABLE_LOG);

const fn fse_block_bound(size: usize) -> usize {
    size + (size >> 7)
}

const fn fse_compress_bound(size: usize) -> usize {
    FSE_NCOUNT_BOUND + fse_block_bound(size)
}

const fn fse_ctable_size_u32(table_log: u8, max_symbol: u8) -> usize {
    1 + (1 << (table_log - 1)) + (max_symbol as usize + 1) * 2
}

const fn fse_dtable_size_u32(table_log: u8) -> usize {
    1 + (1 << table_log)
}

#[derive(Clone, Copy, Default)]
struct FseEntry {
    new_state: u16,
    symbol: u8,
    nb_bits: u8,
}

struct FseTable {
    table_log: u8,
    fast_mode: bool,
    entries: Vec<FseEntry>,
}

struct FseState<'table> {
    state: usize,
    table: &'table FseTable,
}

fn fse_table_step(size: usize) -> usize {
    (size >> 1) + (size >> 3) + 3
}

impl FseTable {
    fn from_counts(counts: &NormalizedCounts) -> Result<Self> {
        let table_log = counts.table_log;
        if counts.counts.len() > usize::from(FSE_MAX_SYMBOL_VALUE) + 1 {
            return Err(CodecError::MaxSymbolValueTooLarge);
        }
        if table_log > FSE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        let size = 1 << table_log;
        let step = fse_table_step(size);
        if size < 2 || step & 1 == 0 {
            return Err(CodecError::Generic);
        }

        let mut entries = vec![FseEntry::default(); size];
        let mut next = [0; FSE_MAX_SYMBOL_VALUE as usize + 1];
        let mut unreserved = size;
        let mut total = 0;
        let mut fast_mode = true;
        for (symbol, &count) in counts.counts.iter().enumerate() {
            let frequency = usize::from(count.unsigned_abs());
            total += frequency;
            if count < -1 || total > size {
                return Err(CodecError::Generic);
            }
            next[symbol] = frequency;
            if count == -1 {
                unreserved -= 1;
                entries[unreserved].symbol = symbol as u8;
            } else if frequency >= size / 2 {
                fast_mode = false;
            }
        }
        if total != size {
            return Err(CodecError::Generic);
        }

        let mut position = 0;
        for (symbol, &count) in counts.counts.iter().enumerate() {
            for _ in 0..count {
                entries[position].symbol = symbol as u8;
                loop {
                    position = (position + step) & (size - 1);
                    if position < unreserved {
                        break;
                    }
                }
            }
        }

        for entry in &mut entries {
            let state = &mut next[usize::from(entry.symbol)];
            entry.nb_bits = table_log - state.ilog2() as u8;
            entry.new_state = ((*state << entry.nb_bits) - size) as u16;
            *state += 1;
        }
        Ok(Self {
            table_log,
            fast_mode,
            entries,
        })
    }

    fn rle(symbol: u8) -> Self {
        Self {
            table_log: 0,
            fast_mode: false,
            entries: vec![FseEntry {
                symbol,
                ..FseEntry::default()
            }],
        }
    }

    fn raw(width: u8) -> Result<Self> {
        if width == 0 {
            return Err(CodecError::Generic);
        }
        if width > FSE_MAX_TABLE_LOG {
            return Err(CodecError::TableLogTooLarge);
        }
        Ok(Self {
            table_log: width,
            fast_mode: true,
            entries: (0..1usize << width)
                .map(|symbol| FseEntry {
                    new_state: 0,
                    symbol: symbol as u8,
                    nb_bits: width,
                })
                .collect(),
        })
    }

    fn start(&self, bits: &mut BitStream<'_>) -> Result<FseState<'_>> {
        let state = bits.read(self.table_log);
        bits.reload()?;
        Ok(FseState { state, table: self })
    }

    fn decode_payload(&self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        let mut bits = BitStream::new(src)?;
        let mut states = [self.start(&mut bits)?, self.start(&mut bits)?];
        let mut written = 0;

        'bulk: while bits.reload()? == BitStreamStatus::Unfinished && dst.len() - written >= 4 {
            for pair in 0..2 {
                if pair == 1
                    && 4 * u32::from(FSE_MAX_TABLE_LOG) + 7 > usize::BITS
                    && bits.reload()? != BitStreamStatus::Unfinished
                {
                    break 'bulk;
                }
                for state in &mut states {
                    dst[written] = state.decode_symbol(&mut bits, self.fast_mode);
                    written += 1;
                }
            }
        }

        let mut current = 0;
        while bits.reload()? <= BitStreamStatus::Completed
            && written < dst.len()
            && !(bits.is_finished() && (self.fast_mode || states[current].is_finished()))
        {
            dst[written] = states[current].decode_symbol(&mut bits, self.fast_mode);
            written += 1;
            current ^= 1;
        }

        // v0.4 ends at two terminal states, not by reading past the stop bit.
        if bits.is_finished() && states.iter().all(FseState::is_finished) {
            Ok(written)
        } else if written == dst.len() {
            Err(CodecError::DestinationTooSmall)
        } else {
            Err(CodecError::CorruptionDetected)
        }
    }
}

impl FseState<'_> {
    fn decode_symbol(&mut self, bits: &mut BitStream<'_>, fast: bool) -> u8 {
        let entry = self.table.entries[self.state];
        let low = if fast {
            bits.read_nonzero(entry.nb_bits)
        } else {
            bits.read(entry.nb_bits)
        };
        self.state = usize::from(entry.new_state) + low;
        entry.symbol
    }

    fn is_finished(&self) -> bool {
        self.state == 0
    }
}

fn fse_read_ncount(src: &[u8], max_symbol: u8) -> Result<(NormalizedCounts, usize)> {
    let table_log = (read_le32(src)? as u8 & 15) + FSE_MIN_TABLE_LOG;
    if table_log > FSE_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }

    let peek = |position: usize| {
        let bytes = &src[(position / 8).min(src.len())..];
        let mut word = [0; 4];
        let available = bytes.len().min(word.len());
        word[..available].copy_from_slice(&bytes[..available]);
        u32::from_le_bytes(word) >> (position % 8)
    };
    let mut position: usize = 4;
    let mut threshold = 1u32 << table_log;
    let mut remaining = threshold + 1;
    let limit = usize::from(max_symbol) + 1;
    let mut counts = Vec::with_capacity(limit);

    while remaining > 1 && counts.len() < limit {
        if counts.last() == Some(&0) {
            let mut end = counts.len();
            loop {
                let run = peek(position) & 3;
                position += 2;
                end += run as usize;
                if end >= limit {
                    return Err(CodecError::MaxSymbolValueTooSmall);
                }
                if position.div_ceil(8) > src.len() {
                    return Err(CodecError::WrongSourceSize);
                }
                if run != 3 {
                    break;
                }
            }
            counts.resize(end, 0);
        }

        let bits = peek(position);
        let cutoff = 2 * threshold - 1 - remaining;
        let low = bits & (threshold - 1);
        let width = threshold.ilog2() as usize;
        let encoded = if low < cutoff {
            position += width;
            low
        } else {
            position += width + 1;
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
        remaining = remaining
            .checked_sub(encoded.abs_diff(1))
            .filter(|&value| value != 0)
            .ok_or(CodecError::Generic)?;
        counts.push((encoded as i32 - 1) as i16);
        if remaining < threshold {
            threshold = 1 << remaining.ilog2();
        }
    }
    if remaining != 1 {
        return Err(CodecError::Generic);
    }
    Ok((NormalizedCounts { table_log, counts }, position.div_ceil(8)))
}

fn fse_decompress(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (counts, header_size) = fse_read_ncount(src, FSE_MAX_SYMBOL_VALUE)?;
    if header_size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    FseTable::from_counts(&counts)?.decode_payload(&src[header_size..], dst)
}

const HUF_ABSOLUTE_MAX_TABLE_LOG: u8 = 16;
const HUF_MAX_TABLE_LOG: u8 = 12;
const HUF_DEFAULT_TABLE_LOG: u8 = HUF_MAX_TABLE_LOG;
const HUF_MAX_SYMBOL_VALUE: u8 = u8::MAX;
const HUF_RANKS: usize = HUF_ABSOLUTE_MAX_TABLE_LOG as usize + 1;
const _: () = assert!(HUF_MAX_TABLE_LOG <= HUF_ABSOLUTE_MAX_TABLE_LOG);

struct HufStats {
    weights: Vec<u8>,
    ranks: [usize; HUF_RANKS],
    table_log: u8,
}

#[derive(Clone, Copy, Default)]
struct HufEntryX2 {
    symbol: u8,
    nb_bits: u8,
}

#[derive(Clone, Copy, Default)]
struct HufEntryX4 {
    sequence: [u8; 2],
    nb_bits: u8,
    length: u8,
}

#[derive(Clone, Copy)]
struct SortedSymbol {
    symbol: u8,
    weight: u8,
}

type RankValues = [[usize; HUF_RANKS]; HUF_ABSOLUTE_MAX_TABLE_LOG as usize];

fn huf_read_stats(src: &[u8]) -> Result<(HufStats, usize)> {
    const RLE_WEIGHT_COUNTS: [usize; 14] = [1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128];
    let (&header, payload) = src.split_first().ok_or(CodecError::WrongSourceSize)?;
    let (mut weights, payload_size) = match header {
        242..=255 => (vec![1; RLE_WEIGHT_COUNTS[usize::from(header - 242)]], 0),
        128..=241 => {
            let count = usize::from(header - 127);
            let size = count.div_ceil(2);
            let packed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            let weights = packed
                .iter()
                .flat_map(|&byte| [byte >> 4, byte & 15])
                .take(count)
                .collect();
            (weights, size)
        }
        _ => {
            let size = usize::from(header);
            let compressed = payload.get(..size).ok_or(CodecError::WrongSourceSize)?;
            let mut weights = vec![0; usize::from(HUF_MAX_SYMBOL_VALUE)];
            let count = fse_decompress(compressed, &mut weights)?;
            weights.truncate(count);
            (weights, size)
        }
    };

    let mut ranks = [0; HUF_RANKS];
    let mut weight_total = 0u32;
    for &weight in &weights {
        if weight >= HUF_ABSOLUTE_MAX_TABLE_LOG {
            return Err(CodecError::CorruptionDetected);
        }
        ranks[usize::from(weight)] += 1;
        weight_total += (1 << weight) >> 1;
    }
    if weight_total == 0 {
        return Err(CodecError::CorruptionDetected);
    }
    let table_log = (highbit32(weight_total) + 1) as u8;
    if table_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::CorruptionDetected);
    }
    let rest = (1 << table_log) - weight_total;
    if !rest.is_power_of_two() {
        return Err(CodecError::CorruptionDetected);
    }
    let last = (highbit32(rest) + 1) as u8;
    weights.push(last);
    ranks[usize::from(last)] += 1;
    if ranks[1] < 2 || ranks[1] & 1 != 0 {
        return Err(CodecError::CorruptionDetected);
    }

    Ok((
        HufStats {
            weights,
            ranks,
            table_log,
        },
        payload_size + 1,
    ))
}

struct HufTableX2 {
    entries: Vec<HufEntryX2>,
    table_log: u8,
}

fn huf_read_dtable_x2(src: &[u8], max_table_log: u8) -> Result<(HufTableX2, usize)> {
    let (stats, header_size) = huf_read_stats(src)?;
    let table_log = stats.table_log;
    if table_log > max_table_log {
        return Err(CodecError::TableLogTooLarge);
    }
    let mut starts = [0; HUF_RANKS];
    let mut next = 0;
    for (weight, start) in starts
        .iter_mut()
        .enumerate()
        .take(usize::from(table_log) + 1)
        .skip(1)
    {
        *start = next;
        next += stats.ranks[weight] << (weight - 1);
    }

    let mut entries = vec![HufEntryX2::default(); 1 << table_log];
    for (symbol, weight) in stats.weights.into_iter().enumerate() {
        if weight == 0 {
            continue;
        }
        let start = &mut starts[usize::from(weight)];
        let end = *start + (1 << (weight - 1));
        entries[*start..end].fill(HufEntryX2 {
            symbol: symbol as u8,
            nb_bits: table_log + 1 - weight,
        });
        *start = end;
    }
    Ok((HufTableX2 { entries, table_log }, header_size))
}

fn huf_decode_symbol_x2(bits: &mut BitStream<'_>, table: &HufTableX2) -> u8 {
    let entry = table.entries[bits.look_nonzero(table.table_log)];
    bits.skip(entry.nb_bits);
    entry.symbol
}

fn huf_decode_stream_x2(
    bits: &mut BitStream<'_>,
    table: &HufTableX2,
    dst: &mut [u8],
) -> Result<()> {
    for byte in dst {
        if bits.reload()? >= BitStreamStatus::Completed {
            return Err(CodecError::CorruptionDetected);
        }
        *byte = huf_decode_symbol_x2(bits, table);
    }
    Ok(())
}

fn huf_decompress_4x2_using_dtable(
    src: &[u8],
    dst: &mut [u8],
    table: &HufTableX2,
) -> Result<usize> {
    if src.len() < 10 {
        return Err(CodecError::CorruptionDetected);
    }
    let first = 6 + usize::from(read_le16(src)?);
    let second = first + usize::from(read_le16(&src[2..])?);
    let third = second + usize::from(read_le16(&src[4..])?);
    if third > src.len() {
        return Err(CodecError::CorruptionDetected);
    }
    let mut streams = [
        BitStream::new(&src[6..first])?,
        BitStream::new(&src[first..second])?,
        BitStream::new(&src[second..third])?,
        BitStream::new(&src[third..])?,
    ];

    let segment = dst.len().div_ceil(4);
    if 3 * segment > dst.len() {
        return Err(CodecError::CorruptionDetected);
    }
    let (one, rest) = dst.split_at_mut(segment);
    let (two, rest) = rest.split_at_mut(segment);
    let (three, four) = rest.split_at_mut(segment);
    for (bits, out) in streams.iter_mut().zip([one, two, three, four]) {
        huf_decode_stream_x2(bits, table, out)?;
    }
    if !streams.iter().all(BitStream::is_finished) {
        return Err(CodecError::CorruptionDetected);
    }
    Ok(dst.len())
}

fn huf_decompress_4x2(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (table, header_size) = huf_read_dtable_x2(src, HUF_MAX_TABLE_LOG)?;
    if header_size >= src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    huf_decompress_4x2_using_dtable(&src[header_size..], dst, &table)
}

fn huf_fill_dtable_x4_level2(
    table: &mut [HufEntryX4],
    size_log: u8,
    ranks: &[usize; HUF_RANKS],
    min_weight: u8,
    sorted: &[SortedSymbol],
    baseline: u8,
    first: HufEntryX4,
) {
    let mut starts = *ranks;
    if min_weight > 1 {
        table[..starts[usize::from(min_weight)]].fill(first);
    }
    for &SortedSymbol { symbol, weight } in sorted {
        let nb_bits = baseline - weight;
        let start = &mut starts[usize::from(weight)];
        let end = *start + (1 << (size_log - nb_bits));
        table[*start..end].fill(HufEntryX4 {
            sequence: [first.sequence[0], symbol],
            nb_bits: first.nb_bits + nb_bits,
            length: 2,
        });
        *start = end;
    }
}

fn huf_fill_dtable_x4(
    table: &mut [HufEntryX4],
    target_log: u8,
    sorted: &[SortedSymbol],
    rank_start: &[usize; HUF_RANKS],
    ranks: &RankValues,
    max_weight: u8,
    baseline: u8,
) {
    let mut starts = ranks[0];
    let min_bits = baseline - max_weight;
    for &SortedSymbol { symbol, weight } in sorted {
        let nb_bits = baseline - weight;
        let remaining_log = target_log - nb_bits;
        let start = &mut starts[usize::from(weight)];
        let end = *start + (1 << remaining_log);
        let first = HufEntryX4 {
            sequence: [symbol, 0],
            nb_bits,
            length: 1,
        };
        let entries = &mut table[*start..end];
        if remaining_log >= min_bits {
            let min_weight = (baseline + nb_bits).saturating_sub(target_log).max(1);
            let sorted_rank = rank_start[usize::from(min_weight - 1)];
            huf_fill_dtable_x4_level2(
                entries,
                remaining_log,
                &ranks[usize::from(nb_bits)],
                min_weight,
                &sorted[sorted_rank..],
                baseline,
                first,
            );
        } else {
            entries.fill(first);
        }
        *start = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_io_reads_exact_fields_and_rejects_short_buffers() {
        let bytes = [0xff, 1, 2, 3, 4, 5, 6, 7, 8, 0xff];
        let field = &bytes[1..];
        assert_eq!(read_u16(field), Ok(u16::from_ne_bytes([1, 2])));
        assert_eq!(read_u32(field), Ok(u32::from_ne_bytes([1, 2, 3, 4])));
        assert_eq!(
            read_u64(field),
            Ok(u64::from_ne_bytes([1, 2, 3, 4, 5, 6, 7, 8]))
        );
        assert_eq!(read_le16(field), Ok(0x0201));
        assert_eq!(read_le24(field), Ok(0x03_0201));
        assert_eq!(read_le32(field), Ok(0x0403_0201));
        assert_eq!(read_le64(field), Ok(0x0807_0605_0403_0201));
        assert_eq!(read_le_word(field), Ok(0x0807_0605_0403_0201u64 as usize));
        assert_eq!(read_le16(&field[..1]), Err(CodecError::WrongSourceSize));
        assert_eq!(read_le24(&field[..2]), Err(CodecError::WrongSourceSize));
        assert_eq!(read_le32(&field[..3]), Err(CodecError::WrongSourceSize));
        assert_eq!(read_le64(&field[..7]), Err(CodecError::WrongSourceSize));
        assert_eq!(
            read_le_word(&field[..WORD_BYTES - 1]),
            Err(CodecError::WrongSourceSize)
        );

        let mut dst = [0xff; 4];
        assert_eq!(write_u16(&mut dst[1..], 0x1234), Ok(()));
        assert_eq!(&dst[1..3], &0x1234u16.to_ne_bytes());
        assert_eq!(write_le16(&mut dst[1..], 0xabcd), Ok(()));
        assert_eq!(
            write_le16(&mut dst[1..2], 0),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(dst, [0xff, 0xcd, 0xab, 0xff]);
    }

    #[test]
    fn copy_helpers_preserve_bytes_outside_the_requested_range() {
        let mut dst = *b".........";
        copy8((&mut dst[..8]).try_into().unwrap(), b"abcdefgh");
        assert_eq!(&dst, b"abcdefgh.");
        assert_eq!(wildcopy(&mut dst[6..], b"XYZ", 2), Ok(()));
        assert_eq!(
            wildcopy(&mut dst[8..], b"XY", 2),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            wildcopy(&mut dst, b"X", 2),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(&dst, b"abcdefXY.");
    }

    #[test]
    fn reverse_bitstream_refills_and_distinguishes_completion_from_overread() {
        let mut src = [0; WORD_BYTES + 3];
        let (marker, payload) = src.split_last_mut().unwrap();
        *marker = 1;
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte = 0x80 + index as u8;
        }

        let mut bits = BitStream::new(&src).unwrap();
        assert!(matches!(bits.reload(), Ok(BitStreamStatus::Unfinished)));
        assert_eq!(bits.read(0), 0);
        for expected in src[..src.len() - 1].iter().rev() {
            assert!(matches!(
                bits.reload(),
                Ok(BitStreamStatus::Unfinished | BitStreamStatus::EndOfBuffer)
            ));
            assert_eq!(bits.read_nonzero(8), usize::from(*expected));
        }
        assert!(matches!(bits.reload(), Ok(BitStreamStatus::Completed)));
        bits.skip(1);
        assert!(matches!(bits.reload(), Ok(BitStreamStatus::Overflow)));
        assert!(matches!(
            BitStream::new(&[]),
            Err(CodecError::WrongSourceSize)
        ));
        assert!(matches!(BitStream::new(&[1, 0]), Err(CodecError::Generic)));
    }

    #[test]
    fn fse_decodes_normalized_counts_and_stops_at_terminal_states() {
        // Table log 5, counts [16, 16], initial states 3 and 0, transition bit 0.
        let src = [0x10, 0x3f, 0xc0, 0x08];
        let mut dst = [0xff; 2];
        assert_eq!(fse_decompress(&src, &mut dst), Ok(1));
        assert_eq!(dst, [1, 0xff]);
        assert_eq!(
            fse_decompress(&src, &mut []),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            fse_decompress(&src[..3], &mut dst),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn fse_raw_table_advances_interleaved_states() {
        let table = FseTable::raw(2).unwrap();
        // Reverse stream: initial states 1 and 2, then transitions to 3, 0, 0.
        let mut dst = [0xff; 4];
        assert_eq!(table.decode_payload(&[0xb0, 0x05], &mut dst), Ok(3));
        assert_eq!(dst, [1, 2, 3, 0xff]);
        assert_eq!(
            table.decode_payload(&[0xb0, 0x05], &mut dst[..2]),
            Err(CodecError::DestinationTooSmall)
        );
    }

    #[test]
    fn huffman_decodes_four_streams_and_requires_all_stop_bits() {
        // RLE weights [1, 1], three stored lane sizes of one byte, then four lanes.
        let mut src = [242, 1, 0, 1, 0, 1, 0, 0b101, 0b110, 0b111, 0b10];
        let mut dst = [0xff; 8];
        assert_eq!(huf_decompress_4x2(&src, &mut dst[..7]), Ok(7));
        assert_eq!(dst, [0, 1, 1, 0, 1, 1, 0, 0xff]);

        // The FSE-coded weight 1 implies the same two-symbol tree as the RLE header.
        let mut fse_src = vec![4, 0x10, 0x3f, 0xc0, 0x08];
        fse_src.extend_from_slice(&src[1..]);
        dst.fill(0xff);
        assert_eq!(huf_decompress_4x2(&fse_src, &mut dst[..7]), Ok(7));
        assert_eq!(dst, [0, 1, 1, 0, 1, 1, 0, 0xff]);

        src[10] = 0b100;
        assert_eq!(
            huf_decompress_4x2(&src, &mut dst[..7]),
            Err(CodecError::CorruptionDetected)
        );
        src[1] = 5;
        assert_eq!(
            huf_decompress_4x2(&src, &mut dst[..7]),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn huffman_packed_weights_imply_the_final_symbol() {
        // Explicit weights 2 and 1 imply a final weight of 1.
        // Canonical prefixes 00, 01, 1 decode to symbols 1, 2, 0.
        let (table, header_size) = huf_read_dtable_x2(&[129, 0x21], 2).unwrap();
        assert_eq!(header_size, 2);
        let mut bits = BitStream::new(&[0b1_00_01_1]).unwrap();
        let mut dst = [0xff; 3];
        assert_eq!(huf_decode_stream_x2(&mut bits, &table, &mut dst), Ok(()));
        assert_eq!(dst, [1, 2, 0]);
        assert!(bits.is_finished());
        assert!(matches!(
            huf_read_dtable_x2(&[129], 2),
            Err(CodecError::WrongSourceSize)
        ));
        assert!(matches!(
            huf_read_dtable_x2(&[129, 0x00], 2),
            Err(CodecError::CorruptionDetected)
        ));
        assert!(matches!(
            huf_read_dtable_x2(&[129, 0x21], 1),
            Err(CodecError::TableLogTooLarge)
        ));
    }

    #[test]
    fn huffman_x4_table_emits_a_second_symbol_only_when_it_fits() {
        // Prefixes 00, 01 and 1 represent symbols 1, 2 and 0 respectively.
        let sorted = [
            SortedSymbol {
                symbol: 1,
                weight: 1,
            },
            SortedSymbol {
                symbol: 2,
                weight: 1,
            },
            SortedSymbol {
                symbol: 0,
                weight: 2,
            },
        ];
        let mut rank_start = [0; HUF_RANKS];
        rank_start[1] = 2;
        let mut ranks = [[0; HUF_RANKS]; HUF_ABSOLUTE_MAX_TABLE_LOG as usize];
        ranks[0][2] = 2;
        ranks[1][2] = 1;
        let mut table = [HufEntryX4::default(); 4];
        huf_fill_dtable_x4(&mut table, 2, &sorted, &rank_start, &ranks, 2, 3);
        assert_eq!(
            table.map(|entry| (entry.sequence, entry.nb_bits, entry.length)),
            [
                ([1, 0], 2, 1),
                ([2, 0], 2, 1),
                ([0, 0], 1, 1),
                ([0, 0], 2, 2)
            ]
        );
    }

    #[test]
    fn raw_copy_respects_destination_capacity() {
        let src = b"\x00\xffv04";
        let mut dst = [0xA5; 8];
        assert_eq!(copy_raw_block(src, &mut dst[..src.len()]), Ok(src.len()));
        assert_eq!(&dst[..src.len()], src);
        assert_eq!(&dst[src.len()..], &[0xA5; 3]);
        assert_eq!(copy_raw_block(&[], &mut []), Ok(0));

        let mut short = [0xA5; 4];
        let result = copy_raw_block(src, &mut short);
        assert_eq!(result, Err(CodecError::DestinationTooSmall));
        assert_eq!(short, [0xA5; 4]);
        assert!(is_error(&result));
        assert_eq!(error_name(&result), "Destination buffer is too small");

        let result = copy_raw_block(src, &mut dst);
        assert!(!is_error(&result));
        assert_eq!(error_name(&result), "No error detected");
    }

    #[test]
    fn scans_mixed_blocks_without_consuming_the_next_frame() {
        let mut src = vec![0x24, 0xB5, 0x2F, 0xFD, 0];
        // Raw block of 65,537 bytes: the leading length bit is in the flags byte.
        src.extend_from_slice(&[0x41, 0, 1]);
        src.resize(src.len() + 65_537, 0xA5);
        // RLE advertises a regenerated size of 256 but stores only one byte.
        src.extend_from_slice(&[0x80, 1, 0, b'x', 0xC0, 0, 0]);
        let first_frame_len = src.len();
        src.extend_from_slice(&[0x24, 0xB5, 0x2F, 0xFD, 0, 0xC0, 0, 0]);

        assert_eq!(
            frame_size_info(&src),
            Ok(FrameSizeInfo {
                compressed_size: first_frame_len,
                decompressed_bound: 2 * 128 * 1024,
                block_count: 2,
            })
        );
        assert_eq!(
            frame_size_info(&src[first_frame_len..]),
            Ok(FrameSizeInfo {
                compressed_size: 8,
                decompressed_bound: 0,
                block_count: 0,
            })
        );
    }

    #[test]
    fn size_probe_preserves_legacy_zero_stored_size_behavior() {
        // The size-only C scanner ignores the descriptor and stops at a zero-size raw block.
        let src = [0x24, 0xB5, 0x2F, 0xFD, 0xF0, 0x40, 0, 0, 0xA5];
        assert_eq!(
            frame_size_info(&src),
            Ok(FrameSizeInfo {
                compressed_size: 8,
                decompressed_bound: 0,
                block_count: 0,
            })
        );
    }

    #[test]
    fn size_probe_rejects_truncation_and_other_versions() {
        let mut src = [
            0x24, 0xB5, 0x2F, 0xFD, 0, 0x40, 0, 2, b'x', b'y', 0xC0, 0, 0,
        ];
        for end in 0..src.len() {
            assert_eq!(
                frame_size_info(&src[..end]),
                Err(CodecError::WrongSourceSize),
                "prefix length {end}"
            );
        }
        src[0] = 0x25;
        assert_eq!(frame_size_info(&src), Err(CodecError::UnknownPrefix));
    }

    #[test]
    fn recommended_buffers_cover_a_maximum_raw_block() {
        let block_len = 128 * 1024;
        let mut src = vec![0x24, 0xB5, 0x2F, 0xFD, 0, 0x42, 0, 0];
        src.resize(8 + block_len, 0x3C);
        src.extend_from_slice(&[0xC0, 0, 0]);
        let info = frame_size_info(&src).unwrap();
        assert_eq!(recommended_input_size(), info.compressed_size - 5 - 3);
        let mut dst = vec![0; recommended_output_size()];
        assert_eq!(dst.len() as u64, info.decompressed_bound);
        assert_eq!(
            copy_raw_block(&src[8..8 + block_len], &mut dst),
            Ok(block_len)
        );
        assert_eq!(dst, &src[8..8 + block_len]);
    }

    #[test]
    fn direct_reset_restores_header_demand_and_discards_history() {
        let mut decoder = Decoder::new();
        assert_eq!(decoder.next_src_size(), 5);
        // Seed progress directly because the streaming driver is not enabled.
        decoder.expected = 0;
        decoder.stage = DirectStage::DecompressBlock;
        decoder.history.extend_from_slice(b"oldnew");
        decoder.dict_end = 3;
        decoder.v_base = 1;
        decoder.base = 3;
        decoder.previous_dst_end = 6;

        decoder.reset();

        assert_eq!(decoder.next_src_size(), 5);
        assert!(matches!(decoder.stage, DirectStage::GetFrameHeaderSize));
        assert!(decoder.history.is_empty());
        assert_eq!(
            (
                decoder.previous_dst_end,
                decoder.base,
                decoder.v_base,
                decoder.dict_end,
            ),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn buffered_init_discards_pending_progress_and_dictionary() {
        let mut decoder = BufferedDecoder::new();
        assert!(matches!(decoder.stage, BufferedStage::Init));
        decoder.init();
        decoder.set_dictionary(b"previous frame dictionary");
        assert_eq!(decoder.dictionary, b"previous frame dictionary");

        decoder.stage = BufferedStage::Flush;
        decoder.header_pos = 2;
        decoder.in_pos = 1;
        decoder.out_start = 1;
        decoder.out_end = 3;
        decoder.decoder.expected = 0;
        decoder.init();

        assert!(matches!(decoder.stage, BufferedStage::ReadHeader));
        assert_eq!(
            (
                decoder.header_pos,
                decoder.in_pos,
                decoder.out_start,
                decoder.out_end,
            ),
            (0, 0, 0, 0)
        );
        assert!(decoder.dictionary.is_empty());
        assert_eq!(decoder.decoder.next_src_size(), 5);
    }
}
