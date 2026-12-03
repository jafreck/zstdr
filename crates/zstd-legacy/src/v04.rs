//! Version-local API and state for the v0.4 reader, inactive in the default profile.

use crate::FrameSizeInfo;
use zstd_core::fse::NormalizedCounts;
use zstd_core::wire::{BLOCK_HEADER_SIZE, MAX_BLOCK_SIZE};
use zstd_core::{CodecError, DecodeStatus, Result, StreamProgress};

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
    literal_table: Option<FseTable>,
    offset_table: Option<FseTable>,
    match_table: Option<FseTable>,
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

    pub(crate) fn decompress_frame(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        decompress_using_dict(self, src, dst, None)
    }

    /// Set `continues_prefix` if `dst` starts at the end of the last write, or
    /// at the same position as the preceding step if it wrote nothing.
    pub(crate) fn decode_step(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        continues_prefix: bool,
    ) -> Result<usize> {
        decompress_continue(self, src, dst, continues_prefix)
    }
}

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
        let payload_size = BlockProperties::read(remaining)?.stored_size();
        let after_header = &remaining[BLOCK_HEADER_SIZE..];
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
    bits: BitStream<'src>,
    literal_state: FseState<'table>,
    offset_state: FseState<'table>,
    match_state: FseState<'table>,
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

struct HufTableX4 {
    entries: Vec<HufEntryX4>,
    table_log: u8,
}

const _: () = assert!(core::mem::size_of::<HufEntryX4>() == core::mem::size_of::<u32>());

fn huf_read_dtable_x4(src: &[u8], table_log: u8) -> Result<(HufTableX4, usize)> {
    if table_log > HUF_ABSOLUTE_MAX_TABLE_LOG {
        return Err(CodecError::TableLogTooLarge);
    }
    let (stats, header_size) = huf_read_stats(src)?;
    if stats.table_log > table_log {
        return Err(CodecError::TableLogTooLarge);
    }
    let max_weight = (1..=stats.table_log)
        .rev()
        .find(|&weight| stats.ranks[usize::from(weight)] != 0)
        .ok_or(CodecError::Generic)?;
    let baseline = stats.table_log + 1;
    let min_bits = baseline - max_weight;

    let mut sorted: Vec<_> = stats
        .weights
        .into_iter()
        .enumerate()
        .filter(|&(_, weight)| weight != 0)
        .map(|(symbol, weight)| SortedSymbol {
            symbol: symbol as u8,
            weight,
        })
        .collect();
    sorted.sort_unstable_by_key(|symbol| (symbol.weight, symbol.symbol));

    let mut rank_start = [0; HUF_RANKS];
    let mut rank_values: RankValues = Default::default();
    let mut position = 0;
    for weight in 1..=max_weight {
        let index = usize::from(weight);
        rank_values[0][index] = position;
        position += stats.ranks[index] << (table_log - (baseline - weight));
        rank_start[index] = rank_start[index - 1] + stats.ranks[index];
    }
    let first_rank = rank_values[0];
    for consumed in min_bits..=table_log - min_bits {
        rank_values[usize::from(consumed)] = first_rank.map(|rank| rank >> consumed);
    }

    let mut entries = vec![HufEntryX4::default(); 1 << table_log];
    huf_fill_dtable_x4(
        &mut entries,
        table_log,
        &sorted,
        &rank_start,
        &rank_values,
        max_weight,
        baseline,
    );
    Ok((HufTableX4 { entries, table_log }, header_size))
}

fn huf_decode_symbol_x4(bits: &mut BitStream<'_>, table: &HufTableX4, dst: &mut [u8]) -> usize {
    let entry = table.entries[bits.look_nonzero(table.table_log)];
    let length = usize::from(entry.length);
    dst[..length].copy_from_slice(&entry.sequence[..length]);
    bits.skip(entry.nb_bits);
    length
}

fn huf_decode_last_symbol_x4(bits: &mut BitStream<'_>, table: &HufTableX4, dst: &mut u8) {
    let entry = table.entries[bits.look_nonzero(table.table_log)];
    *dst = entry.sequence[0];
    if entry.length == 1 {
        bits.skip(entry.nb_bits);
    } else if bits.consumed < usize::BITS {
        // A two-symbol lookup may include padding where only one symbol remains.
        bits.consumed = (bits.consumed + u32::from(entry.nb_bits)).min(usize::BITS);
    }
}

// The X4_2, X4_1, X4_2, X4_0 schedule depends on the scalar word size.
const HUF_X4_BATCH: usize = if is_64_bit() {
    4
} else if HUF_MAX_TABLE_LOG <= 12 {
    2
} else {
    1
};

fn huf_decode_stream_x4(
    bits: &mut BitStream<'_>,
    table: &HufTableX4,
    mut dst: &mut [u8],
) -> Result<()> {
    while bits.reload()? == BitStreamStatus::Unfinished && dst.len() >= 8 {
        for _ in 0..HUF_X4_BATCH {
            let written = huf_decode_symbol_x4(bits, table, dst);
            dst = &mut dst[written..];
        }
    }
    while dst.len() >= 2 {
        bits.reload()?;
        let written = huf_decode_symbol_x4(bits, table, dst);
        dst = &mut dst[written..];
    }
    if let Some(last) = dst.first_mut() {
        bits.reload()?;
        huf_decode_last_symbol_x4(bits, table, last);
    }
    Ok(())
}

fn huf_decompress_4x4_using_dtable(
    src: &[u8],
    dst: &mut [u8],
    table: &HufTableX4,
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

    let dst_size = dst.len();
    let segment = dst_size.div_ceil(4);
    if 3 * segment > dst_size {
        return Err(CodecError::CorruptionDetected);
    }
    let (one, rest) = dst.split_at_mut(segment);
    let (two, rest) = rest.split_at_mut(segment);
    let (three, four) = rest.split_at_mut(segment);
    let mut lanes = [one, two, three, four];
    let mut positions = [0; 4];

    loop {
        let mut unfinished = true;
        for bits in &mut streams {
            unfinished &= bits.reload()? == BitStreamStatus::Unfinished;
        }
        if !unfinished || lanes[3].len() - positions[3] < 8 {
            break;
        }
        for _ in 0..HUF_X4_BATCH {
            for ((bits, out), position) in streams.iter_mut().zip(&mut lanes).zip(&mut positions) {
                if out.len() - *position < 2 {
                    return Err(CodecError::CorruptionDetected);
                }
                *position += huf_decode_symbol_x4(bits, table, &mut out[*position..]);
            }
        }
    }
    for ((bits, out), position) in streams.iter_mut().zip(lanes).zip(positions) {
        huf_decode_stream_x4(bits, table, &mut out[position..])?;
    }
    if !streams.iter().all(BitStream::is_finished) {
        return Err(CodecError::CorruptionDetected);
    }
    Ok(dst_size)
}

fn huf_decompress_4x4(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (table, header_size) = huf_read_dtable_x4(src, HUF_MAX_TABLE_LOG)?;
    if header_size == src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    huf_decompress_4x4_using_dtable(&src[header_size..], dst, &table)
}

#[derive(Clone, Copy)]
struct HufAlgoTime {
    table_time: u32,
    decode_256_time: u32,
}

const HUF_ALGO_TIME: [[HufAlgoTime; 3]; 16] = {
    let timings = [
        [(0, 0), (1, 1), (2, 2)],
        [(0, 0), (1, 1), (2, 2)],
        [(38, 130), (1313, 74), (2151, 38)],
        [(448, 128), (1353, 74), (2238, 41)],
        [(556, 128), (1353, 74), (2238, 47)],
        [(714, 128), (1418, 74), (2436, 53)],
        [(883, 128), (1437, 74), (2464, 61)],
        [(897, 128), (1515, 75), (2622, 68)],
        [(926, 128), (1613, 75), (2730, 75)],
        [(947, 128), (1729, 77), (3359, 77)],
        [(1107, 128), (2083, 81), (4006, 84)],
        [(1177, 128), (2379, 87), (4785, 88)],
        [(1242, 128), (2415, 93), (5155, 84)],
        [(1349, 128), (2644, 106), (5260, 106)],
        [(1455, 128), (2422, 124), (4174, 124)],
        [(722, 128), (1891, 145), (1936, 146)],
    ];
    let mut result = [[HufAlgoTime {
        table_time: 0,
        decode_256_time: 0,
    }; 3]; 16];
    let mut i = 0;
    while i < timings.len() {
        let mut j = 0;
        while j < timings[i].len() {
            let (table_time, decode_256_time) = timings[i][j];
            result[i][j] = HufAlgoTime {
                table_time,
                decode_256_time,
            };
            j += 1;
        }
        i += 1;
    }
    result
};

type HufDecompressionAlgo = fn(&[u8], &mut [u8]) -> Result<usize>;

fn huf_decompress(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    if dst.is_empty() {
        return Err(CodecError::DestinationTooSmall);
    }
    if src.len() > dst.len() {
        return Err(CodecError::CorruptionDetected);
    }
    if src.len() == dst.len() {
        dst.copy_from_slice(src);
        return Ok(dst.len());
    }
    if let [value] = *src {
        dst.fill(value);
        return Ok(dst.len());
    }

    let quantization = ((src.len() as u128 * 16) / dst.len() as u128) as usize;
    let chunks = (dst.len() >> 8) as u32;
    let [single, double, _] = HUF_ALGO_TIME[quantization].map(|time| {
        time.table_time
            .wrapping_add(time.decode_256_time.wrapping_mul(chunks))
    });
    let decoders: [HufDecompressionAlgo; 2] = [huf_decompress_4x2, huf_decompress_4x4];
    let index = usize::from(double.wrapping_add(double >> 4) < single);
    decoders[index](src, dst)
}

struct BlockProperties {
    block_type: BlockType,
    size_field: usize,
}

impl BlockProperties {
    fn read(src: &[u8]) -> Result<Self> {
        let &[flags, high, low] = src
            .first_chunk::<BLOCK_HEADER_SIZE>()
            .ok_or(CodecError::WrongSourceSize)?;
        let block_type = match flags >> 6 {
            0 => BlockType::Compressed,
            1 => BlockType::Raw,
            2 => BlockType::Rle,
            _ => BlockType::End,
        };
        Ok(Self {
            block_type,
            size_field: usize::from(flags & 7) << 16 | usize::from(u16::from_be_bytes([high, low])),
        })
    }

    fn stored_size(&self) -> usize {
        match self.block_type {
            BlockType::End => 0,
            BlockType::Rle => 1,
            BlockType::Raw | BlockType::Compressed => self.size_field,
        }
    }
}

fn decode_frame_header_part1(decoder: &mut Decoder, src: &[u8]) -> Result<usize> {
    if src.len() != FRAME_HEADER_SIZE_MAX {
        return Err(CodecError::WrongSourceSize);
    }
    if read_le32(src)? != MAGIC {
        return Err(CodecError::UnknownPrefix);
    }
    decoder.header_size = FRAME_HEADER_SIZE_MAX;
    Ok(decoder.header_size)
}

fn frame_window_log(src: &[u8]) -> Result<Option<u8>> {
    if src.len() < FRAME_HEADER_SIZE_MAX {
        return Ok(None);
    }
    if read_le32(src)? != MAGIC {
        return Err(CodecError::UnknownPrefix);
    }
    let descriptor = src[4];
    if descriptor >> 4 != 0 {
        return Err(CodecError::UnsupportedFrameParameter);
    }
    Ok(Some(WINDOW_LOG_ABSOLUTE_MIN + (descriptor & 15)))
}

fn decode_frame_header_part2(decoder: &mut Decoder, src: &[u8]) -> Result<()> {
    if src.len() != decoder.header_size {
        return Err(CodecError::WrongSourceSize);
    }
    let window_log = frame_window_log(src)?.ok_or(CodecError::WrongSourceSize)?;
    if is_32_bit() && window_log > 25 {
        return Err(CodecError::UnsupportedFrameParameter);
    }
    decoder.window_log = window_log;
    Ok(())
}

fn decompress_literals(literals: &mut Vec<u8>, src: &[u8]) -> Result<usize> {
    let lit_size = ((read_le32(src)? & 0x1F_FFFF) >> 2) as usize;
    let compressed_size = (read_le24(&src[2..])? >> 5) as usize;
    let end = 5 + compressed_size;
    if lit_size > MAX_BLOCK_SIZE || end > src.len() {
        return Err(CodecError::CorruptionDetected);
    }
    literals.try_reserve(lit_size.saturating_sub(literals.len()))?;
    literals.resize(lit_size, 0);
    huf_decompress(&src[5..end], literals).map_err(|_| CodecError::CorruptionDetected)?;
    Ok(end)
}

fn decode_literals_block(decoder: &mut Decoder, src: &[u8]) -> Result<usize> {
    if src.len() < MIN_CBLOCK_SIZE {
        return Err(CodecError::CorruptionDetected);
    }
    let kind = src[0] & 3;
    let literals = &mut decoder.literals;
    literals.clear();
    let read = match kind {
        0 => decompress_literals(literals, src)?,
        IS_RAW | IS_RLE => {
            let size = (read_le24(src)? >> 2) as usize;
            if kind == IS_RLE {
                if size > MAX_BLOCK_SIZE {
                    return Err(CodecError::CorruptionDetected);
                }
                literals.try_reserve(size)?;
                literals.resize(size, src[3]);
                4
            } else {
                let raw = if size > src.len() - 11 {
                    if size > MAX_BLOCK_SIZE || size > src.len() - 3 {
                        return Err(CodecError::CorruptionDetected);
                    }
                    // This legacy slow path copies from the header, not the payload.
                    &src[..size]
                } else {
                    &src[3..3 + size]
                };
                literals.try_reserve(size)?;
                literals.extend_from_slice(raw);
                3 + size
            }
        }
        _ => return Err(CodecError::CorruptionDetected),
    };
    decoder.lit_size = literals.len();
    Ok(read)
}

fn decode_seq_headers<'src>(
    decoder: &mut Decoder,
    src: &'src [u8],
) -> Result<(usize, &'src [u8], &'src [u8])> {
    if src.len() < 5 {
        return Err(CodecError::WrongSourceSize);
    }
    let sequence_count = usize::from(read_le16(src)?);
    let modes = src[2];
    let (header_size, dumps_size) = if modes & 2 != 0 {
        (5, usize::from(u16::from_be_bytes([src[3], src[4]])))
    } else {
        (4, (usize::from(modes & 1) << 8) | usize::from(src[3]))
    };
    let payload_start = header_size + dumps_size;
    if payload_start > src.len() - 3 {
        return Err(CodecError::WrongSourceSize);
    }
    let (dumps, mut tables_and_bits) = src[header_size..].split_at(dumps_size);

    let mut read_table = |mode, width, max_symbol, max_log, is_offset| {
        match mode {
            2 => {
                // The first table is covered by the three-byte minimum above.
                if tables_and_bits.len() < 2 {
                    return Err(CodecError::WrongSourceSize);
                }
                let (symbol, rest) = tables_and_bits
                    .split_first()
                    .ok_or(CodecError::WrongSourceSize)?;
                tables_and_bits = rest;
                Ok(FseTable::rle(if is_offset {
                    *symbol & max_symbol
                } else {
                    *symbol
                }))
            }
            1 => FseTable::raw(width),
            _ => {
                let (counts, size) = fse_read_ncount(tables_and_bits, max_symbol)
                    .map_err(|_| CodecError::Generic)?;
                if counts.table_log > max_log {
                    return Err(CodecError::CorruptionDetected);
                }
                tables_and_bits = &tables_and_bits[size..];
                FseTable::from_counts(&counts)
            }
        }
    };
    decoder.literal_table = Some(read_table(modes >> 6, LL_BITS, MAX_LL, LL_FSE_LOG, false)?);
    decoder.offset_table = Some(read_table(
        (modes >> 4) & 3,
        OFF_BITS,
        MAX_OFF,
        OFF_FSE_LOG,
        true,
    )?);
    decoder.match_table = Some(read_table(
        (modes >> 2) & 3,
        ML_BITS,
        MAX_ML,
        ML_FSE_LOG,
        false,
    )?);
    Ok((sequence_count, dumps, tables_and_bits))
}

fn decode_sequence(sequence: &mut Sequence, state: &mut SequenceState<'_, '_>) -> Result<()> {
    fn extend_length(length: u8, limit: u8, dumps: &mut &[u8]) -> usize {
        let mut length = usize::from(length);
        if length == usize::from(limit) {
            let original = *dumps;
            if let Some((&add, rest)) = dumps.split_first() {
                *dumps = rest;
                if add < u8::MAX {
                    length += usize::from(add);
                } else if let Some((&[lo, mid, hi], rest)) = rest.split_first_chunk::<3>() {
                    length = u32::from_le_bytes([lo, mid, hi, 0]) as usize;
                    *dumps = rest;
                }
                // The old reader clamps an exhausted nonempty cursor to its last byte.
                if dumps.is_empty() {
                    *dumps = &original[original.len() - 1..];
                }
            }
        }
        length
    }

    let literal_code = state.literal_state.decode_symbol(&mut state.bits, false);
    let repeat = if literal_code == 0 {
        state.prev_offset
    } else {
        sequence.offset
    };
    let lit_length = extend_length(literal_code, MAX_LL, &mut state.dumps);

    let offset_code = state.offset_state.decode_symbol(&mut state.bits, false);
    if is_32_bit() {
        state.bits.reload()?;
    }
    let extra_bits = offset_code.saturating_sub(1);
    let prefix = if offset_code <= 26 {
        1 << extra_bits
    } else {
        1
    };
    let extra = state.bits.read(extra_bits);
    if is_32_bit() {
        state.bits.reload()?;
    }
    let offset = if offset_code == 0 {
        repeat
    } else {
        prefix + extra
    };
    if offset_code != 0 || lit_length == 0 {
        state.prev_offset = sequence.offset;
    }

    let match_code = state.match_state.decode_symbol(&mut state.bits, false);
    let match_length = extend_length(match_code, MAX_ML, &mut state.dumps) + MIN_MATCH;
    *sequence = Sequence {
        lit_length,
        offset,
        match_length,
    };
    Ok(())
}

fn exec_sequence(
    dst: &mut [u8],
    position: usize,
    sequence: Sequence,
    literals: &mut &[u8],
    history: &[u8],
) -> Result<usize> {
    let output = &mut dst[position..];
    let length = sequence.lit_length + sequence.match_length;
    if length > output.len() {
        return Err(CodecError::DestinationTooSmall);
    }
    let (literal_run, remaining) = literals
        .split_at_checked(sequence.lit_length)
        .ok_or(CodecError::CorruptionDetected)?;
    if output.len() - sequence.lit_length < 8 {
        return Err(CodecError::DestinationTooSmall);
    }
    output[..sequence.lit_length].copy_from_slice(literal_run);
    *literals = remaining;

    let match_start = position + sequence.lit_length;
    let source = (history.len() + match_start)
        .checked_sub(sequence.offset)
        .filter(|_| sequence.offset != 0)
        .ok_or(CodecError::CorruptionDetected)?;
    // Forward copying allows the match to cross into the prefix and overlap itself.
    for (index, read) in (source..).take(sequence.match_length).enumerate() {
        let byte = if read < history.len() {
            history[read]
        } else {
            dst[read - history.len()]
        };
        dst[match_start + index] = byte;
    }
    Ok(length)
}

fn decompress_sequences(
    decoder: &mut Decoder,
    dst: &mut [u8],
    dst_start: usize,
    src: &[u8],
) -> Result<usize> {
    let (sequence_count, dumps, payload) = decode_seq_headers(decoder, src)?;
    let mut bits = BitStream::new(payload).map_err(|_| CodecError::CorruptionDetected)?;
    let literal_table = decoder.literal_table.as_ref().ok_or(CodecError::Generic)?;
    let offset_table = decoder.offset_table.as_ref().ok_or(CodecError::Generic)?;
    let match_table = decoder.match_table.as_ref().ok_or(CodecError::Generic)?;
    let mut state = SequenceState {
        literal_state: literal_table.start(&mut bits)?,
        offset_state: offset_table.start(&mut bits)?,
        match_state: match_table.start(&mut bits)?,
        bits,
        prev_offset: REP_CODE_START_VALUE,
        dumps,
    };
    let mut sequence = Sequence {
        lit_length: 0,
        offset: REP_CODE_START_VALUE,
        match_length: 0,
    };
    let mut literals = &decoder.literals[..decoder.lit_size];
    let history = &decoder.history[decoder.v_base..decoder.previous_dst_end];
    let mut position = dst_start;
    for _ in 0..sequence_count {
        if state.bits.reload()? > BitStreamStatus::Completed {
            break;
        }
        decode_sequence(&mut sequence, &mut state)?;
        position += exec_sequence(dst, position, sequence, &mut literals, history)?;
    }
    if !state.bits.is_finished() {
        return Err(CodecError::CorruptionDetected);
    }
    Ok(position - dst_start + copy_raw_block(literals, &mut dst[position..])?)
}

fn decompress_block_internal(
    decoder: &mut Decoder,
    dst: &mut [u8],
    dst_start: usize,
    src: &[u8],
) -> Result<usize> {
    if src.len() > MAX_BLOCK_SIZE {
        return Err(CodecError::CorruptionDetected);
    }
    let literals_size = decode_literals_block(decoder, src)?;
    decompress_sequences(decoder, dst, dst_start, &src[literals_size..])
}

fn check_continuity(decoder: &mut Decoder) {
    // At a segment change only the immediately preceding prefix remains addressable.
    decoder.history.drain(..decoder.base);
    decoder.previous_dst_end = decoder.history.len();
    decoder.base = decoder.previous_dst_end;
    decoder.dict_end = decoder.previous_dst_end;
    decoder.v_base = 0;
}

fn record_output(decoder: &mut Decoder, output: &[u8]) -> Result<()> {
    decoder.history.try_reserve(output.len())?;
    decoder.history.extend_from_slice(output);
    decoder.previous_dst_end = decoder.history.len();
    Ok(())
}

fn decompress_insert_dictionary(decoder: &mut Decoder, dictionary: &[u8]) -> Result<()> {
    check_continuity(decoder);
    record_output(decoder, dictionary)?;
    check_continuity(decoder);
    Ok(())
}

fn decompress_using_dict(
    decoder: &mut Decoder,
    src: &[u8],
    dst: &mut [u8],
    dictionary: Option<&[u8]>,
) -> Result<usize> {
    decoder.reset();
    if let Some(dictionary) = dictionary {
        decompress_insert_dictionary(decoder, dictionary)?;
    }

    if src.len() < FRAME_HEADER_SIZE_MAX + BLOCK_HEADER_SIZE {
        return Err(CodecError::WrongSourceSize);
    }
    let (header, mut input) = src.split_at(FRAME_HEADER_SIZE_MAX);
    decode_frame_header_part1(decoder, header)?;
    decode_frame_header_part2(decoder, header)?;

    let mut written = 0;
    loop {
        let block = BlockProperties::read(input)?;
        input = &input[BLOCK_HEADER_SIZE..];
        let (payload, rest) = input
            .split_at_checked(block.stored_size())
            .ok_or(CodecError::WrongSourceSize)?;
        match block.block_type {
            BlockType::End => {
                return if rest.is_empty() {
                    Ok(written)
                } else {
                    Err(CodecError::WrongSourceSize)
                };
            }
            BlockType::Rle => return Err(CodecError::Generic),
            // The one-shot v0.4 loop stops on a zero stored size before checking the decode result.
            _ if payload.is_empty() => return Ok(written),
            _ => {}
        }
        let decoded = match block.block_type {
            BlockType::Compressed => decompress_block_internal(decoder, dst, written, payload),
            _ => copy_raw_block(payload, &mut dst[written..]),
        }?;
        written += decoded;
        input = rest;
    }
}

fn decompress_continue(
    decoder: &mut Decoder,
    src: &[u8],
    dst: &mut [u8],
    continues_prefix: bool,
) -> Result<usize> {
    if src.len() != decoder.expected {
        return Err(CodecError::WrongSourceSize);
    }
    if !continues_prefix {
        check_continuity(decoder);
    }
    if matches!(decoder.stage, DirectStage::GetFrameHeaderSize) {
        decode_frame_header_part1(decoder, src)?;
        decoder.header_buffer.copy_from_slice(src);
        decoder.expected = 0;
        decoder.stage = DirectStage::DecodeFrameHeader;
    }
    match decoder.stage {
        DirectStage::GetFrameHeaderSize => Err(CodecError::WrongStage),
        DirectStage::DecodeFrameHeader => {
            let header = decoder.header_buffer;
            decode_frame_header_part2(decoder, &header)?;
            decoder.expected = BLOCK_HEADER_SIZE;
            decoder.stage = DirectStage::DecodeBlockHeader;
            Ok(0)
        }
        DirectStage::DecodeBlockHeader => {
            let block = BlockProperties::read(src)?;
            decoder.expected = block.stored_size();
            if matches!(block.block_type, BlockType::End) {
                decoder.stage = DirectStage::GetFrameHeaderSize;
            } else {
                decoder.block_type = Some(block.block_type);
                decoder.stage = DirectStage::DecompressBlock;
            }
            Ok(0)
        }
        DirectStage::DecompressBlock => {
            let decoded = match decoder.block_type {
                Some(BlockType::Compressed) => decompress_block_internal(decoder, dst, 0, src),
                Some(BlockType::Raw) => copy_raw_block(src, dst),
                Some(BlockType::Rle) | None => return Err(CodecError::Generic),
                Some(BlockType::End) => Ok(0),
            };
            decoder.expected = BLOCK_HEADER_SIZE;
            decoder.stage = DirectStage::DecodeBlockHeader;
            let size = decoded?;
            record_output(decoder, &dst[..size])?;
            Ok(size)
        }
    }
}

fn limit_copy(dst: &mut [u8], src: &[u8]) -> usize {
    let size = dst.len().min(src.len());
    dst[..size].copy_from_slice(&src[..size]);
    size
}

fn buffered_decompress_continue(
    decoder: &mut BufferedDecoder<'_>,
    src: &[u8],
    dst: &mut [u8],
) -> Result<StreamProgress<DecodeStatus>> {
    fn progress(
        consumed: usize,
        produced: usize,
        status: DecodeStatus,
    ) -> StreamProgress<DecodeStatus> {
        StreamProgress {
            consumed,
            produced,
            status,
        }
    }

    let mut consumed = 0;
    let mut produced = 0;
    loop {
        match decoder.stage {
            BufferedStage::Init => return Err(CodecError::MissingInitialization),
            BufferedStage::ReadHeader | BufferedStage::LoadHeader => {
                let window_log = if matches!(decoder.stage, BufferedStage::ReadHeader) {
                    if let Some(window_log) = frame_window_log(src)? {
                        window_log
                    } else {
                        decoder.header_pos = limit_copy(&mut decoder.header_buffer, src);
                        decoder.stage = BufferedStage::LoadHeader;
                        return Ok(progress(
                            decoder.header_pos,
                            0,
                            DecodeStatus::InProgress {
                                next_input_hint: FRAME_HEADER_SIZE_MAX - decoder.header_pos,
                            },
                        ));
                    }
                } else {
                    consumed = limit_copy(&mut decoder.header_buffer[decoder.header_pos..], src);
                    decoder.header_pos += consumed;
                    match frame_window_log(&decoder.header_buffer[..decoder.header_pos])? {
                        Some(window_log) => window_log,
                        None => {
                            return Ok(progress(
                                consumed,
                                0,
                                DecodeStatus::InProgress {
                                    next_input_hint: FRAME_HEADER_SIZE_MAX - decoder.header_pos,
                                },
                            ));
                        }
                    }
                };
                decoder.window_log = window_log;
                decoder.stage = BufferedStage::DecodeHeader;
            }
            BufferedStage::DecodeHeader => {
                let out_size = 1 << decoder.window_log;
                if decoder.in_buf.len() < MAX_BLOCK_SIZE {
                    decoder
                        .in_buf
                        .try_reserve(MAX_BLOCK_SIZE - decoder.in_buf.len())?;
                    decoder.in_buf.resize(MAX_BLOCK_SIZE, 0);
                }
                if decoder.out_buf.len() < out_size {
                    decoder
                        .out_buf
                        .try_reserve(out_size - decoder.out_buf.len())?;
                    decoder.out_buf.resize(out_size, 0);
                }
                if !decoder.dictionary.is_empty() {
                    decompress_insert_dictionary(&mut decoder.decoder, decoder.dictionary)?;
                }
                if decoder.header_pos != 0 {
                    decoder.in_buf[..decoder.header_pos]
                        .copy_from_slice(&decoder.header_buffer[..decoder.header_pos]);
                    decoder.in_pos = decoder.header_pos;
                    decoder.header_pos = 0;
                    decoder.stage = BufferedStage::Load;
                } else {
                    decoder.stage = BufferedStage::Read;
                }
            }
            BufferedStage::Read | BufferedStage::Load => {
                let needed = decoder.decoder.next_src_size();
                let input = &src[consumed..];
                let unit = if matches!(decoder.stage, BufferedStage::Read) {
                    if needed == 0 {
                        decoder.stage = BufferedStage::Init;
                        return Ok(progress(consumed, produced, DecodeStatus::FrameFinished));
                    }
                    if let Some(unit) = input.get(..needed) {
                        consumed += needed;
                        unit
                    } else if input.is_empty() {
                        break;
                    } else {
                        decoder.stage = BufferedStage::Load;
                        continue;
                    }
                } else {
                    let staging = decoder
                        .in_buf
                        .get_mut(decoder.in_pos..needed)
                        .ok_or(CodecError::CorruptionDetected)?;
                    let loaded = limit_copy(staging, input);
                    consumed += loaded;
                    decoder.in_pos += loaded;
                    if decoder.in_pos != needed {
                        break;
                    }
                    &decoder.in_buf[..needed]
                };
                // Flush handles the history transition when the output cursor wraps.
                let decoded = decoder.decoder.decode_step(
                    unit,
                    &mut decoder.out_buf[decoder.out_start..],
                    true,
                )?;
                decoder.in_pos = 0;
                if decoded == 0 {
                    decoder.stage = BufferedStage::Read;
                } else {
                    decoder.out_end = decoder.out_start + decoded;
                    decoder.stage = BufferedStage::Flush;
                }
            }
            BufferedStage::Flush => {
                let pending = &decoder.out_buf[decoder.out_start..decoder.out_end];
                let count = limit_copy(&mut dst[produced..], pending);
                produced += count;
                decoder.out_start += count;
                if decoder.out_start != decoder.out_end {
                    break;
                }
                decoder.stage = BufferedStage::Read;
                if decoder.out_buf.len() - decoder.out_start < MAX_BLOCK_SIZE {
                    decoder.out_start = 0;
                    decoder.out_end = 0;
                    check_continuity(&mut decoder.decoder);
                }
            }
        }
    }
    let needed = decoder.decoder.next_src_size();
    let next_input_hint = needed
        + if needed > BLOCK_HEADER_SIZE {
            BLOCK_HEADER_SIZE
        } else {
            0
        }
        - decoder.in_pos;
    Ok(progress(
        consumed,
        produced,
        DecodeStatus::InProgress { next_input_hint },
    ))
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
    fn huffman_x4_finishes_an_odd_lane_and_rejects_trailing_bits() {
        let mut src = [242, 1, 0, 1, 0, 1, 0, 0b101, 0b110, 0b111, 0b10];
        let mut dst = [0xff; 7];
        assert_eq!(huf_decompress_4x4(&src, &mut dst), Ok(7));
        assert_eq!(dst, [0, 1, 1, 0, 1, 1, 0]);

        src[10] = 0b1100;
        assert_eq!(
            huf_decompress_4x4(&src, &mut dst),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn huffman_selector_decodes_long_four_lane_payloads() {
        let lane_bytes = 384u16;
        let [lo, hi] = (lane_bytes + 1).to_le_bytes();
        let mut src = vec![242, lo, hi, lo, hi, lo, hi];
        for _ in 0..4 {
            src.resize(src.len() + usize::from(lane_bytes), 0xA5);
            src.push(1);
        }
        let mut dst = vec![0xff; usize::from(lane_bytes) * 8 * 4];
        assert_eq!(huf_decompress(&src, &mut dst), Ok(dst.len()));
        assert!(dst
            .chunks_exact(8)
            .all(|chunk| chunk == [1, 0, 1, 0, 0, 1, 0, 1]));
    }

    // RLE literals "xx", then one sequence with two literals, repeat distance
    // four, and match length six. The match crosses from history into output.
    const REPEAT_BLOCK: &[u8] = &[0, 0, 12, 10, 0, 0, b'x', 1, 0, 0xA8, 0, 2, 0, 2, 1];

    #[test]
    fn direct_decode_retains_only_the_previous_prefix_at_a_segment_change() {
        for (second, header, payload, expected) in [
            (2, 3, 3, Ok(8)),
            (4, 5, 5, Ok(8)),
            (4, 8, 8, Err(CodecError::CorruptionDetected)),
            (4, 5, 8, Err(CodecError::CorruptionDetected)),
        ] {
            let mut decoder = Decoder::new();
            let mut dst = [0; 24];
            assert_eq!(
                decoder.decode_step(&[0x24, 0xB5, 0x2F, 0xFD, 0], &mut dst, false),
                Ok(0)
            );
            assert_eq!(decoder.decode_step(&[0x40, 0, 2], &mut dst, true), Ok(0));
            assert_eq!(decoder.decode_step(b"ab", &mut dst, true), Ok(2));
            assert_eq!(
                decoder.decode_step(&[0x40, 0, 1], &mut dst[second..], second == 2),
                Ok(0)
            );
            assert_eq!(decoder.decode_step(b"c", &mut dst[second..], true), Ok(1));
            assert_eq!(
                decoder.decode_step(&[], &mut [], false),
                Err(CodecError::WrongSourceSize)
            );
            assert_eq!(
                decoder.decode_step(
                    &REPEAT_BLOCK[..BLOCK_HEADER_SIZE],
                    &mut dst[header..],
                    header == second + 1,
                ),
                Ok(0)
            );
            assert_eq!(
                decoder.decode_step(
                    &REPEAT_BLOCK[BLOCK_HEADER_SIZE..],
                    &mut dst[payload..],
                    payload == header,
                ),
                expected
            );
            if expected.is_ok() {
                assert_eq!(&dst[payload..payload + 8], b"xxbcxxbc");
            }
        }
    }

    #[test]
    fn one_shot_resolves_dictionary_history_and_requires_exact_input() {
        let mut src = vec![0x24, 0xB5, 0x2F, 0xFD, 0];
        src.extend_from_slice(REPEAT_BLOCK);
        src.extend_from_slice(&[0xC0, 0, 0]);
        let mut dst = [0; 16];
        assert_eq!(
            decompress_using_dict(&mut Decoder::new(), &src, &mut dst, Some(b"abcd")),
            Ok(8)
        );
        assert_eq!(&dst[..8], b"xxcdxxcd");
        assert_eq!(
            decompress_frame(&src, &mut dst),
            Err(CodecError::CorruptionDetected)
        );
        src.push(0);
        assert_eq!(
            decompress_using_dict(&mut Decoder::new(), &src, &mut dst, Some(b"abcd")),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn one_shot_decodes_huffman_literals_and_a_match_into_the_previous_block() {
        let mut src = vec![0x24, 0xB5, 0x2F, 0xFD, 0, 0, 0, 25, 0x3c, 0, 0x80, 1, 0];
        // Packed weights for prefixes 1, 00 and 01, followed by four entropy lanes.
        src.extend_from_slice(&[129, 0x21, 1, 0, 1, 0, 1, 0, 99, 99, 99, 49]);
        src.extend_from_slice(&[0, 0, 0xA8, 0, 0, 0, 0, 1]); // No sequences.
        src.extend_from_slice(REPEAT_BLOCK);
        src.extend_from_slice(&[0xC0, 0, 0]);
        let mut dst = [0xff; 25];
        assert_eq!(decompress_frame(&src, &mut dst), Ok(23));
        assert_eq!(
            &dst[..23],
            &[0, 1, 2, 0, 0, 1, 2, 0, 0, 1, 2, 0, 0, 1, 2, b'x', b'x', 1, 2, b'x', b'x', 1, 2]
        );
    }

    #[test]
    fn buffered_decode_handles_split_input_flush_and_window_wrap() {
        let mut src = vec![
            0x24, 0xB5, 0x2F, 0xFD, 0, 0x40, 0, 4, b'a', b'b', b'c', b'd',
        ];
        src.extend_from_slice(REPEAT_BLOCK);
        src.extend_from_slice(&[0xC0, 0, 0, 0xff]);
        let mut decoder = BufferedDecoder::new();
        decoder.init();
        let mut dst = [0; 12];

        let first = decoder.decode_step(&src[..2], &mut dst).unwrap();
        assert_eq!((first.consumed, first.produced), (2, 0));
        assert!(matches!(
            first.status,
            DecodeStatus::InProgress { next_input_hint: 3 }
        ));
        let second = decoder.decode_step(&src[2..10], &mut dst).unwrap();
        assert_eq!((second.consumed, second.produced), (8, 0));
        assert!(matches!(
            second.status,
            DecodeStatus::InProgress { next_input_hint: 5 }
        ));
        let third = decoder.decode_step(&src[10..], &mut dst[..3]).unwrap();
        assert_eq!((third.consumed, third.produced), (2, 3));
        let last = decoder.decode_step(&src[12..], &mut dst[3..]).unwrap();
        assert_eq!((last.consumed, last.produced), (src.len() - 13, 9));
        assert!(matches!(last.status, DecodeStatus::FrameFinished));
        assert_eq!(&dst, b"abcdxxcdxxcd");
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
