//! Modern and skippable frames, with standard-format dispatch to the v0.5-v0.7 readers.

use std::{mem::size_of, ops::Range, sync::Arc};

use zstd_core::{
    bytes::ByteReader,
    fse, huffman,
    xxhash::{xxh64, Xxh64},
};
pub use zstd_legacy::LegacyVersion;

use crate::wire::{
    BlockHeader, BlockType, FrameFormat, FrameHeader, HeaderProbe, SequenceAlphabet,
    BLOCK_HEADER_SIZE, DICTIONARY_ID_FIELD_SIZES, DICTIONARY_MAGIC, FRAME_CHECKSUM_SIZE,
    FRAME_CONTENT_SIZE_FIELD_SIZES, FRAME_MAGIC, FRAME_MAGIC_SIZE, INITIAL_REPEAT_OFFSETS,
    MAX_BLOCK_SIZE, MAX_FRAME_HEADER_SIZE, MIN_WINDOW_LOG, REPEAT_OFFSET_COUNT,
    SKIPPABLE_MAGIC_MASK, SKIPPABLE_MAGIC_START,
};
use crate::{
    CodecError, DecodeStatus, DecompressionDictionary, DictionaryContentType, ResetDirective,
    Result, StreamProgress,
};

pub const RECOMMENDED_INPUT_SIZE: usize = MAX_BLOCK_SIZE + BLOCK_HEADER_SIZE;
pub const RECOMMENDED_OUTPUT_SIZE: usize = MAX_BLOCK_SIZE;

const LL_BASE: [u32; SequenceAlphabet::LiteralLength.max_symbol() as usize + 1] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000,
];
const OF_BASE: [u32; SequenceAlphabet::Offset.max_symbol() as usize + 1] = [
    0, 1, 1, 5, 0xD, 0x1D, 0x3D, 0x7D, 0xFD, 0x1FD, 0x3FD, 0x7FD, 0xFFD, 0x1FFD, 0x3FFD, 0x7FFD,
    0xFFFD, 0x1FFFD, 0x3FFFD, 0x7FFFD, 0xFFFFD, 0x1FFFFD, 0x3FFFFD, 0x7FFFFD, 0xFFFFFD, 0x1FFFFFD,
    0x3FFFFFD, 0x7FFFFFD, 0xFFFFFFD, 0x1FFFFFFD, 0x3FFFFFFD, 0x7FFFFFFD,
];
const ML_BASE: [u32; SequenceAlphabet::MatchLength.max_symbol() as usize + 1] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 0x83, 0x103, 0x203,
    0x403, 0x803, 0x1003, 0x2003, 0x4003, 0x8003, 0x10003,
];
const HUFFMAN_TABLE_CAPACITY_LOG: u8 = 12;

/// Resolves an FSE symbol to its sequence base and additional bit count.
pub(crate) fn sequence_value(alphabet: SequenceAlphabet, symbol: u8) -> Result<(u32, u8)> {
    let bits = alphabet.extra_bits(symbol)?;
    let bases: &[u32] = match alphabet {
        SequenceAlphabet::LiteralLength => &LL_BASE,
        SequenceAlphabet::Offset => &OF_BASE,
        SequenceAlphabet::MatchLength => &ML_BASE,
    };
    Ok((bases[usize::from(symbol)], bits))
}

// The core FSE table owns the transition cells and table log. A complete set
// of sequence tables can be repeated independently of the Huffman table.
#[derive(Clone, Debug)]
pub(crate) struct SequenceTables {
    pub(crate) literal_length: fse::DecodeTable,
    pub(crate) offset: fse::DecodeTable,
    pub(crate) match_length: fse::DecodeTable,
}

#[derive(Clone, Debug)]
pub(crate) struct EntropyTables {
    pub(crate) sequences: Option<SequenceTables>,
    pub(crate) huffman: Option<huffman::DecodeTable>,
    pub(crate) repeat_offsets: [u32; REPEAT_OFFSET_COUNT],
}

impl Default for EntropyTables {
    fn default() -> Self {
        Self {
            sequences: None,
            huffman: None,
            repeat_offsets: INITIAL_REPEAT_OFFSETS,
        }
    }
}

/// Reads a formatted dictionary's initial tables and locates its history bytes.
pub(crate) fn load_decompression_entropy(dict: &[u8]) -> Result<(EntropyTables, usize)> {
    let corrupt = |_| CodecError::CorruptedDictionary;
    let mut remaining = dict
        .strip_prefix(&DICTIONARY_MAGIC.to_le_bytes())
        .and_then(|bytes| bytes.get(size_of::<u32>()..))
        .filter(|bytes| !bytes.is_empty())
        .ok_or(CodecError::CorruptedDictionary)?;
    let (weights, consumed) = huffman::read_weights(remaining).map_err(corrupt)?;
    if weights.table_log > HUFFMAN_TABLE_CAPACITY_LOG {
        return Err(CodecError::CorruptedDictionary);
    }
    let huffman = huffman::DecodeTable::from_weights(&weights).map_err(corrupt)?;
    remaining = remaining
        .get(consumed..)
        .ok_or(CodecError::CorruptedDictionary)?;

    let mut read_table = |alphabet: SequenceAlphabet| {
        let (counts, consumed) =
            fse::read_ncount(remaining, alphabet.max_symbol(), alphabet.max_table_log())
                .map_err(corrupt)?;
        remaining = remaining
            .get(consumed..)
            .ok_or(CodecError::CorruptedDictionary)?;
        fse::DecodeTable::from_counts(&counts).map_err(corrupt)
    };
    let offset = read_table(SequenceAlphabet::Offset)?;
    let match_length = read_table(SequenceAlphabet::MatchLength)?;
    let literal_length = read_table(SequenceAlphabet::LiteralLength)?;

    let mut repeat_offsets = [0; REPEAT_OFFSET_COUNT];
    let offset_bytes = repeat_offsets.len() * size_of::<u32>();
    let (encoded, history) = remaining
        .split_at_checked(offset_bytes)
        .ok_or(CodecError::CorruptedDictionary)?;
    for (distance, bytes) in repeat_offsets.iter_mut().zip(encoded.chunks_exact(4)) {
        *distance = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if *distance == 0 || u64::from(*distance) > history.len() as u64 {
            return Err(CodecError::CorruptedDictionary);
        }
    }

    Ok((
        EntropyTables {
            sequences: Some(SequenceTables {
                literal_length,
                offset,
                match_length,
            }),
            huffman: Some(huffman),
            repeat_offsets,
        },
        dict.len() - history.len(),
    ))
}

/// Reads the advertised ID without validating the dictionary's entropy tables.
pub(crate) fn dictionary_id(dict: &[u8]) -> u32 {
    dict.strip_prefix(&DICTIONARY_MAGIC.to_le_bytes())
        .and_then(|bytes| bytes.first_chunk().copied())
        .map_or(0, u32::from_le_bytes)
}

const DDICT_HASHSET_MAX_LOAD_FACTOR_COUNT_MULT: usize = 4;
const DDICT_HASHSET_MAX_LOAD_FACTOR_SIZE_MULT: usize = 3;
const DDICT_HASHSET_TABLE_BASE_SIZE: usize = 64;
const DDICT_HASHSET_RESIZE_FACTOR: usize = 2;

#[derive(Clone, Debug)]
struct DDictHashSet {
    slots: Vec<Option<Arc<DecompressionDictionary>>>,
    count: usize,
}

impl DDictHashSet {
    fn new() -> Result<Self> {
        Self::with_table_size(DDICT_HASHSET_TABLE_BASE_SIZE)
    }

    fn with_table_size(size: usize) -> Result<Self> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(size)?;
        slots.resize_with(size, || None);
        Ok(Self { slots, count: 0 })
    }

    fn index(&self, id: u32) -> usize {
        xxh64(&id.to_ne_bytes(), 0) as usize & (self.slots.len() - 1)
    }

    fn emplace(&mut self, dictionary: Arc<DecompressionDictionary>) -> Result<()> {
        if self.count == self.slots.len() {
            return Err(CodecError::Generic);
        }
        let id = dictionary.id();
        let mask = self.slots.len() - 1;
        let mut index = self.index(id);
        loop {
            match &self.slots[index] {
                None => {
                    self.slots[index] = Some(dictionary);
                    self.count += 1;
                    return Ok(());
                }
                Some(existing) if existing.id() == id => {
                    self.slots[index] = Some(dictionary);
                    return Ok(());
                }
                Some(_) => index = (index + 1) & mask,
            }
        }
    }

    fn expand(&mut self) -> Result<()> {
        let size = self
            .slots
            .len()
            .checked_mul(DDICT_HASHSET_RESIZE_FACTOR)
            .ok_or(CodecError::AllocationFailed)?;
        let mut expanded = Self::with_table_size(size)?;
        for dictionary in self.slots.iter().flatten() {
            expanded.emplace(Arc::clone(dictionary))?;
        }
        *self = expanded;
        Ok(())
    }

    fn get(&self, id: u32) -> Option<&Arc<DecompressionDictionary>> {
        let mask = self.slots.len() - 1;
        let mut index = self.index(id);
        for _ in 0..self.slots.len() {
            let dictionary = self.slots[index].as_ref()?;
            // The reference treats a zero ID as the probe terminator.
            if dictionary.id() == id || dictionary.id() == 0 {
                return Some(dictionary);
            }
            index = (index + 1) & mask;
        }
        None
    }

    fn add(&mut self, dictionary: Arc<DecompressionDictionary>) -> Result<()> {
        // Integer division in the reference precedes the final multiplication.
        if self.count * DDICT_HASHSET_MAX_LOAD_FACTOR_COUNT_MULT / self.slots.len()
            * DDICT_HASHSET_MAX_LOAD_FACTOR_SIZE_MULT
            != 0
        {
            self.expand()?;
        }
        self.emplace(dictionary)
    }
}

#[derive(Clone, Debug, Default)]
enum DecodeStage {
    #[default]
    GetFrameHeaderSize,
    DecodeFrameHeader,
    DecodeBlockHeader,
    DecompressBlock,
    DecompressLastBlock,
    CheckChecksum,
    DecodeSkippableHeader,
    SkipFrame,
}

#[derive(Clone, Copy, Debug, Default)]
enum StreamStage {
    #[default]
    Init,
    LoadHeader,
    Read,
    Load,
    Flush,
}

#[derive(Clone, Debug, Default)]
enum DictionaryUse {
    #[default]
    None,
    Persistent(Arc<DecompressionDictionary>),
    Once(Arc<DecompressionDictionary>),
}

#[derive(Clone, Debug)]
enum HistoryBuffer {
    Output(Arc<()>),
    Dictionary(Arc<[u8]>),
}

#[derive(Clone, Debug)]
struct HistorySegment {
    buffer: HistoryBuffer,
    bytes: Range<usize>,
}

impl HistorySegment {
    fn dictionary_bytes(&self) -> Option<&[u8]> {
        match &self.buffer {
            HistoryBuffer::Dictionary(bytes) => Some(&bytes[self.bytes.clone()]),
            HistoryBuffer::Output(_) => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct History {
    prefix: Option<HistorySegment>,
    external: Option<HistorySegment>,
}

impl History {
    /// Retains only the immediately preceding prefix when a new segment starts.
    fn check_continuity(&mut self, buffer_id: &Arc<()>, start: usize, capacity: usize) {
        if capacity == 0
            || self.prefix.as_ref().is_some_and(|prefix| {
                matches!(&prefix.buffer, HistoryBuffer::Output(id) if Arc::ptr_eq(id, buffer_id))
                    && prefix.bytes.end == start
            })
        {
            return;
        }
        self.external = self.prefix.replace(HistorySegment {
            buffer: HistoryBuffer::Output(Arc::clone(buffer_id)),
            bytes: start..start,
        });
    }

    fn ref_dict_content(&mut self, dictionary: Arc<[u8]>, start: usize) {
        let bytes = start..dictionary.len();
        self.external = self.prefix.replace(HistorySegment {
            buffer: HistoryBuffer::Dictionary(dictionary),
            bytes,
        });
    }
}

#[derive(Clone, Debug, Default)]
struct FrameState {
    entropy: EntropyTables,
    history: History,
    dictionary_id: u32,
    stage: DecodeStage,
    expected: usize,
    header: Option<FrameHeader>,
    header_size: usize,
    compressed_size: u64,
    decoded_size: u64,
    block_type: Option<BlockType>,
    rle_size: usize,
    checksum: Option<Xxh64>,
    // Scalar decoding uses one owned literal buffer instead of an output-tail
    // or split allocation. The block decoder bounds it by the block limit.
    literals: Vec<u8>,
}

impl FrameState {
    fn begin(&mut self, format: FrameFormat) {
        let mut literals = std::mem::take(&mut self.literals);
        literals.clear();
        *self = Self {
            expected: starting_input_length(format),
            literals,
            ..Self::default()
        };
    }

    fn insert_dictionary(&mut self, dictionary: Arc<[u8]>) -> Result<()> {
        let history_start =
            if dictionary.len() >= 8 && dictionary.starts_with(&DICTIONARY_MAGIC.to_le_bytes()) {
                self.dictionary_id = dictionary_id(&dictionary);
                let (entropy, history_start) = load_decompression_entropy(&dictionary)?;
                self.entropy = entropy;
                history_start
            } else {
                0
            };
        self.history.ref_dict_content(dictionary, history_start);
        Ok(())
    }
}

#[derive(Debug, Default)]
struct StreamState {
    stage: StreamStage,
    input: Vec<u8>,
    output: Vec<u8>,
    pending_output: Range<usize>,
    header: [u8; MAX_FRAME_HEADER_SIZE],
    header_loaded: usize,
    expected_output: Option<StableOutputCursor>,
    hostage_byte: bool,
    no_forward_progress: usize,
    oversized_duration: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    Standard,
    Skippable { variant: u8 },
    Legacy(LegacyVersion),
}

const SKIPPABLE_HEADER_SIZE: usize = FRAME_MAGIC_SIZE + size_of::<u32>();

fn skippable_variant(magic: u32) -> Option<u8> {
    (magic & SKIPPABLE_MAGIC_MASK == SKIPPABLE_MAGIC_START)
        .then_some((magic & !SKIPPABLE_MAGIC_MASK) as u8)
}

/// Recognizes the four-byte magic only. A shorter or unknown prefix returns `None`.
pub fn identify_frame(src: &[u8]) -> Option<FrameKind> {
    let magic = u32::from_le_bytes(*src.first_chunk()?);
    if magic == FRAME_MAGIC {
        Some(FrameKind::Standard)
    } else if let Some(variant) = skippable_variant(magic) {
        Some(FrameKind::Skippable { variant })
    } else {
        zstd_legacy::detect_version(src).map(FrameKind::Legacy)
    }
}

pub fn is_skippable_frame(src: &[u8]) -> bool {
    matches!(identify_frame(src), Some(FrameKind::Skippable { .. }))
}

fn starting_input_length(format: FrameFormat) -> usize {
    match format {
        FrameFormat::Standard => FRAME_MAGIC_SIZE + 1,
        FrameFormat::Magicless => 1,
    }
}

fn frame_header_size_internal(src: &[u8], format: FrameFormat) -> Result<usize> {
    let prefix_size = starting_input_length(format);
    let descriptor = *src
        .get(prefix_size - 1)
        .ok_or(CodecError::WrongSourceSize)?;
    let single_segment = descriptor & 0x20 != 0;
    let content_code = usize::from(descriptor >> 6);
    Ok(prefix_size
        + usize::from(!single_segment)
        + DICTIONARY_ID_FIELD_SIZES[usize::from(descriptor & 3)]
        + FRAME_CONTENT_SIZE_FIELD_SIZES[content_code]
        + usize::from(single_segment && content_code == 0))
}

/// Computes the standard header width from its descriptor, without probing the magic.
pub fn frame_header_size(src: &[u8]) -> Result<usize> {
    frame_header_size_internal(src, FrameFormat::Standard)
}

/// Probes a modern or skippable header. NeedMore is a total input size, not a delta.
pub fn probe_header(src: &[u8], format: FrameFormat) -> Result<HeaderProbe> {
    let prefix_size = starting_input_length(format);
    if src.len() < prefix_size {
        if format == FrameFormat::Standard && !FRAME_MAGIC.to_le_bytes().starts_with(src) {
            let mut magic = SKIPPABLE_MAGIC_START.to_le_bytes();
            magic[..src.len()].copy_from_slice(src);
            if skippable_variant(u32::from_le_bytes(magic)).is_none() {
                return Err(CodecError::UnknownPrefix);
            }
        }
        return Ok(HeaderProbe::NeedMore {
            required: prefix_size,
        });
    }

    if format == FrameFormat::Standard {
        let mut reader = ByteReader::new(src);
        let magic = u32::from_le_bytes(reader.read_array()?);
        if magic != FRAME_MAGIC {
            let variant = skippable_variant(magic).ok_or(CodecError::UnknownPrefix)?;
            if src.len() < SKIPPABLE_HEADER_SIZE {
                return Ok(HeaderProbe::NeedMore {
                    required: SKIPPABLE_HEADER_SIZE,
                });
            }
            return Ok(HeaderProbe::Complete(FrameHeader::Skippable {
                variant,
                payload_size: u32::from_le_bytes(reader.read_array()?),
            }));
        }
    }

    let header_size = frame_header_size_internal(src, format)?;
    if src.len() < header_size {
        return Ok(HeaderProbe::NeedMore {
            required: header_size,
        });
    }

    let descriptor = src[prefix_size - 1];
    if descriptor & 0x08 != 0 {
        return Err(CodecError::UnsupportedFrameParameter);
    }
    let mut fields = ByteReader::new(&src[prefix_size..header_size]);
    let single_segment = descriptor & 0x20 != 0;
    let window_size = if single_segment {
        None
    } else {
        let [window] = fields.read_array()?;
        let window_log = (window >> 3) + MIN_WINDOW_LOG;
        if i32::from(window_log) > MAX_WINDOW_LOG {
            return Err(CodecError::WindowTooLarge);
        }
        let base = 1u64 << window_log;
        Some(base + (base >> 3) * u64::from(window & 7))
    };

    let dictionary_id = match descriptor & 3 {
        0 => 0,
        1 => u32::from(u8::from_le_bytes(fields.read_array()?)),
        2 => u32::from(u16::from_le_bytes(fields.read_array()?)),
        _ => u32::from_le_bytes(fields.read_array()?),
    };
    let content_size = match descriptor >> 6 {
        0 if single_segment => Some(u64::from(u8::from_le_bytes(fields.read_array()?))),
        0 => None,
        1 => Some(256 + u64::from(u16::from_le_bytes(fields.read_array()?))),
        2 => Some(u64::from(u32::from_le_bytes(fields.read_array()?))),
        _ => Some(u64::from_le_bytes(fields.read_array()?)),
    };
    let window_size = window_size
        .or(content_size)
        .ok_or(CodecError::CorruptionDetected)?;

    Ok(HeaderProbe::Complete(FrameHeader::Standard {
        // The reference also treats the all-ones value as unknown when it is on the wire.
        content_size: content_size.filter(|&size| size != u64::MAX),
        window_size,
        block_size_max: window_size.min(MAX_BLOCK_SIZE as u64) as usize,
        header_size,
        dictionary_id,
        checksum: descriptor & 4 != 0,
    }))
}

pub fn block_header(_src: &[u8]) -> Result<BlockHeader> {
    todo!()
}

/// Inspects the first frame; a skippable frame produces `Some(0)`.
pub fn frame_content_size(src: &[u8]) -> Result<Option<u64>> {
    let size = if zstd_legacy::detect_version(src).is_some() {
        // The size-only legacy API maps incomplete or invalid headers and zero to unknown.
        match zstd_legacy::frame_content_size(src) {
            Ok(size) => size.filter(|&size| size != 0 && size != u64::MAX),
            Err(
                CodecError::WrongSourceSize
                | CodecError::UnknownPrefix
                | CodecError::UnsupportedFrameParameter
                | CodecError::WindowTooLarge,
            ) => None,
            Err(error) => return Err(error),
        }
    } else {
        match probe_header(src, FrameFormat::Standard)? {
            HeaderProbe::Complete(FrameHeader::Standard { content_size, .. }) => content_size,
            HeaderProbe::Complete(FrameHeader::Skippable { .. }) => Some(0),
            HeaderProbe::NeedMore { .. } => return Err(CodecError::WrongSourceSize),
        }
    };
    if size == Some(u64::MAX - 1) {
        return Err(CodecError::WrongSourceSize);
    }
    Ok(size)
}

#[derive(Debug)]
struct FrameSizeInfo {
    compressed_size: usize,
    decompressed_bound: u64,
    block_count: usize,
}

fn frame_size_info(src: &[u8], format: FrameFormat) -> Result<FrameSizeInfo> {
    if format == FrameFormat::Standard && zstd_legacy::detect_version(src).is_some() {
        let legacy = zstd_legacy::frame_size_info(src)?;
        return Ok(FrameSizeInfo {
            compressed_size: legacy.compressed_size,
            decompressed_bound: legacy.decompressed_bound,
            block_count: legacy.block_count,
        });
    }

    let (header_size, content_size, block_size_max, checksum) = match probe_header(src, format)? {
        HeaderProbe::NeedMore { .. } => return Err(CodecError::WrongSourceSize),
        HeaderProbe::Complete(FrameHeader::Skippable { .. }) => {
            return Ok(FrameSizeInfo {
                compressed_size: skippable_frame_size(src)?,
                decompressed_bound: 0,
                block_count: 0,
            });
        }
        HeaderProbe::Complete(FrameHeader::Standard {
            header_size,
            content_size,
            block_size_max,
            checksum,
            ..
        }) => (header_size, content_size, block_size_max, checksum),
    };

    let mut remaining = &src[header_size..];
    let mut block_count = 0;
    loop {
        let (header, payload_size) = block::compressed_block_size(remaining)?;
        remaining = remaining
            .get(BLOCK_HEADER_SIZE + payload_size..)
            .ok_or(CodecError::WrongSourceSize)?;
        block_count += 1;
        if header.last {
            break;
        }
    }
    if checksum {
        remaining = remaining
            .get(FRAME_CHECKSUM_SIZE..)
            .ok_or(CodecError::WrongSourceSize)?;
    }

    Ok(FrameSizeInfo {
        compressed_size: src.len() - remaining.len(),
        decompressed_bound: content_size
            .unwrap_or_else(|| (block_count as u64).wrapping_mul(block_size_max as u64)),
        block_count,
    })
}

fn frame_compressed_size_advanced(src: &[u8], format: FrameFormat) -> Result<usize> {
    Ok(frame_size_info(src, format)?.compressed_size)
}

/// Scans the first complete frame, including any trailer. Trailing input is allowed.
pub fn frame_compressed_size(src: &[u8]) -> Result<usize> {
    frame_compressed_size_advanced(src, FrameFormat::Standard)
}

/// Total declared size of a series of frames; `None` if a size is unknown.
pub fn decompressed_size(_src: &[u8]) -> Result<Option<u64>> {
    todo!()
}

/// Bound across frames, even when their headers omit the exact output length.
pub fn decompress_bound(_src: &[u8]) -> Result<u64> {
    todo!()
}

/// Returns the variant and a borrowed payload of the first complete skippable frame.
pub fn read_skippable_frame(src: &[u8]) -> Result<(u8, &[u8])> {
    if src.len() < SKIPPABLE_HEADER_SIZE {
        return Err(CodecError::WrongSourceSize);
    }
    let magic = u32::from_le_bytes(ByteReader::new(src).read_array()?);
    let variant = skippable_variant(magic).ok_or(CodecError::UnsupportedFrameParameter)?;
    let size = skippable_frame_size(src).map_err(|error| match error {
        CodecError::UnsupportedFrameParameter => CodecError::WrongSourceSize,
        error => error,
    })?;
    Ok((variant, &src[SKIPPABLE_HEADER_SIZE..size]))
}

fn skippable_frame_size(src: &[u8]) -> Result<usize> {
    let length = src
        .get(FRAME_MAGIC_SIZE..)
        .ok_or(CodecError::WrongSourceSize)?;
    let payload_size = u32::from_le_bytes(ByteReader::new(length).read_array()?);
    let size = payload_size
        .checked_add(SKIPPABLE_HEADER_SIZE as u32)
        .ok_or(CodecError::UnsupportedFrameParameter)? as usize;
    if size > src.len() {
        return Err(CodecError::WrongSourceSize);
    }
    Ok(size)
}

/// Decodes the entire span of complete frames, returning the total bytes written.
pub fn decompress(_src: &[u8], _dst: &mut [u8]) -> Result<usize> {
    todo!()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecoderOptions {
    pub format: FrameFormat,
    /// Byte ceiling for streaming history. `None` selects the library limit.
    pub max_window_size: Option<usize>,
    /// Verify a checksum when present. Its trailer is consumed even if disabled.
    pub verify_checksum: bool,
    pub multiple_dictionaries: bool,
}

impl Default for DecoderOptions {
    fn default() -> Self {
        Self {
            format: FrameFormat::Standard,
            max_window_size: None,
            verify_checksum: true,
            multiple_dictionaries: false,
        }
    }
}

const DEFAULT_WINDOW_LOG_LIMIT: i32 = 27;
const DEFAULT_WINDOW_SIZE_LIMIT: usize = (1 << DEFAULT_WINDOW_LOG_LIMIT) + 1;
const NO_FORWARD_PROGRESS_MAX: usize = 16;
const MAX_WINDOW_LOG: i32 = if usize::BITS == 32 { 30 } else { 31 };
const MIN_MAX_BLOCK_SIZE: i32 = 1024;
const WILDCOPY_OVERLENGTH: u64 = 32;
const OVERSIZED_FACTOR: usize = 3;
const MAX_OVERSIZED_DURATION: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecoderParameter {
    WindowLogMax,
    Format,
    StableOutput,
    IgnoreChecksum,
    MultipleDictionaries,
    DisableHuffmanAssembly,
    MaxBlockSize,
}

pub fn parameter_bounds(parameter: DecoderParameter) -> std::ops::RangeInclusive<i32> {
    match parameter {
        DecoderParameter::WindowLogMax => i32::from(MIN_WINDOW_LOG)..=MAX_WINDOW_LOG,
        DecoderParameter::MaxBlockSize => MIN_MAX_BLOCK_SIZE..=MAX_BLOCK_SIZE as i32,
        DecoderParameter::Format
        | DecoderParameter::StableOutput
        | DecoderParameter::IgnoreChecksum
        | DecoderParameter::MultipleDictionaries
        | DecoderParameter::DisableHuffmanAssembly => 0..=1,
    }
}

fn parameter_within_bounds(parameter: DecoderParameter, value: i32) -> bool {
    parameter_bounds(parameter).contains(&value)
}

fn check_decoder_bounds(parameter: DecoderParameter, value: i32) -> Result<()> {
    if parameter_within_bounds(parameter, value) {
        Ok(())
    } else {
        Err(CodecError::ParameterOutOfBounds)
    }
}

#[derive(Debug, Default)]
struct AdditionalDecoderParameters {
    stable_output: bool,
    disable_huffman_assembly: bool,
    max_block_size: Option<usize>,
}

#[derive(Debug)]
struct StableOutputCursor {
    // The stable output owner supplies an identity without retaining a caller's slice.
    buffer_id: Arc<()>,
    position: usize,
    size: usize,
}

#[derive(Debug)]
pub struct Decoder {
    options: DecoderOptions,
    additional_parameters: AdditionalDecoderParameters,
    // Streaming input and output bytes available after the decoder context.
    fixed_workspace: Option<usize>,
    stream_active: bool,
    _legacy: Option<zstd_legacy::LegacyDecoder>,
    frame: FrameState,
    stream: StreamState,
    dictionary: DictionaryUse,
    local_dictionary: Option<Arc<DecompressionDictionary>>,
    dictionaries: Option<DDictHashSet>,
}

impl Decoder {
    const fn uses_bmi2(&self) -> bool {
        false
    }

    fn check_stream_workspace(&self, needed_input: usize, needed_output: usize) -> Result<()> {
        let Some(budget) = self.fixed_workspace else {
            return Ok(());
        };
        match needed_input.checked_add(needed_output) {
            Some(needed) if needed <= budget => Ok(()),
            _ => Err(CodecError::AllocationFailed),
        }
    }

    pub fn new(options: DecoderOptions) -> Result<Self> {
        Self::create(options, None)
    }

    /// Bounds streaming buffer storage after accounting for the decoder itself.
    pub fn with_workspace_limit(options: DecoderOptions, workspace_size: usize) -> Result<Self> {
        let buffer_budget = workspace_size
            .checked_sub(Self::estimate_size())
            .ok_or(CodecError::WorkspaceTooSmall)?;
        Self::create(options, Some(buffer_budget))
    }

    fn create(options: DecoderOptions, fixed_workspace: Option<usize>) -> Result<Self> {
        let mut decoder = Self {
            options: DecoderOptions::default(),
            additional_parameters: AdditionalDecoderParameters::default(),
            fixed_workspace,
            stream_active: false,
            _legacy: None,
            frame: FrameState::default(),
            stream: StreamState::default(),
            dictionary: DictionaryUse::None,
            local_dictionary: None,
            dictionaries: None,
        };
        decoder.set_options(options)?;
        decoder.frame.begin(options.format);
        Ok(decoder)
    }

    pub const fn estimate_size() -> usize {
        size_of::<Self>()
    }

    /// Counts the context, its local dictionary and the buffers it owns.
    pub fn memory_size(&self) -> usize {
        Self::estimate_size()
            + self
                .local_dictionary
                .as_deref()
                .map_or(0, DecompressionDictionary::memory_size)
            + self.stream.input.capacity()
            + self.stream.output.capacity()
            + self.frame.literals.capacity()
    }

    fn reset_parameters(&mut self) {
        self.options = DecoderOptions::default();
        self.additional_parameters = AdditionalDecoderParameters::default();
    }

    fn clear_dictionary(&mut self) {
        self.dictionary = DictionaryUse::None;
        self.local_dictionary = None;
    }

    fn select_frame_ddict(&mut self, id: u32) {
        if !self.options.multiple_dictionaries || matches!(self.dictionary, DictionaryUse::None) {
            return;
        }
        if let Some(selected) = self
            .dictionaries
            .as_ref()
            .and_then(|dictionaries| dictionaries.get(id))
            .map(Arc::clone)
        {
            self.clear_dictionary();
            self.frame.dictionary_id = id;
            self.dictionary = DictionaryUse::Persistent(selected);
        }
    }

    /// Copies prepared frame and dictionary state from an idle decoder.
    ///
    /// Replaces the destination's session while keeping its workspace, streaming
    /// buffers, window limit, and output mode. Returns [`CodecError::WrongStage`]
    /// if the source is streaming, or [`CodecError::UnsupportedParameter`] if
    /// the source uses multiple dictionaries and the destination has a fixed
    /// workspace.
    pub fn copy_context_state_from(&mut self, source: &Self) -> Result<()> {
        if source.stream_active {
            return Err(CodecError::WrongStage);
        }
        if self.fixed_workspace.is_some() && source.options.multiple_dictionaries {
            return Err(CodecError::UnsupportedParameter);
        }
        self.options = DecoderOptions {
            max_window_size: self.options.max_window_size,
            ..source.options
        };
        self.frame.literals.clear();
        self.frame = FrameState {
            literals: std::mem::take(&mut self.frame.literals),
            ..source.frame.clone()
        };
        self.additional_parameters.disable_huffman_assembly =
            source.additional_parameters.disable_huffman_assembly;
        self.additional_parameters.max_block_size = source.additional_parameters.max_block_size;
        self.stream = StreamState {
            stage: source.stream.stage,
            input: std::mem::take(&mut self.stream.input),
            output: std::mem::take(&mut self.stream.output),
            oversized_duration: self.stream.oversized_duration,
            ..StreamState::default()
        };
        self.stream_active = false;
        self.dictionary.clone_from(&source.dictionary);
        self.local_dictionary.clone_from(&source.local_dictionary);
        self.dictionaries.clone_from(&source.dictionaries);
        Ok(())
    }

    pub fn options(&self) -> &DecoderOptions {
        &self.options
    }

    pub fn set_options(&mut self, options: DecoderOptions) -> Result<()> {
        if self.stream_active {
            return Err(CodecError::WrongStage);
        }
        let min_window = 1usize << MIN_WINDOW_LOG;
        let max_window = 1usize << MAX_WINDOW_LOG;
        if options
            .max_window_size
            .is_some_and(|size| !(min_window..=max_window).contains(&size))
        {
            return Err(CodecError::ParameterOutOfBounds);
        }
        if self.fixed_workspace.is_some() && options.multiple_dictionaries {
            return Err(CodecError::UnsupportedParameter);
        }
        self.options = options;
        Ok(())
    }

    /// Sets the maximum streaming window in bytes, without rounding to a power of two.
    pub fn set_max_window_size(&mut self, max_window_size: usize) -> Result<()> {
        self.set_options(DecoderOptions {
            max_window_size: Some(max_window_size),
            ..self.options
        })
    }

    pub fn set_format(&mut self, format: FrameFormat) -> Result<()> {
        let value = match format {
            FrameFormat::Standard => 0,
            FrameFormat::Magicless => 1,
        };
        self.set_parameter(DecoderParameter::Format, value)
    }

    pub fn get_parameter(&self, parameter: DecoderParameter) -> i32 {
        match parameter {
            DecoderParameter::WindowLogMax => self
                .options
                .max_window_size
                .unwrap_or(DEFAULT_WINDOW_SIZE_LIMIT)
                .ilog2() as i32,
            DecoderParameter::Format => i32::from(self.options.format == FrameFormat::Magicless),
            DecoderParameter::StableOutput => i32::from(self.additional_parameters.stable_output),
            DecoderParameter::IgnoreChecksum => i32::from(!self.options.verify_checksum),
            DecoderParameter::MultipleDictionaries => i32::from(self.options.multiple_dictionaries),
            DecoderParameter::DisableHuffmanAssembly => {
                i32::from(self.additional_parameters.disable_huffman_assembly)
            }
            DecoderParameter::MaxBlockSize => {
                self.additional_parameters.max_block_size.unwrap_or(0) as i32
            }
        }
    }

    pub fn set_parameter(&mut self, parameter: DecoderParameter, value: i32) -> Result<()> {
        if self.stream_active {
            return Err(CodecError::WrongStage);
        }
        let value = match (parameter, value) {
            (DecoderParameter::WindowLogMax, 0) => DEFAULT_WINDOW_LOG_LIMIT,
            (DecoderParameter::MaxBlockSize, 0) => {
                self.additional_parameters.max_block_size = None;
                return Ok(());
            }
            _ => value,
        };
        check_decoder_bounds(parameter, value)?;
        match parameter {
            DecoderParameter::WindowLogMax => self.options.max_window_size = Some(1 << value),
            DecoderParameter::Format => {
                self.options.format = if value == 0 {
                    FrameFormat::Standard
                } else {
                    FrameFormat::Magicless
                };
            }
            DecoderParameter::StableOutput => self.additional_parameters.stable_output = value != 0,
            DecoderParameter::IgnoreChecksum => self.options.verify_checksum = value == 0,
            DecoderParameter::MultipleDictionaries => {
                if self.fixed_workspace.is_some() {
                    return Err(CodecError::UnsupportedParameter);
                }
                self.options.multiple_dictionaries = value != 0;
            }
            DecoderParameter::DisableHuffmanAssembly => {
                self.additional_parameters.disable_huffman_assembly = value != 0;
            }
            DecoderParameter::MaxBlockSize => {
                self.additional_parameters.max_block_size = Some(value as usize);
            }
        }
        Ok(())
    }

    fn check_out_buffer(
        &self,
        expected: &StableOutputCursor,
        output: &StableOutputCursor,
    ) -> Result<()> {
        if !self.additional_parameters.stable_output || !self.stream_active {
            return Ok(());
        }
        if Arc::ptr_eq(&expected.buffer_id, &output.buffer_id)
            && expected.position == output.position
            && expected.size == output.size
        {
            Ok(())
        } else {
            Err(CodecError::WrongDestinationBuffer)
        }
    }

    /// Reset the session before reusing a decoder after a streaming error.
    pub fn reset(&mut self, _directive: ResetDirective) -> Result<()> {
        todo!()
    }

    pub fn load_dictionary(
        &mut self,
        _bytes: Arc<[u8]>,
        _kind: DictionaryContentType,
    ) -> Result<()> {
        todo!()
    }

    /// `None` detaches. In multiple-dictionary mode, register or replace by ID.
    pub fn set_dictionary(
        &mut self,
        _dictionary: Option<Arc<DecompressionDictionary>>,
    ) -> Result<()> {
        todo!()
    }

    /// Installs a one-frame prefix in place of a persistent dictionary.
    pub fn set_prefix(&mut self, _bytes: Arc<[u8]>, _kind: DictionaryContentType) -> Result<()> {
        todo!()
    }

    pub fn decompress(&mut self, _src: &[u8], _dst: &mut [u8]) -> Result<usize> {
        todo!()
    }

    /// Stops at one fully drained frame. Pass unread bytes to the next call;
    /// FrameFinished is not end-of-input. Skippable frames produce no output.
    pub fn decode_step(
        &mut self,
        _src: &[u8],
        _dst: &mut [u8],
    ) -> Result<StreamProgress<DecodeStatus>> {
        todo!()
    }
}

fn decoding_buffer_size_internal(
    window_size: u64,
    frame_content_size: Option<u64>,
    max_block_size: usize,
) -> Result<usize> {
    let block_size = window_size
        .min(MAX_BLOCK_SIZE as u64)
        .min(max_block_size as u64);
    // Preserve the reference sizing allowance for a wrapped write and split literals.
    let ring_size = window_size.wrapping_add(2 * block_size + 2 * WILDCOPY_OVERLENGTH);
    let needed = frame_content_size.map_or(ring_size, |size| size.min(ring_size));
    usize::try_from(needed).map_err(|_| CodecError::WindowTooLarge)
}

/// Minimum buffered output capacity at the supplied window and frame content size.
pub fn decoding_buffer_size_min(
    window_size: u64,
    frame_content_size: Option<u64>,
) -> Result<usize> {
    decoding_buffer_size_internal(window_size, frame_content_size, MAX_BLOCK_SIZE)
}

fn is_overflow(
    (input_size, output_size): (usize, usize),
    (needed_input, needed_output): (usize, usize),
) -> bool {
    input_size.wrapping_add(output_size)
        >= needed_input
            .wrapping_add(needed_output)
            .wrapping_mul(OVERSIZED_FACTOR)
}

fn update_oversized_duration(
    duration: &mut usize,
    current: (usize, usize),
    needed: (usize, usize),
) {
    *duration = if is_overflow(current, needed) {
        duration.wrapping_add(1)
    } else {
        0
    };
}

fn is_oversized_too_long(duration: usize) -> bool {
    duration >= MAX_OVERSIZED_DURATION
}

#[cfg(test)]
mod decompress_internal_tests {
    use super::*;
    use crate::dictionary;

    #[test]
    fn dictionary_id_needs_only_a_complete_magic_and_id() {
        let id = 0x7856_3412u32;
        let mut header = [0; 8];
        header[..4].copy_from_slice(&DICTIONARY_MAGIC.to_le_bytes());
        header[4..].copy_from_slice(&id.to_le_bytes());

        assert_eq!(dictionary::id(&header), id);
        for size in 0..header.len() {
            assert_eq!(dictionary::id(&header[..size]), 0);
        }
        header[0] ^= 1;
        assert_eq!(dictionary::id(&header), 0);
    }

    #[test]
    fn sequence_values_preserve_repeat_offset_and_length_boundaries() {
        assert_eq!(sequence_value(SequenceAlphabet::Offset, 1), Ok((1, 1)));
        assert_eq!(sequence_value(SequenceAlphabet::Offset, 2), Ok((1, 2)));
        assert_eq!(
            sequence_value(SequenceAlphabet::LiteralLength, 25),
            Ok((64, 6))
        );
        assert_eq!(
            sequence_value(SequenceAlphabet::MatchLength, 52),
            Ok((0x10003, 16))
        );
        assert_eq!(
            sequence_value(SequenceAlphabet::Offset, 32),
            Err(CodecError::MaxSymbolValueTooLarge)
        );
    }

    fn formatted_dictionary(id: u32) -> (Vec<u8>, usize) {
        let mut dict = DICTIONARY_MAGIC.to_le_bytes().to_vec();
        dict.extend_from_slice(&id.to_le_bytes());
        dict.extend_from_slice(&[128, 0x10]); // Two one-bit Huffman codes.
        for log in [5, 9, 5] {
            let counts = fse::NormalizedCounts {
                table_log: log,
                counts: vec![1 << (log - 1); 2],
            };
            let mut header = [0; 16];
            let len = fse::write_ncount(&counts, &mut header).unwrap();
            dict.extend_from_slice(&header[..len]);
        }
        for distance in [1u32, 4, 8] {
            dict.extend_from_slice(&distance.to_le_bytes());
        }
        let header_size = dict.len();
        dict.extend_from_slice(b"abcdefgh");
        (dict, header_size)
    }

    #[test]
    fn formatted_dictionary_reads_tables_in_wire_order_and_checks_history_distances() {
        let (mut dict, header_size) = formatted_dictionary(123);

        let (tables, consumed) = load_decompression_entropy(&dict).unwrap();
        assert!(tables.huffman.is_some() && tables.sequences.is_some());
        assert_eq!(tables.repeat_offsets, [1, 4, 8]);
        assert_eq!(consumed, header_size);
        assert!(matches!(
            load_decompression_entropy(&dict[..dict.len() - 1]),
            Err(CodecError::CorruptedDictionary)
        ));
        for end in 0..header_size {
            assert!(
                matches!(
                    load_decompression_entropy(&dict[..end]),
                    Err(CodecError::CorruptedDictionary)
                ),
                "dictionary prefix length {end}"
            );
        }
        dict[header_size - 3 * size_of::<u32>()] = 0;
        assert!(matches!(
            load_decompression_entropy(&dict),
            Err(CodecError::CorruptedDictionary)
        ));
    }

    #[test]
    fn direct_dictionary_insertion_seeds_the_frame_and_references_only_history() {
        let mut frame = FrameState::default();
        frame.begin(FrameFormat::Standard);
        frame.insert_dictionary(Arc::from(&b"abc"[..])).unwrap();
        assert_eq!(
            frame.history.prefix.as_ref().unwrap().dictionary_bytes(),
            Some(&b"abc"[..])
        );
        assert!(frame.entropy.huffman.is_none());

        let (formatted, header_size) = formatted_dictionary(123);
        frame
            .insert_dictionary(Arc::from(formatted.as_slice()))
            .unwrap();
        assert_eq!(frame.dictionary_id, 123);
        assert!(frame.entropy.huffman.is_some() && frame.entropy.sequences.is_some());
        assert_eq!(
            frame.history.prefix.as_ref().unwrap().dictionary_bytes(),
            Some(&formatted[header_size..])
        );
        assert_eq!(
            frame.history.external.as_ref().unwrap().dictionary_bytes(),
            Some(&b"abc"[..])
        );
        assert_eq!(
            frame.insert_dictionary(Arc::from(&formatted[..8])),
            Err(CodecError::CorruptedDictionary)
        );

        frame.compressed_size = 10;
        frame.decoded_size = 20;
        frame.begin(FrameFormat::Magicless);
        assert_eq!(frame.expected, 1);
        assert_eq!(
            (
                frame.compressed_size,
                frame.decoded_size,
                frame.dictionary_id
            ),
            (0, 0, 0)
        );
        assert!(frame.history.prefix.is_none() && frame.history.external.is_none());
        assert!(frame.entropy.huffman.is_none() && frame.entropy.sequences.is_none());
        assert_eq!(frame.entropy.repeat_offsets, INITIAL_REPEAT_OFFSETS);
    }

    #[test]
    fn dictionary_lookup_rehashes_collisions_and_selects_replacements() {
        let mut table = DDictHashSet::new().unwrap();
        let ids: Vec<_> = (1..=4096)
            .filter(|&id| table.index(id) == table.slots.len() - 1)
            .take(17)
            .collect();
        let prepare = |id| {
            let (bytes, _) = formatted_dictionary(id);
            Arc::new(
                DecompressionDictionary::new(bytes.into(), DictionaryContentType::Full).unwrap(),
            )
        };
        let first = prepare(ids[0]);
        table.add(Arc::clone(&first)).unwrap();
        for &id in &ids[1..16] {
            table.add(prepare(id)).unwrap();
        }
        assert_eq!(table.slots[0].as_ref().unwrap().id(), ids[1]);
        let replacement = prepare(ids[0]);
        table.add(Arc::clone(&replacement)).unwrap();
        assert_eq!(table.slots.len(), DDICT_HASHSET_TABLE_BASE_SIZE * 2);
        assert_eq!(table.count, 16);
        table.add(prepare(ids[16])).unwrap();
        for id in ids {
            assert_eq!(table.get(id).unwrap().id(), id);
        }
        assert!(table
            .get(first.id())
            .is_some_and(|dict| Arc::ptr_eq(dict, &replacement)));

        let mut decoder = Decoder::new(DecoderOptions {
            multiple_dictionaries: true,
            ..DecoderOptions::default()
        })
        .unwrap();
        decoder.dictionaries = Some(table);
        decoder.select_frame_ddict(first.id());
        assert!(matches!(decoder.dictionary, DictionaryUse::None));
        decoder.dictionary = DictionaryUse::Persistent(Arc::clone(&first));
        decoder.select_frame_ddict(u32::MAX);
        assert!(
            matches!(&decoder.dictionary, DictionaryUse::Persistent(dict) if Arc::ptr_eq(dict, &first))
        );
        decoder.select_frame_ddict(first.id());
        assert!(
            matches!(&decoder.dictionary, DictionaryUse::Persistent(dict) if Arc::ptr_eq(dict, &replacement))
        );
    }

    #[test]
    fn full_dictionary_table_rejects_emplacement_without_changing_existing_entries() {
        let prepare = |id| {
            let (bytes, _) = formatted_dictionary(id);
            Arc::new(
                DecompressionDictionary::new(bytes.into(), DictionaryContentType::Full).unwrap(),
            )
        };
        let mut table = DDictHashSet::with_table_size(1).unwrap();
        let original = prepare(123);
        table.emplace(Arc::clone(&original)).unwrap();

        assert_eq!(table.emplace(prepare(456)), Err(CodecError::Generic));
        assert_eq!(table.emplace(prepare(123)), Err(CodecError::Generic));
        assert!(table.get(456).is_none());
        assert!(Arc::ptr_eq(table.get(123).unwrap(), &original));
    }

    #[test]
    fn header_probe_reports_total_requirements_and_decodes_descriptor_fields() {
        let mut header = FRAME_MAGIC.to_le_bytes().to_vec();
        header.extend_from_slice(&[0x67, 0x12, 0x34, 0x56, 0x78, 0x02, 0x01]);
        assert_eq!(frame_header_size(&header[..5]), Ok(11));
        for end in 0..11 {
            assert_eq!(
                probe_header(&header[..end], FrameFormat::Standard),
                Ok(HeaderProbe::NeedMore {
                    required: if end < 5 { 5 } else { 11 }
                })
            );
        }
        let parsed = |header_size| {
            Ok(HeaderProbe::Complete(FrameHeader::Standard {
                content_size: Some(514),
                window_size: 514,
                block_size_max: 514,
                header_size,
                dictionary_id: 0x7856_3412,
                checksum: true,
            }))
        };
        assert_eq!(probe_header(&header, FrameFormat::Standard), parsed(11));
        assert_eq!(
            probe_header(&header[4..], FrameFormat::Magicless),
            parsed(7)
        );
        assert_eq!(
            probe_header(&[0x08, 0], FrameFormat::Magicless),
            Err(CodecError::UnsupportedFrameParameter)
        );
        assert_eq!(
            probe_header(&[0, 0xF8], FrameFormat::Magicless),
            Err(CodecError::WindowTooLarge)
        );
        assert_eq!(
            probe_header(b"x", FrameFormat::Standard),
            Err(CodecError::UnknownPrefix)
        );
    }

    #[test]
    fn frame_extent_skips_rle_payloads_and_checks_trailer_presence() {
        let frame = [
            0x28, 0xB5, 0x2F, 0xFD, 4, 1, // Unknown size, 1,152-byte window, checksum.
            0x10, 0, 0, b'a', b'b', // Raw block of size two.
            0x23, 0, 0, b'c', // Last block: four regenerated bytes, one stored.
            0, 0, 0, 0, // A size scan requires but does not validate the checksum.
            0x28, 0xB5, 0x2F, 0xFD,
        ];
        let info = frame_size_info(&frame, FrameFormat::Standard).unwrap();
        assert_eq!(info.block_count, 2);
        assert_eq!(info.decompressed_bound, 2304);
        assert_eq!(frame_content_size(&frame), Ok(None));
        assert_eq!(frame_compressed_size(&frame), Ok(19));
        assert_eq!(
            frame_compressed_size_advanced(&frame[4..], FrameFormat::Magicless),
            Ok(15)
        );
        assert_eq!(
            frame_compressed_size(&frame[..18]),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn skippable_and_legacy_magic_do_not_require_a_complete_frame() {
        let frame = [0x5D, 0x2A, 0x4D, 0x18, 2, 0, 0, 0, b'a', b'b', 0];
        assert!(is_skippable_frame(&frame[..4]));
        assert!(!is_skippable_frame(&frame[..3]));
        assert_eq!(frame_content_size(&frame[..8]), Ok(Some(0)));
        assert_eq!(read_skippable_frame(&frame), Ok((13, &b"ab"[..])));
        assert_eq!(frame_compressed_size(&frame), Ok(10));
        assert_eq!(
            read_skippable_frame(&frame[..9]),
            Err(CodecError::WrongSourceSize)
        );

        let overflow = [0x50, 0x2A, 0x4D, 0x18, 0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(
            frame_compressed_size(&overflow),
            Err(CodecError::UnsupportedFrameParameter)
        );
        assert_eq!(
            read_skippable_frame(&overflow),
            Err(CodecError::WrongSourceSize)
        );

        let legacy = [0x27, 0xB5, 0x2F, 0xFD];
        assert_eq!(
            identify_frame(&legacy),
            Some(FrameKind::Legacy(LegacyVersion::V07))
        );
        assert_eq!(frame_content_size(&legacy), Ok(None));
        assert_eq!(
            frame_compressed_size(&legacy),
            Err(CodecError::WrongSourceSize)
        );
    }

    #[test]
    fn discontinuity_keeps_the_old_prefix_only_for_nonempty_destinations() {
        let mut history = History::default();
        let first = Arc::new(());
        let second = Arc::new(());
        history.check_continuity(&first, 4, 12);
        history.prefix.as_mut().unwrap().bytes.end = 10;

        history.check_continuity(&second, 10, 0);
        history.check_continuity(&first, 10, 6);
        assert_eq!(history.prefix.as_ref().unwrap().bytes, 4..10);
        assert!(history.external.is_none());

        history.check_continuity(&second, 10, 6);
        assert_eq!(history.prefix.as_ref().unwrap().bytes, 10..10);
        let external = history.external.as_ref().unwrap();
        assert_eq!(external.bytes, 4..10);
        assert!(matches!(&external.buffer, HistoryBuffer::Output(id) if Arc::ptr_eq(id, &first)));
    }
}

#[cfg(test)]
mod parameter_and_buffer_tests {
    use super::*;

    fn decoder() -> Decoder {
        Decoder::new(DecoderOptions::default()).unwrap()
    }

    #[test]
    fn context_copy_restarts_a_partial_header_and_preserves_destination_buffer_settings() {
        let mut target =
            Decoder::with_workspace_limit(DecoderOptions::default(), Decoder::estimate_size() + 8)
                .unwrap();
        assert!(matches!(
            Decoder::with_workspace_limit(DecoderOptions::default(), Decoder::estimate_size() - 1),
            Err(CodecError::WorkspaceTooSmall)
        ));
        let mut source = Decoder::new(DecoderOptions {
            format: FrameFormat::Magicless,
            verify_checksum: false,
            ..DecoderOptions::default()
        })
        .unwrap();
        source
            .frame
            .insert_dictionary(Arc::from(&b"history"[..]))
            .unwrap();
        source.stream.input = vec![1, 2];
        target.stream.input = vec![3; 4];
        target.stream.output = vec![4; 4];
        target.frame.literals = Vec::with_capacity(16);
        target.set_max_window_size(2048).unwrap();
        target
            .set_parameter(DecoderParameter::StableOutput, 1)
            .unwrap();
        target.stream_active = true;
        target.stream.stage = StreamStage::LoadHeader;
        target.stream.header[..2].copy_from_slice(&FRAME_MAGIC.to_le_bytes()[..2]);
        target.stream.header_loaded = 2;
        target.stream.expected_output = Some(StableOutputCursor {
            buffer_id: Arc::new(()),
            position: 0,
            size: 8,
        });
        let memory_size = target.memory_size();
        target.copy_context_state_from(&source).unwrap();
        assert!(!target.stream_active);
        assert!(matches!(target.stream.stage, StreamStage::Init));
        assert_eq!(target.stream.header_loaded, 0);
        assert!(target.stream.expected_output.is_none());
        assert_eq!(target.frame.expected, 1);
        assert_eq!(
            target
                .frame
                .history
                .prefix
                .as_ref()
                .unwrap()
                .dictionary_bytes(),
            Some(&b"history"[..])
        );
        assert_eq!(target.options().format, FrameFormat::Magicless);
        assert!(!target.options().verify_checksum);
        assert_eq!(target.options().max_window_size, Some(2048));
        assert_eq!(target.get_parameter(DecoderParameter::StableOutput), 1);
        assert_eq!(target.stream.input, [3; 4]);
        assert_eq!(target.stream.output, [4; 4]);
        assert_eq!(target.memory_size(), memory_size);
        assert_eq!(target.check_stream_workspace(4, 4), Ok(()));
        assert_eq!(
            target.check_stream_workspace(4, 5),
            Err(CodecError::AllocationFailed)
        );
        target.reset_parameters();
        assert_eq!(target.options(), &DecoderOptions::default());
    }

    #[test]
    fn context_copy_rejects_active_sources_and_preserves_incompatible_destination() {
        let mut source = Decoder::new(DecoderOptions {
            format: FrameFormat::Magicless,
            multiple_dictionaries: true,
            ..DecoderOptions::default()
        })
        .unwrap();
        let mut target =
            Decoder::with_workspace_limit(DecoderOptions::default(), Decoder::estimate_size())
                .unwrap();
        source.stream_active = true;
        target.stream_active = true;
        target.stream.stage = StreamStage::LoadHeader;
        target.stream.header_loaded = 2;
        assert_eq!(
            target.copy_context_state_from(&source),
            Err(CodecError::WrongStage)
        );
        source.stream_active = false;
        assert_eq!(
            target.copy_context_state_from(&source),
            Err(CodecError::UnsupportedParameter)
        );
        assert!(target.stream_active);
        assert!(matches!(target.stream.stage, StreamStage::LoadHeader));
        assert_eq!(target.stream.header_loaded, 2);
        assert_eq!(target.options(), &DecoderOptions::default());
        assert_eq!(
            target.frame.expected,
            starting_input_length(FrameFormat::Standard)
        );
    }

    #[test]
    fn binary_decoder_parameters_round_trip_and_reject_values_outside_their_bounds() {
        let mut decoder = decoder();
        for parameter in [
            DecoderParameter::Format,
            DecoderParameter::StableOutput,
            DecoderParameter::IgnoreChecksum,
            DecoderParameter::DisableHuffmanAssembly,
        ] {
            assert_eq!(parameter_bounds(parameter), 0..=1);
            assert_eq!(decoder.get_parameter(parameter), 0);
            assert_eq!(decoder.set_parameter(parameter, 1), Ok(()));
            for invalid in [-1, 2] {
                assert_eq!(
                    decoder.set_parameter(parameter, invalid),
                    Err(CodecError::ParameterOutOfBounds)
                );
                assert_eq!(decoder.get_parameter(parameter), 1);
            }
            if parameter == DecoderParameter::Format {
                assert_eq!(decoder.options().format, FrameFormat::Magicless);
            }
            assert_eq!(decoder.set_parameter(parameter, 0), Ok(()));
            assert_eq!(decoder.get_parameter(parameter), 0);
        }
    }

    #[test]
    fn decoder_parameters_validate_before_changing_options() {
        let mut decoder = decoder();
        let options = DecoderOptions {
            max_window_size: Some(3072),
            ..DecoderOptions::default()
        };
        decoder.set_options(options).unwrap();
        assert_eq!(decoder.get_parameter(DecoderParameter::WindowLogMax), 11);
        assert_eq!(
            decoder.set_parameter(DecoderParameter::WindowLogMax, 9),
            Err(CodecError::ParameterOutOfBounds)
        );
        assert_eq!(decoder.options(), &options);
        decoder
            .set_parameter(DecoderParameter::WindowLogMax, 0)
            .unwrap();
        assert_eq!(decoder.options().max_window_size, Some(1 << 27));
        decoder
            .set_parameter(DecoderParameter::IgnoreChecksum, 1)
            .unwrap();
        assert!(!decoder.options().verify_checksum);
        decoder
            .set_parameter(DecoderParameter::MaxBlockSize, 1024)
            .unwrap();
        assert_eq!(decoder.get_parameter(DecoderParameter::MaxBlockSize), 1024);
        decoder
            .set_parameter(DecoderParameter::MaxBlockSize, 0)
            .unwrap();
        assert_eq!(decoder.get_parameter(DecoderParameter::MaxBlockSize), 0);
        decoder.stream_active = true;
        assert_eq!(
            decoder.set_parameter(DecoderParameter::Format, -1),
            Err(CodecError::WrongStage)
        );
        assert_eq!(decoder.set_options(options), Err(CodecError::WrongStage));
    }

    #[test]
    fn window_size_setter_uses_exact_bytes_and_inclusive_bounds() {
        let mut decoder = decoder();
        let bounds = parameter_bounds(DecoderParameter::WindowLogMax);
        let min = 1usize << bounds.start();
        let max = 1usize << bounds.end();
        for size in [min, min + 1, max] {
            decoder.set_max_window_size(size).unwrap();
            assert_eq!(decoder.options().max_window_size, Some(size));
        }
        for size in [min - 1, max + 1] {
            assert_eq!(
                decoder.set_max_window_size(size),
                Err(CodecError::ParameterOutOfBounds)
            );
            assert_eq!(decoder.options().max_window_size, Some(max));
        }
        decoder.stream_active = true;
        assert_eq!(decoder.set_max_window_size(0), Err(CodecError::WrongStage));
        assert_eq!(decoder.options().max_window_size, Some(max));
    }

    #[test]
    fn format_setter_updates_only_an_idle_decoder() {
        let mut decoder = decoder();
        decoder.set_format(FrameFormat::Magicless).unwrap();
        assert_eq!(decoder.options().format, FrameFormat::Magicless);
        decoder.stream_active = true;
        assert_eq!(
            decoder.set_format(FrameFormat::Standard),
            Err(CodecError::WrongStage)
        );
        assert_eq!(decoder.options().format, FrameFormat::Magicless);
        decoder.stream_active = false;
        decoder.set_format(FrameFormat::Standard).unwrap();
        assert_eq!(decoder.options().format, FrameFormat::Standard);
    }

    #[test]
    fn multiple_dictionaries_are_unsupported_in_fixed_workspaces() {
        let parameter = DecoderParameter::MultipleDictionaries;
        let mut dynamic = decoder();
        for value in [1, 0] {
            assert_eq!(dynamic.set_parameter(parameter, value), Ok(()));
            assert_eq!(dynamic.get_parameter(parameter), value);
        }

        let mut fixed = Decoder {
            fixed_workspace: Some(0),
            ..decoder()
        };
        assert_eq!(
            fixed.set_parameter(parameter, 2),
            Err(CodecError::ParameterOutOfBounds)
        );
        for value in [0, 1] {
            assert_eq!(
                fixed.set_parameter(parameter, value),
                Err(CodecError::UnsupportedParameter)
            );
            assert_eq!(fixed.get_parameter(parameter), 0);
        }
        fixed.stream_active = true;
        assert_eq!(
            fixed.set_parameter(parameter, 2),
            Err(CodecError::WrongStage)
        );
    }

    #[test]
    fn fixed_workspace_limits_combined_stream_buffer_sizes() {
        let dynamic = decoder();
        let mut fixed = Decoder {
            fixed_workspace: Some(96),
            ..decoder()
        };
        assert_eq!(fixed.check_stream_workspace(64, 32), Ok(()));
        assert_eq!(
            fixed.check_stream_workspace(64, 33),
            Err(CodecError::AllocationFailed)
        );
        assert_eq!(dynamic.check_stream_workspace(64, 33), Ok(()));
        assert_eq!(
            fixed.check_stream_workspace(usize::MAX, 1),
            Err(CodecError::AllocationFailed)
        );
        fixed.fixed_workspace = Some(0);
        assert_eq!(fixed.check_stream_workspace(0, 0), Ok(()));
        assert_eq!(
            fixed.check_stream_workspace(1, 0),
            Err(CodecError::AllocationFailed)
        );
    }

    #[test]
    fn decoding_buffer_respects_content_size_and_block_cap() {
        assert_eq!(decoding_buffer_size_min(8192, Some(0)), Ok(0));
        assert_eq!(decoding_buffer_size_min(8192, Some(100)), Ok(100));
        assert_eq!(decoding_buffer_size_min(8192, None), Ok(24640));
        assert_eq!(decoding_buffer_size_internal(8192, None, 1024), Ok(10304));
    }

    #[test]
    fn oversized_duration_counts_consecutive_frames_at_threshold() {
        let mut duration = 0;
        for _ in 0..127 {
            update_oversized_duration(&mut duration, (800, 700), (200, 300));
        }
        assert!(!is_oversized_too_long(duration));
        update_oversized_duration(&mut duration, (800, 700), (200, 300));
        assert!(is_oversized_too_long(duration));
        update_oversized_duration(&mut duration, (800, 699), (200, 300));
        assert_eq!(duration, 0);
    }

    #[test]
    fn stable_output_requires_the_same_buffer_and_cursor_only_during_a_frame() {
        let mut decoder = decoder();
        let expected = StableOutputCursor {
            buffer_id: Arc::new(()),
            position: 11,
            size: 40,
        };
        let mut output = StableOutputCursor {
            buffer_id: Arc::new(()),
            ..expected
        };
        decoder
            .set_parameter(DecoderParameter::StableOutput, 1)
            .unwrap();
        assert_eq!(decoder.check_out_buffer(&expected, &output), Ok(()));
        decoder.stream_active = true;
        assert_eq!(
            decoder.check_out_buffer(&expected, &output),
            Err(CodecError::WrongDestinationBuffer)
        );
        output.buffer_id = Arc::clone(&expected.buffer_id);
        assert_eq!(decoder.check_out_buffer(&expected, &output), Ok(()));
        output.position -= 1;
        assert_eq!(
            decoder.check_out_buffer(&expected, &output),
            Err(CodecError::WrongDestinationBuffer)
        );
    }
}
pub mod block;
