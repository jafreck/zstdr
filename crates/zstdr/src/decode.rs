//! Modern and skippable frames, with standard-format dispatch to the v0.5-v0.7 readers.

use std::{mem::size_of, ops::Range, sync::Arc};

pub use crate::legacy::LegacyVersion;
pub use crate::NextInputType;
use crate::{
    bytes::ByteReader,
    fse, huffman,
    xxhash::{xxh64, Xxh64},
};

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

pub(super) const LL_BASE: [u32; SequenceAlphabet::LiteralLength.max_symbol() as usize + 1] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000,
];
pub(super) const OF_BASE: [u32; SequenceAlphabet::Offset.max_symbol() as usize + 1] = [
    0, 1, 1, 5, 0xD, 0x1D, 0x3D, 0x7D, 0xFD, 0x1FD, 0x3FD, 0x7FD, 0xFFD, 0x1FFD, 0x3FFD, 0x7FFD,
    0xFFFD, 0x1FFFD, 0x3FFFD, 0x7FFFD, 0xFFFFD, 0x1FFFFD, 0x3FFFFD, 0x7FFFFD, 0xFFFFFD, 0x1FFFFFD,
    0x3FFFFFD, 0x7FFFFFD, 0xFFFFFFD, 0x1FFFFFFD, 0x3FFFFFFD, 0x7FFFFFFD,
];
pub(super) const ML_BASE: [u32; SequenceAlphabet::MatchLength.max_symbol() as usize + 1] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 0x83, 0x103, 0x203,
    0x403, 0x803, 0x1003, 0x2003, 0x4003, 0x8003, 0x10003,
];
const HUFFMAN_TABLE_CAPACITY_LOG: u8 = 12;

/// Resolves an FSE symbol to its sequence base and additional bit count.
#[cfg(test)]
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
#[derive(Clone, Debug, Default)]
struct SequenceTables<T> {
    literal_length: T,
    offset: T,
    match_length: T,
}

#[derive(Debug)]
pub(crate) struct DictionaryEntropy {
    sequences: SequenceTables<fse::DecodeTable>,
    huffman: huffman::DecodeTable,
    repeat_offsets: [u32; REPEAT_OFFSET_COUNT],
}

#[derive(Clone, Debug)]
struct FrameEntropy {
    // Retain the prepared tables even after dictionary history is displaced.
    dictionary: Option<Arc<DecompressionDictionary>>,
    sequences: SequenceTables<Option<fse::DecodeTable>>,
    huffman: Option<huffman::DecodeTable>,
    repeat_offsets: [u32; REPEAT_OFFSET_COUNT],
}

impl Default for FrameEntropy {
    fn default() -> Self {
        Self {
            dictionary: None,
            sequences: SequenceTables::default(),
            huffman: None,
            repeat_offsets: INITIAL_REPEAT_OFFSETS,
        }
    }
}

impl FrameEntropy {
    fn from_owned(tables: DictionaryEntropy) -> Self {
        Self {
            dictionary: None,
            sequences: SequenceTables {
                literal_length: Some(tables.sequences.literal_length),
                offset: Some(tables.sequences.offset),
                match_length: Some(tables.sequences.match_length),
            },
            huffman: Some(tables.huffman),
            repeat_offsets: tables.repeat_offsets,
        }
    }

    fn prepared(&self) -> Option<&DictionaryEntropy> {
        self.dictionary.as_ref()?.entropy()
    }

    fn huffman_table(&self) -> Option<&huffman::DecodeTable> {
        self.huffman
            .as_ref()
            .or_else(|| self.prepared().map(|tables| &tables.huffman))
    }

    fn sequence_tables(&self) -> Option<SequenceTables<&fse::DecodeTable>> {
        let prepared = self.prepared().map(|tables| &tables.sequences);
        Some(SequenceTables {
            literal_length: self
                .sequences
                .literal_length
                .as_ref()
                .or_else(|| prepared.map(|tables| &tables.literal_length))?,
            offset: self
                .sequences
                .offset
                .as_ref()
                .or_else(|| prepared.map(|tables| &tables.offset))?,
            match_length: self
                .sequences
                .match_length
                .as_ref()
                .or_else(|| prepared.map(|tables| &tables.match_length))?,
        })
    }
}

/// Reads a formatted dictionary's initial tables and locates its history bytes.
pub(crate) fn load_decompression_entropy(dict: &[u8]) -> Result<(DictionaryEntropy, usize)> {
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
    for (distance, bytes) in repeat_offsets.iter_mut().zip(encoded.as_chunks::<4>().0) {
        *distance = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if *distance == 0 || u64::from(*distance) > history.len() as u64 {
            return Err(CodecError::CorruptedDictionary);
        }
    }

    Ok((
        DictionaryEntropy {
            sequences: SequenceTables {
                literal_length,
                offset,
                match_length,
            },
            huffman,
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
    Legacy,
}

enum ContinueInput<'a> {
    Bytes(&'a [u8]),
    Skipped(usize),
}

#[derive(Clone, Debug, Default)]
enum DictionaryUse {
    #[default]
    None,
    Persistent(Arc<DecompressionDictionary>),
    Once(Arc<DecompressionDictionary>),
    // The consumed registration retains its dictionary until the next reset.
    Consumed(#[allow(dead_code)] Arc<DecompressionDictionary>),
}

enum FrameDictionary {
    Bytes(Arc<[u8]>),
    Prepared(Arc<DecompressionDictionary>),
}

#[derive(Clone, Debug)]
enum HistoryBuffer {
    Output(Arc<()>),
    Dictionary(Arc<[u8]>),
    PreparedDictionary(Arc<DecompressionDictionary>),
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
            HistoryBuffer::PreparedDictionary(dict) => Some(&dict.content()[self.bytes.clone()]),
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

    fn insert_block(&mut self, buffer_id: &Arc<()>, start: usize, size: usize) -> usize {
        self.check_continuity(buffer_id, start, size);
        if size != 0 {
            if let Some(prefix) = &mut self.prefix {
                prefix.bytes.end = start + size;
            }
        }
        size
    }
}

#[derive(Clone, Debug, Default)]
struct FrameState {
    entropy: FrameEntropy,
    history: History,
    dictionary_id: u32,
    header_dictionary_id: u32,
    stage: DecodeStage,
    expected: usize,
    header: Option<FrameHeader>,
    header_size: usize,
    compressed_size: u64,
    decoded_size: u64,
    block_type: Option<BlockType>,
    rle_size: usize,
    checksum: Option<Xxh64>,
    dictionary_is_cold: bool,
    // Scalar decoding uses one owned literal buffer instead of an output-tail
    // or split allocation. The block decoder bounds it by the block limit.
    literals: Vec<u8>,
    literals_len: usize,
    seq_cache: block::SeqFseCache,
}

impl FrameState {
    fn begin(&mut self, format: FrameFormat) {
        let literals = std::mem::take(&mut self.literals);
        let mut seq_cache = std::mem::take(&mut self.seq_cache);
        seq_cache.invalidate();
        *self = Self {
            expected: starting_input_length(format),
            header_dictionary_id: self.header_dictionary_id,
            literals,
            literals_len: 0,
            seq_cache,
            ..Self::default()
        };
    }

    fn probe_header(&mut self, src: &[u8], format: FrameFormat) -> Result<HeaderProbe> {
        let probe = probe_header(src, format);
        // The reference leaves the prior header untouched until the prefix is complete.
        if src.len() >= starting_input_length(format) {
            self.header_dictionary_id = match probe {
                Ok(HeaderProbe::Complete(FrameHeader::Standard { dictionary_id, .. })) => {
                    dictionary_id
                }
                Ok(HeaderProbe::Complete(FrameHeader::Skippable { variant, .. })) => {
                    u32::from(variant)
                }
                _ => 0,
            };
        }
        probe
    }

    fn insert_dictionary(&mut self, dictionary: Arc<[u8]>) -> Result<()> {
        let history_start =
            if dictionary.len() >= 8 && dictionary.starts_with(&DICTIONARY_MAGIC.to_le_bytes()) {
                self.dictionary_id = dictionary_id(&dictionary);
                let (entropy, history_start) = load_decompression_entropy(&dictionary)?;
                self.entropy = FrameEntropy::from_owned(entropy);
                history_start
            } else {
                0
            };
        self.history.ref_dict_content(dictionary, history_start);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum PendingCompletion {
    #[default]
    None,
    FrameFinished,
    Legacy {
        next_input_hint: usize,
    },
}

enum LoadHeaderOutcome {
    Complete { header: FrameHeader, loaded: usize },
    NeedMore { next_input_hint: usize },
    Continue,
}

enum LoadInputOutcome {
    NeedMore,
    Skipped(usize),
    Buffered,
}

#[derive(Debug, Default)]
struct StreamState {
    stage: StreamStage,
    input: Vec<u8>,
    skipped_input: usize,
    output: Vec<u8>,
    output_id: Arc<()>,
    pending_output: Range<usize>,
    header: [u8; MAX_FRAME_HEADER_SIZE],
    header_loaded: usize,
    expected_output: Option<StableOutputCursor>,
    hostage_byte: bool,
    pending_completion: PendingCompletion,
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
        crate::legacy::detect_version(src).map(FrameKind::Legacy)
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

/// Reads the frame's advertised dictionary ID, or the variant of a skippable frame.
/// An invalid or incomplete header returns zero.
pub fn get_dict_id_from_frame(src: &[u8]) -> u32 {
    match probe_header(src, FrameFormat::Standard) {
        Ok(HeaderProbe::Complete(FrameHeader::Standard { dictionary_id, .. })) => dictionary_id,
        Ok(HeaderProbe::Complete(FrameHeader::Skippable { variant, .. })) => u32::from(variant),
        Ok(HeaderProbe::NeedMore { .. }) | Err(_) => 0,
    }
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

pub fn block_header(src: &[u8]) -> Result<BlockHeader> {
    block::block_header(src)
}

/// Inspects the first frame; a skippable frame produces `Some(0)`.
pub fn frame_content_size(src: &[u8]) -> Result<Option<u64>> {
    let size = if crate::legacy::detect_version(src).is_some() {
        // The size-only legacy API maps incomplete or invalid headers and zero to unknown.
        match crate::legacy::frame_content_size(src) {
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
    if format == FrameFormat::Standard && crate::legacy::detect_version(src).is_some() {
        let legacy = crate::legacy::frame_size_info(src)?;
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
pub fn decompressed_size(mut src: &[u8]) -> Result<Option<u64>> {
    let mut total = 0u64;
    while src.len() >= starting_input_length(FrameFormat::Standard) {
        if is_skippable_frame(src) {
            src = &src[skippable_frame_size(src)?..];
            continue;
        }

        // The size-only query stops at the first unknown header, even if its
        // body or following frames are incomplete.
        let Some(size) = frame_content_size(src)? else {
            return Ok(None);
        };
        total = total.checked_add(size).ok_or(CodecError::WrongSourceSize)?;
        src = &src[frame_compressed_size(src)?..];
    }
    if !src.is_empty() || total == u64::MAX - 1 {
        return Err(CodecError::WrongSourceSize);
    }
    Ok((total != u64::MAX).then_some(total))
}

/// Compatibility query: unknown, invalid, and known-empty headers all return zero.
pub fn get_decompressed_size(src: &[u8]) -> u64 {
    match frame_content_size(src) {
        Ok(Some(size)) => size,
        Ok(None) | Err(_) => 0,
    }
}

/// Bound across frames, even when their headers omit the exact output length.
pub fn decompress_bound(mut src: &[u8]) -> Result<u64> {
    let mut bound = 0u64;
    while !src.is_empty() {
        let info = frame_size_info(src, FrameFormat::Standard)?;
        if info.decompressed_bound == u64::MAX - 1 {
            return Err(CodecError::WrongSourceSize);
        }
        bound = bound.wrapping_add(info.decompressed_bound);
        src = &src[info.compressed_size..];
    }
    if bound == u64::MAX - 1 {
        return Err(CodecError::WrongSourceSize);
    }
    Ok(bound)
}

/// Extra space beyond the decoded size for [`Decoder::decompress_in_place`]
/// with modern frames. Place the input at the end of that allocation.
pub fn decompression_margin(mut src: &[u8]) -> Result<usize> {
    let mut margin = 0;
    let mut max_block_size = 0;
    while !src.is_empty() {
        let info = frame_size_info(src, FrameFormat::Standard);
        let header = probe_header(src, FrameFormat::Standard)?;
        let info = info.map_err(|_| CodecError::CorruptionDetected)?;
        if info.decompressed_bound == u64::MAX - 1 {
            return Err(CodecError::CorruptionDetected);
        }
        match header {
            HeaderProbe::Complete(FrameHeader::Standard {
                header_size,
                block_size_max,
                checksum,
                ..
            }) => {
                margin += header_size
                    + usize::from(checksum) * FRAME_CHECKSUM_SIZE
                    + info.block_count * BLOCK_HEADER_SIZE;
                max_block_size = max_block_size.max(block_size_max);
            }
            HeaderProbe::Complete(FrameHeader::Skippable { .. }) => {
                margin += info.compressed_size;
            }
            HeaderProbe::NeedMore { .. } => return Err(CodecError::CorruptionDetected),
        }
        src = &src[info.compressed_size..];
    }
    Ok(margin + max_block_size)
}

fn copy_raw_block(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    dst.get_mut(..src.len())
        .ok_or(CodecError::DestinationTooSmall)?
        .copy_from_slice(src);
    Ok(src.len())
}

fn set_rle_block(dst: &mut [u8], byte: u8, size: usize) -> Result<usize> {
    dst.get_mut(..size)
        .ok_or(CodecError::DestinationTooSmall)?
        .fill(byte);
    Ok(size)
}

enum FrameInput<'a> {
    Separate(&'a [u8]),
    InPlace(Range<usize>),
}

struct FrameBuffers<'a> {
    input: FrameInput<'a>,
    storage: &'a mut [u8],
    output: Range<usize>,
}

impl FrameBuffers<'_> {
    fn input(&self) -> &[u8] {
        match &self.input {
            FrameInput::Separate(src) => src,
            FrameInput::InPlace(range) => &self.storage[range.clone()],
        }
    }

    fn advance(&mut self, consumed: usize, produced: usize) {
        match &mut self.input {
            FrameInput::Separate(src) => *src = &src[consumed..],
            FrameInput::InPlace(range) => range.start += consumed,
        }
        self.output.start += produced;
    }

    fn output_end_before_unread_input(&self, start: usize, unread: usize) -> usize {
        match &self.input {
            FrameInput::InPlace(input) if unread < input.len() && start < input.end => {
                self.output.end.min(start.max(input.start + unread))
            }
            _ => self.output.end,
        }
    }

    fn copy_raw(&mut self, payload: Range<usize>, produced: usize, unread: usize) -> Result<usize> {
        let start = self.output.start + produced;
        let end = self.output_end_before_unread_input(start, unread);
        match &self.input {
            FrameInput::Separate(src) => {
                copy_raw_block(&mut self.storage[start..end], &src[payload])
            }
            FrameInput::InPlace(input) => {
                let size = payload.len();
                if size > end - start {
                    return Err(CodecError::DestinationTooSmall);
                }
                let payload = input.start + payload.start..input.start + payload.end;
                self.storage.copy_within(payload, start);
                Ok(size)
            }
        }
    }

    fn set_rle(
        &mut self,
        payload: usize,
        produced: usize,
        size: usize,
        unread: usize,
    ) -> Result<usize> {
        let start = self.output.start + produced;
        let byte = self.input()[payload];
        let mut end = self.output_end_before_unread_input(start, unread);
        if let FrameInput::InPlace(input) = &self.input {
            let payload = input.start + payload;
            if start <= payload {
                end = end.min(payload);
            }
        }
        set_rle_block(&mut self.storage[start..end], byte, size)
    }

    fn decompress_legacy_frame(
        &mut self,
        extent: usize,
        dictionary: Option<&[u8]>,
    ) -> Result<usize> {
        if let FrameInput::InPlace(input) = &self.input {
            let frame = input.start..input.start + extent;
            let start = self.output.start;
            let output = start..self.output_end_before_unread_input(start, extent);
            if !output.is_empty() && output.start < frame.end && frame.start < output.end {
                let mut staged = Vec::new();
                staged.try_reserve_exact(extent)?;
                staged.extend_from_slice(&self.storage[frame]);
                return crate::legacy::decompress_frame(
                    &staged,
                    &mut self.storage[output],
                    dictionary,
                );
            }
        }
        let (frame, output) = self.block_slices(0..extent, 0, &[]);
        crate::legacy::decompress_frame(frame, output.destination, dictionary)
    }

    fn block_slices<'b>(
        &'b mut self,
        payload: Range<usize>,
        produced: usize,
        external: &'b [u8],
    ) -> (&'b [u8], block::BlockOutput<'b>) {
        let start = self.output.start + produced;
        let (payload, prefix, destination, write_offset): (&[u8], &[u8], &mut [u8], usize) =
            match &self.input {
                FrameInput::Separate(src) => (
                    &src[payload],
                    &[],
                    &mut self.storage[self.output.clone()],
                    produced,
                ),
                FrameInput::InPlace(input) => {
                    let payload = input.start + payload.start..input.start + payload.end;
                    if start >= input.end {
                        let (before, dst) = self.storage.split_at_mut(start);
                        (
                            &before[payload],
                            &before[self.output.start..],
                            &mut dst[..self.output.end - start],
                            0,
                        )
                    } else if start <= payload.start {
                        let (before, after) = self.storage.split_at_mut(payload.start);
                        let end = self.output.end.min(payload.start);
                        (
                            &after[..payload.len()],
                            &[],
                            &mut before[self.output.start..end],
                            produced,
                        )
                    } else {
                        // Output starts inside unread input: only a zero-byte write is safe.
                        (
                            &self.storage[payload],
                            &self.storage[self.output.start..start],
                            &mut [],
                            0,
                        )
                    }
                }
            };
        (
            payload,
            block::BlockOutput {
                external,
                prefix,
                destination,
                write_offset,
            },
        )
    }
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
pub fn decompress(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    Decoder::new(DecoderOptions::default())?.decompress(src, dst)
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

/// One contiguous output allocation, borrowed exclusively across decode calls.
#[derive(Debug)]
pub struct StableOutput<'a> {
    buffer: &'a mut [u8],
    id: Arc<()>,
    position: usize,
}

impl<'a> StableOutput<'a> {
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            id: Arc::new(()),
            position: 0,
        }
    }

    pub fn written(&self) -> &[u8] {
        &self.buffer[..self.position]
    }
}

/// Result of a zero-copy streaming decompression step returned by
/// [`Decoder::decode_step_borrowed`].
///
/// The [`output`](Self::output) slice borrows directly from the decoder's
/// internal ring buffer without copying decoded bytes into a caller-supplied
/// destination buffer. Call [`Decoder::consume_output`] once you have read or
/// processed some or all of `output` so subsequent steps can advance the ring
/// buffer and decode further blocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedDecodeStep<'a> {
    /// Number of compressed bytes consumed from the `src` slice passed to
    /// [`Decoder::decode_step_borrowed`].
    pub consumed: usize,
    /// Borrowed slice of decompressed bytes currently ready in the decoder's
    /// internal ring buffer.
    pub output: &'a [u8],
    /// Stream status after this step.
    pub status: DecodeStatus,
}

#[derive(Debug)]
pub struct Decoder {
    options: DecoderOptions,
    additional_parameters: AdditionalDecoderParameters,
    // Streaming input and output bytes available after the decoder context.
    fixed_workspace: Option<usize>,
    stream_active: bool,
    _legacy: Option<crate::legacy::LegacyDecoder>,
    frame: FrameState,
    stream: StreamState,
    dictionary: DictionaryUse,
    local_dictionary: Option<Arc<DecompressionDictionary>>,
    dictionaries: Option<DDictHashSet>,
}

impl Decoder {
    #[allow(
        dead_code,
        reason = "Retain the upstream capability query; the scalar path never uses BMI2"
    )]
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
    pub fn reset(&mut self, directive: ResetDirective) -> Result<()> {
        if matches!(
            directive,
            ResetDirective::Session | ResetDirective::SessionAndParameters
        ) {
            self.stream.stage = StreamStage::Init;
            self.stream_active = false;
            self.frame.expected = 0;
            self.stream.pending_output = 0..0;
            self.stream.hostage_byte = false;
            self.stream.pending_completion = PendingCompletion::None;
            self.stream.no_forward_progress = 0;
        }
        if matches!(
            directive,
            ResetDirective::Parameters | ResetDirective::SessionAndParameters
        ) {
            if self.stream_active {
                return Err(CodecError::WrongStage);
            }
            self.clear_dictionary();
            self.reset_parameters();
        }
        Ok(())
    }

    pub fn load_dictionary(&mut self, bytes: Arc<[u8]>, kind: DictionaryContentType) -> Result<()> {
        self.load_local_dictionary(!bytes.is_empty(), || {
            DecompressionDictionary::new(bytes, kind)
        })
    }

    /// Loads an owned copy instead of sharing immutable dictionary bytes.
    pub fn load_dictionary_copy(
        &mut self,
        bytes: &[u8],
        kind: DictionaryContentType,
    ) -> Result<()> {
        self.load_local_dictionary(!bytes.is_empty(), || {
            DecompressionDictionary::from_slice(bytes, kind)
        })
    }

    fn load_local_dictionary(
        &mut self,
        nonempty: bool,
        prepare: impl FnOnce() -> Result<DecompressionDictionary>,
    ) -> Result<()> {
        if self.stream_active {
            return Err(CodecError::WrongStage);
        }
        self.clear_dictionary();
        if nonempty {
            // The context-loading API maps failed DDict creation to an allocation error.
            let dictionary = Arc::new(prepare().map_err(|error| match error {
                CodecError::CorruptedDictionary => CodecError::AllocationFailed,
                error => error,
            })?);
            self.local_dictionary = Some(Arc::clone(&dictionary));
            self.dictionary = DictionaryUse::Persistent(dictionary);
        }
        Ok(())
    }

    /// `None` detaches. In multiple-dictionary mode, register or replace by ID.
    pub fn set_dictionary(
        &mut self,
        dictionary: Option<Arc<DecompressionDictionary>>,
    ) -> Result<()> {
        if self.stream_active {
            return Err(CodecError::WrongStage);
        }
        self.clear_dictionary();
        if let Some(dictionary) = dictionary {
            self.dictionary = DictionaryUse::Persistent(Arc::clone(&dictionary));
            if self.options.multiple_dictionaries {
                if self.dictionaries.is_none() {
                    self.dictionaries = Some(DDictHashSet::new()?);
                }
                if let Some(dictionaries) = &mut self.dictionaries {
                    dictionaries.add(dictionary)?;
                }
            }
        }
        Ok(())
    }

    /// Installs a one-frame prefix in place of a persistent dictionary.
    pub fn set_prefix(&mut self, bytes: Arc<[u8]>, kind: DictionaryContentType) -> Result<()> {
        self.load_dictionary(bytes, kind)?;
        if let Some(dictionary) = &self.local_dictionary {
            self.dictionary = DictionaryUse::Once(Arc::clone(dictionary));
        }
        Ok(())
    }

    /// Restarts a buffered session and detaches the active dictionary.
    pub fn init_stream(&mut self) -> Result<usize> {
        self.init_stream_using_ddict(None)
    }

    pub fn init_stream_using_dict(&mut self, dictionary: &[u8]) -> Result<usize> {
        let hint = self.reset_stream()?;
        self.load_dictionary_copy(dictionary, DictionaryContentType::Auto)?;
        Ok(hint)
    }

    pub fn init_stream_using_ddict(
        &mut self,
        dictionary: Option<Arc<DecompressionDictionary>>,
    ) -> Result<usize> {
        let hint = self.reset_stream()?;
        self.set_dictionary(dictionary)?;
        Ok(hint)
    }

    /// Restarts a buffered session without detaching its dictionary.
    pub fn reset_stream(&mut self) -> Result<usize> {
        self.reset(ResetDirective::Session)?;
        Ok(starting_input_length(self.options.format))
    }

    fn get_ddict(&mut self) -> Option<Arc<DecompressionDictionary>> {
        match &self.dictionary {
            DictionaryUse::None | DictionaryUse::Consumed(_) => {
                self.clear_dictionary();
                None
            }
            DictionaryUse::Persistent(dictionary) => Some(Arc::clone(dictionary)),
            DictionaryUse::Once(dictionary) => {
                let dictionary = Arc::clone(dictionary);
                // Leave the active reference in place until the next lookup.
                self.dictionary = DictionaryUse::Consumed(Arc::clone(&dictionary));
                Some(dictionary)
            }
        }
    }

    fn decompress_begin_using_dict(&mut self, dictionary: Option<&Arc<[u8]>>) -> Result<()> {
        let cold = self.frame.dictionary_is_cold;
        self.frame.begin(self.options.format);
        self.frame.dictionary_is_cold = cold;
        if let Some(dictionary) = dictionary.filter(|bytes| !bytes.is_empty()) {
            self.frame
                .insert_dictionary(Arc::clone(dictionary))
                .map_err(|_| CodecError::CorruptedDictionary)?;
        }
        Ok(())
    }

    fn decompress_begin_using_ddict(&mut self, dictionary: Option<&Arc<DecompressionDictionary>>) {
        let cold = if let Some(dictionary) = dictionary {
            let previous = self.frame.history.external.as_ref().or(self
                .frame
                .history
                .prefix
                .as_ref());
            !matches!(
                previous.map(|segment| &segment.buffer),
                Some(HistoryBuffer::PreparedDictionary(previous)) if Arc::ptr_eq(previous, dictionary)
            )
        } else {
            self.frame.dictionary_is_cold
        };
        self.frame.begin(self.options.format);
        self.frame.dictionary_is_cold = cold;
        if let Some(dictionary) = dictionary {
            if let Some(tables) = dictionary.entropy() {
                self.frame.entropy.dictionary = Some(Arc::clone(dictionary));
                self.frame.entropy.repeat_offsets = tables.repeat_offsets;
                self.frame.seq_cache.invalidate();
            }
            self.frame.dictionary_id = dictionary.id();
            // Unlike direct insertion, prepared dictionaries register the full span.
            self.frame.history.prefix = Some(HistorySegment {
                buffer: HistoryBuffer::PreparedDictionary(Arc::clone(dictionary)),
                bytes: 0..dictionary.content_size(),
            });
        }
    }

    fn decode_frame_header(&mut self, src: &[u8]) -> Result<FrameHeader> {
        let HeaderProbe::Complete(header) = self.frame.probe_header(src, self.options.format)?
        else {
            return Err(CodecError::WrongSourceSize);
        };
        self.frame.header = Some(header);
        let (dictionary_id, checksum) = match header {
            FrameHeader::Standard {
                dictionary_id,
                checksum,
                ..
            } => (dictionary_id, checksum),
            FrameHeader::Skippable { .. } => (0, false),
        };
        self.select_frame_ddict(dictionary_id);
        if dictionary_id != 0 && dictionary_id != self.frame.dictionary_id {
            return Err(CodecError::WrongDictionary);
        }
        self.frame.checksum = (checksum && self.options.verify_checksum).then(|| Xxh64::new(0));
        self.frame.header_size = src.len();
        self.frame.compressed_size = self.frame.compressed_size.wrapping_add(src.len() as u64);
        Ok(header)
    }

    fn trace_end(&self, _uncompressed_size: u64, _compressed_size: u64, _streaming: bool) {
        // The configured profile has no weakly linked trace hooks.
        const { assert!(!crate::common::trace::ZSTD_TRACE) }
    }

    fn decompress_frame(&mut self, buffers: &mut FrameBuffers<'_>) -> Result<(usize, usize)> {
        let buffer_id = Arc::new(());
        self.frame
            .history
            .check_continuity(&buffer_id, 0, buffers.output.len());
        let format = self.options.format;
        let src = buffers.input();
        if src.len() < starting_input_length(format) + 1 + BLOCK_HEADER_SIZE {
            return Err(CodecError::WrongSourceSize);
        }
        let header_size = frame_header_size_internal(src, format)?;
        if src.len() < header_size + BLOCK_HEADER_SIZE {
            return Err(CodecError::WrongSourceSize);
        }

        self.decode_frame_header(&src[..header_size])?;
        let Some(FrameHeader::Standard {
            content_size,
            block_size_max,
            checksum,
            ..
        }) = &mut self.frame.header
        else {
            return Err(CodecError::UnknownPrefix);
        };
        if let Some(limit) = self.additional_parameters.max_block_size {
            *block_size_max = (*block_size_max).min(limit);
        }
        let (content_size, block_size_max, checksum) = (*content_size, *block_size_max, *checksum);

        let external = self.frame.history.external.clone();
        let history = external
            .as_ref()
            .and_then(HistorySegment::dictionary_bytes)
            .unwrap_or_default();
        let decoders = block::BlockDecoders::default();
        let mut consumed = header_size;
        let mut produced = 0;
        loop {
            let remaining = &buffers.input()[consumed..];
            let (header, payload_size) = block::compressed_block_size(remaining)?;
            if payload_size > remaining.len() - BLOCK_HEADER_SIZE {
                return Err(CodecError::WrongSourceSize);
            }
            let payload_start = consumed + BLOCK_HEADER_SIZE;
            consumed = payload_start + payload_size;
            let payload = payload_start..consumed;
            let unread = if header.last && checksum && self.frame.checksum.is_none() {
                consumed + (buffers.input().len() - consumed).min(FRAME_CHECKSUM_SIZE)
            } else {
                consumed
            };
            let decoded = match header.block_type {
                BlockType::Raw => buffers.copy_raw(payload, produced, unread),
                BlockType::Rle => {
                    buffers.set_rle(payload_start, produced, header.size as usize, unread)
                }
                BlockType::Compressed => {
                    let (payload, output) = buffers.block_slices(payload, produced, history);
                    let mut cold = self.frame.dictionary_is_cold;
                    let decoded = block::decompress_block_internal(
                        &mut self.frame,
                        &decoders,
                        payload,
                        output,
                        block_size_max,
                        block::StreamingOperation::NotStreaming,
                        &mut cold,
                    );
                    self.frame.dictionary_is_cold = cold;
                    decoded
                }
            }?;
            if let Some(hash) = &mut self.frame.checksum {
                let start = buffers.output.start + produced;
                hash.update(&buffers.storage[start..start + decoded]);
            }
            produced += self
                .frame
                .history
                .insert_block(&buffer_id, produced, decoded);
            if header.last {
                break;
            }
        }

        if content_size.is_some_and(|size| size != produced as u64) {
            return Err(CodecError::CorruptionDetected);
        }
        if checksum {
            let trailer = buffers.input()[consumed..]
                .first_chunk()
                .ok_or(CodecError::ChecksumMismatch)?;
            if self
                .frame
                .checksum
                .as_ref()
                .is_some_and(|hash| hash.digest() as u32 != u32::from_le_bytes(*trailer))
            {
                return Err(CodecError::ChecksumMismatch);
            }
            consumed += FRAME_CHECKSUM_SIZE;
        }
        self.trace_end(produced as u64, consumed as u64, false);
        Ok((consumed, produced))
    }

    fn decompress_multi_frame(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: Option<FrameDictionary>,
    ) -> Result<usize> {
        self.decompress_frames(
            FrameBuffers {
                input: FrameInput::Separate(src),
                output: 0..dst.len(),
                storage: dst,
            },
            dictionary,
        )
    }

    fn decompress_frames(
        &mut self,
        mut buffers: FrameBuffers<'_>,
        dictionary: Option<FrameDictionary>,
    ) -> Result<usize> {
        let format = self.options.format;
        let output_start = buffers.output.start;
        let mut decoded_modern = false;
        while buffers.input().len() >= starting_input_length(format) {
            let src = buffers.input();
            if format == FrameFormat::Standard {
                match identify_frame(src) {
                    Some(FrameKind::Legacy(_)) => {
                        let extent = crate::legacy::frame_size_info(src)?.compressed_size;
                        if self.fixed_workspace.is_some() {
                            return Err(CodecError::AllocationFailed);
                        }
                        let bytes = match &dictionary {
                            Some(FrameDictionary::Bytes(bytes)) => Some(bytes.as_ref()),
                            Some(FrameDictionary::Prepared(dictionary)) => {
                                Some(dictionary.content())
                            }
                            None => None,
                        };
                        let decoded = buffers.decompress_legacy_frame(extent, bytes)?;
                        let expected = frame_content_size(buffers.input())
                            .map_err(|_| CodecError::CorruptionDetected)?;
                        if expected.is_some_and(|size| size != decoded as u64) {
                            return Err(CodecError::CorruptionDetected);
                        }
                        buffers.advance(extent, decoded);
                        continue;
                    }
                    Some(FrameKind::Skippable { .. }) => {
                        buffers.advance(skippable_frame_size(src)?, 0);
                        continue;
                    }
                    Some(FrameKind::Standard) | None => {}
                }
            }

            match &dictionary {
                Some(FrameDictionary::Prepared(dictionary)) => {
                    self.decompress_begin_using_ddict(Some(dictionary));
                }
                Some(FrameDictionary::Bytes(bytes)) => {
                    self.decompress_begin_using_dict(Some(bytes))?
                }
                None => self.decompress_begin_using_dict(None)?,
            }
            let (consumed, decoded) = match self.decompress_frame(&mut buffers) {
                Err(CodecError::UnknownPrefix) if decoded_modern => {
                    return Err(CodecError::WrongSourceSize);
                }
                result => result?,
            };
            buffers.advance(consumed, decoded);
            decoded_modern = true;
        }
        if !buffers.input().is_empty() {
            return Err(CodecError::WrongSourceSize);
        }
        Ok(buffers.output.start - output_start)
    }

    /// Decodes complete frames within a single buffer using the attached dictionary.
    ///
    /// For overlapping modern frames, allocate the decoded size plus
    /// [`decompression_margin`] bytes and place the input at the end. Output
    /// begins at `output.start`; its range is the total writable capacity.
    /// Insufficient output space before unread input returns
    /// [`CodecError::DestinationTooSmall`]. Output may be partial on error.
    pub fn decompress_in_place(
        &mut self,
        buffer: &mut [u8],
        input: Range<usize>,
        output: Range<usize>,
    ) -> Result<usize> {
        buffer
            .get(input.clone())
            .ok_or(CodecError::WrongSourceBuffer)?;
        buffer
            .get(output.clone())
            .ok_or(CodecError::WrongDestinationBuffer)?;
        let dictionary = self.get_ddict().map(FrameDictionary::Prepared);
        self.decompress_frames(
            FrameBuffers {
                input: FrameInput::InPlace(input),
                storage: buffer,
                output,
            },
            dictionary,
        )
    }

    /// Decodes complete frames using optional dictionary bytes, autodetecting formatted dictionaries.
    pub fn decompress_using_dict(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: Option<Arc<[u8]>>,
    ) -> Result<usize> {
        self.decompress_multi_frame(src, dst, dictionary.map(FrameDictionary::Bytes))
    }

    pub fn decompress(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        let dictionary = self.get_ddict();
        self.decompress_using_ddict(src, dst, dictionary)
    }

    /// Decodes complete frames with a supplied prepared dictionary, if any.
    pub fn decompress_using_ddict(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: Option<Arc<DecompressionDictionary>>,
    ) -> Result<usize> {
        self.decompress_multi_frame(src, dst, dictionary.map(FrameDictionary::Prepared))
    }

    pub fn estimate_stream_size(window_size: usize) -> Result<usize> {
        let output = decoding_buffer_size_min(window_size as u64, None)?;
        Self::estimate_size()
            .checked_add(window_size.min(MAX_BLOCK_SIZE))
            .and_then(|size| size.checked_add(output))
            .ok_or(CodecError::WindowTooLarge)
    }

    pub fn estimate_stream_size_from_frame(src: &[u8]) -> Result<usize> {
        let window_size = match probe_header(src, FrameFormat::Standard)? {
            HeaderProbe::Complete(FrameHeader::Standard { window_size, .. }) => window_size,
            HeaderProbe::Complete(FrameHeader::Skippable { .. }) => 0,
            HeaderProbe::NeedMore { .. } => return Err(CodecError::WrongSourceSize),
        };
        if window_size > 1u64 << MAX_WINDOW_LOG {
            return Err(CodecError::WindowTooLarge);
        }
        Self::estimate_stream_size(window_size as usize)
    }

    /// Starts synchronous decoding with the current format and attached dictionary.
    pub fn begin_bufferless(&mut self) -> Result<()> {
        if self.stream_active {
            return Err(CodecError::WrongStage);
        }
        let dictionary = self.get_ddict();
        self.decompress_begin_using_ddict(dictionary.as_ref());
        Ok(())
    }

    pub fn next_src_size_to_decompress(&self) -> usize {
        self.frame.expected
    }

    fn next_src_size_with_input(&self, available: usize) -> usize {
        let expected = self.next_src_size_to_decompress();
        if expected != 0
            && matches!(
                self.frame.stage,
                DecodeStage::DecompressBlock | DecodeStage::DecompressLastBlock
            )
            && self.frame.block_type == Some(BlockType::Raw)
        {
            available.clamp(1, expected)
        } else {
            expected
        }
    }

    pub fn next_input_type(&self) -> NextInputType {
        match self.frame.stage {
            DecodeStage::GetFrameHeaderSize | DecodeStage::DecodeFrameHeader => {
                NextInputType::FrameHeader
            }
            DecodeStage::DecodeBlockHeader => NextInputType::BlockHeader,
            DecodeStage::DecompressBlock => NextInputType::Block,
            DecodeStage::DecompressLastBlock => NextInputType::LastBlock,
            DecodeStage::CheckChecksum => NextInputType::Checksum,
            DecodeStage::DecodeSkippableHeader | DecodeStage::SkipFrame => {
                NextInputType::SkippableFrame
            }
        }
    }

    fn is_skip_frame(&self) -> bool {
        matches!(self.frame.stage, DecodeStage::SkipFrame)
    }

    /// Synchronously decodes the next requested input segment. Raw block
    /// payloads also accept nonempty fragments. For separate output segments,
    /// use [`Self::decompress_continue_segmented`].
    pub fn decompress_continue(
        &mut self,
        src: &[u8],
        output: &mut StableOutput<'_>,
    ) -> Result<usize> {
        self.decompress_continue_segmented(src, output, None)
    }

    /// Continues into a separate output segment without copying match history.
    /// Pass the preceding segment as `previous` when switching outputs, and
    /// keep passing it while appending to the new segment. Older segments are
    /// not used as history.
    pub fn decompress_continue_segmented(
        &mut self,
        src: &[u8],
        output: &mut StableOutput<'_>,
        previous: Option<&StableOutput<'_>>,
    ) -> Result<usize> {
        if self.stream_active {
            return Err(CodecError::WrongStage);
        }
        let written = self.decompress_continue_inner(
            ContinueInput::Bytes(src),
            &output.id,
            output.buffer,
            output.position,
            previous,
        )?;
        output.position += written;
        Ok(written)
    }

    fn decompress_continue_inner(
        &mut self,
        input: ContinueInput<'_>,
        output_id: &Arc<()>,
        output: &mut [u8],
        position: usize,
        previous: Option<&StableOutput<'_>>,
    ) -> Result<usize> {
        let size = match input {
            ContinueInput::Bytes(bytes) => bytes.len(),
            ContinueInput::Skipped(size) => size,
        };
        if size != self.next_src_size_with_input(size) {
            return Err(CodecError::WrongSourceSize);
        }
        self.frame.compressed_size = self.frame.compressed_size.wrapping_add(size as u64);

        if self.is_skip_frame() {
            self.frame.expected = 0;
            self.frame.stage = DecodeStage::GetFrameHeaderSize;
            return Ok(0);
        }
        let ContinueInput::Bytes(src) = input else {
            return Err(CodecError::WrongStage);
        };
        self.frame
            .history
            .check_continuity(output_id, position, output.len() - position);

        match self.frame.stage {
            DecodeStage::GetFrameHeaderSize => {
                if self.options.format == FrameFormat::Standard && is_skippable_frame(src) {
                    self.stream.header[..size].copy_from_slice(src);
                    self.frame.expected = SKIPPABLE_HEADER_SIZE - size;
                    self.frame.stage = DecodeStage::DecodeSkippableHeader;
                } else {
                    let header_size = frame_header_size_internal(src, self.options.format)?;
                    self.stream.header[..size].copy_from_slice(src);
                    self.frame.header_size = header_size;
                    self.frame.expected = header_size - size;
                    self.frame.stage = DecodeStage::DecodeFrameHeader;
                }
            }
            DecodeStage::DecodeFrameHeader => {
                let end = self.frame.header_size;
                self.stream.header[end - size..end].copy_from_slice(src);
                let header = self.stream.header;
                self.decode_frame_header(&header[..end])?;
                self.frame.expected = BLOCK_HEADER_SIZE;
                self.frame.stage = DecodeStage::DecodeBlockHeader;
            }
            DecodeStage::DecodeSkippableHeader => {
                self.stream.header[SKIPPABLE_HEADER_SIZE - size..SKIPPABLE_HEADER_SIZE]
                    .copy_from_slice(src);
                let mut reader = ByteReader::new(&self.stream.header[FRAME_MAGIC_SIZE..]);
                self.frame.expected = u32::from_le_bytes(reader.read_array()?) as usize;
                self.frame.stage = DecodeStage::SkipFrame;
            }
            DecodeStage::DecodeBlockHeader => {
                let Some(FrameHeader::Standard {
                    block_size_max,
                    checksum,
                    ..
                }) = self.frame.header
                else {
                    return Err(CodecError::WrongStage);
                };
                let (block, payload_size) = block::compressed_block_size(src)?;
                if payload_size > block_size_max {
                    return Err(CodecError::CorruptionDetected);
                }
                self.frame.block_type = Some(block.block_type);
                self.frame.rle_size = block.size as usize;
                if payload_size != 0 {
                    self.frame.expected = payload_size;
                    self.frame.stage = if block.last {
                        DecodeStage::DecompressLastBlock
                    } else {
                        DecodeStage::DecompressBlock
                    };
                } else {
                    self.advance_after_block(block.last, checksum);
                }
            }
            DecodeStage::DecompressBlock | DecodeStage::DecompressLastBlock => {
                let Some(FrameHeader::Standard {
                    block_size_max,
                    content_size,
                    checksum,
                    ..
                }) = self.frame.header
                else {
                    return Err(CodecError::WrongStage);
                };
                let (before, rest) = output.split_at_mut(position);
                let dst_len = block_size_max.min(rest.len());
                let (dst, after) = rest.split_at_mut(dst_len);
                let after_base = position + dst_len;
                let decoded = match self.frame.block_type {
                    Some(BlockType::Raw) => {
                        let decoded = copy_raw_block(dst, src)?;
                        self.frame.expected -= decoded;
                        Ok(decoded)
                    }
                    Some(BlockType::Rle) => {
                        self.frame.expected = 0;
                        let byte = *src.first().ok_or(CodecError::WrongSourceSize)?;
                        set_rle_block(dst, byte, self.frame.rle_size)
                    }
                    Some(BlockType::Compressed) => {
                        let history = self.frame.history.clone();
                        let output_bytes = |segment: &HistorySegment| {
                            let HistoryBuffer::Output(id) = &segment.buffer else {
                                return None;
                            };
                            if segment.bytes.is_empty() {
                                return Some(&[][..]);
                            }
                            if Arc::ptr_eq(id, output_id) {
                                if segment.bytes.end <= position {
                                    before.get(segment.bytes.clone())
                                } else if segment.bytes.end >= after_base {
                                    let start = segment.bytes.start.max(after_base);
                                    if start >= segment.bytes.end {
                                        Some(&[][..])
                                    } else {
                                        after.get(
                                            (start - after_base)..(segment.bytes.end - after_base),
                                        )
                                    }
                                } else {
                                    None
                                }
                            } else {
                                previous
                                    .filter(|out| Arc::ptr_eq(id, &out.id))?
                                    .written()
                                    .get(segment.bytes.clone())
                            }
                        };
                        let mut prefix = &[][..];
                        let mut external = &[][..];
                        if let Some(segment) = &history.prefix {
                            if let Some(dictionary) = segment.dictionary_bytes() {
                                external = dictionary;
                            } else {
                                prefix = output_bytes(segment)
                                    .ok_or(CodecError::WrongDestinationBuffer)?;
                            }
                        }
                        if let Some(segment) = &history.external {
                            external = segment
                                .dictionary_bytes()
                                .or_else(|| output_bytes(segment))
                                .ok_or(CodecError::WrongDestinationBuffer)?;
                        }
                        self.frame.expected = 0;
                        let mut cold = self.frame.dictionary_is_cold;
                        let decoded = block::decompress_block_internal(
                            &mut self.frame,
                            &block::BlockDecoders::default(),
                            src,
                            block::BlockOutput {
                                external,
                                prefix,
                                destination: dst,
                                write_offset: 0,
                            },
                            block_size_max,
                            block::StreamingOperation::Streaming,
                            &mut cold,
                        );
                        self.frame.dictionary_is_cold = cold;
                        decoded
                    }
                    None => return Err(CodecError::CorruptionDetected),
                }?;
                if decoded > block_size_max {
                    return Err(CodecError::CorruptionDetected);
                }
                self.frame.decoded_size += decoded as u64;
                if let Some(hash) = &mut self.frame.checksum {
                    hash.update(&dst[..decoded]);
                }
                self.frame
                    .history
                    .insert_block(output_id, position, decoded);
                if self.frame.expected == 0 {
                    let last = matches!(self.frame.stage, DecodeStage::DecompressLastBlock);
                    if last && content_size.is_some_and(|size| size != self.frame.decoded_size) {
                        return Err(CodecError::CorruptionDetected);
                    }
                    if last && !checksum {
                        self.trace_end(self.frame.decoded_size, self.frame.compressed_size, true);
                    }
                    self.advance_after_block(last, checksum);
                }
                return Ok(decoded);
            }
            DecodeStage::CheckChecksum => {
                let expected = u32::from_le_bytes(ByteReader::new(src).read_array()?);
                if self
                    .frame
                    .checksum
                    .as_ref()
                    .is_some_and(|hash| hash.digest() as u32 != expected)
                {
                    return Err(CodecError::ChecksumMismatch);
                }
                self.trace_end(self.frame.decoded_size, self.frame.compressed_size, true);
                self.frame.expected = 0;
                self.frame.stage = DecodeStage::GetFrameHeaderSize;
            }
            DecodeStage::SkipFrame => return Err(CodecError::WrongStage),
        }
        Ok(0)
    }

    fn advance_after_block(&mut self, last: bool, checksum: bool) {
        (self.frame.stage, self.frame.expected) = match (last, checksum) {
            (false, _) => (DecodeStage::DecodeBlockHeader, BLOCK_HEADER_SIZE),
            (true, true) => (DecodeStage::CheckChecksum, FRAME_CHECKSUM_SIZE),
            (true, false) => (DecodeStage::GetFrameHeaderSize, 0),
        };
    }

    /// Stops at one fully drained frame. Pass unread bytes to the next call;
    /// FrameFinished is not end-of-input. Skippable frames produce no output.
    /// With stable output enabled, use [`Self::decode_step_stable`] across calls.
    pub fn decode_step(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
    ) -> Result<StreamProgress<DecodeStatus>> {
        let (mut consumed, mut produced) = (0, 0);
        let status = self.decode_step_simple_args(src, &mut consumed, dst, &mut produced)?;
        Ok(StreamProgress {
            consumed,
            produced,
            status,
        })
    }

    /// Performs one buffered streaming step using cursors into the original buffers.
    /// With stable output enabled, use [`Self::decode_step_stable_simple_args`].
    pub fn decode_step_simple_args(
        &mut self,
        src: &[u8],
        src_pos: &mut usize,
        dst: &mut [u8],
        dst_pos: &mut usize,
    ) -> Result<DecodeStatus> {
        self.decompress_stream(src, src_pos, dst, dst_pos, None)
    }

    /// Reuses the same destination and cursor in stable-output mode.
    pub fn decode_step_stable(
        &mut self,
        src: &[u8],
        output: &mut StableOutput<'_>,
    ) -> Result<StreamProgress<DecodeStatus>> {
        let start = output.position;
        let (mut consumed, mut position) = (0, start);
        let status =
            self.decode_step_stable_simple_args(src, &mut consumed, output, &mut position)?;
        Ok(StreamProgress {
            consumed,
            produced: position - start,
            status,
        })
    }

    /// Performs one streaming step with explicit cursors and a retained
    /// destination owner. The supplied output cursor must match the preceding
    /// call's cursor while a stable-output frame is in progress.
    pub fn decode_step_stable_simple_args(
        &mut self,
        src: &[u8],
        src_pos: &mut usize,
        output: &mut StableOutput<'_>,
        dst_pos: &mut usize,
    ) -> Result<DecodeStatus> {
        let start = *dst_pos;
        let status = self.decompress_stream(src, src_pos, output.buffer, dst_pos, Some(&output.id));
        if status.is_ok() || *dst_pos != start {
            output.position = *dst_pos;
        }
        status
    }

    /// Returns the currently buffered, unconsumed decompressed bytes inside the
    /// decoder's internal ring buffer without advancing the stream.
    ///
    /// Use [`Self::consume_output`] to release bytes after reading them.
    #[inline]
    pub fn pending_output(&self) -> &[u8] {
        &self.stream.output[self.stream.pending_output.clone()]
    }

    /// Marks `amount` bytes of [`Self::pending_output`] as consumed.
    ///
    /// `amount` is clamped to `self.pending_output().len()`. Once all pending
    /// bytes have been consumed, the internal ring buffer retains window
    /// history (wrapping with zero memmove when space permits) and becomes
    /// ready to decode the next block or report [`DecodeStatus::FrameFinished`].
    pub fn consume_output(&mut self, amount: usize) {
        let pending = &mut self.stream.pending_output;
        let advance = amount.min(pending.len());
        pending.start += advance;
        if advance != 0 {
            self.stream.no_forward_progress = 0;
        }
        if pending.start < pending.end {
            return;
        }
        // Keep `PendingCompletion::FrameFinished` intact until the next decode step
        // so `FrameFinished` is emitted exactly once with an empty output slice.
        if !matches!(
            self.stream.pending_completion,
            PendingCompletion::FrameFinished
        ) {
            self.advance_drained_stage();
        }
    }

    fn advance_drained_stage(&mut self) {
        debug_assert!(self.stream.pending_output.is_empty());
        match self.stream.pending_completion {
            PendingCompletion::FrameFinished => {
                self.stream.pending_completion = PendingCompletion::None;
                self.stream.stage = StreamStage::Init;
                self.stream_active = false;
                self.frame.expected = 0;
            }
            PendingCompletion::Legacy { .. } => {
                self.stream.pending_completion = PendingCompletion::None;
                self.stream.stage = StreamStage::Legacy;
            }
            PendingCompletion::None => {
                if matches!(self.stream.stage, StreamStage::Flush) {
                    self.retain_stream_history();
                    self.stream.stage = StreamStage::Read;
                }
            }
        }
    }

    fn start_stream_if_init(&mut self) {
        if matches!(self.stream.stage, StreamStage::Init) {
            self.stream_active = true;
            self.stream.stage = StreamStage::LoadHeader;
            self.stream.header_loaded = 0;
            self.stream.input.clear();
            self.stream.skipped_input = 0;
            self.stream.pending_output = 0..0;
            self.stream.hostage_byte = false;
            self.stream.pending_completion = PendingCompletion::None;
        }
    }

    fn step_load_header(
        &mut self,
        src: &[u8],
        input_start: usize,
        ip: &mut usize,
        partial_error_src_pos: Option<&mut usize>,
    ) -> Result<LoadHeaderOutcome> {
        let format = self.options.format;
        let loaded = self.stream.header_loaded;
        let probe = self
            .frame
            .probe_header(&self.stream.header[..loaded], format);
        self.select_frame_ddict(self.frame.header_dictionary_id);
        match probe {
            Ok(HeaderProbe::Complete(header)) => Ok(LoadHeaderOutcome::Complete { header, loaded }),
            Ok(HeaderProbe::NeedMore { required }) => {
                let copied = (required - loaded).min(src.len() - *ip);
                self.stream.header[loaded..loaded + copied]
                    .copy_from_slice(&src[*ip..*ip + copied]);
                self.stream.header_loaded += copied;
                *ip += copied;
                if self.stream.header_loaded < required {
                    if let Some(pos) = partial_error_src_pos {
                        *pos = *ip;
                    }
                    self.frame
                        .probe_header(&self.stream.header[..self.stream.header_loaded], format)?;
                    return Ok(LoadHeaderOutcome::NeedMore {
                        next_input_hint: required.max(starting_input_length(format) + 1)
                            - self.stream.header_loaded
                            + BLOCK_HEADER_SIZE,
                    });
                }
                Ok(LoadHeaderOutcome::Continue)
            }
            Err(error) => {
                let version = (format == FrameFormat::Standard)
                    .then(|| crate::legacy::detect_version(&src[input_start..]))
                    .flatten()
                    .ok_or(error)?;
                let dictionary = self.get_ddict();
                if self.fixed_workspace.is_some() {
                    return Err(CodecError::AllocationFailed);
                }
                let bytes = dictionary.as_deref().map(DecompressionDictionary::content);
                // The legacy stream dispatcher deliberately ignores dictionary-init
                // errors; the decoder continues with the state left by that version.
                if let Some(legacy) = &mut self._legacy {
                    legacy.reset_compat(version, bytes)?;
                } else {
                    let (legacy, _) = crate::legacy::LegacyDecoder::new_compat(version, bytes)?;
                    self._legacy = Some(legacy);
                }
                *ip = input_start;
                self.frame.expected = 0;
                self.stream.stage = StreamStage::Legacy;
                Ok(LoadHeaderOutcome::Continue)
            }
        }
    }

    fn finish_load_header(&mut self, header: FrameHeader, loaded: usize) -> Result<()> {
        let dictionary = self.get_ddict();
        self.decompress_begin_using_ddict(dictionary.as_ref());
        self.prepare_stream_frame(header, loaded)?;
        self.stream.stage = StreamStage::Read;
        Ok(())
    }

    fn buffer_load_input(&mut self, src: &[u8], ip: &mut usize) -> Result<LoadInputOutcome> {
        let needed = self.next_src_size_to_decompress();
        if self.is_skip_frame() {
            let copied = (needed - self.stream.skipped_input).min(src.len() - *ip);
            self.stream.skipped_input += copied;
            *ip += copied;
            if self.stream.skipped_input != needed {
                return Ok(LoadInputOutcome::NeedMore);
            }
            self.stream.skipped_input = 0;
            return Ok(LoadInputOutcome::Skipped(needed));
        }
        let remaining = needed - self.stream.input.len();
        if needed > self.stream.input.capacity() {
            return Err(CodecError::CorruptionDetected);
        }
        let copied = remaining.min(src.len() - *ip);
        self.stream.input.extend_from_slice(&src[*ip..*ip + copied]);
        *ip += copied;
        if remaining != copied {
            return Ok(LoadInputOutcome::NeedMore);
        }
        Ok(LoadInputOutcome::Buffered)
    }

    /// Performs one zero-copy streaming decompression step, returning a slice
    /// borrowed directly from the decoder's internal ring buffer.
    ///
    /// Unlike [`Self::decode_step`], decoded blocks are not copied into a
    /// caller-provided destination buffer. Instead, the returned
    /// [`BorrowedDecodeStep::output`] borrows straight from the ring buffer
    /// until released with [`Self::consume_output`].
    ///
    /// - If unconsumed output is still pending from a prior step, this method
    ///   does not overwrite the ring buffer and immediately returns that
    ///   remaining slice with `consumed == 0`. Calling repeatedly without
    ///   consuming output eventually returns [`CodecError::NoProgressDestinationFull`].
    /// - Stops at most at one frame boundary. Matching [`Self::decode_step`],
    ///   [`DecodeStatus::FrameFinished`] is reported only once all pending
    ///   output for that frame has been consumed (`output.is_empty()`), leaving
    ///   the decoder idle and ready for reconfiguration or a concatenated frame.
    ///   While the final block of a frame still awaits consumption, this method
    ///   returns `DecodeStatus::InProgress { next_input_hint: 0 }`.
    /// - Skippable frames and empty frames return `output.is_empty()` with
    ///   [`DecodeStatus::FrameFinished`] immediately.
    /// - Returns [`CodecError::WrongDestinationBuffer`] if stable-output mode is
    ///   enabled on this decoder.
    ///
    /// # Example
    ///
    /// ```rust
    /// use zstdr::{compress, compress_bound, DecodeStatus, Decoder, DecoderOptions, DEFAULT_COMPRESSION_LEVEL};
    ///
    /// # fn main() -> zstdr::Result<()> {
    /// let input = b"zero-copy streaming decode avoids copying decoded blocks twice!";
    /// let mut compressed = vec![0u8; compress_bound(input.len())?];
    /// let written = compress(input, &mut compressed, DEFAULT_COMPRESSION_LEVEL)?;
    ///
    /// let mut decoder = Decoder::new(DecoderOptions::default())?;
    /// let mut restored = Vec::new();
    /// let mut pos = 0;
    /// loop {
    ///     let step = decoder.decode_step_borrowed(&compressed[pos..written])?;
    ///     pos += step.consumed;
    ///     let done = step.status == DecodeStatus::FrameFinished;
    ///     if !step.output.is_empty() {
    ///         let out_len = step.output.len();
    ///         restored.extend_from_slice(step.output);
    ///         decoder.consume_output(out_len);
    ///     }
    ///     if done && pos == written {
    ///         break;
    ///     }
    /// }
    /// assert_eq!(restored, input);
    /// # Ok(())
    /// # }
    /// ```
    pub fn decode_step_borrowed(&mut self, src: &[u8]) -> Result<BorrowedDecodeStep<'_>> {
        if self.additional_parameters.stable_output {
            return Err(CodecError::WrongDestinationBuffer);
        }

        if !self.stream.pending_output.is_empty() {
            self.stream.no_forward_progress += 1;
            if self.stream.no_forward_progress >= NO_FORWARD_PROGRESS_MAX {
                return Err(CodecError::NoProgressDestinationFull);
            }
            return Ok(BorrowedDecodeStep {
                consumed: 0,
                output: &self.stream.output[self.stream.pending_output.clone()],
                status: DecodeStatus::InProgress {
                    next_input_hint: self.borrowed_next_input_hint(),
                },
            });
        }

        if matches!(
            self.stream.pending_completion,
            PendingCompletion::FrameFinished
        ) {
            self.advance_drained_stage();
            self.stream.no_forward_progress = 0;
            return Ok(BorrowedDecodeStep {
                consumed: 0,
                output: &[],
                status: DecodeStatus::FrameFinished,
            });
        }
        self.advance_drained_stage();

        if self.stream.hostage_byte && !matches!(self.stream.stage, StreamStage::Init) {
            if src.is_empty() {
                self.stream.no_forward_progress += 1;
                if self.stream.no_forward_progress >= NO_FORWARD_PROGRESS_MAX {
                    return Err(CodecError::NoProgressInputEmpty);
                }
                return Ok(BorrowedDecodeStep {
                    consumed: 0,
                    output: &[],
                    status: DecodeStatus::InProgress { next_input_hint: 1 },
                });
            }
            self.stream.hostage_byte = false;
            self.stream.stage = StreamStage::Init;
            self.stream_active = false;
            self.stream.no_forward_progress = 0;
            return Ok(BorrowedDecodeStep {
                consumed: 1,
                output: &[],
                status: DecodeStatus::FrameFinished,
            });
        }

        self.start_stream_if_init();
        let mut ip = 0usize;

        loop {
            match self.stream.stage {
                StreamStage::Init => return Err(CodecError::WrongStage),
                StreamStage::LoadHeader => match self.step_load_header(src, 0, &mut ip, None)? {
                    LoadHeaderOutcome::Complete { header, loaded } => {
                        self.finish_load_header(header, loaded)?;
                    }
                    LoadHeaderOutcome::NeedMore { next_input_hint } => {
                        if ip == 0 {
                            self.stream.no_forward_progress += 1;
                            if self.stream.no_forward_progress >= NO_FORWARD_PROGRESS_MAX
                                && src.is_empty()
                            {
                                return Err(CodecError::NoProgressInputEmpty);
                            }
                        } else {
                            self.stream.no_forward_progress = 0;
                        }
                        return Ok(BorrowedDecodeStep {
                            consumed: ip,
                            output: &[],
                            status: DecodeStatus::InProgress { next_input_hint },
                        });
                    }
                    LoadHeaderOutcome::Continue => continue,
                },
                StreamStage::Read => {
                    let available = src.len() - ip;
                    let needed = self.next_src_size_with_input(available);
                    if needed == 0 {
                        break;
                    }
                    if needed <= available {
                        self.decompress_continue_into_ring(ContinueInput::Bytes(
                            &src[ip..ip + needed],
                        ))?;
                        ip += needed;
                        if matches!(self.stream.stage, StreamStage::Flush) {
                            self.try_verify_inline_checksum(src, &mut ip)?;
                            break;
                        }
                    } else if available == 0 {
                        break;
                    } else {
                        self.stream.stage = StreamStage::Load;
                    }
                }
                StreamStage::Load => match self.buffer_load_input(src, &mut ip)? {
                    LoadInputOutcome::NeedMore => break,
                    LoadInputOutcome::Skipped(needed) => {
                        self.decompress_continue_into_ring(ContinueInput::Skipped(needed))?;
                    }
                    LoadInputOutcome::Buffered => {
                        let mut input = std::mem::take(&mut self.stream.input);
                        let result =
                            self.decompress_continue_into_ring(ContinueInput::Bytes(&input));
                        input.clear();
                        self.stream.input = input;
                        result?;
                        if matches!(self.stream.stage, StreamStage::Flush) {
                            self.try_verify_inline_checksum(src, &mut ip)?;
                            break;
                        }
                    }
                },
                StreamStage::Flush => break,
                StreamStage::Legacy => {
                    if self.stream.output.len() < MAX_BLOCK_SIZE {
                        let mut output = Vec::new();
                        output.try_reserve_exact(MAX_BLOCK_SIZE)?;
                        output.resize(MAX_BLOCK_SIZE, 0);
                        self.stream.output = output;
                    }
                    let legacy = self
                        ._legacy
                        .as_mut()
                        .ok_or(CodecError::MissingInitialization)?;
                    let mut output = std::mem::take(&mut self.stream.output);
                    let progress = legacy.decode_step(&src[ip..], &mut output);
                    self.stream.output = output;
                    let progress = progress?;
                    ip += progress.consumed;
                    self.stream.pending_output = 0..progress.produced;
                    if ip == 0 && progress.produced == 0 {
                        self.stream.no_forward_progress += 1;
                        if self.stream.no_forward_progress >= NO_FORWARD_PROGRESS_MAX
                            && src.is_empty()
                        {
                            return Err(CodecError::NoProgressInputEmpty);
                        }
                    } else {
                        self.stream.no_forward_progress = 0;
                    }
                    let status = match progress.status {
                        DecodeStatus::FrameFinished => {
                            if progress.produced == 0 {
                                self.stream.stage = StreamStage::Init;
                                self.stream_active = false;
                                self.frame.expected = 0;
                                DecodeStatus::FrameFinished
                            } else {
                                self.stream.pending_completion = PendingCompletion::FrameFinished;
                                self.stream.stage = StreamStage::Flush;
                                DecodeStatus::InProgress { next_input_hint: 0 }
                            }
                        }
                        DecodeStatus::InProgress { next_input_hint } => {
                            if progress.produced != 0 {
                                self.stream.pending_completion =
                                    PendingCompletion::Legacy { next_input_hint };
                                self.stream.stage = StreamStage::Flush;
                            }
                            DecodeStatus::InProgress { next_input_hint }
                        }
                    };
                    return Ok(BorrowedDecodeStep {
                        consumed: ip,
                        output: &self.stream.output[self.stream.pending_output.clone()],
                        status,
                    });
                }
            }
        }

        let produced = self.stream.pending_output.len();
        if ip == 0 && produced == 0 {
            self.stream.no_forward_progress += 1;
            if self.stream.no_forward_progress >= NO_FORWARD_PROGRESS_MAX && src.is_empty() {
                return Err(CodecError::NoProgressInputEmpty);
            }
        } else {
            self.stream.no_forward_progress = 0;
        }

        let hint = self.next_src_size_to_decompress();
        let status = if hint == 0 {
            if produced == 0 {
                self.stream.stage = StreamStage::Init;
                self.stream_active = false;
                self.stream.pending_completion = PendingCompletion::None;
                DecodeStatus::FrameFinished
            } else {
                self.stream.pending_completion = PendingCompletion::FrameFinished;
                DecodeStatus::InProgress { next_input_hint: 0 }
            }
        } else {
            DecodeStatus::InProgress {
                next_input_hint: self.borrowed_next_input_hint(),
            }
        };
        Ok(BorrowedDecodeStep {
            consumed: ip,
            output: &self.stream.output[self.stream.pending_output.clone()],
            status,
        })
    }

    fn borrowed_next_input_hint(&self) -> usize {
        match self.stream.pending_completion {
            PendingCompletion::FrameFinished => return 0,
            PendingCompletion::Legacy { next_input_hint } => return next_input_hint,
            PendingCompletion::None => {}
        }
        if self.stream.hostage_byte && !matches!(self.stream.stage, StreamStage::Init) {
            return 1;
        }
        let mut hint = self.next_src_size_to_decompress();
        if hint == 0 {
            return 0;
        }
        hint += BLOCK_HEADER_SIZE * usize::from(self.next_input_type() == NextInputType::Block);
        hint.saturating_sub(self.stream.input.len() + self.stream.skipped_input)
    }

    fn decompress_continue_into_ring(&mut self, input: ContinueInput<'_>) -> Result<()> {
        let start = self.stream.pending_output.start;
        let id = Arc::clone(&self.stream.output_id);
        let mut output = std::mem::take(&mut self.stream.output);
        let result = self.decompress_continue_inner(input, &id, &mut output, start, None);
        self.stream.output = output;
        let written = result?;
        self.stream.pending_output.end = start + written;
        self.stream.stage = if written == 0 {
            StreamStage::Read
        } else {
            StreamStage::Flush
        };
        Ok(())
    }

    /// If the frame just finished its final block and all trailing checksum
    /// bytes are already present in `src[ip..]`, verify the checksum right away
    /// without disturbing `self.stream.pending_output`.
    fn try_verify_inline_checksum(&mut self, src: &[u8], ip: &mut usize) -> Result<()> {
        if !matches!(self.frame.stage, DecodeStage::CheckChecksum) {
            return Ok(());
        }
        let needed = self.frame.expected;
        if needed == 0 || src.len() - *ip < needed {
            return Ok(());
        }
        let pos = self.stream.pending_output.end;
        let id = Arc::clone(&self.stream.output_id);
        let mut output = std::mem::take(&mut self.stream.output);
        let result = self.decompress_continue_inner(
            ContinueInput::Bytes(&src[*ip..*ip + needed]),
            &id,
            &mut output,
            pos,
            None,
        );
        self.stream.output = output;
        match result {
            Ok(_) => {
                *ip += needed;
                Ok(())
            }
            Err(error) => {
                // Do not expose trailing bytes from a frame whose checksum failed.
                self.stream.pending_output = 0..0;
                self.stream.pending_completion = PendingCompletion::None;
                self.stream.stage = StreamStage::Read;
                Err(error)
            }
        }
    }

    fn decompress_stream(
        &mut self,
        src: &[u8],
        src_pos: &mut usize,
        dst: &mut [u8],
        dst_pos: &mut usize,
        output_id: Option<&Arc<()>>,
    ) -> Result<DecodeStatus> {
        let (input_start, output_start) = (*src_pos, *dst_pos);
        if input_start > src.len() {
            return Err(CodecError::WrongSourceSize);
        }
        if output_start > dst.len() {
            return Err(CodecError::DestinationTooSmall);
        }
        let stable = self.additional_parameters.stable_output;
        if stable {
            let id = output_id.ok_or(CodecError::WrongDestinationBuffer)?;
            let cursor = StableOutputCursor {
                buffer_id: Arc::clone(id),
                position: output_start,
                size: dst.len(),
            };
            if self.stream_active {
                let expected = self
                    .stream
                    .expected_output
                    .as_ref()
                    .ok_or(CodecError::WrongDestinationBuffer)?;
                self.check_out_buffer(expected, &cursor)?;
            } else {
                self.stream.expected_output = Some(cursor);
            }
        }

        if self.stream.pending_output.is_empty()
            && matches!(
                self.stream.pending_completion,
                PendingCompletion::FrameFinished
            )
        {
            self.advance_drained_stage();
            self.stream.no_forward_progress = 0;
            return Ok(DecodeStatus::FrameFinished);
        }

        let format = self.options.format;
        self.start_stream_if_init();
        let mut ip = input_start;
        let mut op = output_start;
        let header_started_here = self.stream.header_loaded == 0;

        loop {
            match self.stream.stage {
                StreamStage::Init => return Err(CodecError::WrongStage),
                StreamStage::LoadHeader => {
                    let (header, loaded) =
                        match self.step_load_header(src, input_start, &mut ip, Some(src_pos))? {
                            LoadHeaderOutcome::Complete { header, loaded } => (header, loaded),
                            LoadHeaderOutcome::NeedMore { next_input_hint } => {
                                *src_pos = ip;
                                return Ok(DecodeStatus::InProgress { next_input_hint });
                            }
                            LoadHeaderOutcome::Continue => continue,
                        };
                    if let FrameHeader::Standard {
                        content_size: Some(size),
                        ..
                    } = header
                    {
                        if size <= (dst.len() - op) as u64 {
                            if header_started_here {
                                if let Ok(extent) =
                                    frame_compressed_size_advanced(&src[input_start..], format)
                                {
                                    let dictionary = self.get_ddict();
                                    let frame_end = input_start + extent;
                                    op += self.decompress_using_ddict(
                                        &src[input_start..frame_end],
                                        &mut dst[op..],
                                        dictionary,
                                    )?;
                                    ip = frame_end;
                                    self.frame.expected = 0;
                                    break;
                                }
                            }
                        } else if stable {
                            return Err(CodecError::DestinationTooSmall);
                        }
                    }

                    self.finish_load_header(header, loaded)?;
                }
                StreamStage::Read => {
                    let available = src.len() - ip;
                    let needed = self.next_src_size_with_input(available);
                    if needed == 0 {
                        break;
                    }
                    if needed <= available {
                        self.decompress_continue_stream(
                            ContinueInput::Bytes(&src[ip..ip + needed]),
                            dst,
                            &mut op,
                            output_id,
                        )?;
                        ip += needed;
                    } else if available == 0 {
                        break;
                    } else {
                        self.stream.stage = StreamStage::Load;
                    }
                }
                StreamStage::Load => match self.buffer_load_input(src, &mut ip)? {
                    LoadInputOutcome::NeedMore => break,
                    LoadInputOutcome::Skipped(needed) => {
                        self.decompress_continue_stream(
                            ContinueInput::Skipped(needed),
                            dst,
                            &mut op,
                            output_id,
                        )?;
                    }
                    LoadInputOutcome::Buffered => {
                        let mut input = std::mem::take(&mut self.stream.input);
                        let result = self.decompress_continue_stream(
                            ContinueInput::Bytes(&input),
                            dst,
                            &mut op,
                            output_id,
                        );
                        input.clear();
                        self.stream.input = input;
                        result?;
                    }
                },
                StreamStage::Flush => {
                    let pending = &mut self.stream.pending_output;
                    let flushed = pending.len().min(dst.len() - op);
                    dst[op..op + flushed].copy_from_slice(
                        &self.stream.output[pending.start..pending.start + flushed],
                    );
                    pending.start += flushed;
                    op += flushed;
                    if pending.start != pending.end {
                        break;
                    }
                    let frame_done = matches!(
                        self.stream.pending_completion,
                        PendingCompletion::FrameFinished
                    );
                    self.advance_drained_stage();
                    if frame_done {
                        break;
                    }
                }
                StreamStage::Legacy => {
                    let legacy = self
                        ._legacy
                        .as_mut()
                        .ok_or(CodecError::MissingInitialization)?;
                    let progress = legacy.decode_step(&src[ip..], &mut dst[op..])?;
                    *src_pos = ip + progress.consumed;
                    *dst_pos = op + progress.produced;
                    // Legacy returns before the modern stream saves its output cursor.
                    if progress.status == DecodeStatus::FrameFinished {
                        self.stream.stage = StreamStage::Init;
                        self.stream_active = false;
                        self.frame.expected = 0;
                    }
                    return Ok(progress.status);
                }
            }
        }

        *src_pos = ip;
        *dst_pos = op;
        if let Some(expected) = &mut self.stream.expected_output {
            expected.position = op;
        }
        if ip == input_start && op == output_start {
            self.stream.no_forward_progress += 1;
            if self.stream.no_forward_progress >= NO_FORWARD_PROGRESS_MAX {
                if op == dst.len() {
                    return Err(CodecError::NoProgressDestinationFull);
                }
                if ip == src.len() {
                    return Err(CodecError::NoProgressInputEmpty);
                }
            }
        } else {
            self.stream.no_forward_progress = 0;
        }

        match self.stream.pending_completion {
            PendingCompletion::Legacy { next_input_hint } => {
                return Ok(DecodeStatus::InProgress { next_input_hint });
            }
            PendingCompletion::FrameFinished if !self.stream.pending_output.is_empty() => {
                return Ok(DecodeStatus::InProgress { next_input_hint: 1 });
            }
            _ => {}
        }

        let mut hint = self.next_src_size_to_decompress();
        if hint == 0 {
            if self.stream.pending_output.is_empty() {
                if !self.stream.hostage_byte || ip < src.len() {
                    *src_pos += usize::from(self.stream.hostage_byte);
                    self.stream.hostage_byte = false;
                    self.stream.stage = StreamStage::Init;
                    self.stream_active = false;
                    return Ok(DecodeStatus::FrameFinished);
                }
            } else if !self.stream.hostage_byte
                && !matches!(
                    self.stream.pending_completion,
                    PendingCompletion::FrameFinished
                )
            {
                // Leave the last input byte with the caller until all output has drained.
                *src_pos -= 1;
                self.stream.hostage_byte = true;
            }
            hint = 1;
        } else {
            hint += BLOCK_HEADER_SIZE * usize::from(self.next_input_type() == NextInputType::Block);
            hint -= self.stream.input.len() + self.stream.skipped_input;
        }
        Ok(DecodeStatus::InProgress {
            next_input_hint: hint,
        })
    }

    fn prepare_stream_frame(&mut self, header: FrameHeader, header_size: usize) -> Result<()> {
        let (window_size, content_size, block_size_max) = match header {
            FrameHeader::Standard { .. } => {
                let bytes = self.stream.header;
                self.decode_frame_header(&bytes[..header_size])?;
                let Some(FrameHeader::Standard {
                    window_size,
                    content_size,
                    block_size_max,
                    ..
                }) = &mut self.frame.header
                else {
                    return Err(CodecError::WrongStage);
                };
                *window_size = (*window_size).max(1 << MIN_WINDOW_LOG);
                if let Some(limit) = self.additional_parameters.max_block_size {
                    *block_size_max = (*block_size_max).min(limit);
                }
                self.frame.stage = DecodeStage::DecodeBlockHeader;
                self.frame.expected = BLOCK_HEADER_SIZE;
                (*window_size, *content_size, *block_size_max)
            }
            FrameHeader::Skippable { payload_size, .. } => {
                self.frame.header = Some(header);
                self.frame.stage = DecodeStage::SkipFrame;
                self.frame.expected = payload_size as usize;
                (1 << MIN_WINDOW_LOG, Some(u64::from(payload_size)), 0)
            }
        };
        if window_size
            > self
                .options
                .max_window_size
                .unwrap_or(DEFAULT_WINDOW_SIZE_LIMIT) as u64
        {
            return Err(CodecError::WindowTooLarge);
        }
        let input_size = block_size_max.max(FRAME_CHECKSUM_SIZE);
        let output_size = if self.additional_parameters.stable_output {
            0
        } else {
            decoding_buffer_size_internal(window_size, content_size, block_size_max)?
        };
        let current = (self.stream.input.capacity(), self.stream.output.len());
        update_oversized_duration(
            &mut self.stream.oversized_duration,
            current,
            (input_size, output_size),
        );
        if current.0 < input_size
            || current.1 < output_size
            || is_oversized_too_long(self.stream.oversized_duration)
        {
            self.check_stream_workspace(input_size, output_size)?;
            let mut input = Vec::new();
            input.try_reserve_exact(input_size)?;
            let mut output = Vec::new();
            output.try_reserve_exact(output_size)?;
            output.resize(output_size, 0);
            self.stream.input = input;
            self.stream.output = output;
        }
        Ok(())
    }

    fn decompress_continue_stream(
        &mut self,
        input: ContinueInput<'_>,
        dst: &mut [u8],
        position: &mut usize,
        output_id: Option<&Arc<()>>,
    ) -> Result<()> {
        if self.additional_parameters.stable_output {
            let id = output_id.ok_or(CodecError::WrongDestinationBuffer)?;
            *position += self.decompress_continue_inner(input, id, dst, *position, None)?;
            self.stream.stage = StreamStage::Read;
            Ok(())
        } else {
            self.decompress_continue_into_ring(input)
        }
    }

    fn retain_stream_history(&mut self) {
        let Some(FrameHeader::Standard {
            content_size,
            window_size,
            block_size_max,
            ..
        }) = self.frame.header
        else {
            return;
        };
        let end = self.stream.pending_output.end;
        let window_usize = usize::try_from(window_size).unwrap_or(usize::MAX);
        // Once the contiguous prefix covers the full window, wrapped tail
        // history in the same ring buffer is no longer needed.
        if let Some(prefix) = &self.frame.history.prefix {
            if matches!(&prefix.buffer, HistoryBuffer::Output(id) if Arc::ptr_eq(id, &self.stream.output_id))
                && prefix.bytes.len() >= window_usize
            {
                self.frame.history.external = None;
            }
        }
        let capacity = self.stream.output.len();
        if content_size.is_none_or(|size| (capacity as u64) < size)
            && capacity - end < block_size_max
        {
            let retained = end.min(window_usize);
            if end >= retained.saturating_add(block_size_max) {
                // Wrap to offset 0 with zero memmove: the trailing window stays
                // in place as `external` history, strictly disjoint from the
                // next block's `[0..block_size_max]` destination slice.
                let id = Arc::clone(&self.stream.output_id);
                self.frame.history.external = Some(HistorySegment {
                    buffer: HistoryBuffer::Output(Arc::clone(&id)),
                    bytes: (end - retained)..end,
                });
                self.frame.history.prefix = Some(HistorySegment {
                    buffer: HistoryBuffer::Output(id),
                    bytes: 0..0,
                });
                self.stream.pending_output = 0..0;
            } else {
                // Fallback compaction when the ring buffer is smaller than window + block.
                self.stream.output.copy_within(end - retained..end, 0);
                self.frame.history.external = None;
                if let Some(prefix) = &mut self.frame.history.prefix {
                    prefix.bytes = 0..retained;
                }
                self.stream.pending_output = retained..retained;
            }
        }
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
    fn frame_size_queries_distinguish_known_unknown_and_skipped_data() {
        let known = b"\x28\xb5\x2f\xfd\x20\x03\x19\0\0abc";
        let skip = b"\x5d\x2a\x4d\x18\x02\0\0\0xx";
        let unknown = b"\x28\xb5\x2f\xfd\0\0\x13\0\0!";
        let mut frames = [known.as_slice(), skip, known].concat();
        assert_eq!(decompressed_size(&frames), Ok(Some(6)));
        assert_eq!(get_decompressed_size(&frames), 3);

        frames.extend_from_slice(unknown);
        assert_eq!(decompressed_size(&frames), Ok(None));
        assert_eq!(decompress_bound(&frames), Ok(1030));
        assert_eq!(decompression_margin(&frames), Ok(1024 + 3 * 9 + skip.len()));
        assert_eq!(decompressed_size(&unknown[..6]), Ok(None));
        assert_eq!(get_decompressed_size(&known[..5]), 0);

        frames.pop();
        assert!(decompress_bound(&frames).is_err());
        assert_eq!(
            decompression_margin(&frames),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            decompressed_size(&skip[..9]),
            Err(CodecError::WrongSourceSize)
        );

        let mut oversized = b"\x28\xb5\x2f\xfd\xe0".to_vec();
        oversized.extend_from_slice(&(u64::MAX - 2).to_le_bytes());
        oversized.extend_from_slice(b"\x01\0\0"); // A scan does not decode the block.
        oversized.extend_from_slice(known);
        assert_eq!(
            decompressed_size(&oversized),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(decompress_bound(&oversized), Ok(0));
    }

    fn mixed_frame_with_checksum() -> Vec<u8> {
        let mut frame = vec![
            0x28, 0xB5, 0x2F, 0xFD, 0x24, 9, // Single segment with checksum.
            0x20, 0, 0, b'a', b'b', b'c', b'd', // Four raw history bytes.
            0x3C, 0, 0, 0, 1, 0x54, 0, 0, 0, 1, // Repeat offset 4, match length 3.
            0x13, 0, 0, b'!', // Last block: two RLE bytes.
        ];
        frame.extend_from_slice(&(xxh64(b"abcdabc!!", 0) as u32).to_le_bytes());
        frame
    }

    #[test]
    fn streaming_mixes_block_types_across_single_byte_inputs_and_outputs() {
        let frame = mixed_frame_with_checksum();
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let (mut consumed, mut restored) = (0, Vec::new());
        for _ in 0..frame.len() * 2 {
            let mut out = [0];
            let end = (consumed + 1).min(frame.len());
            let progress = decoder
                .decode_step(&frame[consumed..end], &mut out)
                .unwrap();
            consumed += progress.consumed;
            restored.extend_from_slice(&out[..progress.produced]);
            if progress.status == DecodeStatus::FrameFinished {
                assert_eq!(consumed, frame.len());
                assert_eq!(restored, b"abcdabc!!");
                return;
            }
        }
        panic!("fragmented frame did not finish");
    }

    #[test]
    fn simple_args_holds_last_byte_until_flush_and_leaves_following_frame_unread() {
        let skip = b"\x5d\x2a\x4d\x18\x02\0\0\0xx";
        let src = [
            b"unused".as_slice(),
            b"\x28\xb5\x2f\xfd\x20\x03\x19\0\0abc",
            skip,
        ]
        .concat();
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let (mut ip, mut op) = (6, 1);
        let mut dst = [b'!'; 5];
        let pending = Ok(DecodeStatus::InProgress { next_input_hint: 1 });
        assert_eq!(
            decoder.decode_step_simple_args(&src, &mut ip, &mut dst[..2], &mut op),
            pending
        );
        assert_eq!((ip, op), (17, 2));
        assert_eq!(
            decoder.decode_step_simple_args(&src[..ip], &mut ip, &mut dst, &mut op),
            pending
        );
        assert_eq!((ip, op), (17, 4));
        assert_eq!(
            decoder.decode_step_simple_args(&src, &mut ip, &mut dst, &mut op),
            Ok(DecodeStatus::FrameFinished)
        );
        assert_eq!((ip, op, &dst), (18, 4, b"!abc!"));

        assert_eq!(get_dict_id_from_frame(skip), 13);
        assert_eq!(get_dict_id_from_frame(&skip[..7]), 0);
        let partial = decoder
            .decode_step(&src[ip..src.len() - 1], &mut [])
            .unwrap();
        assert_eq!(partial.consumed, skip.len() - 1);
        assert_eq!(get_dict_id_from_frame(b"\x28\xb5\x2f\xfd\x21\x07\x08"), 7);
        let final_step = decoder.decode_step(&src[src.len() - 1..], &mut []).unwrap();
        assert_eq!(
            (final_step.consumed, final_step.produced, final_step.status),
            (1, 0, DecodeStatus::FrameFinished)
        );
    }

    #[test]
    fn streaming_retains_match_history_after_its_buffer_wraps() {
        let mut frame = b"\x28\xb5\x2f\xfd\0\0".to_vec();
        let mut expected = Vec::new();
        for byte in *b"abc" {
            frame.extend_from_slice(&[0, 0x20, 0]);
            frame.extend(std::iter::repeat_n(byte, 1024));
            expected.extend(std::iter::repeat_n(byte, 1024));
        }
        frame.extend_from_slice(b"\x3d\0\0\0\x01\x54\0\0\0\x01");
        expected.extend_from_slice(b"ccc");
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut out = vec![0; expected.len()];
        assert_eq!(
            decoder.decode_step(&frame, &mut out),
            Ok(StreamProgress {
                consumed: frame.len(),
                produced: out.len(),
                status: DecodeStatus::FrameFinished
            })
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn synchronous_decode_accepts_partial_raw_blocks_but_requires_exact_metadata() {
        let frame = b"\x28\xb5\x2f\xfd\x20\x03\x19\0\0abc";
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut storage = [0; 3];
        let mut out = StableOutput::new(&mut storage);
        assert_eq!(decoder.next_src_size_to_decompress(), 5);
        assert_eq!(
            decoder.decompress_continue(&frame[..4], &mut out),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(decoder.decompress_continue(&frame[..5], &mut out), Ok(0));
        assert_eq!(decoder.next_input_type(), NextInputType::FrameHeader);
        assert_eq!(decoder.decompress_continue(&frame[5..6], &mut out), Ok(0));
        assert_eq!(decoder.next_input_type(), NextInputType::BlockHeader);
        assert_eq!(decoder.decompress_continue(&frame[6..9], &mut out), Ok(0));
        assert_eq!(decoder.next_input_type(), NextInputType::LastBlock);
        assert_eq!(decoder.decompress_continue(&frame[9..10], &mut out), Ok(1));
        assert_eq!(decoder.next_src_size_to_decompress(), 2);
        assert_eq!(decoder.decompress_continue(&frame[10..], &mut out), Ok(2));
        assert_eq!(decoder.next_src_size_to_decompress(), 0);
        assert_eq!(out.written(), b"abc");
    }

    #[test]
    fn synchronous_decode_skips_exactly_the_advertised_payload() {
        let frame = b"\x5d\x2a\x4d\x18\x03\0\0\0xyz";
        assert_eq!(get_dict_id_from_frame(frame), 13);
        assert_eq!(get_dict_id_from_frame(&frame[..7]), 0);
        assert_eq!(frame_compressed_size(frame), Ok(frame.len()));

        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut storage = [0; 3];
        let mut out = StableOutput::new(&mut storage);
        assert_eq!(decoder.decompress_continue(&frame[..5], &mut out), Ok(0));
        assert_eq!(decoder.next_input_type(), NextInputType::SkippableFrame);
        assert_eq!(decoder.decompress_continue(&frame[5..8], &mut out), Ok(0));
        assert_eq!(decoder.next_src_size_to_decompress(), 3);
        assert_eq!(
            decoder.decompress_continue(&frame[8..10], &mut out),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(decoder.decompress_continue(&frame[8..], &mut out), Ok(0));
        assert_eq!(decoder.next_src_size_to_decompress(), 0);
        assert!(out.written().is_empty());
    }

    #[test]
    fn synchronous_decode_matches_across_output_segments() {
        let mut frame = vec![
            0x28, 0xB5, 0x2F, 0xFD, 0x24, 9, // Single segment with checksum.
            0x20, 0, 0, b'a', b'b', b'c', b'd', // First segment.
            0x08, 0, 0, b'e', // Raw prefix in the second segment.
            0x3D, 0, 0, 0, 1, 0x54, 0, 0, 1, 1, // Offset 4 and length 4: "bcde".
        ];
        frame.extend_from_slice(&(xxh64(b"abcdebcde", 0) as u32).to_le_bytes());
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let (mut first, mut second) = ([0; 9], [0; 5]);
        let mut first = StableOutput::new(&mut first);
        let mut second = StableOutput::new(&mut second);

        for header in [&frame[..5], &frame[5..6], &frame[6..9]] {
            assert_eq!(decoder.decompress_continue(header, &mut first), Ok(0));
        }
        assert_eq!(
            decoder.decompress_continue(&frame[9..13], &mut first),
            Ok(4)
        );
        for (src, written) in [
            (&frame[13..16], 0),
            (&frame[16..17], 1),
            (&frame[17..20], 0),
            (&frame[20..27], 4),
            (&frame[27..], 0),
        ] {
            assert_eq!(
                decoder.decompress_continue_segmented(src, &mut second, Some(&first)),
                Ok(written)
            );
        }
        assert_eq!(decoder.next_src_size_to_decompress(), 0);
        assert_eq!(first.written(), b"abcd");
        assert_eq!(second.written(), b"ebcde");
    }

    #[test]
    fn stable_simple_args_reuses_the_output_owner_and_updates_both_cursors() {
        let frame = mixed_frame_with_checksum();
        let src = [b"unused".as_slice(), &frame, b"trailing"].concat();
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        decoder
            .set_parameter(DecoderParameter::StableOutput, 1)
            .unwrap();
        let mut storage = [b'!'; 10];
        let mut out = StableOutput::new(&mut storage);
        let (mut ip, mut op) = (6, 1);
        assert!(matches!(
            decoder.decode_step_stable_simple_args(&src[..12], &mut ip, &mut out, &mut op),
            Ok(DecodeStatus::InProgress { .. })
        ));
        assert_eq!((ip, op), (12, 1));
        assert!(matches!(
            decoder.decode_step_stable_simple_args(&src[..19], &mut ip, &mut out, &mut op),
            Ok(DecodeStatus::InProgress { .. })
        ));
        assert_eq!((ip, op), (19, 5));

        let mut other = [0; 10];
        let mut other = StableOutput::new(&mut other);
        assert_eq!(
            decoder.decode_step_stable_simple_args(&src, &mut ip, &mut other, &mut op),
            Err(CodecError::WrongDestinationBuffer)
        );
        let mut wrong_op = op - 1;
        assert_eq!(
            decoder.decode_step_stable_simple_args(&src, &mut ip, &mut out, &mut wrong_op),
            Err(CodecError::WrongDestinationBuffer)
        );
        assert_eq!((ip, wrong_op, out.written()), (19, 4, &b"!abcd"[..]));
        assert_eq!(
            decoder.decode_step_stable_simple_args(&src, &mut ip, &mut out, &mut op),
            Ok(DecodeStatus::FrameFinished)
        );
        assert_eq!((ip, op), (6 + frame.len(), 10));
        assert_eq!(out.written(), b"!abcdabc!!");
    }

    #[test]
    fn streaming_enforces_stable_output_and_session_dictionary_lifetime() {
        let (dict, _) = formatted_dictionary(7);
        let frame = b"\x28\xb5\x2f\xfd\x21\x07\x08\x3d\0\0\0\x01\x54\0\0\x05\x01";
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        decoder
            .set_parameter(DecoderParameter::StableOutput, 1)
            .unwrap();
        decoder
            .set_prefix(dict.into(), DictionaryContentType::Full)
            .unwrap();
        let mut storage = [0; 8];
        let mut out = StableOutput::new(&mut storage);
        let mut other = [0; 8];
        assert_eq!(
            decoder
                .decode_step_stable(&frame[..6], &mut out)
                .unwrap()
                .consumed,
            6
        );
        assert_eq!(
            decoder.reset(ResetDirective::Parameters),
            Err(CodecError::WrongStage)
        );
        assert_eq!(
            decoder.decode_step(&frame[6..], &mut other),
            Err(CodecError::WrongDestinationBuffer)
        );
        assert_eq!(
            decoder
                .decode_step_stable(&frame[6..], &mut out)
                .unwrap()
                .status,
            DecodeStatus::FrameFinished
        );
        assert_eq!(out.written(), b"efghefgh");
        assert_eq!(decoder.reset_stream(), Ok(5));
        assert_eq!(
            decoder.decompress(frame, &mut other),
            Err(CodecError::WrongDictionary)
        );
    }

    #[test]
    fn streaming_selects_the_zero_id_dictionary_at_an_incomplete_header_probe() {
        let (dict, _) = formatted_dictionary(7);
        let frame = b"\x28\xb5\x2f\xfd\x21\x07\x08\x3d\0\0\0\x01\x54\0\0\x05\x01";
        let mut decoder = Decoder::new(DecoderOptions {
            multiple_dictionaries: true,
            ..DecoderOptions::default()
        })
        .unwrap();
        let mut out = [0; 8];
        decoder
            .load_dictionary_copy(&dict, DictionaryContentType::Full)
            .unwrap();
        assert_eq!(
            decoder.decode_step(frame, &mut out).unwrap().status,
            DecodeStatus::FrameFinished
        );
        assert_eq!(&out, b"efghefgh");

        let zero = DecompressionDictionary::from_slice(b"raw history", DictionaryContentType::Raw)
            .unwrap();
        decoder.set_dictionary(Some(Arc::new(zero))).unwrap();
        decoder
            .load_dictionary_copy(&dict, DictionaryContentType::Full)
            .unwrap();
        assert_eq!(
            decoder.decode_step(&frame[..4], &mut out).unwrap().consumed,
            4
        );
        assert!(decoder.local_dictionary.is_some());
        assert_eq!(
            decoder
                .decode_step(&frame[4..5], &mut out)
                .unwrap()
                .consumed,
            1
        );
        assert!(decoder.local_dictionary.is_none());
        assert_eq!(
            decoder.decode_step(&frame[5..], &mut out),
            Err(CodecError::WrongDictionary)
        );
    }

    #[test]
    fn fragmented_legacy_stream_does_not_save_the_advanced_stable_cursor() {
        let legacy = b"\x27\xb5\x2f\xfd\x20\x01\x40\0\x01Z\xc0\0\0";
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        decoder
            .set_parameter(DecoderParameter::StableOutput, 1)
            .unwrap();
        let mut storage = [0; 2];
        let mut out = StableOutput::new(&mut storage);
        let progress = decoder.decode_step_stable(&legacy[..10], &mut out).unwrap();
        assert!(matches!(progress.status, DecodeStatus::InProgress { .. }));
        assert_eq!((progress.consumed, progress.produced), (10, 1));
        assert_eq!(out.written(), b"Z");
        assert_eq!(
            decoder.decode_step_stable(&legacy[10..], &mut out),
            Err(CodecError::WrongDestinationBuffer)
        );
    }

    #[test]
    fn streaming_dispatches_legacy_then_restarts_with_modern_input() {
        let legacy = b"\x27\xb5\x2f\xfd\x20\x01\x40\0\x01Z\xc0\0\0";
        let modern = b"\x28\xb5\x2f\xfd\x20\x01\x09\0\0M";
        let frames = [legacy.as_slice(), modern].concat();
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut out = [0; 2];
        let progress = decoder.decode_step(&frames, &mut out[..1]).unwrap();
        assert_eq!(progress.status, DecodeStatus::FrameFinished);
        assert_eq!(progress.consumed, legacy.len());
        let progress = decoder
            .decode_step(&frames[progress.consumed..], &mut out[1..])
            .unwrap();
        assert_eq!(progress.status, DecodeStatus::FrameFinished);
        assert_eq!(progress.consumed, modern.len());
        assert_eq!(&out, b"ZM");
        out.fill(0);
        assert_eq!(decompress(&frames, &mut out), Ok(2));
        assert_eq!(&out, b"ZM");
    }

    #[test]
    fn frame_decode_preserves_history_and_checks_each_frame_trailer() {
        let mut frame = mixed_frame_with_checksum();
        let expected = b"abcdabc!!";
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut output = [0; 9];
        assert_eq!(
            decoder.decompress_using_dict(&frame, &mut output, None),
            Ok(9)
        );
        assert_eq!(&output, expected);
        assert_eq!(
            decoder.decompress_using_dict(&frame, &mut output[..8], None),
            Err(CodecError::DestinationTooSmall)
        );

        let mut extra = frame.clone();
        extra.extend_from_slice(b"trailing junk");
        assert_eq!(
            decoder.decompress_using_dict(&extra, &mut output, None),
            Err(CodecError::WrongSourceSize)
        );
        let last = frame.len() - 1;
        frame[last] ^= 1;
        assert_eq!(
            decoder.decompress_using_dict(&frame, &mut output, None),
            Err(CodecError::ChecksumMismatch)
        );
        decoder
            .set_parameter(DecoderParameter::IgnoreChecksum, 1)
            .unwrap();
        decoder.set_format(FrameFormat::Magicless).unwrap();
        assert_eq!(
            decoder.decompress_using_dict(&frame[4..], &mut output, None),
            Ok(9)
        );
        assert_eq!(
            decoder.decompress_using_dict(&frame[4..last], &mut output, None),
            Err(CodecError::ChecksumMismatch)
        );
        frame[5] = 8;
        assert_eq!(
            decoder.decompress_using_dict(&frame[4..], &mut output, None),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn in_place_decode_uses_the_margin_for_concatenated_frames() {
        let frame = mixed_frame_with_checksum();
        let skip = b"\x50\x2a\x4d\x18\x01\0\0\0!";
        let frames = [frame.as_slice(), skip, &frame].concat();
        let expected = b"abcdabc!!abcdabc!!";
        let start = 3;
        let end = start + expected.len() + decompression_margin(&frames).unwrap();
        let input = end - frames.len()..end;
        assert!(input.start < start + expected.len());

        let mut storage = vec![0xFF; end + 1];
        storage[input.clone()].copy_from_slice(&frames);
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        assert_eq!(
            decoder.decompress_in_place(&mut storage, input.clone(), start..end),
            Ok(expected.len())
        );
        assert_eq!(&storage[start..start + expected.len()], expected);
        assert_eq!(&storage[..start], &[0xFF; 3]);
        assert_eq!(storage[end], 0xFF);

        storage[input.clone()].copy_from_slice(&frames);
        storage[end - 1] ^= 1;
        assert_eq!(
            decoder.decompress_in_place(&mut storage, input, start..end),
            Err(CodecError::ChecksumMismatch)
        );
    }

    #[test]
    fn in_place_raw_copy_can_overlap_only_the_current_payload() {
        let raw = b"\x28\xb5\x2f\xfd\x20\x03\x19\0\0abc";
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        for output in [8..11, 10..13] {
            let mut storage = [0; 13];
            storage[..raw.len()].copy_from_slice(raw);
            assert_eq!(
                decoder.decompress_in_place(&mut storage, 0..raw.len(), output.clone()),
                Ok(3)
            );
            assert_eq!(&storage[output], b"abc");
        }

        let frames = [raw.as_slice(), raw].concat();
        let mut storage = frames.clone();
        assert_eq!(
            decoder.decompress_in_place(&mut storage, 0..frames.len(), 10..16),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(storage, frames);
    }

    #[test]
    fn in_place_nonraw_writes_stop_before_unread_payloads() {
        let rle = b"\x28\xb5\x2f\xfd\x20\x04\x23\0\0!";
        let compressed = b"\x28\xb5\x2f\xfd\x20\x0a\x45\0\0\x08y\x01\x54\x01\0\x06\x01";
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        for (frame, expected) in [
            (rle.as_slice(), b"!!!!".as_slice()),
            (compressed.as_slice(), b"yyyyyyyyyy".as_slice()),
        ] {
            let end = frame.len() + expected.len();
            let mut storage = vec![0; end];
            storage[..frame.len()].copy_from_slice(frame);
            assert_eq!(
                decoder.decompress_in_place(&mut storage, 0..frame.len(), frame.len()..end),
                Ok(expected.len())
            );
            assert_eq!(&storage[frame.len()..], expected);

            assert_eq!(
                decoder.decompress_in_place(&mut storage, 0..frame.len(), 8..end),
                Err(CodecError::DestinationTooSmall)
            );
            assert_eq!(&storage[9..frame.len()], &frame[9..]);
        }
    }

    #[test]
    fn in_place_stored_blocks_can_overwrite_ignored_checksums_but_not_following_frames() {
        let raw = b"\x28\xb5\x2f\xfd\x24\x03\x19\0\0abc\0\0\0\0";
        let rle = b"\x28\xb5\x2f\xfd\x24\x04\x23\0\0!\0\0\0\0";
        let next = b"\x50\x2a\x4d\x18\0\0\0\0";
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();

        for (frame, start, expected) in [(raw.as_slice(), 10, &b"abc"[..]), (rle, 10, b"!!!!")] {
            let frames = [frame, next].concat();
            let output = start..start + expected.len();
            let mut storage = frames.clone();
            decoder
                .set_parameter(DecoderParameter::IgnoreChecksum, 0)
                .unwrap();
            assert_eq!(
                decoder.decompress_in_place(&mut storage, 0..frames.len(), output.clone()),
                Err(CodecError::DestinationTooSmall)
            );
            decoder
                .set_parameter(DecoderParameter::IgnoreChecksum, 1)
                .unwrap();
            assert_eq!(
                decoder.decompress_in_place(&mut storage, 0..frames.len(), output.clone()),
                Ok(expected.len())
            );
            assert_eq!(&storage[output.clone()], expected);

            storage.copy_from_slice(&frames);
            let start = frame.len() - 1;
            assert_eq!(
                decoder.decompress_in_place(
                    &mut storage,
                    0..frames.len(),
                    start..start + expected.len(),
                ),
                Err(CodecError::DestinationTooSmall)
            );
            assert_eq!(storage, frames);

            for missing in 1..FRAME_CHECKSUM_SIZE {
                let mut storage = frame.to_vec();
                assert_eq!(
                    decoder.decompress_in_place(
                        &mut storage,
                        0..frame.len() - missing,
                        output.clone(),
                    ),
                    Err(CodecError::ChecksumMismatch)
                );
                assert_eq!(&storage[output.clone()], expected);
            }
        }
    }

    #[test]
    fn in_place_decode_rejects_invalid_buffer_ranges() {
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut storage = [0; 4];
        assert_eq!(
            decoder.decompress_in_place(&mut storage, 0..5, 0..4),
            Err(CodecError::WrongSourceBuffer)
        );
        assert_eq!(
            decoder.decompress_in_place(&mut storage, 0..4, 0..5),
            Err(CodecError::WrongDestinationBuffer)
        );
    }

    #[test]
    fn multi_frame_decode_dispatches_legacy_and_skips_payloads() {
        let v05 = b"\x25\xb5\x2f\xfd\0\x40\0\x01X\xc0\0\0";
        let v06 = b"\x26\xb5\x2f\xfd\x40\x01\x40\0\x01Y\xc0\0\0";
        let v07 = b"\x27\xb5\x2f\xfd\x20\x01\x40\0\x01Z\xc0\0\0";
        let skip = b"\x50\x2a\x4d\x18\x01\0\0\0!";
        let modern = b"\x28\xb5\x2f\xfd\x20\x01\x09\0\0M";
        let frames = [v05.as_slice(), skip, v06, modern, v07].concat();
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut output = [0; 4];
        assert_eq!(
            decoder.decompress_using_dict(&frames, &mut output, None),
            Ok(4)
        );
        assert_eq!(&output, b"XYMZ");

        let mut fixed =
            Decoder::with_workspace_limit(DecoderOptions::default(), Decoder::estimate_size())
                .unwrap();
        assert_eq!(
            fixed.decompress_using_dict(&frames, &mut output, None),
            Err(CodecError::AllocationFailed)
        );
    }

    #[test]
    fn in_place_legacy_output_can_overlap_its_consumed_block_header() {
        let v07 = b"\x27\xb5\x2f\xfd\x20\x01\x40\0\x01Z\xc0\0\0";
        let next = b"\x50\x2a\x4d\x18\0\0\0\0";
        let frames = [v07.as_slice(), next].concat();
        let mut storage = frames.clone();
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        assert_eq!(
            decoder.decompress_in_place(&mut storage, 0..frames.len(), 6..frames.len()),
            Ok(1)
        );
        assert_eq!(storage[6], b'Z');
        assert_eq!(&storage[v07.len()..], next);
    }

    #[test]
    fn direct_and_prepared_dictionaries_seed_block_history_and_validate_the_id() {
        let (bytes, _) = formatted_dictionary(7);
        let bytes: Arc<[u8]> = bytes.into();
        let frame = b"\x28\xb5\x2f\xfd\x21\x07\x08\x3d\0\0\0\x01\x54\0\0\x05\x01";
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut output = [0; 8];
        assert_eq!(
            decoder.decompress_using_dict(frame, &mut output, None),
            Err(CodecError::WrongDictionary)
        );
        assert_eq!(
            decoder.decompress_using_dict(frame, &mut output, Some(Arc::clone(&bytes))),
            Ok(8)
        );
        assert_eq!(&output, b"efghefgh");

        let prepared =
            Arc::new(DecompressionDictionary::new(bytes, DictionaryContentType::Full).unwrap());
        decoder.dictionary = DictionaryUse::Once(prepared);
        let active = decoder.get_ddict().unwrap();
        assert!(
            matches!(&decoder.dictionary, DictionaryUse::Consumed(dict) if Arc::ptr_eq(dict, &active))
        );
        assert_eq!(
            decoder.decompress_multi_frame(
                frame,
                &mut output,
                Some(FrameDictionary::Prepared(active))
            ),
            Ok(8)
        );
        assert_eq!(&output, b"efghefgh");
        assert!(decoder.get_ddict().is_none());
    }

    #[test]
    fn prepared_dictionary_shares_tables_and_resets_frame_local_replacements() {
        let (bytes, _) = formatted_dictionary(7);
        let dictionary = Arc::new(
            DecompressionDictionary::new(bytes.into(), DictionaryContentType::Full).unwrap(),
        );
        let prepared = dictionary.entropy().unwrap();
        let shared_tables = |entropy: &FrameEntropy| {
            let tables = entropy.sequence_tables().unwrap();
            [
                std::ptr::eq(entropy.huffman_table().unwrap(), &prepared.huffman),
                std::ptr::eq(tables.literal_length, &prepared.sequences.literal_length),
                std::ptr::eq(tables.offset, &prepared.sequences.offset),
                std::ptr::eq(tables.match_length, &prepared.sequences.match_length),
            ]
        };
        // Reuse the prepared Huffman table, replace Huffman and LL while
        // repeating OF and ML, then reuse the replacement Huffman table.
        let src = b"\x28\xb5\x2f\xfd\x21\x07\x0f\
                    \x2c\0\0\x43\x40\0\x15\0\
                    \x5c\0\0\x42\xc0\0\x81\x01\x15\x01\x7c\0\0\x40\
                    \x2d\0\0\x43\x40\0\x15\0";
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();

        for _ in 0..2 {
            decoder.decompress_begin_using_ddict(Some(&dictionary));
            let entropy = &decoder.frame.entropy;
            assert_eq!(shared_tables(entropy), [true; 4]);
            assert_eq!(entropy.repeat_offsets, [1, 4, 8]);

            let mut output = [0; 15];
            assert_eq!(
                decoder.decompress_frame(&mut FrameBuffers {
                    input: FrameInput::Separate(src),
                    output: 0..output.len(),
                    storage: &mut output,
                }),
                Ok((src.len(), 15))
            );
            assert_eq!(output, [0, 1, 0, 1, 0, 1, 0, 1, 2, 1, 2, 1, 2, 1, 2]);

            let entropy = &decoder.frame.entropy;
            assert_eq!(shared_tables(entropy), [false, false, true, true]);
            assert_eq!(entropy.repeat_offsets, [4, 1, 8]);
        }
    }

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
        assert!(frame.entropy.huffman_table().is_none());

        let (formatted, header_size) = formatted_dictionary(123);
        frame
            .insert_dictionary(Arc::from(formatted.as_slice()))
            .unwrap();
        assert_eq!(frame.dictionary_id, 123);
        assert!(
            frame.entropy.huffman_table().is_some() && frame.entropy.sequence_tables().is_some()
        );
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
        assert!(
            frame.entropy.huffman_table().is_none() && frame.entropy.sequence_tables().is_none()
        );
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
    fn public_block_header_parses_rle_and_propagates_errors() {
        assert_eq!(
            crate::decode::block_header(&[0x13, 0x01, 0]),
            Ok(BlockHeader {
                last: true,
                block_type: BlockType::Rle,
                size: 34,
            })
        );
        assert_eq!(
            crate::decode::block_header(&[0x13, 0x01]),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(
            crate::decode::block_header(&[6, 0, 0]),
            Err(CodecError::CorruptionDetected)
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

#[cfg(test)]
mod borrowed_streaming_tests {
    use super::*;
    use crate::{compress_bound, Encoder, EncoderOptions, EndDirective};

    fn encode_frame(
        input: &[u8],
        window_log: Option<u32>,
        checksum: bool,
        pledged: bool,
    ) -> Vec<u8> {
        let mut opts = EncoderOptions {
            level: 3,
            ..EncoderOptions::default()
        };
        opts.frame.write_checksum = checksum;
        opts.search.window_log = window_log;
        let mut encoder = Encoder::new(opts).unwrap();
        if pledged {
            encoder.set_pledged_size(Some(input.len() as u64)).unwrap();
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut pos = 0;
        while pos < input.len() {
            let end = (pos + 64 * 1024).min(input.len());
            let step = encoder
                .encode_step(&input[pos..end], &mut buf, EndDirective::Continue)
                .unwrap();
            pos += step.consumed;
            out.extend_from_slice(&buf[..step.produced]);
        }
        loop {
            let step = encoder
                .encode_step(&[], &mut buf, EndDirective::End)
                .unwrap();
            out.extend_from_slice(&buf[..step.produced]);
            if step.status == crate::EncodeStatus::FrameFinished {
                break;
            }
        }
        out
    }

    fn make_skippable_frame(variant: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(8 + payload.len());
        let magic = SKIPPABLE_MAGIC_START | u32::from(variant & 0x0f);
        frame.extend_from_slice(&magic.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn decode_all_borrowed(
        decoder: &mut Decoder,
        src: &[u8],
        in_chunk: usize,
        out_consume: usize,
    ) -> Result<(Vec<u8>, usize)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut frames = 0usize;
        while pos < src.len() || !decoder.pending_output().is_empty() || decoder.stream_active {
            let end = (pos + in_chunk).min(src.len());
            let step = decoder.decode_step_borrowed(&src[pos..end])?;
            pos += step.consumed;
            let status = step.status;
            if status == DecodeStatus::FrameFinished {
                // FrameFinished must only fire once pending output is completely drained.
                assert!(step.output.is_empty());
                assert!(decoder.pending_output().is_empty());
                assert!(!decoder.stream_active);
                frames += 1;
            } else if !step.output.is_empty() {
                let take = step.output.len().min(out_consume);
                out.extend_from_slice(&step.output[..take]);
                decoder.consume_output(out_consume);
            }
        }
        Ok((out, frames))
    }

    #[test]
    fn borrowed_multi_block_and_wrapped_ring_buffer_zero_copy() {
        // 1 MiB of structured cross-block data with a 128 KiB window forces multiple
        // circular ring wraps (window_size = 128 KiB, 8 full 128 KiB blocks).
        let mut input = Vec::with_capacity(1024 * 1024 + 137);
        for i in 0..(1024 * 1024 + 137) {
            let pattern = b"The quick brown fox jumps over the lazy dog 0123456789! ";
            input.push(pattern[(i + (i / 4096) * 7) % pattern.len()] ^ ((i / 65536) as u8));
        }
        let compressed = encode_frame(&input, Some(17), true, false);

        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let mut restored = Vec::with_capacity(input.len());
        let mut pos = 0usize;
        let mut saw_zero_copy = false;
        let mut saw_wrap = false;
        let mut prev_start = 0usize;

        loop {
            let step = decoder.decode_step_borrowed(&compressed[pos..]).unwrap();
            pos += step.consumed;
            let status = step.status;
            let out_len = step.output.len();
            let slice_ptr = step.output.as_ptr();
            if out_len > 0 {
                restored.extend_from_slice(step.output);
                // Verify the returned slice points directly inside `self.stream.output`.
                let ring_range = decoder.stream.output.as_ptr_range();
                assert!(ring_range.contains(&slice_ptr));
                saw_zero_copy = true;
                let start_off = decoder.stream.pending_output.start;
                if start_off < prev_start {
                    saw_wrap = true;
                }
                prev_start = start_off;
                decoder.consume_output(out_len);
            }
            if status == DecodeStatus::FrameFinished {
                assert_eq!(out_len, 0);
                break;
            }
        }
        assert_eq!(pos, compressed.len());
        assert_eq!(restored, input);
        assert!(saw_zero_copy);
        assert!(
            saw_wrap,
            "expected ring buffer to wrap across 1 MiB / 128 KiB window"
        );

        // Verify the same frame with small chunked input and partial output consumption.
        let (chunked, frames) = decode_all_borrowed(&mut decoder, &compressed, 4096, 1777).unwrap();
        assert_eq!(frames, 1);
        assert_eq!(chunked, input);
    }

    #[test]
    fn borrowed_concatenated_empty_and_skippable_frames() {
        let a = b"first frame payload repeated ".repeat(200);
        let b = b"second frame after skippable ".repeat(300);

        let mut stream = Vec::new();
        stream.extend_from_slice(&encode_frame(b"", None, true, true));
        stream.extend_from_slice(&encode_frame(&a, None, true, true));
        stream.extend_from_slice(&make_skippable_frame(3, b"metadata-skip-payload"));
        stream.extend_from_slice(&encode_frame(&b, None, false, false));
        stream.extend_from_slice(&make_skippable_frame(15, b""));

        let mut expected = Vec::new();
        expected.extend_from_slice(&a);
        expected.extend_from_slice(&b);

        for (in_chunk, out_consume) in [(stream.len(), usize::MAX), (13, 37), (1, 5)] {
            let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
            let (got, frames) =
                decode_all_borrowed(&mut decoder, &stream, in_chunk, out_consume).unwrap();
            assert_eq!(got, expected);
            assert_eq!(frames, 5);
            assert!(decoder.pending_output().is_empty());
        }
    }

    #[test]
    fn borrowed_checksum_verification_inline_and_split() {
        let input = b"checksummed streaming frame content ".repeat(120);
        let good = encode_frame(&input, None, true, true);
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 0x01;

        // Valid checksum split 1 byte at a time.
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let (got, frames) = decode_all_borrowed(&mut decoder, &good, 1, 64).unwrap();
        assert_eq!(got, input);
        assert_eq!(frames, 1);

        // Corrupted checksum detected inline in a single call without exposing corrupt bytes.
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        assert_eq!(
            decoder.decode_step_borrowed(&bad),
            Err(CodecError::ChecksumMismatch)
        );
        assert!(decoder.pending_output().is_empty());
        assert!(!matches!(decoder.stream.stage, StreamStage::Flush));

        // Corrupted checksum detected when trailing 4 bytes arrive in a 2+2 split.
        decoder.reset(ResetDirective::Session).unwrap();
        let split4 = bad.len() - 4;
        let split2 = bad.len() - 2;
        let step1 = decoder.decode_step_borrowed(&bad[..split4]).unwrap();
        assert_eq!(step1.consumed, split4);
        assert!(matches!(step1.status, DecodeStatus::InProgress { .. }));
        let len1 = step1.output.len();
        decoder.consume_output(len1);
        let step2 = decoder.decode_step_borrowed(&bad[split4..split2]).unwrap();
        assert_eq!(step2.consumed, 2);
        assert!(step2.output.is_empty());
        assert_eq!(
            decoder.decode_step_borrowed(&bad[split2..]),
            Err(CodecError::ChecksumMismatch)
        );

        // Disabling checksum verification accepts a frame with a corrupted checksum.
        let ign_opts = DecoderOptions {
            verify_checksum: false,
            ..DecoderOptions::default()
        };
        let mut ign = Decoder::new(ign_opts).unwrap();
        let (ignored_out, frames) =
            decode_all_borrowed(&mut ign, &bad, bad.len(), usize::MAX).unwrap();
        assert_eq!(ignored_out, input);
        assert_eq!(frames, 1);

        // Recovery after reset succeeds on a clean frame.
        decoder.reset(ResetDirective::Session).unwrap();
        let (recovered, frames) = decode_all_borrowed(&mut decoder, &good, 128, 1024).unwrap();
        assert_eq!(recovered, input);
        assert_eq!(frames, 1);
    }

    #[test]
    fn borrowed_frame_finished_allows_immediate_reconfiguration_and_no_duplicates() {
        let input = b"reconfigure right after FrameFinished! ".repeat(40);
        let frame = encode_frame(&input, None, true, true);
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();

        let step1 = decoder.decode_step_borrowed(&frame).unwrap();
        assert_eq!(step1.consumed, frame.len());
        assert_eq!(step1.output, input.as_slice());
        assert_eq!(
            step1.status,
            DecodeStatus::InProgress { next_input_hint: 0 }
        );

        // Partial consumption must keep reporting InProgress (never duplicate FrameFinished).
        decoder.consume_output(100);
        let step2 = decoder.decode_step_borrowed(&[]).unwrap();
        assert_eq!(step2.consumed, 0);
        assert_eq!(step2.output, &input[100..]);
        assert_eq!(
            step2.status,
            DecodeStatus::InProgress { next_input_hint: 0 }
        );

        // Over-large consume amount clamps safely to pending_output().len().
        decoder.consume_output(usize::MAX);
        assert!(decoder.pending_output().is_empty());

        // Next call reports FrameFinished exactly once with empty output and idle decoder.
        let done = decoder.decode_step_borrowed(&[]).unwrap();
        assert_eq!(done.consumed, 0);
        assert!(done.output.is_empty());
        assert_eq!(done.status, DecodeStatus::FrameFinished);

        // Reconfiguration immediately after FrameFinished must succeed without extra reset.
        decoder
            .set_parameter(DecoderParameter::IgnoreChecksum, 1)
            .unwrap();
        decoder
            .set_prefix(Arc::from(&b"prefix"[..]), DictionaryContentType::Raw)
            .unwrap();
        decoder.reset(ResetDirective::Parameters).unwrap();
    }

    #[test]
    fn borrowed_mixed_with_decode_step_and_legacy_frames() {
        let input = b"mixing borrowed and copied streaming APIs ".repeat(60);
        let frame = encode_frame(&input, None, true, true);

        // 1) decode_step_borrowed finishes frame -> decode_step drains 1 byte at a time (no underflow).
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let step = decoder.decode_step_borrowed(&frame).unwrap();
        assert_eq!(step.consumed, frame.len());
        assert_eq!(step.output.len(), input.len());

        let mut restored = Vec::new();
        let mut one = [0u8; 1];
        let p1 = decoder.decode_step(&[], &mut one).unwrap();
        assert_eq!(p1.consumed, 0);
        assert_eq!(p1.produced, 1);
        assert!(matches!(p1.status, DecodeStatus::InProgress { .. }));
        restored.push(one[0]);

        let mut rest_buf = vec![0u8; input.len()];
        let p2 = decoder.decode_step(&[], &mut rest_buf).unwrap();
        assert_eq!(p2.consumed, 0);
        assert_eq!(p2.produced, input.len() - 1);
        assert_eq!(p2.status, DecodeStatus::FrameFinished);
        restored.extend_from_slice(&rest_buf[..p2.produced]);
        assert_eq!(restored, input);

        // 2) decode_step leaves hostage_byte -> decode_step_borrowed finishes cleanly.
        let mut small = [0u8; 16];
        let p = decoder.decode_step(&frame, &mut small).unwrap();
        assert!(p.consumed < frame.len());
        let mut out = small[..p.produced].to_vec();
        let mut pos = p.consumed;
        while pos < frame.len() || !decoder.pending_output().is_empty() || decoder.stream_active {
            let s = decoder.decode_step_borrowed(&frame[pos..]).unwrap();
            pos += s.consumed;
            let done = s.status == DecodeStatus::FrameFinished;
            if !s.output.is_empty() {
                let n = s.output.len();
                out.extend_from_slice(s.output);
                decoder.consume_output(n);
            }
            if done {
                break;
            }
        }
        assert_eq!(out, input);

        // 3) Legacy v0.5, v0.6, v0.7 frames concatenated with modern frames via borrowed API.
        let v05 = b"\x25\xb5\x2f\xfd\0\x40\0\x01X\xc0\0\0";
        let v06 = b"\x26\xb5\x2f\xfd\x40\x01\x40\0\x01Y\xc0\0\0";
        let v07 = b"\x27\xb5\x2f\xfd\x20\x01\x40\0\x01Z\xc0\0\0";
        let modern = encode_frame(b"modern", None, false, true);
        let concat = [v05.as_slice(), v06, modern.as_slice(), v07].concat();
        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let (got, frames) = decode_all_borrowed(&mut dec, &concat, concat.len(), 1).unwrap();
        assert_eq!(got, b"XYmodernZ");
        assert_eq!(frames, 4);

        // 4) Legacy partial chunk via decode_step_borrowed then resumed via decode_step
        //    with a 0-byte and 1-byte destination (must not underflow src_pos or arm hostage_byte).
        let v07_two_blocks = b"\x27\xb5\x2f\xfd\x20\x01\x40\0\x03ABC\x40\0\x03DEF\xc0\0\0";
        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let s1 = dec.decode_step_borrowed(&v07_two_blocks[..12]).unwrap();
        let s1_consumed = s1.consumed;
        assert_eq!(s1.output, b"ABC");
        assert!(matches!(s1.status, DecodeStatus::InProgress { .. }));
        let p0 = dec
            .decode_step(&v07_two_blocks[s1_consumed..], &mut [])
            .unwrap();
        assert_eq!((p0.consumed, p0.produced), (0, 0));
        assert!(matches!(p0.status, DecodeStatus::InProgress { .. }));
        let mut one = [0u8; 1];
        let p1 = dec
            .decode_step(&v07_two_blocks[s1_consumed..], &mut one)
            .unwrap();
        assert_eq!((p1.consumed, p1.produced), (0, 1));
        assert_eq!(one, *b"A");
        assert!(matches!(p1.status, DecodeStatus::InProgress { .. }));
        let mut tail = [0u8; 16];
        let p2 = dec
            .decode_step(&v07_two_blocks[s1_consumed..], &mut tail)
            .unwrap();
        assert_eq!(&tail[..p2.produced], b"BCDEF");
        assert_eq!(p2.status, DecodeStatus::FrameFinished);

        // 5) decode_step completes a frame via hostage_byte -> decode_step_borrowed on next frame
        //    must not swallow byte 0 of frame 2 or emit a bogus FrameFinished.
        let frame2 = encode_frame(b"second frame after hostage byte", None, true, true);
        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let mut small = [0u8; 16];
        let p1 = dec.decode_step(&frame, &mut small).unwrap();
        assert!(p1.consumed < frame.len());
        let mut rest_dst = vec![0u8; input.len()];
        let p2 = dec
            .decode_step(&frame[p1.consumed..], &mut rest_dst)
            .unwrap();
        assert_eq!(p2.status, DecodeStatus::FrameFinished);
        assert!(!dec.stream.hostage_byte);
        let (got2, frames2) =
            decode_all_borrowed(&mut dec, &frame2, frame2.len(), usize::MAX).unwrap();
        assert_eq!(got2, b"second frame after hostage byte");
        assert_eq!(frames2, 1);
    }

    #[test]
    fn borrowed_raw_blocks_across_ring_wrap_and_fixed_workspace() {
        // Incrementally fed incompressible (raw) blocks crossing multiple ring wraps.
        let mut state = 0xA5A5_5A5A_1357_9BDFu64;
        let mut raw_input = vec![0u8; 512 * 1024 + 333];
        for b in &mut raw_input {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 56) as u8;
        }
        let compressed = encode_frame(&raw_input, Some(17), true, false);
        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let (got, frames) = decode_all_borrowed(&mut dec, &compressed, 7919, 13001).unwrap();
        assert_eq!(frames, 1);
        assert_eq!(got, raw_input);

        // Fixed workspace: small modern frame fits within budget; tiny budget and legacy reject.
        let small_frame = encode_frame(b"fixed workspace payload", Some(10), false, true);
        let mut ok_ws =
            Decoder::with_workspace_limit(DecoderOptions::default(), 512 * 1024).unwrap();
        let (got_ws, frames_ws) =
            decode_all_borrowed(&mut ok_ws, &small_frame, small_frame.len(), usize::MAX).unwrap();
        assert_eq!(got_ws, b"fixed workspace payload");
        assert_eq!(frames_ws, 1);

        let mut tiny_ws =
            Decoder::with_workspace_limit(DecoderOptions::default(), 64 * 1024).unwrap();
        let large_frame = encode_frame(&vec![b'x'; 256 * 1024], Some(18), false, false);
        assert_eq!(
            tiny_ws.decode_step_borrowed(&large_frame),
            Err(CodecError::AllocationFailed)
        );

        let v07 = b"\x27\xb5\x2f\xfd\x20\x01\x40\0\x01Z\xc0\0\0";
        let mut legacy_ws =
            Decoder::with_workspace_limit(DecoderOptions::default(), 512 * 1024).unwrap();
        assert_eq!(
            legacy_ws.decode_step_borrowed(v07),
            Err(CodecError::AllocationFailed)
        );
    }

    #[test]
    fn borrowed_dictionaries_prefix_raw_rle_magicless_and_limits() {
        // Raw + RLE + dictionary + magicless frames.
        let dict_bytes = b"shared dictionary prefix payload 0123456789abcdef ".repeat(8);
        let payload = [
            &dict_bytes[..120],
            &[b'R'; 2048][..],
            b"unique-tail-bytes-1234567890",
        ]
        .concat();

        let mut enc_opts = EncoderOptions::default();
        enc_opts.frame.write_checksum = true;
        let mut enc = Encoder::new(enc_opts).unwrap();
        enc.load_dictionary_copy(&dict_bytes, DictionaryContentType::Raw)
            .unwrap();
        let mut cbuf = vec![0u8; compress_bound(payload.len()).unwrap()];
        let clen = enc.compress(&payload, &mut cbuf).unwrap();

        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        dec.load_dictionary_copy(&dict_bytes, DictionaryContentType::Raw)
            .unwrap();
        let (got, frames) = decode_all_borrowed(&mut dec, &cbuf[..clen], 64, 128).unwrap();
        assert_eq!(got, payload);
        assert_eq!(frames, 1);

        // Magicless frame.
        let ml_enc_opts = EncoderOptions {
            format: FrameFormat::Magicless,
            ..EncoderOptions::default()
        };
        let mut ml_enc = Encoder::new(ml_enc_opts).unwrap();
        let mut ml_buf = vec![0u8; compress_bound(payload.len()).unwrap()];
        let ml_len = ml_enc.compress(&payload, &mut ml_buf).unwrap();
        let ml_dec_opts = DecoderOptions {
            format: FrameFormat::Magicless,
            ..DecoderOptions::default()
        };
        let mut ml_dec = Decoder::new(ml_dec_opts).unwrap();
        let (ml_got, ml_frames) =
            decode_all_borrowed(&mut ml_dec, &ml_buf[..ml_len], 31, 97).unwrap();
        assert_eq!(ml_got, payload);
        assert_eq!(ml_frames, 1);

        // max_window_size rejection (WindowTooLarge).
        let big = encode_frame(&vec![b'a'; 64 * 1024], Some(18), false, false);
        let small_win_opts = DecoderOptions {
            max_window_size: Some(1 << 14),
            ..DecoderOptions::default()
        };
        let mut small_win = Decoder::new(small_win_opts).unwrap();
        assert_eq!(
            small_win.decode_step_borrowed(&big),
            Err(CodecError::WindowTooLarge)
        );
    }

    #[test]
    fn borrowed_truncated_corrupt_unconsumed_and_stable_output_errors() {
        let input = b"error handling coverage ".repeat(50);
        let valid = encode_frame(&input, None, true, true);

        // Repeated calls without consume_output must trigger NoProgressDestinationFull.
        let mut decoder = Decoder::new(DecoderOptions::default()).unwrap();
        let first = decoder.decode_step_borrowed(&valid).unwrap();
        assert!(!first.output.is_empty());
        let mut hit_full = false;
        for _ in 0..=NO_FORWARD_PROGRESS_MAX {
            match decoder.decode_step_borrowed(&[]) {
                Err(CodecError::NoProgressDestinationFull) => {
                    hit_full = true;
                    break;
                }
                Ok(_) => {}
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert!(hit_full);

        // Truncated input stalls in InProgress and hits NoProgressInputEmpty on repeated empty feeds.
        decoder.reset(ResetDirective::Session).unwrap();
        let truncated = &valid[..valid.len() - 6];
        let step = decoder.decode_step_borrowed(truncated).unwrap();
        assert!(matches!(step.status, DecodeStatus::InProgress { .. }));
        let mut hit_no_progress = false;
        for _ in 0..=NO_FORWARD_PROGRESS_MAX {
            match decoder.decode_step_borrowed(&[]) {
                Err(CodecError::NoProgressInputEmpty) => {
                    hit_no_progress = true;
                    break;
                }
                Ok(_) => {}
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert!(hit_no_progress);

        // Invalid magic fails immediately.
        decoder.reset(ResetDirective::Session).unwrap();
        assert_eq!(
            decoder.decode_step_borrowed(&[0x00, 0x00, 0x00, 0x00]),
            Err(CodecError::UnknownPrefix)
        );

        // Stable-output mode rejects borrowed decoding.
        decoder.reset(ResetDirective::Session).unwrap();
        decoder
            .set_parameter(DecoderParameter::StableOutput, 1)
            .unwrap();
        assert_eq!(
            decoder.decode_step_borrowed(&valid),
            Err(CodecError::WrongDestinationBuffer)
        );
    }

    #[test]
    fn borrowed_error_progress_parity_stale_expected_hostage_stall_and_empty_checksum() {
        // 1) Invalid 5+ byte magic in decode_step_simple_args must NOT advance src_pos,
        //    while partial (< 5 byte) invalid magic advances src_pos (matches main & C zstd 1.5.7).
        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let mut src_pos = 0usize;
        let mut dst = [0u8; 64];
        let mut dst_pos = 0usize;
        assert_eq!(
            dec.decode_step_simple_args(b"\0\0\0\0\0", &mut src_pos, &mut dst, &mut dst_pos),
            Err(CodecError::UnknownPrefix)
        );
        assert_eq!(src_pos, 0);
        assert_eq!(dst_pos, 0);

        dec.reset(ResetDirective::Session).unwrap();
        assert_eq!(
            dec.decode_step_simple_args(b"\0\0\0\0", &mut src_pos, &mut dst, &mut dst_pos),
            Err(CodecError::UnknownPrefix)
        );
        assert_eq!(src_pos, 4);
        assert_eq!(dst_pos, 0);

        // 2) Aborted modern frame leaving non-zero frame.expected -> reset(Session) ->
        //    legacy decode_step_borrowed -> decode_step(&[], &mut []) must report hint 1,
        //    not the stale modern frame.expected.
        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let modern = encode_frame(&b"modern block payload ".repeat(100), None, false, false);
        let _ = dec
            .decode_step_borrowed(&modern[..modern.len() - 10])
            .unwrap();
        assert!(dec.frame.expected > 1);
        dec.reset(ResetDirective::Session).unwrap();
        assert_eq!(dec.frame.expected, 0);
        let v07 = b"\x27\xb5\x2f\xfd\x20\x01\x40\0\x01Z\xc0\0\0";
        let s = dec.decode_step_borrowed(v07).unwrap();
        assert_eq!(s.output, b"Z");
        let p = dec.decode_step(&[], &mut []).unwrap();
        assert_eq!(p.status, DecodeStatus::InProgress { next_input_hint: 1 });
        let mut one = [0u8; 1];
        let p2 = dec.decode_step(&[], &mut one).unwrap();
        assert_eq!(one, *b"Z");
        assert_eq!(p2.status, DecodeStatus::FrameFinished);

        // 3) Repeated decode_step_borrowed(&[]) when hostage_byte is armed hits NoProgressInputEmpty.
        let frame = encode_frame(&b"hostage stall check ".repeat(40), None, false, true);
        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let mut small = [0u8; 16];
        let p = dec.decode_step(&frame, &mut small).unwrap();
        assert!(p.consumed < frame.len());
        let rem_len = dec.pending_output().len();
        dec.consume_output(rem_len);
        assert!(dec.stream.hostage_byte);
        let mut hit_empty = false;
        for _ in 0..=NO_FORWARD_PROGRESS_MAX {
            match dec.decode_step_borrowed(&[]) {
                Err(CodecError::NoProgressInputEmpty) => {
                    hit_empty = true;
                    break;
                }
                Ok(step) => {
                    assert_eq!(step.status, DecodeStatus::InProgress { next_input_hint: 1 });
                }
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert!(hit_empty);

        // 4) Empty frame (0-byte final block) + 4-byte checksum: valid & corrupt, inline & split.
        let empty_good = encode_frame(b"", None, true, true);
        let mut empty_bad = empty_good.clone();
        *empty_bad.last_mut().unwrap() ^= 0x80;

        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let (got, frames) =
            decode_all_borrowed(&mut dec, &empty_good, empty_good.len(), usize::MAX).unwrap();
        assert!(got.is_empty());
        assert_eq!(frames, 1);

        let (got_split, frames_split) = decode_all_borrowed(&mut dec, &empty_good, 1, 1).unwrap();
        assert!(got_split.is_empty());
        assert_eq!(frames_split, 1);

        assert_eq!(
            dec.decode_step_borrowed(&empty_bad),
            Err(CodecError::ChecksumMismatch)
        );
        dec.reset(ResetDirective::Session).unwrap();
        let split = empty_bad.len() - 2;
        let _ = dec.decode_step_borrowed(&empty_bad[..split]).unwrap();
        assert_eq!(
            dec.decode_step_borrowed(&empty_bad[split..]),
            Err(CodecError::ChecksumMismatch)
        );
    }

    #[test]
    fn borrowed_multiblock_legacy_over_128k_and_frame_finished_handoff_to_decode_step() {
        // 1) Multi-block legacy v0.7 frame > 128 KiB via decode_step_borrowed,
        //    forcing multiple 128 KiB ring refills through PendingCompletion::Legacy.
        let mut legacy_frame = Vec::new();
        // v0.7 magic + descriptor (non-single-segment, no checksum/dict/fcs) + window byte (256 KiB).
        legacy_frame.extend_from_slice(b"\x27\xb5\x2f\xfd\x00\x40");
        let push_v07_raw = |buf: &mut Vec<u8>, payload: &[u8]| {
            let len = payload.len();
            buf.push(0x40 | ((len >> 16) & 7) as u8);
            buf.push(((len >> 8) & 0xFF) as u8);
            buf.push((len & 0xFF) as u8);
            buf.extend_from_slice(payload);
        };
        let block_a = vec![b'A'; 90_000];
        let block_b = vec![b'B'; 70_000];
        let block_c = vec![b'C'; 30_000];
        push_v07_raw(&mut legacy_frame, &block_a);
        push_v07_raw(&mut legacy_frame, &block_b);
        push_v07_raw(&mut legacy_frame, &block_c);
        // End block.
        legacy_frame.extend_from_slice(b"\xc0\x00\x00");

        let expected = [block_a, block_b, block_c].concat();

        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let (got, frames) =
            decode_all_borrowed(&mut dec, &legacy_frame, legacy_frame.len(), 32 * 1024).unwrap();
        assert_eq!(frames, 1);
        assert_eq!(got, expected);

        // Also test chunked input feeding with partial consumption across blocks.
        let (got_chunked, frames_chunked) =
            decode_all_borrowed(&mut dec, &legacy_frame, 4099, 17_000).unwrap();
        assert_eq!(frames_chunked, 1);
        assert_eq!(got_chunked, expected);

        // 2) decode_step_borrowed finishes a frame -> consume_output(all) ->
        //    decode_step(&[], &mut dst) must report FrameFinished with (0, 0).
        let payload = b"borrowed-to-copy frame completion handoff payload";
        let frame = encode_frame(payload, None, true, true);
        let mut dec = Decoder::new(DecoderOptions::default()).unwrap();
        let step = dec.decode_step_borrowed(&frame).unwrap();
        assert_eq!(step.consumed, frame.len());
        assert_eq!(step.output, payload);
        assert_eq!(step.status, DecodeStatus::InProgress { next_input_hint: 0 });
        let n = step.output.len();
        dec.consume_output(n);
        assert!(dec.pending_output().is_empty());

        let mut dst = [0u8; 64];
        let fin = dec.decode_step(&[], &mut dst).unwrap();
        assert_eq!(fin.consumed, 0);
        assert_eq!(fin.produced, 0);
        assert_eq!(fin.status, DecodeStatus::FrameFinished);
        assert!(!dec.stream_active);

        // Confirm the decoder is cleanly idle for a subsequent frame.
        let next = encode_frame(b"next frame", None, true, true);
        let (got_next, next_frames) =
            decode_all_borrowed(&mut dec, &next, next.len(), usize::MAX).unwrap();
        assert_eq!(got_next, b"next frame");
        assert_eq!(next_frames, 1);
    }
}
pub mod block;
