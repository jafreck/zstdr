//! Modern and skippable frames, with standard-format dispatch to the v0.5-v0.7 readers.

use std::{collections::HashMap, mem::size_of, ops::Range, sync::Arc};

use zstd_core::{fse, huffman, xxhash::Xxh64};
pub use zstd_legacy::LegacyVersion;

use crate::wire::{
    BlockHeader, BlockType, FrameFormat, FrameHeader, HeaderProbe, SequenceAlphabet,
    BLOCK_HEADER_SIZE, DICTIONARY_MAGIC, INITIAL_REPEAT_OFFSETS, MAX_BLOCK_SIZE,
    MAX_FRAME_HEADER_SIZE, MIN_WINDOW_LOG, REPEAT_OFFSET_COUNT,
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

#[derive(Debug, Default)]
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

#[derive(Debug, Default)]
enum StreamStage {
    #[default]
    Init,
    LoadHeader,
    Read,
    Load,
    Flush,
}

#[derive(Debug, Default)]
enum DictionaryUse {
    #[default]
    None,
    Persistent(Arc<DecompressionDictionary>),
    Once(Arc<DecompressionDictionary>),
}

#[derive(Debug)]
struct HistorySegment {
    buffer_id: Arc<()>,
    bytes: Range<usize>,
}

#[derive(Debug, Default)]
struct History {
    prefix: Option<HistorySegment>,
    external: Option<HistorySegment>,
}

impl History {
    /// Retains only the immediately preceding prefix when a new segment starts.
    fn check_continuity(&mut self, buffer_id: &Arc<()>, start: usize, capacity: usize) {
        if capacity == 0
            || self.prefix.as_ref().is_some_and(|prefix| {
                Arc::ptr_eq(&prefix.buffer_id, buffer_id) && prefix.bytes.end == start
            })
        {
            return;
        }
        self.external = self.prefix.replace(HistorySegment {
            buffer_id: Arc::clone(buffer_id),
            bytes: start..start,
        });
    }
}

#[derive(Debug, Default)]
struct FrameState {
    entropy: EntropyTables,
    history: History,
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

/// Recognizes the four-byte magic only. A shorter or unknown prefix returns `None`.
pub fn identify_frame(_src: &[u8]) -> Option<FrameKind> {
    todo!()
}

/// Probes a modern or skippable header. NeedMore is a total input size, not a delta.
pub fn probe_header(_src: &[u8], _format: FrameFormat) -> Result<HeaderProbe> {
    todo!()
}

pub fn block_header(_src: &[u8]) -> Result<BlockHeader> {
    todo!()
}

/// Inspects the first frame; a skippable frame produces `Some(0)`.
pub fn frame_content_size(_src: &[u8]) -> Result<Option<u64>> {
    todo!()
}

/// Scans the first complete frame, including any trailer. Trailing input is allowed.
pub fn frame_compressed_size(_src: &[u8]) -> Result<usize> {
    todo!()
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
pub fn read_skippable_frame(_src: &[u8]) -> Result<(u8, &[u8])> {
    todo!()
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
    dictionaries: HashMap<u32, Arc<DecompressionDictionary>>,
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

    pub fn new(_options: DecoderOptions) -> Result<Self> {
        todo!()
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

    #[test]
    fn formatted_dictionary_reads_tables_in_wire_order_and_checks_history_distances() {
        let mut dict = DICTIONARY_MAGIC.to_le_bytes().to_vec();
        dict.extend_from_slice(&123u32.to_le_bytes());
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
        let offsets_start = dict.len();
        for distance in [1u32, 4, 8] {
            dict.extend_from_slice(&distance.to_le_bytes());
        }
        let header_size = dict.len();
        dict.extend_from_slice(b"abcdefgh");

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
        dict[offsets_start] = 0;
        assert!(matches!(
            load_decompression_entropy(&dict),
            Err(CodecError::CorruptedDictionary)
        ));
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
        assert!(Arc::ptr_eq(&external.buffer_id, &first));
    }
}

#[cfg(test)]
mod parameter_and_buffer_tests {
    use super::*;

    fn decoder() -> Decoder {
        Decoder {
            options: DecoderOptions::default(),
            additional_parameters: AdditionalDecoderParameters::default(),
            fixed_workspace: None,
            stream_active: false,
            _legacy: None,
            frame: FrameState::default(),
            stream: StreamState::default(),
            dictionary: DictionaryUse::default(),
            dictionaries: HashMap::new(),
        }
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
