//! Modern frame encoding; worker contexts and match-finder state are private.

mod options;
mod workspace;

use std::mem::size_of;
use std::ops::Range;
use std::sync::Arc;

pub use options::{
    adjust_parameters, parameters_for_level, validate_parameters, BlockDelimiters, EncoderOptions,
    LongDistanceOptions, SearchOverrides, WorkerOptions,
};
pub use zstd_core::pool::JobPool;

use zstd_core::{fse, huffman, xxhash::Xxh64, CodecError, DictionaryAttachPolicy, RepeatTable};

use crate::wire::{
    BufferMode, SequenceAlphabet, SymbolEncoding, BLOCK_HEADER_SIZE, FRAME_CHECKSUM_SIZE,
    INITIAL_REPEAT_OFFSETS, MAX_BLOCK_SIZE, MAX_FSE_HEADERS_SIZE, MAX_HUFFMAN_HEADER_SIZE,
    MAX_SEQUENCE_SYMBOL, MIN_MATCH, REPEAT_OFFSET_COUNT,
};
use crate::{
    CompressionDictionary, CompressionParameters, DictionaryContentType, EncodeStatus,
    EndDirective, ParameterSwitch, ResetDirective, Result, Sequence, Strategy, StreamProgress,
};

const SEARCH_STRENGTH: u32 = 8;
const HASH_READ_SIZE: usize = 8;
// Index 1 is reserved for an unsorted btlazy2 successor, even after table reuse.
const DUBT_UNSORTED_MARK: u32 = 1;
const OPT_SIZE: usize = (1 << 12) + 3;
const WINDOW_START_INDEX: u32 = 2;
const ROW_HASH_CACHE_SIZE: usize = 8;
const LDM_BATCH_SIZE: usize = 64;
const MAX_BLOCK_SPLITS: usize = 196;

const COMPRESS_SEQUENCES_WORKSPACE_SIZE: usize =
    size_of::<u32>() * (MAX_SEQUENCE_SYMBOL as usize + 2);
const ENTROPY_WORKSPACE_SIZE: usize = (8 << 10) + 512 + COMPRESS_SEQUENCES_WORKSPACE_SIZE;
const TMP_WORKSPACE_SIZE: usize = {
    let presplit_size = size_of::<presplit::PresplitWorkspace>();
    if ENTROPY_WORKSPACE_SIZE > presplit_size {
        ENTROPY_WORKSPACE_SIZE
    } else {
        presplit_size
    }
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum CompressionStage {
    #[default]
    Created,
    Init,
    Ongoing,
    Ending,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum StreamStage {
    #[default]
    Init,
    Load,
    Flush,
}

struct PrefixDictionary {
    bytes: Arc<[u8]>,
    content_type: DictionaryContentType,
}

struct LocalDictionary {
    bytes: Arc<[u8]>,
    content_type: DictionaryContentType,
    prepared: Option<Arc<CompressionDictionary>>,
}

#[derive(Clone, Debug)]
struct HuffmanEncodingTables {
    table: RepeatTable<huffman::EncodeTable>,
}

#[derive(Clone, Debug, Default)]
enum FseEncodingTable {
    #[default]
    Empty,
    // Basic and RLE tables can encode this block without being eligible for repeat.
    CurrentOnly(fse::EncodeTable),
    Check(fse::EncodeTable),
    Valid(fse::EncodeTable),
}

#[derive(Clone, Debug, Default)]
struct FseEncodingTables {
    offset: FseEncodingTable,
    match_length: FseEncodingTable,
    literal_length: FseEncodingTable,
}

#[derive(Clone, Debug)]
struct CompressionEntropyTables {
    huffman: HuffmanEncodingTables,
    fse: FseEncodingTables,
}

impl Default for CompressionEntropyTables {
    fn default() -> Self {
        Self {
            huffman: HuffmanEncodingTables {
                table: RepeatTable::None,
            },
            fse: FseEncodingTables::default(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct SequenceDef {
    /// An offset plus the repeat-offset count, or the repeat code 1, 2, or 3.
    offset_base: u32,
    literal_length: u16,
    /// The match length minus `MIN_MATCH`.
    match_length_base: u16,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum LongLength {
    #[default]
    None,
    Literal(usize),
    Match(usize),
}

#[derive(Debug, Default)]
struct SequenceStore {
    sequences: Vec<SequenceDef>,
    literals: Vec<u8>,
    literal_length_codes: Vec<u8>,
    match_length_codes: Vec<u8>,
    offset_codes: Vec<u8>,
    max_sequences: usize,
    max_literals: usize,
    /// At most one sequence length in the block needs a seventeenth bit.
    long_length: LongLength,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SequenceLength {
    literal_length: u32,
    match_length: u32,
}

impl SequenceStore {
    fn sequence_length(&self, index: usize) -> Option<SequenceLength> {
        let sequence = self.sequences.get(index)?;
        let mut length = SequenceLength {
            literal_length: u32::from(sequence.literal_length),
            match_length: u32::from(sequence.match_length_base) + MIN_MATCH,
        };
        match self.long_length {
            LongLength::Literal(pos) if pos == index => length.literal_length += 1 << 16,
            LongLength::Match(pos) if pos == index => length.match_length += 1 << 16,
            _ => {}
        }
        Some(length)
    }
}

fn reset_seq_store(store: &mut SequenceStore) {
    store.literals.clear();
    store.sequences.clear();
    store.long_length = LongLength::None;
}

fn post_process_sequence_producer_result(
    output: &mut [Sequence],
    produced: Result<usize>,
    source_size: usize,
) -> Result<usize> {
    let count = produced.map_err(|_| CodecError::SequenceProducerFailed)?;
    if count > output.len() || (count == 0 && source_size != 0) {
        return Err(CodecError::SequenceProducerFailed);
    }

    let delimiter_index = if source_size == 0 {
        0
    } else {
        let last = &output[count - 1];
        if last.offset == 0 && last.match_length == 0 {
            return Ok(count);
        }
        count
    };

    let delimiter = output
        .get_mut(delimiter_index)
        .ok_or(CodecError::SequenceProducerFailed)?;
    *delimiter = Sequence::default();
    Ok(delimiter_index + 1)
}

fn fast_sequence_length_sum(sequences: &[Sequence]) -> usize {
    sequences.iter().fold(0usize, |total, sequence| {
        total
            .wrapping_add(sequence.literal_length as usize)
            .wrapping_add(sequence.match_length as usize)
    })
}

fn validate_seq_store(store: &SequenceStore, parameters: &CompressionParameters) {
    if cfg!(debug_assertions) {
        let minimum = if parameters.min_match == MIN_MATCH {
            MIN_MATCH
        } else {
            MIN_MATCH + 1
        };
        for index in 0..store.sequences.len() {
            debug_assert!(store
                .sequence_length(index)
                .is_some_and(|length| length.match_length >= minimum));
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BuildSeqStore {
    Compress,
    NoCompress,
}

struct HuffmanMetadata {
    mode: SymbolEncoding,
    description: [u8; MAX_HUFFMAN_HEADER_SIZE],
    description_len: usize,
}

struct FseMetadata {
    literal_length_mode: SymbolEncoding,
    offset_mode: SymbolEncoding,
    match_length_mode: SymbolEncoding,
    descriptions: [u8; MAX_FSE_HEADERS_SIZE],
    descriptions_len: usize,
    /// Retained for the short final count-header compatibility rule.
    last_count_size: usize,
}

struct BlockEntropyMetadata {
    huffman: HuffmanMetadata,
    fse: FseMetadata,
}

#[derive(Clone, Copy, Debug)]
struct MatchCandidate {
    offset_base: u32,
    length: u32,
}

#[derive(Clone, Copy, Debug)]
struct RawSequence {
    offset: u32,
    literal_length: u32,
    match_length: u32,
}

#[derive(Debug)]
struct RawSequenceStore {
    sequences: Vec<RawSequence>,
    position: usize,
    position_in_sequence: usize,
    max_sequences: usize,
}

const EMPTY_RAW_SEQUENCE_STORE: RawSequenceStore = RawSequenceStore {
    sequences: Vec::new(),
    position: 0,
    position_in_sequence: 0,
    max_sequences: 0,
};

#[derive(Clone, Copy, Debug)]
struct OptimalPosition {
    price: i32,
    offset: u32,
    match_length: u32,
    literal_length: u32,
    repeat_offsets: [u32; REPEAT_OFFSET_COUNT],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OptimalPrice {
    Dynamic,
    Predefined,
}

#[derive(Debug)]
struct OptimalState {
    literal_frequency: Option<Box<[u32; 256]>>,
    literal_length_frequency: [u32; SequenceAlphabet::LiteralLength.max_symbol() as usize + 1],
    match_length_frequency: [u32; SequenceAlphabet::MatchLength.max_symbol() as usize + 1],
    offset_frequency: [u32; SequenceAlphabet::Offset.max_symbol() as usize + 1],
    matches: Vec<MatchCandidate>,
    prices: Vec<OptimalPosition>,
    literal_sum: u32,
    literal_length_sum: u32,
    match_length_sum: u32,
    offset_sum: u32,
    literal_base_price: u32,
    literal_length_base_price: u32,
    match_length_base_price: u32,
    offset_base_price: u32,
    price_type: OptimalPrice,
    symbol_costs: Option<Arc<CompressionEntropyTables>>,
    literal_compression: ParameterSwitch,
}

#[derive(Clone, Debug)]
struct CompressedBlockState {
    entropy: CompressionEntropyTables,
    repeat_offsets: [u32; REPEAT_OFFSET_COUNT],
}

impl Default for CompressedBlockState {
    fn default() -> Self {
        Self {
            entropy: CompressionEntropyTables::default(),
            repeat_offsets: INITIAL_REPEAT_OFFSETS,
        }
    }
}

#[derive(Debug)]
struct Window {
    /// Retained prefix bytes ending at `next_index` in the logical window.
    prefix: Vec<u8>,
    external_dictionary: Vec<u8>,
    next_index: u32,
    dictionary_limit: u32,
    low_limit: u32,
    overflow_corrections: u32,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            prefix: Vec::new(),
            external_dictionary: Vec::new(),
            next_index: WINDOW_START_INDEX,
            dictionary_limit: WINDOW_START_INDEX,
            low_limit: WINDOW_START_INDEX,
            overflow_corrections: 0,
        }
    }
}

impl Window {
    fn clear(&mut self) {
        self.low_limit = self.next_index;
        self.dictionary_limit = self.next_index;
    }
}

#[derive(Debug)]
struct MatchState {
    window: Window,
    loaded_dictionary_end: Option<u32>,
    next_to_update: u32,
    hash_log3: u32,
    row_hash_log: u32,
    tags: Vec<u8>,
    hash_cache: [u32; ROW_HASH_CACHE_SIZE],
    hash_salt: u64,
    hash_salt_entropy: u32,
    hash_table: Vec<u32>,
    hash_table3: Vec<u32>,
    chain_table: Vec<u32>,
    force_non_contiguous: bool,
    dedicated_dictionary_search: bool,
    optimal: Option<Box<OptimalState>>,
    dictionary_match_state: Option<Arc<MatchState>>,
    parameters: CompressionParameters,
    ldm_sequences: Option<Arc<RawSequenceStore>>,
    prefetch_dictionary_tables: bool,
    lazy_skipping: bool,
}

#[derive(Debug)]
struct BlockState {
    previous: CompressedBlockState,
    candidate: CompressedBlockState,
    match_state: MatchState,
}

#[derive(Clone, Copy, Debug, Default)]
struct LdmEntry {
    offset: u32,
    checksum: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct LdmMatchCandidate {
    split_index: usize,
    hash: u32,
    checksum: u32,
    bucket_start: usize,
}

#[derive(Debug)]
struct LdmState {
    window: Window,
    hash_table: Vec<LdmEntry>,
    loaded_dictionary_end: Option<u32>,
    bucket_offsets: Vec<u8>,
    split_indices: [usize; LDM_BATCH_SIZE],
    candidates: [LdmMatchCandidate; LDM_BATCH_SIZE],
}

#[derive(Clone, Copy, Debug)]
struct LdmParameters {
    mode: ParameterSwitch,
    hash_log: u32,
    bucket_size_log: u32,
    min_match_length: u32,
    hash_rate_log: u32,
    window_log: u32,
}

struct SequenceCollector {
    sequences: Vec<Sequence>,
    max_sequences: usize,
}

/// Internal controls that are not part of the public `EncoderOptions` contract.
#[derive(Clone, Copy, Debug)]
struct ContextTuning {
    force_window: bool,
    dictionary_attachment: DictionaryAttachPolicy,
    input_buffer_mode: BufferMode,
    output_buffer_mode: BufferMode,
    post_block_splitter: ParameterSwitch,
    max_block_size: Option<usize>,
    deterministic_ref_prefix: bool,
    prefetch_dictionary_tables: ParameterSwitch,
    search_for_external_repcodes: ParameterSwitch,
}

#[derive(Clone, Debug)]
struct ContextParameters {
    options: EncoderOptions,
    compression: CompressionParameters,
    ldm: LdmParameters,
    tuning: ContextTuning,
    allocation_policy: workspace::AllocationPolicy,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum BufferingPolicy {
    #[default]
    Direct,
    Buffered,
}

/// A split views the same backing sequences, symbol codes, and literals as its parent.
struct SequenceChunk {
    sequences: Range<usize>,
    literals: Range<usize>,
}

struct BlockSplitContext {
    full: SequenceChunk,
    first_half: SequenceChunk,
    second_half: SequenceChunk,
    current: SequenceChunk,
    next: SequenceChunk,
    partitions: [u32; MAX_BLOCK_SPLITS],
    entropy_metadata: BlockEntropyMetadata,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DictionaryTableLoad {
    Fast,
    Full,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TableFillPurpose {
    Context,
    PreparedDictionary,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DictionaryMode {
    None,
    External,
    Attached,
    DedicatedSearch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CompressionParameterMode {
    NoAttach,
    Attach,
    CreateDictionary,
    Unknown,
}

type BlockCompressor = fn(
    &mut MatchState,
    &mut SequenceStore,
    &mut [u32; REPEAT_OFFSET_COUNT],
    &[u8],
) -> Result<usize>;

// The header declares these operations; their engines are owned by the
// compression implementation, not by the internal types and inline helpers.
type SelectBlockCompressor =
    fn(Strategy, ParameterSwitch, DictionaryMode) -> Result<BlockCompressor>;
type SeqToCodes = fn(&mut SequenceStore) -> bool;
type BuildBlockEntropyStats = fn(
    &SequenceStore,
    &CompressionEntropyTables,
    &mut CompressionEntropyTables,
    &ContextParameters,
    &mut [u32],
) -> Result<BlockEntropyMetadata>;

const fn literal_length_code(length: u32) -> u8 {
    match length {
        0..=15 => length as u8,
        16..=23 => 16 + ((length - 16) / 2) as u8,
        24..=31 => 20 + ((length - 24) / 4) as u8,
        32..=47 => 22 + ((length - 32) / 8) as u8,
        48..=63 => 24,
        _ => (length.ilog2() + 19) as u8,
    }
}

/// Maps the stored match length (minus `MIN_MATCH`) to its entropy symbol.
const fn match_length_code(length_base: u32) -> u8 {
    match length_base {
        0..=31 => length_base as u8,
        32..=39 => 32 + ((length_base - 32) / 2) as u8,
        40..=47 => 36 + ((length_base - 40) / 4) as u8,
        48..=63 => 38 + ((length_base - 48) / 8) as u8,
        64..=95 => 40 + ((length_base - 64) / 16) as u8,
        96..=127 => 42,
        _ => (length_base.ilog2() + 36) as u8,
    }
}

pub const MIN_COMPRESSION_LEVEL: i32 = -(MAX_BLOCK_SIZE as i32);
pub const MAX_COMPRESSION_LEVEL: i32 = 22;

pub const fn min_compression_level() -> i32 {
    MIN_COMPRESSION_LEVEL
}

pub const fn max_compression_level() -> i32 {
    MAX_COMPRESSION_LEVEL
}

pub const fn default_compression_level() -> i32 {
    crate::DEFAULT_COMPRESSION_LEVEL
}

pub const RECOMMENDED_INPUT_SIZE: usize = MAX_BLOCK_SIZE;
/// One full block at its single-pass bound, plus a block header and checksum.
pub const RECOMMENDED_OUTPUT_SIZE: usize =
    MAX_BLOCK_SIZE + (MAX_BLOCK_SIZE >> 8) + BLOCK_HEADER_SIZE + FRAME_CHECKSUM_SIZE;

/// Worst-case destination size for one-pass compression, not for repeated flushes.
pub fn compress_bound(_source_size: usize) -> Result<usize> {
    todo!()
}

/// Encodes one frame with the given level and library frame defaults.
pub fn compress(_src: &[u8], _dst: &mut [u8], _level: i32) -> Result<usize> {
    todo!()
}

/// Writes one skippable frame (variant 0 through 15) and returns its total size.
pub fn write_skippable_frame(_variant: u8, _payload: &[u8], _dst: &mut [u8]) -> Result<usize> {
    todo!()
}

/// Snapshot for progress reporting or adaptive compression, not per-call cursor deltas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameProgression {
    pub ingested: u64,
    pub consumed: u64,
    pub produced: u64,
    pub flushed: u64,
    pub current_job_id: u32,
    pub active_workers: usize,
    pub ready_to_flush: usize,
}

/// Per-sample counts from the block encoder, before the trainer adds pseudocounts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockStatistics {
    pub literal_counts: [u32; 256],
    pub offset_code_counts: [u32; SequenceAlphabet::Offset.max_symbol() as usize + 1],
    pub match_length_code_counts: [u32; SequenceAlphabet::MatchLength.max_symbol() as usize + 1],
    pub literal_length_code_counts:
        [u32; SequenceAlphabet::LiteralLength.max_symbol() as usize + 1],
    /// Only present for two or more sequences. A repeat code contributes zero,
    /// not its resolved distance. The trainer owns cutoff and weighting policy.
    pub first_offsets: Option<[u32; 2]>,
}

/// Supplies matches, not encoded blocks. The returned count must fit `sequences`;
/// dictionary input to the external producer is empty in 1.5.7.
pub trait SequenceProducer: Send {
    fn produce(
        &mut self,
        src: &[u8],
        dictionary: &[u8],
        level: i32,
        window_size: usize,
        sequences: &mut [Sequence],
    ) -> Result<usize>;
}

struct StableInputCursor {
    source: Arc<[u8]>,
    positions: Range<usize>,
}

pub struct Encoder {
    options: EncoderOptions,
    _producer: Option<Box<dyn SequenceProducer>>,
    stage: CompressionStage,
    parameters_changed: bool,
    tuning: ContextTuning,
    applied_parameters: Option<ContextParameters>,
    dictionary_id: u32,
    dictionary_content_size: usize,
    workspace: workspace::Workspace,
    allocation_policy: workspace::AllocationPolicy,
    block_size_max: usize,
    pledged_size: Option<u64>,
    consumed_size: u64,
    produced_size: u64,
    checksum: Xxh64,
    worker_pool: Option<Arc<JobPool>>,
    sequence_collector: Option<SequenceCollector>,
    first_block: bool,
    initialized: bool,
    sequence_store: SequenceStore,
    ldm_state: Option<Box<LdmState>>,
    ldm_sequences: RawSequenceStore,
    external_sequences: RawSequenceStore,
    block_state: Option<BlockState>,
    entropy_scratch: Vec<u32>,
    presplit_scratch: Option<Box<presplit::PresplitWorkspace>>,
    buffering_policy: BufferingPolicy,
    input_buffer: Vec<u8>,
    input_to_compress: usize,
    input_target: usize,
    output_buffer: Vec<u8>,
    output_flushed: usize,
    stream_stage: StreamStage,
    frame_ended: bool,
    expected_input: Option<StableInputCursor>,
    stable_input_not_consumed: usize,
    expected_output_remaining: Option<usize>,
    local_dictionary: Option<LocalDictionary>,
    prepared_dictionary: Option<Arc<CompressionDictionary>>,
    prefix_dictionary: Option<PrefixDictionary>,
    mt_context: Option<Box<mt::MtContext>>,
    block_split_context: Option<Box<BlockSplitContext>>,
    producer_output: Vec<Sequence>,
}

impl Encoder {
    fn sequence_store(&self) -> &SequenceStore {
        &self.sequence_store
    }

    pub fn new(_options: EncoderOptions) -> Result<Self> {
        todo!()
    }

    /// Requested settings, not the derived parameters of a running job.
    pub fn options(&self) -> &EncoderOptions {
        &self.options
    }

    /// During a frame only permitted parameter changes may affect later jobs.
    pub fn set_options(&mut self, _options: EncoderOptions) -> Result<()> {
        todo!()
    }

    /// Session reset forgets the pledge but retains settings and sticky dictionary.
    pub fn reset(&mut self, _directive: ResetDirective) -> Result<()> {
        todo!()
    }

    /// `Some(0)` promises an empty frame; `None` makes no promise.
    pub fn set_pledged_size(&mut self, _size: Option<u64>) -> Result<()> {
        todo!()
    }

    /// Retains bytes for a local dictionary; frame settings, not a CDict's level, apply.
    pub fn load_dictionary(
        &mut self,
        _bytes: Arc<[u8]>,
        _kind: DictionaryContentType,
    ) -> Result<()> {
        todo!()
    }

    /// Shares prepared state across frames. `None` detaches the active dictionary.
    pub fn set_dictionary(
        &mut self,
        _dictionary: Option<Arc<CompressionDictionary>>,
    ) -> Result<()> {
        todo!()
    }

    /// Replaces the dictionary with history for the next frame only.
    pub fn set_prefix(&mut self, _bytes: Arc<[u8]>, _kind: DictionaryContentType) -> Result<()> {
        todo!()
    }

    pub fn set_worker_pool(&mut self, _pool: Option<Arc<JobPool>>) -> Result<()> {
        todo!()
    }

    pub fn frame_progression(&self) -> FrameProgression {
        todo!()
    }

    /// Abandons any unfinished session and encodes one frame using the requested settings.
    pub fn compress(&mut self, _src: &[u8], _dst: &mut [u8]) -> Result<usize> {
        todo!()
    }

    /// Counts are per call. Retry Flush/End with the unread input and fresh
    /// output space until Flushed/FrameFinished respectively.
    pub fn encode_step(
        &mut self,
        _src: &[u8],
        _dst: &mut [u8],
        _directive: EndDirective,
    ) -> Result<StreamProgress<EncodeStatus>> {
        todo!()
    }

    /// Starts a fresh session with an unknown pledge and the supplied dictionary.
    /// Measures only the first window-limited block. An uncompressed block contributes
    /// `None`; setup or compression failure is an error, not an empty observation.
    pub fn sample_statistics(
        &mut self,
        _sample: &[u8],
        _dictionary: &CompressionDictionary,
    ) -> Result<Option<BlockStatistics>> {
        todo!()
    }

    /// Registration persists across sessions. A producer is incompatible with workers or LDM.
    pub fn set_sequence_producer(&mut self, _producer: Option<Box<dyn SequenceProducer>>) {
        todo!()
    }

    /// Returns full sequences, including a trailing-literal delimiter for each block.
    pub fn generate_sequences(&mut self, _src: &[u8]) -> Result<Vec<Sequence>> {
        todo!()
    }

    pub fn compress_sequences(
        &mut self,
        _src: &[u8],
        _sequences: &[Sequence],
        _dst: &mut [u8],
    ) -> Result<usize> {
        todo!()
    }

    /// Requires explicit delimiters, matching totals, no frame checksum and no
    /// sequence validation mode. Without original bytes there is no raw fallback.
    pub fn compress_sequences_and_literals(
        &mut self,
        _sequences: &[Sequence],
        _literals: &[u8],
        _decompressed_size: usize,
        _dst: &mut [u8],
    ) -> Result<usize> {
        todo!()
    }
}
pub mod ldm_geartab;
pub mod mt;
pub mod presplit;
pub mod lazy;
pub mod sequences;

#[cfg(test)]
mod sequence_store_tests {
    use super::*;

    #[test]
    fn sequence_producer_preserves_or_appends_a_block_delimiter() {
        let sequence = Sequence {
            offset: 1,
            literal_length: 2,
            match_length: 4,
            ..Sequence::default()
        };
        let trailing_literals = Sequence {
            literal_length: 3,
            ..Sequence::default()
        };
        let mut output = [sequence, trailing_literals, sequence];
        assert_eq!(
            post_process_sequence_producer_result(&mut output, Ok(2), 9),
            Ok(2)
        );
        assert_eq!(output, [sequence, trailing_literals, sequence]);
        assert_eq!(fast_sequence_length_sum(&output), 15);

        assert_eq!(
            post_process_sequence_producer_result(&mut output, Ok(1), 6),
            Ok(2)
        );
        assert_eq!(output, [sequence, Sequence::default(), sequence]);
        assert_eq!(
            post_process_sequence_producer_result(&mut output, Ok(1), 0),
            Ok(1)
        );
        assert_eq!(output[0], Sequence::default());
        assert_eq!(fast_sequence_length_sum(&[]), 0);
    }

    #[test]
    fn invalid_producer_counts_do_not_change_output() {
        let sequence = Sequence {
            offset: 1,
            match_length: 4,
            ..Sequence::default()
        };
        for produced in [Ok(0), Ok(1), Ok(2), Err(CodecError::Generic)] {
            let mut output = [sequence];
            assert_eq!(
                post_process_sequence_producer_result(&mut output, produced, 4),
                Err(CodecError::SequenceProducerFailed)
            );
            assert_eq!(output, [sequence]);
        }
        assert_eq!(
            post_process_sequence_producer_result(&mut [], Ok(0), 0),
            Err(CodecError::SequenceProducerFailed)
        );
    }

    #[test]
    fn resetting_a_block_discards_widened_lengths_before_reuse() {
        let sequence = SequenceDef {
            offset_base: 1,
            literal_length: 2,
            match_length_base: 0,
        };
        let mut store = SequenceStore {
            sequences: vec![sequence],
            literals: b"ab".to_vec(),
            long_length: LongLength::Match(0),
            ..SequenceStore::default()
        };
        let mut params = CompressionParameters::for_level(3, None, 0);
        params.min_match = 4;
        validate_seq_store(&store, &params);
        reset_seq_store(&mut store);
        assert!(store.literals.is_empty());
        assert_eq!(store.sequence_length(0), None);

        store.sequences.push(sequence);
        assert_eq!(store.sequence_length(0).unwrap().match_length, MIN_MATCH);
        params.min_match = MIN_MATCH;
        validate_seq_store(&store, &params);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic]
    fn sequence_store_validation_rejects_three_byte_matches_in_four_byte_mode() {
        let store = SequenceStore {
            sequences: vec![SequenceDef {
                offset_base: 1,
                literal_length: 0,
                match_length_base: 0,
            }],
            ..SequenceStore::default()
        };
        let mut params = CompressionParameters::for_level(3, None, 0);
        params.min_match = 4;
        validate_seq_store(&store, &params);
    }
}
