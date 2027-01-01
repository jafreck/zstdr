//! Modern frame encoding; worker contexts and match-finder state are private.

mod options;
mod workspace;

use std::mem::size_of;
use std::ops::{Range, RangeInclusive};
use std::sync::{Arc, RwLock, TryLockError};

pub use crate::common::allocations::Allocation as EncoderAllocation;
pub use crate::pool::JobPool;
pub use options::{
    BlockDelimiters, EncoderOptions, LongDistanceOptions, SearchOverrides, WorkerOptions,
};

use crate::{fse, huffman, xxhash::Xxh64, CodecError, DictionaryAttachPolicy, RepeatTable};

use crate::dictionary::BorrowedCompressionDictionary;
use crate::wire::{
    BufferMode, FrameFormat, SequenceAlphabet, SymbolEncoding, BLOCK_HEADER_SIZE,
    FRAME_CHECKSUM_SIZE, INITIAL_REPEAT_OFFSETS, MAX_BLOCK_SIZE, MAX_FSE_HEADERS_SIZE,
    MAX_HUFFMAN_HEADER_SIZE, MAX_SEQUENCE_SYMBOL, MIN_MATCH, MIN_WINDOW_LOG, REPEAT_OFFSET_COUNT,
};
use crate::{
    CompressionDictionary, CompressionParameters, DictionaryContentType, EncodeStatus,
    EndDirective, FrameParameters, ParameterSwitch, Parameters, ResetDirective, Result, Sequence,
    Strategy, StreamProgress,
};

const SEARCH_STRENGTH: u32 = 8;
const HASH_READ_SIZE: usize = 8;
const MAX_HASH_LOG3: u32 = 17;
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

struct LocalDictionary<Bytes = Arc<[u8]>> {
    bytes: Bytes,
    content_type: DictionaryContentType,
    prepared: Option<Box<PreparedCompressionDictionary>>,
}

impl<Bytes> LocalDictionary<Bytes> {
    fn prepared(&self) -> Option<&PreparedCompressionDictionary> {
        self.prepared.as_deref()
    }
}

enum DictionaryLoad<'a> {
    Shared(Arc<[u8]>),
    Copy(&'a [u8]),
}

/// Encoder-side prepared dictionary state. Local registrations retain their
/// backing in the encoder; standalone dictionaries retain their own bytes.
#[derive(Debug)]
pub(crate) struct PreparedCompressionDictionary {
    retained_bytes: Option<Arc<[u8]>>,
    content_size: usize,
    content_type: DictionaryContentType,
    #[allow(
        dead_code,
        reason = "Retain the dictionary workspace reservation for its lifetime"
    )]
    entropy_workspace: workspace::Reservation,
    workspace: workspace::Workspace,
    match_state: Arc<MatchState>,
    block_state: CompressedBlockState,
    #[allow(
        dead_code,
        reason = "Retain custom allocation policy ownership with the prepared dictionary"
    )]
    allocation_policy: workspace::AllocationPolicy,
    pub(crate) id: u32,
    // Absent when the caller supplied concrete parameters rather than a level.
    compression_level: Option<std::num::NonZeroI32>,
    row_match_finder: ParameterSwitch,
}

impl PreparedCompressionDictionary {
    fn with_backing(mut self, bytes: Arc<[u8]>) -> Self {
        self.retained_bytes.get_or_insert(bytes);
        self
    }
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

#[cfg(feature = "unsafe-accel")]
use zstdr_accel::RawSeq as SequenceDef;

#[cfg(not(feature = "unsafe-accel"))]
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
    AllLiterals,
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

// A boxed one-element array allows fallible allocation on stable Rust.
trait OptimalStateStorage: std::fmt::Debug + Send + Sync {
    fn state(&self) -> &OptimalState;
    fn state_mut(&mut self) -> &mut OptimalState;
}

impl OptimalStateStorage for [OptimalState; 1] {
    fn state(&self) -> &OptimalState {
        &self[0]
    }

    fn state_mut(&mut self) -> &mut OptimalState {
        &mut self[0]
    }
}

#[cfg(test)]
impl OptimalStateStorage for OptimalState {
    fn state(&self) -> &OptimalState {
        self
    }

    fn state_mut(&mut self) -> &mut OptimalState {
        self
    }
}

impl std::ops::Deref for dyn OptimalStateStorage {
    type Target = OptimalState;

    fn deref(&self) -> &Self::Target {
        self.state()
    }
}

impl std::ops::DerefMut for dyn OptimalStateStorage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.state_mut()
    }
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

fn reset_compressed_block_state(state: &mut CompressedBlockState) {
    *state = CompressedBlockState::default();
}

/// Contiguous history buffer with O(1) prefix trimming (avoids per-block
/// `Vec::drain` memmoves while keeping live bytes contiguous for matchers).
#[derive(Debug, Default, Eq)]
struct WindowBuf {
    data: Vec<u8>,
    start: usize,
}

impl WindowBuf {
    #[inline(always)]
    fn as_slice(&self) -> &[u8] {
        &self.data[self.start..]
    }

    #[inline(always)]
    fn capacity(&self) -> usize {
        self.data.capacity()
    }

    #[inline(always)]
    fn clear(&mut self) {
        self.data.clear();
        self.start = 0;
    }

    fn from_slice(src: &[u8]) -> Result<Self> {
        let mut data = Vec::new();
        data.try_reserve_exact(src.len())?;
        data.extend_from_slice(src);
        Ok(Self { data, start: 0 })
    }

    fn append(&mut self, input: &[u8]) -> Result<()> {
        let live = self.data.len() - self.start;
        if self.start != 0 && self.data.capacity() - self.data.len() < input.len() {
            debug_assert!(live > 0);
            if self.start >= (live / 2).max(input.len()).max(4096) {
                self.data.copy_within(self.start.., 0);
                self.data.truncate(live);
                self.start = 0;
            }
        }
        self.data.try_reserve(input.len())?;
        self.data.extend_from_slice(input);
        Ok(())
    }

    #[inline(always)]
    fn retain_suffix(&mut self, limit: u64) {
        let live = self.data.len() - self.start;
        let discard = (live as u64).saturating_sub(limit) as usize;
        if discard != 0 {
            self.start += discard;
            if self.start == self.data.len() {
                self.data.clear();
                self.start = 0;
            }
        }
    }
}

impl std::ops::Deref for WindowBuf {
    type Target = [u8];

    #[inline(always)]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for WindowBuf {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<[u8]> for WindowBuf {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[u8]> for WindowBuf {
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_slice() == *other
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for WindowBuf {
    fn eq(&self, other: &&[u8; N]) -> bool {
        self.as_slice() == &other[..]
    }
}

impl PartialEq<Vec<u8>> for WindowBuf {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

#[derive(Debug)]
struct Window {
    /// Retained prefix bytes ending at `next_index` in the logical window.
    prefix: WindowBuf,
    external_dictionary: WindowBuf,
    // Addresses are used only to compare source ranges, never to read history.
    prefix_source_end: Option<usize>,
    dictionary_source_end: Option<usize>,
    /// The registered segment may extend beyond the block-local index range.
    next_index: u64,
    dictionary_limit: u32,
    low_limit: u32,
    overflow_corrections: u32,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            prefix: WindowBuf::default(),
            external_dictionary: WindowBuf::default(),
            prefix_source_end: None,
            dictionary_source_end: None,
            next_index: u64::from(WINDOW_START_INDEX),
            dictionary_limit: WINDOW_START_INDEX,
            low_limit: WINDOW_START_INDEX,
            overflow_corrections: 0,
        }
    }
}

impl Window {
    fn clear(&mut self) {
        let end = u32::try_from(self.next_index)
            .expect("reset window indexes before clearing an unreduced segment");
        self.low_limit = end;
        self.dictionary_limit = end;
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
    optimal: Option<Box<dyn OptimalStateStorage>>,
    dictionary_match_state: Option<Arc<MatchState>>,
    parameters: CompressionParameters,
    ldm_sequences: Option<Arc<RawSequenceStore>>,
    prefetch_dictionary_tables: bool,
    lazy_skipping: bool,
}

fn invalidate_match_state(state: &mut MatchState) {
    state.window.clear();
    state.next_to_update = state.window.dictionary_limit;
    state.loaded_dictionary_end = None;
    if let Some(optimal) = &mut state.optimal {
        optimal.literal_length_sum = 0;
    }
    state.dictionary_match_state = None;
}

/// Whether the caller needs clean match tables or will overwrite them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CompressionResetPolicy {
    MakeClean,
    LeaveDirty,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IndexResetPolicy {
    Continue,
    Reset,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResetTarget {
    PreparedDictionary,
    Context,
}

fn reset_match_state(
    state: &mut MatchState,
    workspace: &mut workspace::Workspace,
    parameters: &CompressionParameters,
    row_match_finder: ParameterSwitch,
    compression_reset: CompressionResetPolicy,
    index_reset: IndexResetPolicy,
    target: ResetTarget,
) -> Result<()> {
    use crate::wire::{MAX_LITERAL_LENGTH_SYMBOL, MAX_MATCH_LENGTH_SYMBOL, MAX_OFFSET_SYMBOL};

    fn resize<T: Clone>(buffer: &mut Vec<T>, len: usize, initial: T) -> Result<()> {
        if len > buffer.len() {
            buffer.try_reserve_exact(len - buffer.len())?;
        }
        buffer.resize(len, initial);
        Ok(())
    }

    fn try_box_array<T, const N: usize>(values: [T; N]) -> Result<Box<[T; N]>> {
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(N)?;
        // Boxing a full Vec is allocation-free; trimming spare capacity need not be.
        if buffer.capacity() != N {
            return Err(CodecError::AllocationFailed);
        }
        for value in values {
            buffer.push(value);
        }
        buffer
            .into_boxed_slice()
            .try_into()
            .map_err(|_| CodecError::AllocationFailed)
    }

    debug_assert_ne!(row_match_finder, ParameterSwitch::Auto);
    let for_context = target == ResetTarget::Context;
    let hash_size = 1usize << parameters.hash_log;
    let chain_size = if allocate_chain_table(
        parameters.strategy,
        row_match_finder,
        state.dedicated_dictionary_search && !for_context,
    ) {
        1usize << parameters.chain_log
    } else {
        0
    };
    let hash_log3 = if for_context && parameters.min_match == 3 {
        parameters.window_log.min(MAX_HASH_LOG3)
    } else {
        0
    };
    let hash_size3 = if hash_log3 == 0 {
        0
    } else {
        1usize << hash_log3
    };

    if index_reset == IndexResetPolicy::Reset {
        state.window = Window::default();
        workspace.mark_tables_dirty();
    }
    state.hash_log3 = hash_log3;
    state.lazy_skipping = false;
    invalidate_match_state(state);
    state.window.discard_stale_history();

    if workspace.reserve_failed() {
        return Err(CodecError::AllocationFailed);
    }
    workspace.clear_tables();
    for (table, size) in [
        (&mut state.hash_table, hash_size),
        (&mut state.chain_table, chain_size),
        (&mut state.hash_table3, hash_size3),
    ] {
        workspace.reserve_table(size * size_of::<u32>())?;
        resize(table, size, 0)?;
        // With continuing indexes, retained entries in these typed buffers
        // are already below the newly invalidated window's lower bound.
        if compression_reset == CompressionResetPolicy::MakeClean
            && index_reset == IndexResetPolicy::Reset
        {
            table.fill(0);
        }
    }
    if compression_reset == CompressionResetPolicy::MakeClean {
        workspace.clean_tables();
    }

    if row_match_finder_used(parameters.strategy, row_match_finder) {
        if for_context {
            workspace.reserve_aligned_init_once(hash_size)?;
            resize(&mut state.tags, hash_size, 0)?;
            advance_hash_salt(state);
        } else {
            workspace.reserve_aligned64(hash_size)?;
            resize(&mut state.tags, hash_size, 0)?;
            state.tags.fill(0);
            state.hash_salt = 0;
        }
        state.row_hash_log = parameters.hash_log - parameters.search_log.clamp(4, 6);
    }

    if for_context && parameters.strategy >= Strategy::BtOpt {
        for bytes in [
            256 * size_of::<u32>(),
            (usize::from(MAX_LITERAL_LENGTH_SYMBOL) + 1) * size_of::<u32>(),
            (usize::from(MAX_MATCH_LENGTH_SYMBOL) + 1) * size_of::<u32>(),
            (usize::from(MAX_OFFSET_SYMBOL) + 1) * size_of::<u32>(),
            OPT_SIZE * size_of::<MatchCandidate>(),
            OPT_SIZE * size_of::<OptimalPosition>(),
        ] {
            workspace.reserve_aligned64(bytes)?;
        }

        let optimal: &mut OptimalState = match &mut state.optimal {
            Some(optimal) => optimal,
            slot @ None => slot.insert(try_box_array([OptimalState {
                literal_frequency: Some(try_box_array([0; 256])?),
                literal_length_frequency: [0; MAX_LITERAL_LENGTH_SYMBOL as usize + 1],
                match_length_frequency: [0; MAX_MATCH_LENGTH_SYMBOL as usize + 1],
                offset_frequency: [0; MAX_OFFSET_SYMBOL as usize + 1],
                matches: Vec::new(),
                prices: Vec::new(),
                literal_sum: 0,
                literal_length_sum: 0,
                match_length_sum: 0,
                offset_sum: 0,
                literal_base_price: 0,
                literal_length_base_price: 0,
                match_length_base_price: 0,
                offset_base_price: 0,
                price_type: OptimalPrice::Dynamic,
                symbol_costs: None,
                literal_compression: ParameterSwitch::Auto,
            }])?),
        };
        optimal
            .matches
            .try_reserve_exact(OPT_SIZE.saturating_sub(optimal.matches.len()))?;
        optimal
            .prices
            .try_reserve_exact(OPT_SIZE.saturating_sub(optimal.prices.len()))?;
    }
    state.parameters = *parameters;
    Ok(())
}

const INDEX_OVERFLOW_MARGIN: u32 = 16 << 20;

fn index_too_close_to_max(window: &Window) -> bool {
    window.next_index > u64::from(CURRENT_MAX - INDEX_OVERFLOW_MARGIN)
}

fn dict_too_big(loaded_dictionary_size: usize) -> bool {
    loaded_dictionary_size > CHUNKSIZE_MAX as usize
}

fn bitmix(mut value: u64, len: u64) -> u64 {
    const MULTIPLIER: u64 = 0x9FB2_1C65_1E98_DF25;

    value ^= value.rotate_right(49) ^ value.rotate_right(24);
    value = value.wrapping_mul(MULTIPLIER);
    value ^= (value >> 35).wrapping_add(len);
    value = value.wrapping_mul(MULTIPLIER);
    value ^ (value >> 28)
}

fn advance_hash_salt(state: &mut MatchState) {
    state.hash_salt = bitmix(state.hash_salt, 8) ^ bitmix(u64::from(state.hash_salt_entropy), 4);
}

#[derive(Debug)]
struct BlockState {
    previous: CompressedBlockState,
    candidate: CompressedBlockState,
    match_state: MatchState,
}

impl Encoder {
    fn invalidate_rep_codes(&mut self) -> Result<()> {
        let block = self.block_state.as_mut().ok_or(CodecError::WrongStage)?;
        block.previous.repeat_offsets.fill(0);
        debug_assert!(!block.match_state.window.has_ext_dict());
        Ok(())
    }
}

const ATTACH_DICT_SIZE_CUTOFFS: [u64; Strategy::BtUltra2 as usize + 1] = [
    8 << 10,
    8 << 10,
    16 << 10,
    32 << 10,
    32 << 10,
    32 << 10,
    32 << 10,
    32 << 10,
    8 << 10,
    8 << 10,
];

fn should_attach_dict(
    dictionary: &MatchState,
    params: &ContextParameters,
    pledged_size: Option<u64>,
) -> bool {
    let cutoff = ATTACH_DICT_SIZE_CUTOFFS[dictionary.parameters.strategy as usize];
    let policy = params.tuning.dictionary_attachment;
    dictionary.dedicated_dictionary_search
        || ((pledged_size.is_none_or(|size| size <= cutoff)
            || policy == DictionaryAttachPolicy::Attach)
            && policy != DictionaryAttachPolicy::Copy
            && !params.tuning.force_window)
}

fn copy_cdict_table_into_cctx(dst: &mut [u32], src: &[u32], params: &CompressionParameters) {
    if cdict_indices_are_tagged(params) {
        assert_eq!(dst.len(), src.len());
        for (dst, &entry) in dst.iter_mut().zip(src) {
            *dst = entry >> SHORT_CACHE_TAG_BITS;
        }
    } else {
        dst.copy_from_slice(src);
    }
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
pub(crate) struct ContextTuning {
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

impl Default for ContextTuning {
    fn default() -> Self {
        Self {
            force_window: false,
            dictionary_attachment: DictionaryAttachPolicy::Auto,
            input_buffer_mode: BufferMode::Buffered,
            output_buffer_mode: BufferMode::Buffered,
            post_block_splitter: ParameterSwitch::Auto,
            max_block_size: None,
            deterministic_ref_prefix: false,
            prefetch_dictionary_tables: ParameterSwitch::Auto,
            search_for_external_repcodes: ParameterSwitch::Auto,
        }
    }
}

#[derive(Clone, Debug)]
struct ContextParameters {
    options: EncoderOptions,
    compression: CompressionParameters,
    ldm: LdmParameters,
    tuning: ContextTuning,
    allocation_policy: workspace::AllocationPolicy,
    use_sequence_producer: bool,
}

// Explicit parameters have no associated compression level for tracing.
const NO_COMPRESSION_LEVEL: i32 = 0;

fn init_requested_parameters(level: i32) -> (EncoderOptions, ContextTuning) {
    (
        EncoderOptions {
            level,
            ..EncoderOptions::default()
        },
        ContextTuning::default(),
    )
}

impl ContextParameters {
    fn from_compression(compression: CompressionParameters) -> Self {
        let mut context = Self::init_internal(
            Parameters {
                compression,
                frame: FrameParameters::default(),
            },
            default_compression_level(),
        );
        if context.ldm.mode == ParameterSwitch::Enable {
            ldm::adjust_parameters(&mut context.ldm, &compression);
        }
        context
    }

    fn init_advanced(params: Parameters) -> Result<Self> {
        validate_parameters(params.compression)?;
        Ok(Self::init_internal(params, NO_COMPRESSION_LEVEL))
    }

    fn init_internal(params: Parameters, level: i32) -> Self {
        let compression = params.compression;
        debug_assert!(validate_parameters(compression).is_ok());

        let (mut options, mut tuning) = init_requested_parameters(level);
        options.search = compression.into();
        options.frame = params.frame;
        options.row_match_finder =
            resolve_row_match_finder_mode(options.row_match_finder, &compression);
        options.long_distance.mode = resolve_enable_ldm(options.long_distance.mode, &compression);
        options.validate_sequences =
            resolve_external_sequence_validation(options.validate_sequences);
        tuning.post_block_splitter =
            resolve_block_splitter_mode(tuning.post_block_splitter, &compression);
        tuning.max_block_size = Some(resolve_max_block_size(tuning.max_block_size));
        tuning.search_for_external_repcodes =
            resolve_external_repcode_search(tuning.search_for_external_repcodes, level);

        Self {
            options,
            compression,
            ldm: LdmParameters {
                mode: options.long_distance.mode,
                hash_log: 0,
                bucket_size_log: 0,
                min_match_length: 0,
                hash_rate_log: 0,
                window_log: 0,
            },
            tuning,
            allocation_policy: workspace::AllocationPolicy::default(),
            use_sequence_producer: false,
        }
    }

    #[cfg(test)]
    fn set_zstd_parameters(&mut self, params: Parameters) {
        debug_assert!(validate_parameters(params.compression).is_ok());
        self.compression = params.compression;
        self.options.search = params.compression.into();
        self.options.frame = params.frame;
        self.options.level = NO_COMPRESSION_LEVEL;
    }
}

fn row_match_finder_supported(strategy: Strategy) -> bool {
    (Strategy::Greedy..=Strategy::Lazy2).contains(&strategy)
}

fn row_match_finder_used(strategy: Strategy, mode: ParameterSwitch) -> bool {
    debug_assert_ne!(mode, ParameterSwitch::Auto);
    mode == ParameterSwitch::Enable && row_match_finder_supported(strategy)
}

fn resolve_row_match_finder_mode(
    mode: ParameterSwitch,
    params: &CompressionParameters,
) -> ParameterSwitch {
    resolve_switch(
        mode,
        row_match_finder_supported(params.strategy) && params.window_log > 14,
    )
}

fn resolve_block_splitter_mode(
    mode: ParameterSwitch,
    params: &CompressionParameters,
) -> ParameterSwitch {
    resolve_switch(
        mode,
        params.strategy >= Strategy::BtOpt && params.window_log >= 17,
    )
}

fn allocate_chain_table(
    strategy: Strategy,
    row_match_finder: ParameterSwitch,
    for_dds: bool,
) -> bool {
    debug_assert_ne!(row_match_finder, ParameterSwitch::Auto);
    for_dds || (strategy != Strategy::Fast && !row_match_finder_used(strategy, row_match_finder))
}

fn resolve_enable_ldm(mode: ParameterSwitch, params: &CompressionParameters) -> ParameterSwitch {
    resolve_switch(
        mode,
        params.strategy >= Strategy::BtOpt && params.window_log >= 27,
    )
}

fn resolve_external_sequence_validation(validate: bool) -> bool {
    validate
}

fn resolve_max_block_size(size: Option<usize>) -> usize {
    size.filter(|&size| size != 0).unwrap_or(MAX_BLOCK_SIZE)
}

fn resolve_external_repcode_search(mode: ParameterSwitch, level: i32) -> ParameterSwitch {
    resolve_switch(mode, level >= 10)
}

fn resolve_switch(mode: ParameterSwitch, enable_when_auto: bool) -> ParameterSwitch {
    match (mode, enable_when_auto) {
        (ParameterSwitch::Auto, true) => ParameterSwitch::Enable,
        (ParameterSwitch::Auto, false) => ParameterSwitch::Disable,
        (mode, _) => mode,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncoderParameter {
    CompressionLevel,
    WindowLog,
    HashLog,
    ChainLog,
    SearchLog,
    MinMatch,
    TargetLength,
    Strategy,
    ContentSizeFlag,
    ChecksumFlag,
    DictionaryIdFlag,
    Workers,
    JobSize,
    OverlapLog,
    DedicatedDictionarySearch,
    LongDistanceMatching,
    LdmHashLog,
    LdmMinMatch,
    LdmBucketSizeLog,
    LdmHashRateLog,
    Rsyncable,
    ForceMaxWindow,
    Format,
    DictionaryAttachment,
    LiteralCompression,
    TargetCompressedBlockSize,
    SourceSizeHint,
    StableInput,
    StableOutput,
    BlockDelimiters,
    ValidateSequences,
    SplitAfterSequences,
    BlockSplitterLevel,
    RowMatchFinder,
    DeterministicRefPrefix,
    PrefetchDictionaryTables,
    SequenceProducerFallback,
    MaxBlockSize,
    RepcodeResolution,
}

/// Inclusive bounds for a parameter. An auto setting may be represented
/// separately in `EncoderOptions`, even when zero is outside these bounds.
pub fn parameter_bounds(parameter: EncoderParameter) -> RangeInclusive<i32> {
    use EncoderParameter::*;

    let bounds = match parameter {
        CompressionLevel => return min_compression_level()..=max_compression_level(),
        WindowLog => CompressionParameters::WINDOW_LOG_RANGE,
        HashLog => CompressionParameters::HASH_LOG_RANGE,
        ChainLog => CompressionParameters::CHAIN_LOG_RANGE,
        SearchLog => CompressionParameters::SEARCH_LOG_RANGE,
        MinMatch => CompressionParameters::MIN_MATCH_RANGE,
        TargetLength => CompressionParameters::TARGET_LENGTH_RANGE,
        Strategy => {
            let (min, max) = CompressionParameters::STRATEGY_RANGE.into_inner();
            return min as i32..=max as i32;
        }
        Workers => return 0..=*CompressionParameters::WORKER_COUNT_RANGE.end() as i32,
        JobSize => return 0..=*CompressionParameters::JOB_SIZE_RANGE.end() as i32,
        OverlapLog => CompressionParameters::OVERLAP_LOG_RANGE,
        LdmHashLog => CompressionParameters::LDM_HASH_LOG_RANGE,
        LdmMinMatch => CompressionParameters::LDM_MIN_MATCH_RANGE,
        LdmBucketSizeLog => CompressionParameters::LDM_BUCKET_SIZE_LOG_RANGE,
        LdmHashRateLog => CompressionParameters::LDM_HASH_RATE_LOG_RANGE,
        TargetCompressedBlockSize => {
            let (min, max) = CompressionParameters::TARGET_COMPRESSED_BLOCK_SIZE_RANGE.into_inner();
            return min as i32..=max as i32;
        }
        SourceSizeHint => return 0..=*CompressionParameters::SOURCE_SIZE_HINT_RANGE.end() as i32,
        BlockSplitterLevel => CompressionParameters::PRE_BLOCK_SPLIT_LEVEL_RANGE,
        MaxBlockSize => {
            let (min, max) = CompressionParameters::BLOCK_SIZE_LIMIT_RANGE.into_inner();
            return min as i32..=max as i32;
        }
        DictionaryAttachment => {
            return DictionaryAttachPolicy::Auto as i32..=DictionaryAttachPolicy::Reload as i32;
        }
        LongDistanceMatching
        | LiteralCompression
        | SplitAfterSequences
        | RowMatchFinder
        | PrefetchDictionaryTables
        | RepcodeResolution => ParameterSwitch::Auto as u32..=ParameterSwitch::Disable as u32,
        ContentSizeFlag
        | ChecksumFlag
        | DictionaryIdFlag
        | DedicatedDictionarySearch
        | Rsyncable
        | ForceMaxWindow
        | Format
        | StableInput
        | StableOutput
        | BlockDelimiters
        | ValidateSequences
        | DeterministicRefPrefix
        | SequenceProducerFallback => 0..=1,
    };
    let (min, max) = bounds.into_inner();
    min as i32..=max as i32
}

fn clamp_parameter(parameter: EncoderParameter, value: i32) -> i32 {
    let (min, max) = parameter_bounds(parameter).into_inner();
    value.clamp(min, max)
}

fn check_encoder_bounds(parameter: EncoderParameter, value: i32) -> Result<()> {
    if parameter_bounds(parameter).contains(&value) {
        Ok(())
    } else {
        Err(CodecError::ParameterOutOfBounds)
    }
}

fn is_update_authorized(parameter: EncoderParameter) -> bool {
    use EncoderParameter::*;

    matches!(
        parameter,
        CompressionLevel
            | HashLog
            | ChainLog
            | SearchLog
            | MinMatch
            | TargetLength
            | Strategy
            | BlockSplitterLevel
    )
}

fn normalize_encoder_options(mut options: EncoderOptions) -> Result<EncoderOptions> {
    use EncoderParameter::*;

    for (parameter, setting) in [
        (WindowLog, &mut options.search.window_log),
        (HashLog, &mut options.search.hash_log),
        (ChainLog, &mut options.search.chain_log),
        (SearchLog, &mut options.search.search_log),
        (MinMatch, &mut options.search.min_match),
        (TargetLength, &mut options.search.target_length),
        (LdmHashLog, &mut options.long_distance.hash_log),
        (LdmMinMatch, &mut options.long_distance.min_match),
        (LdmBucketSizeLog, &mut options.long_distance.bucket_size_log),
        (LdmHashRateLog, &mut options.long_distance.hash_rate_log),
        (BlockSplitterLevel, &mut options.pre_block_split_level),
    ] {
        *setting = setting.filter(|&value| value != 0);
        if let Some(value) = *setting {
            let value = i32::try_from(value).map_err(|_| CodecError::ParameterOutOfBounds)?;
            check_encoder_bounds(parameter, value)?;
        }
    }

    options.source_size_hint = options.source_size_hint.filter(|&size| size != 0);
    if options
        .source_size_hint
        .is_some_and(|size| !CompressionParameters::SOURCE_SIZE_HINT_RANGE.contains(&size))
    {
        return Err(CodecError::ParameterOutOfBounds);
    }

    let target_block_sizes = CompressionParameters::TARGET_COMPRESSED_BLOCK_SIZE_RANGE;
    options.target_compressed_block_size = options
        .target_compressed_block_size
        .filter(|&size| size != 0)
        .map(|size| size.max(*target_block_sizes.start()));
    if options
        .target_compressed_block_size
        .is_some_and(|size| !target_block_sizes.contains(&size))
    {
        return Err(CodecError::ParameterOutOfBounds);
    }

    options.level = if options.level == 0 {
        default_compression_level()
    } else {
        clamp_parameter(CompressionLevel, options.level)
    };
    options.workers.workers = options
        .workers
        .workers
        .min(*CompressionParameters::WORKER_COUNT_RANGE.end());
    options.workers.job_size = options
        .workers
        .job_size
        .filter(|&size| size != 0)
        .map(|size| {
            size.clamp(
                mt::MIN_JOB_SIZE,
                *CompressionParameters::JOB_SIZE_RANGE.end(),
            )
        });
    options.workers.overlap_log = options
        .workers
        .overlap_log
        .filter(|&log| log != 0)
        .map(|log| log.min(*CompressionParameters::OVERLAP_LOG_RANGE.end()));
    Ok(options)
}

fn set_context_parameter(
    options: &mut EncoderOptions,
    tuning: &mut ContextTuning,
    parameter: EncoderParameter,
    value: i32,
) -> Result<i32> {
    use EncoderParameter::*;

    let value = match parameter {
        CompressionLevel if value == 0 => default_compression_level(),
        CompressionLevel | Workers | OverlapLog => clamp_parameter(parameter, value),
        JobSize if value != 0 => clamp_parameter(JobSize, value.max(mt::MIN_JOB_SIZE as i32)),
        // The reference uses the overlap bounds even though worker dispatch needs only a flag.
        Rsyncable => clamp_parameter(OverlapLog, value),
        ContentSizeFlag
        | ChecksumFlag
        | DictionaryIdFlag
        | ForceMaxWindow
        | DedicatedDictionarySearch => i32::from(value != 0),
        WindowLog | ChainLog | HashLog | SearchLog | MinMatch | Strategy | LdmHashLog
        | LdmMinMatch | LdmBucketSizeLog | LdmHashRateLog | MaxBlockSize
            if value == 0 =>
        {
            0
        }
        TargetCompressedBlockSize if value != 0 => {
            let value = value.max(*parameter_bounds(parameter).start());
            check_encoder_bounds(parameter, value)?;
            value
        }
        TargetCompressedBlockSize => 0,
        _ => {
            check_encoder_bounds(parameter, value)?;
            value
        }
    };

    let as_override = || (value != 0).then_some(value as u32);
    let enabled = value != 0;
    match parameter {
        CompressionLevel => options.level = value,
        WindowLog => options.search.window_log = as_override(),
        ChainLog => options.search.chain_log = as_override(),
        HashLog => options.search.hash_log = as_override(),
        SearchLog => options.search.search_log = as_override(),
        MinMatch => options.search.min_match = as_override(),
        TargetLength => options.search.target_length = as_override(),
        Strategy => {
            use crate::Strategy::*;
            options.search.strategy = match value {
                0 => None,
                1 => Some(Fast),
                2 => Some(DoubleFast),
                3 => Some(Greedy),
                4 => Some(Lazy),
                5 => Some(Lazy2),
                6 => Some(BtLazy2),
                7 => Some(BtOpt),
                8 => Some(BtUltra),
                9 => Some(BtUltra2),
                _ => return Err(CodecError::ParameterOutOfBounds),
            };
        }
        Format => {
            options.format = if enabled {
                FrameFormat::Magicless
            } else {
                FrameFormat::Standard
            };
        }
        ContentSizeFlag => options.frame.write_content_size = enabled,
        ChecksumFlag => options.frame.write_checksum = enabled,
        DictionaryIdFlag => options.frame.write_dictionary_id = enabled,
        ForceMaxWindow => tuning.force_window = enabled,
        DictionaryAttachment => {
            tuning.dictionary_attachment = match value {
                0 => DictionaryAttachPolicy::Auto,
                1 => DictionaryAttachPolicy::Attach,
                2 => DictionaryAttachPolicy::Copy,
                3 => DictionaryAttachPolicy::Reload,
                _ => return Err(CodecError::ParameterOutOfBounds),
            };
        }
        Workers => options.workers.workers = value as usize,
        JobSize => options.workers.job_size = enabled.then_some(value as usize),
        OverlapLog => options.workers.overlap_log = as_override(),
        Rsyncable => options.workers.rsyncable = enabled,
        DedicatedDictionarySearch => options.dedicated_dictionary_search = enabled,
        LdmHashLog => options.long_distance.hash_log = as_override(),
        LdmMinMatch => options.long_distance.min_match = as_override(),
        LdmBucketSizeLog => options.long_distance.bucket_size_log = as_override(),
        LdmHashRateLog => options.long_distance.hash_rate_log = as_override(),
        TargetCompressedBlockSize => {
            options.target_compressed_block_size = enabled.then_some(value as usize);
        }
        SourceSizeHint => options.source_size_hint = enabled.then_some(value as u64),
        StableInput | StableOutput => {
            let mode = if enabled {
                BufferMode::Stable
            } else {
                BufferMode::Buffered
            };
            if parameter == StableInput {
                tuning.input_buffer_mode = mode;
            } else {
                tuning.output_buffer_mode = mode;
            }
        }
        BlockDelimiters => {
            options.block_delimiters = if enabled {
                crate::encode::BlockDelimiters::Explicit
            } else {
                crate::encode::BlockDelimiters::Implicit
            };
        }
        ValidateSequences => options.validate_sequences = enabled,
        BlockSplitterLevel => options.pre_block_split_level = as_override(),
        DeterministicRefPrefix => tuning.deterministic_ref_prefix = enabled,
        SequenceProducerFallback => options.sequence_producer_fallback = enabled,
        MaxBlockSize => tuning.max_block_size = enabled.then_some(value as usize),
        LiteralCompression
        | LongDistanceMatching
        | SplitAfterSequences
        | RowMatchFinder
        | PrefetchDictionaryTables
        | RepcodeResolution => {
            let setting = match value {
                0 => ParameterSwitch::Auto,
                1 => ParameterSwitch::Enable,
                2 => ParameterSwitch::Disable,
                _ => return Err(CodecError::ParameterOutOfBounds),
            };
            *match parameter {
                LiteralCompression => &mut options.literal_compression,
                LongDistanceMatching => &mut options.long_distance.mode,
                SplitAfterSequences => &mut tuning.post_block_splitter,
                RowMatchFinder => &mut options.row_match_finder,
                PrefetchDictionaryTables => &mut tuning.prefetch_dictionary_tables,
                RepcodeResolution => &mut tuning.search_for_external_repcodes,
                _ => unreachable!("only switch parameters are handled here"),
            } = setting;
        }
    }

    // The setter reports zero for negative levels; the requested value retains its sign.
    Ok(value.max(0))
}

fn get_context_parameter(
    options: &EncoderOptions,
    tuning: &ContextTuning,
    parameter: EncoderParameter,
) -> i32 {
    use EncoderParameter::*;

    match parameter {
        CompressionLevel => options.level,
        WindowLog => options.search.window_log.unwrap_or(0) as i32,
        HashLog => options.search.hash_log.unwrap_or(0) as i32,
        ChainLog => options.search.chain_log.unwrap_or(0) as i32,
        SearchLog => options.search.search_log.unwrap_or(0) as i32,
        MinMatch => options.search.min_match.unwrap_or(0) as i32,
        TargetLength => options.search.target_length.unwrap_or(0) as i32,
        Strategy => options
            .search
            .strategy
            .map_or(0, |strategy| strategy as i32),
        ContentSizeFlag => i32::from(options.frame.write_content_size),
        ChecksumFlag => i32::from(options.frame.write_checksum),
        DictionaryIdFlag => i32::from(options.frame.write_dictionary_id),
        Workers => options.workers.workers as i32,
        JobSize => options.workers.job_size.unwrap_or(0) as i32,
        OverlapLog => options.workers.overlap_log.unwrap_or(0) as i32,
        DedicatedDictionarySearch => i32::from(options.dedicated_dictionary_search),
        LongDistanceMatching => options.long_distance.mode as i32,
        LdmHashLog => options.long_distance.hash_log.unwrap_or(0) as i32,
        LdmMinMatch => options.long_distance.min_match.unwrap_or(0) as i32,
        LdmBucketSizeLog => options.long_distance.bucket_size_log.unwrap_or(0) as i32,
        LdmHashRateLog => options.long_distance.hash_rate_log.unwrap_or(0) as i32,
        Rsyncable => i32::from(options.workers.rsyncable),
        ForceMaxWindow => i32::from(tuning.force_window),
        Format => options.format as i32,
        DictionaryAttachment => tuning.dictionary_attachment as i32,
        LiteralCompression => options.literal_compression as i32,
        TargetCompressedBlockSize => options.target_compressed_block_size.unwrap_or(0) as i32,
        SourceSizeHint => options.source_size_hint.unwrap_or(0) as i32,
        StableInput => i32::from(tuning.input_buffer_mode == BufferMode::Stable),
        StableOutput => i32::from(tuning.output_buffer_mode == BufferMode::Stable),
        BlockDelimiters => options.block_delimiters as i32,
        ValidateSequences => i32::from(options.validate_sequences),
        SplitAfterSequences => tuning.post_block_splitter as i32,
        BlockSplitterLevel => options.pre_block_split_level.unwrap_or(0) as i32,
        RowMatchFinder => options.row_match_finder as i32,
        DeterministicRefPrefix => i32::from(tuning.deterministic_ref_prefix),
        PrefetchDictionaryTables => tuning.prefetch_dictionary_tables as i32,
        SequenceProducerFallback => i32::from(options.sequence_producer_fallback),
        MaxBlockSize => tuning.max_block_size.unwrap_or(0) as i32,
        RepcodeResolution => tuning.search_for_external_repcodes as i32,
    }
}

fn clamp_typed_parameter(parameter: EncoderParameter, value: u32) -> u32 {
    // The reference interprets the concrete unsigned field as signed before clamping.
    clamp_parameter(parameter, value as i32) as u32
}

fn clamp_compression_parameters(mut parameters: CompressionParameters) -> CompressionParameters {
    use EncoderParameter::*;

    parameters.window_log = clamp_typed_parameter(WindowLog, parameters.window_log);
    parameters.chain_log = clamp_typed_parameter(ChainLog, parameters.chain_log);
    parameters.hash_log = clamp_typed_parameter(HashLog, parameters.hash_log);
    parameters.search_log = clamp_typed_parameter(SearchLog, parameters.search_log);
    parameters.min_match = clamp_typed_parameter(MinMatch, parameters.min_match);
    parameters.target_length = clamp_typed_parameter(TargetLength, parameters.target_length);
    // Strategy is already an in-range enum.
    parameters
}

/// Clamps concrete settings before adjusting them for the given sizes.
/// A zero source-size hint, like `None`, is unknown.
pub fn adjust_parameters(
    parameters: CompressionParameters,
    source_size: Option<u64>,
    dictionary_size: usize,
) -> CompressionParameters {
    adjust_compression_parameters(
        clamp_compression_parameters(parameters),
        source_size.filter(|&size| size != 0),
        dictionary_size,
        CompressionParameterMode::Unknown,
        ParameterSwitch::Auto,
    )
}

pub(super) fn cycle_log(log: u32, strategy: Strategy) -> u32 {
    log.wrapping_sub(u32::from(strategy >= Strategy::BtLazy2))
}

fn dict_and_window_log(window_log: u32, source_size: u64, dictionary_size: u64) -> u32 {
    if dictionary_size == 0 {
        return window_log;
    }

    let max_window_log = *CompressionParameters::WINDOW_LOG_RANGE.end();
    debug_assert!(window_log <= max_window_log);
    debug_assert_ne!(source_size, u64::MAX);

    let window_size = 1u64 << window_log;
    let dictionary_and_window = dictionary_size.wrapping_add(window_size);
    if window_size >= dictionary_size.wrapping_add(source_size) {
        window_log
    } else if dictionary_and_window >= 1u64 << max_window_log {
        max_window_log
    } else {
        let last_index = (dictionary_and_window as u32).wrapping_sub(1);
        u32::BITS - last_index.leading_zeros()
    }
}

fn override_compression_parameters(
    parameters: &mut CompressionParameters,
    overrides: SearchOverrides,
) {
    // Zero in a numeric override leaves the preset unchanged, including target length.
    let nonzero = |value: Option<u32>| value.filter(|&value| value != 0);
    parameters.window_log = nonzero(overrides.window_log).unwrap_or(parameters.window_log);
    parameters.hash_log = nonzero(overrides.hash_log).unwrap_or(parameters.hash_log);
    parameters.chain_log = nonzero(overrides.chain_log).unwrap_or(parameters.chain_log);
    parameters.search_log = nonzero(overrides.search_log).unwrap_or(parameters.search_log);
    parameters.min_match = nonzero(overrides.min_match).unwrap_or(parameters.min_match);
    parameters.target_length = nonzero(overrides.target_length).unwrap_or(parameters.target_length);
    parameters.strategy = overrides.strategy.unwrap_or(parameters.strategy);
}

fn assert_equal_compression_parameters(left: CompressionParameters, right: CompressionParameters) {
    debug_assert_eq!(left, right);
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

#[allow(
    dead_code,
    reason = "Retain the upstream split-context layout for the block-splitting implementation"
)]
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

enum FrameDictionary<'a> {
    Bytes(&'a [u8], DictionaryContentType),
    // Borrowed and local preparations supply external backing for reloads.
    Prepared(&'a PreparedCompressionDictionary, &'a [u8]),
}

/// Counts the dictionary's owned workspace, without counting an in-arena header twice.
#[cfg(test)]
pub(crate) fn sizeof_cdict(
    workspace_capacity: Option<usize>,
    dictionary_in_workspace: bool,
) -> usize {
    workspace_capacity.map_or(0, |capacity| {
        capacity
            + if dictionary_in_workspace {
                0
            } else {
                size_of::<CompressionDictionary>()
            }
    })
}

#[cfg(test)]
fn sizeof_local_dictionary(
    owned_buffer_size: Option<usize>,
    prepared_workspace_capacity: Option<usize>,
    dictionary_in_workspace: bool,
) -> usize {
    owned_buffer_size.unwrap_or(0)
        + sizeof_cdict(prepared_workspace_capacity, dictionary_in_workspace)
}

#[cfg(test)]
#[allow(dead_code, reason = "Retain the upstream dictionary lifetime helper")]
fn free_cdict(dictionary: Option<Arc<CompressionDictionary>>) {
    drop(dictionary);
}

fn get_c_params_from_cdict(match_state: &MatchState) -> CompressionParameters {
    match_state.parameters
}

fn sizeof_match_state(
    params: &CompressionParameters,
    row_match_finder: ParameterSwitch,
    dedicated_dictionary_search: bool,
    target: ResetTarget,
) -> Result<usize> {
    debug_assert_ne!(row_match_finder, ParameterSwitch::Auto);

    let for_context = target == ResetTarget::Context;
    let hash_entries = 1usize << params.hash_log;
    let chain_entries = if allocate_chain_table(
        params.strategy,
        row_match_finder,
        dedicated_dictionary_search && !for_context,
    ) {
        1usize << params.chain_log
    } else {
        0
    };
    let hash_log3 = if for_context && params.min_match == 3 {
        params.window_log.min(MAX_HASH_LOG3)
    } else {
        0
    };
    let hash3_entries = if hash_log3 == 0 {
        0
    } else {
        1usize << hash_log3
    };

    // The match tables are already multiples of the workspace alignment.
    let overflow = CodecError::AllocationFailed;
    let mut bytes = (hash_entries + chain_entries + hash3_entries)
        .checked_mul(size_of::<u32>())
        .and_then(|bytes| bytes.checked_add(workspace::slack_space_required()))
        .ok_or(overflow)?;
    if row_match_finder_used(params.strategy, row_match_finder) {
        bytes = bytes
            .checked_add(workspace::aligned64_alloc_size(hash_entries)?)
            .ok_or(overflow)?;
    }

    if for_context && params.strategy >= Strategy::BtOpt {
        let word_bytes = size_of::<u32>();
        let optimal_buffers = [
            (usize::from(SequenceAlphabet::MatchLength.max_symbol()) + 1) * word_bytes,
            (usize::from(SequenceAlphabet::LiteralLength.max_symbol()) + 1) * word_bytes,
            (usize::from(SequenceAlphabet::Offset.max_symbol()) + 1) * word_bytes,
            256 * word_bytes,
            OPT_SIZE * size_of::<MatchCandidate>(),
            OPT_SIZE * size_of::<OptimalPosition>(),
        ];
        for size in optimal_buffers {
            bytes = bytes
                .checked_add(workspace::aligned64_alloc_size(size)?)
                .ok_or(overflow)?;
        }
    }
    Ok(bytes)
}

#[cfg(test)]
#[allow(dead_code, reason = "Retain the upstream dictionary ID query")]
pub(crate) fn get_dict_id_from_cdict(dictionary: Option<&CompressionDictionary>) -> u32 {
    dictionary.map_or(0, CompressionDictionary::id)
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

fn cdict_indices_are_tagged(params: &CompressionParameters) -> bool {
    matches!(params.strategy, Strategy::Fast | Strategy::DoubleFast)
}

/// Rejects invalid concrete settings rather than clamping them.
pub fn validate_parameters(parameters: CompressionParameters) -> Result<()> {
    parameters.validate()
}

fn adjust_compression_parameters(
    mut params: CompressionParameters,
    source_size: Option<u64>,
    dictionary_size: usize,
    mode: CompressionParameterMode,
    row_match_finder: ParameterSwitch,
) -> CompressionParameters {
    debug_assert!(validate_parameters(params).is_ok());
    let source_size = source_size.filter(|&size| size != u64::MAX);
    let (source_size, dictionary_size) = match mode {
        CompressionParameterMode::Attach => (source_size, 0),
        CompressionParameterMode::CreateDictionary if dictionary_size != 0 => {
            (source_size.or(Some(513)), dictionary_size as u64)
        }
        _ => (source_size, dictionary_size as u64),
    };

    if let Some(size) = source_size {
        let max_window_resize = 1u64 << (*CompressionParameters::WINDOW_LOG_RANGE.end() - 1);
        if size <= max_window_resize && dictionary_size <= max_window_resize {
            let last_index = (size + dictionary_size).saturating_sub(1);
            let source_log = (u64::BITS - last_index.leading_zeros())
                .max(*CompressionParameters::HASH_LOG_RANGE.start());
            params.window_log = params.window_log.min(source_log);
        }

        let span_log = dict_and_window_log(params.window_log, size, dictionary_size);
        params.hash_log = params.hash_log.min(span_log + 1);
        params.chain_log -= cycle_log(params.chain_log, params.strategy).saturating_sub(span_log);
    }

    params.window_log = params.window_log.max(u32::from(MIN_WINDOW_LOG));
    if mode == CompressionParameterMode::CreateDictionary && cdict_indices_are_tagged(&params) {
        let max_log = u32::BITS - SHORT_CACHE_TAG_BITS;
        params.hash_log = params.hash_log.min(max_log);
        params.chain_log = params.chain_log.min(max_log);
    }

    // Auto reserves tag bits even before the row matcher is resolved for the frame.
    let row_mode = resolve_switch(row_match_finder, true);
    if row_match_finder_used(params.strategy, row_mode) {
        let row_log = params.search_log.clamp(4, 6);
        params.hash_log = params
            .hash_log
            .min(u32::BITS - lazy::ROW_HASH_TAG_BITS + row_log);
    }
    params
}

type BlockCompressor = fn(
    &mut MatchState,
    &mut SequenceStore,
    &mut [u32; REPEAT_OFFSET_COUNT],
    &[u8],
) -> Result<usize>;

// The header declares these operations; their engines are owned by the
// compression implementation, not by the internal types and inline helpers.
#[cfg(test)]
#[allow(
    dead_code,
    reason = "Retain the upstream compressor callback signature"
)]
type SelectBlockCompressor =
    fn(Strategy, ParameterSwitch, DictionaryMode) -> Result<BlockCompressor>;
#[cfg(test)]
#[allow(
    dead_code,
    reason = "Retain the upstream sequence-code callback signature"
)]
type SeqToCodes = fn(&mut SequenceStore) -> bool;
#[cfg(test)]
type BuildBlockEntropyStats = fn(
    &mut SequenceStore,
    &CompressionEntropyTables,
    &mut CompressionEntropyTables,
    &ContextParameters,
    &mut [u32],
) -> Result<BlockEntropyMetadata>;

const LL_CODE_TABLE: [u8; 64] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20,
    20, 20, 21, 21, 21, 21, 22, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 23, 23, 23, 23, 23, 24, 24,
    24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
];

const ML_CODE_TABLE: [u8; 128] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31, 32, 32, 33, 33, 34, 34, 35, 35, 36, 36, 36, 36, 37, 37, 37, 37, 38, 38,
    38, 38, 38, 38, 38, 38, 39, 39, 39, 39, 39, 39, 39, 39, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40,
    40, 40, 40, 40, 40, 40, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 42, 42,
    42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
    42, 42, 42, 42, 42, 42,
];

#[inline(always)]
const fn literal_length_code(length: u32) -> u8 {
    if length < 64 {
        LL_CODE_TABLE[length as usize]
    } else {
        (length.ilog2() + 19) as u8
    }
}

/// Maps the stored match length (minus `MIN_MATCH`) to its entropy symbol.
#[inline(always)]
const fn match_length_code(length_base: u32) -> u8 {
    if length_base < 128 {
        ML_CODE_TABLE[length_base as usize]
    } else {
        (length_base.ilog2() + 36) as u8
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

fn get_c_params_internal(
    level: i32,
    source_size: Option<u64>,
    dictionary_size: usize,
    mode: CompressionParameterMode,
) -> CompressionParameters {
    let source_size = source_size.filter(|&size| size != u64::MAX);
    let row_size = options::get_cparam_row_size(
        source_size,
        dictionary_size,
        mode == CompressionParameterMode::Attach,
    );
    let tier = usize::from(row_size <= 256 * 1024)
        + usize::from(row_size <= 128 * 1024)
        + usize::from(row_size <= 16 * 1024);
    let row = if level == 0 {
        default_compression_level()
    } else {
        level.clamp(0, max_compression_level())
    } as usize;
    let mut params = options::DEFAULT_COMPRESSION_PARAMETERS[tier][row];
    if level < 0 {
        params.target_length = level.max(min_compression_level()).unsigned_abs();
    }
    adjust_compression_parameters(
        params,
        source_size,
        dictionary_size,
        mode,
        ParameterSwitch::Auto,
    )
}

fn dedicated_dict_search_get_c_params(level: i32, dictionary_size: usize) -> CompressionParameters {
    let mut params = get_c_params_internal(
        level,
        Some(0),
        dictionary_size,
        CompressionParameterMode::CreateDictionary,
    );
    if matches!(
        params.strategy,
        Strategy::Greedy | Strategy::Lazy | Strategy::Lazy2
    ) {
        params.hash_log += lazy::LAZY_DDSS_BUCKET_LOG;
    }
    params
}

fn get_c_params_from_context_options(
    options: &EncoderOptions,
    source_size: Option<u64>,
    dictionary_size: usize,
    mode: CompressionParameterMode,
) -> CompressionParameters {
    let source_size = source_size
        .filter(|&size| size != u64::MAX)
        .or_else(|| options.source_size_hint.filter(|&size| size > 0));
    let mut params = get_c_params_internal(options.level, source_size, dictionary_size, mode);
    if options.long_distance.mode == ParameterSwitch::Enable {
        params.window_log = ldm::LDM_DEFAULT_WINDOW_LOG;
    }

    override_compression_parameters(&mut params, options.search);
    adjust_compression_parameters(
        params,
        source_size,
        dictionary_size,
        mode,
        options.row_match_finder,
    )
}

fn max_nb_seq(block_size: usize, min_match: u32, use_sequence_producer: bool) -> usize {
    let min_sequence_size = if min_match == 3 || use_sequence_producer {
        3
    } else {
        4
    };
    block_size / min_sequence_size
}

struct ContextLayout {
    block_size: usize,
    sequences: usize,
    ldm_sequences: usize,
    external_sequences: usize,
    input_buffer: usize,
    output_buffer: usize,
}

impl ContextLayout {
    fn new(
        params: &ContextParameters,
        pledged_size: Option<u64>,
        buffering: BufferingPolicy,
    ) -> Result<Self> {
        let window_size = 1u64 << params.compression.window_log;
        let window_size = window_size.min(pledged_size.unwrap_or(u64::MAX)).max(1) as usize;
        let block_size = resolve_max_block_size(params.tuning.max_block_size).min(window_size);
        let buffered = buffering == BufferingPolicy::Buffered;
        Ok(Self {
            block_size,
            sequences: max_nb_seq(
                block_size,
                params.compression.min_match,
                params.use_sequence_producer,
            ),
            ldm_sequences: ldm::get_max_nb_seq(params.ldm, block_size),
            external_sequences: if params.use_sequence_producer {
                sequence_bound(block_size)
            } else {
                0
            },
            input_buffer: if buffered && params.tuning.input_buffer_mode == BufferMode::Buffered {
                window_size + block_size
            } else {
                0
            },
            output_buffer: if buffered && params.tuning.output_buffer_mode == BufferMode::Buffered {
                compress_bound(block_size)? + 1
            } else {
                0
            },
        })
    }

    fn workspace_size(&self, params: &ContextParameters, fixed: bool) -> Result<usize> {
        let aligned = workspace::aligned64_alloc_size;
        let bytes = workspace::alloc_size;
        let object = |size| workspace::aligned_alloc_size(size, size_of::<usize>());
        [
            if fixed {
                object(size_of::<Encoder>())?
            } else {
                0
            },
            object(TMP_WORKSPACE_SIZE)?,
            2 * object(size_of::<CompressedBlockState>())?,
            ldm::get_table_size(params.ldm),
            aligned(self.ldm_sequences * size_of::<RawSequence>())?,
            sizeof_match_state(
                &params.compression,
                params.options.row_match_finder,
                false,
                ResetTarget::Context,
            )?,
            bytes(self.block_size + crate::wire::WILDCOPY_OVERLENGTH),
            aligned(self.sequences * size_of::<SequenceDef>())?,
            3 * bytes(self.sequences),
            bytes(self.input_buffer),
            bytes(self.output_buffer),
            aligned(self.external_sequences * size_of::<Sequence>())?,
        ]
        .into_iter()
        .try_fold(0usize, |total, size| {
            total.checked_add(size).ok_or(CodecError::AllocationFailed)
        })
    }
}

fn estimate_context_with_options(
    mut options: EncoderOptions,
    tuning: ContextTuning,
    mut ldm: LdmParameters,
    buffering: BufferingPolicy,
    use_sequence_producer: bool,
) -> Result<usize> {
    if options.workers.workers != 0 {
        return Err(CodecError::Generic);
    }
    let concrete =
        get_c_params_from_context_options(&options, None, 0, CompressionParameterMode::NoAttach);
    // Streaming estimates resolve the row matcher from requested (not derived) settings.
    let row_parameters = if buffering == BufferingPolicy::Buffered {
        CompressionParameters {
            strategy: options.search.strategy.unwrap_or(Strategy::Fast),
            window_log: options.search.window_log.unwrap_or(0),
            ..concrete
        }
    } else {
        concrete
    };
    options.row_match_finder =
        resolve_row_match_finder_mode(options.row_match_finder, &row_parameters);
    // The reference estimates from requested fields unless a zero minimum
    // would make its sequence bound undefined. Keep a safe budget in that case.
    if ldm.mode == ParameterSwitch::Enable && ldm.min_match_length == 0 {
        ldm::adjust_parameters(&mut ldm, &concrete);
    }
    let params = ContextParameters {
        options,
        compression: concrete,
        ldm,
        tuning,
        allocation_policy: workspace::AllocationPolicy::Standard,
        use_sequence_producer,
    };
    ContextLayout::new(&params, None, buffering)?.workspace_size(&params, true)
}

fn estimate_context_with_c_params(
    compression: CompressionParameters,
    buffering: BufferingPolicy,
) -> Result<usize> {
    validate_parameters(compression)?;
    let params = ContextParameters::from_compression(compression);
    let mut options = params.options;
    if row_match_finder_supported(compression.strategy) {
        options.row_match_finder = ParameterSwitch::Disable;
        let no_rows =
            estimate_context_with_options(options, params.tuning, params.ldm, buffering, false)?;
        options.row_match_finder = ParameterSwitch::Enable;
        let rows =
            estimate_context_with_options(options, params.tuning, params.ldm, buffering, false)?;
        Ok(no_rows.max(rows))
    } else {
        estimate_context_with_options(options, params.tuning, params.ldm, buffering, false)
    }
}

/// Estimates a fixed, single-threaded, one-shot context for concrete search settings.
pub fn estimate_context_size_using_c_params(compression: CompressionParameters) -> Result<usize> {
    estimate_context_with_c_params(compression, BufferingPolicy::Direct)
}

/// Estimates a fixed, single-threaded stream with buffered input and output.
pub fn estimate_stream_size_using_c_params(compression: CompressionParameters) -> Result<usize> {
    estimate_context_with_c_params(compression, BufferingPolicy::Buffered)
}

/// Estimates the largest one-shot context over all size tiers and levels up to `level`.
pub fn estimate_context_size(level: i32) -> Result<usize> {
    let level = level.clamp(MIN_COMPRESSION_LEVEL, MAX_COMPRESSION_LEVEL);
    let mut budget = 0;
    for level in level.min(1)..=level {
        for size in [Some(16 << 10), Some(128 << 10), Some(256 << 10), None] {
            let compression =
                get_c_params_internal(level, size, 0, CompressionParameterMode::NoAttach);
            budget = budget.max(estimate_context_size_using_c_params(compression)?);
        }
    }
    Ok(budget)
}

/// Estimates the largest buffered stream over all levels up to `level`.
pub fn estimate_stream_size(level: i32) -> Result<usize> {
    let level = level.clamp(MIN_COMPRESSION_LEVEL, MAX_COMPRESSION_LEVEL);
    let mut budget = 0;
    for level in level.min(1)..=level {
        let compression = get_c_params_internal(level, None, 0, CompressionParameterMode::NoAttach);
        budget = budget.max(estimate_stream_size_using_c_params(compression)?);
    }
    Ok(budget)
}

/// Selects concrete search settings. A zero size hint, like `None`, is unknown.
pub fn compression_parameters_for_level(
    level: i32,
    source_size: Option<u64>,
    dictionary_size: usize,
) -> CompressionParameters {
    get_c_params_internal(
        level,
        source_size.filter(|&size| size != 0),
        dictionary_size,
        CompressionParameterMode::Unknown,
    )
}

fn get_params_internal(
    level: i32,
    source_size: Option<u64>,
    dictionary_size: usize,
    mode: CompressionParameterMode,
) -> Parameters {
    Parameters {
        compression: get_c_params_internal(level, source_size, dictionary_size, mode),
        frame: FrameParameters::default(),
    }
}

/// Selects concrete search settings and default frame flags.
/// A zero size hint, like `None`, is unknown.
pub fn parameters_for_level(
    level: i32,
    source_size: Option<u64>,
    dictionary_size: usize,
) -> Parameters {
    get_params_internal(
        level,
        source_size.filter(|&size| size != 0),
        dictionary_size,
        CompressionParameterMode::Unknown,
    )
}

/// Recommended streaming input size: one maximum-size block.
pub const RECOMMENDED_INPUT_SIZE: usize = MAX_BLOCK_SIZE;
/// One full block at its single-pass bound, plus a block header and checksum.
pub const RECOMMENDED_OUTPUT_SIZE: usize =
    MAX_BLOCK_SIZE + (MAX_BLOCK_SIZE >> 8) + BLOCK_HEADER_SIZE + FRAME_CHECKSUM_SIZE;

/// A compression stream retains the same storage as its encoder.
pub fn compression_stream_memory_usage(stream: Option<&Encoder>) -> Result<usize> {
    stream.map_or(Ok(0), Encoder::memory_usage)
}

/// Worst-case destination size for one-pass compression, not for repeated flushes.
pub fn compress_bound(source_size: usize) -> Result<usize> {
    CompressionParameters::compress_bound(source_size)
}

/// Encodes one frame with the given level and library frame defaults.
pub fn compress(src: &[u8], dst: &mut [u8], level: i32) -> Result<usize> {
    Encoder::new(EncoderOptions::default())?.compress_cctx(src, dst, level)
}

/// Writes one skippable frame (variant 0 through 15) and returns its total size.
pub fn write_skippable_frame(variant: u8, payload: &[u8], dst: &mut [u8]) -> Result<usize> {
    use crate::bytes::ByteWriter;
    use crate::wire::{FrameHeader, SKIPPABLE_MAGIC_START};

    let size = payload
        .len()
        .checked_add(FrameHeader::SKIPPABLE_HEADER_SIZE)
        .filter(|&size| size <= dst.len())
        .ok_or(CodecError::DestinationTooSmall)?;
    let payload_size = u32::try_from(payload.len()).map_err(|_| CodecError::WrongSourceSize)?;
    if variant > 15 {
        return Err(CodecError::ParameterOutOfBounds);
    }

    let mut writer = ByteWriter::new(dst);
    writer.write(&(SKIPPABLE_MAGIC_START + u32::from(variant)).to_le_bytes())?;
    writer.write(&payload_size.to_le_bytes())?;
    writer.write(payload)?;
    Ok(size)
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

fn register_sequence_producer(
    requested_producer: &mut Option<Box<dyn SequenceProducer>>,
    producer: Option<Box<dyn SequenceProducer>>,
) {
    *requested_producer = producer;
}

/// Paired allocation and release operations for an encoder's context budget and workspace.
pub trait EncoderAllocator: Send + Sync {
    /// Returns at least `size` initialized bytes and their logical byte origin.
    /// Use zero for independently allocated storage; the origin must be word-aligned.
    fn allocate(&self, size: usize) -> Result<(EncoderAllocation<'static>, usize)>;

    /// Receives each successful allocation back, including storage rejected during setup.
    fn release(&self, allocation: EncoderAllocation<'static>);
}

impl<A: EncoderAllocator> workspace::WorkspaceAllocator for A {
    fn allocate(&self, size: usize) -> Result<(EncoderAllocation<'static>, usize)> {
        EncoderAllocator::allocate(self, size)
    }

    fn release(&self, allocation: EncoderAllocation<'static>) {
        EncoderAllocator::release(self, allocation);
    }
}

/// Shared, append-only input for stable streaming. Clones refer to the same buffer.
#[derive(Clone, Default)]
pub struct StableInputBuffer {
    bytes: Arc<RwLock<Vec<u8>>>,
}

impl StableInputBuffer {
    /// Appends bytes and returns the new end position. Append between encoder
    /// calls: an overlapping access that holds the buffer returns `WrongStage`.
    pub fn append(&self, bytes: &[u8]) -> Result<usize> {
        let mut buffer = self.bytes.try_write().map_err(stable_input_lock_error)?;
        buffer.try_reserve(bytes.len())?;
        buffer.extend_from_slice(bytes);
        Ok(buffer.len())
    }
}

fn stable_input_lock_error<T>(error: TryLockError<T>) -> CodecError {
    match error {
        TryLockError::WouldBlock => CodecError::WrongStage,
        TryLockError::Poisoned(_) => CodecError::Generic,
    }
}

#[derive(Clone)]
enum StableInputSource {
    Fixed(Arc<[u8]>),
    Appendable(StableInputBuffer),
}

impl StableInputSource {
    fn same_buffer(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fixed(a), Self::Fixed(b)) => Arc::ptr_eq(a, b),
            (Self::Appendable(a), Self::Appendable(b)) => Arc::ptr_eq(&a.bytes, &b.bytes),
            _ => false,
        }
    }

    fn with_bytes<T>(&self, read: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
        match self {
            Self::Fixed(bytes) => read(bytes),
            Self::Appendable(buffer) => {
                let bytes = buffer.bytes.try_read().map_err(stable_input_lock_error)?;
                read(&bytes)
            }
        }
    }
}

#[derive(Clone)]
struct StableInputCursor {
    source: StableInputSource,
    positions: Range<usize>,
}

enum AppliedSequenceProducer {
    None,
    // The requested registration still owns the producer selected for this frame.
    Requested,
    Retained(Box<dyn SequenceProducer>),
}

pub struct Encoder {
    options: EncoderOptions,
    requested_producer: Option<Box<dyn SequenceProducer>>,
    applied_producer: AppliedSequenceProducer,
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
    fixed_scratch: Option<workspace::Reservation>,
    presplit_scratch: Option<Box<presplit::PresplitWorkspace>>,
    buffering_policy: BufferingPolicy,
    input_buffer: Vec<u8>,
    input_to_compress: usize,
    input_target: usize,
    output_buffer: Vec<u8>,
    output_valid: usize,
    output_flushed: usize,
    stream_stage: StreamStage,
    frame_ended: bool,
    expected_input: Option<StableInputCursor>,
    stable_input_not_consumed: usize,
    expected_output_remaining: Option<usize>,
    local_dictionary: Option<LocalDictionary>,
    copied_local_dictionary: Option<LocalDictionary<workspace::Workspace>>,
    prepared_dictionary: Option<Arc<CompressionDictionary>>,
    prefix_dictionary: Option<PrefixDictionary>,
    mt_context: Option<Box<mt::MtContext>>,
    block_split_context: Option<Box<BlockSplitContext>>,
    producer_output: Vec<Sequence>,
    context_storage: workspace::Workspace,
}

impl Encoder {
    fn reset_cctx_internal(
        &mut self,
        mut params: ContextParameters,
        pledged_size: Option<u64>,
        loaded_dictionary_size: usize,
        compression_reset: CompressionResetPolicy,
        buffering: BufferingPolicy,
    ) -> Result<()> {
        validate_parameters(params.compression)?;
        debug_assert_ne!(params.options.row_match_finder, ParameterSwitch::Auto);
        debug_assert_ne!(params.tuning.post_block_splitter, ParameterSwitch::Auto);
        debug_assert_ne!(params.ldm.mode, ParameterSwitch::Auto);

        self.first_block = true;
        if params.ldm.mode == ParameterSwitch::Enable {
            ldm::adjust_parameters(&mut params.ldm, &params.compression);
        }
        let pledged_size = pledged_size.filter(|&size| size != u64::MAX);
        if pledged_size.is_none() {
            params.options.frame.write_content_size = false;
        }
        let layout = ContextLayout::new(&params, pledged_size, buffering)?;
        let fixed = self.workspace.fixed_storage().is_some();
        let needed = layout.workspace_size(&params, fixed)?;
        let mut reset_indexes = !self.initialized
            || dict_too_big(loaded_dictionary_size)
            || self
                .block_state
                .as_ref()
                .is_some_and(|block| index_too_close_to_max(&block.match_state.window));

        if !fixed {
            self.workspace.bump_oversized_duration(0);
        }
        if self.workspace.capacity() < needed || self.workspace.check_wasteful(needed) {
            if fixed {
                return Err(CodecError::AllocationFailed);
            }
            reset_indexes = true;
            self.workspace.free();
            self.fixed_scratch = None;
            let mut workspace =
                workspace::Workspace::dynamic(needed, self.allocation_policy.clone())?;
            workspace.reserve_object(size_of::<CompressedBlockState>())?;
            workspace.reserve_object(size_of::<CompressedBlockState>())?;
            self.fixed_scratch = Some(workspace.reserve_object(TMP_WORKSPACE_SIZE)?);
            self.workspace = workspace;
        }
        self.workspace.clear();

        self.pledged_size = pledged_size;
        self.consumed_size = 0;
        self.produced_size = 0;
        self.block_size_max = layout.block_size;
        self.checksum = Xxh64::new(0);
        self.stage = CompressionStage::Init;
        self.dictionary_id = 0;
        self.dictionary_content_size = 0;

        let block = self.block_state.get_or_insert_with(|| BlockState {
            previous: CompressedBlockState::default(),
            candidate: CompressedBlockState::default(),
            match_state: MatchState {
                window: Window::default(),
                loaded_dictionary_end: None,
                next_to_update: WINDOW_START_INDEX,
                hash_log3: 0,
                row_hash_log: 0,
                tags: Vec::new(),
                hash_cache: [0; ROW_HASH_CACHE_SIZE],
                hash_salt: 0,
                hash_salt_entropy: 0,
                hash_table: Vec::new(),
                hash_table3: Vec::new(),
                chain_table: Vec::new(),
                force_non_contiguous: false,
                dedicated_dictionary_search: false,
                optimal: None,
                dictionary_match_state: None,
                parameters: params.compression,
                ldm_sequences: None,
                prefetch_dictionary_tables: false,
                lazy_skipping: false,
            },
        });
        block.match_state.prefetch_dictionary_tables =
            params.tuning.prefetch_dictionary_tables == ParameterSwitch::Enable;
        block.match_state.ldm_sequences = None;
        reset_compressed_block_state(&mut block.previous);
        reset_match_state(
            &mut block.match_state,
            &mut self.workspace,
            &params.compression,
            params.options.row_match_finder,
            compression_reset,
            if reset_indexes {
                IndexResetPolicy::Reset
            } else {
                IndexResetPolicy::Continue
            },
            ResetTarget::Context,
        )?;

        self.workspace
            .reserve_aligned64(layout.sequences * size_of::<SequenceDef>())?;
        let ldm_bucket_count = if params.ldm.mode == ParameterSwitch::Enable {
            let entries = 1usize << params.ldm.hash_log;
            let buckets = entries >> params.ldm.bucket_size_log;
            self.workspace
                .reserve_aligned64(entries * size_of::<LdmEntry>())?;
            self.workspace
                .reserve_aligned64(layout.ldm_sequences * size_of::<RawSequence>())?;
            let ldm = self.ldm_state.get_or_insert_with(|| {
                Box::new(LdmState {
                    window: Window::default(),
                    hash_table: Vec::new(),
                    loaded_dictionary_end: None,
                    bucket_offsets: Vec::new(),
                    split_indices: [0; LDM_BATCH_SIZE],
                    candidates: [LdmMatchCandidate::default(); LDM_BATCH_SIZE],
                })
            });
            ldm.window = Window::default();
            ldm.loaded_dictionary_end = None;
            ldm.hash_table.clear();
            ldm.hash_table.try_reserve_exact(entries)?;
            ldm.hash_table.resize(entries, LdmEntry::default());
            ldm.bucket_offsets.clear();
            ldm.bucket_offsets.try_reserve_exact(buckets)?;
            ldm.bucket_offsets.resize(buckets, 0);
            buckets
        } else {
            0
        };
        self.workspace
            .reserve_aligned64(layout.external_sequences * size_of::<Sequence>())?;

        let store = &mut self.sequence_store;
        reset_seq_store(store);
        store.max_literals = layout.block_size;
        store.max_sequences = layout.sequences;
        let literal_bytes = layout.block_size + crate::wire::WILDCOPY_OVERLENGTH;
        self.workspace.reserve_buffer(literal_bytes)?;
        store.literals.try_reserve_exact(literal_bytes)?;
        store.sequences.try_reserve_exact(layout.sequences)?;
        self.workspace.reserve_buffer(layout.input_buffer)?;
        self.workspace.reserve_buffer(layout.output_buffer)?;
        self.workspace.reserve_buffer(ldm_bucket_count)?;
        for codes in [
            &mut store.literal_length_codes,
            &mut store.match_length_codes,
            &mut store.offset_codes,
        ] {
            self.workspace.reserve_buffer(layout.sequences)?;
            codes.clear();
            codes.try_reserve_exact(layout.sequences)?;
        }
        self.ldm_sequences.sequences.clear();
        self.ldm_sequences
            .sequences
            .try_reserve_exact(layout.ldm_sequences)?;
        self.ldm_sequences.max_sequences = layout.ldm_sequences;
        self.ldm_sequences.position = 0;
        self.ldm_sequences.position_in_sequence = 0;
        self.producer_output.clear();
        self.producer_output
            .try_reserve_exact(layout.external_sequences)?;
        self.entropy_scratch.clear();
        self.entropy_scratch
            .try_reserve_exact(TMP_WORKSPACE_SIZE.div_ceil(size_of::<u32>()))?;
        self.entropy_scratch
            .resize(TMP_WORKSPACE_SIZE.div_ceil(size_of::<u32>()), 0);
        self.buffering_policy = buffering;
        self.input_buffer.clear();
        self.input_buffer.try_reserve_exact(layout.input_buffer)?;
        self.input_to_compress = 0;
        self.input_target = layout.block_size;
        self.output_buffer.try_reserve_exact(
            layout
                .output_buffer
                .saturating_sub(self.output_buffer.len()),
        )?;
        self.output_valid = 0;
        self.output_flushed = 0;
        self.frame_ended = false;
        self.applied_producer = if params.use_sequence_producer {
            AppliedSequenceProducer::Requested
        } else {
            AppliedSequenceProducer::None
        };
        self.applied_parameters = Some(params);
        self.reference_external_sequences(Vec::new())?;
        debug_assert!(self.workspace.estimated_space_within_bounds(needed));
        self.initialized = true;
        Ok(())
    }

    fn reset_cctx_by_attaching_cdict(
        &mut self,
        dictionary: &PreparedCompressionDictionary,
        mut params: ContextParameters,
        pledged_size: Option<u64>,
        buffering: BufferingPolicy,
    ) -> Result<()> {
        let window_log = params.compression.window_log;
        let mut dictionary_parameters = dictionary.match_state.parameters;
        if dictionary.match_state.dedicated_dictionary_search {
            options::dedicated_dict_search_revert_cparams(&mut dictionary_parameters);
        }
        params.compression = adjust_compression_parameters(
            dictionary_parameters,
            pledged_size,
            dictionary.content_size,
            CompressionParameterMode::Attach,
            params.options.row_match_finder,
        );
        params.compression.window_log = window_log;
        params.options.row_match_finder = dictionary.row_match_finder;
        self.reset_cctx_internal(
            params,
            pledged_size,
            0,
            CompressionResetPolicy::MakeClean,
            buffering,
        )?;

        let block = self
            .block_state
            .as_mut()
            .expect("reset initializes block state");
        let window = &dictionary.match_state.window;
        let dictionary_end =
            u32::try_from(window.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
        if dictionary_end > window.dictionary_limit {
            let state = &mut block.match_state;
            if state.window.dictionary_limit < dictionary_end {
                state.window.next_index = u64::from(dictionary_end);
                state.window.clear();
            }
            state.loaded_dictionary_end = Some(state.window.dictionary_limit);
            state.dictionary_match_state = Some(Arc::clone(&dictionary.match_state));
        }
        self.dictionary_id = dictionary.id;
        self.dictionary_content_size = dictionary.content_size;
        block.previous = dictionary.block_state.clone();
        Ok(())
    }

    fn reset_cctx_by_copying_cdict(
        &mut self,
        dictionary: &PreparedCompressionDictionary,
        mut params: ContextParameters,
        pledged_size: Option<u64>,
        buffering: BufferingPolicy,
    ) -> Result<()> {
        let from = &dictionary.match_state;
        debug_assert!(!from.dedicated_dictionary_search);
        params.compression = CompressionParameters {
            window_log: params.compression.window_log,
            ..from.parameters
        };
        params.options.row_match_finder = dictionary.row_match_finder;
        self.reset_cctx_internal(
            params,
            pledged_size,
            0,
            CompressionResetPolicy::LeaveDirty,
            buffering,
        )?;

        let block = self
            .block_state
            .as_mut()
            .expect("reset initializes block state");
        let to = &mut block.match_state;
        self.workspace.mark_tables_dirty();
        copy_cdict_table_into_cctx(&mut to.hash_table, &from.hash_table, &from.parameters);
        if !to.chain_table.is_empty() {
            copy_cdict_table_into_cctx(&mut to.chain_table, &from.chain_table, &from.parameters);
        }
        if row_match_finder_used(from.parameters.strategy, dictionary.row_match_finder) {
            to.tags.copy_from_slice(&from.tags);
            to.hash_salt = from.hash_salt;
        }
        debug_assert_eq!(from.hash_log3, 0);
        to.hash_table3.fill(0);
        self.workspace.mark_tables_clean();

        copy_dictionary_window(to, from)?;
        self.dictionary_id = dictionary.id;
        self.dictionary_content_size = dictionary.content_size;
        block.previous = dictionary.block_state.clone();
        Ok(())
    }

    fn reset_cctx_using_cdict(
        &mut self,
        dictionary: &PreparedCompressionDictionary,
        params: ContextParameters,
        pledged_size: Option<u64>,
        buffering: BufferingPolicy,
    ) -> Result<()> {
        let pledged_size = pledged_size.filter(|&size| size != u64::MAX);
        if should_attach_dict(&dictionary.match_state, &params, pledged_size) {
            self.reset_cctx_by_attaching_cdict(dictionary, params, pledged_size, buffering)
        } else {
            self.reset_cctx_by_copying_cdict(dictionary, params, pledged_size, buffering)
        }
    }

    fn copy_cctx_internal(
        &mut self,
        source: &Self,
        frame: FrameParameters,
        pledged_size: Option<u64>,
        buffering: BufferingPolicy,
    ) -> Result<()> {
        if source.stage != CompressionStage::Init {
            return Err(CodecError::WrongStage);
        }
        let source_params = source
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        let source_block = source.block_state.as_ref().ok_or(CodecError::WrongStage)?;
        self.allocation_policy = source.allocation_policy.clone();
        let mut options = self.options;
        options.row_match_finder = source_params.options.row_match_finder;
        options.frame = frame;
        let params = ContextParameters {
            options,
            compression: source_params.compression,
            ldm: source_params.ldm,
            tuning: ContextTuning {
                post_block_splitter: source_params.tuning.post_block_splitter,
                max_block_size: source_params.tuning.max_block_size,
                ..self.tuning
            },
            allocation_policy: self.allocation_policy.clone(),
            use_sequence_producer: self.has_ext_seq_prod(),
        };
        self.reset_cctx_internal(
            params,
            pledged_size,
            0,
            CompressionResetPolicy::LeaveDirty,
            buffering,
        )?;

        let block = self
            .block_state
            .as_mut()
            .expect("reset initializes block state");
        let to = &mut block.match_state;
        let from = &source_block.match_state;
        self.workspace.mark_tables_dirty();
        to.hash_table.copy_from_slice(&from.hash_table);
        to.chain_table.copy_from_slice(&from.chain_table);
        to.hash_table3.copy_from_slice(&from.hash_table3);
        self.workspace.mark_tables_clean();
        copy_dictionary_window(to, from)?;
        self.dictionary_id = source.dictionary_id;
        self.dictionary_content_size = source.dictionary_content_size;
        block.previous = source_block.previous.clone();
        Ok(())
    }

    /// Copies a prepared context before its first compress call. Zero means no size pledge.
    pub fn copy_from_initialized(
        &mut self,
        source: &Self,
        pledged_size: Option<u64>,
    ) -> Result<()> {
        let pledged_size = pledged_size.filter(|&size| size != 0 && size != u64::MAX);
        self.copy_cctx_internal(
            source,
            FrameParameters {
                write_content_size: pledged_size.is_some(),
                ..FrameParameters::default()
            },
            pledged_size,
            source.buffering_policy,
        )
    }
}

fn copy_dictionary_window(to: &mut MatchState, from: &MatchState) -> Result<()> {
    let window = &from.window;
    to.window = Window {
        prefix: WindowBuf::from_slice(&window.prefix)?,
        external_dictionary: WindowBuf::from_slice(&window.external_dictionary)?,
        prefix_source_end: window.prefix_source_end,
        dictionary_source_end: window.dictionary_source_end,
        next_index: window.next_index,
        dictionary_limit: window.dictionary_limit,
        low_limit: window.low_limit,
        overflow_corrections: window.overflow_corrections,
    };
    to.next_to_update = from.next_to_update;
    to.loaded_dictionary_end = from.loaded_dictionary_end;
    Ok(())
}

#[cfg(test)]
mod context_lifecycle_tests {
    use super::*;

    #[test]
    fn dictionary_replacements_leave_the_worker_pool_attached() -> Result<()> {
        let mut encoder = Encoder::new(EncoderOptions::default())?;
        let pool = Arc::new(JobPool::new(std::num::NonZeroUsize::MIN, 1)?);
        encoder.set_worker_pool(Some(Arc::clone(&pool)))?;

        let bytes: Arc<[u8]> = Arc::from(&b"dictionary history"[..]);
        encoder.set_prefix(Arc::clone(&bytes), DictionaryContentType::Full)?;
        assert_eq!(
            encoder.prefix_dictionary.as_ref().unwrap().content_type,
            DictionaryContentType::Full
        );
        encoder.set_dictionary(None)?;
        assert!(encoder.prefix_dictionary.is_none());

        encoder.load_dictionary_copy(&bytes, DictionaryContentType::Raw)?;
        encoder.set_prefix(Arc::from([]), DictionaryContentType::Full)?;
        assert!(encoder.copied_local_dictionary.is_none());
        assert!(encoder.prefix_dictionary.is_none());
        assert!(Arc::ptr_eq(encoder.worker_pool.as_ref().unwrap(), &pool));

        encoder.set_worker_pool(None)?;
        assert!(encoder.worker_pool.is_none());
        Ok(())
    }

    #[test]
    fn dictionary_registration_is_lazy_and_stage_checked() -> Result<()> {
        let mut encoder = Encoder::new(EncoderOptions::default())?;
        let bytes: Arc<[u8]> = Arc::from(&b"a raw dictionary payload"[..]);
        encoder.load_dictionary(Arc::clone(&bytes), DictionaryContentType::Raw)?;
        assert!(encoder
            .local_dictionary
            .as_ref()
            .unwrap()
            .prepared()
            .is_none());
        encoder.init_local_dictionary()?;
        let local = encoder.local_dictionary.as_ref().unwrap();
        let prepared = local.prepared().unwrap();
        assert!(Arc::ptr_eq(&local.bytes, &bytes));
        let match_state = Arc::clone(&prepared.match_state);
        encoder.init_local_dictionary()?;
        let prepared = encoder
            .local_dictionary
            .as_ref()
            .unwrap()
            .prepared()
            .unwrap();
        assert!(Arc::ptr_eq(&prepared.match_state, &match_state));

        encoder.stream_stage = StreamStage::Flush;
        assert_eq!(
            encoder.set_raw_prefix(Arc::clone(&bytes)),
            Err(CodecError::WrongStage)
        );
        assert_eq!(encoder.set_dictionary(None), Err(CodecError::WrongStage));
        assert_eq!(encoder.set_worker_pool(None), Err(CodecError::WrongStage));
        assert!(encoder.local_dictionary.is_some());
        encoder.reset(ResetDirective::Session)?;
        encoder.set_raw_prefix(Arc::clone(&bytes))?;
        assert!(encoder.local_dictionary.is_none());
        assert_eq!(
            encoder.prefix_dictionary.as_ref().unwrap().content_type,
            DictionaryContentType::Raw
        );

        let mut source = *b"not a formatted dictionary";
        encoder.load_dictionary_copy(&source, DictionaryContentType::Raw)?;
        assert!(encoder.prefix_dictionary.is_none());
        assert!(encoder.local_prepared_dictionary().is_none());
        let backing = encoder
            .copied_local_dictionary
            .as_mut()
            .unwrap()
            .bytes
            .dynamic_bytes()
            .unwrap();
        let backing_end = std::ptr::NonNull::from(&backing[0]).addr().get() + backing.len();
        source.fill(0);
        encoder.init_local_dictionary()?;
        let copied = encoder.local_prepared_dictionary().unwrap();
        assert_eq!(
            copied.match_state.window.prefix,
            b"not a formatted dictionary"
        );
        assert_eq!(
            copied.match_state.window.prefix_source_end,
            Some(backing_end)
        );

        encoder.load_dictionary(Arc::clone(&bytes), DictionaryContentType::Full)?;
        assert_eq!(
            encoder.init_local_dictionary(),
            Err(CodecError::AllocationFailed)
        );
        assert!(encoder
            .local_dictionary
            .as_ref()
            .unwrap()
            .prepared()
            .is_none());
        encoder.load_dictionary(Arc::from([]), DictionaryContentType::Auto)?;
        assert!(encoder.local_dictionary.is_none());
        Ok(())
    }

    #[test]
    fn dictionary_copy_prepares_from_custom_storage_and_releases_it_on_replacement() -> Result<()> {
        use std::{ptr::NonNull, sync::Mutex};

        const DICTIONARY: &[u8] = b"custom allocator dictionary";
        const PADDING: usize = 8;

        #[derive(Default)]
        struct Allocator {
            dictionary_address: Mutex<Option<usize>>,
            released_dictionary: Mutex<Option<EncoderAllocation<'static>>>,
        }

        impl EncoderAllocator for Allocator {
            fn allocate(&self, size: usize) -> Result<(EncoderAllocation<'static>, usize)> {
                if size != DICTIONARY.len() {
                    return Ok((EncoderAllocation::Owned(vec![0; size]), 0));
                }
                let mut address = self.dictionary_address.lock().unwrap();
                if address.is_some() {
                    return Err(CodecError::AllocationFailed);
                }
                let allocation = EncoderAllocation::Owned(vec![0xa5; size + PADDING]);
                *address = Some(NonNull::from(&allocation[0]).addr().get());
                Ok((allocation, 0))
            }

            fn release(&self, allocation: EncoderAllocation<'static>) {
                let address = allocation.first().map(|byte| NonNull::from(byte).addr());
                let expected = *self.dictionary_address.lock().unwrap();
                if address.is_some_and(|address| Some(address.get()) == expected) {
                    assert!(self
                        .released_dictionary
                        .lock()
                        .unwrap()
                        .replace(allocation)
                        .is_none());
                }
            }
        }

        let allocator = Arc::new(Allocator::default());
        let mut encoder =
            Encoder::new_with_allocation_policy(EncoderOptions::default(), Arc::clone(&allocator))?;
        encoder.load_dictionary_copy(DICTIONARY, DictionaryContentType::Raw)?;
        assert!(encoder.local_prepared_dictionary().is_none());
        encoder.init_local_dictionary()?;
        let prepared = encoder.local_prepared_dictionary().unwrap();
        let address = allocator.dictionary_address.lock().unwrap().unwrap();
        assert_eq!(prepared.match_state.window.prefix, DICTIONARY);
        assert_eq!(
            prepared.match_state.window.prefix_source_end,
            Some(address + DICTIONARY.len())
        );
        assert!(allocator.released_dictionary.lock().unwrap().is_none());

        assert_eq!(
            encoder.load_dictionary_copy(DICTIONARY, DictionaryContentType::Raw),
            Err(CodecError::AllocationFailed)
        );
        assert!(encoder.copied_local_dictionary.is_none());
        let released = allocator.released_dictionary.lock().unwrap();
        let bytes = released.as_deref().unwrap();
        assert_eq!(&bytes[..DICTIONARY.len()], DICTIONARY);
        assert_eq!(&bytes[DICTIONARY.len()..], &[0xa5; PADDING]);
        Ok(())
    }

    #[test]
    fn options_estimate_ldm_tables_from_requested_bucket_log() -> Result<()> {
        let mut encoder = Encoder::new(EncoderOptions {
            long_distance: LongDistanceOptions {
                mode: ParameterSwitch::Enable,
                hash_log: Some(20),
                min_match: Some(64),
                ..LongDistanceOptions::default()
            },
            ..EncoderOptions::default()
        })?;
        let default_context = encoder.estimate_context_size_using_options()?;
        let default_stream = encoder.estimate_stream_size_using_options()?;

        encoder.set_parameter(EncoderParameter::LdmBucketSizeLog, 2)?;
        let bucket_bytes_saved = (1 << 20) - (1 << (20 - 2));
        assert_eq!(
            encoder.estimate_context_size_using_options()?,
            default_context - bucket_bytes_saved
        );
        assert_eq!(
            encoder.estimate_stream_size_using_options()?,
            default_stream - bucket_bytes_saved
        );

        encoder.set_parameter(EncoderParameter::LdmMinMatch, 0)?;
        assert!(encoder.estimate_context_size_using_options()? > 0);
        assert!(encoder.estimate_stream_size_using_options()? > 0);
        Ok(())
    }

    #[test]
    fn estimate_covers_fixed_reset_and_distinguishes_stream_modes() -> Result<()> {
        let mut encoder = Encoder::new(EncoderOptions::default())?;
        let direct = encoder.estimate_context_size_using_options()?;
        assert!(encoder.estimate_stream_size_using_options()? > direct);
        encoder.set_parameter(EncoderParameter::StableInput, 1)?;
        encoder.set_parameter(EncoderParameter::StableOutput, 1)?;
        assert_eq!(encoder.estimate_stream_size_using_options()?, direct);
        encoder.set_parameter(EncoderParameter::Workers, 1)?;
        assert_eq!(
            encoder.estimate_context_size_using_options(),
            Err(CodecError::Generic)
        );
        assert_eq!(
            encoder.estimate_stream_size_using_options(),
            Err(CodecError::Generic)
        );
        assert!(estimate_context_size(9)? >= estimate_context_size(8)?);
        assert!(estimate_stream_size(9)? >= estimate_stream_size(8)?);

        let compression = compression_parameters_for_level(3, None, 0);
        let params = ContextParameters::from_compression(compression);
        let budget = estimate_context_size_using_c_params(compression)?;
        let mut fixed =
            Encoder::new_with_fixed_workspace(Box::new([]), vec![0; budget].into_boxed_slice(), 0)?;
        fixed.reset_cctx_internal(
            params.clone(),
            None,
            0,
            CompressionResetPolicy::MakeClean,
            BufferingPolicy::Direct,
        )?;
        assert!(
            !fixed
                .applied_parameters
                .as_ref()
                .unwrap()
                .options
                .frame
                .write_content_size
        );
        assert_eq!(
            fixed.load_dictionary_copy(b"dictionary", DictionaryContentType::Raw),
            Err(CodecError::AllocationFailed)
        );
        fixed.reset_cctx_internal(
            params,
            Some(0),
            0,
            CompressionResetPolicy::MakeClean,
            BufferingPolicy::Direct,
        )?;
        assert_eq!(fixed.block_size_max, 1);
        assert!(
            fixed
                .applied_parameters
                .as_ref()
                .unwrap()
                .options
                .frame
                .write_content_size
        );
        Ok(())
    }

    #[test]
    fn reset_reuses_dictionary_tables_by_attachment_or_copy() -> Result<()> {
        let mut encoder = Encoder::new(EncoderOptions::default())?;
        let bytes: Arc<[u8]> = Arc::from(&b"the quick brown fox jumps over the lazy dog"[..]);
        encoder.load_dictionary(Arc::clone(&bytes), DictionaryContentType::Raw)?;
        encoder.init_local_dictionary()?;
        let local = encoder.local_dictionary.take().unwrap();
        let prepared = local.prepared().unwrap();
        let mut params =
            ContextParameters::from_compression(compression_parameters_for_level(3, None, 0));
        let window_log = params.compression.window_log;
        encoder.reset_cctx_using_cdict(
            prepared,
            params.clone(),
            Some(256),
            BufferingPolicy::Direct,
        )?;
        let state = &encoder.block_state.as_ref().unwrap().match_state;
        assert!(Arc::ptr_eq(
            state.dictionary_match_state.as_ref().unwrap(),
            &prepared.match_state
        ));
        assert_eq!(state.parameters.window_log, window_log);
        assert_eq!(
            state.loaded_dictionary_end,
            Some(state.window.dictionary_limit)
        );
        assert!(state.window.next_index >= prepared.match_state.window.next_index);

        params.tuning.dictionary_attachment = DictionaryAttachPolicy::Copy;
        encoder.reset_cctx_using_cdict(prepared, params, Some(256), BufferingPolicy::Direct)?;
        let state = &encoder.block_state.as_ref().unwrap().match_state;
        assert!(state.dictionary_match_state.is_none());
        assert_eq!(state.window.prefix.as_slice(), bytes.as_ref());
        assert!(state.hash_table.iter().any(|&entry| entry != 0));
        for (&stored, &tagged) in state
            .hash_table
            .iter()
            .zip(&prepared.match_state.hash_table)
        {
            assert_eq!(stored, tagged >> SHORT_CACHE_TAG_BITS);
        }

        let mut copy = Encoder::new(EncoderOptions::default())?;
        copy.copy_from_initialized(&encoder, Some(0))?;
        let copied = &copy.block_state.as_ref().unwrap().match_state;
        assert_eq!(copied.hash_table, state.hash_table);
        assert_eq!(copied.window.prefix, state.window.prefix);
        assert_eq!(copy.dictionary_content_size, bytes.len());
        assert_eq!(copy.pledged_size, None);
        encoder.stage = CompressionStage::Ongoing;
        assert_eq!(
            copy.copy_from_initialized(&encoder, None),
            Err(CodecError::WrongStage)
        );
        Ok(())
    }

    #[test]
    fn public_adjustment_clamps_signed_fields_and_treats_zero_as_unknown() {
        let compression = CompressionParameters {
            window_log: 31,
            hash_log: u32::MAX,
            min_match: 0,
            ..compression_parameters_for_level(3, None, 0)
        };
        let unknown = adjust_parameters(compression, None, 0);
        assert_eq!(adjust_parameters(compression, Some(0), 0), unknown);
        assert_eq!(
            unknown.hash_log,
            *CompressionParameters::HASH_LOG_RANGE.start()
        );
        assert_eq!(unknown.min_match, 3);
        assert_eq!(adjust_parameters(compression, Some(16), 0).window_log, 10);
    }

    #[test]
    fn serial_progress_counts_buffered_input_but_not_pending_flush() -> Result<()> {
        let mut encoder = Encoder::new(EncoderOptions::default())?;
        encoder.consumed_size = 100;
        encoder.produced_size = 53;
        encoder.input_buffer.resize(10, 0);
        encoder.input_to_compress = 6;
        encoder.output_buffer.resize(20, 0);
        assert_eq!(
            encoder.frame_progression(),
            FrameProgression {
                ingested: 104,
                consumed: 100,
                produced: 53,
                flushed: 53,
                current_job_id: 0,
                active_workers: 0,
                ready_to_flush: 0,
            }
        );
        assert_eq!(encoder.to_flush_now(), 0);
        Ok(())
    }
}

impl Encoder {
    /// Reports retained encoder storage in bytes using native Rust layouts.
    ///
    /// This excludes heap storage inside opaque Huffman and FSE encoding tables.
    pub fn memory_usage(&self) -> Result<usize> {
        fn vector_bytes<T>(buffer: &Vec<T>) -> usize {
            buffer.capacity() * size_of::<T>()
        }

        fn window_bytes(window: &Window) -> usize {
            window.prefix.capacity() + window.external_dictionary.capacity()
        }

        // The Rust context lives outside its workspace, even with fixed backing.
        let sequence_store = &self.sequence_store;
        let mut bytes = size_of::<Self>()
            + self.context_storage.capacity()
            + self.workspace.capacity()
            + vector_bytes(&self.input_buffer)
            + vector_bytes(&self.output_buffer)
            + vector_bytes(&self.entropy_scratch)
            + vector_bytes(&sequence_store.sequences)
            + vector_bytes(&sequence_store.literals)
            + vector_bytes(&sequence_store.literal_length_codes)
            + vector_bytes(&sequence_store.match_length_codes)
            + vector_bytes(&sequence_store.offset_codes)
            + vector_bytes(&self.ldm_sequences.sequences)
            + vector_bytes(&self.external_sequences.sequences)
            + vector_bytes(&self.producer_output);

        if let Some(state) = &self.block_state {
            let matches = &state.match_state;
            bytes += window_bytes(&matches.window)
                + vector_bytes(&matches.tags)
                + vector_bytes(&matches.hash_table)
                + vector_bytes(&matches.hash_table3)
                + vector_bytes(&matches.chain_table);
            if let Some(optimal) = &matches.optimal {
                bytes += size_of::<OptimalState>()
                    + vector_bytes(&optimal.matches)
                    + vector_bytes(&optimal.prices)
                    + optimal
                        .literal_frequency
                        .as_deref()
                        .map_or(0, std::mem::size_of_val);
            }
        }
        if let Some(ldm) = &self.ldm_state {
            bytes += size_of::<LdmState>()
                + window_bytes(&ldm.window)
                + vector_bytes(&ldm.hash_table)
                + vector_bytes(&ldm.bucket_offsets);
        }
        if let Some(collector) = &self.sequence_collector {
            bytes += vector_bytes(&collector.sequences);
        }
        bytes += self
            .presplit_scratch
            .as_deref()
            .map_or(0, std::mem::size_of_val);
        bytes += self
            .block_split_context
            .as_deref()
            .map_or(0, std::mem::size_of_val);

        if let Some(dictionary) = &self.local_dictionary {
            bytes +=
                dictionary.bytes.len() + dictionary.prepared().map_or(0, std::mem::size_of_val);
        }
        if let Some(dictionary) = &self.copied_local_dictionary {
            bytes += dictionary.bytes.capacity()
                + dictionary.prepared().map_or(0, std::mem::size_of_val);
        }
        Ok(bytes + self.mt_memory_usage()?)
    }

    fn mt_memory_usage(&self) -> Result<usize> {
        self.mt_context
            .as_deref()
            .map_or(Ok(0), mt::MtContext::memory_usage)
    }

    #[cfg(test)]
    fn sequence_store(&self) -> &SequenceStore {
        &self.sequence_store
    }

    fn clear_all_dictionaries(&mut self) {
        self.local_dictionary = None;
        self.copied_local_dictionary = None;
        self.prefix_dictionary = None;
        self.prepared_dictionary = None;
    }

    fn free_context_content(&mut self) {
        self.clear_all_dictionaries();
        drop(self.mt_context.take());
        self.workspace.free();
    }

    pub fn new(options: EncoderOptions) -> Result<Self> {
        Self::new_dynamic(options, workspace::AllocationPolicy::Standard)
    }

    /// Reserves context storage through `allocator` before returning an encoder.
    /// The reservation is held until drop, separately from any resizable workspace.
    /// Rust context values are initialized separately, not overlaid on those bytes.
    pub fn new_with_allocation_policy(
        options: EncoderOptions,
        allocator: Arc<impl EncoderAllocator + 'static>,
    ) -> Result<Self> {
        Self::new_dynamic(options, workspace::AllocationPolicy::Custom(allocator))
    }

    fn new_dynamic(
        options: EncoderOptions,
        allocation_policy: workspace::AllocationPolicy,
    ) -> Result<Self> {
        let context_storage = match &allocation_policy {
            workspace::AllocationPolicy::Standard => workspace::Workspace::default(),
            workspace::AllocationPolicy::Custom(_) => {
                workspace::Workspace::dynamic(size_of::<Self>(), allocation_policy.clone())?
            }
        };
        let mut encoder = Self::init_context(allocation_policy, workspace::Workspace::default());
        encoder.context_storage = context_storage;
        encoder.set_options(options)?;
        Ok(encoder)
    }

    fn init_context(
        allocation_policy: workspace::AllocationPolicy,
        workspace: workspace::Workspace,
    ) -> Self {
        let (options, tuning) = init_requested_parameters(default_compression_level());
        Self {
            options,
            requested_producer: None,
            applied_producer: AppliedSequenceProducer::None,
            stage: CompressionStage::Created,
            parameters_changed: false,
            tuning,
            applied_parameters: None,
            dictionary_id: 0,
            dictionary_content_size: 0,
            workspace,
            allocation_policy,
            block_size_max: MAX_BLOCK_SIZE,
            pledged_size: None,
            consumed_size: 0,
            produced_size: 0,
            checksum: Xxh64::new(0),
            worker_pool: None,
            sequence_collector: None,
            first_block: true,
            initialized: false,
            sequence_store: SequenceStore::default(),
            ldm_state: None,
            ldm_sequences: EMPTY_RAW_SEQUENCE_STORE,
            external_sequences: EMPTY_RAW_SEQUENCE_STORE,
            block_state: None,
            entropy_scratch: Vec::new(),
            fixed_scratch: None,
            presplit_scratch: None,
            buffering_policy: BufferingPolicy::Direct,
            input_buffer: Vec::new(),
            input_to_compress: 0,
            input_target: 0,
            output_buffer: Vec::new(),
            output_valid: 0,
            output_flushed: 0,
            stream_stage: StreamStage::Init,
            frame_ended: false,
            expected_input: None,
            stable_input_not_consumed: 0,
            expected_output_remaining: None,
            local_dictionary: None,
            copied_local_dictionary: None,
            prepared_dictionary: None,
            prefix_dictionary: None,
            mt_context: None,
            block_split_context: None,
            producer_output: Vec::new(),
            context_storage: workspace::Workspace::default(),
        }
    }

    /// Takes ownership of fixed workspace storage without copying it.
    ///
    /// `origin` is the word-aligned logical start, normally zero. The words
    /// precede the bytes in the workspace layout. The backing must fit the
    /// context, two block states and scratch space; it cannot grow later.
    pub fn new_with_fixed_workspace(
        tables: Box<[u32]>,
        bytes: Box<[u8]>,
        origin: usize,
    ) -> Result<Self> {
        let mut workspace = workspace::Workspace::fixed(tables, bytes, origin)?;
        if workspace.capacity() <= size_of::<Self>() {
            return Err(CodecError::AllocationFailed);
        }
        // Budget for the same fixed objects as C without overlaying Rust values
        // onto the arena. Only scratch is addressed through the backing storage.
        workspace.reserve_object(size_of::<Self>())?;
        workspace.reserve_object(size_of::<CompressedBlockState>())?;
        workspace.reserve_object(size_of::<CompressedBlockState>())?;
        let scratch = workspace.reserve_object(TMP_WORKSPACE_SIZE)?;

        let mut encoder = Self::init_context(workspace::AllocationPolicy::Standard, workspace);
        encoder.options.level = NO_COMPRESSION_LEVEL;
        encoder.options.frame.write_content_size = false;
        let parameters = get_c_params_from_context_options(
            &encoder.options,
            None,
            0,
            CompressionParameterMode::Unknown,
        );
        encoder.block_state = Some(BlockState {
            previous: CompressedBlockState::default(),
            candidate: CompressedBlockState::default(),
            match_state: MatchState {
                window: Window::default(),
                loaded_dictionary_end: None,
                next_to_update: WINDOW_START_INDEX,
                hash_log3: 0,
                row_hash_log: 0,
                tags: Vec::new(),
                hash_cache: [0; ROW_HASH_CACHE_SIZE],
                hash_salt: 0,
                hash_salt_entropy: 0,
                hash_table: Vec::new(),
                hash_table3: Vec::new(),
                chain_table: Vec::new(),
                force_non_contiguous: false,
                dedicated_dictionary_search: false,
                optimal: None,
                dictionary_match_state: None,
                parameters,
                ldm_sequences: None,
                prefetch_dictionary_tables: false,
                lazy_skipping: false,
            },
        });
        encoder.fixed_scratch = Some(scratch);
        Ok(encoder)
    }

    /// Requested settings, not the derived parameters of a running job.
    pub fn options(&self) -> &EncoderOptions {
        &self.options
    }

    /// Reads the requested value without resolving any automatic setting.
    pub fn get_parameter(&self, parameter: EncoderParameter) -> i32 {
        get_context_parameter(&self.options, &self.tuning, parameter)
    }

    /// Updates a requested setting, without changing already applied block settings.
    pub fn set_parameter(&mut self, parameter: EncoderParameter, value: i32) -> Result<i32> {
        if self.stream_stage != StreamStage::Init {
            if !is_update_authorized(parameter) {
                return Err(CodecError::WrongStage);
            }
            self.parameters_changed = true;
        }
        if parameter == EncoderParameter::Workers
            && value != 0
            && self.workspace.fixed_storage().is_some()
        {
            return Err(CodecError::UnsupportedParameter);
        }
        set_context_parameter(&mut self.options, &mut self.tuning, parameter, value)
    }

    pub fn set_compression_parameters(&mut self, parameters: CompressionParameters) -> Result<()> {
        use EncoderParameter::*;

        validate_parameters(parameters)?;
        for (parameter, value) in [
            (WindowLog, parameters.window_log as i32),
            (ChainLog, parameters.chain_log as i32),
            (HashLog, parameters.hash_log as i32),
            (SearchLog, parameters.search_log as i32),
            (MinMatch, parameters.min_match as i32),
            (TargetLength, parameters.target_length as i32),
            (Strategy, parameters.strategy as i32),
        ] {
            self.set_parameter(parameter, value)?;
        }
        Ok(())
    }

    pub fn set_frame_parameters(&mut self, parameters: FrameParameters) -> Result<()> {
        use EncoderParameter::*;

        self.set_parameter(ContentSizeFlag, i32::from(parameters.write_content_size))?;
        self.set_parameter(ChecksumFlag, i32::from(parameters.write_checksum))?;
        self.set_parameter(DictionaryIdFlag, i32::from(parameters.write_dictionary_id))?;
        Ok(())
    }

    pub fn set_parameters(&mut self, parameters: Parameters) -> Result<()> {
        validate_parameters(parameters.compression)?;
        self.set_frame_parameters(parameters.frame)?;
        self.set_compression_parameters(parameters.compression)
    }

    /// Validates and replaces requested options before a stream starts,
    /// without a prepared dictionary.
    pub fn set_options(&mut self, options: EncoderOptions) -> Result<()> {
        self.set_options_with_tuning(options, self.tuning)
    }

    fn set_options_with_tuning(
        &mut self,
        options: EncoderOptions,
        tuning: ContextTuning,
    ) -> Result<()> {
        if self.stream_stage != StreamStage::Init
            || self.prepared_dictionary.is_some()
            || self.local_prepared_dictionary().is_some()
        {
            return Err(CodecError::WrongStage);
        }
        if tuning.max_block_size.is_some_and(|size| {
            size != 0 && !CompressionParameters::BLOCK_SIZE_LIMIT_RANGE.contains(&size)
        }) {
            return Err(CodecError::ParameterOutOfBounds);
        }
        self.options = normalize_encoder_options(options)?;
        self.tuning = tuning;
        Ok(())
    }

    /// Session reset forgets the pledge but retains settings and sticky dictionary.
    pub fn reset(&mut self, directive: ResetDirective) -> Result<()> {
        if matches!(
            directive,
            ResetDirective::Session | ResetDirective::SessionAndParameters
        ) {
            self.stream_stage = StreamStage::Init;
            self.pledged_size = None;
        }
        if matches!(
            directive,
            ResetDirective::Parameters | ResetDirective::SessionAndParameters
        ) {
            if self.stream_stage != StreamStage::Init {
                return Err(CodecError::WrongStage);
            }
            self.clear_all_dictionaries();
            (self.options, self.tuning) = init_requested_parameters(default_compression_level());
            self.set_sequence_producer(None);
        }
        Ok(())
    }

    /// `Some(0)` promises an empty frame; `None` makes no promise.
    pub fn set_pledged_size(&mut self, size: Option<u64>) -> Result<()> {
        if self.stream_stage != StreamStage::Init {
            return Err(CodecError::WrongStage);
        }
        // The reference reserves UINT64_MAX for the unknown-size pledge.
        self.pledged_size = size.filter(|&size| size != u64::MAX);
        Ok(())
    }

    /// Retains bytes for a local dictionary; frame settings, not a CDict's level, apply.
    pub fn load_dictionary(&mut self, bytes: Arc<[u8]>, kind: DictionaryContentType) -> Result<()> {
        self.load_dictionary_advanced(DictionaryLoad::Shared(bytes), kind)
    }

    /// Copies dictionary bytes into storage owned by this context.
    pub fn load_dictionary_copy(
        &mut self,
        bytes: &[u8],
        kind: DictionaryContentType,
    ) -> Result<()> {
        self.load_dictionary_advanced(DictionaryLoad::Copy(bytes), kind)
    }

    fn load_dictionary_advanced(
        &mut self,
        load: DictionaryLoad<'_>,
        content_type: DictionaryContentType,
    ) -> Result<()> {
        if self.stream_stage != StreamStage::Init {
            return Err(CodecError::WrongStage);
        }
        self.clear_all_dictionaries();
        match load {
            DictionaryLoad::Shared(bytes) if !bytes.is_empty() => {
                self.local_dictionary = Some(LocalDictionary {
                    bytes,
                    content_type,
                    prepared: None,
                });
            }
            DictionaryLoad::Copy(bytes) if !bytes.is_empty() => {
                if self.workspace.fixed_storage().is_some() {
                    return Err(CodecError::AllocationFailed);
                }
                let mut storage =
                    workspace::Workspace::dynamic(bytes.len(), self.allocation_policy.clone())?;
                storage
                    .dynamic_bytes()
                    .expect("copied dictionary has dynamic storage")
                    .copy_from_slice(bytes);
                self.copied_local_dictionary = Some(LocalDictionary {
                    bytes: storage,
                    content_type,
                    prepared: None,
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn local_prepared_dictionary(&self) -> Option<&PreparedCompressionDictionary> {
        self.local_dictionary
            .as_ref()
            .and_then(LocalDictionary::prepared)
            .or_else(|| {
                self.copied_local_dictionary
                    .as_ref()
                    .and_then(LocalDictionary::prepared)
            })
    }

    fn init_local_dictionary(&mut self) -> Result<()> {
        let (bytes, content_type, prepared) = if let Some(local) = &mut self.local_dictionary {
            (&*local.bytes, local.content_type, &mut local.prepared)
        } else if let Some(local) = &mut self.copied_local_dictionary {
            let bytes = local
                .bytes
                .dynamic_bytes()
                .expect("copied dictionary has dynamic storage");
            (&*bytes, local.content_type, &mut local.prepared)
        } else {
            return Ok(());
        };
        if prepared.is_some() {
            return Ok(());
        }
        debug_assert!(self.prepared_dictionary.is_none() && self.prefix_dictionary.is_none());

        let dictionary = prepare_cdict_with_options(
            bytes,
            content_type,
            false,
            self.options,
            self.tuning,
            self.allocation_policy.clone(),
        )
        // The local-dictionary initializer treats any failed preparation as allocation failure.
        .map_err(|_| CodecError::AllocationFailed)?;
        *prepared = Some(Box::new(dictionary));
        Ok(())
    }

    /// Shares prepared state across frames. `None` detaches the active dictionary.
    pub fn set_dictionary(&mut self, dictionary: Option<Arc<CompressionDictionary>>) -> Result<()> {
        if self.stream_stage != StreamStage::Init {
            return Err(CodecError::WrongStage);
        }
        self.clear_all_dictionaries();
        self.prepared_dictionary = dictionary;
        Ok(())
    }

    /// Replaces the dictionary with history for the next frame only.
    pub fn set_prefix(&mut self, bytes: Arc<[u8]>, kind: DictionaryContentType) -> Result<()> {
        if self.stream_stage != StreamStage::Init {
            return Err(CodecError::WrongStage);
        }
        self.clear_all_dictionaries();
        if !bytes.is_empty() {
            self.prefix_dictionary = Some(PrefixDictionary {
                bytes,
                content_type: kind,
            });
        }
        Ok(())
    }

    /// Replaces the dictionary with raw history for the next frame only.
    pub fn set_raw_prefix(&mut self, bytes: Arc<[u8]>) -> Result<()> {
        self.set_prefix(bytes, DictionaryContentType::Raw)
    }

    pub fn set_worker_pool(&mut self, pool: Option<Arc<JobPool>>) -> Result<()> {
        if self.stream_stage != StreamStage::Init {
            return Err(CodecError::WrongStage);
        }
        self.worker_pool = pool;
        Ok(())
    }

    pub fn frame_progression(&self) -> FrameProgression {
        if let Some(worker) = self.active_mt_context() {
            return worker.frame_progression();
        }
        let buffered = self.input_buffer.len() - self.input_to_compress;
        debug_assert!(buffered <= MAX_BLOCK_SIZE);
        FrameProgression {
            ingested: self.consumed_size + buffered as u64,
            consumed: self.consumed_size,
            produced: self.produced_size,
            // Like ZSTD_getFrameProgression, serial progress does not subtract pending output.
            flushed: self.produced_size,
            current_job_id: 0,
            active_workers: 0,
            ready_to_flush: 0,
        }
    }

    /// Returns bytes currently ready in the oldest parallel job. Serial streams return zero.
    pub fn to_flush_now(&self) -> usize {
        self.active_mt_context()
            .map_or(0, mt::MtContext::to_flush_now)
    }

    fn active_mt_context(&self) -> Option<&mt::MtContext> {
        self.applied_parameters
            .as_ref()
            .filter(|params| params.options.workers.workers != 0)
            .map(|_| {
                self.mt_context
                    .as_deref()
                    .expect("applied worker settings require an initialized MT context")
            })
    }

    /// Estimates fixed workspace for one-shot compression with the requested settings.
    pub fn estimate_context_size_using_options(&self) -> Result<usize> {
        self.estimate_size_using_options(BufferingPolicy::Direct)
    }

    /// Estimates fixed workspace for streaming with the requested buffer modes.
    pub fn estimate_stream_size_using_options(&self) -> Result<usize> {
        self.estimate_size_using_options(BufferingPolicy::Buffered)
    }

    fn estimate_size_using_options(&self, buffering: BufferingPolicy) -> Result<usize> {
        let ldm = self.options.long_distance;
        estimate_context_with_options(
            self.options,
            self.tuning,
            LdmParameters {
                mode: ldm.mode,
                hash_log: ldm.hash_log.unwrap_or(0),
                bucket_size_log: ldm.bucket_size_log.unwrap_or(0),
                min_match_length: ldm.min_match.unwrap_or(0),
                hash_rate_log: ldm.hash_rate_log.unwrap_or(0),
                window_log: 0,
            },
            buffering,
            self.has_ext_seq_prod(),
        )
    }

    /// Abandons any unfinished session and encodes one frame using the requested settings.
    pub fn compress(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        self.reset(ResetDirective::Session)?;
        self.stable_input_not_consumed = 0;
        self.expected_input = None;
        let tuning = self.tuning;
        self.tuning.input_buffer_mode = BufferMode::Stable;
        self.tuning.output_buffer_mode = BufferMode::Stable;
        let result = self.encode_step(src, dst, EndDirective::End);
        self.tuning = tuning;

        let progress = result?;
        if progress.status != EncodeStatus::FrameFinished {
            return Err(CodecError::DestinationTooSmall);
        }
        debug_assert_eq!(progress.consumed, src.len());
        Ok(progress.produced)
    }

    /// Counts are per call. Retry Flush/End with the unread input and fresh
    /// output space until Flushed/FrameFinished respectively. Multi-call stable
    /// input uses `compress_stream2_simple_args` or `compress_stream2_appendable_args`.
    pub fn encode_step(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        directive: EndDirective,
    ) -> Result<StreamProgress<EncodeStatus>> {
        let (mut consumed, mut produced) = (0, 0);
        let status =
            self.compress_stream2(src, None, &mut consumed, dst, &mut produced, directive)?;
        Ok(StreamProgress {
            consumed,
            produced,
            status,
        })
    }

    fn init_compress_stream2(
        &mut self,
        directive: EndDirective,
        input_size: usize,
        use_worker_jobs: bool,
    ) -> Result<()> {
        let mut options = self.options;
        let mut tuning = self.tuning;
        self.init_local_dictionary()?;
        let prefix = self.prefix_dictionary.take();
        if directive == EndDirective::End {
            self.pledged_size = Some(input_size as u64);
        }
        let pledge = self.pledged_size;
        let prepared = self
            .prepared_dictionary
            .as_ref()
            .map(|dictionary| Arc::clone(&dictionary.prepared));
        if let Some(dictionary) = &prepared {
            options.level = dictionary
                .compression_level
                .map_or(NO_COMPRESSION_LEVEL, std::num::NonZeroI32::get);
        }
        let dictionary = prepared
            .as_deref()
            .or_else(|| self.local_prepared_dictionary());
        let dictionary_id = dictionary.map_or(0, |dictionary| dictionary.id);
        let dictionary_size = prefix.as_ref().map_or_else(
            || dictionary.map_or(0, |dictionary| dictionary.content_size),
            |prefix| prefix.bytes.len(),
        );
        let ldm = options.long_distance;
        let mut params = ContextParameters {
            options,
            tuning,
            compression: get_c_params_from_context_options(
                &options,
                pledge,
                dictionary_size,
                CompressionParameterMode::NoAttach,
            ),
            ldm: LdmParameters {
                mode: ldm.mode,
                hash_log: ldm.hash_log.unwrap_or(0),
                min_match_length: ldm.min_match.unwrap_or(0),
                bucket_size_log: ldm.bucket_size_log.unwrap_or(0),
                hash_rate_log: ldm.hash_rate_log.unwrap_or(0),
                window_log: 0,
            },
            allocation_policy: self.allocation_policy.clone(),
            use_sequence_producer: self.has_ext_seq_prod(),
        };
        let mode = get_c_param_mode(dictionary, &params, pledge);
        if matches!(mode, CompressionParameterMode::Attach) {
            params.compression =
                get_c_params_from_context_options(&options, pledge, dictionary_size, mode);
        }
        let compression = params.compression;
        validate_parameters(compression)?;
        tuning.post_block_splitter =
            resolve_block_splitter_mode(tuning.post_block_splitter, &compression);
        tuning.max_block_size = Some(resolve_max_block_size(tuning.max_block_size));
        tuning.search_for_external_repcodes =
            resolve_external_repcode_search(tuning.search_for_external_repcodes, options.level);
        options.row_match_finder =
            resolve_row_match_finder_mode(options.row_match_finder, &compression);
        options.validate_sequences =
            resolve_external_sequence_validation(options.validate_sequences);
        options.long_distance.mode = resolve_enable_ldm(ldm.mode, &compression);

        if params.use_sequence_producer && options.workers.workers != 0 {
            return Err(CodecError::UnsupportedParameterCombination);
        }
        if pledge.is_some_and(|size| size <= mt::MIN_JOB_SIZE as u64) {
            options.workers.workers = 0;
        }
        params.options = options;
        params.tuning = tuning;
        params.ldm.mode = options.long_distance.mode;
        params.ldm.window_log = compression.window_log;

        if use_worker_jobs && options.workers.workers != 0 {
            if self.mt_context.is_none() {
                self.mt_context = Some(Box::new(mt::MtContext::new_with_allocation_policy(
                    options.workers.workers,
                    self.worker_pool.clone(),
                    self.allocation_policy.clone(),
                )?));
            }
            let dictionary = if let Some(prefix) = prefix {
                Some(mt::FrameDictionary::Bytes(
                    prefix.bytes,
                    prefix.content_type,
                ))
            } else if let Some(state) = prepared {
                Some(mt::FrameDictionary::Prepared(mt::PreparedDictionary {
                    state,
                    backing: None,
                }))
            } else if let Some(local) = self.local_dictionary.as_mut() {
                // Workers own the prepared state until they finish. Retain the
                // registration and its bytes so it can be prepared again.
                let state = local
                    .prepared
                    .take()
                    .ok_or(CodecError::MissingInitialization)?;
                Some(mt::FrameDictionary::Prepared(mt::PreparedDictionary {
                    state: Arc::from(state),
                    backing: Some(Arc::clone(&local.bytes)),
                }))
            } else if let Some(local) = self.copied_local_dictionary.as_mut() {
                let bytes = local
                    .bytes
                    .dynamic_bytes()
                    .ok_or(CodecError::MissingInitialization)?;
                let state = local
                    .prepared
                    .take()
                    .ok_or(CodecError::MissingInitialization)?;
                Some(mt::FrameDictionary::Prepared(mt::PreparedDictionary {
                    state: Arc::from(state),
                    backing: Some(Arc::from(bytes)),
                }))
            } else {
                None
            };
            self.mt_context
                .as_mut()
                .ok_or(CodecError::MissingInitialization)?
                .init_frame(&params, dictionary, pledge)?;
            self.dictionary_id = dictionary_id;
            self.dictionary_content_size = dictionary_size;
            self.consumed_size = 0;
            self.produced_size = 0;
            self.applied_parameters = Some(params);
        } else {
            if options.workers.workers != 0 {
                // Reinitialization drains the previous worker frame. Supplied
                // sequences still go straight to the block writer.
                if let Some(worker) = &mut self.mt_context {
                    worker.init_frame(&params, None, pledge)?;
                }
                params.options.workers.workers = 0;
            }
            let local = self.local_dictionary.take();
            let mut copied = self.copied_local_dictionary.take();
            let dictionary = if let Some(prefix) = &prefix {
                Some(FrameDictionary::Bytes(&prefix.bytes, prefix.content_type))
            } else if let Some(state) = &prepared {
                Some(FrameDictionary::Prepared(state, &[]))
            } else if let Some(local) = &local {
                local
                    .prepared()
                    .map(|state| FrameDictionary::Prepared(state, &local.bytes))
            } else if let Some(local) = &mut copied {
                local.prepared.as_deref().map(|state| {
                    let bytes = local
                        .bytes
                        .dynamic_bytes()
                        .expect("copied dictionary has dynamic storage");
                    FrameDictionary::Prepared(state, bytes)
                })
            } else {
                None
            };
            let result = self.compress_begin_internal(
                dictionary,
                DictionaryTableLoad::Fast,
                params,
                pledge,
                BufferingPolicy::Buffered,
            );
            self.local_dictionary = local;
            self.copied_local_dictionary = copied;
            result?;
            self.input_target = if tuning.input_buffer_mode == BufferMode::Buffered {
                // Leave a pledged single block for End so it needs no empty trailer block.
                self.block_size_max + usize::from(pledge == Some(self.block_size_max as u64))
            } else {
                0
            };
        }
        self.parameters_changed = false;
        self.frame_ended = false;
        self.stream_stage = StreamStage::Load;
        Ok(())
    }

    fn compress_stream2(
        &mut self,
        src: &[u8],
        shared_src: Option<&StableInputSource>,
        input_pos: &mut usize,
        dst: &mut [u8],
        output_pos: &mut usize,
        directive: EndDirective,
    ) -> Result<EncodeStatus> {
        if *output_pos > dst.len() {
            return Err(CodecError::DestinationTooSmall);
        }
        if *input_pos > src.len() {
            return Err(CodecError::WrongSourceSize);
        }
        let cursor = |pos| {
            shared_src.cloned().map(|source| StableInputCursor {
                source,
                positions: pos..src.len(),
            })
        };
        let borrowed_one_shot = self.stream_stage == StreamStage::Init
            && self.tuning.input_buffer_mode == BufferMode::Stable
            && self.tuning.output_buffer_mode == BufferMode::Stable
            && shared_src.is_none()
            && directive == EndDirective::End
            && self.stable_input_not_consumed == 0;
        if self.stream_stage == StreamStage::Init {
            let mut input_size = src.len() - *input_pos;
            if self.tuning.input_buffer_mode == BufferMode::Stable && !borrowed_one_shot {
                let source = shared_src.ok_or(CodecError::StabilityConditionViolated)?;
                if self.stable_input_not_consumed != 0 {
                    if !self.expected_input.as_ref().is_some_and(|expected| {
                        expected.source.same_buffer(source) && *input_pos == expected.positions.end
                    }) {
                        return Err(CodecError::StabilityConditionViolated);
                    }
                    input_size += self.stable_input_not_consumed;
                }
                if directive == EndDirective::Continue && input_size < MAX_BLOCK_SIZE {
                    *input_pos = src.len();
                    self.expected_input = cursor(*input_pos);
                    self.stable_input_not_consumed = input_size;
                    return Ok(EncodeStatus::Pending {
                        remaining: self.options.format.min_header_size(),
                    });
                }
            } else {
                self.stable_input_not_consumed = 0;
            }
            self.init_compress_stream2(directive, input_size, true)?;
            if !borrowed_one_shot {
                self.set_buffer_expectations(cursor(*input_pos), dst.len() - *output_pos)?;
            }
        }
        if !borrowed_one_shot {
            self.check_buffer_stability(cursor(*input_pos).as_ref(), dst.len() - *output_pos)?;
        }

        let status = if self.active_mt_context().is_some() {
            let mt = self
                .mt_context
                .as_mut()
                .ok_or(CodecError::MissingInitialization)?;
            if self.parameters_changed {
                let compression = get_c_params_from_context_options(
                    &self.options,
                    None,
                    0,
                    CompressionParameterMode::NoAttach,
                );
                mt.update_parameters(self.options.level, compression)?;
                self.parameters_changed = false;
            }
            *input_pos = input_pos
                .checked_sub(self.stable_input_not_consumed)
                .ok_or(CodecError::StabilityConditionViolated)?;
            self.stable_input_not_consumed = 0;

            loop {
                let step =
                    mt.compress_stream(&src[*input_pos..], &mut dst[*output_pos..], directive);
                *input_pos += step.consumed;
                *output_pos += step.produced;
                self.consumed_size += step.consumed as u64;
                self.produced_size += step.produced as u64;
                let status = match step.status {
                    Ok(EncodeStatus::FrameFinished) => {
                        self.frame_ended = true;
                        self.cctx_trace(0);
                        self.reset(ResetDirective::Session)?;
                        break EncodeStatus::FrameFinished;
                    }
                    Ok(status) => status,
                    Err(error) => {
                        self.reset(ResetDirective::Session)?;
                        self.expected_input = None;
                        self.expected_output_remaining = None;
                        return Err(error);
                    }
                };
                let done = match directive {
                    EndDirective::Continue => {
                        step.consumed != 0 || step.produced != 0 || *input_pos == src.len()
                    }
                    EndDirective::Flush => status == EncodeStatus::Flushed,
                    EndDirective::End => false,
                };
                if done || *output_pos == dst.len() {
                    break status;
                }
            }
        } else {
            self.compress_stream_generic(src, input_pos, dst, output_pos, directive)?;
            let remaining = self.output_valid - self.output_flushed;
            if self.frame_ended && self.stream_stage == StreamStage::Init {
                EncodeStatus::FrameFinished
            } else if directive == EndDirective::Flush && remaining == 0 {
                EncodeStatus::Flushed
            } else {
                EncodeStatus::Pending { remaining }
            }
        };
        if status == EncodeStatus::FrameFinished {
            self.expected_input = None;
            self.expected_output_remaining = None;
        } else if !borrowed_one_shot {
            self.set_buffer_expectations(cursor(*input_pos), dst.len() - *output_pos)?;
        }
        Ok(status)
    }

    /// Advances explicit cursors, including on errors after worker progress.
    /// With stable input, subsequent calls can extend the range's end but must
    /// retain the same allocation and the updated start.
    pub fn compress_stream2_simple_args(
        &mut self,
        src: &Arc<[u8]>,
        input: &mut Range<usize>,
        dst: &mut [u8],
        output_pos: &mut usize,
        directive: EndDirective,
    ) -> Result<EncodeStatus> {
        self.compress_stream2_with_source(
            &StableInputSource::Fixed(Arc::clone(src)),
            input,
            dst,
            output_pos,
            directive,
        )
    }

    /// Like `compress_stream2_simple_args`, but bytes may be appended between
    /// calls. Set `input.end` to the new end and preserve the updated `input.start`.
    pub fn compress_stream2_appendable_args(
        &mut self,
        src: &StableInputBuffer,
        input: &mut Range<usize>,
        dst: &mut [u8],
        output_pos: &mut usize,
        directive: EndDirective,
    ) -> Result<EncodeStatus> {
        self.compress_stream2_with_source(
            &StableInputSource::Appendable(src.clone()),
            input,
            dst,
            output_pos,
            directive,
        )
    }

    fn compress_stream2_with_source(
        &mut self,
        source: &StableInputSource,
        input: &mut Range<usize>,
        dst: &mut [u8],
        output_pos: &mut usize,
        directive: EndDirective,
    ) -> Result<EncodeStatus> {
        if *output_pos > dst.len() {
            return Err(CodecError::DestinationTooSmall);
        }
        source.with_bytes(|src| {
            let available = src.get(..input.end).ok_or(CodecError::WrongSourceSize)?;
            self.compress_stream2(
                available,
                Some(source),
                &mut input.start,
                dst,
                output_pos,
                directive,
            )
        })
    }

    fn next_input_size_hint(&self) -> usize {
        if self
            .applied_parameters
            .as_ref()
            .is_some_and(|params| params.tuning.input_buffer_mode == BufferMode::Stable)
        {
            // Before reinitialization, deferred input can exceed the previous frame's block size.
            return self
                .block_size_max
                .wrapping_sub(self.stable_input_not_consumed);
        }

        match self.input_target - self.input_buffer.len() {
            0 => self.block_size_max,
            remaining => remaining,
        }
    }

    pub(crate) fn next_input_size_hint_mt_or_st(&self) -> usize {
        if self
            .applied_parameters
            .as_ref()
            .is_some_and(|params| params.options.workers.workers > 0)
        {
            return self
                .mt_context
                .as_ref()
                .expect("applied worker settings require an initialized MT context")
                .next_input_size_hint();
        }
        self.next_input_size_hint()
    }

    /// Continues buffered compression and reports the preferred next input length.
    pub(crate) fn compress_stream(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
    ) -> StreamProgress<Result<usize>> {
        let (mut consumed, mut produced) = (0, 0);
        let status = self
            .compress_stream2(
                src,
                None,
                &mut consumed,
                dst,
                &mut produced,
                EndDirective::Continue,
            )
            .map(|_| self.compress_stream_input_hint());
        StreamProgress {
            consumed,
            produced,
            status,
        }
    }

    pub(crate) fn compress_stream_input_hint(&self) -> usize {
        // Deferred stable input can be accepted before the first block size is set.
        if self.applied_parameters.is_none() {
            return 0;
        }
        self.next_input_size_hint_mt_or_st()
    }

    fn set_buffer_expectations(
        &mut self,
        input: Option<StableInputCursor>,
        output_remaining: usize,
    ) -> Result<()> {
        if let Some(params) = &self.applied_parameters {
            if params.tuning.input_buffer_mode == BufferMode::Stable {
                self.expected_input = Some(input.ok_or(CodecError::StabilityConditionViolated)?);
            }
            if params.tuning.output_buffer_mode == BufferMode::Stable {
                self.expected_output_remaining = Some(output_remaining);
            }
        }
        Ok(())
    }

    fn check_buffer_stability(
        &self,
        input: Option<&StableInputCursor>,
        output_remaining: usize,
    ) -> Result<()> {
        if let Some(params) = &self.applied_parameters {
            if params.tuning.input_buffer_mode == BufferMode::Stable {
                // The caller can expose more of the same buffer, but cannot move the cursor.
                let matches =
                    self.expected_input
                        .as_ref()
                        .zip(input)
                        .is_some_and(|(expected, input)| {
                            expected.source.same_buffer(&input.source)
                                && expected.positions.start == input.positions.start
                        });
                if !matches {
                    return Err(CodecError::StabilityConditionViolated);
                }
            }
            if params.tuning.output_buffer_mode == BufferMode::Stable
                && self.expected_output_remaining != Some(output_remaining)
            {
                return Err(CodecError::StabilityConditionViolated);
            }
        }
        Ok(())
    }

    /// Starts a fresh session with an unknown pledge and the supplied dictionary.
    /// Measures only the first window-limited block. An uncompressed block contributes
    /// `None`; setup or compression failure is an error, not an empty observation.
    pub fn sample_statistics(
        &mut self,
        sample: &[u8],
        dictionary: &CompressionDictionary,
    ) -> Result<Option<BlockStatistics>> {
        self.sample_statistics_internal(sample, &dictionary.prepared, &[])
    }

    /// Like [`Self::sample_statistics`], with a dictionary prepared from borrowed bytes.
    pub fn sample_statistics_with_borrowed_dictionary(
        &mut self,
        sample: &[u8],
        dictionary: &BorrowedCompressionDictionary<'_>,
    ) -> Result<Option<BlockStatistics>> {
        self.sample_statistics_internal(sample, &dictionary.prepared, dictionary.bytes)
    }

    fn sample_statistics_internal(
        &mut self,
        sample: &[u8],
        dictionary: &PreparedCompressionDictionary,
        backing: &[u8],
    ) -> Result<Option<BlockStatistics>> {
        self.reset(ResetDirective::Session)?;
        self.stable_input_not_consumed = 0;
        self.expected_input = None;
        self.compress_begin_using_cdict(dictionary, backing)?;

        let sample = &sample[..sample.len().min(self.get_block_size()?)];
        let capacity = MAX_BLOCK_SIZE.min(compress_bound(sample.len())?);
        self.output_buffer.try_reserve_exact(capacity)?;
        let mut scratch = std::mem::take(&mut self.output_buffer);
        scratch.resize(capacity, 0);
        let compressed = self.compress_block(sample, &mut scratch);
        scratch.clear();
        self.output_buffer = scratch;
        if compressed?.is_none() {
            return Ok(None);
        }

        let store = &mut self.sequence_store;
        seq_to_codes(store);
        let first_offsets = match store.sequences.as_slice() {
            [first, second, ..] => Some(
                [first, second]
                    .map(|seq| seq.offset_base.saturating_sub(REPEAT_OFFSET_COUNT as u32)),
            ),
            _ => None,
        };
        let mut stats = BlockStatistics {
            literal_counts: [0; 256],
            offset_code_counts: [0; SequenceAlphabet::Offset.max_symbol() as usize + 1],
            match_length_code_counts: [0; SequenceAlphabet::MatchLength.max_symbol() as usize + 1],
            literal_length_code_counts: [0; SequenceAlphabet::LiteralLength.max_symbol() as usize
                + 1],
            first_offsets,
        };
        for (counts, symbols) in [
            (&mut stats.literal_counts[..], &store.literals),
            (&mut stats.offset_code_counts[..], &store.offset_codes),
            (
                &mut stats.match_length_code_counts[..],
                &store.match_length_codes,
            ),
            (
                &mut stats.literal_length_code_counts[..],
                &store.literal_length_codes,
            ),
        ] {
            for &symbol in symbols {
                counts[usize::from(symbol)] += 1;
            }
        }
        Ok(Some(stats))
    }

    /// Registration takes effect on the next frame and persists across sessions.
    /// A producer is incompatible with workers or LDM.
    pub fn set_sequence_producer(&mut self, producer: Option<Box<dyn SequenceProducer>>) {
        if matches!(self.applied_producer, AppliedSequenceProducer::Requested) {
            let applied = self
                .requested_producer
                .take()
                .expect("frame uses the requested producer");
            self.applied_producer = AppliedSequenceProducer::Retained(applied);
        }
        register_sequence_producer(&mut self.requested_producer, producer);
    }

    /// Returns full sequences, including a trailing-literal delimiter for each block.
    pub fn generate_sequences(&mut self, src: &[u8]) -> Result<Vec<Sequence>> {
        if self.get_parameter(EncoderParameter::TargetCompressedBlockSize) != 0
            || self.get_parameter(EncoderParameter::Workers) != 0
        {
            return Err(CodecError::UnsupportedParameter);
        }

        let capacity = compress_bound(src.len())?;
        let mut scratch = Vec::new();
        scratch.try_reserve_exact(capacity)?;
        scratch.resize(capacity, 0);

        let max_sequences = sequence_bound(src.len());
        self.sequence_collector = Some(SequenceCollector {
            sequences: Vec::new(),
            max_sequences,
        });
        let result = self.compress(src, &mut scratch);
        let collector = self
            .sequence_collector
            .take()
            .expect("one-shot compression retains the sequence collector");
        result?;
        debug_assert!(collector.sequences.len() <= max_sequences);
        Ok(collector.sequences)
    }

    pub fn compress_sequences(
        &mut self,
        src: &[u8],
        sequences: &[Sequence],
        dst: &mut [u8],
    ) -> Result<usize> {
        self.init_compress_stream2(EndDirective::End, src.len(), false)?;
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::MissingInitialization)?;
        let header = write_frame_header(dst, params, self.pledged_size, self.dictionary_id)?;
        let checksum = params.options.frame.write_checksum;
        if checksum && !src.is_empty() {
            self.checksum.update(src);
        }
        let mut written =
            header + self.compress_sequences_internal(src, sequences, &mut dst[header..])?;
        if checksum {
            dst[written..]
                .get_mut(..FRAME_CHECKSUM_SIZE)
                .ok_or(CodecError::DestinationTooSmall)?
                .copy_from_slice(&(self.checksum.digest() as u32).to_le_bytes());
            written += FRAME_CHECKSUM_SIZE;
        }
        Ok(written)
    }

    fn compress_sequences_internal(
        &mut self,
        mut src: &[u8],
        sequences: &[Sequence],
        dst: &mut [u8],
    ) -> Result<usize> {
        if src.is_empty() {
            // The full-source variant reserves four bytes for the empty block header.
            if dst.len() < 4 {
                return Err(CodecError::DestinationTooSmall);
            }
            return write_last_empty_block(dst);
        }
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::MissingInitialization)?;
        let mode = params.options.block_delimiters;
        let search_repcodes = params.tuning.search_for_external_repcodes;
        let has_producer = params.use_sequence_producer;
        let copy = select_sequence_copier(mode);
        let mut position = SequencePosition::default();
        let mut written = 0;
        while !src.is_empty() {
            let size =
                determine_block_size(mode, self.block_size_max, src.len(), sequences, position)?;
            let previous_position = position;
            reset_seq_store(&mut self.sequence_store);
            let used = copy(
                self,
                &mut position,
                sequences,
                &src[..size],
                search_repcodes,
                has_producer,
            )?;
            if used == 0 && position == previous_position {
                return Err(CodecError::InvalidExternalSequences);
            }
            let last = used == src.len();
            let (block_src, remaining) = src.split_at(used);
            src = remaining;
            let out = &mut dst[written..];
            if used < crate::wire::MIN_COMPRESSED_BLOCK_SIZE + BLOCK_HEADER_SIZE + 2 {
                written += no_compress_block(out, block_src, last)?;
                continue;
            }

            let params = self
                .applied_parameters
                .as_ref()
                .ok_or(CodecError::MissingInitialization)?;
            let block = self.block_state.as_mut().ok_or(CodecError::WrongStage)?;
            let payload = out
                .get_mut(BLOCK_HEADER_SIZE..)
                .ok_or(CodecError::DestinationTooSmall)?;
            let compressed = entropy_compress_seq_store(
                &mut self.sequence_store,
                &block.previous.entropy,
                &mut block.candidate.entropy,
                params,
                payload,
                used,
            )?;
            written += if !self.first_block && maybe_rle(&self.sequence_store) && is_rle(block_src)
            {
                rle_compress_block(out, block_src[0], used, last)?
            } else if let Some(size) = compressed {
                confirm_repcodes_and_entropy_tables(block);
                recheck_offset_table(block);
                write_block_header(out, size, used, last)?;
                BLOCK_HEADER_SIZE + size
            } else {
                no_compress_block(out, block_src, last)?
            };
            if !last {
                self.first_block = false;
            }
        }
        Ok(written)
    }

    /// Requires explicit delimiters, matching totals, no frame checksum and no
    /// sequence validation mode. Without original bytes there is no raw fallback.
    pub fn compress_sequences_and_literals(
        &mut self,
        sequences: &[Sequence],
        literals: &[u8],
        decompressed_size: usize,
        dst: &mut [u8],
    ) -> Result<usize> {
        self.init_compress_stream2(EndDirective::End, decompressed_size, false)?;
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::MissingInitialization)?;
        if params.options.block_delimiters != BlockDelimiters::Explicit {
            return Err(CodecError::UnsupportedFrameParameter);
        }
        if params.options.validate_sequences {
            return Err(CodecError::UnsupportedParameter);
        }
        if params.options.frame.write_checksum {
            return Err(CodecError::UnsupportedFrameParameter);
        }
        let header = write_frame_header(dst, params, self.pledged_size, self.dictionary_id)?;
        let blocks = self.compress_sequences_and_literals_internal(
            sequences,
            literals,
            decompressed_size,
            &mut dst[header..],
        )?;
        Ok(header + blocks)
    }

    fn compress_sequences_and_literals_internal(
        &mut self,
        mut sequences: &[Sequence],
        mut literals: &[u8],
        mut remaining: usize,
        dst: &mut [u8],
    ) -> Result<usize> {
        let invalid = CodecError::InvalidExternalSequences;
        if sequences.is_empty() {
            return Err(invalid);
        }
        let mut written = 0;
        if let [sequence] = sequences {
            if sequence.literal_length == 0 {
                // The reference writes the header before validating the empty delimiter.
                written = write_last_empty_block(dst)?;
            }
        }
        let resolve_repcodes = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::MissingInitialization)?
            .tuning
            .search_for_external_repcodes
            == ParameterSwitch::Enable;
        while !sequences.is_empty() {
            let summary = get_1_block_summary(sequences)?;
            if summary.block_size > self.block_size_max || summary.literal_size > literals.len() {
                return Err(invalid);
            }
            remaining = remaining.checked_sub(summary.block_size).ok_or(invalid)?;
            let (block_sequences, rest) = sequences.split_at(summary.num_sequences);
            sequences = rest;
            let (block_literals, rest) = literals.split_at(summary.literal_size);
            literals = rest;
            reset_seq_store(&mut self.sequence_store);
            self.convert_block_sequences(block_sequences, resolve_repcodes)?;

            let params = self
                .applied_parameters
                .as_ref()
                .ok_or(CodecError::MissingInitialization)?;
            let block = self.block_state.as_mut().ok_or(CodecError::WrongStage)?;
            let out = &mut dst[written..];
            let payload = out
                .get_mut(BLOCK_HEADER_SIZE..)
                .ok_or(CodecError::DestinationTooSmall)?;
            let compressed = entropy_compress_seq_store_internal(
                payload,
                Some(block_literals),
                &mut self.sequence_store,
                &block.previous.entropy,
                &mut block.candidate.entropy,
                params,
            )?
            .filter(|&size| {
                (crate::wire::MIN_COMPRESSED_BLOCK_SIZE..=self.block_size_max).contains(&size)
            })
            .ok_or(CodecError::CannotProduceUncompressedBlock)?;
            confirm_repcodes_and_entropy_tables(block);
            recheck_offset_table(block);
            write_block_header(out, compressed, summary.block_size, sequences.is_empty())?;
            written += BLOCK_HEADER_SIZE + compressed;
            self.first_block = false;
        }
        if !literals.is_empty() || remaining != 0 {
            return Err(invalid);
        }
        Ok(written)
    }

    /// Flushes buffered bytes without accepting new input or ending the frame.
    pub fn flush_stream(&mut self, dst: &mut [u8]) -> StreamProgress<Result<usize>> {
        self.finalize_stream(dst, EndDirective::Flush)
    }

    /// Ends the current frame. The hint includes an unwritten serial trailer.
    pub fn end_stream(&mut self, dst: &mut [u8]) -> StreamProgress<Result<usize>> {
        self.finalize_stream(dst, EndDirective::End)
    }

    fn finalize_stream(
        &mut self,
        dst: &mut [u8],
        directive: EndDirective,
    ) -> StreamProgress<Result<usize>> {
        let input = self.in_buffer_for_end_flush().or_else(|| {
            if self.stream_stage == StreamStage::Init
                && self.tuning.input_buffer_mode == BufferMode::Stable
            {
                Some(if self.stable_input_not_consumed == 0 {
                    StableInputCursor {
                        source: StableInputSource::Fixed(Arc::default()),
                        positions: 0..0,
                    }
                } else {
                    self.expected_input.clone()?
                })
            } else {
                None
            }
        });
        let start = input.as_ref().map_or(0, |input| input.positions.start);
        let (mut input_pos, mut output_pos) = (start, 0);
        let status = if let Some(mut input) = input {
            if directive == EndDirective::Flush {
                input.positions.end = start;
            }
            let status = self.compress_stream2_with_source(
                &input.source,
                &mut input.positions,
                dst,
                &mut output_pos,
                directive,
            );
            input_pos = input.positions.start;
            status
        } else {
            self.compress_stream2(&[], None, &mut input_pos, dst, &mut output_pos, directive)
        };
        let status = status.map(|status| match status {
            EncodeStatus::Flushed | EncodeStatus::FrameFinished => 0,
            EncodeStatus::Pending { remaining } => {
                if directive == EndDirective::End
                    && self.active_mt_context().is_none()
                    && !self.frame_ended
                {
                    let checksum = self
                        .applied_parameters
                        .as_ref()
                        .is_some_and(|params| params.options.frame.write_checksum);
                    remaining + BLOCK_HEADER_SIZE + usize::from(checksum) * FRAME_CHECKSUM_SIZE
                } else {
                    remaining
                }
            }
        });
        StreamProgress {
            consumed: input_pos.saturating_sub(start),
            produced: output_pos,
            status,
        }
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // Fixed workspaces own their backing boxes too; no caller storage is freed.
        self.free_context_content();
    }
}

pub mod lazy;
pub mod ldm_geartab;
pub mod mt;
pub mod presplit;
pub mod sequences;

fn c_param_within_bounds(parameter: EncoderParameter, value: i32) -> bool {
    parameter_bounds(parameter).contains(&value)
}

#[cfg(test)]
fn select_addr<T>(index: u32, low_limit: u32, candidate: T, backup: T) -> T {
    if index >= low_limit {
        candidate
    } else {
        backup
    }
}

fn no_compress_block(dst: &mut [u8], src: &[u8], last: bool) -> Result<usize> {
    use crate::bytes::ByteWriter;
    use crate::wire::BlockType;

    let mut writer = ByteWriter::new(dst);
    if writer.remaining() < BLOCK_HEADER_SIZE + src.len() {
        return Err(CodecError::DestinationTooSmall);
    }
    let header = ((src.len() as u32) << 3) | ((BlockType::Raw as u32) << 1) | u32::from(last);
    writer.write_le_u24(header)?;
    writer.write(src)?;
    Ok(writer.position())
}

fn rle_compress_block(dst: &mut [u8], byte: u8, size: usize, last: bool) -> Result<usize> {
    use crate::bytes::ByteWriter;
    use crate::wire::BlockType;

    let mut writer = ByteWriter::new(dst);
    if writer.remaining() < BLOCK_HEADER_SIZE + 1 {
        return Err(CodecError::DestinationTooSmall);
    }
    let header = ((size as u32) << 3) | ((BlockType::Rle as u32) << 1) | u32::from(last);
    writer.write_le_u24(header)?;
    writer.write(&[byte])?;
    Ok(writer.position())
}

fn min_gain(source_size: usize, strategy: Strategy) -> usize {
    debug_assert!(c_param_within_bounds(
        EncoderParameter::Strategy,
        strategy as i32
    ));
    let log = if strategy >= Strategy::BtUltra {
        strategy as u32 - 1
    } else {
        6
    };
    (source_size >> log) + 2
}

fn literals_compression_is_disabled(
    mode: ParameterSwitch,
    parameters: &CompressionParameters,
) -> bool {
    match mode {
        ParameterSwitch::Enable => false,
        ParameterSwitch::Disable => true,
        ParameterSwitch::Auto => {
            parameters.strategy == Strategy::Fast && parameters.target_length > 0
        }
    }
}

#[inline(always)]
fn safecopy_literals(destination: &mut Vec<u8>, literals: &[u8]) {
    match literals.len() {
        0 => {}
        1 => destination.push(literals[0]),
        2 => destination.extend_from_slice(&[literals[0], literals[1]]),
        3 => destination.extend_from_slice(&[literals[0], literals[1], literals[2]]),
        4 => destination.extend_from_slice(&[literals[0], literals[1], literals[2], literals[3]]),
        _ => destination.extend_from_slice(literals),
    }
}

const REPCODE1_TO_OFFBASE: u32 = repcode_to_offbase(crate::RepeatCode::One);
const REPCODE2_TO_OFFBASE: u32 = repcode_to_offbase(crate::RepeatCode::Two);
const REPCODE3_TO_OFFBASE: u32 = repcode_to_offbase(crate::RepeatCode::Three);

const fn repcode_to_offbase(code: crate::RepeatCode) -> u32 {
    code as u32
}

const fn offset_to_offbase(offset: u32) -> u32 {
    debug_assert!(offset > 0);
    offset.wrapping_add(REPEAT_OFFSET_COUNT as u32)
}

const fn offbase_is_offset(offset_base: u32) -> bool {
    offset_base > REPEAT_OFFSET_COUNT as u32
}

const fn offbase_is_repcode(offset_base: u32) -> bool {
    offset_base != 0 && !offbase_is_offset(offset_base)
}

const fn offbase_to_offset(offset_base: u32) -> u32 {
    debug_assert!(offbase_is_offset(offset_base));
    offset_base - REPEAT_OFFSET_COUNT as u32
}

const fn offbase_to_repcode(offset_base: u32) -> crate::RepeatCode {
    match offset_base {
        REPCODE1_TO_OFFBASE => crate::RepeatCode::One,
        REPCODE2_TO_OFFBASE => crate::RepeatCode::Two,
        REPCODE3_TO_OFFBASE => crate::RepeatCode::Three,
        _ => panic!("invalid repeat offset code"),
    }
}

impl SequenceStore {
    #[inline(always)]
    fn store_seq_only(
        &mut self,
        literal_length: usize,
        offset_base: u32,
        match_length: usize,
    ) -> Result<()> {
        let index = self.sequences.len();
        if index >= self.max_sequences {
            return Err(CodecError::WorkspaceTooSmall);
        }
        if literal_length > MAX_BLOCK_SIZE
            || !(MIN_MATCH as usize..=MAX_BLOCK_SIZE).contains(&match_length)
        {
            return Err(CodecError::WrongSourceSize);
        }
        let match_base = match_length - MIN_MATCH as usize;
        if (literal_length > u16::MAX as usize) | (match_base > u16::MAX as usize) {
            if self.long_length != LongLength::None
                || (literal_length > u16::MAX as usize && match_base > u16::MAX as usize)
            {
                return Err(CodecError::WrongSourceSize);
            }
            self.long_length = if literal_length > u16::MAX as usize {
                LongLength::Literal(index)
            } else {
                LongLength::Match(index)
            };
        }
        debug_assert!(offbase_is_repcode(offset_base) || offbase_is_offset(offset_base));
        if index == self.sequences.capacity() {
            self.sequences.try_reserve(1)?;
        }
        self.sequences.push(SequenceDef {
            offset_base,
            literal_length: literal_length as u16,
            match_length_base: match_base as u16,
        });
        Ok(())
    }

    #[inline(always)]
    fn store_seq(&mut self, literals: &[u8], offset_base: u32, match_length: usize) -> Result<()> {
        let lit_len = literals.len();
        if lit_len > self.max_literals.saturating_sub(self.literals.len()) {
            return Err(CodecError::WorkspaceTooSmall);
        }
        if lit_len.saturating_add(match_length) > MAX_BLOCK_SIZE {
            return Err(CodecError::WrongSourceSize);
        }
        if self.literals.capacity() - self.literals.len() < lit_len {
            self.literals.try_reserve(lit_len)?;
        }
        self.store_seq_only(lit_len, offset_base, match_length)?;
        if lit_len != 0 {
            safecopy_literals(&mut self.literals, literals);
        }
        Ok(())
    }
}

type Repcodes = [u32; REPEAT_OFFSET_COUNT];

fn validate_sequence(
    offset_base: u32,
    match_length: u32,
    min_match: u32,
    position_in_source: usize,
    window_log: u32,
    dictionary_size: usize,
    use_sequence_producer: bool,
) -> Result<()> {
    let window_size = 1u32
        .checked_shl(window_log)
        .ok_or(CodecError::InvalidExternalSequences)? as usize;
    let offset_bound = if position_in_source > window_size {
        window_size
    } else {
        position_in_source.saturating_add(dictionary_size)
    };
    let minimum_match_length = if min_match == 3 || use_sequence_producer {
        3
    } else {
        4
    };
    if offset_base as usize > offset_bound.saturating_add(REPEAT_OFFSET_COUNT)
        || match_length < minimum_match_length
    {
        return Err(CodecError::InvalidExternalSequences);
    }
    Ok(())
}

fn finalize_off_base(raw_offset: u32, repeats: &Repcodes, zero_literal_length: bool) -> u32 {
    let explicit = offset_to_offbase(raw_offset);
    if !zero_literal_length && raw_offset == repeats[0] {
        REPCODE1_TO_OFFBASE
    } else if raw_offset == repeats[1] {
        REPCODE2_TO_OFFBASE - u32::from(zero_literal_length)
    } else if raw_offset == repeats[2] {
        REPCODE3_TO_OFFBASE - u32::from(zero_literal_length)
    } else if zero_literal_length && raw_offset == repeats[0].wrapping_sub(1) {
        REPCODE3_TO_OFFBASE
    } else {
        explicit
    }
}

fn update_rep(reps: &mut Repcodes, offset_base: u32, zero_literal_length: bool) {
    let (index, offset) = if offbase_is_offset(offset_base) {
        (REPEAT_OFFSET_COUNT, offbase_to_offset(offset_base))
    } else {
        let index = offbase_to_repcode(offset_base) as usize - 1 + usize::from(zero_literal_length);
        let offset = if index == REPEAT_OFFSET_COUNT {
            reps[0].wrapping_sub(1)
        } else {
            reps[index]
        };
        (index, offset)
    };
    reps[..=index.min(REPEAT_OFFSET_COUNT - 1)].rotate_right(1);
    reps[0] = offset;
}

fn new_rep(mut reps: Repcodes, offset_base: u32, zero_literal_length: bool) -> Repcodes {
    update_rep(&mut reps, offset_base, zero_literal_length);
    reps
}

#[inline(always)]
fn count(input: &[u8], candidate: &[u8]) -> usize {
    let (input_words, _) = input.as_chunks::<8>();
    let (candidate_words, _) = candidate.as_chunks::<8>();
    let mut matched = 0;
    for (input_word, candidate_word) in input_words.iter().zip(candidate_words) {
        let difference = u64::from_le_bytes(*input_word) ^ u64::from_le_bytes(*candidate_word);
        if difference != 0 {
            return matched + difference.trailing_zeros() as usize / 8;
        }
        matched += 8;
    }
    matched
        + input[matched..]
            .iter()
            .zip(&candidate[matched..])
            .take_while(|(left, right)| left == right)
            .count()
}

#[inline(always)]
fn count_2segments(input: &[u8], dictionary: &[u8], prefix: &[u8]) -> usize {
    let matched = count(input, dictionary);
    if matched == dictionary.len() {
        matched + count(&input[matched..], prefix)
    } else {
        matched
    }
}

const PRIME3_BYTES: u32 = 506_832_829;
const PRIME4_BYTES: u32 = 2_654_435_761;
const PRIME5_BYTES: u64 = 889_523_592_379;
const PRIME6_BYTES: u64 = 227_718_039_650_203;
const PRIME7_BYTES: u64 = 58_295_818_150_454_627;
const PRIME8_BYTES: u64 = 0xCF1B_BCDC_B7A5_6463;

macro_rules! match_hash {
    ($hash:ident, $bytes:ident, $salted:ident, $word:ty, $key_bytes:literal, $prime:ident) => {
        #[inline(always)]
        fn $hash(word: $word, bits: u32, salt: $word) -> usize {
            debug_assert!((1..=<$word>::BITS).contains(&bits));
            let key = word << (<$word>::BITS - 8 * $key_bytes);
            ((key.wrapping_mul($prime) ^ salt) >> (<$word>::BITS - bits)) as usize
        }

        #[inline(always)]
        fn $bytes(input: &[u8], bits: u32) -> usize {
            $salted(input, bits, 0)
        }

        #[inline(always)]
        fn $salted(input: &[u8], bits: u32, salt: $word) -> usize {
            let word =
                <$word>::from_le_bytes(*input.first_chunk().expect("short match hash input"));
            $hash(word, bits, salt)
        }
    };
}

match_hash!(hash3, hash3_bytes, hash3_bytes_salted, u32, 3, PRIME3_BYTES);
match_hash!(hash4, hash4_bytes, hash4_bytes_salted, u32, 4, PRIME4_BYTES);
match_hash!(hash5, hash5_bytes, hash5_bytes_salted, u64, 5, PRIME5_BYTES);
match_hash!(hash6, hash6_bytes, hash6_bytes_salted, u64, 6, PRIME6_BYTES);
match_hash!(hash7, hash7_bytes, hash7_bytes_salted, u64, 7, PRIME7_BYTES);
match_hash!(hash8, hash8_bytes, hash8_bytes_salted, u64, 8, PRIME8_BYTES);

#[inline(always)]
fn hash_bytes(input: &[u8], bits: u32, match_length: u32) -> usize {
    debug_assert!(bits <= u32::BITS);
    match match_length {
        5 => hash5_bytes(input, bits),
        6 => hash6_bytes(input, bits),
        7 => hash7_bytes(input, bits),
        8 => hash8_bytes(input, bits),
        _ => hash4_bytes(input, bits),
    }
}

#[inline(always)]
fn hash_bytes_salted(input: &[u8], bits: u32, match_length: u32, salt: u64) -> usize {
    debug_assert!(bits <= u32::BITS);
    match match_length {
        5 => hash5_bytes_salted(input, bits, salt),
        6 => hash6_bytes_salted(input, bits, salt),
        7 => hash7_bytes_salted(input, bits, salt),
        8 => hash8_bytes_salted(input, bits, salt),
        _ => hash4_bytes_salted(input, bits, salt as u32),
    }
}

fn ipow(mut base: u64, mut exponent: u64) -> u64 {
    let mut power = 1u64;
    while exponent != 0 {
        if exponent & 1 != 0 {
            power = power.wrapping_mul(base);
        }
        exponent >>= 1;
        base = base.wrapping_mul(base);
    }
    power
}

const ROLL_HASH_CHAR_OFFSET: u64 = 10;

fn rolling_hash_append(hash: u64, input: &[u8]) -> u64 {
    input.iter().fold(hash, |hash, &byte| {
        hash.wrapping_mul(PRIME8_BYTES)
            .wrapping_add(u64::from(byte) + ROLL_HASH_CHAR_OFFSET)
    })
}

fn rolling_hash_compute(input: &[u8]) -> u64 {
    rolling_hash_append(0, input)
}

fn rolling_hash_prime_power(length: u32) -> u64 {
    ipow(PRIME8_BYTES, u64::from(length.wrapping_sub(1)))
}

fn rolling_hash_rotate(hash: u64, remove: u8, add: u8, prime_power: u64) -> u64 {
    let removed = (u64::from(remove) + ROLL_HASH_CHAR_OFFSET).wrapping_mul(prime_power);
    rolling_hash_append(hash.wrapping_sub(removed), &[add])
}

const CURRENT_MAX: u32 = if cfg!(target_pointer_width = "64") {
    3500 << 20
} else {
    2000 << 20
};
const CHUNKSIZE_MAX: u32 = u32::MAX - CURRENT_MAX;
const WINDOW_OVERFLOW_CORRECT_FREQUENTLY: bool = false;
const _: () = assert!(DUBT_UNSORTED_MARK < WINDOW_START_INDEX);

fn retain_window_suffix(bytes: &mut WindowBuf, limit: u64) {
    bytes.retain_suffix(limit);
}

impl Window {
    fn is_empty(&self) -> bool {
        self.dictionary_limit == WINDOW_START_INDEX
            && self.low_limit == WINDOW_START_INDEX
            && self.next_index == u64::from(WINDOW_START_INDEX)
    }

    fn has_ext_dict(&self) -> bool {
        self.low_limit < self.dictionary_limit
    }

    fn can_overflow_correct(
        &self,
        cycle_log: u32,
        max_distance: u32,
        loaded_dictionary_end: Option<u32>,
        current: u32,
    ) -> bool {
        let cycle_size = 1u32 << cycle_log;
        let min_index = cycle_size + max_distance.max(cycle_size) + WINDOW_START_INDEX;
        let adjustment = self.overflow_corrections.wrapping_add(1);
        let adjusted_index = min_index.wrapping_mul(adjustment).max(min_index);
        let dictionary_end = loaded_dictionary_end.unwrap_or(0);
        current > adjusted_index && current > max_distance.wrapping_add(dictionary_end)
    }

    fn need_overflow_correction(
        &self,
        cycle_log: u32,
        max_distance: u32,
        loaded_dictionary_end: Option<u32>,
        current: u32,
        source_end: u32,
    ) -> bool {
        source_end > CURRENT_MAX
            || (WINDOW_OVERFLOW_CORRECT_FREQUENTLY
                && self.can_overflow_correct(
                    cycle_log,
                    max_distance,
                    loaded_dictionary_end,
                    current,
                ))
    }

    /// Returns the amount callers must also subtract from stored table indexes.
    fn correct_overflow(&mut self, cycle_log: u32, max_distance: u32, current: u32) -> u32 {
        let cycle_size = 1u32 << cycle_log;
        let cycle_mask = cycle_size - 1;
        let current_cycle = current & cycle_mask;
        let cycle_correction = if current_cycle < WINDOW_START_INDEX {
            cycle_size.max(WINDOW_START_INDEX)
        } else {
            0
        };
        let new_current = current_cycle + cycle_correction + max_distance.max(cycle_size);
        let correction = current - new_current;
        debug_assert!(max_distance.is_power_of_two());
        debug_assert_eq!(current_cycle, new_current & cycle_mask);
        debug_assert!(correction > 0);
        debug_assert!(WINDOW_OVERFLOW_CORRECT_FREQUENTLY || correction > 1 << 28);
        debug_assert!(new_current - max_distance >= WINDOW_START_INDEX);

        self.next_index -= u64::from(correction);
        self.low_limit = self
            .low_limit
            .saturating_sub(correction)
            .max(WINDOW_START_INDEX);
        self.dictionary_limit = self
            .dictionary_limit
            .saturating_sub(correction)
            .max(WINDOW_START_INDEX);
        self.overflow_corrections = self.overflow_corrections.wrapping_add(1);
        self.discard_stale_history();
        correction
    }

    fn enforce_max_distance(
        &mut self,
        block_end: u32,
        max_distance: u32,
        loaded_dictionary_end: &mut Option<u32>,
        dictionary_match_state: Option<&mut Option<Arc<MatchState>>>,
    ) {
        if block_end > max_distance.wrapping_add(loaded_dictionary_end.unwrap_or(0)) {
            self.low_limit = self.low_limit.max(block_end - max_distance);
            self.dictionary_limit = self.dictionary_limit.max(self.low_limit);
            self.discard_stale_history();
            *loaded_dictionary_end = None;
            if let Some(state) = dictionary_match_state {
                *state = None;
            }
        }
    }

    fn update_from_source(&mut self, input: &[u8], force_non_contiguous: bool) -> Result<bool> {
        let Some(first) = input.first() else {
            return Ok(true);
        };
        let source_start = std::ptr::NonNull::from(first).addr().get();
        let source_end = source_start
            .checked_add(input.len())
            .ok_or(CodecError::WrongSourceBuffer)?;
        let contiguous = !force_non_contiguous && self.prefix_source_end == Some(source_start);
        let (dictionary_source_end, dictionary_end, dictionary_size) = if contiguous {
            (
                self.dictionary_source_end,
                self.dictionary_limit,
                self.external_dictionary.len(),
            )
        } else {
            // A segment break makes the old prefix, not the old dictionary, the history.
            (
                self.prefix_source_end,
                u32::try_from(self.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?,
                self.prefix.len(),
            )
        };
        let overwritten = dictionary_source_end.and_then(|end| {
            let overlap_start = source_start.max(end - dictionary_size);
            let overlap_end = source_end.min(end);
            (overlap_start < overlap_end).then(|| {
                let index = |address| dictionary_end - (end - address) as u32;
                index(overlap_start)..index(overlap_end)
            })
        });

        self.update(input, contiguous, overwritten)?;
        self.prefix_source_end = Some(source_end);
        self.dictionary_source_end = dictionary_source_end;
        Ok(contiguous)
    }

    /// `overwritten` identifies reused backing storage in the dictionary's logical coordinates.
    fn update(
        &mut self,
        input: &[u8],
        contiguous: bool,
        overwritten: Option<Range<u32>>,
    ) -> Result<bool> {
        if input.is_empty() {
            return Ok(true);
        }
        let next_index = self
            .next_index
            .checked_add(input.len() as u64)
            .ok_or(CodecError::FrameIndexTooLarge)?;

        if !contiguous {
            let previous_end =
                u32::try_from(self.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
            std::mem::swap(&mut self.external_dictionary, &mut self.prefix);
            self.prefix.clear();
            self.low_limit = self.dictionary_limit;
            self.dictionary_limit = previous_end;
            if self.dictionary_limit - self.low_limit < HASH_READ_SIZE as u32 {
                self.low_limit = self.dictionary_limit;
            }
        }
        self.prefix.append(input)?;
        self.next_index = next_index;
        if let Some(overwritten) = overwritten {
            if !overwritten.is_empty()
                && overwritten.start < self.dictionary_limit
                && overwritten.end > self.low_limit
            {
                self.low_limit = overwritten.end.min(self.dictionary_limit);
            }
        }
        self.discard_stale_history();
        Ok(contiguous)
    }

    fn discard_stale_history(&mut self) {
        retain_window_suffix(
            &mut self.external_dictionary,
            u64::from(self.dictionary_limit - self.low_limit),
        );
        retain_window_suffix(
            &mut self.prefix,
            self.next_index
                .saturating_sub(u64::from(self.dictionary_limit)),
        );
    }
}

impl MatchState {
    fn dict_mode(&self) -> DictionaryMode {
        if self.window.has_ext_dict() {
            DictionaryMode::External
        } else {
            match &self.dictionary_match_state {
                Some(dictionary) if dictionary.dedicated_dictionary_search => {
                    DictionaryMode::DedicatedSearch
                }
                Some(_) => DictionaryMode::Attached,
                None => DictionaryMode::None,
            }
        }
    }

    fn check_dict_validity(&mut self, block_end: u32, max_distance: u32) {
        let dictionary_end = self.loaded_dictionary_end.unwrap_or(0);
        debug_assert!(block_end >= dictionary_end);
        if block_end > dictionary_end.wrapping_add(max_distance)
            || dictionary_end != self.window.dictionary_limit
        {
            self.loaded_dictionary_end = None;
            self.dictionary_match_state = None;
        }
    }

    fn get_lowest_match_index(&self, current: u32, window_log: u32) -> u32 {
        let lowest_valid = self.window.low_limit;
        if self.loaded_dictionary_end.is_some() {
            lowest_valid
        } else {
            lowest_valid.max(current.saturating_sub(1u32 << window_log))
        }
    }

    fn get_lowest_prefix_index(&self, current: u32, window_log: u32) -> u32 {
        let lowest_valid = self.window.dictionary_limit;
        if self.loaded_dictionary_end.is_some() {
            lowest_valid
        } else {
            lowest_valid.max(current.saturating_sub(1u32 << window_log))
        }
    }
}

fn index_overlap_check(prefix_lowest_index: u32, rep_index: u32) -> bool {
    prefix_lowest_index.wrapping_sub(1).wrapping_sub(rep_index) >= 3
}

const SHORT_CACHE_TAG_BITS: u32 = 8;
const SHORT_CACHE_TAG_MASK: usize = (1 << SHORT_CACHE_TAG_BITS) - 1;

fn write_tagged_index(table: &mut [u32], hash_and_tag: usize, index: u32) {
    debug_assert_eq!(index >> (u32::BITS - SHORT_CACHE_TAG_BITS), 0);
    let hash = hash_and_tag >> SHORT_CACHE_TAG_BITS;
    let tag = (hash_and_tag & SHORT_CACHE_TAG_MASK) as u32;
    table[hash] = (index << SHORT_CACHE_TAG_BITS) | tag;
}

fn compare_packed_tags(left: usize, right: usize) -> bool {
    (left ^ right) & SHORT_CACHE_TAG_MASK == 0
}

const REDUCE_TABLE_ROW_SIZE: usize = 16;

fn reduce_table_internal(table: &mut [u32], reducer: u32, preserve_mark: bool) {
    debug_assert_eq!(table.len() % REDUCE_TABLE_ROW_SIZE, 0);
    for row in table.as_chunks_mut::<REDUCE_TABLE_ROW_SIZE>().0 {
        for index in row {
            if preserve_mark && *index == DUBT_UNSORTED_MARK {
                continue;
            }
            let reduced = index.saturating_sub(reducer);
            *index = if reduced >= WINDOW_START_INDEX {
                reduced
            } else {
                0
            };
        }
    }
}

fn reduce_table(table: &mut [u32], reducer: u32) {
    reduce_table_internal(table, reducer, false);
}

fn reduce_table_btlazy2(table: &mut [u32], reducer: u32) {
    reduce_table_internal(table, reducer, true);
}

fn reduce_index(state: &mut MatchState, params: &ContextParameters, reducer: u32) {
    let compression = params.compression;
    reduce_table(&mut state.hash_table[..1 << compression.hash_log], reducer);
    if allocate_chain_table(
        compression.strategy,
        params.options.row_match_finder,
        state.dedicated_dictionary_search,
    ) {
        let chain = &mut state.chain_table[..1 << compression.chain_log];
        if compression.strategy == Strategy::BtLazy2 {
            reduce_table_btlazy2(chain, reducer);
        } else {
            reduce_table(chain, reducer);
        }
    }
    if state.hash_log3 != 0 {
        reduce_table(&mut state.hash_table3[..1 << state.hash_log3], reducer);
    }
}

fn seq_to_codes(store: &mut SequenceStore) -> bool {
    const LONG_OFFSET_CODE_32: u8 = 25;

    let count = store.sequences.len();
    debug_assert!(count <= store.max_sequences);
    if store.literal_length_codes.len() < count {
        store.literal_length_codes.resize(count, 0);
    } else {
        store.literal_length_codes.truncate(count);
    }
    if store.offset_codes.len() < count {
        store.offset_codes.resize(count, 0);
    } else {
        store.offset_codes.truncate(count);
    }
    if store.match_length_codes.len() < count {
        store.match_length_codes.resize(count, 0);
    } else {
        store.match_length_codes.truncate(count);
    }

    let mut long_offsets = false;
    for (((seq, ll_out), of_out), ml_out) in store
        .sequences
        .iter()
        .zip(&mut store.literal_length_codes)
        .zip(&mut store.offset_codes)
        .zip(&mut store.match_length_codes)
    {
        let offset_code = (31 - (seq.offset_base | 1).leading_zeros()) as u8;
        *ll_out = literal_length_code(u32::from(seq.literal_length));
        *of_out = offset_code;
        *ml_out = match_length_code(u32::from(seq.match_length_base));
        long_offsets |= usize::BITS == 32 && offset_code >= LONG_OFFSET_CODE_32;
    }
    match store.long_length {
        LongLength::None => {}
        LongLength::Literal(index) => {
            store.literal_length_codes[index] = SequenceAlphabet::LiteralLength.max_symbol();
        }
        LongLength::Match(index) => {
            store.match_length_codes[index] = SequenceAlphabet::MatchLength.max_symbol();
        }
    }
    long_offsets
}

fn use_target_c_block_size(params: &ContextParameters) -> bool {
    params
        .options
        .target_compressed_block_size
        .is_some_and(|size| size != 0)
}

fn block_splitter_enabled(params: &ContextParameters) -> bool {
    debug_assert_ne!(params.tuning.post_block_splitter, ParameterSwitch::Auto);
    params.tuning.post_block_splitter == ParameterSwitch::Enable
}

struct SequenceEncodingStats {
    literal_length_mode: SymbolEncoding,
    offset_mode: SymbolEncoding,
    match_length_mode: SymbolEncoding,
    description_size: usize,
    last_count_size: usize,
    long_offsets: bool,
}

fn build_sequences_statistics(
    store: &mut SequenceStore,
    previous: &FseEncodingTables,
    next: &mut FseEncodingTables,
    dst: &mut [u8],
    strategy: Strategy,
) -> Result<SequenceEncodingStats> {
    let count = store.sequences.len();
    for codes in [
        &mut store.literal_length_codes,
        &mut store.offset_codes,
        &mut store.match_length_codes,
    ] {
        codes.try_reserve(count.saturating_sub(codes.len()))?;
    }
    let long_offsets = seq_to_codes(store);
    let mut description_size = 0;
    let mut last_count_size = 0;
    let mut scratch: crate::histogram::Workspace = [[0; 256]; 4];
    let mut build = |alphabet: SequenceAlphabet,
                     codes: &[u8],
                     previous: &FseEncodingTable,
                     next: &mut FseEncodingTable|
     -> Result<SymbolEncoding> {
        let mut hist =
            crate::histogram::count_with_workspace(codes, alphabet.max_symbol(), &mut scratch)?;
        let default = if alphabet == SequenceAlphabet::Offset
            && hist.max_symbol > crate::wire::DEFAULT_MAX_OFFSET_SYMBOL
        {
            sequences::DefaultPolicy::Disallowed
        } else {
            sequences::DefaultPolicy::Allowed
        };
        let counts = &mut hist.counts[..=usize::from(hist.max_symbol)];
        let mode = sequences::select_encoding_type(counts, alphabet, previous, default, strategy)?;
        let (table, written) = sequences::build_ctable(
            &mut dst[description_size..],
            alphabet,
            mode,
            counts,
            codes,
            previous,
        )?;
        *next = table;
        description_size += written;
        if mode == SymbolEncoding::Compressed {
            last_count_size = written;
        }
        Ok(mode)
    };

    let literal_length_mode = build(
        SequenceAlphabet::LiteralLength,
        &store.literal_length_codes,
        &previous.literal_length,
        &mut next.literal_length,
    )?;
    let offset_mode = build(
        SequenceAlphabet::Offset,
        &store.offset_codes,
        &previous.offset,
        &mut next.offset,
    )?;
    let match_length_mode = build(
        SequenceAlphabet::MatchLength,
        &store.match_length_codes,
        &previous.match_length,
        &mut next.match_length,
    )?;
    Ok(SequenceEncodingStats {
        literal_length_mode,
        offset_mode,
        match_length_mode,
        description_size,
        last_count_size,
        long_offsets,
    })
}

const SUSPECT_UNCOMPRESSIBLE_LITERAL_RATIO: usize = 20;

fn entropy_compress_seq_store_internal(
    dst: &mut [u8],
    external_literals: Option<&[u8]>,
    store: &mut SequenceStore,
    previous: &CompressionEntropyTables,
    next: &mut CompressionEntropyTables,
    params: &ContextParameters,
) -> Result<Option<usize>> {
    entropy_compress_seq_store_body(dst, external_literals, store, previous, next, params, false)
}

fn entropy_compress_seq_store_body(
    dst: &mut [u8],
    external_literals: Option<&[u8]>,
    store: &mut SequenceStore,
    previous: &CompressionEntropyTables,
    next: &mut CompressionEntropyTables,
    params: &ContextParameters,
    skip_raw_on_zero_seq: bool,
) -> Result<Option<usize>> {
    use crate::wire::LONG_SEQUENCE_COUNT_BASE;

    fn encoding_table(table: &FseEncodingTable) -> Result<&fse::EncodeTable> {
        match table {
            FseEncodingTable::CurrentOnly(table)
            | FseEncodingTable::Check(table)
            | FseEncodingTable::Valid(table) => Ok(table),
            FseEncodingTable::Empty => Err(CodecError::MissingInitialization),
        }
    }

    let strategy = params.compression.strategy;
    let count = store.sequences.len();
    let literals = external_literals.unwrap_or(&store.literals);
    let suspect_incompressible =
        count == 0 || literals.len() / count >= SUSPECT_UNCOMPRESSIBLE_LITERAL_RATIO;
    let skip_raw_copy = skip_raw_on_zero_seq && count == 0;
    let Some(literal_size) = literals::compress_literals_or_skip_raw(
        dst,
        literals,
        &previous.huffman,
        &mut next.huffman,
        strategy,
        literals_compression_is_disabled(params.options.literal_compression, &params.compression),
        suspect_incompressible,
        skip_raw_copy,
    )?
    else {
        return Ok(None);
    };
    let sequence_dst = &mut dst[literal_size..];
    if sequence_dst.len() < 4 {
        return Err(CodecError::DestinationTooSmall);
    }
    let mode_pos = if count < 128 {
        sequence_dst[0] = count as u8;
        1
    } else if count < LONG_SEQUENCE_COUNT_BASE {
        sequence_dst[0] = (count >> 8) as u8 + 0x80;
        sequence_dst[1] = count as u8;
        2
    } else {
        let extra = u16::try_from(count - LONG_SEQUENCE_COUNT_BASE)
            .map_err(|_| CodecError::WrongSourceSize)?;
        sequence_dst[0] = 0xFF;
        sequence_dst[1..3].copy_from_slice(&extra.to_le_bytes());
        3
    };
    if count == 0 {
        next.fse.clone_from(&previous.fse);
        return Ok(Some(literal_size + mode_pos));
    }
    let description_pos = mode_pos + 1;
    let stats = build_sequences_statistics(
        store,
        &previous.fse,
        &mut next.fse,
        &mut sequence_dst[description_pos..],
        strategy,
    )?;
    sequence_dst[mode_pos] = ((stats.literal_length_mode as u8) << 6)
        | ((stats.offset_mode as u8) << 4)
        | ((stats.match_length_mode as u8) << 2);
    let bitstream_pos = description_pos + stats.description_size;
    // The scalar bit writer can emit long offsets without splitting the field.
    debug_assert!(!stats.long_offsets || usize::BITS == 32);
    let bitstream_size = sequences::encode_sequences(
        &mut sequence_dst[bitstream_pos..],
        &store.sequences,
        (
            encoding_table(&next.fse.literal_length)?,
            &store.literal_length_codes,
        ),
        (encoding_table(&next.fse.offset)?, &store.offset_codes),
        (
            encoding_table(&next.fse.match_length)?,
            &store.match_length_codes,
        ),
    )?;
    // Decoders through 1.3.4 need four bytes when reading the final count header.
    if stats.last_count_size != 0 && stats.last_count_size + bitstream_size < 4 {
        return Ok(None);
    }
    Ok(Some(literal_size + bitstream_pos + bitstream_size))
}

fn entropy_compress_seq_store_with_ext_lit_buffer(
    dst: &mut [u8],
    external_literals: Option<&[u8]>,
    block_size: usize,
    store: &mut SequenceStore,
    previous: &CompressionEntropyTables,
    next: &mut CompressionEntropyTables,
    params: &ContextParameters,
) -> Result<Option<usize>> {
    let lit_len = external_literals.unwrap_or(&store.literals).len();
    let skip_raw_on_zero_seq = block_size <= dst.len() && lit_len >= block_size;
    let written = match entropy_compress_seq_store_body(
        dst,
        external_literals,
        store,
        previous,
        next,
        params,
        skip_raw_on_zero_seq,
    ) {
        Err(CodecError::DestinationTooSmall) if block_size <= dst.len() => return Ok(None),
        result => result?,
    };
    let max_compressed_size =
        block_size.saturating_sub(min_gain(block_size, params.compression.strategy));
    Ok(written.filter(|&size| size < max_compressed_size))
}

fn entropy_compress_seq_store(
    store: &mut SequenceStore,
    previous: &CompressionEntropyTables,
    next: &mut CompressionEntropyTables,
    params: &ContextParameters,
    dst: &mut [u8],
    block_size: usize,
) -> Result<Option<usize>> {
    entropy_compress_seq_store_with_ext_lit_buffer(
        dst, None, block_size, store, previous, next, params,
    )
}

fn select_block_compressor(
    strategy: Strategy,
    row_match_finder: ParameterSwitch,
    dictionary: DictionaryMode,
) -> Result<BlockCompressor> {
    use DictionaryMode::{Attached, DedicatedSearch, External, None};
    use Strategy::{BtLazy2, DoubleFast, Fast, Greedy, Lazy, Lazy2};

    let row = row_match_finder_used(strategy, row_match_finder);
    let compressor: BlockCompressor = match (strategy, dictionary, row) {
        (Fast, None, false) => fast::compress_block_fast,
        (Fast, External, false) => fast::compress_block_fast_ext_dict,
        (Fast, Attached, false) => fast::compress_block_fast_dict_match_state,
        (DoubleFast, None, false) => double_fast::compress_block_double_fast,
        (DoubleFast, External, false) => double_fast::compress_block_double_fast_ext_dict,
        (DoubleFast, Attached, false) => double_fast::compress_block_double_fast_dict_match_state,

        (Greedy, None, false) => lazy::compress_block_greedy,
        (Greedy, External, false) => lazy::compress_block_greedy_ext_dict,
        (Greedy, Attached, false) => lazy::compress_block_greedy_dict_match_state,
        (Greedy, DedicatedSearch, false) => lazy::compress_block_greedy_dedicated_dict_search,
        (Greedy, None, true) => lazy::compress_block_greedy_row,
        (Greedy, External, true) => lazy::compress_block_greedy_ext_dict_row,
        (Greedy, Attached, true) => lazy::compress_block_greedy_dict_match_state_row,
        (Greedy, DedicatedSearch, true) => lazy::compress_block_greedy_dedicated_dict_search_row,

        (Lazy, None, false) => lazy::compress_block_lazy,
        (Lazy, External, false) => lazy::compress_block_lazy_ext_dict,
        (Lazy, Attached, false) => lazy::compress_block_lazy_dict_match_state,
        (Lazy, DedicatedSearch, false) => lazy::compress_block_lazy_dedicated_dict_search,
        (Lazy, None, true) => lazy::compress_block_lazy_row,
        (Lazy, External, true) => lazy::compress_block_lazy_ext_dict_row,
        (Lazy, Attached, true) => lazy::compress_block_lazy_dict_match_state_row,
        (Lazy, DedicatedSearch, true) => lazy::compress_block_lazy_dedicated_dict_search_row,

        (Lazy2, None, false) => lazy::compress_block_lazy2,
        (Lazy2, External, false) => lazy::compress_block_lazy2_ext_dict,
        (Lazy2, Attached, false) => lazy::compress_block_lazy2_dict_match_state,
        (Lazy2, DedicatedSearch, false) => lazy::compress_block_lazy2_dedicated_dict_search,
        (Lazy2, None, true) => lazy::compress_block_lazy2_row,
        (Lazy2, External, true) => lazy::compress_block_lazy2_ext_dict_row,
        (Lazy2, Attached, true) => lazy::compress_block_lazy2_dict_match_state_row,
        (Lazy2, DedicatedSearch, true) => lazy::compress_block_lazy2_dedicated_dict_search_row,

        (BtLazy2, None, false) => lazy::compress_block_btlazy2,
        (BtLazy2, External, false) => lazy::compress_block_btlazy2_ext_dict,
        (BtLazy2, Attached, false) => lazy::compress_block_btlazy2_dict_match_state,
        _ => opt::select_block_compressor(strategy, dictionary)
            .ok_or(CodecError::UnsupportedParameterCombination)?,
    };
    Ok(compressor)
}

fn store_last_literals(store: &mut SequenceStore, tail: &[u8]) -> Result<()> {
    if tail.len() > store.max_literals.saturating_sub(store.literals.len()) {
        return Err(CodecError::WorkspaceTooSmall);
    }
    store.literals.try_reserve(tail.len())?;
    store.literals.extend_from_slice(tail);
    Ok(())
}

#[cfg(test)]
mod migrated_block_tests {
    use super::*;

    fn parameters(strategy: Strategy) -> CompressionParameters {
        CompressionParameters {
            window_log: 17,
            chain_log: 9,
            hash_log: 9,
            search_log: 5,
            min_match: 3,
            target_length: 0,
            strategy,
        }
    }

    fn fixed_encoder() -> Encoder {
        Encoder::new_with_fixed_workspace(Box::new([]), vec![0; 1 << 20].into_boxed_slice(), 0)
            .unwrap()
    }

    #[test]
    fn sequence_store_skips_tiny_blocks_and_exports_replayable_matches() -> Result<()> {
        let mut encoder = fixed_encoder();
        let start = WINDOW_START_INDEX;
        assert_eq!(
            encoder.build_seq_store(b"a", start),
            Err(CodecError::WrongStage)
        );
        let params = parameters(Strategy::Fast);
        encoder.applied_parameters = Some(ContextParameters::from_compression(params));
        let input = b"abcde".repeat(32);
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        reset_match_state(
            state,
            &mut encoder.workspace,
            &params,
            ParameterSwitch::Disable,
            CompressionResetPolicy::MakeClean,
            IndexResetPolicy::Reset,
            ResetTarget::Context,
        )?;
        state.window.update(&input, true, None)?;
        assert_eq!(
            encoder.build_seq_store(&input[..1], start)?,
            BuildSeqStore::NoCompress
        );
        encoder.sequence_store.max_sequences = sequence_bound(input.len());
        encoder.sequence_store.max_literals = input.len();
        assert_eq!(
            encoder.build_seq_store(&input, start)?,
            BuildSeqStore::Compress
        );
        let store = &encoder.sequence_store;
        let mut collector = SequenceCollector {
            sequences: Vec::new(),
            max_sequences: store.sequences.len(),
        };
        assert_eq!(
            copy_block_sequences(&mut collector, store, INITIAL_REPEAT_OFFSETS),
            Err(CodecError::DestinationTooSmall)
        );
        assert!(collector.sequences.is_empty());
        collector.max_sequences += 1;
        copy_block_sequences(&mut collector, store, INITIAL_REPEAT_OFFSETS)?;
        let (delimiter, matches) = collector.sequences.split_last().unwrap();
        assert!(!matches.is_empty());
        assert_eq!((delimiter.offset, delimiter.match_length), (0, 0));
        let mut output = Vec::new();
        let mut literals = store.literals.as_slice();
        for sequence in matches {
            let (prefix, rest) = literals.split_at(sequence.literal_length as usize);
            output.extend_from_slice(prefix);
            literals = rest;
            for _ in 0..sequence.match_length {
                output.push(output[output.len() - sequence.offset as usize]);
            }
        }
        assert_eq!(literals.len(), delimiter.literal_length as usize);
        output.extend_from_slice(literals);
        assert_eq!(output, input);
        Ok(())
    }

    #[test]
    fn sequence_export_resolves_repeats_and_restores_long_lengths() -> Result<()> {
        let mut store = SequenceStore {
            max_sequences: 2,
            max_literals: 12,
            ..SequenceStore::default()
        };
        store.store_seq(b"abcdefgh", offset_to_offbase(8), 4)?;
        store.store_seq(b"", REPCODE1_TO_OFFBASE, 65_540)?;
        store_last_literals(&mut store, b"tail")?;
        let mut collector = SequenceCollector {
            sequences: Vec::new(),
            max_sequences: 3,
        };
        copy_block_sequences(&mut collector, &store, [4, 3, 2])?;
        assert_eq!(
            collector.sequences,
            [
                Sequence {
                    offset: 8,
                    literal_length: 8,
                    match_length: 4,
                    repeat: None,
                },
                Sequence {
                    offset: 4,
                    literal_length: 0,
                    match_length: 65_540,
                    repeat: Some(crate::RepeatCode::One),
                },
                Sequence {
                    literal_length: 4,
                    ..Sequence::default()
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn rle_detection_and_block_headers_distinguish_regenerated_size_from_payload() {
        assert!(!is_rle(b""));
        assert!(is_rle(b"x"));
        let mut bytes = [b'x'; 65];
        assert!(is_rle(&bytes));
        bytes[64] = b'y';
        assert!(!is_rle(&bytes));
        let mut store = SequenceStore {
            sequences: vec![
                SequenceDef {
                    offset_base: 1,
                    literal_length: 0,
                    match_length_base: 0
                };
                3
            ],
            literals: vec![b'x'; 9],
            ..SequenceStore::default()
        };
        assert!(maybe_rle(&store));
        store.literals.push(b'x');
        assert!(!maybe_rle(&store));
        store.literals.pop();
        store.sequences.push(store.sequences[0]);
        assert!(!maybe_rle(&store));

        let mut dst = [0xaa; 4];
        assert_eq!(write_block_header(&mut dst, 1, 257, true), Ok(()));
        assert_eq!(dst, [0x0b, 0x08, 0, 0xaa]);
        assert_eq!(write_block_header(&mut dst, 33, 257, false), Ok(()));
        assert_eq!(dst, [0x0c, 0x01, 0, 0xaa]);
        assert_eq!(
            write_block_header(&mut dst[..2], 1, 257, true),
            Err(CodecError::DestinationTooSmall)
        );
    }

    #[test]
    fn literal_statistics_choose_raw_rle_new_and_reused_entropy() -> Result<()> {
        let empty = CompressionEntropyTables::default().huffman;
        let mut next = empty.clone();
        for (size, disabled, mode) in [
            (63, false, SymbolEncoding::Basic),
            (64, false, SymbolEncoding::Rle),
            (64, true, SymbolEncoding::Basic),
        ] {
            let stats = build_block_entropy_stats_literals(
                &vec![b'x'; size],
                &empty,
                &mut next,
                disabled,
                false,
            )?;
            assert_eq!(stats.mode, mode);
            assert_eq!(stats.description_len, 0);
        }
        let spread = std::array::from_fn::<_, 256, _>(|index| index as u8);
        let stats = build_block_entropy_stats_literals(&spread, &empty, &mut next, false, false)?;
        assert_eq!(stats.mode, SymbolEncoding::Basic);
        let skewed = [0, 0, 0, 1].repeat(48);
        let stats = build_block_entropy_stats_literals(&skewed, &empty, &mut next, false, false)?;
        assert_eq!(stats.mode, SymbolEncoding::Compressed);
        assert!(stats.description_len > 0);
        let RepeatTable::Check(table) = &next.table else {
            panic!("new Huffman table was not installed");
        };
        let previous = HuffmanEncodingTables {
            table: RepeatTable::Valid(table.clone()),
        };
        let stats =
            build_block_entropy_stats_literals(&skewed, &previous, &mut next, false, false)?;
        assert_eq!(stats.mode, SymbolEncoding::Repeat);
        assert_eq!(stats.description_len, 0);
        for (size, mode) in [(6, SymbolEncoding::Basic), (7, SymbolEncoding::Rle)] {
            let stats = build_block_entropy_stats_literals(
                &[0; 7][..size],
                &previous,
                &mut next,
                false,
                false,
            )?;
            assert_eq!(stats.mode, mode);
        }
        assert!(matches!(next.table, RepeatTable::Valid(_)));
        Ok(())
    }

    #[test]
    fn committing_a_block_updates_repeat_offsets_and_entropy_together() {
        let mut encoder = fixed_encoder();
        let block = encoder.block_state.as_mut().unwrap();
        block.candidate.repeat_offsets = [8, 4, 2];
        let tables = &mut block.candidate.entropy.fse;
        tables.literal_length = FseEncodingTable::Check(fse::EncodeTable::rle(2));
        tables.offset = FseEncodingTable::Valid(fse::EncodeTable::rle(3));
        tables.match_length = FseEncodingTable::Valid(fse::EncodeTable::rle(4));
        confirm_repcodes_and_entropy_tables(block);
        assert_eq!(block.previous.repeat_offsets, [8, 4, 2]);
        assert!(matches!(
            block.previous.entropy.fse.offset,
            FseEncodingTable::Valid(_)
        ));
        assert_eq!(block.candidate.repeat_offsets, INITIAL_REPEAT_OFFSETS);
        assert!(matches!(
            block.candidate.entropy.fse.offset,
            FseEncodingTable::Empty
        ));

        let tables = &mut block.previous.entropy.fse;
        let stats = build_dummy_sequences_statistics(tables);
        assert_eq!(stats.literal_length_mode, SymbolEncoding::Basic);
        assert_eq!(stats.offset_mode, SymbolEncoding::Basic);
        assert_eq!(stats.match_length_mode, SymbolEncoding::Basic);
        assert_eq!((stats.description_size, stats.last_count_size), (0, 0));
        assert!(!stats.long_offsets);
        assert!(matches!(tables.literal_length, FseEncodingTable::Empty));
        assert!(matches!(tables.offset, FseEncodingTable::Empty));
        assert!(matches!(tables.match_length, FseEncodingTable::Empty));
    }

    #[test]
    fn block_compression_avoids_rle_until_after_the_first_block() -> Result<()> {
        let mut encoder = fixed_encoder();
        let params = parameters(Strategy::Fast);
        encoder.applied_parameters = Some(ContextParameters::from_compression(params));
        encoder.sequence_store.max_sequences = 128;
        encoder.sequence_store.max_literals = 128;
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        reset_match_state(
            state,
            &mut encoder.workspace,
            &params,
            ParameterSwitch::Disable,
            CompressionResetPolicy::MakeClean,
            IndexResetPolicy::Reset,
            ResetTarget::Context,
        )?;
        let input = [b'x'; 256];
        state.window.update(&input, true, None)?;

        let mut dst = [0; 256];
        let first =
            encoder.compress_block_internal(&mut dst, &input[..128], WINDOW_START_INDEX, true)?;
        assert!(first.is_some_and(|size| size > 1));
        encoder.first_block = false;
        assert_eq!(
            encoder.compress_block_internal(
                &mut dst,
                &input[128..],
                WINDOW_START_INDEX + 128,
                true
            )?,
            Some(1)
        );
        assert_eq!(dst[0], b'x');
        Ok(())
    }

    #[test]
    fn entropy_estimation_splits_distinct_offset_distributions() -> Result<()> {
        use crate::wire::BlockType;

        let mut encoder = fixed_encoder();
        let params = ContextParameters::from_compression(parameters(Strategy::Lazy));
        encoder.applied_parameters = Some(params);
        encoder.sequence_store = SequenceStore {
            max_sequences: 320,
            max_literals: 1027,
            ..SequenceStore::default()
        };
        let store = &mut encoder.sequence_store;
        for i in 0..320 {
            let literals: &[u8] = if i == 0 { &[b'x'; 1024] } else { &[] };
            let offset = if i < 160 { 1 } else { 1024 };
            store.store_seq(literals, offset_to_offbase(offset), 32)?;
        }
        store_last_literals(store, b"end")?;
        let mut src = vec![b'x'; 1024 + 320 * 32];
        src.extend_from_slice(b"end");
        let mut dst = vec![0; src.len() + 2 * BLOCK_HEADER_SIZE];
        let written = encoder.compress_block_split_block_internal(&mut dst, &src, true)?;
        let first = crate::decode::block::block_header(&dst[..written])?;
        assert_eq!(first.block_type, BlockType::Compressed);
        assert!(!first.last);
        let next = BLOCK_HEADER_SIZE + first.size as usize;
        let second = crate::decode::block::block_header(&dst[next..written])?;
        assert_eq!(second.block_type, BlockType::Compressed);
        assert!(second.last);
        assert_eq!(written, next + BLOCK_HEADER_SIZE + second.size as usize);
        assert_eq!(
            encoder
                .block_state
                .as_ref()
                .unwrap()
                .previous
                .repeat_offsets,
            [1024; 3]
        );
        Ok(())
    }

    #[test]
    fn block_entropy_metadata_repeats_a_usable_huffman_tree() -> Result<()> {
        let mut store = SequenceStore {
            literals: [0, 0, 0, 1, 2].repeat(30),
            ..SequenceStore::default()
        };
        let params = ContextParameters::from_compression(parameters(Strategy::Greedy));
        let mut previous = CompressionEntropyTables::default();
        let mut next = CompressionEntropyTables::default();
        let build: BuildBlockEntropyStats = build_block_entropy_stats;
        let metadata = build(&mut store, &previous, &mut next, &params, &mut [])?;
        assert_eq!(metadata.huffman.mode, SymbolEncoding::Compressed);
        assert!(metadata.huffman.description_len > 0);
        assert_eq!(metadata.fse.literal_length_mode, SymbolEncoding::Basic);
        std::mem::swap(&mut previous, &mut next);
        let metadata = build(&mut store, &previous, &mut next, &params, &mut [])?;
        assert_eq!(metadata.huffman.mode, SymbolEncoding::Repeat);
        assert_eq!(metadata.huffman.description_len, 0);
        Ok(())
    }

    #[test]
    fn block_entropy_stats_refresh_the_callers_sequence_codes() -> Result<()> {
        let mut store = SequenceStore {
            max_sequences: 2,
            max_literals: 20,
            literal_length_codes: vec![0; 3],
            offset_codes: vec![0; 3],
            match_length_codes: vec![0; 3],
            ..SequenceStore::default()
        };
        store.store_seq(&[b'x'; 16], offset_to_offbase(13), 35)?;
        store.store_seq(&[b'y'; 4], offset_to_offbase(1), 7)?;
        let params = ContextParameters::from_compression(parameters(Strategy::Greedy));
        let previous = CompressionEntropyTables::default();
        let mut next = CompressionEntropyTables::default();

        build_block_entropy_stats(&mut store, &previous, &mut next, &params, &mut [])?;
        assert_eq!(store.literal_length_codes, [16, 4]);
        assert_eq!(store.offset_codes, [4, 2]);
        assert_eq!(store.match_length_codes, [32, 4]);

        reset_seq_store(&mut store);
        build_block_entropy_stats(&mut store, &previous, &mut next, &params, &mut [])?;
        assert!(store.literal_length_codes.is_empty());
        assert!(store.offset_codes.is_empty());
        assert!(store.match_length_codes.is_empty());
        Ok(())
    }

    #[test]
    fn partition_repcode_repair_uses_the_full_literal_length() -> Result<()> {
        let mut store = SequenceStore {
            max_sequences: 2,
            ..SequenceStore::default()
        };
        store.store_seq_only(1 << 16, REPCODE1_TO_OFFBASE, 4)?;
        store.store_seq_only(0, REPCODE2_TO_OFFBASE, 4)?;
        let mut decoder = [1, 5, 8];
        let mut compressor = [16, 8, 4];

        seq_store_resolve_off_codes(&mut store, &mut decoder, &mut compressor);

        assert_eq!(store.sequences[0].offset_base, offset_to_offbase(16));
        assert_eq!(store.sequences[1].offset_base, offset_to_offbase(4));
        assert_eq!(decoder, [4, 16, 1]);
        assert_eq!(compressor, [4, 16, 8]);
        Ok(())
    }

    #[test]
    fn index_reset_thresholds_allow_the_last_in_range_index_and_dictionary_size() {
        let mut window = Window {
            next_index: u64::from(CURRENT_MAX) - (16 << 20),
            ..Window::default()
        };
        assert!(!index_too_close_to_max(&window));
        window.next_index += 1;
        assert!(index_too_close_to_max(&window));

        let largest_single_chunk = (u32::MAX - CURRENT_MAX) as usize;
        assert!(!dict_too_big(largest_single_chunk));
        assert!(dict_too_big(largest_single_chunk + 1));
    }

    #[test]
    fn invalidating_repeat_offsets_only_clears_the_previous_block() {
        let mut encoder = fixed_encoder();
        let block = encoder.block_state.as_mut().unwrap();
        block.previous.repeat_offsets = [9, 5, 2];
        block.candidate.repeat_offsets = [7, 3, 1];

        encoder.invalidate_rep_codes().unwrap();
        let block = encoder.block_state.as_ref().unwrap();
        assert_eq!(block.previous.repeat_offsets, [0; 3]);
        assert_eq!(block.candidate.repeat_offsets, [7, 3, 1]);

        encoder.block_state = None;
        assert_eq!(encoder.invalidate_rep_codes(), Err(CodecError::WrongStage));
    }

    #[test]
    fn match_reset_keeps_context_rows_but_reinitializes_prepared_dictionary_rows() {
        use CompressionResetPolicy::MakeClean;
        use ParameterSwitch::Enable;

        let mut encoder = fixed_encoder();
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        let workspace = &mut encoder.workspace;
        let params = parameters(Strategy::Greedy);
        reset_match_state(
            state,
            workspace,
            &params,
            Enable,
            MakeClean,
            IndexResetPolicy::Reset,
            ResetTarget::Context,
        )
        .unwrap();
        state.window.update(b"old input", true, None).unwrap();
        state.hash_table[0] = WINDOW_START_INDEX;
        state.tags[0] = 91;
        let salt = state.hash_salt;
        assert!(state.chain_table.is_empty());
        assert!(!state.hash_table3.is_empty());

        workspace.clear();
        reset_match_state(
            state,
            workspace,
            &params,
            Enable,
            MakeClean,
            IndexResetPolicy::Continue,
            ResetTarget::Context,
        )
        .unwrap();
        assert_eq!(u64::from(state.window.low_limit), state.window.next_index);
        assert!(state.window.prefix.is_empty());
        assert_eq!(state.hash_table[0], WINDOW_START_INDEX);
        assert_eq!(state.tags[0], 91);
        assert_ne!(state.hash_salt, salt);

        workspace.clear();
        state.dedicated_dictionary_search = true;
        reset_match_state(
            state,
            workspace,
            &params,
            Enable,
            MakeClean,
            IndexResetPolicy::Reset,
            ResetTarget::PreparedDictionary,
        )
        .unwrap();
        assert!(state.window.is_empty());
        assert_eq!(state.hash_table[0], 0);
        assert_eq!(state.tags[0], 0);
        assert_eq!(state.hash_salt, 0);
        assert!(!state.chain_table.is_empty());
        assert!(state.hash_table3.is_empty());
    }

    #[test]
    fn dictionary_attachment_uses_its_strategy_and_dedicated_search_takes_precedence() {
        let mut encoder = fixed_encoder();
        let dictionary = &mut encoder.block_state.as_mut().unwrap().match_state;
        dictionary.parameters = parameters(Strategy::Fast);
        let mut params = ContextParameters::from_compression(parameters(Strategy::Greedy));
        assert!(should_attach_dict(dictionary, &params, Some(8192)));
        assert!(!should_attach_dict(dictionary, &params, Some(8193)));
        assert!(should_attach_dict(dictionary, &params, None));

        params.tuning.dictionary_attachment = DictionaryAttachPolicy::Attach;
        assert!(should_attach_dict(dictionary, &params, Some(8193)));
        params.tuning.force_window = true;
        assert!(!should_attach_dict(dictionary, &params, None));
        params.tuning.dictionary_attachment = DictionaryAttachPolicy::Copy;
        dictionary.dedicated_dictionary_search = true;
        assert!(should_attach_dict(dictionary, &params, Some(8193)));

        let tagged = [0, (42 << SHORT_CACHE_TAG_BITS) | 13];
        let mut copied = [0; 2];
        copy_cdict_table_into_cctx(&mut copied, &tagged, &dictionary.parameters);
        assert_eq!(copied, [0, 42]);
        copy_cdict_table_into_cctx(&mut copied, &tagged, &params.compression);
        assert_eq!(copied, tagged);
    }

    #[test]
    fn index_reduction_preserves_the_unsorted_marker_only_in_the_tree() {
        let mut encoder = fixed_encoder();
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        let params = ContextParameters::from_compression(parameters(Strategy::BtLazy2));
        reset_match_state(
            state,
            &mut encoder.workspace,
            &params.compression,
            params.options.row_match_finder,
            CompressionResetPolicy::MakeClean,
            IndexResetPolicy::Reset,
            ResetTarget::Context,
        )
        .unwrap();
        for table in [
            &mut state.hash_table,
            &mut state.chain_table,
            &mut state.hash_table3,
        ] {
            table[..4].copy_from_slice(&[DUBT_UNSORTED_MARK, 7, 8, 24]);
        }
        reduce_index(state, &params, 6);
        assert_eq!(state.hash_table[..4], [0, 0, 2, 18]);
        assert_eq!(state.hash_table3[..4], [0, 0, 2, 18]);
        assert_eq!(state.chain_table[..4], [DUBT_UNSORTED_MARK, 0, 2, 18]);
    }

    #[test]
    fn match_dispatch_and_entropy_encode_a_long_match_with_a_predefined_table() {
        use crate::bitstream::ReverseBitReader;

        let mut encoder = fixed_encoder();
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        let mut params = ContextParameters::from_compression(parameters(Strategy::Fast));
        params.options.literal_compression = ParameterSwitch::Disable;
        let row = params.options.row_match_finder;
        let source = b"abcdefghij".repeat(7_000);
        let mut store = SequenceStore {
            max_sequences: source.len() / 3,
            max_literals: source.len(),
            ..SequenceStore::default()
        };
        reset_match_state(
            state,
            &mut encoder.workspace,
            &params.compression,
            row,
            CompressionResetPolicy::MakeClean,
            IndexResetPolicy::Reset,
            ResetTarget::Context,
        )
        .unwrap();
        state.window.update(&source, true, None).unwrap();
        let compress = select_block_compressor(Strategy::Fast, row, state.dict_mode()).unwrap();
        let mut reps = INITIAL_REPEAT_OFFSETS;
        let last = compress(state, &mut store, &mut reps, &source).unwrap();
        store_last_literals(&mut store, &source[source.len() - last..]).unwrap();
        assert_eq!(store.long_length, LongLength::Match(0));
        assert_eq!(store.sequences.len(), 1);
        assert_eq!(store.literals, b"abcdefghij");

        let mut dst = [0; 512];
        let written = entropy_compress_seq_store(
            &mut store,
            &CompressionEntropyTables::default(),
            &mut CompressionEntropyTables::default(),
            &params,
            &mut dst,
            source.len(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(&dst[..13], b"\x50abcdefghij\x01\x00");

        let ll =
            fse::DecodeTable::from_counts(&SequenceAlphabet::LiteralLength.predefined()).unwrap();
        let of = fse::DecodeTable::from_counts(&SequenceAlphabet::Offset.predefined()).unwrap();
        let ml =
            fse::DecodeTable::from_counts(&SequenceAlphabet::MatchLength.predefined()).unwrap();
        let mut bits = ReverseBitReader::new(&dst[13..written]).unwrap();
        let ll_symbol = ll.start(&mut bits).unwrap().symbol();
        let of_symbol = of.start(&mut bits).unwrap().symbol();
        let ml_symbol = ml.start(&mut bits).unwrap().symbol();
        let distance = (1 << of_symbol) + bits.read_bits(of_symbol).unwrap() - 3;
        let (ml_base, ml_bits) =
            crate::decode::sequence_value(SequenceAlphabet::MatchLength, ml_symbol).unwrap();
        let matched = u64::from(ml_base) + bits.read_bits(ml_bits).unwrap();
        assert_eq!(ll_symbol, 10);
        assert_eq!(distance, 10);
        assert_eq!(matched, 69_990);
        assert_eq!(bits.remaining_bits(), 0);
    }

    #[test]
    fn external_literal_buffer_keeps_repeat_tables_and_reports_capacity_correctly() {
        let params = ContextParameters::from_compression(parameters(Strategy::Fast));
        let mut previous = CompressionEntropyTables::default();
        previous.fse.offset = FseEncodingTable::Valid(fse::EncodeTable::rle(2));
        let mut next = CompressionEntropyTables::default();
        let mut store = SequenceStore {
            literals: b"ignored".to_vec(),
            ..SequenceStore::default()
        };
        let mut dst = [0; 9];
        let written = entropy_compress_seq_store_internal(
            &mut dst,
            Some(b"test"),
            &mut store,
            &previous,
            &mut next,
            &params,
        )
        .unwrap()
        .unwrap();
        assert_eq!(&dst[..written], b"\x20test\x00");
        assert!(matches!(next.fse.offset, FseEncodingTable::Valid(_)));
        for (block_size, expected) in [(5, Ok(None)), (6, Err(CodecError::DestinationTooSmall))] {
            assert_eq!(
                entropy_compress_seq_store_with_ext_lit_buffer(
                    &mut dst[..5],
                    Some(b"test"),
                    block_size,
                    &mut store,
                    &previous,
                    &mut next,
                    &params,
                ),
                expected
            );
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct SequencePosition {
    index: u32,
    position_in_sequence: u32,
    position_in_source: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct BlockSummary {
    num_sequences: usize,
    block_size: usize,
    literal_size: usize,
}

impl Encoder {
    fn has_ext_seq_prod(&self) -> bool {
        self.requested_producer.is_some()
    }

    fn in_buffer_for_end_flush(&self) -> Option<StableInputCursor> {
        let params = self.applied_parameters.as_ref()?;
        if params.tuning.input_buffer_mode != BufferMode::Stable {
            return None;
        }
        self.expected_input.clone()
    }

    fn store_transferred_sequence(
        &mut self,
        position: &mut SequencePosition,
        length: SequenceLength,
        offset_base: u32,
        src: &[u8],
        start: usize,
        frame_has_sequence_producer: bool,
    ) -> Result<usize> {
        let invalid = CodecError::InvalidExternalSequences;
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        let literal_end = start
            .checked_add(length.literal_length as usize)
            .ok_or(invalid)?;
        let end = literal_end
            .checked_add(length.match_length as usize)
            .ok_or(invalid)?;
        if params.options.validate_sequences {
            let dictionary_size = if self.prepared_dictionary.is_some() {
                self.dictionary_content_size
            } else if let Some(dictionary) = self.local_prepared_dictionary() {
                dictionary.content_size
            } else {
                self.prefix_dictionary
                    .as_ref()
                    .map_or(0, |prefix| prefix.bytes.len())
            };
            position.position_in_source = position
                .position_in_source
                .checked_add(end - start)
                .ok_or(invalid)?;
            validate_sequence(
                offset_base,
                length.match_length,
                params.compression.min_match,
                position.position_in_source,
                params.compression.window_log,
                dictionary_size,
                frame_has_sequence_producer,
            )?;
        }
        let store = &mut self.sequence_store;
        if store.sequences.len() >= store.max_sequences
            || length.match_length < MIN_MATCH
            || end > src.len()
        {
            return Err(invalid);
        }
        store.store_seq(
            &src[start..literal_end],
            offset_base,
            length.match_length as usize,
        )?;
        Ok(end)
    }

    fn transfer_sequences_with_block_delimiter(
        &mut self,
        position: &mut SequencePosition,
        sequences: &[Sequence],
        src: &[u8],
        external_rep_search: ParameterSwitch,
        frame_has_sequence_producer: bool,
    ) -> Result<usize> {
        let invalid = CodecError::InvalidExternalSequences;
        let start = position.index as usize;
        let mut index = start;
        let mut consumed = 0;
        let mut reps = self
            .block_state
            .as_ref()
            .ok_or(CodecError::WrongStage)?
            .previous
            .repeat_offsets;
        let resolve_repcodes = external_rep_search != ParameterSwitch::Disable;

        let delimiter = loop {
            let seq = sequences.get(index).ok_or(invalid)?;
            if seq.offset == 0 && seq.match_length == 0 {
                break seq;
            }
            let ll0 = seq.literal_length == 0;
            let offset_base =
                external_sequence_off_base(seq.offset, resolve_repcodes.then_some(&reps), ll0)?;
            if resolve_repcodes {
                update_rep(&mut reps, offset_base, ll0);
            }
            let length = SequenceLength {
                literal_length: seq.literal_length,
                match_length: seq.match_length,
            };
            consumed = self.store_transferred_sequence(
                position,
                length,
                offset_base,
                src,
                consumed,
                frame_has_sequence_producer,
            )?;
            index += 1;
        };
        if !resolve_repcodes {
            update_explicit_sequence_repcodes(&mut reps, &sequences[start..index]);
        }
        self.block_state
            .as_mut()
            .ok_or(CodecError::WrongStage)?
            .candidate
            .repeat_offsets = reps;

        let tail_len = delimiter.literal_length as usize;
        let end = consumed.checked_add(tail_len).ok_or(invalid)?;
        if tail_len != 0 {
            store_last_literals(
                &mut self.sequence_store,
                src.get(consumed..end).ok_or(invalid)?,
            )?;
            position.position_in_source = position
                .position_in_source
                .checked_add(tail_len)
                .ok_or(invalid)?;
        }
        if end != src.len() {
            return Err(invalid);
        }
        position.index = u32::try_from(index + 1).map_err(|_| invalid)?;
        Ok(end)
    }

    fn transfer_sequences_no_delimiter(
        &mut self,
        position: &mut SequencePosition,
        sequences: &[Sequence],
        src: &[u8],
        _external_rep_search: ParameterSwitch,
        frame_has_sequence_producer: bool,
    ) -> Result<usize> {
        let invalid = CodecError::InvalidExternalSequences;
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        let min_match = params.compression.min_match as usize;
        let mut reps = self
            .block_state
            .as_ref()
            .ok_or(CodecError::WrongStage)?
            .previous
            .repeat_offsets;
        let mut index = position.index as usize;
        let mut within = position.position_in_sequence as usize;
        // The sequence cursor wraps independently of the bounds of the source slice.
        let mut end_in_sequence =
            position.position_in_sequence.wrapping_add(src.len() as u32) as usize;
        let mut consumed = 0;
        let mut block_end = src.len();

        while end_in_sequence != 0 && consumed < block_end {
            let Some(sequence) = sequences.get(index) else {
                break;
            };
            let literal_end = sequence.literal_length as usize;
            let full_match_length = sequence.match_length as usize;
            let sequence_end = literal_end.checked_add(full_match_length).ok_or(invalid)?;
            let remaining = sequence_end.checked_sub(within).ok_or(invalid)?;
            let literal_length = literal_end.saturating_sub(within);

            let (match_length, partial) = if end_in_sequence >= sequence_end {
                end_in_sequence -= sequence_end;
                (remaining - literal_length, false)
            } else if end_in_sequence <= literal_end {
                break;
            } else {
                let first = (block_end - consumed)
                    .checked_sub(literal_length)
                    .ok_or(invalid)?;
                if full_match_length <= src.len() || first < min_match {
                    // Finish on literals; the next block can encode this match whole.
                    block_end = block_end
                        .checked_sub(end_in_sequence - literal_end)
                        .ok_or(invalid)?;
                    end_in_sequence = literal_end;
                    break;
                }
                let adjustment = min_match.saturating_sub(sequence_end - end_in_sequence);
                block_end = block_end.checked_sub(adjustment).ok_or(invalid)?;
                end_in_sequence = end_in_sequence.checked_sub(adjustment).ok_or(invalid)?;
                (first.checked_sub(adjustment).ok_or(invalid)?, true)
            };

            let ll0 = literal_length == 0;
            let offset_base = external_sequence_off_base(sequence.offset, Some(&reps), ll0)?;
            update_rep(&mut reps, offset_base, ll0);
            let length = SequenceLength {
                literal_length: literal_length as u32,
                match_length: match_length as u32,
            };
            consumed = self.store_transferred_sequence(
                position,
                length,
                offset_base,
                src,
                consumed,
                frame_has_sequence_producer,
            )?;
            if partial {
                break;
            }
            index += 1;
            within = 0;
        }

        position.index = u32::try_from(index).map_err(|_| invalid)?;
        position.position_in_sequence = end_in_sequence as u32;
        self.block_state
            .as_mut()
            .ok_or(CodecError::WrongStage)?
            .candidate
            .repeat_offsets = reps;
        let tail = src.get(consumed..block_end).ok_or(invalid)?;
        if !tail.is_empty() {
            store_last_literals(&mut self.sequence_store, tail)?;
            position.position_in_source = position
                .position_in_source
                .checked_add(tail.len())
                .ok_or(invalid)?;
        }
        Ok(block_end)
    }

    fn convert_block_sequences(
        &mut self,
        sequences: &[Sequence],
        resolve_repcodes: bool,
    ) -> Result<()> {
        let invalid = CodecError::InvalidExternalSequences;
        let store = &mut self.sequence_store;
        if sequences.len() >= store.max_sequences {
            return Err(invalid);
        }
        let (delimiter, matches) = sequences.split_last().ok_or(invalid)?;
        if delimiter.offset != 0 || delimiter.match_length != 0 {
            return Err(invalid);
        }
        let block = self.block_state.as_mut().ok_or(CodecError::WrongStage)?;
        let mut reps = block.previous.repeat_offsets;

        if resolve_repcodes {
            for sequence in matches {
                let ll0 = sequence.literal_length == 0;
                let offset_base = external_sequence_off_base(sequence.offset, Some(&reps), ll0)?;
                store.store_seq_only(
                    sequence.literal_length as usize,
                    offset_base,
                    sequence.match_length as usize,
                )?;
                update_rep(&mut reps, offset_base, ll0);
            }
        } else {
            convert_sequences_no_repcodes(store, matches)?;
            update_explicit_sequence_repcodes(&mut reps, matches);
        }
        block.candidate.repeat_offsets = reps;
        Ok(())
    }
}

fn external_sequence_off_base(
    raw_offset: u32,
    repeats: Option<&Repcodes>,
    ll0: bool,
) -> Result<u32> {
    if raw_offset == 0 || raw_offset > u32::MAX - REPEAT_OFFSET_COUNT as u32 {
        return Err(CodecError::InvalidExternalSequences);
    }
    Ok(match repeats {
        Some(repeats) => finalize_off_base(raw_offset, repeats, ll0),
        None => offset_to_offbase(raw_offset),
    })
}

fn update_explicit_sequence_repcodes(repeats: &mut Repcodes, sequences: &[Sequence]) {
    repeats.rotate_right(sequences.len().min(REPEAT_OFFSET_COUNT));
    for (repeat, sequence) in repeats.iter_mut().zip(sequences.iter().rev()) {
        *repeat = sequence.offset;
    }
}

// The producer flag belongs to the applied frame, not the current registration.
type SequenceCopier = fn(
    &mut Encoder,
    &mut SequencePosition,
    &[Sequence],
    &[u8],
    ParameterSwitch,
    bool,
) -> Result<usize>;

fn select_sequence_copier(mode: BlockDelimiters) -> SequenceCopier {
    match mode {
        BlockDelimiters::Implicit => Encoder::transfer_sequences_no_delimiter,
        BlockDelimiters::Explicit => Encoder::transfer_sequences_with_block_delimiter,
    }
}

fn block_size_explicit_delimiter(
    sequences: &[Sequence],
    position: SequencePosition,
) -> Result<usize> {
    let invalid = CodecError::InvalidExternalSequences;
    let mut size = 0usize;
    for sequence in sequences.get(position.index as usize..).ok_or(invalid)? {
        size = size
            .checked_add(sequence.literal_length as usize)
            .and_then(|size| size.checked_add(sequence.match_length as usize))
            .ok_or(invalid)?;
        if sequence.offset == 0 {
            if sequence.match_length != 0 {
                return Err(invalid);
            }
            return Ok(size);
        }
    }
    Err(invalid)
}

fn determine_block_size(
    mode: BlockDelimiters,
    max_block_size: usize,
    remaining: usize,
    sequences: &[Sequence],
    position: SequencePosition,
) -> Result<usize> {
    let limit = max_block_size.min(remaining);
    match mode {
        BlockDelimiters::Implicit => Ok(limit),
        BlockDelimiters::Explicit => {
            let size = block_size_explicit_delimiter(sequences, position)?;
            if size > limit {
                return Err(CodecError::InvalidExternalSequences);
            }
            Ok(size)
        }
    }
}

fn convert_sequences_no_repcodes(store: &mut SequenceStore, sequences: &[Sequence]) -> Result<()> {
    store.sequences.clear();
    store.long_length = LongLength::None;
    for sequence in sequences {
        let offset_base = external_sequence_off_base(sequence.offset, None, false)?;
        store.store_seq_only(
            sequence.literal_length as usize,
            offset_base,
            sequence.match_length as usize,
        )?;
    }
    Ok(())
}

fn get_1_block_summary(sequences: &[Sequence]) -> Result<BlockSummary> {
    let invalid = CodecError::InvalidExternalSequences;
    let mut literal_size = 0usize;
    let mut match_size = 0usize;
    for (index, sequence) in sequences.iter().enumerate() {
        literal_size = literal_size
            .checked_add(sequence.literal_length as usize)
            .ok_or(invalid)?;
        match_size = match_size
            .checked_add(sequence.match_length as usize)
            .ok_or(invalid)?;
        if sequence.match_length == 0 {
            if sequence.offset != 0 {
                return Err(invalid);
            }
            return Ok(BlockSummary {
                num_sequences: index + 1,
                block_size: literal_size.checked_add(match_size).ok_or(invalid)?,
                literal_size,
            });
        }
    }
    Err(invalid)
}

#[cfg(test)]
mod compression_internal_tests {
    use super::*;

    fn external_sequence_encoder() -> Encoder {
        let alignment = size_of::<usize>();
        let capacity = size_of::<Encoder>().next_multiple_of(alignment)
            + 2 * size_of::<CompressedBlockState>().next_multiple_of(alignment)
            + TMP_WORKSPACE_SIZE.next_multiple_of(alignment);
        let mut encoder = Encoder::new_with_fixed_workspace(
            Box::new([]),
            vec![0; capacity].into_boxed_slice(),
            0,
        )
        .unwrap();
        let mut params =
            ContextParameters::from_compression(compression_parameters_for_level(3, None, 0));
        params.options.validate_sequences = true;
        params.compression.min_match = 3;
        encoder.applied_parameters = Some(params);
        encoder.sequence_store.max_sequences = 8;
        encoder.sequence_store.max_literals = MAX_BLOCK_SIZE;
        encoder
    }

    fn external_sequence(offset: u32, literal_length: u32, match_length: u32) -> Sequence {
        Sequence {
            offset,
            literal_length,
            match_length,
            repeat: None,
        }
    }

    #[test]
    fn end_flush_preserves_the_expected_cursor_only_in_stable_input_mode() {
        let mut encoder = external_sequence_encoder();
        let source = StableInputSource::Fixed(Arc::from(&b"abcdefgh"[..]));
        encoder.expected_input = Some(StableInputCursor {
            source: source.clone(),
            positions: 2..6,
        });

        assert!(encoder.in_buffer_for_end_flush().is_none());
        encoder
            .applied_parameters
            .as_mut()
            .unwrap()
            .tuning
            .input_buffer_mode = BufferMode::Stable;
        let input = encoder.in_buffer_for_end_flush().unwrap();
        assert!(input.source.same_buffer(&source));
        assert_eq!(input.positions, 2..6);
        assert_eq!(encoder.expected_input.as_ref().unwrap().positions, 2..6);

        encoder.expected_input = None;
        assert!(encoder.in_buffer_for_end_flush().is_none());
    }

    #[test]
    fn external_implicit_block_size_is_limited_by_budget_and_remaining_input() {
        for (budget, remaining, expected) in [(8, 12, 8), (12, 8, 8), (12, 0, 0)] {
            assert_eq!(
                determine_block_size(
                    BlockDelimiters::Implicit,
                    budget,
                    remaining,
                    &[],
                    SequencePosition::default(),
                ),
                Ok(expected)
            );
        }
    }

    #[test]
    fn external_sequence_conversion_rejects_a_block_without_its_delimiter() {
        let mut encoder = external_sequence_encoder();
        let sequence = external_sequence(1, 1, 3);
        for resolve_repcodes in [false, true] {
            assert_eq!(
                encoder.convert_block_sequences(&[sequence], resolve_repcodes),
                Err(CodecError::InvalidExternalSequences)
            );
            assert!(encoder.sequence_store.sequences.is_empty());
        }
    }

    #[test]
    fn external_explicit_blocks_size_and_copy_through_one_delimiter() {
        let sequences = [
            external_sequence(1, 1, 3),
            external_sequence(1, 1, 3),
            external_sequence(0, 2, 0),
            external_sequence(0, 7, 0),
        ];
        let mode = BlockDelimiters::Explicit;
        let position = SequencePosition::default();
        let invalid = Err(CodecError::InvalidExternalSequences);
        assert_eq!(
            determine_block_size(mode, 20, 17, &sequences, position),
            Ok(10)
        );
        assert_eq!(
            determine_block_size(mode, 9, 17, &sequences, position),
            invalid
        );
        assert_eq!(
            determine_block_size(mode, 20, 9, &sequences, position),
            invalid
        );
        assert_eq!(
            block_size_explicit_delimiter(&sequences[..2], position),
            invalid
        );
        assert_eq!(
            get_1_block_summary(&sequences),
            Ok(BlockSummary {
                num_sequences: 3,
                block_size: 10,
                literal_size: 4,
            })
        );
        assert_eq!(
            get_1_block_summary(&sequences[..2]),
            Err(CodecError::InvalidExternalSequences)
        );

        for (search, code, repeats) in [
            (
                ParameterSwitch::Enable,
                REPCODE1_TO_OFFBASE,
                INITIAL_REPEAT_OFFSETS,
            ),
            (ParameterSwitch::Disable, offset_to_offbase(1), [1, 1, 1]),
        ] {
            let mut encoder = external_sequence_encoder();
            let mut position = position;
            assert_eq!(
                select_sequence_copier(mode)(
                    &mut encoder,
                    &mut position,
                    &sequences,
                    b"aaaaBBBBxy",
                    search,
                    false,
                ),
                Ok(10)
            );
            assert_eq!(position.index, 3);
            assert_eq!(position.position_in_source, 10);
            let store = &encoder.sequence_store;
            assert_eq!(store.literals, b"aBxy");
            assert_eq!(store.sequences.len(), 2);
            assert!(store.sequences.iter().all(|seq| seq.offset_base == code));
            let block = encoder.block_state.as_ref().unwrap();
            assert_eq!(block.previous.repeat_offsets, INITIAL_REPEAT_OFFSETS);
            assert_eq!(block.candidate.repeat_offsets, repeats);
        }
    }

    #[test]
    fn external_implicit_blocks_defer_or_split_matches_and_resume() {
        let copy = select_sequence_copier(BlockDelimiters::Implicit);
        // The first match fits in a fresh block; the second needs a split adjusted
        // backward by one byte to leave a three-byte match for the next block.
        for (sequence, source, budget, first_size, first_match, tail) in [
            (
                external_sequence(1, 2, 7),
                &b"abbbbbbbbx"[..],
                8,
                2,
                None,
                &b"x"[..],
            ),
            (
                external_sequence(1, 1, 10),
                &b"aaaaaaaaaaa"[..],
                9,
                8,
                Some(7),
                &b""[..],
            ),
        ] {
            let mut encoder = external_sequence_encoder();
            let mut position = SequencePosition::default();
            let sequences = [sequence];
            assert_eq!(
                copy(
                    &mut encoder,
                    &mut position,
                    &sequences,
                    &source[..budget],
                    ParameterSwitch::Disable,
                    false,
                ),
                Ok(first_size)
            );
            assert_eq!(position.index, 0);
            assert_eq!(position.position_in_sequence as usize, first_size);
            let store = &encoder.sequence_store;
            assert_eq!(store.literals, &source[..sequence.literal_length as usize]);
            assert_eq!(
                store.sequence_length(0).map(|len| len.match_length),
                first_match
            );
            if first_match.is_some() {
                assert_eq!(store.sequences[0].offset_base, REPCODE1_TO_OFFBASE);
            }
            reset_seq_store(&mut encoder.sequence_store);
            assert_eq!(
                copy(
                    &mut encoder,
                    &mut position,
                    &sequences,
                    &source[first_size..],
                    ParameterSwitch::Disable,
                    false,
                ),
                Ok(source.len() - first_size)
            );
            assert_eq!(position.index, 1);
            assert_eq!(position.position_in_source, source.len());
            let store = &encoder.sequence_store;
            assert_eq!(store.sequences[0].offset_base, offset_to_offbase(1));
            assert_eq!(
                store.sequence_length(0).unwrap().match_length,
                if first_match.is_some() { 3 } else { 7 }
            );
            assert_eq!(store.literals, tail);
        }
    }

    #[test]
    fn external_sequence_validation_uses_the_active_frame_producer() {
        struct Producer;

        impl SequenceProducer for Producer {
            fn produce(
                &mut self,
                _: &[u8],
                _: &[u8],
                _: i32,
                _: usize,
                _: &mut [Sequence],
            ) -> Result<usize> {
                panic!("sequence transfer must not invoke the producer")
            }
        }

        let producer = || -> Box<dyn SequenceProducer> { Box::new(Producer) };
        let sequences = [external_sequence(1, 1, 3), Sequence::default()];
        for (mode, sequences) in [
            (BlockDelimiters::Implicit, &sequences[..1]),
            (BlockDelimiters::Explicit, &sequences[..]),
        ] {
            let copy = select_sequence_copier(mode);
            for initially_registered in [false, true] {
                let mut encoder = external_sequence_encoder();
                let params = encoder.applied_parameters.as_mut().unwrap();
                params.compression.min_match = 4;
                encoder.set_sequence_producer(initially_registered.then(producer));
                let frame_has_producer = encoder.has_ext_seq_prod();
                encoder.set_sequence_producer((!initially_registered).then(producer));
                let expected = if initially_registered {
                    Ok(4)
                } else {
                    Err(CodecError::InvalidExternalSequences)
                };
                assert_eq!(
                    copy(
                        &mut encoder,
                        &mut SequencePosition::default(),
                        sequences,
                        b"aaaa",
                        ParameterSwitch::Disable,
                        frame_has_producer,
                    ),
                    expected
                );
            }
        }
    }

    #[test]
    fn external_implicit_block_with_wrapped_endpoint_stores_only_literals() {
        let mut encoder = external_sequence_encoder();
        let mut position = SequencePosition {
            position_in_sequence: u32::MAX - 4,
            ..SequencePosition::default()
        };
        let sequences = [external_sequence(1, 1, u32::MAX - 1)];
        assert_eq!(
            encoder.transfer_sequences_no_delimiter(
                &mut position,
                &sequences,
                b"aaaax",
                ParameterSwitch::Disable,
                false,
            ),
            Ok(5)
        );
        assert_eq!(position.index, 0);
        assert_eq!(position.position_in_sequence, 0);
        assert_eq!(encoder.sequence_store.literals, b"aaaax");
        assert!(encoder.sequence_store.sequences.is_empty());
    }

    #[test]
    fn dedicated_dictionary_search_uses_the_known_empty_source_preset() {
        let at_boundary = dedicated_dict_search_get_c_params(4, 16 * 1024);
        assert_eq!(
            (at_boundary.strategy, at_boundary.hash_log),
            (Strategy::Greedy, 16)
        );
        let above_boundary = dedicated_dict_search_get_c_params(4, 16 * 1024 + 1);
        assert_eq!(above_boundary.strategy, Strategy::DoubleFast);
    }

    #[test]
    fn external_sequence_conversion_tracks_long_lengths_without_copying_literals() {
        let mut encoder = external_sequence_encoder();
        let sequences = [
            external_sequence(1, 65_536, 3),
            external_sequence(8, 0, 9),
            external_sequence(0, 2, 0),
        ];
        for (resolve_repcodes, codes, repeats) in
            [(false, [4, 11], [8, 1, 1]), (true, [1, 2], [8, 1, 4])]
        {
            reset_seq_store(&mut encoder.sequence_store);
            encoder
                .convert_block_sequences(&sequences, resolve_repcodes)
                .unwrap();
            let store = &encoder.sequence_store;
            assert_eq!(store.sequences.len(), 2);
            assert!(store.literals.is_empty());
            assert_eq!(store.long_length, LongLength::Literal(0));
            assert_eq!(store.sequence_length(0).unwrap().literal_length, 65_536);
            assert_eq!(
                [
                    store.sequences[0].offset_base,
                    store.sequences[1].offset_base
                ],
                codes
            );
            let block = encoder.block_state.as_ref().unwrap();
            assert_eq!(block.candidate.repeat_offsets, repeats);
        }
        reset_seq_store(&mut encoder.sequence_store);
        let sequences = [external_sequence(1, 1, 65_539), Sequence::default()];
        encoder.convert_block_sequences(&sequences, false).unwrap();
        let store = &encoder.sequence_store;
        assert_eq!(store.long_length, LongLength::Match(0));
        assert_eq!(store.sequence_length(0).unwrap().match_length, 65_539);
    }

    #[test]
    fn compression_dictionary_size_counts_an_in_workspace_header_only_once() {
        let workspace_bytes = 4096;
        assert_eq!(sizeof_cdict(None, false), 0);
        assert_eq!(sizeof_cdict(Some(workspace_bytes), true), workspace_bytes);
        assert_eq!(
            sizeof_cdict(Some(workspace_bytes), false),
            workspace_bytes + size_of::<CompressionDictionary>()
        );
    }

    #[test]
    fn raw_and_rle_blocks_encode_the_regenerated_size() {
        let mut raw = [0; 6];
        assert_eq!(no_compress_block(&mut raw, b"abc", false), Ok(6));
        assert_eq!(&raw, b"\x18\x00\x00abc");
        assert_eq!(no_compress_block(&mut raw[..3], b"", true), Ok(3));
        assert_eq!(&raw[..3], &[1, 0, 0]);

        let mut rle = [0; 4];
        assert_eq!(rle_compress_block(&mut rle, b'x', 65_536, true), Ok(4));
        assert_eq!(rle, [3, 0, 8, b'x']);

        let mut short = [0xCC; 5];
        assert_eq!(
            no_compress_block(&mut short, b"abc", false),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            rle_compress_block(&mut short[..3], b'x', 65_536, false),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(short, [0xCC; 5]);
    }

    #[test]
    fn gain_and_literal_policy_depend_on_applied_strategy() {
        assert_eq!(min_gain(8192, Strategy::BtOpt), 130);
        assert_eq!(min_gain(8192, Strategy::BtUltra), 66);
        assert_eq!(min_gain(8192, Strategy::BtUltra2), 34);
        assert!(!c_param_within_bounds(EncoderParameter::Strategy, 0));
        assert!(c_param_within_bounds(EncoderParameter::Strategy, 9));

        let mut parameters = CompressionParameters::for_level(1, None, 0);
        parameters.strategy = Strategy::Fast;
        parameters.target_length = 1;
        assert!(literals_compression_is_disabled(
            ParameterSwitch::Auto,
            &parameters
        ));
        assert!(!literals_compression_is_disabled(
            ParameterSwitch::Enable,
            &parameters
        ));
        parameters.target_length = 0;
        assert!(!literals_compression_is_disabled(
            ParameterSwitch::Auto,
            &parameters
        ));
        parameters.strategy = Strategy::DoubleFast;
        parameters.target_length = 1;
        assert!(!literals_compression_is_disabled(
            ParameterSwitch::Auto,
            &parameters
        ));
        assert!(literals_compression_is_disabled(
            ParameterSwitch::Disable,
            &parameters
        ));
    }

    #[test]
    fn sequence_store_copies_literals_and_keeps_one_widened_length() {
        let mut store = SequenceStore {
            max_sequences: 2,
            max_literals: 65_536,
            ..SequenceStore::default()
        };
        let literals = vec![b'a'; 65_536];
        let distance = offset_to_offbase(17);
        store.store_seq(&literals, distance, 3).unwrap();
        assert_eq!(store.literals, literals);
        assert_eq!(store.sequence_length(0).unwrap().literal_length, 65_536);
        assert_eq!(offbase_to_offset(store.sequences[0].offset_base), 17);
        assert_eq!(
            store.store_seq_only(0, REPCODE1_TO_OFFBASE, 65_539),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(
            store.store_seq(b"b", distance, 3),
            Err(CodecError::WorkspaceTooSmall)
        );
        assert_eq!(store.sequences.len(), 1);

        reset_seq_store(&mut store);
        store
            .store_seq_only(0, REPCODE1_TO_OFFBASE, 65_539)
            .unwrap();
        assert_eq!(store.sequence_length(0).unwrap().match_length, 65_539);
        assert!(store.literals.is_empty());
    }

    #[test]
    fn literal_copy_appends_an_unpadded_tail_without_touching_existing_bytes() {
        let source = b"ignored\0\xff!";
        let mut literals = b"prefix".to_vec();
        safecopy_literals(&mut literals, &source[7..]);
        safecopy_literals(&mut literals, &source[source.len()..]);
        assert_eq!(literals, b"prefix\0\xff!");
    }

    #[test]
    fn sequence_store_accepts_the_inclusive_literal_bound_only_without_a_block() {
        let mut store = SequenceStore {
            max_sequences: 1,
            max_literals: MAX_BLOCK_SIZE,
            ..SequenceStore::default()
        };
        let literals = vec![b'a'; MAX_BLOCK_SIZE];
        assert_eq!(
            store.store_seq(&literals, REPCODE1_TO_OFFBASE, MIN_MATCH as usize),
            Err(CodecError::WrongSourceSize)
        );
        assert!(store.sequences.is_empty());
        assert!(store.literals.is_empty());

        store
            .store_seq_only(MAX_BLOCK_SIZE, REPCODE1_TO_OFFBASE, MIN_MATCH as usize)
            .unwrap();
        assert_eq!(store.long_length, LongLength::Literal(0));
        assert_eq!(store.sequences[0].literal_length, MAX_BLOCK_SIZE as u16);
    }

    #[test]
    fn zero_literals_shift_the_repeat_code_history() {
        let reps = [10, 20, 30];
        assert_eq!(new_rep(reps, REPCODE1_TO_OFFBASE, false), reps);
        assert_eq!(new_rep(reps, REPCODE1_TO_OFFBASE, true), [20, 10, 30]);
        assert_eq!(new_rep(reps, REPCODE2_TO_OFFBASE, true), [30, 10, 20]);
        assert_eq!(new_rep(reps, REPCODE3_TO_OFFBASE, true), [9, 10, 20]);
        assert_eq!(new_rep(reps, offset_to_offbase(4), true), [4, 10, 20]);
    }

    #[test]
    fn match_counts_stop_at_the_first_difference_across_segments() {
        assert_eq!(count(b"0123456789abcdefgh", b"0123456789Abcdefgh"), 10);
        assert_eq!(count_2segments(b"hello world", b"hello", b" worm"), 9);
        assert_eq!(count_2segments(b"hell", b"hello", b" world"), 4);
        assert_eq!(count_2segments(b"hello", b"helm", b"lo"), 3);
        assert_eq!(select_addr(5, 5, "prefix", "backup"), "prefix");
        assert_eq!(select_addr(4, 5, "prefix", "backup"), "backup");
    }

    #[test]
    fn scalar_match_hashes_use_little_endian_keys_and_width_specific_salts() {
        let key = b"12345678";
        let salt = 0x0123_4567_89AB_CDEF;
        assert_eq!(hash3_bytes(key, 12), 2800);
        assert_eq!(hash3_bytes_salted(key, 12, salt as u32), 618);
        assert_eq!(
            (3..=8)
                .map(|len| hash_bytes(key, 12, len))
                .collect::<Vec<_>>(),
            [1290, 1290, 962, 3634, 1459, 2658]
        );
        assert_eq!(
            (4..=8)
                .map(|len| hash_bytes_salted(key, 12, len, salt))
                .collect::<Vec<_>>(),
            [3472, 976, 3616, 1441, 2672]
        );
        let mut table = [0; 4];
        write_tagged_index(&mut table, 0x2_A7, 0x12_3456);
        assert_eq!(table[2], 0x1234_56A7);
        assert!(compare_packed_tags(table[2] as usize, 0x2_A7));
        assert!(!compare_packed_tags(table[2] as usize, 0x2_A8));
    }

    #[test]
    fn rolling_hash_extension_and_rotation_match_full_computation() {
        let bytes = b"rolling window";
        let hash = rolling_hash_compute(&bytes[..bytes.len() - 1]);
        assert_eq!(
            rolling_hash_append(rolling_hash_compute(b"rolling"), b" window"),
            rolling_hash_compute(bytes)
        );
        assert_eq!(
            rolling_hash_rotate(
                hash,
                bytes[0],
                bytes[bytes.len() - 1],
                rolling_hash_prime_power((bytes.len() - 1) as u32)
            ),
            rolling_hash_compute(&bytes[1..])
        );
    }

    #[test]
    fn window_keeps_valid_history_across_discontinuity_overlap_and_expiration() {
        let mut window = Window::default();
        assert!(window.is_empty());
        assert_eq!(window.update(b"", false, None), Ok(true));
        assert_eq!(window.update(b"abcdefghij", false, None), Ok(false));
        assert_eq!(window.update(b"kl", true, None), Ok(true));
        assert_eq!(window.update(b"mnop", false, Some(3..7)), Ok(false));
        assert!(window.has_ext_dict());
        assert_eq!(window.external_dictionary, b"fghijkl");
        assert_eq!((window.low_limit, window.dictionary_limit), (7, 14));
        assert!(!index_overlap_check(14, 11));
        assert!(index_overlap_check(14, 14));

        let mut loaded = Some(14);
        window.enforce_max_distance(18, 8, &mut loaded, None);
        assert_eq!(loaded, Some(14));
        assert_eq!(window.update(b"qrstuvwx", true, None), Ok(true));
        window.enforce_max_distance(26, 8, &mut loaded, None);
        assert_eq!(loaded, None);
        assert!(!window.has_ext_dict());
        assert_eq!(window.prefix, b"qrstuvwx");
        assert_eq!((window.low_limit, window.dictionary_limit), (18, 18));
    }

    #[test]
    fn overflow_correction_preserves_the_cycle_and_history_distances() {
        let current = (CURRENT_MAX + 64) & !15;
        let mut window = Window {
            prefix: WindowBuf::from_slice(b"next").unwrap(),
            external_dictionary: WindowBuf::from_slice(b"previous").unwrap(),
            next_index: u64::from(current + 4),
            dictionary_limit: current,
            low_limit: current - 8,
            ..Window::default()
        };
        assert!(!window.can_overflow_correct(4, 32, Some(24), 56));
        assert!(window.can_overflow_correct(4, 32, Some(24), 57));
        assert!(!window.need_overflow_correction(4, 32, None, 57, CURRENT_MAX));
        assert!(window.need_overflow_correction(4, 32, None, current, current + 4));
        let correction = window.correct_overflow(4, 32, current);
        assert_eq!(correction, current - 48);
        assert_eq!(
            (window.low_limit, window.dictionary_limit, window.next_index),
            (40, 48, 52)
        );
        assert_eq!(window.external_dictionary, b"previous");
        assert_eq!(window.prefix, b"next");
    }

    #[test]
    fn window_registers_a_wide_segment_end_before_blockwise_correction() {
        let current = CURRENT_MAX;
        let mut window = Window {
            prefix: WindowBuf::from_slice(b"prefix").unwrap(),
            next_index: u64::from(u32::MAX) - 1,
            dictionary_limit: current - 8,
            low_limit: current - 8,
            ..Window::default()
        };

        assert_eq!(window.update(b"next", true, None), Ok(true));
        let end = u64::from(u32::MAX) + 3;
        assert_eq!(window.next_index, end);
        assert!(!window.need_overflow_correction(4, 32, None, current - 4, current));
        assert!(window.need_overflow_correction(4, 32, None, current, current + 4));

        let correction = window.correct_overflow(4, 32, current);
        assert_eq!(window.next_index, end - u64::from(correction));
        assert_eq!(window.prefix, b"prefixnext");

        let rebased_end = u32::try_from(window.next_index).unwrap();
        assert_eq!(window.update(b"new", false, None), Ok(false));
        assert_eq!(window.dictionary_limit, rebased_end);
        assert_eq!(window.external_dictionary, b"prefixnext");
    }

    #[test]
    fn window_buf_trims_compacts_lazily_and_resets_when_empty() {
        let mut buf = WindowBuf::default();
        let chunk = vec![0x42u8; 64 * 1024];
        for i in 0..8u8 {
            let block = vec![i; 64 * 1024];
            buf.append(&block).unwrap();
            buf.retain_suffix(128 * 1024);
            assert_eq!(buf.len(), ((i as usize + 1) * 64 * 1024).min(128 * 1024));
        }
        // Latest 128 KiB must equal blocks 6 and 7 exactly.
        assert!(buf[..64 * 1024].iter().all(|&b| b == 6));
        assert!(buf[64 * 1024..].iter().all(|&b| b == 7));
        // Capacity stays bounded rather than growing unboundedly across trims.
        let cap_before = buf.capacity();
        for _ in 0..16 {
            buf.append(&chunk).unwrap();
            buf.retain_suffix(128 * 1024);
        }
        assert!(buf.capacity() <= cap_before * 2);

        // Retaining 0 bytes resets start and len immediately.
        buf.retain_suffix(0);
        assert!(buf.is_empty());
        assert_eq!(buf.start, 0);
        assert_eq!(buf.data.len(), 0);

        // Small window (window_log = 10 -> 1 KiB) compacts before ballooning capacity.
        let mut small = WindowBuf::default();
        let small_chunk = [0xABu8; 512];
        for _ in 0..64 {
            small.append(&small_chunk).unwrap();
            small.retain_suffix(1024);
        }
        assert_eq!(small.len(), 1024);
        assert!(
            small.capacity() <= 16 * 1024,
            "small window capacity ballooned to {}",
            small.capacity()
        );
    }

    #[test]
    fn all_literals_fast_path_preserves_dst_too_small_and_block_transitions() {
        // Build an incompressible block of 4096 bytes.
        let mut state = 0xD1B5_4A32_D192_ED03u64;
        let mut incomp = vec![0u8; 4096];
        for b in &mut incomp {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (state >> 56) as u8;
        }
        let mut encoder = Encoder::new(EncoderOptions::default()).unwrap();
        let mut dst = vec![0u8; compress_bound(incomp.len()).unwrap()];
        let n = encoder.compress(&incomp, &mut dst).unwrap();
        let mut restored = vec![0u8; incomp.len()];
        let rn = crate::decode::decompress(&dst[..n], &mut restored).unwrap();
        assert_eq!(&restored[..rn], incomp.as_slice());

        // Destination smaller than raw block must still fail with DestinationTooSmall.
        let mut short_dst = vec![0u8; incomp.len() - 1];
        assert_eq!(
            encoder.compress(&incomp, &mut short_dst),
            Err(CodecError::DestinationTooSmall)
        );

        // Incompressible -> RLE -> compressible transitions across multiple blocks in one frame.
        let mut multi = Vec::new();
        multi.extend_from_slice(&incomp);
        multi.resize(multi.len() + 128 * 1024, 0x77);
        let pattern = b"compressible repeated phrase for transitions 0123456789 ";
        while multi.len() < 3 * 128 * 1024 {
            multi.extend_from_slice(pattern);
        }
        let mut dst = vec![0u8; compress_bound(multi.len()).unwrap()];
        let n = encoder.compress(&multi, &mut dst).unwrap();
        let mut restored = vec![0u8; multi.len()];
        let rn = crate::decode::decompress(&dst[..n], &mut restored).unwrap();
        assert_eq!(&restored[..rn], multi.as_slice());

        // Literal compression disabled on a 0-sequence block still round-trips.
        let opts = EncoderOptions {
            literal_compression: ParameterSwitch::Disable,
            ..EncoderOptions::default()
        };
        let mut enc_nolit = Encoder::new(opts).unwrap();
        let mut dst = vec![0u8; compress_bound(incomp.len()).unwrap()];
        let n = enc_nolit.compress(&incomp, &mut dst).unwrap();
        let mut restored = vec![0u8; incomp.len()];
        let rn = crate::decode::decompress(&dst[..n], &mut restored).unwrap();
        assert_eq!(&restored[..rn], incomp.as_slice());
    }
}

#[cfg(test)]
mod context_parameter_tests {
    use super::*;

    #[test]
    fn one_pass_bound_preserves_small_input_margin_and_size_cutoff() {
        assert_eq!(compress_bound(0), Ok(64));
        assert_eq!(compress_bound(2048), Ok(2119));
        assert_eq!(compress_bound(131_071), Ok(131_582));
        assert_eq!(compress_bound(131_072), Ok(131_584));
        let limit = CompressionParameters::MAX_INPUT_SIZE;
        assert_eq!(compress_bound(limit - 1), Ok(usize::MAX - 2));
        assert_eq!(compress_bound(limit), Err(CodecError::WrongSourceSize));
    }

    #[test]
    fn match_state_budget_distinguishes_dictionary_and_context_tables() {
        use ParameterSwitch::{Disable, Enable};
        use ResetTarget::{Context, PreparedDictionary};

        let mut params = CompressionParameters {
            window_log: 10,
            chain_log: 10,
            hash_log: 10,
            search_log: 1,
            min_match: 3,
            target_length: 0,
            strategy: Strategy::Fast,
        };
        assert_eq!(
            sizeof_match_state(&params, Disable, false, PreparedDictionary),
            Ok(4_224)
        );
        assert_eq!(
            sizeof_match_state(&params, Disable, false, Context),
            Ok(8_320)
        );

        params.strategy = Strategy::Lazy;
        assert_eq!(
            sizeof_match_state(&params, Enable, false, PreparedDictionary),
            Ok(5_248)
        );
        assert_eq!(
            sizeof_match_state(&params, Enable, true, PreparedDictionary),
            Ok(9_344)
        );
        assert_eq!(
            sizeof_match_state(&params, Enable, true, Context),
            Ok(9_344)
        );

        params.strategy = Strategy::BtOpt;
        params.window_log = 18;
        assert_eq!(
            sizeof_match_state(&params, Disable, false, PreparedDictionary),
            Ok(8_320)
        );
        assert_eq!(
            sizeof_match_state(&params, Disable, false, Context),
            Ok(681_856)
        );
    }

    #[test]
    fn level_presets_preserve_size_boundaries_and_public_unknown_hints() {
        for (size, window_log) in [
            (16_384, 14),
            (16_385, 15),
            (131_072, 17),
            (131_073, 18),
            (262_144, 18),
            (262_145, 19),
        ] {
            assert_eq!(
                compression_parameters_for_level(0, Some(size), 0).window_log,
                window_log
            );
        }
        let defaults = parameters_for_level(default_compression_level(), None, 100);
        assert_eq!(parameters_for_level(0, Some(0), 100), defaults);
        assert_eq!(parameters_for_level(0, Some(u64::MAX), 100), defaults);
        assert!(defaults.frame.write_content_size);
        assert!(!defaults.frame.write_checksum);
        assert!(defaults.frame.write_dictionary_id);
        let with_dictionary = parameters_for_level(3, Some(16_384), 1);
        assert_eq!(with_dictionary.compression.window_log, 15);
        assert_eq!(
            with_dictionary.compression,
            compression_parameters_for_level(3, Some(16_384), 1)
        );
        assert_eq!(with_dictionary.frame, defaults.frame);
        assert_eq!(
            compression_parameters_for_level(i32::MIN, None, 0).target_length,
            131_072
        );
        assert_eq!(
            compression_parameters_for_level(i32::MAX, None, 0),
            compression_parameters_for_level(22, None, 0)
        );
    }

    #[test]
    fn level_presets_account_for_prepared_dictionary_mode() {
        let attached = get_c_params_internal(3, None, 100, CompressionParameterMode::Attach);
        let external = get_c_params_internal(3, None, 100, CompressionParameterMode::NoAttach);
        let prepared =
            get_c_params_internal(3, None, 100, CompressionParameterMode::CreateDictionary);
        assert_eq!(attached.window_log, 21);
        assert_eq!(external.window_log, 14);
        assert_eq!(prepared.window_log, 10);
        assert_eq!(
            get_c_params_internal(3, Some(0), 0, CompressionParameterMode::Unknown).window_log,
            10
        );
    }

    #[test]
    fn sequence_producer_registration_survives_only_session_reset() {
        struct Producer {
            _state: Arc<()>,
        }

        impl SequenceProducer for Producer {
            fn produce(
                &mut self,
                _: &[u8],
                _: &[u8],
                _: i32,
                _: usize,
                _: &mut [Sequence],
            ) -> Result<usize> {
                panic!("registration must not invoke the producer")
            }
        }

        let first = Arc::new(());
        let first_owner = Arc::downgrade(&first);
        let second = Arc::new(());
        let second_owner = Arc::downgrade(&second);
        let mut encoder = encoder_for_option_tests();
        encoder.set_sequence_producer(Some(Box::new(Producer { _state: first })));
        encoder.reset(ResetDirective::Session).unwrap();
        assert!(first_owner.upgrade().is_some());
        encoder.set_sequence_producer(Some(Box::new(Producer { _state: second })));
        assert!(first_owner.upgrade().is_none());
        assert!(second_owner.upgrade().is_some());
        encoder.set_sequence_producer(None);
        assert!(second_owner.upgrade().is_none());
        let third = Arc::new(());
        let third_owner = Arc::downgrade(&third);
        encoder.set_sequence_producer(Some(Box::new(Producer { _state: third })));
        encoder.reset(ResetDirective::Parameters).unwrap();
        assert!(third_owner.upgrade().is_none());
    }

    pub(super) fn encoder_for_option_tests() -> Encoder {
        // The frame encoder's constructor is owned by a later migration task.
        Encoder {
            options: EncoderOptions::default(),
            requested_producer: None,
            applied_producer: AppliedSequenceProducer::None,
            stage: CompressionStage::Created,
            parameters_changed: false,
            tuning: ContextTuning {
                force_window: false,
                dictionary_attachment: DictionaryAttachPolicy::Auto,
                input_buffer_mode: BufferMode::Buffered,
                output_buffer_mode: BufferMode::Buffered,
                post_block_splitter: ParameterSwitch::Auto,
                max_block_size: None,
                deterministic_ref_prefix: false,
                prefetch_dictionary_tables: ParameterSwitch::Auto,
                search_for_external_repcodes: ParameterSwitch::Auto,
            },
            applied_parameters: None,
            dictionary_id: 0,
            dictionary_content_size: 0,
            workspace: workspace::Workspace::default(),
            allocation_policy: workspace::AllocationPolicy::default(),
            block_size_max: MAX_BLOCK_SIZE,
            pledged_size: None,
            consumed_size: 0,
            produced_size: 0,
            checksum: Xxh64::new(0),
            worker_pool: None,
            sequence_collector: None,
            first_block: true,
            initialized: false,
            sequence_store: SequenceStore::default(),
            ldm_state: None,
            ldm_sequences: EMPTY_RAW_SEQUENCE_STORE,
            external_sequences: EMPTY_RAW_SEQUENCE_STORE,
            block_state: None,
            entropy_scratch: Vec::new(),
            fixed_scratch: None,
            presplit_scratch: None,
            buffering_policy: BufferingPolicy::Direct,
            input_buffer: Vec::new(),
            input_to_compress: 0,
            input_target: 0,
            output_buffer: Vec::new(),
            output_valid: 0,
            output_flushed: 0,
            stream_stage: StreamStage::Init,
            frame_ended: false,
            expected_input: None,
            stable_input_not_consumed: 0,
            expected_output_remaining: None,
            local_dictionary: None,
            copied_local_dictionary: None,
            prepared_dictionary: None,
            prefix_dictionary: None,
            mt_context: None,
            block_split_context: None,
            producer_output: Vec::new(),
            context_storage: workspace::Workspace::default(),
        }
    }

    #[test]
    fn encoder_constructors_validate_options_and_fixed_storage() {
        let invalid = EncoderOptions {
            search: SearchOverrides {
                window_log: Some(1),
                ..SearchOverrides::default()
            },
            ..EncoderOptions::default()
        };
        assert!(matches!(
            Encoder::new(invalid),
            Err(CodecError::ParameterOutOfBounds)
        ));
        let dynamic = Encoder::new(EncoderOptions::default()).unwrap();
        assert_eq!(dynamic.stream_stage, StreamStage::Init);
        assert_eq!(dynamic.workspace.capacity(), 0);

        let alignment = size_of::<usize>();
        let capacity = size_of::<Encoder>().next_multiple_of(alignment)
            + 2 * size_of::<CompressedBlockState>().next_multiple_of(alignment)
            + TMP_WORKSPACE_SIZE.next_multiple_of(alignment);
        let make_fixed = |size, origin| {
            Encoder::new_with_fixed_workspace(
                Box::new([]),
                vec![0; size].into_boxed_slice(),
                origin,
            )
        };
        assert!(matches!(
            make_fixed(capacity - 1, 0),
            Err(CodecError::AllocationFailed)
        ));
        assert!(matches!(
            make_fixed(capacity, 1),
            Err(CodecError::ParameterOutOfBounds)
        ));
        let mut fixed = make_fixed(capacity, 0).unwrap();
        let scratch = fixed.fixed_scratch.as_ref().unwrap();
        assert_eq!(scratch.range().len(), TMP_WORKSPACE_SIZE);
        assert!(fixed.block_state.is_some());
        assert!(matches!(
            fixed.set_parameter(EncoderParameter::Workers, 1),
            Err(CodecError::UnsupportedParameter)
        ));
        assert_eq!(compression_stream_memory_usage(None).unwrap(), 0);
        assert_eq!(
            compression_stream_memory_usage(Some(&fixed)).unwrap(),
            dynamic.memory_usage().unwrap() + capacity
        );
    }

    #[test]
    fn encoder_custom_policy_reserves_and_releases_context_storage() {
        use std::sync::Mutex;

        struct Pool(Mutex<Option<EncoderAllocation<'static>>>);

        impl EncoderAllocator for Pool {
            fn allocate(&self, size: usize) -> Result<(EncoderAllocation<'static>, usize)> {
                assert_eq!(size, size_of::<Encoder>());
                self.0
                    .lock()
                    .unwrap()
                    .take()
                    .map(|buffer| (buffer, 0))
                    .ok_or(CodecError::AllocationFailed)
            }

            fn release(&self, allocation: EncoderAllocation<'static>) {
                assert!(self.0.lock().unwrap().replace(allocation).is_none());
            }
        }

        let size = size_of::<Encoder>();
        let allocation = EncoderAllocation::Owned(vec![0; size]);
        let pool = Arc::new(Pool(Mutex::new(Some(allocation))));
        let options = EncoderOptions::default();
        let encoder = Encoder::new_with_allocation_policy(options, Arc::clone(&pool)).unwrap();
        assert_eq!(
            encoder.memory_usage().unwrap(),
            Encoder::new(options).unwrap().memory_usage().unwrap() + size
        );
        assert!(matches!(
            Encoder::new_with_allocation_policy(options, Arc::clone(&pool)),
            Err(CodecError::AllocationFailed)
        ));
        drop(encoder);
        assert!(pool.0.lock().unwrap().is_some());

        let invalid = EncoderOptions {
            search: SearchOverrides {
                window_log: Some(1),
                ..SearchOverrides::default()
            },
            ..options
        };
        assert!(matches!(
            Encoder::new_with_allocation_policy(invalid, Arc::clone(&pool)),
            Err(CodecError::ParameterOutOfBounds)
        ));
        assert!(pool.0.lock().unwrap().is_some());
    }

    #[test]
    fn encoder_returns_rejected_storage_to_custom_allocator() {
        use std::sync::Mutex;

        struct Allocator {
            short: bool,
            released: Mutex<Vec<EncoderAllocation<'static>>>,
        }

        impl EncoderAllocator for Allocator {
            fn allocate(&self, size: usize) -> Result<(EncoderAllocation<'static>, usize)> {
                let (length, origin) = if self.short { (size - 1, 0) } else { (size, 1) };
                Ok((EncoderAllocation::Owned(vec![0xa5; length]), origin))
            }

            fn release(&self, allocation: EncoderAllocation<'static>) {
                self.released.lock().unwrap().push(allocation);
            }
        }

        for (short, expected) in [
            (true, CodecError::AllocationFailed),
            (false, CodecError::ParameterOutOfBounds),
        ] {
            let allocator = Arc::new(Allocator {
                short,
                released: Mutex::new(Vec::new()),
            });
            let result =
                Encoder::new_with_allocation_policy(EncoderOptions::default(), allocator.clone());
            assert!(matches!(result, Err(error) if error == expected));
            let released = allocator.released.lock().unwrap();
            assert_eq!(released.len(), 1);
            assert!(released[0].iter().all(|&byte| byte == 0xa5));
        }
    }

    #[test]
    fn context_search_parameters_keep_empty_pledges_and_override_ldm_defaults() {
        let mode = CompressionParameterMode::Unknown;
        let mut options = EncoderOptions {
            source_size_hint: Some(16_384),
            ..EncoderOptions::default()
        };
        let hinted = get_c_params_from_context_options(&options, None, 0, mode);
        assert_eq!(
            hinted,
            get_c_params_from_context_options(&options, Some(16_384), 0, mode)
        );
        assert_eq!(
            hinted,
            get_c_params_from_context_options(&options, Some(u64::MAX), 0, mode)
        );
        assert_eq!(
            get_c_params_from_context_options(&options, Some(131_072), 0, mode).window_log,
            17
        );
        assert_ne!(
            hinted,
            get_c_params_from_context_options(&options, Some(0), 0, mode)
        );

        options.source_size_hint = Some(0);
        assert_eq!(
            get_c_params_from_context_options(&options, None, 0, mode),
            compression_parameters_for_level(options.level, None, 0)
        );
        options.source_size_hint = None;
        options.long_distance.mode = ParameterSwitch::Enable;
        assert_eq!(
            get_c_params_from_context_options(&options, None, 0, mode).window_log,
            ldm::LDM_DEFAULT_WINDOW_LOG
        );
        options.search.window_log = Some(18);
        assert_eq!(
            get_c_params_from_context_options(&options, None, 0, mode).window_log,
            18
        );

        options.search.hash_log = Some(30);
        options.search.search_log = Some(4);
        options.search.strategy = Some(Strategy::Lazy2);
        assert_eq!(
            get_c_params_from_context_options(&options, None, 0, mode).hash_log,
            28
        );
        options.row_match_finder = ParameterSwitch::Disable;
        assert_eq!(
            get_c_params_from_context_options(&options, None, 0, mode).hash_log,
            30
        );
    }

    #[test]
    fn memory_usage_includes_retained_workspace_dictionary_and_workers() {
        let mut encoder = encoder_for_option_tests();
        let empty = encoder.memory_usage().unwrap();
        encoder.workspace =
            workspace::Workspace::fixed(vec![0; 16].into_boxed_slice(), Box::new([0; 64]), 0)
                .unwrap();
        encoder.output_buffer.reserve_exact(32);
        encoder.local_dictionary = Some(LocalDictionary {
            bytes: Arc::from(&b"dictionary"[..]),
            content_type: DictionaryContentType::Raw,
            prepared: None,
        });
        let serial = empty + 16 * size_of::<u32>() + 64 + encoder.output_buffer.capacity() + 10;
        assert_eq!(encoder.memory_usage().unwrap(), serial);

        let workers = mt::MtContext::new(1, None).unwrap();
        let worker_bytes = workers.memory_usage().unwrap();
        encoder.mt_context = Some(Box::new(workers));
        assert_eq!(encoder.memory_usage().unwrap(), serial + worker_bytes);
        encoder.reset(ResetDirective::Parameters).unwrap();
        assert_eq!(encoder.memory_usage().unwrap(), serial + worker_bytes - 10);
    }

    #[test]
    fn sequence_store_exposes_the_current_encoders_sequences() {
        let mut encoder = encoder_for_option_tests();
        assert!(encoder.sequence_store().sequence_length(0).is_none());
        encoder.sequence_store.sequences.push(SequenceDef {
            offset_base: 4,
            literal_length: 5,
            match_length_base: 7,
        });
        assert_eq!(
            encoder.sequence_store().sequence_length(0),
            Some(SequenceLength {
                literal_length: 5,
                match_length: MIN_MATCH + 7,
            })
        );
        assert!(encoder.sequence_store().sequence_length(1).is_none());
    }

    fn applied_for_stream_tests(encoder: &Encoder) -> ContextParameters {
        let compression = CompressionParameters::for_level(3, None, 0);
        ContextParameters {
            options: *encoder.options(),
            compression,
            ldm: LdmParameters {
                mode: ParameterSwitch::Disable,
                hash_log: 0,
                bucket_size_log: 0,
                min_match_length: 0,
                hash_rate_log: 0,
                window_log: compression.window_log,
            },
            tuning: encoder.tuning,
            allocation_policy: workspace::AllocationPolicy::default(),
            use_sequence_producer: encoder.has_ext_seq_prod(),
        }
    }

    #[test]
    fn individual_setters_preserve_clamping_and_rejection_policies() {
        use EncoderParameter::*;
        let mut encoder = encoder_for_option_tests();
        for (parameter, value, reported, requested) in [
            (CompressionLevel, i32::MIN, 0, MIN_COMPRESSION_LEVEL),
            (CompressionLevel, 0, 3, 3),
            (WindowLog, 17, 17, 17),
            (WindowLog, 0, 0, 0),
            (ChecksumFlag, -1, 1, 1),
            (JobSize, -1, 512 * 1024, 512 * 1024),
            (OverlapLog, 99, 9, 9),
            (TargetCompressedBlockSize, -1, 1340, 1340),
            (
                MaxBlockSize,
                MAX_BLOCK_SIZE as i32,
                MAX_BLOCK_SIZE as i32,
                MAX_BLOCK_SIZE as i32,
            ),
            (MaxBlockSize, 0, 0, 0),
        ] {
            assert_eq!(encoder.set_parameter(parameter, value), Ok(reported));
            assert_eq!(encoder.get_parameter(parameter), requested);
        }
        for (parameter, value) in [(WindowLog, 9), (ValidateSequences, 2), (RowMatchFinder, -1)] {
            let before = encoder.get_parameter(parameter);
            assert_eq!(
                encoder.set_parameter(parameter, value),
                Err(CodecError::ParameterOutOfBounds)
            );
            assert_eq!(encoder.get_parameter(parameter), before);
        }

        assert_eq!(encoder.set_parameter(Workers, 2), Ok(2));
        encoder.workspace = workspace::Workspace::fixed(Box::new([]), Box::new([]), 0).unwrap();
        assert_eq!(
            encoder.set_parameter(Workers, -1),
            Err(CodecError::UnsupportedParameter)
        );
        assert_eq!(encoder.get_parameter(Workers), 2);
        assert_eq!(encoder.set_parameter(Workers, 0), Ok(0));
    }

    #[test]
    fn active_stream_updates_only_authorized_requested_settings() {
        use EncoderParameter::*;
        let mut encoder = encoder_for_option_tests();
        let applied = applied_for_stream_tests(&encoder);
        let original_level = applied.options.level;
        encoder.applied_parameters = Some(applied);
        encoder.stream_stage = StreamStage::Load;

        assert_eq!(
            encoder.set_parameter(WindowLog, -1),
            Err(CodecError::WrongStage)
        );
        assert!(!encoder.parameters_changed);
        assert_eq!(
            encoder.set_parameter(HashLog, -1),
            Err(CodecError::ParameterOutOfBounds)
        );
        assert!(encoder.parameters_changed);
        assert_eq!(encoder.set_parameter(CompressionLevel, 9), Ok(9));
        assert_eq!(encoder.get_parameter(CompressionLevel), 9);
        assert_eq!(
            encoder.applied_parameters.as_ref().unwrap().options.level,
            original_level
        );
    }

    #[test]
    fn combined_settings_validate_compression_before_frame_flags_or_stage() {
        let mut encoder = encoder_for_option_tests();
        let mut params = Parameters::for_level(9, None, 0);
        params.frame.write_checksum = true;
        params.frame.write_dictionary_id = false;
        let mut invalid = params;
        invalid.compression.hash_log = 0;
        encoder.stream_stage = StreamStage::Load;
        assert_eq!(
            encoder.set_parameters(invalid),
            Err(CodecError::ParameterOutOfBounds)
        );
        assert_eq!(encoder.set_parameters(params), Err(CodecError::WrongStage));
        assert_eq!(*encoder.options(), EncoderOptions::default());

        encoder.stream_stage = StreamStage::Init;
        assert_eq!(encoder.set_parameters(params), Ok(()));
        assert_eq!(encoder.options().frame, params.frame);
        assert_eq!(encoder.options().search, params.compression.into());
    }

    #[test]
    fn reset_keeps_session_and_parameter_resets_independent() {
        let mut encoder = encoder_for_option_tests();
        let bytes: Arc<[u8]> = Arc::from(&b"dictionary"[..]);
        encoder.local_dictionary = Some(LocalDictionary {
            bytes: Arc::clone(&bytes),
            content_type: DictionaryContentType::Raw,
            prepared: None,
        });
        encoder
            .set_parameter(EncoderParameter::MaxBlockSize, 1024)
            .unwrap();
        encoder.set_pledged_size(Some(0)).unwrap();
        encoder.stream_stage = StreamStage::Flush;

        assert_eq!(
            encoder.reset(ResetDirective::Parameters),
            Err(CodecError::WrongStage)
        );
        encoder.reset(ResetDirective::Session).unwrap();
        assert_eq!(encoder.pledged_size, None);
        assert_eq!(encoder.tuning.max_block_size, Some(1024));
        assert_eq!(Arc::strong_count(&bytes), 2);

        encoder.set_pledged_size(Some(23)).unwrap();
        encoder.reset(ResetDirective::Parameters).unwrap();
        assert_eq!(encoder.pledged_size, Some(23));
        assert_eq!(encoder.tuning.max_block_size, None);
        assert_eq!(Arc::strong_count(&bytes), 1);
        encoder.prefix_dictionary = Some(PrefixDictionary {
            bytes: Arc::clone(&bytes),
            content_type: DictionaryContentType::Raw,
        });
        encoder.stream_stage = StreamStage::Load;
        encoder.reset(ResetDirective::SessionAndParameters).unwrap();
        assert_eq!(encoder.pledged_size, None);
        assert_eq!(Arc::strong_count(&bytes), 1);
    }

    #[test]
    fn applied_modes_respect_strategy_window_and_explicit_overrides() {
        use ParameterSwitch::{Auto, Disable, Enable};
        let mut params = CompressionParameters::for_level(9, None, 0);
        for (strategy, window_log, row, split, ldm) in [
            (Strategy::Greedy, 14, Disable, Disable, Disable),
            (Strategy::Lazy2, 15, Enable, Disable, Disable),
            (Strategy::BtOpt, 16, Disable, Disable, Disable),
            (Strategy::BtOpt, 17, Disable, Enable, Disable),
            (Strategy::BtOpt, 26, Disable, Enable, Disable),
            (Strategy::BtOpt, 27, Disable, Enable, Enable),
        ] {
            params.strategy = strategy;
            params.window_log = window_log;
            assert_eq!(resolve_row_match_finder_mode(Auto, &params), row);
            assert_eq!(resolve_block_splitter_mode(Auto, &params), split);
            assert_eq!(resolve_enable_ldm(Auto, &params), ldm);
        }
        params.window_log = 14;
        assert_eq!(resolve_row_match_finder_mode(Enable, &params), Enable);
        assert_eq!(resolve_block_splitter_mode(Enable, &params), Enable);
        assert_eq!(resolve_enable_ldm(Enable, &params), Enable);
        params.window_log = 27;
        assert_eq!(resolve_block_splitter_mode(Disable, &params), Disable);
        assert_eq!(resolve_enable_ldm(Disable, &params), Disable);
        assert!(!row_match_finder_used(Strategy::DoubleFast, Enable));
        assert!(row_match_finder_used(Strategy::Lazy, Enable));
        assert!(!row_match_finder_used(Strategy::BtLazy2, Enable));
        assert!(!resolve_external_sequence_validation(false));
        assert!(resolve_external_sequence_validation(true));
        assert_eq!(resolve_external_repcode_search(Auto, 9), Disable);
        assert_eq!(resolve_external_repcode_search(Auto, 10), Enable);
        assert_eq!(resolve_external_repcode_search(Disable, 22), Disable);
        assert!(!allocate_chain_table(Strategy::Fast, Disable, false));
        assert!(!allocate_chain_table(Strategy::Lazy2, Enable, false));
        assert!(allocate_chain_table(Strategy::Lazy2, Disable, false));
        assert!(allocate_chain_table(Strategy::Lazy2, Enable, true));
    }

    #[test]
    fn explicit_parameter_initializers_differ_in_ldm_sizing() {
        let mut params = Parameters::for_level(22, None, 0);
        params.frame.write_checksum = true;
        let explicit = ContextParameters::init_advanced(params).unwrap();
        assert_eq!(explicit.options.level, NO_COMPRESSION_LEVEL);
        assert_eq!(explicit.options.frame, params.frame);
        assert_eq!(explicit.ldm.mode, ParameterSwitch::Enable);
        assert_eq!(explicit.ldm.hash_log, 0);

        let mut estimated = ContextParameters::from_compression(params.compression);
        assert_eq!(estimated.options.level, default_compression_level());
        assert_eq!(estimated.ldm.hash_log, 23);
        assert_eq!(estimated.ldm.min_match_length, 32);
        assert_eq!(estimated.tuning.max_block_size, Some(MAX_BLOCK_SIZE));

        params.compression.window_log = 10;
        estimated.set_zstd_parameters(params);
        assert_eq!(estimated.compression, params.compression);
        assert_eq!(estimated.options.frame, params.frame);
        assert_eq!(estimated.options.level, NO_COMPRESSION_LEVEL);
        assert_eq!(estimated.ldm.hash_log, 23);

        params.compression.window_log = 0;
        assert!(matches!(
            ContextParameters::init_advanced(params),
            Err(CodecError::ParameterOutOfBounds)
        ));
    }

    #[test]
    fn adjustment_distinguishes_dictionary_modes_and_tag_limits() {
        use CompressionParameterMode::*;
        use ParameterSwitch::{Auto, Disable};
        let adjust = |strategy, source, dict, mode, row| {
            let params = CompressionParameters {
                window_log: 27,
                hash_log: 30,
                chain_log: 28,
                search_log: 4,
                strategy,
                ..CompressionParameters::for_level(3, None, 0)
            };
            let params = adjust_compression_parameters(params, source, dict, mode, row);
            (params.window_log, params.chain_log, params.hash_log)
        };
        assert_eq!(
            adjust(Strategy::Fast, Some(0), 0, Unknown, Auto),
            (10, 6, 7)
        );
        assert_eq!(adjust(Strategy::Fast, None, 0, Unknown, Auto), (27, 28, 30));
        assert_eq!(
            adjust(Strategy::Fast, None, 0, CreateDictionary, Auto),
            (27, 24, 24)
        );
        assert_eq!(
            adjust(Strategy::DoubleFast, None, 8192, CreateDictionary, Auto),
            (14, 14, 15)
        );
        assert_eq!(
            adjust(Strategy::DoubleFast, Some(513), 8192, Attach, Auto),
            (10, 10, 11)
        );
        assert_eq!(
            adjust(Strategy::BtOpt, Some(513), 8192, NoAttach, Auto),
            (14, 15, 15)
        );
        assert_eq!(
            adjust(Strategy::Lazy2, None, 0, NoAttach, Auto),
            (27, 28, 28)
        );
        assert_eq!(
            adjust(Strategy::Lazy2, None, 0, NoAttach, Disable),
            (27, 28, 30)
        );
    }

    #[test]
    fn local_dictionary_footprint_excludes_referenced_bytes() {
        assert_eq!(sizeof_local_dictionary(None, Some(4096), true), 4096);
        assert_eq!(sizeof_local_dictionary(Some(13), Some(4096), true), 4109);
        assert_eq!(sizeof_local_dictionary(Some(13), None, false), 13);
    }

    #[test]
    fn input_hint_uses_the_applied_stream_mode() {
        let mut encoder = encoder_for_option_tests();
        encoder.applied_parameters = Some(applied_for_stream_tests(&encoder));
        encoder.block_size_max = 64;
        encoder.input_target = 65;
        encoder.input_buffer.resize(60, 0);
        assert_eq!(encoder.next_input_size_hint_mt_or_st(), 5);
        encoder.input_buffer.resize(65, 0);
        assert_eq!(encoder.next_input_size_hint_mt_or_st(), 64);

        let applied = encoder.applied_parameters.as_mut().unwrap();
        applied.tuning.input_buffer_mode = BufferMode::Stable;
        encoder.stable_input_not_consumed = 60;
        assert_eq!(encoder.next_input_size_hint_mt_or_st(), 4);

        let applied = encoder.applied_parameters.as_mut().unwrap();
        applied.options.workers.workers = 1;
        applied.options.workers.job_size = Some(mt::MIN_JOB_SIZE);
        let mut mt = mt::MtContext::new(1, None).unwrap();
        mt.init_stream(
            applied.options,
            applied.compression,
            None,
            None,
            Arc::new(|_, _| unreachable!("partial input does not submit a job")),
            None,
        )
        .unwrap();
        let mut output = [];
        assert!(mt
            .compress_stream(b"abc", &mut output, EndDirective::Continue)
            .status
            .is_ok());
        encoder.mt_context = Some(Box::new(mt));
        assert_eq!(
            encoder.next_input_size_hint_mt_or_st(),
            mt::MIN_JOB_SIZE - 3
        );
    }

    #[test]
    fn stable_buffers_allow_input_growth_but_reject_cursor_or_capacity_changes() {
        let mut encoder = encoder_for_option_tests();
        let mut applied = applied_for_stream_tests(&encoder);
        applied.tuning.input_buffer_mode = BufferMode::Stable;
        applied.tuning.output_buffer_mode = BufferMode::Stable;
        encoder.applied_parameters = Some(applied);

        let source = StableInputSource::Fixed(Arc::from(&b"input"[..]));
        encoder
            .set_buffer_expectations(
                Some(StableInputCursor {
                    source: source.clone(),
                    positions: 1..3,
                }),
                40,
            )
            .unwrap();
        let mut input = StableInputCursor {
            source,
            positions: 1..5,
        };
        let violation = Err(CodecError::StabilityConditionViolated);
        assert_eq!(encoder.check_buffer_stability(Some(&input), 40), Ok(()));
        assert_eq!(encoder.check_buffer_stability(Some(&input), 41), violation);
        input.positions.start = 2;
        assert_eq!(encoder.check_buffer_stability(Some(&input), 40), violation);
        input.positions.start = 1;
        input.source = StableInputSource::Fixed(Arc::from(&b"input"[..]));
        assert_eq!(encoder.check_buffer_stability(Some(&input), 40), violation);
    }

    #[test]
    fn bulk_options_preserve_auto_and_normalize_requested_values() {
        use EncoderParameter::*;

        let mut encoder = encoder_for_option_tests();
        let mut options = EncoderOptions {
            level: 0,
            source_size_hint: Some(0),
            target_compressed_block_size: Some(0),
            ..EncoderOptions::default()
        };
        options.search.window_log = Some(0);
        options.workers.job_size = Some(0);
        options.workers.overlap_log = Some(0);
        encoder.set_options(options).unwrap();
        assert_eq!(*encoder.options(), EncoderOptions::default());

        options.level = i32::MIN;
        options.source_size_hint = Some(i32::MAX as u64);
        options.target_compressed_block_size = Some(1);
        options.workers.workers = usize::MAX;
        options.workers.job_size = Some(1);
        options.workers.overlap_log = Some(u32::MAX);
        encoder.set_options(options).unwrap();
        assert_eq!(
            encoder.get_parameter(CompressionLevel),
            MIN_COMPRESSION_LEVEL
        );
        assert_eq!(encoder.get_parameter(SourceSizeHint), i32::MAX);
        assert_eq!(encoder.get_parameter(TargetCompressedBlockSize), 1340);
        assert_eq!(
            encoder.get_parameter(Workers),
            *parameter_bounds(Workers).end()
        );
        assert_eq!(encoder.get_parameter(JobSize), 512 * 1024);
        assert_eq!(encoder.get_parameter(OverlapLog), 9);

        options.workers.job_size = Some(usize::MAX);
        encoder.set_options(options).unwrap();
        assert_eq!(
            encoder.get_parameter(JobSize),
            *parameter_bounds(JobSize).end()
        );
    }

    #[test]
    fn bulk_options_reject_invalid_values_without_replacing_current_options() {
        let mut encoder = encoder_for_option_tests();
        let initial = *encoder.options();
        let mut bad_window = initial;
        bad_window.search.window_log = Some(1);
        for invalid in [
            bad_window,
            EncoderOptions {
                source_size_hint: Some(1 << 32),
                ..initial
            },
            EncoderOptions {
                target_compressed_block_size: Some(MAX_BLOCK_SIZE + 1),
                ..initial
            },
        ] {
            let options = EncoderOptions {
                level: 9,
                ..invalid
            };
            assert_eq!(
                encoder.set_options(options),
                Err(CodecError::ParameterOutOfBounds)
            );
            assert_eq!(*encoder.options(), initial);
        }
    }

    #[test]
    fn pledge_distinguishes_empty_from_unknown_and_cannot_change_midstream() {
        let mut encoder = encoder_for_option_tests();
        for (requested, expected) in [
            (Some(0), Some(0)),
            (Some(u64::MAX - 1), Some(u64::MAX - 1)),
            (Some(u64::MAX), None),
            (Some(17), Some(17)),
            (None, None),
        ] {
            encoder.set_pledged_size(requested).unwrap();
            assert_eq!(encoder.pledged_size, expected);
        }

        encoder.set_pledged_size(Some(17)).unwrap();
        encoder.stream_stage = StreamStage::Load;
        assert_eq!(encoder.set_pledged_size(None), Err(CodecError::WrongStage));
        assert_eq!(encoder.pledged_size, Some(17));
    }

    #[test]
    fn bulk_options_cannot_replace_requested_settings_during_a_flush() {
        let mut encoder = encoder_for_option_tests();
        let initial = EncoderOptions {
            level: 9,
            ..EncoderOptions::default()
        };
        encoder.set_options(initial).unwrap();
        encoder.stream_stage = StreamStage::Flush;
        assert_eq!(
            encoder.set_options(EncoderOptions::default()),
            Err(CodecError::WrongStage)
        );
        assert_eq!(encoder.get_parameter(EncoderParameter::CompressionLevel), 9);
    }

    #[test]
    fn requested_bounds_distinguish_rejection_from_clamping() {
        assert_eq!(
            check_encoder_bounds(EncoderParameter::WindowLog, 0),
            Err(CodecError::ParameterOutOfBounds)
        );
        assert_eq!(
            check_encoder_bounds(EncoderParameter::WindowLog, 10),
            Ok(())
        );
        assert_eq!(
            clamp_typed_parameter(EncoderParameter::WindowLog, u32::MAX),
            10
        );
        assert_eq!(
            clamp_parameter(EncoderParameter::CompressionLevel, i32::MIN),
            MIN_COMPRESSION_LEVEL
        );
        assert_eq!(
            clamp_parameter(EncoderParameter::CompressionLevel, i32::MAX),
            MAX_COMPRESSION_LEVEL
        );
        assert!(is_update_authorized(EncoderParameter::HashLog));
        assert!(is_update_authorized(EncoderParameter::BlockSplitterLevel));
        assert!(!is_update_authorized(EncoderParameter::WindowLog));
        assert!(!is_update_authorized(EncoderParameter::Workers));
    }

    #[test]
    fn parameter_queries_preserve_requested_and_automatic_settings() {
        let mut options = EncoderOptions {
            level: -5,
            ..EncoderOptions::default()
        };
        options.frame.write_dictionary_id = false;
        options.workers.workers = 4;
        options.workers.job_size = Some(512 * 1024);
        let tuning = ContextTuning {
            force_window: false,
            dictionary_attachment: DictionaryAttachPolicy::Reload,
            input_buffer_mode: BufferMode::Stable,
            output_buffer_mode: BufferMode::Buffered,
            post_block_splitter: ParameterSwitch::Auto,
            max_block_size: None,
            deterministic_ref_prefix: false,
            prefetch_dictionary_tables: ParameterSwitch::Disable,
            search_for_external_repcodes: ParameterSwitch::Auto,
        };
        for (parameter, expected) in [
            (EncoderParameter::CompressionLevel, -5),
            (EncoderParameter::WindowLog, 0),
            (EncoderParameter::DictionaryIdFlag, 0),
            (EncoderParameter::Workers, 4),
            (EncoderParameter::JobSize, 512 * 1024),
            (EncoderParameter::DictionaryAttachment, 3),
            (EncoderParameter::StableInput, 1),
            (EncoderParameter::StableOutput, 0),
            (EncoderParameter::MaxBlockSize, 0),
            (EncoderParameter::PrefetchDictionaryTables, 2),
        ] {
            assert_eq!(
                get_context_parameter(&options, &tuning, parameter),
                expected
            );
        }
    }

    #[test]
    fn table_log_adjustments_account_for_dictionary_and_tree_slots() {
        assert_eq!(dict_and_window_log(12, 3500, 0), 12);
        assert_eq!(dict_and_window_log(12, 3000, 1024), 12);
        assert_eq!(dict_and_window_log(12, 3500, 1024), 13);
        let max_log = *CompressionParameters::WINDOW_LOG_RANGE.end();
        assert_eq!(dict_and_window_log(max_log, 1, 1u64 << max_log), max_log);
        assert_eq!(cycle_log(16, Strategy::Lazy2), 16);
        assert_eq!(cycle_log(16, Strategy::BtLazy2), 15);
    }

    #[test]
    fn search_overrides_do_not_replace_unset_or_zero_fields() {
        let mut parameters = CompressionParameters::for_level(-5, None, 0);
        let expected = CompressionParameters {
            hash_log: 17,
            strategy: Strategy::DoubleFast,
            ..parameters
        };
        override_compression_parameters(
            &mut parameters,
            SearchOverrides {
                hash_log: Some(17),
                target_length: Some(0),
                strategy: Some(Strategy::DoubleFast),
                ..SearchOverrides::default()
            },
        );
        assert_equal_compression_parameters(parameters, expected);
        assert_eq!(parameters, expected);
    }

    #[test]
    fn block_reset_invalidates_prior_entropy_and_restores_repeat_offsets() {
        let mut block = CompressedBlockState {
            repeat_offsets: [2, 3, 5],
            ..CompressedBlockState::default()
        };
        block.entropy.fse.offset = FseEncodingTable::Valid(fse::EncodeTable::rle(1));
        reset_compressed_block_state(&mut block);
        assert_eq!(block.repeat_offsets, INITIAL_REPEAT_OFFSETS);
        assert!(matches!(block.entropy.fse.offset, FseEncodingTable::Empty));
    }

    #[test]
    fn match_reset_keeps_table_storage_but_excludes_old_history() {
        let mut state = MatchState {
            window: Window {
                next_index: 16,
                ..Window::default()
            },
            loaded_dictionary_end: Some(12),
            next_to_update: 15,
            hash_log3: 0,
            row_hash_log: 0,
            tags: vec![],
            hash_cache: [0; ROW_HASH_CACHE_SIZE],
            hash_salt: 0x0123_4567_89AB_CDEF,
            hash_salt_entropy: 0xFEDC_BA98,
            hash_table: vec![12],
            hash_table3: vec![],
            chain_table: vec![],
            force_non_contiguous: false,
            dedicated_dictionary_search: false,
            optimal: None,
            dictionary_match_state: None,
            parameters: CompressionParameters::for_level(3, None, 0),
            ldm_sequences: None,
            prefetch_dictionary_tables: false,
            lazy_skipping: false,
        };
        invalidate_match_state(&mut state);
        assert_eq!(state.window.low_limit, 16);
        assert_eq!(state.window.dictionary_limit, 16);
        assert_eq!(state.next_to_update, 16);
        assert_eq!(state.loaded_dictionary_end, None);
        assert_eq!(state.hash_table, [12]);
        advance_hash_salt(&mut state);
        assert_eq!(state.hash_salt, 0xA777_2B29_19C4_0B1C);
    }
}

#[cfg(test)]
mod sequence_store_tests {
    use super::*;

    #[test]
    fn external_sequence_validation_changes_bounds_when_the_window_fills() {
        let window_log = 10;
        let window_size = 1 << window_log;
        let dictionary_size = 32;
        let offset_base = offset_to_offbase((window_size + dictionary_size) as u32);
        let invalid = Err(CodecError::InvalidExternalSequences);
        let validate = |base, length, min_match, position, has_producer| {
            validate_sequence(
                base,
                length,
                min_match,
                position,
                window_log,
                dictionary_size,
                has_producer,
            )
        };
        assert_eq!(validate(offset_base, 4, 4, window_size, false), Ok(()));
        assert_eq!(validate(offset_base + 1, 4, 4, window_size, false), invalid);
        assert_eq!(validate(offset_base, 4, 4, window_size + 1, false), invalid);
        assert_eq!(validate(offset_base, 3, 4, window_size, false), invalid);
        assert_eq!(validate(offset_base, 3, 4, window_size, true), Ok(()));
        assert_eq!(validate(offset_base, 3, 3, window_size, false), Ok(()));
    }

    #[test]
    fn external_repeat_codes_obey_literal_mode_and_first_match_precedence() {
        let repeats = [8, 7, 5];
        assert_eq!(finalize_off_base(8, &repeats, false), REPCODE1_TO_OFFBASE);
        assert_eq!(finalize_off_base(7, &repeats, false), REPCODE2_TO_OFFBASE);
        assert_eq!(finalize_off_base(5, &repeats, false), REPCODE3_TO_OFFBASE);
        assert_eq!(finalize_off_base(7, &repeats, true), REPCODE1_TO_OFFBASE);
        assert_eq!(finalize_off_base(5, &repeats, true), REPCODE2_TO_OFFBASE);
        assert_eq!(finalize_off_base(7, &[8, 4, 5], true), REPCODE3_TO_OFFBASE);
        assert_eq!(finalize_off_base(8, &repeats, true), offset_to_offbase(8));
    }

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
pub mod double_fast;
pub mod fast;
pub mod ldm;
pub mod literals;
pub mod opt;

impl Encoder {
    /// Builds the sequence store for a block already registered in the match window.
    fn build_seq_store(&mut self, src: &[u8], block_start: u32) -> Result<BuildSeqStore> {
        self.build_seq_store_inner(src, block_start, false)
    }

    fn build_seq_store_inner(
        &mut self,
        src: &[u8],
        block_start: u32,
        allow_external_all_literals: bool,
    ) -> Result<BuildSeqStore> {
        use crate::wire::MIN_COMPRESSED_BLOCK_SIZE;

        if src.len() > MAX_BLOCK_SIZE {
            return Err(CodecError::WrongSourceSize);
        }
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        let block = self.block_state.as_mut().ok_or(CodecError::WrongStage)?;
        let state = &mut block.match_state;
        let strategy = params.compression.strategy;
        assert_equal_compression_parameters(params.compression, state.parameters);
        if src.len() < MIN_COMPRESSED_BLOCK_SIZE + BLOCK_HEADER_SIZE + 2 {
            if strategy >= Strategy::BtOpt {
                ldm::skip_raw_seq_store_bytes(&mut self.external_sequences, src.len());
            } else {
                ldm::skip_sequences(
                    &mut self.external_sequences,
                    src.len(),
                    params.compression.min_match,
                );
            }
            return Ok(BuildSeqStore::NoCompress);
        }

        reset_seq_store(&mut self.sequence_store);
        if let Some(optimal) = state.optimal.as_mut() {
            optimal.symbol_costs = Some(Arc::new(block.previous.entropy.clone()));
            optimal.literal_compression = params.options.literal_compression;
        }
        debug_assert!(
            state.dictionary_match_state.is_none()
                || state.loaded_dictionary_end == Some(state.window.dictionary_limit)
        );
        let gap = block_start.saturating_sub(state.next_to_update);
        if gap > 384 {
            state.next_to_update = block_start - (gap - 384).min(192);
        }

        block.candidate.repeat_offsets = block.previous.repeat_offsets;
        let reps = &mut block.candidate.repeat_offsets;
        let row = params.options.row_match_finder;
        let block_end = block_start
            .checked_add(src.len() as u32)
            .ok_or(CodecError::FrameIndexTooLarge)?;
        let producer = match &mut self.applied_producer {
            AppliedSequenceProducer::None => None,
            AppliedSequenceProducer::Requested => Some(
                self.requested_producer
                    .as_mut()
                    .expect("frame uses the requested producer"),
            ),
            AppliedSequenceProducer::Retained(producer) => Some(producer),
        };
        let trailing = if self.external_sequences.position < self.external_sequences.sequences.len()
        {
            debug_assert_ne!(params.ldm.mode, ParameterSwitch::Enable);
            if producer.is_some() {
                return Err(CodecError::UnsupportedParameterCombination);
            }
            ldm::block_compress(
                &mut self.external_sequences,
                state,
                &mut self.sequence_store,
                reps,
                row,
                block_start,
                src,
            )?
        } else if params.ldm.mode == ParameterSwitch::Enable {
            if producer.is_some() {
                return Err(CodecError::UnsupportedParameterCombination);
            }
            let ldm_state = self
                .ldm_state
                .as_deref_mut()
                .ok_or(CodecError::WrongStage)?;
            // The two history windows can rebase independently.
            let ldm_start = state
                .window
                .next_index
                .checked_sub(u64::from(block_start))
                .and_then(|distance| ldm_state.window.next_index.checked_sub(distance))
                .ok_or(CodecError::WrongSourceBuffer)?;
            let raw = &mut self.ldm_sequences;
            raw.sequences.clear();
            raw.position = 0;
            raw.position_in_sequence = 0;
            ldm::generate_sequences(ldm_state, raw, &params.ldm, ldm_start, src)?;
            let trailing = ldm::block_compress(
                raw,
                state,
                &mut self.sequence_store,
                reps,
                row,
                block_start,
                src,
            )?;
            debug_assert_eq!(raw.position, raw.sequences.len());
            trailing
        } else {
            if let Some(producer) = producer {
                let output = &mut self.producer_output;
                let capacity = sequence_bound(self.block_size_max.max(src.len()));
                if output.len() < capacity {
                    output.try_reserve_exact(capacity - output.len())?;
                    output.resize(capacity, Sequence::default());
                }
                let output = &mut output[..capacity];
                let produced = producer.produce(
                    src,
                    &[],
                    params.options.level,
                    1usize << params.compression.window_log,
                    output,
                );
                match post_process_sequence_producer_result(output, produced, src.len()) {
                    Ok(count) => {
                        if fast_sequence_length_sum(&output[..count]) > src.len() {
                            return Err(CodecError::InvalidExternalSequences);
                        }
                        let rep_search = params.tuning.search_for_external_repcodes;
                        let output = std::mem::take(&mut self.producer_output);
                        let copied = self.transfer_sequences_with_block_delimiter(
                            &mut SequencePosition::default(),
                            &output[..count],
                            src,
                            rep_search,
                            true,
                        );
                        self.producer_output = output;
                        copied?;
                        self.block_state
                            .as_mut()
                            .ok_or(CodecError::WrongStage)?
                            .match_state
                            .ldm_sequences = None;
                        return Ok(BuildSeqStore::Compress);
                    }
                    Err(error) if !params.options.sequence_producer_fallback => return Err(error),
                    Err(_) => {}
                }
            }
            state.ldm_sequences = None;
            let dictionary = state.dict_mode();
            let store = &mut self.sequence_store;
            if u64::from(block_end) == state.window.next_index {
                select_block_compressor(strategy, row, dictionary)?(state, store, reps, src)?
            } else {
                let range = block_start..block_end;
                match strategy {
                    Strategy::Fast => {
                        fast::compress_block_fast_at(state, store, reps, range, dictionary)?
                    }
                    Strategy::DoubleFast => double_fast::compress_block_double_fast_at(
                        state, store, reps, range, dictionary,
                    )?,
                    Strategy::BtOpt | Strategy::BtUltra | Strategy::BtUltra2 => {
                        let strategy = if strategy == Strategy::BtUltra2
                            && dictionary != DictionaryMode::None
                        {
                            Strategy::BtUltra
                        } else {
                            strategy
                        };
                        opt::compress_block_at(
                            state,
                            store,
                            reps,
                            src,
                            block_start,
                            strategy,
                            dictionary,
                        )?
                    }
                    _ => lazy::select_block_compressor_at(
                        strategy,
                        dictionary,
                        row_match_finder_used(strategy, row),
                    )
                    .ok_or(CodecError::UnsupportedParameterCombination)?(
                        state, store, reps, range,
                    )?,
                }
            }
        };
        let tail = src
            .len()
            .checked_sub(trailing)
            .ok_or(CodecError::WrongSourceSize)?;
        if allow_external_all_literals
            && tail == 0
            && self.sequence_store.sequences.is_empty()
            && self.sequence_store.literals.is_empty()
        {
            if trailing > self.sequence_store.max_literals {
                return Err(CodecError::WorkspaceTooSmall);
            }
            return Ok(BuildSeqStore::AllLiterals);
        }
        store_last_literals(&mut self.sequence_store, &src[tail..])?;
        validate_seq_store(&self.sequence_store, &params.compression);
        Ok(BuildSeqStore::Compress)
    }
}

fn copy_block_sequences(
    collector: &mut SequenceCollector,
    store: &SequenceStore,
    mut reps: Repcodes,
) -> Result<()> {
    let count = store.sequences.len() + 1;
    if count
        > collector
            .max_sequences
            .saturating_sub(collector.sequences.len())
    {
        return Err(CodecError::DestinationTooSmall);
    }
    collector.sequences.try_reserve(count)?;
    let mut literal_count = 0;
    for (index, seq) in store.sequences.iter().enumerate() {
        let length = store.sequence_length(index).expect("stored sequence");
        let (offset, repeat) = if offbase_is_repcode(seq.offset_base) {
            (
                resolve_repcode_to_raw_offset(&reps, seq.offset_base, length.literal_length == 0),
                Some(offbase_to_repcode(seq.offset_base)),
            )
        } else {
            (offbase_to_offset(seq.offset_base), None)
        };
        collector.sequences.push(Sequence {
            offset,
            literal_length: length.literal_length,
            match_length: length.match_length,
            repeat,
        });
        // The reference exporter resolves the full length, then advances using the stored low bits.
        update_rep(&mut reps, seq.offset_base, seq.literal_length == 0);
        literal_count += length.literal_length;
    }
    let trailing = store
        .literals
        .len()
        .checked_sub(literal_count as usize)
        .ok_or(CodecError::WrongSourceSize)?;
    collector.sequences.push(Sequence {
        literal_length: trailing as u32,
        ..Sequence::default()
    });
    Ok(())
}

pub const fn sequence_bound(source_size: usize) -> usize {
    Sequence::bound(source_size)
}

/// Removes explicit block delimiters in place and returns the length of the compacted prefix.
/// Delimiter literals carry into the next match; final trailing literals are implicit.
pub fn merge_block_delimiters(sequences: &mut [Sequence]) -> usize {
    let mut written = 0;
    for read in 0..sequences.len() {
        let sequence = sequences[read];
        if sequence.offset == 0 && sequence.match_length == 0 {
            if let Some(next) = sequences.get_mut(read + 1) {
                next.literal_length = next.literal_length.wrapping_add(sequence.literal_length);
            }
        } else {
            sequences[written] = sequence;
            written += 1;
        }
    }
    written
}

fn is_rle(src: &[u8]) -> bool {
    src.split_first()
        .is_some_and(|(first, rest)| rest.iter().all(|byte| byte == first))
}

fn maybe_rle(store: &SequenceStore) -> bool {
    store.sequences.len() < 4 && store.literals.len() < 10
}

fn confirm_repcodes_and_entropy_tables(state: &mut BlockState) {
    std::mem::swap(&mut state.previous, &mut state.candidate);
}

fn write_block_header(
    dst: &mut [u8],
    compressed_size: usize,
    block_size: usize,
    last: bool,
) -> Result<()> {
    use crate::bytes::ByteWriter;
    use crate::wire::BlockType;

    let (kind, size) = if compressed_size == 1 {
        (BlockType::Rle, block_size)
    } else {
        (BlockType::Compressed, compressed_size)
    };
    ByteWriter::new(dst).write_le_u24(((size as u32) << 3) | ((kind as u32) << 1) | u32::from(last))
}

const COMPRESS_LITERALS_SIZE_MIN: usize = 63;

fn build_block_entropy_stats_literals(
    literals: &[u8],
    previous: &HuffmanEncodingTables,
    next: &mut HuffmanEncodingTables,
    disabled: bool,
    optimal_depth: bool,
) -> Result<HuffmanMetadata> {
    let mut metadata = HuffmanMetadata {
        mode: SymbolEncoding::Basic,
        description: [0; MAX_HUFFMAN_HEADER_SIZE],
        description_len: 0,
    };
    next.clone_from(previous);
    let minimum = if matches!(previous.table, RepeatTable::Valid(_)) {
        6
    } else {
        COMPRESS_LITERALS_SIZE_MIN
    };
    if disabled || literals.len() <= minimum {
        return Ok(metadata);
    }

    let hist = crate::histogram::count(literals, u8::MAX)?;
    let largest = hist.max_count as usize;
    if largest == literals.len() {
        metadata.mode = SymbolEncoding::Rle;
        return Ok(metadata);
    }
    if largest <= (literals.len() >> 7) + 4 {
        return Ok(metadata);
    }

    let counts = &hist.counts[..=usize::from(hist.max_symbol)];
    let log = huffman::optimal_table_log(counts, huffman::DEFAULT_TABLE_LOG, optimal_depth)?;
    let table = huffman::EncodeTable::from_counts(counts, log)?;
    let new_size = table.estimate_size(counts)?.ok_or(CodecError::Generic)?;
    let description = table.write_header(&mut metadata.description);
    let (new_cost, overhead_threshold) = match &description {
        Ok(size) => (new_size + size, size + 12),
        Err(error) => {
            // The reference compares sizes before checking the header writer's error.
            let code = usize::from(*error as u8);
            (new_size.wrapping_sub(code), 12usize.wrapping_sub(code))
        }
    };
    if let RepeatTable::Check(table) | RepeatTable::Valid(table) = &previous.table {
        if table.estimate_size(counts)?.is_some_and(|old_size| {
            old_size < literals.len()
                && (old_size <= new_cost || overhead_threshold >= literals.len())
        }) {
            metadata.mode = SymbolEncoding::Repeat;
            return Ok(metadata);
        }
    }
    if new_cost < literals.len() {
        metadata.mode = SymbolEncoding::Compressed;
        metadata.description_len = description?;
        next.table = RepeatTable::Check(table);
    }
    Ok(metadata)
}

fn build_dummy_sequences_statistics(next: &mut FseEncodingTables) -> SequenceEncodingStats {
    *next = FseEncodingTables::default();
    SequenceEncodingStats {
        literal_length_mode: SymbolEncoding::Basic,
        offset_mode: SymbolEncoding::Basic,
        match_length_mode: SymbolEncoding::Basic,
        description_size: 0,
        last_count_size: 0,
        long_offsets: false,
    }
}

fn build_block_entropy_stats_sequences(
    store: &mut SequenceStore,
    previous: &FseEncodingTables,
    next: &mut FseEncodingTables,
    strategy: Strategy,
) -> Result<FseMetadata> {
    let mut descriptions = [0; MAX_FSE_HEADERS_SIZE];
    let stats = if store.sequences.is_empty() {
        seq_to_codes(store);
        build_dummy_sequences_statistics(next)
    } else {
        build_sequences_statistics(store, previous, next, &mut descriptions, strategy)?
    };
    Ok(FseMetadata {
        literal_length_mode: stats.literal_length_mode,
        offset_mode: stats.offset_mode,
        match_length_mode: stats.match_length_mode,
        descriptions,
        descriptions_len: stats.description_size,
        last_count_size: stats.last_count_size,
    })
}

fn build_block_entropy_stats(
    store: &mut SequenceStore,
    previous: &CompressionEntropyTables,
    next: &mut CompressionEntropyTables,
    params: &ContextParameters,
    _workspace: &mut [u32],
) -> Result<BlockEntropyMetadata> {
    build_block_entropy_stats_internal(None, store, previous, next, params)
}

fn build_block_entropy_stats_internal(
    external_literals: Option<&[u8]>,
    store: &mut SequenceStore,
    previous: &CompressionEntropyTables,
    next: &mut CompressionEntropyTables,
    params: &ContextParameters,
) -> Result<BlockEntropyMetadata> {
    let strategy = params.compression.strategy;
    let huffman = build_block_entropy_stats_literals(
        external_literals.unwrap_or(&store.literals),
        &previous.huffman,
        &mut next.huffman,
        literals_compression_is_disabled(params.options.literal_compression, &params.compression),
        strategy >= Strategy::BtUltra,
    )?;
    let fse = build_block_entropy_stats_sequences(store, &previous.fse, &mut next.fse, strategy)?;
    Ok(BlockEntropyMetadata { huffman, fse })
}

fn estimate_block_size_literal(
    literals: &[u8],
    huffman: &HuffmanEncodingTables,
    metadata: &HuffmanMetadata,
    write_entropy: bool,
) -> Result<usize> {
    let size = literals.len();
    match metadata.mode {
        SymbolEncoding::Basic => Ok(size),
        SymbolEncoding::Rle => Ok(1),
        SymbolEncoding::Compressed | SymbolEncoding::Repeat => {
            let hist = crate::histogram::count(literals, u8::MAX)?;
            let table = match &huffman.table {
                RepeatTable::Check(table) | RepeatTable::Valid(table) => table,
                RepeatTable::None => return Err(CodecError::MissingInitialization),
            };
            let bytes = table
                .estimate_size(&hist.counts)?
                .ok_or(CodecError::Generic)?;
            let header = 3 + usize::from(size >= 1024) + usize::from(size >= 16 * 1024);
            let jump_table = if size < 256 { 0 } else { 6 };
            let description = if write_entropy {
                metadata.description_len
            } else {
                0
            };
            Ok(bytes + header + jump_table + description)
        }
    }
}

fn estimate_block_size_symbol_type(
    mode: SymbolEncoding,
    codes: &[u8],
    alphabet: SequenceAlphabet,
    table: &FseEncodingTable,
) -> Result<usize> {
    let hist = crate::histogram::count(codes, alphabet.max_symbol())?;
    let counts = &hist.counts[..=usize::from(hist.max_symbol)];
    let bits = match mode {
        SymbolEncoding::Basic => sequences::cross_entropy_cost(alphabet.predefined_model(), counts),
        SymbolEncoding::Rle => Ok(0),
        SymbolEncoding::Compressed | SymbolEncoding::Repeat => match table {
            FseEncodingTable::CurrentOnly(table)
            | FseEncodingTable::Check(table)
            | FseEncodingTable::Valid(table) => sequences::fse_bit_cost(table, counts),
            FseEncodingTable::Empty => Err(CodecError::MissingInitialization),
        },
    };
    let Ok(mut bits) = bits else {
        // An unrepresentable estimate should not make this split look cheap.
        return Ok(codes.len() * 10);
    };
    for &code in codes {
        bits += usize::from(alphabet.extra_bits(code)?);
    }
    Ok(bits >> 3)
}

fn estimate_block_size_sequences(
    store: &SequenceStore,
    tables: &FseEncodingTables,
    metadata: &FseMetadata,
    write_entropy: bool,
) -> Result<usize> {
    let count = store.sequences.len();
    let header =
        2 + usize::from(count >= 128) + usize::from(count >= crate::wire::LONG_SEQUENCE_COUNT_BASE);
    let offset = estimate_block_size_symbol_type(
        metadata.offset_mode,
        &store.offset_codes,
        SequenceAlphabet::Offset,
        &tables.offset,
    )?;
    let literal_length = estimate_block_size_symbol_type(
        metadata.literal_length_mode,
        &store.literal_length_codes,
        SequenceAlphabet::LiteralLength,
        &tables.literal_length,
    )?;
    let match_length = estimate_block_size_symbol_type(
        metadata.match_length_mode,
        &store.match_length_codes,
        SequenceAlphabet::MatchLength,
        &tables.match_length,
    )?;
    let descriptions = if write_entropy {
        metadata.descriptions_len
    } else {
        0
    };
    Ok(header + offset + literal_length + match_length + descriptions)
}

fn estimate_block_size(
    literals: &[u8],
    store: &SequenceStore,
    tables: &CompressionEntropyTables,
    metadata: &BlockEntropyMetadata,
    write_literal_entropy: bool,
    write_sequence_entropy: bool,
) -> Result<usize> {
    let literals = estimate_block_size_literal(
        literals,
        &tables.huffman,
        &metadata.huffman,
        write_literal_entropy,
    )?;
    let sequences =
        estimate_block_size_sequences(store, &tables.fse, &metadata.fse, write_sequence_entropy)?;
    Ok(literals + sequences + BLOCK_HEADER_SIZE)
}

fn build_entropy_statistics_and_estimate_sub_block_size(
    store: &SequenceStore,
    chunk: &SequenceChunk,
    block: &mut BlockState,
    params: &ContextParameters,
) -> Result<usize> {
    let literals = &store.literals[chunk.literals.clone()];
    let mut sequences = chunk.copy_sequences(store)?;
    let entropy = &mut block.candidate.entropy;
    let metadata = build_block_entropy_stats_internal(
        Some(literals),
        &mut sequences,
        &block.previous.entropy,
        entropy,
        params,
    )?;
    estimate_block_size(
        literals,
        &sequences,
        entropy,
        &metadata,
        metadata.huffman.mode == SymbolEncoding::Compressed,
        true,
    )
}

fn count_seq_store_literals_bytes(store: &SequenceStore, range: Range<usize>) -> usize {
    let extra = match store.long_length {
        LongLength::Literal(index) if range.contains(&index) => 1 << 16,
        _ => 0,
    };
    extra
        + store.sequences[range]
            .iter()
            .map(|seq| usize::from(seq.literal_length))
            .sum::<usize>()
}

fn count_seq_store_match_bytes(store: &SequenceStore, range: Range<usize>) -> usize {
    let extra = match store.long_length {
        LongLength::Match(index) if range.contains(&index) => 1 << 16,
        _ => 0,
    };
    extra
        + store.sequences[range]
            .iter()
            .map(|seq| usize::from(seq.match_length_base) + MIN_MATCH as usize)
            .sum::<usize>()
}

fn derive_seq_store_chunk(store: &SequenceStore, sequences: Range<usize>) -> SequenceChunk {
    let start = count_seq_store_literals_bytes(store, 0..sequences.start);
    let end = if sequences.end == store.sequences.len() {
        store.literals.len()
    } else {
        start + count_seq_store_literals_bytes(store, sequences.clone())
    };
    SequenceChunk {
        sequences,
        literals: start..end,
    }
}

impl SequenceChunk {
    fn copy_sequences(&self, original: &SequenceStore) -> Result<SequenceStore> {
        let sequences = &original.sequences[self.sequences.clone()];
        let start = self.sequences.start;
        let long_length = match original.long_length {
            LongLength::Literal(index) if self.sequences.contains(&index) => {
                LongLength::Literal(index - start)
            }
            LongLength::Match(index) if self.sequences.contains(&index) => {
                LongLength::Match(index - start)
            }
            _ => LongLength::None,
        };
        let mut store = SequenceStore {
            max_sequences: sequences.len(),
            max_literals: self.literals.len(),
            long_length,
            ..SequenceStore::default()
        };
        store.sequences.try_reserve_exact(sequences.len())?;
        store.sequences.extend_from_slice(sequences);
        Ok(store)
    }
}

fn resolve_repcode_to_raw_offset(
    reps: &Repcodes,
    offset_base: u32,
    zero_literal_length: bool,
) -> u32 {
    let index = offbase_to_repcode(offset_base) as usize - 1 + usize::from(zero_literal_length);
    if index == REPEAT_OFFSET_COUNT {
        reps[0].wrapping_sub(1)
    } else {
        reps[index]
    }
}

fn seq_store_resolve_off_codes(
    store: &mut SequenceStore,
    decoder_reps: &mut Repcodes,
    compressor_reps: &mut Repcodes,
) {
    for (index, seq) in store.sequences.iter_mut().enumerate() {
        let zero_literals =
            seq.literal_length == 0 && store.long_length != LongLength::Literal(index);
        let original = seq.offset_base;
        if offbase_is_repcode(original) {
            let decoded = resolve_repcode_to_raw_offset(decoder_reps, original, zero_literals);
            let expected = resolve_repcode_to_raw_offset(compressor_reps, original, zero_literals);
            if decoded != expected {
                seq.offset_base = offset_to_offbase(expected);
            }
        }
        update_rep(decoder_reps, seq.offset_base, zero_literals);
        update_rep(compressor_reps, original, zero_literals);
    }
}

fn recheck_offset_table(block: &mut BlockState) {
    let offset = &mut block.previous.entropy.fse.offset;
    if matches!(offset, FseEncodingTable::Valid(_)) {
        if let FseEncodingTable::Valid(table) = std::mem::take(offset) {
            *offset = FseEncodingTable::Check(table);
        }
    }
}

impl Encoder {
    fn compress_seq_store_single_block(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        last: bool,
        partition: Option<(&SequenceChunk, &mut Repcodes, &mut Repcodes)>,
    ) -> Result<usize> {
        let block = self.block_state.as_mut().ok_or(CodecError::WrongStage)?;
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        let mut chunk_store;
        let mut decoder_history = None;
        let store = if let Some((chunk, decoder_reps, compressor_reps)) = partition {
            chunk_store = chunk.copy_sequences(&self.sequence_store)?;
            store_last_literals(
                &mut chunk_store,
                &self.sequence_store.literals[chunk.literals.clone()],
            )?;
            let original = *decoder_reps;
            seq_store_resolve_off_codes(&mut chunk_store, decoder_reps, compressor_reps);
            decoder_history = Some((decoder_reps, original));
            &mut chunk_store
        } else {
            &mut self.sequence_store
        };

        let payload = dst
            .get_mut(BLOCK_HEADER_SIZE..)
            .ok_or(CodecError::DestinationTooSmall)?;
        let compressed = entropy_compress_seq_store(
            store,
            &block.previous.entropy,
            &mut block.candidate.entropy,
            params,
            payload,
            src.len(),
        )?;
        let rle = !self.first_block && compressed.unwrap_or(0) < 25 && is_rle(src);
        if let Some(collector) = self.sequence_collector.as_mut() {
            let original = decoder_history
                .as_ref()
                .map_or(block.previous.repeat_offsets, |(_, original)| *original);
            copy_block_sequences(collector, store, original)?;
            confirm_repcodes_and_entropy_tables(block);
            return Ok(0);
        }

        let written = if rle {
            rle_compress_block(dst, src[0], src.len(), last)?
        } else if let Some(size) = compressed {
            confirm_repcodes_and_entropy_tables(block);
            write_block_header(dst, size, src.len(), last)?;
            BLOCK_HEADER_SIZE + size
        } else {
            no_compress_block(dst, src, last)?
        };
        if rle || compressed.is_none() {
            if let Some((repeats, original)) = decoder_history {
                *repeats = original;
            }
        }
        recheck_offset_table(block);
        Ok(written)
    }
}

struct SeqStoreSplits {
    // The slot after the interior splits holds the final sequence index.
    positions: [usize; MAX_BLOCK_SPLITS + 1],
    count: usize,
}

const MIN_SEQUENCES_BLOCK_SPLITTING: usize = 300;

fn derive_block_splits_helper(
    splits: &mut SeqStoreSplits,
    range: Range<usize>,
    store: &SequenceStore,
    block: &mut BlockState,
    params: &ContextParameters,
) {
    if range.len() < MIN_SEQUENCES_BLOCK_SPLITTING || splits.count == MAX_BLOCK_SPLITS {
        return;
    }
    let mid = range.start + range.len() / 2;
    let full = derive_seq_store_chunk(store, range.clone());
    let left = derive_seq_store_chunk(store, range.start..mid);
    let right = derive_seq_store_chunk(store, mid..range.end);
    let estimate = |chunk: &SequenceChunk, block: &mut BlockState| {
        build_entropy_statistics_and_estimate_sub_block_size(store, chunk, block, params)
    };
    let (Ok(whole), Ok(first), Ok(second)) = (
        estimate(&full, block),
        estimate(&left, block),
        estimate(&right, block),
    ) else {
        return;
    };
    if first + second < whole {
        derive_block_splits_helper(splits, left.sequences, store, block, params);
        if splits.count < MAX_BLOCK_SPLITS {
            splits.positions[splits.count] = mid;
            splits.count += 1;
            derive_block_splits_helper(splits, right.sequences, store, block, params);
        }
    }
}

fn derive_block_splits(
    store: &SequenceStore,
    block: &mut BlockState,
    params: &ContextParameters,
) -> SeqStoreSplits {
    let mut splits = SeqStoreSplits {
        positions: [0; MAX_BLOCK_SPLITS + 1],
        count: 0,
    };
    let count = store.sequences.len();
    derive_block_splits_helper(&mut splits, 0..count, store, block, params);
    splits.positions[splits.count] = count;
    splits
}

impl Encoder {
    fn compress_block_split_block_internal(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        last: bool,
    ) -> Result<usize> {
        let block = self.block_state.as_mut().ok_or(CodecError::WrongStage)?;
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        let splits = derive_block_splits(&self.sequence_store, block, params);
        if splits.count == 0 {
            return self.compress_seq_store_single_block(dst, src, last, None);
        }

        // Only compressed partitions update decoder-visible repeat history.
        let mut decoder_reps = block.previous.repeat_offsets;
        let mut compressor_reps = decoder_reps;
        let mut start = 0;
        let mut source_pos = 0;
        let mut written = 0;
        for (partition, &end) in splits.positions[..=splits.count].iter().enumerate() {
            let chunk = derive_seq_store_chunk(&self.sequence_store, start..end);
            let size = chunk.literals.len()
                + count_seq_store_match_bytes(&self.sequence_store, chunk.sequences.clone());
            let source_end = source_pos + size;
            let part = src
                .get(source_pos..source_end)
                .ok_or(CodecError::WrongSourceSize)?;
            written += self.compress_seq_store_single_block(
                &mut dst[written..],
                part,
                last && partition == splits.count,
                Some((&chunk, &mut decoder_reps, &mut compressor_reps)),
            )?;
            source_pos = source_end;
            start = end;
        }
        debug_assert_eq!(source_pos, src.len());
        self.block_state
            .as_mut()
            .ok_or(CodecError::WrongStage)?
            .previous
            .repeat_offsets = decoder_reps;
        Ok(written)
    }

    fn compress_block_split_block(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        block_start: u32,
        last: bool,
    ) -> Result<usize> {
        if self.build_seq_store(src, block_start)? == BuildSeqStore::NoCompress {
            recheck_offset_table(self.block_state.as_mut().ok_or(CodecError::WrongStage)?);
            if self.sequence_collector.is_some() {
                return Err(CodecError::SequenceProducerFailed);
            }
            return no_compress_block(dst, src, last);
        }
        self.compress_block_split_block_internal(dst, src, last)
    }

    /// Writes only the payload; the frame driver handles raw blocks and headers.
    fn compress_block_internal(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        block_start: u32,
        frame: bool,
    ) -> Result<Option<usize>> {
        let outcome =
            self.build_seq_store_inner(src, block_start, self.sequence_collector.is_none())?;
        let block = self.block_state.as_mut().ok_or(CodecError::WrongStage)?;
        let result = if outcome == BuildSeqStore::NoCompress {
            if self.sequence_collector.is_some() {
                return Err(CodecError::SequenceProducerFailed);
            }
            Ok(None)
        } else if let Some(collector) = self.sequence_collector.as_mut() {
            copy_block_sequences(
                collector,
                &self.sequence_store,
                block.previous.repeat_offsets,
            )?;
            confirm_repcodes_and_entropy_tables(block);
            return Ok(None);
        } else {
            let params = self
                .applied_parameters
                .as_ref()
                .ok_or(CodecError::WrongStage)?;
            let external_literals = (outcome == BuildSeqStore::AllLiterals).then_some(src);
            entropy_compress_seq_store_with_ext_lit_buffer(
                dst,
                external_literals,
                src.len(),
                &mut self.sequence_store,
                &block.previous.entropy,
                &mut block.candidate.entropy,
                params,
            )
            .and_then(|compressed| {
                if frame && !self.first_block && compressed.unwrap_or(0) < 25 && is_rle(src) {
                    *dst.first_mut().ok_or(CodecError::DestinationTooSmall)? = src[0];
                    Ok(Some(1))
                } else {
                    Ok(compressed)
                }
            })
        };
        if matches!(result, Ok(Some(size)) if size > 1) {
            confirm_repcodes_and_entropy_tables(block);
        }
        // A dictionary's offset table is known valid only for the first block.
        recheck_offset_table(block);
        result
    }
}
pub mod superblock;

fn overflow_correct_if_needed(
    state: &mut MatchState,
    workspace: &mut workspace::Workspace,
    params: &ContextParameters,
    start: u32,
    end: u32,
) -> u32 {
    let search = params.compression;
    let cycle = cycle_log(search.chain_log, search.strategy);
    let max_distance = 1u32 << search.window_log;
    if !state.window.need_overflow_correction(
        cycle,
        max_distance,
        state.loaded_dictionary_end,
        start,
        end,
    ) {
        return start;
    }

    let correction = state.window.correct_overflow(cycle, max_distance, start);
    workspace.mark_tables_dirty();
    reduce_index(state, params, correction);
    workspace.mark_tables_clean();
    state.next_to_update = state.next_to_update.saturating_sub(correction);
    state.loaded_dictionary_end = None;
    state.dictionary_match_state = None;
    start - correction
}

fn write_frame_header(
    dst: &mut [u8],
    params: &ContextParameters,
    pledged_size: Option<u64>,
    dictionary_id: u32,
) -> Result<usize> {
    use crate::bytes::ByteWriter;
    use crate::wire::{DICTIONARY_ID_FIELD_SIZES, FRAME_MAGIC, MAX_FRAME_HEADER_SIZE};

    if dst.len() < MAX_FRAME_HEADER_SIZE {
        return Err(CodecError::DestinationTooSmall);
    }
    let frame = params.options.frame;
    let window_log = params.compression.window_log;
    let content_size = pledged_size.filter(|_| frame.write_content_size);
    let single_segment = content_size.is_some_and(|size| size <= (1u64 << window_log));
    let dict_code = if frame.write_dictionary_id {
        u8::from(dictionary_id > 0)
            + u8::from(dictionary_id >= 256)
            + u8::from(dictionary_id >= 65_536)
    } else {
        0
    };
    let fcs_code = content_size.map_or(0, |size| {
        u8::from(size >= 256)
            + u8::from(size >= 65_536 + 256)
            + u8::from(size >= u64::from(u32::MAX))
    });
    let descriptor = dict_code
        | (u8::from(frame.write_checksum) << 2)
        | (u8::from(single_segment) << 5)
        | (fcs_code << 6);

    let mut writer = ByteWriter::new(dst);
    if params.options.format == FrameFormat::Standard {
        writer.write(&FRAME_MAGIC.to_le_bytes())?;
    }
    writer.write(&[descriptor])?;
    if !single_segment {
        writer.write(&[((window_log - u32::from(MIN_WINDOW_LOG)) as u8) << 3])?;
    }
    let dict_width = DICTIONARY_ID_FIELD_SIZES[usize::from(dict_code)];
    writer.write(&dictionary_id.to_le_bytes()[..dict_width])?;
    if let Some(size) = content_size {
        match fcs_code {
            0 if single_segment => writer.write(&[size as u8])?,
            0 => {}
            1 => writer.write(&((size - 256) as u16).to_le_bytes())?,
            2 => writer.write(&(size as u32).to_le_bytes())?,
            _ => writer.write(&size.to_le_bytes())?,
        }
    }
    Ok(writer.position())
}

pub(crate) fn write_last_empty_block(dst: &mut [u8]) -> Result<usize> {
    no_compress_block(dst, &[], true)
}

impl Encoder {
    fn compress_block_target_c_block_size_body(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        outcome: BuildSeqStore,
        last: bool,
    ) -> Result<usize> {
        if outcome == BuildSeqStore::Compress {
            if !self.first_block && maybe_rle(&self.sequence_store) && is_rle(src) {
                return rle_compress_block(dst, src[0], src.len(), last);
            }

            let block = self.block_state.as_mut().ok_or(CodecError::WrongStage)?;
            let params = self
                .applied_parameters
                .as_ref()
                .ok_or(CodecError::WrongStage)?;
            let candidate = superblock::compress_super_block(
                dst,
                src,
                &mut self.sequence_store,
                (&block.previous, &mut block.candidate),
                params,
                last,
                &mut self.entropy_scratch,
            );
            let limit =
                src.len() - min_gain(src.len(), params.compression.strategy) + BLOCK_HEADER_SIZE;
            match candidate {
                Ok(Some(size)) if size < limit => {
                    confirm_repcodes_and_entropy_tables(block);
                    return Ok(size);
                }
                Ok(_) | Err(CodecError::DestinationTooSmall) => {}
                Err(error) => return Err(error),
            }
        }
        no_compress_block(dst, src, last)
    }

    fn compress_block_target_c_block_size(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        block_start: u32,
        last: bool,
    ) -> Result<usize> {
        let outcome = self.build_seq_store(src, block_start)?;
        let size = self.compress_block_target_c_block_size_body(dst, src, outcome, last)?;
        recheck_offset_table(self.block_state.as_mut().ok_or(CodecError::WrongStage)?);
        Ok(size)
    }

    fn optimal_block_size(&mut self, src: &[u8], savings: i128) -> Result<usize> {
        let limit = src.len().min(self.block_size_max);
        if limit < MAX_BLOCK_SIZE {
            return Ok(limit);
        }
        if savings < BLOCK_HEADER_SIZE as i128 {
            return Ok(MAX_BLOCK_SIZE);
        }
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        const SPLIT_LEVELS: [u32; Strategy::BtUltra2 as usize] = [0, 1, 2, 2, 3, 3, 4, 4, 4];
        let level = match params.options.pre_block_split_level.unwrap_or(0) {
            0 => SPLIT_LEVELS[params.compression.strategy as usize - 1],
            1 => return Ok(MAX_BLOCK_SIZE),
            level => level - 2,
        };
        presplit::split_block(
            &src[..MAX_BLOCK_SIZE],
            level,
            self.presplit_scratch.get_or_insert_with(Default::default),
        )
    }

    /// Compresses input already registered in the history window.
    fn compress_frame_chunk(
        &mut self,
        dst: &mut [u8],
        mut src: &[u8],
        mut block_start: u32,
        last_chunk: bool,
    ) -> Result<usize> {
        use crate::wire::MIN_COMPRESSED_BLOCK_SIZE;

        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        let max_distance = 1u32 << params.compression.window_log;
        let use_target = use_target_c_block_size(params);
        let use_splitter = block_splitter_enabled(params);
        if params.options.frame.write_checksum && !src.is_empty() {
            self.checksum.update(src);
        }
        let mut written = 0;
        let mut savings = i128::from(self.consumed_size) - i128::from(self.produced_size);
        while !src.is_empty() {
            let size = self.optimal_block_size(src, savings)?;
            let (block_src, rest) = src.split_at(size);
            let last = last_chunk && rest.is_empty();
            let out = &mut dst[written..];
            if out.len() < BLOCK_HEADER_SIZE + MIN_COMPRESSED_BLOCK_SIZE + 1 {
                return Err(CodecError::DestinationTooSmall);
            }

            let params = self
                .applied_parameters
                .as_ref()
                .ok_or(CodecError::WrongStage)?;
            let state = &mut self
                .block_state
                .as_mut()
                .ok_or(CodecError::WrongStage)?
                .match_state;
            let end = block_start
                .checked_add(size as u32)
                .ok_or(CodecError::FrameIndexTooLarge)?;
            block_start =
                overflow_correct_if_needed(state, &mut self.workspace, params, block_start, end);
            state.check_dict_validity(block_start + size as u32, max_distance);
            state.window.enforce_max_distance(
                block_start,
                max_distance,
                &mut state.loaded_dictionary_end,
                Some(&mut state.dictionary_match_state),
            );
            state.next_to_update = state.next_to_update.max(state.window.low_limit);
            let prev_next_index = state.window.next_index;

            let block_size = if use_target {
                self.compress_block_target_c_block_size(out, block_src, block_start, last)?
            } else if use_splitter {
                self.compress_block_split_block(out, block_src, block_start, last)?
            } else {
                match self.compress_block_internal(
                    &mut out[BLOCK_HEADER_SIZE..],
                    block_src,
                    block_start,
                    true,
                )? {
                    Some(payload) => {
                        write_block_header(out, payload, size, last)?;
                        BLOCK_HEADER_SIZE + payload
                    }
                    None => no_compress_block(out, block_src, last)?,
                }
            };
            let next_index_shift = self
                .block_state
                .as_ref()
                .ok_or(CodecError::WrongStage)?
                .match_state
                .window
                .next_index
                .saturating_sub(prev_next_index);
            written += block_size;
            savings += size as i128 - block_size as i128;
            src = rest;
            block_start = block_start
                .checked_add(size as u32)
                .and_then(|start| start.checked_add(next_index_shift as u32))
                .ok_or(CodecError::FrameIndexTooLarge)?;
            self.first_block = false;
        }

        if last_chunk && written != 0 {
            self.stage = CompressionStage::Ending;
        }
        Ok(written)
    }

    fn reference_external_sequences(&mut self, sequences: Vec<RawSequence>) -> Result<()> {
        if self.stage != CompressionStage::Init {
            return Err(CodecError::WrongStage);
        }
        if !sequences.is_empty()
            && self
                .applied_parameters
                .as_ref()
                .ok_or(CodecError::WrongStage)?
                .ldm
                .mode
                == ParameterSwitch::Enable
        {
            return Err(CodecError::UnsupportedParameterCombination);
        }
        self.external_sequences = RawSequenceStore {
            max_sequences: sequences.len(),
            sequences,
            position: 0,
            position_in_sequence: 0,
        };
        Ok(())
    }

    fn compress_continue_internal(
        &mut self,
        dst: &mut [u8],
        src: &[u8],
        frame: bool,
        last_chunk: bool,
    ) -> Result<usize> {
        if self.stage == CompressionStage::Created {
            return Err(CodecError::WrongStage);
        }
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        let header_size = if frame && self.stage == CompressionStage::Init {
            let size = write_frame_header(dst, params, self.pledged_size, self.dictionary_id)?;
            self.stage = CompressionStage::Ongoing;
            size
        } else {
            0
        };
        if src.is_empty() {
            return Ok(header_size);
        }

        let state = &mut self
            .block_state
            .as_mut()
            .ok_or(CodecError::WrongStage)?
            .match_state;
        let mut start =
            u32::try_from(state.window.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
        if !state
            .window
            .update_from_source(src, state.force_non_contiguous)?
        {
            state.force_non_contiguous = false;
            state.next_to_update = state.window.dictionary_limit;
        }
        if params.ldm.mode == ParameterSwitch::Enable {
            let ldm = self
                .ldm_state
                .as_deref_mut()
                .ok_or(CodecError::WrongStage)?;
            ldm.window.update_from_source(src, false)?;
        }
        if !frame {
            let end = u32::try_from(state.window.next_index)
                .map_err(|_| CodecError::FrameIndexTooLarge)?;
            start = overflow_correct_if_needed(state, &mut self.workspace, params, start, end);
        }
        let out = &mut dst[header_size..];
        let written = if frame {
            self.compress_frame_chunk(out, src, start, last_chunk)?
        } else {
            self.compress_block_internal(out, src, start, false)?
                .unwrap_or(0)
        } + header_size;
        self.consumed_size += src.len() as u64;
        self.produced_size += written as u64;
        if self
            .pledged_size
            .is_some_and(|size| self.consumed_size > size)
        {
            return Err(CodecError::WrongSourceSize);
        }
        Ok(written)
    }

    fn compress_continue_public(&mut self, dst: &mut [u8], src: &[u8]) -> Result<usize> {
        self.compress_continue_internal(dst, src, true, false)
    }

    /// Continues an initialized frame without writing its epilogue.
    pub fn compress_continue(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        self.compress_continue_public(dst, src)
    }

    fn get_block_size_deprecated(&self) -> Result<usize> {
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        Ok(resolve_max_block_size(params.tuning.max_block_size)
            .min(1usize << params.compression.window_log))
    }

    pub fn get_block_size(&self) -> Result<usize> {
        self.get_block_size_deprecated()
    }

    fn compress_block_deprecated(&mut self, src: &[u8], dst: &mut [u8]) -> Result<Option<usize>> {
        if src.len() > self.get_block_size_deprecated()? {
            return Err(CodecError::WrongSourceSize);
        }
        let size = self.compress_continue_internal(dst, src, false, false)?;
        Ok((size != 0).then_some(size))
    }

    /// Encodes one headerless block; `None` means the input must be stored raw.
    pub fn compress_block(&mut self, src: &[u8], dst: &mut [u8]) -> Result<Option<usize>> {
        self.compress_block_deprecated(src, dst)
    }
}

fn load_dictionary_content(
    state: &mut MatchState,
    ldm_state: Option<&mut LdmState>,
    workspace: &mut workspace::Workspace,
    params: &ContextParameters,
    content: &[u8],
    (load, purpose): (DictionaryTableLoad, TableFillPurpose),
) -> Result<()> {
    let search = params.compression;
    assert_equal_compression_parameters(search, state.parameters);
    let ldm_state = ldm_state.filter(|_| params.ldm.mode == ParameterSwitch::Enable);
    let mut max_size = CURRENT_MAX - WINDOW_START_INDEX;
    if purpose == TableFillPurpose::PreparedDictionary && cdict_indices_are_tagged(&search) {
        max_size = max_size.min((1 << (u32::BITS - SHORT_CACHE_TAG_BITS)) - WINDOW_START_INDEX);
        debug_assert!(ldm_state.is_none());
    }
    let content = &content[content.len().saturating_sub(max_size as usize)..];
    if content.len() > CHUNKSIZE_MAX as usize {
        debug_assert!(state.window.is_empty());
        debug_assert!(ldm_state.as_ref().is_none_or(|ldm| ldm.window.is_empty()));
    }
    state.window.update_from_source(content, false)?;

    if let Some(ldm) = ldm_state {
        let start =
            u32::try_from(ldm.window.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
        ldm.window.update_from_source(content, false)?;
        let end =
            u32::try_from(ldm.window.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
        ldm.loaded_dictionary_end = (!params.tuning.force_window).then_some(end);
        ldm::fill_hash_table(ldm, &params.ldm, start, content)?;
    }

    let indexable = 1u32 << (search.hash_log + 3).max(search.chain_log + 1).min(31);
    let size = (content.len() as u32).min(indexable);
    let end = u32::try_from(state.window.next_index).map_err(|_| CodecError::FrameIndexTooLarge)?;
    let start = end - size;
    state.next_to_update = start;
    state.loaded_dictionary_end = (!params.tuning.force_window).then_some(end);
    state.force_non_contiguous = params.tuning.deterministic_ref_prefix;
    if size as usize <= HASH_READ_SIZE {
        return Ok(());
    }

    let corrected = overflow_correct_if_needed(state, workspace, params, start, end);
    let end = end - (start - corrected);
    let target = end - HASH_READ_SIZE as u32;
    match search.strategy {
        Strategy::Fast => fast::fill_hash_table(state, end, load, purpose)?,
        Strategy::DoubleFast => double_fast::fill_double_hash_table(state, end, load, purpose)?,
        Strategy::Greedy | Strategy::Lazy | Strategy::Lazy2 => {
            if state.dedicated_dictionary_search {
                lazy::dedicated_dict_search_lazy_load_dictionary(state, target);
            } else if row_match_finder_used(search.strategy, params.options.row_match_finder) {
                state.tags.fill(0);
                lazy::row_update(state, target);
            } else {
                lazy::insert_and_find_first_index(state, target);
            }
        }
        Strategy::BtLazy2 | Strategy::BtOpt | Strategy::BtUltra | Strategy::BtUltra2 => {
            opt::update_tree(state, target, end);
        }
    }
    state.next_to_update = end;
    Ok(())
}

fn dict_ncount_repeat(counts: &[i16], max_symbol: u8, table: fse::EncodeTable) -> FseEncodingTable {
    match counts.get(..=usize::from(max_symbol)) {
        Some(needed) if !needed.contains(&0) => FseEncodingTable::Valid(table),
        _ => FseEncodingTable::Check(table),
    }
}

pub(crate) fn dictionary_header_size(dictionary: &[u8]) -> Result<usize> {
    load_c_entropy(&mut CompressedBlockState::default(), dictionary)
}

fn load_c_entropy(state: &mut CompressedBlockState, dictionary: &[u8]) -> Result<usize> {
    use crate::bytes::ByteReader;

    const PREFIX_SIZE: usize = 2 * size_of::<u32>();
    let corrupt = |_| CodecError::CorruptedDictionary;
    let mut reader = ByteReader::new(
        dictionary
            .get(PREFIX_SIZE..)
            .ok_or(CodecError::CorruptedDictionary)?,
    );
    let (weights, size) = huffman::read_weights(reader.remaining()).map_err(corrupt)?;
    reader.take(size).map_err(corrupt)?;
    let huffman_table = huffman::EncodeTable::from_weights(&weights).map_err(corrupt)?;
    let huffman = HuffmanEncodingTables {
        table: if weights.weights.len() == 256 && !weights.weights.contains(&0) {
            RepeatTable::Valid(huffman_table)
        } else {
            RepeatTable::Check(huffman_table)
        },
    };

    let mut read_counts = |alphabet: SequenceAlphabet| {
        let (counts, size) = fse::read_ncount(
            reader.remaining(),
            alphabet.max_symbol(),
            alphabet.max_table_log(),
        )
        .map_err(corrupt)?;
        reader.take(size).map_err(corrupt)?;
        Ok::<_, CodecError>(counts)
    };
    let offset_alphabet = SequenceAlphabet::Offset;
    let mut offsets = read_counts(offset_alphabet)?;
    offsets
        .counts
        .resize(usize::from(offset_alphabet.max_symbol()) + 1, 0);
    let offset_table = fse::EncodeTable::from_counts(&offsets).map_err(corrupt)?;
    let match_alphabet = SequenceAlphabet::MatchLength;
    let matches = read_counts(match_alphabet)?;
    let match_length = dict_ncount_repeat(
        &matches.counts,
        match_alphabet.max_symbol(),
        fse::EncodeTable::from_counts(&matches).map_err(corrupt)?,
    );
    let literal_alphabet = SequenceAlphabet::LiteralLength;
    let literals = read_counts(literal_alphabet)?;
    let literal_length = dict_ncount_repeat(
        &literals.counts,
        literal_alphabet.max_symbol(),
        fse::EncodeTable::from_counts(&literals).map_err(corrupt)?,
    );

    let mut repeat_offsets = [0; REPEAT_OFFSET_COUNT];
    for offset in &mut repeat_offsets {
        *offset = u32::from_le_bytes(reader.read_array().map_err(corrupt)?);
    }
    let content_size = reader.remaining().len();
    if repeat_offsets
        .iter()
        .any(|&offset| offset == 0 || offset as usize > content_size)
    {
        return Err(CodecError::CorruptedDictionary);
    }
    let max_offset_symbol = offset_alphabet.max_symbol();
    let needed = content_size
        .checked_add(MAX_BLOCK_SIZE)
        .and_then(|max| u32::try_from(max).ok())
        .map_or(max_offset_symbol, |max| {
            max_offset_symbol.min(max.ilog2() as u8)
        });
    let offset = dict_ncount_repeat(&offsets.counts, needed, offset_table);
    *state = CompressedBlockState {
        entropy: CompressionEntropyTables {
            huffman,
            fse: FseEncodingTables {
                offset,
                match_length,
                literal_length,
            },
        },
        repeat_offsets,
    };
    Ok(PREFIX_SIZE + reader.position())
}

fn load_zstd_dictionary(
    (block, state): (&mut CompressedBlockState, &mut MatchState),
    workspace: &mut workspace::Workspace,
    params: &ContextParameters,
    dictionary: &[u8],
    fill: (DictionaryTableLoad, TableFillPurpose),
) -> Result<u32> {
    let history_start = load_c_entropy(block, dictionary)?;
    // Formatted dictionaries seed the block match finder, not the LDM table.
    load_dictionary_content(
        state,
        None,
        workspace,
        params,
        &dictionary[history_start..],
        fill,
    )?;
    Ok(if params.options.frame.write_dictionary_id {
        crate::dictionary::id(dictionary)
    } else {
        0
    })
}

fn compress_insert_dictionary(
    (block, state): (&mut CompressedBlockState, &mut MatchState),
    ldm_state: Option<&mut LdmState>,
    workspace: &mut workspace::Workspace,
    params: &ContextParameters,
    dictionary: &[u8],
    kind: DictionaryContentType,
    fill: (DictionaryTableLoad, TableFillPurpose),
) -> Result<u32> {
    use crate::wire::DICTIONARY_MAGIC;

    if dictionary.len() < 2 * size_of::<u32>() {
        return if kind == DictionaryContentType::Full {
            Err(CodecError::WrongDictionary)
        } else {
            Ok(0)
        };
    }
    reset_compressed_block_state(block);
    if kind == DictionaryContentType::Raw
        || !dictionary.starts_with(&DICTIONARY_MAGIC.to_le_bytes())
    {
        if kind == DictionaryContentType::Full {
            return Err(CodecError::WrongDictionary);
        }
        load_dictionary_content(state, ldm_state, workspace, params, dictionary, fill)?;
        return Ok(0);
    }
    load_zstd_dictionary((block, state), workspace, params, dictionary, fill)
}

const USE_CDICT_PARAMS_SOURCE_SIZE_CUTOFF: u64 = 128 * 1024;
const USE_CDICT_PARAMS_DICTIONARY_SIZE_MULTIPLIER: u64 = 6;

fn normalize_legacy_level(level: i32) -> i32 {
    if level == 0 {
        default_compression_level()
    } else {
        level
    }
}

fn use_cdict_parameters(dictionary: &PreparedCompressionDictionary, pledge: Option<u64>) -> bool {
    dictionary.compression_level.is_none()
        || pledge.is_none_or(|size| {
            size < USE_CDICT_PARAMS_SOURCE_SIZE_CUTOFF
                || size
                    < (dictionary.content_size as u64)
                        .saturating_mul(USE_CDICT_PARAMS_DICTIONARY_SIZE_MULTIPLIER)
        })
}

impl Encoder {
    fn compress_begin_internal(
        &mut self,
        dictionary: Option<FrameDictionary<'_>>,
        table_load: DictionaryTableLoad,
        params: ContextParameters,
        pledged_size: Option<u64>,
        buffering: BufferingPolicy,
    ) -> Result<()> {
        let pledged_size = pledged_size.filter(|&size| size != u64::MAX);
        let (bytes, kind) = match dictionary {
            Some(FrameDictionary::Prepared(dictionary, bytes)) => {
                if dictionary.content_size != 0
                    && use_cdict_parameters(dictionary, pledged_size)
                    && params.tuning.dictionary_attachment != DictionaryAttachPolicy::Reload
                {
                    return self.reset_cctx_using_cdict(
                        dictionary,
                        params,
                        pledged_size,
                        buffering,
                    );
                }
                (
                    dictionary.retained_bytes.as_deref().unwrap_or(bytes),
                    dictionary.content_type,
                )
            }
            Some(FrameDictionary::Bytes(bytes, kind)) => (bytes, kind),
            None => (&[][..], DictionaryContentType::Auto),
        };
        self.reset_cctx_internal(
            params,
            pledged_size,
            bytes.len(),
            CompressionResetPolicy::MakeClean,
            buffering,
        )?;
        let block = self
            .block_state
            .as_mut()
            .expect("reset initializes the block state");
        let params = self
            .applied_parameters
            .as_ref()
            .expect("reset applies parameters");
        self.dictionary_id = compress_insert_dictionary(
            (&mut block.previous, &mut block.match_state),
            self.ldm_state.as_deref_mut(),
            &mut self.workspace,
            params,
            bytes,
            kind,
            (table_load, TableFillPurpose::Context),
        )?;
        self.dictionary_content_size = bytes.len();
        Ok(())
    }

    fn compress_begin_advanced_internal(
        &mut self,
        dictionary: Option<FrameDictionary<'_>>,
        table_load: DictionaryTableLoad,
        params: ContextParameters,
        pledged_size: Option<u64>,
    ) -> Result<()> {
        validate_parameters(params.compression)?;
        self.compress_begin_internal(
            dictionary,
            table_load,
            params,
            pledged_size,
            BufferingPolicy::Direct,
        )
    }

    /// Starts a direct frame with explicit parameters and an optional raw or formatted dictionary.
    pub fn compress_begin_advanced(
        &mut self,
        dictionary: &[u8],
        params: Parameters,
        pledged_size: Option<u64>,
    ) -> Result<()> {
        self.compress_begin_advanced_internal(
            Some(FrameDictionary::Bytes(
                dictionary,
                DictionaryContentType::Auto,
            )),
            DictionaryTableLoad::Fast,
            ContextParameters::init_advanced(params)?,
            pledged_size,
        )
    }

    fn compress_begin_using_dict_deprecated(
        &mut self,
        dictionary: &[u8],
        level: i32,
    ) -> Result<()> {
        let params = get_params_internal(
            level,
            None,
            dictionary.len(),
            CompressionParameterMode::NoAttach,
        );
        self.compress_begin_internal(
            Some(FrameDictionary::Bytes(
                dictionary,
                DictionaryContentType::Auto,
            )),
            DictionaryTableLoad::Fast,
            ContextParameters::init_internal(params, normalize_legacy_level(level)),
            None,
            BufferingPolicy::Direct,
        )
    }

    /// Starts a direct frame with an unknown source size.
    pub fn compress_begin_using_dict(&mut self, dictionary: &[u8], level: i32) -> Result<()> {
        self.compress_begin_using_dict_deprecated(dictionary, level)
    }

    pub fn compress_begin(&mut self, level: i32) -> Result<()> {
        self.compress_begin_using_dict_deprecated(&[], level)
    }

    fn write_epilogue(&mut self, dst: &mut [u8]) -> Result<usize> {
        if self.stage == CompressionStage::Created {
            return Err(CodecError::WrongStage);
        }
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::WrongStage)?;
        let mut written = 0;
        if self.stage == CompressionStage::Init {
            written = write_frame_header(dst, params, Some(0), 0)?;
            self.stage = CompressionStage::Ongoing;
        }
        if self.stage != CompressionStage::Ending {
            written += write_last_empty_block(&mut dst[written..])?;
        }
        if params.options.frame.write_checksum {
            let checksum = (self.checksum.digest() as u32).to_le_bytes();
            dst[written..]
                .get_mut(..FRAME_CHECKSUM_SIZE)
                .ok_or(CodecError::DestinationTooSmall)?
                .copy_from_slice(&checksum);
            written += FRAME_CHECKSUM_SIZE;
        }
        self.stage = CompressionStage::Created;
        self.applied_producer = AppliedSequenceProducer::None;
        Ok(written)
    }

    // The reference disables its weak-symbol trace hooks on macOS.
    fn cctx_trace(&self, _extra_compressed_size: usize) {}

    fn compress_end_public(&mut self, dst: &mut [u8], src: &[u8]) -> Result<usize> {
        let written = self.compress_continue_internal(dst, src, true, true)?;
        let epilogue = self.write_epilogue(&mut dst[written..])?;
        if self
            .pledged_size
            .is_some_and(|size| size != self.consumed_size)
        {
            return Err(CodecError::WrongSourceSize);
        }
        self.cctx_trace(epilogue);
        Ok(written + epilogue)
    }

    /// Encodes the last input and closes an initialized direct frame.
    pub fn compress_end(&mut self, src: &[u8], dst: &mut [u8]) -> Result<usize> {
        self.compress_end_public(dst, src)
    }

    /// Encodes one frame with explicit parameters and an optional dictionary (empty for none).
    pub fn compress_advanced(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: &[u8],
        params: Parameters,
    ) -> Result<usize> {
        self.compress_advanced_internal(
            src,
            dst,
            dictionary,
            ContextParameters::init_advanced(params)?,
        )
    }

    fn compress_advanced_internal(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: &[u8],
        params: ContextParameters,
    ) -> Result<usize> {
        self.compress_begin_internal(
            Some(FrameDictionary::Bytes(
                dictionary,
                DictionaryContentType::Auto,
            )),
            DictionaryTableLoad::Fast,
            params,
            Some(src.len() as u64),
            BufferingPolicy::Direct,
        )?;
        self.compress_end_public(dst, src)
    }

    /// One-shot compression with library frame defaults and dictionary bytes.
    pub fn compress_using_dict(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: &[u8],
        level: i32,
    ) -> Result<usize> {
        let params = get_params_internal(
            level,
            Some(src.len() as u64),
            dictionary.len(),
            CompressionParameterMode::NoAttach,
        );
        self.compress_advanced_internal(
            src,
            dst,
            dictionary,
            ContextParameters::init_internal(params, normalize_legacy_level(level)),
        )
    }

    fn compress_cctx(&mut self, src: &[u8], dst: &mut [u8], level: i32) -> Result<usize> {
        self.compress_using_dict(src, dst, &[], level)
    }
}

fn init_cdict_internal(
    dictionary: &mut PreparedCompressionDictionary,
    mut params: ContextParameters,
    bytes: &[u8],
) -> Result<()> {
    reset_compressed_block_state(&mut dictionary.block_state);
    let match_state = Arc::get_mut(&mut dictionary.match_state)
        .expect("dictionary match tables are uniquely owned during preparation");
    reset_match_state(
        match_state,
        &mut dictionary.workspace,
        &params.compression,
        dictionary.row_match_finder,
        CompressionResetPolicy::MakeClean,
        IndexResetPolicy::Reset,
        ResetTarget::PreparedDictionary,
    )?;

    params.options.level = default_compression_level();
    params.options.frame.write_content_size = true;
    dictionary.id = compress_insert_dictionary(
        (&mut dictionary.block_state, match_state),
        None,
        &mut dictionary.workspace,
        &params,
        dictionary.retained_bytes.as_deref().unwrap_or(bytes),
        dictionary.content_type,
        (
            DictionaryTableLoad::Full,
            TableFillPurpose::PreparedDictionary,
        ),
    )?;
    Ok(())
}

fn create_cdict_advanced_internal(
    bytes: &[u8],
    content_type: DictionaryContentType,
    copy_content: bool,
    params: &ContextParameters,
) -> Result<PreparedCompressionDictionary> {
    let compression = params.compression;
    let row_match_finder = params.options.row_match_finder;
    let dedicated = params.options.dedicated_dictionary_search;
    let mut capacity = sizeof_match_state(
        &compression,
        row_match_finder,
        dedicated,
        ResetTarget::PreparedDictionary,
    )?;
    let content_capacity = if copy_content { bytes.len() } else { 0 };
    for size in [
        size_of::<PreparedCompressionDictionary>(),
        huffman::WORKSPACE_SIZE,
        content_capacity,
    ] {
        let rounded = workspace::aligned_alloc_size(size, size_of::<usize>())?;
        capacity = capacity
            .checked_add(rounded)
            .filter(|_| rounded >= size)
            .ok_or(CodecError::AllocationFailed)?;
    }

    let allocation_policy = params.allocation_policy.clone();
    let mut workspace = workspace::Workspace::dynamic(capacity, allocation_policy.clone())?;
    workspace.reserve_object(size_of::<PreparedCompressionDictionary>())?;
    let retained_bytes = if copy_content && !bytes.is_empty() {
        workspace.reserve_object(bytes.len())?;
        let mut copy = Vec::new();
        copy.try_reserve_exact(bytes.len())?;
        copy.extend_from_slice(bytes);
        Some(Arc::from(copy))
    } else {
        None
    };
    let entropy_workspace = workspace.reserve_object(huffman::WORKSPACE_SIZE)?;
    Ok(PreparedCompressionDictionary {
        retained_bytes,
        content_size: bytes.len(),
        content_type,
        entropy_workspace,
        workspace,
        match_state: Arc::new(MatchState {
            window: Window::default(),
            loaded_dictionary_end: None,
            next_to_update: WINDOW_START_INDEX,
            hash_log3: 0,
            row_hash_log: 0,
            tags: Vec::new(),
            hash_cache: [0; ROW_HASH_CACHE_SIZE],
            hash_salt: 0,
            hash_salt_entropy: 0,
            hash_table: Vec::new(),
            hash_table3: Vec::new(),
            chain_table: Vec::new(),
            force_non_contiguous: false,
            dedicated_dictionary_search: dedicated,
            optimal: None,
            dictionary_match_state: None,
            parameters: compression,
            ldm_sequences: None,
            prefetch_dictionary_tables: false,
            lazy_skipping: false,
        }),
        block_state: CompressedBlockState::default(),
        allocation_policy,
        id: 0,
        compression_level: None,
        row_match_finder,
    })
}

#[cfg(test)]
pub(crate) fn create_cdict_advanced2(
    bytes: Arc<[u8]>,
    content_type: DictionaryContentType,
    copy_content: bool,
    options: EncoderOptions,
    tuning: ContextTuning,
    allocator: Option<Arc<dyn EncoderAllocator>>,
) -> Result<PreparedCompressionDictionary> {
    let dictionary = prepare_cdict_with_options(
        &bytes,
        content_type,
        copy_content,
        options,
        tuning,
        cdict_allocation_policy(allocator),
    )?;
    Ok(dictionary.with_backing(bytes))
}

fn cdict_allocation_policy(
    allocator: Option<Arc<dyn EncoderAllocator>>,
) -> workspace::AllocationPolicy {
    struct DictionaryAllocator(Arc<dyn EncoderAllocator>);

    impl workspace::WorkspaceAllocator for DictionaryAllocator {
        fn allocate(&self, size: usize) -> Result<(EncoderAllocation<'static>, usize)> {
            self.0.allocate(size)
        }

        fn release(&self, allocation: EncoderAllocation<'static>) {
            self.0.release(allocation);
        }
    }

    allocator.map_or(workspace::AllocationPolicy::Standard, |allocator| {
        workspace::AllocationPolicy::Custom(Arc::new(DictionaryAllocator(allocator)))
    })
}

fn prepare_cdict_with_options(
    bytes: &[u8],
    content_type: DictionaryContentType,
    copy_content: bool,
    mut options: EncoderOptions,
    tuning: ContextTuning,
    allocation_policy: workspace::AllocationPolicy,
) -> Result<PreparedCompressionDictionary> {
    let dedicated = options.dedicated_dictionary_search.then(|| {
        let mut params = dedicated_dict_search_get_c_params(options.level, bytes.len());
        override_compression_parameters(&mut params, options.search);
        params
    });
    let compression = match dedicated.filter(options::dedicated_dict_search_is_supported) {
        Some(params) => params,
        None => {
            options.dedicated_dictionary_search = false;
            get_c_params_from_context_options(
                &options,
                None,
                bytes.len(),
                CompressionParameterMode::CreateDictionary,
            )
        }
    };
    validate_parameters(compression)?;
    options.row_match_finder =
        resolve_row_match_finder_mode(options.row_match_finder, &compression);

    let mut params = ContextParameters::from_compression(compression);
    params.options = options;
    params.tuning = tuning;
    params.allocation_policy = allocation_policy;
    let mut dictionary =
        create_cdict_advanced_internal(bytes, content_type, copy_content, &params)?;
    init_cdict_internal(&mut dictionary, params, bytes)?;
    Ok(dictionary)
}

/// Estimates the workspace for a prepared dictionary, including dedicated row search.
pub fn estimate_cdict_size_advanced(
    size: usize,
    params: CompressionParameters,
    copy_content: bool,
) -> Result<usize> {
    validate_parameters(params)?;
    let row_mode = resolve_row_match_finder_mode(ParameterSwitch::Auto, &params);
    let match_size = sizeof_match_state(&params, row_mode, true, ResetTarget::PreparedDictionary)?;
    let content_size = if copy_content { size } else { 0 };
    let aligned_content = workspace::aligned_alloc_size(content_size, size_of::<usize>())?;
    if aligned_content < content_size {
        return Err(CodecError::AllocationFailed);
    }
    let header = workspace::aligned_alloc_size(
        size_of::<PreparedCompressionDictionary>(),
        size_of::<usize>(),
    )?;
    let scratch = workspace::aligned_alloc_size(huffman::WORKSPACE_SIZE, size_of::<usize>())?;
    header
        .checked_add(scratch)
        .and_then(|size| size.checked_add(match_size))
        .and_then(|size| size.checked_add(aligned_content))
        .ok_or(CodecError::AllocationFailed)
}

pub fn estimate_cdict_size(size: usize, level: i32) -> Result<usize> {
    let params = get_c_params_internal(
        level,
        None,
        size,
        CompressionParameterMode::CreateDictionary,
    );
    estimate_cdict_size_advanced(size, params, true)
}

pub(crate) fn create_cdict_advanced(
    bytes: Arc<[u8]>,
    copy_content: bool,
    kind: DictionaryContentType,
    params: CompressionParameters,
    allocator: Option<Arc<dyn EncoderAllocator>>,
) -> Result<PreparedCompressionDictionary> {
    let dictionary = prepare_cdict_advanced(&bytes, copy_content, kind, params, allocator)?;
    Ok(dictionary.with_backing(bytes))
}

pub(crate) fn prepare_cdict_advanced(
    bytes: &[u8],
    copy_content: bool,
    kind: DictionaryContentType,
    params: CompressionParameters,
    allocator: Option<Arc<dyn EncoderAllocator>>,
) -> Result<PreparedCompressionDictionary> {
    let options = normalize_encoder_options(EncoderOptions {
        search: params.into(),
        ..EncoderOptions::default()
    })?;
    prepare_cdict_with_options(
        bytes,
        kind,
        copy_content,
        options,
        ContextTuning::default(),
        cdict_allocation_policy(allocator),
    )
}

pub(crate) fn create_cdict_at_level(
    bytes: Arc<[u8]>,
    copy_content: bool,
    kind: DictionaryContentType,
    level: i32,
) -> Result<PreparedCompressionDictionary> {
    let dictionary = prepare_cdict_at_level(&bytes, copy_content, kind, level)?;
    Ok(dictionary.with_backing(bytes))
}

pub(crate) fn prepare_cdict_at_level(
    bytes: &[u8],
    copy_content: bool,
    kind: DictionaryContentType,
    level: i32,
) -> Result<PreparedCompressionDictionary> {
    let params = get_c_params_internal(
        level,
        None,
        bytes.len(),
        CompressionParameterMode::CreateDictionary,
    );
    let mut dictionary = prepare_cdict_advanced(bytes, copy_content, kind, params, None)?;
    dictionary.compression_level = std::num::NonZeroI32::new(normalize_legacy_level(level));
    Ok(dictionary)
}

#[cfg(test)]
pub(crate) fn create_cdict(bytes: Arc<[u8]>, level: i32) -> Result<PreparedCompressionDictionary> {
    create_cdict_at_level(bytes, true, DictionaryContentType::Auto, level)
}

#[cfg(test)]
pub(crate) fn create_cdict_by_reference(
    bytes: Arc<[u8]>,
    level: i32,
) -> Result<PreparedCompressionDictionary> {
    create_cdict_at_level(bytes, false, DictionaryContentType::Auto, level)
}

#[cfg(test)]
pub(crate) fn init_static_cdict(
    storage: (Box<[u32]>, Box<[u8]>, usize),
    bytes: Arc<[u8]>,
    copy_content: bool,
    kind: DictionaryContentType,
    compression: CompressionParameters,
) -> Result<PreparedCompressionDictionary> {
    let required = estimate_cdict_size_advanced(bytes.len(), compression, copy_content)?;
    let (tables, backing, origin) = storage;
    let mut workspace = workspace::Workspace::fixed(tables, backing, origin)?;
    if workspace.capacity() < required {
        return Err(CodecError::AllocationFailed);
    }
    workspace.reserve_object(size_of::<PreparedCompressionDictionary>())?;
    let content_size = bytes.len();
    let retained_bytes = if copy_content && !bytes.is_empty() {
        workspace.reserve_object(content_size)?;
        let mut copy = Vec::new();
        copy.try_reserve_exact(content_size)?;
        copy.extend_from_slice(&bytes);
        Arc::from(copy)
    } else {
        bytes
    };
    let entropy_workspace = workspace.reserve_object(huffman::WORKSPACE_SIZE)?;
    let params = ContextParameters::init_advanced(Parameters {
        compression,
        frame: FrameParameters::default(),
    })?;
    let mut dictionary = PreparedCompressionDictionary {
        retained_bytes: Some(retained_bytes),
        content_size,
        content_type: kind,
        entropy_workspace,
        workspace,
        match_state: Arc::new(MatchState {
            window: Window::default(),
            loaded_dictionary_end: None,
            next_to_update: WINDOW_START_INDEX,
            hash_log3: 0,
            row_hash_log: 0,
            tags: Vec::new(),
            hash_cache: [0; ROW_HASH_CACHE_SIZE],
            hash_salt: 0,
            hash_salt_entropy: 0,
            hash_table: Vec::new(),
            hash_table3: Vec::new(),
            chain_table: Vec::new(),
            force_non_contiguous: false,
            dedicated_dictionary_search: false,
            optimal: None,
            dictionary_match_state: None,
            parameters: compression,
            ldm_sequences: None,
            prefetch_dictionary_tables: false,
            lazy_skipping: false,
        }),
        block_state: CompressedBlockState::default(),
        allocation_policy: workspace::AllocationPolicy::Standard,
        id: 0,
        compression_level: None,
        row_match_finder: params.options.row_match_finder,
    };
    init_cdict_internal(&mut dictionary, params, &[])?;
    Ok(dictionary)
}

impl Encoder {
    fn compress_begin_using_cdict_internal(
        &mut self,
        dictionary: &PreparedCompressionDictionary,
        backing: &[u8],
        frame: FrameParameters,
        pledged_size: Option<u64>,
    ) -> Result<()> {
        let pledged_size = pledged_size.filter(|&size| size != u64::MAX);
        let level = dictionary
            .compression_level
            .map_or(NO_COMPRESSION_LEVEL, |level| level.get());
        let compression = if use_cdict_parameters(dictionary, pledged_size) {
            get_c_params_from_cdict(&dictionary.match_state)
        } else {
            parameters_for_level(level, pledged_size, dictionary.content_size).compression
        };
        let mut params = ContextParameters::init_internal(Parameters { compression, frame }, level);
        // Accommodate the known input without increasing the window past level 1's limit.
        if let Some(size) = pledged_size {
            let size = size.min(1 << 19) as u32;
            let required_log = (u32::BITS - size.saturating_sub(1).leading_zeros()).max(1);
            params.compression.window_log = params.compression.window_log.max(required_log);
        }
        self.compress_begin_internal(
            Some(FrameDictionary::Prepared(dictionary, backing)),
            DictionaryTableLoad::Fast,
            params,
            pledged_size,
            BufferingPolicy::Direct,
        )
    }

    fn compress_begin_using_cdict_advanced(
        &mut self,
        dictionary: &PreparedCompressionDictionary,
        backing: &[u8],
        frame: FrameParameters,
        pledged_size: Option<u64>,
    ) -> Result<()> {
        self.compress_begin_using_cdict_internal(dictionary, backing, frame, pledged_size)
    }

    pub(crate) fn compress_begin_using_cdict(
        &mut self,
        dictionary: &PreparedCompressionDictionary,
        backing: &[u8],
    ) -> Result<()> {
        self.compress_begin_using_cdict_internal(
            dictionary,
            backing,
            FrameParameters {
                write_content_size: false,
                ..FrameParameters::default()
            },
            None,
        )
    }

    fn compress_using_cdict_internal(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: &PreparedCompressionDictionary,
        backing: &[u8],
        frame: FrameParameters,
    ) -> Result<usize> {
        self.compress_begin_using_cdict_advanced(
            dictionary,
            backing,
            frame,
            Some(src.len() as u64),
        )?;
        self.compress_end_public(dst, src)
    }

    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "Retain the upstream prepared-dictionary compatibility entry point"
    )]
    pub(crate) fn compress_using_cdict_advanced(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: &PreparedCompressionDictionary,
        frame: FrameParameters,
    ) -> Result<usize> {
        self.compress_using_cdict_internal(src, dst, dictionary, &[], frame)
    }

    /// Starts a fresh one-shot frame with a prepared dictionary and library frame defaults.
    pub fn compress_using_prepared_dictionary(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: &CompressionDictionary,
    ) -> Result<usize> {
        self.compress_using_prepared_dictionary_internal(src, dst, &dictionary.prepared, &[])
    }

    /// Like [`Self::compress_using_prepared_dictionary`], with borrowed dictionary backing.
    pub fn compress_using_borrowed_dictionary(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: &BorrowedCompressionDictionary<'_>,
    ) -> Result<usize> {
        self.compress_using_prepared_dictionary_internal(
            src,
            dst,
            &dictionary.prepared,
            dictionary.bytes,
        )
    }

    fn compress_using_prepared_dictionary_internal(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: &PreparedCompressionDictionary,
        backing: &[u8],
    ) -> Result<usize> {
        self.reset(ResetDirective::Session)?;
        self.stable_input_not_consumed = 0;
        self.expected_input = None;
        self.compress_using_cdict(src, dst, dictionary, backing)
    }

    pub(crate) fn compress_using_cdict(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        dictionary: &PreparedCompressionDictionary,
        backing: &[u8],
    ) -> Result<usize> {
        self.compress_using_cdict_internal(
            src,
            dst,
            dictionary,
            backing,
            FrameParameters::default(),
        )
    }
}

pub const fn compression_stream_out_size() -> usize {
    RECOMMENDED_OUTPUT_SIZE
}

fn get_c_param_mode(
    dictionary: Option<&PreparedCompressionDictionary>,
    params: &ContextParameters,
    pledged_size: Option<u64>,
) -> CompressionParameterMode {
    let pledged_size = pledged_size.filter(|&size| size != u64::MAX);
    if dictionary
        .is_some_and(|dictionary| should_attach_dict(&dictionary.match_state, params, pledged_size))
    {
        CompressionParameterMode::Attach
    } else {
        CompressionParameterMode::NoAttach
    }
}

impl Encoder {
    pub fn create_cstream() -> Result<Self> {
        Self::new(EncoderOptions::default())
    }

    pub fn init_static_cstream(
        tables: Box<[u32]>,
        bytes: Box<[u8]>,
        origin: usize,
    ) -> Result<Self> {
        Self::new_with_fixed_workspace(tables, bytes, origin)
    }

    pub fn create_cstream_advanced(
        allocator: Arc<impl EncoderAllocator + 'static>,
    ) -> Result<Self> {
        Self::new_with_allocation_policy(EncoderOptions::default(), allocator)
    }

    pub fn free_cstream(self) {
        drop(self);
    }

    /// Resets frame progress, retaining settings and any sticky dictionary.
    /// The legacy stream API treats a zero pledge as unknown.
    pub fn reset_cstream(&mut self, pledge: Option<u64>) -> Result<()> {
        self.reset(ResetDirective::Session)?;
        self.set_pledged_size(pledge.filter(|&size| size != 0))
    }

    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "Retain the upstream streaming compatibility entry point"
    )]
    fn init_cstream_internal(
        &mut self,
        dictionary: Option<&[u8]>,
        prepared: Option<Arc<CompressionDictionary>>,
        params: &ContextParameters,
        pledged_size: Option<u64>,
    ) -> Result<()> {
        self.reset(ResetDirective::Session)?;
        self.set_pledged_size(pledged_size)?;
        self.options = params.options;
        self.tuning = params.tuning;
        match dictionary {
            Some(bytes) if prepared.is_none() => {
                self.load_dictionary_copy(bytes, DictionaryContentType::Auto)
            }
            Some(_) => Err(CodecError::WrongDictionary),
            None => self.set_dictionary(prepared),
        }
    }

    pub fn init_cstream_using_cdict_advanced(
        &mut self,
        dictionary: Option<Arc<CompressionDictionary>>,
        frame: FrameParameters,
        pledged_size: Option<u64>,
    ) -> Result<()> {
        self.reset(ResetDirective::Session)?;
        self.set_pledged_size(pledged_size)?;
        self.options.frame = frame;
        self.set_dictionary(dictionary)
    }

    pub fn init_cstream_using_cdict(
        &mut self,
        dictionary: Option<Arc<CompressionDictionary>>,
    ) -> Result<()> {
        self.reset(ResetDirective::Session)?;
        self.set_dictionary(dictionary)
    }

    pub fn init_cstream_advanced(
        &mut self,
        dictionary: &[u8],
        params: Parameters,
        pledged_size: Option<u64>,
    ) -> Result<()> {
        self.reset(ResetDirective::Session)?;
        let pledge = pledged_size.filter(|&size| size != 0 || params.frame.write_content_size);
        self.set_pledged_size(pledge)?;
        validate_parameters(params.compression)?;
        self.options.search = params.compression.into();
        self.options.frame = params.frame;
        self.options.level = NO_COMPRESSION_LEVEL;
        self.load_dictionary_copy(dictionary, DictionaryContentType::Auto)
    }

    pub fn init_cstream_using_dict(&mut self, dictionary: &[u8], level: i32) -> Result<()> {
        self.reset(ResetDirective::Session)?;
        self.set_parameter(EncoderParameter::CompressionLevel, level)?;
        self.load_dictionary_copy(dictionary, DictionaryContentType::Auto)
    }

    pub fn init_cstream_src_size(&mut self, level: i32, pledged_size: Option<u64>) -> Result<()> {
        self.init_cstream(level)?;
        self.set_pledged_size(pledged_size.filter(|&size| size != 0))
    }

    pub fn init_cstream(&mut self, level: i32) -> Result<()> {
        self.reset(ResetDirective::Session)?;
        self.set_dictionary(None)?;
        self.set_parameter(EncoderParameter::CompressionLevel, level)?;
        Ok(())
    }

    /// Drives the initialized serial stream. The returned hint is for input,
    /// not the amount of output still buffered.
    fn compress_stream_generic(
        &mut self,
        src: &[u8],
        input_pos: &mut usize,
        dst: &mut [u8],
        output_pos: &mut usize,
        directive: EndDirective,
    ) -> Result<usize> {
        if self.stream_stage == StreamStage::Init {
            return Err(CodecError::MissingInitialization);
        }
        if *input_pos > src.len() {
            return Err(CodecError::WrongSourceSize);
        }
        if *output_pos > dst.len() {
            return Err(CodecError::DestinationTooSmall);
        }
        let params = self
            .applied_parameters
            .as_ref()
            .ok_or(CodecError::MissingInitialization)?;
        let input_buffered = params.tuning.input_buffer_mode == BufferMode::Buffered;
        let output_stable = params.tuning.output_buffer_mode == BufferMode::Stable;
        let layout = ContextLayout::new(params, self.pledged_size, self.buffering_policy)?;
        if !input_buffered {
            *input_pos = input_pos
                .checked_sub(self.stable_input_not_consumed)
                .ok_or(CodecError::StabilityConditionViolated)?;
            self.stable_input_not_consumed = 0;
        }
        let (mut ip, mut op) = (*input_pos, *output_pos);

        loop {
            match self.stream_stage {
                StreamStage::Init => return Err(CodecError::MissingInitialization),
                StreamStage::Load => {
                    if directive == EndDirective::End
                        && self.input_buffer.is_empty()
                        && (output_stable
                            || compress_bound(src.len() - ip)
                                .is_ok_and(|bound| dst.len() - op >= bound))
                    {
                        op += self.compress_end_public(&mut dst[op..], &src[ip..])?;
                        ip = src.len();
                        self.frame_ended = true;
                        self.reset(ResetDirective::Session)?;
                        break;
                    }

                    let block_size = if input_buffered {
                        let load =
                            (self.input_target - self.input_buffer.len()).min(src.len() - ip);
                        self.input_buffer.extend_from_slice(&src[ip..ip + load]);
                        ip += load;
                        let pending = self.input_buffer.len() - self.input_to_compress;
                        if (directive == EndDirective::Continue
                            && self.input_buffer.len() < self.input_target)
                            || (directive == EndDirective::Flush && pending == 0)
                        {
                            break;
                        }
                        pending
                    } else {
                        let available = src.len() - ip;
                        if directive == EndDirective::Continue && available < self.block_size_max {
                            self.stable_input_not_consumed = available;
                            ip = src.len();
                            break;
                        }
                        if directive == EndDirective::Flush && available == 0 {
                            break;
                        }
                        available.min(self.block_size_max)
                    };
                    let input_end = if input_buffered { ip } else { ip + block_size };
                    let last = directive == EndDirective::End && input_end == src.len();
                    let into_dst = output_stable || dst.len() - op >= compress_bound(block_size)?;
                    // The compression window retains its own history. Move the staging buffers
                    // out temporarily so neither aliases the mutable context during encoding.
                    let buffered_input =
                        input_buffered.then(|| std::mem::take(&mut self.input_buffer));
                    let input = match &buffered_input {
                        Some(buffer) => &buffer[self.input_to_compress..],
                        None => &src[ip..input_end],
                    };
                    let encode = if last {
                        Self::compress_end_public
                    } else {
                        Self::compress_continue_public
                    };
                    let written = if into_dst {
                        encode(self, &mut dst[op..], input)
                    } else {
                        let mut buffer = std::mem::take(&mut self.output_buffer);
                        if buffer.len() < layout.output_buffer {
                            buffer.resize(layout.output_buffer, 0);
                        }
                        let written = encode(self, &mut buffer[..layout.output_buffer], input);
                        self.output_valid = written.unwrap_or(0);
                        self.output_buffer = buffer;
                        written
                    };
                    if let Some(buffer) = buffered_input {
                        self.input_buffer = buffer;
                    }
                    let written = written?;
                    ip = input_end;
                    self.frame_ended = last;
                    if input_buffered {
                        self.input_target = self.input_buffer.len() + self.block_size_max;
                        if self.input_target > layout.input_buffer {
                            self.input_buffer.clear();
                            self.input_target = self.block_size_max;
                        }
                        self.input_to_compress = self.input_buffer.len();
                    }
                    if into_dst {
                        op += written;
                        if last {
                            self.reset(ResetDirective::Session)?;
                            break;
                        }
                    } else {
                        self.output_flushed = 0;
                        self.stream_stage = StreamStage::Flush;
                    }
                }
                StreamStage::Flush => {
                    let pending = &self.output_buffer[self.output_flushed..self.output_valid];
                    let flush = pending.len().min(dst.len() - op);
                    dst[op..op + flush].copy_from_slice(&pending[..flush]);
                    op += flush;
                    self.output_flushed += flush;
                    if flush != pending.len() {
                        break;
                    }
                    self.output_valid = 0;
                    self.output_flushed = 0;
                    if self.frame_ended {
                        self.reset(ResetDirective::Session)?;
                        break;
                    }
                    self.stream_stage = StreamStage::Load;
                }
            }
        }

        *input_pos = ip;
        *output_pos = op;
        Ok(if self.frame_ended {
            0
        } else {
            self.next_input_size_hint()
        })
    }
}

#[cfg(test)]
mod compression_session_tests {
    use super::*;
    use crate::decode::{block::block_header, decompress, frame_content_size};
    use crate::wire::BlockType;

    #[test]
    fn initialized_frame_keeps_its_sequence_producer() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingProducer(Arc<AtomicUsize>);

        impl SequenceProducer for CountingProducer {
            fn produce(
                &mut self,
                src: &[u8],
                _: &[u8],
                _: i32,
                _: usize,
                sequences: &mut [Sequence],
            ) -> Result<usize> {
                self.0.fetch_add(1, Ordering::Relaxed);
                sequences[0] = Sequence {
                    literal_length: src.len() as u32,
                    ..Sequence::default()
                };
                Ok(1)
            }
        }

        let src = b"direct frame producer".repeat(75);
        let (head, tail) = src.split_at(src.len() / 2);
        let mut frame = vec![0; compress_bound(head.len())? + compress_bound(tail.len())?];
        let mut source = Encoder::create_cstream()?;
        source.compress_begin(3)?;
        let mut encoder = Encoder::create_cstream()?;

        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));
        encoder.set_sequence_producer(Some(Box::new(CountingProducer(Arc::clone(&first)))));
        encoder.copy_from_initialized(&source, None)?;
        encoder.set_sequence_producer(Some(Box::new(CountingProducer(Arc::clone(&second)))));
        let written = encoder.compress_continue(head, &mut frame)?;
        encoder.compress_end(tail, &mut frame[written..])?;
        assert_eq!(first.load(Ordering::Relaxed), 2);
        assert_eq!(second.load(Ordering::Relaxed), 0);
        assert_eq!(Arc::strong_count(&first), 1);

        encoder.copy_from_initialized(&source, None)?;
        encoder.set_sequence_producer(None);
        encoder.compress_end(&src, &mut frame)?;
        assert_eq!(second.load(Ordering::Relaxed), 1);
        assert_eq!(Arc::strong_count(&second), 1);

        encoder.copy_from_initialized(&source, None)?;
        encoder.compress_end(&src, &mut frame)?;
        assert_eq!(second.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    fn legacy_direct_frames_ignore_a_registered_sequence_producer() -> Result<()> {
        struct FailingProducer;

        impl SequenceProducer for FailingProducer {
            fn produce(
                &mut self,
                _: &[u8],
                _: &[u8],
                _: i32,
                _: usize,
                _: &mut [Sequence],
            ) -> Result<usize> {
                Err(CodecError::SequenceProducerFailed)
            }
        }

        let dictionary = b"direct dictionary history";
        let src = dictionary.repeat(75);
        let mut baseline = Encoder::create_cstream()?;
        let mut expected = vec![0; compress_bound(src.len())?];
        let expected_size = baseline.compress_using_dict(&src, &mut expected, dictionary, 3)?;

        let mut encoder = Encoder::create_cstream()?;
        encoder.set_sequence_producer(Some(Box::new(FailingProducer)));
        let mut frame = vec![0; expected.len()];
        let size = encoder.compress_using_dict(&src, &mut frame, dictionary, 3)?;
        assert_eq!(&frame[..size], &expected[..expected_size]);

        encoder.compress_begin_using_dict(dictionary, 3)?;
        assert!(encoder.compress_end(&src, &mut frame)? > 0);

        let pledge = Some(src.len() as u64);
        let params = ContextParameters {
            use_sequence_producer: encoder.has_ext_seq_prod(),
            ..ContextParameters::from_compression(parameters_for_level(3, pledge, 0).compression)
        };
        encoder.compress_begin_internal(
            None,
            DictionaryTableLoad::Fast,
            params,
            pledge,
            BufferingPolicy::Direct,
        )?;
        assert_eq!(
            encoder.compress_end(&src, &mut frame),
            Err(CodecError::SequenceProducerFailed)
        );
        Ok(())
    }

    #[test]
    fn one_shot_and_direct_end_write_complete_frames() -> Result<()> {
        let mut frame = vec![0; compress_bound(2048)?];
        let size = compress(&[], &mut frame, 0)?;
        assert_eq!(&frame[..size], b"\x28\xb5\x2f\xfd\x20\x00\x01\x00\x00");

        let src = b"direct frame checksum".repeat(75);
        for level in [1, 3, 9] {
            let size = compress(&src, &mut frame, level)?;
            let mut decoded = vec![0; src.len()];
            assert_eq!(decompress(&frame[..size], &mut decoded)?, src.len());
            assert_eq!(decoded, src);
        }

        let mut encoder = Encoder::create_cstream()?;
        assert_eq!(
            encoder.compress_end(&[], &mut frame),
            Err(CodecError::WrongStage)
        );
        let mut params = parameters_for_level(3, Some(src.len() as u64), 0);
        params.frame.write_checksum = true;
        encoder.compress_begin_advanced(&[], params, Some(src.len() as u64))?;
        let header = encoder.compress_continue(&[], &mut frame)?;
        let size = header + encoder.compress_end(&src, &mut frame[header..])?;
        let block = block_header(&frame[header..size])?;
        assert_eq!(block.block_type, BlockType::Compressed);
        assert!(block.last);
        let mut hash = Xxh64::new(0);
        hash.update(&src);
        assert_eq!(
            &frame[size - 4..size],
            &(hash.digest() as u32).to_le_bytes()
        );

        encoder.compress_begin_advanced(&[], params, Some(src.len() as u64 + 1))?;
        assert_eq!(
            encoder.compress_end(&src, &mut frame),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(encoder.stage, CompressionStage::Created);
        Ok(())
    }

    #[test]
    fn direct_frame_can_end_without_more_input() -> Result<()> {
        let src = b"all input arrives before the end call".repeat(32);
        let pledge = Some(src.len() as u64);
        let mut params = parameters_for_level(3, pledge, 0);
        params.frame.write_checksum = true;
        const TRAILER_SIZE: usize = BLOCK_HEADER_SIZE + FRAME_CHECKSUM_SIZE;
        let mut frame = vec![0; compress_bound(src.len())? + TRAILER_SIZE];
        let mut encoder = Encoder::create_cstream()?;

        encoder.compress_begin_advanced(&[], params, pledge)?;
        encoder.compress_continue(&src, &mut frame)?;
        assert_eq!(
            encoder.compress_end(&[], &mut [0; TRAILER_SIZE - 1]),
            Err(CodecError::DestinationTooSmall)
        );

        encoder.compress_begin_advanced(&[], params, pledge)?;
        let written = encoder.compress_continue(&src, &mut frame)?;
        let ended = encoder.compress_end(&[], &mut frame[written..written + TRAILER_SIZE])?;
        assert_eq!(ended, TRAILER_SIZE);
        assert_eq!(&frame[written..written + BLOCK_HEADER_SIZE], &[1, 0, 0]);
        let mut decoded = vec![0; src.len()];
        assert_eq!(
            decompress(&frame[..written + ended], &mut decoded)?,
            src.len()
        );
        assert_eq!(decoded, src);
        assert_eq!(
            encoder.compress_end(&[], &mut frame),
            Err(CodecError::WrongStage)
        );

        encoder.compress_begin_advanced(&[], params, Some(0))?;
        let size = encoder.compress_end(&[], &mut frame)?;
        assert_eq!(
            &frame[..size],
            b"\x28\xb5\x2f\xfd\x24\x00\x01\x00\x00\x99\xe9\xd8\x51"
        );
        Ok(())
    }

    #[test]
    fn direct_begin_validates_parameters_and_replaces_dictionary_history() -> Result<()> {
        use crate::{Decoder, DecoderOptions};

        let mut encoder = Encoder::create_cstream()?;
        let mut params = parameters_for_level(3, None, 0);
        params.compression.window_log = 0;
        assert_eq!(
            encoder.compress_begin_advanced(&[], params, None),
            Err(CodecError::ParameterOutOfBounds)
        );

        let mut truncated_dictionary = [0; 8];
        truncated_dictionary[..4].copy_from_slice(&crate::wire::DICTIONARY_MAGIC.to_le_bytes());
        assert_eq!(
            encoder.compress_begin_using_dict(&truncated_dictionary, 0),
            Err(CodecError::CorruptedDictionary)
        );

        let mut random = 0x84f5_41c9u32;
        let dictionary: Arc<[u8]> = (0..4096)
            .map(|_| {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                random as u8
            })
            .collect::<Vec<_>>()
            .into();
        let src = dictionary[2048..].to_vec();
        let mut frame = vec![0; compress_bound(src.len())?];
        let mut decoded = vec![0; src.len()];
        encoder.compress_begin_using_dict(&dictionary, 0)?;
        let size = encoder.compress_end(&src, &mut frame)?;
        assert_eq!(frame_content_size(&frame[..size])?, None);
        assert!(decompress(&frame[..size], &mut decoded).is_err());
        let mut decoder = Decoder::new(DecoderOptions::default())?;
        assert_eq!(
            decoder.decompress_using_dict(&frame[..size], &mut decoded, Some(dictionary))?,
            src.len()
        );
        assert_eq!(decoded, src);

        encoder.compress_begin(0)?;
        let size = encoder.compress_end(&src, &mut frame)?;
        decoded.fill(0);
        assert_eq!(decompress(&frame[..size], &mut decoded)?, src.len());
        assert_eq!(decoded, src);
        Ok(())
    }

    #[test]
    fn serial_flush_drains_without_finishing_and_end_drains_the_trailer() -> Result<()> {
        let src = b"two directives share one frame".repeat(63);
        let mut encoder = Encoder::create_cstream()?;
        let mut params =
            ContextParameters::from_compression(parameters_for_level(3, None, 0).compression);
        params.options.frame.write_checksum = true;
        encoder.compress_begin_internal(
            None,
            DictionaryTableLoad::Fast,
            params,
            None,
            BufferingPolicy::Buffered,
        )?;
        encoder.stream_stage = StreamStage::Load;
        let (mut input_pos, mut output_pos) = (0, 0);
        encoder.compress_stream_generic(
            &src,
            &mut input_pos,
            &mut [],
            &mut output_pos,
            EndDirective::Continue,
        )?;
        assert_eq!((input_pos, output_pos), (src.len(), 0));

        let frame_limit = compress_bound(src.len())? + BLOCK_HEADER_SIZE + FRAME_CHECKSUM_SIZE;
        let mut frame = Vec::new();
        for directive in [EndDirective::Flush, EndDirective::End] {
            loop {
                let mut byte = [0];
                output_pos = 0;
                let hint = encoder.compress_stream_generic(
                    &src,
                    &mut input_pos,
                    &mut byte,
                    &mut output_pos,
                    directive,
                )?;
                frame.extend_from_slice(&byte[..output_pos]);
                assert!(frame.len() <= frame_limit);
                if encoder.stream_stage != StreamStage::Flush {
                    if directive == EndDirective::End {
                        assert_eq!(hint, 0);
                        assert_eq!(encoder.stream_stage, StreamStage::Init);
                    } else {
                        assert_ne!(hint, 0);
                        assert_eq!(encoder.stream_stage, StreamStage::Load);
                    }
                    break;
                }
                assert_eq!(output_pos, 1);
            }
        }
        let mut decoded = vec![0; src.len()];
        assert_eq!(decompress(&frame, &mut decoded)?, src.len());
        assert_eq!(decoded, src);
        Ok(())
    }

    #[test]
    fn stable_stream_appends_before_and_after_frame_initialization() -> Result<()> {
        let src: Vec<u8> = (0..MAX_BLOCK_SIZE + 64).map(|i| (i % 251) as u8).collect();
        let buffer = StableInputBuffer::default();
        let prefix = b"ignored prefix";
        let start = buffer.append(prefix)?;
        let mut input = start..buffer.append(&src[..19])?;
        let mut encoder = Encoder::create_cstream()?;
        encoder.set_parameter(EncoderParameter::StableInput, 1)?;
        let mut frame = vec![0; compress_bound(src.len())?];
        let mut output_pos = 0;
        assert_eq!(
            encoder.compress_stream2_appendable_args(
                &buffer,
                &mut input,
                &mut frame,
                &mut output_pos,
                EndDirective::Continue,
            )?,
            EncodeStatus::Pending {
                remaining: FrameFormat::Standard.min_header_size(),
            }
        );
        assert_eq!((input.start, output_pos), (input.end, 0));

        let split = MAX_BLOCK_SIZE + 16;
        let same_buffer = buffer.clone();
        input.end = same_buffer.append(&src[19..split])?;
        let mut wrong_cursor = input.start - 1..input.end;
        assert_eq!(
            encoder.compress_stream2_appendable_args(
                &same_buffer,
                &mut wrong_cursor,
                &mut frame,
                &mut output_pos,
                EndDirective::Continue,
            ),
            Err(CodecError::StabilityConditionViolated)
        );
        encoder.compress_stream2_appendable_args(
            &same_buffer,
            &mut input,
            &mut frame,
            &mut output_pos,
            EndDirective::Continue,
        )?;
        assert_eq!(input.start, input.end);
        assert!(output_pos > 0);
        let flush = encoder.flush_stream(&mut frame[output_pos..]);
        assert_eq!(flush.status?, 0);
        output_pos += flush.produced;

        input.end = buffer.append(&src[split..])?;
        let other_buffer = StableInputBuffer::default();
        other_buffer.append(prefix)?;
        other_buffer.append(&src)?;
        assert_eq!(
            encoder.compress_stream2_appendable_args(
                &other_buffer,
                &mut input,
                &mut frame,
                &mut output_pos,
                EndDirective::Continue,
            ),
            Err(CodecError::StabilityConditionViolated)
        );
        encoder.compress_stream2_appendable_args(
            &buffer,
            &mut input,
            &mut frame,
            &mut output_pos,
            EndDirective::Continue,
        )?;
        assert_eq!(input.start, input.end);
        buffer.append(b"not exposed to the encoder")?;
        let end = encoder.end_stream(&mut frame[output_pos..]);
        assert_eq!(end.status?, 0);
        output_pos += end.produced;
        let mut decoded = vec![0; src.len()];
        assert_eq!(decompress(&frame[..output_pos], &mut decoded)?, src.len());
        assert_eq!(decoded, src);
        Ok(())
    }

    #[test]
    fn supplied_sequences_replace_an_unfinished_worker_frame() -> Result<()> {
        let workers = std::num::NonZeroUsize::new(2).unwrap();
        let pool = Arc::new(JobPool::new(workers, 1)?);
        let block_size = 32 * 1024;
        let blocks = mt::MIN_JOB_SIZE / block_size + 1;
        let source_size = blocks * block_size;
        let src = b"abcd".repeat(source_size / 4);
        let literals = b"abcd".repeat(blocks);
        let sequences = [
            Sequence {
                offset: 4,
                literal_length: 4,
                match_length: (block_size - 4) as u32,
                repeat: None,
            },
            Sequence::default(),
        ]
        .repeat(blocks);
        let mut encoder = Encoder::new(EncoderOptions {
            block_delimiters: BlockDelimiters::Explicit,
            workers: WorkerOptions {
                workers: workers.get(),
                job_size: Some(mt::MIN_JOB_SIZE),
                ..WorkerOptions::default()
            },
            ..EncoderOptions::default()
        })?;
        encoder.set_worker_pool(Some(pool))?;
        let mut frame = vec![0; compress_bound(source_size)?];
        let mut decoded = vec![0; source_size];
        let unfinished = vec![b'x'; mt::MIN_JOB_SIZE];
        for literals_only in [false, true] {
            encoder.reset(ResetDirective::Session)?;
            let progress = encoder.encode_step(&unfinished, &mut [], EndDirective::Continue)?;
            assert_eq!(progress.consumed, unfinished.len());
            assert_eq!(encoder.frame_progression().current_job_id, 1);

            let written = if literals_only {
                encoder.compress_sequences_and_literals(
                    &sequences,
                    &literals,
                    source_size,
                    &mut frame,
                )?
            } else {
                encoder.compress_sequences(&src, &sequences, &mut frame)?
            };
            let worker = encoder.mt_context.as_ref().unwrap();
            assert_eq!(worker.frame_progression().ingested, 0);
            assert_eq!(encoder.options().workers.workers, workers.get());
            decoded.fill(0);
            assert_eq!(decompress(&frame[..written], &mut decoded)?, source_size);
            assert_eq!(decoded, src);
        }
        Ok(())
    }

    #[test]
    fn stable_input_rewinds_the_deferred_tail_before_ending() -> Result<()> {
        let src = b"stable input".repeat(32);
        let mut encoder = Encoder::create_cstream()?;
        let mut params =
            ContextParameters::from_compression(parameters_for_level(3, None, 0).compression);
        params.tuning.input_buffer_mode = BufferMode::Stable;
        params.tuning.output_buffer_mode = BufferMode::Stable;
        encoder.compress_begin_internal(
            None,
            DictionaryTableLoad::Fast,
            params,
            None,
            BufferingPolicy::Buffered,
        )?;
        encoder.stream_stage = StreamStage::Load;
        let mut frame = vec![0; compress_bound(src.len())?];
        let (mut input_pos, mut output_pos) = (0, 0);
        encoder.compress_stream_generic(
            &src[..10],
            &mut input_pos,
            &mut frame,
            &mut output_pos,
            EndDirective::Continue,
        )?;
        assert_eq!((input_pos, output_pos), (10, 0));
        assert_eq!(
            encoder.compress_stream_generic(
                &src,
                &mut input_pos,
                &mut frame,
                &mut output_pos,
                EndDirective::End,
            )?,
            0
        );
        let mut decoded = vec![0; src.len()];
        assert_eq!(decompress(&frame[..output_pos], &mut decoded)?, src.len());
        assert_eq!(decoded, src);
        Ok(())
    }

    #[test]
    fn prepared_dictionary_can_be_attached_reloaded_or_built_in_fixed_storage() -> Result<()> {
        let bytes: Arc<[u8]> = Arc::from(b"immutable compression dictionary".repeat(16));
        let shared = create_cdict_by_reference(Arc::clone(&bytes), 0)?;
        let copied = create_cdict(Arc::clone(&bytes), 0)?;
        assert!(Arc::ptr_eq(shared.retained_bytes.as_ref().unwrap(), &bytes));
        assert!(!Arc::ptr_eq(
            copied.retained_bytes.as_ref().unwrap(),
            &bytes
        ));

        let compression = shared.match_state.parameters;
        let required = estimate_cdict_size_advanced(bytes.len(), compression, true)?;
        let build_fixed = |size| {
            init_static_cdict(
                (Box::new([]), vec![0; size].into_boxed_slice(), 0),
                Arc::clone(&bytes),
                true,
                DictionaryContentType::Raw,
                compression,
            )
        };
        assert_eq!(
            build_fixed(required - 1).unwrap_err(),
            CodecError::AllocationFailed
        );
        let fixed = build_fixed(required)?;
        assert!(fixed.compression_level.is_none());

        let mut encoder = Encoder::create_cstream()?;
        encoder.compress_begin_using_cdict(&shared, &[])?;
        let state = &encoder.block_state.as_ref().unwrap().match_state;
        assert!(state.dictionary_match_state.is_some());
        let mut params = ContextParameters::from_compression(compression);
        params.tuning.dictionary_attachment = DictionaryAttachPolicy::Reload;
        encoder.compress_begin_internal(
            Some(FrameDictionary::Prepared(&shared, &[])),
            DictionaryTableLoad::Fast,
            params,
            None,
            BufferingPolicy::Direct,
        )?;
        let state = &encoder.block_state.as_ref().unwrap().match_state;
        assert!(state.dictionary_match_state.is_none());
        assert_eq!(state.window.prefix.as_slice(), bytes.as_ref());

        let src = &bytes[20..300];
        let mut frame = vec![0; compress_bound(src.len())?];
        let size = encoder.compress_using_cdict(src, &mut frame, &fixed, &[])?;
        assert_eq!(frame_content_size(&frame[..size])?, Some(src.len() as u64));
        assert!(size < src.len());
        Ok(())
    }

    #[test]
    fn advanced_dictionary_derives_defaults_for_zero_overrides() -> Result<()> {
        let bytes: Arc<[u8]> = Arc::from(&b"raw dictionary history"[..]);
        let prepare = |params| {
            create_cdict_advanced(
                bytes.clone(),
                true,
                DictionaryContentType::Raw,
                params,
                None,
            )
        };
        let defaults = get_c_params_internal(
            0,
            None,
            bytes.len(),
            CompressionParameterMode::CreateDictionary,
        );
        let overrides = CompressionParameters {
            window_log: 0,
            chain_log: 0,
            hash_log: 0,
            search_log: 4,
            min_match: 0,
            target_length: 0,
            strategy: defaults.strategy,
        };
        let expected = prepare(CompressionParameters {
            search_log: overrides.search_log,
            ..defaults
        })?;
        let dictionary = prepare(overrides)?;
        assert_eq!(
            dictionary.match_state.parameters,
            expected.match_state.parameters
        );
        assert_eq!(dictionary.match_state.parameters.search_log, 4);
        assert_eq!(dictionary.match_state.window.prefix, bytes.as_ref());
        assert_eq!(
            prepare(CompressionParameters {
                window_log: *CompressionParameters::WINDOW_LOG_RANGE.end() + 1,
                ..overrides
            })
            .unwrap_err(),
            CodecError::ParameterOutOfBounds
        );
        Ok(())
    }

    #[test]
    fn stream_initializers_distinguish_legacy_zero_from_known_empty() -> Result<()> {
        let mut encoder = Encoder::create_cstream()?;
        let mut params = parameters_for_level(3, None, 0);
        encoder.init_cstream_advanced(&[], params, Some(0))?;
        assert_eq!(encoder.pledged_size, Some(0));
        params.frame.write_content_size = false;
        encoder.init_cstream_advanced(&[], params, Some(0))?;
        assert_eq!(encoder.pledged_size, None);
        encoder.init_cstream_using_dict(b"dictionary", 5)?;
        encoder.reset_cstream(Some(0))?;
        assert!(encoder.copied_local_dictionary.is_some());
        assert_eq!(encoder.pledged_size, None);
        encoder.init_cstream_using_cdict_advanced(None, params.frame, Some(0))?;
        assert!(encoder.copied_local_dictionary.is_none());
        assert_eq!(encoder.pledged_size, Some(0));
        Ok(())
    }
}

#[cfg(test)]
mod frame_chunk_tests {
    use super::*;
    use crate::decode::block::block_header;
    use crate::wire::{BlockType, MAX_FRAME_HEADER_SIZE};

    fn initialized_encoder() -> Result<Encoder> {
        let mut encoder = Encoder::new_with_fixed_workspace(
            Box::new([]),
            vec![0; 1 << 20].into_boxed_slice(),
            0,
        )?;
        let params = ContextParameters::from_compression(CompressionParameters {
            window_log: 17,
            chain_log: 9,
            hash_log: 9,
            search_log: 4,
            min_match: 4,
            target_length: 0,
            strategy: Strategy::DoubleFast,
        });
        reset_match_state(
            &mut encoder.block_state.as_mut().unwrap().match_state,
            &mut encoder.workspace,
            &params.compression,
            params.options.row_match_finder,
            CompressionResetPolicy::MakeClean,
            IndexResetPolicy::Reset,
            ResetTarget::Context,
        )?;
        encoder.applied_parameters = Some(params);
        encoder.stage = CompressionStage::Init;
        encoder.sequence_store.max_sequences = sequence_bound(MAX_BLOCK_SIZE);
        encoder.sequence_store.max_literals = MAX_BLOCK_SIZE;
        Ok(encoder)
    }

    #[test]
    fn frame_headers_keep_known_empty_and_unknown_distinct() -> Result<()> {
        let mut encoder = initialized_encoder()?;
        let params = encoder.applied_parameters.as_mut().unwrap();
        params.options.frame.write_checksum = true;
        let mut dst = [0; MAX_FRAME_HEADER_SIZE];
        params.options.format = FrameFormat::Magicless;
        let len = write_frame_header(&mut dst, params, Some(0), 256)?;
        assert_eq!(&dst[..len], &[0x26, 0, 1, 0]);
        let len = write_frame_header(&mut dst, params, None, 0)?;
        assert_eq!(&dst[..len], &[0x04, 0x38]);
        let len = write_frame_header(&mut dst, params, Some(256), 0)?;
        assert_eq!(&dst[..len], &[0x64, 0, 0]);
        let len = write_frame_header(&mut dst, params, Some(u32::MAX.into()), 0)?;
        assert_eq!(
            &dst[..len],
            &[0xc4, 0x38, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]
        );
        assert_eq!(
            write_frame_header(&mut dst[..17], params, Some(0), 0),
            Err(CodecError::DestinationTooSmall)
        );
        Ok(())
    }

    #[test]
    fn skippable_and_last_empty_blocks_keep_their_distinct_headers() -> Result<()> {
        let mut dst = [0; 10];
        assert_eq!(
            write_skippable_frame(16, b"ab", &mut dst[..9]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            write_skippable_frame(16, b"ab", &mut dst),
            Err(CodecError::ParameterOutOfBounds)
        );
        assert_eq!(write_skippable_frame(15, b"ab", &mut dst)?, 10);
        assert_eq!(&dst, &[0x5f, 0x2a, 0x4d, 0x18, 2, 0, 0, 0, b'a', b'b']);
        assert_eq!(write_skippable_frame(0, b"", &mut dst[..8])?, 8);
        assert_eq!(&dst[..8], &[0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0]);
        assert_eq!(
            write_last_empty_block(&mut dst[..2]),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(write_last_empty_block(&mut dst)?, 3);
        assert_eq!(&dst[..3], &[1, 0, 0]);
        Ok(())
    }

    #[test]
    fn target_size_path_stores_distinct_bytes_raw_and_later_runs_as_rle() -> Result<()> {
        let mut encoder = initialized_encoder()?;
        let params = encoder.applied_parameters.as_mut().unwrap();
        params.options.target_compressed_block_size = Some(1024);
        params.tuning.post_block_splitter = ParameterSwitch::Disable;

        let mut dst = [0; 512];
        let header = encoder.compress_continue(&[], &mut dst)?;
        let distinct: Vec<_> = (0..=u8::MAX).collect();
        let raw_end = header + encoder.compress_continue(&distinct, &mut dst[header..])?;
        let raw = block_header(&dst[header..raw_end])?;
        assert_eq!(raw.block_type, BlockType::Raw);
        assert!(!raw.last);
        assert_eq!(raw.size as usize, distinct.len());
        assert_eq!(&dst[header + BLOCK_HEADER_SIZE..raw_end], distinct);

        let run = [b'x'; 256];
        let rle_size = encoder.compress_continue_internal(&mut dst[raw_end..], &run, true, true)?;
        let rle = block_header(&dst[raw_end..raw_end + rle_size])?;
        assert_eq!(rle.block_type, BlockType::Rle);
        assert!(rle.last);
        assert_eq!(rle.size as usize, run.len());
        assert_eq!(&dst[raw_end + BLOCK_HEADER_SIZE..raw_end + rle_size], b"x");
        Ok(())
    }

    #[test]
    fn continuation_rejects_missing_initialization_and_an_exceeded_pledge() -> Result<()> {
        let mut dst = [0; 128];
        let mut encoder = Encoder::new(EncoderOptions::default())?;
        assert_eq!(
            encoder.compress_continue(b"a", &mut dst),
            Err(CodecError::WrongStage)
        );

        let mut encoder = initialized_encoder()?;
        encoder
            .applied_parameters
            .as_mut()
            .unwrap()
            .tuning
            .post_block_splitter = ParameterSwitch::Disable;
        encoder.set_pledged_size(Some(2))?;
        encoder.compress_continue(b"ab", &mut dst)?;
        assert_eq!(
            encoder.compress_continue(b"c", &mut dst),
            Err(CodecError::WrongSourceSize)
        );
        Ok(())
    }

    #[test]
    fn frame_chunk_dispatches_compressed_blocks_and_updates_the_checksum() -> Result<()> {
        let input = b"zstandard frame chunk".repeat(7_000);
        for (split, target) in [
            (ParameterSwitch::Disable, None),
            (ParameterSwitch::Enable, None),
            (ParameterSwitch::Disable, Some(1024)),
        ] {
            let mut encoder = initialized_encoder()?;
            let params = encoder.applied_parameters.as_mut().unwrap();
            params.options.frame.write_checksum = true;
            params.tuning.post_block_splitter = split;
            params.options.target_compressed_block_size = target;
            encoder.pledged_size = Some(input.len() as u64 + 2);

            let mut dst = vec![0; compress_bound(input.len() + 2)?];
            let header = encoder.compress_continue(&[], &mut dst)?;
            assert_ne!(header, 0);
            assert_eq!(encoder.compress_continue(&[], &mut dst[header..])?, 0);
            let raw = encoder.compress_continue(b"ab", &mut dst[header..])?;
            let last =
                encoder.compress_continue_internal(&mut dst[header + raw..], &input, true, true)?;
            assert_eq!(encoder.stage, CompressionStage::Ending);
            assert!(last < input.len() / 4);

            let mut pos = header;
            let end = header + raw + last;
            let mut saw_compressed = false;
            while pos < end {
                let block = block_header(&dst[pos..end])?;
                pos += BLOCK_HEADER_SIZE;
                saw_compressed |= block.block_type == BlockType::Compressed;
                pos += if block.block_type == BlockType::Rle {
                    1
                } else {
                    block.size as usize
                };
                assert_eq!(block.last, pos == end);
            }
            assert!(saw_compressed);
            let checksum = encoder.checksum.digest() as u32;
            dst[end..end + FRAME_CHECKSUM_SIZE].copy_from_slice(&checksum.to_le_bytes());

            let mut restored = vec![0; input.len() + 2];
            assert_eq!(
                crate::decode::decompress(&dst[..end + FRAME_CHECKSUM_SIZE], &mut restored)?,
                input.len() + 2
            );
            assert_eq!(&restored[..2], b"ab");
            assert_eq!(&restored[2..], &input);
        }
        Ok(())
    }

    #[test]
    fn continuation_tracks_adjacent_disjoint_and_reused_source_ranges() -> Result<()> {
        let mut encoder = initialized_encoder()?;
        encoder.applied_parameters.as_mut().unwrap().ldm.mode = ParameterSwitch::Enable;
        encoder.ldm_state = Some(Box::new(LdmState {
            window: Window::default(),
            hash_table: Vec::new(),
            loaded_dictionary_end: None,
            bucket_offsets: Vec::new(),
            split_indices: [0; LDM_BATCH_SIZE],
            candidates: [LdmMatchCandidate::default(); LDM_BATCH_SIZE],
        }));
        let source: [u8; 32] = std::array::from_fn(|index| index as u8);
        let mut dst = [0; 128];

        for (input, prefix, dictionary, dictionary_index) in [
            (16..22, 16..22, 0..0, 0),
            (22..28, 16..28, 0..0, 0),
            (8..12, 8..12, 16..28, 12),
            (12..18, 8..18, 18..28, 12),
            (11..15, 11..15, 15..18, 22),
        ] {
            encoder.compress_continue(&source[input], &mut dst)?;
            let state = &encoder.block_state.as_ref().unwrap().match_state;
            let dictionary_limit = WINDOW_START_INDEX + dictionary_index;
            assert_eq!(state.next_to_update, dictionary_limit);
            for window in [&state.window, &encoder.ldm_state.as_ref().unwrap().window] {
                assert_eq!(window.prefix, source[prefix.clone()]);
                assert_eq!(window.external_dictionary, source[dictionary.clone()]);
                assert_eq!(window.dictionary_limit, dictionary_limit);
                assert_eq!(window.low_limit, dictionary_limit - dictionary.len() as u32);
            }
        }

        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        state.force_non_contiguous = true;
        encoder.compress_continue(&source[15..16], &mut dst)?;
        let state = &encoder.block_state.as_ref().unwrap().match_state;
        assert!(!state.force_non_contiguous);
        assert_eq!(state.next_to_update, WINDOW_START_INDEX + 26);
        assert_eq!(state.window.prefix, source[15..16]);
        let ldm_window = &encoder.ldm_state.as_ref().unwrap().window;
        assert_eq!(ldm_window.prefix, source[11..16]);
        assert_eq!(ldm_window.external_dictionary, source[16..18]);
        Ok(())
    }

    #[test]
    fn block_presplitting_requires_savings_and_honors_the_off_switch() -> Result<()> {
        let mut encoder = initialized_encoder()?;
        encoder
            .applied_parameters
            .as_mut()
            .unwrap()
            .options
            .pre_block_split_level = Some(2);
        let mut input = vec![b'a'; MAX_BLOCK_SIZE];
        input[MAX_BLOCK_SIZE / 2..].fill(b'b');
        assert_eq!(encoder.optimal_block_size(&input, 2)?, MAX_BLOCK_SIZE);
        assert_eq!(encoder.optimal_block_size(&input, 3)?, MAX_BLOCK_SIZE / 2);
        encoder
            .applied_parameters
            .as_mut()
            .unwrap()
            .options
            .pre_block_split_level = Some(1);
        assert_eq!(encoder.optimal_block_size(&input, 3)?, MAX_BLOCK_SIZE);
        Ok(())
    }

    #[test]
    fn block_only_compression_consumes_external_matches_without_a_frame_header() -> Result<()> {
        let mut encoder = initialized_encoder()?;
        assert_eq!(encoder.get_block_size()?, MAX_BLOCK_SIZE);
        let src = b"abc".repeat(32);
        encoder.reference_external_sequences(vec![RawSequence {
            offset: 3,
            literal_length: 3,
            match_length: src.len() as u32 - 3,
        }])?;
        let mut dst = [0; 128];
        let size = encoder.compress_block(&src, &mut dst)?.unwrap();
        assert!(size < src.len());
        assert_eq!(encoder.external_sequences.position, 1);
        assert_eq!(encoder.stage, CompressionStage::Init);
        encoder.compress_continue(&[], &mut dst)?;
        assert_eq!(
            encoder.reference_external_sequences(Vec::new()),
            Err(CodecError::WrongStage)
        );
        Ok(())
    }

    #[test]
    fn external_matches_conflict_with_enabled_long_distance_matching() -> Result<()> {
        let mut encoder = initialized_encoder()?;
        encoder.applied_parameters.as_mut().unwrap().ldm.mode = ParameterSwitch::Enable;
        encoder.reference_external_sequences(Vec::new())?;
        assert_eq!(
            encoder.reference_external_sequences(vec![RawSequence {
                offset: 3,
                literal_length: 3,
                match_length: 93,
            }]),
            Err(CodecError::UnsupportedParameterCombination)
        );
        Ok(())
    }

    #[test]
    fn block_overflow_rebases_live_indexes_and_invalidates_the_dictionary() -> Result<()> {
        let mut encoder = initialized_encoder()?;
        let params = encoder.applied_parameters.as_ref().unwrap();
        let state = &mut encoder.block_state.as_mut().unwrap().match_state;
        let start = CURRENT_MAX - 8;
        let end = CURRENT_MAX + 8;
        state.window.next_index = u64::from(end);
        state.hash_table[..2].copy_from_slice(&[start - 17, 1]);
        state.next_to_update = start - 13;
        state.loaded_dictionary_end = Some(start - 3);

        let corrected =
            overflow_correct_if_needed(state, &mut encoder.workspace, params, start, end);
        assert!(corrected < start);
        assert_eq!(state.window.next_index, u64::from(corrected + 16));
        assert_eq!(&state.hash_table[..2], &[corrected - 17, 0]);
        assert_eq!(state.next_to_update, corrected - 13);
        assert_eq!(state.loaded_dictionary_end, None);
        Ok(())
    }

    #[test]
    fn prepared_dictionary_seeds_repeat_offsets_and_indexes_only_history() -> Result<()> {
        use crate::wire::DICTIONARY_MAGIC;

        let mut bytes = DICTIONARY_MAGIC.to_le_bytes().to_vec();
        bytes.extend_from_slice(&123u32.to_le_bytes());
        bytes.extend([128, 0x10]);
        for _ in 0..3 {
            let mut header = [0; 16];
            let size = fse::write_ncount(
                &fse::NormalizedCounts {
                    table_log: 5,
                    counts: vec![16, 16],
                },
                &mut header,
            )?;
            bytes.extend_from_slice(&header[..size]);
        }
        for offset in [3u32, 2, 1] {
            bytes.extend_from_slice(&offset.to_le_bytes());
        }
        let history = b"zstandard dictionary history";
        bytes.extend_from_slice(history);
        let prepared = create_cdict_advanced2(
            Arc::from(bytes.as_slice()),
            DictionaryContentType::Auto,
            false,
            EncoderOptions::default(),
            ContextTuning::default(),
            None,
        )?;
        assert_eq!(prepared.id, 123);
        assert_eq!(prepared.block_state.repeat_offsets, [3, 2, 1]);
        assert!(matches!(
            prepared.block_state.entropy.fse.offset,
            FseEncodingTable::Check(_)
        ));
        assert_eq!(prepared.match_state.window.prefix, history);
        assert!(prepared
            .match_state
            .hash_table
            .iter()
            .any(|&entry| entry != 0));

        bytes.truncate(bytes.len() - history.len() + 2);
        assert!(matches!(
            create_cdict_advanced2(
                Arc::from(bytes),
                DictionaryContentType::Auto,
                true,
                EncoderOptions::default(),
                ContextTuning::default(),
                None,
            ),
            Err(CodecError::CorruptedDictionary)
        ));
        Ok(())
    }

    #[test]
    fn prepared_dictionary_preserves_the_requested_force_window_policy() -> Result<()> {
        let mut encoder = initialized_encoder()?;
        let bytes: Arc<[u8]> = Arc::from(&b"raw dictionary history"[..]);
        for force_window in [false, true] {
            encoder.set_parameter(EncoderParameter::ForceMaxWindow, i32::from(force_window))?;
            let prepared = create_cdict_advanced2(
                bytes.clone(),
                DictionaryContentType::Raw,
                false,
                *encoder.options(),
                encoder.tuning,
                None,
            )?;
            assert_eq!(
                prepared.match_state.loaded_dictionary_end,
                (!force_window).then_some(WINDOW_START_INDEX + bytes.len() as u32)
            );
            assert_eq!(prepared.match_state.window.prefix, bytes.as_ref());
        }
        Ok(())
    }
}
