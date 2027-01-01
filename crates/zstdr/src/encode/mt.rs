//! Ordered worker coordination for a single frame.

use std::collections::VecDeque;
use std::mem::size_of;
use std::num::NonZeroUsize;
use std::ops::{Deref, DerefMut, Range};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, LockResult, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

#[cfg(test)]
use crate::common::debug::rawlog;
use crate::common::debug::{debuglog, DEBUG_LEVEL};
use crate::pool::{Admission, PreparedJob};
use crate::xxhash::Xxh64;

use super::{
    ldm, workspace::AllocationPolicy, ContextParameters, ContextTuning, DictionaryAttachPolicy,
    DictionaryTableLoad, Encoder, EncoderOptions, FrameProgression, JobPool, LdmMatchCandidate,
    LdmParameters, LdmState, LongDistanceOptions, PreparedCompressionDictionary, RawSequence,
    Window, EMPTY_RAW_SEQUENCE_STORE, LDM_BATCH_SIZE,
};
use crate::{
    CodecError, CompressionDictionary, CompressionParameters, DictionaryContentType, EncodeStatus,
    EndDirective, ParameterSwitch, Result, Sequence, Strategy, StreamProgress,
};

pub(super) const MAX_WORKERS: usize = if usize::BITS == 32 { 64 } else { 256 };
pub(super) const MIN_JOB_SIZE: usize = 512 * 1024;
const MAX_JOB_LOG: u32 = if usize::BITS == 32 { 29 } else { 30 };
pub(super) const MAX_JOB_SIZE: usize = 1 << MAX_JOB_LOG;

fn lock_mt<'a, T>(mutex: &'a Mutex<T>, name: &str) -> LockResult<MutexGuard<'a, T>> {
    const WAIT_DEBUG_LEVEL: i32 = 6;
    if DEBUG_LEVEL < WAIT_DEBUG_LEVEL {
        return mutex.lock();
    }

    let start = Instant::now();
    let guard = mutex.lock();
    let elapsed = start.elapsed().as_micros();
    if elapsed > 1_000 {
        debuglog!(
            WAIT_DEBUG_LEVEL,
            "Thread took {} microseconds to acquire mutex {}",
            elapsed,
            name
        );
    }
    guard
}

#[cfg(test)]
#[allow(
    dead_code,
    reason = "Retain the upstream hexadecimal diagnostic helper"
)]
fn debug_print_hex(level: i32, bytes: &[u8]) {
    if DEBUG_LEVEL >= 2 {
        for byte in bytes {
            rawlog!(level, "{:02X} ", byte);
        }
        rawlog!(level, " \n");
    }
}

const RESIZE_SEQPOOL: bool = false;
const DEFAULT_BUFFER_SIZE: usize = 64 * 1024;

fn output_pool_limit(workers: NonZeroUsize) -> usize {
    // Two outputs per worker plus input loading, submission and queue slack.
    2 * workers.get() + 3
}

fn sequence_pool_limit(workers: NonZeroUsize) -> usize {
    workers.get()
}

struct BufferPool<T> {
    state: Mutex<BufferPoolState<T>>,
}

struct BufferPoolState<T> {
    limit: Option<usize>,
    buffer_size: usize,
    buffers: Vec<Vec<T>>,
}

impl<T> BufferPool<T> {
    fn new(limit: usize, buffer_size: usize) -> Result<Self> {
        let mut buffers = Vec::new();
        buffers.try_reserve_exact(limit)?;
        Ok(Self {
            state: Mutex::new(BufferPoolState {
                limit: Some(limit),
                buffer_size,
                buffers,
            }),
        })
    }

    fn memory_usage(&self) -> Result<usize> {
        let state = self.state.lock().map_err(|_| CodecError::WorkerFailed)?;
        Ok(size_of::<Self>()
            + state.buffers.capacity() * size_of::<Vec<T>>()
            + state
                .buffers
                .iter()
                .map(|buffer| buffer.capacity() * size_of::<T>())
                .sum::<usize>())
    }

    fn set_buffer_size(&self, size: usize) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| CodecError::WorkerFailed)?;
        state.buffer_size = size;
        Ok(())
    }

    fn expand(&self, limit: usize) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| CodecError::WorkerFailed)?;
        if !state.limit.is_some_and(|current| current >= limit) {
            state.limit = None;
            state.buffers = Vec::new();
            state.buffers.try_reserve_exact(limit)?;
            state.limit = Some(limit);
        }
        Ok(())
    }

    fn get(self: &Arc<Self>) -> Result<PooledBuffer<T>> {
        let (size, cached) = {
            let mut state = self.state.lock().map_err(|_| CodecError::WorkerFailed)?;
            if state.limit.is_none() {
                return Err(CodecError::AllocationFailed);
            }
            if state.buffer_size == 0 {
                return Ok(PooledBuffer::default());
            }
            (state.buffer_size, state.buffers.pop())
        };
        let mut buffer = cached
            .filter(|buffer| {
                buffer.capacity() >= size
                    && ((buffer.capacity() * size_of::<T>()) >> 3) <= size * size_of::<T>()
            })
            .unwrap_or_default();
        buffer.try_reserve_exact(size)?;
        Ok(PooledBuffer {
            buffer,
            pool: Some(Arc::clone(self)),
        })
    }

    fn release(&self, mut buffer: Vec<T>) {
        if buffer.capacity() == 0 {
            return;
        }
        buffer.clear();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.limit.is_some_and(|limit| state.buffers.len() < limit) {
            state.buffers.push(buffer);
        }
    }
}

/// Keeps the storage checked out until its worker or flush slot drops it.
pub(super) struct PooledBuffer<T> {
    buffer: Vec<T>,
    pool: Option<Arc<BufferPool<T>>>,
}

impl<T> Default for PooledBuffer<T> {
    fn default() -> Self {
        Self {
            buffer: Vec::new(),
            pool: None,
        }
    }
}

impl<T> Deref for PooledBuffer<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Self::Target {
        &self.buffer
    }
}

impl<T> DerefMut for PooledBuffer<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buffer
    }
}

impl<T> Drop for PooledBuffer<T> {
    fn drop(&mut self) {
        if let Some(pool) = &self.pool {
            pool.release(std::mem::take(&mut self.buffer));
        }
    }
}

// Typed vectors carry capacity in sequences and start with no readable entries;
// no reinterpretation of a byte allocation or separate initial cursor is needed.
type SequencePool = BufferPool<Sequence>;

// Jobs hold a pool reference while using a context. The last reference drops
// the cache and each encoder it owns, with no checked-out contexts left.
pub(super) struct CompressionContextPool {
    limit: NonZeroUsize,
    available: Mutex<Vec<super::Encoder>>,
    allocation_policy: AllocationPolicy,
}

impl CompressionContextPool {
    fn new(limit: NonZeroUsize, allocation_policy: AllocationPolicy) -> Result<Self> {
        let mut available = Vec::new();
        available.try_reserve_exact(limit.get())?;
        available.push(Encoder::new_dynamic(
            EncoderOptions::default(),
            allocation_policy.clone(),
        )?);
        Ok(Self {
            limit,
            available: Mutex::new(available),
            allocation_policy,
        })
    }

    fn expand(pool: &mut Arc<Self>, limit: NonZeroUsize) -> Result<()> {
        if limit > pool.limit {
            lock_mt(&pool.available, "cctx_pool")
                .map_err(|_| CodecError::WorkerFailed)?
                .clear();
            *pool = Arc::new(Self::new(limit, pool.allocation_policy.clone())?);
        }
        Ok(())
    }

    fn get(&self) -> Result<Encoder> {
        let cached = lock_mt(&self.available, "cctx_pool")
            .map_err(|_| CodecError::WorkerFailed)?
            .pop();
        match cached {
            Some(encoder) => Ok(encoder),
            None => Encoder::new_dynamic(EncoderOptions::default(), self.allocation_policy.clone()),
        }
    }

    fn release(&self, encoder: Encoder) {
        let mut available = self
            .available
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if available.len() < self.limit.get() {
            available.push(encoder);
        }
    }

    fn memory_usage(&self) -> Result<usize> {
        let available = self
            .available
            .lock()
            .map_err(|_| CodecError::WorkerFailed)?;
        let inline_bytes = size_of::<super::Encoder>();
        let pool_bytes = size_of::<Self>() + available.capacity() * inline_bytes;
        // The vector already reserves the inline storage for cached encoders.
        available.iter().try_fold(pool_bytes, |total, encoder| {
            Ok(total + (encoder.memory_usage()? - inline_bytes))
        })
    }
}

fn default_overlap_log(strategy: Strategy) -> u32 {
    match strategy {
        Strategy::BtUltra2 => 9,
        Strategy::BtUltra | Strategy::BtOpt => 8,
        Strategy::BtLazy2 | Strategy::Lazy2 => 7,
        Strategy::Fast | Strategy::DoubleFast | Strategy::Greedy | Strategy::Lazy => 6,
    }
}

fn overlap_log(requested: Option<u32>, strategy: Strategy) -> Result<u32> {
    match requested {
        None | Some(0) => Ok(default_overlap_log(strategy)),
        Some(log @ 1..=9) => Ok(log),
        Some(_) => Err(CodecError::ParameterOutOfBounds),
    }
}

struct SyncPoint {
    to_load: usize,
    flush: bool,
}

const RSYNC_LENGTH: u32 = 32;
const RSYNC_MIN_BLOCK_SIZE: usize = crate::wire::MAX_BLOCK_SIZE;

struct RSyncState {
    hit_mask: u64,
    prime_power: u64,
}

fn target_job_log(parameters: CompressionParameters, long_distance: bool) -> u32 {
    let log = if long_distance {
        (super::cycle_log(parameters.chain_log, parameters.strategy) + 3).max(21)
    } else {
        (parameters.window_log + 2).max(20)
    };
    log.min(MAX_JOB_LOG)
}

fn overlap_size(
    parameters: CompressionParameters,
    requested_log: Option<u32>,
    long_distance: bool,
) -> Result<usize> {
    let reduction = 9 - overlap_log(requested_log, parameters.strategy)?;
    let log = if long_distance {
        parameters
            .window_log
            .min(target_job_log(parameters, true) - 2)
            - reduction
    } else if reduction == 8 {
        0
    } else {
        parameters.window_log - reduction
    };
    Ok(if log == 0 { 0 } else { 1 << log })
}

pub(super) enum FrameDictionary {
    Bytes(Arc<[u8]>, DictionaryContentType),
    Prepared(PreparedDictionary),
}

#[derive(Clone)]
pub(super) struct PreparedDictionary {
    pub(super) state: Arc<PreparedCompressionDictionary>,
    /// Original dictionary bytes for reloads when they are owned by the registration.
    pub(super) backing: Option<Arc<[u8]>>,
}

#[derive(Default)]
pub(super) enum JobPrefix {
    #[default]
    Empty,
    Dictionary(Arc<[u8]>),
    Overlap(Vec<u8>),
}

impl JobPrefix {
    fn owned_capacity(&self) -> usize {
        match self {
            Self::Overlap(bytes) => bytes.capacity(),
            Self::Empty | Self::Dictionary(_) => 0,
        }
    }
}

impl Deref for JobPrefix {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Dictionary(bytes) => bytes,
            Self::Overlap(bytes) => bytes,
        }
    }
}

/// Input owned by a worker, independent of subsequent input and parameter changes.
pub(super) struct Job<'a> {
    pub id: u32,
    pub options: EncoderOptions,
    pub parameters: CompressionParameters,
    pub pledged_size: Option<u64>,
    pub dictionary: Option<PreparedDictionary>,
    /// Shared cache for worker-owned encoder contexts.
    pub contexts: Arc<CompressionContextPool>,
    pub prefix: JobPrefix,
    pub source: Vec<u8>,
    /// Ordered frame matches, whose offsets can refer beyond this job's prefix.
    pub ldm_sequences: &'a [Sequence],
    pub last: bool,
}

impl Job<'_> {
    fn compress(self, tuning: ContextTuning, publish: &mut Publish<'_>) -> Result<()> {
        let pool = Arc::clone(&self.contexts);
        let mut encoder = pool.get()?;
        let result = self.encode(&mut encoder, tuning, publish);
        pool.release(encoder);
        result
    }

    fn encode(
        self,
        encoder: &mut Encoder,
        mut tuning: ContextTuning,
        publish: &mut Publish<'_>,
    ) -> Result<()> {
        const CHUNK_SIZE: usize = 4 * crate::wire::MAX_BLOCK_SIZE;

        let first = self.id == 0;
        if self.dictionary.is_none() {
            tuning.force_window = !first;
        }
        if !first {
            tuning.deterministic_ref_prefix = false;
        }
        let mut input = Vec::new();
        let (prefix, source) = if !first && !self.prefix.is_empty() {
            // Repeat-code invalidation requires a contiguous prefix, not an external dictionary.
            input.try_reserve_exact(self.prefix.len() + self.source.len())?;
            input.extend_from_slice(&self.prefix);
            input.extend_from_slice(&self.source);
            input.split_at(self.prefix.len())
        } else {
            (&*self.prefix, self.source.as_slice())
        };
        let pledged_size = if first {
            self.pledged_size.filter(|&size| size != u64::MAX)
        } else {
            Some(source.len() as u64)
        };
        let dictionary = match self.dictionary.as_ref() {
            Some(PreparedDictionary { state, backing }) => {
                let bytes = match state.retained_bytes.as_deref().or(backing.as_deref()) {
                    Some(bytes) => bytes,
                    None if state.content_size == 0
                        || (tuning.dictionary_attachment != DictionaryAttachPolicy::Reload
                            && super::use_cdict_parameters(state, pledged_size)) =>
                    {
                        &[]
                    }
                    None => return Err(CodecError::WrongDictionary),
                };
                Some(super::FrameDictionary::Prepared(state, bytes))
            }
            None => Some(super::FrameDictionary::Bytes(
                prefix,
                DictionaryContentType::Raw,
            )),
        };
        let mut params = ContextParameters::from_compression(self.parameters);
        params.options = self.options;
        params.ldm.mode = ParameterSwitch::Disable;
        params.tuning = tuning;
        params.allocation_policy = encoder.allocation_policy.clone();
        encoder.compress_begin_advanced_internal(
            dictionary,
            DictionaryTableLoad::Fast,
            params,
            pledged_size,
        )?;
        if !self.ldm_sequences.is_empty() {
            let mut raw = Vec::new();
            raw.try_reserve_exact(self.ldm_sequences.len())?;
            raw.extend(self.ldm_sequences.iter().map(|sequence| RawSequence {
                offset: sequence.offset,
                literal_length: sequence.literal_length,
                match_length: sequence.match_length,
            }));
            encoder.reference_external_sequences(raw)?;
        }

        let bound = CompressionParameters::compress_bound(source.len().min(CHUNK_SIZE))?;
        let mut scratch = std::mem::take(&mut encoder.output_buffer);
        if scratch.len() < bound {
            scratch.try_reserve_exact(bound - scratch.len())?;
            scratch.resize(bound, 0);
        }
        let result = (|| -> Result<()> {
            let mut header_size = 0;
            if !first {
                encoder.compress_continue_public(&mut scratch[..bound], &[])?;
                encoder.invalidate_rep_codes()?;
            } else if self.last && self.options.frame.write_checksum {
                // Keep the flag on the wire, but let the coordinator supply the trailer.
                header_size = encoder.compress_continue_public(&mut scratch[..bound], &[])?;
                let applied = encoder
                    .applied_parameters
                    .as_mut()
                    .ok_or(CodecError::WrongStage)?;
                applied.options.frame.write_checksum = false;
            }

            let mut consumed = 0;
            for chunk in source.chunks(CHUNK_SIZE) {
                consumed += chunk.len();
                let output = &mut scratch[header_size..bound];
                let written = if self.last && consumed == source.len() {
                    encoder.compress_end_public(output, chunk)?
                } else {
                    encoder.compress_continue_public(output, chunk)?
                };
                publish(consumed, &scratch[..header_size + written])?;
                header_size = 0;
            }
            if self.last && source.is_empty() {
                let written = encoder.compress_end_public(&mut scratch[header_size..bound], &[])?;
                publish(0, &scratch[..header_size + written])?;
            }
            encoder.cctx_trace(0);
            Ok(())
        })();
        encoder.output_buffer = scratch;
        result
    }
}

/// Job zero writes the frame header. Later jobs write only blocks, using the
/// raw overlap as history and invalidating initial repeat offsets. Only the
/// last job writes a last block; the coordinator owns the checksum trailer.
/// Publish takes cumulative source consumption and the next output fragment.
type Publish<'a> = dyn FnMut(usize, &[u8]) -> Result<()> + 'a;
pub(super) type JobEncoder = dyn Fn(Job<'_>, &mut Publish<'_>) -> Result<()> + Send + Sync;

/// Creates fresh frame-wide matching state, seeded only with a raw dictionary.
pub(super) type LdmInitializer =
    fn(LongDistanceOptions, CompressionParameters, &[u8]) -> Result<Box<LdmSequenceGenerator>>;
pub(super) type LdmSequenceGenerator = dyn FnMut(&[u8]) -> Result<Vec<Sequence>> + Send;

struct SerialState {
    ordered: Option<Arc<OrderedSerial>>,
    sequences: Arc<SequencePool>,
}

impl SerialState {
    fn new(workers: NonZeroUsize) -> Result<Self> {
        Ok(Self {
            ordered: None,
            sequences: Arc::new(SequencePool::new(sequence_pool_limit(workers), 0)?),
        })
    }

    fn reset(
        &mut self,
        params: &ContextParameters,
        section_size: usize,
        raw_dictionary: &[u8],
        init_ldm: Option<LdmInitializer>,
    ) -> Result<()> {
        let mut ldm_params = params.ldm;
        let matcher = if ldm_params.mode == ParameterSwitch::Enable {
            ldm::adjust_parameters(&mut ldm_params, &params.compression);
            Some(match init_ldm {
                Some(initialize) => initialize(
                    params.options.long_distance,
                    params.compression,
                    raw_dictionary,
                )?,
                None => Self::initialize_ldm(
                    ldm_params,
                    section_size,
                    raw_dictionary,
                    params.tuning.force_window,
                )?,
            })
        } else {
            None
        };
        self.sequences
            .set_buffer_size(ldm::get_max_nb_seq(ldm_params, section_size))?;
        let checksum = params.options.frame.write_checksum.then(|| Xxh64::new(0));
        self.ordered = (matcher.is_some() || checksum.is_some())
            .then(|| Arc::new(OrderedSerial::new(matcher, checksum)));
        Ok(())
    }

    fn initialize_ldm(
        params: LdmParameters,
        section_size: usize,
        dictionary: &[u8],
        force_window: bool,
    ) -> Result<Box<LdmSequenceGenerator>> {
        let entries = 1usize << params.hash_log;
        let buckets = entries >> params.bucket_size_log;
        let mut state = LdmState {
            window: Window::default(),
            hash_table: Vec::new(),
            loaded_dictionary_end: None,
            bucket_offsets: Vec::new(),
            split_indices: [0; LDM_BATCH_SIZE],
            candidates: [LdmMatchCandidate::default(); LDM_BATCH_SIZE],
        };
        state.hash_table.try_reserve_exact(entries)?;
        state.hash_table.resize(entries, Default::default());
        state.bucket_offsets.try_reserve_exact(buckets)?;
        state.bucket_offsets.resize(buckets, 0);

        if !dictionary.is_empty() {
            let start = u32::try_from(state.window.next_index)
                .map_err(|_| CodecError::FrameIndexTooLarge)?;
            state.window.update(dictionary, true, None)?;
            ldm::fill_hash_table(&mut state, &params, start, dictionary)?;
            if !force_window {
                state.loaded_dictionary_end = Some(
                    u32::try_from(state.window.next_index)
                        .map_err(|_| CodecError::FrameIndexTooLarge)?,
                );
            }
        }

        let mut raw = EMPTY_RAW_SEQUENCE_STORE;
        raw.max_sequences = ldm::get_max_nb_seq(params, section_size);
        Ok(Box::new(move |source| {
            let start = state.window.next_index;
            // The window owns its history, so consecutive jobs are logically contiguous.
            state.window.update(source, true, None)?;
            raw.sequences.clear();
            ldm::generate_sequences(&mut state, &mut raw, &params, start, source)?;
            let mut sequences = Vec::new();
            sequences.try_reserve_exact(raw.sequences.len())?;
            sequences.extend(raw.sequences.iter().map(|sequence| Sequence {
                offset: sequence.offset,
                literal_length: sequence.literal_length,
                match_length: sequence.match_length,
                repeat: None,
            }));
            Ok(sequences)
        }))
    }
}

struct OrderedSerial {
    state: Mutex<OrderedSerialState>,
    ready: Condvar,
}

struct OrderedSerialState {
    next_job_id: u32,
    matcher: Option<Box<LdmSequenceGenerator>>,
    checksum: Option<Xxh64>,
    failure: Option<CodecError>,
}

impl OrderedSerial {
    fn new(matcher: Option<Box<LdmSequenceGenerator>>, checksum: Option<Xxh64>) -> Self {
        Self {
            state: Mutex::new(OrderedSerialState {
                next_job_id: 0,
                matcher,
                checksum,
                failure: None,
            }),
            ready: Condvar::new(),
        }
    }

    fn generate(
        &self,
        id: u32,
        input: &[u8],
        pool: &Arc<SequencePool>,
    ) -> Result<PooledBuffer<Sequence>> {
        let state = lock_mt(&self.state, "serial").map_err(|_| CodecError::WorkerFailed)?;
        let mut state = self
            .ready
            .wait_while(state, |s| s.next_job_id != id && s.failure.is_none())
            .map_err(|_| CodecError::WorkerFailed)?;
        if let Some(error) = state.failure {
            return Err(error);
        }

        let result = (|| {
            let mut buffer = PooledBuffer::default();
            if let Some(matcher) = &mut state.matcher {
                buffer = pool.get()?;
                let mut sequences = matcher(input)?;
                if !RESIZE_SEQPOOL && sequences.len() > buffer.capacity() {
                    return Err(CodecError::DestinationTooSmall);
                }
                buffer.try_reserve(sequences.len())?;
                buffer.append(&mut sequences);
            }
            if let Some(checksum) = &mut state.checksum {
                checksum.update(input);
            }
            Ok(buffer)
        })();
        state.next_job_id = id.wrapping_add(1);
        state.failure = result.as_ref().err().copied();
        self.ready.notify_all();
        result
    }

    fn ensure_finished(&self, id: u32, result: Result<()>) {
        if let Err(error) = result {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.next_job_id <= id && state.failure.is_none() {
                state.failure = Some(error);
                self.ready.notify_all();
            }
        }
    }

    fn checksum(&self) -> Result<[u8; 4]> {
        let state = self.state.lock().map_err(|_| CodecError::WorkerFailed)?;
        let checksum = state
            .checksum
            .as_ref()
            .ok_or(CodecError::MissingInitialization)?;
        Ok((checksum.digest() as u32).to_le_bytes())
    }
}

#[derive(Default)]
struct JobProgress {
    consumed: usize,
    retained_input_bytes: usize,
    output: PooledBuffer<u8>,
    result: Option<Result<()>>,
}

struct Slot {
    source_size: usize,
    input_range: Range<usize>,
    flushed: usize,
    frame_checksum_needed: bool,
    progress: Arc<(Mutex<JobProgress>, Condvar)>,
}

pub(super) struct MtContext {
    factory: Arc<JobPool>,
    provided_factory: bool,
    workers: NonZeroUsize,
    job_limit: usize,
    jobs: VecDeque<Slot>,
    job_ready: Option<PreparedJob>,
    params: Option<(EncoderOptions, CompressionParameters)>,
    encoder: Option<Arc<JobEncoder>>,
    serial: SerialState,
    contexts: Arc<CompressionContextPool>,
    outputs: Arc<BufferPool<u8>>,
    target_section_size: usize,
    target_prefix_size: usize,
    round_capacity: usize,
    round_pos: usize,
    rsync: Option<RSyncState>,
    input: Vec<u8>,
    prefix: JobPrefix,
    prefix_pos: Option<usize>,
    next_job_id: u32,
    frame_ended: bool,
    all_jobs_completed: bool,
    frame_content_size: Option<u64>,
    consumed: u64,
    produced: u64,
    dictionary: Option<PreparedDictionary>,
    local_dictionary_bytes: Option<usize>,
}

impl MtContext {
    #[cfg(test)]
    pub(super) fn new(workers: usize, factory: Option<Arc<JobPool>>) -> Result<Self> {
        Self::new_with_allocation_policy(workers, factory, AllocationPolicy::Standard)
    }

    pub(super) fn new_with_allocation_policy(
        workers: usize,
        factory: Option<Arc<JobPool>>,
        allocation_policy: AllocationPolicy,
    ) -> Result<Self> {
        let workers =
            NonZeroUsize::new(workers.min(MAX_WORKERS)).ok_or(CodecError::ParameterOutOfBounds)?;
        let (jobs, job_limit) = Self::create_jobs_table(workers)?;
        let provided_factory = factory.is_some();
        let factory = match factory {
            Some(pool) => pool,
            None => Arc::new(JobPool::new(workers, 0)?),
        };
        Ok(Self {
            factory,
            provided_factory,
            workers,
            job_limit,
            jobs,
            job_ready: None,
            params: None,
            encoder: None,
            serial: SerialState::new(workers)?,
            contexts: Arc::new(CompressionContextPool::new(workers, allocation_policy)?),
            outputs: Arc::new(BufferPool::new(
                output_pool_limit(workers),
                DEFAULT_BUFFER_SIZE,
            )?),
            target_section_size: 0,
            target_prefix_size: 0,
            round_capacity: 0,
            round_pos: 0,
            rsync: None,
            input: Vec::new(),
            prefix: JobPrefix::Empty,
            prefix_pos: None,
            next_job_id: 0,
            frame_ended: false,
            all_jobs_completed: true,
            frame_content_size: None,
            consumed: 0,
            produced: 0,
            dictionary: None,
            local_dictionary_bytes: None,
        })
    }

    fn create_jobs_table(workers: NonZeroUsize) -> Result<(VecDeque<Slot>, usize)> {
        // The table has the next power of two strictly above workers + 2.
        let limit = (workers.get() + 3).next_power_of_two();
        let mut slots = VecDeque::new();
        slots.try_reserve_exact(limit)?;
        Ok((slots, limit))
    }

    fn resize(&mut self, workers: NonZeroUsize) -> Result<()> {
        self.factory.resize(workers)?;
        if workers.get() + 2 > self.job_limit {
            debug_assert!(self.jobs.is_empty());
            (self.jobs, self.job_limit) = Self::create_jobs_table(workers)?;
        }
        self.outputs.expand(output_pool_limit(workers))?;
        CompressionContextPool::expand(&mut self.contexts, workers)?;
        self.serial.sequences.expand(sequence_pool_limit(workers))?;
        self.workers = workers;
        Ok(())
    }

    pub(super) fn memory_usage(&self) -> Result<usize> {
        let mut size = size_of::<Self>()
            + self.factory.memory_usage()?
            + self.outputs.memory_usage()?
            + self.contexts.memory_usage()?
            + self.serial.sequences.memory_usage()?
            + self.jobs.capacity() * size_of::<Slot>()
            + self.input.capacity()
            + self.prefix.owned_capacity();
        if let Some(bytes) = self.local_dictionary_bytes {
            size += size_of::<CompressionDictionary>() + bytes;
        }
        for slot in &self.jobs {
            let progress = slot
                .progress
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            size += size_of::<(Mutex<JobProgress>, Condvar)>()
                + progress.retained_input_bytes
                + progress.output.capacity();
        }
        Ok(size)
    }

    pub(super) fn next_input_size_hint(&self) -> usize {
        match self.target_section_size - self.input.len() {
            0 => self.target_section_size,
            room => room,
        }
    }

    #[cfg(test)]
    pub(super) fn init_stream(
        &mut self,
        options: EncoderOptions,
        parameters: CompressionParameters,
        dictionary: Option<FrameDictionary>,
        pledged_size: Option<u64>,
        encoder: Arc<JobEncoder>,
        init_ldm: Option<LdmInitializer>,
    ) -> Result<()> {
        parameters.validate()?;
        let options = super::normalize_encoder_options(options)?;
        let mut params = ContextParameters::from_compression(parameters);
        params.options = options;
        let ldm = options.long_distance;
        params.ldm = LdmParameters {
            mode: ldm.mode,
            hash_log: ldm.hash_log.unwrap_or(0),
            min_match_length: ldm.min_match.unwrap_or(0),
            bucket_size_log: ldm.bucket_size_log.unwrap_or(0),
            hash_rate_log: ldm.hash_rate_log.unwrap_or(0),
            window_log: parameters.window_log,
        };
        self.start_stream(params, dictionary, pledged_size, encoder, init_ldm)
    }

    /// Starts a frame with the native block encoder and ordered long-distance matching.
    pub(super) fn init_frame(
        &mut self,
        params: &ContextParameters,
        dictionary: Option<FrameDictionary>,
        pledged_size: Option<u64>,
    ) -> Result<()> {
        let tuning = params.tuning;
        self.start_stream(
            params.clone(),
            dictionary,
            pledged_size,
            Arc::new(move |job, publish| job.compress(tuning, publish)),
            None,
        )
    }

    fn start_stream(
        &mut self,
        mut params: ContextParameters,
        dictionary: Option<FrameDictionary>,
        pledged_size: Option<u64>,
        encoder: Arc<JobEncoder>,
        init_ldm: Option<LdmInitializer>,
    ) -> Result<()> {
        let parameters = params.compression;
        parameters.validate()?;
        let options = &mut params.options;
        let workers = NonZeroUsize::new(options.workers.workers.min(MAX_WORKERS))
            .ok_or(CodecError::ParameterOutOfBounds)?;
        options.workers.workers = workers.get();
        let job_size = options
            .workers
            .job_size
            .filter(|&size| size != 0)
            .map(|size| size.clamp(MIN_JOB_SIZE, MAX_JOB_SIZE));
        options.workers.job_size = job_size;
        let long_distance = params.ldm.mode == ParameterSwitch::Enable;
        options.long_distance.mode = params.ldm.mode;
        let prefix_size = overlap_size(parameters, options.workers.overlap_log, long_distance)?;
        let section_size =
            job_size.unwrap_or_else(|| 1 << target_job_log(parameters, long_distance));
        let rsync = options.workers.rsyncable.then(|| RSyncState {
            hit_mask: (1u64 << section_size.ilog2()) - 1,
            prime_power: super::rolling_hash_prime_power(RSYNC_LENGTH),
        });
        let section_size = section_size.max(prefix_size);
        let window_size = if long_distance {
            1 << parameters.window_log
        } else {
            0
        };
        let round_capacity = section_size
            .checked_mul(workers.get())
            .map(|sections| sections.max(window_size))
            .and_then(|base| {
                section_size
                    .checked_mul(2 + usize::from(prefix_size > 0))
                    .and_then(|slack| base.checked_add(slack))
            })
            .ok_or(CodecError::AllocationFailed)?;
        if !self.all_jobs_completed {
            self.release_frame_jobs();
        }
        self.params = None;
        if workers != self.workers {
            self.resize(workers)?;
        }

        let (prefix, dictionary, local_dictionary_bytes) = match dictionary {
            Some(FrameDictionary::Bytes(bytes, DictionaryContentType::Raw)) => {
                (JobPrefix::Dictionary(bytes), None, None)
            }
            Some(FrameDictionary::Bytes(bytes, kind)) => {
                let len = bytes.len();
                let mut dictionary_params = ContextParameters::from_compression(parameters);
                dictionary_params.allocation_policy = params.allocation_policy.clone();
                let mut prepared =
                    super::create_cdict_advanced_internal(&bytes, kind, false, &dictionary_params)
                        .map_err(|_| CodecError::AllocationFailed)?;
                super::init_cdict_internal(&mut prepared, dictionary_params, &bytes)
                    .map_err(|_| CodecError::AllocationFailed)?;
                let prepared = PreparedDictionary {
                    state: Arc::new(prepared),
                    backing: Some(bytes),
                };
                (JobPrefix::Empty, Some(prepared), Some(len))
            }
            Some(FrameDictionary::Prepared(prepared)) => (JobPrefix::Empty, Some(prepared), None),
            None => (JobPrefix::Empty, None, None),
        };
        self.outputs
            .set_buffer_size(CompressionParameters::compress_bound(section_size)?)?;
        self.serial
            .reset(&params, section_size, &prefix, init_ldm)?;
        self.params = Some((params.options, parameters));
        self.encoder = Some(encoder);
        self.target_prefix_size = prefix_size;
        self.target_section_size = section_size;
        self.round_capacity = self.round_capacity.max(round_capacity);
        self.round_pos = 0;
        self.rsync = rsync;
        self.input.clear();
        self.prefix = prefix;
        self.prefix_pos = None;
        self.dictionary = dictionary;
        self.local_dictionary_bytes = local_dictionary_bytes;
        self.next_job_id = 0;
        self.frame_content_size = pledged_size;
        self.frame_ended = false;
        self.all_jobs_completed = false;
        self.consumed = 0;
        self.produced = 0;
        Ok(())
    }

    pub(super) fn update_parameters(
        &mut self,
        level: i32,
        mut parameters: CompressionParameters,
    ) -> Result<()> {
        let (options, applied) = self
            .params
            .as_mut()
            .ok_or(CodecError::MissingInitialization)?;
        // The caller resolves the new search parameters without a pledge or dictionary.
        parameters.window_log = applied.window_log;
        parameters.validate()?;
        options.level = level;
        *applied = parameters;
        Ok(())
    }

    pub(super) fn to_flush_now(&self) -> usize {
        self.jobs
            .front()
            .filter(|_| self.jobs.len() > usize::from(self.job_ready.is_some()))
            .map_or(0, |slot| {
                let p = slot
                    .progress
                    .0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if matches!(p.result, Some(Err(_))) {
                    0
                } else {
                    p.output.len() - slot.flushed
                }
            })
    }

    pub(super) fn frame_progression(&self) -> FrameProgression {
        let mut frame = FrameProgression {
            ingested: self.consumed + self.input.len() as u64,
            consumed: self.consumed,
            produced: self.produced,
            flushed: self.produced,
            current_job_id: self.next_job_id,
            active_workers: 0,
            ready_to_flush: 0,
        };
        let has_submitted = self.jobs.len() > usize::from(self.job_ready.is_some());
        for (index, slot) in self.jobs.iter().enumerate() {
            let p = slot
                .progress
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            frame.ingested += slot.source_size as u64;
            frame.consumed += p.consumed as u64;
            frame.active_workers += usize::from(p.consumed < slot.source_size);
            if !matches!(p.result, Some(Err(_))) {
                frame.produced += p.output.len() as u64;
                frame.flushed += slot.flushed as u64;
                if index == 0 && has_submitted {
                    frame.ready_to_flush = p.output.len() - slot.flushed;
                }
            }
        }
        frame
    }

    pub(super) fn compress_stream(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        directive: EndDirective,
    ) -> StreamProgress<Result<EncodeStatus>> {
        let mut consumed = 0;
        let mut produced = 0;
        let status = if self.params.is_none() {
            Err(CodecError::MissingInitialization)
        } else if self.frame_ended && (directive == EndDirective::Continue || !src.is_empty()) {
            Err(CodecError::WrongStage)
        } else {
            let result = self.stream_step(src, dst, directive, &mut consumed, &mut produced);
            if result.is_err() {
                self.release_frame_jobs();
                self.params = None;
            }
            result
        };
        StreamProgress {
            consumed,
            produced,
            status,
        }
    }

    fn stream_step(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        directive: EndDirective,
        loaded: &mut usize,
        written: &mut usize,
    ) -> Result<EncodeStatus> {
        let mut action = directive;
        if self.job_ready.is_none()
            && !src.is_empty()
            && (!self.input.is_empty() || self.try_input_range())
        {
            let point = self.sync_point(src);
            if self.input.is_empty()
                && action == EndDirective::Continue
                && !point.flush
                && point.to_load < self.target_section_size
            {
                const SPECULATIVE_PRE_RESERVE_CAP: usize = 4 * 1024 * 1024;
                let in_flight: u64 = self.jobs.iter().map(|slot| slot.source_size as u64).sum();
                let ingested = self.consumed.saturating_add(in_flight);
                let target = self
                    .frame_content_size
                    .filter(|&size| size != u64::MAX)
                    .and_then(|size| usize::try_from(size.saturating_sub(ingested)).ok())
                    .map_or(
                        self.target_section_size.min(SPECULATIVE_PRE_RESERVE_CAP),
                        |rem| rem.min(self.target_section_size),
                    );
                self.input.try_reserve_exact(target.max(point.to_load))?;
            } else {
                self.input.try_reserve(point.to_load)?;
            }
            self.input.extend_from_slice(&src[..point.to_load]);
            *loaded = point.to_load;
            if point.flush && action == EndDirective::Continue {
                action = EndDirective::Flush;
            }
        }
        if *loaded < src.len() && action == EndDirective::End {
            action = EndDirective::Flush;
        }

        let last = action == EndDirective::End && !self.frame_ended;
        if self.job_ready.is_none()
            && self.jobs.len() < self.job_limit
            && !self.frame_ended
            && (last
                || self.input.len() == self.target_section_size
                || (action != EndDirective::Continue && !self.input.is_empty()))
        {
            self.prepare_job(last)?;
        }
        if let Some(job) = self.job_ready.take() {
            match self.factory.try_submit_prepared(job) {
                Ok(Admission::Submitted) => self.next_job_id = self.next_job_id.wrapping_add(1),
                Ok(Admission::Full(job)) => self.job_ready = Some(job),
                Err(error) => {
                    self.jobs.pop_back();
                    return Err(error);
                }
            }
        }

        let remaining = self.flush_produced(dst, *loaded == 0, written)?;
        let pending = !self.jobs.is_empty() || !self.input.is_empty() || *loaded < src.len();
        self.all_jobs_completed = self.frame_ended && !pending;
        Ok(match directive {
            EndDirective::End if self.all_jobs_completed => EncodeStatus::FrameFinished,
            EndDirective::Flush if !pending => EncodeStatus::Flushed,
            EndDirective::End => EncodeStatus::Pending {
                remaining: remaining.max(1),
            },
            _ => EncodeStatus::Pending {
                remaining: if pending { remaining.max(1) } else { 0 },
            },
        })
    }

    fn flush_produced(
        &mut self,
        dst: &mut [u8],
        blocking: bool,
        written: &mut usize,
    ) -> Result<usize> {
        let mut remaining = 0;
        if self.jobs.len() > usize::from(self.job_ready.is_some()) {
            let slot = &mut self.jobs[0];
            let (lock, wake) = &*slot.progress;
            let mut p = lock.lock().map_err(|_| CodecError::WorkerFailed)?;
            if blocking {
                p = wake
                    .wait_while(p, |p| p.output.len() == slot.flushed && p.result.is_none())
                    .map_err(|_| CodecError::WorkerFailed)?;
            }
            if let Some(result) = p.result {
                result?;
                if slot.frame_checksum_needed {
                    let checksum = self
                        .serial
                        .ordered
                        .as_ref()
                        .ok_or(CodecError::MissingInitialization)?
                        .checksum()?;
                    p.output.try_reserve(checksum.len())?;
                    p.output.extend_from_slice(&checksum);
                    slot.frame_checksum_needed = false;
                }
            }
            let available = &p.output[slot.flushed..];
            *written = dst.len().min(available.len());
            dst[..*written].copy_from_slice(&available[..*written]);
            slot.flushed += *written;
            remaining = p.output.len() - slot.flushed;
            if remaining == 0 && p.result.is_some() {
                self.consumed += slot.source_size as u64;
                self.produced += p.output.len() as u64;
                drop(p);
                self.jobs.pop_front();
            }
        }
        Ok(remaining)
    }

    fn input_data_in_use(&self) -> Option<Range<usize>> {
        self.jobs.iter().find_map(|slot| {
            let p = slot
                .progress
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (p.result.is_none() && !slot.input_range.is_empty()).then(|| slot.input_range.clone())
        })
    }

    fn is_overlapped(buffer: Range<usize>, in_use: Option<&Range<usize>>) -> bool {
        in_use.is_some_and(|range| {
            !buffer.is_empty() && buffer.start < range.end && range.start < buffer.end
        })
    }

    fn try_input_range(&mut self) -> bool {
        // Jobs and the LDM window own their bytes. The logical round-buffer ranges
        // retain the worker backpressure without waiting to reuse LDM storage.
        let in_use = self.input_data_in_use();
        if self.round_capacity - self.round_pos < self.target_section_size {
            if Self::is_overlapped(0..self.prefix.len(), in_use.as_ref()) {
                return false;
            }
            self.round_pos = self.prefix.len();
            self.prefix_pos = (!self.prefix.is_empty()).then_some(0);
        }
        !Self::is_overlapped(
            self.round_pos..self.round_pos + self.target_section_size,
            in_use.as_ref(),
        )
    }

    fn write_last_empty_block(&self, progress: &mut JobProgress) -> Result<()> {
        let mut header = [0; crate::wire::BLOCK_HEADER_SIZE];
        let len = super::write_last_empty_block(&mut header)?;
        progress.output = self.outputs.get()?;
        progress.output.try_reserve(len)?;
        progress.output.extend_from_slice(&header[..len]);
        Ok(())
    }

    fn prepare_job(&mut self, last: bool) -> Result<()> {
        let (mut options, parameters) = self.params.ok_or(CodecError::MissingInitialization)?;
        let id = self.next_job_id;
        let source_size = self.input.len();
        let source_end = self.round_pos + source_size;
        let empty_last = last && id != 0 && source_size == 0;
        let next_prefix = if last || self.target_prefix_size == 0 {
            JobPrefix::Empty
        } else {
            let tail = &self.input[source_size.saturating_sub(self.target_prefix_size)..];
            let mut overlap = Vec::new();
            overlap.try_reserve_exact(tail.len())?;
            overlap.extend_from_slice(tail);
            JobPrefix::Overlap(overlap)
        };
        let progress = Arc::new((
            Mutex::new(JobProgress {
                retained_input_bytes: if empty_last {
                    0
                } else {
                    self.input.capacity() + self.prefix.owned_capacity()
                },
                ..JobProgress::default()
            }),
            Condvar::new(),
        ));
        let checksum_needed = last && options.frame.write_checksum;

        let prepared = if empty_last {
            {
                let mut p =
                    lock_mt(&progress.0, "job_mutex").map_err(|_| CodecError::WorkerFailed)?;
                p.result = Some(self.write_last_empty_block(&mut p));
            }
            self.next_job_id = id.wrapping_add(1);
            None
        } else {
            let encode = Arc::clone(
                self.encoder
                    .as_ref()
                    .ok_or(CodecError::MissingInitialization)?,
            );
            let state = Arc::clone(&progress);
            let ordered = self.serial.ordered.clone();
            let sequences = Arc::clone(&self.serial.sequences);
            let contexts = Arc::clone(&self.contexts);
            let outputs = Arc::clone(&self.outputs);
            options.long_distance.mode = ParameterSwitch::Disable;
            options.workers.workers = 0;
            options.frame.write_checksum &= id == 0;
            let pledged_size = self.frame_content_size;
            let dictionary = if id == 0 {
                self.dictionary.clone()
            } else {
                None
            };
            let prefix = std::mem::take(&mut self.prefix);
            let source = std::mem::take(&mut self.input);
            Some(PreparedJob::new(move || {
                let (lock, wake) = &*state;
                let mut consumed_so_far = 0;
                let mut final_fragment = Vec::new();
                let mut publish = |consumed, output: &[u8]| {
                    if consumed < consumed_so_far || consumed > source_size {
                        return Err(CodecError::WorkerFailed);
                    }
                    if consumed == source_size {
                        final_fragment.try_reserve(output.len())?;
                        final_fragment.extend_from_slice(output);
                    } else {
                        let mut p =
                            lock_mt(lock, "job_mutex").map_err(|_| CodecError::WorkerFailed)?;
                        p.output.try_reserve(output.len())?;
                        p.output.extend_from_slice(output);
                        p.consumed = consumed;
                        wake.notify_all();
                    }
                    consumed_so_far = consumed;
                    Ok(())
                };
                let result = catch_unwind(AssertUnwindSafe(|| {
                    let ldm_sequences = match &ordered {
                        Some(serial) => serial.generate(id, &source, &sequences)?,
                        None => PooledBuffer::default(),
                    };
                    let output = outputs.get()?;
                    lock_mt(lock, "job_mutex")
                        .map_err(|_| CodecError::WorkerFailed)?
                        .output = output;
                    encode(
                        Job {
                            id,
                            options,
                            parameters,
                            pledged_size,
                            dictionary,
                            contexts,
                            prefix,
                            source,
                            ldm_sequences: &ldm_sequences,
                            last,
                        },
                        &mut publish,
                    )
                }))
                .unwrap_or(Err(CodecError::WorkerFailed));
                if let Some(serial) = &ordered {
                    serial.ensure_finished(id, result);
                }
                let result = result.and_then(|()| {
                    if checksum_needed && id == 0 {
                        let checksum = ordered
                            .as_ref()
                            .ok_or(CodecError::MissingInitialization)?
                            .checksum()?;
                        final_fragment.try_reserve(checksum.len())?;
                        final_fragment.extend_from_slice(&checksum);
                    }
                    Ok(())
                });
                let mut p = lock_mt(lock, "job_mutex").unwrap_or_else(PoisonError::into_inner);
                let result = result.and_then(|()| {
                    p.output.try_reserve(final_fragment.len())?;
                    p.output.extend_from_slice(&final_fragment);
                    Ok(())
                });
                p.retained_input_bytes = 0;
                p.consumed = source_size;
                p.result = Some(result);
                wake.notify_all();
            })?)
        };
        self.input.clear();
        self.frame_ended = last;
        self.jobs.push_back(Slot {
            source_size,
            input_range: self.prefix_pos.unwrap_or(self.round_pos)..source_end,
            flushed: 0,
            frame_checksum_needed: checksum_needed && id != 0,
            progress,
        });
        self.round_pos = source_end;
        self.prefix_pos = (!next_prefix.is_empty()).then_some(source_end - next_prefix.len());
        self.prefix = next_prefix;
        self.job_ready = prepared;
        Ok(())
    }

    fn sync_point(&self, src: &[u8]) -> SyncPoint {
        const WINDOW: usize = RSYNC_LENGTH as usize;
        let buffered = self.input.len();
        let to_load = src.len().min(self.target_section_size - buffered);
        let no_sync = SyncPoint {
            to_load,
            flush: false,
        };
        let Some(rsync) = &self.rsync else {
            return no_sync;
        };
        if buffered + to_load < RSYNC_MIN_BLOCK_SIZE {
            return no_sync;
        }

        let byte_at = |i| {
            self.input
                .get(i)
                .copied()
                .unwrap_or_else(|| src[i - buffered])
        };
        let start = buffered.max(RSYNC_MIN_BLOCK_SIZE);
        let initial: [u8; WINDOW] = std::array::from_fn(|i| byte_at(start - WINDOW + i));
        let mut hash = super::rolling_hash_compute(&initial);
        let hit = |hash| hash & rsync.hit_mask == rsync.hit_mask;
        if buffered >= RSYNC_MIN_BLOCK_SIZE && hit(hash) {
            return SyncPoint {
                to_load: 0,
                flush: true,
            };
        }
        for i in start..buffered + to_load {
            hash = super::rolling_hash_rotate(
                hash,
                byte_at(i - WINDOW),
                byte_at(i),
                rsync.prime_power,
            );
            if hit(hash) {
                return SyncPoint {
                    to_load: i + 1 - buffered,
                    flush: true,
                };
            }
        }
        no_sync
    }

    fn release_frame_jobs(&mut self) {
        // A shared factory can be running unrelated jobs. Wait only for this frame.
        if self.job_ready.take().is_some() {
            self.jobs.pop_back();
        }
        for slot in self.jobs.drain(..) {
            Self::wait_for_job(&slot);
        }
        self.input.clear();
        self.serial.ordered = None;
        self.all_jobs_completed = true;
    }

    fn wait_for_job(slot: &Slot) {
        let (lock, wake) = &*slot.progress;
        let p = lock.lock().unwrap_or_else(PoisonError::into_inner);
        drop(
            wake.wait_while(p, |p| p.result.is_none())
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

impl Drop for MtContext {
    fn drop(&mut self) {
        if self.provided_factory {
            // Drop may run on this pool. Submitted jobs own their state and
            // can finish without the context or its slots.
            self.job_ready = None;
            self.jobs.clear();
        } else {
            self.release_frame_jobs();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, time::Duration};

    use super::*;
    use crate::encode::LocalDictionary;

    fn pool_and_context() -> (Arc<JobPool>, MtContext) {
        let pool = Arc::new(JobPool::new(NonZeroUsize::MIN, 4).unwrap());
        let context = MtContext::new(1, Some(Arc::clone(&pool))).unwrap();
        (pool, context)
    }

    fn settings() -> (EncoderOptions, CompressionParameters) {
        let mut options = EncoderOptions::default();
        options.workers.workers = 1;
        options.workers.job_size = Some(MIN_JOB_SIZE);
        options.workers.overlap_log = Some(1);
        let parameters = CompressionParameters::for_level(3, None, 0);
        (options, parameters)
    }

    #[test]
    fn cached_context_memory_counts_heap_storage_and_drops_it_with_the_pool() {
        let (_, context) = pool_and_context();
        let empty = context.memory_usage().unwrap();
        let bytes: Arc<[u8]> = Arc::from(&b"worker dictionary"[..]);
        let retained = Arc::downgrade(&bytes);
        let byte_count = bytes.len();
        context.contexts.available.lock().unwrap()[0].local_dictionary = Some(LocalDictionary {
            bytes,
            content_type: DictionaryContentType::Raw,
            prepared: None,
        });
        assert_eq!(context.memory_usage().unwrap(), empty + byte_count);
        drop(context);
        assert!(retained.upgrade().is_none());
    }

    #[test]
    fn worker_context_checkout_reuses_contexts_and_drops_overflow() -> Result<()> {
        let mut pool = Arc::new(CompressionContextPool::new(
            NonZeroUsize::MIN,
            AllocationPolicy::Standard,
        )?);
        let mut first = pool.get()?;
        let mut second = pool.get()?;
        first.set_raw_prefix(Arc::from(&b"first"[..]))?;
        let bytes: Arc<[u8]> = Arc::from(&b"overflow"[..]);
        let overflow = Arc::downgrade(&bytes);
        second.set_raw_prefix(bytes)?;
        pool.release(first);
        pool.release(second);
        assert!(overflow.upgrade().is_none());
        CompressionContextPool::expand(&mut pool, NonZeroUsize::MIN)?;
        let first = pool.get()?;
        assert_eq!(&*first.prefix_dictionary.as_ref().unwrap().bytes, b"first");
        pool.release(first);

        CompressionContextPool::expand(&mut pool, NonZeroUsize::new(2).unwrap())?;
        let mut first = pool.get()?;
        let mut second = pool.get()?;
        assert!(first.prefix_dictionary.is_none());
        first.set_raw_prefix(Arc::from(&b"first grown worker"[..]))?;
        second.set_raw_prefix(Arc::from(&b"second grown worker"[..]))?;
        pool.release(first);
        pool.release(second);
        for expected in [b"second grown worker".as_slice(), b"first grown worker"] {
            let encoder = pool.get()?;
            assert_eq!(
                &*encoder.prefix_dictionary.as_ref().unwrap().bytes,
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn worker_context_pool_reports_capacity_overflow() -> Result<()> {
        let impossible = NonZeroUsize::new(usize::MAX).unwrap();
        assert!(matches!(
            CompressionContextPool::new(impossible, AllocationPolicy::Standard),
            Err(CodecError::AllocationFailed)
        ));
        let mut pool = Arc::new(CompressionContextPool::new(
            NonZeroUsize::MIN,
            AllocationPolicy::Standard,
        )?);
        assert_eq!(
            CompressionContextPool::expand(&mut pool, impossible),
            Err(CodecError::AllocationFailed)
        );
        Ok(())
    }

    fn finish_native_frame(context: &mut MtContext, mut input: &[u8]) -> Result<Vec<u8>> {
        let mut encoded = Vec::new();
        loop {
            let mut chunk = [0; 257];
            let step = context.compress_stream(input, &mut chunk, EndDirective::End);
            input = &input[step.consumed..];
            encoded.extend_from_slice(&chunk[..step.produced]);
            if step.status? == EncodeStatus::FrameFinished {
                assert!(input.is_empty());
                return Ok(encoded);
            }
        }
    }

    #[test]
    fn first_worker_uses_locally_prepared_dictionary_with_separate_backing() -> Result<()> {
        let (_, mut context) = pool_and_context();
        let (options, parameters) = settings();
        let mut params = ContextParameters::from_compression(parameters);
        params.options.workers = options.workers;
        let mut random = 0x84f5_41c9u32;
        let bytes: Arc<[u8]> = (0..4096)
            .map(|_| {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                random as u8
            })
            .collect::<Vec<_>>()
            .into();
        let mut owner = Encoder::new(options)?;
        owner.load_dictionary(Arc::clone(&bytes), DictionaryContentType::Raw)?;
        owner.init_local_dictionary()?;
        let local = owner.local_dictionary.take().unwrap();
        let state = Arc::from(local.prepared.unwrap());
        let source = &bytes[2048..];
        let mut decoder = crate::Decoder::new(crate::DecoderOptions::default())?;

        for (policy, backing) in [
            (DictionaryAttachPolicy::Attach, None),
            (DictionaryAttachPolicy::Reload, Some(local.bytes)),
            (DictionaryAttachPolicy::Reload, None),
        ] {
            params.tuning.dictionary_attachment = policy;
            let missing_backing = policy == DictionaryAttachPolicy::Reload && backing.is_none();
            let dictionary = FrameDictionary::Prepared(PreparedDictionary {
                state: Arc::clone(&state),
                backing,
            });
            context.init_frame(&params, Some(dictionary), Some(source.len() as u64))?;
            let encoded = finish_native_frame(&mut context, source);
            if missing_backing {
                assert_eq!(encoded, Err(CodecError::WrongDictionary));
            } else {
                let encoded = encoded?;
                assert!(encoded.len() < source.len() / 4);
                let mut decoded = vec![0; source.len()];
                let written = decoder.decompress_using_dict(
                    &encoded,
                    &mut decoded,
                    Some(Arc::clone(&bytes)),
                )?;
                assert_eq!(written, source.len());
                assert_eq!(decoded, source);
            }
        }
        Ok(())
    }

    #[test]
    fn native_jobs_write_a_single_checksummed_frame() -> Result<()> {
        let (_, mut context) = pool_and_context();
        let (options, parameters) = settings();
        let mut params = ContextParameters::from_compression(parameters);
        params.options.workers = options.workers;
        params.options.workers.workers = 2;
        params.options.workers.overlap_log = Some(8);
        params.options.frame.write_checksum = true;

        let source: Vec<u8> = (0..MIN_JOB_SIZE + 8192)
            .map(|i| (i / 9 % 251) as u8)
            .collect();
        for source in [&source[..], &source[..8192], &[]] {
            context.init_frame(&params, None, Some(source.len() as u64))?;
            let encoded = finish_native_frame(&mut context, source)?;
            assert_eq!(
                encoded[encoded.len() - 4..],
                (crate::xxhash::xxh64(source, 0) as u32).to_le_bytes()
            );
            let mut decoded = vec![0; source.len()];
            assert_eq!(
                crate::decode::frame_compressed_size(&encoded)?,
                encoded.len()
            );
            assert_eq!(crate::decompress(&encoded, &mut decoded)?, source.len());
            assert_eq!(decoded, source);
            if !source.is_empty() {
                assert!(encoded.len() < source.len() / 4);
            }
        }
        Ok(())
    }

    #[test]
    fn native_ldm_matches_beyond_the_workers_overlap() -> Result<()> {
        let (_, mut context) = pool_and_context();
        let (options, mut parameters) = settings();
        parameters.window_log = 21;
        let mut params = ContextParameters::from_compression(parameters);
        params.options.workers = options.workers;
        params.options.workers.workers = 2;
        params.ldm.mode = ParameterSwitch::Enable;
        params.ldm.hash_log = 16;
        let mut random = 0x84f5_41c9u32;
        let mut source: Vec<u8> = (0..MIN_JOB_SIZE)
            .map(|_| {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                random as u8
            })
            .collect();
        source.extend_from_within(..);

        context.init_frame(&params, None, Some(source.len() as u64))?;
        let encoded = finish_native_frame(&mut context, &source)?;
        assert!(encoded.len() < source.len() * 3 / 4);
        let mut decoded = vec![0; source.len()];
        assert_eq!(crate::decompress(&encoded, &mut decoded)?, source.len());
        assert_eq!(decoded, source);
        Ok(())
    }

    #[test]
    fn rsync_retries_a_boundary_spanning_buffered_and_new_input() {
        let (_, mut context) = pool_and_context();
        context.target_section_size = MIN_JOB_SIZE;
        context.rsync = Some(RSyncState {
            hit_mask: 1,
            prime_power: super::super::rolling_hash_prime_power(RSYNC_LENGTH),
        });
        context.input.resize(RSYNC_MIN_BLOCK_SIZE - 2, 0);

        assert!(!context.sync_point(&[0]).flush);
        let next = [0, 0, 1, 0];
        let sync = context.sync_point(&next);
        assert!(sync.flush);
        assert_eq!(sync.to_load, 3);

        context.input.extend_from_slice(&next[..sync.to_load]);
        let retry = context.sync_point(&next[sync.to_load..]);
        assert!(retry.flush);
        assert_eq!(retry.to_load, 0);
    }

    #[test]
    fn dropping_context_on_supplied_worker_does_not_wait_for_queued_jobs() {
        let pool = Arc::new(JobPool::new(NonZeroUsize::MIN, 1).unwrap());
        let mut context = MtContext::new(1, Some(Arc::clone(&pool))).unwrap();
        let (options, parameters) = settings();
        let (encoded, jobs) = mpsc::channel();
        let encoder = Arc::new(move |job: Job, publish: &mut Publish<'_>| {
            publish(job.source.len(), &[1])?;
            encoded
                .send(job.source)
                .map_err(|_| CodecError::WorkerFailed)
        });
        context
            .init_stream(options, parameters, None, None, encoder, None)
            .unwrap();

        let timeout = Duration::from_secs(5);
        let (started, worker_started) = mpsc::channel();
        let (handoff, context_to_drop) = mpsc::channel::<MtContext>();
        let (dropped, drop_finished) = mpsc::channel();
        pool.submit(move || {
            started.send(()).unwrap();
            drop(context_to_drop.recv().unwrap());
            dropped.send(()).unwrap();
        })
        .unwrap();
        worker_started
            .recv_timeout(timeout)
            .expect("pool worker did not start the context handoff job");

        for source in [&b"queued"[..], &b"unsubmitted"[..]] {
            let step = context.compress_stream(source, &mut [], EndDirective::Flush);
            assert!(step.status.is_ok());
            assert_eq!(step.consumed, source.len());
        }
        assert!(context.job_ready.is_some());
        handoff.send(context).unwrap();

        let finished = drop_finished.recv_timeout(timeout);
        if finished.is_err() {
            // Unblock a regressed Drop so the test can drain the pool and fail.
            pool.resize(NonZeroUsize::new(2).unwrap()).unwrap();
        }
        pool.join().unwrap();
        finished.unwrap();
        assert_eq!(jobs.try_iter().collect::<Vec<_>>(), [b"queued".to_vec()]);
    }

    #[test]
    fn buffer_pool_reuses_only_suitable_allocations_and_discards_excess() {
        let pool = Arc::new(BufferPool::<u8>::new(1, 72).unwrap());
        let empty_memory = pool.memory_usage().unwrap();
        let mut first = pool.get().unwrap();
        let second = pool.get().unwrap();
        let capacity = first.capacity();
        first.extend_from_slice(b"previous output");
        drop(first);
        drop(second);
        assert_eq!(pool.memory_usage().unwrap() - empty_memory, capacity);

        let reuse_minimum = capacity >> 3;
        pool.set_buffer_size(reuse_minimum).unwrap();
        let reused = pool.get().unwrap();
        assert_eq!(reused.capacity(), capacity);
        assert!(reused.is_empty());
        drop(reused);

        pool.set_buffer_size(reuse_minimum - 1).unwrap();
        let resized = pool.get().unwrap();
        assert!(resized.capacity() < capacity);
        drop(resized);
        pool.expand(2).unwrap();
        let state = pool.state.lock().unwrap();
        assert!(state.buffers.is_empty());
        assert_eq!(state.buffer_size, reuse_minimum - 1);
    }

    #[test]
    fn sequence_pool_checks_oversize_in_bytes() {
        let pool = Arc::new(SequencePool::new(1, 1026).unwrap());
        drop(pool.get().unwrap());
        pool.set_buffer_size(128).unwrap();
        assert_eq!(pool.get().unwrap().capacity(), 128);
    }

    #[test]
    fn zero_sized_checkout_does_not_consume_cached_storage() {
        let pool = Arc::new(BufferPool::<u8>::new(1, 64).unwrap());
        let mut buffer = pool.get().unwrap();
        buffer.extend_from_slice(b"previous job");
        drop(buffer);
        let cached_memory = pool.memory_usage().unwrap();

        pool.set_buffer_size(0).unwrap();
        let empty = pool.get().unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.capacity(), 0);
        assert_eq!(pool.memory_usage().unwrap(), cached_memory);

        pool.set_buffer_size(64).unwrap();
        let reused = pool.get().unwrap();
        assert!(reused.is_empty());
        assert!(reused.capacity() >= 64);
        assert!(pool.memory_usage().unwrap() < cached_memory);
    }

    #[test]
    fn failed_pool_growth_releases_cached_buffers() {
        let pool = Arc::new(BufferPool::<u8>::new(1, 72).unwrap());
        let empty_memory = pool.memory_usage().unwrap();
        drop(pool.get().unwrap());
        assert!(pool.memory_usage().unwrap() > empty_memory);

        assert_eq!(pool.expand(usize::MAX), Err(CodecError::AllocationFailed));
        assert!(pool.memory_usage().unwrap() < empty_memory);
        assert!(matches!(pool.get(), Err(CodecError::AllocationFailed)));
        pool.expand(2).unwrap();
        assert!(pool.get().unwrap().capacity() >= 72);
    }

    #[test]
    fn frame_progress_and_output_recycling_follow_flush_order() {
        let (pool, mut context) = pool_and_context();
        let (options, parameters) = settings();
        let contexts = Arc::clone(&context.contexts);
        let encoder = Arc::new(move |job: Job, publish: &mut Publish<'_>| {
            assert!(Arc::ptr_eq(&job.contexts, &contexts));
            publish(job.source.len(), &[10, 20, 30])
        });
        context
            .init_stream(options, parameters, None, None, encoder, None)
            .unwrap();
        let empty_memory = context.outputs.memory_usage().unwrap();

        let filled = context.compress_stream(b"abc", &mut [], EndDirective::Continue);
        assert!(filled.status.is_ok());
        assert_eq!(context.next_input_size_hint(), MIN_JOB_SIZE - 3);
        let submitted = context.compress_stream(&[], &mut [], EndDirective::Flush);
        assert!(submitted.status.is_ok());
        pool.join().unwrap();

        let mut dst = [0; 1];
        let partial = context.compress_stream(&[], &mut dst, EndDirective::Flush);
        assert_eq!(partial.produced, 1);
        assert_eq!(dst, [10]);
        assert_eq!(context.to_flush_now(), 2);
        assert_eq!(context.outputs.memory_usage().unwrap(), empty_memory);
        assert_eq!(
            context.frame_progression(),
            FrameProgression {
                ingested: 3,
                consumed: 3,
                produced: 3,
                flushed: 1,
                current_job_id: 1,
                active_workers: 0,
                ready_to_flush: 2,
            }
        );

        let mut dst = [0; 2];
        let drained = context.compress_stream(&[], &mut dst, EndDirective::Flush);
        assert_eq!(drained.status, Ok(EncodeStatus::Flushed));
        assert_eq!(dst, [20, 30]);
        assert!(context.outputs.memory_usage().unwrap() > empty_memory);
        assert_eq!(context.to_flush_now(), 0);
    }

    #[test]
    fn final_fragment_is_visible_only_after_successful_completion() {
        for result in [Ok(()), Err(CodecError::WrongSourceSize)] {
            let (pool, mut context) = pool_and_context();
            let (options, parameters) = settings();
            let (release, gate) = mpsc::channel();
            let gate = Mutex::new(gate);
            let (ready, staged) = mpsc::channel();
            let encoder = Arc::new(move |job: Job, publish: &mut Publish<'_>| {
                publish(2, &[10])?;
                publish(job.source.len(), &[20, 30])?;
                ready.send(()).map_err(|_| CodecError::WorkerFailed)?;
                gate.lock()
                    .unwrap()
                    .recv()
                    .map_err(|_| CodecError::WorkerFailed)?;
                result
            });
            context
                .init_stream(options, parameters, None, None, encoder, None)
                .unwrap();
            let submitted = context.compress_stream(b"abc", &mut [], EndDirective::Flush);
            assert!(submitted.status.is_ok());
            staged.recv_timeout(Duration::from_secs(5)).unwrap();

            let progress = context.frame_progression();
            assert_eq!(progress.active_workers, 1);
            assert_eq!(progress.consumed, 2);
            assert_eq!(progress.produced, 1);
            assert_eq!(context.to_flush_now(), 1);
            let mut dst = [0; 3];
            let partial = context.compress_stream(&[], &mut dst, EndDirective::Flush);
            assert_eq!(partial.produced, 1);
            assert_eq!(dst, [10, 0, 0]);

            release.send(()).unwrap();
            pool.join().unwrap();
            let available = if result.is_ok() { 2 } else { 0 };
            assert_eq!(context.to_flush_now(), available);
            let progress = context.frame_progression();
            assert_eq!(progress.active_workers, 0);
            assert_eq!(progress.consumed, 3);
            let flushed = context.compress_stream(&[], &mut dst, EndDirective::Flush);
            assert_eq!(flushed.status, result.map(|()| EncodeStatus::Flushed));
            assert_eq!(flushed.produced, available);
            if result.is_ok() {
                assert_eq!(&dst[..2], &[20, 30]);
            }
        }
    }

    #[test]
    fn updated_parameters_apply_to_subsequent_jobs_without_changing_the_window() {
        let (pool, mut context) = pool_and_context();
        let (options, initial) = settings();
        let updated = CompressionParameters::for_level(9, None, 0);
        assert_eq!(
            context.update_parameters(9, updated),
            Err(CodecError::MissingInitialization)
        );

        let (send, jobs) = mpsc::channel();
        let encoder = Arc::new(move |job: Job, publish: &mut Publish<'_>| {
            send.send((job.id, job.options.level, job.parameters, job.last))
                .map_err(|_| CodecError::WorkerFailed)?;
            publish(job.source.len(), &[1])
        });
        context
            .init_stream(options, initial, None, None, encoder, None)
            .unwrap();
        let first = context.compress_stream(b"first", &mut [], EndDirective::Flush);
        assert!(first.status.is_ok());
        assert_eq!(first.consumed, 5);
        context.update_parameters(9, updated).unwrap();
        let last = context.compress_stream(b"last", &mut [], EndDirective::End);
        assert!(last.status.is_ok());
        assert_eq!(last.consumed, 4);
        pool.join().unwrap();

        let expected = CompressionParameters {
            window_log: initial.window_log,
            ..updated
        };
        assert_eq!(
            jobs.try_iter().collect::<Vec<_>>(),
            [(0, 3, initial, false), (1, 9, expected, true)]
        );
    }

    #[test]
    fn round_buffer_wrap_waits_for_live_input_but_not_for_output_to_drain() {
        let (pool, mut context) = pool_and_context();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let (ready, started) = mpsc::channel();
        let encoder = Arc::new(move |job: Job, publish: &mut Publish<'_>| {
            publish(1, &[10])?;
            if job.id == 0 {
                ready.send(()).map_err(|_| CodecError::WorkerFailed)?;
                gate.lock()
                    .unwrap()
                    .recv()
                    .map_err(|_| CodecError::WorkerFailed)?;
            }
            Ok(())
        });
        let (options, parameters) = settings();
        context
            .init_stream(options, parameters, None, None, encoder, None)
            .unwrap();
        let src = vec![1; MIN_JOB_SIZE];

        for _ in 0..3 {
            let step = context.compress_stream(&src, &mut [], EndDirective::Continue);
            assert!(step.status.is_ok());
            assert_eq!(step.consumed, src.len());
        }
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        let step = context.compress_stream(&src, &mut [], EndDirective::Continue);
        assert_eq!(step.status, Ok(EncodeStatus::Pending { remaining: 1 }));
        assert_eq!(step.consumed, 0);

        release.send(()).unwrap();
        pool.join().unwrap();
        assert_eq!(context.to_flush_now(), 1);
        let step = context.compress_stream(&src, &mut [], EndDirective::Continue);
        assert!(step.status.is_ok());
        assert_eq!(step.consumed, src.len());
    }

    #[test]
    fn worker_error_reports_input_loaded_before_flushing_the_job() {
        let (pool, mut context) = pool_and_context();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let encoder = Arc::new(move |_: Job, _: &mut Publish<'_>| {
            gate.lock()
                .unwrap()
                .recv()
                .map_err(|_| CodecError::WorkerFailed)?;
            Err(CodecError::WrongSourceSize)
        });
        let (options, parameters) = settings();
        context
            .init_stream(options, parameters, None, None, encoder, None)
            .unwrap();
        let first = context.compress_stream(b"first job", &mut [], EndDirective::Flush);
        assert!(first.status.is_ok());
        release.send(()).unwrap();
        pool.join().unwrap();

        let next = context.compress_stream(b"next", &mut [0; 8], EndDirective::Continue);
        assert_eq!(next.status, Err(CodecError::WrongSourceSize));
        assert_eq!((next.consumed, next.produced), (4, 0));
    }

    #[test]
    fn frame_matcher_supplies_a_worker_with_offsets_beyond_its_prefix() {
        let (pool, mut context) = pool_and_context();
        let (mut options, parameters) = settings();
        options.workers.workers = 2;
        options.long_distance.mode = ParameterSwitch::Enable;
        let initialize: LdmInitializer = |_, _, raw| {
            assert_eq!(raw, b"raw dictionary");
            let mut first = None::<Vec<u8>>;
            let mut offset = 0;
            Ok(Box::new(move |src| {
                let sequences = if first.as_deref() == Some(src) {
                    vec![Sequence {
                        offset,
                        match_length: src.len() as u32,
                        ..Sequence::default()
                    }]
                } else {
                    Vec::new()
                };
                first.get_or_insert_with(|| src.to_vec());
                offset += src.len() as u32;
                Ok(sequences)
            }))
        };
        let (send, jobs) = mpsc::channel();
        let encoder = Arc::new(move |job: Job, publish: &mut Publish<'_>| {
            publish(job.source.len(), &[1])?;
            send.send((
                job.id,
                job.prefix,
                job.options.long_distance.mode,
                job.ldm_sequences.to_vec(),
            ))
            .map_err(|_| CodecError::WorkerFailed)
        });
        let dictionary = FrameDictionary::Bytes(
            Arc::from(&b"raw dictionary"[..]),
            DictionaryContentType::Raw,
        );
        context
            .init_stream(
                options,
                parameters,
                Some(dictionary),
                None,
                encoder,
                Some(initialize),
            )
            .unwrap();
        for source in [b"abcd", b"1234", b"abcd"] {
            let step = context.compress_stream(source, &mut [], EndDirective::Flush);
            assert!(step.status.is_ok());
            assert_eq!(step.consumed, source.len());
        }
        pool.join().unwrap();

        let mut received: Vec<_> = jobs.try_iter().collect();
        received.sort_unstable_by_key(|(id, ..)| *id);
        assert_eq!(received.len(), 3);
        assert!(received[0].3.is_empty());
        assert!(received[1].3.is_empty());
        let (_, prefix, mode, sequences) = &received[2];
        assert_eq!(&**prefix, b"1234");
        assert_eq!(*mode, ParameterSwitch::Disable);
        assert_eq!(
            sequences.as_slice(),
            &[Sequence {
                offset: 8,
                literal_length: 0,
                match_length: 4,
                repeat: None
            }]
        );
    }

    #[test]
    fn queued_job_checks_out_sequences_only_on_the_worker() {
        let (pool, mut context) = pool_and_context();
        let (mut options, parameters) = settings();
        options.long_distance.mode = ParameterSwitch::Enable;
        let (release, gate) = mpsc::channel();
        pool.submit(move || {
            let _ = gate.recv();
        })
        .unwrap();
        let initialize: LdmInitializer = |_, _, _| Ok(Box::new(|_| Ok(Vec::new())));
        let encoder =
            Arc::new(|job: Job, publish: &mut Publish<'_>| publish(job.source.len(), &[1]));
        context
            .init_stream(options, parameters, None, None, encoder, Some(initialize))
            .unwrap();
        // An impossible capacity must fail on the worker, not during submission.
        context
            .serial
            .sequences
            .set_buffer_size(usize::MAX)
            .unwrap();
        let step = context.compress_stream(b"queued", &mut [], EndDirective::Flush);
        assert!(step.status.is_ok());
        assert_eq!(step.consumed, 6);
        assert_eq!(context.frame_progression().active_workers, 1);

        release.send(()).unwrap();
        pool.join().unwrap();
        let failed = context.compress_stream(&[], &mut [], EndDirective::Flush);
        assert_eq!(failed.status, Err(CodecError::AllocationFailed));
    }

    #[test]
    fn checksum_becomes_visible_only_when_the_last_job_is_flushed() {
        for final_source in [&b"last"[..], &b""[..]] {
            let (pool, mut context) = pool_and_context();
            let (mut options, parameters) = settings();
            options.frame.write_checksum = true;
            let encoder = Arc::new(|job: Job, publish: &mut Publish<'_>| {
                publish(job.source.len(), &[job.id as u8 + 10])
            });
            context
                .init_stream(options, parameters, None, None, encoder, None)
                .unwrap();
            let first = context.compress_stream(b"first", &mut [], EndDirective::Flush);
            assert!(first.status.is_ok());
            pool.join().unwrap();
            let last = context.compress_stream(final_source, &mut [], EndDirective::End);
            assert!(last.status.is_ok());
            pool.join().unwrap();
            let last_block: &[u8] = if final_source.is_empty() {
                &[1, 0, 0]
            } else {
                &[11]
            };
            assert_eq!(
                context.frame_progression().produced,
                1 + last_block.len() as u64
            );

            let head = context.compress_stream(&[], &mut [0; 1], EndDirective::End);
            assert_eq!(head.produced, 1);
            assert_eq!(context.to_flush_now(), last_block.len());
            let mut output = [0; 7];
            let end = context.compress_stream(&[], &mut output, EndDirective::End);
            assert_eq!(end.status, Ok(EncodeStatus::FrameFinished));
            let mut hash = Xxh64::new(0);
            hash.update(b"first");
            hash.update(final_source);
            assert_eq!(&output[..last_block.len()], last_block);
            assert_eq!(
                &output[last_block.len()..end.produced],
                &(hash.digest() as u32).to_le_bytes()
            );
        }
    }

    #[test]
    fn memory_usage_excludes_raw_prefix_but_counts_owned_overlap() {
        let (pool, mut context) = pool_and_context();
        let (mut options, parameters) = settings();
        options.workers.overlap_log = Some(9);
        let encoder: Arc<JobEncoder> = Arc::new(|job, publish| publish(job.source.len(), &[10]));
        context
            .init_stream(options, parameters, None, None, Arc::clone(&encoder), None)
            .unwrap();
        let initialized = context.memory_usage().unwrap();
        let raw_prefix =
            FrameDictionary::Bytes(Arc::from(&b"raw prefix"[..]), DictionaryContentType::Raw);
        context
            .init_stream(
                options,
                parameters,
                Some(raw_prefix),
                None,
                Arc::clone(&encoder),
                None,
            )
            .unwrap();
        assert_eq!(context.memory_usage().unwrap(), initialized);

        let source = b"overlap";
        let step = context.compress_stream(source, &mut [], EndDirective::Flush);
        assert!(step.status.is_ok());
        pool.join().unwrap();
        let drained = context.compress_stream(&[], &mut [0; 1], EndDirective::Flush);
        assert_eq!(drained.status, Ok(EncodeStatus::Flushed));
        let with_overlap = context.memory_usage().unwrap();
        context
            .init_stream(options, parameters, None, None, encoder, None)
            .unwrap();
        assert_eq!(context.memory_usage().unwrap() + source.len(), with_overlap);
    }

    #[test]
    fn memory_usage_stops_counting_released_job_input_while_output_is_pending() {
        let (pool, mut context) = pool_and_context();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let (ready, started) = mpsc::channel();
        let encoder = Arc::new(move |job: Job, publish: &mut Publish<'_>| {
            if job.id == 0 {
                return publish(job.source.len(), &[10]);
            }
            assert_eq!(&*job.prefix, b"overlap");
            publish(1, &[10])?;
            ready
                .send(job.source.capacity() + job.prefix.len())
                .map_err(|_| CodecError::WorkerFailed)?;
            gate.lock()
                .unwrap()
                .recv()
                .map_err(|_| CodecError::WorkerFailed)
        });
        let (mut options, parameters) = settings();
        options.workers.overlap_log = Some(9);
        context
            .init_stream(options, parameters, None, None, encoder, None)
            .unwrap();
        let first = context.compress_stream(b"overlap", &mut [], EndDirective::Flush);
        assert!(first.status.is_ok());
        pool.join().unwrap();
        let drained = context.compress_stream(&[], &mut [0; 1], EndDirective::Flush);
        assert_eq!(drained.status, Ok(EncodeStatus::Flushed));

        let step = context.compress_stream(b"source", &mut [], EndDirective::Flush);
        assert!(step.status.is_ok());
        let input_bytes = started.recv_timeout(Duration::from_secs(5)).unwrap();
        let running = context.memory_usage().unwrap();
        release.send(()).unwrap();
        pool.join().unwrap();

        assert_eq!(context.to_flush_now(), 1);
        assert_eq!(context.memory_usage().unwrap() + input_bytes, running);
    }

    #[test]
    fn input_pre_reservation_respects_in_flight_pledged_size_and_unpledged_cap() {
        let (_pool, mut context) = pool_and_context();
        let encoder =
            Arc::new(|job: Job, publish: &mut Publish<'_>| publish(job.source.len(), &[1]));
        let (mut options, parameters) = settings();
        options.workers.job_size = Some(16 * 1024 * 1024);

        // Unpledged stream caps speculative pre-reservation at 4 MiB rather than 16 MiB.
        context
            .init_stream(options, parameters, None, None, encoder, None)
            .unwrap();
        let step = context.compress_stream(b"hello", &mut [], EndDirective::Continue);
        assert!(step.status.is_ok());
        assert!(
            context.input.capacity() <= 4 * 1024 * 1024,
            "unpledged pre-reserve exceeded cap: {}",
            context.input.capacity()
        );

        // Pledged stream accounts for in-flight jobs when sizing subsequent input buffers.
        let (pool2, mut ctx2) = pool_and_context();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let blocking = Arc::new(move |job: Job, publish: &mut Publish<'_>| {
            if job.id == 0 {
                let _ = gate.lock().unwrap().recv();
            }
            publish(job.source.len(), &[1])
        });
        options.workers.job_size = Some(512 * 1024);
        ctx2.init_stream(
            options,
            parameters,
            None,
            Some(512 * 1024 + 4096),
            blocking,
            None,
        )
        .unwrap();
        let first = vec![b'a'; 512 * 1024];
        let step0 = ctx2.compress_stream(&first, &mut [], EndDirective::Continue);
        assert_eq!(step0.consumed, first.len());
        // Job 0 (512 KiB) is still in flight; only 4096 pledged bytes remain.
        let step1 = ctx2.compress_stream(b"tail", &mut [], EndDirective::Continue);
        assert_eq!(step1.consumed, 4);
        assert!(
            ctx2.input.capacity() < 512 * 1024,
            "expected remaining pledged reservation (~4 KiB), got {}",
            ctx2.input.capacity()
        );
        release.send(()).unwrap();
        pool2.join().unwrap();
    }
}
