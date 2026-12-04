//! Ordered worker coordination for a single frame.

use std::collections::VecDeque;
use std::mem::size_of;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use zstd_core::pool::{Admission, PreparedJob};
use zstd_core::xxhash::Xxh64;

use super::{EncoderOptions, FrameProgression, JobPool, LongDistanceOptions};
use crate::{
    CodecError, CompressionDictionary, CompressionParameters, DictionaryContentType, EncodeStatus,
    EndDirective, ParameterSwitch, Result, Sequence, Strategy, StreamProgress,
};

pub(super) const MAX_WORKERS: usize = if usize::BITS == 32 { 64 } else { 256 };
pub(super) const MIN_JOB_SIZE: usize = 512 * 1024;
const MAX_JOB_LOG: u32 = if usize::BITS == 32 { 29 } else { 30 };
pub(super) const MAX_JOB_SIZE: usize = 1 << MAX_JOB_LOG;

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

pub(super) enum FrameDictionary {
    Bytes(Arc<[u8]>, DictionaryContentType),
    Prepared(Arc<CompressionDictionary>),
}

/// Input owned by a worker, independent of subsequent input and parameter changes.
pub(super) struct Job {
    pub id: u32,
    pub options: EncoderOptions,
    pub parameters: CompressionParameters,
    pub pledged_size: Option<u64>,
    pub dictionary: Option<Arc<CompressionDictionary>>,
    pub prefix: Arc<[u8]>,
    pub source: Vec<u8>,
    /// Ordered frame matches, whose offsets can refer beyond this job's prefix.
    pub ldm_sequences: Vec<Sequence>,
    pub last: bool,
}

/// Job zero writes the frame header. Later jobs write only blocks, using the
/// raw overlap as history and invalidating initial repeat offsets. Only the
/// last job writes a last block; the coordinator owns the checksum trailer.
/// Publish takes cumulative source consumption and the next output fragment.
type Publish<'a> = dyn FnMut(usize, &[u8]) -> Result<()> + 'a;
pub(super) type JobEncoder = dyn Fn(Job, &mut Publish<'_>) -> Result<()> + Send + Sync;

/// Creates fresh frame-wide matching state, seeded only with a raw dictionary.
pub(super) type LdmInitializer =
    fn(LongDistanceOptions, CompressionParameters, &[u8]) -> Result<Box<LdmSequenceGenerator>>;
pub(super) type LdmSequenceGenerator = dyn FnMut(&[u8]) -> Result<Vec<Sequence>> + Send;

#[derive(Default)]
struct JobProgress {
    consumed: usize,
    source_capacity: usize,
    output: Vec<u8>,
    result: Option<Result<()>>,
}

struct Slot {
    source_size: usize,
    input_range: Range<usize>,
    flushed: usize,
    trailer: Option<[u8; 4]>,
    progress: Arc<(Mutex<JobProgress>, Condvar)>,
}

pub(super) struct MtContext {
    factory: Arc<JobPool>,
    workers: NonZeroUsize,
    job_limit: usize,
    jobs: VecDeque<Slot>,
    job_ready: Option<PreparedJob>,
    params: Option<(EncoderOptions, CompressionParameters)>,
    encoder: Option<Arc<JobEncoder>>,
    ldm: Option<Box<LdmSequenceGenerator>>,
    target_section_size: usize,
    target_prefix_size: usize,
    round_capacity: usize,
    round_pos: usize,
    rsync_mask: Option<u64>,
    input: Vec<u8>,
    prefix: Arc<[u8]>,
    prefix_pos: Option<usize>,
    next_job_id: u32,
    frame_ended: bool,
    all_jobs_completed: bool,
    frame_content_size: Option<u64>,
    consumed: u64,
    produced: u64,
    checksum: Xxh64,
    dictionary: Option<Arc<CompressionDictionary>>,
    local_dictionary_bytes: Option<usize>,
}

impl MtContext {
    pub(super) fn new(workers: usize, factory: Option<Arc<JobPool>>) -> Result<Self> {
        let workers =
            NonZeroUsize::new(workers.min(MAX_WORKERS)).ok_or(CodecError::ParameterOutOfBounds)?;
        // The reference allocates the next strictly larger power of two.
        let job_limit = (workers.get() + 3).next_power_of_two();
        let mut jobs = VecDeque::new();
        jobs.try_reserve_exact(job_limit)?;
        let factory = match factory {
            Some(pool) => pool,
            None => Arc::new(JobPool::new(workers, 0)?),
        };
        Ok(Self {
            factory,
            workers,
            job_limit,
            jobs,
            job_ready: None,
            params: None,
            encoder: None,
            ldm: None,
            target_section_size: 0,
            target_prefix_size: 0,
            round_capacity: 0,
            round_pos: 0,
            rsync_mask: None,
            input: Vec::new(),
            prefix: Arc::default(),
            prefix_pos: None,
            next_job_id: 0,
            frame_ended: false,
            all_jobs_completed: true,
            frame_content_size: None,
            consumed: 0,
            produced: 0,
            checksum: Xxh64::new(0),
            dictionary: None,
            local_dictionary_bytes: None,
        })
    }

    pub(super) fn memory_usage(&self) -> Result<usize> {
        let mut size = size_of::<Self>()
            + self.factory.memory_usage()?
            + self.jobs.capacity() * size_of::<Slot>()
            + self.input.capacity()
            + self.prefix.len();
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
                + progress.source_capacity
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

    pub(super) fn init_stream(
        &mut self,
        mut options: EncoderOptions,
        parameters: CompressionParameters,
        dictionary: Option<FrameDictionary>,
        pledged_size: Option<u64>,
        encoder: Arc<JobEncoder>,
        init_ldm: Option<LdmInitializer>,
    ) -> Result<()> {
        parameters.validate()?;
        let workers = NonZeroUsize::new(options.workers.workers.min(MAX_WORKERS))
            .ok_or(CodecError::ParameterOutOfBounds)?;
        options.workers.workers = workers.get();
        let job_size = options
            .workers
            .job_size
            .filter(|&size| size != 0)
            .map(|size| size.clamp(MIN_JOB_SIZE, MAX_JOB_SIZE));
        options.workers.job_size = job_size;
        let reduction = 9 - overlap_log(options.workers.overlap_log, parameters.strategy)?;
        let long_distance = options.long_distance.mode == ParameterSwitch::Enable;
        let job_log = if long_distance {
            let bt_scale = u32::from(parameters.strategy >= Strategy::BtLazy2);
            (parameters.chain_log - bt_scale + 3).max(21)
        } else {
            (parameters.window_log + 2).max(20)
        }
        .min(MAX_JOB_LOG);
        let prefix_log = if long_distance {
            parameters.window_log.min(job_log - 2) - reduction
        } else if reduction == 8 {
            0
        } else {
            parameters.window_log - reduction
        };
        let prefix_size = if prefix_log == 0 { 0 } else { 1 << prefix_log };
        let section_size = job_size.unwrap_or(1 << job_log);
        let rsync_mask = options
            .workers
            .rsyncable
            .then(|| (1u64 << section_size.ilog2()) - 1);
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
        let (prefix, dictionary, local_dictionary_bytes) = match dictionary {
            Some(FrameDictionary::Bytes(bytes, DictionaryContentType::Raw)) => (bytes, None, None),
            Some(FrameDictionary::Bytes(bytes, kind)) => {
                let len = bytes.len();
                let prepared = CompressionDictionary::with_parameters(bytes, kind, parameters)?;
                (Arc::default(), Some(Arc::new(prepared)), Some(len))
            }
            Some(FrameDictionary::Prepared(prepared)) => (Arc::default(), Some(prepared), None),
            None => (Arc::default(), None, None),
        };
        let ldm = if long_distance {
            let initialize = init_ldm.ok_or(CodecError::MissingInitialization)?;
            Some(initialize(options.long_distance, parameters, &prefix)?)
        } else {
            None
        };

        if !self.all_jobs_completed {
            self.release_frame_jobs();
        }
        self.params = None;
        if workers != self.workers {
            let needed = workers.get() + 2;
            if needed > self.job_limit {
                let limit = (needed + 1).next_power_of_two();
                self.jobs.try_reserve_exact(limit)?;
                self.job_limit = limit;
            }
            self.factory.resize(workers)?;
            self.workers = workers;
        }

        self.params = Some((options, parameters));
        self.encoder = Some(encoder);
        self.ldm = ldm;
        self.target_prefix_size = prefix_size;
        self.target_section_size = section_size;
        self.round_capacity = self.round_capacity.max(round_capacity);
        self.round_pos = 0;
        self.rsync_mask = rsync_mask;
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
        self.checksum.reset(0);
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
                if index == 0 {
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
            self.input.try_reserve(point.to_load)?;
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

        let mut remaining = 0;
        if self.jobs.len() > usize::from(self.job_ready.is_some()) {
            let slot = &mut self.jobs[0];
            let (lock, wake) = &*slot.progress;
            let mut p = lock.lock().map_err(|_| CodecError::WorkerFailed)?;
            if *loaded == 0 {
                p = wake
                    .wait_while(p, |p| p.output.len() == slot.flushed && p.result.is_none())
                    .map_err(|_| CodecError::WorkerFailed)?;
            }
            if let Some(result) = p.result {
                result?;
                if let Some(checksum) = slot.trailer.take() {
                    p.output.try_reserve(checksum.len())?;
                    p.output.extend_from_slice(&checksum);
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

    fn try_input_range(&mut self) -> bool {
        // Jobs own their bytes. Keep the reference's round-buffer positions only
        // to decide when another section would overwrite the oldest live job.
        let in_use = self.jobs.iter().find_map(|slot| {
            let p = slot
                .progress
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (p.result.is_none() && !slot.input_range.is_empty()).then_some(&slot.input_range)
        });
        let overlaps = |start, len| {
            in_use.is_some_and(|range| len != 0 && start < range.end && range.start < start + len)
        };

        if self.round_capacity - self.round_pos < self.target_section_size {
            if overlaps(0, self.prefix.len()) {
                return false;
            }
            self.round_pos = self.prefix.len();
            self.prefix_pos = (!self.prefix.is_empty()).then_some(0);
        }
        !overlaps(self.round_pos, self.target_section_size)
    }

    fn prepare_job(&mut self, last: bool) -> Result<()> {
        let (mut options, parameters) = self.params.ok_or(CodecError::MissingInitialization)?;
        let id = self.next_job_id;
        let source_size = self.input.len();
        let source_end = self.round_pos + source_size;
        let empty_last = last && id != 0 && source_size == 0;
        let progress = Arc::new((
            Mutex::new(JobProgress {
                source_capacity: if empty_last { 0 } else { self.input.capacity() },
                ..JobProgress::default()
            }),
            Condvar::new(),
        ));
        let next_prefix: Arc<[u8]> = if last {
            Arc::default()
        } else {
            Arc::from(&self.input[source_size.saturating_sub(self.target_prefix_size)..])
        };
        if options.frame.write_checksum {
            self.checksum.update(&self.input);
        }
        let trailer = (last && options.frame.write_checksum)
            .then(|| (self.checksum.digest() as u32).to_le_bytes());
        let (worker_trailer, trailer) = if id == 0 {
            (trailer, None)
        } else {
            (None, trailer)
        };

        let prepared = if empty_last {
            // After a flush, ending the frame only needs an empty last raw block.
            {
                let mut p = progress.0.lock().map_err(|_| CodecError::WorkerFailed)?;
                p.output.try_reserve_exact(3)?;
                p.output.extend_from_slice(&[1, 0, 0]);
                p.result = Some(Ok(()));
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
            // Preparing a job advances the same matcher in input order, even
            // when the pool must retry admission or workers finish out of order.
            let ldm_sequences = match &mut self.ldm {
                Some(generate) => generate(&self.input)?,
                None => Vec::new(),
            };
            options.long_distance.mode = ParameterSwitch::Disable;
            options.workers.workers = 0;
            let job = Job {
                id,
                options,
                parameters,
                pledged_size: self.frame_content_size,
                dictionary: if id == 0 {
                    self.dictionary.clone()
                } else {
                    None
                },
                prefix: Arc::clone(&self.prefix),
                source: std::mem::take(&mut self.input),
                ldm_sequences,
                last,
            };
            Some(PreparedJob::new(move || {
                let (lock, wake) = &*state;
                let mut publish = |consumed, output: &[u8]| {
                    let mut p = lock.lock().map_err(|_| CodecError::WorkerFailed)?;
                    if consumed < p.consumed || consumed > source_size {
                        return Err(CodecError::WorkerFailed);
                    }
                    p.output.try_reserve(output.len())?;
                    p.output.extend_from_slice(output);
                    p.consumed = consumed;
                    wake.notify_all();
                    Ok(())
                };
                let result = catch_unwind(AssertUnwindSafe(|| encode(job, &mut publish)))
                    .unwrap_or(Err(CodecError::WorkerFailed));
                let mut p = lock.lock().unwrap_or_else(PoisonError::into_inner);
                let result = result.and_then(|()| {
                    if let Some(checksum) = worker_trailer {
                        p.output.try_reserve(checksum.len())?;
                        p.output.extend_from_slice(&checksum);
                    }
                    Ok(())
                });
                p.source_capacity = 0;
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
            trailer,
            progress,
        });
        self.round_pos = source_end;
        self.prefix_pos = (!next_prefix.is_empty()).then_some(source_end - next_prefix.len());
        self.prefix = next_prefix;
        self.job_ready = prepared;
        Ok(())
    }

    fn sync_point(&self, src: &[u8]) -> SyncPoint {
        const WINDOW: usize = 32;
        const PRIME: u64 = 0xCF1B_BCDC_B7A5_6463;
        const MIN_BLOCK: usize = crate::wire::MAX_BLOCK_SIZE;

        let buffered = self.input.len();
        let to_load = src.len().min(self.target_section_size - buffered);
        let no_sync = SyncPoint {
            to_load,
            flush: false,
        };
        let Some(mask) = self.rsync_mask else {
            return no_sync;
        };
        if buffered + to_load < MIN_BLOCK {
            return no_sync;
        }

        let byte_at = |i| {
            self.input
                .get(i)
                .copied()
                .unwrap_or_else(|| src[i - buffered])
        };
        let start = buffered.max(MIN_BLOCK);
        let mut hash = (start - WINDOW..start).fold(0u64, |hash, i| {
            hash.wrapping_mul(PRIME)
                .wrapping_add(u64::from(byte_at(i)) + 10)
        });
        if buffered >= MIN_BLOCK && hash & mask == mask {
            return SyncPoint {
                to_load: 0,
                flush: true,
            };
        }
        let power = PRIME.wrapping_pow(WINDOW as u32 - 1);
        for i in start..buffered + to_load {
            let remove = u64::from(byte_at(i - WINDOW)) + 10;
            hash = hash
                .wrapping_sub(remove.wrapping_mul(power))
                .wrapping_mul(PRIME)
                .wrapping_add(u64::from(byte_at(i)) + 10);
            if hash & mask == mask {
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
            let (lock, wake) = &*slot.progress;
            let p = lock.lock().unwrap_or_else(PoisonError::into_inner);
            drop(
                wake.wait_while(p, |p| p.result.is_none())
                    .unwrap_or_else(PoisonError::into_inner),
            );
        }
        self.input.clear();
        self.ldm = None;
        self.all_jobs_completed = true;
    }
}

impl Drop for MtContext {
    fn drop(&mut self) {
        self.release_frame_jobs();
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, time::Duration};

    use super::*;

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
                job.prefix,
                job.options.long_distance.mode,
                job.ldm_sequences,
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

        let received: Vec<_> = jobs.try_iter().collect();
        assert_eq!(received.len(), 3);
        assert!(received[0].2.is_empty());
        assert!(received[1].2.is_empty());
        let (prefix, mode, sequences) = &received[2];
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
    fn memory_usage_stops_counting_released_source_while_output_is_pending() {
        let (pool, mut context) = pool_and_context();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let (ready, started) = mpsc::channel();
        let encoder = Arc::new(move |job: Job, publish: &mut Publish<'_>| {
            publish(1, &[10])?;
            ready
                .send(job.source.capacity())
                .map_err(|_| CodecError::WorkerFailed)?;
            gate.lock()
                .unwrap()
                .recv()
                .map_err(|_| CodecError::WorkerFailed)
        });
        let (options, parameters) = settings();
        context
            .init_stream(options, parameters, None, None, encoder, None)
            .unwrap();
        let step = context.compress_stream(b"source", &mut [], EndDirective::Flush);
        assert!(step.status.is_ok());
        let capacity = started.recv_timeout(Duration::from_secs(5)).unwrap();
        let running = context.memory_usage().unwrap();
        release.send(()).unwrap();
        pool.join().unwrap();

        assert_eq!(context.to_flush_now(), 1);
        assert_eq!(context.memory_usage().unwrap() + capacity, running);
    }
}
