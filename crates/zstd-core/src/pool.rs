//! Bounded worker admission; result ordering belongs to the caller.

use crate::{CodecError, Result};
use std::alloc::Layout;
use std::collections::VecDeque;
use std::mem::size_of;
use std::num::NonZeroUsize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, MutexGuard};
use std::thread;

// These standard primitives are the internal threading layer for the pool.
// Construction uses `new`, and ownership replaces the C debug allocation
// and explicit destroy calls. Dropping the mutex guard unlocks it.
mod threading {
    pub(super) use std::sync::{Condvar, Mutex};
    pub(super) use std::thread::{Builder as ThreadBuilder, JoinHandle};
}

#[must_use = "a full queue returns the unsubmitted job"]
pub enum Admission<F> {
    Submitted,
    Full(F),
}

use threading::{Condvar, JoinHandle, Mutex, ThreadBuilder};

trait RunJob: Send {
    fn run(self: Box<Self>);
}

impl<F: FnOnce() + Send> RunJob for [F; 1] {
    fn run(self: Box<Self>) {
        let [job] = *self;
        job();
    }
}

/// An owned job whose storage has already been allocated.
pub struct PreparedJob(Box<dyn RunJob>);

impl PreparedJob {
    pub fn new<F: FnOnce() + Send + 'static>(job: F) -> Result<Self> {
        Ok(Self(box_one(reserve_one()?, job)))
    }

    fn run(self) {
        self.0.run();
    }
}

fn reserve_one<T>() -> Result<Vec<T>> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(1)?;
    // Converting an exact-capacity Vec to a box does not reallocate.
    if size_of::<T>() != 0 && buffer.capacity() != 1 {
        return Err(CodecError::AllocationFailed);
    }
    Ok(buffer)
}

fn box_one<T>(mut buffer: Vec<T>, value: T) -> Box<[T; 1]> {
    buffer.push(value);
    buffer
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!("one item was stored"))
}

/// Owned, reusable storage for one pool context.
pub struct PoolContextStorage(Vec<Queue>);

impl PoolContextStorage {
    pub fn new() -> Result<Self> {
        Ok(Self(reserve_one()?))
    }
}

/// Controls reservations and can supply the actual typed backing buffers.
/// Buffer hooks return empty storage with at least the requested capacity.
/// The pool returns each buffer before releasing its reservation. Hooks must
/// not call pool APIs or wait for pool work.
pub trait PoolMemory: Send + Sync {
    fn reserve(&self, bytes: usize) -> Result<()>;
    fn release(&self, bytes: usize);

    fn context_storage(&self) -> Result<PoolContextStorage> {
        PoolContextStorage::new()
    }

    fn queue_storage(&self, slots: usize) -> Result<VecDeque<PreparedJob>> {
        let mut jobs = VecDeque::new();
        jobs.try_reserve_exact(slots)?;
        Ok(jobs)
    }

    fn thread_storage(&self, workers: usize) -> Result<Vec<JoinHandle<()>>> {
        let mut handles = Vec::new();
        handles.try_reserve_exact(workers)?;
        Ok(handles)
    }

    fn recycle_context(&self, _storage: PoolContextStorage) {}
    fn recycle_queue(&self, _storage: VecDeque<PreparedJob>) {}
    fn recycle_threads(&self, _storage: Vec<JoinHandle<()>>) {}
}

struct DefaultMemory;

impl PoolMemory for DefaultMemory {
    fn reserve(&self, _: usize) -> Result<()> {
        Ok(())
    }

    fn release(&self, _: usize) {}
}

struct Reservation {
    memory: Arc<dyn PoolMemory>,
    bytes: usize,
}

impl Reservation {
    fn new<T>(memory: Option<&Arc<dyn PoolMemory>>, count: usize) -> Result<Option<Self>> {
        let layout = Layout::array::<T>(count).map_err(|_| CodecError::AllocationFailed)?;
        let Some(memory) = memory else {
            return Ok(None);
        };
        memory.reserve(layout.size())?;
        Ok(Some(Self {
            memory: Arc::clone(memory),
            bytes: layout.size(),
        }))
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.memory.release(self.bytes);
    }
}

trait PoolBuffer {
    fn recycle(&mut self, memory: &dyn PoolMemory);
}

impl PoolBuffer for PoolContextStorage {
    fn recycle(&mut self, memory: &dyn PoolMemory) {
        self.0.clear();
        memory.recycle_context(Self(std::mem::take(&mut self.0)));
    }
}

impl PoolBuffer for VecDeque<PreparedJob> {
    fn recycle(&mut self, memory: &dyn PoolMemory) {
        self.clear();
        memory.recycle_queue(std::mem::take(self));
    }
}

impl PoolBuffer for Vec<JoinHandle<()>> {
    fn recycle(&mut self, memory: &dyn PoolMemory) {
        self.clear();
        memory.recycle_threads(std::mem::take(self));
    }
}

#[derive(Default)]
struct Storage<T: PoolBuffer> {
    buffer: T,
    reservation: Option<Reservation>,
}

impl<T: PoolBuffer> Drop for Storage<T> {
    fn drop(&mut self) {
        if let Some(reservation) = &self.reservation {
            self.buffer.recycle(reservation.memory.as_ref());
        }
    }
}

struct Queue {
    jobs: Storage<VecDeque<PreparedJob>>,
    threads: Storage<Vec<JoinHandle<()>>>,
    capacity: usize,
    busy: usize,
    worker_limit: usize,
    shutdown: bool,
    worker_failed: bool,
}

impl Queue {
    fn is_full(&self) -> bool {
        if self.capacity == 0 {
            // After a shrink, existing workers can be over the new limit.
            self.busy == self.worker_limit || !self.jobs.buffer.is_empty()
        } else {
            self.jobs.buffer.len() == self.capacity
        }
    }

    fn can_admit(&self) -> Result<bool> {
        if self.shutdown {
            Err(CodecError::WorkerFailed)
        } else {
            Ok(!self.is_full())
        }
    }
}

struct SharedState {
    context: Mutex<Storage<PoolContextStorage>>,
    can_push: Condvar,
    can_pop: Condvar,
}

impl SharedState {
    fn new(context: Storage<PoolContextStorage>) -> Self {
        Self {
            context: Mutex::new(context),
            can_push: Condvar::new(),
            can_pop: Condvar::new(),
        }
    }
}

struct Shared<'a> {
    registry: &'a Arc<SharedState>,
}

impl Shared<'_> {
    fn lock(&self) -> Result<MutexGuard<'_, Storage<PoolContextStorage>>> {
        self.registry
            .context
            .lock()
            .map_err(|_| CodecError::WorkerFailed)
    }

    fn queue<'a>(&self, context: &'a mut Storage<PoolContextStorage>) -> &'a mut Queue {
        &mut context.buffer.0[0]
    }

    fn spawn_worker(&self) -> Result<JoinHandle<()>> {
        let state = Arc::clone(self.registry);
        ThreadBuilder::new()
            .spawn(move || Shared { registry: &state }.run_worker())
            .map_err(|_| CodecError::WorkerFailed)
    }

    fn run_worker(&self) {
        let registry = self.registry;
        loop {
            let job = {
                let mut slots = registry
                    .can_pop
                    .wait_while(self.lock().expect("pool queue poisoned"), |slots| {
                        let queue = self.queue(slots);
                        !queue.shutdown
                            && (queue.jobs.buffer.is_empty() || queue.busy >= queue.worker_limit)
                    })
                    .expect("pool queue poisoned");
                let queue = self.queue(&mut slots);
                // Shutdown stops idle workers, but admitted jobs must still drain.
                if queue.busy >= queue.worker_limit {
                    return;
                }
                let Some(job) = queue.jobs.buffer.pop_front() else {
                    return;
                };
                queue.busy += 1;
                job
            };
            registry.can_push.notify_all();

            let failed = catch_unwind(AssertUnwindSafe(|| job.run())).is_err();

            {
                let mut slots = self.lock().expect("pool queue poisoned");
                let queue = self.queue(&mut slots);
                queue.busy -= 1;
                queue.worker_failed |= failed;
            }
            registry.can_push.notify_all();
        }
    }
}

/// Shared by reference or `Arc`. Dropping the pool wakes and joins its workers.
pub struct JobPool {
    shared: Arc<SharedState>,
    memory: Option<Arc<dyn PoolMemory>>,
}

impl JobPool {
    /// A zero-capacity queue normally hands jobs directly to idle workers.
    pub fn new(workers: NonZeroUsize, queue_capacity: usize) -> Result<Self> {
        Self::create(workers, queue_capacity, None)
    }

    /// Create a pool with caller-controlled storage and reservations.
    pub fn new_with_memory(
        workers: NonZeroUsize,
        queue_capacity: usize,
        memory: Arc<dyn PoolMemory>,
    ) -> Result<Self> {
        Self::create(workers, queue_capacity, Some(memory))
    }

    fn create(
        workers: NonZeroUsize,
        queue_capacity: usize,
        memory: Option<Arc<dyn PoolMemory>>,
    ) -> Result<Self> {
        let provider = memory.as_deref().unwrap_or(&DefaultMemory);
        let context_reservation = Reservation::new::<Queue>(memory.as_ref(), 1)?;
        let mut context = Storage {
            buffer: provider.context_storage()?,
            reservation: context_reservation,
        };
        let slots = queue_capacity.max(1);
        let queue_reservation = Reservation::new::<PreparedJob>(memory.as_ref(), slots)?;
        let jobs = Storage {
            buffer: provider.queue_storage(slots)?,
            reservation: queue_reservation,
        };
        if !jobs.buffer.is_empty() {
            return Err(CodecError::ParameterOutOfBounds);
        }
        if jobs.buffer.capacity() < slots {
            return Err(CodecError::AllocationFailed);
        }
        context.buffer.0.push(Queue {
            jobs,
            threads: Storage::default(),
            capacity: queue_capacity,
            busy: 0,
            worker_limit: 0,
            shutdown: false,
            worker_failed: false,
        });
        let pool = Self {
            shared: Arc::new(SharedState::new(context)),
            memory,
        };
        pool.resize(workers)?;
        Ok(pool)
    }

    fn shared(&self) -> Shared<'_> {
        Shared {
            registry: &self.shared,
        }
    }

    fn enqueue(&self, queue: &mut Queue, job: PreparedJob) {
        queue.jobs.buffer.push_back(job);
        self.shared.can_pop.notify_all();
    }

    /// Prepare a closure, then block for admission, not for job completion.
    pub fn submit<F: FnOnce() + Send + 'static>(&self, job: F) -> Result<()> {
        self.submit_prepared(PreparedJob::new(job)?)
    }

    /// Block for admission without allocating job or queue storage.
    pub fn submit_prepared(&self, job: PreparedJob) -> Result<()> {
        let shared = self.shared();
        let mut context = self
            .shared
            .can_push
            .wait_while(shared.lock()?, |context| {
                let queue = shared.queue(context);
                queue.is_full() && !queue.shutdown
            })
            .map_err(|_| CodecError::WorkerFailed)?;
        let queue = shared.queue(&mut context);
        if queue.shutdown {
            return Err(CodecError::WorkerFailed);
        }
        self.enqueue(queue, job);
        Ok(())
    }

    /// Try to prepare and admit a closure without waiting for capacity.
    /// On Full the caller retains ownership of its job.
    pub fn try_submit<F: FnOnce() + Send + 'static>(&self, job: F) -> Result<Admission<F>> {
        {
            let shared = self.shared();
            let mut context = shared.lock()?;
            if !shared.queue(&mut context).can_admit()? {
                return Ok(Admission::Full(job));
            }
        }
        let buffer = reserve_one()?;
        self.try_admit(job, |job| PreparedJob(box_one(buffer, job)))
    }

    /// Try admission without allocating; a full queue returns the prepared job.
    pub fn try_submit_prepared(&self, job: PreparedJob) -> Result<Admission<PreparedJob>> {
        self.try_admit(job, |job| job)
    }

    fn try_admit<F>(
        &self,
        job: F,
        into_prepared: impl FnOnce(F) -> PreparedJob,
    ) -> Result<Admission<F>> {
        let shared = self.shared();
        let mut context = shared.lock()?;
        let queue = shared.queue(&mut context);
        if !queue.can_admit()? {
            return Ok(Admission::Full(job));
        }
        self.enqueue(queue, into_prepared(job));
        Ok(Admission::Submitted)
    }

    pub fn resize(&self, workers: NonZeroUsize) -> Result<()> {
        self.resize_with(workers, |shared| shared.spawn_worker())
    }

    fn resize_with(
        &self,
        workers: NonZeroUsize,
        mut spawn: impl FnMut(&Shared<'_>) -> Result<JoinHandle<()>>,
    ) -> Result<()> {
        let shared = self.shared();
        let mut context = shared.lock()?;
        let result = self.resize_internal(shared.queue(&mut context), workers, || spawn(&shared));
        self.shared.can_pop.notify_all();
        result
    }

    fn resize_internal(
        &self,
        queue: &mut Queue,
        workers: NonZeroUsize,
        mut spawn: impl FnMut() -> Result<JoinHandle<()>>,
    ) -> Result<()> {
        let workers = workers.get();
        // A failed spawn can leave more allocated slots than started workers.
        let started = queue.threads.buffer.len();
        if workers > started {
            let provider = self.memory.as_deref().unwrap_or(&DefaultMemory);
            let reservation = Reservation::new::<JoinHandle<()>>(self.memory.as_ref(), workers)?;
            let mut threads = Storage {
                buffer: provider.thread_storage(workers)?,
                reservation,
            };
            if !threads.buffer.is_empty() {
                return Err(CodecError::ParameterOutOfBounds);
            }
            if threads.buffer.capacity() < workers {
                return Err(CodecError::AllocationFailed);
            }
            threads.buffer.append(&mut queue.threads.buffer);
            queue.threads = threads;
        }
        for _ in started..workers {
            queue.threads.buffer.push(spawn()?);
        }
        queue.worker_limit = workers;
        Ok(())
    }

    /// Wait for both queued and running jobs, leaving the pool reusable.
    pub fn join(&self) -> Result<()> {
        let shared = self.shared();
        let mut context = self
            .shared
            .can_push
            .wait_while(shared.lock()?, |context| {
                let queue = shared.queue(context);
                !queue.jobs.buffer.is_empty() || queue.busy != 0
            })
            .map_err(|_| CodecError::WorkerFailed)?;
        if shared.queue(&mut context).worker_failed {
            Err(CodecError::WorkerFailed)
        } else {
            Ok(())
        }
    }

    /// Logical pool storage in bytes, excluding job captures, thread internals
    /// and `Arc` bookkeeping. Counts configured queue slots and
    /// started workers, not unused capacity from the storage provider.
    pub fn memory_usage(&self) -> Result<usize> {
        let shared = self.shared();
        let mut context = shared.lock()?;
        let queue = shared.queue(&mut context);
        Ok(size_of::<Self>()
            + size_of::<SharedState>()
            + size_of::<Queue>()
            + queue.capacity.max(1) * size_of::<PreparedJob>()
            + queue.threads.buffer.len() * size_of::<JoinHandle<()>>())
    }
}

impl Drop for JobPool {
    fn drop(&mut self) {
        let shared = self.shared();
        let mut threads = {
            let mut context = self
                .shared
                .context
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            let queue = shared.queue(&mut context);
            queue.shutdown = true;
            self.shared.can_push.notify_all();
            self.shared.can_pop.notify_all();
            let current = thread::current().id();
            // A worker dropping the pool lets the last worker release the
            // shared state rather than waiting on its own job.
            if queue
                .threads
                .buffer
                .iter()
                .any(|handle| handle.thread().id() == current)
            {
                return;
            }
            std::mem::take(&mut queue.threads)
        };
        for handle in threads.buffer.drain(..) {
            let _ = handle.join();
        }
        // Return the buffer to the context so it is recycled after the queue.
        let mut context = self
            .shared
            .context
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        shared.queue(&mut context).threads = threads;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{channel, TryRecvError};
    use std::time::Duration;

    fn workers(count: usize) -> NonZeroUsize {
        NonZeroUsize::new(count).unwrap()
    }

    fn unrelated_pools() -> Vec<JobPool> {
        // Cycle through all shards of the old registry.
        (0..16)
            .map(|_| JobPool::new(workers(1), 0).unwrap())
            .collect()
    }

    #[test]
    fn full_queue_returns_the_owned_job_for_retry_after_join() {
        let pool = JobPool::new(workers(1), 2).unwrap();
        let (release, wait) = channel::<()>();
        let (started, running) = channel();
        let (completed, results) = channel();
        pool.submit(move || {
            started.send(()).unwrap();
            let _ = wait.recv();
        })
        .unwrap();
        running.recv_timeout(Duration::from_secs(5)).unwrap();

        for value in ["first", "second"] {
            let completed = completed.clone();
            assert!(matches!(
                pool.try_submit(move || completed.send(value.to_owned()).unwrap())
                    .unwrap(),
                Admission::Submitted
            ));
        }
        let payload = String::from("retried");
        let Admission::Full(retry) = pool
            .try_submit(move || completed.send(payload).unwrap())
            .unwrap()
        else {
            panic!("a third pending job exceeded the queue capacity");
        };
        assert_eq!(results.try_recv(), Err(TryRecvError::Empty));

        release.send(()).unwrap();
        pool.join().unwrap();
        assert_eq!(results.try_iter().collect::<Vec<_>>(), ["first", "second"]);

        pool.submit(retry).unwrap();
        pool.join().unwrap();
        assert_eq!(results.try_iter().collect::<Vec<_>>(), ["retried"]);
    }

    #[test]
    fn join_reports_a_panicking_job_after_draining_the_queue() {
        let pool = JobPool::new(workers(1), 1).unwrap();
        let (release, wait) = channel::<()>();
        let (started, running) = channel();
        let (ran, finished) = channel();
        pool.submit(move || {
            started.send(()).unwrap();
            if wait.recv().is_ok() {
                panic!("job failed");
            }
        })
        .unwrap();
        running.recv_timeout(Duration::from_secs(5)).unwrap();
        pool.submit(move || ran.send(()).unwrap()).unwrap();

        release.send(()).unwrap();
        assert_eq!(pool.join(), Err(CodecError::WorkerFailed));
        finished.try_recv().unwrap();
    }

    #[test]
    fn zero_capacity_admits_one_pending_job_after_shrink() {
        let pool = JobPool::new(workers(2), 0).unwrap();
        let (started, running) = channel();
        let mut releases = Vec::new();
        for _ in 0..2 {
            let (release, wait) = channel::<()>();
            releases.push(release);
            let started = started.clone();
            pool.submit(move || {
                started.send(()).unwrap();
                let _ = wait.recv();
            })
            .unwrap();
        }
        for _ in 0..2 {
            running.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        assert!(matches!(
            pool.try_submit(|| ()).unwrap(),
            Admission::Full(_)
        ));

        pool.resize(workers(1)).unwrap();
        let (ran, finished) = channel();
        assert!(matches!(
            pool.try_submit(move || ran.send(()).unwrap()).unwrap(),
            Admission::Submitted
        ));
        assert!(matches!(
            pool.try_submit(|| ()).unwrap(),
            Admission::Full(_)
        ));
        assert_eq!(finished.try_recv(), Err(TryRecvError::Empty));

        drop(releases);
        finished.recv_timeout(Duration::from_secs(5)).unwrap();
        pool.join().unwrap();
    }

    #[test]
    fn growing_zero_capacity_pool_does_not_notify_waiting_submitter_even_with_unrelated_work() {
        let pool = Arc::new(JobPool::new(workers(1), 0).unwrap());
        let unrelated = unrelated_pools();
        let deadline = Duration::from_secs(5);
        let (release, wait) = channel::<()>();
        let (started, running) = channel();
        pool.submit(move || {
            started.send(()).unwrap();
            let _ = wait.recv();
        })
        .unwrap();
        running.recv_timeout(deadline).unwrap();

        let (submitting, attempted) = channel();
        let (admitted, submission) = channel();
        let (ran, finished) = channel();
        let submitter_pool = Arc::clone(&pool);
        let submitter = thread::spawn(move || {
            submitting.send(()).unwrap();
            let result = submitter_pool.submit(move || ran.send(()).unwrap());
            admitted.send(result).unwrap();
        });
        attempted.recv_timeout(deadline).unwrap();
        assert_eq!(
            submission.recv_timeout(Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );

        pool.resize(workers(2)).unwrap();
        for other in unrelated {
            other.submit(|| ()).unwrap();
            other.join().unwrap();
        }
        assert_eq!(
            submission.recv_timeout(Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        release.send(()).unwrap();
        submission.recv_timeout(deadline).unwrap().unwrap();
        finished.recv_timeout(deadline).unwrap();
        pool.join().unwrap();
        submitter.join().unwrap();
    }

    #[test]
    fn resize_excludes_only_its_own_queue_admission_and_dequeue() {
        let pool = Arc::new(JobPool::new(workers(1), 2).unwrap());
        let unrelated = unrelated_pools();
        let deadline = Duration::from_secs(5);
        let (release, wait) = channel::<()>();
        let (started, running) = channel();
        pool.submit(move || {
            started.send(()).unwrap();
            let _ = wait.recv();
        })
        .unwrap();
        running.recv_timeout(deadline).unwrap();
        let (ran, finished) = channel();
        pool.submit(move || ran.send(()).unwrap()).unwrap();

        let (resizing, resize_started) = channel();
        let (resume, wait_for_resume) = channel();
        let resizing_pool = Arc::clone(&pool);
        let resizer = thread::spawn(move || {
            resizing_pool.resize_with(workers(2), |shared| {
                resizing.send(()).unwrap();
                wait_for_resume
                    .recv()
                    .map_err(|_| CodecError::WorkerFailed)?;
                shared.spawn_worker()
            })
        });
        resize_started.recv_timeout(deadline).unwrap();

        let (drained, unrelated_drained) = channel();
        let other_workers = thread::spawn(move || {
            for other in unrelated {
                other.submit(|| ()).unwrap();
                other.join().unwrap();
            }
            let _ = drained.send(());
        });
        unrelated_drained.recv_timeout(deadline).unwrap();

        let (submitting, attempted) = channel();
        let (admitted, submission) = channel();
        let submitting_pool = Arc::clone(&pool);
        let submitter = thread::spawn(move || {
            submitting.send(()).unwrap();
            let result = submitting_pool.try_submit_prepared(PreparedJob::new(|| ()).unwrap());
            admitted
                .send(matches!(result, Ok(Admission::Submitted)))
                .unwrap();
        });
        attempted.recv_timeout(deadline).unwrap();
        release.send(()).unwrap();
        let probe = Duration::from_millis(50);
        assert_eq!(
            submission.recv_timeout(probe),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        assert_eq!(finished.try_recv(), Err(TryRecvError::Empty));

        resume.send(()).unwrap();
        resizer.join().unwrap().unwrap();
        assert!(submission.recv_timeout(deadline).unwrap());
        finished.recv_timeout(deadline).unwrap();
        pool.join().unwrap();
        submitter.join().unwrap();
        other_workers.join().unwrap();
    }

    #[derive(Default)]
    struct Budget {
        remaining: AtomicUsize,
        reserved: AtomicUsize,
    }

    impl PoolMemory for Budget {
        fn reserve(&self, bytes: usize) -> Result<()> {
            self.remaining
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .map_err(|_| CodecError::AllocationFailed)?;
            self.reserved.fetch_add(bytes, Ordering::Relaxed);
            Ok(())
        }

        fn release(&self, bytes: usize) {
            self.reserved.fetch_sub(bytes, Ordering::Relaxed);
        }
    }

    #[test]
    fn memory_policy_controls_construction_growth_and_release() {
        let budget = Arc::new(Budget::default());
        budget.remaining.store(2, Ordering::Relaxed);
        assert!(matches!(
            JobPool::new_with_memory(workers(1), 0, budget.clone()),
            Err(CodecError::AllocationFailed)
        ));
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 0);

        budget.remaining.store(3, Ordering::Relaxed);
        let pool = JobPool::new_with_memory(workers(1), 0, budget.clone()).unwrap();
        let initial_size = pool.memory_usage().unwrap();
        let initial_reservation = budget.reserved.load(Ordering::Relaxed);
        assert_eq!(pool.resize(workers(2)), Err(CodecError::AllocationFailed));
        assert_eq!(pool.memory_usage().unwrap(), initial_size);
        pool.submit(|| ()).unwrap();
        pool.join().unwrap();

        budget.remaining.store(1, Ordering::Relaxed);
        pool.resize(workers(2)).unwrap();
        let grown_size = pool.memory_usage().unwrap();
        assert!(grown_size > initial_size);
        assert_eq!(
            budget.reserved.load(Ordering::Relaxed) - initial_reservation,
            grown_size - initial_size
        );
        pool.resize(workers(1)).unwrap();
        assert_eq!(pool.memory_usage().unwrap(), grown_size);
        drop(pool);
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn partial_growth_uses_started_workers_for_retry_and_memory_usage() {
        let budget = Arc::new(Budget::default());
        budget.remaining.store(4, Ordering::Relaxed);
        let pool = JobPool::new_with_memory(workers(1), 0, budget).unwrap();
        let initial_size = pool.memory_usage().unwrap();
        let (release, wait) = channel::<()>();
        let (started, running) = channel();
        pool.submit(move || {
            started.send(()).unwrap();
            let _ = wait.recv();
        })
        .unwrap();
        running.recv_timeout(Duration::from_secs(5)).unwrap();

        let mut spawns = 0;
        assert_eq!(
            pool.resize_with(workers(4), |shared| {
                spawns += 1;
                if spawns == 1 {
                    shared.spawn_worker()
                } else {
                    Err(CodecError::WorkerFailed)
                }
            }),
            Err(CodecError::WorkerFailed)
        );
        assert_eq!(
            pool.memory_usage().unwrap(),
            initial_size + size_of::<JoinHandle<()>>()
        );
        assert_eq!(pool.resize(workers(3)), Err(CodecError::AllocationFailed));
        let Admission::Full(job) = pool
            .try_submit_prepared(PreparedJob::new(|| ()).unwrap())
            .unwrap()
        else {
            panic!("partial growth changed the worker limit");
        };
        pool.resize(workers(2)).unwrap();
        assert!(matches!(
            pool.try_submit_prepared(job).unwrap(),
            Admission::Submitted
        ));
        release.send(()).unwrap();
        pool.join().unwrap();
    }

    struct ReusableMemory {
        context: Mutex<Option<PoolContextStorage>>,
        queue: Mutex<Option<VecDeque<PreparedJob>>>,
        threads: Mutex<Option<Vec<JoinHandle<()>>>>,
        recycled: Mutex<Vec<&'static str>>,
    }

    impl PoolMemory for ReusableMemory {
        fn reserve(&self, _: usize) -> Result<()> {
            Ok(())
        }

        fn release(&self, _: usize) {}

        fn context_storage(&self) -> Result<PoolContextStorage> {
            self.context
                .lock()
                .unwrap()
                .take()
                .ok_or(CodecError::AllocationFailed)
        }

        fn queue_storage(&self, _: usize) -> Result<VecDeque<PreparedJob>> {
            self.queue
                .lock()
                .unwrap()
                .take()
                .ok_or(CodecError::AllocationFailed)
        }

        fn thread_storage(&self, _: usize) -> Result<Vec<JoinHandle<()>>> {
            self.threads
                .lock()
                .unwrap()
                .take()
                .ok_or(CodecError::AllocationFailed)
        }

        fn recycle_context(&self, buffer: PoolContextStorage) {
            *self.context.lock().unwrap() = Some(buffer);
            self.recycled.lock().unwrap().push("context");
        }

        fn recycle_queue(&self, buffer: VecDeque<PreparedJob>) {
            *self.queue.lock().unwrap() = Some(buffer);
            self.recycled.lock().unwrap().push("queue");
        }

        fn recycle_threads(&self, buffer: Vec<JoinHandle<()>>) {
            *self.threads.lock().unwrap() = Some(buffer);
            self.recycled.lock().unwrap().push("threads");
        }
    }

    #[test]
    fn advanced_pool_uses_and_returns_caller_buffers_in_teardown_order() {
        let supplied_queue = VecDeque::with_capacity(8);
        let supplied_capacity = supplied_queue.capacity();
        let memory = Arc::new(ReusableMemory {
            context: Mutex::new(Some(PoolContextStorage::new().unwrap())),
            queue: Mutex::new(Some(supplied_queue)),
            threads: Mutex::new(Some(Vec::with_capacity(4))),
            recycled: Mutex::new(Vec::new()),
        });
        let default_size = JobPool::new(workers(1), 1).unwrap().memory_usage().unwrap();
        for i in 0..2 {
            let pool = JobPool::new_with_memory(workers(1), 1, memory.clone()).unwrap();
            assert_eq!(pool.memory_usage().unwrap(), default_size);
            let shared = pool.shared();
            assert_eq!(
                shared
                    .queue(&mut shared.lock().unwrap())
                    .jobs
                    .buffer
                    .capacity(),
                supplied_capacity
            );
            let (send, receive) = channel();
            pool.submit_prepared(PreparedJob::new(move || send.send(i).unwrap()).unwrap())
                .unwrap();
            pool.join().unwrap();
            assert_eq!(receive.try_recv(), Ok(i));
        }
        assert_eq!(
            *memory.recycled.lock().unwrap(),
            ["queue", "threads", "context", "queue", "threads", "context"]
        );
    }

    #[test]
    fn impossible_storage_sizes_return_allocation_failed() {
        assert!(matches!(
            JobPool::new(workers(1), usize::MAX),
            Err(CodecError::AllocationFailed)
        ));
        let pool = JobPool::new(workers(1), 0).unwrap();
        assert_eq!(
            pool.resize(NonZeroUsize::MAX),
            Err(CodecError::AllocationFailed)
        );
    }

    #[test]
    fn dropping_pool_joins_running_worker_and_drains_queued_jobs_after_shrink() {
        let pool = JobPool::new(workers(2), 2).unwrap();
        let (release, wait) = channel::<()>();
        let (started, running) = channel();
        let (completed, results) = channel();
        let first = completed.clone();
        pool.submit(move || {
            started.send(()).unwrap();
            let _ = wait.recv();
            first.send(0).unwrap();
        })
        .unwrap();
        let deadline = Duration::from_secs(5);
        running.recv_timeout(deadline).unwrap();

        pool.resize(workers(1)).unwrap();
        for id in 1..=2 {
            let completed = completed.clone();
            pool.submit(move || completed.send(id).unwrap()).unwrap();
        }
        drop(completed);

        let (dropping, drop_started) = channel();
        let (dropped, drop_finished) = channel();
        let dropper = thread::spawn(move || {
            dropping.send(()).unwrap();
            drop(pool);
            dropped
                .send(results.try_iter().collect::<Vec<_>>())
                .unwrap();
        });
        drop_started.recv_timeout(deadline).unwrap();
        assert_eq!(
            drop_finished.recv_timeout(Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        release.send(()).unwrap();
        assert_eq!(drop_finished.recv_timeout(deadline).unwrap(), [0, 1, 2]);
        dropper.join().unwrap();
    }

    #[test]
    fn dropping_the_last_pool_reference_from_a_job_drains_the_queue() {
        let pool = Arc::new(JobPool::new(workers(1), 1).unwrap());
        let (release, wait) = channel::<()>();
        let owned_pool = Arc::clone(&pool);
        pool.submit(move || {
            let _ = wait.recv();
            drop(owned_pool);
        })
        .unwrap();
        let (ran, finished) = channel();
        pool.submit(move || ran.send(()).unwrap()).unwrap();
        drop(pool);
        release.send(()).unwrap();
        finished.recv_timeout(Duration::from_secs(5)).unwrap();
    }
}
