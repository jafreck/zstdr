//! Bounded worker admission; result ordering belongs to the caller.

use crate::{CodecError, Result};
use std::alloc::Layout;
use std::collections::VecDeque;
use std::mem::size_of;
use std::num::NonZeroUsize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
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

type Job = Box<dyn RunJob>;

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

/// Controls reservations for the pool context, queue slots and thread handles.
/// The pool owns the typed storage and releases each successful reservation on
/// replacement, teardown or construction failure. Hooks must not reenter the pool.
pub trait PoolMemory: Send + Sync {
    fn reserve(&self, bytes: usize) -> Result<()>;
    fn release(&self, bytes: usize);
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

struct Queue {
    jobs: VecDeque<Job>,
    capacity: usize,
    busy: usize,
    worker_limit: usize,
    shutdown: bool,
    worker_failed: bool,
    owners: usize,
    _queue_memory: Option<Reservation>,
    _context_memory: Option<Reservation>,
}

impl Queue {
    fn is_full(&self) -> bool {
        if self.capacity == 0 {
            // After a shrink, existing workers can be over the new limit.
            self.busy == self.worker_limit || !self.jobs.is_empty()
        } else {
            self.jobs.len() == self.capacity
        }
    }
}

type Slots = Vec<Option<Box<[Queue; 1]>>>;

struct Registry {
    slots: Mutex<Slots>,
    can_push: Condvar,
    can_pop: Condvar,
}

impl Registry {
    const fn new() -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
            can_push: Condvar::new(),
            can_pop: Condvar::new(),
        }
    }
}

// Stable `Arc` cannot allocate fallibly. Workers share a slot in a sharded
// registry instead; the pool and each worker hold a lease on the slot.
static REGISTRIES: [Registry; 16] = [const { Registry::new() }; 16];
static NEXT_REGISTRY: AtomicUsize = AtomicUsize::new(0);

struct Shared {
    registry: &'static Registry,
    slot: usize,
}

impl Shared {
    fn new(queue: Box<[Queue; 1]>) -> Result<Self> {
        let index = NEXT_REGISTRY.fetch_add(1, Ordering::Relaxed) % REGISTRIES.len();
        let registry = &REGISTRIES[index];
        let mut slots = registry
            .slots
            .lock()
            .map_err(|_| CodecError::WorkerFailed)?;
        let slot = if let Some(slot) = slots.iter().position(Option::is_none) {
            slots[slot] = Some(queue);
            slot
        } else {
            slots.try_reserve(1)?;
            let slot = slots.len();
            slots.push(Some(queue));
            slot
        };
        Ok(Self { registry, slot })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Slots>> {
        self.registry
            .slots
            .lock()
            .map_err(|_| CodecError::WorkerFailed)
    }

    fn queue<'a>(&self, slots: &'a mut Slots) -> &'a mut Queue {
        &mut slots[self.slot].as_mut().expect("registered queue")[0]
    }

    fn worker_lease(&self) -> Result<Self> {
        let mut slots = self.lock()?;
        self.queue(&mut slots).owners += 1;
        Ok(Self {
            registry: self.registry,
            slot: self.slot,
        })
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
                            && (queue.jobs.is_empty() || queue.busy >= queue.worker_limit)
                    })
                    .expect("pool queue poisoned");
                let queue = self.queue(&mut slots);
                // Shutdown stops idle workers, but admitted jobs must still drain.
                if queue.busy >= queue.worker_limit {
                    return;
                }
                let Some(job) = queue.jobs.pop_front() else {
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

impl Drop for Shared {
    fn drop(&mut self) {
        let mut slots = self
            .registry
            .slots
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let queue = self.queue(&mut slots);
        queue.owners -= 1;
        if queue.owners == 0 {
            let queue = slots[self.slot].take();
            while slots.last().is_some_and(Option::is_none) {
                slots.pop();
            }
            if slots.is_empty() {
                *slots = Vec::new();
            }
            // Job destructors and memory hooks must run outside the registry lock.
            drop(slots);
            drop(queue);
        }
    }
}

#[derive(Default)]
struct Threads {
    handles: Vec<JoinHandle<()>>,
    memory: Option<Reservation>,
}

/// Shared by reference or `Arc`. Dropping the pool wakes and joins its workers.
pub struct JobPool {
    shared: Shared,
    threads: Mutex<Threads>,
    memory: Option<Arc<dyn PoolMemory>>,
}

impl JobPool {
    /// A zero-capacity queue normally hands jobs directly to idle workers.
    pub fn new(workers: NonZeroUsize, queue_capacity: usize) -> Result<Self> {
        Self::create(workers, queue_capacity, None)
    }

    /// Create a pool with caller-controlled storage reservations.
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
        let context_memory = Reservation::new::<Queue>(memory.as_ref(), 1)?;
        let context = reserve_one()?;
        let slots = queue_capacity.max(1);
        let queue_memory = Reservation::new::<Job>(memory.as_ref(), slots)?;
        let mut jobs = VecDeque::new();
        jobs.try_reserve_exact(slots)?;
        let queue = box_one(
            context,
            Queue {
                jobs,
                capacity: queue_capacity,
                busy: 0,
                worker_limit: workers.get(),
                shutdown: false,
                worker_failed: false,
                owners: 1,
                _queue_memory: queue_memory,
                _context_memory: context_memory,
            },
        );
        let pool = Self {
            shared: Shared::new(queue)?,
            threads: Mutex::new(Threads::default()),
            memory,
        };
        pool.resize(workers)?;
        Ok(pool)
    }

    /// Block for admission, not for job completion.
    pub fn submit<F: FnOnce() + Send + 'static>(&self, job: F) -> Result<()> {
        let shared = &self.shared;
        let mut slots = shared
            .registry
            .can_push
            .wait_while(shared.lock()?, |slots| {
                let queue = shared.queue(slots);
                queue.is_full() && !queue.shutdown
            })
            .map_err(|_| CodecError::WorkerFailed)?;
        let queue = shared.queue(&mut slots);
        if queue.shutdown {
            return Err(CodecError::WorkerFailed);
        }
        queue.jobs.push_back(box_one(reserve_one()?, job));
        shared.registry.can_pop.notify_all();
        Ok(())
    }

    /// Never wait for capacity; on Full the caller retains ownership of its job.
    pub fn try_submit<F: FnOnce() + Send + 'static>(&self, job: F) -> Result<Admission<F>> {
        let shared = &self.shared;
        let mut slots = shared.lock()?;
        let queue = shared.queue(&mut slots);
        if queue.shutdown {
            return Err(CodecError::WorkerFailed);
        }
        if queue.is_full() {
            return Ok(Admission::Full(job));
        }
        queue.jobs.push_back(box_one(reserve_one()?, job));
        shared.registry.can_pop.notify_all();
        Ok(Admission::Submitted)
    }

    pub fn resize(&self, workers: NonZeroUsize) -> Result<()> {
        let mut threads = self.threads.lock().map_err(|_| CodecError::WorkerFailed)?;
        let workers = workers.get();
        if workers > threads.handles.capacity() {
            let memory = Reservation::new::<JoinHandle<()>>(self.memory.as_ref(), workers)?;
            let mut handles = Vec::new();
            handles.try_reserve_exact(workers)?;
            handles.append(&mut threads.handles);
            threads.handles = handles;
            threads.memory = memory;
        }
        for _ in threads.handles.len()..workers {
            let shared = self.shared.worker_lease()?;
            let handle = ThreadBuilder::new()
                .spawn(move || shared.run_worker())
                .map_err(|_| CodecError::WorkerFailed)?;
            threads.handles.push(handle);
        }
        let shared = &self.shared;
        let mut slots = shared.lock()?;
        shared.queue(&mut slots).worker_limit = workers;
        shared.registry.can_pop.notify_all();
        shared.registry.can_push.notify_all();
        Ok(())
    }

    /// Wait for both queued and running jobs, leaving the pool reusable.
    pub fn join(&self) -> Result<()> {
        let shared = &self.shared;
        let mut slots = shared
            .registry
            .can_push
            .wait_while(shared.lock()?, |slots| {
                let queue = shared.queue(slots);
                !queue.jobs.is_empty() || queue.busy != 0
            })
            .map_err(|_| CodecError::WorkerFailed)?;
        if shared.queue(&mut slots).worker_failed {
            Err(CodecError::WorkerFailed)
        } else {
            Ok(())
        }
    }

    /// Retained pool storage in bytes, excluding job captures, thread internals
    /// and shared registry bookkeeping.
    pub fn memory_usage(&self) -> Result<usize> {
        let threads = self.threads.lock().map_err(|_| CodecError::WorkerFailed)?;
        let mut slots = self.shared.lock()?;
        let queue = self.shared.queue(&mut slots);
        Ok(size_of::<Self>()
            + size_of::<Queue>()
            + queue.jobs.capacity() * size_of::<Job>()
            + threads.handles.capacity() * size_of::<JoinHandle<()>>())
    }
}

impl Drop for JobPool {
    fn drop(&mut self) {
        let shared = &self.shared;
        {
            let mut slots = shared
                .registry
                .slots
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            shared.queue(&mut slots).shutdown = true;
        }
        shared.registry.can_push.notify_all();
        shared.registry.can_pop.notify_all();

        let threads = self
            .threads
            .get_mut()
            .unwrap_or_else(|err| err.into_inner());
        let current = thread::current().id();
        // A worker dropping the last Arc must not wait for its own job to finish.
        if threads
            .handles
            .iter()
            .any(|handle| handle.thread().id() == current)
        {
            return;
        }
        for handle in threads.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, TryRecvError};
    use std::time::Duration;

    fn workers(count: usize) -> NonZeroUsize {
        NonZeroUsize::new(count).unwrap()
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
            dropped.send(results.try_iter().collect::<Vec<_>>()).unwrap();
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
