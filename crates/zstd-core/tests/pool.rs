#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use zstd_core::pool::{Admission, JobPool, PoolMemory, PreparedJob};
use zstd_core::{CodecError, Result};

const DEADLINE: Duration = Duration::from_secs(5);

#[test]
fn prepared_job_retries_when_a_queue_slot_opens_before_the_next_job_finishes() {
    let pool = Arc::new(JobPool::new(NonZeroUsize::MIN, 1).unwrap());
    let (release_first, wait_first) = channel::<()>();
    let (first_started, first_running) = channel();
    pool.submit(move || {
        first_started.send(()).unwrap();
        let _ = wait_first.recv();
    })
    .unwrap();
    first_running.recv_timeout(DEADLINE).unwrap();

    let (release_second, wait_second) = channel::<()>();
    let (second_started, second_running) = channel();
    pool.submit(move || {
        second_started.send(()).unwrap();
        let _ = wait_second.recv();
    })
    .unwrap();

    let (ran, finished) = channel();
    let payload = String::from("retained job");
    let job = PreparedJob::new(move || ran.send(payload).unwrap()).unwrap();
    let Admission::Full(retry) = pool.try_submit_prepared(job).unwrap() else {
        panic!("one queued job must fill the pool");
    };

    let (retrying, attempt) = channel();
    let (admitted, admission) = channel();
    let submitter_pool = Arc::clone(&pool);
    let submitter = thread::spawn(move || {
        retrying.send(()).unwrap();
        let _ = admitted.send(submitter_pool.submit_prepared(retry));
    });
    attempt.recv_timeout(DEADLINE).unwrap();
    assert_eq!(
        admission.recv_timeout(Duration::from_millis(50)),
        Err(RecvTimeoutError::Timeout)
    );

    release_first.send(()).unwrap();
    second_running.recv_timeout(DEADLINE).unwrap();
    admission.recv_timeout(DEADLINE).unwrap().unwrap();
    assert_eq!(finished.try_recv(), Err(TryRecvError::Empty));

    release_second.send(()).unwrap();
    pool.join().unwrap();
    assert_eq!(finished.try_recv().unwrap(), "retained job");
    submitter.join().unwrap();
}

struct InvalidQueueStorage {
    prefilled: bool,
    reserved: AtomicUsize,
}

impl PoolMemory for InvalidQueueStorage {
    fn reserve(&self, bytes: usize) -> Result<()> {
        self.reserved.fetch_add(bytes, Ordering::Relaxed);
        Ok(())
    }

    fn release(&self, bytes: usize) {
        self.reserved.fetch_sub(bytes, Ordering::Relaxed);
    }

    fn queue_storage(&self, slots: usize) -> Result<VecDeque<PreparedJob>> {
        if self.prefilled {
            let mut queue = VecDeque::with_capacity(slots);
            queue.push_back(PreparedJob::new(|| ())?);
            Ok(queue)
        } else {
            Ok(VecDeque::new())
        }
    }
}

#[test]
fn invalid_custom_queue_storage_releases_construction_reservations() {
    for (prefilled, expected) in [
        (false, CodecError::AllocationFailed),
        (true, CodecError::ParameterOutOfBounds),
    ] {
        let memory = Arc::new(InvalidQueueStorage {
            prefilled,
            reserved: AtomicUsize::new(0),
        });
        assert_eq!(
            JobPool::new_with_memory(NonZeroUsize::MIN, 1, memory.clone()).err(),
            Some(expected)
        );
        assert_eq!(memory.reserved.load(Ordering::Relaxed), 0);
    }
}
