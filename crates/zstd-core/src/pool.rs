//! Bounded worker admission; result ordering belongs to the caller.

use crate::Result;
use std::num::NonZeroUsize;

// These standard primitives are the internal threading layer for the pool.
// Construction uses `new`, and ownership replaces the C debug allocation
// and explicit destroy calls. Dropping the mutex guard unlocks it.
#[allow(unused_imports)] // The pool implementation is migrated separately.
mod threading {
    pub(super) use std::sync::{Condvar, Mutex};
    pub(super) use std::thread::{Builder as ThreadBuilder, JoinHandle};
}

#[must_use = "a full queue returns the unsubmitted job"]
pub enum Admission<F> {
    Submitted,
    Full(F),
}

/// Shared by reference or `Arc`. Dropping the pool wakes and joins its workers.
pub struct JobPool {
    _private: (),
}

impl JobPool {
    /// A zero-capacity queue hands jobs directly to idle workers.
    pub fn new(_workers: NonZeroUsize, _queue_capacity: usize) -> Result<Self> {
        todo!()
    }

    /// Block for admission, not for job completion.
    pub fn submit<F: FnOnce() + Send + 'static>(&self, _job: F) -> Result<()> {
        todo!()
    }

    /// Never wait for capacity; on Full the caller retains ownership of its job.
    pub fn try_submit<F: FnOnce() + Send + 'static>(&self, _job: F) -> Result<Admission<F>> {
        todo!()
    }

    pub fn resize(&self, _workers: NonZeroUsize) -> Result<()> {
        todo!()
    }

    /// Wait for both queued and running jobs, leaving the pool reusable.
    pub fn join(&self) -> Result<()> {
        todo!()
    }
}
