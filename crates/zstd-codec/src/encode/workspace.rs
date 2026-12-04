//! Workspace backing and logical layout for encoder storage.

use std::{fmt, mem::size_of_val, sync::Arc};

use zstd_core::common::allocations::{custom_malloc, Allocation};

use crate::{CodecError, Result};

pub(super) const ALIGNMENT_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub(super) enum AllocationPhase {
    #[default]
    Objects,
    AlignedInitOnce,
    Aligned,
    Buffers,
}

pub(super) trait WorkspaceAllocator: Send + Sync {
    fn allocate(&self, size: usize) -> Result<Allocation<'static>>;
    fn release(&self, allocation: Allocation<'static>);
}

#[derive(Clone, Default)]
pub(super) enum AllocationPolicy {
    #[default]
    Standard,
    Custom(Arc<dyn WorkspaceAllocator>),
}

impl fmt::Debug for AllocationPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Standard => "Standard",
            Self::Custom(_) => "Custom",
        })
    }
}

#[derive(Debug)]
struct DynamicStorage {
    allocation: Option<Allocation<'static>>,
    size: usize,
    policy: AllocationPolicy,
}

impl Drop for DynamicStorage {
    fn drop(&mut self) {
        if let AllocationPolicy::Custom(allocator) = &self.policy {
            if let Some(allocation) = self.allocation.take() {
                allocator.release(allocation);
            }
        }
    }
}

#[derive(Debug, Default)]
enum Backing {
    #[default]
    Unallocated,
    Dynamic(DynamicStorage),
    Fixed {
        tables: Box<[u32]>,
        bytes: Box<[u8]>,
    },
}

/// Objects and match tables use front offsets; scratch and byte buffers use
/// back offsets. The cursors track logical byte usage, not addresses.
#[derive(Debug, Default)]
pub(super) struct Workspace {
    backing: Backing,
    pub(super) object_end: usize,
    pub(super) table_end: usize,
    /// End of the table region whose entries are known to be bounded indexes.
    pub(super) table_valid_end: usize,
    pub(super) alloc_start: usize,
    pub(super) init_once_start: usize,
    pub(super) allocation_failed: bool,
    pub(super) oversized_duration: usize,
    pub(super) phase: AllocationPhase,
}

impl Workspace {
    pub(super) fn dynamic(size: usize, policy: AllocationPolicy) -> Result<Self> {
        let allocation = match &policy {
            AllocationPolicy::Standard => custom_malloc(size, None)?,
            AllocationPolicy::Custom(allocator) => allocator.allocate(size)?,
        };
        let allocation_len = allocation.len();
        let storage = DynamicStorage {
            allocation: Some(allocation),
            size,
            policy,
        };
        if allocation_len < size {
            return Err(CodecError::AllocationFailed);
        }
        Ok(Self::with_backing(Backing::Dynamic(storage)))
    }

    /// Takes ownership of preallocated buffers without copying them.
    /// Tables and bytes have independent, non-growable capacities.
    pub(super) fn fixed(tables: Box<[u32]>, bytes: Box<[u8]>) -> Self {
        Self::with_backing(Backing::Fixed { tables, bytes })
    }

    fn with_backing(backing: Backing) -> Self {
        let mut workspace = Self {
            backing,
            ..Self::default()
        };
        let capacity = workspace.capacity();
        workspace.alloc_start = capacity;
        workspace.init_once_start = capacity;
        workspace
    }

    pub(super) fn capacity(&self) -> usize {
        match &self.backing {
            Backing::Unallocated => 0,
            Backing::Dynamic(storage) => storage.size,
            Backing::Fixed { tables, bytes } => size_of_val(tables.as_ref()) + bytes.len(),
        }
    }

    pub(super) fn dynamic_bytes(&mut self) -> Option<&mut [u8]> {
        let Backing::Dynamic(storage) = &mut self.backing else {
            return None;
        };
        storage
            .allocation
            .as_deref_mut()
            .map(|bytes| &mut bytes[..storage.size])
    }

    pub(super) fn fixed_storage(&mut self) -> Option<(&mut [u32], &mut [u8])> {
        match &mut self.backing {
            Backing::Fixed { tables, bytes } => Some((tables, bytes)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct Pool(Mutex<Option<Allocation<'static>>>);

    impl WorkspaceAllocator for Pool {
        fn allocate(&self, _size: usize) -> Result<Allocation<'static>> {
            self.0
                .lock()
                .unwrap()
                .take()
                .ok_or(CodecError::AllocationFailed)
        }

        fn release(&self, allocation: Allocation<'static>) {
            assert!(self.0.lock().unwrap().replace(allocation).is_none());
        }
    }

    #[test]
    fn dynamic_workspace_uses_and_releases_the_custom_storage() {
        let pool = Arc::new(Pool(Mutex::new(Some(Allocation::Owned(vec![7; 4])))));
        let policy = AllocationPolicy::Custom(pool.clone());
        let mut workspace = Workspace::dynamic(3, policy.clone()).unwrap();
        drop(policy);

        assert!(pool.0.lock().unwrap().is_none());
        let bytes = workspace.dynamic_bytes().unwrap();
        assert_eq!(bytes, &[7, 7, 7]);
        bytes[1] = 9;
        drop(workspace);
        assert_eq!(pool.0.lock().unwrap().as_deref(), Some(&[7, 9, 7, 7][..]));
    }

    #[test]
    fn dynamic_workspace_releases_undersized_storage_on_error() {
        let pool = Arc::new(Pool(Mutex::new(Some(Allocation::Owned(vec![7; 2])))));
        let result = Workspace::dynamic(3, AllocationPolicy::Custom(pool.clone()));

        assert_eq!(result.unwrap_err(), CodecError::AllocationFailed);
        assert_eq!(pool.0.lock().unwrap().as_deref(), Some(&[7, 7][..]));
    }

    #[test]
    fn fixed_workspace_exposes_only_the_supplied_typed_buffers() {
        let mut workspace = Workspace::fixed(Box::new([2, 4]), Box::new([6, 8, 10]));

        assert_eq!(workspace.capacity(), 2 * size_of::<u32>() + 3);
        assert_eq!(workspace.alloc_start, workspace.capacity());
        assert!(workspace.dynamic_bytes().is_none());
        let (tables, bytes) = workspace.fixed_storage().unwrap();
        assert_eq!(tables, &[2, 4]);
        assert_eq!(bytes, &[6, 8, 10]);
        tables[1] = 12;
        bytes[2] = 14;
        let (tables, bytes) = workspace.fixed_storage().unwrap();
        assert_eq!(tables, &[2, 12]);
        assert_eq!(bytes, &[6, 8, 14]);
    }
}
