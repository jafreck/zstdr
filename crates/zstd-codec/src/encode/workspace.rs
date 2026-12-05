//! Workspace backing and logical layout for encoder storage.

use std::{
    fmt,
    mem::{self, size_of_val},
    ops::Range,
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
    sync::Arc,
};

use zstd_core::common::allocations::{custom_malloc, Allocation};
use zstd_core::wire::{WORKSPACE_TOO_LARGE_FACTOR, WORKSPACE_TOO_LARGE_MAX_DURATION};

use crate::{CodecError, Result};

pub(super) const ALIGNMENT_BYTES: usize = 64;

fn bytes_to_align(offset: usize, alignment: usize) -> usize {
    debug_assert!(alignment.is_power_of_two());
    offset.wrapping_neg() & (alignment - 1)
}

fn align(size: usize, alignment: usize) -> Result<usize> {
    if !alignment.is_power_of_two() {
        return Err(CodecError::ParameterOutOfBounds);
    }
    Ok(size.wrapping_add(bytes_to_align(size, alignment)))
}

fn reservation_size(size: usize, alignment: usize) -> Result<usize> {
    let rounded = aligned_alloc_size(size, alignment)?;
    if rounded < size {
        return Err(CodecError::AllocationFailed);
    }
    Ok(rounded)
}

pub(super) fn alloc_size(size: usize) -> usize {
    // The safe Rust profile does not reserve sanitizer redzones.
    size
}

pub(super) fn aligned_alloc_size(size: usize, alignment: usize) -> Result<usize> {
    align(size, alignment).map(alloc_size)
}

pub(super) fn aligned64_alloc_size(size: usize) -> Result<usize> {
    aligned_alloc_size(size, ALIGNMENT_BYTES)
}

pub(super) fn slack_space_required() -> usize {
    2 * ALIGNMENT_BYTES
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub(super) enum AllocationPhase {
    #[default]
    Objects,
    AlignedInitOnce,
    Aligned,
    Buffers,
}

#[derive(Clone, Copy, Debug)]
#[cfg(test)]
pub(super) enum ReservationKind {
    Object,
    Table,
    AlignedInitOnce,
    Aligned,
    Buffer,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Reservation {
    workspace_id: usize,
    range: Range<usize>,
}

impl Reservation {
    #[cfg(test)]
    pub(super) fn range(&self) -> Range<usize> {
        self.range.clone()
    }
}

/// A byte view over a reservation, including any portion stored in typed words.
#[cfg(test)]
pub(super) struct ReservationBytes<'a> {
    words: &'a mut [u32],
    word_bytes: Range<usize>,
    bytes: &'a mut [u8],
}

#[cfg(test)]
impl ReservationBytes<'_> {
    pub(super) fn len(&self) -> usize {
        self.word_bytes.len() + self.bytes.len()
    }

    pub(super) fn get(&self, index: usize) -> Option<u8> {
        let word_len = self.word_bytes.len();
        if index < word_len {
            let offset = self.word_bytes.start + index;
            let width = size_of::<u32>();
            Some(self.words[offset / width].to_ne_bytes()[offset % width])
        } else {
            self.bytes.get(index - word_len).copied()
        }
    }

    pub(super) fn set(&mut self, index: usize, value: u8) -> Result<()> {
        let word_len = self.word_bytes.len();
        if index < word_len {
            let offset = self.word_bytes.start + index;
            let width = size_of::<u32>();
            let word = &mut self.words[offset / width];
            let mut bytes = word.to_ne_bytes();
            bytes[offset % width] = value;
            *word = u32::from_ne_bytes(bytes);
        } else {
            let byte = self
                .bytes
                .get_mut(index - word_len)
                .ok_or(CodecError::ParameterOutOfBounds)?;
            *byte = value;
        }
        Ok(())
    }
}

pub(super) trait WorkspaceAllocator: Send + Sync {
    /// Returns storage and its byte origin in the logical workspace layout.
    fn allocate(&self, size: usize) -> Result<(Allocation<'static>, usize)>;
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
/// back offsets. Fixed backing treats the supplied words and bytes as consecutive
/// segments of one logical arena, with the words first.
#[derive(Debug, Default)]
pub(super) struct Workspace {
    backing: Backing,
    id: usize,
    origin: usize,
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
        let (allocation, origin) = match &policy {
            AllocationPolicy::Standard => {
                let allocation = custom_malloc(size, None)?;
                let origin = allocation
                    .first()
                    .map_or(0, |byte| NonNull::from(byte).addr().get());
                (allocation, origin)
            }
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
        Self::with_backing(Backing::Dynamic(storage), origin)
    }

    /// Takes ownership of preallocated buffers without copying them.
    pub(super) fn fixed(tables: Box<[u32]>, bytes: Box<[u8]>, origin: usize) -> Result<Self> {
        Self::with_backing(Backing::Fixed { tables, bytes }, origin)
    }

    fn with_backing(backing: Backing, origin: usize) -> Result<Self> {
        if origin & (size_of::<usize>() - 1) != 0 {
            return Err(CodecError::ParameterOutOfBounds);
        }
        static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
        let id = NEXT_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| CodecError::AllocationFailed)?;
        let mut workspace = Self {
            backing,
            id,
            origin,
            ..Self::default()
        };
        workspace.init_once_start = workspace.initial_alloc_start();
        workspace.clear();
        Ok(workspace)
    }

    pub(super) fn capacity(&self) -> usize {
        match &self.backing {
            Backing::Unallocated => 0,
            Backing::Dynamic(storage) => storage.size,
            Backing::Fixed { tables, bytes } => size_of_val(tables.as_ref()) + bytes.len(),
        }
    }

    fn assert_internal_consistency(&self) {
        debug_assert!(self.object_end <= self.table_end);
        debug_assert!(self.object_end <= self.table_valid_end);
        let front_limit = if self.phase == AllocationPhase::Objects {
            self.capacity()
        } else {
            self.alloc_start
        };
        debug_assert!(self.table_end <= front_limit);
        debug_assert!(self.table_valid_end <= front_limit);
        debug_assert!(self.alloc_start <= self.capacity());
        debug_assert!(self.init_once_start <= self.initial_alloc_start());
    }

    fn initial_alloc_start(&self) -> usize {
        let end = self.capacity();
        let tail = self.origin.wrapping_add(end) & (ALIGNMENT_BYTES - 1);
        end.saturating_sub(tail)
    }

    fn aligned_table_start(&self) -> Result<usize> {
        let padding = bytes_to_align(self.origin.wrapping_add(self.object_end), ALIGNMENT_BYTES);
        self.object_end
            .checked_add(padding)
            .filter(|&start| start <= self.alloc_start)
            .ok_or(CodecError::AllocationFailed)
    }

    fn advance_phase(&mut self, phase: AllocationPhase) -> Result<()> {
        if phase < self.phase {
            return Err(CodecError::WrongStage);
        }
        if phase == self.phase {
            return Ok(());
        }
        if self.phase == AllocationPhase::Objects {
            let aligned_end = self.aligned_table_start()?;
            self.init_once_start = self.initial_alloc_start();
            self.object_end = aligned_end;
            self.table_end = aligned_end;
            self.table_valid_end = aligned_end;
        }
        self.phase = phase;
        self.assert_internal_consistency();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn owns_buffer(&self, reservation: Option<&Reservation>) -> bool {
        reservation.is_some_and(|reservation| {
            reservation.workspace_id == self.id && reservation.range.start < self.capacity()
        })
    }

    fn reservation(&self, range: Range<usize>) -> Reservation {
        Reservation {
            workspace_id: self.id,
            range,
        }
    }

    fn zero_range(&mut self, range: Range<usize>) {
        match &mut self.backing {
            Backing::Dynamic(storage) => {
                storage.allocation.as_deref_mut().expect("dynamic backing")[range].fill(0);
            }
            Backing::Fixed { tables, bytes } => {
                let seam = size_of_val(tables.as_ref());
                let word_end = range.end.min(seam);
                if range.start < word_end {
                    let width = size_of::<u32>();
                    let first_word = range.start / width;
                    for (i, word) in tables[first_word..word_end.div_ceil(width)]
                        .iter_mut()
                        .enumerate()
                    {
                        let offset = (first_word + i) * width;
                        let start = range.start.saturating_sub(offset);
                        let end = (word_end - offset).min(width);
                        if start == 0 && end == width {
                            *word = 0;
                        } else {
                            // An unaligned buffer can invalidate only part of a word.
                            let mut value = word.to_ne_bytes();
                            value[start..end].fill(0);
                            *word = u32::from_ne_bytes(value);
                        }
                    }
                }
                if range.end > seam {
                    bytes[range.start.saturating_sub(seam)..range.end - seam].fill(0);
                }
            }
            Backing::Unallocated => unreachable!("a reservation requires storage"),
        }
    }

    fn reserve_internal_buffer_space(&mut self, bytes: usize) -> Result<Range<usize>> {
        self.assert_internal_consistency();
        let end = self.alloc_start;
        let start = end
            .checked_sub(bytes)
            .filter(|&start| start >= self.table_end);
        let Some(start) = start else {
            self.allocation_failed = true;
            return Err(CodecError::AllocationFailed);
        };
        // Back allocations can invalidate previously clean, now unreserved tables.
        self.table_valid_end = self.table_valid_end.min(start);
        self.alloc_start = start;
        Ok(start..end)
    }

    fn reserve_internal(
        &mut self,
        bytes: usize,
        phase: AllocationPhase,
    ) -> Result<Option<Range<usize>>> {
        self.advance_phase(phase)?;
        if bytes == 0 {
            return Ok(None);
        }
        self.reserve_internal_buffer_space(bytes).map(Some)
    }

    pub(super) fn reserve_buffer(&mut self, bytes: usize) -> Result<Option<Reservation>> {
        let range = self.reserve_internal(alloc_size(bytes), AllocationPhase::Buffers)?;
        Ok(range.map(|range| self.reservation(range)))
    }

    pub(super) fn reserve_aligned_init_once(
        &mut self,
        bytes: usize,
    ) -> Result<Option<Reservation>> {
        let Some(range) = self.reserve_internal(
            aligned64_alloc_size(bytes)?,
            AllocationPhase::AlignedInitOnce,
        )?
        else {
            return Ok(None);
        };
        if range.start < self.init_once_start {
            let end = self.init_once_start.min(range.end);
            self.zero_range(range.start..end);
            self.init_once_start = range.start;
        }
        Ok(Some(self.reservation(range.start..range.start + bytes)))
    }

    pub(super) fn reserve_aligned64(&mut self, bytes: usize) -> Result<Option<Reservation>> {
        let range =
            self.reserve_internal(aligned64_alloc_size(bytes)?, AllocationPhase::Aligned)?;
        Ok(range.map(|range| self.reservation(range.start..range.start + bytes)))
    }

    pub(super) fn reserve_table(&mut self, bytes: usize) -> Result<Reservation> {
        if bytes & (ALIGNMENT_BYTES - 1) != 0 {
            return Err(CodecError::ParameterOutOfBounds);
        }
        if self.phase < AllocationPhase::AlignedInitOnce {
            self.advance_phase(AllocationPhase::AlignedInitOnce)?;
        }
        self.assert_internal_consistency();
        let start = self.table_end;
        let end = start
            .checked_add(bytes)
            .filter(|&end| end <= self.alloc_start);
        let Some(end) = end else {
            self.allocation_failed = true;
            return Err(CodecError::AllocationFailed);
        };
        self.table_end = end;
        Ok(self.reservation(start..end))
    }

    pub(super) fn reserve_object(&mut self, bytes: usize) -> Result<Reservation> {
        self.assert_internal_consistency();
        if self.phase != AllocationPhase::Objects {
            self.allocation_failed = true;
            return Err(CodecError::WrongStage);
        }
        let start = self.object_end;
        let reserved = reservation_size(bytes, size_of::<usize>())
            .inspect_err(|_| self.allocation_failed = true)?;
        let end = start
            .checked_add(reserved)
            .filter(|&end| end <= self.capacity());
        let Some(end) = end else {
            self.allocation_failed = true;
            return Err(CodecError::AllocationFailed);
        };
        self.object_end = end;
        self.table_end = end;
        self.table_valid_end = end;
        Ok(self.reservation(start..start + bytes))
    }

    #[cfg(test)]
    pub(super) fn reserve_object_aligned(
        &mut self,
        bytes: usize,
        alignment: usize,
    ) -> Result<Reservation> {
        if !alignment.is_power_of_two() {
            return Err(CodecError::ParameterOutOfBounds);
        }
        let surplus = alignment.saturating_sub(size_of::<usize>());
        let Some(reserved) = bytes.checked_add(surplus) else {
            self.allocation_failed = true;
            return Err(CodecError::AllocationFailed);
        };
        let start = self.reserve_object(reserved)?.range.start;
        let aligned_start = start + bytes_to_align(self.origin.wrapping_add(start), alignment);
        Ok(self.reservation(aligned_start..aligned_start + bytes))
    }

    pub(super) fn mark_tables_dirty(&mut self) {
        self.assert_internal_consistency();
        self.table_valid_end = self.object_end;
    }

    pub(super) fn mark_tables_clean(&mut self) {
        self.assert_internal_consistency();
        self.table_valid_end = self.table_valid_end.max(self.table_end);
    }

    pub(super) fn clean_tables(&mut self) {
        self.assert_internal_consistency();
        let start = self.table_valid_end;
        let end = self.table_end;
        if start < end {
            self.zero_range(start..end);
        }
        self.mark_tables_clean();
    }

    pub(super) fn clear_tables(&mut self) {
        self.table_end = self.object_end;
        self.assert_internal_consistency();
    }

    pub(super) fn clear(&mut self) {
        self.clear_tables();
        self.alloc_start = self.initial_alloc_start();
        self.allocation_failed = false;
        self.phase = self.phase.min(AllocationPhase::AlignedInitOnce);
        self.assert_internal_consistency();
    }

    pub(super) fn used(&self) -> usize {
        self.table_end + (self.capacity() - self.alloc_start)
    }

    pub(super) fn free(&mut self) {
        drop(self.take());
    }

    pub(super) fn take(&mut self) -> Self {
        mem::take(self)
    }

    pub(super) fn reserve_failed(&self) -> bool {
        self.allocation_failed
    }

    pub(super) fn estimated_space_within_bounds(&self, estimate: usize) -> bool {
        let used = self.used();
        estimate
            .checked_sub(slack_space_required())
            .is_some_and(|minimum| (minimum..=estimate).contains(&used))
    }

    pub(super) fn available_space(&self) -> usize {
        // Objects may extend into the alignment tail; only accounting wraps.
        self.alloc_start.wrapping_sub(self.table_end)
    }

    #[cfg(test)]
    pub(super) fn check_available(&self, additional: usize, kind: ReservationKind) -> bool {
        let object_end = if matches!(kind, ReservationKind::Object) {
            return self.phase == AllocationPhase::Objects
                && reservation_size(additional, size_of::<usize>())
                    .is_ok_and(|bytes| bytes <= self.capacity() - self.object_end);
        } else if self.phase == AllocationPhase::Objects {
            let Ok(start) = self.aligned_table_start() else {
                return false;
            };
            start
        } else {
            self.object_end
        };
        let available = self.alloc_start - self.table_end.max(object_end);
        let phase = match kind {
            ReservationKind::Object => unreachable!("object reservations were checked above"),
            ReservationKind::Table => {
                return additional & (ALIGNMENT_BYTES - 1) == 0 && additional <= available;
            }
            ReservationKind::AlignedInitOnce => AllocationPhase::AlignedInitOnce,
            ReservationKind::Aligned => AllocationPhase::Aligned,
            ReservationKind::Buffer => AllocationPhase::Buffers,
        };
        let bytes = if matches!(kind, ReservationKind::Buffer) {
            Ok(alloc_size(additional))
        } else {
            reservation_size(additional, ALIGNMENT_BYTES)
        };
        self.phase <= phase && bytes.is_ok_and(|bytes| bytes <= available)
    }

    pub(super) fn check_too_large(&self, additional: usize) -> bool {
        self.available_space() >= additional.wrapping_mul(WORKSPACE_TOO_LARGE_FACTOR)
    }

    pub(super) fn check_wasteful(&self, additional: usize) -> bool {
        self.check_too_large(additional)
            && self.oversized_duration > WORKSPACE_TOO_LARGE_MAX_DURATION
    }

    pub(super) fn bump_oversized_duration(&mut self, additional: usize) {
        self.oversized_duration = if self.check_too_large(additional) {
            self.oversized_duration.saturating_add(1)
        } else {
            0
        };
    }

    /// Borrows the reservation in place. Callers must discard reservations
    /// invalidated by `clear` or `clear_tables`.
    #[cfg(test)]
    pub(super) fn reservation_bytes_mut(
        &mut self,
        reservation: &Reservation,
    ) -> Result<ReservationBytes<'_>> {
        let range = reservation.range();
        if reservation.workspace_id != self.id
            || range.start > range.end
            || range.end > self.capacity()
        {
            return Err(CodecError::ParameterOutOfBounds);
        }

        match &mut self.backing {
            Backing::Dynamic(storage) => Ok(ReservationBytes {
                words: &mut [],
                word_bytes: 0..0,
                bytes: &mut storage.allocation.as_deref_mut().expect("dynamic backing")[range],
            }),
            Backing::Fixed { tables, bytes } => {
                let seam = size_of_val(tables.as_ref());
                let word_bytes = range.start.min(seam)..range.end.min(seam);
                let byte_range = range.start.saturating_sub(seam)..range.end.saturating_sub(seam);
                Ok(ReservationBytes {
                    words: tables,
                    word_bytes,
                    bytes: &mut bytes[byte_range],
                })
            }
            Backing::Unallocated => Err(CodecError::MissingInitialization),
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

    struct Pool(Mutex<Option<Allocation<'static>>>, usize);

    impl WorkspaceAllocator for Pool {
        fn allocate(&self, _size: usize) -> Result<(Allocation<'static>, usize)> {
            self.0
                .lock()
                .unwrap()
                .take()
                .map(|allocation| (allocation, self.1))
                .ok_or(CodecError::AllocationFailed)
        }

        fn release(&self, allocation: Allocation<'static>) {
            assert!(self.0.lock().unwrap().replace(allocation).is_none());
        }
    }

    fn workspace_at_origin_zero(size: usize) -> Workspace {
        let pool = Arc::new(Pool(Mutex::new(Some(Allocation::Owned(vec![0; size]))), 0));
        Workspace::dynamic(size, AllocationPolicy::Custom(pool)).unwrap()
    }

    #[test]
    fn standard_workspace_accounts_for_the_backing_address() {
        let mut ws = Workspace::dynamic(128, AllocationPolicy::Standard).unwrap();
        let address = NonNull::from(&ws.dynamic_bytes().unwrap()[0]).addr().get();
        assert_eq!(ws.origin, address);
        let tail = address % ALIGNMENT_BYTES;
        let front = (ALIGNMENT_BYTES - tail) % ALIGNMENT_BYTES;
        assert_eq!((ws.used(), ws.available_space()), (tail, 128 - tail));
        assert_eq!(ws.reserve_table(0).unwrap().range(), front..front);
        assert_eq!(
            (ws.used(), ws.available_space()),
            (front + tail, 128 - front - tail)
        );
    }

    #[test]
    fn dynamic_workspace_uses_and_releases_the_custom_storage() {
        let pool = Arc::new(Pool(Mutex::new(Some(Allocation::Owned(vec![7; 4]))), 0));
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
        let pool = Arc::new(Pool(Mutex::new(Some(Allocation::Owned(vec![7; 2]))), 0));
        let result = Workspace::dynamic(3, AllocationPolicy::Custom(pool.clone()));

        assert_eq!(result.unwrap_err(), CodecError::AllocationFailed);
        assert_eq!(pool.0.lock().unwrap().as_deref(), Some(&[7, 7][..]));
    }

    #[test]
    fn fixed_workspace_exposes_only_the_supplied_typed_buffers() {
        let mut workspace = Workspace::fixed(Box::new([2, 4]), Box::new([6, 8, 10]), 0).unwrap();

        assert_eq!(workspace.capacity(), 2 * size_of::<u32>() + 3);
        assert_eq!(workspace.alloc_start, 0);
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

    #[test]
    fn clear_reuses_objects_and_init_once_storage() {
        let pool = Arc::new(Pool(Mutex::new(Some(Allocation::Owned(vec![7; 261]))), 0));
        let mut ws = Workspace::dynamic(261, AllocationPolicy::Custom(pool.clone())).unwrap();

        assert_eq!(ws.reserve_object(8).unwrap().range(), 0..8);
        assert_eq!(ws.reserve_object_aligned(8, 32).unwrap().range(), 32..40);
        assert_eq!(
            ws.reserve_aligned_init_once(7).unwrap().unwrap().range(),
            192..199
        );
        let bytes = ws.dynamic_bytes().unwrap();
        assert_eq!(bytes[192..256], [0; 64]);
        bytes[192] = 9;
        assert_eq!(ws.reserve_aligned64(0).unwrap(), None);
        assert_eq!(ws.reserve_aligned_init_once(7), Err(CodecError::WrongStage));
        assert_eq!(ws.reserve_buffer(1).unwrap().unwrap().range(), 191..192);
        assert_eq!(ws.reserve_buffer(129), Err(CodecError::AllocationFailed));
        assert!(ws.reserve_failed());
        assert_eq!((ws.used(), ws.available_space()), (134, 127));

        ws.clear();
        assert!(!ws.reserve_failed());
        assert_eq!(
            ws.reserve_aligned_init_once(65).unwrap().unwrap().range(),
            128..193
        );
        let bytes = ws.dynamic_bytes().unwrap();
        assert_eq!(bytes[..8], [7; 8]);
        assert_eq!(bytes[128..192], [0; 64]);
        assert_eq!(bytes[192], 9);
        assert_eq!(bytes[256..], [7; 5]);

        let mut moved = ws.take();
        assert!(pool.0.lock().unwrap().is_none());
        moved.free();
        assert_eq!(moved.capacity(), 0);
        assert_eq!(pool.0.lock().unwrap().as_deref().unwrap()[192], 9);
    }

    #[test]
    fn alignment_charges_both_ends_of_a_non_aligned_origin() {
        let pool = Arc::new(Pool(Mutex::new(Some(Allocation::Owned(vec![7; 128]))), 8));
        let mut ws = Workspace::dynamic(128, AllocationPolicy::Custom(pool)).unwrap();
        assert_eq!((ws.used(), ws.available_space()), (8, 120));
        assert_eq!(ws.reserve_aligned_init_once(0).unwrap(), None);
        assert_eq!((ws.used(), ws.available_space()), (64, 64));
        assert!(ws.check_available(64, ReservationKind::AlignedInitOnce));
        assert!(!ws.check_available(65, ReservationKind::AlignedInitOnce));
        let buffer = ws.reserve_aligned_init_once(64).unwrap().unwrap();
        assert_eq!(buffer.range(), 56..120);
        let bytes = ws.dynamic_bytes().unwrap();
        assert_eq!(bytes[buffer.range()], [0; 64]);
        assert_eq!(bytes[120..], [7; 8]);

        ws.clear();
        assert_eq!((ws.used(), ws.available_space()), (64, 64));
        assert_eq!(ws.reserve_table(64).unwrap().range(), 56..120);
        assert_eq!((ws.used(), ws.available_space()), (128, 0));
    }

    #[test]
    fn object_reservations_can_use_the_tail_but_tables_cannot() {
        let mut ws = Workspace::fixed(Box::new([0; 16]), Box::new([0; 8]), 0).unwrap();
        assert!(ws.check_available(72, ReservationKind::Object));
        assert_eq!(ws.reserve_object(72).unwrap().range(), 0..72);
        assert_eq!((ws.used(), ws.available_space()), (80, usize::MAX - 7));
        assert!(ws.check_too_large(1));
        assert!(!ws.check_available(0, ReservationKind::Table));
        assert_eq!(ws.reserve_table(0), Err(CodecError::AllocationFailed));
        assert_eq!(ws.phase, AllocationPhase::Objects);
        ws.clear();
        assert_eq!(ws.used(), 80);
    }

    #[test]
    fn ownership_survives_moves_but_rejects_foreign_and_absent_reservations() {
        let mut ws = Workspace::dynamic(64, AllocationPolicy::Standard).unwrap();
        let mut other = Workspace::dynamic(64, AllocationPolicy::Standard).unwrap();
        let object = ws.reserve_object(8).unwrap();
        let foreign = other.reserve_object(8).unwrap();
        assert_eq!(object.range(), foreign.range());
        assert!(!ws.owns_buffer(Some(&foreign)));
        assert!(matches!(
            ws.reservation_bytes_mut(&foreign),
            Err(CodecError::ParameterOutOfBounds)
        ));
        assert!(!ws.owns_buffer(None));
        assert!(ws.owns_buffer(Some(&object)));
        let mut moved = ws.take();
        assert!(!ws.owns_buffer(Some(&object)));
        assert!(moved.owns_buffer(Some(&object)));
        moved
            .reservation_bytes_mut(&object)
            .unwrap()
            .set(7, 42)
            .unwrap();
        assert_eq!(moved.dynamic_bytes().unwrap()[7], 42);
        moved.free();
        assert!(!moved.owns_buffer(Some(&object)));
    }

    #[test]
    fn clean_tables_keeps_only_the_prefix_not_overwritten_by_buffers() {
        let mut ws = workspace_at_origin_zero(256);
        let table = ws.reserve_table(192).unwrap().range();
        ws.dynamic_bytes().unwrap()[table].fill(7);
        ws.mark_tables_clean();

        ws.clear_tables();
        assert_eq!(ws.reserve_buffer(95).unwrap().unwrap().range(), 161..256);
        ws.dynamic_bytes().unwrap()[161..].fill(9);
        ws.clear();
        let table = ws.reserve_table(192).unwrap().range();
        ws.clean_tables();
        let bytes = &ws.dynamic_bytes().unwrap()[table.clone()];
        assert_eq!(bytes[..161], [7; 161]);
        assert_eq!(bytes[161..], [0; 31]);

        ws.mark_tables_dirty();
        ws.clean_tables();
        assert_eq!(ws.dynamic_bytes().unwrap()[table], [0; 192]);
    }

    #[test]
    fn fixed_tables_and_buffers_share_free_space() {
        let mut ws = Workspace::fixed(Box::new([7; 16]), Box::new([9; 192]), 0).unwrap();
        assert_eq!(ws.reserve_object(8).unwrap().range(), 0..8);
        assert!(ws.check_available(128, ReservationKind::Table));
        assert_eq!(ws.reserve_table(128).unwrap().range(), 64..192);
        ws.clean_tables();
        assert_eq!(
            ws.reserve_aligned_init_once(1).unwrap().unwrap().range(),
            192..193
        );
        assert!(!ws.check_available(1, ReservationKind::Buffer));
        assert_eq!(ws.reserve_buffer(1), Err(CodecError::AllocationFailed));
        let (words, bytes) = ws.fixed_storage().unwrap();
        assert_eq!(words, &[7; 16]);
        assert_eq!(bytes, &[0; 192]);

        let mut ws = Workspace::fixed(Box::new([7; 32]), Box::new([9; 64]), 0).unwrap();
        assert!(ws.check_available(65, ReservationKind::Buffer));
        assert_eq!(ws.reserve_buffer(65).unwrap().unwrap().range(), 127..192);
        assert!(!ws.check_available(128, ReservationKind::Table));
        assert!(ws.check_available(64, ReservationKind::Table));
        assert_eq!(ws.reserve_table(64).unwrap().range(), 0..64);
        assert_eq!(ws.available_space(), 63);
    }

    #[test]
    fn reservation_byte_view_reads_and_writes_across_fixed_segments() {
        let word = u32::from_ne_bytes([7; 4]);
        let mut ws = Workspace::fixed(Box::new([word; 32]), Box::new([9; 64]), 0).unwrap();
        let buffer = ws.reserve_buffer(65).unwrap().unwrap();
        assert_eq!(buffer.range(), 127..192);
        {
            let mut view = ws.reservation_bytes_mut(&buffer).unwrap();
            assert_eq!(view.len(), 65);
            assert_eq!(view.get(0), Some(7));
            assert_eq!(view.get(1), Some(9));
            for (index, value) in (0u8..65).enumerate() {
                view.set(index, value).unwrap();
                assert_eq!(view.get(index), Some(value));
            }
            assert_eq!(view.get(65), None);
            assert_eq!(view.set(65, 0), Err(CodecError::ParameterOutOfBounds));
        }
        let (words, bytes) = ws.fixed_storage().unwrap();
        assert_eq!(words[..31], [word; 31]);
        assert_eq!(words[31].to_ne_bytes(), [7, 7, 7, 0]);
        assert!(bytes.iter().copied().eq(1..=64));
    }

    #[test]
    fn fixed_reuse_cleans_only_invalidated_bytes_across_storage_segments() {
        let word = u32::from_ne_bytes([7; 4]);
        let mut ws = Workspace::fixed(Box::new([word; 32]), Box::new([9; 64]), 0).unwrap();
        ws.reserve_table(128).unwrap();
        ws.mark_tables_clean();
        ws.clear_tables();
        assert_eq!(ws.reserve_buffer(65).unwrap().unwrap().range(), 127..192);
        assert_eq!(ws.table_valid_end, 127);
        ws.clear();
        ws.reserve_table(128).unwrap();
        ws.clean_tables();
        let (words, bytes) = ws.fixed_storage().unwrap();
        assert_eq!(words[..31], [word; 31]);
        assert_eq!(words[31].to_ne_bytes(), [7, 7, 7, 0]);
        assert_eq!(bytes, &[9; 64]);

        ws.clear();
        assert_eq!(
            ws.reserve_aligned_init_once(65).unwrap().unwrap().range(),
            64..129
        );
        let (words, bytes) = ws.fixed_storage().unwrap();
        assert_eq!(words[..16], [word; 16]);
        assert_eq!(words[16..], [0; 16]);
        assert_eq!(bytes, &[0; 64]);
    }

    #[test]
    fn wrapped_aligned_sizes_advance_the_phase_without_reserving_space() {
        let mut ws = workspace_at_origin_zero(128);
        assert_eq!(aligned64_alloc_size(usize::MAX).unwrap(), 0);
        assert!(ws.check_available(0, ReservationKind::AlignedInitOnce));
        assert!(!ws.check_available(usize::MAX, ReservationKind::AlignedInitOnce));
        assert_eq!(ws.reserve_aligned_init_once(usize::MAX).unwrap(), None);
        assert_eq!(ws.phase, AllocationPhase::AlignedInitOnce);
        assert!(!ws.check_available(usize::MAX, ReservationKind::Aligned));
        assert_eq!(ws.reserve_aligned64(usize::MAX).unwrap(), None);
        assert_eq!(ws.phase, AllocationPhase::Aligned);
        assert!(!ws.reserve_failed());
        assert_eq!(ws.available_space(), 128);
    }

    #[test]
    fn failed_back_reservation_leaves_the_exact_fit_available() {
        let mut ws = workspace_at_origin_zero(192);
        assert_eq!(ws.reserve_object(1).unwrap().range(), 0..1);
        assert_eq!(ws.reserve_table(64).unwrap().range(), 64..128);
        assert_eq!(ws.reserve_buffer(65), Err(CodecError::AllocationFailed));
        assert_eq!(ws.available_space(), 64);
        assert_eq!(ws.reserve_aligned64(1), Err(CodecError::WrongStage));
        assert_eq!(ws.reserve_buffer(64).unwrap().unwrap().range(), 128..192);
        assert_eq!(ws.available_space(), 0);
    }

    #[test]
    fn workspace_estimates_and_resize_thresholds_include_alignment_and_duration() {
        let mut ws = workspace_at_origin_zero(8 * ALIGNMENT_BYTES);
        assert_eq!(aligned64_alloc_size(0).unwrap(), 0);
        assert_eq!(aligned64_alloc_size(65).unwrap(), 128);
        assert_eq!(ws.reserve_table(128).unwrap().range(), 0..128);
        assert!(!ws.estimated_space_within_bounds(127));
        assert!(ws.estimated_space_within_bounds(128));
        assert!(ws.estimated_space_within_bounds(256));
        assert!(!ws.estimated_space_within_bounds(257));

        for _ in 0..WORKSPACE_TOO_LARGE_MAX_DURATION {
            ws.bump_oversized_duration(128);
        }
        assert!(!ws.check_wasteful(128));
        ws.bump_oversized_duration(128);
        assert!(ws.check_wasteful(128));
        ws.bump_oversized_duration(129);
        assert!(!ws.check_wasteful(128));
        ws.bump_oversized_duration(usize::MAX / WORKSPACE_TOO_LARGE_FACTOR + 1);
        assert_eq!(ws.oversized_duration, 1);
    }
}
