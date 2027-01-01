//! Minimal audited pointer and SIMD hot-path kernels for `zstdr`.
//!
//! This leaf crate has zero dependencies and quarantines all `unsafe` code in
//! the workspace so that `zstdr` and `zstdr-cli` can unconditionally enforce
//! `#![forbid(unsafe_code)]`.

const PRIME4_BYTES: u32 = 2_654_435_761;
const PRIME5_BYTES: u64 = 889_523_592_379;
const PRIME6_BYTES: u64 = 227_718_039_650_203;
const PRIME7_BYTES: u64 = 58_295_818_150_454_627;
const PRIME8_BYTES: u64 = 0xCF1B_BCDC_B7A5_6463;

const HASH_READ_SIZE: usize = 8;
const SEARCH_STRENGTH: u32 = 8;
const REPCODE1_TO_OFFBASE: u32 = 1;
const REPEAT_OFFSET_COUNT: u32 = 3;

#[inline(always)]
const fn offset_to_offbase(offset: u32) -> u32 {
    offset.wrapping_add(REPEAT_OFFSET_COUNT)
}

#[inline(always)]
fn top_bits(win: u64, bits: u32) -> u64 {
    debug_assert!(bits < 64);
    (win >> 1) >> (63 - bits)
}

#[inline(always)]
unsafe fn read_u32_le(ptr: *const u8) -> u32 {
    u32::from_le(ptr.cast::<u32>().read_unaligned())
}

#[inline(always)]
unsafe fn read_u64_le(ptr: *const u8) -> u64 {
    u64::from_le(ptr.cast::<u64>().read_unaligned())
}

#[inline(always)]
const fn hash_u64<const MLS: u32>(v: u64, bits: u32) -> usize {
    match MLS {
        5 => (((v << 24).wrapping_mul(PRIME5_BYTES)) >> (64 - bits)) as usize,
        6 => (((v << 16).wrapping_mul(PRIME6_BYTES)) >> (64 - bits)) as usize,
        7 => (((v << 8).wrapping_mul(PRIME7_BYTES)) >> (64 - bits)) as usize,
        8 => ((v.wrapping_mul(PRIME8_BYTES)) >> (64 - bits)) as usize,
        _ => (((v as u32).wrapping_mul(PRIME4_BYTES)) >> (32 - bits)) as usize,
    }
}

#[inline(always)]
unsafe fn hash_ptr<const MLS: u32>(ptr: *const u8, bits: u32) -> usize {
    debug_assert!((1..=32).contains(&bits));
    match MLS {
        5 => (((read_u64_le(ptr) << 24).wrapping_mul(PRIME5_BYTES)) >> (64 - bits)) as usize,
        6 => (((read_u64_le(ptr) << 16).wrapping_mul(PRIME6_BYTES)) >> (64 - bits)) as usize,
        7 => (((read_u64_le(ptr) << 8).wrapping_mul(PRIME7_BYTES)) >> (64 - bits)) as usize,
        8 => ((read_u64_le(ptr).wrapping_mul(PRIME8_BYTES)) >> (64 - bits)) as usize,
        _ => ((read_u32_le(ptr).wrapping_mul(PRIME4_BYTES)) >> (32 - bits)) as usize,
    }
}

#[inline(always)]
unsafe fn count_2segments_ptr(
    mut p_in: *const u8,
    p_match: *const u8,
    p_in_limit: *const u8,
    p_dict_end: *const u8,
    p_prefix_start: *const u8,
) -> usize {
    let v_end = p_in
        .add((p_in_limit.offset_from(p_in) as usize).min(p_dict_end.offset_from(p_match) as usize));
    let m1 = count_ptr(p_in, p_match, v_end);
    p_in = p_in.add(m1);
    if p_in == v_end && p_in < p_in_limit {
        m1 + count_ptr(p_in, p_prefix_start, p_in_limit)
    } else {
        m1
    }
}

#[inline(always)]
unsafe fn count_ptr(mut p_in: *const u8, mut p_match: *const u8, p_in_limit: *const u8) -> usize {
    let start = p_in;
    while p_in_limit.offset_from(p_in) >= 8 {
        let diff = read_u64_le(p_in) ^ read_u64_le(p_match);
        if diff != 0 {
            return (p_in.offset_from(start) as usize) + (diff.trailing_zeros() as usize >> 3);
        }
        p_in = p_in.add(8);
        p_match = p_match.add(8);
    }
    if p_in_limit.offset_from(p_in) >= 4 && read_u32_le(p_in) == read_u32_le(p_match) {
        p_in = p_in.add(4);
        p_match = p_match.add(4);
    }
    while p_in < p_in_limit && *p_in == *p_match {
        p_in = p_in.add(1);
        p_match = p_match.add(1);
    }
    p_in.offset_from(start) as usize
}

/// Checks 4 bytes at `probe`, and if equal returns the full common prefix length
/// of `input` and `candidate`.
#[inline(always)]
pub fn probe_and_count_match(input: &[u8], candidate: &[u8], probe: usize) -> usize {
    if probe + 4 > input.len() || probe + 4 > candidate.len() {
        return 0;
    }
    // SAFETY: `probe + 4` is checked against both slice lengths above; `count_ptr`
    // stops strictly at `in_ptr.add(min(input.len(), candidate.len()))`.
    unsafe {
        let in_ptr = input.as_ptr();
        let cand_ptr = candidate.as_ptr();
        if read_u32_le(in_ptr.add(probe)) == read_u32_le(cand_ptr.add(probe)) {
            let len = input.len().min(candidate.len());
            return count_ptr(in_ptr, cand_ptr, in_ptr.add(len));
        }
    }
    0
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn simd_eq16(chunk: &[u8], tag: u8) -> u16 {
    use std::arch::aarch64::*;
    debug_assert!(chunk.len() >= 16);
    // SAFETY: caller guarantees `chunk.len() >= 16`; NEON is mandatory on aarch64.
    unsafe {
        const BIT_MASK: [u8; 16] = [
            0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20,
            0x40, 0x80,
        ];
        let v_tags = vld1q_u8(chunk.as_ptr());
        let v_cmp = vceqq_u8(v_tags, vdupq_n_u8(tag));
        let v_bits = vandq_u8(v_cmp, vld1q_u8(BIT_MASK.as_ptr()));
        let lo = vaddv_u8(vget_low_u8(v_bits));
        let hi = vaddv_u8(vget_high_u8(v_bits));
        u16::from(lo) | (u16::from(hi) << 8)
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn simd_eq16(chunk: &[u8], tag: u8) -> u16 {
    use std::arch::x86_64::*;
    debug_assert!(chunk.len() >= 16);
    // SAFETY: caller guarantees `chunk.len() >= 16`; SSE2 is mandatory on x86_64.
    unsafe {
        let v_tags = _mm_loadu_si128(chunk.as_ptr().cast::<__m128i>());
        let v_cmp = _mm_cmpeq_epi8(v_tags, _mm_set1_epi8(tag as i8));
        _mm_movemask_epi8(v_cmp) as u16
    }
}

/// Computes the rotated row-hash match mask using NEON (`aarch64`) or SSE2 (`x86_64`).
/// Returns `None` on unsupported targets or non-power-of-two row sizes outside `{16, 32, 64}`.
#[inline(always)]
pub fn row_match_mask_simd(tags: &[u8], tag: u8, head: usize) -> Option<u64> {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    match tags.len() {
        16 => Some(u64::from(simd_eq16(tags, tag).rotate_right(head as u32))),
        32 => {
            let m0 = u32::from(simd_eq16(&tags[0..16], tag));
            let m1 = u32::from(simd_eq16(&tags[16..32], tag)) << 16;
            Some(u64::from((m0 | m1).rotate_right(head as u32)))
        }
        64 => {
            let m0 = u64::from(simd_eq16(&tags[0..16], tag));
            let m1 = u64::from(simd_eq16(&tags[16..32], tag)) << 16;
            let m2 = u64::from(simd_eq16(&tags[32..48], tag)) << 32;
            let m3 = u64::from(simd_eq16(&tags[48..64], tag)) << 48;
            Some((m0 | m1 | m2 | m3).rotate_right(head as u32))
        }
        _ => None,
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = (tags, tag, head);
        None
    }
}

/// Pre-baked FSE sequence table entry (8 bytes, 8-byte aligned for single-instruction loads).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct SeqFseEntry {
    pub base: u32,
    pub next_state: u16,
    pub nb_add_bits: u8,
    pub nb_bits: u8,
}

/// Pre-validated FSE sequence decode table.
///
/// Guarantees:
/// - `entries.len()` is a power of two in `1..=512` (when non-empty).
/// - Every entry satisfies `nb_bits <= max_nb_bits <= 9`, `nb_add_bits <= max_nb_add_bits <= 31`,
///   and `usize::from(next_state) + (1usize << nb_bits) <= entries.len()`.
#[derive(Clone, Debug, Default)]
pub struct SeqFseTable {
    entries: Vec<SeqFseEntry>,
    max_nb_bits: u8,
    max_nb_add_bits: u8,
}

impl SeqFseTable {
    #[inline(always)]
    pub fn entries(&self) -> &[SeqFseEntry] {
        &self.entries
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Rebuilds and validates the table in place, reusing existing capacity.
    ///
    /// Returns `Ok(true)` if the table is valid and populated, `Ok(false)` if any
    /// entry violates table bounds or bit-width limits (clearing the table).
    pub fn rebuild<E>(
        &mut self,
        len: usize,
        max_nb_bits: u8,
        max_nb_add_bits: u8,
        fill: impl FnOnce(&mut [SeqFseEntry]) -> Result<usize, E>,
    ) -> Result<bool, E> {
        self.entries.clear();
        self.max_nb_bits = 0;
        self.max_nb_add_bits = 0;
        if len == 0
            || !len.is_power_of_two()
            || len > 512
            || max_nb_bits > 9
            || max_nb_add_bits > 31
        {
            return Ok(false);
        }
        self.entries.resize(len, SeqFseEntry::default());
        let filled = match fill(&mut self.entries) {
            Ok(n) => n,
            Err(e) => {
                self.entries.clear();
                return Err(e);
            }
        };
        if filled != len {
            self.entries.clear();
            return Ok(false);
        }
        for e in &self.entries {
            if e.nb_bits > max_nb_bits
                || e.nb_add_bits > max_nb_add_bits
                || usize::from(e.next_state) + (1usize << e.nb_bits) > len
            {
                self.entries.clear();
                return Ok(false);
            }
        }
        self.max_nb_bits = max_nb_bits;
        self.max_nb_add_bits = max_nb_add_bits;
        Ok(true)
    }
}

/// Mutable cursor state shared between `zstd-codec` and [`run_fast_sequences`].
#[derive(Clone, Copy, Debug)]
pub struct SeqExecState {
    pub ptr: usize,
    pub container: u64,
    pub bits_consumed: u32,
    pub ll_state: usize,
    pub of_state: usize,
    pub ml_state: usize,
    pub repeat_offsets: [u32; 3],
    pub position: usize,
    pub lit_pos: usize,
    pub idx: usize,
}

/// Stop reason for [`run_fast_sequences`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeqExecOutcome {
    /// Reached `last_idx` or fewer than 16 unread bitstream bytes remain.
    Done,
    /// Decoded sequence requires cross-boundary (external dict/prefix) or final-16B handling.
    Fallback {
        lit_len: usize,
        match_len: usize,
        offset: usize,
    },
    /// Decoded sequence would exceed `dst.len()`.
    DestinationTooSmall,
    /// Decoded sequence would exceed `lit_limit`.
    CorruptionDetected,
}

/// Decodes and executes sequences in the fast interior region (`ptr >= 16`,
/// `match_end + 16 <= dst.len()`, intra-`dst` offset) using unchecked pointer
/// loads, pre-validated FSE tables, and 16-byte wildcopies.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_fast_sequences(
    state: &mut SeqExecState,
    src_payload: &[u8],
    ll_table: &SeqFseTable,
    of_table: &SeqFseTable,
    ml_table: &SeqFseTable,
    literals: &[u8],
    lit_limit: usize,
    dst: &mut [u8],
    last_idx: usize,
) -> SeqExecOutcome {
    run_fast_sequences_with_prefix(
        state,
        src_payload,
        ll_table,
        of_table,
        ml_table,
        literals,
        lit_limit,
        &[],
        dst,
        last_idx,
    )
}

#[inline(always)]
unsafe fn wildcopy_lit16(lit_ptr: *const u8, op: *mut u8, lit_len: usize, o_lit_end: *mut u8) {
    std::ptr::copy_nonoverlapping(lit_ptr, op, 16);
    if lit_len > 16 {
        let mut src = lit_ptr.add(16);
        let mut dst_p = op.add(16);
        loop {
            let w0 = src.cast::<u64>().read_unaligned();
            let w1 = src.add(8).cast::<u64>().read_unaligned();
            dst_p.cast::<u64>().write_unaligned(w0);
            dst_p.add(8).cast::<u64>().write_unaligned(w1);
            src = src.add(16);
            dst_p = dst_p.add(16);
            if dst_p >= o_lit_end {
                break;
            }
        }
    }
}

/// Decodes and executes sequences in the fast interior region (`ptr >= 16`,
/// `match_end + 16 <= dst.len()`), handling both intra-`dst` matches and
/// matches wholly contained inside `prefix` without exiting to the slow path.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn run_fast_sequences_with_prefix(
    state: &mut SeqExecState,
    src_payload: &[u8],
    ll_table: &SeqFseTable,
    of_table: &SeqFseTable,
    ml_table: &SeqFseTable,
    literals: &[u8],
    lit_limit: usize,
    prefix: &[u8],
    dst: &mut [u8],
    last_idx: usize,
) -> SeqExecOutcome {
    if state.ptr < 16
        || state.bits_consumed > 64
        || src_payload.len() < 8
        || state.ptr > src_payload.len() - 8
        || literals.len() < 16
        || lit_limit > literals.len() - 16
        || state.lit_pos > lit_limit
        || dst.len() < 16
        || state.position > dst.len()
        || ll_table.is_empty()
        || of_table.is_empty()
        || ml_table.is_empty()
        || ll_table.max_nb_bits > 9
        || ml_table.max_nb_bits > 9
        || of_table.max_nb_bits > 8
        || ll_table.max_nb_add_bits > 16
        || ml_table.max_nb_add_bits > 16
        || of_table.max_nb_add_bits > 31
        || state.ll_state >= ll_table.len()
        || state.of_state >= of_table.len()
        || state.ml_state >= ml_table.len()
    {
        return SeqExecOutcome::Done;
    }

    let ll_ptr = ll_table.entries.as_ptr();
    let of_ptr = of_table.entries.as_ptr();
    let ml_ptr = ml_table.entries.as_ptr();
    let src_base = src_payload.as_ptr();
    let lit_base = literals.as_ptr();
    let prefix_len = prefix.len();
    let dst_len = dst.len();
    let dst_base = dst.as_mut_ptr();

    let mut bits_consumed = state.bits_consumed;
    let mut ll_state = state.ll_state;
    let mut of_state = state.of_state;
    let mut ml_state = state.ml_state;
    let [mut r0, mut r1, mut r2] = state.repeat_offsets;
    let mut remaining = last_idx.saturating_sub(state.idx);

    let mut outcome = SeqExecOutcome::Done;

    // SAFETY:
    // - Entry checks guarantee `16 <= state.ptr <= src_payload.len() - 8`, `state.bits_consumed <= 64`,
    //   `state.lit_pos <= lit_limit <= literals.len() - 16`, `dst_len >= 16`, `state.position <= dst_len`,
    //   and all initial FSE states are strictly `< table.len()`.
    // - `SeqFseTable::rebuild` enforces `next_state + (1 << nb_bits) <= len`, `ll/ml nb_bits <= 9`,
    //   `of nb_bits <= 8`, `ll/ml nb_add_bits <= 16`, and `of nb_add_bits <= 31`, so by induction
    //   all FSE table lookups stay strictly in bounds without masking and at most 8 + 6 = 14 bytes
    //   are consumed from `src_ptr` per iteration while `src_ptr >= src_limit` (`src_base + 16`).
    // - `lit_len <= lit_end - lit_ptr` and `literals.len() >= lit_limit + 16` guarantee every
    //   16-byte literal read at `lit_ptr` (and `lit_ptr + 16*k` while `< lit_ptr + lit_len`) is
    //   strictly within `literals`.
    // - `o_match_end <= dst_wild_end` (`dst_base + dst_len - 16`) guarantees at least 16 bytes of
    //   wildcopy slack at `o_lit_end` and `o_match_end`.
    // - For intra-`dst` matches (`1 <= offset <= in_dst_pos`), every 16-byte/8-byte wildcopy stays
    //   strictly within `dst`, and overlap doubling uses non-negative `NET_ADD` offsets.
    // - For prefix matches (`prefix_dist = offset - in_dst_pos <= prefix_len` and `match_len <= prefix_dist`),
    //   `match_ptr = prefix_end - prefix_dist` is in `prefix`, `match_ptr + match_len <= prefix_end`,
    //   the `<= 16` arm requires `prefix_dist >= 16` (so `match_ptr + 16 <= prefix_end`), the `17..=64`
    //   arm loops `s <= s_end - 16` (so `s` never steps past `s_end <= prefix_end`), and the fallback
    //   arm copies exact `match_len` bytes.
    unsafe {
        let src_limit = src_base.add(16);
        let mut src_ptr = src_base.add(state.ptr);
        let mut lit_ptr = lit_base.add(state.lit_pos);
        let lit_end = lit_base.add(lit_limit);
        let prefix_end = prefix.as_ptr().add(prefix_len);
        let mut op = dst_base.add(state.position);
        let dst_wild_end = dst_base.add(dst_len - 16);

        while remaining != 0 && src_ptr >= src_limit {
            let ll_e = *ll_ptr.add(ll_state);
            let of_e = *of_ptr.add(of_state);
            let ml_e = *ml_ptr.add(ml_state);

            let step = (bits_consumed >> 3) as usize;
            src_ptr = src_ptr.sub(step);
            bits_consumed &= 7;
            let mut win = read_u64_le(src_ptr) << bits_consumed;

            let of_add = u32::from(of_e.nb_add_bits);
            let ml_add = u32::from(ml_e.nb_add_bits);
            let ll_add = u32::from(ll_e.nb_add_bits);
            let total_add = of_add + ml_add + ll_add;

            let offset = if of_add > 1 {
                let ov = of_e.base.wrapping_add((win >> (64 - of_add)) as u32);
                win <<= of_add;
                r2 = r1;
                r1 = r0;
                r0 = ov;
                ov as usize
            } else {
                let ll0 = usize::from(ll_e.base == 0);
                if of_add == 0 {
                    let o = if ll0 == 0 {
                        r0
                    } else {
                        std::mem::swap(&mut r0, &mut r1);
                        r0
                    };
                    o as usize
                } else {
                    let bit = (win >> 63) as u32;
                    win <<= 1;
                    let index = (of_e.base.wrapping_add(bit) as usize).saturating_add(ll0);
                    let o = match index {
                        0 => r0,
                        1 => {
                            std::mem::swap(&mut r0, &mut r1);
                            r0
                        }
                        2 => {
                            let t = r2;
                            r2 = r1;
                            r1 = r0;
                            r0 = t;
                            t
                        }
                        _ => {
                            let t = r0.saturating_sub(1);
                            r2 = r1;
                            r1 = r0;
                            r0 = t;
                            t
                        }
                    };
                    o as usize
                }
            };

            let ml_extra = top_bits(win, ml_add) as usize;
            win <<= ml_add;
            let mut consumed = of_add + ml_add;
            if total_add > 31 {
                bits_consumed += consumed;
                let s2 = (bits_consumed >> 3) as usize;
                src_ptr = src_ptr.sub(s2);
                bits_consumed &= 7;
                win = read_u64_le(src_ptr) << bits_consumed;
                consumed = 0;
            }
            let ll_extra = top_bits(win, ll_add) as usize;
            win <<= ll_add;

            let ll_nb = u32::from(ll_e.nb_bits);
            let ml_nb = u32::from(ml_e.nb_bits);
            let of_nb = u32::from(of_e.nb_bits);
            ll_state = usize::from(ll_e.next_state) + top_bits(win, ll_nb) as usize;
            win <<= ll_nb;
            ml_state = usize::from(ml_e.next_state) + top_bits(win, ml_nb) as usize;
            win <<= ml_nb;
            of_state = usize::from(of_e.next_state) + top_bits(win, of_nb) as usize;
            bits_consumed += consumed + ll_add + ll_nb + ml_nb + of_nb;

            let lit_len = (ll_e.base as usize).saturating_add(ll_extra);
            let match_len = (ml_e.base as usize).saturating_add(ml_extra);

            let rem_lit = lit_end.offset_from(lit_ptr) as usize;
            let rem_wild = dst_wild_end.offset_from(op);

            if rem_wild >= 0
                && lit_len <= rem_lit
                && lit_len <= rem_wild as usize
                && match_len <= rem_wild as usize - lit_len
            {
                let o_lit_end = op.add(lit_len);
                let o_match_end = o_lit_end.add(match_len);
                let in_dst_pos = o_lit_end.offset_from(dst_base) as usize;
                if offset != 0 && offset <= in_dst_pos {
                    wildcopy_lit16(lit_ptr, op, lit_len, o_lit_end);
                    lit_ptr = lit_ptr.add(lit_len);

                    let mut match_ptr = o_lit_end.sub(offset);
                    if offset >= 16 {
                        std::ptr::copy_nonoverlapping(match_ptr, o_lit_end, 16);
                        if match_len > 16 {
                            let mut src = match_ptr.add(16);
                            let mut dst_p = o_lit_end.add(16);
                            while dst_p < o_match_end {
                                std::ptr::copy_nonoverlapping(src, dst_p, 16);
                                src = src.add(16);
                                dst_p = dst_p.add(16);
                            }
                        }
                    } else {
                        let mut dst_p = o_lit_end;
                        if offset < 8 {
                            // C zstd dec32 / combined net advance: spreads offset < 8 to >= 8
                            // while keeping `match_ptr >= dst_base` (no negative pointer offset).
                            const DEC32: [usize; 8] = [0, 1, 2, 1, 4, 4, 4, 4];
                            const NET_ADD: [usize; 8] = [0, 1, 2, 2, 4, 3, 2, 1];
                            *dst_p = *match_ptr;
                            *dst_p.add(1) = *match_ptr.add(1);
                            *dst_p.add(2) = *match_ptr.add(2);
                            *dst_p.add(3) = *match_ptr.add(3);
                            std::ptr::copy_nonoverlapping(
                                match_ptr.add(DEC32[offset]),
                                dst_p.add(4),
                                4,
                            );
                            match_ptr = match_ptr.add(NET_ADD[offset]);
                        } else {
                            std::ptr::copy_nonoverlapping(match_ptr, dst_p, 8);
                            match_ptr = match_ptr.add(8);
                        }
                        dst_p = dst_p.add(8);
                        while dst_p < o_match_end {
                            std::ptr::copy_nonoverlapping(match_ptr, dst_p, 8);
                            match_ptr = match_ptr.add(8);
                            dst_p = dst_p.add(8);
                        }
                    }
                    op = o_match_end;
                    remaining -= 1;
                    continue;
                } else if offset > in_dst_pos {
                    let prefix_dist = offset - in_dst_pos;
                    if prefix_dist <= prefix_len && match_len <= prefix_dist {
                        wildcopy_lit16(lit_ptr, op, lit_len, o_lit_end);
                        lit_ptr = lit_ptr.add(lit_len);

                        let match_ptr = prefix_end.sub(prefix_dist);
                        if match_len <= 16 && prefix_dist >= 16 {
                            std::ptr::copy_nonoverlapping(match_ptr, o_lit_end, 16);
                        } else if match_len <= 64 && prefix_dist >= 16 {
                            let mut s = match_ptr;
                            let mut d = o_lit_end;
                            let s_end = match_ptr.add(match_len);
                            let s_lim = s_end.sub(16);
                            while s <= s_lim {
                                std::ptr::copy_nonoverlapping(s, d, 16);
                                s = s.add(16);
                                d = d.add(16);
                            }
                            if s < s_end {
                                std::ptr::copy_nonoverlapping(s_lim, o_match_end.sub(16), 16);
                            }
                        } else {
                            std::ptr::copy_nonoverlapping(match_ptr, o_lit_end, match_len);
                        }
                        op = o_match_end;
                        remaining -= 1;
                        continue;
                    }
                }
            }

            let rem_dst = dst_base.add(dst_len).offset_from(op) as usize;
            outcome = if lit_len > rem_dst || match_len > rem_dst - lit_len {
                SeqExecOutcome::DestinationTooSmall
            } else if lit_len > rem_lit {
                SeqExecOutcome::CorruptionDetected
            } else {
                SeqExecOutcome::Fallback {
                    lit_len,
                    match_len,
                    offset,
                }
            };
            break;
        }

        state.ptr = src_ptr.offset_from(src_base) as usize;
        state.container = read_u64_le(src_ptr);
        state.position = op.offset_from(dst_base) as usize;
        state.lit_pos = lit_ptr.offset_from(lit_base) as usize;
    }

    state.bits_consumed = bits_consumed;
    state.ll_state = ll_state;
    state.of_state = of_state;
    state.ml_state = ml_state;
    state.repeat_offsets = [r0, r1, r2];
    state.idx = last_idx.saturating_sub(remaining);
    outcome
}

const MAX_BLOCK_SIZE: usize = 128 * 1024;
const MIN_MATCH: usize = 3;

/// 8-byte raw sequence matching `zstd-codec`'s `SequenceDef` layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RawSeq {
    pub offset_base: u32,
    pub literal_length: u16,
    pub match_length_base: u16,
}

/// Optional 17-bit length override for a block's single long literal or match.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RawLongLength {
    #[default]
    None,
    Literal(usize),
    Match(usize),
}

#[inline(always)]
unsafe fn wildcopy_lit8(mut dst: *mut u8, mut src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    dst.cast::<u64>()
        .write_unaligned(src.cast::<u64>().read_unaligned());
    if len > 8 {
        let end = dst.add(len);
        dst = dst.add(8);
        src = src.add(8);
        loop {
            dst.cast::<u64>()
                .write_unaligned(src.cast::<u64>().read_unaligned());
            dst = dst.add(8);
            src = src.add(8);
            if dst >= end {
                break;
            }
        }
    }
}

/// Unchecked pointer-based single-hash (`Strategy::Fast`) no-dictionary block match finder.
///
/// Writes emitted sequences directly into `sequences` and literals directly into `literals`
/// (which must have spare capacity for the worst-case block plus 16 bytes of literal wildcopy
/// slack). Returns `(trailing_literals, long_length)`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn compress_block_fast_no_dict<const MLS: u32>(
    prefix: &[u8],
    origin: usize,
    block_start: usize,
    block_end: usize,
    low: usize,
    skip_first: bool,
    stride: usize,
    hlog: u32,
    hash_table: &mut [u32],
    offsets: &mut [u32; 2],
    sequences: &mut Vec<RawSeq>,
    literals: &mut Vec<u8>,
) -> (usize, RawLongLength) {
    let block_len = block_end - block_start;
    assert!(origin <= low && low <= block_start && block_start <= block_end);
    assert!(block_end - origin <= prefix.len());
    assert!(block_len <= MAX_BLOCK_SIZE);
    assert!((1..=32).contains(&hlog) && hash_table.len() >= (1usize << hlog));
    let seq_start = sequences.len();
    let lit_start = literals.len();
    assert!(sequences.capacity() - seq_start >= block_len / 4);
    assert!(literals.capacity() - lit_start >= block_len + 16);

    let step_increment = 1usize << (SEARCH_STRENGTH - 1);
    let base = prefix.as_ptr();
    let table_ptr = hash_table.as_mut_ptr();
    let mut long_length = RawLongLength::None;

    // SAFETY:
    // - `origin <= low <= block_start <= block_end <= origin + prefix.len()`, so `low_ptr`,
    //   `anchor_ptr`, `limit_ptr`, and `end_ptr` all lie within `prefix`.
    // - Every hash/match probe satisfies `ip0_ptr < ip2_ptr < ip3_ptr < limit_ptr = end_ptr - 8`,
    //   so 4- and 8-byte reads at `ip0_ptr`, `ip1_ptr`, `ip2_ptr`, `m_ptr`, and literal wildcopies
    //   at `anchor_ptr..start_ptr` (where `start_ptr < end_ptr - 8`) stay strictly within `prefix`.
    // - `hash_table.len() >= 1 << hlog` and `hash_ptr` shifts into `0..1<<hlog`.
    // - Each sequence consumes >= 4 input bytes, so at most `block_len / 4` sequences and
    //   `block_len` literal bytes (+ up to 7 bytes wildcopy slack, < 16) are written into the
    //   pre-reserved spare capacity of `sequences` and `literals`.
    let trailing = unsafe {
        let end_ptr = base.add(block_end - origin);
        let limit_ptr = base.add((block_end - origin).saturating_sub(HASH_READ_SIZE));
        let low_ptr = base.add(low - origin);
        let mut anchor_ptr = base.add(block_start - origin);
        let mut ip0_ptr = anchor_ptr.add(usize::from(skip_first));

        let seq_base = sequences.as_mut_ptr();
        let mut seq_ptr = seq_base.add(seq_start);
        let lit_base = literals.as_mut_ptr();
        let mut lit_ptr = lit_base.add(lit_start);

        let origin_u32 = origin as u32;
        let low_u32 = low as u32;

        'search: loop {
            let mut step = stride;
            let mut next_step_ptr = ip0_ptr.add(step_increment);
            let mut ip1_ptr = ip0_ptr.add(1);
            let mut ip2_ptr = ip0_ptr.add(step);
            let mut ip3_ptr = ip2_ptr.add(1);
            if ip3_ptr >= limit_ptr {
                break;
            }
            let mut hash0 = hash_ptr::<MLS>(ip0_ptr, hlog);
            let mut hash1 = hash_ptr::<MLS>(ip1_ptr, hlog);
            let mut index = *table_ptr.add(hash0);

            let (start_ptr, length, offbase) = loop {
                let rep0 = offsets[0] as usize;
                let ip0_idx = origin_u32.wrapping_add(ip0_ptr.offset_from(base) as u32);
                *table_ptr.add(hash0) = ip0_idx;
                if rep0 != 0 && (ip2_ptr.offset_from(base) as usize) >= rep0 {
                    let prev_ptr = ip2_ptr.sub(rep0);
                    if read_u32_le(ip2_ptr) == read_u32_le(prev_ptr) {
                        *table_ptr.add(hash1) =
                            origin_u32.wrapping_add(ip1_ptr.offset_from(base) as u32);
                        let back =
                            usize::from(prev_ptr > base && *ip2_ptr.sub(1) == *prev_ptr.sub(1));
                        let len = 4 + count_ptr(ip2_ptr.add(4), prev_ptr.add(4), end_ptr) + back;
                        break (ip2_ptr.sub(back), len, REPCODE1_TO_OFFBASE);
                    }
                }

                if index >= low_u32 && index < ip0_idx {
                    let m_ptr = base.add(index.wrapping_sub(origin_u32) as usize);
                    if read_u32_le(ip0_ptr) == read_u32_le(m_ptr) {
                        *table_ptr.add(hash1) =
                            origin_u32.wrapping_add(ip1_ptr.offset_from(base) as u32);
                        let distance = ip0_idx - index;
                        *offsets = [distance, offsets[0]];
                        let mut s_ptr = ip0_ptr;
                        let mut back_m = m_ptr;
                        while s_ptr > anchor_ptr
                            && back_m > low_ptr
                            && *s_ptr.sub(1) == *back_m.sub(1)
                        {
                            s_ptr = s_ptr.sub(1);
                            back_m = back_m.sub(1);
                        }
                        let back = ip0_ptr.offset_from(s_ptr) as usize;
                        let len = 4 + count_ptr(ip0_ptr.add(4), m_ptr.add(4), end_ptr) + back;
                        break (s_ptr, len, offset_to_offbase(distance));
                    }
                }

                index = *table_ptr.add(hash1);
                hash0 = hash1;
                hash1 = hash_ptr::<MLS>(ip2_ptr, hlog);
                (ip0_ptr, ip1_ptr, ip2_ptr) = (ip1_ptr, ip2_ptr, ip3_ptr);
                let ip0_idx = origin_u32.wrapping_add(ip0_ptr.offset_from(base) as u32);
                *table_ptr.add(hash0) = ip0_idx;
                if index >= low_u32 && index < ip0_idx {
                    let m_ptr = base.add(index.wrapping_sub(origin_u32) as usize);
                    if read_u32_le(ip0_ptr) == read_u32_le(m_ptr) {
                        if step <= 4 {
                            *table_ptr.add(hash1) =
                                origin_u32.wrapping_add(ip1_ptr.offset_from(base) as u32);
                        }
                        let distance = ip0_idx - index;
                        *offsets = [distance, offsets[0]];
                        let mut s_ptr = ip0_ptr;
                        let mut back_m = m_ptr;
                        while s_ptr > anchor_ptr
                            && back_m > low_ptr
                            && *s_ptr.sub(1) == *back_m.sub(1)
                        {
                            s_ptr = s_ptr.sub(1);
                            back_m = back_m.sub(1);
                        }
                        let back = ip0_ptr.offset_from(s_ptr) as usize;
                        let len = 4 + count_ptr(ip0_ptr.add(4), m_ptr.add(4), end_ptr) + back;
                        break (s_ptr, len, offset_to_offbase(distance));
                    }
                }

                index = *table_ptr.add(hash1);
                hash0 = hash1;
                hash1 = hash_ptr::<MLS>(ip2_ptr, hlog);
                (ip0_ptr, ip1_ptr) = (ip1_ptr, ip2_ptr);
                ip2_ptr = ip0_ptr.add(step);
                ip3_ptr = ip1_ptr.add(step);
                if ip2_ptr >= next_step_ptr {
                    step += 1;
                    next_step_ptr = next_step_ptr.add(step_increment);
                }
                if ip3_ptr >= limit_ptr {
                    break 'search;
                }
            };

            let lit_len = start_ptr.offset_from(anchor_ptr) as usize;
            let match_base = length - MIN_MATCH;
            wildcopy_lit8(lit_ptr, anchor_ptr, lit_len);
            lit_ptr = lit_ptr.add(lit_len);
            if (lit_len > u16::MAX as usize) | (match_base > u16::MAX as usize) {
                let idx = seq_ptr.offset_from(seq_base) as usize;
                long_length = if lit_len > u16::MAX as usize {
                    RawLongLength::Literal(idx)
                } else {
                    RawLongLength::Match(idx)
                };
            }
            seq_ptr.write(RawSeq {
                offset_base: offbase,
                literal_length: lit_len as u16,
                match_length_base: match_base as u16,
            });
            seq_ptr = seq_ptr.add(1);

            let mut end_p = start_ptr.add(length);
            if end_p <= limit_ptr {
                let p_i2 = ip0_ptr.add(2);
                *table_ptr.add(hash_ptr::<MLS>(p_i2, hlog)) =
                    origin_u32.wrapping_add(p_i2.offset_from(base) as u32);
                let p_e2 = end_p.sub(2);
                *table_ptr.add(hash_ptr::<MLS>(p_e2, hlog)) =
                    origin_u32.wrapping_add(p_e2.offset_from(base) as u32);
            }
            while end_p <= limit_ptr {
                let rep1 = offsets[1] as usize;
                if rep1 == 0 || (end_p.offset_from(base) as usize) < rep1 {
                    break;
                }
                let prev_ptr = end_p.sub(rep1);
                if read_u32_le(end_p) != read_u32_le(prev_ptr) {
                    break;
                }
                let len = 4 + count_ptr(end_p.add(4), prev_ptr.add(4), end_ptr);
                offsets.swap(0, 1);
                *table_ptr.add(hash_ptr::<MLS>(end_p, hlog)) =
                    origin_u32.wrapping_add(end_p.offset_from(base) as u32);
                let match_base = len - MIN_MATCH;
                if match_base > u16::MAX as usize {
                    long_length = RawLongLength::Match(seq_ptr.offset_from(seq_base) as usize);
                }
                seq_ptr.write(RawSeq {
                    offset_base: REPCODE1_TO_OFFBASE,
                    literal_length: 0,
                    match_length_base: match_base as u16,
                });
                seq_ptr = seq_ptr.add(1);
                end_p = end_p.add(len);
            }
            anchor_ptr = end_p;
            ip0_ptr = end_p;
        }

        sequences.set_len(seq_ptr.offset_from(seq_base) as usize);
        literals.set_len(lit_ptr.offset_from(lit_base) as usize);
        end_ptr.offset_from(anchor_ptr) as usize
    };

    (trailing, long_length)
}

/// Unchecked pointer-based double-hash (`Strategy::DoubleFast`) no-dictionary block match finder.
///
/// Writes emitted sequences directly into `sequences` and literals directly into `literals`.
/// Returns `(trailing_literals, long_length)`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn compress_block_double_fast_no_dict<const MLS: u32>(
    bytes: &[u8],
    prefix_start: usize,
    block_start: usize,
    lowest: usize,
    hlog: u32,
    clog: u32,
    hash_table: &mut [u32],
    chain_table: &mut [u32],
    offsets: &mut [usize; 2],
    sequences: &mut Vec<RawSeq>,
    literals: &mut Vec<u8>,
) -> (usize, RawLongLength) {
    let prefix_end = prefix_start
        .checked_add(bytes.len())
        .expect("prefix_end overflow");
    let block_len = prefix_end
        .checked_sub(block_start)
        .expect("block_start exceeds prefix_end");
    assert!(prefix_start <= block_start && prefix_end <= u32::MAX as usize);
    let history_start = lowest.max(prefix_start);
    assert!(history_start <= block_start);
    assert!(block_len <= MAX_BLOCK_SIZE);
    assert!((1..=30).contains(&hlog) && hlog < usize::BITS && hash_table.len() >= (1usize << hlog));
    assert!(
        (1..=30).contains(&clog) && clog < usize::BITS && chain_table.len() >= (1usize << clog)
    );
    let seq_start = sequences.len();
    let lit_start = literals.len();
    assert!(sequences.capacity() - seq_start >= block_len / 4);
    assert!(literals.capacity() - lit_start >= block_len + 16);

    if bytes.len() <= HASH_READ_SIZE || block_start - prefix_start >= bytes.len() - HASH_READ_SIZE {
        return (block_len, RawLongLength::None);
    }

    const STEP_INCREMENT: usize = 1 << SEARCH_STRENGTH;

    let base = bytes.as_ptr();
    let long_ptr = hash_table.as_mut_ptr();
    let short_ptr = chain_table.as_mut_ptr();
    let mut long_length = RawLongLength::None;

    // SAFETY:
    // - `prefix_start <= history_start <= block_start < prefix_end - HASH_READ_SIZE` and
    //   `prefix_end <= u32::MAX`, so `u32` window indices do not wrap and `ip_idx >= hist_u32`.
    // - `ip_ptr < limit_ptr = end_ptr - 8` and `next_ptr <= limit_ptr` (checked before stepping),
    //   so all 4- and 8-byte reads at `ip_ptr`, `next_ptr`, `m_ptr`, and literal wildcopies at
    //   `anchor_ptr..pos_ptr` stay strictly within `bytes`.
    // - `hash_table.len() >= 1 << hlog` and `chain_table.len() >= 1 << clog` were asserted above.
    // - Each sequence consumes >= 4 input bytes, so at most `block_len / 4` sequences and
    //   `block_len` literal bytes (+ up to 7 bytes wildcopy slack, < 16) are written into the
    //   pre-reserved spare capacity of `sequences` and `literals`.
    let trailing = unsafe {
        let end_ptr = base.add(bytes.len());
        let limit_ptr = base.add(bytes.len() - HASH_READ_SIZE);
        let hist_ptr = base.add(history_start - prefix_start);
        let mut anchor_ptr = base.add(block_start - prefix_start);
        let mut ip_ptr = anchor_ptr.add(usize::from(block_start == lowest));

        let seq_base = sequences.as_mut_ptr();
        let mut seq_ptr = seq_base.add(seq_start);
        let lit_base = literals.as_mut_ptr();
        let mut lit_ptr = lit_base.add(lit_start);

        let prefix_u32 = prefix_start as u32;
        let hist_u32 = history_start as u32;
        let lowest_u32 = lowest as u32;
        let mut rep1 = offsets[0];
        let mut rep2 = offsets[1];

        'search: while ip_ptr < limit_ptr {
            let mut step = 1usize;
            let mut next_step_off = (ip_ptr.offset_from(base) as usize) + STEP_INCREMENT;
            let mut next_ptr = ip_ptr.add(step);
            let mut cur64 = read_u64_le(ip_ptr);
            let mut long_hash = hash_u64::<8>(cur64, hlog);
            let mut long_index = *long_ptr.add(long_hash);
            let rep_min_ptr = if rep1 != 0 && rep1 <= bytes.len() {
                base.add(rep1 - 1)
            } else {
                end_ptr
            };

            let (current_ptr, position_ptr, length, offbase) = loop {
                let short_hash = hash_u64::<MLS>(cur64, clog);
                let short_index = *short_ptr.add(short_hash);
                let ip_idx = prefix_u32.wrapping_add(ip_ptr.offset_from(base) as u32);
                *long_ptr.add(long_hash) = ip_idx;
                *short_ptr.add(short_hash) = ip_idx;

                if ip_ptr >= rep_min_ptr {
                    let p1 = ip_ptr.add(1);
                    let pr = p1.sub(rep1);
                    if (cur64 >> 8) as u32 == read_u32_le(pr) {
                        let len = 4 + count_ptr(p1.add(4), pr.add(4), end_ptr);
                        break (ip_ptr, p1, len, REPCODE1_TO_OFFBASE);
                    }
                }

                let next64 = read_u64_le(next_ptr);
                let next_hash = hash_u64::<8>(next64, hlog);
                let ip_rel = ip_idx.wrapping_sub(hist_u32);
                let long_hit = if long_index.wrapping_sub(hist_u32) < ip_rel {
                    let lm_ptr = base.add(long_index.wrapping_sub(prefix_u32) as usize);
                    (read_u64_le(lm_ptr) == cur64).then_some(lm_ptr)
                } else {
                    None
                };
                let (match_ptr, match_pos_ptr, match_len) = if let Some(lm_ptr) = long_hit {
                    let len = 8 + count_ptr(ip_ptr.add(8), lm_ptr.add(8), end_ptr);
                    (lm_ptr, ip_ptr, len)
                } else {
                    let next_index = *long_ptr.add(next_hash);
                    let short_hit = if short_index.wrapping_sub(hist_u32) < ip_rel {
                        let sm_ptr = base.add(short_index.wrapping_sub(prefix_u32) as usize);
                        (read_u32_le(sm_ptr) == cur64 as u32).then_some(sm_ptr)
                    } else {
                        None
                    };
                    if let Some(sm_ptr) = short_hit {
                        let slen = 4 + count_ptr(ip_ptr.add(4), sm_ptr.add(4), end_ptr);
                        let next_idx = prefix_u32.wrapping_add(next_ptr.offset_from(base) as u32);
                        if next_index > lowest_u32
                            && next_index >= hist_u32
                            && next_index < next_idx
                        {
                            let nm_ptr = base.add(next_index.wrapping_sub(prefix_u32) as usize);
                            if read_u64_le(nm_ptr) == next64 {
                                let llen = 8 + count_ptr(next_ptr.add(8), nm_ptr.add(8), end_ptr);
                                if llen > slen {
                                    (nm_ptr, next_ptr, llen)
                                } else {
                                    (sm_ptr, ip_ptr, slen)
                                }
                            } else {
                                (sm_ptr, ip_ptr, slen)
                            }
                        } else {
                            (sm_ptr, ip_ptr, slen)
                        }
                    } else {
                        if (next_ptr.offset_from(base) as usize) >= next_step_off {
                            step += 1;
                            next_step_off += STEP_INCREMENT;
                        }
                        if (limit_ptr.offset_from(next_ptr) as usize) < step {
                            break 'search;
                        }
                        ip_ptr = next_ptr;
                        next_ptr = next_ptr.add(step);
                        cur64 = next64;
                        long_hash = next_hash;
                        long_index = next_index;
                        continue;
                    }
                };

                let mut pos_ptr = match_pos_ptr;
                let mut m_ptr = match_ptr;
                let mut len = match_len;
                while pos_ptr > anchor_ptr && m_ptr > hist_ptr && *pos_ptr.sub(1) == *m_ptr.sub(1) {
                    pos_ptr = pos_ptr.sub(1);
                    m_ptr = m_ptr.sub(1);
                    len += 1;
                }
                let distance = match_pos_ptr.offset_from(match_ptr) as usize;
                rep2 = rep1;
                rep1 = distance;
                if step < 4 {
                    *long_ptr.add(next_hash) =
                        prefix_u32.wrapping_add(next_ptr.offset_from(base) as u32);
                }
                break (ip_ptr, pos_ptr, len, offset_to_offbase(distance as u32));
            };

            let lit_len = position_ptr.offset_from(anchor_ptr) as usize;
            let match_base = length - MIN_MATCH;
            wildcopy_lit8(lit_ptr, anchor_ptr, lit_len);
            lit_ptr = lit_ptr.add(lit_len);
            if (lit_len > u16::MAX as usize) | (match_base > u16::MAX as usize) {
                let idx = seq_ptr.offset_from(seq_base) as usize;
                long_length = if lit_len > u16::MAX as usize {
                    RawLongLength::Literal(idx)
                } else {
                    RawLongLength::Match(idx)
                };
            }
            seq_ptr.write(RawSeq {
                offset_base: offbase,
                literal_length: lit_len as u16,
                match_length_base: match_base as u16,
            });
            seq_ptr = seq_ptr.add(1);

            ip_ptr = position_ptr.add(length);
            anchor_ptr = ip_ptr;
            if ip_ptr <= limit_ptr {
                let p_c2 = current_ptr.add(2);
                let c2_idx = prefix_u32.wrapping_add(p_c2.offset_from(base) as u32);
                let c2_64 = read_u64_le(p_c2);
                *long_ptr.add(hash_u64::<8>(c2_64, hlog)) = c2_idx;
                *short_ptr.add(hash_u64::<MLS>(c2_64, clog)) = c2_idx;
                let p_i2 = ip_ptr.sub(2);
                *long_ptr.add(hash_ptr::<8>(p_i2, hlog)) =
                    prefix_u32.wrapping_add(p_i2.offset_from(base) as u32);
                let p_i1 = ip_ptr.sub(1);
                *short_ptr.add(hash_ptr::<MLS>(p_i1, clog)) =
                    prefix_u32.wrapping_add(p_i1.offset_from(base) as u32);

                while ip_ptr <= limit_ptr {
                    if rep2 == 0 || (ip_ptr.offset_from(base) as usize) < rep2 {
                        break;
                    }
                    let p_rep = ip_ptr.sub(rep2);
                    if read_u32_le(ip_ptr) != read_u32_le(p_rep) {
                        break;
                    }
                    let len = 4 + count_ptr(ip_ptr.add(4), p_rep.add(4), end_ptr);
                    std::mem::swap(&mut rep1, &mut rep2);
                    let ip_idx = prefix_u32.wrapping_add(ip_ptr.offset_from(base) as u32);
                    let ip_64 = read_u64_le(ip_ptr);
                    *long_ptr.add(hash_u64::<8>(ip_64, hlog)) = ip_idx;
                    *short_ptr.add(hash_u64::<MLS>(ip_64, clog)) = ip_idx;
                    let match_base = len - MIN_MATCH;
                    if match_base > u16::MAX as usize {
                        long_length = RawLongLength::Match(seq_ptr.offset_from(seq_base) as usize);
                    }
                    seq_ptr.write(RawSeq {
                        offset_base: REPCODE1_TO_OFFBASE,
                        literal_length: 0,
                        match_length_base: match_base as u16,
                    });
                    seq_ptr = seq_ptr.add(1);
                    ip_ptr = ip_ptr.add(len);
                    anchor_ptr = ip_ptr;
                }
            }
        }

        offsets[0] = rep1;
        offsets[1] = rep2;
        sequences.set_len(seq_ptr.offset_from(seq_base) as usize);
        literals.set_len(lit_ptr.offset_from(lit_base) as usize);
        end_ptr.offset_from(anchor_ptr) as usize
    };

    (trailing, long_length)
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn probe_ext_dict<const WIDTH: usize>(
    idx: usize,
    dict_start: usize,
    prefix_start: usize,
    ip_idx: usize,
    base: *const u8,
    dict_base: *const u8,
    pos_ptr: *const u8,
    cur_word: u64,
) -> Option<(*const u8, *const u8, usize, bool, usize)> {
    if idx <= dict_start {
        return None;
    }
    let (m_ptr, is_dict) = if idx >= prefix_start {
        if idx >= ip_idx {
            return None;
        }
        (base.add(idx - prefix_start), false)
    } else {
        if prefix_start - idx < WIDTH {
            return None;
        }
        (dict_base.add(idx - dict_start), true)
    };
    let eq = if WIDTH == 8 {
        read_u64_le(m_ptr) == cur_word
    } else {
        read_u32_le(m_ptr) == cur_word as u32
    };
    eq.then_some((m_ptr, pos_ptr, WIDTH, is_dict, ip_idx - idx))
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn match_rep_ext_dict(
    rep: usize,
    avail: usize,
    dict_len: usize,
    pos_ptr: *const u8,
    word32: u32,
    base: *const u8,
    end_ptr: *const u8,
    dict_end_ptr: *const u8,
) -> Option<usize> {
    if rep != 0 && rep <= avail {
        let pr = pos_ptr.sub(rep);
        if word32 == read_u32_le(pr) {
            return Some(4 + count_ptr(pos_ptr.add(4), pr.add(4), end_ptr));
        }
    } else if rep > avail {
        let need = rep - avail;
        if need >= 4 && need <= dict_len {
            let pr = dict_end_ptr.sub(need);
            if word32 == read_u32_le(pr) {
                return Some(
                    4 + count_2segments_ptr(pos_ptr.add(4), pr.add(4), end_ptr, dict_end_ptr, base),
                );
            }
        }
    }
    None
}

/// Unchecked pointer-based double-hash (`Strategy::DoubleFast`) external-dictionary
/// block match finder (used during wrapped buffered streaming and external-dict blocks).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn compress_block_double_fast_ext_dict<const MLS: u32>(
    prefix: &[u8],
    prefix_start: usize,
    dict: &[u8],
    dict_start: usize,
    block_start: usize,
    hlog: u32,
    clog: u32,
    hash_table: &mut [u32],
    chain_table: &mut [u32],
    offsets: &mut [usize; 2],
    sequences: &mut Vec<RawSeq>,
    literals: &mut Vec<u8>,
) -> (usize, RawLongLength) {
    let prefix_end = prefix_start
        .checked_add(prefix.len())
        .expect("prefix_end overflow");
    let block_len = prefix_end
        .checked_sub(block_start)
        .expect("block_start exceeds prefix_end");
    assert!(prefix_start <= block_start && prefix_end <= u32::MAX as usize);
    assert_eq!(dict_start.checked_add(dict.len()), Some(prefix_start));
    assert!(block_len <= MAX_BLOCK_SIZE);
    assert!((1..=30).contains(&hlog) && hlog < usize::BITS && hash_table.len() >= (1usize << hlog));
    assert!(
        (1..=30).contains(&clog) && clog < usize::BITS && chain_table.len() >= (1usize << clog)
    );
    let seq_start = sequences.len();
    let lit_start = literals.len();
    assert!(sequences.capacity() - seq_start >= block_len / 4);
    assert!(literals.capacity() - lit_start >= block_len + 16);

    if prefix.len() <= HASH_READ_SIZE || block_start - prefix_start >= prefix.len() - HASH_READ_SIZE
    {
        return (block_len, RawLongLength::None);
    }

    let base = prefix.as_ptr();
    let dict_base = dict.as_ptr();
    let dict_len = dict.len();
    let long_ptr = hash_table.as_mut_ptr();
    let short_ptr = chain_table.as_mut_ptr();
    let mut long_length = RawLongLength::None;

    // SAFETY:
    // - `dict_start + dict_len == prefix_start <= block_start < prefix_end - HASH_READ_SIZE`
    //   and `prefix_end <= u32::MAX`, so all `u32` indices stay in range and `anchor_ptr.add(1)`
    //   is strictly within `prefix`.
    // - `ip_ptr < limit_ptr = end_ptr - 8`, so 8-byte reads at `ip_ptr` and `ip_ptr + 1`
    //   and 4-byte reads at `ip_ptr + 1` stay within `prefix`; miss steps check
    //   `limit_ptr - ip_ptr > step` before calling `ip_ptr.add(step)`.
    // - `probe_ext_dict` checks `prefix_start <= idx < ip_idx <= prefix_end - 8` for prefix hits
    //   and `dict_start < idx < prefix_start` with `prefix_start - idx >= WIDTH` for dict hits;
    //   `match_rep_ext_dict` checks `1 <= rep <= avail` for prefix repeats and `4 <= need <= dict_len`
    //   for dict repeats.
    // - Sequence/literal spare capacities were asserted above.
    let trailing = unsafe {
        let end_ptr = base.add(prefix.len());
        let limit_ptr = base.add(prefix.len() - HASH_READ_SIZE);
        let dict_end_ptr = dict_base.add(dict_len);
        let mut anchor_ptr = base.add(block_start - prefix_start);
        let mut ip_ptr = anchor_ptr.add(usize::from(block_start == prefix_start && dict_len == 0));

        let seq_base = sequences.as_mut_ptr();
        let mut seq_ptr = seq_base.add(seq_start);
        let lit_base = literals.as_mut_ptr();
        let mut lit_ptr = lit_base.add(lit_start);

        let mut rep1 = offsets[0];
        let mut rep2 = offsets[1];

        while ip_ptr < limit_ptr {
            let current_ptr = ip_ptr;
            let ip_off = ip_ptr.offset_from(base) as usize;
            let ip_idx = prefix_start + ip_off;
            let cur64 = read_u64_le(ip_ptr);
            let long_hash = hash_u64::<8>(cur64, hlog);
            let short_hash = hash_u64::<MLS>(cur64, clog);
            let long_index = *long_ptr.add(long_hash) as usize;
            let short_index = *short_ptr.add(short_hash) as usize;
            *long_ptr.add(long_hash) = ip_idx as u32;
            *short_ptr.add(short_hash) = ip_idx as u32;

            let p1_ptr = ip_ptr.add(1);
            let rep1_hit = match_rep_ext_dict(
                rep1,
                ip_off + 1,
                dict_len,
                p1_ptr,
                (cur64 >> 8) as u32,
                base,
                end_ptr,
                dict_end_ptr,
            );

            let (position_ptr, length, offbase) = if let Some(len) = rep1_hit {
                (p1_ptr, len, REPCODE1_TO_OFFBASE)
            } else {
                let long_cand = probe_ext_dict::<8>(
                    long_index,
                    dict_start,
                    prefix_start,
                    ip_idx,
                    base,
                    dict_base,
                    ip_ptr,
                    cur64,
                );
                let chosen = if long_cand.is_some() {
                    long_cand
                } else {
                    let short_cand = probe_ext_dict::<4>(
                        short_index,
                        dict_start,
                        prefix_start,
                        ip_idx,
                        base,
                        dict_base,
                        ip_ptr,
                        cur64,
                    );
                    if let Some(sc) = short_cand {
                        let next_ptr = p1_ptr;
                        let next_idx = ip_idx + 1;
                        let next64 = read_u64_le(next_ptr);
                        let next_hash = hash_u64::<8>(next64, hlog);
                        let next_index = *long_ptr.add(next_hash) as usize;
                        *long_ptr.add(next_hash) = next_idx as u32;
                        let next_cand = probe_ext_dict::<8>(
                            next_index,
                            dict_start,
                            prefix_start,
                            next_idx,
                            base,
                            dict_base,
                            next_ptr,
                            next64,
                        );
                        Some(next_cand.unwrap_or(sc))
                    } else {
                        None
                    }
                };

                let Some((mut m_ptr, mut pos_ptr, width, is_dict, distance)) = chosen else {
                    let step = ((ip_ptr.offset_from(anchor_ptr) as usize) >> SEARCH_STRENGTH) + 1;
                    if (limit_ptr.offset_from(ip_ptr) as usize) <= step {
                        break;
                    }
                    ip_ptr = ip_ptr.add(step);
                    continue;
                };

                let mut len = if !is_dict {
                    width + count_ptr(pos_ptr.add(width), m_ptr.add(width), end_ptr)
                } else {
                    width
                        + count_2segments_ptr(
                            pos_ptr.add(width),
                            m_ptr.add(width),
                            end_ptr,
                            dict_end_ptr,
                            base,
                        )
                };
                let m_floor = if is_dict { dict_base } else { base };
                while pos_ptr > anchor_ptr && m_ptr > m_floor && *pos_ptr.sub(1) == *m_ptr.sub(1) {
                    pos_ptr = pos_ptr.sub(1);
                    m_ptr = m_ptr.sub(1);
                    len += 1;
                }
                rep2 = rep1;
                rep1 = distance;
                (pos_ptr, len, offset_to_offbase(distance as u32))
            };

            let lit_len = position_ptr.offset_from(anchor_ptr) as usize;
            let match_base = length - MIN_MATCH;
            wildcopy_lit8(lit_ptr, anchor_ptr, lit_len);
            lit_ptr = lit_ptr.add(lit_len);
            if (lit_len > u16::MAX as usize) | (match_base > u16::MAX as usize) {
                let idx = seq_ptr.offset_from(seq_base) as usize;
                long_length = if lit_len > u16::MAX as usize {
                    RawLongLength::Literal(idx)
                } else {
                    RawLongLength::Match(idx)
                };
            }
            seq_ptr.write(RawSeq {
                offset_base: offbase,
                literal_length: lit_len as u16,
                match_length_base: match_base as u16,
            });
            seq_ptr = seq_ptr.add(1);

            ip_ptr = position_ptr.add(length);
            anchor_ptr = ip_ptr;
            if ip_ptr <= limit_ptr {
                let p_c2 = current_ptr.add(2);
                let c2_idx = (prefix_start + p_c2.offset_from(base) as usize) as u32;
                let c2_64 = read_u64_le(p_c2);
                *long_ptr.add(hash_u64::<8>(c2_64, hlog)) = c2_idx;
                *short_ptr.add(hash_u64::<MLS>(c2_64, clog)) = c2_idx;
                let p_i2 = ip_ptr.sub(2);
                *long_ptr.add(hash_ptr::<8>(p_i2, hlog)) =
                    (prefix_start + p_i2.offset_from(base) as usize) as u32;
                let p_i1 = ip_ptr.sub(1);
                *short_ptr.add(hash_ptr::<MLS>(p_i1, clog)) =
                    (prefix_start + p_i1.offset_from(base) as usize) as u32;

                while ip_ptr <= limit_ptr {
                    let avail = ip_ptr.offset_from(base) as usize;
                    let Some(len) = match_rep_ext_dict(
                        rep2,
                        avail,
                        dict_len,
                        ip_ptr,
                        read_u32_le(ip_ptr),
                        base,
                        end_ptr,
                        dict_end_ptr,
                    ) else {
                        break;
                    };
                    std::mem::swap(&mut rep1, &mut rep2);
                    let match_base = len - MIN_MATCH;
                    if match_base > u16::MAX as usize {
                        long_length = RawLongLength::Match(seq_ptr.offset_from(seq_base) as usize);
                    }
                    seq_ptr.write(RawSeq {
                        offset_base: REPCODE1_TO_OFFBASE,
                        literal_length: 0,
                        match_length_base: match_base as u16,
                    });
                    seq_ptr = seq_ptr.add(1);
                    let ip_idx = (prefix_start + avail) as u32;
                    let ip_64 = read_u64_le(ip_ptr);
                    *long_ptr.add(hash_u64::<8>(ip_64, hlog)) = ip_idx;
                    *short_ptr.add(hash_u64::<MLS>(ip_64, clog)) = ip_idx;
                    ip_ptr = ip_ptr.add(len);
                    anchor_ptr = ip_ptr;
                }
            }
        }

        offsets[0] = rep1;
        offsets[1] = rep2;
        sequences.set_len(seq_ptr.offset_from(seq_base) as usize);
        literals.set_len(lit_ptr.offset_from(lit_base) as usize);
        end_ptr.offset_from(anchor_ptr) as usize
    };

    (trailing, long_length)
}

const HUF_FAST_LOG: u8 = 11;
const HUF_FAST_TABLE_LEN: usize = 1 << HUF_FAST_LOG;

/// Single-symbol Huffman decode table entry (2 bytes, 2-byte aligned).
#[repr(C, align(2))]
#[derive(Clone, Copy, Debug, Default)]
pub struct HufSingleEntry {
    pub symbol: u8,
    pub bits: u8,
}

/// Double-symbol (X2) Huffman decode table entry (4 bytes, 4-byte aligned).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default)]
pub struct HufDoubleEntry {
    pub seq: u16,
    pub bits: u8,
    pub emitted: u8,
}

/// Pre-validated 11-bit (`2048`-entry) single-symbol Huffman decode table.
///
/// Guarantees:
/// - `entries.len() == 2048`.
/// - Every entry satisfies `bits <= 11`.
#[derive(Clone, Debug)]
pub struct HufFastSingleTable {
    entries: Vec<HufSingleEntry>,
}

/// Failure modes for building a pre-validated Huffman decode table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HufFastTableError {
    InvalidWeights,
    AllocationFailed,
}

impl HufFastSingleTable {
    /// Builds a validated 11-bit X1 table directly from Huffman symbol weights.
    ///
    /// Returns [`HufFastTableError::InvalidWeights`] if `depth == 0`, `depth > 11`,
    /// `weights.len() > 256`, or the weight distribution is invalid, or
    /// [`HufFastTableError::AllocationFailed`] if allocation fails.
    pub fn from_weights(depth: u8, weights: &[u8]) -> Result<Self, HufFastTableError> {
        if depth == 0
            || depth > HUF_FAST_LOG
            || weights.len() > 256
            || weights.last().is_none_or(|&w| w == 0)
        {
            return Err(HufFastTableError::InvalidWeights);
        }
        let mut counts = [0usize; HUF_FAST_LOG as usize + 1];
        for &w in weights {
            if w > depth {
                return Err(HufFastTableError::InvalidWeights);
            }
            counts[usize::from(w)] += 1;
        }
        if counts[1] < 2 || counts[1] % 2 != 0 {
            return Err(HufFastTableError::InvalidWeights);
        }
        let scale = HUF_FAST_LOG - depth;
        let mut starts = [0usize; HUF_FAST_LOG as usize + 1];
        let mut end = 0usize;
        for w in 1..=usize::from(depth) {
            starts[w] = end;
            end += counts[w] << (w - 1 + usize::from(scale));
        }
        if end != HUF_FAST_TABLE_LEN {
            return Err(HufFastTableError::InvalidWeights);
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(HUF_FAST_TABLE_LEN)
            .map_err(|_| HufFastTableError::AllocationFailed)?;
        entries.resize(HUF_FAST_TABLE_LEN, HufSingleEntry::default());
        for (symbol, &w) in weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let bits = depth + 1 - w;
            let start = &mut starts[usize::from(w)];
            let next = *start + (1usize << (HUF_FAST_LOG - bits));
            entries[*start..next].fill(HufSingleEntry {
                symbol: symbol as u8,
                bits,
            });
            *start = next;
        }
        Ok(Self { entries })
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[HufSingleEntry] {
        &self.entries
    }
}

/// Pre-validated 11-bit (`2048`-entry) double-symbol (X2) Huffman decode table.
///
/// Guarantees:
/// - `entries.len() == 2048`.
/// - Every entry satisfies `bits <= 11` and `emitted <= 2`.
#[derive(Clone, Debug)]
pub struct HufFastDoubleTable {
    entries: Vec<HufDoubleEntry>,
}

impl HufFastDoubleTable {
    /// Builds a validated X2 table directly from a validated X1 table.
    ///
    /// Returns `None` if allocation fails.
    pub fn from_single(single: &HufFastSingleTable) -> Option<Self> {
        let mut entries = Vec::new();
        entries.try_reserve_exact(HUF_FAST_TABLE_LEN).ok()?;
        let s_ptr = single.entries.as_ptr();
        let d_ptr: *mut HufDoubleEntry = entries.as_mut_ptr();
        const MASK: usize = HUF_FAST_TABLE_LEN - 1;
        // SAFETY:
        // - `single.entries.len() == 2048` and every `first.bits <= 11`.
        // - `entries` has capacity `2048` and every slot `0..2048` is initialized before `set_len`.
        // - `(i << first.bits) & 2047` is strictly `< 2048`.
        unsafe {
            let mut i = 0usize;
            while i < HUF_FAST_TABLE_LEN {
                let first = *s_ptr.add(i);
                let second = *s_ptr.add((i << first.bits) & MASK);
                let sum = first.bits + second.bits;
                let entry = if sum <= HUF_FAST_LOG {
                    HufDoubleEntry {
                        seq: u16::from_le_bytes([first.symbol, second.symbol]),
                        bits: sum,
                        emitted: 2,
                    }
                } else {
                    HufDoubleEntry {
                        seq: u16::from(first.symbol),
                        bits: first.bits,
                        emitted: 1,
                    }
                };
                d_ptr.add(i).write(entry);
                i += 1;
            }
            entries.set_len(HUF_FAST_TABLE_LEN);
        }
        Some(Self { entries })
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[HufDoubleEntry] {
        &self.entries
    }
}

const _: () = assert!(
    std::mem::size_of::<HufDoubleEntry>() == std::mem::size_of::<u32>()
        && std::mem::align_of::<HufDoubleEntry>() >= std::mem::align_of::<u32>()
);

/// Decodes 4 interleaved Huffman streams in 5-step batches using a validated 11-bit X2 table.
///
/// Updates `ptrs`, `containers`, and `bits_consumed` in place and returns the number of
/// bytes written into each of the 4 output slices.
#[inline(never)]
pub fn huf_decompress_4x2_fast(
    table: &HufFastDoubleTable,
    srcs: [&[u8]; 4],
    ptrs: &mut [usize; 4],
    containers: &mut [u64; 4],
    bits_consumed: &mut [u32; 4],
    dsts: [&mut [u8]; 4],
) -> [usize; 4] {
    if table.entries.len() != HUF_FAST_TABLE_LEN {
        return [0; 4];
    }
    for i in 0..4 {
        if srcs[i].len() < 8
            || ptrs[i] < 8
            || ptrs[i] > srcs[i].len() - 8
            || bits_consumed[i] > 64
            || dsts[i].len() < 10
        {
            return [0; 4];
        }
    }

    let tbl = table.entries.as_ptr();
    let [s0_base, s1_base, s2_base, s3_base] = srcs.map(|s| s.as_ptr());
    let [o0_base, o1_base, o2_base, o3_base] = [
        dsts[0].as_mut_ptr(),
        dsts[1].as_mut_ptr(),
        dsts[2].as_mut_ptr(),
        dsts[3].as_mut_ptr(),
    ];
    let [d0_len, d1_len, d2_len, d3_len] =
        [dsts[0].len(), dsts[1].len(), dsts[2].len(), dsts[3].len()];
    let [mut b0, mut b1, mut b2, mut b3] = *bits_consumed;

    // SAFETY:
    // - Entry checks guarantee `srcs[i].len() >= 8`, `8 <= ptrs[i] <= srcs[i].len() - 8`,
    //   `bits_consumed[i] <= 64`, and `dsts[i].len() >= 10`.
    // - Loop guard `s >= s_base + 8` ensures `s - (b >> 3) >= s_base` (on entry `b <= 64`,
    //   so `b >> 3 <= 8`; on later iterations `b <= 7 + 5 * 11 = 62`, so `b >> 3 <= 7`)
    //   and `s <= s_base + srcs[i].len() - 8` so `read_u64_le(s)` stays strictly in bounds.
    // - `HufFastDoubleTable` enforces `len == 2048`, `bits <= 11`, `emitted <= 2`;
    //   `(w >> 53) < 2048` indexes strictly within `tbl`.
    // - Loop guard `o <= o_base + dsts[i].len() - 10` ensures 5 steps writing 2 bytes each
    //   and advancing by `<= 2` stay strictly within `dsts[i]` (`o + 8 + 2 <= o_end`).
    unsafe {
        let s0_lim = s0_base.add(8);
        let s1_lim = s1_base.add(8);
        let s2_lim = s2_base.add(8);
        let s3_lim = s3_base.add(8);

        let mut s0 = s0_base.add(ptrs[0]);
        let mut s1 = s1_base.add(ptrs[1]);
        let mut s2 = s2_base.add(ptrs[2]);
        let mut s3 = s3_base.add(ptrs[3]);

        let mut o0 = o0_base;
        let mut o1 = o1_base;
        let mut o2 = o2_base;
        let mut o3 = o3_base;

        let o0_lim = o0_base.add(d0_len - 10);
        let o1_lim = o1_base.add(d1_len - 10);
        let o2_lim = o2_base.add(d2_len - 10);
        let o3_lim = o3_base.add(d3_len - 10);

        while o0 <= o0_lim
            && o1 <= o1_lim
            && o2 <= o2_lim
            && o3 <= o3_lim
            && s0 >= s0_lim
            && s1 >= s1_lim
            && s2 >= s2_lim
            && s3 >= s3_lim
        {
            s0 = s0.sub((b0 >> 3) as usize);
            b0 &= 7;
            let mut w0 = read_u64_le(s0) << b0;

            s1 = s1.sub((b1 >> 3) as usize);
            b1 &= 7;
            let mut w1 = read_u64_le(s1) << b1;

            s2 = s2.sub((b2 >> 3) as usize);
            b2 &= 7;
            let mut w2 = read_u64_le(s2) << b2;

            s3 = s3.sub((b3 >> 3) as usize);
            b3 &= 7;
            let mut w3 = read_u64_le(s3) << b3;

            macro_rules! step_x2 {
                ($($shift:ident)?) => {
                    let e0 = *tbl.add((w0 >> 53) as usize);
                    let e1 = *tbl.add((w1 >> 53) as usize);
                    let e2 = *tbl.add((w2 >> 53) as usize);
                    let e3 = *tbl.add((w3 >> 53) as usize);
                    o0.cast::<u16>().write_unaligned(e0.seq.to_le());
                    o1.cast::<u16>().write_unaligned(e1.seq.to_le());
                    o2.cast::<u16>().write_unaligned(e2.seq.to_le());
                    o3.cast::<u16>().write_unaligned(e3.seq.to_le());
                    o0 = o0.add(e0.emitted as usize);
                    o1 = o1.add(e1.emitted as usize);
                    o2 = o2.add(e2.emitted as usize);
                    o3 = o3.add(e3.emitted as usize);
                    $(
                        let _ = stringify!($shift);
                        w0 <<= e0.bits;
                        w1 <<= e1.bits;
                        w2 <<= e2.bits;
                        w3 <<= e3.bits;
                    )?
                    b0 += u32::from(e0.bits);
                    b1 += u32::from(e1.bits);
                    b2 += u32::from(e2.bits);
                    b3 += u32::from(e3.bits);
                };
            }

            step_x2!(shift);
            step_x2!(shift);
            step_x2!(shift);
            step_x2!(shift);
            step_x2!();
        }

        *ptrs = [
            s0.offset_from(s0_base) as usize,
            s1.offset_from(s1_base) as usize,
            s2.offset_from(s2_base) as usize,
            s3.offset_from(s3_base) as usize,
        ];
        *containers = [
            read_u64_le(s0),
            read_u64_le(s1),
            read_u64_le(s2),
            read_u64_le(s3),
        ];
        *bits_consumed = [b0, b1, b2, b3];
        [
            o0.offset_from(o0_base) as usize,
            o1.offset_from(o1_base) as usize,
            o2.offset_from(o2_base) as usize,
            o3.offset_from(o3_base) as usize,
        ]
    }
}

/// Decodes 4 interleaved Huffman streams in 5-step batches using a validated 11-bit X1 table.
#[inline(never)]
pub fn huf_decompress_4x1_fast(
    table: &HufFastSingleTable,
    srcs: [&[u8]; 4],
    ptrs: &mut [usize; 4],
    containers: &mut [u64; 4],
    bits_consumed: &mut [u32; 4],
    dsts: [&mut [u8]; 4],
) -> [usize; 4] {
    if table.entries.len() != HUF_FAST_TABLE_LEN {
        return [0; 4];
    }
    for i in 0..4 {
        if srcs[i].len() < 8
            || ptrs[i] < 8
            || ptrs[i] > srcs[i].len() - 8
            || bits_consumed[i] > 64
            || dsts[i].len() < 5
        {
            return [0; 4];
        }
    }

    let tbl = table.entries.as_ptr();
    let [s0_base, s1_base, s2_base, s3_base] = srcs.map(|s| s.as_ptr());
    let [o0_base, o1_base, o2_base, o3_base] = [
        dsts[0].as_mut_ptr(),
        dsts[1].as_mut_ptr(),
        dsts[2].as_mut_ptr(),
        dsts[3].as_mut_ptr(),
    ];
    let [d0_len, d1_len, d2_len, d3_len] =
        [dsts[0].len(), dsts[1].len(), dsts[2].len(), dsts[3].len()];
    let [mut b0, mut b1, mut b2, mut b3] = *bits_consumed;

    // SAFETY:
    // - Same source and table bounds invariants as `huf_decompress_4x2_fast`.
    // - Loop guard `o <= o_base + dsts[i].len() - 5` guarantees writes at `o.add(0..5)`
    //   stay strictly within `dsts[i]`.
    unsafe {
        let s0_lim = s0_base.add(8);
        let s1_lim = s1_base.add(8);
        let s2_lim = s2_base.add(8);
        let s3_lim = s3_base.add(8);

        let mut s0 = s0_base.add(ptrs[0]);
        let mut s1 = s1_base.add(ptrs[1]);
        let mut s2 = s2_base.add(ptrs[2]);
        let mut s3 = s3_base.add(ptrs[3]);

        let mut o0 = o0_base;
        let mut o1 = o1_base;
        let mut o2 = o2_base;
        let mut o3 = o3_base;

        let o0_lim = o0_base.add(d0_len - 5);
        let o1_lim = o1_base.add(d1_len - 5);
        let o2_lim = o2_base.add(d2_len - 5);
        let o3_lim = o3_base.add(d3_len - 5);

        while o0 <= o0_lim
            && o1 <= o1_lim
            && o2 <= o2_lim
            && o3 <= o3_lim
            && s0 >= s0_lim
            && s1 >= s1_lim
            && s2 >= s2_lim
            && s3 >= s3_lim
        {
            s0 = s0.sub((b0 >> 3) as usize);
            b0 &= 7;
            let mut w0 = read_u64_le(s0) << b0;

            s1 = s1.sub((b1 >> 3) as usize);
            b1 &= 7;
            let mut w1 = read_u64_le(s1) << b1;

            s2 = s2.sub((b2 >> 3) as usize);
            b2 &= 7;
            let mut w2 = read_u64_le(s2) << b2;

            s3 = s3.sub((b3 >> 3) as usize);
            b3 &= 7;
            let mut w3 = read_u64_le(s3) << b3;

            macro_rules! step_x1 {
                ($k:expr $(, $shift:ident)?) => {
                    let e0 = *tbl.add((w0 >> 53) as usize);
                    let e1 = *tbl.add((w1 >> 53) as usize);
                    let e2 = *tbl.add((w2 >> 53) as usize);
                    let e3 = *tbl.add((w3 >> 53) as usize);
                    *o0.add($k) = e0.symbol;
                    *o1.add($k) = e1.symbol;
                    *o2.add($k) = e2.symbol;
                    *o3.add($k) = e3.symbol;
                    $(
                        let _ = stringify!($shift);
                        w0 <<= e0.bits;
                        w1 <<= e1.bits;
                        w2 <<= e2.bits;
                        w3 <<= e3.bits;
                    )?
                    b0 += u32::from(e0.bits);
                    b1 += u32::from(e1.bits);
                    b2 += u32::from(e2.bits);
                    b3 += u32::from(e3.bits);
                };
            }

            step_x1!(0, shift);
            step_x1!(1, shift);
            step_x1!(2, shift);
            step_x1!(3, shift);
            step_x1!(4);

            o0 = o0.add(5);
            o1 = o1.add(5);
            o2 = o2.add(5);
            o3 = o3.add(5);
        }

        *ptrs = [
            s0.offset_from(s0_base) as usize,
            s1.offset_from(s1_base) as usize,
            s2.offset_from(s2_base) as usize,
            s3.offset_from(s3_base) as usize,
        ];
        *containers = [
            read_u64_le(s0),
            read_u64_le(s1),
            read_u64_le(s2),
            read_u64_le(s3),
        ];
        *bits_consumed = [b0, b1, b2, b3];
        [
            o0.offset_from(o0_base) as usize,
            o1.offset_from(o1_base) as usize,
            o2.offset_from(o2_base) as usize,
            o3.offset_from(o3_base) as usize,
        ]
    }
}

/// Huffman encoding code entry matching `zstdr::huffman`'s layout.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default)]
pub struct HufCode {
    pub value: u16,
    pub bits: u8,
}

/// Result of [`huf_compress_1x_fast`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HufCompressStep {
    Done {
        written: usize,
        container: u64,
        bit_pos: u32,
        remaining: usize,
    },
    MissingSymbol,
}

/// Unchecked pointer-based single-stream Huffman encoder (processes 5 symbols per
/// 64-bit flush when `max_bits <= 11`, or 4 symbols per flush when `max_bits == 12`).
#[inline(never)]
pub fn huf_compress_1x_fast(codes: &[HufCode; 256], src: &[u8], dst: &mut [u8]) -> HufCompressStep {
    let mut max_bits = 0u8;
    for c in codes {
        max_bits = max_bits.max(c.bits);
    }
    if max_bits > 12 || dst.len() < 16 || src.len() < 4 {
        return HufCompressStep::Done {
            written: 0,
            container: 0,
            bit_pos: 0,
            remaining: src.len(),
        };
    }

    let codes_ptr = codes.as_ptr();
    let src_base = src.as_ptr();
    let out_base = dst.as_mut_ptr();
    let safe_limit = dst.len() - 16;

    // SAFETY:
    // - `codes` has length 256 and `src` bytes are `u8`, so `codes_ptr.add(byte)` is always in bounds.
    // - Every `code.bits <= max_bits`:
    //   - When `max_bits <= 11`, 5 codes add `<= 55` bits to `bit_pos <= 7`, total `<= 62 < 64`.
    //   - When `max_bits == 12`, 4 codes add `<= 48` bits to `bit_pos <= 7`, total `<= 55 < 64`.
    // - `out_ptr <= out_base + dst.len() - 16` ensures every 8-byte write stays strictly within `dst`.
    unsafe {
        let mut src_ptr = src_base.add(src.len());
        let mut out_ptr = out_base;
        let out_limit = out_base.add(safe_limit);
        let mut container = 0u64;
        let mut bit_pos = 0u32;

        if max_bits <= 11 && src.len() >= 5 {
            let src_stop = src_base.add(5);
            while src_ptr >= src_stop && out_ptr <= out_limit {
                let c0 = *codes_ptr.add(*src_ptr.sub(1) as usize);
                let c1 = *codes_ptr.add(*src_ptr.sub(2) as usize);
                let c2 = *codes_ptr.add(*src_ptr.sub(3) as usize);
                let c3 = *codes_ptr.add(*src_ptr.sub(4) as usize);
                let c4 = *codes_ptr.add(*src_ptr.sub(5) as usize);
                if (c0.bits == 0)
                    | (c1.bits == 0)
                    | (c2.bits == 0)
                    | (c3.bits == 0)
                    | (c4.bits == 0)
                {
                    return HufCompressStep::MissingSymbol;
                }
                container |= u64::from(c0.value) << bit_pos;
                bit_pos += u32::from(c0.bits);
                container |= u64::from(c1.value) << bit_pos;
                bit_pos += u32::from(c1.bits);
                container |= u64::from(c2.value) << bit_pos;
                bit_pos += u32::from(c2.bits);
                container |= u64::from(c3.value) << bit_pos;
                bit_pos += u32::from(c3.bits);
                container |= u64::from(c4.value) << bit_pos;
                bit_pos += u32::from(c4.bits);

                out_ptr.cast::<u64>().write_unaligned(container.to_le());
                let bytes = (bit_pos >> 3) as usize;
                out_ptr = out_ptr.add(bytes);
                container >>= bytes * 8;
                bit_pos &= 7;
                src_ptr = src_ptr.sub(5);
            }
        } else {
            let src_stop = src_base.add(4);
            while src_ptr >= src_stop && out_ptr <= out_limit {
                let c0 = *codes_ptr.add(*src_ptr.sub(1) as usize);
                let c1 = *codes_ptr.add(*src_ptr.sub(2) as usize);
                let c2 = *codes_ptr.add(*src_ptr.sub(3) as usize);
                let c3 = *codes_ptr.add(*src_ptr.sub(4) as usize);
                if (c0.bits == 0) | (c1.bits == 0) | (c2.bits == 0) | (c3.bits == 0) {
                    return HufCompressStep::MissingSymbol;
                }
                container |= u64::from(c0.value) << bit_pos;
                bit_pos += u32::from(c0.bits);
                container |= u64::from(c1.value) << bit_pos;
                bit_pos += u32::from(c1.bits);
                container |= u64::from(c2.value) << bit_pos;
                bit_pos += u32::from(c2.bits);
                container |= u64::from(c3.value) << bit_pos;
                bit_pos += u32::from(c3.bits);

                out_ptr.cast::<u64>().write_unaligned(container.to_le());
                let bytes = (bit_pos >> 3) as usize;
                out_ptr = out_ptr.add(bytes);
                container >>= bytes * 8;
                bit_pos &= 7;
                src_ptr = src_ptr.sub(4);
            }
        }

        HufCompressStep::Done {
            written: out_ptr.offset_from(out_base) as usize,
            container,
            bit_pos,
            remaining: src_ptr.offset_from(src_base) as usize,
        }
    }
}

/// Flat FSE symbol transform for branch-free sequence encoding.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FlatSymbolTransform {
    pub delta_find_state: i32,
    pub delta_nb_bits: u32,
}

/// Outcome of [`encode_sequences_fast`].
#[derive(Clone, Copy, Debug)]
pub struct SeqEncodeOutcome {
    pub written: usize,
    pub container: u64,
    pub bit_pos: u32,
    pub ll_state: u32,
    pub of_state: u32,
    pub ml_state: u32,
    pub remaining: usize,
    pub invalid: bool,
}

const LL_BITS_64: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0,
];

const ML_BITS_64: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0,
];

#[inline(always)]
fn mask_low_bits_u64(val: u64, width: u32) -> u64 {
    val & ((1u64 << width) - 1)
}

/// Unchecked pointer-based FSE sequence bitstream encoder.
///
/// Validates sequence codes on the fly (eliminating a separate pre-validation pass)
/// and emits the reverse sequence bitstream with direct 8-byte unaligned stores.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn encode_sequences_fast(
    dst: &mut [u8],
    sequences: &[RawSeq],
    ll_codes: &[u8],
    of_codes: &[u8],
    ml_codes: &[u8],
    ll_tr: &[FlatSymbolTransform; 64],
    ll_states: &[u16; 512],
    ll_valid: u64,
    of_tr: &[FlatSymbolTransform; 64],
    of_states: &[u16; 512],
    of_valid: u64,
    ml_tr: &[FlatSymbolTransform; 64],
    ml_states: &[u16; 512],
    ml_valid: u64,
    mut ll_state: u32,
    mut of_state: u32,
    mut ml_state: u32,
) -> SeqEncodeOutcome {
    let n = sequences.len();
    if n == 0 || ll_codes.len() != n || of_codes.len() != n || ml_codes.len() != n || dst.len() < 32
    {
        return SeqEncodeOutcome {
            written: 0,
            container: 0,
            bit_pos: 0,
            ll_state,
            of_state,
            ml_state,
            remaining: n,
            invalid: true,
        };
    }

    let last_idx = n - 1;
    let last = sequences[last_idx];
    let last_ll = ll_codes[last_idx];
    let last_of = of_codes[last_idx];
    let last_ml = ml_codes[last_idx];

    let mut invalid = u64::from(last_ll >= 64)
        | u64::from(last_of >= 64)
        | u64::from(last_ml >= 64)
        | (((ll_valid >> (last_ll & 63)) & 1) ^ 1)
        | (((of_valid >> (last_of & 63)) & 1) ^ 1)
        | (((ml_valid >> (last_ml & 63)) & 1) ^ 1);

    let out_base = dst.as_mut_ptr();
    let dst_len = dst.len();
    let seq_base = sequences.as_ptr();
    let ll_c_base = ll_codes.as_ptr();
    let of_c_base = of_codes.as_ptr();
    let ml_c_base = ml_codes.as_ptr();

    let ll_tr_ptr = ll_tr.as_ptr();
    let of_tr_ptr = of_tr.as_ptr();
    let ml_tr_ptr = ml_tr.as_ptr();
    let ll_st_ptr = ll_states.as_ptr();
    let of_st_ptr = of_states.as_ptr();
    let ml_st_ptr = ml_states.as_ptr();

    // SAFETY:
    // - `dst.len() >= 32` and `out_limit = out_base + dst.len() - 32`.
    // - Every flush advances `out_ptr` by `(bit_pos >> 3) & 7 <= 7` bytes, and each
    //   iteration performs at most 3 flushes (total advance <= 21 bytes + 8-byte write = 29 <= 32).
    // - All table lookups mask indices with `& 63` (into `[_; 64]`) or `& 511` (into `[_; 512]`).
    // - FSE shift widths are masked to `& 15` (`<= 15`), and `LL_BITS_64`/`ML_BITS_64` are `<= 16`,
    //   `of_b <= 31`, so shift counts remain `< 64` (checked by explicit flush guards before shifts).
    unsafe {
        let out_limit = out_base.add(dst_len - 32);
        let mut out_ptr = out_base;
        let mut container = 0u64;
        let mut bit_pos = 0u32;

        // Emit last sequence's extra bits first (`dst.len() >= 32`).
        {
            let ll_b = u32::from(LL_BITS_64[usize::from(last_ll & 63)]);
            let ml_b = u32::from(ML_BITS_64[usize::from(last_ml & 63)]);
            let of_b = u32::from(last_of & 31);
            container |= mask_low_bits_u64(u64::from(last.literal_length), ll_b) << bit_pos;
            bit_pos += ll_b;
            container |= mask_low_bits_u64(u64::from(last.match_length_base), ml_b) << bit_pos;
            bit_pos += ml_b;
            out_ptr.cast::<u64>().write_unaligned(container.to_le());
            let b = ((bit_pos >> 3) & 7) as usize;
            out_ptr = out_ptr.add(b);
            container >>= b * 8;
            bit_pos &= 7;
            container |= mask_low_bits_u64(u64::from(last.offset_base), of_b) << bit_pos;
            bit_pos += of_b;
            out_ptr.cast::<u64>().write_unaligned(container.to_le());
            let b = ((bit_pos >> 3) & 7) as usize;
            out_ptr = out_ptr.add(b);
            container >>= b * 8;
            bit_pos &= 7;
        }

        let mut remaining = last_idx;
        while remaining != 0 && out_ptr <= out_limit {
            remaining -= 1;
            let seq = *seq_base.add(remaining);
            let ll = *ll_c_base.add(remaining);
            let of = *of_c_base.add(remaining);
            let ml = *ml_c_base.add(remaining);

            let ll_i = usize::from(ll & 63);
            let of_i = usize::from(of & 63);
            let ml_i = usize::from(ml & 63);

            invalid |= u64::from(ll >= 64)
                | u64::from(of >= 64)
                | u64::from(ml >= 64)
                | (((ll_valid >> ll_i) & 1) ^ 1)
                | (((of_valid >> of_i) & 1) ^ 1)
                | (((ml_valid >> ml_i) & 1) ^ 1);

            let t_of = *of_tr_ptr.add(of_i);
            let s_of = of_state;
            let of_w = (s_of.wrapping_add(t_of.delta_nb_bits) >> 16) & 15;
            let idx_of = ((s_of >> of_w) as i32).wrapping_add(t_of.delta_find_state) as usize;
            of_state = u32::from(*of_st_ptr.add(idx_of & 511));

            let t_ml = *ml_tr_ptr.add(ml_i);
            let s_ml = ml_state;
            let ml_w = (s_ml.wrapping_add(t_ml.delta_nb_bits) >> 16) & 15;
            let idx_ml = ((s_ml >> ml_w) as i32).wrapping_add(t_ml.delta_find_state) as usize;
            ml_state = u32::from(*ml_st_ptr.add(idx_ml & 511));

            let t_ll = *ll_tr_ptr.add(ll_i);
            let s_ll = ll_state;
            let ll_w = (s_ll.wrapping_add(t_ll.delta_nb_bits) >> 16) & 15;
            let idx_ll = ((s_ll >> ll_w) as i32).wrapping_add(t_ll.delta_find_state) as usize;
            ll_state = u32::from(*ll_st_ptr.add(idx_ll & 511));

            // bit_pos <= 7 and of_w + ml_w + ll_w <= 15 + 15 + 15 = 45 -> total <= 52 < 64.
            container |= mask_low_bits_u64(u64::from(s_of), of_w) << bit_pos;
            bit_pos += of_w;
            container |= mask_low_bits_u64(u64::from(s_ml), ml_w) << bit_pos;
            bit_pos += ml_w;
            container |= mask_low_bits_u64(u64::from(s_ll), ll_w) << bit_pos;
            bit_pos += ll_w;

            let ll_b = u32::from(LL_BITS_64[ll_i]);
            let ml_b = u32::from(ML_BITS_64[ml_i]);
            let of_b = u32::from(of & 31);

            if bit_pos + ll_b + ml_b + of_b <= 63 {
                container |= mask_low_bits_u64(u64::from(seq.literal_length), ll_b) << bit_pos;
                bit_pos += ll_b;
                container |= mask_low_bits_u64(u64::from(seq.match_length_base), ml_b) << bit_pos;
                bit_pos += ml_b;
                container |= mask_low_bits_u64(u64::from(seq.offset_base), of_b) << bit_pos;
                bit_pos += of_b;
            } else {
                if bit_pos + ll_b + ml_b > 63 {
                    out_ptr.cast::<u64>().write_unaligned(container.to_le());
                    let b = ((bit_pos >> 3) & 7) as usize;
                    out_ptr = out_ptr.add(b);
                    container >>= b * 8;
                    bit_pos &= 7;
                }
                container |= mask_low_bits_u64(u64::from(seq.literal_length), ll_b) << bit_pos;
                bit_pos += ll_b;
                container |= mask_low_bits_u64(u64::from(seq.match_length_base), ml_b) << bit_pos;
                bit_pos += ml_b;
                if bit_pos + of_b > 63 {
                    out_ptr.cast::<u64>().write_unaligned(container.to_le());
                    let b = ((bit_pos >> 3) & 7) as usize;
                    out_ptr = out_ptr.add(b);
                    container >>= b * 8;
                    bit_pos &= 7;
                }
                container |= mask_low_bits_u64(u64::from(seq.offset_base), of_b) << bit_pos;
                bit_pos += of_b;
            }

            out_ptr.cast::<u64>().write_unaligned(container.to_le());
            let b = ((bit_pos >> 3) & 7) as usize;
            out_ptr = out_ptr.add(b);
            container >>= b * 8;
            bit_pos &= 7;
        }

        SeqEncodeOutcome {
            written: out_ptr.offset_from(out_base) as usize,
            container,
            bit_pos,
            ll_state,
            of_state,
            ml_state,
            remaining,
            invalid: invalid != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar_row_mask(tags: &[u8], tag: u8, head: usize) -> u64 {
        let (before, after) = tags.split_at(head);
        after
            .iter()
            .chain(before)
            .enumerate()
            .fold(0u64, |m, (bit, &v)| m | (u64::from(v == tag) << bit))
    }

    #[test]
    fn simd_row_match_mask_matches_scalar_for_all_sizes_and_rotations() {
        for &size in &[16usize, 32, 64] {
            let tags: Vec<u8> = (0..size).map(|i| ((i * 7 + 3) % 11) as u8).collect();
            for tag in 0u8..12 {
                for head in 0..size {
                    if let Some(got) = row_match_mask_simd(&tags, tag, head) {
                        assert_eq!(got, scalar_row_mask(&tags, tag, head));
                    }
                }
            }
        }
        assert_eq!(row_match_mask_simd(&[0u8; 8], 0, 0), None);
    }

    #[test]
    fn probe_and_count_match_handles_short_long_and_mismatch_inputs() {
        let a = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let mut b = a.to_vec();
        assert_eq!(probe_and_count_match(a, &b, 0), a.len());
        b[37] ^= 1;
        assert_eq!(probe_and_count_match(a, &b, 0), 37);
        assert_eq!(probe_and_count_match(a, &b, 35), 0);
        assert_eq!(probe_and_count_match(a, &b, a.len()), 0);
    }

    #[test]
    fn seq_fse_table_rebuild_rejects_out_of_bounds_transitions() {
        let mut table = SeqFseTable::default();
        // Valid 4-entry table: next_state + (1 << nb_bits) <= 4.
        let ok = table
            .rebuild::<()>(4, 9, 16, |dst| {
                for e in dst.iter_mut() {
                    *e = SeqFseEntry {
                        base: 0,
                        next_state: 2,
                        nb_add_bits: 16,
                        nb_bits: 1,
                    };
                }
                Ok(4)
            })
            .unwrap();
        assert!(ok);
        assert_eq!(table.len(), 4);

        // Transition out of bounds: 3 + (1 << 1) = 5 > 4.
        let ok = table
            .rebuild::<()>(4, 9, 16, |dst| {
                dst[0] = SeqFseEntry {
                    base: 0,
                    next_state: 3,
                    nb_add_bits: 0,
                    nb_bits: 1,
                };
                Ok(4)
            })
            .unwrap();
        assert!(!ok);
        assert!(table.is_empty());

        // nb_add_bits exceeds max_nb_add_bits.
        let ok = table
            .rebuild::<()>(4, 9, 16, |dst| {
                dst[0] = SeqFseEntry {
                    base: 0,
                    next_state: 0,
                    nb_add_bits: 17,
                    nb_bits: 0,
                };
                Ok(4)
            })
            .unwrap();
        assert!(!ok);
        assert!(table.is_empty());

        // Non-power-of-two length rejected.
        let ok = table.rebuild::<()>(3, 9, 16, |_| Ok(3)).unwrap();
        assert!(!ok);
        assert!(table.is_empty());
    }

    #[test]
    fn double_fast_handles_empty_short_and_incompressible_blocks() {
        let mut htab = vec![0u32; 1 << 12];
        let mut ctab = vec![0u32; 1 << 12];
        let mut seqs = Vec::with_capacity(MAX_BLOCK_SIZE / 4);
        let mut lits = Vec::with_capacity(MAX_BLOCK_SIZE + 16);

        // Empty and short blocks must return early without out-of-bounds pointer arithmetic.
        let mut offsets = [1, 4];
        assert_eq!(
            compress_block_double_fast_ext_dict::<5>(
                &[],
                0,
                &[],
                0,
                0,
                12,
                12,
                &mut htab,
                &mut ctab,
                &mut offsets,
                &mut seqs,
                &mut lits,
            ),
            (0, RawLongLength::None)
        );
        assert_eq!(
            compress_block_double_fast_no_dict::<5>(
                &[],
                0,
                0,
                0,
                12,
                12,
                &mut htab,
                &mut ctab,
                &mut offsets,
                &mut seqs,
                &mut lits,
            ),
            (0, RawLongLength::None)
        );
        assert_eq!(
            compress_block_double_fast_ext_dict::<5>(
                b"12345678",
                16,
                b"abcdefgh",
                8,
                16,
                12,
                12,
                &mut htab,
                &mut ctab,
                &mut offsets,
                &mut seqs,
                &mut lits,
            ),
            (8, RawLongLength::None)
        );

        // Incompressible 128 KiB block exercises large step acceleration near end_ptr.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut incomp = vec![0u8; MAX_BLOCK_SIZE];
        for b in &mut incomp {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (state >> 56) as u8;
        }
        let dict = vec![0xAAu8; 64];
        let mut offsets = [1, 4];
        let (trailing, long_len) = compress_block_double_fast_ext_dict::<5>(
            &incomp,
            128,
            &dict,
            64,
            128,
            12,
            12,
            &mut htab,
            &mut ctab,
            &mut offsets,
            &mut seqs,
            &mut lits,
        );
        assert_eq!(long_len, RawLongLength::None);
        assert!(trailing <= MAX_BLOCK_SIZE);

        htab.fill(0);
        ctab.fill(0);
        seqs.clear();
        lits.clear();
        let mut offsets = [1, 4];
        let (trailing_nd, long_len_nd) = compress_block_double_fast_no_dict::<5>(
            &incomp,
            128,
            128,
            128,
            12,
            12,
            &mut htab,
            &mut ctab,
            &mut offsets,
            &mut seqs,
            &mut lits,
        );
        assert_eq!(long_len_nd, RawLongLength::None);
        assert!(trailing_nd <= MAX_BLOCK_SIZE);
    }

    #[test]
    fn huf_fast_tables_validate_weights_and_build_x2() {
        assert_eq!(
            HufFastSingleTable::from_weights(0, &[1, 1]).unwrap_err(),
            HufFastTableError::InvalidWeights
        );
        assert_eq!(
            HufFastSingleTable::from_weights(12, &[1, 1]).unwrap_err(),
            HufFastTableError::InvalidWeights
        );
        assert_eq!(
            HufFastSingleTable::from_weights(1, &[1, 0]).unwrap_err(),
            HufFastTableError::InvalidWeights
        );
        assert_eq!(
            HufFastSingleTable::from_weights(1, &[2, 1]).unwrap_err(),
            HufFastTableError::InvalidWeights
        );
        assert_eq!(
            HufFastSingleTable::from_weights(2, &[2, 1]).unwrap_err(),
            HufFastTableError::InvalidWeights
        );
        assert_eq!(
            HufFastSingleTable::from_weights(2, &[1, 1]).unwrap_err(),
            HufFastTableError::InvalidWeights
        );
        assert_eq!(
            HufFastSingleTable::from_weights(1, &[1; 257]).unwrap_err(),
            HufFastTableError::InvalidWeights
        );

        let mut weights = vec![0u8; b'b' as usize + 1];
        weights[b'a' as usize] = 1;
        weights[b'b' as usize] = 1;
        let fast_single = HufFastSingleTable::from_weights(1, &weights).unwrap();
        let fast_double = HufFastDoubleTable::from_single(&fast_single).unwrap();
        assert_eq!(fast_single.as_slice().len(), HUF_FAST_TABLE_LEN);
        assert_eq!(fast_double.as_slice().len(), HUF_FAST_TABLE_LEN);
        assert_eq!(fast_double.as_slice()[0].seq, u16::from_le_bytes(*b"aa"));
        assert_eq!(fast_double.as_slice()[0].bits, 2);
        assert_eq!(fast_double.as_slice()[0].emitted, 2);
        assert_eq!(fast_double.as_slice()[512].seq, u16::from_le_bytes(*b"ab"));

        // Depth-11 tree has 11-bit symbols whose X2 entries emit only 1 symbol.
        let deep_weights = [1u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let deep_single = HufFastSingleTable::from_weights(11, &deep_weights).unwrap();
        let deep_double = HufFastDoubleTable::from_single(&deep_single).unwrap();
        assert_eq!(deep_double.as_slice()[0].emitted, 1);
        assert_eq!(deep_double.as_slice()[0].bits, 11);
    }

    #[test]
    fn huf_decompress_4x_fast_handles_boundaries_and_overflow_guards() {
        let mut weights = vec![0u8; b'b' as usize + 1];
        weights[b'a' as usize] = 1;
        weights[b'b' as usize] = 1;
        let single = HufFastSingleTable::from_weights(1, &weights).unwrap();
        let double = HufFastDoubleTable::from_single(&single).unwrap();

        let src = [0xAAu8; 32];
        let srcs = [&src[..], &src[..], &src[..], &src[..]];

        // Overflowing ptrs must be rejected safely without OOB reads.
        let mut ptrs = [usize::MAX - 4, 16, 16, 16];
        let mut containers = [0u64; 4];
        let mut bits = [0u32; 4];
        let mut d0 = [0u8; 32];
        let mut d1 = [0u8; 32];
        let mut d2 = [0u8; 32];
        let mut d3 = [0u8; 32];
        assert_eq!(
            huf_decompress_4x2_fast(
                &double,
                srcs,
                &mut ptrs,
                &mut containers,
                &mut bits,
                [&mut d0, &mut d1, &mut d2, &mut d3],
            ),
            [0; 4]
        );
        assert_eq!(
            huf_decompress_4x1_fast(
                &single,
                srcs,
                &mut ptrs,
                &mut containers,
                &mut bits,
                [&mut d0, &mut d1, &mut d2, &mut d3],
            ),
            [0; 4]
        );

        // Short dsts and short srcs return zero progress cleanly.
        let mut short_d0 = [0u8; 9];
        let mut ptrs = [16; 4];
        assert_eq!(
            huf_decompress_4x2_fast(
                &double,
                srcs,
                &mut ptrs,
                &mut containers,
                &mut bits,
                [&mut short_d0, &mut d1, &mut d2, &mut d3],
            ),
            [0; 4]
        );
        let mut tiny_d0 = [0u8; 4];
        assert_eq!(
            huf_decompress_4x1_fast(
                &single,
                srcs,
                &mut ptrs,
                &mut containers,
                &mut bits,
                [&mut tiny_d0, &mut d1, &mut d2, &mut d3],
            ),
            [0; 4]
        );

        // `ptrs[i] < 8` returns zero progress without mutating caller containers.
        let mut low_ptrs = [7, 8, 8, 8];
        let sentinel = [0x1122_3344_5566_7788u64; 4];
        let mut low_containers = sentinel;
        let mut low_bits = [0u32; 4];
        assert_eq!(
            huf_decompress_4x2_fast(
                &double,
                srcs,
                &mut low_ptrs,
                &mut low_containers,
                &mut low_bits,
                [&mut d0, &mut d1, &mut d2, &mut d3],
            ),
            [0; 4]
        );
        assert_eq!(low_containers, sentinel);
        assert_eq!(
            huf_decompress_4x1_fast(
                &single,
                srcs,
                &mut low_ptrs,
                &mut low_containers,
                &mut low_bits,
                [&mut d0, &mut d1, &mut d2, &mut d3],
            ),
            [0; 4]
        );
        assert_eq!(low_containers, sentinel);

        // Valid decode starting at bits_consumed == 64 and ptrs == 8 exercises exact lower bound.
        let mut ptrs = [8; 4];
        let mut bits = [64; 4];
        let mut d0 = [0u8; 10];
        let mut d1 = [0u8; 10];
        let mut d2 = [0u8; 10];
        let mut d3 = [0u8; 10];
        let w2 = huf_decompress_4x2_fast(
            &double,
            srcs,
            &mut ptrs,
            &mut containers,
            &mut bits,
            [&mut d0, &mut d1, &mut d2, &mut d3],
        );
        assert_eq!(w2, [10; 4]);
        assert_eq!(ptrs, [0; 4]);
        // 0xAA = 0b1010_1010 -> MSB-first bits 1,0,1,0... decode to "bababababa".
        assert_eq!(&d0, b"bababababa");
        assert_eq!(&d3, b"bababababa");

        let mut ptrs = [8; 4];
        let mut bits = [64; 4];
        let mut d0 = [0u8; 5];
        let mut d1 = [0u8; 5];
        let mut d2 = [0u8; 5];
        let mut d3 = [0u8; 5];
        let w1 = huf_decompress_4x1_fast(
            &single,
            srcs,
            &mut ptrs,
            &mut containers,
            &mut bits,
            [&mut d0, &mut d1, &mut d2, &mut d3],
        );
        assert_eq!(w1, [5; 4]);
        assert_eq!(ptrs, [0; 4]);
        assert_eq!(&d0, b"babab");
        assert_eq!(&d3, b"babab");

        // Depth-11 tree mixes 1-symbol (11-bit: sym 0 = 0b00000000000, sym 1 = 0b00000000001)
        // and 2-symbol (1-bit: sym 11 = 0b1) X2 entries.
        let deep_weights = [1u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let deep_single = HufFastSingleTable::from_weights(11, &deep_weights).unwrap();
        let deep_double = HufFastDoubleTable::from_single(&deep_single).unwrap();
        // Top-to-bottom bits of u64:
        // step 1: 0b0000_0000_000 (11b -> sym 0, emitted=1)
        // step 2: 0b1, 0b1        (2b  -> sym 11, sym 11, emitted=2)
        // step 3: 0b0000_0000_001 (11b -> sym 1, emitted=1)
        // step 4: 0b1, 0b1        (2b  -> sym 11, sym 11, emitted=2)
        // step 5: 0b1, 0b1        (2b  -> sym 11, sym 11, emitted=2)
        // Total = 28 bits, 8 emitted symbols: [0, 11, 11, 1, 11, 11, 11, 11].
        let word: u64 = (0b11u64 << 51) | (1u64 << 40) | (0b1111u64 << 36);
        let mut deep_src = [0u8; 16];
        deep_src[0..8].copy_from_slice(&word.to_le_bytes());
        let deep_srcs = [&deep_src[..]; 4];
        let mut ptrs = [8; 4];
        let mut containers = [0u64; 4];
        let mut bits = [64; 4];
        let mut out0 = [0u8; 16];
        let mut out1 = [0u8; 16];
        let mut out2 = [0u8; 16];
        let mut out3 = [0u8; 16];
        let written = huf_decompress_4x2_fast(
            &deep_double,
            deep_srcs,
            &mut ptrs,
            &mut containers,
            &mut bits,
            [&mut out0, &mut out1, &mut out2, &mut out3],
        );
        assert_eq!(written, [8; 4]);
        assert_eq!(bits, [28; 4]);
        let expected = [0u8, 11, 11, 1, 11, 11, 11, 11];
        assert_eq!(&out0[..8], &expected);
        assert_eq!(&out3[..8], &expected);
    }

    #[test]
    fn huf_compress_1x_fast_handles_short_len4_and_12bit_codes() {
        let mut codes = [HufCode::default(); 256];
        codes[b'a' as usize] = HufCode { value: 0, bits: 1 };
        let src = b"aaaaabbbbb";
        let mut dst = [0u8; 64];
        assert_eq!(
            huf_compress_1x_fast(&codes, src, &mut dst),
            HufCompressStep::MissingSymbol
        );

        // src.len() == 4 with max_bits <= 11 must not offset past src and uses the 4-symbol path.
        let mut dst = [0u8; 16];
        let step4 = huf_compress_1x_fast(&codes, b"aaaa", &mut dst);
        assert_eq!(
            step4,
            HufCompressStep::Done {
                written: 0,
                container: 0,
                bit_pos: 4,
                remaining: 0,
            }
        );

        // 12-bit code path (4 symbols per flush).
        codes[b'b' as usize] = HufCode {
            value: 0x0FFF,
            bits: 12,
        };
        let mut dst = [0u8; 32];
        let step12 = huf_compress_1x_fast(&codes, b"bbbb", &mut dst);
        assert_eq!(
            step12,
            HufCompressStep::Done {
                written: 6,
                container: 0,
                bit_pos: 0,
                remaining: 0,
            }
        );
        assert_eq!(&dst[..6], &[0xFF; 6]);

        // max_bits > 12 or dst.len() < 16 returns no progress safely.
        codes[b'c' as usize] = HufCode { value: 1, bits: 13 };
        assert_eq!(
            huf_compress_1x_fast(&codes, b"aaaa", &mut dst),
            HufCompressStep::Done {
                written: 0,
                container: 0,
                bit_pos: 0,
                remaining: 4,
            }
        );
        codes[b'c' as usize] = HufCode::default();
        let mut short_dst = [0u8; 15];
        assert_eq!(
            huf_compress_1x_fast(&codes, b"aaaaa", &mut short_dst),
            HufCompressStep::Done {
                written: 0,
                container: 0,
                bit_pos: 0,
                remaining: 5,
            }
        );
    }

    #[test]
    fn run_fast_sequences_with_prefix_handles_short_dst_and_prefix_tail_matches() {
        let mut ll = SeqFseTable::default();
        let mut of = SeqFseTable::default();
        let mut ml = SeqFseTable::default();

        // Zero-base tables + short dst (< 16) must exit cleanly without OOB write.
        assert!(ll
            .rebuild::<()>(1, 9, 16, |d| {
                d[0] = SeqFseEntry {
                    base: 0,
                    next_state: 0,
                    nb_add_bits: 0,
                    nb_bits: 0,
                };
                Ok(1)
            })
            .unwrap());
        assert!(of
            .rebuild::<()>(1, 8, 31, |d| {
                d[0] = SeqFseEntry {
                    base: 0,
                    next_state: 0,
                    nb_add_bits: 0,
                    nb_bits: 0,
                };
                Ok(1)
            })
            .unwrap());
        assert!(ml
            .rebuild::<()>(1, 9, 16, |d| {
                d[0] = SeqFseEntry {
                    base: 0,
                    next_state: 0,
                    nb_add_bits: 0,
                    nb_bits: 0,
                };
                Ok(1)
            })
            .unwrap());

        let payload = [0u8; 32];
        let literals = [0u8; 32];
        let prefix = [0x5Au8; 64];
        let mut tiny_dst = [0u8; 4];
        let mut state = SeqExecState {
            ptr: 24,
            container: 0,
            bits_consumed: 0,
            ll_state: 0,
            of_state: 0,
            ml_state: 0,
            repeat_offsets: [16, 16, 16],
            lit_pos: 0,
            position: 0,
            idx: 0,
        };
        assert_eq!(
            run_fast_sequences_with_prefix(
                &mut state,
                &payload,
                &ll,
                &of,
                &ml,
                &literals,
                16,
                &prefix,
                &mut tiny_dst,
                1,
            ),
            SeqExecOutcome::Done
        );

        // Overflowing state.ptr or lit_limit must return Done safely.
        let mut dst = [0u8; 128];
        let mut bad_ptr = state;
        bad_ptr.ptr = usize::MAX - 4;
        assert_eq!(
            run_fast_sequences_with_prefix(
                &mut bad_ptr,
                &payload,
                &ll,
                &of,
                &ml,
                &literals,
                16,
                &prefix,
                &mut dst,
                1,
            ),
            SeqExecOutcome::Done
        );
        assert_eq!(
            run_fast_sequences_with_prefix(
                &mut state,
                &payload,
                &ll,
                &of,
                &ml,
                &literals,
                usize::MAX - 4,
                &prefix,
                &mut dst,
                1,
            ),
            SeqExecOutcome::Done
        );

        // Test prefix matches right up to prefix_end across all three copy arms (16, 17, 32, 64, 70, and prefix_dist < 16).
        let prefix: Vec<u8> = (0u8..96).collect();
        for &(match_len, prefix_dist) in &[
            (10usize, 12usize),
            (16, 16),
            (17, 17),
            (32, 32),
            (63, 63),
            (64, 64),
            (70, 70),
        ] {
            assert!(ml
                .rebuild::<()>(1, 9, 16, |d| {
                    d[0] = SeqFseEntry {
                        base: match_len as u32,
                        next_state: 0,
                        nb_add_bits: 0,
                        nb_bits: 0,
                    };
                    Ok(1)
                })
                .unwrap());
            let mut dst = vec![0u8; match_len + 32];
            let mut st = SeqExecState {
                ptr: 24,
                container: 0,
                bits_consumed: 0,
                ll_state: 0,
                of_state: 0,
                ml_state: 0,
                repeat_offsets: [prefix_dist as u32; 3],
                lit_pos: 0,
                position: 0,
                idx: 0,
            };
            let outcome = run_fast_sequences_with_prefix(
                &mut st, &payload, &ll, &of, &ml, &literals, 16, &prefix, &mut dst, 1,
            );
            assert_eq!(outcome, SeqExecOutcome::Done);
            assert_eq!(st.idx, 1);
            assert_eq!(st.position, match_len);
            let start = prefix.len() - prefix_dist;
            assert_eq!(&dst[..match_len], &prefix[start..start + match_len]);
        }

        // Cross-boundary prefix match (match_len > prefix_dist) must return Fallback cleanly.
        assert!(ml
            .rebuild::<()>(1, 9, 16, |d| {
                d[0] = SeqFseEntry {
                    base: 20,
                    next_state: 0,
                    nb_add_bits: 0,
                    nb_bits: 0,
                };
                Ok(1)
            })
            .unwrap());
        let mut dst = vec![0u8; 64];
        let mut st = SeqExecState {
            ptr: 24,
            container: 0,
            bits_consumed: 0,
            ll_state: 0,
            of_state: 0,
            ml_state: 0,
            repeat_offsets: [10, 10, 10],
            lit_pos: 0,
            position: 0,
            idx: 0,
        };
        assert_eq!(
            run_fast_sequences_with_prefix(
                &mut st, &payload, &ll, &of, &ml, &literals, 16, &prefix, &mut dst, 1,
            ),
            SeqExecOutcome::Fallback {
                lit_len: 0,
                match_len: 20,
                offset: 10,
            }
        );
    }

    #[test]
    fn encode_sequences_fast_validates_guards_and_high_bitwidth_flushes() {
        let tr = [FlatSymbolTransform::default(); 64];
        let states = [0u16; 512];
        let mut dst = [0u8; 64];

        // Empty input or short dst sets invalid.
        let empty = encode_sequences_fast(
            &mut dst,
            &[],
            &[],
            &[],
            &[],
            &tr,
            &states,
            u64::MAX,
            &tr,
            &states,
            u64::MAX,
            &tr,
            &states,
            u64::MAX,
            0,
            0,
            0,
        );
        assert!(empty.invalid);

        let seqs = [
            RawSeq {
                offset_base: 0x7FFF_FFFF,
                literal_length: 0xFFFF,
                match_length_base: 0xFFFF,
            },
            RawSeq {
                offset_base: 0x7FFF_FFFF,
                literal_length: 0xFFFF,
                match_length_base: 0xFFFF,
            },
        ];
        // Exercise worst-case bit widths (ll_b=16, ml_b=16, of_b=31 -> triggers intermediate flushes).
        let ll_codes = [35u8, 35u8];
        let ml_codes = [52u8, 52u8];
        let of_codes = [31u8, 31u8];
        let mut short_dst = [0u8; 31];
        let short_out = encode_sequences_fast(
            &mut short_dst,
            &seqs,
            &ll_codes,
            &of_codes,
            &ml_codes,
            &tr,
            &states,
            u64::MAX,
            &tr,
            &states,
            u64::MAX,
            &tr,
            &states,
            u64::MAX,
            0,
            0,
            0,
        );
        assert!(short_out.invalid);

        let ok = encode_sequences_fast(
            &mut dst,
            &seqs,
            &ll_codes,
            &of_codes,
            &ml_codes,
            &tr,
            &states,
            u64::MAX,
            &tr,
            &states,
            u64::MAX,
            &tr,
            &states,
            u64::MAX,
            0,
            0,
            0,
        );
        assert!(!ok.invalid);
        assert_eq!(ok.remaining, 0);
        assert!(ok.written > 0 && ok.written <= dst.len());

        // Invalid code in interior sequence sets invalid without OOB access.
        let bad_ll = [64u8, 35u8];
        let bad = encode_sequences_fast(
            &mut dst,
            &seqs,
            &bad_ll,
            &of_codes,
            &ml_codes,
            &tr,
            &states,
            u64::MAX,
            &tr,
            &states,
            u64::MAX,
            &tr,
            &states,
            u64::MAX,
            0,
            0,
            0,
        );
        assert!(bad.invalid);

        // Bit-exact verification against a scalar reference encoder with non-trivial FSE tables.
        let mut ll_tr = [FlatSymbolTransform::default(); 64];
        let mut of_tr = [FlatSymbolTransform::default(); 64];
        let mut ml_tr = [FlatSymbolTransform::default(); 64];
        let mut ll_st = [0u16; 512];
        let mut of_st = [0u16; 512];
        let mut ml_st = [0u16; 512];
        for i in 0..512 {
            ll_st[i] = ((i * 5 + 3) & 63) as u16;
            of_st[i] = ((i * 3 + 7) & 31) as u16;
            ml_st[i] = ((i * 7 + 1) & 63) as u16;
        }
        for sym in 0..64 {
            ll_tr[sym] = FlatSymbolTransform {
                delta_find_state: (sym as i32) & 7,
                delta_nb_bits: (3u32 << 16) | 1,
            };
            of_tr[sym] = FlatSymbolTransform {
                delta_find_state: (sym as i32) & 3,
                delta_nb_bits: (2u32 << 16) | 1,
            };
            ml_tr[sym] = FlatSymbolTransform {
                delta_find_state: (sym as i32) & 7,
                delta_nb_bits: (4u32 << 16) | 1,
            };
        }
        let test_seqs = [
            RawSeq {
                offset_base: 0x1234,
                literal_length: 0x05A3,
                match_length_base: 0x01C7,
            },
            RawSeq {
                offset_base: 0x002B,
                literal_length: 0x0015,
                match_length_base: 0x0031,
            },
            RawSeq {
                offset_base: 0x7FFF_1234,
                literal_length: 0xBEEF,
                match_length_base: 0xCAFE,
            },
        ];
        let test_ll = [26u8, 18, 35];
        let test_of = [12u8, 5, 30];
        let test_ml = [44u8, 37, 52];

        let mut fast_dst = [0u8; 128];
        let fast = encode_sequences_fast(
            &mut fast_dst,
            &test_seqs,
            &test_ll,
            &test_of,
            &test_ml,
            &ll_tr,
            &ll_st,
            u64::MAX,
            &of_tr,
            &of_st,
            u64::MAX,
            &ml_tr,
            &ml_st,
            u64::MAX,
            19,
            11,
            23,
        );
        assert!(!fast.invalid);
        assert_eq!(fast.remaining, 0);

        // Reference bit-by-bit LSB-first encoder.
        let mut ref_bits = Vec::<u8>::new();
        let push_bits = |bits: &mut Vec<u8>, val: u64, width: u32| {
            for k in 0..width {
                bits.push(((val >> k) & 1) as u8);
            }
        };
        let last = test_seqs.len() - 1;
        push_bits(
            &mut ref_bits,
            u64::from(test_seqs[last].literal_length),
            u32::from(LL_BITS_64[usize::from(test_ll[last])]),
        );
        push_bits(
            &mut ref_bits,
            u64::from(test_seqs[last].match_length_base),
            u32::from(ML_BITS_64[usize::from(test_ml[last])]),
        );
        push_bits(
            &mut ref_bits,
            u64::from(test_seqs[last].offset_base),
            u32::from(test_of[last] & 31),
        );
        let (mut r_ll, mut r_of, mut r_ml) = (19u32, 11u32, 23u32);
        for idx in (0..last).rev() {
            let of_w =
                (r_of.wrapping_add(of_tr[usize::from(test_of[idx])].delta_nb_bits) >> 16) & 15;
            push_bits(&mut ref_bits, u64::from(r_of), of_w);
            r_of = u32::from(
                of_st[(((r_of >> of_w) as i32)
                    .wrapping_add(of_tr[usize::from(test_of[idx])].delta_find_state)
                    as usize)
                    & 511],
            );

            let ml_w =
                (r_ml.wrapping_add(ml_tr[usize::from(test_ml[idx])].delta_nb_bits) >> 16) & 15;
            push_bits(&mut ref_bits, u64::from(r_ml), ml_w);
            r_ml = u32::from(
                ml_st[(((r_ml >> ml_w) as i32)
                    .wrapping_add(ml_tr[usize::from(test_ml[idx])].delta_find_state)
                    as usize)
                    & 511],
            );

            let ll_w =
                (r_ll.wrapping_add(ll_tr[usize::from(test_ll[idx])].delta_nb_bits) >> 16) & 15;
            push_bits(&mut ref_bits, u64::from(r_ll), ll_w);
            r_ll = u32::from(
                ll_st[(((r_ll >> ll_w) as i32)
                    .wrapping_add(ll_tr[usize::from(test_ll[idx])].delta_find_state)
                    as usize)
                    & 511],
            );

            push_bits(
                &mut ref_bits,
                u64::from(test_seqs[idx].literal_length),
                u32::from(LL_BITS_64[usize::from(test_ll[idx])]),
            );
            push_bits(
                &mut ref_bits,
                u64::from(test_seqs[idx].match_length_base),
                u32::from(ML_BITS_64[usize::from(test_ml[idx])]),
            );
            push_bits(
                &mut ref_bits,
                u64::from(test_seqs[idx].offset_base),
                u32::from(test_of[idx] & 31),
            );
        }
        assert_eq!(
            (fast.ll_state, fast.of_state, fast.ml_state),
            (r_ll, r_of, r_ml)
        );
        let mut fast_bits = Vec::<u8>::new();
        for &byte in &fast_dst[..fast.written] {
            push_bits(&mut fast_bits, u64::from(byte), 8);
        }
        push_bits(&mut fast_bits, fast.container, fast.bit_pos);
        assert_eq!(fast_bits, ref_bits);
    }
}
