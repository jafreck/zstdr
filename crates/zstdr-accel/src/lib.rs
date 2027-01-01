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
    if state.ptr < 16
        || state.bits_consumed > 64
        || src_payload.len() < 8
        || state.ptr + 8 > src_payload.len()
        || state.lit_pos > lit_limit
        || literals.len() < lit_limit + 16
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
    //   `state.lit_pos <= lit_limit <= literals.len() - 16`, `state.position <= dst_len`, and all
    //   initial FSE states are strictly `< table.len()`.
    // - `SeqFseTable::rebuild` enforces `next_state + (1 << nb_bits) <= len`, `ll/ml nb_bits <= 9`,
    //   `of nb_bits <= 8`, `ll/ml nb_add_bits <= 16`, and `of nb_add_bits <= 31`, so by induction
    //   all FSE table lookups stay strictly in bounds without masking and at most 8 + 6 = 14 bytes
    //   are consumed from `src_ptr` per iteration while `src_ptr >= src_limit` (`src_base + 16`).
    // - `lit_len <= lit_end - lit_ptr` and `literals.len() >= lit_limit + 16` guarantee every
    //   16-byte literal read at `lit_ptr` (and `lit_ptr + 16*k` while `< lit_ptr + lit_len`) is
    //   strictly within `literals`.
    // - `o_match_end <= dst_wild_end` (`dst_base + dst_len - 16`) and `1 <= offset <= o_lit_end - dst_base`
    //   guarantee every 16-byte/8-byte wildcopy stays strictly within `dst`, and overlap doubling
    //   uses only non-negative offsets (`NET_ADD`) so `match_ptr >= dst_base` and `dst - match_ptr >= 8`.
    unsafe {
        let src_limit = src_base.add(16);
        let mut src_ptr = src_base.add(state.ptr);
        let mut lit_ptr = lit_base.add(state.lit_pos);
        let lit_end = lit_base.add(lit_limit);
        let mut op = dst_base.add(state.position);
        let dst_wild_end = dst_base.add(dst_len.saturating_sub(16));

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
                let ov = of_e.base + (win >> (64 - of_add)) as u32;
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
                    let index = (of_e.base + bit) as usize + ll0;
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

            let lit_len = ll_e.base as usize + ll_extra;
            let match_len = ml_e.base as usize + ml_extra;

            let rem_lit = lit_end.offset_from(lit_ptr) as usize;
            let rem_wild = dst_wild_end.offset_from(op);

            if rem_wild >= 0
                && lit_len <= rem_lit
                && lit_len <= rem_wild as usize
                && match_len <= rem_wild as usize - lit_len
            {
                let o_lit_end = op.add(lit_len);
                let o_match_end = o_lit_end.add(match_len);
                if offset != 0 && offset <= o_lit_end.offset_from(dst_base) as usize {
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
}
