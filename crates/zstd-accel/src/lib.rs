//! Minimal audited pointer and SIMD hot-path kernels for `zstd-codec`.
//!
//! This leaf crate has zero dependencies and quarantines all `unsafe` code in
//! the workspace so that `zstd-core`, `zstd-legacy`, `zstd-codec`, `zstd-train`,
//! and `zstd` can all unconditionally enforce `#![forbid(unsafe_code)]`.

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
/// loads and 16-byte wildcopies.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn run_fast_sequences(
    state: &mut SeqExecState,
    src_payload: &[u8],
    ll_entries: &[SeqFseEntry],
    of_entries: &[SeqFseEntry],
    ml_entries: &[SeqFseEntry],
    literals: &[u8],
    lit_limit: usize,
    dst: &mut [u8],
    last_idx: usize,
) -> SeqExecOutcome {
    if state.ptr < 16
        || src_payload.len() < 8
        || state.ptr + 8 > src_payload.len()
        || literals.len() < lit_limit + 16
        || ll_entries.is_empty()
        || of_entries.is_empty()
        || ml_entries.is_empty()
        || !ll_entries.len().is_power_of_two()
        || !of_entries.len().is_power_of_two()
        || !ml_entries.len().is_power_of_two()
    {
        return SeqExecOutcome::Done;
    }

    let ll_mask = ll_entries.len() - 1;
    let of_mask = of_entries.len() - 1;
    let ml_mask = ml_entries.len() - 1;
    let ll_ptr = ll_entries.as_ptr();
    let of_ptr = of_entries.as_ptr();
    let ml_ptr = ml_entries.as_ptr();
    let src_base = src_payload.as_ptr();
    let lit_base = literals.as_ptr();
    let dst_len = dst.len();
    let dst_base = dst.as_mut_ptr();

    let mut ptr = state.ptr;
    let mut container = state.container;
    let mut bits_consumed = state.bits_consumed;
    let mut ll_state = state.ll_state;
    let mut of_state = state.of_state;
    let mut ml_state = state.ml_state;
    let [mut r0, mut r1, mut r2] = state.repeat_offsets;
    let mut pos = state.position;
    let mut lp = state.lit_pos;
    let mut cur = state.idx;

    let mut outcome = SeqExecOutcome::Done;

    // SAFETY:
    // - `ptr >= 16` at each loop entry and `ptr + 8 <= src_payload.len()` initially;
    //   at most 2 refills (<= 8 + <= 6 bytes) run per sequence, keeping `ptr + 8 <= src_payload.len()`.
    // - `ll_mask`, `of_mask`, `ml_mask` equal `len - 1` for power-of-two slices, so
    //   masked table lookups are strictly `< len`.
    // - `literals.len() >= lit_limit + 16` and `lp + lit_len <= lit_limit`, so 16-byte
    //   literal reads at `lp + l` (`l < lit_len`) stay strictly within `literals`.
    // - `match_end + 16 <= dst_len` and `1 <= offset <= literal_end` are checked before
    //   any `dst_base` wildcopy, and `copy_nonoverlapping` only uses width <= offset.
    unsafe {
        while cur < last_idx && ptr >= 16 {
            let ll_e = *ll_ptr.add(ll_state & ll_mask);
            let of_e = *of_ptr.add(of_state & of_mask);
            let ml_e = *ml_ptr.add(ml_state & ml_mask);

            let step = (bits_consumed >> 3) as usize;
            ptr -= step;
            bits_consumed &= 7;
            container = read_u64_le(src_base.add(ptr));
            let mut win = container << bits_consumed;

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
                ptr -= s2;
                bits_consumed &= 7;
                container = read_u64_le(src_base.add(ptr));
                win = container << bits_consumed;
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
            let next_lp = lp + lit_len;
            let literal_end = pos + lit_len;
            let match_end = literal_end + match_len;

            if next_lp > lit_limit || match_end > dst_len {
                outcome = if match_end > dst_len {
                    SeqExecOutcome::DestinationTooSmall
                } else {
                    SeqExecOutcome::CorruptionDetected
                };
                break;
            }

            if offset != 0 && offset <= literal_end && match_end + 16 <= dst_len {
                std::ptr::copy_nonoverlapping(lit_base.add(lp), dst_base.add(pos), 16);
                if lit_len > 16 {
                    let mut l = 16usize;
                    while l < lit_len {
                        std::ptr::copy_nonoverlapping(
                            lit_base.add(lp + l),
                            dst_base.add(pos + l),
                            16,
                        );
                        l += 16;
                    }
                }
                lp = next_lp;

                let s = literal_end - offset;
                if offset >= 16 {
                    std::ptr::copy_nonoverlapping(dst_base.add(s), dst_base.add(literal_end), 16);
                    if match_len > 16 {
                        let mut m = 16usize;
                        while m < match_len {
                            std::ptr::copy_nonoverlapping(
                                dst_base.add(s + m),
                                dst_base.add(literal_end + m),
                                16,
                            );
                            m += 16;
                        }
                    }
                } else if offset >= 8 {
                    let mut ms = s;
                    let mut md = literal_end;
                    while md < match_end {
                        std::ptr::copy_nonoverlapping(dst_base.add(ms), dst_base.add(md), 8);
                        ms += 8;
                        md += 8;
                    }
                } else if offset == 1 {
                    let byte = *dst_base.add(s);
                    std::ptr::write_bytes(dst_base.add(literal_end), byte, match_len);
                } else {
                    let mut pat = [0u8; 8];
                    std::ptr::copy_nonoverlapping(dst_base.add(s), pat.as_mut_ptr(), offset);
                    for i in offset..8 {
                        pat[i] = pat[i - offset];
                    }
                    let word = u64::from_ne_bytes(pat);
                    let pstep = match offset {
                        2 | 4 => 8,
                        3 => 6,
                        _ => offset,
                    };
                    let mut md = literal_end;
                    while md < match_end {
                        dst_base.add(md).cast::<u64>().write_unaligned(word);
                        md += pstep;
                    }
                }
                pos = match_end;
                cur += 1;
                continue;
            }

            outcome = SeqExecOutcome::Fallback {
                lit_len,
                match_len,
                offset,
            };
            break;
        }
    }

    state.ptr = ptr;
    state.container = container;
    state.bits_consumed = bits_consumed;
    state.ll_state = ll_state;
    state.of_state = of_state;
    state.ml_state = ml_state;
    state.repeat_offsets = [r0, r1, r2];
    state.position = pos;
    state.lit_pos = lp;
    state.idx = cur;
    outcome
}

/// Unchecked pointer-based single-hash (`Strategy::Fast`) no-dictionary block match finder.
///
/// Calls `emit(anchor_rel, start_rel, offbase, length)` for each match found,
/// where offsets are relative to `prefix.as_ptr()`. Returns trailing literal count.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn compress_block_fast_no_dict<const MLS: u32, E>(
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
    mut emit: impl FnMut(usize, usize, u32, usize) -> Result<(), E>,
) -> Result<usize, E> {
    assert!(origin <= low && low <= block_start && block_start <= block_end);
    assert!(block_end - origin <= prefix.len());
    assert!((1..=32).contains(&hlog) && hash_table.len() >= (1usize << hlog));

    let mut anchor = block_start;
    let mut ip0 = anchor + usize::from(skip_first);
    let limit = block_end.saturating_sub(HASH_READ_SIZE);
    let step_increment = 1usize << (SEARCH_STRENGTH - 1);

    let base = prefix.as_ptr();
    // SAFETY: `block_end - origin <= prefix.len()`.
    let end_ptr = unsafe { base.add(block_end - origin) };
    let table_ptr = hash_table.as_mut_ptr();

    // SAFETY:
    // - `origin <= low <= ip0` and `ip3 < limit = block_end - 8`, so every 4- and 8-byte
    //   read at `idx - origin` for `idx in origin..=limit` is within `prefix[..block_end - origin]`.
    // - `hash_table.len() >= 1 << hlog` was asserted above, and `hash_ptr` shifts into `0..1<<hlog`.
    unsafe {
        'search: loop {
            let mut step = stride;
            let mut next_step = ip0 + step_increment;
            let mut ip1 = ip0 + 1;
            let mut ip2 = ip0 + step;
            let mut ip3 = ip2 + 1;
            if ip3 >= limit {
                break;
            }
            let mut hash0 = hash_ptr::<MLS>(base.add(ip0 - origin), hlog);
            let mut hash1 = hash_ptr::<MLS>(base.add(ip1 - origin), hlog);
            let mut index = *table_ptr.add(hash0) as usize;

            let (start, length, offbase) = loop {
                let rep0 = offsets[0] as usize;
                *table_ptr.add(hash0) = ip0 as u32;
                if rep0 != 0 {
                    if let Some(prev) = ip2.checked_sub(rep0) {
                        if prev >= origin
                            && read_u32_le(base.add(ip2 - origin))
                                == read_u32_le(base.add(prev - origin))
                        {
                            *table_ptr.add(hash1) = ip1 as u32;
                            let back = usize::from(
                                prev > origin
                                    && *base.add(ip2 - 1 - origin) == *base.add(prev - 1 - origin),
                            );
                            let len =
                                4 + count_ptr(
                                    base.add(ip2 - origin + 4),
                                    base.add(prev - origin + 4),
                                    end_ptr,
                                ) + back;
                            break (ip2 - back, len, REPCODE1_TO_OFFBASE);
                        }
                    }
                }

                if index >= low
                    && index < ip0
                    && read_u32_le(base.add(ip0 - origin)) == read_u32_le(base.add(index - origin))
                {
                    *table_ptr.add(hash1) = ip1 as u32;
                    let distance = (ip0 - index) as u32;
                    *offsets = [distance, offsets[0]];
                    let mut back = 0usize;
                    while ip0 - back > anchor
                        && index - back > low
                        && *base.add(ip0 - back - 1 - origin)
                            == *base.add(index - back - 1 - origin)
                    {
                        back += 1;
                    }
                    let len =
                        4 + count_ptr(
                            base.add(ip0 - origin + 4),
                            base.add(index - origin + 4),
                            end_ptr,
                        ) + back;
                    break (ip0 - back, len, offset_to_offbase(distance));
                }

                index = *table_ptr.add(hash1) as usize;
                hash0 = hash1;
                hash1 = hash_ptr::<MLS>(base.add(ip2 - origin), hlog);
                (ip0, ip1, ip2) = (ip1, ip2, ip3);
                *table_ptr.add(hash0) = ip0 as u32;
                if index >= low
                    && index < ip0
                    && read_u32_le(base.add(ip0 - origin)) == read_u32_le(base.add(index - origin))
                {
                    if step <= 4 {
                        *table_ptr.add(hash1) = ip1 as u32;
                    }
                    let distance = (ip0 - index) as u32;
                    *offsets = [distance, offsets[0]];
                    let mut back = 0usize;
                    while ip0 - back > anchor
                        && index - back > low
                        && *base.add(ip0 - back - 1 - origin)
                            == *base.add(index - back - 1 - origin)
                    {
                        back += 1;
                    }
                    let len =
                        4 + count_ptr(
                            base.add(ip0 - origin + 4),
                            base.add(index - origin + 4),
                            end_ptr,
                        ) + back;
                    break (ip0 - back, len, offset_to_offbase(distance));
                }

                index = *table_ptr.add(hash1) as usize;
                hash0 = hash1;
                hash1 = hash_ptr::<MLS>(base.add(ip2 - origin), hlog);
                (ip0, ip1) = (ip1, ip2);
                (ip2, ip3) = (ip0 + step, ip1 + step);
                if ip2 >= next_step {
                    step += 1;
                    next_step += step_increment;
                }
                if ip3 >= limit {
                    break 'search;
                }
            };

            emit(anchor - origin, start - origin, offbase, length)?;
            let mut end = start + length;
            if end <= limit {
                *table_ptr.add(hash_ptr::<MLS>(base.add(ip0 + 2 - origin), hlog)) =
                    (ip0 + 2) as u32;
                *table_ptr.add(hash_ptr::<MLS>(base.add(end - 2 - origin), hlog)) =
                    (end - 2) as u32;
            }
            while end <= limit {
                let rep1 = offsets[1] as usize;
                if rep1 == 0 {
                    break;
                }
                let Some(prev) = end.checked_sub(rep1) else {
                    break;
                };
                if prev < origin
                    || read_u32_le(base.add(end - origin)) != read_u32_le(base.add(prev - origin))
                {
                    break;
                }
                let len = 4 + count_ptr(
                    base.add(end - origin + 4),
                    base.add(prev - origin + 4),
                    end_ptr,
                );
                offsets.swap(0, 1);
                *table_ptr.add(hash_ptr::<MLS>(base.add(end - origin), hlog)) = end as u32;
                emit(0, 0, REPCODE1_TO_OFFBASE, len)?;
                end += len;
            }
            anchor = end;
            ip0 = end;
        }
    }

    Ok(block_end - anchor)
}

/// Unchecked pointer-based double-hash (`Strategy::DoubleFast`) no-dictionary block match finder.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn compress_block_double_fast_no_dict<const MLS: u32, E>(
    bytes: &[u8],
    prefix_start: usize,
    block_start: usize,
    lowest: usize,
    hlog: u32,
    clog: u32,
    hash_table: &mut [u32],
    chain_table: &mut [u32],
    offsets: &mut [usize; 2],
    mut emit: impl FnMut(usize, usize, u32, usize) -> Result<(), E>,
) -> Result<usize, E> {
    let prefix_end = prefix_start + bytes.len();
    assert!(prefix_start <= block_start && block_start <= prefix_end);
    assert!((1..=32).contains(&hlog) && hash_table.len() >= (1usize << hlog));
    assert!((1..=32).contains(&clog) && chain_table.len() >= (1usize << clog));

    let history_start = lowest.max(prefix_start);
    let mut anchor = block_start;
    let mut ip = anchor + usize::from(anchor == lowest);
    let limit = prefix_end.saturating_sub(HASH_READ_SIZE);
    const STEP_INCREMENT: usize = 1 << SEARCH_STRENGTH;

    let base = bytes.as_ptr();
    // SAFETY: `bytes.len()` is the exact slice extent.
    let end_ptr = unsafe { base.add(bytes.len()) };
    let long_ptr = hash_table.as_mut_ptr();
    let short_ptr = chain_table.as_mut_ptr();

    // SAFETY:
    // - `prefix_start <= anchor <= ip < limit = prefix_end - 8`, so every 4- and 8-byte
    //   read at `idx - prefix_start` for `idx in prefix_start..=limit` is within `bytes`.
    // - `hash_table.len() >= 1 << hlog` and `chain_table.len() >= 1 << clog` were asserted above.
    unsafe {
        'search: while ip < limit {
            let mut step = 1usize;
            let mut next_step = ip + STEP_INCREMENT;
            let mut next = ip + step;
            let mut long_hash = hash_ptr::<8>(base.add(ip - prefix_start), hlog);
            let mut long_index = *long_ptr.add(long_hash) as usize;

            let (current, position, length, offbase) = loop {
                let ip_ptr = base.add(ip - prefix_start);
                let short_hash = hash_ptr::<MLS>(ip_ptr, clog);
                let short_index = *short_ptr.add(short_hash) as usize;
                *long_ptr.add(long_hash) = ip as u32;
                *short_ptr.add(short_hash) = ip as u32;

                let rep_off = offsets[0];
                if rep_off != 0 {
                    let ip1 = ip + 1;
                    if let Some(rep_idx) = ip1.checked_sub(rep_off) {
                        if rep_idx >= prefix_start && rep_idx < ip1 {
                            let p1 = base.add(ip1 - prefix_start);
                            let pr = base.add(rep_idx - prefix_start);
                            if read_u32_le(p1) == read_u32_le(pr) {
                                let len = 4 + count_ptr(p1.add(4), pr.add(4), end_ptr);
                                break (ip, ip1, len, REPCODE1_TO_OFFBASE);
                            }
                        }
                    }
                }

                let next_ptr = base.add(next - prefix_start);
                let next_hash = hash_ptr::<8>(next_ptr, hlog);
                let (match_idx, match_pos, match_len) = if long_index >= history_start
                    && long_index < ip
                    && read_u64_le(base.add(long_index - prefix_start)) == read_u64_le(ip_ptr)
                {
                    let len = 8 + count_ptr(
                        ip_ptr.add(8),
                        base.add(long_index - prefix_start + 8),
                        end_ptr,
                    );
                    (long_index, ip, len)
                } else {
                    let next_index = *long_ptr.add(next_hash) as usize;
                    if short_index >= history_start
                        && short_index < ip
                        && read_u32_le(base.add(short_index - prefix_start)) == read_u32_le(ip_ptr)
                    {
                        let slen = 4 + count_ptr(
                            ip_ptr.add(4),
                            base.add(short_index - prefix_start + 4),
                            end_ptr,
                        );
                        if next_index > lowest
                            && next_index >= history_start
                            && next_index < next
                            && read_u64_le(base.add(next_index - prefix_start))
                                == read_u64_le(next_ptr)
                        {
                            let llen = 8 + count_ptr(
                                next_ptr.add(8),
                                base.add(next_index - prefix_start + 8),
                                end_ptr,
                            );
                            if llen > slen {
                                (next_index, next, llen)
                            } else {
                                (short_index, ip, slen)
                            }
                        } else {
                            (short_index, ip, slen)
                        }
                    } else {
                        if next >= next_step {
                            step += 1;
                            next_step += STEP_INCREMENT;
                        }
                        ip = next;
                        next += step;
                        if next > limit {
                            break 'search;
                        }
                        long_hash = next_hash;
                        long_index = next_index;
                        continue;
                    }
                };

                let mut pos = match_pos;
                let mut m_idx = match_idx;
                let mut len = match_len;
                while pos > anchor
                    && m_idx > history_start
                    && *base.add(pos - 1 - prefix_start) == *base.add(m_idx - 1 - prefix_start)
                {
                    pos -= 1;
                    m_idx -= 1;
                    len += 1;
                }
                let distance = match_pos - match_idx;
                *offsets = [distance, offsets[0]];
                if step < 4 {
                    *long_ptr.add(next_hash) = next as u32;
                }
                break (ip, pos, len, offset_to_offbase(distance as u32));
            };

            emit(
                anchor - prefix_start,
                position - prefix_start,
                offbase,
                length,
            )?;
            ip = position + length;
            anchor = ip;
            if ip <= limit {
                let p_c2 = base.add(current + 2 - prefix_start);
                *long_ptr.add(hash_ptr::<8>(p_c2, hlog)) = (current + 2) as u32;
                *short_ptr.add(hash_ptr::<MLS>(p_c2, clog)) = (current + 2) as u32;
                *long_ptr.add(hash_ptr::<8>(base.add(ip - 2 - prefix_start), hlog)) =
                    (ip - 2) as u32;
                *short_ptr.add(hash_ptr::<MLS>(base.add(ip - 1 - prefix_start), clog)) =
                    (ip - 1) as u32;

                while ip <= limit {
                    let rep2 = offsets[1];
                    if rep2 == 0 {
                        break;
                    }
                    let Some(rep_idx) = ip.checked_sub(rep2) else {
                        break;
                    };
                    if rep_idx < prefix_start || rep_idx >= ip {
                        break;
                    }
                    let p_ip = base.add(ip - prefix_start);
                    let p_rep = base.add(rep_idx - prefix_start);
                    if read_u32_le(p_ip) != read_u32_le(p_rep) {
                        break;
                    }
                    let len = 4 + count_ptr(p_ip.add(4), p_rep.add(4), end_ptr);
                    offsets.swap(0, 1);
                    *long_ptr.add(hash_ptr::<8>(p_ip, hlog)) = ip as u32;
                    *short_ptr.add(hash_ptr::<MLS>(p_ip, clog)) = ip as u32;
                    emit(0, 0, REPCODE1_TO_OFFBASE, len)?;
                    ip += len;
                    anchor = ip;
                }
            }
        }
    }

    Ok(prefix_end - anchor)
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
}
