//! Induced suffix sorting for the legacy dictionary trainer.
//!
//! Based on libdivsufsort-lite, copyright (c) 2003-2008 Yuta Mori.
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in all
//! copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! SOFTWARE.

use core::cmp::Ordering;
use zstd_core::{CodecError, Result};

const ALPHABET_SIZE: usize = 256;
const BUCKET_B_SIZE: usize = ALPHABET_SIZE * ALPHABET_SIZE;
const SS_INSERTIONSORT_THRESHOLD: usize = 8;
const SS_BLOCKSIZE: usize = 1024;
const SS_MISORT_STACKSIZE: usize = 16;
const TR_INSERTIONSORT_THRESHOLD: usize = 8;
const TR_STACKSIZE: usize = 64;

fn bucket_b(first: usize, second: usize) -> usize {
    second * ALPHABET_SIZE + first
}

fn bucket_bstar(first: usize, second: usize) -> usize {
    first * ALPHABET_SIZE + second
}

fn getidx(value: i32) -> usize {
    (if value < 0 { !value } else { value }) as usize
}

fn tr_ilg(n: usize) -> i32 {
    n.checked_ilog2().map_or(-1, |log| log as i32)
}

fn ss_ilg(n: usize) -> i32 {
    tr_ilg(n)
}

fn ss_isqrt(n: usize) -> usize {
    n.isqrt().min(SS_BLOCKSIZE)
}

fn median3<T: Ord>(key: &impl Fn(usize) -> T, [mut a, mut b, c]: [usize; 3]) -> usize {
    if key(a) > key(b) {
        core::mem::swap(&mut a, &mut b);
    }
    if key(b) <= key(c) {
        b
    } else if key(a) > key(c) {
        a
    } else {
        c
    }
}

fn median5<T: Ord>(
    key: &impl Fn(usize) -> T,
    [mut a, mut b, mut c, mut d, mut e]: [usize; 5],
) -> usize {
    use core::mem::swap;

    if key(b) > key(c) {
        swap(&mut b, &mut c);
    }
    if key(d) > key(e) {
        swap(&mut d, &mut e);
    }
    if key(b) > key(d) {
        swap(&mut b, &mut d);
        swap(&mut c, &mut e);
    }
    if key(a) > key(c) {
        swap(&mut a, &mut c);
    }
    if key(a) > key(d) {
        swap(&mut a, &mut d);
        swap(&mut c, &mut e);
    }
    if key(c) > key(d) {
        d
    } else {
        c
    }
}

fn pivot<T: Ord>(n: usize, key: impl Fn(usize) -> T) -> T {
    let middle = n / 2;
    let last = n - 1;
    let at = if n <= 32 {
        median3(&key, [0, middle, last])
    } else if n <= 512 {
        let step = n / 4;
        median5(&key, [0, step, middle, last - step, last])
    } else {
        let step = n / 8;
        median3(
            &key,
            [
                median3(&key, [0, step, 2 * step]),
                median3(&key, [middle - step, middle, middle + step]),
                median3(&key, [last - 2 * step, last - step, last]),
            ],
        )
    };
    key(at)
}

fn fixdown<T: Ord>(order: &mut [i32], mut root: usize, key: &impl Fn(i32) -> T) {
    let entry = order[root];
    let value = key(entry);
    while root < order.len() / 2 {
        let mut child = 2 * root + 1;
        if child + 1 < order.len() && key(order[child]) < key(order[child + 1]) {
            child += 1;
        }
        if key(order[child]) <= value {
            break;
        }
        order[root] = order[child];
        root = child;
    }
    order[root] = entry;
}

fn heapsort<T: Ord>(order: &mut [i32], key: impl Fn(i32) -> T) {
    for root in (0..order.len() / 2).rev() {
        fixdown(order, root, &key);
    }
    for end in (1..order.len()).rev() {
        order.swap(0, end);
        fixdown(&mut order[..end], 0, &key);
    }
}

fn insertionsort(order: &mut [i32], less: impl Fn(i32, i32) -> bool) {
    for i in 1..order.len() {
        let value = order[i];
        let mut j = i;
        while j > 0 && less(value, order[j - 1]) {
            order[j] = order[j - 1];
            j -= 1;
        }
        order[j] = value;
    }
}

fn partition<T: Ord>(order: &mut [i32], value: T, key: impl Fn(i32) -> T) -> (usize, usize) {
    let (mut left, mut i, mut right) = (0, 0, order.len());
    while i < right {
        match key(order[i]).cmp(&value) {
            Ordering::Less => {
                order.swap(i, left);
                left += 1;
                i += 1;
            }
            Ordering::Equal => i += 1,
            Ordering::Greater => {
                right -= 1;
                order.swap(i, right);
            }
        }
    }
    (left, right)
}

struct Substrings<'a> {
    text: &'a [u8],
    positions: &'a [i32],
}

impl Substrings<'_> {
    fn end(&self, id: usize) -> usize {
        self.positions
            .get(id + 1)
            .map_or(self.text.len(), |&next| next as usize + 2)
    }

    fn byte(&self, id: i32, depth: usize) -> u8 {
        self.text[self.positions[id as usize] as usize + depth]
    }

    fn ss_compare(&self, a: i32, b: i32, depth: usize) -> Ordering {
        let a = a as usize;
        let b = b as usize;
        let a_end = self.end(a);
        let b_end = self.end(b);
        let a_start = (self.positions[a] as usize + depth).min(a_end);
        let b_start = (self.positions[b] as usize + depth).min(b_end);
        self.text[a_start..a_end].cmp(&self.text[b_start..b_end])
    }

    fn ss_partition(&self, order: &mut [i32], depth: usize) -> usize {
        let mut first = 0;
        for i in 0..order.len() {
            let id = order[i] as usize;
            if self.positions[id] as usize + depth + 1 == self.end(id) {
                order.swap(first, i);
                first += 1;
            }
        }
        first
    }

    fn ss_mintrosort(&self, order: &mut [i32], depth: usize) {
        let mut task = (0, order.len(), depth, ss_ilg(order.len()));
        let mut stack = [task; SS_MISORT_STACKSIZE];
        let mut pending = 0;
        loop {
            let (first, last, depth, limit) = task;
            let run = &mut order[first..last];
            let n = run.len();
            if n <= SS_INSERTIONSORT_THRESHOLD {
                insertionsort(run, |a, b| self.ss_compare(a, b, depth).is_lt());
            } else {
                let key = |id| self.byte(id, depth);
                let (a, b, limit) = if limit <= 0 {
                    if limit == 0 {
                        heapsort(run, key);
                    }
                    let value = key(run[0]);
                    let end = run.partition_point(|&id| key(id) == value);
                    (0, end, -1)
                } else {
                    let value = pivot(n, |i| key(run[i]));
                    let (a, b) = partition(run, value, key);
                    (a, b, limit - 1)
                };
                let live = a + self.ss_partition(&mut run[a..b], depth);
                let next_limit = if a == 0 && b == n && live == 0 && limit >= 0 {
                    limit + 1
                } else {
                    ss_ilg(b - live)
                };
                let mut next = [
                    (first, first + a, depth, limit),
                    (first + b, last, depth, limit),
                    (first + live, first + b, depth + 1, next_limit),
                ];
                next.sort_unstable_by_key(|&(lo, hi, _, _)| hi - lo);
                let mut work = next.into_iter().filter(|&(lo, hi, _, _)| hi - lo > 1);
                if let Some(smallest) = work.next() {
                    for frame in work.rev() {
                        stack[pending] = frame;
                        pending += 1;
                    }
                    task = smallest;
                    continue;
                }
            }
            if pending == 0 {
                break;
            }
            pending -= 1;
            task = stack[pending];
        }
    }

    fn ss_inplacemerge(&self, mut order: &mut [i32], mut middle: usize, depth: usize) {
        while middle > 0 && middle < order.len() {
            let last = order.len() - 1;
            let value = order[last];
            let split = order[..middle]
                .partition_point(|&entry| self.ss_compare(entry, value, depth).is_le());
            order[split..].rotate_left(middle - split);
            order = &mut order[..last - (middle - split)];
            middle = split;
        }
    }

    fn ss_mergeforward(&self, order: &mut [i32], middle: usize, buf: &mut [i32], depth: usize) {
        let buf = &mut buf[..middle];
        buf.swap_with_slice(&mut order[..middle]);
        let (mut left, mut right) = (0, middle);
        for dest in 0..order.len() {
            if left == middle {
                break;
            }
            if right == order.len() || self.ss_compare(buf[left], order[right], depth).is_le() {
                core::mem::swap(&mut order[dest], &mut buf[left]);
                left += 1;
            } else {
                order.swap(dest, right);
                right += 1;
            }
        }
    }

    fn ss_mergebackward(&self, order: &mut [i32], middle: usize, buf: &mut [i32], depth: usize) {
        let buf = &mut buf[..order.len() - middle];
        buf.swap_with_slice(&mut order[middle..]);
        let (mut left, mut right) = (middle, buf.len());
        for dest in (0..order.len()).rev() {
            if right == 0 {
                break;
            }
            if left == 0
                || self
                    .ss_compare(order[left - 1], buf[right - 1], depth)
                    .is_le()
            {
                right -= 1;
                core::mem::swap(&mut order[dest], &mut buf[right]);
            } else {
                left -= 1;
                order.swap(dest, left);
            }
        }
    }

    fn ss_swapmerge(
        &self,
        mut order: &mut [i32],
        mut middle: usize,
        buf: &mut [i32],
        depth: usize,
    ) {
        while middle > 0 && middle < order.len() {
            let right = order.len() - middle;
            if right <= buf.len() {
                self.ss_mergebackward(order, middle, buf, depth);
                return;
            }
            if middle <= buf.len() {
                self.ss_mergeforward(order, middle, buf, depth);
                return;
            }
            let mut count = 0;
            let mut end = middle.min(right);
            while count < end {
                let half = count + (end - count) / 2;
                if self
                    .ss_compare(order[middle + half], order[middle - half - 1], depth)
                    .is_lt()
                {
                    count = half + 1;
                } else {
                    end = half;
                }
            }
            if count == 0 {
                return;
            }
            let (left_half, right_half) = order.split_at_mut(middle);
            left_half[middle - count..].swap_with_slice(&mut right_half[..count]);
            if middle <= right {
                self.ss_swapmerge(left_half, middle - count, buf, depth);
                order = right_half;
                middle = count;
            } else {
                self.ss_swapmerge(right_half, count, buf, depth);
                order = left_half;
                middle -= count;
            }
        }
    }

    fn sssort(&self, order: &mut [i32], scratch: &mut [i32], depth: usize) {
        let head = order[0];
        let last_suffix = head as usize + 1 == self.positions.len();
        let run = &mut order[usize::from(last_suffix)..];
        let reserve = if scratch.len() < ss_isqrt(run.len()) {
            ss_isqrt(run.len())
        } else {
            0
        };
        let main_end = run.len() - reserve;
        let mut end = 0;
        let mut blocks = 0_usize;
        while main_end - end > SS_BLOCKSIZE {
            let next = end + SS_BLOCKSIZE;
            self.ss_mintrosort(&mut run[end..next], depth);
            let (prefix, rest) = run.split_at_mut(next);
            let buf = if rest.len() > scratch.len() {
                rest
            } else {
                &mut *scratch
            };
            let mut width = SS_BLOCKSIZE;
            for _ in 0..blocks.trailing_ones() {
                self.ss_swapmerge(&mut prefix[next - 2 * width..], width, buf, depth);
                width *= 2;
            }
            end = next;
            blocks += 1;
        }
        self.ss_mintrosort(&mut run[end..main_end], depth);
        let (main, tail) = run.split_at_mut(main_end);
        let buf = if reserve == 0 { scratch } else { &mut *tail };
        let mut width = SS_BLOCKSIZE;
        while blocks != 0 {
            if blocks & 1 != 0 {
                self.ss_swapmerge(&mut main[end - width..], width, buf, depth);
                end -= width;
            }
            blocks >>= 1;
            width *= 2;
        }
        if reserve != 0 {
            self.ss_mintrosort(tail, depth);
            self.ss_inplacemerge(run, main_end, depth);
        }
        if last_suffix {
            let at = run.partition_point(|&entry| self.ss_compare(entry, head, depth).is_lt());
            order[..=at].rotate_left(1);
        }

        // Only the final order needs equality markers, including across merge boundaries.
        for i in (1..order.len()).rev() {
            if self.ss_compare(order[i - 1], order[i], depth).is_eq() {
                order[i] = !order[i];
            }
        }
    }
}

struct TrBudget {
    chance: usize,
    remain: usize,
    increment: usize,
    count: usize,
}

impl TrBudget {
    fn new(n: usize) -> Self {
        Self {
            chance: (tr_ilg(n) * 2 / 3) as usize,
            remain: n,
            increment: n,
            count: 0,
        }
    }

    fn check(&mut self, size: usize) -> bool {
        if size <= self.remain {
            self.remain -= size;
        } else if self.chance > 0 {
            self.remain += self.increment - size;
            self.chance -= 1;
        } else {
            self.count += size;
            return false;
        }
        true
    }
}

fn tr_copy(
    ranks: &mut [i32],
    order: &mut [i32],
    first: usize,
    a: usize,
    b: usize,
    last: usize,
    depth: usize,
) {
    let rank = (b - 1) as i32;
    let (mut read, mut write) = (first, a);
    while read < write {
        if let Some(id) = (order[read] as usize).checked_sub(depth) {
            if ranks[id] == rank {
                order[write] = id as i32;
                ranks[id] = write as i32;
                write += 1;
            }
        }
        read += 1;
    }
    let filled = write;
    (read, write) = (last, b);
    while write > filled {
        read -= 1;
        if let Some(id) = (order[read] as usize).checked_sub(depth) {
            if ranks[id] == rank {
                write -= 1;
                order[write] = id as i32;
                ranks[id] = write as i32;
            }
        }
    }
}

fn tr_partialcopy(
    ranks: &mut [i32],
    order: &mut [i32],
    first: usize,
    a: usize,
    b: usize,
    last: usize,
    depth: usize,
) {
    let rank = (b - 1) as i32;
    let (mut previous, mut new_rank) = (-1, -1);
    let (mut read, mut write) = (first, a);
    while read < write {
        let suffix = order[read] as usize;
        read += 1;
        if let Some(id) = suffix.checked_sub(depth) {
            if ranks[id] == rank {
                order[write] = id as i32;
                if previous != ranks[suffix] {
                    previous = ranks[suffix];
                    new_rank = write as i32;
                }
                ranks[id] = new_rank;
                write += 1;
            }
        }
    }
    previous = -1;
    for row in (first..write).rev() {
        let id = order[row] as usize;
        if previous != ranks[id] {
            previous = ranks[id];
            new_rank = row as i32;
        }
        ranks[id] = new_rank;
    }
    let filled = write;
    (read, write) = (last, b);
    previous = -1;
    while write > filled {
        read -= 1;
        let suffix = order[read] as usize;
        if let Some(id) = suffix.checked_sub(depth) {
            if ranks[id] == rank {
                write -= 1;
                order[write] = id as i32;
                if previous != ranks[suffix] {
                    previous = ranks[suffix];
                    new_rank = write as i32;
                }
                ranks[id] = new_rank;
            }
        }
    }
}

#[derive(Clone, Copy)]
enum TrState {
    Partition(i32),
    Repeat,
    Copy { a: usize, b: usize, partial: bool },
    Sorted,
}

#[derive(Clone, Copy)]
struct TrFrame {
    first: usize,
    last: usize,
    depth: usize,
    state: TrState,
    link: Option<usize>,
}

fn tr_introsort(
    ranks: &mut [i32],
    order: &mut [i32],
    first: usize,
    last: usize,
    increment: usize,
    budget: &mut TrBudget,
) {
    use TrState::{Copy, Partition, Repeat, Sorted};

    let mut frame = TrFrame {
        first,
        last,
        depth: increment,
        state: Partition(tr_ilg(last - first)),
        link: None,
    };
    let mut stack = [frame; TR_STACKSIZE];
    let mut pending = 0;
    let mark_partial = |stack: &mut [TrFrame], link: Option<usize>| {
        if let Some(link) = link {
            if let Copy { partial, .. } = &mut stack[link].state {
                *partial = true;
            }
        }
    };
    let set_rank = |ranks: &mut [i32], order: &[i32], start: usize, end: usize| {
        for &id in &order[start..end] {
            ranks[id as usize] = (end - 1) as i32;
        }
    };
    loop {
        let TrFrame {
            first,
            last,
            depth,
            state,
            link,
        } = frame;
        let mut next = [frame; 3];
        let mut next_count = 0;
        match state {
            Repeat => {
                let prev = depth - increment;
                let (a, b) = partition(&mut order[first..last], (last - 1) as i32, |id| {
                    ranks[id as usize + prev]
                });
                let (a, b) = (first + a, first + b);
                if a < last {
                    set_rank(ranks, order, first, a);
                }
                if b < last {
                    set_rank(ranks, order, a, b);
                }
                let mut child_link = link;
                if b - a > 1 {
                    stack[pending] = TrFrame {
                        depth: prev,
                        state: Copy {
                            a,
                            b,
                            partial: false,
                        },
                        ..frame
                    };
                    child_link = Some(pending);
                    pending += 1;
                }
                next[0] = TrFrame {
                    last: a,
                    state: Partition(tr_ilg(a - first)),
                    link: child_link,
                    ..frame
                };
                next[1] = TrFrame {
                    first: b,
                    state: Partition(tr_ilg(last - b)),
                    link: child_link,
                    ..frame
                };
                next_count = 2;
            }
            Copy { a, b, partial } => {
                if partial {
                    mark_partial(&mut stack, link);
                    tr_partialcopy(ranks, order, first, a, b, last, depth);
                } else {
                    tr_copy(ranks, order, first, a, b, last, depth);
                }
            }
            Sorted => {
                let mut a = first;
                while a < last && order[a] >= 0 {
                    ranks[order[a] as usize] = a as i32;
                    a += 1;
                }
                if a < last {
                    let start = a;
                    while order[a] < 0 {
                        order[a] = !order[a];
                        a += 1;
                    }
                    let id = order[a] as usize;
                    a += 1;
                    let state = if ranks[id] != ranks[id + depth] {
                        Partition(tr_ilg(a - start))
                    } else {
                        Repeat
                    };
                    if a < last {
                        set_rank(ranks, order, start, a);
                    }
                    next[0] = TrFrame { first: a, ..frame };
                    next_count = 1;
                    if budget.check(a - start) {
                        next[1] = TrFrame {
                            first: start,
                            last: a,
                            depth: depth + increment,
                            state,
                            ..frame
                        };
                        next_count = 2;
                    } else {
                        mark_partial(&mut stack, link);
                    }
                }
            }
            Partition(limit) => {
                let run = &mut order[first..last];
                let len = run.len();
                let key = |id: i32| ranks[id as usize + depth];
                if len <= TR_INSERTIONSORT_THRESHOLD || limit == 0 {
                    if len <= TR_INSERTIONSORT_THRESHOLD {
                        insertionsort(run, |a, b| key(a) < key(b));
                    } else {
                        heapsort(run, key);
                    }
                    for i in 0..len - 1 {
                        if key(run[i]) == key(run[i + 1]) {
                            run[i] = !run[i];
                        }
                    }
                    frame.state = Sorted;
                    continue;
                }
                let value = pivot(len, |i| key(run[i]));
                let (a, b) = partition(run, value, key);
                if b - a == len {
                    if budget.check(len) {
                        frame.depth += increment;
                        frame.state = Partition(tr_ilg(len));
                        continue;
                    }
                    mark_partial(&mut stack, link);
                } else {
                    let (a, b) = (first + a, first + b);
                    let deeper = if ranks[order[a] as usize] != value {
                        Partition(tr_ilg(b - a))
                    } else {
                        Repeat
                    };
                    set_rank(ranks, order, first, a);
                    if b < last {
                        set_rank(ranks, order, a, b);
                    }
                    let state = Partition(limit - 1);
                    next[0] = TrFrame {
                        last: a,
                        state,
                        ..frame
                    };
                    next[1] = TrFrame {
                        first: b,
                        state,
                        ..frame
                    };
                    next_count = 2;
                    if b - a > 1 {
                        if budget.check(b - a) {
                            next[2] = TrFrame {
                                first: a,
                                last: b,
                                depth: depth + increment,
                                state: deeper,
                                ..frame
                            };
                            next_count = 3;
                        } else {
                            mark_partial(&mut stack, link);
                        }
                    }
                }
            }
        }
        let next = &mut next[..next_count];
        // Stable ordering for the at-most-three partitions, smallest first.
        for i in 1..next.len() {
            let mut j = i;
            while j > 0 && next[j].last - next[j].first < next[j - 1].last - next[j - 1].first {
                next.swap(j, j - 1);
                j -= 1;
            }
        }
        let mut work = next
            .iter()
            .copied()
            .filter(|part| part.last - part.first > 1);
        if let Some(smallest) = work.next() {
            for other in work.rev() {
                stack[pending] = other;
                pending += 1;
            }
            frame = smallest;
        } else if pending > 0 {
            pending -= 1;
            frame = stack[pending];
        } else {
            break;
        }
    }
}

fn trsort(ranks: &mut [i32], order: &mut [i32]) {
    let mut budget = TrBudget::new(order.len());
    let mut depth = 1;
    while order[0] > -(order.len() as i32) {
        let (mut first, mut skip, mut unsorted) = (0, 0, 0);
        while first < order.len() {
            let id = order[first];
            if id < 0 {
                let len = (-id) as usize;
                first += len;
                skip += len;
            } else {
                if skip != 0 {
                    order[first - skip] = -(skip as i32);
                    skip = 0;
                }
                let last = ranks[id as usize] as usize + 1;
                budget.count = 0;
                if last - first > 1 {
                    tr_introsort(ranks, order, first, last, depth, &mut budget);
                }
                if budget.count == 0 {
                    skip = last - first;
                } else {
                    unsorted += budget.count;
                }
                first = last;
            }
        }
        if skip != 0 {
            order[first - skip] = -(skip as i32);
        }
        if unsorted == 0 {
            break;
        }
        depth *= 2;
    }
}

enum SuffixType {
    A(usize),
    B(usize, usize),
    BStar {
        pos: usize,
        first: usize,
        second: usize,
        run_start: usize,
    },
}

// Each right-to-left scan visits an A run and a B run separated by a B* suffix.
fn scan_types(text: &[u8], mut visit: impl FnMut(SuffixType)) {
    let mut i = text.len();
    while i != 0 {
        i -= 1;
        visit(SuffixType::A(text[i] as usize));
        while i != 0 && text[i - 1] >= text[i] {
            i -= 1;
            visit(SuffixType::A(text[i] as usize));
        }
        if i != 0 {
            i -= 1;
            let star = i;
            while i != 0 && text[i - 1] <= text[i] {
                visit(SuffixType::B(text[i - 1] as usize, text[i] as usize));
                i -= 1;
            }
            visit(SuffixType::BStar {
                pos: star,
                first: text[star] as usize,
                second: text[star + 1] as usize,
                run_start: i,
            });
        }
    }
}

fn sort_type_bstar(text: &[u8], sa: &mut [i32], a: &mut [i32], b: &mut [i32]) -> usize {
    let n = text.len();
    let mut tail = n;
    scan_types(text, |suffix| match suffix {
        SuffixType::A(first) => a[first] += 1,
        SuffixType::B(first, second) => b[bucket_b(first, second)] += 1,
        SuffixType::BStar {
            pos, first, second, ..
        } => {
            // B and B* occupy opposite triangles of the same bucket table.
            b[bucket_bstar(first, second)] += 1;
            tail -= 1;
            sa[tail] = pos as i32;
        }
    });
    let m = n - tail;
    let (mut ordinary, mut stars) = (0, 0);
    for (first, start) in a.iter_mut().enumerate() {
        let next = ordinary + *start;
        *start = ordinary + stars;
        ordinary = next + b[bucket_b(first, first)];
        for second in first + 1..ALPHABET_SIZE {
            let bucket = &mut b[bucket_bstar(first, second)];
            stars += *bucket;
            *bucket = stars;
            ordinary += b[bucket_b(first, second)];
        }
    }
    if m == 0 {
        return m;
    }

    let (order, tail) = sa.split_at_mut(m);
    let (buf, positions) = tail.split_at_mut(n - 2 * m);
    let last = m - 1;
    for id in (0..last).rev().chain(core::iter::once(last)) {
        let pos = positions[id] as usize;
        let bucket = &mut b[bucket_bstar(text[pos] as usize, text[pos + 1] as usize)];
        *bucket -= 1;
        order[*bucket as usize] = id as i32;
    }
    let substrings = Substrings { text, positions };
    let mut end = m;
    'buckets: for first in (0..ALPHABET_SIZE - 1).rev() {
        for second in (first + 1..ALPHABET_SIZE).rev() {
            let start = b[bucket_bstar(first, second)] as usize;
            if end - start > 1 {
                substrings.sssort(&mut order[start..end], buf, 2);
            }
            end = start;
            if end == 0 {
                break 'buckets;
            }
        }
    }

    let ranks = &mut tail[..m];
    let mut end = m;
    while end > 0 {
        let rank = (end - 1) as i32;
        if order[end - 1] >= 0 {
            let stop = end;
            while end > 0 && order[end - 1] >= 0 {
                end -= 1;
                ranks[order[end] as usize] = end as i32;
            }
            order[end] = -((stop - end) as i32);
        } else {
            loop {
                end -= 1;
                let id = getidx(order[end]);
                ranks[id] = rank;
                if order[end] >= 0 {
                    break;
                }
                order[end] = id as i32;
            }
        }
    }
    trsort(ranks, order);
    let mut id = m;
    scan_types(text, |suffix| {
        if let SuffixType::BStar { pos, run_start, .. } = suffix {
            id -= 1;
            order[ranks[id] as usize] = if pos != 0 && pos == run_start {
                !(pos as i32)
            } else {
                pos as i32
            };
        }
    });

    b[bucket_b(ALPHABET_SIZE - 1, ALPHABET_SIZE - 1)] = n as i32;
    let mut remaining = m;
    for first in (0..ALPHABET_SIZE - 1).rev() {
        let mut end = a[first + 1] - 1;
        for second in (first + 1..ALPHABET_SIZE).rev() {
            let bucket = &mut b[bucket_b(first, second)];
            let before = end - *bucket;
            *bucket = end;
            end = before;
            let start = b[bucket_bstar(first, second)] as usize;
            while start < remaining {
                remaining -= 1;
                sa[end as usize] = sa[remaining];
                end -= 1;
            }
        }
        let diagonal = &mut b[bucket_b(first, first)];
        let start = end - *diagonal + 1;
        *diagonal = end;
        b[bucket_bstar(first, first + 1)] = start;
    }
    m
}

fn construct<const BWT: bool>(
    text: &[u8],
    sa: &mut [i32],
    a: &mut [i32],
    b: &mut [i32],
    stars: usize,
    mut sample: impl FnMut(usize, usize),
) -> usize {
    if stars != 0 {
        for second in (0..ALPHABET_SIZE - 1).rev() {
            let start = b[bucket_bstar(second, second + 1)] as usize;
            for row in (start..a[second + 1] as usize).rev() {
                let entry = sa[row];
                if entry > 0 {
                    let suffix = entry as usize;
                    let predecessor = suffix - 1;
                    let first = text[predecessor] as usize;
                    sa[row] = if BWT {
                        sample(suffix, row);
                        !(first as i32)
                    } else {
                        !entry
                    };
                    let dest = &mut b[bucket_b(first, second)];
                    sa[*dest as usize] =
                        if predecessor > 0 && text[predecessor - 1] as usize > first {
                            !(predecessor as i32)
                        } else {
                            predecessor as i32
                        };
                    *dest -= 1;
                } else if !BWT || entry < 0 {
                    sa[row] = !entry;
                }
            }
        }
    }

    let last = text.len() - 1;
    let bucket = &mut a[text[last] as usize];
    let row = *bucket as usize;
    *bucket += 1;
    sa[row] = if text[last - 1] >= text[last] {
        last as i32
    } else if BWT {
        sample(last, row);
        !i32::from(text[last - 1])
    } else {
        !(last as i32)
    };

    let mut primary = 0;
    for row in 0..sa.len() {
        let entry = sa[row];
        if entry > 0 {
            let suffix = entry as usize;
            let predecessor = suffix - 1;
            let first = text[predecessor];
            if BWT {
                sample(suffix, row);
                sa[row] = i32::from(first);
            }
            let dest = &mut a[first as usize];
            let dest_row = *dest as usize;
            *dest += 1;
            let preceded_by_b = predecessor > 0 && text[predecessor - 1] < first;
            sa[dest_row] = if BWT && preceded_by_b {
                sample(predecessor, dest_row);
                !i32::from(text[predecessor - 1])
            } else if !BWT && (predecessor == 0 || preceded_by_b) {
                !(predecessor as i32)
            } else {
                predecessor as i32
            };
        } else if !BWT || entry < 0 {
            sa[row] = !entry;
        } else {
            primary = row;
        }
    }
    primary
}

fn construct_sa(text: &[u8], sa: &mut [i32], a: &mut [i32], b: &mut [i32], stars: usize) {
    construct::<false>(text, sa, a, b, stars, |_, _| {});
}

#[cfg(test)]
fn construct_bwt(text: &[u8], sa: &mut [i32], a: &mut [i32], b: &mut [i32], stars: usize) -> usize {
    construct::<true>(text, sa, a, b, stars, |_, _| {})
}

#[cfg(test)]
fn construct_bwt_indexes(
    text: &[u8],
    sa: &mut [i32],
    a: &mut [i32],
    b: &mut [i32],
    stars: usize,
    stride: usize,
    indexes: &mut [i32],
) -> usize {
    construct::<true>(text, sa, a, b, stars, |suffix, row| {
        if suffix & (stride - 1) == 0 {
            indexes[suffix / stride - 1] = row as i32;
        }
    })
}

fn zeroed_workspace(len: usize) -> Result<Vec<i32>> {
    let mut work = Vec::new();
    work.try_reserve_exact(len)?;
    work.resize(len, 0);
    Ok(work)
}

/// Fills the first `text.len()` slots with lexicographically ordered suffix offsets.
pub(crate) fn divsufsort(text: &[u8], suffixes: &mut [i32]) -> Result<()> {
    if text.len() > i32::MAX as usize {
        return Err(CodecError::WrongSourceSize);
    }
    let suffixes = suffixes
        .get_mut(..text.len())
        .ok_or(CodecError::DestinationTooSmall)?;
    match text {
        [] => {}
        [_] => suffixes[0] = 0,
        [a, b] => {
            let first = i32::from(a >= b);
            suffixes.copy_from_slice(&[first, 1 - first]);
        }
        _ => {
            let mut a = [0; ALPHABET_SIZE];
            let mut b = zeroed_workspace(BUCKET_B_SIZE)?;
            let stars = sort_type_bstar(text, suffixes, &mut a, &mut b);
            construct_sa(text, suffixes, &mut a, &mut b, stars);
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) enum BwtBuffer<'a> {
    Separate {
        input: &'a [u8],
        output: &'a mut [u8],
    },
    InPlace(&'a mut [u8]),
}

/// Writes the BWT and returns its one-based primary row and number of secondary
/// rows written. An empty input has primary row zero.
#[cfg(test)]
pub(crate) fn divbwt(
    mut bytes: BwtBuffer<'_>,
    workspace: Option<&mut [i32]>,
    indexes: Option<&mut [i32]>,
) -> Result<(usize, usize)> {
    let text = match &bytes {
        BwtBuffer::Separate { input, .. } => input,
        BwtBuffer::InPlace(data) => &**data,
    };
    let n = text.len();
    if n > i32::MAX as usize {
        return Err(CodecError::WrongSourceSize);
    }
    if let BwtBuffer::Separate { output, .. } = &bytes {
        if output.len() < n {
            return Err(CodecError::DestinationTooSmall);
        }
    }
    if n <= 1 {
        if let BwtBuffer::Separate { input, output } = &mut bytes {
            output[..n].copy_from_slice(input);
        }
        return Ok((n, 0));
    }
    let stride = 1 << (n / 8).checked_ilog2().unwrap_or(0);
    let count = if indexes.is_some() {
        (n - 1) / stride
    } else {
        0
    };
    if indexes.as_ref().is_some_and(|buf| buf.len() < count) {
        return Err(CodecError::DestinationTooSmall);
    }
    let mut owned;
    let workspace = match workspace {
        Some(buf) => buf.get_mut(..n).ok_or(CodecError::WorkspaceTooSmall)?,
        None => {
            owned = zeroed_workspace(n)?;
            &mut owned
        }
    };
    let mut a = [0; ALPHABET_SIZE];
    let mut b = zeroed_workspace(BUCKET_B_SIZE)?;
    let stars = sort_type_bstar(text, workspace, &mut a, &mut b);
    let primary = if let Some(indexes) = indexes {
        construct_bwt_indexes(text, workspace, &mut a, &mut b, stars, stride, indexes)
    } else {
        construct_bwt(text, workspace, &mut a, &mut b, stars)
    };
    let last_byte = text[n - 1];
    let output = match bytes {
        BwtBuffer::Separate { output, .. } => &mut output[..n],
        BwtBuffer::InPlace(data) => data,
    };
    output[0] = last_byte;
    for (byte, &value) in output[1..=primary].iter_mut().zip(&workspace[..primary]) {
        *byte = value as u8;
    }
    for (byte, &value) in output[primary + 1..]
        .iter_mut()
        .zip(&workspace[primary + 1..])
    {
        *byte = value as u8;
    }
    Ok((primary + 1, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(text: &[u8]) {
        let n = text.len();
        let mut expected: Vec<_> = (0..n as i32).collect();
        expected.sort_unstable_by(|&a, &b| text[a as usize..].cmp(&text[b as usize..]));
        let mut scratch = vec![i32::MIN; n + 1];
        divsufsort(text, &mut scratch).unwrap();
        assert_eq!(&scratch[..n], expected);
        assert_eq!(scratch[n], i32::MIN);

        let mut bwt = text.to_vec();
        let mut indexes = [-1; 16];
        scratch[..n].fill(i32::MIN);
        let (primary, count) = divbwt(
            BwtBuffer::InPlace(&mut bwt),
            Some(&mut scratch),
            Some(&mut indexes),
        )
        .unwrap();
        let mut transformed = Vec::new();
        let mut expected_primary = 0;
        if let Some(&last) = text.last() {
            transformed.push(last);
            for (row, &pos) in expected.iter().enumerate() {
                if pos == 0 {
                    expected_primary = row + 1;
                } else {
                    transformed.push(text[pos as usize - 1]);
                }
            }
        }
        assert_eq!(primary, expected_primary);
        assert_eq!(bwt, transformed);
        assert_eq!(scratch[n], i32::MIN);
        let stride = 1 << (n / 8).checked_ilog2().unwrap_or(0);
        let expected_count = if n > 1 { (n - 1) / stride } else { 0 };
        assert_eq!(count, expected_count);
        for (i, &row) in indexes[..count].iter().enumerate() {
            assert_ne!(row, -1);
            assert_eq!(expected[row as usize] as usize, (i + 1) * stride);
        }
        assert!(indexes[count..].iter().all(|&row| row == -1));
    }

    #[test]
    fn suffixes_and_bwt_preserve_boundary_and_unsigned_order() {
        for text in [
            &b""[..],
            b"x",
            b"xx",
            b"xy",
            b"yx",
            b"banana",
            b"mississippi",
            b"\xff\x01\x80\x00\xff\x01",
            b"aaaaaaaaaaaaaaaaa",
        ] {
            check(text);
        }
        let mut output = [0; 7];
        assert_eq!(
            divbwt(
                BwtBuffer::Separate {
                    input: b"banana",
                    output: &mut output
                },
                None,
                None
            ),
            Ok((4, 0)),
        );
        assert_eq!(&output, b"annbaa\0");
    }

    #[test]
    fn block_merges_and_tandem_ranks_match_lexicographic_order() {
        for (n, alphabet) in [(31, 2), (255, 7), (3271, 3), (11013, 256)] {
            let mut state = 0x9e37_79b9_u32;
            let text: Vec<_> = (0..n)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    (state % alphabet) as u8
                })
                .collect();
            check(&text);
        }
        for text in [
            b"ab".repeat(2200),
            b"acabbcabb".repeat(911),
            b"\0\x01\0\0\x01".repeat(1800),
        ] {
            check(&text);
        }
    }

    #[test]
    fn rejects_short_buffers_without_partial_output() {
        let mut suffixes = [-1; 2];
        assert_eq!(
            divsufsort(b"abc", &mut suffixes),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(suffixes, [-1; 2]);
        let mut data = *b"aba";
        assert_eq!(
            divbwt(BwtBuffer::InPlace(&mut data), Some(&mut suffixes), None),
            Err(CodecError::WorkspaceTooSmall),
        );
        assert_eq!(
            divbwt(BwtBuffer::InPlace(&mut data), None, Some(&mut [-1; 1])),
            Err(CodecError::DestinationTooSmall),
        );
        assert_eq!(&data, b"aba");
    }
}
