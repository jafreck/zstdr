//! Scalar classic xxHash. Digests are numeric; canonical byte strings are
//! big-endian. Frame checksums use the low 32 bits of seed-zero XXH64.
//!
//! The Rust module replaces the C implementation, namespace, and inline
//! switches. As in the bundled Zstandard profile, XXH3 is not exposed.
//! Fixed-size byte arrays replace aligned and unaligned word loads alike.
//! Integer byte conversions and rotations replace compiler-specific branches.

pub const XXH_VERSION_MAJOR: u32 = 0;
pub const XXH_VERSION_MINOR: u32 = 8;
pub const XXH_VERSION_RELEASE: u32 = 2;
pub const XXH_VERSION_NUMBER: u32 =
    XXH_VERSION_MAJOR * 10_000 + XXH_VERSION_MINOR * 100 + XXH_VERSION_RELEASE;

pub const fn version_number() -> u32 {
    XXH_VERSION_NUMBER
}

pub fn xxh32(src: &[u8], seed: u32) -> u32 {
    let (stripes, tail) = src.as_chunks::<16>();
    let hash = if stripes.is_empty() {
        seed.wrapping_add(Xxh32::PRIME5)
    } else {
        let mut lanes = Xxh32::initial_lanes(seed);
        for stripe in stripes {
            Xxh32::accumulate(&mut lanes, stripe);
        }
        Xxh32::combine_lanes(lanes)
    };
    Xxh32::finalize(hash.wrapping_add(src.len() as u32), tail)
}

pub fn xxh64(src: &[u8], seed: u64) -> u64 {
    let (stripes, tail) = src.as_chunks::<32>();
    let hash = if stripes.is_empty() {
        seed.wrapping_add(Xxh64::PRIME5)
    } else {
        let mut lanes = Xxh64::initial_lanes(seed);
        Xxh64::accumulate_stripes(&mut lanes, stripes);
        Xxh64::combine_lanes(lanes)
    };
    Xxh64::finalize(hash.wrapping_add(src.len() as u64), tail)
}

/// Big-endian bytes of an XXH32 digest.
pub type Xxh32Canonical = [u8; 4];

pub fn xxh32_canonical_from_hash(hash: u32) -> Xxh32Canonical {
    hash.to_be_bytes()
}

pub fn xxh32_hash_from_canonical(canonical: Xxh32Canonical) -> u32 {
    read_be32(canonical)
}

/// Big-endian bytes of an XXH64 digest.
pub type Xxh64Canonical = [u8; 8];

pub fn xxh64_canonical_from_hash(hash: u64) -> Xxh64Canonical {
    hash.to_be_bytes()
}

pub fn xxh64_hash_from_canonical(canonical: Xxh64Canonical) -> u64 {
    u64::from_be_bytes(canonical)
}

#[allow(dead_code, reason = "Used by the later canonical decoder")]
fn read_be32(bytes: [u8; 4]) -> u32 {
    u32::from_be_bytes(bytes)
}

#[derive(Clone, Debug)]
pub struct Xxh32 {
    total_len_32: u32,
    large_len: bool,
    v: [u32; 4],
    mem32: [u8; 16],
    memsize: usize,
}

impl Xxh32 {
    const PRIME1: u32 = 0x9E37_79B1;
    const PRIME2: u32 = 0x85EB_CA77;
    const PRIME3: u32 = 0xC2B2_AE3D;
    const PRIME4: u32 = 0x27D4_EB2F;
    const PRIME5: u32 = 0x1656_67B1;

    pub fn new(seed: u32) -> Self {
        Self {
            total_len_32: 0,
            large_len: false,
            v: Self::initial_lanes(seed),
            mem32: [0; 16],
            memsize: 0,
        }
    }

    pub fn reset(&mut self, seed: u32) {
        *self = Self::new(seed);
    }

    pub fn update(&mut self, mut src: &[u8]) {
        self.total_len_32 = self.total_len_32.wrapping_add(src.len() as u32);
        self.large_len |= src.len() >= 16 || self.total_len_32 >= 16;

        if self.memsize != 0 {
            let count = src.len().min(self.mem32.len() - self.memsize);
            let (head, rest) = src.split_at(count);
            let end = self.memsize + count;
            self.mem32[self.memsize..end].copy_from_slice(head);
            if end < self.mem32.len() {
                self.memsize = end;
                return;
            }
            Self::accumulate(&mut self.v, &self.mem32);
            src = rest;
        }

        let (stripes, tail) = src.as_chunks::<16>();
        for stripe in stripes {
            Self::accumulate(&mut self.v, stripe);
        }
        self.mem32[..tail.len()].copy_from_slice(tail);
        self.memsize = tail.len();
    }

    pub fn digest(&self) -> u32 {
        let hash = if self.large_len {
            Self::combine_lanes(self.v)
        } else {
            self.v[2].wrapping_add(Self::PRIME5)
        };
        Self::finalize(
            hash.wrapping_add(self.total_len_32),
            &self.mem32[..self.memsize],
        )
    }

    fn initial_lanes(seed: u32) -> [u32; 4] {
        [
            seed.wrapping_add(Self::PRIME1).wrapping_add(Self::PRIME2),
            seed.wrapping_add(Self::PRIME2),
            seed,
            seed.wrapping_sub(Self::PRIME1),
        ]
    }

    fn combine_lanes([v1, v2, v3, v4]: [u32; 4]) -> u32 {
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    }

    fn finalize(mut hash: u32, tail: &[u8]) -> u32 {
        let (words, tail) = tail.as_chunks::<4>();
        for &word in words {
            hash = hash
                .wrapping_add(u32::from_le_bytes(word).wrapping_mul(Self::PRIME3))
                .rotate_left(17)
                .wrapping_mul(Self::PRIME4);
        }
        for &byte in tail {
            hash = hash
                .wrapping_add(u32::from(byte).wrapping_mul(Self::PRIME5))
                .rotate_left(11)
                .wrapping_mul(Self::PRIME1);
        }

        Self::avalanche(hash)
    }

    fn accumulate(lanes: &mut [u32; 4], stripe: &[u8; 16]) {
        for (acc, &word) in lanes.iter_mut().zip(stripe.as_chunks::<4>().0) {
            *acc = Self::round(*acc, u32::from_le_bytes(word));
        }
    }

    fn round(acc: u32, word: u32) -> u32 {
        acc.wrapping_add(word.wrapping_mul(Self::PRIME2))
            .rotate_left(13)
            .wrapping_mul(Self::PRIME1)
    }

    fn avalanche(hash: u32) -> u32 {
        let hash = (hash ^ (hash >> 15)).wrapping_mul(Self::PRIME2);
        let hash = (hash ^ (hash >> 13)).wrapping_mul(Self::PRIME3);
        hash ^ (hash >> 16)
    }
}

#[derive(Clone, Debug)]
pub struct Xxh64 {
    total_len: u64,
    v: [u64; 4],
    mem64: [u8; 32],
    memsize: usize,
}

impl Xxh64 {
    const PRIME1: u64 = 0x9E37_79B1_85EB_CA87;
    const PRIME2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const PRIME3: u64 = 0x1656_67B1_9E37_79F9;
    const PRIME4: u64 = 0x85EB_CA77_C2B2_AE63;
    const PRIME5: u64 = 0x27D4_EB2F_1656_67C5;

    pub fn new(seed: u64) -> Self {
        Self {
            total_len: 0,
            v: Self::initial_lanes(seed),
            mem64: [0; 32],
            memsize: 0,
        }
    }

    pub fn reset(&mut self, seed: u64) {
        *self = Self::new(seed);
    }

    pub fn update(&mut self, mut src: &[u8]) {
        self.total_len = self.total_len.wrapping_add(src.len() as u64);

        if self.memsize != 0 {
            let count = src.len().min(self.mem64.len() - self.memsize);
            let (head, rest) = src.split_at(count);
            let end = self.memsize + count;
            self.mem64[self.memsize..end].copy_from_slice(head);
            if end < self.mem64.len() {
                self.memsize = end;
                return;
            }
            Self::accumulate(&mut self.v, &self.mem64);
            src = rest;
        }

        let (stripes, tail) = src.as_chunks::<32>();
        if !stripes.is_empty() {
            Self::accumulate_stripes(&mut self.v, stripes);
        }
        self.mem64[..tail.len()].copy_from_slice(tail);
        self.memsize = tail.len();
    }

    pub fn digest(&self) -> u64 {
        let hash = if self.total_len >= 32 {
            Self::combine_lanes(self.v)
        } else {
            self.v[2].wrapping_add(Self::PRIME5)
        };
        Self::finalize(
            hash.wrapping_add(self.total_len),
            &self.mem64[..self.memsize],
        )
    }

    fn initial_lanes(seed: u64) -> [u64; 4] {
        [
            seed.wrapping_add(Self::PRIME1).wrapping_add(Self::PRIME2),
            seed.wrapping_add(Self::PRIME2),
            seed,
            seed.wrapping_sub(Self::PRIME1),
        ]
    }

    fn combine_lanes(lanes: [u64; 4]) -> u64 {
        let [v1, v2, v3, v4] = lanes;
        let hash = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        lanes.into_iter().fold(hash, Self::merge_round)
    }

    fn merge_round(hash: u64, lane: u64) -> u64 {
        (hash ^ Self::round(0, lane))
            .wrapping_mul(Self::PRIME1)
            .wrapping_add(Self::PRIME4)
    }

    fn finalize(mut hash: u64, tail: &[u8]) -> u64 {
        let (words, mut tail) = tail.as_chunks::<8>();
        for &word in words {
            hash = (hash ^ Self::round(0, u64::from_le_bytes(word)))
                .rotate_left(27)
                .wrapping_mul(Self::PRIME1)
                .wrapping_add(Self::PRIME4);
        }
        if let Some((&word, rest)) = tail.split_first_chunk::<4>() {
            hash ^= u64::from(u32::from_le_bytes(word)).wrapping_mul(Self::PRIME1);
            hash = hash
                .rotate_left(23)
                .wrapping_mul(Self::PRIME2)
                .wrapping_add(Self::PRIME3);
            tail = rest;
        }
        for &byte in tail {
            hash ^= u64::from(byte).wrapping_mul(Self::PRIME5);
            hash = hash.rotate_left(11).wrapping_mul(Self::PRIME1);
        }

        Self::avalanche(hash)
    }

    fn avalanche(hash: u64) -> u64 {
        let hash = (hash ^ (hash >> 33)).wrapping_mul(Self::PRIME2);
        let hash = (hash ^ (hash >> 29)).wrapping_mul(Self::PRIME3);
        hash ^ (hash >> 32)
    }

    #[inline(always)]
    fn round(acc: u64, word: u64) -> u64 {
        acc.wrapping_add(word.wrapping_mul(Self::PRIME2))
            .rotate_left(31)
            .wrapping_mul(Self::PRIME1)
    }

    #[inline(always)]
    fn accumulate(lanes: &mut [u64; 4], stripe: &[u8; 32]) {
        let [w0, w1, w2, w3] = stripe.as_chunks::<8>().0 else {
            unreachable!()
        };
        lanes[0] = Self::round(lanes[0], u64::from_le_bytes(*w0));
        lanes[1] = Self::round(lanes[1], u64::from_le_bytes(*w1));
        lanes[2] = Self::round(lanes[2], u64::from_le_bytes(*w2));
        lanes[3] = Self::round(lanes[3], u64::from_le_bytes(*w3));
    }

    // Kept out-of-line so the 4 accumulator lanes stay in dedicated registers across the stripe loop.
    #[inline(never)]
    fn accumulate_stripes(lanes: &mut [u64; 4], stripes: &[[u8; 32]]) {
        let [mut v0, mut v1, mut v2, mut v3] = *lanes;
        for stripe in stripes {
            let [w0, w1, w2, w3] = stripe.as_chunks::<8>().0 else {
                unreachable!()
            };
            v0 = Self::round(v0, u64::from_le_bytes(*w0));
            v1 = Self::round(v1, u64::from_le_bytes(*w1));
            v2 = Self::round(v2, u64::from_le_bytes(*w2));
            v3 = Self::round(v3, u64::from_le_bytes(*w3));
        }
        *lanes = [v0, v1, v2, v3];
    }
}
