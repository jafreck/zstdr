//! Scalar classic xxHash. Digests are numeric; canonical byte strings are
//! big-endian. Frame checksums use the low 32 bits of seed-zero XXH64.

pub fn xxh32(_src: &[u8], _seed: u32) -> u32 {
    todo!()
}

pub fn xxh64(_src: &[u8], _seed: u64) -> u64 {
    todo!()
}

#[derive(Clone, Debug)]
pub struct Xxh32 {
    _private: (),
}

impl Xxh32 {
    pub fn new(_seed: u32) -> Self {
        todo!()
    }

    pub fn reset(&mut self, _seed: u32) {
        todo!()
    }

    pub fn update(&mut self, _src: &[u8]) {
        todo!()
    }

    pub fn digest(&self) -> u32 {
        todo!()
    }
}

#[derive(Clone, Debug)]
pub struct Xxh64 {
    _private: (),
}

impl Xxh64 {
    pub fn new(_seed: u64) -> Self {
        todo!()
    }

    pub fn reset(&mut self, _seed: u64) {
        todo!()
    }

    pub fn update(&mut self, _src: &[u8]) {
        todo!()
    }

    pub fn digest(&self) -> u64 {
        todo!()
    }
}
