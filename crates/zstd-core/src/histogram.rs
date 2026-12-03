use crate::Result;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Histogram {
    pub counts: [u32; 256],
    pub max_symbol: u8,
    pub max_count: u32,
}

/// Reject symbols above the bound. Both maxima are zero for an empty input.
pub fn count(_src: &[u8], _max_symbol: u8) -> Result<Histogram> {
    todo!()
}

/// Accumulate into existing counts without clearing them or wrapping on overflow.
pub fn add(_counts: &mut [u32; 256], _src: &[u8]) -> Result<()> {
    todo!()
}
