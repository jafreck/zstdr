//! ZBUFF calling conventions on the same Encoder and Decoder, not a separate
//! codec. Step results keep consumed/produced counts even on error; the numeric
//! success hint depends on the operation. Buffer size hints are in `encode` and `decode`.

use std::sync::Arc;

use crate::{Decoder, Encoder, Parameters, Result, StreamProgress};

/// Resets the session, sets the level, and clears or replaces the dictionary.
pub fn compress_init(
    _encoder: &mut Encoder,
    _level: i32,
    _dictionary: Option<Arc<[u8]>>,
) -> Result<()> {
    todo!()
}

/// A zero pledge means unknown. The Rust frame flags are positive: to port a
/// ZBUFF call literally, set `write_dictionary_id` to its `noDictIDFlag != 0`.
pub fn compress_init_advanced(
    _encoder: &mut Encoder,
    _parameters: Parameters,
    _pledged_size: u64,
    _dictionary: Option<Arc<[u8]>>,
) -> Result<()> {
    todo!()
}

/// The hint is the preferred next input length, not pending compressed output.
pub fn compress_continue(
    _encoder: &mut Encoder,
    _src: &[u8],
    _dst: &mut [u8],
) -> StreamProgress<Result<usize>> {
    todo!()
}

/// Zero pending means flushed; the frame remains open.
pub fn compress_flush(_encoder: &mut Encoder, _dst: &mut [u8]) -> StreamProgress<Result<usize>> {
    todo!()
}

/// Zero pending means that the frame end has been delivered.
pub fn compress_end(_encoder: &mut Encoder, _dst: &mut [u8]) -> StreamProgress<Result<usize>> {
    todo!()
}

/// Returns the initial input size hint, after replacing or clearing the dictionary.
pub fn decompress_init(_decoder: &mut Decoder, _dictionary: Option<Arc<[u8]>>) -> Result<usize> {
    todo!()
}

/// Zero means one frame fully drained; positive values are hints, not output sizes.
pub fn decompress_continue(
    _decoder: &mut Decoder,
    _src: &[u8],
    _dst: &mut [u8],
) -> StreamProgress<Result<usize>> {
    todo!()
}

/// Reports whether a buffered operation failed. A positive stream hint is not an error.
pub fn is_error<T>(result: &Result<T>) -> bool {
    result.is_err()
}

/// Returns the shared codec diagnostic, or the compatibility message for success.
pub fn get_error_name<T>(result: &Result<T>) -> &'static str {
    match result {
        Ok(_) => "No error detected",
        Err(error) => error.message(),
    }
}
