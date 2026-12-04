//! Prepared dictionaries retain immutable bytes and tables, never frame-local cursors.
//! Auto detects raw versus formatted content; a malformed recognized dictionary
//! is an error, not a request to retry as raw history.

use std::sync::Arc;

use crate::{CompressionParameters, DictionaryContentType, Result};

/// Peeks at the formatted dictionary's magic and ID. Zero is also used for raw
/// content; this query does not validate the tables.
pub fn id(bytes: &[u8]) -> u32 {
    crate::decode::dictionary_id(bytes)
}

/// Validates a full dictionary's entropy tables and repeat offsets and returns
/// the byte offset where its history starts. Raw content has no such header.
pub fn header_size(_bytes: &[u8]) -> Result<usize> {
    todo!()
}

/// Immutable prepared match and entropy state, shareable across encoders.
#[derive(Debug)]
pub struct CompressionDictionary {
    _private: (),
}

impl CompressionDictionary {
    pub fn new(_bytes: Arc<[u8]>, _kind: DictionaryContentType, _level: i32) -> Result<Self> {
        todo!()
    }

    /// Prepares with concrete search parameters instead of a stored level.
    pub fn with_parameters(
        _bytes: Arc<[u8]>,
        _kind: DictionaryContentType,
        _parameters: CompressionParameters,
    ) -> Result<Self> {
        todo!()
    }

    pub fn id(&self) -> u32 {
        todo!()
    }
}

/// Immutable decode tables and original bytes. Historical readers use the
/// original bytes, not modern tables or just the history suffix.
#[derive(Debug)]
pub struct DecompressionDictionary {
    _private: (),
}

impl DecompressionDictionary {
    pub fn new(_bytes: Arc<[u8]>, _kind: DictionaryContentType) -> Result<Self> {
        todo!()
    }

    pub fn id(&self) -> u32 {
        todo!()
    }
}
