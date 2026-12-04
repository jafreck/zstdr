//! Prepared dictionaries retain immutable bytes and tables, never frame-local cursors.
//! Auto detects raw versus formatted content; a malformed recognized dictionary
//! is an error, not a request to retry as raw history.

use std::{mem::size_of, sync::Arc};

use zstd_core::{fse, huffman};

use crate::decode::{load_decompression_entropy, EntropyTables};
use crate::wire::{SequenceAlphabet, DICTIONARY_MAGIC};
use crate::{CodecError, CompressionParameters, DictionaryContentType, Result};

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
    content: DecompressionContent,
    entropy: Option<EntropyTables>,
    entropy_bytes: usize,
    id: u32,
}

const SEQUENCE_ALPHABETS: [SequenceAlphabet; 3] = [
    SequenceAlphabet::Offset,
    SequenceAlphabet::MatchLength,
    SequenceAlphabet::LiteralLength,
];

// The core builders reserve exactly one cell per state in each of these
// layouts. Their Vec headers are already included in the dictionary struct.
const HUFFMAN_CELL_BYTES: usize = size_of::<[u8; 2]>() + size_of::<(u16, u8, u8)>();
const FSE_CELL_BYTES: usize = size_of::<(u16, u8, u8)>();

fn entropy_table_bytes(huffman_log: u8, sequence_logs: [u8; 3]) -> usize {
    (HUFFMAN_CELL_BYTES << huffman_log)
        + sequence_logs
            .into_iter()
            .map(|log| FSE_CELL_BYTES << log)
            .sum::<usize>()
}

fn prepared_entropy_bytes(mut headers: &[u8]) -> Result<usize> {
    // The core tables do not expose their sizes. Read the validated headers
    // to recover the construction logs without rebuilding the decode tables.
    let corrupt = |_| CodecError::CorruptedDictionary;
    let (weights, consumed) = huffman::read_weights(headers).map_err(corrupt)?;
    headers = &headers[consumed..];

    let mut sequence_logs = [0; 3];
    for (log, alphabet) in sequence_logs.iter_mut().zip(SEQUENCE_ALPHABETS) {
        let (counts, consumed) =
            fse::read_ncount(headers, alphabet.max_symbol(), alphabet.max_table_log())
                .map_err(corrupt)?;
        *log = counts.table_log;
        headers = &headers[consumed..];
    }

    Ok(entropy_table_bytes(
        weights.table_log.max(huffman::DEFAULT_TABLE_LOG),
        sequence_logs,
    ))
}

#[derive(Debug)]
enum DecompressionContent {
    Shared(Arc<[u8]>),
    Owned(Vec<u8>),
}

impl DecompressionContent {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Shared(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

impl DecompressionDictionary {
    /// Prepares a dictionary without copying its immutable bytes.
    pub fn new(bytes: Arc<[u8]>, kind: DictionaryContentType) -> Result<Self> {
        Self::prepare(DecompressionContent::Shared(bytes), kind)
    }

    /// Prepares an owned copy of the input.
    pub fn from_slice(bytes: &[u8], kind: DictionaryContentType) -> Result<Self> {
        let mut copy = Vec::new();
        copy.try_reserve_exact(bytes.len())?;
        copy.extend_from_slice(bytes);
        Self::prepare(DecompressionContent::Owned(copy), kind)
    }

    fn prepare(content: DecompressionContent, kind: DictionaryContentType) -> Result<Self> {
        let bytes = content.as_bytes();
        let formatted = bytes.len() >= 8 && bytes.starts_with(&DICTIONARY_MAGIC.to_le_bytes());
        let (id, entropy, entropy_bytes) = match kind {
            DictionaryContentType::Raw => (0, None, 0),
            DictionaryContentType::Auto if !formatted => (0, None, 0),
            DictionaryContentType::Full if !formatted => {
                return Err(CodecError::CorruptedDictionary);
            }
            DictionaryContentType::Auto | DictionaryContentType::Full => {
                let (tables, history_start) = load_decompression_entropy(bytes)?;
                let entropy_bytes =
                    prepared_entropy_bytes(&bytes[2 * size_of::<u32>()..history_start])?;
                (id(bytes), Some(tables), entropy_bytes)
            }
        };
        Ok(Self {
            content,
            entropy,
            entropy_bytes,
            id,
        })
    }

    pub fn content(&self) -> &[u8] {
        self.content.as_bytes()
    }

    pub fn content_size(&self) -> usize {
        self.content().len()
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    /// Bounds the prepared dictionary's storage, including the largest entropy
    /// tables and any copied bytes, but not parsing scratch or allocator overhead.
    pub fn estimate_size(content_size: usize, copy_content: bool) -> Result<usize> {
        let max_entropy_bytes = entropy_table_bytes(
            huffman::MAX_TABLE_LOG,
            SEQUENCE_ALPHABETS.map(SequenceAlphabet::max_table_log),
        );
        (size_of::<Self>() + max_entropy_bytes)
            .checked_add(if copy_content { content_size } else { 0 })
            .ok_or(CodecError::AllocationFailed)
    }

    /// Counts storage retained by the dictionary, excluding shared input bytes
    /// and allocator overhead.
    pub fn memory_size(&self) -> usize {
        size_of::<Self>()
            + self.entropy_bytes
            + match &self.content {
                DecompressionContent::Owned(bytes) => bytes.capacity(),
                _ => 0,
            }
    }

    /// Seeds frame-local entropy and returns the dictionary ID and history.
    pub(crate) fn copy_parameters(&self, entropy: &mut EntropyTables) -> (u32, &[u8]) {
        if let Some(prepared) = &self.entropy {
            entropy.clone_from(prepared);
        } else {
            entropy.huffman = None;
            entropy.sequences = None;
        }
        // The prepared path registers the full span, unlike direct insertion.
        (self.id(), self.content())
    }
}

#[cfg(test)]
mod decompression_tests {
    use super::*;
    use zstd_core::fse::{write_ncount, NormalizedCounts};

    fn formatted_dictionary(huffman_header: &[u8], sequence_logs: [u8; 3]) -> Vec<u8> {
        let mut bytes = DICTIONARY_MAGIC.to_le_bytes().to_vec();
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(huffman_header);
        for log in sequence_logs {
            let mut header = [0; 16];
            let size = write_ncount(
                &NormalizedCounts {
                    table_log: log,
                    counts: vec![1 << (log - 1); 2],
                },
                &mut header,
            )
            .unwrap();
            bytes.extend_from_slice(&header[..size]);
        }
        for distance in [3u32, 2, 1] {
            bytes.extend_from_slice(&distance.to_le_bytes());
        }
        bytes.extend_from_slice(b"abc");
        bytes
    }

    #[test]
    fn raw_and_auto_accept_short_input_but_full_requires_a_header() {
        for bytes in [&[][..], b"raw bytes", &DICTIONARY_MAGIC.to_le_bytes()] {
            let raw =
                DecompressionDictionary::from_slice(bytes, DictionaryContentType::Auto).unwrap();
            assert_eq!(raw.id(), 0);
            assert_eq!(raw.content(), bytes);
            assert!(matches!(
                DecompressionDictionary::from_slice(bytes, DictionaryContentType::Full),
                Err(CodecError::CorruptedDictionary)
            ));
        }
    }

    #[test]
    fn copied_dictionary_keeps_the_original_content_after_the_input_changes() {
        let mut input = *b"raw\0history";
        let dictionary = DecompressionDictionary::from_slice(&input, DictionaryContentType::Raw)
            .unwrap();
        input.fill(0xff);

        assert_eq!(dictionary.content(), b"raw\0history");
        assert_eq!(dictionary.content_size(), input.len());
    }

    #[test]
    fn formatted_dictionary_seeds_entropy_independently_of_id() {
        let mut bytes = formatted_dictionary(&[128, 0x10], [5; 3]);
        let mut entropy = EntropyTables::default();
        let full =
            DecompressionDictionary::from_slice(&bytes, DictionaryContentType::Full).unwrap();
        assert_eq!(full.copy_parameters(&mut entropy), (0, bytes.as_slice()));
        assert!(entropy.huffman.is_some() && entropy.sequences.is_some());
        assert_eq!(entropy.repeat_offsets, [3, 2, 1]);

        let raw = DecompressionDictionary::from_slice(&bytes, DictionaryContentType::Raw).unwrap();
        raw.copy_parameters(&mut entropy);
        assert!(entropy.huffman.is_none() && entropy.sequences.is_none());
        assert_eq!(entropy.repeat_offsets, [3, 2, 1]);
        assert_eq!(
            full.memory_size() - raw.memory_size(),
            2048 * 6 + 3 * 32 * 4
        );

        bytes[4..8].copy_from_slice(&123u32.to_le_bytes());
        let auto =
            DecompressionDictionary::from_slice(&bytes, DictionaryContentType::Auto).unwrap();
        assert_eq!(auto.id(), 123);
        bytes.pop(); // The first repeat offset now exceeds the history length.
        assert!(matches!(
            DecompressionDictionary::from_slice(&bytes, DictionaryContentType::Auto),
            Err(CodecError::CorruptedDictionary)
        ));
    }

    #[test]
    fn maximum_entropy_tables_fit_the_size_estimate_for_both_load_methods() {
        // Twelve explicit weights (1 through 12), plus the inferred weight 1.
        let bytes: Arc<[u8]> =
            formatted_dictionary(&[139, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc], [8, 9, 9]).into();
        let kind = DictionaryContentType::Full;
        let shared = DecompressionDictionary::new(Arc::clone(&bytes), kind).unwrap();
        let owned = DecompressionDictionary::from_slice(&bytes, kind).unwrap();
        assert_eq!(shared.content_size(), bytes.len());
        assert_eq!(Arc::strong_count(&bytes), 2);
        assert_eq!(
            shared.memory_size(),
            size_of::<DecompressionDictionary>() + 29_696
        );
        assert_eq!(
            shared.memory_size(),
            DecompressionDictionary::estimate_size(bytes.len(), false).unwrap()
        );
        assert_eq!(
            owned.memory_size(),
            DecompressionDictionary::estimate_size(bytes.len(), true).unwrap()
        );
        assert_eq!(owned.memory_size() - shared.memory_size(), bytes.len());
        assert!(matches!(
            DecompressionDictionary::estimate_size(usize::MAX, true),
            Err(CodecError::AllocationFailed)
        ));
    }
}
