//! Prepared dictionaries retain immutable bytes and tables, never frame-local cursors.
//! Auto detects raw versus formatted content; a malformed recognized dictionary
//! is an error, not a request to retry as raw history.

use std::{mem::size_of, sync::Arc};

use zstd_core::{fse, huffman};

use crate::decode::{load_decompression_entropy, DictionaryEntropy};
use crate::encode::{
    create_cdict_advanced, create_cdict_at_level, prepare_cdict_advanced, prepare_cdict_at_level,
    PreparedCompressionDictionary,
};
use crate::wire::{SequenceAlphabet, DICTIONARY_MAGIC};
use crate::{CodecError, CompressionParameters, DictionaryContentType, Result};

/// Peeks at the formatted dictionary's magic and ID. Zero is also used for raw
/// content; this query does not validate the tables.
pub fn id(bytes: &[u8]) -> u32 {
    crate::decode::dictionary_id(bytes)
}

/// Validates a full dictionary's entropy tables and repeat offsets and returns
/// the byte offset where its history starts. Raw content has no such header.
pub fn header_size(bytes: &[u8]) -> Result<usize> {
    if bytes.len() <= 2 * size_of::<u32>() || !bytes.starts_with(&DICTIONARY_MAGIC.to_le_bytes()) {
        return Err(CodecError::CorruptedDictionary);
    }
    crate::encode::dictionary_header_size(bytes)
}

/// Immutable prepared match and entropy state, shareable across encoders.
#[derive(Debug)]
pub struct CompressionDictionary {
    pub(crate) prepared: Arc<PreparedCompressionDictionary>,
}

impl CompressionDictionary {
    pub fn new(bytes: Arc<[u8]>, kind: DictionaryContentType, level: i32) -> Result<Self> {
        let prepared = create_cdict_at_level(bytes, false, kind, level)?;
        Ok(Self {
            prepared: Arc::new(prepared),
        })
    }

    /// Prepares with concrete search parameters instead of a stored level.
    pub fn with_parameters(
        bytes: Arc<[u8]>,
        kind: DictionaryContentType,
        parameters: CompressionParameters,
    ) -> Result<Self> {
        parameters.validate()?;
        let prepared = create_cdict_advanced(bytes, false, kind, parameters, None)?;
        Ok(Self {
            prepared: Arc::new(prepared),
        })
    }

    pub fn id(&self) -> u32 {
        self.prepared.id
    }
}

/// Prepared state with borrowed backing for one-shot compression and sample statistics.
#[derive(Debug)]
pub struct BorrowedCompressionDictionary<'a> {
    pub(crate) prepared: PreparedCompressionDictionary,
    pub(crate) bytes: &'a [u8],
}

impl<'a> BorrowedCompressionDictionary<'a> {
    pub fn new(bytes: &'a [u8], kind: DictionaryContentType, level: i32) -> Result<Self> {
        let prepared = prepare_cdict_at_level(bytes, false, kind, level)?;
        Ok(Self { prepared, bytes })
    }

    /// Prepares with concrete search parameters instead of a stored level.
    pub fn with_parameters(
        bytes: &'a [u8],
        kind: DictionaryContentType,
        parameters: CompressionParameters,
    ) -> Result<Self> {
        parameters.validate()?;
        let prepared = prepare_cdict_advanced(bytes, false, kind, parameters, None)?;
        Ok(Self { prepared, bytes })
    }
}

/// Immutable decode tables and original bytes. Historical readers use the
/// original bytes, not modern tables or just the history suffix.
#[derive(Debug)]
pub struct DecompressionDictionary {
    content: DecompressionContent,
    entropy: Option<DictionaryEntropy>,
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

    pub(crate) fn entropy(&self) -> Option<&DictionaryEntropy> {
        self.entropy.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::Decoder;
    use crate::encode::{
        compress_bound, parameters_for_level, Encoder, EncoderOptions, WorkerOptions,
    };
    use crate::wire::{FrameFormat, FrameHeader, HeaderProbe};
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
    fn formatted_dictionary_header_size_locates_history() {
        for (huffman_header, sequence_logs) in [
            (&[128, 0x10][..], [5; 3]),
            (&[139, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc][..], [8, 9, 9]),
        ] {
            let mut bytes = formatted_dictionary(huffman_header, sequence_logs);
            let history_start = bytes.len() - b"abc".len();
            assert_eq!(header_size(&bytes), Ok(history_start));

            bytes.extend_from_slice(b" more history");
            assert_eq!(header_size(&bytes), Ok(history_start));
        }
    }

    #[test]
    fn formatted_dictionary_header_size_rejects_corruption() {
        let huffman_header = [128, 0x10];
        let bytes = formatted_dictionary(&huffman_header, [5; 3]);
        let corrupt = Err(CodecError::CorruptedDictionary);
        assert_eq!(header_size(b"raw dictionary data"), corrupt);
        for end in 0..bytes.len() {
            assert_eq!(header_size(&bytes[..end]), corrupt, "prefix length {end}");
        }

        let huffman_start = 2 * size_of::<u32>();
        let offset_table_start = huffman_start + huffman_header.len();
        let repeat_offsets_start = bytes.len() - b"abc".len() - 3 * size_of::<u32>();
        for (index, invalid) in [
            (huffman_start, 0),
            (offset_table_start, 0xff),
            (repeat_offsets_start, 0),
        ] {
            let mut malformed = bytes.clone();
            malformed[index] = invalid;
            assert_eq!(header_size(&malformed), corrupt, "corrupt byte {index}");
        }
    }

    fn history(size: usize) -> Vec<u8> {
        let mut seed = 123u32;
        (0..size)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                (seed >> 25) as u8
            })
            .collect()
    }

    #[test]
    fn prepared_compression_dictionary_is_used_by_serial_and_worker_frames() -> Result<()> {
        let history = history(4096);
        let mut bytes = formatted_dictionary(&[128, 0x10], [5; 3]);
        bytes[4..8].copy_from_slice(&123u32.to_le_bytes());
        bytes.extend_from_slice(&history);
        let bytes: Arc<[u8]> = bytes.into();
        let prepared = Arc::new(CompressionDictionary::new(
            bytes.clone(),
            DictionaryContentType::Auto,
            1,
        )?);
        assert_eq!(prepared.id(), 123);

        let mut decoder = Decoder::new(Default::default())?;
        decoder.load_dictionary(bytes, DictionaryContentType::Full)?;
        for (workers, repetitions) in [(0, 1), (2, 1025)] {
            let sample = history[3072..].repeat(repetitions);
            let mut encoder = Encoder::new(EncoderOptions {
                workers: WorkerOptions {
                    workers,
                    job_size: Some(512 * 1024),
                    ..WorkerOptions::default()
                },
                ..Default::default()
            })?;
            encoder.set_dictionary(Some(prepared.clone()))?;
            let mut frame = vec![0; compress_bound(sample.len())?];
            let size = encoder.compress(&sample, &mut frame)?;
            assert!(size < sample.len() / 2);
            assert!(matches!(
                crate::decode::probe_header(&frame[..size], FrameFormat::Standard)?,
                HeaderProbe::Complete(FrameHeader::Standard {
                    dictionary_id: 123,
                    ..
                })
            ));
            let mut decoded = vec![0; sample.len()];
            assert_eq!(
                decoder.decompress(&frame[..size], &mut decoded)?,
                sample.len()
            );
            assert_eq!(decoded, sample);
        }
        Ok(())
    }

    #[test]
    fn prepared_compression_dictionary_does_not_retry_a_bad_header_as_raw() -> Result<()> {
        let mut bytes = DICTIONARY_MAGIC.to_le_bytes().to_vec();
        bytes.extend_from_slice(&123u32.to_le_bytes());
        let bytes: Arc<[u8]> = bytes.into();
        assert_eq!(
            CompressionDictionary::new(bytes.clone(), DictionaryContentType::Auto, 0).unwrap_err(),
            CodecError::CorruptedDictionary
        );
        assert_eq!(
            CompressionDictionary::new(bytes, DictionaryContentType::Raw, 0)?.id(),
            0
        );
        Ok(())
    }

    #[test]
    fn borrowed_compression_dictionary_matches_shared_frames_on_reload() -> Result<()> {
        let mut bytes = formatted_dictionary(&[128, 0x10], [5; 3]);
        bytes[4..8].copy_from_slice(&123u32.to_le_bytes());
        let history = history(4096);
        bytes.extend_from_slice(&history);
        let bytes: Arc<[u8]> = bytes.into();
        let shared = CompressionDictionary::new(bytes.clone(), DictionaryContentType::Auto, 1)?;
        let borrowed = BorrowedCompressionDictionary::new(&bytes, DictionaryContentType::Auto, 1)?;

        // A large pledge relative to the dictionary forces the codec to reload its backing.
        let sample = history.repeat(32);
        let mut encoder = Encoder::new(Default::default())?;
        let mut expected = vec![0; compress_bound(sample.len())?];
        let size = encoder.compress_using_prepared_dictionary(&sample, &mut expected, &shared)?;
        let mut frame = vec![0; expected.len()];
        let written = encoder.compress_using_borrowed_dictionary(&sample, &mut frame, &borrowed)?;
        assert_eq!(&frame[..written], &expected[..size]);
        Ok(())
    }

    #[test]
    fn prepared_compression_dictionary_statistics_measure_only_the_first_block() -> Result<()> {
        let history = history(512);
        let mut parameters = parameters_for_level(1, Some(1024), history.len()).compression;
        parameters.window_log = 10;
        let mut sample = vec![0xfe];
        sample.extend_from_slice(&history[64..192]);
        sample.push(0xff);
        sample.extend_from_slice(&history[256..384]);
        sample.resize(1024, 0xfd);
        let borrowed = BorrowedCompressionDictionary::with_parameters(
            &history,
            DictionaryContentType::Raw,
            parameters,
        )?;
        let dictionary = CompressionDictionary::with_parameters(
            Arc::from(history.as_slice()),
            DictionaryContentType::Raw,
            parameters,
        )?;
        let mut encoder = Encoder::new(Default::default())?;
        let expected = encoder.sample_statistics(&sample, &dictionary)?.unwrap();
        assert_eq!(expected.first_offsets, Some([449, 386]));
        assert_eq!(expected.literal_counts[0xfe], 1);
        assert_eq!(expected.literal_counts[0xff], 1);
        for counts in [
            &expected.offset_code_counts[..],
            &expected.match_length_code_counts,
            &expected.literal_length_code_counts,
        ] {
            assert!(counts.iter().sum::<u32>() >= 2);
        }

        sample.extend([0xab; 512]);
        assert_eq!(
            encoder.sample_statistics_with_borrowed_dictionary(&sample, &borrowed)?,
            Some(expected)
        );
        assert_eq!(encoder.frame_progression().consumed, 1024);
        assert_eq!(encoder.sample_statistics(b"x", &dictionary)?, None);
        Ok(())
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
    fn formatted_dictionary_retains_entropy_independently_of_id() {
        let mut bytes = formatted_dictionary(&[128, 0x10], [5; 3]);
        let full =
            DecompressionDictionary::from_slice(&bytes, DictionaryContentType::Full).unwrap();
        assert_eq!(full.id(), 0);
        assert_eq!(full.content(), bytes.as_slice());
        assert!(full.entropy().is_some());

        let raw = DecompressionDictionary::from_slice(&bytes, DictionaryContentType::Raw).unwrap();
        assert!(raw.entropy().is_none());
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
