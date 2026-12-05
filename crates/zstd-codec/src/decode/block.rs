use std::sync::OnceLock;
use zstd_core::{bitstream::ReverseBitReader, bytes::ByteReader, fse, huffman};

use super::{FrameState, SequenceTables, LL_BASE, ML_BASE, OF_BASE};
use crate::wire::{
    BlockHeader, BlockType, SequenceAlphabet, SymbolEncoding, LL_BITS, LONG_SEQUENCE_COUNT_BASE,
    MAX_BLOCK_SIZE, MIN_COMPRESSED_BLOCK_SIZE, MIN_LITERALS_FOR_4_STREAMS, ML_BITS,
    REPEAT_OFFSET_COUNT, WILDCOPY_OVERLENGTH,
};
use crate::{CodecError, Result};

pub(super) const STORED_SEQS: usize = 8;
pub(super) const STORED_SEQS_MASK: usize = STORED_SEQS - 1;
pub(super) const ADVANCED_SEQS: usize = STORED_SEQS;
const OFFSET_FSE_LOG: u8 = SequenceAlphabet::Offset.max_table_log();
const STREAM_ACCUMULATOR_MIN_32: u8 = 25;

#[derive(Clone, Copy)]
pub(super) enum StreamingOperation {
    NotStreaming,
    Streaming,
}

pub(super) struct BlockOutput<'a> {
    pub(super) external: &'a [u8],
    pub(super) prefix: &'a [u8],
    pub(super) destination: &'a mut [u8],
    pub(super) write_offset: usize,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SeqFseEntry {
    base: u32,
    next_state: u16,
    nb_add_bits: u8,
    nb_bits: u8,
}

#[derive(Clone, Debug, Default)]
pub(super) struct SeqFseCache {
    ll: Vec<SeqFseEntry>,
    of: Vec<SeqFseEntry>,
    ml: Vec<SeqFseEntry>,
    ll_valid: bool,
    of_valid: bool,
    ml_valid: bool,
}

impl SeqFseCache {
    pub(super) fn invalidate(&mut self) {
        self.ll_valid = false;
        self.of_valid = false;
        self.ml_valid = false;
    }
}

pub(super) struct LiteralSection {
    pub(super) consumed: usize,
    pub(super) output_limit: Option<usize>,
}

type SequenceDecoder = fn(&mut FrameState, BlockOutput<'_>, &[u8], usize, bool) -> Result<usize>;

// Keep dispatch independent of the literal, sequence-header, and sequence-loop implementations.
#[derive(Debug)]
pub(super) struct BlockDecoders {
    pub(super) decode_literals:
        fn(&mut FrameState, &[u8], usize, usize, StreamingOperation) -> Result<LiteralSection>,
    pub(super) decode_sequence_headers: fn(&mut FrameState, &[u8]) -> Result<(usize, usize)>,
    pub(super) decompress_sequences: SequenceDecoder,
    pub(super) decompress_sequences_long: SequenceDecoder,
}

fn total_history_size(output: &BlockOutput<'_>, block_size_max: usize) -> usize {
    output
        .external
        .len()
        .saturating_add(output.prefix.len())
        .saturating_add(output.write_offset)
        .saturating_add(
            output
                .destination
                .len()
                .saturating_sub(output.write_offset)
                .min(block_size_max),
        )
}

#[derive(Debug, Default, PartialEq, Eq)]
struct OffsetInfo {
    long_offset_share: usize,
    max_nb_additional_bits: u8,
}

fn get_offset_info(table: Option<&fse::DecodeTable>, sequence_count: usize) -> Result<OffsetInfo> {
    let mut info = OffsetInfo::default();
    if sequence_count == 0 {
        return Ok(info);
    }

    let table = table.ok_or(CodecError::CorruptionDetected)?;
    // The core table exposes states through the bit reader. Seed each possible
    // initial state to inspect its symbol without exposing transition cells.
    let stop = 1u16 << OFFSET_FSE_LOG;
    let probe_bits = stop.to_le_bytes();
    let mut probe = ReverseBitReader::new(&probe_bits)?;
    table.start(&mut probe)?;
    let scale = probe.remaining_bits();
    let table_log = usize::from(OFFSET_FSE_LOG) - scale;
    for state in 0..(1u16 << table_log) {
        let seed = (stop | (state << scale)).to_le_bytes();
        let mut reader = ReverseBitReader::new(&seed)?;
        let symbol = table.start(&mut reader)?.symbol();
        let bits = SequenceAlphabet::Offset.extra_bits(symbol)?;
        info.max_nb_additional_bits = info.max_nb_additional_bits.max(bits);
        info.long_offset_share += usize::from(bits > 22);
    }
    info.long_offset_share <<= scale;
    Ok(info)
}

const fn max_short_offset() -> usize {
    if usize::BITS == 32 {
        (1usize << (STREAM_ACCUMULATOR_MIN_32 + 1)) - 1 - REPEAT_OFFSET_COUNT
    } else {
        usize::MAX
    }
}

pub(super) fn build_fse_table(
    alphabet: SequenceAlphabet,
    counts: &fse::NormalizedCounts,
) -> Result<fse::DecodeTable> {
    if counts.table_log > alphabet.max_table_log() {
        return Err(CodecError::TableLogTooLarge);
    }
    if counts.counts.len() > usize::from(alphabet.max_symbol()) + 1 {
        return Err(CodecError::MaxSymbolValueTooLarge);
    }
    fse::DecodeTable::from_counts(counts)
}

pub(super) fn decompress_block_internal(
    frame: &mut FrameState,
    decoders: &BlockDecoders,
    src: &[u8],
    mut output: BlockOutput<'_>,
    block_size_max: usize,
    streaming: StreamingOperation,
    dictionary_is_cold: &mut bool,
) -> Result<usize> {
    if src.len() > block_size_max {
        return Err(CodecError::WrongSourceSize);
    }

    let dest_cap = output.destination.len().saturating_sub(output.write_offset);
    let literals = (decoders.decode_literals)(frame, src, dest_cap, block_size_max, streaming)?;
    let sequences = src
        .get(literals.consumed..)
        .ok_or(CodecError::CorruptionDetected)?;
    let (header_size, sequence_count) = (decoders.decode_sequence_headers)(frame, sequences)?;
    let payload = sequences
        .get(header_size..)
        .ok_or(CodecError::CorruptionDetected)?;
    if dest_cap == 0 && sequence_count != 0 {
        return Err(CodecError::DestinationTooSmall);
    }

    let history_size = total_history_size(&output, block_size_max);
    let mut long_offsets = history_size > max_short_offset();
    let mut use_prefetch = *dictionary_is_cold;
    if long_offsets || (!use_prefetch && history_size > (1 << 24) && sequence_count > ADVANCED_SEQS)
    {
        let table = frame.entropy.sequence_tables().map(|tables| tables.offset);
        let info = get_offset_info(table, sequence_count)?;
        long_offsets &= info.max_nb_additional_bits > STREAM_ACCUMULATOR_MIN_32;
        if !use_prefetch {
            let min_share = if usize::BITS == 64 { 7 } else { 20 };
            use_prefetch = info.long_offset_share >= min_share;
        }
    }

    *dictionary_is_cold = false;
    // Owned literal storage removes the separate split-literal dispatch.
    let decode = if use_prefetch {
        decoders.decompress_sequences_long
    } else {
        decoders.decompress_sequences
    };
    if let Some(limit) = literals.output_limit {
        output.destination = output
            .destination
            .get_mut(..output.write_offset + limit)
            .ok_or(CodecError::DestinationTooSmall)?;
    }
    decode(frame, output, payload, sequence_count, long_offsets)
}

/// Stateful decoder for modern compressed blocks without frame headers.
#[derive(Debug)]
pub struct BlockDecoder {
    frame: FrameState,
    decoders: BlockDecoders,
    prefix: Vec<u8>,
    prefix_start: usize,
    external: Vec<u8>,
    previous_destination_end: Option<usize>,
    dictionary_is_cold: bool,
}

impl BlockDecoder {
    pub(super) fn with_decoders(decoders: BlockDecoders) -> Self {
        Self {
            frame: FrameState::default(),
            decoders,
            prefix: Vec::new(),
            prefix_start: 0,
            external: Vec::new(),
            previous_destination_end: None,
            dictionary_is_cold: false,
        }
    }

    /// Decodes a compressed payload (without a block header) and returns the bytes written.
    ///
    /// `start` is the logical output position, independent of the destination slice's
    /// address. A nonempty destination starting away from the previous output end
    /// retains only the preceding prefix as external history. An empty destination
    /// reconciles history to `start` on success, as with [`Self::insert_block`].
    pub fn decompress_block(&mut self, src: &[u8], dst: &mut [u8], start: usize) -> Result<usize> {
        self.decompress_block_deprecated(src, dst, start)
    }

    /// Registers caller-decoded raw bytes as history without changing entropy state.
    ///
    /// `start` uses the same logical positions as [`Self::decompress_block`].
    /// An empty insertion moves the history end without changing cached bytes.
    /// History is unavailable when that end falls outside the registered prefix.
    pub fn insert_block(&mut self, bytes: &[u8], start: usize) -> Result<usize> {
        let end = start
            .checked_add(bytes.len())
            .ok_or(CodecError::WrongDestinationBuffer)?;
        self.check_continuity(start, bytes.len());
        self.record_block(bytes, end)
    }

    fn check_continuity(&mut self, start: usize, capacity: usize) {
        if capacity != 0 && self.previous_destination_end != Some(start) {
            let active_len = self
                .previous_destination_end
                .and_then(|end| self.prefix_offset(end))
                .unwrap_or(0);
            self.prefix.truncate(active_len);
            self.external.clear();
            std::mem::swap(&mut self.external, &mut self.prefix);
            self.prefix_start = start;
            self.previous_destination_end = Some(start);
        }
    }

    fn prefix_offset(&self, position: usize) -> Option<usize> {
        position
            .checked_sub(self.prefix_start)
            .filter(|&offset| offset <= self.prefix.len())
    }

    fn record_block(&mut self, bytes: &[u8], end: usize) -> Result<usize> {
        if !bytes.is_empty() {
            let start = end - bytes.len();
            let offset = self.prefix_offset(start).unwrap_or_else(|| {
                self.prefix.clear();
                self.external.clear();
                self.prefix_start = start;
                0
            });
            let (overwritten, appended) =
                bytes.split_at(bytes.len().min(self.prefix.len() - offset));
            self.prefix.try_reserve(appended.len())?;
            self.prefix[offset..offset + overwritten.len()].copy_from_slice(overwritten);
            self.prefix.extend_from_slice(appended);
        }
        self.previous_destination_end = Some(end);
        Ok(bytes.len())
    }

    fn decompress_block_deprecated(
        &mut self,
        src: &[u8],
        dst: &mut [u8],
        start: usize,
    ) -> Result<usize> {
        start
            .checked_add(dst.len())
            .ok_or(CodecError::WrongDestinationBuffer)?;
        self.check_continuity(start, dst.len());

        let prefix_len = self.prefix_offset(start);
        let written = decompress_block_internal(
            &mut self.frame,
            &self.decoders,
            src,
            BlockOutput {
                external: if prefix_len.is_some() {
                    &self.external
                } else {
                    &[]
                },
                prefix: &self.prefix[..prefix_len.unwrap_or(0)],
                destination: dst,
                write_offset: 0,
            },
            MAX_BLOCK_SIZE,
            StreamingOperation::NotStreaming,
            &mut self.dictionary_is_cold,
        )?;
        let decoded = dst.get(..written).ok_or(CodecError::DestinationTooSmall)?;
        self.record_block(decoded, start + written)
    }
}

/// Reads the three-byte header without requiring its payload to be present.
/// For an RLE block, `size` is the output length and the payload is one byte.
pub fn block_header(src: &[u8]) -> Result<BlockHeader> {
    compressed_block_size(src).map(|(header, _)| header)
}

pub(super) fn compressed_block_size(src: &[u8]) -> Result<(BlockHeader, usize)> {
    let header = ByteReader::new(src).read_le_u24()?;
    let block_type = match (header >> 1) & 3 {
        0 => BlockType::Raw,
        1 => BlockType::Rle,
        2 => BlockType::Compressed,
        _ => return Err(CodecError::CorruptionDetected),
    };
    let header = BlockHeader {
        last: header & 1 != 0,
        block_type,
        size: header >> 3,
    };
    let payload_size = if block_type == BlockType::Rle {
        1
    } else {
        header.size as usize
    };
    Ok((header, payload_size))
}

fn symbol_encoding(bits: u8) -> SymbolEncoding {
    match bits & 3 {
        0 => SymbolEncoding::Basic,
        1 => SymbolEncoding::Rle,
        2 => SymbolEncoding::Compressed,
        _ => SymbolEncoding::Repeat,
    }
}

const LITERALS_PADDING: usize = 16;

fn allocate_literals_buffer<'a>(
    literals: &'a mut Vec<u8>,
    literals_len: &mut usize,
    size: usize,
) -> Result<&'a mut [u8]> {
    let needed = size + LITERALS_PADDING;
    if literals.len() < needed {
        literals.try_reserve(needed - literals.len())?;
        literals.resize(needed, 0);
    }
    *literals_len = size;
    Ok(&mut literals[..size])
}

fn entropy_error(error: CodecError) -> CodecError {
    match error {
        CodecError::AllocationFailed => error,
        _ => CodecError::CorruptionDetected,
    }
}

pub(super) fn decode_literals_block(
    frame: &mut FrameState,
    src: &[u8],
    destination_capacity: usize,
    block_size_max: usize,
    streaming: StreamingOperation,
) -> Result<LiteralSection> {
    debug_assert!(block_size_max <= MAX_BLOCK_SIZE);
    if src.len() < MIN_COMPRESSED_BLOCK_SIZE {
        return Err(CodecError::CorruptionDetected);
    }
    let encoding = symbol_encoding(src[0]);
    let size_code = (src[0] >> 2) & 3;
    let mut reader = ByteReader::new(src);
    let expected_write_size = destination_capacity.min(block_size_max);
    match encoding {
        SymbolEncoding::Basic | SymbolEncoding::Rle => {
            let size = match size_code {
                1 => {
                    u32::from(u16::from_le_bytes(
                        reader.read_array().map_err(entropy_error)?,
                    )) >> 4
                }
                3 => reader.read_le_u24().map_err(entropy_error)? >> 4,
                _ => u32::from(reader.read_array::<1>().map_err(entropy_error)?[0] >> 3),
            } as usize;
            let repeated = if encoding == SymbolEncoding::Rle {
                Some(reader.read_array::<1>().map_err(entropy_error)?[0])
            } else {
                None
            };
            if size > block_size_max {
                return Err(CodecError::CorruptionDetected);
            }
            if size > expected_write_size {
                return Err(CodecError::DestinationTooSmall);
            }
            if let Some(byte) = repeated {
                allocate_literals_buffer(&mut frame.literals, &mut frame.literals_len, size)?
                    .fill(byte);
            } else {
                let bytes = reader.take(size).map_err(entropy_error)?;
                allocate_literals_buffer(&mut frame.literals, &mut frame.literals_len, size)?
                    .copy_from_slice(bytes);
            }
        }
        SymbolEncoding::Compressed | SymbolEncoding::Repeat => {
            let repeated = if encoding == SymbolEncoding::Repeat {
                Some(
                    frame
                        .entropy
                        .huffman_table()
                        .ok_or(CodecError::CorruptedDictionary)?,
                )
            } else {
                None
            };
            if src.len() < 5 {
                return Err(CodecError::CorruptionDetected);
            }
            let (header, size_bits, streams) = match size_code {
                0 | 1 => (
                    u64::from(reader.read_le_u24().map_err(entropy_error)?),
                    10,
                    if size_code == 0 {
                        huffman::Streams::One
                    } else {
                        huffman::Streams::Four
                    },
                ),
                2 => (
                    u64::from(u32::from_le_bytes(
                        reader.read_array().map_err(entropy_error)?,
                    )),
                    14,
                    huffman::Streams::Four,
                ),
                _ => {
                    let [a, b, c, d, e] = reader.read_array().map_err(entropy_error)?;
                    (
                        u64::from_le_bytes([a, b, c, d, e, 0, 0, 0]),
                        18,
                        huffman::Streams::Four,
                    )
                }
            };
            let size = ((header >> 4) & ((1 << size_bits) - 1)) as usize;
            let compressed_size = (header >> (4 + size_bits)) as usize;
            if size > block_size_max {
                return Err(CodecError::CorruptionDetected);
            }
            if matches!(streams, huffman::Streams::Four) && size < MIN_LITERALS_FOR_4_STREAMS {
                return Err(CodecError::InvalidLiteralsHeader);
            }
            let payload = reader.take(compressed_size).map_err(entropy_error)?;
            if size > expected_write_size {
                return Err(CodecError::DestinationTooSmall);
            }
            // Owned scratch keeps unread literals separate from output in both modes.
            let literals =
                allocate_literals_buffer(&mut frame.literals, &mut frame.literals_len, size)?;
            if let Some(table) = repeated {
                table
                    .decode_payload(streams, payload, literals)
                    .map_err(entropy_error)?;
            } else {
                let (weights, consumed) = huffman::read_weights(payload).map_err(entropy_error)?;
                let table = huffman::DecodeTable::from_weights(&weights).map_err(entropy_error)?;
                table
                    .decode_payload(streams, &payload[consumed..], literals)
                    .map_err(entropy_error)?;
                frame.entropy.huffman = Some(table);
            }
        }
    }
    let consumed = reader.position();
    let references_input =
        encoding == SymbolEncoding::Basic && reader.remaining().len() >= WILDCOPY_OVERLENGTH;
    // Keep the reference's post-block staging ceiling without placing literals in dst.
    let staged_start = block_size_max + WILDCOPY_OVERLENGTH;
    let output_limit = (matches!(streaming, StreamingOperation::NotStreaming)
        && !references_input
        && destination_capacity > staged_start + frame.literals_len + WILDCOPY_OVERLENGTH)
        .then_some(staged_start);
    Ok(LiteralSection {
        consumed,
        output_limit,
    })
}

impl BlockDecoder {
    /// Decodes only the literals section, returning the bytes consumed and the decoded literals.
    pub fn decode_literals(
        &mut self,
        src: &[u8],
        destination_capacity: usize,
    ) -> Result<(usize, &[u8])> {
        let literals = decode_literals_block(
            &mut self.frame,
            src,
            destination_capacity,
            MAX_BLOCK_SIZE,
            StreamingOperation::NotStreaming,
        )?;
        Ok((
            literals.consumed,
            &self.frame.literals[..self.frame.literals_len],
        ))
    }
}

fn predefined_sequence_table(alphabet: SequenceAlphabet) -> &'static fse::DecodeTable {
    static LL: OnceLock<fse::DecodeTable> = OnceLock::new();
    static OF: OnceLock<fse::DecodeTable> = OnceLock::new();
    static ML: OnceLock<fse::DecodeTable> = OnceLock::new();
    match alphabet {
        SequenceAlphabet::LiteralLength => LL.get_or_init(|| {
            build_fse_table(alphabet, &alphabet.predefined()).expect("predefined LL table")
        }),
        SequenceAlphabet::Offset => OF.get_or_init(|| {
            build_fse_table(alphabet, &alphabet.predefined()).expect("predefined OF table")
        }),
        SequenceAlphabet::MatchLength => ML.get_or_init(|| {
            build_fse_table(alphabet, &alphabet.predefined()).expect("predefined ML table")
        }),
    }
}

fn build_sequence_table(
    reader: &mut ByteReader<'_>,
    alphabet: SequenceAlphabet,
    encoding: SymbolEncoding,
    can_repeat: bool,
) -> Result<Option<fse::DecodeTable>> {
    let table = match encoding {
        SymbolEncoding::Basic => predefined_sequence_table(alphabet).clone(),
        SymbolEncoding::Rle => {
            let [symbol] = reader.read_array()?;
            if symbol > alphabet.max_symbol() {
                return Err(CodecError::CorruptionDetected);
            }
            fse::DecodeTable::rle(symbol)
        }
        SymbolEncoding::Compressed => {
            let (counts, consumed) = fse::read_ncount(
                reader.remaining(),
                alphabet.max_symbol(),
                alphabet.max_table_log(),
            )?;
            reader.take(consumed)?;
            build_fse_table(alphabet, &counts)?
        }
        SymbolEncoding::Repeat if can_repeat => return Ok(None),
        SymbolEncoding::Repeat => return Err(CodecError::CorruptionDetected),
    };
    Ok(Some(table))
}

pub(super) fn decode_sequence_headers(
    frame: &mut FrameState,
    src: &[u8],
) -> Result<(usize, usize)> {
    let mut reader = ByteReader::new(src);
    let [first] = reader.read_array()?;
    let count = match first {
        0..=0x7F => usize::from(first),
        0xFF => LONG_SEQUENCE_COUNT_BASE + usize::from(u16::from_le_bytes(reader.read_array()?)),
        _ => (usize::from(first - 0x80) << 8) + usize::from(reader.read_array::<1>()?[0]),
    };
    if count == 0 {
        if !reader.remaining().is_empty() {
            return Err(CodecError::CorruptionDetected);
        }
        return Ok((reader.position(), count));
    }

    let [modes] = reader.read_array()?;
    if modes & 3 != 0 {
        return Err(CodecError::CorruptionDetected);
    }
    let can_repeat = frame.entropy.sequence_tables().is_some();
    let mut read_table = |alphabet, shift| {
        build_sequence_table(
            &mut reader,
            alphabet,
            symbol_encoding(modes >> shift),
            can_repeat,
        )
        .map_err(entropy_error)
    };
    let literal_length = read_table(SequenceAlphabet::LiteralLength, 6)?;
    let offset = read_table(SequenceAlphabet::Offset, 4)?;
    let match_length = read_table(SequenceAlphabet::MatchLength, 2)?;
    let tables = &mut frame.entropy.sequences;
    if literal_length.is_some() {
        tables.literal_length = literal_length;
        frame.seq_cache.ll_valid = false;
    }
    if offset.is_some() {
        tables.offset = offset;
        frame.seq_cache.of_valid = false;
    }
    if match_length.is_some() {
        tables.match_length = match_length;
        frame.seq_cache.ml_valid = false;
    }
    Ok((reader.position(), count))
}

#[inline(always)]
fn top_bits(win: u64, bits: u32) -> u64 {
    debug_assert!(bits < 64);
    (win >> 1) >> (63 - bits)
}

#[derive(Clone, Copy, Default)]
struct DecodedSequence {
    literal_length: usize,
    match_length: usize,
    offset: usize,
}

fn ensure_seq_cache<'a>(
    tables: &SequenceTables<&fse::DecodeTable>,
    cache: &'a mut SeqFseCache,
) -> Result<(&'a [SeqFseEntry], &'a [SeqFseEntry], &'a [SeqFseEntry])> {
    if !cache.ll_valid {
        cache.ll.clear();
        let len = 1usize << tables.literal_length.table_log();
        if cache.ll.capacity() < len {
            cache.ll.try_reserve(len - cache.ll.len())?;
        }
        cache.ll.resize(len, SeqFseEntry::default());
        let filled =
            tables
                .literal_length
                .fill_mapped(&mut cache.ll, |sym, next_state, nb_bits| {
                    let idx = usize::from(sym);
                    let &base = LL_BASE.get(idx).ok_or(CodecError::CorruptionDetected)?;
                    let &nb_add_bits = LL_BITS.get(idx).ok_or(CodecError::CorruptionDetected)?;
                    Ok(SeqFseEntry {
                        base,
                        next_state,
                        nb_add_bits,
                        nb_bits,
                    })
                })?;
        cache.ll.truncate(filled);
        cache.ll_valid = true;
    }
    if !cache.of_valid {
        cache.of.clear();
        let len = 1usize << tables.offset.table_log();
        if cache.of.capacity() < len {
            cache.of.try_reserve(len - cache.of.len())?;
        }
        cache.of.resize(len, SeqFseEntry::default());
        let filled = tables
            .offset
            .fill_mapped(&mut cache.of, |sym, next_state, nb_bits| {
                let idx = usize::from(sym);
                let &base = OF_BASE.get(idx).ok_or(CodecError::CorruptionDetected)?;
                Ok(SeqFseEntry {
                    base,
                    next_state,
                    nb_add_bits: sym,
                    nb_bits,
                })
            })?;
        cache.of.truncate(filled);
        cache.of_valid = true;
    }
    if !cache.ml_valid {
        cache.ml.clear();
        let len = 1usize << tables.match_length.table_log();
        if cache.ml.capacity() < len {
            cache.ml.try_reserve(len - cache.ml.len())?;
        }
        cache.ml.resize(len, SeqFseEntry::default());
        let filled =
            tables
                .match_length
                .fill_mapped(&mut cache.ml, |sym, next_state, nb_bits| {
                    let idx = usize::from(sym);
                    let &base = ML_BASE.get(idx).ok_or(CodecError::CorruptionDetected)?;
                    let &nb_add_bits = ML_BITS.get(idx).ok_or(CodecError::CorruptionDetected)?;
                    Ok(SeqFseEntry {
                        base,
                        next_state,
                        nb_add_bits,
                        nb_bits,
                    })
                })?;
        cache.ml.truncate(filled);
        cache.ml_valid = true;
    }
    Ok((&cache.ll, &cache.of, &cache.ml))
}

struct SequenceState<'a, 'src> {
    bits: ReverseBitReader<'src>,
    ll_entries: &'a [SeqFseEntry],
    of_entries: &'a [SeqFseEntry],
    ml_entries: &'a [SeqFseEntry],
    ll_mask: usize,
    of_mask: usize,
    ml_mask: usize,
    ll_state: usize,
    of_state: usize,
    ml_state: usize,
    repeat_offsets: [u32; REPEAT_OFFSET_COUNT],
}

impl<'a, 'src> SequenceState<'a, 'src> {
    fn new(
        tables: SequenceTables<&fse::DecodeTable>,
        cache: &'a mut SeqFseCache,
        payload: &'src [u8],
        repeat_offsets: [u32; REPEAT_OFFSET_COUNT],
    ) -> Result<Self> {
        let mut bits = ReverseBitReader::new(payload).map_err(entropy_error)?;
        let (ll_entries, of_entries, ml_entries) = ensure_seq_cache(&tables, cache)?;
        let ll_state = bits.read_bits(tables.literal_length.table_log())? as usize;
        let of_state = bits.read_bits(tables.offset.table_log())? as usize;
        let ml_state = bits.read_bits(tables.match_length.table_log())? as usize;
        let ll_mask = ll_entries.len() - 1;
        let of_mask = of_entries.len() - 1;
        let ml_mask = ml_entries.len() - 1;
        Ok(Self {
            bits,
            ll_entries,
            of_entries,
            ml_entries,
            ll_mask,
            of_mask,
            ml_mask,
            ll_state,
            of_state,
            ml_state,
            repeat_offsets,
        })
    }

    #[inline(always)]
    fn resolve_offset(&mut self, of_base: u32, of_bits: u8, of_extra: u32, ll_zero: bool) -> usize {
        let offset_value = of_base + of_extra;
        let [r0, r1, r2] = self.repeat_offsets;
        let offset = if of_bits > 1 {
            self.repeat_offsets = [offset_value, r0, r1];
            offset_value
        } else {
            let index = offset_value as usize + usize::from(ll_zero);
            match index {
                0 => r0,
                1 => {
                    self.repeat_offsets = [r1, r0, r2];
                    r1
                }
                2 => {
                    self.repeat_offsets = [r2, r0, r1];
                    r2
                }
                _ => {
                    let o = r0.saturating_sub(1);
                    self.repeat_offsets = [o, r0, r1];
                    o
                }
            }
        };
        offset as usize
    }

    #[inline(always)]
    fn decode_fast(&mut self) -> DecodedSequence {
        let ll_e = self.ll_entries[self.ll_state & self.ll_mask];
        let of_e = self.of_entries[self.of_state & self.of_mask];
        let ml_e = self.ml_entries[self.ml_state & self.ml_mask];

        let mut win = self.bits.fast_window();
        let of_add = u32::from(of_e.nb_add_bits);
        let ml_add = u32::from(ml_e.nb_add_bits);
        let ll_add = u32::from(ll_e.nb_add_bits);

        let of_extra = top_bits(win, of_add) as u32;
        win <<= of_add;
        let mut consumed = of_add;
        if of_add > 24 {
            self.bits.advance_consumed(consumed);
            win = self.bits.fast_window();
            consumed = 0;
        }
        let ml_extra = top_bits(win, ml_add) as usize;
        win <<= ml_add;
        let ll_extra = top_bits(win, ll_add) as usize;
        win <<= ll_add;
        consumed += ml_add + ll_add;

        let ll_nb = u32::from(ll_e.nb_bits);
        let ml_nb = u32::from(ml_e.nb_bits);
        let of_nb = u32::from(of_e.nb_bits);
        if consumed + ll_nb + ml_nb + of_nb > 57 {
            self.bits.advance_consumed(consumed);
            win = self.bits.fast_window();
            consumed = 0;
        }
        self.ll_state = usize::from(ll_e.next_state) + top_bits(win, ll_nb) as usize;
        win <<= ll_nb;
        self.ml_state = usize::from(ml_e.next_state) + top_bits(win, ml_nb) as usize;
        win <<= ml_nb;
        self.of_state = usize::from(of_e.next_state) + top_bits(win, of_nb) as usize;
        consumed += ll_nb + ml_nb + of_nb;
        self.bits.advance_consumed(consumed);

        let offset = self.resolve_offset(of_e.base, of_e.nb_add_bits, of_extra, ll_e.base == 0);
        DecodedSequence {
            literal_length: ll_e.base as usize + ll_extra,
            match_length: ml_e.base as usize + ml_extra,
            offset,
        }
    }

    #[inline(always)]
    fn decode<const LAST: bool>(&mut self) -> Result<DecodedSequence> {
        if !LAST && self.bits.can_fast_refill_wide() {
            return Ok(self.decode_fast());
        }
        let ll_e = self.ll_entries[self.ll_state & self.ll_mask];
        let of_e = self.of_entries[self.of_state & self.of_mask];
        let ml_e = self.ml_entries[self.ml_state & self.ml_mask];

        self.bits.refill();
        let of_extra = self.bits.read_bits_fast(of_e.nb_add_bits)? as u32;
        if of_e.nb_add_bits > 24 {
            self.bits.refill();
        }
        let match_length =
            ml_e.base as usize + self.bits.read_bits_fast(ml_e.nb_add_bits)? as usize;
        let literal_length =
            ll_e.base as usize + self.bits.read_bits_fast(ll_e.nb_add_bits)? as usize;
        let offset = self.resolve_offset(of_e.base, of_e.nb_add_bits, of_extra, ll_e.base == 0);

        if !LAST {
            self.bits.refill();
            self.ll_state =
                usize::from(ll_e.next_state) + self.bits.read_bits_fast(ll_e.nb_bits)? as usize;
            self.ml_state =
                usize::from(ml_e.next_state) + self.bits.read_bits_fast(ml_e.nb_bits)? as usize;
            self.of_state =
                usize::from(of_e.next_state) + self.bits.read_bits_fast(of_e.nb_bits)? as usize;
        }

        Ok(DecodedSequence {
            literal_length,
            match_length,
            offset,
        })
    }

    #[inline(always)]
    fn check_end(&self) -> Result<()> {
        if self.bits.remaining_bits() != 0 {
            return Err(CodecError::CorruptionDetected);
        }
        Ok(())
    }
}

fn copy_match_cross_boundary(
    output: &mut BlockOutput<'_>,
    mut start: usize,
    end: usize,
    offset: usize,
) -> Result<()> {
    if offset == 0 {
        return Err(CodecError::CorruptionDetected);
    }

    // Fast path for cross-block matches wholly inside `output.prefix` (common in multi-block frames).
    let match_len = end - start;
    if offset <= start + output.prefix.len() {
        let prefix_distance = offset - start;
        if prefix_distance >= match_len {
            let from = output.prefix.len() - prefix_distance;
            let dst = &mut *output.destination;
            if match_len <= 8 && start + 8 <= dst.len() && from + 8 <= output.prefix.len() {
                let word: [u8; 8] = output.prefix[from..from + 8].try_into().unwrap();
                dst[start..start + 8].copy_from_slice(&word);
                return Ok(());
            }
            if match_len <= 16 && start + 16 <= dst.len() && from + 16 <= output.prefix.len() {
                let chunk: [u8; 16] = output.prefix[from..from + 16].try_into().unwrap();
                dst[start..start + 16].copy_from_slice(&chunk);
                return Ok(());
            }
            dst[start..end].copy_from_slice(&output.prefix[from..from + match_len]);
            return Ok(());
        }
    }

    // History is logically external | prefix | bytes already written to destination.
    let before_block = offset.saturating_sub(start);
    let external_distance = before_block.saturating_sub(output.prefix.len());
    if external_distance != 0 {
        let from = output
            .external
            .len()
            .checked_sub(external_distance)
            .ok_or(CodecError::CorruptionDetected)?;
        let len = external_distance.min(end - start);
        output.destination[start..start + len].copy_from_slice(&output.external[from..from + len]);
        start += len;
    }
    if start < end && offset > start {
        let prefix_distance = offset - start;
        let from = output.prefix.len() - prefix_distance;
        let len = prefix_distance.min(end - start);
        output.destination[start..start + len].copy_from_slice(&output.prefix[from..from + len]);
        start += len;
    }
    if start < end {
        let from = start - offset;
        let len = offset.min(end - start);
        output.destination.copy_within(from..from + len, start);
        // The seed repeats every `offset` bytes. Double it using only initialized output.
        let mut written = start + len;
        while written < end {
            let len = (written - start).min(end - written);
            output.destination.copy_within(start..start + len, written);
            written += len;
        }
    }
    Ok(())
}

#[inline(always)]
fn copy_match_fast(
    output: &mut BlockOutput<'_>,
    start: usize,
    end: usize,
    offset: usize,
) -> Result<()> {
    if offset == 0 || offset > start {
        return copy_match_cross_boundary(output, start, end, offset);
    }
    let dst = &mut *output.destination;
    let dst_len = dst.len();
    let match_len = end - start;
    let from = start - offset;

    if offset >= 8 {
        if match_len <= 8 && start + 8 <= dst_len {
            let word: [u8; 8] = dst[from..from + 8].try_into().unwrap();
            dst[start..start + 8].copy_from_slice(&word);
            return Ok(());
        }
        if offset >= 16 && match_len <= 16 && start + 16 <= dst_len {
            let chunk: [u8; 16] = dst[from..from + 16].try_into().unwrap();
            dst[start..start + 16].copy_from_slice(&chunk);
            return Ok(());
        }
        if end + 8 <= dst_len {
            let mut s = from;
            let mut d = start;
            while d < end {
                let word: [u8; 8] = dst[s..s + 8].try_into().unwrap();
                dst[d..d + 8].copy_from_slice(&word);
                s += 8;
                d += 8;
            }
            return Ok(());
        }
        if offset >= match_len {
            dst.copy_within(from..from + match_len, start);
        } else {
            dst.copy_within(from..from + offset, start);
            let mut written = start + offset;
            while written < end {
                let chunk = (written - start).min(end - written);
                dst.copy_within(start..start + chunk, written);
                written += chunk;
            }
        }
        return Ok(());
    }

    if offset == 1 {
        let byte = dst[from];
        if match_len <= 8 && start + 8 <= dst_len {
            dst[start..start + 8].copy_from_slice(&[byte; 8]);
        } else {
            dst[start..end].fill(byte);
        }
        return Ok(());
    }

    // 2 <= offset < 8: build an 8-byte repeating pattern and stamp it.
    if end + 8 <= dst_len {
        let mut pat = [0u8; 8];
        pat[..offset].copy_from_slice(&dst[from..from + offset]);
        for i in offset..8 {
            pat[i] = pat[i - offset];
        }
        let step = match offset {
            2 | 4 => 8,
            3 => 6,
            _ => offset,
        };
        let mut d = start;
        while d < end {
            dst[d..d + 8].copy_from_slice(&pat);
            d += step;
        }
        return Ok(());
    }

    let len = offset.min(match_len);
    dst.copy_within(from..from + len, start);
    let mut written = start + len;
    while written < end {
        let chunk = (written - start).min(end - written);
        dst.copy_within(start..start + chunk, written);
        written += chunk;
    }
    Ok(())
}

#[inline(always)]
fn execute_sequence(
    output: &mut BlockOutput<'_>,
    position: &mut usize,
    literals: &[u8],
    lit_pos: &mut usize,
    lit_limit: usize,
    sequence: DecodedSequence,
) -> Result<()> {
    let start = *position;
    let lit_len = sequence.literal_length;
    let match_len = sequence.match_length;
    let lp = *lit_pos;
    let dst = &mut *output.destination;
    let dst_len = dst.len();

    // Super-fast branch-light path (~85%+ of sequences): small literals (<=16) and
    // match_len <= 16, well away from buffer end.
    if (lit_len <= 16) & (match_len <= 16) & (start + 32 <= dst_len) & (lp + lit_len <= lit_limit) {
        let literal_end = start + lit_len;
        let match_end = literal_end + match_len;
        if lp + 16 <= literals.len() {
            let chunk: [u8; 16] = literals[lp..lp + 16].try_into().unwrap();
            dst[start..start + 16].copy_from_slice(&chunk);
        } else {
            dst[start..literal_end].copy_from_slice(&literals[lp..lp + lit_len]);
        }
        *lit_pos = lp + lit_len;
        let offset = sequence.offset;
        if (offset >= 16) & (offset <= literal_end) {
            let from = literal_end - offset;
            let chunk: [u8; 16] = dst[from..from + 16].try_into().unwrap();
            dst[literal_end..literal_end + 16].copy_from_slice(&chunk);
            *position = match_end;
            return Ok(());
        }
        if offset > literal_end {
            let prefix_distance = offset - literal_end;
            let prefix = output.prefix;
            if prefix_distance <= prefix.len() && prefix_distance >= 16 {
                let from = prefix.len() - prefix_distance;
                let chunk: [u8; 16] = prefix[from..from + 16].try_into().unwrap();
                dst[literal_end..literal_end + 16].copy_from_slice(&chunk);
                *position = match_end;
                return Ok(());
            }
        } else if offset >= 8 {
            let from = literal_end - offset;
            let w0: [u8; 8] = dst[from..from + 8].try_into().unwrap();
            dst[literal_end..literal_end + 8].copy_from_slice(&w0);
            if match_len > 8 {
                let w1: [u8; 8] = dst[from + 8..from + 16].try_into().unwrap();
                dst[literal_end + 8..literal_end + 16].copy_from_slice(&w1);
            }
            *position = match_end;
            return Ok(());
        }
        copy_match_fast(output, literal_end, match_end, offset)?;
        *position = match_end;
        return Ok(());
    }

    let literal_end = start
        .checked_add(lit_len)
        .ok_or(CodecError::DestinationTooSmall)?;
    let match_end = literal_end
        .checked_add(match_len)
        .filter(|&end| end <= dst_len)
        .ok_or(CodecError::DestinationTooSmall)?;
    let next_lit = lp
        .checked_add(lit_len)
        .filter(|&end| end <= lit_limit)
        .ok_or(CodecError::CorruptionDetected)?;

    if lit_len != 0 {
        if lit_len <= 16 && start + 16 <= dst_len && lp + 16 <= literals.len() {
            let chunk: [u8; 16] = literals[lp..lp + 16].try_into().unwrap();
            dst[start..start + 16].copy_from_slice(&chunk);
        } else {
            dst[start..literal_end].copy_from_slice(&literals[lp..next_lit]);
        }
        *lit_pos = next_lit;
    }
    copy_match_fast(output, literal_end, match_end, sequence.offset)?;
    *position = match_end;
    Ok(())
}

#[cfg(feature = "unsafe-accel")]
#[inline(always)]
fn run_fast_sequences_unsafe(
    state: &mut SequenceState<'_, '_>,
    output: &mut BlockOutput<'_>,
    literals: &[u8],
    lit_pos: &mut usize,
    lit_limit: usize,
    position: &mut usize,
    idx: &mut usize,
    last_idx: usize,
) -> Result<()> {
    let (mut ptr, mut container, mut bits_consumed, overflowed) = state.bits.raw_state();
    if overflowed || ptr < 16 || literals.len() < lit_limit + LITERALS_PADDING {
        return Ok(());
    }
    let src_payload = state.bits.payload();
    if src_payload.len() < 8 || ptr + 8 > src_payload.len() {
        return Ok(());
    }

    let ll_mask = state.ll_mask;
    let of_mask = state.of_mask;
    let ml_mask = state.ml_mask;
    debug_assert!(ll_mask < state.ll_entries.len());
    debug_assert!(of_mask < state.of_entries.len());
    debug_assert!(ml_mask < state.ml_entries.len());

    let ll_ptr = state.ll_entries.as_ptr();
    let of_ptr = state.of_entries.as_ptr();
    let ml_ptr = state.ml_entries.as_ptr();
    let src_base = src_payload.as_ptr();
    let lit_base = literals.as_ptr();
    let dst_len = output.destination.len();
    let dst_base = output.destination.as_mut_ptr();

    let mut ll_state = state.ll_state;
    let mut of_state = state.of_state;
    let mut ml_state = state.ml_state;
    let [mut r0, mut r1, mut r2] = state.repeat_offsets;
    let mut pos = *position;
    let mut lp = *lit_pos;
    let mut cur = *idx;

    // SAFETY:
    // - `ptr >= 16` at loop entry and `ptr + 8 <= src_payload.len()` initially.
    //   Each refill decreases `ptr` by at most 8 (first) and 4 (second/third),
    //   so every `src_base.add(ptr).cast::<u64>().read_unaligned()` stays within `src_payload`.
    // - `ll_mask`, `of_mask`, `ml_mask` are `len - 1` for power-of-two slices, so
    //   all table pointer offsets are strictly `< len`.
    // - `literals.len() >= lit_limit + 16` and `lp <= lit_limit`, so 16-byte literal
    //   reads starting at `lp + l` (`l < lit_len`, `lp + lit_len <= lit_limit`) stay in bounds.
    // - All `dst_base` writes verify `match_end <= dst_len` (and `+ 16` or `+ 32` headroom
    //   for wildcopy) and `offset >= copy_width` before `copy_nonoverlapping`.
    let res: Result<()> = unsafe {
        while cur < last_idx && ptr >= 16 {
            let ll_e = *ll_ptr.add(ll_state & ll_mask);
            let of_e = *of_ptr.add(of_state & of_mask);
            let ml_e = *ml_ptr.add(ml_state & ml_mask);

            let step = (bits_consumed >> 3) as usize;
            ptr -= step;
            bits_consumed &= 7;
            container = u64::from_le(src_base.add(ptr).cast::<u64>().read_unaligned());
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
                        let t = r1;
                        r1 = r0;
                        r0 = t;
                        t
                    };
                    o as usize
                } else {
                    let bit = (win >> 63) as u32;
                    win <<= 1;
                    let index = (of_e.base + bit) as usize + ll0;
                    let o = match index {
                        0 => r0,
                        1 => {
                            let t = r1;
                            r1 = r0;
                            r0 = t;
                            t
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
            // Single reload guard when total_add > 31 (57 - 26 = 31): ensures ll_add + all 3 FSE
            // updates (<= 16 + 26 = 42 <= 57) fit in one register after at most one reload.
            if total_add > 31 {
                bits_consumed += consumed;
                let s2 = (bits_consumed >> 3) as usize;
                ptr -= s2;
                bits_consumed &= 7;
                container = u64::from_le(src_base.add(ptr).cast::<u64>().read_unaligned());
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
                let err = if match_end > dst_len {
                    CodecError::DestinationTooSmall
                } else {
                    CodecError::CorruptionDetected
                };
                state.bits.set_raw_state(ptr, container, bits_consumed);
                state.ll_state = ll_state;
                state.of_state = of_state;
                state.ml_state = ml_state;
                state.repeat_offsets = [r0, r1, r2];
                *position = pos;
                *lit_pos = lp;
                *idx = cur;
                return Err(err);
            }

            // Main intra-destination wildcopy path (matches C ZSTD_execSequence):
            // 16-byte literal copy + 16-byte match copy unconditionally when headroom >= 16.
            if offset != 0 && offset <= literal_end && match_end + 16 <= dst_len {
                // Copy literals (unconditional 16B copy; rare >16B tail loop).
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

            // Rare cross-boundary (external dict/prefix) or final-16-byte fallback:
            let seq = DecodedSequence {
                literal_length: lit_len,
                match_length: match_len,
                offset,
            };
            if let Err(e) = execute_sequence(output, &mut pos, literals, &mut lp, lit_limit, seq) {
                state.bits.set_raw_state(ptr, container, bits_consumed);
                state.ll_state = ll_state;
                state.of_state = of_state;
                state.ml_state = ml_state;
                state.repeat_offsets = [r0, r1, r2];
                *position = pos;
                *lit_pos = lp;
                *idx = cur;
                return Err(e);
            }
            cur += 1;
        }
        Ok(())
    };

    state.bits.set_raw_state(ptr, container, bits_consumed);
    state.ll_state = ll_state;
    state.of_state = of_state;
    state.ml_state = ml_state;
    state.repeat_offsets = [r0, r1, r2];
    *position = pos;
    *lit_pos = lp;
    *idx = cur;
    res
}

fn decompress_sequences_impl<const QUEUED: bool>(
    frame: &mut FrameState,
    mut output: BlockOutput<'_>,
    src: &[u8],
    count: usize,
) -> Result<usize> {
    let write_offset = output.write_offset;
    let literals = frame.literals.as_slice();
    let lit_limit = frame.literals_len;
    let mut lit_pos = 0usize;
    let mut position = write_offset;
    if count != 0 {
        let tables = frame
            .entropy
            .sequence_tables()
            .ok_or(CodecError::CorruptionDetected)?;
        let repeat_offsets = frame.entropy.repeat_offsets;
        let mut state = SequenceState::new(tables, &mut frame.seq_cache, src, repeat_offsets)?;
        if QUEUED {
            // The long loop retains the reference's decode-ahead ordering without CPU prefetches.
            let mut queue = [DecodedSequence::default(); STORED_SEQS];
            let ahead = count.min(ADVANCED_SEQS);
            for (index, slot) in queue[..ahead].iter_mut().enumerate() {
                *slot = if index + 1 == count {
                    state.decode::<true>()?
                } else {
                    state.decode::<false>()?
                };
            }
            for index in ahead..count {
                let next = if index + 1 == count {
                    state.decode::<true>()?
                } else {
                    state.decode::<false>()?
                };
                let slot = &mut queue[index & STORED_SEQS_MASK];
                execute_sequence(
                    &mut output,
                    &mut position,
                    literals,
                    &mut lit_pos,
                    lit_limit,
                    *slot,
                )?;
                *slot = next;
            }
            state.check_end()?;
            for index in count - ahead..count {
                execute_sequence(
                    &mut output,
                    &mut position,
                    literals,
                    &mut lit_pos,
                    lit_limit,
                    queue[index & STORED_SEQS_MASK],
                )?;
            }
        } else {
            let mut idx = 0usize;
            let last_idx = count - 1;
            #[cfg(feature = "unsafe-accel")]
            run_fast_sequences_unsafe(
                &mut state,
                &mut output,
                literals,
                &mut lit_pos,
                lit_limit,
                &mut position,
                &mut idx,
                last_idx,
            )?;
            // Safe fast loop while 16+ bytes remain in the bit stream (used when unsafe-accel is off).
            while idx < last_idx && state.bits.can_fast_refill_wide() {
                let seq = state.decode_fast();
                execute_sequence(
                    &mut output,
                    &mut position,
                    literals,
                    &mut lit_pos,
                    lit_limit,
                    seq,
                )?;
                idx += 1;
            }
            while idx < last_idx {
                let seq = state.decode::<false>()?;
                execute_sequence(
                    &mut output,
                    &mut position,
                    literals,
                    &mut lit_pos,
                    lit_limit,
                    seq,
                )?;
                idx += 1;
            }
            let last_seq = state.decode::<true>()?;
            execute_sequence(
                &mut output,
                &mut position,
                literals,
                &mut lit_pos,
                lit_limit,
                last_seq,
            )?;
            state.check_end()?;
        }
        frame.entropy.repeat_offsets = state.repeat_offsets;
    }

    let remaining_lits = &literals[lit_pos..lit_limit];
    let end = position
        .checked_add(remaining_lits.len())
        .ok_or(CodecError::DestinationTooSmall)?;
    output
        .destination
        .get_mut(position..end)
        .ok_or(CodecError::DestinationTooSmall)?
        .copy_from_slice(remaining_lits);
    Ok(end - write_offset)
}

pub(super) fn decompress_sequences(
    frame: &mut FrameState,
    output: BlockOutput<'_>,
    src: &[u8],
    count: usize,
    _long_offsets: bool,
) -> Result<usize> {
    decompress_sequences_impl::<false>(frame, output, src, count)
}

pub(super) fn decompress_sequences_long(
    frame: &mut FrameState,
    output: BlockOutput<'_>,
    src: &[u8],
    count: usize,
    _long_offsets: bool,
) -> Result<usize> {
    decompress_sequences_impl::<true>(frame, output, src, count)
}

impl Default for BlockDecoders {
    fn default() -> Self {
        Self {
            decode_literals: decode_literals_block,
            decode_sequence_headers,
            decompress_sequences,
            decompress_sequences_long,
        }
    }
}

impl Default for BlockDecoder {
    fn default() -> Self {
        Self::with_decoders(BlockDecoders::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_header_distinguishes_stored_and_regenerated_sizes() {
        assert_eq!(
            compressed_block_size(&[0x0B, 0x12, 0x34]),
            Ok((
                BlockHeader {
                    last: true,
                    block_type: BlockType::Rle,
                    size: 0x68241,
                },
                1,
            ))
        );
        assert_eq!(block_header(&[4, 0]), Err(CodecError::WrongSourceSize));
        assert_eq!(
            block_header(&[6, 0, 0]),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn extended_raw_literal_length_stops_before_the_sequence_section() {
        let size = 4096;
        let mut src = vec![0x0C, 0, 1];
        src.extend((0..size).map(|i| (i % 251) as u8));
        src.push(0);

        let mut decoder = BlockDecoder::default();
        assert_eq!(
            decoder.decode_literals(&src, size - 1),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            decoder.decode_literals(&src[..size + 2], size),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            decoder.decode_literals(&src, size),
            Ok((size + 3, &src[3..size + 3]))
        );
    }

    #[test]
    fn literal_sections_reuse_a_huffman_tree_across_raw_and_rle_sections() {
        let mut decoder = BlockDecoder::default();
        let new_tree = [0x42, 0xC0, 0, 128, 0x10, 0b1_0101];
        let jump_and_streams = [1, 0, 1, 0, 1, 0, 0b100, 0b101, 0b110, 0b111];
        let mut reuse = vec![0x87, 0x80, 2];
        reuse.extend_from_slice(&jump_and_streams);
        assert_eq!(
            decoder.decode_literals(&reuse, 8),
            Err(CodecError::CorruptedDictionary)
        );
        assert_eq!(
            decoder.decode_literals(&new_tree, 4),
            Ok((6, &[0, 1, 0, 1][..]))
        );
        assert_eq!(
            decoder.decode_literals(&[0x2C, 0, 0, b'b', b'c'], 2),
            Ok((5, &b"bc"[..]))
        );
        assert_eq!(
            decoder.decode_literals(&[0x55, 0, b'x'], 5),
            Ok((3, &b"xxxxx"[..]))
        );

        for (size_code, size_bits, header_len) in [(1, 10, 3), (2, 14, 4), (3, 18, 5)] {
            let header = 3 | (size_code << 2) | (8 << 4) | (10u64 << (4 + size_bits));
            let mut reuse = header.to_le_bytes()[..header_len].to_vec();
            reuse.extend_from_slice(&jump_and_streams);
            assert_eq!(
                decoder.decode_literals(&reuse, 8),
                Ok((reuse.len(), &[0, 0, 0, 1, 1, 0, 1, 1][..]))
            );
        }
        assert_eq!(
            decoder.decode_literals(&[0x37, 0, 0, 0, 0], 8),
            Err(CodecError::InvalidLiteralsHeader)
        );
    }

    #[test]
    fn predefined_tables_decode_and_remain_repeatable() {
        let mut decoder = BlockDecoder::default();
        let mut dst = [0; 6];
        // Initial states LL=24 (two literals), OF=0 (rep1), ML=0 (three match bytes).
        let mut block = [0x18, b'a', b'b', b'!', 1, 0, 0, 0xC0, 2];
        let mut repeat = block;
        repeat[5] = 0xFC;
        assert_eq!(
            decoder.decompress_block(&repeat, &mut dst, 0),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(decoder.decompress_block(&block, &mut dst, 0), Ok(6));
        assert_eq!(&dst, b"abbbb!");
        assert_eq!(decoder.decompress_block(&[0, 0], &mut [], 6), Ok(0));
        block[5] = 0xFC;
        assert_eq!(decoder.decompress_block(&block, &mut dst, 6), Ok(6));
        assert_eq!(&dst, b"abbbb!");
    }

    #[test]
    fn sequence_transitions_decode_in_wire_order() {
        use zstd_core::bitstream::BitWriter;

        let mut decoder = BlockDecoder::default();
        decoder
            .decompress_block(&[24, b'a', b'b', b'c', 0], &mut [0; 3], 0)
            .unwrap();
        let mut block = [0; 24];
        block[..6].copy_from_slice(&[24, b'D', b'E', b'!', 2, 0]);
        let mut bits = BitWriter::new(&mut block[6..]);
        // In reverse write order: sequence 2 extras, sequence 1 transitions,
        // sequence 1 offset extra, and the initial ML/OF/LL states.
        for (value, width) in [
            (1, 1),
            (0, 1),
            (23, 5),
            (5, 5),
            (1, 5),
            (2, 2),
            (2, 6),
            (14, 5),
            (24, 6),
        ] {
            bits.write_bits(value, width).unwrap();
        }
        let len = 6 + bits.finish().unwrap();

        let mut dst = [0; 48];
        assert_eq!(decoder.decompress_block(&block[..len], &mut dst, 3), Ok(48));
        assert_eq!(&dst[..7], b"DEcDEcD");
        assert_eq!(&dst[7..47], b"DEcD".repeat(10));
        assert_eq!(dst[47], b'!');
        assert_eq!(decoder.frame.entropy.repeat_offsets, [4, 3, 1]);
    }

    #[test]
    fn compressed_tables_and_matches_cross_both_history_segments() {
        let mut decoder = BlockDecoder::default();
        assert_eq!(
            decoder.decompress_block(&[16, b'a', b'b', 0], &mut [0; 2], 0),
            Ok(2)
        );
        assert_eq!(decoder.decompress_block(&[8, b'c', 0], &mut [0], 10), Ok(1));

        let mut counts = [0; 8];
        let ncount_size = fse::write_ncount(
            &fse::NormalizedCounts {
                table_log: 5,
                counts: vec![0, 32],
            },
            &mut counts,
        )
        .unwrap();
        // LL=1 from a compressed table; OF=2, ML=6 from RLE tables.
        // The extra offset bits specify distance four, starting in external history.
        let mut block = vec![16, b'd', b'!', 1, 0x94];
        block.extend_from_slice(&counts[..ncount_size]);
        block.extend_from_slice(&[2, 6, 0x83]);
        let mut dst = [0; 11];
        assert_eq!(decoder.decompress_block(&block, &mut dst, 11), Ok(11));
        assert_eq!(&dst, b"dabcdabcda!");
        assert_eq!(decoder.frame.entropy.repeat_offsets, [4, 1, 4]);
    }

    #[test]
    fn queued_sequences_wrap_in_order_and_require_exact_end() {
        let mut decoder = BlockDecoder::default();
        let mut block = vec![10 << 3];
        block.extend_from_slice(b"abcdefghij");
        block.extend_from_slice(&[10, 0x54, 1, 0, 0, 1]);
        let mut dst = [0; 40];
        decoder.dictionary_is_cold = true;
        assert_eq!(decoder.decompress_block(&block, &mut dst, 0), Ok(40));
        assert_eq!(&dst, b"aaaabbbbccccddddeeeeffffgggghhhhiiiijjjj");

        *block.last_mut().unwrap() = 2;
        decoder.dictionary_is_cold = true;
        assert_eq!(
            decoder.decompress_block(&block, &mut dst, 40),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn staged_literals_limit_matches_and_trailing_literals_in_both_loops() {
        let decoders = BlockDecoders::default();
        for queued in [false, true] {
            for (extra, capacity, streaming, expected) in [
                (11, 131, StreamingOperation::NotStreaming, Ok(96)),
                (
                    12,
                    131,
                    StreamingOperation::NotStreaming,
                    Err(CodecError::DestinationTooSmall),
                ),
                (
                    13,
                    131,
                    StreamingOperation::NotStreaming,
                    Err(CodecError::DestinationTooSmall),
                ),
                (12, 130, StreamingOperation::NotStreaming, Ok(97)),
                (12, 131, StreamingOperation::Streaming, Ok(97)),
            ] {
                // Two RLE literals; one sequence consumes one literal and matches 83 + extra bytes.
                let src = [0x11, b'x', 1, 0x54, 1, 0, 41, 0x10 | extra];
                let mut dst = vec![0; capacity];
                let mut dictionary_is_cold = queued;
                assert_eq!(
                    decompress_block_internal(
                        &mut FrameState::default(),
                        &decoders,
                        &src,
                        BlockOutput {
                            external: &[],
                            prefix: &[],
                            destination: &mut dst,
                            write_offset: 0,
                        },
                        64,
                        streaming,
                        &mut dictionary_is_cold,
                    ),
                    expected,
                    "queued={queued}, extra={extra}, capacity={capacity}"
                );
            }
        }
    }

    #[test]
    fn raw_literals_only_limit_output_when_the_reference_copies_them() {
        let decoders = BlockDecoders::default();
        for (count, expected) in [(69, Err(CodecError::DestinationTooSmall)), (70, Ok(210))] {
            // Each sequence matches three bytes at distance five and reads three offset bits.
            // The sequence section occupies 31 or 32 bytes, respectively.
            let mut src = vec![0, count, 0x54, 0, 3, 0];
            let bit_count = usize::from(count) * 3;
            src.resize(src.len() + bit_count / 8, 0);
            src.push(1 << (bit_count % 8));
            let mut dst = [0; 210];
            assert_eq!(
                decompress_block_internal(
                    &mut FrameState::default(),
                    &decoders,
                    &src,
                    BlockOutput {
                        external: &[],
                        prefix: b"xxxxx",
                        destination: &mut dst,
                        write_offset: 0,
                    },
                    64,
                    StreamingOperation::NotStreaming,
                    &mut false,
                ),
                expected
            );
        }
    }

    #[test]
    fn offset_info_scales_table_cells_and_ignores_an_absent_table_for_no_sequences() {
        assert_eq!(get_offset_info(None, 0), Ok(OffsetInfo::default()));
        assert_eq!(
            get_offset_info(None, 1),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(
            get_offset_info(Some(&fse::DecodeTable::rle(23)), 1),
            Ok(OffsetInfo {
                long_offset_share: 1 << OFFSET_FSE_LOG,
                max_nb_additional_bits: 23,
            })
        );
        let mut counts = vec![0; 25];
        counts[22] = 29;
        counts[23] = 2;
        counts[24] = -1;
        let table = build_fse_table(
            SequenceAlphabet::Offset,
            &fse::NormalizedCounts {
                table_log: 5,
                counts,
            },
        )
        .unwrap();
        assert_eq!(
            get_offset_info(Some(&table), 12),
            Ok(OffsetInfo {
                long_offset_share: 3 << (OFFSET_FSE_LOG - 5),
                max_nb_additional_bits: 24,
            })
        );
    }

    #[test]
    fn history_size_counts_both_segments_but_caps_the_new_block() {
        let output = BlockOutput {
            external: b"old",
            prefix: b"previous",
            destination: &mut [0; 16],
            write_offset: 0,
        };
        assert_eq!(total_history_size(&output, 8), 19);
        assert_eq!(total_history_size(&output, 32), 27);
    }

    #[test]
    fn inserted_raw_blocks_are_available_to_standalone_matches() {
        let mut decoder = BlockDecoder::default();
        assert_eq!(decoder.insert_block(b"old", 0), Ok(3));
        assert_eq!(decoder.insert_block(b"ab", 10), Ok(2));
        assert_eq!(decoder.insert_block(b"cd", 12), Ok(2));
        assert_eq!(decoder.insert_block(b"", 14), Ok(0));
        assert_eq!(
            decoder.insert_block(b"!", usize::MAX),
            Err(CodecError::WrongDestinationBuffer)
        );

        // Distance five starts in the external segment and ends in the contiguous prefix.
        let block = [0, 1, 0x54, 0, 3, 0, 0x08];
        let mut dst = [0; 3];
        assert_eq!(decoder.decompress_block(&block, &mut dst, 14), Ok(3));
        assert_eq!(&dst, b"dab");

        assert_eq!(decoder.insert_block(b"xy", 30), Ok(2));
        let distance_ten = [0, 1, 0x54, 0, 3, 0, 0x0D];
        assert_eq!(
            decoder.decompress_block(&distance_ten, &mut dst, 32),
            Err(CodecError::CorruptionDetected)
        );
    }

    #[test]
    fn empty_raw_insertion_limits_rewound_history_and_does_not_bridge_gaps() {
        let mut decoder = BlockDecoder::default();
        let distance_one = [0, 1, 0x54, 0, 2, 0, 4];
        let mut dst = [0; 3];
        assert_eq!(decoder.insert_block(b"old", 0), Ok(3));
        assert_eq!(decoder.insert_block(b"abcd", 10), Ok(4));
        assert_eq!(decoder.insert_block(b"", 12), Ok(0));
        assert_eq!(decoder.decompress_block(&distance_one, &mut dst, 12), Ok(3));
        assert_eq!(&dst, b"bbb");

        assert_eq!(decoder.insert_block(b"", 20), Ok(0));
        assert_eq!(
            decoder.decompress_block(&distance_one, &mut dst, 20),
            Err(CodecError::CorruptionDetected)
        );
        assert_eq!(decoder.insert_block(b"x", 20), Ok(1));
        assert_eq!(decoder.decompress_block(&distance_one, &mut dst, 21), Ok(3));
        assert_eq!(&dst, b"xxx");
    }

    #[test]
    fn empty_raw_insertions_restore_cached_history() {
        let distance_one = [0, 1, 0x54, 0, 2, 0, 4];
        for position in [2, 6] {
            let mut decoder = BlockDecoder::default();
            let mut dst = [0; 3];
            assert_eq!(decoder.insert_block(b"abcd", 0), Ok(4));
            assert_eq!(decoder.insert_block(b"", position), Ok(0));
            assert_eq!(decoder.insert_block(b"", 4), Ok(0));
            assert_eq!(decoder.decompress_block(&distance_one, &mut dst, 4), Ok(3));
            assert_eq!(&dst, b"ddd");
        }
    }

    #[test]
    fn writing_into_rewound_history_preserves_the_unwritten_suffix() {
        let mut decoder = BlockDecoder::default();
        let distance_four = [0, 1, 0x54, 0, 2, 0, 7];
        let mut dst = [0; 3];
        assert_eq!(decoder.insert_block(b"abcd", 0), Ok(4));
        assert_eq!(decoder.insert_block(b"", 1), Ok(0));
        assert_eq!(decoder.insert_block(b"x", 1), Ok(1));
        assert_eq!(decoder.insert_block(b"", 4), Ok(0));
        assert_eq!(decoder.decompress_block(&distance_four, &mut dst, 4), Ok(3));
        assert_eq!(&dst, b"axc");
    }

    #[test]
    fn standalone_dispatch_clears_cold_flag_and_commits_only_successful_output() {
        let decoders = BlockDecoders {
            decode_literals: |_, src, _, block_size_max, streaming| {
                assert!(matches!(streaming, StreamingOperation::NotStreaming));
                assert_eq!(block_size_max, MAX_BLOCK_SIZE);
                assert_eq!(src.first(), Some(&0));
                Ok(LiteralSection {
                    consumed: 1,
                    output_limit: None,
                })
            },
            decode_sequence_headers: |_, src| Ok((1, usize::from(src[0]))),
            decompress_sequences: |_, _, _, _, _| Err(CodecError::CorruptionDetected),
            decompress_sequences_long: |_, output, src, count, long_offsets| {
                assert!(!long_offsets);
                assert_eq!(count, 1);
                output.destination[..src.len()].copy_from_slice(src);
                Ok(src.len())
            },
        };
        let mut decoder = BlockDecoder::with_decoders(decoders);
        decoder.dictionary_is_cold = true;
        let mut dst = [0; 3];
        for (start, expected) in [(0, Ok(2)), (2, Err(CodecError::CorruptionDetected))] {
            assert_eq!(
                decoder.decompress_block(&[0, 1, 0xA, 0xB], &mut dst[start..], start),
                expected
            );
            assert_eq!(decoder.prefix, [0xA, 0xB]);
            assert_eq!(decoder.previous_destination_end, Some(2));
            assert!(!decoder.dictionary_is_cold);
        }
        assert_eq!(dst, [0xA, 0xB, 0]);
    }

    #[test]
    fn empty_success_rewinds_the_prefix_without_replacing_external_history() {
        let mut decoder = BlockDecoder::with_decoders(BlockDecoders {
            decode_literals: |_, _, _, _, _| {
                Ok(LiteralSection {
                    consumed: 1,
                    output_limit: None,
                })
            },
            decode_sequence_headers: |_, src| Ok((1, usize::from(src[0]))),
            decompress_sequences: |_, output, src, count, _| {
                if count == 0 {
                    output.destination.copy_from_slice(src);
                    return Ok(src.len());
                }
                let (external, prefix) = output.destination.split_at_mut(1);
                external.copy_from_slice(output.external);
                prefix.copy_from_slice(output.prefix);
                Ok(2)
            },
            decompress_sequences_long: |_, _, _, _, _| Err(CodecError::CorruptionDetected),
        });

        assert_eq!(decoder.decompress_block(&[0, 0, b'a'], &mut [0], 0), Ok(1));
        assert_eq!(
            decoder.decompress_block(&[0, 0, b'b', b'c'], &mut [0; 2], 10),
            Ok(2)
        );
        assert_eq!(decoder.decompress_block(&[0, 0], &mut [], 11), Ok(0));
        assert_eq!(
            decoder.decompress_block(&[0, 1], &mut [], 30),
            Err(CodecError::DestinationTooSmall)
        );
        let mut dst = [0; 2];
        assert_eq!(decoder.decompress_block(&[0, 1], &mut dst, 11), Ok(2));
        assert_eq!(&dst, b"ab");
    }
}
