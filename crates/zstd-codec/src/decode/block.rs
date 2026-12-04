use zstd_core::{bitstream::ReverseBitReader, fse};

use super::FrameState;
use crate::wire::{SequenceAlphabet, MAX_BLOCK_SIZE, REPEAT_OFFSET_COUNT};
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
}

type SequenceDecoder = fn(&mut FrameState, BlockOutput<'_>, &[u8], usize, bool) -> Result<usize>;

// Keep dispatch independent of the literal, sequence-header, and sequence-loop implementations.
#[derive(Debug)]
pub(super) struct BlockDecoders {
    pub(super) decode_literals:
        fn(&mut FrameState, &[u8], usize, usize, StreamingOperation) -> Result<usize>,
    pub(super) decode_sequence_headers: fn(&mut FrameState, &[u8]) -> Result<(usize, usize)>,
    pub(super) decompress_sequences: SequenceDecoder,
    pub(super) decompress_sequences_long: SequenceDecoder,
}

fn total_history_size(output: &BlockOutput<'_>, block_size_max: usize) -> usize {
    output
        .external
        .len()
        .saturating_add(output.prefix.len())
        .saturating_add(output.destination.len().min(block_size_max))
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
    output: BlockOutput<'_>,
    block_size_max: usize,
    streaming: StreamingOperation,
    dictionary_is_cold: &mut bool,
) -> Result<usize> {
    if src.len() > block_size_max {
        return Err(CodecError::WrongSourceSize);
    }

    let literal_size = (decoders.decode_literals)(
        frame,
        src,
        output.destination.len(),
        block_size_max,
        streaming,
    )?;
    let sequences = src
        .get(literal_size..)
        .ok_or(CodecError::CorruptionDetected)?;
    let (header_size, sequence_count) = (decoders.decode_sequence_headers)(frame, sequences)?;
    let payload = sequences
        .get(header_size..)
        .ok_or(CodecError::CorruptionDetected)?;
    if output.destination.is_empty() && sequence_count != 0 {
        return Err(CodecError::DestinationTooSmall);
    }

    let history_size = total_history_size(&output, block_size_max);
    let mut long_offsets = history_size > max_short_offset();
    let mut use_prefetch = *dictionary_is_cold;
    if long_offsets || (!use_prefetch && history_size > (1 << 24) && sequence_count > ADVANCED_SEQS)
    {
        let table = frame
            .entropy
            .sequences
            .as_ref()
            .map(|tables| &tables.offset);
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
    decode(frame, output, payload, sequence_count, long_offsets)
}

/// Stateful decoder for modern compressed blocks without frame headers.
#[derive(Debug)]
pub struct BlockDecoder {
    frame: FrameState,
    decoders: BlockDecoders,
    prefix: Vec<u8>,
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
    /// does not switch history segments, but still records `start` on success.
    pub fn decompress_block(&mut self, src: &[u8], dst: &mut [u8], start: usize) -> Result<usize> {
        self.decompress_block_deprecated(src, dst, start)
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
        if !dst.is_empty() && self.previous_destination_end != Some(start) {
            self.external.clear();
            std::mem::swap(&mut self.external, &mut self.prefix);
            self.previous_destination_end = Some(start);
        }

        let written = decompress_block_internal(
            &mut self.frame,
            &self.decoders,
            src,
            BlockOutput {
                external: &self.external,
                prefix: &self.prefix,
                destination: dst,
            },
            MAX_BLOCK_SIZE,
            StreamingOperation::NotStreaming,
            &mut self.dictionary_is_cold,
        )?;
        let decoded = dst.get(..written).ok_or(CodecError::DestinationTooSmall)?;
        self.prefix.try_reserve(written)?;
        self.prefix.extend_from_slice(decoded);
        self.previous_destination_end = Some(start + written);
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offset_info_scales_table_cells_and_ignores_an_absent_table_for_no_sequences() {
        assert_eq!(get_offset_info(None, 0), Ok(OffsetInfo::default()));
        assert_eq!(get_offset_info(None, 1), Err(CodecError::CorruptionDetected));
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
        };
        assert_eq!(total_history_size(&output, 8), 19);
        assert_eq!(total_history_size(&output, 32), 27);
    }

    #[test]
    fn standalone_dispatch_clears_cold_flag_and_commits_only_successful_output() {
        let decoders = BlockDecoders {
            decode_literals: |_, src, _, block_size_max, streaming| {
                assert!(matches!(streaming, StreamingOperation::NotStreaming));
                assert_eq!(block_size_max, MAX_BLOCK_SIZE);
                assert_eq!(src.first(), Some(&0));
                Ok(1)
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
    fn empty_success_moves_the_cursor_without_replacing_either_history_segment() {
        let mut decoder = BlockDecoder::with_decoders(BlockDecoders {
            decode_literals: |_, _, _, _, _| Ok(1),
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
        assert_eq!(decoder.decompress_block(&[0, 0, b'b'], &mut [0], 10), Ok(1));
        assert_eq!(decoder.decompress_block(&[0, 0], &mut [], 20), Ok(0));
        assert_eq!(
            decoder.decompress_block(&[0, 1], &mut [], 30),
            Err(CodecError::DestinationTooSmall)
        );
        let mut dst = [0; 2];
        assert_eq!(decoder.decompress_block(&[0, 1], &mut dst, 20), Ok(2));
        assert_eq!(&dst, b"ab");
    }
}
