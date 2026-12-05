//! Target-size partitioning and entropy reuse across compressed blocks.

use std::ops::Range;

use zstd_core::bytes::ByteWriter;
use zstd_core::huffman::Streams;
use zstd_core::wire::{
    BlockType, SequenceAlphabet, SymbolEncoding, BLOCK_HEADER_SIZE, LONG_SEQUENCE_COUNT_BASE,
    MIN_MATCH,
};
use zstd_core::{histogram, CodecError, CompressionParameters, RepeatTable, Result};

use super::{
    build_block_entropy_stats,
    estimate_block_size_symbol_type as estimate_sub_block_size_symbol_type, literals,
    no_compress_block, sequences, update_rep, BlockEntropyMetadata, CompressedBlockState,
    CompressionEntropyTables, ContextParameters, FseEncodingTable, FseEncodingTables, FseMetadata,
    HuffmanEncodingTables, HuffmanMetadata, SequenceDef, SequenceStore,
};

fn compress_sub_block_literal(
    dst: &mut [u8],
    src: &[u8],
    tables: &HuffmanEncodingTables,
    metadata: &HuffmanMetadata,
    write_entropy: bool,
) -> Result<Option<(usize, bool)>> {
    let raw = |dst| literals::no_compress_literals(dst, src).map(|size| Some((size, false)));
    if src.is_empty() || metadata.mode == SymbolEncoding::Basic {
        return raw(dst);
    }
    if metadata.mode == SymbolEncoding::Rle {
        return literals::compress_rle_literals_block(dst, src).map(|size| Some((size, false)));
    }

    // Reserve room in the size fields for expansion when transmitting the tree.
    let margin = if write_entropy { 200 } else { 0 };
    let (format, size_bits, header_len, streams) = if src.len() < 1024 - margin {
        (0u64, 10, 3, Streams::One)
    } else if src.len() < 16 * 1024 - margin {
        (2, 14, 4, Streams::Four)
    } else {
        (3, 18, 5, Streams::Four)
    };
    let mode = if write_entropy {
        metadata.mode
    } else {
        SymbolEncoding::Repeat
    };
    let description_len = if mode == SymbolEncoding::Compressed {
        metadata.description_len
    } else {
        0
    };
    let Some(payload) = dst.get_mut(header_len..) else {
        return Ok(None);
    };
    let Some((description, stream_dst)) = payload.split_at_mut_checked(description_len) else {
        return Ok(None);
    };
    description.copy_from_slice(&metadata.description[..description_len]);
    let table = match &tables.table {
        RepeatTable::Check(table) | RepeatTable::Valid(table) => table,
        RepeatTable::None => return Err(CodecError::MissingInitialization),
    };
    let stream_size = match table.encode_payload(streams, src, stream_dst) {
        Ok(Some(size)) if size > 0 => size,
        Ok(_) | Err(CodecError::MaxSymbolValueTooSmall) => return Ok(None),
        Err(error) => return Err(error),
    };
    let size = description_len + stream_size;
    if (!write_entropy && size >= src.len())
        || header_len < 3 + usize::from(size >= 1024) + usize::from(size >= 16 * 1024)
    {
        return raw(dst);
    }

    let header = mode as u64
        | (format << 2)
        | ((src.len() as u64) << 4)
        | ((size as u64) << (4 + size_bits));
    dst[..header_len].copy_from_slice(&header.to_le_bytes()[..header_len]);
    Ok(Some((header_len + size, true)))
}

fn seq_decompressed_size(
    store: &SequenceStore,
    sequences: Range<usize>,
    literal_size: usize,
    last_sub_block: bool,
) -> Result<usize> {
    let mut literals = 0;
    let mut matches = 0;
    for index in sequences {
        let length = store
            .sequence_length(index)
            .ok_or(CodecError::WrongSourceSize)?;
        literals += length.literal_length as usize;
        matches += length.match_length as usize;
    }
    if literals > literal_size || (!last_sub_block && literals != literal_size) {
        return Err(CodecError::WrongSourceSize);
    }
    Ok(matches + literal_size)
}

fn compress_sub_block_sequences(
    dst: &mut [u8],
    store: &SequenceStore,
    range: Range<usize>,
    tables: &FseEncodingTables,
    metadata: &FseMetadata,
    write_entropy: bool,
) -> Result<Option<(usize, bool)>> {
    if dst.len() < 4 {
        return Err(CodecError::DestinationTooSmall);
    }
    let count = range.len();
    let mode_pos = if count < 128 {
        dst[0] = count as u8;
        1
    } else if count < LONG_SEQUENCE_COUNT_BASE {
        dst[0] = ((count >> 8) as u8) + 0x80;
        dst[1] = count as u8;
        2
    } else {
        let extra = u16::try_from(count - LONG_SEQUENCE_COUNT_BASE)
            .map_err(|_| CodecError::WrongSourceSize)?;
        dst[0] = 0xff;
        dst[1..3].copy_from_slice(&extra.to_le_bytes());
        3
    };
    if count == 0 {
        return Ok(Some((mode_pos, false)));
    }

    let mut bitstream_pos = mode_pos + 1;
    if write_entropy {
        dst[mode_pos] = ((metadata.literal_length_mode as u8) << 6)
            | ((metadata.offset_mode as u8) << 4)
            | ((metadata.match_length_mode as u8) << 2);
        let end = bitstream_pos + metadata.descriptions_len;
        dst.get_mut(bitstream_pos..end)
            .ok_or(CodecError::DestinationTooSmall)?
            .copy_from_slice(&metadata.descriptions[..metadata.descriptions_len]);
        bitstream_pos = end;
    } else {
        dst[mode_pos] = 0xfc; // Repeat mode for all three alphabets.
    }

    fn encoding_table(table: &FseEncodingTable) -> Result<&zstd_core::fse::EncodeTable> {
        match table {
            FseEncodingTable::CurrentOnly(table)
            | FseEncodingTable::Check(table)
            | FseEncodingTable::Valid(table) => Ok(table),
            FseEncodingTable::Empty => Err(CodecError::MissingInitialization),
        }
    }

    let stream_size = sequences::encode_sequences(
        &mut dst[bitstream_pos..],
        &store.sequences[range.clone()],
        (
            encoding_table(&tables.literal_length)?,
            &store.literal_length_codes[range.clone()],
        ),
        (
            encoding_table(&tables.offset)?,
            &store.offset_codes[range.clone()],
        ),
        (
            encoding_table(&tables.match_length)?,
            &store.match_length_codes[range],
        ),
    )?;
    let size = bitstream_pos + stream_size;
    // Older decoders need four bytes from the final NCount and from the mode byte.
    if (write_entropy
        && metadata.last_count_size != 0
        && metadata.last_count_size + stream_size < 4)
        || size - mode_pos < 4
    {
        return Ok(None);
    }
    Ok(Some((size, true)))
}

#[derive(Clone, Copy)]
struct EntropySections {
    literal: bool,
    sequence: bool,
}

fn compress_sub_block(
    dst: &mut [u8],
    store: &SequenceStore,
    sequences: Range<usize>,
    literals: &[u8],
    (tables, metadata): (&CompressionEntropyTables, &BlockEntropyMetadata),
    write_entropy: EntropySections,
    last: bool,
) -> Result<Option<(usize, EntropySections)>> {
    let (header, payload) = dst
        .split_at_mut_checked(BLOCK_HEADER_SIZE)
        .ok_or(CodecError::DestinationTooSmall)?;
    let Some((literal_size, literal)) = compress_sub_block_literal(
        payload,
        literals,
        &tables.huffman,
        &metadata.huffman,
        write_entropy.literal,
    )?
    else {
        return Ok(None);
    };
    let Some((sequence_size, sequence)) = compress_sub_block_sequences(
        &mut payload[literal_size..],
        store,
        sequences,
        &tables.fse,
        &metadata.fse,
        write_entropy.sequence,
    )?
    else {
        return Ok(None);
    };

    let size = literal_size + sequence_size;
    let header_value =
        ((size as u32) << 3) | ((BlockType::Compressed as u32) << 1) | u32::from(last);
    ByteWriter::new(header).write_le_u24(header_value)?;
    Ok(Some((
        BLOCK_HEADER_SIZE + size,
        EntropySections { literal, sequence },
    )))
}

fn estimate_sub_block_size_literal(
    literals: &[u8],
    tables: &HuffmanEncodingTables,
    metadata: &HuffmanMetadata,
    write_entropy: bool,
) -> Result<usize> {
    match metadata.mode {
        SymbolEncoding::Basic => Ok(literals.len()),
        SymbolEncoding::Rle => Ok(1),
        SymbolEncoding::Compressed | SymbolEncoding::Repeat => {
            let Ok(hist) = histogram::count(literals, u8::MAX) else {
                return Ok(literals.len());
            };
            let table = match &tables.table {
                RepeatTable::Check(table) | RepeatTable::Valid(table) => table,
                RepeatTable::None => return Err(CodecError::MissingInitialization),
            };
            let size = table
                .estimate_size(&hist.counts)?
                .ok_or(CodecError::Generic)?;
            let description = if write_entropy {
                metadata.description_len
            } else {
                0
            };
            Ok(3 + size + description)
        }
    }
}

fn estimate_sub_block_size_sequences(
    store: &SequenceStore,
    tables: &FseEncodingTables,
    metadata: &FseMetadata,
    write_entropy: bool,
) -> Result<usize> {
    let mut size = 3; // Fixed estimate, independent of the actual count header.
    if store.sequences.is_empty() {
        return Ok(size);
    }
    for (mode, codes, alphabet, table) in [
        (
            metadata.offset_mode,
            &store.offset_codes,
            SequenceAlphabet::Offset,
            &tables.offset,
        ),
        (
            metadata.literal_length_mode,
            &store.literal_length_codes,
            SequenceAlphabet::LiteralLength,
            &tables.literal_length,
        ),
        (
            metadata.match_length_mode,
            &store.match_length_codes,
            SequenceAlphabet::MatchLength,
            &tables.match_length,
        ),
    ] {
        size += estimate_sub_block_size_symbol_type(mode, codes, alphabet, table)?;
    }
    if write_entropy {
        size += metadata.descriptions_len;
    }
    Ok(size)
}

struct EstimatedBlockSize {
    literals: usize,
    block: usize,
}

fn estimate_sub_block_size(
    store: &SequenceStore,
    tables: &CompressionEntropyTables,
    metadata: &BlockEntropyMetadata,
    write_entropy: EntropySections,
) -> Result<EstimatedBlockSize> {
    let literals = estimate_sub_block_size_literal(
        &store.literals,
        &tables.huffman,
        &metadata.huffman,
        write_entropy.literal,
    )?;
    let sequences = estimate_sub_block_size_sequences(
        store,
        &tables.fse,
        &metadata.fse,
        write_entropy.sequence,
    )?;
    Ok(EstimatedBlockSize {
        literals,
        block: literals + sequences + BLOCK_HEADER_SIZE,
    })
}

fn need_sequence_entropy_tables(metadata: &FseMetadata) -> bool {
    [
        metadata.literal_length_mode,
        metadata.offset_mode,
        metadata.match_length_mode,
    ]
    .into_iter()
    .any(|mode| matches!(mode, SymbolEncoding::Compressed | SymbolEncoding::Rle))
}

fn count_literals(store: &SequenceStore, sequences: Range<usize>) -> Result<usize> {
    sequences
        .map(|index| {
            store
                .sequence_length(index)
                .map(|length| length.literal_length as usize)
                .ok_or(CodecError::WrongSourceSize)
        })
        .sum()
}

const BYTE_SCALE: usize = 256;

fn size_block_sequences(
    sequences: &[SequenceDef],
    target_budget: usize,
    average_literal_cost: usize,
    average_sequence_cost: usize,
    first_sub_block: bool,
) -> usize {
    debug_assert!(!sequences.is_empty());
    let mut budget = usize::from(first_sub_block) * 120 * BYTE_SCALE;
    let mut input_size = 0;
    for (index, seq) in sequences.iter().enumerate() {
        let literals = usize::from(seq.literal_length);
        budget += literals * average_literal_cost + average_sequence_cost;
        if index == 0 && budget > target_budget {
            return 1;
        }
        // The estimate uses the stored 16-bit lengths; actual sizes restore long lengths.
        input_size += literals + usize::from(seq.match_length_base) + MIN_MATCH as usize;
        if index != 0 && budget > target_budget && budget < input_size * BYTE_SCALE {
            return index;
        }
    }
    sequences.len()
}

#[allow(
    clippy::manual_checked_ops,
    reason = "Empty sequence blocks have a separate estimation path"
)]
fn compress_sub_block_multi(
    dst: &mut [u8],
    src: &[u8],
    store: &SequenceStore,
    (previous, next): (&CompressedBlockState, &mut CompressedBlockState),
    metadata: &BlockEntropyMetadata,
    target_size: usize,
    last: bool,
) -> Result<Option<usize>> {
    let mut write_entropy = EntropySections {
        literal: metadata.huffman.mode == SymbolEncoding::Compressed,
        sequence: true,
    };
    let count = store.sequences.len();
    let (sub_blocks, average_budget, literal_cost, sequence_cost) = if count != 0 {
        let size = estimate_sub_block_size(store, &next.entropy, metadata, write_entropy)?;
        if size.block > src.len() {
            return Ok(None);
        }
        let literal_cost = (size.literals * BYTE_SCALE)
            .checked_div(store.literals.len())
            .unwrap_or(BYTE_SCALE);
        let sequence_cost = (size.block - size.literals) * BYTE_SCALE / count;
        let sub_blocks = ((size.block + target_size / 2) / target_size).max(1);
        (
            sub_blocks,
            size.block * BYTE_SCALE / sub_blocks,
            literal_cost,
            sequence_cost,
        )
    } else {
        (1, 0, 0, 0)
    };

    let mut source_pos = 0;
    let mut literal_pos = 0;
    let mut sequence_pos = 0;
    let mut written = 0;
    for block in 0..sub_blocks {
        let end = if block + 1 == sub_blocks {
            count
        } else {
            sequence_pos
                + size_block_sequences(
                    &store.sequences[sequence_pos..],
                    average_budget,
                    literal_cost,
                    sequence_cost,
                    block == 0,
                )
        };
        let is_final = end == count;
        let range = sequence_pos..end;
        let literal_end = if is_final {
            store.literals.len()
        } else {
            literal_pos + count_literals(store, range.clone())?
        };
        let literals = store
            .literals
            .get(literal_pos..literal_end)
            .ok_or(CodecError::WrongSourceSize)?;
        let regenerated_size =
            seq_decompressed_size(store, range.clone(), literals.len(), is_final)?;
        let source_left = src.len() - source_pos;
        if regenerated_size > source_left || (is_final && regenerated_size != source_left) {
            return Err(CodecError::WrongSourceSize);
        }
        if let Some((size, entropy_written)) = compress_sub_block(
            &mut dst[written..],
            store,
            range,
            literals,
            (&next.entropy, metadata),
            write_entropy,
            is_final && last,
        )? {
            if size < regenerated_size {
                source_pos += regenerated_size;
                literal_pos = literal_end;
                sequence_pos = end;
                written += size;
                write_entropy.literal &= !entropy_written.literal;
                write_entropy.sequence &= !entropy_written.sequence;
            }
        }
        if is_final {
            break;
        }
    }

    if write_entropy.literal {
        next.entropy.huffman.clone_from(&previous.entropy.huffman);
    }
    if write_entropy.sequence && need_sequence_entropy_tables(&metadata.fse) {
        return Ok(None);
    }
    if source_pos < src.len() {
        written += no_compress_block(&mut dst[written..], &src[source_pos..], last)?;
        if sequence_pos < count {
            // Sequences left in the raw tail never reach the decoder's repeat history.
            let mut repeats = previous.repeat_offsets;
            for index in 0..sequence_pos {
                let length = store
                    .sequence_length(index)
                    .ok_or(CodecError::WrongSourceSize)?;
                update_rep(
                    &mut repeats,
                    store.sequences[index].offset_base,
                    length.literal_length == 0,
                );
            }
            next.repeat_offsets = repeats;
        }
    }
    Ok((written != 0).then_some(written))
}

/// Writes complete blocks, or declines the superblock so the caller can emit raw data.
/// The caller commits the candidate state only if it accepts the output.
pub(super) fn compress_super_block(
    dst: &mut [u8],
    src: &[u8],
    store: &mut SequenceStore,
    (previous, next): (&CompressedBlockState, &mut CompressedBlockState),
    params: &ContextParameters,
    last: bool,
    workspace: &mut [u32],
) -> Result<Option<usize>> {
    let metadata = build_block_entropy_stats(
        store,
        &previous.entropy,
        &mut next.entropy,
        params,
        workspace,
    )?;
    let target_size = params
        .options
        .target_compressed_block_size
        .unwrap_or_default()
        .max(*CompressionParameters::TARGET_COMPRESSED_BLOCK_SIZE_RANGE.start());
    compress_sub_block_multi(
        dst,
        src,
        store,
        (previous, next),
        &metadata,
        target_size,
        last,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{offset_to_offbase, store_last_literals};

    fn assert_frame_decodes(blocks: &[u8], expected: &[u8]) -> Result<()> {
        let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd];
        if expected.len() < 256 {
            frame.extend([0, 0]);
        } else {
            frame.push(0x60);
            frame.extend(u16::try_from(expected.len() - 256).unwrap().to_le_bytes());
        }
        frame.extend_from_slice(blocks);
        let mut output = vec![0; expected.len()];
        assert_eq!(
            crate::decode::decompress(&frame, &mut output)?,
            expected.len()
        );
        assert_eq!(output, expected);
        Ok(())
    }

    fn entropy_for(
        store: &mut SequenceStore,
    ) -> Result<(CompressionEntropyTables, BlockEntropyMetadata)> {
        let previous = CompressionEntropyTables::default();
        let mut tables = previous.clone();
        let params =
            ContextParameters::from_compression(CompressionParameters::for_level(3, None, 0));
        let metadata = build_block_entropy_stats(store, &previous, &mut tables, &params, &mut [])?;
        Ok((tables, metadata))
    }

    #[test]
    fn literal_sections_decode_with_a_new_tree_and_then_reuse_it() -> Result<()> {
        let input = [0, 0, 0, 1].repeat(48);
        let mut store = SequenceStore {
            literals: input.clone(),
            ..SequenceStore::default()
        };
        let (tables, metadata) = entropy_for(&mut store)?;
        assert_eq!(metadata.huffman.mode, SymbolEncoding::Compressed);
        let write = EntropySections {
            literal: true,
            sequence: true,
        };
        let reuse = EntropySections {
            literal: false,
            sequence: true,
        };
        let mut dst = [0; 512];
        assert_eq!(
            compress_sub_block_literal(
                &mut dst[..2],
                &input,
                &tables.huffman,
                &metadata.huffman,
                true
            )?,
            None
        );
        let (first, written) = compress_sub_block(
            &mut dst,
            &store,
            0..0,
            &input,
            (&tables, &metadata),
            write,
            false,
        )?
        .expect("new tree block");
        assert!(written.literal && !written.sequence);
        let (second, written) = compress_sub_block(
            &mut dst[first..],
            &store,
            0..0,
            &input,
            (&tables, &metadata),
            reuse,
            true,
        )?
        .expect("repeat tree block");
        assert!(written.literal && !written.sequence);
        assert_eq!(dst[BLOCK_HEADER_SIZE] & 3, SymbolEncoding::Compressed as u8);
        assert_eq!(
            dst[first + BLOCK_HEADER_SIZE] & 3,
            SymbolEncoding::Repeat as u8
        );
        assert_eq!(first - second, metadata.huffman.description_len);
        let with_tree = estimate_sub_block_size(&store, &tables, &metadata, write)?;
        let without_tree = estimate_sub_block_size(&store, &tables, &metadata, reuse)?;
        assert_eq!(
            with_tree.literals - without_tree.literals,
            metadata.huffman.description_len
        );
        assert_eq!(with_tree.block - with_tree.literals, 3 + BLOCK_HEADER_SIZE);
        assert_frame_decodes(&dst[..first + second], &input.repeat(2))
    }

    #[test]
    fn raw_and_rle_literal_sections_decode_without_entropy_tables() -> Result<()> {
        for (input, mode) in [
            (b"abc".to_vec(), SymbolEncoding::Basic),
            (vec![b'x'; 64], SymbolEncoding::Rle),
        ] {
            let mut store = SequenceStore {
                literals: input,
                ..SequenceStore::default()
            };
            let (tables, metadata) = entropy_for(&mut store)?;
            let write = EntropySections {
                literal: true,
                sequence: true,
            };
            let mut dst = [0; 80];
            assert!(matches!(
                compress_sub_block(
                    &mut dst[..2],
                    &store,
                    0..0,
                    &store.literals,
                    (&tables, &metadata),
                    write,
                    true
                ),
                Err(CodecError::DestinationTooSmall)
            ));
            let (size, written) = compress_sub_block(
                &mut dst,
                &store,
                0..0,
                &store.literals,
                (&tables, &metadata),
                write,
                true,
            )?
            .expect("literal-only block");
            assert!(!written.literal && !written.sequence);
            assert_eq!(dst[BLOCK_HEADER_SIZE] & 3, mode as u8);
            assert_eq!(dst[size - 1], 0);
            let estimate = estimate_sub_block_size(&store, &tables, &metadata, write)?;
            assert_eq!(
                estimate.literals,
                if mode == SymbolEncoding::Basic {
                    store.literals.len()
                } else {
                    1
                }
            );
            assert_frame_decodes(&dst[..size], &store.literals)?;
        }
        Ok(())
    }

    #[test]
    fn sequence_sections_round_trip_across_the_two_byte_count_boundary() -> Result<()> {
        for (count, count_header) in [(127, &[127][..]), (128, &[0x80, 0x80][..])] {
            let mut store = SequenceStore {
                max_sequences: count,
                max_literals: 2,
                ..SequenceStore::default()
            };
            store.store_seq(b"x", offset_to_offbase(1), 16)?;
            for _ in 1..count {
                store.store_seq(b"", offset_to_offbase(1), 16)?;
            }
            store_last_literals(&mut store, b"z")?;
            let (tables, metadata) = entropy_for(&mut store)?;
            let size = seq_decompressed_size(&store, 0..count, 2, true)?;
            assert_eq!(size, 16 * count + 2);
            let mut expected = vec![b'x'; size];
            *expected.last_mut().unwrap() = b'z';
            let write = EntropySections {
                literal: true,
                sequence: true,
            };
            let mut dst = vec![0; size];
            assert_eq!(
                compress_sub_block_sequences(
                    &mut dst[..3],
                    &store,
                    0..count,
                    &tables.fse,
                    &metadata.fse,
                    true
                ),
                Err(CodecError::DestinationTooSmall)
            );
            let (written, sections) = compress_sub_block(
                &mut dst,
                &store,
                0..count,
                &store.literals,
                (&tables, &metadata),
                write,
                true,
            )?
            .expect("sequence block");
            assert!(!sections.literal && sections.sequence);
            assert_eq!(&dst[6..6 + count_header.len()], count_header);
            assert_frame_decodes(&dst[..written], &expected)?;
            let with_tables =
                estimate_sub_block_size_sequences(&store, &tables.fse, &metadata.fse, true)?;
            let without_tables =
                estimate_sub_block_size_sequences(&store, &tables.fse, &metadata.fse, false)?;
            assert_eq!(with_tables - without_tables, metadata.fse.descriptions_len);
        }
        let codes = [2; 8];
        assert_eq!(
            estimate_sub_block_size_symbol_type(
                SymbolEncoding::Rle,
                &codes,
                SequenceAlphabet::Offset,
                &FseEncodingTable::Empty
            )?,
            2
        );
        assert_eq!(
            estimate_sub_block_size_symbol_type(
                SymbolEncoding::Repeat,
                &codes,
                SequenceAlphabet::Offset,
                &FseEncodingTable::Empty
            )?,
            80
        );
        Ok(())
    }

    #[test]
    fn decompressed_size_restores_long_lengths_and_rejects_mismatched_literals() -> Result<()> {
        let mut store = SequenceStore {
            max_sequences: 1,
            ..SequenceStore::default()
        };
        store.store_seq_only(65_536, offset_to_offbase(1), 4)?;
        assert_eq!(
            seq_decompressed_size(&store, 0..1, 65_536, false),
            Ok(65_540)
        );
        assert_eq!(
            seq_decompressed_size(&store, 0..1, 65_538, true),
            Ok(65_542)
        );
        for (range, literals, last) in [
            (0..1, 65_538, false),
            (0..1, 65_535, true),
            (0..2, 65_536, true),
        ] {
            assert_eq!(
                seq_decompressed_size(&store, range, literals, last),
                Err(CodecError::WrongSourceSize)
            );
        }
        Ok(())
    }
}
