//! Literal sections within compressed blocks.

use crate::huffman::{self, CompressionOptions, CompressionOutcome, Streams};
use crate::wire::SymbolEncoding;
use crate::{CodecError, RepeatTable, Result, Strategy};

use super::{min_gain, HuffmanEncodingTables};

fn raw_or_rle_header(size: usize, encoding: SymbolEncoding) -> Result<([u8; 4], usize)> {
    let (size_format, shift, header_len) = match size {
        0..=31 => (0, 3, 1),
        32..=4095 => (1, 4, 2),
        4096..=0xF_FFFF => (3, 4, 3),
        _ => return Err(CodecError::WrongSourceSize),
    };
    let header = encoding as u32 | (size_format << 2) | ((size as u32) << shift);
    Ok((header.to_le_bytes(), header_len))
}

pub(super) fn no_compress_literals(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    let (header, header_len) = raw_or_rle_header(src.len(), SymbolEncoding::Basic)?;
    let written = header_len + src.len();
    let (header_dst, literals_dst) = dst
        .get_mut(..written)
        .ok_or(CodecError::DestinationTooSmall)?
        .split_at_mut(header_len);
    header_dst.copy_from_slice(&header[..header_len]);
    literals_dst.copy_from_slice(src);
    Ok(written)
}

fn all_bytes_identical(src: &[u8]) -> bool {
    src.split_first()
        .is_some_and(|(first, rest)| rest.iter().all(|byte| byte == first))
}

/// `src` must contain one or more copies of a single byte.
pub(super) fn compress_rle_literals_block(dst: &mut [u8], src: &[u8]) -> Result<usize> {
    if dst.len() < 4 {
        return Err(CodecError::DestinationTooSmall);
    }
    let &symbol = src.first().ok_or(CodecError::WrongSourceSize)?;
    debug_assert!(all_bytes_identical(src));

    let (header, header_len) = raw_or_rle_header(src.len(), SymbolEncoding::Rle)?;
    dst[..header_len].copy_from_slice(&header[..header_len]);
    dst[header_len] = symbol;
    Ok(header_len + 1)
}

fn min_literals_to_compress(strategy: Strategy, valid_repeat: bool) -> usize {
    if valid_repeat {
        6
    } else {
        8 << (Strategy::BtUltra2 as u8 - strategy as u8).min(3)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compress_literals_or_skip_raw(
    dst: &mut [u8],
    src: &[u8],
    previous: &HuffmanEncodingTables,
    next: &mut HuffmanEncodingTables,
    strategy: Strategy,
    disable_literal_compression: bool,
    suspect_incompressible: bool,
    skip_raw_copy: bool,
) -> Result<Option<usize>> {
    next.clone_from(previous);
    let valid_repeat = matches!(&previous.table, RepeatTable::Valid(_));
    if disable_literal_compression || src.len() < min_literals_to_compress(strategy, valid_repeat) {
        return if skip_raw_copy {
            Ok(None)
        } else {
            no_compress_literals(dst, src).map(Some)
        };
    }

    let streams = if src.len() < 256 || (valid_repeat && src.len() < 1024) {
        Streams::One
    } else {
        Streams::Four
    };
    let (size_format, size_bits, header_len) = match src.len() {
        0..=1023 => (u8::from(streams == Streams::Four), 10, 3),
        1024..=16383 => (2, 14, 4),
        _ => (3, 18, 5),
    };
    let payload = dst
        .get_mut(header_len..)
        .filter(|payload| !payload.is_empty())
        .ok_or(CodecError::DestinationTooSmall)?;
    let repeat = match &previous.table {
        RepeatTable::None => RepeatTable::None,
        RepeatTable::Check(table) => RepeatTable::Check(table),
        RepeatTable::Valid(table) => RepeatTable::Valid(table),
    };
    let options = CompressionOptions {
        optimal_depth: strategy >= Strategy::BtUltra,
        prefer_repeat: strategy < Strategy::Lazy && src.len() <= 1024,
        suspect_incompressible,
        ..CompressionOptions::default()
    };
    let (size, new_table) = match huffman::compress(src, payload, streams, repeat, options) {
        // A failed Huffman trial also falls back to a raw section.
        Ok(CompressionOutcome::NotCompressed) | Err(_) => {
            return if skip_raw_copy {
                Ok(None)
            } else {
                no_compress_literals(dst, src).map(Some)
            };
        }
        Ok(CompressionOutcome::Rle(_)) => (1, None),
        Ok(CompressionOutcome::Reused { written }) => (written, None),
        Ok(CompressionOutcome::NewTable { written, table }) => (written, Some(table)),
    };

    if size >= src.len() - min_gain(src.len(), strategy) {
        return if skip_raw_copy {
            Ok(None)
        } else {
            no_compress_literals(dst, src).map(Some)
        };
    }
    // A reused tree can fit fewer than eight nonidentical literals in one byte.
    if size == 1 && (src.len() >= 8 || all_bytes_identical(src)) {
        return compress_rle_literals_block(dst, src).map(Some);
    }

    let encoding = if let Some(table) = new_table {
        next.table = RepeatTable::Check(table);
        SymbolEncoding::Compressed
    } else {
        SymbolEncoding::Repeat
    };
    let header = encoding as u64
        | (u64::from(size_format) << 2)
        | ((src.len() as u64) << 4)
        | ((size as u64) << (4 + size_bits));
    dst[..header_len].copy_from_slice(&header.to_le_bytes()[..header_len]);
    Ok(Some(header_len + size))
}

#[cfg(test)]
pub(super) fn compress_literals(
    dst: &mut [u8],
    src: &[u8],
    previous: &HuffmanEncodingTables,
    next: &mut HuffmanEncodingTables,
    strategy: Strategy,
    disable_literal_compression: bool,
    suspect_incompressible: bool,
) -> Result<usize> {
    Ok(compress_literals_or_skip_raw(
        dst,
        src,
        previous,
        next,
        strategy,
        disable_literal_compression,
        suspect_incompressible,
        false,
    )?
    .expect("raw fallback always returns Some when skip_raw_copy is false"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_and_rle_literal_headers_change_width_at_the_wire_boundaries() {
        for (size, raw_header) in [
            (31, &[0xf8][..]),
            (32, &[0x04, 0x02]),
            (4095, &[0xf4, 0xff]),
            (4096, &[0x0c, 0x00, 0x01]),
        ] {
            let src = vec![b'x'; size];
            let mut raw = vec![0; raw_header.len() + size];
            assert_eq!(no_compress_literals(&mut raw, &src), Ok(raw.len()));
            assert_eq!(&raw[..raw_header.len()], raw_header);
            assert_eq!(&raw[raw_header.len()..], src);

            let mut rle = [0; 4];
            let written = compress_rle_literals_block(&mut rle, &src).unwrap();
            assert_eq!(written, raw_header.len() + 1);
            assert_eq!(rle[0], raw_header[0] | 1);
            assert_eq!(&rle[1..raw_header.len()], &raw_header[1..]);
            assert_eq!(rle[written - 1], b'x');
        }
    }

    #[test]
    fn literal_writers_reject_short_destinations_and_empty_rle_input() {
        let mut dst = [0xcc; 4];
        assert_eq!(
            no_compress_literals(&mut dst, b"abcd"),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            compress_rle_literals_block(&mut dst[..3], b"xxxx"),
            Err(CodecError::DestinationTooSmall)
        );
        assert_eq!(
            compress_rle_literals_block(&mut dst, b""),
            Err(CodecError::WrongSourceSize)
        );
        assert_eq!(dst, [0xcc; 4]);
    }

    #[test]
    fn literal_compression_can_choose_rle_or_be_explicitly_disabled() {
        let src = [b'z'; 128];
        let previous = HuffmanEncodingTables {
            table: RepeatTable::None,
        };
        let mut next = previous.clone();
        let mut dst = [0; 130];
        for (disabled, encoding, written) in [
            (true, SymbolEncoding::Basic, 130),
            (false, SymbolEncoding::Rle, 3),
        ] {
            assert_eq!(
                compress_literals(
                    &mut dst,
                    &src,
                    &previous,
                    &mut next,
                    Strategy::Fast,
                    disabled,
                    false,
                ),
                Ok(written)
            );
            assert_eq!(dst[0] & 3, encoding as u8);
            assert!(matches!(next.table, RepeatTable::None));
        }
    }

    #[test]
    fn huffman_literal_sections_round_trip_with_one_and_four_streams() {
        for (size, size_format) in [(240, 0), (4096, 2)] {
            let src = b"aaaaaaaabbbccd"
                .iter()
                .copied()
                .cycle()
                .take(size)
                .collect::<Vec<_>>();
            let previous = HuffmanEncodingTables {
                table: RepeatTable::None,
            };
            let mut next = previous.clone();
            let mut section = vec![0; size + 8];
            let written = compress_literals(
                &mut section,
                &src,
                &previous,
                &mut next,
                Strategy::Fast,
                false,
                false,
            )
            .unwrap();
            assert_eq!(
                section[0] & 0x0f,
                (size_format << 2) | SymbolEncoding::Compressed as u8
            );
            assert!(written < size);
            assert!(matches!(next.table, RepeatTable::Check(_)));

            let mut frame = crate::wire::FRAME_MAGIC.to_le_bytes().to_vec();
            if size < 256 {
                frame.extend_from_slice(&[0x20, size as u8]);
            } else {
                frame.push(0x60);
                frame.extend_from_slice(&((size - 256) as u16).to_le_bytes());
            }
            // Final compressed block; a zero sequence count follows the literals.
            let block_header = (((written + 1) as u32) << 3) | 5;
            frame.extend_from_slice(&block_header.to_le_bytes()[..3]);
            frame.extend_from_slice(&section[..written]);
            frame.push(0);
            let mut decoded = vec![0; size];
            assert_eq!(crate::decompress(&frame, &mut decoded), Ok(size));
            assert_eq!(decoded, src);
        }
    }
}
