//! Pure-Rust, `no_std`, safe LZ4 block compression with automatic raw fallback.

use alloc::{vec, vec::Vec};

use crate::device::StorageError;

/// Minimum byte savings required before choosing compressed storage over [`Codec::Raw`].
pub const MIN_SAVINGS_BYTES: usize = 8;

/// Hash table size for LZ4 match finding (4,096 slots).
const HASH_TABLE_LEN: usize = 1 << 12;

/// Minimum match length encoded by LZ4 block tokens.
const MIN_MATCH_LEN: usize = 4;

/// Maximum backward offset encodable in a 16-bit little-endian offset field.
const MAX_OFFSET: usize = u16::MAX as usize;

/// Storage compression codec recorded per extent header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Codec {
    /// Uncompressed payload bytes.
    Raw = 0,
    /// Standard LZ4 block format.
    Lz4 = 1,
}

impl Codec {
    /// Decodes a wire byte into a known [`Codec`].
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Raw),
            1 => Some(Self::Lz4),
            _ => None,
        }
    }

    /// Encodes the codec as its single wire byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// System-wide default compression policy stored in the superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CompressionPolicy {
    /// Store every extent uncompressed.
    RawOnly = 0,
    /// Compress every extent with LZ4 by default, falling back to raw when unhelpful.
    CompressDefault = 1,
}

impl CompressionPolicy {
    /// Decodes a wire byte into a known [`CompressionPolicy`].
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::RawOnly),
            1 => Some(Self::CompressDefault),
            _ => None,
        }
    }

    /// Encodes the policy as its single wire byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// Compresses `input` according to `policy`, falling back to [`Codec::Raw`] whenever
/// the compressed output does not save at least [`MIN_SAVINGS_BYTES`].
#[must_use]
pub fn compress(input: &[u8], policy: CompressionPolicy) -> (Codec, Vec<u8>) {
    if policy == CompressionPolicy::RawOnly || input.len() < MIN_MATCH_LEN + MIN_SAVINGS_BYTES {
        return (Codec::Raw, input.to_vec());
    }
    let compressed = lz4_compress_block(input);
    if compressed.len().saturating_add(MIN_SAVINGS_BYTES) <= input.len() {
        (Codec::Lz4, compressed)
    } else {
        (Codec::Raw, input.to_vec())
    }
}

/// Decompresses `input` using `codec` and verifies that the result has length `expected_len`.
///
/// # Errors
/// Returns [`StorageError::CorruptFormat`] if the stream is malformed, references an
/// out-of-range offset, or produces a byte count other than `expected_len`.
pub fn decompress(
    codec: Codec,
    input: &[u8],
    expected_len: usize,
) -> Result<Vec<u8>, StorageError> {
    match codec {
        Codec::Raw => {
            if input.len() != expected_len {
                return Err(StorageError::CorruptFormat);
            }
            Ok(input.to_vec())
        }
        Codec::Lz4 => lz4_decompress_block(input, expected_len),
    }
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let array: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(array))
}

fn hash_sequence(sequence: u32) -> usize {
    let mixed = sequence.wrapping_mul(2_654_435_761_u32);
    (mixed >> 20) as usize & (HASH_TABLE_LEN - 1)
}

fn push_extended_length(output: &mut Vec<u8>, mut extra: usize) {
    while extra >= 255 {
        output.push(255);
        extra -= 255;
    }
    output.push(u8::try_from(extra).unwrap_or(0));
}

fn emit_literals(output: &mut Vec<u8>, literals: &[u8]) {
    let literal_len = literals.len();
    let token_high = if literal_len >= 15 {
        15_u8
    } else {
        u8::try_from(literal_len).unwrap_or(0)
    };
    output.push(token_high << 4);
    if literal_len >= 15 {
        push_extended_length(output, literal_len - 15);
    }
    output.extend_from_slice(literals);
}

fn emit_sequence(output: &mut Vec<u8>, literals: &[u8], match_offset: u16, match_len: usize) {
    let literal_len = literals.len();
    let adjusted_match_len = match_len.saturating_sub(MIN_MATCH_LEN);
    let token_high = if literal_len >= 15 {
        15_u8
    } else {
        u8::try_from(literal_len).unwrap_or(0)
    };
    let token_low = if adjusted_match_len >= 15 {
        15_u8
    } else {
        u8::try_from(adjusted_match_len).unwrap_or(0)
    };
    output.push((token_high << 4) | token_low);
    if literal_len >= 15 {
        push_extended_length(output, literal_len - 15);
    }
    output.extend_from_slice(literals);
    output.extend_from_slice(&match_offset.to_le_bytes());
    if adjusted_match_len >= 15 {
        push_extended_length(output, adjusted_match_len - 15);
    }
}

fn lz4_compress_block(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    let mut table = vec![usize::MAX; HASH_TABLE_LEN];
    let mut anchor = 0_usize;
    let mut cursor = 0_usize;
    let input_len = input.len();
    let match_limit = input_len.saturating_sub(MIN_MATCH_LEN);

    while cursor <= match_limit {
        let Some(sequence) = read_u32_le(input, cursor) else {
            break;
        };
        let slot = hash_sequence(sequence);
        let candidate = table.get(slot).copied().unwrap_or(usize::MAX);
        if let Some(entry) = table.get_mut(slot) {
            *entry = cursor;
        }

        if candidate != usize::MAX {
            let distance = cursor.saturating_sub(candidate);
            if (1..=MAX_OFFSET).contains(&distance)
                && read_u32_le(input, candidate) == Some(sequence)
            {
                let mut match_len = MIN_MATCH_LEN;
                while cursor.saturating_add(match_len) < input_len {
                    let left = input.get(candidate.saturating_add(match_len));
                    let right = input.get(cursor.saturating_add(match_len));
                    if left.is_some() && left == right {
                        match_len += 1;
                    } else {
                        break;
                    }
                }

                let literals = input.get(anchor..cursor).unwrap_or(&[]);
                let offset_u16 = u16::try_from(distance).unwrap_or(0);
                emit_sequence(&mut output, literals, offset_u16, match_len);
                cursor = cursor.saturating_add(match_len);
                anchor = cursor;
                continue;
            }
        }
        cursor += 1;
    }

    if anchor < input_len {
        let trailing = input.get(anchor..input_len).unwrap_or(&[]);
        emit_literals(&mut output, trailing);
    }
    output
}

fn read_extended_length(
    input: &[u8],
    cursor: &mut usize,
    mut length: usize,
) -> Result<usize, StorageError> {
    if length < 15 {
        return Ok(length);
    }
    loop {
        let extra = input
            .get(*cursor)
            .copied()
            .ok_or(StorageError::CorruptFormat)?;
        *cursor = cursor.checked_add(1).ok_or(StorageError::CorruptFormat)?;
        length = length
            .checked_add(usize::from(extra))
            .ok_or(StorageError::CorruptFormat)?;
        if extra != 255 {
            return Ok(length);
        }
    }
}

fn lz4_decompress_block(input: &[u8], expected_len: usize) -> Result<Vec<u8>, StorageError> {
    let mut output = Vec::with_capacity(expected_len);
    let mut cursor = 0_usize;

    while cursor < input.len() {
        let token = input
            .get(cursor)
            .copied()
            .ok_or(StorageError::CorruptFormat)?;
        cursor = cursor.checked_add(1).ok_or(StorageError::CorruptFormat)?;

        let literal_len = read_extended_length(input, &mut cursor, usize::from(token >> 4))?;
        let literal_end = cursor
            .checked_add(literal_len)
            .ok_or(StorageError::CorruptFormat)?;
        let literals = input
            .get(cursor..literal_end)
            .ok_or(StorageError::CorruptFormat)?;
        if output
            .len()
            .checked_add(literals.len())
            .is_none_or(|new_len| new_len > expected_len)
        {
            return Err(StorageError::CorruptFormat);
        }
        output.extend_from_slice(literals);
        cursor = literal_end;

        if cursor == input.len() {
            break;
        }

        let offset_end = cursor.checked_add(2).ok_or(StorageError::CorruptFormat)?;
        let offset_slice = input
            .get(cursor..offset_end)
            .ok_or(StorageError::CorruptFormat)?;
        let offset_bytes: [u8; 2] = offset_slice
            .try_into()
            .map_err(|_| StorageError::CorruptFormat)?;
        let offset = usize::from(u16::from_le_bytes(offset_bytes));
        cursor = offset_end;
        if offset == 0 || offset > output.len() {
            return Err(StorageError::CorruptFormat);
        }

        let match_len = read_extended_length(input, &mut cursor, usize::from(token & 0x0f))?
            .checked_add(MIN_MATCH_LEN)
            .ok_or(StorageError::CorruptFormat)?;
        if output
            .len()
            .checked_add(match_len)
            .is_none_or(|new_len| new_len > expected_len)
        {
            return Err(StorageError::CorruptFormat);
        }

        for _ in 0..match_len {
            let source_index = output
                .len()
                .checked_sub(offset)
                .ok_or(StorageError::CorruptFormat)?;
            let byte = output
                .get(source_index)
                .copied()
                .ok_or(StorageError::CorruptFormat)?;
            output.push(byte);
        }
    }

    if output.len() != expected_len {
        return Err(StorageError::CorruptFormat);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{Codec, CompressionPolicy, compress, decompress};

    #[test]
    fn compresses_repetitive_data_and_round_trips() {
        let original = b"mule packs everything tight and neat! ".repeat(64);
        let (codec, encoded) = compress(&original, CompressionPolicy::CompressDefault);
        assert_eq!(codec, Codec::Lz4);
        assert!(encoded.len() < original.len() / 2);
        let decoded = decompress(codec, &encoded, original.len()).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn falls_back_to_raw_for_incompressible_data() {
        let mut state = 0x1234_5678_9abc_def0_u64;
        let mut data = alloc::vec::Vec::with_capacity(512);
        for _ in 0..512 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.push((state & 0xff) as u8);
        }
        let (codec, encoded) = compress(&data, CompressionPolicy::CompressDefault);
        assert_eq!(codec, Codec::Raw);
        assert_eq!(encoded, data);
        let decoded = decompress(codec, &encoded, data.len()).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn rejects_corrupt_offset_zero() {
        let bad = [0x00_u8, 0x00, 0x00];
        assert!(decompress(Codec::Lz4, &bad, 4).is_err());
    }
}
