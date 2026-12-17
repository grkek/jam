//! Ping-pong superblock encoding, decoding, and validation.

use alloc::{vec, vec::Vec};

use crate::{
    checksum::crc32c,
    compression::CompressionPolicy,
    device::{BlockDevice, StorageError},
};

/// On-disk magic header identifying a Mule filesystem volume.
pub const MAGIC: [u8; 8] = *b"MULEFS01";

/// Current on-disk layout version.
pub const FORMAT_VERSION: u32 = 1;

/// First ping-pong superblock slot.
pub const SUPERBLOCK_SLOT_A: u64 = 0;

/// Second ping-pong superblock slot.
pub const SUPERBLOCK_SLOT_B: u64 = 1;

/// Serialized byte size of the fixed superblock header (excluding the 4-byte CRC32C trailer).
///
/// 8 (magic) + 4 (version) + 8 (generation) + 4 (`block_size`) + 4 (`segment_blocks`)
/// + 4 (`segment_count`) + 4 (`chunk_size`) + 1 (`compression_policy`) + 8 (`index_start_block`)
/// + 4 (`index_block_count`) + 4 (`index_byte_len`) + 4 (`index_checksum`) = 57 bytes.
const HEADER_BODY_LEN: usize = 57;

/// Complete validated superblock describing one committed generation of a Mule volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Superblock {
    /// Monotonically increasing commit generation.
    pub generation: u64,
    /// Block size in bytes used by this volume.
    pub block_size: u32,
    /// Number of blocks in each fixed-size segment.
    pub segment_blocks: u32,
    /// Total number of segments following the two superblock slots.
    pub segment_count: u32,
    /// Maximum logical byte count of one uncompressed file chunk/extent.
    pub chunk_size: u32,
    /// Default compression policy for newly written extents.
    pub compression_policy: CompressionPolicy,
    /// Starting block index of the committed `CoW` index snapshot (0 when empty).
    pub index_start_block: u64,
    /// Number of blocks occupied by the committed `CoW` index snapshot.
    pub index_block_count: u32,
    /// Exact serialized byte length of the committed `CoW` index snapshot.
    pub index_byte_len: u32,
    /// CRC32C checksum over the serialized `CoW` index snapshot bytes.
    pub index_checksum: u32,
}

impl Superblock {
    /// Serializes the superblock into a full block-sized buffer ending with a CRC32C trailer.
    ///
    /// # Errors
    /// Returns [`StorageError::InvalidConfiguration`] if `block_size` is smaller than the header.
    pub fn encode(&self, block_size: usize) -> Result<Vec<u8>, StorageError> {
        let min_len = HEADER_BODY_LEN
            .checked_add(4)
            .ok_or(StorageError::Overflow)?;
        if block_size < min_len {
            return Err(StorageError::InvalidConfiguration);
        }

        let mut buffer = vec![0_u8; block_size];
        let mut cursor = 0_usize;
        write_bytes(&mut buffer, &mut cursor, &MAGIC)?;
        write_bytes(&mut buffer, &mut cursor, &FORMAT_VERSION.to_le_bytes())?;
        write_bytes(&mut buffer, &mut cursor, &self.generation.to_le_bytes())?;
        write_bytes(&mut buffer, &mut cursor, &self.block_size.to_le_bytes())?;
        write_bytes(&mut buffer, &mut cursor, &self.segment_blocks.to_le_bytes())?;
        write_bytes(&mut buffer, &mut cursor, &self.segment_count.to_le_bytes())?;
        write_bytes(&mut buffer, &mut cursor, &self.chunk_size.to_le_bytes())?;
        write_bytes(
            &mut buffer,
            &mut cursor,
            &[self.compression_policy.to_byte()],
        )?;
        write_bytes(
            &mut buffer,
            &mut cursor,
            &self.index_start_block.to_le_bytes(),
        )?;
        write_bytes(
            &mut buffer,
            &mut cursor,
            &self.index_block_count.to_le_bytes(),
        )?;
        write_bytes(&mut buffer, &mut cursor, &self.index_byte_len.to_le_bytes())?;
        write_bytes(&mut buffer, &mut cursor, &self.index_checksum.to_le_bytes())?;

        let header = buffer
            .get(..HEADER_BODY_LEN)
            .ok_or(StorageError::CorruptFormat)?;
        let checksum = crc32c(header);
        write_bytes(&mut buffer, &mut cursor, &checksum.to_le_bytes())?;
        Ok(buffer)
    }

    /// Validates and decodes a superblock from a full block buffer.
    ///
    /// # Errors
    /// Returns [`StorageError::CorruptFormat`] or [`StorageError::CorruptChecksum`]
    /// if the magic bytes, version, policy, or checksum do not match.
    pub fn decode(buffer: &[u8]) -> Result<Self, StorageError> {
        let min_len = HEADER_BODY_LEN
            .checked_add(4)
            .ok_or(StorageError::Overflow)?;
        if buffer.len() < min_len {
            return Err(StorageError::CorruptFormat);
        }

        let header = buffer
            .get(..HEADER_BODY_LEN)
            .ok_or(StorageError::CorruptFormat)?;
        let stored_checksum_bytes = buffer
            .get(HEADER_BODY_LEN..min_len)
            .ok_or(StorageError::CorruptFormat)?;
        let stored_checksum = u32::from_le_bytes(
            stored_checksum_bytes
                .try_into()
                .map_err(|_| StorageError::CorruptFormat)?,
        );
        if crc32c(header) != stored_checksum {
            return Err(StorageError::CorruptChecksum);
        }

        let mut cursor = 0_usize;
        let magic = read_array::<8>(header, &mut cursor)?;
        if magic != MAGIC {
            return Err(StorageError::CorruptFormat);
        }
        let version = u32::from_le_bytes(read_array::<4>(header, &mut cursor)?);
        if version != FORMAT_VERSION {
            return Err(StorageError::CorruptFormat);
        }
        let generation = u64::from_le_bytes(read_array::<8>(header, &mut cursor)?);
        let block_size = u32::from_le_bytes(read_array::<4>(header, &mut cursor)?);
        let segment_blocks = u32::from_le_bytes(read_array::<4>(header, &mut cursor)?);
        let segment_count = u32::from_le_bytes(read_array::<4>(header, &mut cursor)?);
        let chunk_size = u32::from_le_bytes(read_array::<4>(header, &mut cursor)?);
        let [policy_byte] = read_array::<1>(header, &mut cursor)?;
        let compression_policy =
            CompressionPolicy::from_byte(policy_byte).ok_or(StorageError::CorruptFormat)?;
        let index_start_block = u64::from_le_bytes(read_array::<8>(header, &mut cursor)?);
        let index_block_count = u32::from_le_bytes(read_array::<4>(header, &mut cursor)?);
        let index_byte_len = u32::from_le_bytes(read_array::<4>(header, &mut cursor)?);
        let index_checksum = u32::from_le_bytes(read_array::<4>(header, &mut cursor)?);

        Ok(Self {
            generation,
            block_size,
            segment_blocks,
            segment_count,
            chunk_size,
            compression_policy,
            index_start_block,
            index_block_count,
            index_byte_len,
            index_checksum,
        })
    }

    /// Reads both ping-pong superblock slots and returns the valid one with the highest generation.
    ///
    /// # Errors
    /// Returns [`StorageError::NoValidSuperblock`] if neither slot holds a valid record.
    pub fn load_latest<Device: BlockDevice>(device: &Device) -> Result<Self, StorageError> {
        let mut buffer = vec![0_u8; device.block_size()];
        let slot_a = device
            .read_block(SUPERBLOCK_SLOT_A, &mut buffer)
            .and_then(|()| Self::decode(&buffer))
            .ok();
        let slot_b = device
            .read_block(SUPERBLOCK_SLOT_B, &mut buffer)
            .and_then(|()| Self::decode(&buffer))
            .ok();

        match (slot_a, slot_b) {
            (Some(first), Some(second)) => {
                if second.generation > first.generation {
                    Ok(second)
                } else {
                    Ok(first)
                }
            }
            (Some(only), None) | (None, Some(only)) => Ok(only),
            (None, None) => Err(StorageError::NoValidSuperblock),
        }
    }

    /// Writes this superblock to the inactive slot selected by `generation % 2`.
    ///
    /// # Errors
    /// Returns encoding or backend write errors.
    pub fn write_slot<Device: BlockDevice>(&self, device: &mut Device) -> Result<(), StorageError> {
        let target_slot = if self.generation % 2 == 0 {
            SUPERBLOCK_SLOT_B
        } else {
            SUPERBLOCK_SLOT_A
        };
        let encoded = self.encode(device.block_size())?;
        device.write_block(target_slot, &encoded)
    }
}

fn write_bytes(target: &mut [u8], cursor: &mut usize, source: &[u8]) -> Result<(), StorageError> {
    let end = cursor
        .checked_add(source.len())
        .ok_or(StorageError::Overflow)?;
    let destination = target.get_mut(*cursor..end).ok_or(StorageError::Overflow)?;
    destination.copy_from_slice(source);
    *cursor = end;
    Ok(())
}

fn read_array<const N: usize>(source: &[u8], cursor: &mut usize) -> Result<[u8; N], StorageError> {
    let end = cursor.checked_add(N).ok_or(StorageError::Overflow)?;
    let slice = source
        .get(*cursor..end)
        .ok_or(StorageError::CorruptFormat)?;
    *cursor = end;
    slice.try_into().map_err(|_| StorageError::CorruptFormat)
}
