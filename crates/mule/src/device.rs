//! Block storage abstraction and in-memory fault-injectable RAM disk.

use alloc::{vec, vec::Vec};

/// Errors returned by Mule storage operations and block device backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageError {
    /// Block index lies outside the device's range.
    OutOfBounds,
    /// Caller-supplied buffer length does not match the device block size.
    InvalidBufferSize,
    /// Configuration parameters are invalid or too small for Mule metadata.
    InvalidConfiguration,
    /// Superblock pair contains no valid record.
    NoValidSuperblock,
    /// Checksum verification failed on metadata or extent data.
    CorruptChecksum,
    /// Compressed or encoded payload is malformed or truncated.
    CorruptFormat,
    /// Requested file does not exist in the committed or staged index.
    NotFound,
    /// No free segments remain to hold new writes or compaction output.
    NoSpace,
    /// File name is empty or exceeds the maximum supported length.
    InvalidName,
    /// Arithmetic overflow or platform size limit exceeded.
    Overflow,
    /// Underlying block backend failed to read, write, or synchronize.
    InputOutputFailure,
}

/// Minimal block device interface required by [`crate::Mule`].
///
/// Implementations may wrap QEMU `virtio-blk`, SD/NVMe hardware, or an in-memory
/// buffer for host-side testing.
pub trait BlockDevice {
    /// Returns the fixed size of a single block in bytes.
    fn block_size(&self) -> usize;

    /// Returns the total number of addressable blocks on the device.
    fn block_count(&self) -> u64;

    /// Reads one full block at `index` into `output`.
    ///
    /// # Errors
    /// Returns [`StorageError::OutOfBounds`] if `index >= self.block_count()`,
    /// [`StorageError::InvalidBufferSize`] if `output.len() != self.block_size()`,
    /// or [`StorageError::InputOutputFailure`] on backend read errors.
    fn read_block(&self, index: u64, output: &mut [u8]) -> Result<(), StorageError>;

    /// Writes one full block from `data` to `index`.
    ///
    /// # Errors
    /// Returns [`StorageError::OutOfBounds`] if `index >= self.block_count()`,
    /// [`StorageError::InvalidBufferSize`] if `data.len() != self.block_size()`,
    /// or [`StorageError::InputOutputFailure`] on backend write errors.
    fn write_block(&mut self, index: u64, data: &[u8]) -> Result<(), StorageError>;

    /// Flushes all preceding writes to durable storage.
    ///
    /// # Errors
    /// Returns [`StorageError::InputOutputFailure`] if durability cannot be guaranteed.
    fn sync(&mut self) -> Result<(), StorageError>;

    /// Optional hint that the block at `index` no longer holds live data.
    ///
    /// Backends backed by sparse files or flash storage may zero or release it.
    fn discard_block(&mut self, _index: u64) {}
}

/// In-memory block device with durable/staged separation for crash-safety tests.
///
/// Writes go into a staging buffer (`working`) and only become part of `durable`
/// when [`BlockDevice::sync`] is called, making power-loss simulation exact.
#[derive(Clone, Debug)]
pub struct Memory {
    block_size: usize,
    block_count: u64,
    durable: Vec<u8>,
    working: Vec<u8>,
    discarded_blocks: Vec<u64>,
}

impl Memory {
    /// Creates a zero-filled RAM disk with `block_count` blocks of `block_size` bytes.
    ///
    /// # Errors
    /// Returns [`StorageError::InvalidConfiguration`] if `block_size` is zero or total byte
    /// size overflows `usize`.
    pub fn new(block_size: usize, block_count: u64) -> Result<Self, StorageError> {
        if block_size == 0 || block_count == 0 {
            return Err(StorageError::InvalidConfiguration);
        }
        let count_usize = usize::try_from(block_count).map_err(|_| StorageError::Overflow)?;
        let total_bytes = block_size
            .checked_mul(count_usize)
            .ok_or(StorageError::Overflow)?;
        Ok(Self {
            block_size,
            block_count,
            durable: vec![0_u8; total_bytes],
            working: vec![0_u8; total_bytes],
            discarded_blocks: Vec::new(),
        })
    }

    /// Simulates sudden power loss by discarding every write issued since the last `sync`.
    pub fn simulate_power_loss(&mut self) {
        self.working.copy_from_slice(&self.durable);
    }

    /// Flips one bit inside the given block in both working and durable storage to
    /// simulate silent media bit-rot.
    ///
    /// # Errors
    /// Returns [`StorageError::OutOfBounds`] if `block_index` or `byte_offset` is invalid.
    pub fn inject_bit_flip(
        &mut self,
        block_index: u64,
        byte_offset: usize,
        bit_mask: u8,
    ) -> Result<(), StorageError> {
        if byte_offset >= self.block_size {
            return Err(StorageError::OutOfBounds);
        }
        let range = self.block_range(block_index)?;
        let target_index = range
            .start
            .checked_add(byte_offset)
            .ok_or(StorageError::Overflow)?;
        let working_byte = self
            .working
            .get_mut(target_index)
            .ok_or(StorageError::OutOfBounds)?;
        *working_byte ^= bit_mask;
        let durable_byte = self
            .durable
            .get_mut(target_index)
            .ok_or(StorageError::OutOfBounds)?;
        *durable_byte ^= bit_mask;
        Ok(())
    }

    /// Returns the list of block indices hinted via [`BlockDevice::discard_block`].
    #[must_use]
    pub fn discarded_blocks(&self) -> &[u64] {
        &self.discarded_blocks
    }

    fn block_range(&self, index: u64) -> Result<core::ops::Range<usize>, StorageError> {
        if index >= self.block_count {
            return Err(StorageError::OutOfBounds);
        }
        let index_usize = usize::try_from(index).map_err(|_| StorageError::Overflow)?;
        let start = index_usize
            .checked_mul(self.block_size)
            .ok_or(StorageError::Overflow)?;
        let end = start
            .checked_add(self.block_size)
            .ok_or(StorageError::Overflow)?;
        Ok(start..end)
    }
}

impl BlockDevice for Memory {
    fn block_size(&self) -> usize {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_block(&self, index: u64, output: &mut [u8]) -> Result<(), StorageError> {
        if output.len() != self.block_size {
            return Err(StorageError::InvalidBufferSize);
        }
        let range = self.block_range(index)?;
        let source = self.working.get(range).ok_or(StorageError::OutOfBounds)?;
        output.copy_from_slice(source);
        Ok(())
    }

    fn write_block(&mut self, index: u64, data: &[u8]) -> Result<(), StorageError> {
        if data.len() != self.block_size {
            return Err(StorageError::InvalidBufferSize);
        }
        let range = self.block_range(index)?;
        let destination = self
            .working
            .get_mut(range)
            .ok_or(StorageError::OutOfBounds)?;
        destination.copy_from_slice(data);
        Ok(())
    }

    fn sync(&mut self) -> Result<(), StorageError> {
        self.durable.copy_from_slice(&self.working);
        Ok(())
    }

    fn discard_block(&mut self, index: u64) {
        if let Ok(range) = self.block_range(index) {
            if let Some(target) = self.working.get_mut(range) {
                target.fill(0);
            }
            self.discarded_blocks.push(index);
        }
    }
}
