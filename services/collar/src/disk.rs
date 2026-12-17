//! `mule::BlockDevice` backed by actor messages to `Kernel Steward`'s VirtIO block device.

use alloc::{vec, vec::Vec};
use core::cell::{Cell, RefCell};

use foundation::{
    address::LocalAddress, messaging::RECEIVED_HEADER_BYTE_COUNT, tag::Tag,
    user_land::KERNEL_STEWARD,
};
use mule::{BlockDevice, StorageError};
use runtime::inbox::{self, MessageSelector};

/// Actor-message protocol namespace (`"BK"` in ASCII) matching `console/disk.rs`.
pub const BLOCK_PROTOCOL: u16 = 0x424b;

const BLOCK_INFO: Tag = Tag::new(BLOCK_PROTOCOL, 0x01);
const BLOCK_READ: Tag = Tag::new(BLOCK_PROTOCOL, 0x02);
const BLOCK_WRITE: Tag = Tag::new(BLOCK_PROTOCOL, 0x03);
const BLOCK_SYNC: Tag = Tag::new(BLOCK_PROTOCOL, 0x04);

const BLOCK_INFO_REPLY: Tag = Tag::new(BLOCK_PROTOCOL, 0x81);
const BLOCK_READ_REPLY: Tag = Tag::new(BLOCK_PROTOCOL, 0x82);
const BLOCK_STATUS: Tag = Tag::new(BLOCK_PROTOCOL, 0x83);

const STATUS_OKAY: u8 = 0;
const REPLY_BUFFER_BYTES: usize = RECEIVED_HEADER_BYTE_COUNT + 1 + 512;

/// Block device client communicating exclusively via JAM actor messages.
pub struct StewardDisk {
    steward: LocalAddress,
    block_size: usize,
    block_count: u64,
    next_correlation: Cell<u64>,
    reply_buffer: RefCell<Vec<u8>>,
}

impl StewardDisk {
    /// Resolves `Kernel Steward` and queries its VirtIO block device geometry.
    ///
    /// # Errors
    /// Returns [`StorageError::InputOutputFailure`] if the steward cannot be reached or
    /// returns an invalid geometry reply.
    pub fn connect() -> Result<Self, StorageError> {
        let steward = inbox::find_actor_by_name(KERNEL_STEWARD.as_str())
            .map_err(|_| StorageError::InputOutputFailure)?;
        let correlation = 1_u64;
        inbox::tell_actor(steward, BLOCK_INFO, correlation, &[])
            .map_err(|_| StorageError::InputOutputFailure)?;

        let mut buffer = vec![0_u8; REPLY_BUFFER_BYTES];
        let reply = inbox::await_matching(
            MessageSelector {
                sender: Some(steward),
                tag: Some(BLOCK_INFO_REPLY),
                correlation: Some(correlation),
            },
            &mut buffer,
        )
        .map_err(|_| StorageError::InputOutputFailure)?;

        if reply.payload.first() != Some(&STATUS_OKAY) || reply.payload.len() != 13 {
            return Err(StorageError::InputOutputFailure);
        }
        let size_bytes: [u8; 4] = reply
            .payload
            .get(1..5)
            .and_then(|s| s.try_into().ok())
            .ok_or(StorageError::InputOutputFailure)?;
        let count_bytes: [u8; 8] = reply
            .payload
            .get(5..13)
            .and_then(|s| s.try_into().ok())
            .ok_or(StorageError::InputOutputFailure)?;

        let block_size =
            usize::try_from(u32::from_le_bytes(size_bytes)).map_err(|_| StorageError::Overflow)?;
        let block_count = u64::from_le_bytes(count_bytes);
        if block_size == 0 || block_count == 0 {
            return Err(StorageError::InvalidConfiguration);
        }

        let needed = RECEIVED_HEADER_BYTE_COUNT
            .saturating_add(1)
            .saturating_add(block_size);
        if buffer.len() < needed {
            buffer.resize(needed, 0);
        }

        Ok(Self {
            steward,
            block_size,
            block_count,
            next_correlation: Cell::new(2),
            reply_buffer: RefCell::new(buffer),
        })
    }

    fn take_correlation(&self) -> u64 {
        let current = self.next_correlation.get();
        self.next_correlation.set(current.wrapping_add(1));
        current
    }
}

impl BlockDevice for StewardDisk {
    fn block_size(&self) -> usize {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_block(&self, index: u64, output: &mut [u8]) -> Result<(), StorageError> {
        if index >= self.block_count {
            return Err(StorageError::OutOfBounds);
        }
        if output.len() != self.block_size {
            return Err(StorageError::InvalidBufferSize);
        }
        let correlation = self.take_correlation();
        inbox::tell_actor(self.steward, BLOCK_READ, correlation, &index.to_le_bytes())
            .map_err(|_| StorageError::InputOutputFailure)?;

        let mut buffer = self.reply_buffer.borrow_mut();
        let reply = inbox::await_matching(
            MessageSelector {
                sender: Some(self.steward),
                tag: Some(BLOCK_READ_REPLY),
                correlation: Some(correlation),
            },
            &mut buffer,
        )
        .map_err(|_| StorageError::InputOutputFailure)?;

        if reply.payload.first() != Some(&STATUS_OKAY) {
            return Err(StorageError::InputOutputFailure);
        }
        let data = reply
            .payload
            .get(1..)
            .ok_or(StorageError::InputOutputFailure)?;
        if data.len() != self.block_size {
            return Err(StorageError::InvalidBufferSize);
        }
        output.copy_from_slice(data);
        Ok(())
    }

    fn write_block(&mut self, index: u64, data: &[u8]) -> Result<(), StorageError> {
        if index >= self.block_count {
            return Err(StorageError::OutOfBounds);
        }
        if data.len() != self.block_size {
            return Err(StorageError::InvalidBufferSize);
        }
        let correlation = self.take_correlation();
        let mut request = Vec::with_capacity(8_usize.saturating_add(data.len()));
        request.extend_from_slice(&index.to_le_bytes());
        request.extend_from_slice(data);

        inbox::tell_actor(self.steward, BLOCK_WRITE, correlation, &request)
            .map_err(|_| StorageError::InputOutputFailure)?;

        let mut buffer = self.reply_buffer.borrow_mut();
        let reply = inbox::await_matching(
            MessageSelector {
                sender: Some(self.steward),
                tag: Some(BLOCK_STATUS),
                correlation: Some(correlation),
            },
            &mut buffer,
        )
        .map_err(|_| StorageError::InputOutputFailure)?;

        if reply.payload.first() == Some(&STATUS_OKAY) {
            Ok(())
        } else {
            Err(StorageError::InputOutputFailure)
        }
    }

    fn sync(&mut self) -> Result<(), StorageError> {
        let correlation = self.take_correlation();
        inbox::tell_actor(self.steward, BLOCK_SYNC, correlation, &[])
            .map_err(|_| StorageError::InputOutputFailure)?;

        let mut buffer = self.reply_buffer.borrow_mut();
        let reply = inbox::await_matching(
            MessageSelector {
                sender: Some(self.steward),
                tag: Some(BLOCK_STATUS),
                correlation: Some(correlation),
            },
            &mut buffer,
        )
        .map_err(|_| StorageError::InputOutputFailure)?;

        if reply.payload.first() == Some(&STATUS_OKAY) {
            Ok(())
        } else {
            Err(StorageError::InputOutputFailure)
        }
    }
}
