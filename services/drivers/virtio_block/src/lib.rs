//! Polled modern `VirtIO` block device driver for coherent, little-endian `AArch64`.
//!
//! Mirrors the split-ring MMIO design in `virtio_network` and implements
//! [`mule::BlockDevice`] so [`mule::Mule`] can run directly against a real disk image
//! attached in QEMU via `-device virtio-blk-device`.

#![no_std]

#[cfg(target_arch = "aarch64")]
mod mmio;

#[cfg(target_arch = "aarch64")]
pub use mmio::VirtIOBlock;

/// Standard `VirtIO` block device ID.
pub const DEVICE_ID: u32 = 2;

/// Fixed sector size exposed by this driver, in bytes.
pub const SECTOR_SIZE: usize = 512;

/// `VirtIO` block request type for reading sectors.
pub const REQUEST_READ: u32 = 0;

/// `VirtIO` block request type for writing sectors.
pub const REQUEST_WRITE: u32 = 1;

/// `VirtIO` block request type for flushing volatile device caches.
pub const REQUEST_FLUSH: u32 = 4;

/// `VirtIO` completion status indicating success.
pub const STATUS_OKAY: u8 = 0;

/// Wire header placed at the head of every `VirtIO` block descriptor chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RequestHeader {
    /// Operation code (`REQUEST_READ`, `REQUEST_WRITE`, or `REQUEST_FLUSH`).
    pub request_type: u32,
    /// Reserved field (must be zero).
    pub reserved: u32,
    /// Starting 512-byte sector index for reads and writes.
    pub sector: u64,
}

impl RequestHeader {
    /// Builds a read header for `sector`.
    #[must_use]
    pub const fn read(sector: u64) -> Self {
        Self {
            request_type: REQUEST_READ,
            reserved: 0,
            sector,
        }
    }

    /// Builds a write header for `sector`.
    #[must_use]
    pub const fn write(sector: u64) -> Self {
        Self {
            request_type: REQUEST_WRITE,
            reserved: 0,
            sector,
        }
    }

    /// Builds a cache flush header.
    #[must_use]
    pub const fn flush() -> Self {
        Self {
            request_type: REQUEST_FLUSH,
            reserved: 0,
            sector: 0,
        }
    }
}
