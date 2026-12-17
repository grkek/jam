//! Modern `VirtIO` 1.x MMIO block driver using one permanent coherent DMA page.
//!
//! Only a single 3-descriptor request chain is in flight at a time:
//! - Descriptor 0: 16-byte [`RequestHeader`] (device-readable)
//! - Descriptor 1: 512-byte sector buffer (device-writable for reads, readable for writes)
//! - Descriptor 2: 1-byte completion status (device-writable)

use core::{
    cell::Cell,
    ptr::{read_volatile, write_volatile},
};

use super::{DEVICE_ID, RequestHeader, SECTOR_SIZE, STATUS_OKAY};

// Modern VirtIO MMIO register offsets in bytes.
const MAGIC_VALUE: usize = 0x00;
const VERSION: usize = 0x04;
const DEVICE_ID_OFFSET: usize = 0x08;
const DEVICE_FEATURES: usize = 0x10;
const DEVICE_FEATURES_SELECT: usize = 0x14;
const DRIVER_FEATURES: usize = 0x20;
const DRIVER_FEATURES_SELECT: usize = 0x24;
const QUEUE_SELECT: usize = 0x30;
const QUEUE_MAXIMUM: usize = 0x34;
const QUEUE_LENGTH: usize = 0x38;
const QUEUE_READY: usize = 0x44;
const QUEUE_NOTIFY: usize = 0x50;
const STATUS: usize = 0x70;
const QUEUE_DESCRIPTORS: usize = 0x80;
const QUEUE_DRIVER: usize = 0x90;
const QUEUE_DEVICE: usize = 0xa0;
const CONFIG_CAPACITY_LOW: usize = 0x100;
const CONFIG_CAPACITY_HIGH: usize = 0x104;

const VIRTIO_MAGIC: u32 = 0x7472_6976;
const VIRTIO_MODERN_VERSION: u32 = 2;

const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OKAY: u32 = 4;
const STATUS_FEATURES_OKAY: u32 = 8;

const FEATURE_VERSION_1_HIGH: u32 = 1;
const FEATURE_FLUSH_LOW: u32 = 1 << 9;

const DESC_FLAG_NEXT: u16 = 1;
const DESC_FLAG_WRITE: u16 = 2;

const QUEUE_SIZE: u16 = 8;
const AVAILABLE_OFFSET: usize = 128;
const USED_OFFSET: usize = 256;
const HEADER_OFFSET: usize = 512;
const DATA_OFFSET: usize = 528;
const STATUS_OFFSET: usize = 1040;
const POLL_ATTEMPTS: usize = 10_000_000;

const _: () = assert!(STATUS_OFFSET + 1 <= 4096);
const _: () = assert!(HEADER_OFFSET + core::mem::size_of::<RequestHeader>() <= DATA_OFFSET);
const _: () = assert!(DATA_OFFSET + SECTOR_SIZE <= STATUS_OFFSET);

/// Errors returned by polled `VirtIO` block operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// Sector index lies outside device capacity.
    OutOfBounds,
    /// Buffer length does not equal [`SECTOR_SIZE`].
    InvalidBufferSize,
    /// Device returned an error or timed out.
    InputOutputFailure,
}

fn barrier() {
    // SAFETY: Order coherent DMA reads and writes against device MMIO across cores.
    unsafe {
        core::arch::asm!("dmb sy", options(nostack, preserves_flags));
    }
}

#[derive(Clone, Copy)]
struct Registers(usize);

impl Registers {
    fn read(self, offset: usize) -> u32 {
        // SAFETY: Only aligned 32-bit registers within the mapped MMIO bank are read.
        unsafe { read_volatile((self.0 + offset) as *const u32) }
    }

    fn write(self, offset: usize, value: u32) {
        // SAFETY: The owning driver has exclusive access to this mapped MMIO bank.
        unsafe {
            write_volatile((self.0 + offset) as *mut u32, value);
        }
    }

    #[allow(clippy::cast_possible_truncation)] // Each register holds one half of a 64-bit address.
    fn write_address(self, offset: usize, address: usize) {
        self.write(offset, (address & 0xffff_ffff) as u32);
        self.write(offset + 4, (address >> 32) as u32);
    }
}

#[repr(C, align(4096))]
struct DmaPage([u8; 4096]);

static mut REQUEST_PAGE: DmaPage = DmaPage([0; 4096]);

/// Exclusive owner of one modern `VirtIO`-MMIO block device.
pub struct VirtIOBlock {
    registers: Registers,
    page: *mut DmaPage,
    physical: usize,
    sectors: u64,
    flush_supported: bool,
    posted: Cell<u16>,
}

impl VirtIOBlock {
    /// Probes the MMIO bus for a modern `VirtIO` block device and initializes queue 0.
    ///
    /// # Safety
    /// Call once with exclusively owned, device-mapped MMIO banks. `physical` must return
    /// the coherent physical RAM address for the driver's static DMA page.
    ///
    /// # Errors
    /// Returns a diagnostic if no modern block device exists or feature/queue setup fails.
    pub unsafe fn attach(
        base: usize,
        stride: usize,
        count: usize,
        physical: fn(usize) -> usize,
    ) -> Result<Self, &'static str> {
        let registers = (0..count)
            .map(|index| Registers(base + index * stride))
            .find(|regs| {
                regs.read(MAGIC_VALUE) == VIRTIO_MAGIC
                    && regs.read(VERSION) == VIRTIO_MODERN_VERSION
                    && regs.read(DEVICE_ID_OFFSET) == DEVICE_ID
            })
            .ok_or("required modern VirtIO block device missing")?;

        registers.write(STATUS, 0);
        if !(0..10_000).any(|_| registers.read(STATUS) == 0) {
            return Err("VirtIO block reset timeout");
        }
        registers.write(STATUS, STATUS_ACKNOWLEDGE);
        registers.write(STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);

        registers.write(DEVICE_FEATURES_SELECT, 0);
        let flush_supported = registers.read(DEVICE_FEATURES) & FEATURE_FLUSH_LOW != 0;
        registers.write(DEVICE_FEATURES_SELECT, 1);
        if registers.read(DEVICE_FEATURES) & FEATURE_VERSION_1_HIGH == 0 {
            return Err("VirtIO VERSION_1 missing on block device");
        }

        registers.write(DRIVER_FEATURES_SELECT, 0);
        registers.write(
            DRIVER_FEATURES,
            if flush_supported {
                FEATURE_FLUSH_LOW
            } else {
                0
            },
        );
        registers.write(DRIVER_FEATURES_SELECT, 1);
        registers.write(DRIVER_FEATURES, FEATURE_VERSION_1_HIGH);
        registers.write(
            STATUS,
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OKAY,
        );
        if registers.read(STATUS) & STATUS_FEATURES_OKAY == 0 {
            return Err("VirtIO block feature negotiation failed");
        }

        let page = &raw mut REQUEST_PAGE;
        let phys = physical(page as usize);
        registers.write(QUEUE_SELECT, 0);
        if registers.read(QUEUE_READY) != 0 || registers.read(QUEUE_MAXIMUM) < u32::from(QUEUE_SIZE)
        {
            return Err("VirtIO block queue unavailable");
        }
        // SAFETY: Exclusively owned aligned static page initialized before QueueReady.
        unsafe {
            page.write_bytes(0, 1);
            write_volatile(page.byte_add(AVAILABLE_OFFSET).cast::<u16>(), 1); // suppress interrupts
        }
        registers.write(QUEUE_LENGTH, u32::from(QUEUE_SIZE));
        registers.write_address(QUEUE_DESCRIPTORS, phys);
        registers.write_address(QUEUE_DRIVER, phys + AVAILABLE_OFFSET);
        registers.write_address(QUEUE_DEVICE, phys + USED_OFFSET);
        barrier();
        registers.write(QUEUE_READY, 1);
        if registers.read(QUEUE_READY) != 1 {
            return Err("VirtIO block queue rejected");
        }

        let capacity_low = u64::from(registers.read(CONFIG_CAPACITY_LOW));
        let capacity_high = u64::from(registers.read(CONFIG_CAPACITY_HIGH));
        let sectors = capacity_low | (capacity_high << 32);
        if sectors == 0 {
            return Err("VirtIO block device reports zero capacity");
        }

        registers.write(
            STATUS,
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OKAY | STATUS_DRIVER_OKAY,
        );

        Ok(Self {
            registers,
            page,
            physical: phys,
            sectors,
            flush_supported,
            posted: Cell::new(0),
        })
    }

    /// Returns the fixed sector size in bytes (`512`).
    #[must_use]
    pub const fn block_size(&self) -> usize {
        SECTOR_SIZE
    }

    /// Returns the total number of addressable 512-byte sectors.
    #[must_use]
    pub const fn block_count(&self) -> u64 {
        self.sectors
    }

    /// Reads one 512-byte sector at `index` into `output`.
    ///
    /// # Errors
    /// Returns [`BlockError`] on out-of-bounds access, wrong buffer size, or device failure.
    pub fn read_sector(&self, index: u64, output: &mut [u8]) -> Result<(), BlockError> {
        if index >= self.sectors {
            return Err(BlockError::OutOfBounds);
        }
        if output.len() != SECTOR_SIZE {
            return Err(BlockError::InvalidBufferSize);
        }
        self.execute(RequestHeader::read(index), None)?;
        // SAFETY: `execute` waited for the device used ring and memory barrier.
        unsafe {
            let source = self.page.byte_add(DATA_OFFSET).cast::<u8>();
            for (offset, byte) in output.iter_mut().enumerate() {
                *byte = read_volatile(source.add(offset));
            }
        }
        Ok(())
    }

    /// Writes one 512-byte sector from `data` to `index`.
    ///
    /// # Errors
    /// Returns [`BlockError`] on out-of-bounds access, wrong buffer size, or device failure.
    pub fn write_sector(&mut self, index: u64, data: &[u8]) -> Result<(), BlockError> {
        if index >= self.sectors {
            return Err(BlockError::OutOfBounds);
        }
        if data.len() != SECTOR_SIZE {
            return Err(BlockError::InvalidBufferSize);
        }
        self.execute(RequestHeader::write(index), Some(data))
    }

    /// Flushes volatile device write caches when supported by the device.
    ///
    /// # Errors
    /// Returns [`BlockError::InputOutputFailure`] if the flush command fails or times out.
    pub fn flush(&mut self) -> Result<(), BlockError> {
        if !self.flush_supported {
            return Ok(());
        }
        self.execute(RequestHeader::flush(), None)
    }

    fn execute(&self, header: RequestHeader, write_data: Option<&[u8]>) -> Result<(), BlockError> {
        let is_read = write_data.is_none() && header.request_type == super::REQUEST_READ;
        let has_data = header.request_type != super::REQUEST_FLUSH;

        // SAFETY: Only one request is in flight at a time and all offsets are statically checked.
        unsafe {
            write_volatile(
                self.page.byte_add(HEADER_OFFSET).cast::<RequestHeader>(),
                header,
            );
            write_volatile(self.page.byte_add(STATUS_OFFSET).cast::<u8>(), 0xff);
            if let Some(source) = write_data {
                let target = self.page.byte_add(DATA_OFFSET).cast::<u8>();
                for (index, &byte) in source.iter().enumerate() {
                    write_volatile(target.add(index), byte);
                }
            }

            self.write_descriptor(
                0,
                self.physical + HEADER_OFFSET,
                16,
                DESC_FLAG_NEXT,
                if has_data { 1 } else { 2 },
            );

            if has_data {
                self.write_descriptor(
                    1,
                    self.physical + DATA_OFFSET,
                    512,
                    DESC_FLAG_NEXT | if is_read { DESC_FLAG_WRITE } else { 0 },
                    2,
                );
            }

            self.write_descriptor(2, self.physical + STATUS_OFFSET, 1, DESC_FLAG_WRITE, 0);

            let current = self.posted.get();
            let next = current.wrapping_add(1);
            let ring_index = usize::from(current % QUEUE_SIZE);
            write_volatile(
                self.page
                    .byte_add(AVAILABLE_OFFSET + 4 + 2 * ring_index)
                    .cast::<u16>(),
                0,
            );
            barrier();
            write_volatile(self.page.byte_add(AVAILABLE_OFFSET + 2).cast::<u16>(), next);
            self.posted.set(next);
            barrier();
            self.registers.write(QUEUE_NOTIFY, 0);

            for _ in 0..POLL_ATTEMPTS {
                let used = read_volatile(self.page.byte_add(USED_OFFSET + 2).cast::<u16>());
                if used == next {
                    barrier();
                    let status = read_volatile(self.page.byte_add(STATUS_OFFSET).cast::<u8>());
                    return if status == STATUS_OKAY {
                        Ok(())
                    } else {
                        Err(BlockError::InputOutputFailure)
                    };
                }
                core::hint::spin_loop();
            }
        }
        Err(BlockError::InputOutputFailure)
    }

    unsafe fn write_descriptor(
        &self,
        index: usize,
        address: usize,
        length: u32,
        flags: u16,
        next: u16,
    ) {
        // SAFETY: Caller guarantees descriptor index < QUEUE_SIZE inside the exclusive DMA page.
        unsafe {
            let entry = self.page.byte_add(index * 16);
            write_volatile(entry.cast::<u64>(), address as u64);
            write_volatile(entry.byte_add(8).cast::<u32>(), length);
            write_volatile(entry.byte_add(12).cast::<u16>(), flags);
            write_volatile(entry.byte_add(14).cast::<u16>(), next);
        }
    }
}

#[cfg(feature = "mule-device")]
impl mule::BlockDevice for VirtIOBlock {
    fn block_size(&self) -> usize {
        Self::block_size(self)
    }

    fn block_count(&self) -> u64 {
        Self::block_count(self)
    }

    fn read_block(&self, index: u64, output: &mut [u8]) -> Result<(), mule::StorageError> {
        self.read_sector(index, output).map_err(map_error)
    }

    fn write_block(&mut self, index: u64, data: &[u8]) -> Result<(), mule::StorageError> {
        self.write_sector(index, data).map_err(map_error)
    }

    fn sync(&mut self) -> Result<(), mule::StorageError> {
        self.flush().map_err(map_error)
    }
}

#[cfg(feature = "mule-device")]
const fn map_error(error: BlockError) -> mule::StorageError {
    match error {
        BlockError::OutOfBounds => mule::StorageError::OutOfBounds,
        BlockError::InvalidBufferSize => mule::StorageError::InvalidBufferSize,
        BlockError::InputOutputFailure => mule::StorageError::InputOutputFailure,
    }
}
