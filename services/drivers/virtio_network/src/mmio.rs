//! `VirtIO` 1.x split rings. Each queue owns one permanent coherent DMA page.
//! Only descriptor zero is in flight. Ring positions advance modulo eight.
use super::{MAX_FRAME, Mac, unicast};
use core::ptr::{read_volatile, write_volatile};

// Modern VirtIO MMIO register offsets in bytes.
const DEVICE_FEATURES: usize = 0x10;
const DEVICE_FEATURES_SELECT: usize = 0x14;
const DRIVER_FEATURES: usize = 0x20;
const DRIVER_FEATURES_SELECT: usize = 0x24;
const QUEUE_SELECT: usize = 0x30;
const QUEUE_MAXIMUM: usize = 0x34;
const QUEUE_LENGTH: usize = 0x38;
const QUEUE_READY: usize = 0x44;
const QUEUE_NOTIFY: usize = 0x50;
const INTERRUPT_STATUS: usize = 0x60;
const INTERRUPT_ACKNOWLEDGE: usize = 0x64;
const QUEUE_DESCRIPTORS: usize = 0x80;
const QUEUE_DRIVER: usize = 0x90;
const QUEUE_DEVICE: usize = 0xa0;
const CONFIG_GENERATION: usize = 0xfc;
const ACKNOWLEDGE: u32 = 1;
const DRIVER: u32 = 2;
const VERSION_1: u32 = 1; // bit 32 in the high feature word
const MAC: u32 = 1 << 5;
const STATUS: usize = 0x70;
const FEATURES_OKAY: u32 = 8;
const DRIVER_OKAY: u32 = 4;
const QUEUE_SIZE: u16 = 8;
const AVAILABLE: usize = 128;
const USED: usize = 256;
const BUFFER: usize = 512;
const NETWORK_HEADER: usize = 12;
const RECEIVE_LENGTH: u32 = 2048;
const CAPACITY: usize = RECEIVE_LENGTH as usize;
const _: () = assert!(BUFFER + CAPACITY <= 4096 && NETWORK_HEADER + MAX_FRAME <= CAPACITY);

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
        // SAFETY: Only aligned 32-bit registers within the mapped bank are used.
        unsafe { read_volatile((self.0 + offset) as *const u32) }
    }
    fn write(self, offset: usize, value: u32) {
        // SAFETY: The owning actor has exclusive access to this mapped bank.
        unsafe {
            write_volatile((self.0 + offset) as *mut u32, value);
        }
    }
    #[allow(clippy::cast_possible_truncation)] // Each register holds one half of a 64-bit address.
    fn address(self, offset: usize, address: usize) {
        let low = address & 0xffff_ffff;
        self.write(offset, low as u32);
        self.write(offset + 4, (address >> 32) as u32);
    }
    fn mac(self) -> Mac {
        let mut bytes = [0; 6];
        for (index, byte) in bytes.iter_mut().enumerate() {
            // SAFETY: Negotiated MAC config occupies the first six device bytes.
            *byte = unsafe { read_volatile((self.0 + 0x100 + index) as *const u8) };
        }
        bytes
    }
}

#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut RECEIVE_PAGE: Page = Page([0; 4096]);
static mut TRANSMIT_PAGE: Page = Page([0; 4096]);

struct Queue {
    base: *mut Page,
    index: u32,
    posted: u16,
    pending: bool,
}
impl Queue {
    fn configure(
        registers: Registers,
        index: u32,
        base: *mut Page,
        physical: usize,
    ) -> Result<Self, &'static str> {
        registers.write(QUEUE_SELECT, index);
        if registers.read(QUEUE_READY) != 0 || registers.read(QUEUE_MAXIMUM) < u32::from(QUEUE_SIZE)
        {
            return Err("VirtIO queue unavailable");
        }
        // SAFETY: Exclusive, aligned, page-sized static storage before QueueReady.
        // Descriptor zero points at the packet area of this same page.
        unsafe {
            base.write_bytes(0, 1);
            write_volatile(base.cast::<usize>(), physical + BUFFER);
            write_volatile(
                base.byte_add(12).cast::<u16>(),
                if index == 0 { 2 } else { 0 },
            );
            write_volatile(base.byte_add(AVAILABLE).cast::<u16>(), 1); // suppress interrupts
        }
        registers.write(QUEUE_LENGTH, u32::from(QUEUE_SIZE));
        registers.address(QUEUE_DESCRIPTORS, physical);
        registers.address(QUEUE_DRIVER, physical + AVAILABLE);
        registers.address(QUEUE_DEVICE, physical + USED);
        barrier();
        registers.write(QUEUE_READY, 1);
        if registers.read(QUEUE_READY) != 1 {
            return Err("VirtIO queue rejected");
        }
        Ok(Self {
            base,
            index,
            posted: 0,
            pending: false,
        })
    }

    fn post(&mut self, registers: Registers, length: u32) {
        let ring = usize::from(self.posted % QUEUE_SIZE);
        self.posted = self.posted.wrapping_add(1);
        // SAFETY: Only called with the buffer owned by the driver. All eight
        // ring entries fit before USED. Publish the index after descriptor data.
        unsafe {
            write_volatile(self.base.byte_add(8).cast::<u32>(), length);
            write_volatile(
                self.base.byte_add(AVAILABLE + 4 + 2 * ring).cast::<u16>(),
                0,
            );
            barrier();
            write_volatile(self.base.byte_add(AVAILABLE + 2).cast::<u16>(), self.posted);
        }
        self.pending = true;
        barrier();
        registers.write(QUEUE_NOTIFY, self.index);
    }

    fn complete(&mut self) -> Result<Option<usize>, &'static str> {
        if !self.pending {
            return Ok(None);
        }
        // SAFETY: The device owns the aligned used ring. Inspect the entry
        // only after the device has published its index and ownership returns.
        let (id, length) = unsafe {
            let used = read_volatile(self.base.byte_add(USED + 2).cast::<u16>());
            if used == self.posted.wrapping_sub(1) {
                return Ok(None);
            }
            if used != self.posted {
                return Err("VirtIO used index mismatch");
            }
            barrier();
            let entry = self
                .base
                .byte_add(USED + 4 + 8 * usize::from(used.wrapping_sub(1) % QUEUE_SIZE))
                .cast::<u32>();
            (read_volatile(entry), read_volatile(entry.add(1)) as usize)
        };
        if id != 0 || length > CAPACITY {
            return Err("VirtIO invalid completion");
        }
        self.pending = false;
        Ok(Some(length))
    }
}

fn negotiate(
    base: usize,
    stride: usize,
    count: usize,
    device: u32,
    features: u32,
) -> Result<Registers, &'static str> {
    let registers = (0..count)
        .map(|i| Registers(base + i * stride))
        .find(|registers| {
            registers.read(0) == 0x7472_6976
                && registers.read(4) == 2
                && registers.read(8) == device
        })
        .ok_or("required modern VirtIO device missing")?;
    registers.write(STATUS, 0);
    if !(0..10000).any(|_| registers.read(STATUS) == 0) {
        return Err("VirtIO reset timeout");
    }
    registers.write(STATUS, ACKNOWLEDGE);
    registers.write(STATUS, ACKNOWLEDGE | DRIVER);
    registers.write(DEVICE_FEATURES_SELECT, 0);
    if registers.read(DEVICE_FEATURES) & features != features {
        return Err("VirtIO MAC missing");
    }
    registers.write(DEVICE_FEATURES_SELECT, 1);
    if registers.read(DEVICE_FEATURES) & VERSION_1 == 0 {
        return Err("VirtIO VERSION_1 missing");
    }
    registers.write(DRIVER_FEATURES_SELECT, 0);
    registers.write(DRIVER_FEATURES, features);
    registers.write(DRIVER_FEATURES_SELECT, 1);
    registers.write(DRIVER_FEATURES, VERSION_1);
    registers.write(STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OKAY);
    if registers.read(STATUS) & FEATURES_OKAY == 0 {
        return Err("VirtIO negotiation failed");
    }
    Ok(registers)
}

static mut ENTROPY_PAGE: Page = Page([0; 4096]);

/// Obtain a boot seed from the modern `VirtIO` entropy device (device ID 4).
///
/// # Safety
/// Call once with exclusively owned mapped banks and coherent physical translation.
/// # Errors
/// Reject missing devices, invalid lengths, stalled queues and an all-zero seed.
pub unsafe fn boot_entropy(
    base: usize,
    stride: usize,
    count: usize,
    physical: fn(usize) -> usize,
) -> Result<[u8; 32], &'static str> {
    let registers = negotiate(base, stride, count, 4, 0)?;
    let page = &raw mut ENTROPY_PAGE;
    let mut queue = Queue::configure(registers, 0, page, physical(page as usize))?;
    registers.write(STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OKAY | DRIVER_OKAY);
    let mut seed = [0; 32];
    let mut rest = seed.as_mut_slice();
    while !rest.is_empty() {
        queue.post(
            registers,
            u32::try_from(rest.len()).map_err(|_| "entropy size")?,
        );
        let mut attempts = 1_000_000;
        let length = loop {
            if let Some(n) = queue.complete()? {
                break n;
            }
            if attempts == 0 {
                return Err("VirtIO entropy timeout");
            }
            attempts -= 1;
            core::hint::spin_loop();
        };
        if length == 0 || length > rest.len() {
            return Err("invalid entropy completion");
        }
        let (filled, tail) = rest.split_at_mut(length);
        for (offset, byte) in filled.iter_mut().enumerate() {
            // SAFETY: The completion barrier returned ownership of the checked range.
            unsafe {
                let source = page.byte_add(BUFFER + offset).cast::<u8>();
                *byte = read_volatile(source);
                write_volatile(source, 0);
            }
        }
        rest = tail;
    }
    if seed == [0; 32] {
        return Err("missing boot entropy");
    }
    Ok(seed)
}

/// Exclusive owner of one network device and two permanently allocated queues.
pub struct Interface {
    registers: Registers,
    mac: Mac,
    receive: Queue,
    transmit: Queue,
}
impl Interface {
    /// Locate and initialise a modern network device on the board's MMIO bus.
    ///
    /// # Safety
    /// Call once. All banks must be device-mapped and exclusively owned.
    /// Translation must return coherent physical RAM addresses for both static pages.
    ///
    /// # Errors
    /// Returns a diagnostic if the device, required features or queues are unavailable.
    pub unsafe fn attach(
        base: usize,
        stride: usize,
        count: usize,
        physical: fn(usize) -> usize,
    ) -> Result<Self, &'static str> {
        let registers = negotiate(base, stride, count, 1, MAC)?;
        let mac = (0..8)
            .find_map(|_| {
                let generation = registers.read(CONFIG_GENERATION);
                let address = registers.mac();
                (generation == registers.read(CONFIG_GENERATION)).then_some(address)
            })
            .ok_or("unstable VirtIO configuration")?;
        if !unicast(mac) {
            return Err("invalid VirtIO MAC");
        }
        let rx = &raw mut RECEIVE_PAGE;
        let tx = &raw mut TRANSMIT_PAGE;
        let mut receive = Queue::configure(registers, 0, rx, physical(rx as usize))?;
        let transmit = Queue::configure(registers, 1, tx, physical(tx as usize))?;
        registers.write(STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OKAY | DRIVER_OKAY);
        receive.post(registers, RECEIVE_LENGTH);
        Ok(Self {
            registers,
            mac,
            receive,
            transmit,
        })
    }

    /// Station address supplied by the device.
    #[must_use]
    pub const fn mac(&self) -> Mac {
        self.mac
    }

    /// Submit one untagged Ethernet frame without an FCS.
    ///
    /// # Errors
    /// Rejects invalid sizes, busy descriptors and invalid device completions.
    pub fn send(&mut self, frame: &[u8]) -> Result<(), &'static str> {
        if !(60..=MAX_FRAME).contains(&frame.len()) {
            return Err("invalid Ethernet length");
        }
        self.transmit.complete()?;
        if self.transmit.pending {
            return Err("VirtIO transmit busy");
        }
        // SAFETY: Completion returned exclusive ownership. The checked frame
        // and zeroed modern network header fit inside the transmit buffer.
        unsafe {
            let buffer = self.transmit.base.byte_add(BUFFER).cast::<u8>();
            buffer.write_bytes(0, NETWORK_HEADER);
            buffer
                .add(NETWORK_HEADER)
                .copy_from_nonoverlapping(frame.as_ptr(), frame.len());
        }
        self.transmit.post(
            self.registers,
            u32::try_from(NETWORK_HEADER + frame.len()).map_err(|_| "invalid transmit length")?,
        );
        Ok(())
    }

    /// Reap completions and return one complete frame if present.
    ///
    /// # Errors
    /// Reports malformed device completions or a short caller buffer.
    pub fn poll(&mut self, output: &mut [u8]) -> Result<Option<usize>, &'static str> {
        let interrupt = self.registers.read(INTERRUPT_STATUS);
        if interrupt != 0 {
            self.registers.write(INTERRUPT_ACKNOWLEDGE, interrupt);
        }
        self.transmit.complete()?;
        let Some(length) = self.receive.complete()? else {
            return Ok(None);
        };
        let result = if (NETWORK_HEADER + 60..=NETWORK_HEADER + MAX_FRAME).contains(&length) {
            let size = length - NETWORK_HEADER;
            if size > output.len() {
                Err("short Ethernet receive buffer")
            } else {
                // SAFETY: The completed RX buffer is exclusively driver-owned.
                // Both limits were checked before the copy. Repost only afterwards.
                unsafe {
                    output.as_mut_ptr().copy_from_nonoverlapping(
                        self.receive
                            .base
                            .byte_add(BUFFER + NETWORK_HEADER)
                            .cast::<u8>(),
                        size,
                    );
                }
                Ok(Some(size))
            }
        } else {
            Ok(None)
        };
        self.receive.post(self.registers, RECEIVE_LENGTH);
        result
    }
}
