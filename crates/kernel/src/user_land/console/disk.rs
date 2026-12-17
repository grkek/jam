//! Kernel Steward owns the VirtIO block device. Filesystem logic stays at EL0.
#[cfg(feature = "raspberry-pi-4")]
compile_error!("The VirtIO block driver requires the QEMU virtual board");

use super::{EarlyConsole, LocalAddress, MessageMetadata, information, stop, tell_actor};
use crate::{
    memory::address_translation::{physical_to_virtual, virtual_to_physical},
    platform::r#virtual::{VIRTIO_BASE, VIRTIO_SLOTS, VIRTIO_STRIDE},
};
use foundation::tag::Tag;
use virtio_block::{SECTOR_SIZE, VirtIOBlock};

/// Actor-message protocol namespace (`"BK"` in ASCII) for block requests.
pub(super) const BLOCK_PROTOCOL: u16 = 0x424b;

const BLOCK_INFO: Tag = Tag::new(BLOCK_PROTOCOL, 0x01);
const BLOCK_READ: Tag = Tag::new(BLOCK_PROTOCOL, 0x02);
const BLOCK_WRITE: Tag = Tag::new(BLOCK_PROTOCOL, 0x03);
const BLOCK_SYNC: Tag = Tag::new(BLOCK_PROTOCOL, 0x04);

const BLOCK_INFO_REPLY: Tag = Tag::new(BLOCK_PROTOCOL, 0x81);
const BLOCK_READ_REPLY: Tag = Tag::new(BLOCK_PROTOCOL, 0x82);
const BLOCK_STATUS: Tag = Tag::new(BLOCK_PROTOCOL, 0x83);

const STATUS_OKAY: u8 = 0;
const STATUS_ERROR: u8 = 1;

pub(super) struct Disk(VirtIOBlock);

impl Disk {
    pub(super) fn new() -> Self {
        // SAFETY: Only the unique Kernel Steward attaches. QEMU virt maps the
        // complete MMIO range and static DMA page in its coherent direct map.
        let device = unsafe {
            VirtIOBlock::attach(
                physical_to_virtual(VIRTIO_BASE),
                VIRTIO_STRIDE,
                VIRTIO_SLOTS,
                virtual_to_physical,
            )
        }
        .unwrap_or_else(|reason| stop(reason));
        information!(
            EarlyConsole,
            "VirtIO block ready: {} sectors ({} bytes)",
            device.block_count(),
            device.block_count() * device.block_size() as u64,
        );
        Self(device)
    }

    /// Handles one incoming block-device actor message if it uses `BLOCK_PROTOCOL`.
    pub(super) fn handle(
        &mut self,
        owner: LocalAddress,
        metadata: MessageMetadata<LocalAddress>,
        payload: &[u8],
    ) -> bool {
        if metadata.tag.protocol() != BLOCK_PROTOCOL {
            return false;
        }
        let reply_meta = |tag| MessageMetadata {
            sender: owner,
            tag,
            correlation: metadata.correlation,
        };
        match metadata.tag {
            BLOCK_INFO => {
                let mut reply = [0_u8; 13];
                reply[0] = STATUS_OKAY;
                let block_size = u32::try_from(self.0.block_size()).unwrap_or(SECTOR_SIZE as u32);
                reply[1..5].copy_from_slice(&block_size.to_le_bytes());
                reply[5..13].copy_from_slice(&self.0.block_count().to_le_bytes());
                let _ = tell_actor(metadata.sender, reply_meta(BLOCK_INFO_REPLY), &reply);
            }
            BLOCK_READ => {
                let Some(sector_bytes) = payload.get(..8).and_then(|s| s.try_into().ok()) else {
                    let _ = tell_actor(
                        metadata.sender,
                        reply_meta(BLOCK_READ_REPLY),
                        &[STATUS_ERROR],
                    );
                    return true;
                };
                let sector = u64::from_le_bytes(sector_bytes);
                let mut reply = [0_u8; 1 + SECTOR_SIZE];
                if self.0.read_sector(sector, &mut reply[1..]).is_ok() {
                    reply[0] = STATUS_OKAY;
                    let _ = tell_actor(metadata.sender, reply_meta(BLOCK_READ_REPLY), &reply);
                } else {
                    let _ = tell_actor(
                        metadata.sender,
                        reply_meta(BLOCK_READ_REPLY),
                        &[STATUS_ERROR],
                    );
                }
            }
            BLOCK_WRITE => {
                let Some((sector_slice, data)) = payload.split_at_checked(8) else {
                    let _ = tell_actor(metadata.sender, reply_meta(BLOCK_STATUS), &[STATUS_ERROR]);
                    return true;
                };
                let Ok(sector_bytes) = sector_slice.try_into() else {
                    let _ = tell_actor(metadata.sender, reply_meta(BLOCK_STATUS), &[STATUS_ERROR]);
                    return true;
                };
                let sector = u64::from_le_bytes(sector_bytes);
                let status = if self.0.write_sector(sector, data).is_ok() {
                    STATUS_OKAY
                } else {
                    STATUS_ERROR
                };
                let _ = tell_actor(metadata.sender, reply_meta(BLOCK_STATUS), &[status]);
            }
            BLOCK_SYNC => {
                let status = if self.0.flush().is_ok() {
                    STATUS_OKAY
                } else {
                    STATUS_ERROR
                };
                let _ = tell_actor(metadata.sender, reply_meta(BLOCK_STATUS), &[status]);
            }
            _ => {
                let _ = tell_actor(metadata.sender, reply_meta(BLOCK_STATUS), &[STATUS_ERROR]);
            }
        }
        true
    }
}
