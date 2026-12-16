//! Kernel Steward owns the test NIC. Peer admission stays in System Steward.
#[cfg(feature = "raspberry-pi-4")]
compile_error!("The Ethernet drill requires the QEMU virtual board");
use super::{EarlyConsole, LocalAddress, MessageMetadata, information, stop, tell_actor};
use crate::{
    memory::address_translation::{physical_to_virtual, virtual_to_physical},
    platform::r#virtual::{VIRTIO_BASE, VIRTIO_SLOTS, VIRTIO_STRIDE},
};
use foundation::user_land::DISCOVERY_LINK;
use virtio_network::{Interface, MAX_FRAME, broadcast};

pub(super) struct Network {
    interface: Interface,
    announced: bool,
    #[cfg(feature = "remote")]
    peer: virtio_network::Mac,
}

impl Network {
    pub(super) fn new() -> Self {
        // SAFETY: Only the unique Kernel Steward attaches. QEMU virt maps the
        // complete MMIO range and both static pages in its coherent direct map.
        let interface = unsafe {
            Interface::attach(
                physical_to_virtual(VIRTIO_BASE),
                VIRTIO_STRIDE,
                VIRTIO_SLOTS,
                virtual_to_physical,
            )
        }
        .unwrap_or_else(|reason| stop(reason));
        information!(
            EarlyConsole,
            "VirtIO Ethernet ready {:02x?}",
            interface.mac()
        );
        // The harness attaches exactly two stations. Do not learn the
        // forwarding address from unauthenticated discovery traffic.
        #[cfg(feature = "remote")]
        let peer = match interface.mac() {
            [0x52, 0x54, 0, 0x4a, 0x41, last @ (1 | 2)] => [0x52, 0x54, 0, 0x4a, 0x41, 3 - last],
            _ => stop("unexpected drill station"),
        };
        Self {
            interface,
            announced: false,
            #[cfg(feature = "remote")]
            peer,
        }
    }

    #[cfg(feature = "remote")]
    pub(super) fn enable_handshake(&mut self) {
        self.announced = true;
    }

    #[cfg(feature = "swim")]
    pub(super) fn beacon(&mut self, payload: &[u8]) {
        let mut bytes = [0; MAX_FRAME];
        if let Some(frame) = broadcast(self.interface.mac(), payload, &mut bytes) {
            let _ = self.interface.send(frame);
        }
    }

    #[cfg(not(feature = "swim"))]
    pub(super) fn announce(&mut self, payload: &[u8]) {
        let mut bytes = [0; MAX_FRAME];
        let frame = broadcast(self.interface.mac(), payload, &mut bytes)
            .unwrap_or_else(|| stop("bad Ethernet announcement"));
        self.interface
            .send(frame)
            .unwrap_or_else(|reason| stop(reason));
        self.announced = true;
    }

    #[cfg(feature = "remote")]
    pub(super) fn unicast(&mut self, payload: &[u8]) {
        let peer = self.peer;
        let mut bytes = [0; MAX_FRAME];
        let frame = virtio_network::directed(self.interface.mac(), peer, payload, &mut bytes)
            .unwrap_or_else(|| stop("invalid remote packet"));
        // The link is best effort, including when the TX descriptor is busy.
        let _ = self.interface.send(frame);
    }

    #[cfg(feature = "swim")]
    pub(super) fn probe(&mut self, station: u8, payload: &[u8]) {
        let mut bytes = [0; MAX_FRAME];
        let destination = [0x52, 0x54, 0, 0x4a, 0x41, station];
        if let Some(frame) =
            virtio_network::directed(self.interface.mac(), destination, payload, &mut bytes)
        {
            let _ = self.interface.send(frame);
        }
    }

    pub(super) fn poll(&mut self, owner: LocalAddress, system: LocalAddress) {
        // RX is already posted. Leave early frames queued until local identity exists.
        if !self.announced && !cfg!(feature = "swim") {
            return;
        }
        let mut bytes = [0; MAX_FRAME];
        let Some(length) = self
            .interface
            .poll(&mut bytes)
            .unwrap_or_else(|reason| stop(reason))
        else {
            return;
        };
        let (frame, _) = bytes.split_at(length);
        let local = self.interface.mac();
        #[cfg(not(feature = "swim"))]
        let delivery = virtio_network::discovery_payload(local, frame).map(|payload| (0, payload));
        #[cfg(feature = "swim")]
        let delivery = match frame.get(6..12) {
            Some([0x52, 0x54, 0, 0x4a, 0x41, station])
                if *station != 0
                    && usize::from(*station) <= foundation::user_land::STATION_LIMIT =>
            {
                let peer = [0x52, 0x54, 0, 0x4a, 0x41, *station];
                virtio_network::directed_payload(local, peer, frame)
                    .or_else(|| {
                        virtio_network::discovery_payload(local, frame)
                            .filter(|p| p.len() == 46 && p.starts_with(b"JAM-LINK"))
                    })
                    .map(|payload| {
                        (
                            foundation::user_land::STATION_BASE + u64::from(*station),
                            payload,
                        )
                    })
            }
            _ => None,
        };
        #[cfg(feature = "remote")]
        let delivery = delivery
            .filter(|_| frame.get(6..12) == Some(self.peer.as_slice()))
            .or_else(|| {
                virtio_network::directed_payload(local, self.peer, frame)
                    .map(|payload| (3, payload))
            });
        if let Some((correlation, payload)) = delivery {
            let metadata = MessageMetadata {
                sender: owner,
                tag: DISCOVERY_LINK,
                correlation,
            };
            // Congestion drops a datagram. It must not halt the kernel.
            let _ = tell_actor(system, metadata, payload);
        }
    }
}

#[cfg(feature = "swim")]
pub(super) fn entropy() -> [u8; 32] {
    // SAFETY: The Kernel Steward owns all mapped VirtIO banks and initializes
    // this dedicated coherent DMA page once, before processing launcher input.
    unsafe {
        virtio_network::boot_entropy(
            physical_to_virtual(VIRTIO_BASE),
            VIRTIO_STRIDE,
            VIRTIO_SLOTS,
            virtual_to_physical,
        )
    }
    .unwrap_or_else(|reason| stop(reason))
}
