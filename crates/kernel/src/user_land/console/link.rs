//! Length-prefixed input and hex output for the isolated QEMU discovery drill.
use super::{EarlyConsole, LocalAddress, MessageMetadata, information, stop, tell_actor};
use crate::memory::address_translation::physical_to_virtual;
use core::fmt;
use foundation::user_land::DISCOVERY_LINK;

const BUFFER: usize = if cfg!(feature = "swim") {
    foundation::user_land::PROVISIONING_LIMIT
} else {
    256
};

struct Hex<'a>(&'a [u8]);
impl fmt::Display for Hex<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

pub(super) fn transmit(kind: u64, bytes: &[u8]) {
    information!(EarlyConsole, "Discovery frame {kind} {}", Hex(bytes));
}

#[cfg(feature = "ethernet")]
fn valid_configuration(length: usize) -> bool {
    if cfg!(feature = "swim") {
        length == 42 || ((140..=BUFFER).contains(&length) && (length - 41) % 33 == 0)
    } else if cfg!(feature = "remote") {
        length == 225
    } else {
        length == 40
    }
}

pub(super) struct Receiver {
    #[cfg(feature = "ethernet")]
    provisioned: bool,
    bytes: [u8; BUFFER],
    high: Option<u8>,
    used: usize,
    length: usize,
}

impl Receiver {
    pub(super) const fn new() -> Self {
        Self {
            #[cfg(feature = "ethernet")]
            provisioned: false,
            bytes: [0; BUFFER],
            high: None,
            used: 0,
            length: 0,
        }
    }

    pub(super) fn poll(&mut self, owner: LocalAddress, system: LocalAddress) {
        #[cfg(feature = "ethernet")]
        if self.provisioned && !cfg!(feature = "swim") {
            return;
        }
        let base = physical_to_virtual(crate::platform::current::PL011_UART_PHYSICAL_BASE_ADDRESS);
        for _ in 0..256 {
            // SAFETY: Boot maps PL011 as device memory. This actor exclusively
            // owns its input during the opt-in discovery drill.
            let Some(byte) = (unsafe { pl011_console::read_byte(base) }) else {
                break;
            };
            if self.length == 0 {
                self.length = if cfg!(feature = "swim") {
                    let Some(high) = self.high.take() else {
                        self.high = Some(byte);
                        continue;
                    };
                    usize::from(u16::from_be_bytes([high, byte]))
                } else {
                    usize::from(byte)
                };
                if self.length == 0 || self.length > BUFFER {
                    stop("invalid launch record length");
                }
                continue;
            }
            let Some(slot) = self.bytes.get_mut(self.used) else {
                stop("discovery framing")
            };
            *slot = byte;
            self.used += 1;
            if self.used == self.length {
                let (frame, _) = self.bytes.split_at(self.length);
                #[cfg(feature = "ethernet")]
                if !self.provisioned && !valid_configuration(frame.len()) {
                    stop("invalid discovery configuration");
                }
                // Only the private launcher can request departure or rotate
                // a single peer session after provisioning.
                #[cfg(feature = "swim")]
                let correlation = if self.provisioned {
                    match frame {
                        b"L" => 20,
                        [b'R', ..] if frame.len() == 6 => 21,
                        [b'K', ..] if frame.len() == 6 => 26,
                        b"G" => 24,
                        [b'Z', ..] => 40,
                        [b'P', 0 | 1] => 29,
                        [b'Q', 0 | 1] => 30,
                        [b'S' | b'V', ..] if frame.len() == 34 => 32,
                        [b'V', ..] if frame.len() == 67 => 32,
                        [b'H' | b'J', ..] if frame.len() == 34 => 37,
                        [b'T', 0..=11] => 33,
                        b"D" | b"F" => 34,
                        [b'C', 0..=11] => 36,
                        [b'A', ..] if frame.len() == 35 => 27,
                        _ => stop("invalid membership control"),
                    }
                } else {
                    0
                };
                #[cfg(not(feature = "swim"))]
                let correlation = if cfg!(feature = "remote") { 5 } else { 0 };
                let metadata = MessageMetadata {
                    sender: owner,
                    tag: DISCOVERY_LINK,
                    correlation,
                };
                tell_actor(system, metadata, frame)
                    .unwrap_or_else(|_| stop("discovery input failed"));
                #[cfg(feature = "ethernet")]
                {
                    self.bytes.fill(0);
                    self.used = 0;
                    self.length = 0;
                    self.provisioned = true;
                    break;
                }
                #[cfg(not(feature = "ethernet"))]
                {
                    self.used = 0;
                    self.length = 0;
                }
            }
        }
    }
}
