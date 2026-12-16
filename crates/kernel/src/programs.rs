//! The programs built into the kernel image, which `SpawnActor` can start by number.
//!
//! There is one today: Genesis. Anything else must wait for a way to load a program from outside
//! the kernel, such as a sealed Scroll holding an ELF image.

use foundation::supervision::{
    GENESIS_PROGRAM as GENESIS_PROGRAM_NUMBER, PING_PROGRAM as PING_PROGRAM_NUMBER,
};

/// Genesis, the root actor, embedded at build time by xtask.
pub static GENESIS_PROGRAM: &[u8] = include_bytes!(env!("GENESIS_ELF_PATH"));

/// Ping, the strand ping-pong actor, embedded at build time by xtask.
pub static PING_PROGRAM: &[u8] = include_bytes!(env!("PING_ELF_PATH"));

/// The image of the program with `number`, if the kernel has one.
#[must_use]
pub fn program_image(number: u64) -> Option<&'static [u8]> {
    match number {
        GENESIS_PROGRAM_NUMBER => Some(GENESIS_PROGRAM),
        PING_PROGRAM_NUMBER => Some(PING_PROGRAM),
        _ => None,
    }
}
