//! Starts the system: one Genesis, which is the root of every other actor.

use foundation::{
    actor::{Actor, Image},
    device_tree::PowerStateCoordinationInterfaceConduit,
    name::Name,
};

use crate::{
    actors::{divider::root_configuration, supervision::designate_genesis, table},
    architecture::aarch64::early_console::EarlyConsole,
    information,
    programs::GENESIS_PROGRAM,
};

/// Starts normal userland.
///
/// Genesis is the one actor the kernel starts itself. It receives the machine's maximum budget,
/// which is how every other actor's budget is bounded: a parent can only hand down what it holds.
/// It is also designated as Genesis in the kernel's eyes, so it may terminate any actor and adopts
/// the children of parents that end before them.
///
/// # Errors
/// Fails when the actor table cannot take it, which on a freshly booted kernel means a
/// configuration the kernel was not built to support.
pub fn start(_conduit: Option<PowerStateCoordinationInterfaceConduit>) -> Result<(), &'static str> {
    let genesis = table::enqueue(Actor::new(
        Name::GENESIS,
        root_configuration(),
        Image::Elf(GENESIS_PROGRAM),
    ))
    .map_err(|_| "Genesis could not be started")?;
    designate_genesis(genesis);
    information!(EarlyConsole, "Genesis started as {genesis}");
    Ok(())
}
