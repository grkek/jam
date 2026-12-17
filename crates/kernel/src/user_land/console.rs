//! The kernel steward owns the EL0 root. User service policy stays at EL0.

#[cfg(not(feature = "raspberry-pi-4"))]
mod disk;
#[cfg(feature = "ethernet")]
mod ethernet;
#[cfg(feature = "discovery")]
mod link;

use crate::{
    actors::{control_block::State, divider::root_configuration, inbox::MessageMetadata, table},
    architecture::aarch64::{
        early_console::EarlyConsole, power_interface::halt_machine, processor,
    },
    error, information,
    messaging::{delivery::tell_actor, kernel_inbox},
    programs::GENESIS_PROGRAM,
};
use foundation::{
    actor::{Actor, Image},
    address::LocalAddress,
    device_tree::PowerStateCoordinationInterfaceConduit,
    user_land::{KERNEL_STEWARD, ONLINE, REBUILT, REPAIRED, START, STATUS, SYSTEM, SYSTEM_STEWARD},
};

/// Signed membership and application frames can fill an Ethernet payload.
const STEWARD_RECORD_BYTES: usize = 1500;

/// Interval between SWIM supervisor timer ticks (25 ms).
#[cfg(feature = "swim")]
const SWIM_TICK_NANOSECONDS: u64 = 25_000_000;

/// Publish the kernel steward. It creates the user root on its own kernel stack.
///
/// # Errors
/// Returns a boot error if no actor slot can be prepared.
pub fn start(_conduit: Option<PowerStateCoordinationInterfaceConduit>) -> Result<(), &'static str> {
    table::enqueue(Actor::new(
        KERNEL_STEWARD,
        root_configuration(),
        Image::Kernel(supervise),
    ))
    .map_err(|_| "kernel steward could not be started")?;
    Ok(())
}

fn stop(reason: &str) -> ! {
    error!(EarlyConsole, "Fatal: kernel steward: {reason}");
    halt_machine()
}

fn start_system_steward(owner: LocalAddress) -> LocalAddress {
    let system = table::enqueue(
        Actor::new(
            SYSTEM_STEWARD,
            root_configuration(),
            Image::Elf(GENESIS_PROGRAM),
        )
        .with_parent(owner),
    )
    .unwrap_or_else(|_| stop("system steward spawn failed"));

    let _ = table::with_control_block(owner.slot_index() as usize, |actor| actor.child_count = 1);
    let metadata = MessageMetadata {
        sender: owner,
        tag: START,
        correlation: SYSTEM,
    };
    tell_actor(system, metadata, &[]).unwrap_or_else(|_| stop("system steward bootstrap failed"));
    system
}

fn system_is_alive(system: LocalAddress) -> bool {
    table::with_control_block(system.slot_index() as usize, |actor| {
        actor.generation_counter == system.generation_counter()
            && !matches!(actor.state, State::Free | State::Exiting)
    }) == Some(true)
}

#[cfg(feature = "swim")]
fn deliver_entropy(owner: LocalAddress, system: LocalAddress) {
    let mut seed = ethernet::entropy();
    tell_actor(
        system,
        MessageMetadata {
            sender: owner,
            tag: foundation::user_land::DISCOVERY_LINK,
            correlation: 23,
        },
        &seed,
    )
    .unwrap_or_else(|_| stop("entropy delivery failed"));
    seed.fill(0);
    information!(EarlyConsole, "VirtIO entropy ready");
}

#[cfg(feature = "swim")]
fn maybe_tick_swim(owner: LocalAddress, system: LocalAddress, next_tick: &mut u64) {
    let now = crate::system_calls::execution_calls::monotonic_nanoseconds();
    if now >= *next_tick {
        *next_tick = now.saturating_add(SWIM_TICK_NANOSECONDS);
        let _ = tell_actor(
            system,
            MessageMetadata {
                sender: owner,
                tag: foundation::user_land::DISCOVERY_LINK,
                correlation: 7,
            },
            &[],
        );
    }
}

#[cfg(not(feature = "raspberry-pi-4"))]
fn handle_disk(
    disk: &mut disk::Disk,
    owner: LocalAddress,
    metadata: MessageMetadata<LocalAddress>,
    frame: &[u8],
) -> bool {
    disk.handle(owner, metadata, frame)
}

#[cfg(feature = "discovery")]
fn handle_discovery(
    #[cfg(feature = "ethernet")] network: &mut ethernet::Network,
    system: LocalAddress,
    metadata: &MessageMetadata<LocalAddress>,
    frame: &[u8],
) {
    if metadata.sender != system || metadata.tag != foundation::user_land::DISCOVERY_LINK {
        return;
    }

    #[cfg(feature = "ethernet")]
    if metadata.correlation == 1 {
        #[cfg(feature = "swim")]
        {
            network.beacon(frame);
            return;
        }
        #[cfg(not(feature = "swim"))]
        network.announce(frame);
    }

    #[cfg(feature = "remote")]
    if metadata.correlation == 5 && frame.is_empty() {
        network.enable_handshake();
        return;
    }

    #[cfg(feature = "remote")]
    if metadata.correlation == 3 {
        network.unicast(frame);
        return;
    }

    #[cfg(feature = "swim")]
    if let Ok(station) = u8::try_from(
        metadata
            .correlation
            .saturating_sub(foundation::user_land::STATION_BASE),
    ) {
        if station > 0 && usize::from(station) <= foundation::user_land::STATION_LIMIT {
            network.probe(station, frame);
            return;
        }
    }

    link::transmit(metadata.correlation, frame);
}

fn handle_status(system: LocalAddress, metadata: &MessageMetadata<LocalAddress>, frame: &[u8]) {
    if frame.len() != 24 || metadata.sender != system || metadata.tag != STATUS {
        return;
    }

    let mut addresses = frame.chunks_exact(8).map(|word| {
        let Ok(bytes) = word.try_into() else {
            unreachable!()
        };
        LocalAddress::from_packed(u64::from_le_bytes(bytes))
    });

    if let (Some(genesis), Some(registry), Some(observatory)) =
        (addresses.next(), addresses.next(), addresses.next())
    {
        match metadata.correlation {
            ONLINE => information!(
                EarlyConsole,
                "Userland ready: Genesis {genesis}, Registry {registry}, Observatory {observatory}"
            ),
            REPAIRED => information!(
                EarlyConsole,
                "Service recovery passed: Genesis {genesis}, unchanged Registry {registry}, replacement Observatory {observatory}"
            ),
            REBUILT => information!(
                EarlyConsole,
                "Supervision recovery passed: replacement Genesis {genesis}, Registry {registry}, Observatory {observatory}"
            ),
            _ => {}
        }
    }
}

extern "C" fn supervise() -> ! {
    let owner =
        table::find_actor_by_name(KERNEL_STEWARD).unwrap_or_else(|| stop("missing kernel steward"));
    information!(EarlyConsole, "Kernel Steward started as {owner}");

    #[cfg(feature = "ethernet")]
    let mut network = ethernet::Network::new();
    #[cfg(not(feature = "raspberry-pi-4"))]
    let mut disk = disk::Disk::new();

    let system = start_system_steward(owner);
    #[cfg(feature = "swim")]
    deliver_entropy(owner, system);
    information!(EarlyConsole, "System Steward started as {system}");

    #[cfg(feature = "discovery")]
    let mut receiver = link::Receiver::new();
    #[cfg(feature = "swim")]
    let mut next_tick = 0_u64;

    let mut record = [0_u8; STEWARD_RECORD_BYTES];

    loop {
        #[cfg(feature = "discovery")]
        receiver.poll(owner, system);
        #[cfg(feature = "ethernet")]
        network.poll(owner, system);
        #[cfg(feature = "swim")]
        maybe_tick_swim(owner, system, &mut next_tick);

        // The polling receive reads the current slot. Do not migrate during that operation.
        let mask = processor::mask_interrupts();
        let delivery = kernel_inbox::receive(&mut record);
        processor::restore_interrupts(mask);

        if let Some((metadata, length)) = delivery {
            let frame = record.get(..length).unwrap_or(&[]);

            #[cfg(not(feature = "raspberry-pi-4"))]
            if handle_disk(&mut disk, owner, metadata, frame) {
                continue;
            }

            #[cfg(feature = "discovery")]
            handle_discovery(
                #[cfg(feature = "ethernet")]
                &mut network,
                system,
                &metadata,
                frame,
            );

            handle_status(system, &metadata, frame);
        }

        if !system_is_alive(system) {
            stop("system steward ended");
        }

        kernel_inbox::wait_for_request_or_interrupt();
    }
}
