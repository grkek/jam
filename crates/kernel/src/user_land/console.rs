//! The kernel steward owns the EL0 root. User service policy stays at EL0.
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

fn start_system(owner: LocalAddress) -> LocalAddress {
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

// Signed membership and application frames can fill an Ethernet payload.
const STEWARD_RECORD_BYTES: usize = 1500;

extern "C" fn supervise() -> ! {
    let owner =
        table::find_actor_by_name(KERNEL_STEWARD).unwrap_or_else(|| stop("missing kernel steward"));
    information!(EarlyConsole, "Kernel Steward started as {owner}");
    #[cfg(feature = "ethernet")]
    let mut network = ethernet::Network::new();
    let mut disk = disk::Disk::new();
    let system = start_system(owner);
    #[cfg(feature = "swim")]
    {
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
    information!(EarlyConsole, "System Steward started as {system}");
    #[cfg(feature = "discovery")]
    let mut receiver = link::Receiver::new();
    #[cfg(feature = "swim")]
    let mut next_tick = 0;
    loop {
        #[cfg(feature = "discovery")]
        receiver.poll(owner, system);
        #[cfg(feature = "ethernet")]
        network.poll(owner, system);
        #[cfg(feature = "swim")]
        {
            let now = crate::system_calls::execution_calls::monotonic_nanoseconds();
            if now >= next_tick {
                next_tick = now.saturating_add(25_000_000);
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
        // The polling receive reads the current slot. Do not migrate during that operation.
        let mask = processor::mask_interrupts();
        let mut record = [0u8; STEWARD_RECORD_BYTES];
        let delivery = kernel_inbox::receive(&mut record);
        if let Some((metadata, length)) = delivery {
            if disk.handle(owner, metadata, &record[..length]) {
                continue;
            }
        }
        processor::restore_interrupts(mask);
        #[cfg(feature = "discovery")]
        if let Some((metadata, length)) = &delivery {
            if metadata.sender == system && metadata.tag == foundation::user_land::DISCOVERY_LINK {
                let (frame, _) = record.split_at(*length);
                #[cfg(feature = "ethernet")]
                if metadata.correlation == 1 {
                    #[cfg(feature = "swim")]
                    {
                        network.beacon(frame);
                        continue;
                    }
                    #[cfg(not(feature = "swim"))]
                    network.announce(frame);
                }
                #[cfg(feature = "remote")]
                if metadata.correlation == 5 && frame.is_empty() {
                    network.enable_handshake();
                    continue;
                }
                #[cfg(feature = "remote")]
                if metadata.correlation == 3 {
                    network.unicast(frame);
                    continue;
                }
                #[cfg(feature = "swim")]
                if let Ok(station) = u8::try_from(
                    metadata
                        .correlation
                        .saturating_sub(foundation::user_land::STATION_BASE),
                ) {
                    if station > 0 && usize::from(station) <= foundation::user_land::STATION_LIMIT {
                        network.probe(station, frame);
                        continue;
                    }
                }
                link::transmit(metadata.correlation, frame);
            }
        }
        if let Some((metadata, 24)) = delivery {
            if metadata.sender == system && metadata.tag == STATUS {
                let mut addresses = record.chunks_exact(8).map(|word| {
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
        }
        let alive = table::with_control_block(system.slot_index() as usize, |actor| {
            actor.generation_counter == system.generation_counter()
                && !matches!(actor.state, State::Free | State::Exiting)
        });
        if alive != Some(true) {
            stop("system steward ended");
        }
        kernel_inbox::wait_for_request_or_interrupt();
    }
}
