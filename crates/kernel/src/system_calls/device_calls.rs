//! `MapDeviceMemory` and `UnmapDeviceMemory`.
//!
//! ABI: Map takes x0=grant index and returns in x1 the mapped address. Unmap takes x0=that
//! address. Translation tables are kept until the address space is destroyed, and device
//! pages are never given to the frame allocator.

use foundation::{
    page_table_entry::{PAGE_BYTE_COUNT, PageAttributes},
    system_call::{STATUS_REGISTER, VALUE_REGISTER},
    system_call_status::SystemCallStatus,
};

use crate::{
    actors::table::with_control_block,
    architecture::aarch64::{
        exceptions::TrapFrame, memory_management_unit::invalidate_address_space_identifier,
    },
    memory::{address_space::AddressSpace, frame_allocator::with_frame_allocator},
    scheduling::core_local::{NO_ACTOR, current_core_local},
};

type CallResult = Result<usize, SystemCallStatus>;

fn current_slot() -> CallResult {
    current_core_local()
        .map(|core| core.current_slot_index())
        .filter(|&slot| slot != NO_ACTOR)
        .ok_or(SystemCallStatus::InvalidArgument)
}

/// Clears `page_count` entries and removes cached translations on every core.
fn unmap_pages(space: &mut AddressSpace, identifier: u16, address: usize, page_count: usize) {
    for page in 0..page_count {
        let _device_address = space.unmap_page(address + page * PAGE_BYTE_COUNT);
    }
    // SAFETY: Publishes the cleared entries before the TLB invalidation.
    unsafe { core::arch::asm!("dsb ishst", options(nostack, preserves_flags)) };
    invalidate_address_space_identifier(identifier);
}

fn map(index: usize) -> CallResult {
    with_control_block(current_slot()?, |actor| {
        let (region, address) = actor
            .device_grants
            .unmapped(index)
            .ok_or(SystemCallStatus::InvalidArgument)?;
        let identifier = actor.address_space_identifier;
        let space = actor
            .address_space
            .as_mut()
            .ok_or(SystemCallStatus::InvalidArgument)?;
        with_frame_allocator(|frames| {
            for page in 0..region.page_count {
                let offset = page * PAGE_BYTE_COUNT;
                if space
                    .map_page(
                        frames,
                        address + offset,
                        region.physical_address + offset,
                        PageAttributes::user_device(),
                    )
                    .is_err()
                {
                    unmap_pages(space, identifier, address, page);
                    return Err(SystemCallStatus::BudgetExhausted);
                }
            }
            // SAFETY: Makes the new entries visible to the table walker before EL0 resumes.
            unsafe { core::arch::asm!("dsb ishst", "isb", options(nostack, preserves_flags)) };
            Ok(())
        })
        .ok_or(SystemCallStatus::BudgetExhausted)??;
        actor.device_grants.set_mapped(index, true);
        Ok(address)
    })
    .ok_or(SystemCallStatus::InvalidArgument)?
}

fn unmap(address: usize) -> CallResult {
    with_control_block(current_slot()?, |actor| {
        let (index, region) = actor
            .device_grants
            .mapped_at(address)
            .ok_or(SystemCallStatus::InvalidArgument)?;
        let identifier = actor.address_space_identifier;
        let space = actor
            .address_space
            .as_mut()
            .ok_or(SystemCallStatus::InvalidArgument)?;
        unmap_pages(space, identifier, address, region.page_count);
        actor.device_grants.set_mapped(index, false);
        #[cfg(feature = "device-test")]
        report_cycle();
        Ok(0)
    })
    .ok_or(SystemCallStatus::InvalidArgument)?
}

#[cfg(feature = "device-test")]
fn report_cycle() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static CYCLES: AtomicUsize = AtomicUsize::new(0);
    let cycle = CYCLES.fetch_add(1, Ordering::Relaxed) + 1;
    if cycle == 1 || cycle == 10_000 {
        let free = with_frame_allocator(|frames| frames.free_frame_count());
        crate::information!(
            crate::EarlyConsole,
            "Device test: {cycle} unmaps, free frames {free:?}"
        );
    }
}

fn finish(frame: &mut TrapFrame, result: CallResult) {
    let (status, value) = match result {
        Ok(value) => (SystemCallStatus::Accepted, value as u64),
        Err(status) => (status, 0),
    };
    frame.general_registers[usize::from(STATUS_REGISTER)] = status.number();
    frame.general_registers[usize::from(VALUE_REGISTER)] = value;
}

/// `MapDeviceMemory` handler.
pub fn map_device_memory(frame: &mut TrapFrame) {
    let result = usize::try_from(frame.general_registers[0])
        .map_err(|_| SystemCallStatus::InvalidArgument)
        .and_then(map);
    finish(frame, result);
}

/// `UnmapDeviceMemory` handler.
pub fn unmap_device_memory(frame: &mut TrapFrame) {
    let result = usize::try_from(frame.general_registers[0])
        .map_err(|_| SystemCallStatus::InvalidArgument)
        .and_then(unmap);
    finish(frame, result);
}
