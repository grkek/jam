//! Each live actor owns a contiguous kernel stack from spawn through final reclamation.
//! A parked actor keeps its saved trap frame here. Free slots own no stack frames.

use crate::{
    architecture::aarch64::exceptions::TrapFrame,
    memory::{
        address_translation::physical_to_virtual,
        frame_allocator::{FRAME_BYTE_COUNT, FrameAllocator},
    },
};

/// Size of each live actor's kernel stack.
pub const KERNEL_STACK_BYTE_COUNT: usize = 16 * 1024;
const FRAMES_PER_STACK: usize = KERNEL_STACK_BYTE_COUNT / FRAME_BYTE_COUNT;
const SAVED_STATE_EL1_WITH_INTERRUPTS: u64 = 0b0101;
const SAVED_STATE_EL0_WITH_INTERRUPTS: u64 = 0b0000;

const _: () = assert!(KERNEL_STACK_BYTE_COUNT % FRAME_BYTE_COUNT == 0);
const _: () = assert!(size_of::<TrapFrame>() <= KERNEL_STACK_BYTE_COUNT);
const _: () = assert!(size_of::<TrapFrame>() % 16 == 0 && FRAME_BYTE_COUNT % 16 == 0);

/// Exclusive ownership of one stack. Its base is independent of the saved stack pointer.
#[must_use = "retain the stack in the actor or release it before abandoning the spawn"]
pub struct KernelStack {
    physical_base: usize,
}

impl KernelStack {
    /// Claims a complete run or leaves the frame allocator unchanged.
    pub fn allocate(allocator: &mut FrameAllocator) -> Option<Self> {
        let physical_base = allocator.allocate_contiguous_frames(FRAMES_PER_STACK)?;
        Some(Self { physical_base })
    }

    /// Checks the entire saved frame before dispatch dereferences it.
    #[must_use]
    pub fn contains_frame(&self, address: usize) -> bool {
        let base = physical_to_virtual(self.physical_base);
        address % 16 == 0
            && address.wrapping_sub(base) <= KERNEL_STACK_BYTE_COUNT - size_of::<TrapFrame>()
    }

    /// Clears a newly allocated stack and installs the first trap frame.
    /// A user stack selects EL0. A kernel actor resumes at EL1 on this stack.
    pub fn prepare(&mut self, entry_point: usize, user_stack_top: Option<usize>) -> usize {
        let base = physical_to_virtual(self.physical_base);
        let frame_address = base + KERNEL_STACK_BYTE_COUNT - size_of::<TrapFrame>();
        let frame = TrapFrame {
            general_registers: [0; 31],
            exception_link_register: entry_point as u64,
            saved_program_status_register: if user_stack_top.is_some() {
                SAVED_STATE_EL0_WITH_INTERRUPTS
            } else {
                SAVED_STATE_EL1_WITH_INTERRUPTS
            },
            exception_syndrome_register: 0,
            fault_address_register: 0,
            vector_index: 0,
            stack_pointer_el0: user_stack_top.unwrap_or_default() as u64,
            _padding: 0,
        };
        // SAFETY: The allocator granted exclusive, contiguous, direct-mapped frames.
        // No core can resume this unpublished stack. The frame fits and is aligned.
        unsafe {
            core::ptr::write_bytes(base as *mut u8, 0, KERNEL_STACK_BYTE_COUNT);
            (frame_address as *mut TrapFrame).write(frame);
        }
        frame_address
    }

    /// Returns an unpublished or quiescent stack. The caller must have removed
    /// its saved frame from the actor before any of these pages can be reused.
    ///
    /// # Panics
    ///
    /// An unallocated or protected page indicates corrupted ownership.
    pub fn release(self, allocator: &mut FrameAllocator) {
        for offset in 0..FRAMES_PER_STACK {
            let address = self.physical_base + offset * FRAME_BYTE_COUNT;
            assert!(
                allocator.free_frame(address).is_ok(),
                "invalid kernel stack frame {address:#x}"
            );
        }
    }
}
