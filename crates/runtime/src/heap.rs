//! A growable heap for actors, so `alloc` works inside an actor.
//!
//! The kernel gives each actor one contiguous region of pages that only ever grows at its end
//! (see `AllocatePages`). This heap treats that region as a single arena that gets longer, and
//! hands it out in two ways:
//!
//! * **Small blocks** (up to 1 KiB, 16-byte alignment) come from size classes. A freed block goes
//!   on its class's free list and is reused by the next allocation of that class. They are never
//!   coalesced, which keeps the common path to a pointer swap. A class with nothing free first
//!   tries to carve a block out of the large free list, and only then grows the bump region.
//! * **Large blocks** (everything else) come from an address-ordered free list with first-fit and
//!   coalescing. A free block that touches the end of the arena is handed back to the bump region.
//!
//! Everything is a multiple of 16 bytes, so every block can hold a free-list node.
//!
//! The [`Heap`] itself never talks to the kernel. It draws memory from a [`Source`], which is how
//! the host tests below exercise the real code against an ordinary array.

use core::{alloc::Layout, mem::size_of};

/// Every block's size and address are a multiple of this, so any free block can hold a node.
const GRANULE: usize = 16;

/// Largest block served from a size class.
const SMALL_LIMIT: usize = 1024;

/// Block sizes of the small classes, ascending.
const CLASS_SIZES: [usize; 14] = [
    16, 32, 48, 64, 80, 96, 112, 128, 192, 256, 384, 512, 768, 1024,
];

/// Strictest alignment the heap supports: one page, which is also the arena's own alignment.
const MAXIMUM_ALIGNMENT: usize = 4096;

/// Bytes in a free-list node's second word.
const WORD: usize = size_of::<usize>();

/// Hands the heap more memory when its arena is full.
pub trait Source {
    /// Adds at least `minimum_bytes` to the end of the arena and returns where the new memory
    /// starts and how many bytes it holds.
    ///
    /// `heap_bytes` is how large the arena is now, so an implementation can grow geometrically.
    /// The new memory must begin exactly where the previous memory ended, except for the first
    /// call. Returns `None` when no more can be had.
    fn grow(&mut self, minimum_bytes: usize, heap_bytes: usize) -> Option<(usize, usize)>;
}

/// The allocator's state. All of its memory comes from a [`Source`].
#[derive(Debug)]
pub struct Heap {
    /// First byte of the arena, or zero before the first growth.
    start: usize,
    /// First byte the bump region has not handed out.
    top: usize,
    /// First byte past the arena.
    end: usize,
    /// Head of each small class's free list, or zero.
    small: [usize; CLASS_SIZES.len()],
    /// Head of the address-ordered large free list, or zero.
    large: usize,
}

impl Default for Heap {
    fn default() -> Self {
        Self::new()
    }
}

/// Rounds `value` up to a multiple of `alignment`, which must be a power of two.
const fn round_up(value: usize, alignment: usize) -> Option<usize> {
    match value.checked_add(alignment - 1) {
        Some(sum) => Some(sum & !(alignment - 1)),
        None => None,
    }
}

/// The size a layout is actually served with, a multiple of [`GRANULE`].
const fn block_size(layout: Layout) -> Option<usize> {
    let size = if layout.size() == 0 { 1 } else { layout.size() };
    round_up(size, GRANULE)
}

/// The small class that serves `size`, if it is small enough.
fn class_of(size: usize) -> Option<usize> {
    CLASS_SIZES.iter().position(|&class| class >= size)
}

/// Whether `layout` is served from a size class.
fn is_small(layout: Layout, size: usize) -> bool {
    layout.align() <= GRANULE && size <= SMALL_LIMIT
}

/// Reads the word at `address`.
///
/// # Safety
/// `address` must be word-aligned memory the heap owns.
unsafe fn read_word(address: usize) -> usize {
    // SAFETY: The caller guarantees the address is aligned memory owned by the heap.
    unsafe { (address as *const usize).read() }
}

/// Writes the word at `address`.
///
/// # Safety
/// `address` must be word-aligned memory the heap owns.
unsafe fn write_word(address: usize, value: usize) {
    // SAFETY: The caller guarantees the address is aligned memory owned by the heap.
    unsafe { (address as *mut usize).write(value) };
}

/// A large free block's size, stored in its first word.
///
/// # Safety
/// `node` must be the start of a free large block.
unsafe fn node_size(node: usize) -> usize {
    // SAFETY: Forwarded from the caller.
    unsafe { read_word(node) }
}

/// The next large free block, stored in its second word, or zero.
///
/// # Safety
/// `node` must be the start of a free large block.
unsafe fn node_next(node: usize) -> usize {
    // SAFETY: Forwarded from the caller; a free block is at least 16 bytes.
    unsafe { read_word(node + WORD) }
}

/// Sets a free large block's size.
///
/// # Safety
/// `node` must be the start of a block of at least 16 bytes the heap owns.
unsafe fn set_node_size(node: usize, size: usize) {
    // SAFETY: Forwarded from the caller.
    unsafe { write_word(node, size) };
}

/// Sets a free large block's successor.
///
/// # Safety
/// `node` must be the start of a block of at least 16 bytes the heap owns.
unsafe fn set_node_next(node: usize, next: usize) {
    // SAFETY: Forwarded from the caller.
    unsafe { write_word(node + WORD, next) };
}

impl Heap {
    /// An empty heap. It owns no memory until the first allocation asks its source for some.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            start: 0,
            top: 0,
            end: 0,
            small: [0; CLASS_SIZES.len()],
            large: 0,
        }
    }

    /// Bytes of address space the heap has taken from its source.
    #[must_use]
    pub const fn arena_bytes(&self) -> usize {
        self.end - self.start
    }

    /// Bytes between the arena's start and the first byte the bump region has not handed out.
    ///
    /// This includes free blocks, so it is the heap's high-water footprint rather than its live use.
    #[must_use]
    pub const fn reached_bytes(&self) -> usize {
        self.top - self.start
    }

    /// Allocates memory for `layout`, or returns null when it cannot be had.
    ///
    /// # Safety
    /// Every byte the `source` has ever handed out must stay valid, writable and exclusively the
    /// heap's for as long as the heap is used, and `source` must follow the contract of
    /// [`Source::grow`].
    pub unsafe fn allocate<S: Source>(&mut self, layout: Layout, source: &mut S) -> *mut u8 {
        let Some(size) = block_size(layout) else {
            return core::ptr::null_mut();
        };
        let alignment = layout.align();
        if alignment > MAXIMUM_ALIGNMENT {
            return core::ptr::null_mut();
        }

        if is_small(layout, size) {
            let Some(class) = class_of(size) else {
                return core::ptr::null_mut();
            };
            let Some(block) = CLASS_SIZES.get(class).copied() else {
                return core::ptr::null_mut();
            };
            if let Some(head) = self.small.get(class).copied().filter(|&head| head != 0) {
                // SAFETY: A free small block's first word holds the next free block.
                let next = unsafe { read_word(head) };
                if let Some(slot) = self.small.get_mut(class) {
                    *slot = next;
                }
                return head as *mut u8;
            }
            // A small request may use space freed as a large block, or an alignment gap, before
            // the arena is made to grow. Without this, mixed workloads would leak that space.
            // SAFETY: Large blocks on the list are heap-owned and at least 16 bytes.
            if let Some(address) = unsafe { self.take_large(block, GRANULE) } {
                return address as *mut u8;
            }
            // SAFETY: Forwarded from the caller.
            return unsafe { self.bump(block, GRANULE, source) };
        }

        // SAFETY: Large blocks on the list are heap-owned and at least 16 bytes.
        if let Some(address) = unsafe { self.take_large(size, alignment) } {
            return address as *mut u8;
        }
        // SAFETY: Forwarded from the caller.
        unsafe { self.bump(size, alignment, source) }
    }

    /// Returns memory to the heap.
    ///
    /// # Safety
    /// `pointer` must have come from [`Self::allocate`] on this heap with this same `layout`, and
    /// must not be used afterwards.
    pub unsafe fn deallocate(&mut self, pointer: *mut u8, layout: Layout) {
        let Some(size) = block_size(layout) else {
            return;
        };
        let address = pointer as usize;
        if is_small(layout, size) {
            let Some(class) = class_of(size) else {
                return;
            };
            let Some(head) = self.small.get(class).copied() else {
                return;
            };
            // SAFETY: The block is at least 16 bytes and now belongs to the heap again.
            unsafe { write_word(address, head) };
            if let Some(slot) = self.small.get_mut(class) {
                *slot = address;
            }
            return;
        }
        // SAFETY: The block is at least 16 bytes and now belongs to the heap again.
        unsafe { self.insert_large(address, size) };
    }

    /// Takes `size` bytes aligned to `alignment` from the end of the arena, growing it if needed.
    ///
    /// # Safety
    /// Forwarded from [`Self::allocate`].
    unsafe fn bump<S: Source>(&mut self, size: usize, alignment: usize, source: &mut S) -> *mut u8 {
        loop {
            let Some(aligned) = round_up(self.top, alignment) else {
                return core::ptr::null_mut();
            };
            let Some(new_top) = aligned.checked_add(size) else {
                return core::ptr::null_mut();
            };
            if self.end != 0 && new_top <= self.end {
                let gap = aligned - self.top;
                if gap > 0 {
                    // SAFETY: The gap is a multiple of 16 inside the arena and unused.
                    unsafe { self.insert_large(self.top, gap) };
                }
                self.top = new_top;
                return aligned as *mut u8;
            }

            // Room for the request plus whatever alignment padding the new memory may need.
            let needed = new_top.saturating_sub(self.end).saturating_add(alignment);
            let Some((address, bytes)) = source.grow(needed, self.arena_bytes()) else {
                return core::ptr::null_mut();
            };
            if self.end == 0 {
                self.start = address;
                self.top = address;
                self.end = address.saturating_add(bytes);
            } else if address == self.end {
                self.end = self.end.saturating_add(bytes);
            } else {
                // The source broke its contiguity promise. Using the memory would corrupt
                // the arena's accounting, so refuse rather than guess.
                return core::ptr::null_mut();
            }
        }
    }

    /// Finds the first large free block that holds `size` bytes at `alignment`, and carves it.
    ///
    /// # Safety
    /// The large free list must be intact.
    unsafe fn take_large(&mut self, size: usize, alignment: usize) -> Option<usize> {
        let mut previous = 0;
        let mut current = self.large;
        while current != 0 {
            // SAFETY: `current` is a free large block on the list.
            let (block_bytes, next) = unsafe { (node_size(current), node_next(current)) };
            let aligned = round_up(current, alignment)?;
            let block_end = current + block_bytes;
            if aligned
                .checked_add(size)
                .is_some_and(|end| end <= block_end)
            {
                // Unlink the block, then give back whatever the request did not use.
                if previous == 0 {
                    self.large = next;
                } else {
                    // SAFETY: `previous` is a free large block on the list.
                    unsafe { set_node_next(previous, next) };
                }
                let back_start = aligned + size;
                if aligned > current {
                    // SAFETY: The front leftover is a multiple of 16 bytes inside the block.
                    unsafe { self.insert_large(current, aligned - current) };
                }
                if block_end > back_start {
                    // SAFETY: The back leftover is a multiple of 16 bytes inside the block.
                    unsafe { self.insert_large(back_start, block_end - back_start) };
                }
                return Some(aligned);
            }
            previous = current;
            current = next;
        }
        None
    }

    /// Adds a free block to the large list, merging with free neighbours.
    ///
    /// A block that ends where the bump region begins is given back to the bump region instead.
    ///
    /// # Safety
    /// `address..address + size` must be unused heap memory of at least 16 bytes, aligned to 16.
    unsafe fn insert_large(&mut self, address: usize, size: usize) {
        let mut previous = 0;
        let mut current = self.large;
        // SAFETY: Every node reached from the head is a free large block.
        unsafe {
            while current != 0 && current < address {
                previous = current;
                current = node_next(current);
            }

            let mut length = size;
            let mut next = current;
            if next != 0 && address + length == next {
                length += node_size(next);
                next = node_next(next);
            }

            let start = if previous != 0 && previous + node_size(previous) == address {
                // The predecessor swallows the new block and keeps its place in the list.
                length += node_size(previous);
                set_node_size(previous, length);
                set_node_next(previous, next);
                previous
            } else {
                set_node_size(address, length);
                set_node_next(address, next);
                if previous == 0 {
                    self.large = address;
                } else {
                    set_node_next(previous, address);
                }
                address
            };

            if start + length == self.top {
                self.release_tail(start);
            }
        }
    }

    /// Unlinks the free block at `block` and gives its memory back to the bump region.
    ///
    /// # Safety
    /// `block` must be the last node of the list and end exactly at `top`.
    unsafe fn release_tail(&mut self, block: usize) {
        let mut previous = 0;
        let mut current = self.large;
        // SAFETY: Every node reached from the head is a free large block.
        unsafe {
            while current != 0 && current != block {
                previous = current;
                current = node_next(current);
            }
            if current == 0 {
                return;
            }
            let next = node_next(current);
            if previous == 0 {
                self.large = next;
            } else {
                set_node_next(previous, next);
            }
        }
        self.top = block;
    }
}

/// Bytes in one kernel page.
const PAGE_BYTES: usize = 4096;

/// Fewest pages one growth asks the kernel for, so tiny allocations do not each cost a call.
const MINIMUM_GROWTH_PAGES: usize = 16;

/// Memory from the kernel's growable page region, the real [`Source`] inside an actor.
///
/// Each growth asks for at least half the arena's current size again, so the number of kernel
/// calls grows with the logarithm of the heap rather than with its size. When that much is not
/// available, it retries with exactly what the allocation needs.
#[derive(Clone, Copy, Debug, Default)]
pub struct KernelPages;

impl Source for KernelPages {
    fn grow(&mut self, minimum_bytes: usize, heap_bytes: usize) -> Option<(usize, usize)> {
        let minimum_pages = minimum_bytes.div_ceil(PAGE_BYTES).max(1);
        let preferred_pages = minimum_pages
            .max(MINIMUM_GROWTH_PAGES)
            .max(heap_bytes / PAGE_BYTES / 2);
        let mut attempt = preferred_pages;
        loop {
            if let Ok(pages) = crate::allocator::allocate_pages(attempt) {
                return Some((pages.start_address(), attempt.checked_mul(PAGE_BYTES)?));
            }
            if attempt == minimum_pages {
                return None;
            }
            attempt = minimum_pages;
        }
    }
}

/// A [`Heap`] behind a lock, usable as the global allocator.
///
/// Actors run one thread of execution, so the lock is never contended today. It costs one
/// atomic operation and keeps the allocator sound if an actor ever gains a second thread.
pub struct ActorHeap {
    locked: core::sync::atomic::AtomicBool,
    heap: core::cell::UnsafeCell<Heap>,
}

// SAFETY: Every access to the inner heap happens while holding `locked`.
unsafe impl Sync for ActorHeap {}

impl ActorHeap {
    /// An empty heap that takes memory from the kernel on first use.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            locked: core::sync::atomic::AtomicBool::new(false),
            heap: core::cell::UnsafeCell::new(Heap::new()),
        }
    }

    fn with<R>(&self, action: impl FnOnce(&mut Heap) -> R) -> R {
        use core::sync::atomic::Ordering;
        while self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: Holding the lock makes this the only reference to the heap.
        let result = action(unsafe { &mut *self.heap.get() });
        self.locked.store(false, Ordering::Release);
        result
    }

    /// How large the arena is and how far the bump region has reached, both in bytes.
    #[must_use]
    pub fn statistics(&self) -> (usize, usize) {
        self.with(|heap| (heap.arena_bytes(), heap.reached_bytes()))
    }
}

impl Default for ActorHeap {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: `Heap::allocate` and `deallocate` uphold the `GlobalAlloc` contract for blocks they
// hand out, and `KernelPages` supplies exclusive, contiguous, writable memory from the kernel.
unsafe impl core::alloc::GlobalAlloc for ActorHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `KernelPages` satisfies the heap's source contract.
        self.with(|heap| unsafe { heap.allocate(layout, &mut KernelPages) })
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: The caller promises `pointer` came from `alloc` with this `layout`.
        self.with(|heap| unsafe { heap.deallocate(pointer, layout) });
    }
}

/// The heap every actor binary gets. It only touches memory when something allocates.
///
/// Gated to bare metal so host test binaries keep the host's own allocator.
#[cfg(target_os = "none")]
#[global_allocator]
static ACTOR_HEAP: ActorHeap = ActorHeap::new();

/// The running actor's heap size and reach in bytes: `(arena, reached)`.
#[cfg(target_os = "none")]
#[must_use]
pub fn statistics() -> (usize, usize) {
    ACTOR_HEAP.statistics()
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{vec, vec::Vec};

    use super::*;

    /// One page, aligned like a page, so a `Vec` of them is a page-aligned arena.
    ///
    /// The bytes are only ever touched through raw pointers the heap hands out, never by name.
    #[derive(Clone, Copy)]
    #[repr(align(4096))]
    struct Page(#[allow(dead_code)] [u8; 4096]);

    /// Hands out an ordinary array a few pages at a time, the way the kernel grows a region.
    struct Arena {
        memory: Vec<Page>,
        granted_pages: usize,
        /// Pages the source will ever give, standing in for a memory budget.
        limit_pages: usize,
        /// Bytes asked for on each growth, to check the heap asks for sensible amounts.
        requests: Vec<usize>,
    }

    impl Arena {
        fn new(limit_pages: usize) -> Self {
            Self {
                memory: vec![Page([0; 4096]); limit_pages],
                granted_pages: 0,
                limit_pages,
                requests: Vec::new(),
            }
        }

        fn base(&mut self) -> usize {
            self.memory.as_mut_ptr() as usize
        }
    }

    impl Source for Arena {
        fn grow(&mut self, minimum_bytes: usize, _heap_bytes: usize) -> Option<(usize, usize)> {
            self.requests.push(minimum_bytes);
            let pages = minimum_bytes.div_ceil(4096).max(1);
            if self.granted_pages + pages > self.limit_pages {
                return None;
            }
            let address = self.base() + self.granted_pages * 4096;
            self.granted_pages += pages;
            Some((address, pages * 4096))
        }
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    fn allocate(heap: &mut Heap, arena: &mut Arena, size: usize, align: usize) -> *mut u8 {
        // SAFETY: The arena hands out exclusive, contiguous, page-aligned memory.
        unsafe { heap.allocate(layout(size, align), arena) }
    }

    fn free(heap: &mut Heap, pointer: *mut u8, size: usize, align: usize) {
        // SAFETY: Every caller passes a pointer from `allocate` with the same layout.
        unsafe { heap.deallocate(pointer, layout(size, align)) };
    }

    fn fill(pointer: *mut u8, size: usize, byte: u8) {
        // SAFETY: Callers pass a live allocation of at least `size` bytes.
        unsafe { core::ptr::write_bytes(pointer, byte, size) };
    }

    fn holds(pointer: *mut u8, size: usize, byte: u8) -> bool {
        // SAFETY: Callers pass a live allocation of at least `size` bytes.
        unsafe { core::slice::from_raw_parts(pointer, size) }
            .iter()
            .all(|&found| found == byte)
    }

    #[test]
    fn an_allocation_is_usable_and_aligned() {
        let mut arena = Arena::new(16);
        let mut heap = Heap::new();

        for (size, align) in [(1, 1), (8, 8), (24, 8), (100, 16), (1000, 16), (5000, 8)] {
            let pointer = allocate(&mut heap, &mut arena, size, align);
            assert!(!pointer.is_null(), "{size} bytes at {align}");
            assert_eq!(pointer as usize % align, 0);
            fill(pointer, size, 0xAB);
            assert!(holds(pointer, size, 0xAB));
        }
    }

    #[test]
    fn strict_alignments_up_to_a_page_are_honoured() {
        let mut arena = Arena::new(64);
        let mut heap = Heap::new();

        for align in [32, 64, 128, 256, 512, 1024, 2048, 4096] {
            let pointer = allocate(&mut heap, &mut arena, 40, align);
            assert!(!pointer.is_null(), "alignment {align}");
            assert_eq!(pointer as usize % align, 0, "alignment {align}");
            fill(pointer, 40, 0x5C);
        }
    }

    #[test]
    fn an_alignment_beyond_a_page_is_refused_not_misserved() {
        let mut arena = Arena::new(16);
        let mut heap = Heap::new();
        assert!(allocate(&mut heap, &mut arena, 64, 8192).is_null());
    }

    #[test]
    fn a_zero_sized_request_still_gets_a_distinct_valid_block() {
        let mut arena = Arena::new(4);
        let mut heap = Heap::new();
        let first = allocate(&mut heap, &mut arena, 0, 1);
        let second = allocate(&mut heap, &mut arena, 0, 1);
        assert!(!first.is_null() && !second.is_null());
        assert_ne!(first, second);
    }

    #[test]
    fn the_arena_grows_only_when_it_has_to() {
        let mut arena = Arena::new(16);
        let mut heap = Heap::new();

        let first = allocate(&mut heap, &mut arena, 64, 8);
        assert!(!first.is_null());
        assert_eq!(arena.requests.len(), 1);

        // Fits in what was already granted: no further growth.
        for _ in 0..10 {
            assert!(!allocate(&mut heap, &mut arena, 64, 8).is_null());
        }
        assert_eq!(arena.requests.len(), 1);
    }

    #[test]
    fn growth_continues_the_arena_so_old_blocks_stay_valid() {
        let mut arena = Arena::new(64);
        let mut heap = Heap::new();

        let first = allocate(&mut heap, &mut arena, 100, 8);
        fill(first, 100, 0x11);
        // Force many growths with allocations bigger than a page.
        let mut blocks = Vec::new();
        for index in 0..10_u8 {
            let pointer = allocate(&mut heap, &mut arena, 6000, 8);
            assert!(!pointer.is_null());
            fill(pointer, 6000, index);
            blocks.push((pointer, index));
        }
        assert!(holds(first, 100, 0x11));
        for (pointer, byte) in blocks {
            assert!(holds(pointer, 6000, byte));
        }
        assert!(heap.arena_bytes() >= 60_000);
    }

    #[test]
    fn running_out_of_memory_returns_null_and_changes_nothing() {
        let mut arena = Arena::new(2);
        let mut heap = Heap::new();

        let kept = allocate(&mut heap, &mut arena, 1000, 8);
        fill(kept, 1000, 0x77);
        let reached = heap.reached_bytes();

        assert!(allocate(&mut heap, &mut arena, 1 << 20, 8).is_null());
        assert_eq!(heap.reached_bytes(), reached);
        assert!(holds(kept, 1000, 0x77));
        // Smaller requests still work afterwards.
        assert!(!allocate(&mut heap, &mut arena, 100, 8).is_null());
    }

    #[test]
    fn a_source_that_breaks_contiguity_is_refused() {
        struct Gappy {
            memory: Vec<Page>,
            calls: usize,
        }
        impl Source for Gappy {
            fn grow(&mut self, _minimum: usize, _heap: usize) -> Option<(usize, usize)> {
                let base = self.memory.as_mut_ptr() as usize;
                self.calls += 1;
                // The second chunk skips a page instead of continuing the first.
                let offset = if self.calls == 1 { 0 } else { 2 * 4096 };
                Some((base + offset, 4096))
            }
        }
        let mut source = Gappy {
            memory: vec![Page([0; 4096]); 4],
            calls: 0,
        };
        let mut heap = Heap::new();
        // SAFETY: The memory is valid; the source's broken contiguity is what is under test.
        let first = unsafe { heap.allocate(layout(3000, 8), &mut source) };
        assert!(!first.is_null());
        // SAFETY: As above.
        let second = unsafe { heap.allocate(layout(3000, 8), &mut source) };
        assert!(second.is_null());
    }

    #[test]
    fn a_freed_small_block_is_reused_by_the_next_of_its_class() {
        let mut arena = Arena::new(4);
        let mut heap = Heap::new();

        let first = allocate(&mut heap, &mut arena, 40, 8);
        free(&mut heap, first, 40, 8);
        let second = allocate(&mut heap, &mut arena, 48, 8);
        // 40 and 48 round to the same 48-byte class.
        assert_eq!(first, second);
    }

    #[test]
    fn small_blocks_of_different_classes_do_not_share() {
        let mut arena = Arena::new(4);
        let mut heap = Heap::new();

        let small = allocate(&mut heap, &mut arena, 16, 8);
        free(&mut heap, small, 16, 8);
        let bigger = allocate(&mut heap, &mut arena, 64, 8);
        assert_ne!(small, bigger);
    }

    #[test]
    fn adjacent_large_frees_merge_so_a_bigger_request_fits_without_growing() {
        let mut arena = Arena::new(16);
        let mut heap = Heap::new();

        let a = allocate(&mut heap, &mut arena, 3000, 8);
        let b = allocate(&mut heap, &mut arena, 3000, 8);
        let c = allocate(&mut heap, &mut arena, 3000, 8);
        // A guard after them so their combined space is not simply returned to the bump region.
        let guard = allocate(&mut heap, &mut arena, 3000, 8);
        fill(guard, 3000, 0xEE);
        let reached = heap.reached_bytes();

        free(&mut heap, a, 3000, 8);
        free(&mut heap, c, 3000, 8);
        free(&mut heap, b, 3000, 8);

        // 9000 bytes only fit if all three merged.
        let merged = allocate(&mut heap, &mut arena, 9000, 8);
        assert_eq!(merged, a);
        assert_eq!(heap.reached_bytes(), reached);
        assert!(holds(guard, 3000, 0xEE));
    }

    #[test]
    fn freeing_the_last_large_block_returns_it_to_the_bump_region() {
        let mut arena = Arena::new(16);
        let mut heap = Heap::new();

        let first = allocate(&mut heap, &mut arena, 5000, 8);
        let reached_with_one = heap.reached_bytes();
        let last = allocate(&mut heap, &mut arena, 5000, 8);
        assert!(heap.reached_bytes() > reached_with_one);

        free(&mut heap, last, 5000, 8);
        assert_eq!(heap.reached_bytes(), reached_with_one);

        // And the memory is genuinely available again, at the same place.
        let again = allocate(&mut heap, &mut arena, 5000, 8);
        assert_eq!(again, last);
        free(&mut heap, first, 5000, 8);
    }

    #[test]
    fn a_large_block_is_split_and_the_remainder_stays_usable() {
        let mut arena = Arena::new(16);
        let mut heap = Heap::new();

        let big = allocate(&mut heap, &mut arena, 8000, 8);
        let guard = allocate(&mut heap, &mut arena, 2000, 8);
        free(&mut heap, big, 8000, 8);

        let part = allocate(&mut heap, &mut arena, 3000, 8);
        assert_eq!(part, big);
        let rest = allocate(&mut heap, &mut arena, 4000, 8);
        assert_eq!(rest as usize, big as usize + 3008);
        fill(part, 3000, 1);
        fill(rest, 4000, 2);
        fill(guard, 2000, 3);
        assert!(holds(part, 3000, 1) && holds(rest, 4000, 2) && holds(guard, 2000, 3));
    }

    #[test]
    fn alignment_padding_is_reclaimed_not_leaked() {
        let mut arena = Arena::new(16);
        let mut heap = Heap::new();

        let _anchor = allocate(&mut heap, &mut arena, 100, 8);
        let aligned = allocate(&mut heap, &mut arena, 64, 1024);
        assert_eq!(aligned as usize % 1024, 0);
        // The gap before the aligned block is a free block a later request can use.
        let filler = allocate(&mut heap, &mut arena, 600, 16);
        assert!(!filler.is_null());
        assert!((filler as usize) < (aligned as usize));
    }

    #[test]
    fn a_freed_large_block_serves_small_requests_without_growing_the_arena() {
        let mut arena = Arena::new(16);
        let mut heap = Heap::new();

        let big = allocate(&mut heap, &mut arena, 4000, 8);
        let guard = allocate(&mut heap, &mut arena, 100, 8);
        let reached = heap.reached_bytes();
        free(&mut heap, big, 4000, 8);

        // Forty 100-byte requests fit in the freed 4000 bytes, so the arena must not move.
        let mut pointers = Vec::new();
        for index in 0..30_u8 {
            let pointer = allocate(&mut heap, &mut arena, 100, 8);
            fill(pointer, 100, index);
            assert!(
                (pointer as usize) < (guard as usize),
                "served from fresh memory"
            );
            pointers.push((pointer, index));
        }
        assert_eq!(heap.reached_bytes(), reached);
        for (pointer, byte) in pointers {
            assert!(holds(pointer, 100, byte));
        }
    }

    /// A tiny deterministic generator so failures reproduce.
    struct Random(u64);
    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, bound: usize) -> usize {
            usize::try_from(self.next() % bound as u64).unwrap()
        }
    }

    #[test]
    fn a_long_random_workload_never_overlaps_or_corrupts() {
        let mut arena = Arena::new(2048);
        let mut heap = Heap::new();
        let mut random = Random(0x9E37_79B9_7F4A_7C15);
        // (pointer, size, align, fill byte)
        let mut live: Vec<(*mut u8, usize, usize, u8)> = Vec::new();

        for step in 0..60_000_u32 {
            if live.len() > 400 || (!live.is_empty() && random.below(100) < 48) {
                let index = random.below(live.len());
                let (pointer, size, align, byte) = live.swap_remove(index);
                assert!(
                    holds(pointer, size, byte),
                    "block corrupted before free, step {step}"
                );
                free(&mut heap, pointer, size, align);
            } else {
                let size = match random.below(10) {
                    0..=5 => 1 + random.below(200),
                    6..=7 => 200 + random.below(900),
                    8 => 1100 + random.below(3000),
                    _ => 4000 + random.below(9000),
                };
                let align = [1, 2, 4, 8, 16, 16, 16, 64, 256][random.below(9)];
                let pointer = allocate(&mut heap, &mut arena, size, align);
                assert!(!pointer.is_null(), "out of memory at step {step}");
                assert_eq!(pointer as usize % align, 0);
                let byte = (step % 251) as u8 + 1;
                fill(pointer, size, byte);
                live.push((pointer, size, align, byte));
            }
        }

        // Nothing overlaps, and everything still holds what was written.
        live.sort_by_key(|&(pointer, ..)| pointer as usize);
        for pair in live.windows(2) {
            let (first, first_size, ..) = pair[0];
            let (second, ..) = pair[1];
            assert!(
                first as usize + first_size <= second as usize,
                "blocks overlap"
            );
        }
        for (pointer, size, _, byte) in &live {
            assert!(holds(*pointer, *size, *byte));
        }

        // Freeing everything must leave a heap that can serve one large request from scratch.
        for (pointer, size, align, _) in live {
            free(&mut heap, pointer, size, align);
        }
        assert!(!allocate(&mut heap, &mut arena, 100_000, 16).is_null());
    }

    #[test]
    fn a_workload_with_churn_does_not_grow_without_bound() {
        let mut arena = Arena::new(2048);
        let mut heap = Heap::new();

        // Allocate and free the same mix over and over: the footprint must settle.
        let mut high_water = 0;
        for round in 0..200 {
            let mut blocks = Vec::new();
            for index in 0..50 {
                let size = 100 + (index * 97) % 2500;
                blocks.push((allocate(&mut heap, &mut arena, size, 16), size));
            }
            for (pointer, size) in blocks {
                free(&mut heap, pointer, size, 16);
            }
            if round == 20 {
                high_water = heap.reached_bytes();
            }
            if round > 20 {
                assert!(
                    heap.reached_bytes() <= high_water,
                    "footprint grew at round {round}"
                );
            }
        }
    }
}
