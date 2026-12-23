//! Measures what an idle strand costs, by counting every byte the allocator hands out.
//!
//! This is its own test binary so the counting allocator sees only this test.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
};

use foundation::strand::{
    executor::{Executor, ExecutorConfiguration, StrandOptions},
    mailbox::Selector,
};

struct Counting;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded unchanged to the system allocator, which upholds the
// `GlobalAlloc` contract. The counter is only bookkeeping on the side.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds the layout requirements, and we pass the layout on as is.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller guarantees `pointer` came from this allocator with this layout,
        // and every allocation here came from `System`.
        unsafe { System.dealloc(pointer, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn an_idle_strand_costs_well_under_a_kilobyte() {
    const COUNT: usize = 20_000;
    let mut executor = Executor::new(ExecutorConfiguration {
        strand_limit: COUNT,
        ..ExecutorConfiguration::default()
    });

    let before = LIVE_BYTES.load(Ordering::Relaxed);
    for _ in 0..COUNT {
        executor
            .spawn(StrandOptions::default(), |context| async move {
                context.receive(Selector::ANY).await;
                Ok(())
            })
            .unwrap();
    }
    executor.run(0, usize::MAX);
    let after = LIVE_BYTES.load(Ordering::Relaxed);

    let per_strand = (after - before) / COUNT;
    println!("idle strand footprint: {per_strand} bytes each across {COUNT} strands");
    assert_eq!(executor.live_count(), COUNT);
    assert!(per_strand < 1024, "an idle strand costs {per_strand} bytes");
}
