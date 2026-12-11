//! Scenarios about the actor's heap: `alloc` working inside an actor, growing on demand, and
//! stopping cleanly at the memory budget.

use alloc::{boxed::Box, collections::BTreeMap, vec, vec::Vec};

use runtime::heap::statistics;

use crate::support::require;

const PAGE: usize = 4096;

/// A cheap, position-dependent pattern, so a block written under one index cannot pass for another.
fn pattern(index: usize) -> u8 {
    (index.wrapping_mul(131).wrapping_add(7) % 251) as u8
}

/// Builds a heap several times larger than the default memory budget.
///
/// Only an actor that was given more than the default can do this, which is the point: it shows the
/// larger budget reaches the kernel's allocator, that the heap grows across many kernel calls, and
/// that every byte stays intact through allocation, freeing and reuse.
pub fn heap_growth() {
    // Nothing is mapped until something allocates.
    require(statistics() == (0, 0));

    // One block of about 3 MiB, well past the default budget of an ordinary actor.
    const WORDS: usize = 384 * 1024;
    let mut big: Vec<u64> = Vec::new();
    require(big.try_reserve_exact(WORDS).is_ok());
    for index in 0..WORDS {
        big.push((index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    }
    for (index, word) in big.iter().enumerate() {
        require(*word == (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    }
    let (arena, reached) = statistics();
    require(arena >= WORDS * 8);
    require(arena % PAGE == 0);
    require(reached <= arena);

    // Thousands of small blocks of mixed sizes, each filled with its own pattern.
    let mut blocks: Vec<Box<[u8]>> = Vec::new();
    for index in 0..4_000 {
        let size = 1 + (index * 37) % 900;
        blocks.push(vec![pattern(index); size].into_boxed_slice());
    }
    for (index, block) in blocks.iter().enumerate() {
        require(block.iter().all(|byte| *byte == pattern(index)));
    }

    // Free every other block, then allocate more: the freed space must be reused without
    // disturbing the blocks that stayed.
    let mut survivors: Vec<(usize, Box<[u8]>)> = Vec::new();
    for (index, block) in blocks.into_iter().enumerate() {
        if index % 2 == 0 {
            drop(block);
        } else {
            survivors.push((index, block));
        }
    }
    let reached_before = statistics().1;
    let mut refills: Vec<Box<[u8]>> = Vec::new();
    for index in 0..2_000 {
        let size = 1 + (index * 53) % 700;
        refills.push(vec![pattern(index + 10_000); size].into_boxed_slice());
    }
    require(statistics().1 <= reached_before + 2_000 * 704);
    for (index, block) in &survivors {
        require(block.iter().all(|byte| *byte == pattern(*index)));
    }
    for (index, block) in refills.iter().enumerate() {
        require(block.iter().all(|byte| *byte == pattern(index + 10_000)));
    }

    // A tree, which allocates and frees nodes in a different shape.
    let mut map = BTreeMap::new();
    for key in 0..3_000_u32 {
        map.insert(key.wrapping_mul(2_654_435_761), key);
    }
    for key in 0..3_000_u32 {
        require(map.get(&key.wrapping_mul(2_654_435_761)) == Some(&key));
    }

    // The large block outlived all of that untouched.
    for (index, word) in big.iter().enumerate() {
        require(*word == (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    }
}

/// Grows a heap with the default budget until the kernel refuses, then checks that refusal is clean.
///
/// A refused allocation must not fault the actor, must not disturb what is already allocated, and
/// must leave the heap able to reuse memory once something is freed.
pub fn heap_budget() {
    let mut kept: Vec<u8> = Vec::new();
    require(kept.try_reserve_exact(32 * 1024).is_ok());
    for index in 0..32 * 1024 {
        kept.push(pattern(index));
    }

    // No default budget is anywhere near 64 MiB.
    let mut absurd: Vec<u8> = Vec::new();
    require(absurd.try_reserve_exact(64 << 20).is_err());
    require(
        kept.iter()
            .enumerate()
            .all(|(index, byte)| *byte == pattern(index)),
    );

    // Take memory in 4 KiB chunks until the kernel says no.
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    loop {
        if chunks.try_reserve(1).is_err() {
            break;
        }
        let mut chunk: Vec<u8> = Vec::new();
        if chunk.try_reserve_exact(PAGE).is_err() {
            break;
        }
        chunk.resize(PAGE, pattern(chunks.len()));
        chunks.push(chunk);
        // A budget this large would mean the ceiling is not being enforced at all.
        require(chunks.len() < 50_000);
    }
    require(!chunks.is_empty());
    require(
        kept.iter()
            .enumerate()
            .all(|(index, byte)| *byte == pattern(index)),
    );
    for (index, chunk) in chunks.iter().enumerate() {
        require(chunk.iter().all(|byte| *byte == pattern(index)));
    }

    // Refusal is not permanent: freeing half the chunks makes room to allocate again.
    let held = chunks.len();
    chunks.truncate(held / 2);
    let mut again: Vec<u8> = Vec::new();
    require(again.try_reserve_exact(PAGE).is_ok());
}
