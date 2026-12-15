//! One queue node per payload slot. A live handle owns its slot until release,
//! including during copy-out. Reserving a Farewell payload therefore reserves
//! descriptor capacity too. There is no second allocator or admission race.
//!
//! Hold the actor lock while accessing its links. Take at most one node lock
//! at a time, never the payload pool lock. Other actors use disjoint nodes.

use core::num::NonZeroU16;
use foundation::{address::LocalAddress, resource_budget::MAXIMUM_POOL_MESSAGE_COUNT};

use super::{Envelope, MessageHandle, MessageMetadata, ReceiveSelector};
use crate::synchronization::spin_lock::SpinLock;

type LocalEnvelope = Envelope<MessageHandle, LocalAddress>;

// One-based indices let an empty link fit in the same word as a live one.
type Link = Option<NonZeroU16>;
const _: () = assert!(MAXIMUM_POOL_MESSAGE_COUNT <= u16::MAX as usize);
const BUCKET_COUNT: usize = 32;

// Lane zero is the global FIFO. Lane one chains messages with the same
// correlation hash, also in arrival order. Collisions always check all filters.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Links {
    previous: Link,
    next: Link,
}

#[derive(Clone, Copy)]
struct Chain {
    first: Link,
    last: Link,
}

impl Chain {
    const EMPTY: Self = Self {
        first: None,
        last: None,
    };

    // Connect the neighbours to a new element, or directly to each other
    // when unlinking. The actor lock excludes changes between node locks.
    fn connect(&mut self, lane: usize, links: Links, middle: Link) {
        let next = middle.or(links.next);
        if let Some(previous) = links.previous {
            modify(previous, |entry| {
                entry
                    .links
                    .get_mut(lane)
                    .unwrap_or_else(|| unreachable!())
                    .next = next;
            });
        } else {
            self.first = next;
        }
        let previous = middle.or(links.previous);
        if let Some(next) = links.next {
            modify(next, |entry| {
                entry
                    .links
                    .get_mut(lane)
                    .unwrap_or_else(|| unreachable!())
                    .previous = previous;
            });
        } else {
            self.last = previous;
        }
    }
}

fn modify(index: NonZeroU16, operation: impl FnOnce(&mut Node)) {
    let mut guard = node(index).lock();
    let Some(entry) = guard.as_mut() else {
        unreachable!("vacant neighbour")
    };
    operation(entry);
}

fn bucket(correlation: u64) -> usize {
    usize::from((correlation ^ (correlation >> 32)).to_le_bytes()[0]) % BUCKET_COUNT
}

struct Node {
    envelope: LocalEnvelope,
    sequence: u128,
    links: [Links; 2],
}

static NODES: [SpinLock<Option<Node>>; MAXIMUM_POOL_MESSAGE_COUNT] =
    [const { SpinLock::new(None) }; MAXIMUM_POOL_MESSAGE_COUNT];

/// Only live message handles and links derived from them can name nodes.
fn node(index: NonZeroU16) -> &'static SpinLock<Option<Node>> {
    let Some(node) = NODES.get(usize::from(index.get()) - 1) else {
        unreachable!("message handle outside descriptor storage");
    };
    node
}

/// Queue endpoints live in the actor table. No per-actor descriptor array.
pub(super) struct Queue {
    fifo: Chain,
    buckets: [Chain; BUCKET_COUNT],
}

/// During a lease, new messages may be appended to either chain. Each
/// predecessor stays valid until close, after which no restoration is allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Position {
    previous: [Link; 2],
    index: NonZeroU16,
}

impl Queue {
    pub(super) const EMPTY: Self = Self {
        fifo: Chain::EMPTY,
        buckets: [Chain::EMPTY; BUCKET_COUNT],
    };

    pub(super) fn is_empty(&self) -> bool {
        self.fifo.first.is_none() && self.fifo.last.is_none()
    }

    fn chain(&mut self, correlation: u64) -> &mut Chain {
        let Some(chain) = self.buckets.get_mut(bucket(correlation)) else {
            unreachable!()
        };
        chain
    }

    pub(super) fn find(
        &self,
        selector: &ReceiveSelector<LocalAddress>,
        after: Option<u128>,
    ) -> Option<(Position, u128)> {
        let (first, lane) = match selector.correlation {
            Some(id) => (self.buckets.get(bucket(id))?.first, 1),
            None => (self.fifo.first, 0),
        };
        Self::walk(first, lane)
            .find(|(_, sequence, metadata)| {
                after.is_none_or(|cursor| *sequence > cursor) && selector.matches(metadata)
            })
            .map(|(position, sequence, _)| (position, sequence))
    }

    pub(super) fn entries(
        &self,
    ) -> impl Iterator<Item = (Position, u128, MessageMetadata<LocalAddress>)> {
        Self::walk(self.fifo.first, 0)
    }

    fn walk(
        mut current: Link,
        lane: usize,
    ) -> impl Iterator<Item = (Position, u128, MessageMetadata<LocalAddress>)> {
        core::iter::from_fn(move || {
            let index = current?;
            let guard = node(index).lock();
            let Some(entry) = guard.as_ref() else {
                unreachable!("vacant node in inbox")
            };
            let position = Position {
                previous: entry.links.map(|links| links.previous),
                index,
            };
            let Some(links) = entry.links.get(lane) else {
                unreachable!()
            };
            current = links.next;
            Some((position, entry.sequence, entry.envelope.metadata))
        })
    }

    pub(super) fn push(&mut self, sequence: u128, envelope: LocalEnvelope) {
        let previous = [
            self.fifo.last,
            self.chain(envelope.metadata.correlation).last,
        ];
        self.insert(
            previous.map(|previous| Links {
                previous,
                next: None,
            }),
            sequence,
            envelope,
        );
    }

    fn insert(&mut self, links: [Links; 2], sequence: u128, envelope: LocalEnvelope) {
        let Some(index) = u16::try_from(envelope.descriptor.slot_index() + 1)
            .ok()
            .and_then(NonZeroU16::new)
        else {
            unreachable!("invalid pool index");
        };
        self.fifo.connect(0, links[0], Some(index));
        self.chain(envelope.metadata.correlation)
            .connect(1, links[1], Some(index));
        let mut guard = node(index).lock();
        assert!(guard.is_none(), "message already queued");
        *guard = Some(Node {
            envelope,
            sequence,
            links,
        });
    }

    pub(super) fn restore(&mut self, position: Position, sequence: u128, envelope: LocalEnvelope) {
        assert_eq!(
            usize::from(position.index.get()) - 1,
            envelope.descriptor.slot_index()
        );
        let heads = [
            self.fifo.first,
            self.chain(envelope.metadata.correlation).first,
        ];
        let mut links = [Links::default(); 2];
        for (lane, ((link, previous), head)) in links
            .iter_mut()
            .zip(position.previous)
            .zip(heads)
            .enumerate()
        {
            link.previous = previous;
            link.next = head;
            if let Some(index) = previous {
                modify(index, |entry| {
                    let Some(neighbour) = entry.links.get(lane) else {
                        unreachable!()
                    };
                    link.next = neighbour.next;
                });
            }
        }
        self.insert(links, sequence, envelope);
    }

    pub(super) fn remove(&mut self, position: Position) -> LocalEnvelope {
        let Some(entry) = node(position.index).lock().take() else {
            unreachable!("missing queued envelope");
        };
        self.fifo.connect(0, entry.links[0], None);
        self.chain(entry.envelope.metadata.correlation)
            .connect(1, entry.links[1], None);
        entry.envelope
    }

    pub(super) fn pop(&mut self) -> Option<LocalEnvelope> {
        Some(self.remove(Position {
            previous: [None; 2],
            index: self.fifo.first?,
        }))
    }
}
