//! Everything the kernel knows about one actor.

use foundation::{
    address::LocalAddress,
    cause::Cause,
    configuration::Configuration,
    farewell::FAREWELL_TAG,
    name::Name,
    resource_budget::MAXIMUM_INBOX_MESSAGE_COUNT,
    supervision::{INBOX_FAREWELL_RESERVE, MAXIMUM_WATCHERS},
};

use crate::{
    actors::inbox::Inbox,
    memory::{address_space::AddressSpace, kernel_stack::KernelStack},
};

/// Where an actor is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The slot is unused.
    Free,
    /// The actor is ready and waits in a queue.
    Runnable,
    /// The actor is running on a core.
    Running,
    /// The actor waits for something, such as a message, and is in no queue.
    // Used by `AwaitInbox`, which comes with messaging.
    #[allow(dead_code)]
    Waiting,
    /// The actor has ended and the kernel is taking back what it owned. The slot is not yet free.
    Exiting,
}

/// Inbox admission ceiling: ordinary messages, reserved farewells, and one more
/// for a farewell that is leased out for copying while the others stay queued.
pub const INBOX_STORAGE_SLOT_COUNT: usize =
    MAXIMUM_INBOX_MESSAGE_COUNT + INBOX_FAREWELL_RESERVE + 1;

type ActorInbox = Inbox<INBOX_STORAGE_SLOT_COUNT>;

/// Only queue endpoints and accounting remain in the actor table.
pub struct InboxStorage {
    attached: bool,
    inbox: ActorInbox,
}

impl InboxStorage {
    const EMPTY: Self = Self {
        attached: false,
        inbox: ActorInbox::new(LocalAddress::new(0, 0), 0),
    };

    /// Binds the vacant storage to a new generation under the actor lock.
    pub(super) fn attach(&mut self, address: LocalAddress, byte_budget: usize) {
        assert!(!self.attached);
        self.inbox.reopen(
            address,
            byte_budget,
            MAXIMUM_INBOX_MESSAGE_COUNT,
            FAREWELL_TAG,
        );
        self.attached = true;
    }

    /// Called after cleanup or rollback of an unpublished spawn.
    pub(super) fn detach(&mut self) {
        assert!(self.attached && self.inbox.message_count() == 0);
        self.attached = false;
    }

    /// Whether this slot owns a live or draining inbox.
    #[must_use]
    pub const fn is_some(&self) -> bool {
        self.attached
    }

    /// Whether the storage is detached.
    #[must_use]
    pub const fn is_none(&self) -> bool {
        !self.attached
    }

    /// Borrows the inbox only while attached.
    #[must_use]
    pub fn as_ref(&self) -> Option<&ActorInbox> {
        self.attached.then_some(&self.inbox)
    }

    /// Mutably borrows the inbox only while attached.
    pub fn as_mut(&mut self) -> Option<&mut ActorInbox> {
        self.attached.then_some(&mut self.inbox)
    }
}

/// One slot of the actor table.
// The parent and configuration are read by the lifecycle code that comes next.
#[allow(dead_code)]
pub struct ControlBlock {
    /// Where the actor is in its life.
    pub state: State,
    /// Changes every time the slot is reused, so a stale address reaches no one.
    pub generation_counter: u32,
    /// Who spawned the actor. `None` for actors the kernel starts itself.
    pub parent_address: Option<LocalAddress>,
    /// Lookup name. `UNNAMED` while the slot is free or the actor has no name.
    pub name: Name,
    /// What the actor was spawned with. `None` while the slot is free.
    pub configuration: Option<Configuration>,
    /// Owned from spawn until the saved context is no longer reachable on any core.
    pub kernel_stack: Option<KernelStack>,
    /// Address of the frame the actor resumes from while it is not running.
    pub saved_frame_address: usize,
    /// The actor's own lower half. `None` while the slot is free.
    pub address_space: Option<AddressSpace>,
    /// Tags the actor's cached translations, so switching actors needs no TLB flush.
    pub address_space_identifier: u16,
    /// Why the actor ended. Set when it starts exiting, cleared when the slot is reused.
    pub exit_cause: Option<Cause>,
    /// Inbox.
    pub inbox: InboxStorage,
    /// True only while this incarnation owns one runnable queue entry.
    ///
    /// Protected by this control block's lock; work stealing moves the
    /// encoded queue entry without changing this membership flag.
    pub queued: bool,
    /// Core that last executed this incarnation; a placement hint, not an affinity constraint.
    pub last_core_index: Option<usize>,
    /// Message-pool releases still in progress outside the actor lock.
    pub pending_message_releases: usize,
    /// Number of pages in this actor's one currently allocated dynamic region.
    pub dynamic_memory_page_count: usize,
    /// Device registers this actor is allowed to map.
    pub device_grants: foundation::device_memory::DeviceGrants,
    /// Actors that asked to be told when this one ends. Each is told once, then forgotten.
    pub watchers: [Option<LocalAddress>; MAXIMUM_WATCHERS],
    /// Pending relationships that will each produce at most one farewell for this actor: watches
    /// it placed that have not fired, plus tethered children that have not ended.
    pub farewell_commitments: usize,
    /// Claims between the actor-lock and pool-lock phases of Farewell delivery.
    /// The sender owns the payload reservation during this interval.
    pub farewells_in_flight: usize,
    /// Live children, so a parent with none skips searching the table when it ends.
    pub child_count: usize,
    /// Whether tethered failures reach this actor as farewells instead of bringing it down.
    pub is_guardian: bool,
    /// Why someone asked this actor to end. It acts on this at its next scheduling point, which
    /// is the only place an actor running on another core can be reached safely.
    pub termination_request: Option<Cause>,
}

impl ControlBlock {
    /// A free actor-table slot with no allocated resources.
    pub const EMPTY: Self = Self {
        state: State::Free,
        generation_counter: 1,
        parent_address: None,
        name: Name::UNNAMED,
        configuration: None,
        kernel_stack: None,
        saved_frame_address: 0,
        address_space: None,
        address_space_identifier: 0,
        exit_cause: None,
        inbox: InboxStorage::EMPTY,
        queued: false,
        last_core_index: None,
        pending_message_releases: 0,
        dynamic_memory_page_count: 0,
        device_grants: foundation::device_memory::DeviceGrants::NONE,
        watchers: [None; MAXIMUM_WATCHERS],
        farewell_commitments: 0,
        farewells_in_flight: 0,
        child_count: 0,
        is_guardian: false,
        termination_request: None,
    };

    /// Changes the actor's state and updates diagnostic accounting.
    ///
    /// The caller must hold this control block's exclusive lock.
    pub fn transition_to(&mut self, next_state: State) {
        if self.state == State::Free || next_state == State::Free {
            // A recycled slot must not inherit another incarnation's core placement.
            self.last_core_index = None;
        }
        super::snapshot::record_transition(self.state, next_state);
        self.state = next_state;
    }
}
