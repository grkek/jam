//! Bounded, receiver-clock policy for one primary and up to two leased replicas.
use crate::pressure::{FRESH_FOR, Provider};
use foundation::{address::RemoteAddress, node_identifier::NodeIdentifier};

/// The host stops admission after this long without a successful renewal.
pub const LEASE: u64 = 8_000_000_000;
const SECOND: u64 = 1_000_000_000;
const RECOVERY: u64 = 4 * SECOND;
const OVERLOAD: u64 = 2 * SECOND;

/// A new directory receipt is required to advance a pressure window.
#[derive(Default)]
struct Window {
    actor: Option<RemoteAddress>,
    last: u64,
    since: Option<u64>,
    hot: bool,
}
impl Window {
    fn observe(&mut self, now: u64, primary: Option<&Provider>) -> bool {
        let Some((provider, inbox)) = primary
            .and_then(|p| Some((p, p.sample?.1)))
            .filter(|(p, _)| now.saturating_sub(p.received_at) < FRESH_FOR)
        else {
            *self = Self::default();
            return false;
        };
        let at = provider.received_at;
        if self.actor != Some(provider.address) || at.saturating_sub(self.last) >= FRESH_FOR {
            *self = Self {
                actor: Some(provider.address),
                ..Self::default()
            };
        } else if at <= self.last {
            return self.hot;
        }
        self.last = at;
        let (crossed, duration) = if self.hot {
            (inbox <= 20, RECOVERY)
        } else {
            (inbox >= 60, OVERLOAD)
        };
        if !crossed {
            self.since = None;
        } else if at.saturating_sub(*self.since.get_or_insert(at)) >= duration {
            self.hot = !self.hot;
            self.since = None;
        }
        self.hot
    }
}

/// The logical number is stable for retries and renewals on the same host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Renewal {
    /// Authenticated catalog endpoint.
    pub target: RemoteAddress,
    /// Monotonic allocation number.
    pub number: u64,
}

/// Maximum additional workers for one configured primary.
pub const REPLICA_LIMIT: usize = 2;

#[derive(Default)]
struct Slot {
    window: Window,
    current: Option<Renewal>,
    worker: Option<RemoteAddress>,
    next: u64,
    last_sent: u64,
}

impl Slot {
    fn expire(&mut self, now: u64) {
        if self.current.is_some() && now.saturating_sub(self.last_sent) >= LEASE {
            self.current = None;
            self.worker = None;
        }
    }
    fn release(&mut self, now: u64) {
        self.current = None;
        self.worker = None;
        self.next = now.saturating_add(SECOND);
    }
}

/// Bounded pressure windows and independent leases, sharing a monotonic request sequence.
pub struct Controller {
    primary: NodeIdentifier,
    slots: [Slot; REPLICA_LIMIT],
    sequence: u64,
    rejected: Option<(RemoteAddress, u64)>,
}
impl Controller {
    /// Select the primary by administrative pin.
    #[must_use]
    pub fn new(primary: NodeIdentifier) -> Self {
        Self {
            primary,
            slots: Default::default(),
            sequence: 0,
            rejected: None,
        }
    }
    /// Identity whose service pressure drives this controller.
    #[must_use]
    pub const fn primary(&self) -> NodeIdentifier {
        self.primary
    }

    /// Single-host compatibility when no replica directory is available.
    pub fn tick(
        &mut self,
        now: u64,
        primary: Option<&Provider>,
        hosts: impl Iterator<Item = Provider>,
    ) -> Option<Renewal> {
        self.observe(now, primary, core::iter::empty());
        self.schedule(now, 0, hosts)
    }

    /// Compute both windows using the exact worker generation returned by the broker.
    fn observe(
        &mut self,
        now: u64,
        primary: Option<&Provider>,
        mut services: impl Iterator<Item = Provider>,
    ) {
        let [first, second] = &mut self.slots;
        first.expire(now);
        second.expire(now);
        let hot = first.window.observe(
            now,
            primary.filter(|p| p.address.node_identifier() == self.primary),
        );
        let worker = first
            .worker
            .filter(|_| hot)
            .and_then(|actor| services.find(|p| p.address == actor));
        second.window.observe(now, worker.as_ref());
    }

    /// Renew each eligible host independently. A second host requires a
    /// sustained backlog on the confirmed first worker as well as the primary.
    pub fn plan(
        &mut self,
        now: u64,
        primary: Option<&Provider>,
        services: impl Iterator<Item = Provider>,
        hosts: impl Iterator<Item = Provider> + Clone,
    ) -> [Option<Renewal>; REPLICA_LIMIT] {
        self.observe(now, primary, services);
        [
            self.schedule(now, 0, hosts.clone()),
            self.schedule(now, 1, hosts),
        ]
    }

    /// Look beyond the cheapest catalog only when another host is needed.
    #[must_use]
    pub fn needs_another_host(&self) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.window.hot && slot.current.is_none())
    }

    fn schedule(
        &mut self,
        now: u64,
        index: usize,
        hosts: impl Iterator<Item = Provider>,
    ) -> Option<Renewal> {
        let slot = self.slots.get(index)?;
        if !slot.window.hot || now < slot.next {
            return None;
        }
        let candidate = hosts
            .filter(|p| {
                let node = p.address.node_identifier();
                node != self.primary
                    && !self.slots.iter().enumerate().any(|(i, other)| {
                        i != index
                            && other
                                .current
                                .is_some_and(|r| r.target.node_identifier() == node)
                    })
                    && !self
                        .rejected
                        .is_some_and(|(target, until)| p.address == target && now < until)
                    && now.saturating_sub(p.received_at) < FRESH_FOR
                    && slot.current.is_none_or(|active| active.target == p.address)
                    && p.sample
                        .is_some_and(|([cpu, memory, queue, slots, pool], inbox)| {
                            cpu < 98
                                && memory < 85
                                && queue < 80
                                && slots < 90
                                && pool < 80
                                && inbox < 60
                        })
            })
            .min_by_key(|p| (p.score, p.address.node_identifier().to_wire_bytes()))?;
        let slot = self.slots.get_mut(index)?;
        if slot.current.is_none() {
            self.sequence = self.sequence.checked_add(1)?;
            slot.current = Some(Renewal {
                target: candidate.address,
                number: self.sequence,
            });
        }
        slot.last_sent = now;
        slot.next = now.saturating_add(SECOND);
        slot.current
    }

    /// Record an authenticated success for the current allocation only.
    pub fn confirmed(&mut self, request: Renewal, actor: foundation::address::LocalAddress) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.current == Some(request)) {
            slot.worker
                .get_or_insert(RemoteAddress::new(request.target.node_identifier(), actor));
        }
    }
    /// Back off a refusing catalog without disrupting another lease.
    pub fn refused(&mut self, request: Renewal, now: u64) {
        if self.slots.iter().any(|s| s.current == Some(request)) {
            self.rejected = Some((request.target, now.saturating_add(LEASE)));
            self.retired(request, now);
        }
    }
    /// An old reply must never release a replacement.
    pub fn retired(&mut self, request: Renewal, now: u64) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.current == Some(request)) {
            slot.release(now);
        }
    }
}

/// The receiving supervisor owns the deadline and cannot renew a draining generation.
#[derive(Default)]
pub enum Lease {
    /// No worker is installed.
    #[default]
    Empty,
    /// Deadline in host-local nanoseconds.
    Serving(u64),
    /// Waiting for a fresh directory that excludes this generation.
    Withdrawing(u64),
    /// Gateway has stopped delivering new calls.
    Draining,
}

/// Idempotent work to perform on a supervisor tick.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Keep serving.
    Wait,
    /// Remove the public binding.
    Withdraw,
    /// Queue a FIFO barrier behind admitted work.
    Drain,
}
impl Lease {
    /// Accept a fresh allocation or a renewal before expiry.
    pub fn renew(&mut self, now: u64) -> bool {
        match self {
            Self::Serving(until) if now >= *until => false,
            Self::Empty | Self::Serving(_) => {
                *self = Self::Serving(now.saturating_add(LEASE));
                true
            }
            _ => false,
        }
    }
    /// Retry withdrawal and the barrier until the actor acknowledges it.
    pub fn tick(&mut self, now: u64, snapshot: u64, visible: bool) -> Action {
        match *self {
            Self::Serving(until) if now >= until => {
                *self = Self::Withdrawing(now);
                Action::Withdraw
            }
            Self::Withdrawing(start) if snapshot > start && !visible => {
                *self = Self::Draining;
                Action::Drain
            }
            Self::Withdrawing(_) => Action::Withdraw,
            Self::Draining => Action::Drain,
            _ => Action::Wait,
        }
    }
}
