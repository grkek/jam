//! Bounded, receiver-clock policy for one primary and one leased replica.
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

/// One authorized controller per primary. No state grows with request count.
pub struct Controller {
    primary: NodeIdentifier,
    window: Window,
    current: Option<Renewal>,
    next: u64,
    last_sent: u64,
    sequence: u64,
    rejected: Option<(RemoteAddress, u64)>,
}
impl Controller {
    /// Select the primary by administrative pin, independently of its route.
    #[must_use]
    pub fn new(primary: NodeIdentifier) -> Self {
        Self {
            primary,
            window: Window::default(),
            current: None,
            next: 0,
            last_sent: 0,
            sequence: 0,
            rejected: None,
        }
    }
    /// Identity whose specific service pressure drives this controller.
    #[must_use]
    pub const fn primary(&self) -> NodeIdentifier {
        self.primary
    }

    /// Consider only fresh, reachable catalog endpoints with resource headroom.
    /// Keep a chosen host until its lease has elapsed to avoid overlapping retries.
    pub fn tick(
        &mut self,
        now: u64,
        primary: Option<&Provider>,
        hosts: impl Iterator<Item = Provider>,
    ) -> Option<Renewal> {
        let hot = self.window.observe(
            now,
            primary.filter(|p| p.address.node_identifier() == self.primary),
        );
        if self.current.is_some() && now.saturating_sub(self.last_sent) >= LEASE {
            self.current = None;
        }
        if !hot || now < self.next {
            return None;
        }
        let candidate = hosts
            .filter(|p| {
                p.address.node_identifier() != self.primary
                    && !self
                        .rejected
                        .is_some_and(|(target, until)| p.address == target && now < until)
                    && now.saturating_sub(p.received_at) < FRESH_FOR
                    && self.current.is_none_or(|active| active.target == p.address)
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
        if self.current.is_none() {
            self.sequence = self.sequence.checked_add(1)?;
            self.current = Some(Renewal {
                target: candidate.address,
                number: self.sequence,
            });
        }
        self.last_sent = now;
        self.next = now.saturating_add(SECOND);
        self.current
    }

    /// Back off a refusing catalog so another eligible host can serve the demand.
    pub fn refused(&mut self, request: Renewal, now: u64) {
        if self.current == Some(request) {
            self.rejected = Some((request.target, now.saturating_add(LEASE)));
            self.retired(request, now);
        }
    }

    /// A retired generation cannot be renewed. Wait before a fresh allocation.
    pub fn retired(&mut self, request: Renewal, now: u64) {
        if self.current == Some(request) {
            self.current = None;
            self.next = now.saturating_add(SECOND);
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
