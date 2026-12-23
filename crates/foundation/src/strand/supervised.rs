//! Supervising strands: the executor as a [`Spawner`], and the loop body that ties the
//! executor to a [`Steward`].
//!
//! A steward restarts a child by asking its spawner to start the child by [`ChildId`]
//! again, so the program registers one factory per child in [`Factories`]. Each call to a
//! factory builds a fresh strand future, which is what makes a restart a clean start.

use alloc::{boxed::Box, vec::Vec};
use core::future::Future;

use crate::strand::{
    address::StrandAddress,
    executor::{BoxedStrand, Executor, Exit, Slice, SpawnError, StrandContext, StrandOptions},
    steward::{ChildId, Escalation, ExitKind, Outcome, Spawner, Steward},
};

type Factory = Box<dyn FnMut(StrandContext) -> BoxedStrand>;

struct Entry {
    id: ChildId,
    options: StrandOptions,
    factory: Factory,
}

/// How to build each child strand. One entry per [`ChildId`].
#[derive(Default)]
pub struct Factories {
    entries: Vec<Entry>,
}

impl Factories {
    /// No factories yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Registers how to build the child called `id`, replacing an earlier registration.
    pub fn register<F, Fut>(&mut self, id: ChildId, options: StrandOptions, mut factory: F)
    where
        F: FnMut(StrandContext) -> Fut + 'static,
        Fut: Future<Output = Exit> + 'static,
    {
        let factory: Factory = Box::new(move |context| Box::pin(factory(context)));
        self.entries.retain(|entry| entry.id != id);
        self.entries.push(Entry {
            id,
            options,
            factory,
        });
    }
}

/// Why a child strand could not be started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrandSpawnError {
    /// No factory is registered for the child.
    UnknownChild(ChildId),
    /// The executor refused.
    Executor(SpawnError),
}

/// A [`Spawner`] that starts and stops strands on an executor.
pub struct StrandSpawner<'a> {
    executor: &'a mut Executor,
    factories: &'a mut Factories,
}

impl<'a> StrandSpawner<'a> {
    /// Borrows the executor and the factories for the duration of a steward call.
    pub fn new(executor: &'a mut Executor, factories: &'a mut Factories) -> Self {
        Self {
            executor,
            factories,
        }
    }
}

impl Spawner for StrandSpawner<'_> {
    type Address = StrandAddress;
    type Error = StrandSpawnError;

    fn spawn(&mut self, child: ChildId) -> Result<StrandAddress, StrandSpawnError> {
        let entry = self
            .factories
            .entries
            .iter_mut()
            .find(|entry| entry.id == child)
            .ok_or(StrandSpawnError::UnknownChild(child))?;
        let options = entry.options;
        let factory = &mut entry.factory;
        self.executor
            .spawn_boxed(options, |context| factory(context))
            .map_err(StrandSpawnError::Executor)
    }

    fn terminate(&mut self, address: StrandAddress) {
        self.executor.terminate(address);
    }
}

/// What one turn of the host loop produced.
#[derive(Debug, PartialEq, Eq)]
pub struct Pump {
    /// Whether to turn again at once or wait, as of the end of the turn.
    pub slice: Slice,
    /// Set when the steward gave up. The host should end itself, so that its own
    /// steward, one level up, sees the failure.
    pub escalation: Option<Escalation<StrandSpawnError>>,
}

/// One turn of the host loop: run strands, then let the steward react to every ending.
///
/// `now` is the actor's monotonic time. `budget` bounds how many strands are polled, so
/// the host can return to its kernel inbox promptly.
///
/// A strand the steward starts during this turn first runs on the next turn. That is
/// deliberate: a child that fails the moment it starts needs one turn per restart, so a
/// crash loop cannot keep the host from reading its inbox before the steward gives up.
pub fn pump(
    executor: &mut Executor,
    steward: &mut Steward<StrandAddress>,
    factories: &mut Factories,
    now: u64,
    budget: usize,
) -> Pump {
    executor.run(now, budget);
    while let Some(farewell) = executor.next_farewell() {
        let kind = if farewell.cause.is_abnormal() {
            ExitKind::Abnormal
        } else {
            ExitKind::Normal
        };
        let mut spawner = StrandSpawner::new(executor, factories);
        if let Outcome::Escalate(escalation) =
            steward.handle_exit(&mut spawner, farewell.strand, kind, now)
        {
            return Pump {
                slice: executor.status(),
                escalation: Some(escalation),
            };
        }
    }
    Pump {
        slice: executor.status(),
        escalation: None,
    }
}
