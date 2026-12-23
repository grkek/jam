//! Restart policy, independent of what is being supervised.
//!
//! A [`Steward`] decides *what* to do when a child ends: restart it, restart its
//! siblings too, forget it, or give up. A [`Spawner`] knows *how* to start and stop
//! children. Strands implement `Spawner` in [`crate::strand::supervised`]; once the kernel's
//! lifecycle calls exist, actors can implement it too, and the same policy code will
//! supervise both levels of the tree.
//!
//! The semantics follow OTP supervisors. Restarts are counted in a sliding window; the
//! restart that would exceed the allowed intensity ends supervision instead, terminates
//! every remaining child, and escalates to whoever supervises this steward.

use alloc::{collections::VecDeque, vec::Vec};

/// Names a child within one steward. Chosen by the program, stable across restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChildId(pub u32);

/// When a child that ended is started again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    /// Always restarted.
    Permanent,
    /// Restarted only after an abnormal ending.
    Transient,
    /// Never restarted, and forgotten once it ends.
    Temporary,
}

/// Which children restart when one of them fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    /// Only the child that ended.
    OneForOne,
    /// Every child: the siblings are stopped and all are started again in order.
    OneForAll,
    /// The child that ended and every child started after it.
    RestForOne,
}

/// How hard a steward tries before giving up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestartPolicy {
    /// Which children restart together.
    pub strategy: Strategy,
    /// Most restarts allowed within `period`. Zero means the first restart escalates.
    pub intensity: u32,
    /// Length of the window, in the same ticks as the `now` passed to the steward.
    /// Values below 1 are treated as 1.
    pub period: u64,
}

/// Whether a child ended normally. Derived from the cause by the layer that knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitKind {
    /// The child finished its work.
    Normal,
    /// The child failed, was terminated, or ran out of room.
    Abnormal,
}

/// Starts and stops children for a steward.
pub trait Spawner {
    /// How one running child is named. Must differ between incarnations of a child.
    type Address: Copy + Eq;
    /// Why starting a child can fail.
    type Error;

    /// Starts the child called `child`.
    ///
    /// # Errors
    /// Whatever prevents the child from starting.
    fn spawn(&mut self, child: ChildId) -> Result<Self::Address, Self::Error>;

    /// Stops a running child. Stopping one that already ended is not an error.
    fn terminate(&mut self, address: Self::Address);
}

/// Why a steward gave up. The host should end itself so its own steward can react.
#[derive(Debug, PartialEq, Eq)]
pub enum Escalation<E> {
    /// More restarts than the policy allows happened inside one period.
    IntensityExceeded,
    /// A child could not be started again.
    SpawnFailed {
        /// The child that would not start.
        child: ChildId,
        /// Why.
        error: E,
    },
}

/// What a steward did with an ending.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome<E> {
    /// The address is not a current child: a stale farewell, or someone else's child.
    Unknown,
    /// The ending was dealt with and supervision continues.
    Handled,
    /// The steward stopped every child and gave up.
    Escalate(Escalation<E>),
}

struct Child<A> {
    id: ChildId,
    restart: Restart,
    /// `None` while the child is not running.
    address: Option<A>,
}

/// Supervises an ordered list of children.
pub struct Steward<A> {
    policy: RestartPolicy,
    children: Vec<Child<A>>,
    restarts: VecDeque<u64>,
}

impl<A: Copy + Eq> Steward<A> {
    /// A steward with no children.
    #[must_use]
    pub const fn new(policy: RestartPolicy) -> Self {
        Self {
            policy,
            children: Vec::new(),
            restarts: VecDeque::new(),
        }
    }

    /// Starts a child and begins supervising it. Children restart in the order added.
    ///
    /// # Errors
    /// Returns the spawner's error when the child cannot start; nothing is recorded.
    pub fn start_child<S>(
        &mut self,
        spawner: &mut S,
        id: ChildId,
        restart: Restart,
    ) -> Result<A, S::Error>
    where
        S: Spawner<Address = A>,
    {
        let address = spawner.spawn(id)?;
        self.children.push(Child {
            id,
            restart,
            address: Some(address),
        });
        Ok(address)
    }

    /// The address of the running child called `id`.
    #[must_use]
    pub fn child_address(&self, id: ChildId) -> Option<A> {
        self.children
            .iter()
            .find(|child| child.id == id)
            .and_then(|child| child.address)
    }

    /// How many children are running.
    #[must_use]
    pub fn running_count(&self) -> usize {
        self.children
            .iter()
            .filter(|child| child.address.is_some())
            .count()
    }

    /// Stops every running child, last started first, and forgets them all.
    pub fn shutdown<S>(&mut self, spawner: &mut S)
    where
        S: Spawner<Address = A>,
    {
        for child in self.children.iter().rev() {
            if let Some(address) = child.address {
                spawner.terminate(address);
            }
        }
        self.children.clear();
    }

    /// Reacts to the child at `exited` having ended at time `now`.
    pub fn handle_exit<S>(
        &mut self,
        spawner: &mut S,
        exited: A,
        kind: ExitKind,
        now: u64,
    ) -> Outcome<S::Error>
    where
        S: Spawner<Address = A>,
    {
        let Some(position) = self
            .children
            .iter()
            .position(|child| child.address == Some(exited))
        else {
            return Outcome::Unknown;
        };
        let Some(child) = self.children.get_mut(position) else {
            return Outcome::Unknown;
        };

        match (child.restart, kind) {
            (Restart::Temporary, _) => {
                self.children.remove(position);
                return Outcome::Handled;
            }
            (Restart::Transient, ExitKind::Normal) => {
                child.address = None;
                return Outcome::Handled;
            }
            (Restart::Permanent | Restart::Transient, _) => {
                child.address = None;
            }
        }

        if !self.admit_restart(now) {
            self.shutdown(spawner);
            return Outcome::Escalate(Escalation::IntensityExceeded);
        }

        let first = match self.policy.strategy {
            Strategy::OneForOne | Strategy::RestForOne => position,
            Strategy::OneForAll => 0,
        };
        let group_restart = self.policy.strategy != Strategy::OneForOne;
        if group_restart {
            self.stop_from(spawner, first);
        }
        match self.start_from(spawner, first, group_restart) {
            Ok(()) => Outcome::Handled,
            Err((child, error)) => {
                self.shutdown(spawner);
                Outcome::Escalate(Escalation::SpawnFailed { child, error })
            }
        }
    }

    /// Records a restart if the window has room for it.
    fn admit_restart(&mut self, now: u64) -> bool {
        let period = self.policy.period.max(1);
        while let Some(&oldest) = self.restarts.front() {
            if now.saturating_sub(oldest) >= period {
                self.restarts.pop_front();
            } else {
                break;
            }
        }
        let allowed = usize::try_from(self.policy.intensity).unwrap_or(usize::MAX);
        if self.restarts.len() >= allowed {
            return false;
        }
        self.restarts.push_back(now);
        true
    }

    /// Stops the running children from `first` on, last started first.
    /// Temporary children are forgotten, because they are never started again.
    fn stop_from<S>(&mut self, spawner: &mut S, first: usize)
    where
        S: Spawner<Address = A>,
    {
        for child in self.children.iter_mut().skip(first).rev() {
            if let Some(address) = child.address.take() {
                spawner.terminate(address);
            }
        }
        let mut index = 0;
        self.children.retain(|child| {
            let keep = index < first || child.restart != Restart::Temporary;
            index += 1;
            keep
        });
    }

    /// Starts the children from `first` on that are not running.
    ///
    /// With `all` unset only the child at `first` starts: a one-for-one restart.
    fn start_from<S>(
        &mut self,
        spawner: &mut S,
        first: usize,
        all: bool,
    ) -> Result<(), (ChildId, S::Error)>
    where
        S: Spawner<Address = A>,
    {
        let count = if all { usize::MAX } else { 1 };
        for child in self.children.iter_mut().skip(first).take(count) {
            if child.address.is_none() {
                match spawner.spawn(child.id) {
                    Ok(address) => child.address = Some(address),
                    Err(error) => return Err((child.id, error)),
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// Hands out numbered addresses and remembers what it was asked to do.
    #[derive(Default)]
    struct Recorder {
        next: u32,
        spawned: Vec<(ChildId, u32)>,
        terminated: Vec<u32>,
        fail_spawns: bool,
    }

    impl Spawner for Recorder {
        type Address = u32;
        type Error = &'static str;

        fn spawn(&mut self, child: ChildId) -> Result<u32, &'static str> {
            if self.fail_spawns {
                return Err("no room");
            }
            self.next += 1;
            self.spawned.push((child, self.next));
            Ok(self.next)
        }

        fn terminate(&mut self, address: u32) {
            self.terminated.push(address);
        }
    }

    fn policy(strategy: Strategy, intensity: u32, period: u64) -> RestartPolicy {
        RestartPolicy {
            strategy,
            intensity,
            period,
        }
    }

    /// A steward over children 1, 2 and 3, all permanent, at addresses 1, 2 and 3.
    fn three(strategy: Strategy) -> (Steward<u32>, Recorder) {
        let mut spawner = Recorder::default();
        let mut steward = Steward::new(policy(strategy, 3, 100));
        for id in 1..=3 {
            steward
                .start_child(&mut spawner, ChildId(id), Restart::Permanent)
                .unwrap();
        }
        (steward, spawner)
    }

    #[test]
    fn one_for_one_restarts_only_the_child_that_failed() {
        let (mut steward, mut spawner) = three(Strategy::OneForOne);

        let outcome = steward.handle_exit(&mut spawner, 2, ExitKind::Abnormal, 0);

        assert_eq!(outcome, Outcome::Handled);
        assert!(spawner.terminated.is_empty());
        assert_eq!(spawner.spawned.last(), Some(&(ChildId(2), 4)));
        assert_eq!(steward.child_address(ChildId(1)), Some(1));
        assert_eq!(steward.child_address(ChildId(2)), Some(4));
        assert_eq!(steward.child_address(ChildId(3)), Some(3));
    }

    #[test]
    fn a_stale_address_is_not_ours() {
        let (mut steward, mut spawner) = three(Strategy::OneForOne);
        steward.handle_exit(&mut spawner, 2, ExitKind::Abnormal, 0);

        // The old incarnation's farewell can still arrive after the restart.
        let outcome = steward.handle_exit(&mut spawner, 2, ExitKind::Abnormal, 1);

        assert_eq!(outcome, Outcome::Unknown);
        assert_eq!(spawner.spawned.len(), 4);
    }

    #[test]
    fn permanent_children_restart_even_after_a_normal_exit() {
        let (mut steward, mut spawner) = three(Strategy::OneForOne);
        steward.handle_exit(&mut spawner, 1, ExitKind::Normal, 0);
        assert_eq!(steward.child_address(ChildId(1)), Some(4));
    }

    #[test]
    fn transient_children_restart_only_after_failing() {
        let mut spawner = Recorder::default();
        let mut steward = Steward::new(policy(Strategy::OneForOne, 3, 100));
        steward
            .start_child(&mut spawner, ChildId(1), Restart::Transient)
            .unwrap();

        steward.handle_exit(&mut spawner, 1, ExitKind::Normal, 0);
        assert_eq!(steward.child_address(ChildId(1)), None);
        assert_eq!(spawner.spawned.len(), 1);

        let mut steward = Steward::new(policy(Strategy::OneForOne, 3, 100));
        steward
            .start_child(&mut spawner, ChildId(1), Restart::Transient)
            .unwrap();
        let address = steward.child_address(ChildId(1)).unwrap();
        steward.handle_exit(&mut spawner, address, ExitKind::Abnormal, 0);
        assert_ne!(steward.child_address(ChildId(1)), Some(address));
        assert!(steward.child_address(ChildId(1)).is_some());
    }

    #[test]
    fn temporary_children_are_forgotten_not_restarted() {
        let mut spawner = Recorder::default();
        let mut steward = Steward::new(policy(Strategy::OneForOne, 3, 100));
        steward
            .start_child(&mut spawner, ChildId(1), Restart::Temporary)
            .unwrap();

        let outcome = steward.handle_exit(&mut spawner, 1, ExitKind::Abnormal, 0);

        assert_eq!(outcome, Outcome::Handled);
        assert_eq!(steward.child_address(ChildId(1)), None);
        assert_eq!(spawner.spawned.len(), 1);
    }

    #[test]
    fn exceeding_the_intensity_stops_everything_and_escalates() {
        let (mut steward, mut spawner) = three(Strategy::OneForOne);
        // Allowed: three restarts within the window.
        let mut address = 2;
        for now in 0..3 {
            assert_eq!(
                steward.handle_exit(&mut spawner, address, ExitKind::Abnormal, now),
                Outcome::Handled
            );
            address = steward.child_address(ChildId(2)).unwrap();
        }

        let outcome = steward.handle_exit(&mut spawner, address, ExitKind::Abnormal, 3);

        assert_eq!(outcome, Outcome::Escalate(Escalation::IntensityExceeded));
        assert_eq!(steward.running_count(), 0);
        // Children 3 and 1 were still running and are stopped last-started first.
        assert_eq!(spawner.terminated, vec![3, 1]);
    }

    #[test]
    fn old_restarts_age_out_of_the_window() {
        let (mut steward, mut spawner) = three(Strategy::OneForOne);
        steward.policy.intensity = 1;
        steward.policy.period = 10;

        let mut address = 2;
        for now in [0, 10, 20, 30] {
            assert_eq!(
                steward.handle_exit(&mut spawner, address, ExitKind::Abnormal, now),
                Outcome::Handled,
                "restart at {now}"
            );
            address = steward.child_address(ChildId(2)).unwrap();
        }
    }

    #[test]
    fn zero_intensity_allows_no_restarts() {
        let (mut steward, mut spawner) = three(Strategy::OneForOne);
        steward.policy.intensity = 0;
        assert_eq!(
            steward.handle_exit(&mut spawner, 1, ExitKind::Abnormal, 0),
            Outcome::Escalate(Escalation::IntensityExceeded)
        );
    }

    #[test]
    fn one_for_all_stops_siblings_last_first_and_starts_all_in_order() {
        let (mut steward, mut spawner) = three(Strategy::OneForAll);

        let outcome = steward.handle_exit(&mut spawner, 2, ExitKind::Abnormal, 0);

        assert_eq!(outcome, Outcome::Handled);
        assert_eq!(spawner.terminated, vec![3, 1]);
        assert_eq!(
            &spawner.spawned[3..],
            &[(ChildId(1), 4), (ChildId(2), 5), (ChildId(3), 6)]
        );
        assert_eq!(steward.running_count(), 3);
    }

    #[test]
    fn rest_for_one_restarts_the_failed_child_and_those_after_it() {
        let (mut steward, mut spawner) = three(Strategy::RestForOne);

        steward.handle_exit(&mut spawner, 2, ExitKind::Abnormal, 0);

        assert_eq!(spawner.terminated, vec![3]);
        assert_eq!(&spawner.spawned[3..], &[(ChildId(2), 4), (ChildId(3), 5)]);
        assert_eq!(steward.child_address(ChildId(1)), Some(1));
    }

    #[test]
    fn a_group_restart_counts_as_one_restart() {
        let (mut steward, mut spawner) = three(Strategy::OneForAll);
        steward.policy.intensity = 1;

        steward.handle_exit(&mut spawner, 2, ExitKind::Abnormal, 0);

        assert_eq!(steward.restarts.len(), 1);
    }

    #[test]
    fn a_child_that_will_not_restart_escalates() {
        let (mut steward, mut spawner) = three(Strategy::OneForOne);
        spawner.fail_spawns = true;

        let outcome = steward.handle_exit(&mut spawner, 2, ExitKind::Abnormal, 0);

        assert_eq!(
            outcome,
            Outcome::Escalate(Escalation::SpawnFailed {
                child: ChildId(2),
                error: "no room"
            })
        );
        assert_eq!(steward.running_count(), 0);
    }

    #[test]
    fn shutdown_stops_children_last_started_first() {
        let (mut steward, mut spawner) = three(Strategy::OneForOne);
        steward.shutdown(&mut spawner);
        assert_eq!(spawner.terminated, vec![3, 2, 1]);
        assert_eq!(steward.running_count(), 0);
    }
}
