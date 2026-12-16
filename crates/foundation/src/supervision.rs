//! The rules of supervision, kept free of the kernel so every one of them can be tested.
//!
//! An actor's ending reaches three groups: the actors **watching** it, its **parent** if the
//! two are tethered, and its **children**. The kernel applies the answers given here, and the
//! tests below state each rule once.

use crate::{
    address::LocalAddress,
    cause::Cause,
    configuration::{Lineage, Survival},
    resource_budget::ResourceBudget,
};

/// The program a spawn starts when it asks for Genesis.
pub const GENESIS_PROGRAM: u64 = 0;

/// The program a spawn starts when it asks for Ping.
pub const PING_PROGRAM: u64 = 1;

/// Spawn flag: the child is tethered to its parent. Absent means untethered.
pub const SPAWN_TETHERED: u64 = 1 << 0;

/// Spawn flag: the child outlives its parent. Absent means it ends with its parent.
pub const SPAWN_DETACHED: u64 = 1 << 1;

/// Every spawn flag this version defines.
pub const SPAWN_FLAG_MASK: u64 = SPAWN_TETHERED | SPAWN_DETACHED;

/// Most actors that can watch one actor at a time.
pub const MAXIMUM_WATCHERS: usize = 8;

/// Inbox space kept for farewells that ordinary messages cannot use.
///
/// An actor may hold at most this many pending relationships that will produce a farewell, which
/// is its watches plus its tethered children, counting farewells it has not yet received. That
/// bound is what lets the kernel promise a farewell always fits.
pub const INBOX_FAREWELL_RESERVE: usize = 16;

/// Reads the flags of a spawn request.
///
/// Returns `None` when any bit this version does not define is set, so an actor written for a
/// newer kernel is refused rather than quietly given something it did not ask for.
#[must_use]
pub const fn decode_spawn_flags(flags: u64) -> Option<(Lineage, Survival)> {
    if flags & !SPAWN_FLAG_MASK != 0 {
        return None;
    }
    let lineage = if flags & SPAWN_TETHERED != 0 {
        Lineage::Tethered
    } else {
        Lineage::Untethered
    };
    let survival = if flags & SPAWN_DETACHED != 0 {
        Survival::Detached
    } else {
        Survival::CascadesWithParent
    };
    Some((lineage, survival))
}

/// Whether `caller` may terminate an actor whose parent is `parent`.
///
/// Only the parent and Genesis may. Watching an actor grants nothing, which is why a watcher can
/// see an actor end without being able to cause it.
#[must_use]
pub fn may_terminate(
    caller: LocalAddress,
    parent: Option<LocalAddress>,
    genesis: Option<LocalAddress>,
) -> bool {
    parent == Some(caller) || genesis == Some(caller)
}

/// Whether one more farewell-capable relationship fits, given how many the actor already holds.
///
/// `commitments` counts watches that have not fired and tethered children that have not ended.
/// `queued_farewells` counts farewells already sitting unreceived in the inbox. Together they can
/// never exceed [`INBOX_FAREWELL_RESERVE`], so every farewell that is ever sent has a slot waiting.
#[must_use]
pub const fn admits_commitment(commitments: usize, queued_farewells: usize) -> bool {
    commitments.saturating_add(queued_farewells) < INBOX_FAREWELL_RESERVE
}

/// What a child's ending does to its parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParentReaction {
    /// The parent is untouched.
    Nothing,
    /// The parent is a guardian, so it learns of the failure through a farewell and carries on.
    Notify,
    /// The failure travels along the tether and the parent ends too.
    Fall,
}

/// What a child's ending does to its parent.
///
/// Only a failure travels along a tether: a tethered child that finishes its work lets its parent
/// be. A guardian turns the fall into a farewell, which is how a supervisor outlives the failures
/// of the actors it supervises.
#[must_use]
pub const fn parent_reaction(
    lineage: Lineage,
    cause: Cause,
    parent_is_guardian: bool,
) -> ParentReaction {
    match lineage {
        Lineage::Untethered => ParentReaction::Nothing,
        Lineage::Tethered => {
            if !cause.is_abnormal() {
                ParentReaction::Nothing
            } else if parent_is_guardian {
                ParentReaction::Notify
            } else {
                ParentReaction::Fall
            }
        }
    }
}

/// What a parent's ending does to one of its children.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildFate {
    /// The child ends with [`Cause::ParentDeparted`].
    EndsWithParent,
    /// The child survives and Genesis becomes its parent.
    Adopted,
}

/// What a parent's ending does to a child spawned with `survival`.
#[must_use]
pub const fn child_fate(survival: Survival) -> ChildFate {
    match survival {
        Survival::CascadesWithParent => ChildFate::EndsWithParent,
        Survival::Detached => ChildFate::Adopted,
    }
}

/// The budget a child receives, given what its parent holds and what the system gives by default.
///
/// `requested_memory_pages` is the memory the parent asked for, where zero means "the default".
/// The inbox budgets are never negotiated: a child gets the system default, lowered to the parent's
/// own if the parent lowered theirs. Returns `None` for a request too large to represent.
///
/// Whether the parent may grant the result is a separate question, answered by
/// [`crate::resource_budget::Limit::check_grant`].
#[must_use]
pub fn child_budget(
    parent: ResourceBudget,
    default: ResourceBudget,
    requested_memory_pages: u64,
) -> Option<ResourceBudget> {
    let memory_budget_in_pages = if requested_memory_pages == 0 {
        default
            .memory_budget_in_pages
            .min(parent.memory_budget_in_pages)
    } else {
        u32::try_from(requested_memory_pages).ok()?
    };
    Some(ResourceBudget {
        memory_budget_in_pages,
        inbox_message_budget: default
            .inbox_message_budget
            .min(parent.inbox_message_budget),
        inbox_byte_budget: default.inbox_byte_budget.min(parent.inbox_byte_budget),
        staging_queue_message_budget: default
            .staging_queue_message_budget
            .min(parent.staging_queue_message_budget),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;

    fn actor(slot: u32) -> LocalAddress {
        LocalAddress::new(slot, 1)
    }

    #[test]
    fn no_flags_means_untethered_and_cascading() {
        assert_eq!(
            decode_spawn_flags(0),
            Some((Lineage::Untethered, Survival::CascadesWithParent))
        );
    }

    #[test]
    fn each_flag_changes_only_its_own_choice() {
        assert_eq!(
            decode_spawn_flags(SPAWN_TETHERED),
            Some((Lineage::Tethered, Survival::CascadesWithParent))
        );
        assert_eq!(
            decode_spawn_flags(SPAWN_DETACHED),
            Some((Lineage::Untethered, Survival::Detached))
        );
        assert_eq!(
            decode_spawn_flags(SPAWN_TETHERED | SPAWN_DETACHED),
            Some((Lineage::Tethered, Survival::Detached))
        );
    }

    #[test]
    fn a_flag_this_version_does_not_define_is_refused() {
        for bit in 2..64 {
            assert_eq!(decode_spawn_flags(1 << bit), None, "bit {bit}");
        }
        assert_eq!(decode_spawn_flags(u64::MAX), None);
    }

    #[test]
    fn the_parent_and_genesis_may_terminate_and_nobody_else() {
        let parent = actor(1);
        let genesis = actor(2);
        let stranger = actor(3);

        assert!(may_terminate(parent, Some(parent), Some(genesis)));
        assert!(may_terminate(genesis, Some(parent), Some(genesis)));
        assert!(!may_terminate(stranger, Some(parent), Some(genesis)));
    }

    #[test]
    fn an_orphan_can_only_be_terminated_by_genesis() {
        let genesis = actor(2);
        assert!(may_terminate(genesis, None, Some(genesis)));
        assert!(!may_terminate(actor(5), None, Some(genesis)));
    }

    #[test]
    fn with_no_genesis_nobody_but_a_parent_has_authority() {
        // Under a boot that designates no Genesis, an orphan has nobody who may end it.
        assert!(!may_terminate(actor(1), None, None));
        assert!(may_terminate(actor(1), Some(actor(1)), None));
    }

    #[test]
    fn a_new_generation_of_the_parents_slot_is_not_the_parent() {
        let parent = LocalAddress::new(7, 1);
        let reused_slot = LocalAddress::new(7, 2);
        assert!(!may_terminate(reused_slot, Some(parent), None));
    }

    #[test]
    fn commitments_and_unreceived_farewells_share_one_reserve() {
        assert!(admits_commitment(0, 0));
        assert!(admits_commitment(INBOX_FAREWELL_RESERVE - 1, 0));
        assert!(!admits_commitment(INBOX_FAREWELL_RESERVE, 0));
        // A farewell nobody has received yet still occupies its slot.
        assert!(!admits_commitment(INBOX_FAREWELL_RESERVE - 1, 1));
        assert!(admits_commitment(
            INBOX_FAREWELL_RESERVE / 2,
            INBOX_FAREWELL_RESERVE / 2 - 1
        ));
    }

    #[test]
    fn the_reserve_cannot_be_overflowed_by_large_counts() {
        assert!(!admits_commitment(usize::MAX, usize::MAX));
        assert!(!admits_commitment(usize::MAX, 0));
    }

    fn failure() -> [Cause; 4] {
        let someone = Address::Local(actor(9));
        [
            Cause::Faulted,
            Cause::Panicked,
            Cause::Terminated {
                requester_address: someone,
            },
            Cause::MemoryBudgetExhausted,
        ]
    }

    #[test]
    fn an_untethered_child_never_affects_its_parent() {
        for cause in failure() {
            assert_eq!(
                parent_reaction(Lineage::Untethered, cause, false),
                ParentReaction::Nothing
            );
            assert_eq!(
                parent_reaction(Lineage::Untethered, cause, true),
                ParentReaction::Nothing
            );
        }
    }

    #[test]
    fn a_tethered_failure_brings_down_an_ordinary_parent() {
        for cause in failure() {
            assert_eq!(
                parent_reaction(Lineage::Tethered, cause, false),
                ParentReaction::Fall
            );
        }
    }

    #[test]
    fn a_guardian_is_told_instead_of_falling() {
        for cause in failure() {
            assert_eq!(
                parent_reaction(Lineage::Tethered, cause, true),
                ParentReaction::Notify
            );
        }
    }

    #[test]
    fn finishing_normally_never_travels_along_a_tether() {
        for guardian in [false, true] {
            assert_eq!(
                parent_reaction(Lineage::Tethered, Cause::Completed, guardian),
                ParentReaction::Nothing
            );
        }
    }

    #[test]
    fn cascading_children_end_and_detached_children_are_adopted() {
        assert_eq!(
            child_fate(Survival::CascadesWithParent),
            ChildFate::EndsWithParent
        );
        assert_eq!(child_fate(Survival::Detached), ChildFate::Adopted);
    }
    fn budget(memory: u32) -> ResourceBudget {
        ResourceBudget {
            memory_budget_in_pages: memory,
            inbox_message_budget: 62,
            inbox_byte_budget: 62_000,
            staging_queue_message_budget: 7,
        }
    }

    #[test]
    fn asking_for_zero_memory_means_the_default() {
        let child = child_budget(budget(5_000), budget(128), 0).unwrap();
        assert_eq!(child, budget(128));
    }

    #[test]
    fn the_default_is_lowered_to_what_the_parent_holds() {
        let child = child_budget(budget(64), budget(128), 0).unwrap();
        assert_eq!(child.memory_budget_in_pages, 64);
    }

    #[test]
    fn an_explicit_request_is_taken_as_asked_and_judged_elsewhere() {
        let child = child_budget(budget(128), budget(128), 4_000).unwrap();
        assert_eq!(child.memory_budget_in_pages, 4_000);
    }

    #[test]
    fn a_request_too_large_to_represent_is_refused_not_wrapped() {
        assert_eq!(
            child_budget(budget(128), budget(128), u64::from(u32::MAX) + 1),
            None
        );
        assert_eq!(child_budget(budget(128), budget(128), u64::MAX), None);
    }

    #[test]
    fn inbox_budgets_follow_the_smaller_of_default_and_parent() {
        let mut parent = budget(128);
        parent.inbox_message_budget = 10;
        parent.inbox_byte_budget = 5_000;
        parent.staging_queue_message_budget = 1;
        let child = child_budget(parent, budget(128), 0).unwrap();
        assert_eq!(child.inbox_message_budget, 10);
        assert_eq!(child.inbox_byte_budget, 5_000);
        assert_eq!(child.staging_queue_message_budget, 1);
    }
}
