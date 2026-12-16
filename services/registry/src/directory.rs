//! Bounded local bindings. Only the first alias for each actor costs a watch.
use foundation::{
    address::LocalAddress,
    name::Name,
    system_call_status::SystemCallStatus as Status,
    user_land::{KERNEL_STEWARD, REGISTRY_NAME, SYSTEM_STEWARD},
};

/// The watch budget bounds distinct targets separately from alias storage.
const MAXIMUM_BINDINGS: usize = 32;

pub(crate) trait Targets {
    fn live(&self, target: LocalAddress) -> bool;
    fn watch(&mut self, target: LocalAddress) -> Result<(), Status>;
    fn unwatch(&mut self, target: LocalAddress);
}

#[derive(Default)]
pub(crate) struct Directory {
    bindings: [Option<(Name, LocalAddress)>; MAXIMUM_BINDINGS],
}

pub(crate) fn parse(bytes: &[u8]) -> Result<Name, Status> {
    core::str::from_utf8(bytes)
        .ok()
        .and_then(|text| Name::new(text).ok())
        .ok_or(Status::InvalidArgument)
}

impl Directory {
    pub(crate) fn public_bindings<'a>(
        &'a self,
        targets: &'a impl Targets,
    ) -> impl Iterator<Item = (Name, LocalAddress)> + 'a {
        self.bindings
            .iter()
            .flatten()
            .copied()
            .filter(move |(name, actor)| name.as_str().starts_with("Peer.") && targets.live(*actor))
    }

    fn contains(&self, target: LocalAddress) -> bool {
        self.bindings
            .iter()
            .flatten()
            .any(|&(_, actor)| actor == target)
    }

    pub(crate) fn forget(&mut self, target: LocalAddress) {
        for entry in &mut self.bindings {
            if entry.is_some_and(|(_, actor)| actor == target) {
                *entry = None;
            }
        }
    }

    pub(crate) fn lookup(
        &mut self,
        targets: &mut impl Targets,
        name: Name,
    ) -> Option<LocalAddress> {
        let &(_, actor) = self
            .bindings
            .iter()
            .flatten()
            .find(|(key, _)| *key == name)?;
        if targets.live(actor) {
            return Some(actor);
        }
        // The farewell may be behind this lookup in the inbox.
        self.forget(actor);
        targets.unwatch(actor);
        None
    }

    pub(crate) fn update(
        &mut self,
        targets: &mut impl Targets,
        owner: LocalAddress,
        sender: LocalAddress,
        bytes: &[u8],
        target: LocalAddress,
        bind: bool,
    ) -> Result<(), Status> {
        if sender != owner {
            return Err(Status::PermissionDenied);
        }
        let name = parse(bytes)?;
        if [Name::GENESIS, REGISTRY_NAME, KERNEL_STEWARD, SYSTEM_STEWARD].contains(&name) {
            return Err(Status::PermissionDenied);
        }
        if target.generation_counter() == 0 {
            return Err(Status::MalformedAddress);
        }
        if !bind {
            let slot = self
                .bindings
                .iter_mut()
                .find(|entry| **entry == Some((name, target)))
                .ok_or(Status::ActorNotFound)?;
            *slot = None;
            if !self.contains(target) {
                targets.unwatch(target);
            }
            return Ok(());
        }
        if let Some(previous) = self.lookup(targets, name) {
            return if previous == target {
                Ok(())
            } else {
                Err(Status::PermissionDenied)
            };
        }
        if name.as_str().starts_with("Peer.")
            && self.public_bindings(targets).count() >= foundation::user_land::EXPORT_LIMIT
        {
            return Err(Status::BudgetExhausted);
        }
        let needs_watch = !self.contains(target);
        let slot = self
            .bindings
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Status::BudgetExhausted)?;
        if needs_watch {
            targets.watch(target)?;
        }
        // Watching a departed actor succeeds and queues NoSuchActor.
        if !targets.live(target) {
            targets.unwatch(target);
            self.forget(target);
            return Err(Status::ActorNotFound);
        }
        *slot = Some((name, target));
        Ok(())
    }
}
