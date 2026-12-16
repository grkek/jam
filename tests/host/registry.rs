//! Exercise the EL0 directory with deterministic census and watch outcomes.
#[path = "../../services/registry/src/directory.rs"]
mod directory;
use directory::{Directory, Targets, parse};
use foundation::{address::LocalAddress, system_call_status::SystemCallStatus as Status};
const OWNER: LocalAddress = LocalAddress::new(2, 1);
const OLD: LocalAddress = LocalAddress::new(4, 1);
const NEW: LocalAddress = LocalAddress::new(4, 2);
const KEY: &[u8] = b"Service.1";
const ALIAS: &[u8] = b"my_alias-2";

#[derive(Default)]
struct Actors {
    dead: Option<LocalAddress>,
    full: bool,
    watches: Vec<LocalAddress>,
    releases: Vec<LocalAddress>,
}
impl Targets for Actors {
    fn live(&self, target: LocalAddress) -> bool {
        self.dead != Some(target)
    }
    fn watch(&mut self, target: LocalAddress) -> Result<(), Status> {
        if self.full {
            return Err(Status::BudgetExhausted);
        }
        self.watches.push(target);
        Ok(())
    }
    fn unwatch(&mut self, target: LocalAddress) {
        self.releases.push(target);
    }
}

#[test]
fn validates_names_authority_and_generations() {
    let mut directory = Directory::default();
    let mut actors = Actors::default();
    for key in [b"".as_slice(), b"a b", b"\xff", &[b'a'; 33]] {
        assert_eq!(
            directory.update(&mut actors, OWNER, OWNER, key, OLD, true),
            Err(Status::InvalidArgument)
        );
    }
    for key in [
        b"Local.Host.Registry".as_slice(),
        b"Local.Host.Genesis",
        b"Local.Host.SystemSteward",
        b"Local.Host.KernelSteward",
    ] {
        assert_eq!(
            directory.update(&mut actors, OWNER, OWNER, key, OLD, true),
            Err(Status::PermissionDenied)
        );
    }
    assert_eq!(
        directory.update(&mut actors, OWNER, NEW, KEY, OLD, true),
        Err(Status::PermissionDenied)
    );
    assert_eq!(
        directory.update(
            &mut actors,
            OWNER,
            OWNER,
            KEY,
            LocalAddress::new(2, 0),
            true
        ),
        Err(Status::MalformedAddress)
    );
    assert!(actors.watches.is_empty());
}

#[test]
fn aliases_share_a_watch_until_the_last_unbind() {
    let mut directory = Directory::default();
    let mut actors = Actors::default();
    for name in [KEY, KEY, ALIAS] {
        directory
            .update(&mut actors, OWNER, OWNER, name, OLD, true)
            .unwrap();
    }
    assert_eq!(actors.watches, [OLD]);
    assert_eq!(
        directory.update(&mut actors, OWNER, OWNER, KEY, NEW, true),
        Err(Status::PermissionDenied)
    );
    assert_eq!(
        directory.update(&mut actors, OWNER, NEW, KEY, OLD, false),
        Err(Status::PermissionDenied)
    );
    directory
        .update(&mut actors, OWNER, OWNER, KEY, OLD, false)
        .unwrap();
    assert!(actors.releases.is_empty());
    assert_eq!(
        directory.lookup(&mut actors, parse(ALIAS).unwrap()),
        Some(OLD)
    );
    directory
        .update(&mut actors, OWNER, OWNER, ALIAS, OLD, false)
        .unwrap();
    assert_eq!(actors.releases, [OLD]);
}

#[test]
fn delayed_farewell_and_unbind_cannot_remove_a_replacement() {
    let mut directory = Directory::default();
    let mut actors = Actors::default();
    for name in [KEY, ALIAS] {
        directory
            .update(&mut actors, OWNER, OWNER, name, OLD, true)
            .unwrap();
    }
    actors.dead = Some(OLD);
    directory
        .update(&mut actors, OWNER, OWNER, KEY, NEW, true)
        .unwrap();
    actors.dead = None;
    assert_eq!(directory.lookup(&mut actors, parse(ALIAS).unwrap()), None);
    directory.forget(OLD);
    assert_eq!(
        directory.update(&mut actors, OWNER, OWNER, KEY, OLD, false),
        Err(Status::ActorNotFound)
    );
    assert_eq!(
        directory.lookup(&mut actors, parse(KEY).unwrap()),
        Some(NEW)
    );
    directory.forget(NEW);
    assert_eq!(directory.lookup(&mut actors, parse(KEY).unwrap()), None);
}

#[test]
fn failed_watches_and_already_dead_targets_leave_no_binding() {
    let mut directory = Directory::default();
    let mut actors = Actors {
        full: true,
        ..Actors::default()
    };
    assert_eq!(
        directory.update(&mut actors, OWNER, OWNER, KEY, OLD, true),
        Err(Status::BudgetExhausted)
    );
    actors.full = false;
    actors.dead = Some(OLD);
    assert_eq!(
        directory.update(&mut actors, OWNER, OWNER, KEY, OLD, true),
        Err(Status::ActorNotFound)
    );
    actors.dead = None;
    assert_eq!(directory.lookup(&mut actors, parse(KEY).unwrap()), None);
    assert_eq!(actors.releases, [OLD]);
}

#[test]
fn full_directory_recovers_space_without_leaking_watches() {
    let mut directory = Directory::default();
    let mut actors = Actors::default();
    for index in 0..32 {
        directory
            .update(
                &mut actors,
                OWNER,
                OWNER,
                format!("worker.{index}").as_bytes(),
                OLD,
                true,
            )
            .unwrap();
    }
    assert_eq!(
        directory.update(&mut actors, OWNER, OWNER, KEY, NEW, true),
        Err(Status::BudgetExhausted)
    );
    assert_eq!(actors.watches, [OLD]);
    directory.forget(OLD);
    directory
        .update(&mut actors, OWNER, OWNER, KEY, NEW, true)
        .unwrap();
    assert_eq!(actors.watches, [OLD, NEW]);
}

#[test]
fn only_live_public_aliases_consume_the_export_budget() {
    let mut directory = Directory::default();
    let mut actors = Actors::default();
    directory
        .update(&mut actors, OWNER, OWNER, KEY, OLD, true)
        .unwrap();
    assert_eq!(directory.public_bindings(&actors).count(), 0);
    for index in 0..foundation::user_land::EXPORT_LIMIT {
        let name = format!("Peer.Service{index}");
        directory
            .update(&mut actors, OWNER, OWNER, name.as_bytes(), OLD, true)
            .unwrap();
    }
    assert_eq!(
        directory.update(&mut actors, OWNER, OWNER, b"Peer.Full", OLD, true),
        Err(Status::BudgetExhausted)
    );
    assert_eq!(
        directory.public_bindings(&actors).count(),
        foundation::user_land::EXPORT_LIMIT
    );
    actors.dead = Some(OLD);
    assert_eq!(directory.public_bindings(&actors).count(), 0);
    directory
        .update(&mut actors, OWNER, OWNER, b"Peer.Service0", NEW, true)
        .unwrap();
    directory.forget(OLD);
    assert_eq!(
        directory.public_bindings(&actors).collect::<Vec<_>>(),
        [(parse(b"Peer.Service0").unwrap(), NEW)]
    );
}
