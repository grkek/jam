//! Genesis owns this local scope. Anyone may resolve a published service.
#![no_std]

mod directory;
use directory::{Directory, Targets, parse};
use foundation::{
    address::LocalAddress,
    farewell::{FAREWELL_TAG, FarewellNotice, KERNEL_ADDRESS},
    name::Name,
    observation::State,
    system_call_status::SystemCallStatus,
    user_land::{BIND, BINDING_RESULT, LOOKUP, REGISTRY_NAME, RESOLVED, UNBIND},
};
use runtime::{
    inbox::{ReceivedMessage, tell_actor},
    lifecycle::{unwatch_actor, watch_actor},
    observation::read_census,
};

struct LocalTargets;
impl Targets for LocalTargets {
    fn live(&self, target: LocalAddress) -> bool {
        read_census(u64::from(target.slot_index())).is_ok_and(|([_, packed, state, ..], _)| {
            packed == target.to_packed()
                && state != State::Free as u64
                && state != State::Exiting as u64
        })
    }

    fn watch(&mut self, target: LocalAddress) -> Result<(), SystemCallStatus> {
        watch_actor(target)
    }

    fn unwatch(&mut self, target: LocalAddress) {
        let _ = unwatch_actor(target);
    }
}

/// One supervised directory per Genesis incarnation.
#[derive(Default)]
pub struct Registry {
    directory: Directory,
}

impl Registry {
    /// Only live Genesis-owned Peer.* aliases are visible to distribution.
    pub fn public_bindings(&self) -> impl Iterator<Item = (Name, LocalAddress)> + '_ {
        self.directory.public_bindings(&LocalTargets)
    }

    /// Process one authenticated delivery. A departed requester can lose its reply.
    pub fn handle(
        &mut self,
        owner: LocalAddress,
        own: LocalAddress,
        request: &ReceivedMessage<'_>,
    ) {
        let correlation = request.correlation;
        if request.tag == FAREWELL_TAG && request.sender == KERNEL_ADDRESS {
            if let Ok(notice) = FarewellNotice::from_wire_bytes(request.payload) {
                self.directory.forget(notice.actor);
            }
        } else if request.tag == BIND || request.tag == UNBIND {
            let status = self
                .directory
                .update(
                    &mut LocalTargets,
                    owner,
                    request.sender,
                    request.payload,
                    LocalAddress::from_packed(correlation),
                    request.tag == BIND,
                )
                .map_or_else(|error| error, |()| SystemCallStatus::Accepted);
            let _ = tell_actor(
                request.sender,
                BINDING_RESULT,
                correlation,
                &status.number().to_le_bytes(),
            );
        } else if request.tag == LOOKUP {
            let result = parse(request.payload)
                .ok()
                .and_then(|name| {
                    if name == REGISTRY_NAME {
                        Some(own)
                    } else if name == Name::GENESIS {
                        Some(owner)
                    } else {
                        self.directory.lookup(&mut LocalTargets, name)
                    }
                })
                .map_or(0, LocalAddress::to_packed);
            let _ = tell_actor(request.sender, RESOLVED, correlation, &result.to_le_bytes());
        }
    }
}
