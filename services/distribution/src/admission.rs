//! Single-worker authorization and duplicate suppression owned by the receiving supervisor.
use crate::scaling::LEASE;
use foundation::{
    address::{LocalAddress, RemoteAddress},
    node_identifier::{IdentityScheme, NodeIdentifier},
    remote_spawn::{ECHO_WORKER, Request, WORKER_PAGES},
    system_call_status::SystemCallStatus as Status,
};

/// One grant per supervisor. Retain the last generation after its farewell.
#[derive(Default)]
pub struct Admission {
    trusted: Option<NodeIdentifier>,
    last: Option<(RemoteAddress, u64, LocalAddress)>,
}

impl Admission {
    /// Install a local pin once. Repeated configuration cannot reset the request history.
    pub fn grant(&mut self, peer: NodeIdentifier) -> bool {
        peer.scheme() == IdentityScheme::Ed25519MlDsa65Sha256
            && *self.trusted.get_or_insert(peer) == peer
    }

    /// Check the catalog and quota before invoking the local allocator.
    /// The supervisor supplies the current watched child, if any.
    ///
    /// # Errors
    /// Denies untrusted callers, invalid images, conflicting identifiers,
    /// exhausted capacity and requests for retired generations.
    pub fn admit(
        &mut self,
        caller: RemoteAddress,
        request: Request,
        live: Option<LocalAddress>,
        start: impl FnOnce() -> Result<LocalAddress, Status>,
    ) -> Result<LocalAddress, Status> {
        if self.trusted != Some(caller.node_identifier()) {
            return Err(Status::PermissionDenied);
        }
        validate(request)?;
        if let Some((owner, number, actor)) = self.last {
            if request.number < number {
                return Err(Status::ActorNotFound);
            }
            if request.number == number {
                if owner != caller {
                    return Err(Status::PermissionDenied);
                }
                return live
                    .filter(|&address| address == actor)
                    .ok_or(Status::ActorNotFound);
            }
        }
        if live.is_some() {
            return Err(Status::BudgetExhausted);
        }
        let actor = start()?;
        self.last = Some((caller, request.number, actor));
        Ok(actor)
    }
}

/// A local, one-way handoff. The two request sequences are independent.
/// The receiving Genesis serializes allocations and watches the only worker.
#[derive(Default)]
pub struct Authority {
    preferred: Admission,
    standby: Admission,
    promoted: bool,
    priority_since: Option<u64>,
    last_demand: Option<u64>,
}

impl Authority {
    /// Configure once. Neither replaying the grant nor changing its order
    /// can reset a promoted controller or erase request history.
    pub fn grant(&mut self, preferred: NodeIdentifier, standby: Option<NodeIdentifier>) -> bool {
        if self.preferred.trusted.is_some() {
            return self.preferred.trusted == Some(preferred) && self.standby.trusted == standby;
        }
        if let Some(peer) = standby {
            if preferred == peer
                || preferred.scheme() != IdentityScheme::Ed25519MlDsa65Sha256
                || !self.standby.grant(peer)
            {
                return false;
            }
        }
        self.preferred.grant(preferred)
    }

    /// Admit one request using the receiver's clock. Only a successful
    /// standby allocation fences the preferred controller permanently.
    ///
    /// # Errors
    /// Returns the catalog error, or `WouldBlock` while the current owner
    /// has priority or its child has yet to deliver a farewell.
    pub fn admit(
        &mut self,
        now: u64,
        caller: RemoteAddress,
        request: Request,
        live: Option<LocalAddress>,
        start: impl FnOnce() -> Result<LocalAddress, Status>,
    ) -> Result<LocalAddress, Status> {
        if self.promoted {
            return self.standby.admit(caller, request, live, start);
        }
        if self.standby.trusted == Some(caller.node_identifier()) {
            validate(request)?;
            // A quiet service sends no renewals. Give the preferred node
            // another priority window when a new burst of demand starts.
            if self
                .last_demand
                .is_none_or(|last| now.saturating_sub(last) > LEASE)
            {
                self.priority_since = Some(now);
            }
            self.last_demand = Some(now);
            let since = *self.priority_since.get_or_insert(now);
            if live.is_some() || now.saturating_sub(since) < LEASE {
                return Err(Status::WouldBlock);
            }
            let actor = self.standby.admit(caller, request, None, start)?;
            self.promoted = true;
            return Ok(actor);
        }
        let actor = self.preferred.admit(caller, request, live, start)?;
        if self.standby.trusted.is_some() {
            self.priority_since = Some(now);
            self.last_demand = Some(now);
        }
        Ok(actor)
    }
}

fn validate(request: Request) -> Result<(), Status> {
    if request.number == 0 || request.image != ECHO_WORKER {
        return Err(Status::InvalidArgument);
    }
    if request.pages != WORKER_PAGES {
        return Err(Status::BudgetExhausted);
    }
    Ok(())
}
