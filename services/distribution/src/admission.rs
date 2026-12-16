//! Single-worker authorization and duplicate suppression owned by the receiving supervisor.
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
        if request.number == 0 || request.image != ECHO_WORKER {
            return Err(Status::InvalidArgument);
        }
        if request.pages != WORKER_PAGES {
            return Err(Status::BudgetExhausted);
        }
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
