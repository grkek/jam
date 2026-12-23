//! Node statistics served by a supervised strand inside Observatory.
#![no_std]
use foundation::strand::{
    address::{Envelope, StrandAddress},
    executor::{Executor, ExecutorConfiguration, Exit, Failure, StrandContext, StrandOptions},
    mailbox::Selector,
    steward::{ChildId, Restart, RestartPolicy, Steward, Strategy},
    supervised::{Factories, StrandSpawner, pump},
};
use foundation::{
    address::{ADDRESS_WIRE_BYTE_COUNT, Address},
    observation::{STATISTICS_RECORD_BYTE_COUNT, encode},
    tag::Tag,
    user_land::{SNAPSHOT, STATISTICS},
};
use runtime::{
    execution::monotonic_nanoseconds,
    inbox::ReceivedMessage,
    observation::read_statistics,
    routing::{decode_received, tell_address},
};

const WORKER: ChildId = ChildId(1);

async fn statistics_worker(context: StrandContext) -> Exit {
    loop {
        let request = context.receive(Selector::ANY).await;
        #[cfg(feature = "recovery")]
        if request.tag == foundation::user_land::CRASH {
            return Err(Failure { code: 1 });
        }
        let (address, correlation) = request
            .payload
            .split_at_checked(ADDRESS_WIRE_BYTE_COUNT)
            .ok_or(Failure { code: 2 })?;
        let recipient = Address::from_wire_bytes(address).map_err(|_| Failure { code: 2 })?;
        let correlation =
            u64::from_le_bytes(correlation.try_into().map_err(|_| Failure { code: 2 })?);
        let record = read_statistics().map_err(|_| Failure { code: 3 })?;
        let mut bytes = [0; STATISTICS_RECORD_BYTE_COUNT];
        if encode(&record, &mut bytes) {
            // A client can exit while its request is being processed.
            let _ = tell_address(recipient, STATISTICS, correlation, &bytes);
        }
    }
}

/// The actor owns the worker's mailbox and restart policy.
pub struct Observatory {
    executor: Executor,
    factories: Factories,
    steward: Steward<StrandAddress>,
}

impl Observatory {
    /// Start the worker. Failure escalates to the actor's supervisor.
    #[must_use]
    pub fn start() -> Option<Self> {
        let mut executor = Executor::new(ExecutorConfiguration {
            strand_limit: 1,
            outbox_limit: 0,
        });
        let mut factories = Factories::new();
        factories.register(WORKER, StrandOptions::default(), statistics_worker);
        let mut steward = Steward::new(RestartPolicy {
            strategy: Strategy::OneForOne,
            intensity: 3,
            period: 60_000_000_000,
        });
        steward
            .start_child(
                &mut StrandSpawner::new(&mut executor, &mut factories),
                WORKER,
                Restart::Permanent,
            )
            .ok()?;
        let service = Self {
            executor,
            factories,
            steward,
        };
        #[cfg(feature = "recovery")]
        let service = service.verify_restart()?;
        Some(service)
    }

    #[cfg(feature = "recovery")]
    fn verify_restart(mut self) -> Option<Self> {
        let old = self.steward.child_address(WORKER)?;
        self.dispatch(foundation::user_land::CRASH, &[])?;
        let new = self.steward.child_address(WORKER)?;
        (old != new && !self.executor.is_alive(old) && self.executor.is_alive(new)).then_some(self)
    }

    fn dispatch(&mut self, tag: Tag, payload: &[u8]) -> Option<()> {
        let destination = self.steward.child_address(WORKER)?;
        self.executor
            .deliver(
                Envelope {
                    destination,
                    sender: StrandAddress::NONE,
                },
                tag,
                payload,
            )
            .ok()?;
        let now = monotonic_nanoseconds().ok()?;
        let turn = pump(
            &mut self.executor,
            &mut self.steward,
            &mut self.factories,
            now,
            4,
        );
        turn.escalation.is_none().then_some(())
    }

    /// Forward only a snapshot request. Return None on service failure.
    #[must_use]
    pub fn handle(&mut self, request: &ReceivedMessage<'_>) -> Option<()> {
        let Ok(request) = decode_received(request) else {
            return Some(());
        };
        if request.tag == SNAPSHOT && request.payload.is_empty() {
            let mut routing = [0; ADDRESS_WIRE_BYTE_COUNT + 8];
            let (address, correlation) = routing.split_at_mut(ADDRESS_WIRE_BYTE_COUNT);
            address.copy_from_slice(&request.sender.to_wire_bytes());
            correlation.copy_from_slice(&request.correlation.to_le_bytes());
            self.dispatch(SNAPSHOT, &routing)?;
        }
        Some(())
    }
}
