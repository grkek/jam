//! Only local launcher controls travel on serial. All requests, responses
//! and named worker calls travel through the encrypted guest network.
use super::{Child, Pins, write};
use foundation::{
    address::{ADDRESS_WIRE_BYTE_COUNT, Address, LocalAddress},
    remote_spawn::outcome,
    system_call_status::SystemCallStatus as Status,
};

#[derive(Default)]
pub(super) struct Drill {
    stage: u8,
    baseline: Option<u64>,
    awaiting_census: bool,
    worker: Option<LocalAddress>,
    broker: Option<LocalAddress>,
}
impl Drill {
    pub(super) fn begin(&mut self, pins: &Pins, guests: &mut [Child]) -> Result<(), String> {
        let mut grant = vec![b'S'];
        grant.extend(pins.keys[0]);
        write(&mut guests[1], &grant)?;
        write(&mut guests[0], &[b'T', 0])?;
        self.awaiting_census = true;
        write(&mut guests[1], &[b'C', 0])
    }

    pub(super) fn audit(&mut self, bytes: &[u8], guests: &mut [Child]) -> Result<bool, String> {
        let (&stage, bytes) = bytes.split_first().ok_or("missing census")?;
        if !self.awaiting_census || stage != self.stage {
            return Err("unexpected census sequence".into());
        }
        let occupied = u64::from_le_bytes(bytes.try_into().map_err(|_| "malformed census")?);
        let baseline = *self.baseline.get_or_insert(occupied);
        let expected = baseline + u64::from(matches!(stage, 4..=7 | 9 | 10));
        if occupied != expected {
            return Err(format!(
                "stage {stage} expected {expected} occupied slots, found {occupied}"
            ));
        }
        self.awaiting_census = false;
        if stage == 11 {
            println!("Occupied actor slots returned to {baseline} after each retirement.");
            return Ok(true);
        }
        if matches!(stage, 7 | 10) {
            write(&mut guests[1], b"D")?;
        }
        self.stage += 1;
        write(
            &mut guests[if stage == 0 { 4 } else { 0 }],
            &[b'T', self.stage],
        )?;
        Ok(false)
    }

    pub(super) fn observe(
        &mut self,
        source: usize,
        bytes: &[u8],
        pins: &Pins,
        guests: &mut [Child],
    ) -> Result<(), String> {
        let (&stage, bytes) = bytes.split_first().ok_or("missing stage")?;
        if stage < self.stage || self.awaiting_census {
            return Ok(());
        }
        if stage != self.stage
            || source != if stage == 1 { 4 } else { 0 }
            || !pins.connected[source][1]
            || !pins.connected[1][source]
        {
            return Err("unexpected spawn path".into());
        }
        let (sender, body) = bytes
            .split_at_checked(ADDRESS_WIRE_BYTE_COUNT)
            .ok_or("short spawn evidence")?;
        let Ok(Address::Remote(peer)) = Address::from_wire_bytes(sender) else {
            return Err("expected remote reply".into());
        };
        if peer.node_identifier().to_wire_bytes() != pins.keys[1] {
            return Err("wrong worker node".into());
        }
        let result = outcome(body).ok_or("malformed spawn outcome")?;
        let actor = peer.local_address();
        if !matches!(stage, 7 | 10) && *self.broker.get_or_insert(actor) != actor {
            return Err("spawner changed".into());
        }
        match (stage, result) {
            (1, Err(Status::PermissionDenied)) => write(&mut guests[4], &[b'T', 0])?,
            (2, Err(Status::InvalidArgument)) | (3 | 6, Err(Status::BudgetExhausted)) => (),
            (4 | 9, Ok(address))
                if Some(address) != self.worker && Some(address) != self.broker =>
            {
                self.worker = Some(address)
            }
            (5, Ok(address)) if Some(address) == self.worker => (),
            (7 | 10, Ok(address)) if Some(address) == self.worker && address == actor => (),
            (8 | 11, Err(Status::ActorNotFound)) => (),
            _ => return Err(format!("unexpected result at stage {stage}: {result:?}")),
        }
        println!("Stage {stage}, node {source} received {result:?} from node 1.");
        self.awaiting_census = true;
        write(&mut guests[1], &[b'C', stage])
    }
}
