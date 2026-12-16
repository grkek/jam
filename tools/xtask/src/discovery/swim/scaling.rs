//! Configure the primary and grant once. Only change workload after boot.
use super::{Child, Pins, write};
use foundation::address::LocalAddress;

#[derive(Default, PartialEq)]
enum Stage {
    #[default]
    Initial,
    Primary,
    Loaded,
    LiveCensus,
    Recovering,
    Draining,
    FinalCensus,
    Withdrawn,
}
#[derive(Default)]
pub(super) struct Drill {
    stage: Stage,
    baseline: u64,
    previous: Option<LocalAddress>,
    cycles: u8,
    replies: u8,
    first_replica_call: Option<u64>,
}
impl Drill {
    pub(super) fn begin(&self, pins: &Pins, guests: &mut [Child]) -> Result<(), String> {
        let mut grant = vec![b'V'];
        grant.extend(pins.keys[0]);
        write(&mut guests[1], &grant)?;
        let mut policy = vec![b'H'];
        policy.extend(pins.keys[2]);
        write(&mut guests[0], &policy)?;
        write(&mut guests[1], &[b'C', 0])
    }
    pub(super) fn census(&mut self, bytes: &[u8], guests: &mut [Child]) -> Result<(), String> {
        let (&id, bytes) = bytes.split_first().ok_or("missing census")?;
        let count = u64::from_le_bytes(bytes.try_into().map_err(|_| "invalid census")?);
        match (&self.stage, id) {
            (Stage::Initial, 0) => {
                self.baseline = count;
                self.stage = Stage::Primary;
            }
            (Stage::LiveCensus, 1) if count == self.baseline + 1 => {
                println!(
                    "Replica answered over three hops. {count} occupied slots. Releasing primary backlog."
                );
                write(&mut guests[2], &[b'Q', 0])?;
                self.stage = Stage::Recovering;
            }
            (Stage::FinalCensus, 2) if count == self.baseline => {
                println!("Node 1 returned to {count} occupied slots.");
                self.stage = Stage::Withdrawn;
            }
            _ => {
                return Err(format!(
                    "unexpected census {id} with {count} occupied slots"
                ));
            }
        }
        Ok(())
    }
    pub(super) fn retired(&mut self, bytes: &[u8], guests: &mut [Child]) -> Result<(), String> {
        let (address, calls) = bytes.split_first_chunk().ok_or("missing worker")?;
        let actor = LocalAddress::from_packed(u64::from_le_bytes(*address));
        let completed = u64::from_le_bytes(calls.try_into().map_err(|_| "invalid drain evidence")?);
        if self.stage != Stage::Draining
            || completed < 2
            || self.previous == Some(actor)
            || actor.generation_counter() == 0
        {
            return Err("unexpected worker retirement".into());
        }
        self.previous = Some(actor);
        println!("Replica {actor:?} drained after {completed} calls and retired.");
        self.stage = Stage::FinalCensus;
        write(&mut guests[1], &[b'C', 2])
    }
    pub(super) fn echo(
        &mut self,
        now: u64,
        provider: usize,
        sample: &[u8],
        guests: &mut [Child],
    ) -> Result<bool, String> {
        let expected = match self.stage {
            Stage::Primary | Stage::Withdrawn => provider == 2 && sample.is_empty(),
            Stage::Loaded => provider == 1 && sample.len() == 22 && sample[5] >= 60,
            Stage::Recovering => provider == 2 && sample.len() == 22 && sample[5] <= 20,
            _ => return Ok(false),
        };
        if !expected {
            self.replies = 0;
            return Ok(false);
        }
        if self.cycles == 2 && self.stage == Stage::Loaded {
            let first = *self.first_replica_call.get_or_insert_with(|| {
                println!("Holding pressure beyond one lease to verify renewal.");
                now
            });
            if now.saturating_sub(first) <= distribution::scaling::LEASE {
                return Ok(false);
            }
        }
        self.replies += 1;
        if self.replies < 2 {
            return Ok(false);
        }
        self.replies = 0;
        match self.stage {
            Stage::Primary | Stage::Withdrawn => {
                if self.cycles == 2 {
                    return Ok(true);
                }
                self.cycles += 1;
                println!(
                    "Cycle {}. Node 2 serving alone. Applying inbox pressure.",
                    self.cycles
                );
                write(&mut guests[2], &[b'Q', 1])?;
                self.stage = Stage::Loaded;
            }
            Stage::Loaded => {
                self.stage = Stage::LiveCensus;
                write(&mut guests[1], &[b'C', 1])?;
            }
            Stage::Recovering => {
                println!("Primary serving again while the replica is still published.");
                self.stage = Stage::Draining;
            }
            _ => return Err("unexpected echo".into()),
        }
        Ok(false)
    }
}
