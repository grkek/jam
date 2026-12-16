//! Guest decisions drive replication. The launcher controls only initial grants,
//! application backlog and independent occupancy audits on both worker hosts.
use super::{Child, Pins, write};
use foundation::address::LocalAddress;

const HOSTS: [usize; 2] = [1, 4];
const PRIMARY: usize = 2;

#[derive(Default, Clone, Copy, PartialEq, Debug)]
enum Stage {
    #[default]
    Baseline,
    Primary,
    First,
    CheckFirst,
    Both,
    CheckBoth,
    RetireSecond,
    CheckRemaining,
    Remaining,
    RetireFirst,
    CheckEmpty,
    Recovered,
}

#[derive(Default)]
pub(super) struct Drill {
    stage: Stage,
    first: Option<usize>,
    counts: [Option<u64>; 2],
    baseline: [u64; 2],
    last: Option<usize>,
    consecutive: u8,
}

impl Drill {
    pub(super) fn begin(&self, pins: &Pins, guests: &mut [Child]) -> Result<(), String> {
        let mut grant = vec![b'V'];
        grant.extend(pins.keys[0]);
        for host in HOSTS {
            write(&mut guests[host], &grant)?;
        }
        let mut policy = vec![b'H'];
        policy.extend(pins.keys[PRIMARY]);
        write(&mut guests[0], &policy)?;
        self.audit(guests)
    }
    fn audit(&self, guests: &mut [Child]) -> Result<(), String> {
        let id = match self.stage {
            Stage::Baseline => 0,
            Stage::CheckFirst => 1,
            Stage::CheckBoth => 2,
            Stage::CheckRemaining => 3,
            Stage::CheckEmpty => 4,
            _ => return Err("unexpected audit stage".into()),
        };
        for host in HOSTS {
            write(&mut guests[host], &[b'C', id])?;
        }
        Ok(())
    }
    pub(super) fn census(
        &mut self,
        source: usize,
        bytes: &[u8],
        guests: &mut [Child],
    ) -> Result<(), String> {
        let (&id, data) = bytes.split_first().ok_or("missing census")?;
        let occupied = u64::from_le_bytes(data.try_into().map_err(|_| "invalid census")?);
        let index = HOSTS
            .iter()
            .position(|host| *host == source)
            .ok_or("unexpected census host")?;
        let expected = match (self.stage, id) {
            (Stage::Baseline, 0) => {
                self.baseline[index] = occupied;
                0
            }
            (Stage::CheckFirst, 1) | (Stage::CheckRemaining, 3) => {
                u64::from(self.first == Some(source))
            }
            (Stage::CheckBoth, 2) => 1,
            (Stage::CheckEmpty, 4) => 0,
            _ => return Err("unexpected census sequence".into()),
        };
        if self.counts[index].replace(occupied).is_some()
            || occupied != self.baseline[index] + expected
        {
            return Err(format!(
                "unexpected node {source} census at {:?}: {occupied} slots",
                self.stage
            ));
        }
        let [Some(one), Some(four)] = self.counts else {
            return Ok(());
        };
        self.counts = [None; 2];
        println!("Node 1 and 4 occupied slots: {one} / {four}.");
        self.stage = match self.stage {
            Stage::Baseline => Stage::Primary,
            Stage::CheckFirst | Stage::CheckBoth => {
                let first = self.first.ok_or("missing first replica")?;
                let load = self.stage == Stage::CheckFirst;
                println!(
                    "Setting replica {first} backlog to {}%.",
                    if load { 75 } else { 0 }
                );
                write(&mut guests[first], &[b'Q', u8::from(load)])?;
                if load {
                    Stage::Both
                } else {
                    Stage::RetireSecond
                }
            }
            Stage::CheckRemaining => Stage::Remaining,
            Stage::CheckEmpty => Stage::Recovered,
            _ => return Err("unexpected census".into()),
        };
        Ok(())
    }
    pub(super) fn retired(
        &mut self,
        source: usize,
        bytes: &[u8],
        guests: &mut [Child],
    ) -> Result<(), String> {
        let (actor, data) = bytes.split_first_chunk().ok_or("missing address")?;
        let actor = LocalAddress::from_packed(u64::from_le_bytes(*actor));
        let calls = u64::from_le_bytes(data.try_into().map_err(|_| "missing calls")?);
        if !HOSTS.contains(&source) || actor.generation_counter() == 0 || calls < 2 {
            return Err("invalid retirement evidence".into());
        }
        self.stage = match self.stage {
            Stage::RetireSecond if Some(source) != self.first => Stage::CheckRemaining,
            Stage::RetireFirst if Some(source) == self.first => Stage::CheckEmpty,
            stage => {
                return Err(format!(
                    "unexpected retirement of node {source} at {stage:?}"
                ));
            }
        };
        println!("Node {source} drained {calls} calls and retired {actor:?}.");
        self.audit(guests)
    }
    pub(super) fn echo(&mut self, provider: usize, guests: &mut [Child]) -> Result<bool, String> {
        let expected = match self.stage {
            Stage::Primary | Stage::Recovered => provider == PRIMARY,
            Stage::First => HOSTS.contains(&provider),
            Stage::Both => HOSTS.contains(&provider) && Some(provider) != self.first,
            Stage::Remaining => Some(provider) == self.first,
            _ => return Ok(false),
        };
        if !expected || self.last != Some(provider) {
            self.consecutive = 0;
        }
        self.last = Some(provider);
        if !expected {
            return Ok(false);
        }
        self.consecutive += 1;
        if self.consecutive < 2 {
            return Ok(false);
        }
        self.consecutive = 0;
        println!("Two fresh named replies from node {provider}.");
        match self.stage {
            Stage::Primary | Stage::Remaining => {
                let load = self.stage == Stage::Primary;
                write(&mut guests[PRIMARY], &[b'Q', u8::from(load)])?;
                self.stage = if load {
                    Stage::First
                } else {
                    Stage::RetireFirst
                };
            }
            Stage::First | Stage::Both => {
                if self.stage == Stage::First {
                    self.first = Some(provider);
                    self.stage = Stage::CheckFirst;
                } else {
                    self.stage = Stage::CheckBoth;
                }
                self.audit(guests)?;
            }
            Stage::Recovered => return Ok(true),
            _ => return Err("unexpected reply".into()),
        }
        Ok(false)
    }
}
