//! The launcher injects a worker fault and partitions entire Ethernet ports.
//! Only the receiving guest decides which authenticated controller may allocate.
use super::{Child, Pins, decode, write};
use foundation::{
    address::LocalAddress, remote_spawn::outcome, system_call_status::SystemCallStatus as Status,
};

const HOST: usize = 1;
const PRIMARY: usize = 2;
const PREFERRED: usize = 3;
const STANDBY: usize = 4;

#[derive(Default, Debug, Clone, Copy, PartialEq)]
enum Stage {
    #[default]
    Baseline,
    Primary,
    Initial,
    Fault,
    Replacement,
    Partition,
    Handoff,
    Rejoin,
    Orphan,
    Census,
    Recovered,
}

#[derive(Default)]
pub(super) struct Drill {
    stage: Stage,
    baseline: u64,
    worker: Option<LocalAddress>,
    previous: Option<LocalAddress>,
    replies: u8,
    waited: bool,
    fenced: bool,
    promoted: Option<LocalAddress>,
    drained: bool,
}

impl Drill {
    pub(super) fn begin(&self, pins: &Pins, guests: &mut [Child]) -> Result<(), String> {
        let mut grant = vec![b'V'];
        grant.extend(pins.keys[PREFERRED]);
        grant.extend(pins.keys[STANDBY]);
        write(&mut guests[HOST], &grant)?;
        let mut policy = vec![b'J'];
        policy.extend(pins.keys[PRIMARY]);
        for node in [PREFERRED, STANDBY] {
            write(&mut guests[node], &policy)?;
        }
        write(&mut guests[HOST], &[b'C', 0])
    }

    pub(super) fn blocked(&self, source: usize, target: usize) -> bool {
        let affected = |node| match self.stage {
            Stage::Partition | Stage::Handoff => node == PREFERRED,
            Stage::Orphan | Stage::Census | Stage::Recovered => matches!(node, PREFERRED | STANDBY),
            _ => false,
        };
        affected(source) || affected(target)
    }

    fn response(&mut self, source: usize, bytes: &[u8], pins: &Pins) -> Result<(), String> {
        let (pin, body) = bytes
            .split_first_chunk::<33>()
            .ok_or("short broker evidence")?;
        if *pin != pins.keys[HOST] {
            return Err("unexpected broker identity".into());
        }
        let result = outcome(body).ok_or("invalid broker result")?;
        match (source, result) {
            (STANDBY, Err(Status::WouldBlock)) => self.waited = true,
            (PREFERRED, Err(Status::PermissionDenied)) if self.stage == Stage::Rejoin => {
                if !self.fenced {
                    println!("Host denied the returning controller.");
                }
                self.fenced = true;
            }
            (PREFERRED, Err(Status::ActorNotFound))
                if matches!(self.stage, Stage::Fault | Stage::Replacement) => {}
            (PREFERRED, Ok(actor)) if self.stage == Stage::Initial => self.worker = Some(actor),
            (PREFERRED, Ok(actor))
                if self.stage == Stage::Replacement && Some(actor) != self.previous =>
            {
                if self.worker.is_none() {
                    println!("Controller 3 recovered the worker at {actor}.");
                }
                self.worker = Some(actor);
            }
            (PREFERRED, Ok(actor))
                if self.stage == Stage::Replacement && Some(actor) == self.previous => {}
            (PREFERRED, Ok(actor)) if Some(actor) == self.worker && self.promoted.is_none() => (),
            (STANDBY, Ok(actor))
                if matches!(
                    self.stage,
                    Stage::Partition | Stage::Handoff | Stage::Rejoin | Stage::Orphan
                ) && Some(actor) != self.previous
                    && Some(actor) != self.worker =>
            {
                if *self.promoted.get_or_insert(actor) != actor {
                    return Err("standby changed worker".into());
                }
            }
            _ => {
                return Err(format!(
                    "controller {source} returned {result:?} during {:?}",
                    self.stage
                ));
            }
        }
        if self.stage == Stage::Partition && self.drained && self.promoted.is_some() {
            println!("Standby acquired a new generation after the previous worker drained.");
            self.stage = Stage::Handoff;
        }
        Ok(())
    }

    pub(super) fn serial(
        &mut self,
        source: usize,
        line: &str,
        pins: &Pins,
        guests: &mut [Child],
    ) -> Result<bool, String> {
        if let Some((prefix, details)) = line.split_once(" fault on core ") {
            let worker = self.worker.ok_or("fault before spawn")?;
            if self.stage != Stage::Fault
                || source != HOST
                || !prefix.ends_with(&format!("Actor {worker}"))
                || !details.contains("breakpoint instruction")
            {
                return Err(line.into());
            }
            self.previous = self.worker.take();
            self.stage = Stage::Replacement;
            return Ok(true);
        }
        if let Some((_, hex)) = line.split_once("Discovery frame 39 ") {
            self.response(source, &decode(hex)?, pins)?;
            return Ok(true);
        }
        if source != HOST {
            return Ok(false);
        }
        if let Some((_, hex)) = line.split_once("Discovery frame 36 ") {
            let bytes = decode(hex)?;
            let (&id, rest) = bytes.split_first().ok_or("missing census")?;
            let occupied = u64::from_le_bytes(rest.try_into().map_err(|_| "invalid census")?);
            match (self.stage, id) {
                (Stage::Baseline, 0) => {
                    self.baseline = occupied;
                    self.stage = Stage::Primary;
                }
                (Stage::Census, 1) if occupied == self.baseline => {
                    println!(
                        "Both controllers isolated. Host returned to {occupied} occupied slots."
                    );
                    write(&mut guests[PRIMARY], &[b'Q', 0])?;
                    self.stage = Stage::Recovered;
                }
                _ => return Err(format!("unexpected census {id}, {occupied} occupied slots")),
            }
            return Ok(true);
        }
        if let Some((_, hex)) = line.split_once("Discovery frame 38 ") {
            let bytes = decode(hex)?;
            let (address, count) = bytes.split_first_chunk().ok_or("missing worker")?;
            let actor = LocalAddress::from_packed(u64::from_le_bytes(*address));
            let calls = u64::from_le_bytes(count.try_into().map_err(|_| "invalid drain")?);
            if calls < 2 {
                return Err("retired before serving calls".into());
            }
            println!("Host drained {actor} after {calls} calls.");
            match self.stage {
                Stage::Partition if Some(actor) == self.worker && !self.drained => {
                    self.drained = true;
                    if self.promoted.is_some() {
                        self.stage = Stage::Handoff;
                    }
                }
                Stage::Orphan if Some(actor) == self.promoted => {
                    self.stage = Stage::Census;
                    write(&mut guests[HOST], &[b'C', 1])?;
                }
                _ => return Err("unexpected retirement".into()),
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub(super) fn echo(&mut self, provider: usize, guests: &mut [Child]) -> Result<bool, String> {
        let ready = match self.stage {
            Stage::Primary | Stage::Recovered => provider == PRIMARY,
            Stage::Initial => self.waited && self.worker.is_some() && provider == HOST,
            Stage::Replacement => self.worker.is_some() && provider == HOST,
            Stage::Handoff => provider == HOST,
            Stage::Rejoin => self.fenced && provider == HOST,
            _ => false,
        };
        if !ready {
            self.replies = 0;
            return Ok(false);
        }
        self.replies += 1;
        if self.replies < 2 {
            return Ok(false);
        }
        self.replies = 0;
        self.stage = match self.stage {
            Stage::Primary => {
                println!("Applying pressure to primary 2.");
                write(&mut guests[PRIMARY], &[b'Q', 1])?;
                Stage::Initial
            }
            Stage::Initial => {
                println!("Faulting the serving worker on node 1.");
                write(&mut guests[HOST], b"F")?;
                Stage::Fault
            }
            Stage::Replacement => {
                println!("Replacement served named calls. Isolating controller 3.");
                Stage::Partition
            }
            Stage::Handoff => {
                println!("Controller 4's worker served named calls. Restoring controller 3.");
                Stage::Rejoin
            }
            Stage::Rejoin => {
                println!("Standby still serving. Isolating both controllers.");
                Stage::Orphan
            }
            Stage::Recovered => return Ok(true),
            _ => return Err("unexpected failover stage".into()),
        };
        Ok(false)
    }
}
