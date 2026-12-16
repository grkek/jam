//! Private stable storage and partition drill. Only guests make consensus decisions.
use super::*;
use distribution::raft::{Node, View};
use std::{
    fs::{self, File},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
enum Stage {
    #[default]
    Election,
    Initial,
    Partition,
    Replacement,
    Heal,
    Stopping,
    Restart,
    Finish,
}
#[derive(Default)]
pub(super) struct Drill {
    stage: Stage,
    directory: PathBuf,
    configuration: Vec<u8>,
    views: [Option<View>; 3],
    revisions: [u64; 3],
    first: usize,
    term: u64,
    fence: u8,
    isolated: Option<usize>,
}
fn error(e: std::io::Error) -> String {
    e.to_string()
}
impl Drill {
    pub(super) fn begin(
        &mut self,
        root: &Path,
        pins: &Pins,
        guests: &mut [Child],
    ) -> Result<(), String> {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?;
        let parent = root.join("target/virtual/raft");
        fs::create_dir_all(&parent).map_err(error)?;
        self.directory = parent.join(time.as_nanos().to_string());
        fs::create_dir(&self.directory).map_err(error)?;
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(error)?;
        self.configuration = pins.keys.concat();
        write(&mut guests[0], &[b'T', 0])?;
        for guest in guests {
            write(guest, b"ZB")?;
        }
        Ok(())
    }
    pub(super) fn blocked(&self, a: usize, b: usize) -> bool {
        self.isolated.is_some_and(|id| id == a || id == b)
    }
    fn load(&self, id: usize) -> Result<Vec<u8>, String> {
        let data = fs::read(self.directory.join(id.to_string())).map_err(error)?;
        let (digest, body) = data
            .split_first_chunk::<32>()
            .ok_or("short storage record")?;
        if fingerprint(body) != *digest {
            return Err("storage checksum failed".into());
        }
        let image = body
            .strip_prefix(self.configuration.as_slice())
            .ok_or("wrong voter configuration")?;
        let voter = Node::restore(id as u8, 0, 0, image).ok_or("bad stored voter")?;
        if voter.image().0 != self.revisions[id] {
            return Err("stale revision".into());
        }
        Ok(image.to_vec())
    }
    fn save(&mut self, id: usize, image: &[u8], guest: &mut Child) -> Result<(), String> {
        let voter = Node::restore(id as u8, 0, 0, image).ok_or("invalid voter image")?;
        let revision = voter.image().0;
        if revision == self.revisions[id] + 1 {
            let temporary = self.directory.join("pending");
            let mut file = File::create(&temporary).map_err(error)?;
            let mut body = self.configuration.clone();
            body.extend(image);
            file.write_all(&fingerprint(&body))
                .and_then(|()| file.write_all(&body))
                .and_then(|()| file.sync_all())
                .map_err(error)?;
            fs::rename(temporary, self.directory.join(id.to_string())).map_err(error)?;
            File::open(&self.directory)
                .and_then(|f| f.sync_all())
                .map_err(error)?;
            self.revisions[id] = revision;
        }
        if self.load(id)? != image {
            return Err("conflicting storage revision".into());
        }
        let mut reply = b"ZA".to_vec();
        reply.extend(revision.to_le_bytes());
        write(guest, &reply)
    }
    pub(super) fn serial(
        &mut self,
        id: usize,
        line: &str,
        guests: &mut [Child],
    ) -> Result<bool, String> {
        if let Some((_, hex)) = line.split_once("Discovery frame 40 ") {
            self.save(id, &decode(hex)?, &mut guests[id])?;
        }
        if let Some((_, hex)) = line.split_once("Discovery frame 42 ") {
            if !matches!(self.stage, Stage::Stopping)
                || id != self.first
                || decode(hex)? != [id as u8]
            {
                return Err("unexpected voter stop".into());
            }
            let mut restart = b"ZR".to_vec();
            restart.extend(self.load(id)?);
            self.views[id] = None;
            self.stage = Stage::Restart;
            write(&mut guests[id], &restart)?;
        }
        let Some((_, hex)) = line.split_once("Discovery frame 41 ") else {
            return Ok(false);
        };
        let status = decode(hex)?;
        let (&leader, image) = status.split_first().ok_or("empty report")?;
        let node = Node::restore(id as u8, 0, 0, image).ok_or("malformed status")?;
        if node.image().0 != 0 && self.load(id)? != image {
            return Err("reported state before durable save".into());
        }
        let view = node.view().ok_or("missing view")?;
        if view.assignment.is_some_and(|(_, owner)| owner == 1) {
            return Err("minority committed".into());
        }
        self.views[id] = Some(view);

        let ready = leader == 1 && view.current && view.committed == view.last;
        match self.stage {
            Stage::Election if ready => {
                println!("Voter {id} elected at term {}.", view.term);
                self.term = view.term;
                write(&mut guests[id], b"ZP\x00")?;
                self.stage = Stage::Initial;
            }
            Stage::Initial if ready && self.agree(0, 3) => {
                self.first = id;
                self.term = view.term;
                self.fence = view.committed;
                self.isolated = Some(self.first);
                println!(
                    "Owner 0 committed at {}. Isolating voter {} and proposing owner 1 there.",
                    self.fence, self.first
                );
                write(&mut guests[self.first], b"ZP\x01")?;
                self.stage = Stage::Partition;
            }
            Stage::Partition
                if ready
                    && id != self.first
                    && view.term > self.term
                    && self.views[self.first]
                        .is_some_and(|v| v.last > self.fence && v.committed == self.fence) =>
            {
                println!(
                    "Voter {id} elected at term {}. Minority write remains uncommitted.",
                    view.term
                );
                self.term = view.term;
                write(&mut guests[id], b"ZP\x02")?;
                self.stage = Stage::Replacement;
            }
            Stage::Replacement if self.agree(2, 2) => {
                println!("Majority committed owner 2. Healing partition.");
                self.isolated = None;
                self.views[self.first] = None;
                self.stage = Stage::Heal;
            }
            Stage::Heal if self.agree(2, 3) => {
                self.verify_logs()?;
                println!("All logs agree. Restarting former leader's Raft component from disk.");
                write(&mut guests[self.first], b"ZS")?;
                self.stage = Stage::Stopping;
            }
            Stage::Restart if self.agree(2, 3) && ready => {
                write(&mut guests[id], b"ZP\x00")?;
                self.stage = Stage::Finish;
            }
            Stage::Finish if self.agree(0, 3) => {
                self.verify_logs()?;
                println!(
                    "All voters committed index {} after restore. Images in {}",
                    view.committed,
                    self.directory.display()
                );
                return Ok(true);
            }
            _ => (),
        }
        Ok(false)
    }
    fn agree(&self, owner: u8, required: usize) -> bool {
        self.views.iter().flatten().any(|first| {
            first.term >= self.term
                && first.current
                && first.committed == first.last
                && first.assignment.is_some_and(|(_, value)| value == owner)
                && self.views.iter().flatten().filter(|v| *v == first).count() >= required
        })
    }
    fn verify_logs(&self) -> Result<(), String> {
        let first = Node::restore(0, 0, 0, &self.load(0)?).ok_or("invalid first log")?;
        for i in 1..3 {
            let other = Node::restore(i as u8, 0, 0, &self.load(i)?).ok_or("invalid log")?;
            if !first.same_log(&other) {
                return Err("durable logs diverged".into());
            }
        }
        Ok(())
    }
}
