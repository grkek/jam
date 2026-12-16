//! Fixed three-voter Raft for one ownership register. Each heartbeat carries the
//! complete bounded prefix (previous index and term both zero).
use alloc::vec::Vec;

/// Application channel and protocol version.
pub const MAGIC: &[u8; 4] = b"JRF1";
const LIMIT: u8 = 64;
const NONE: u8 = 255;
const VOTERS: core::ops::Range<u8> = 0..3;
type Messages = Vec<(u8, Vec<u8>)>;

/// Volatile local role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Waiting for heartbeats.
    Follower,
    /// Seeking a majority.
    Candidate,
    /// Replicating entries.
    Leader,
}
/// Input from the local timer, authenticated transport or controller.
#[derive(Clone, Copy)]
pub enum Input<'a> {
    /// Drive elections and heartbeats.
    Tick,
    /// Authenticated source station and message.
    Packet(u8, &'a [u8]),
    /// Propose an owner. Only a committed assignment establishes ownership.
    Assign(u8),
}
/// Durable local observation, potentially stale during a partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    /// Local role.
    pub role: Role,
    /// Current term.
    pub term: u64,
    /// Last index including speculative entries.
    pub last: u8,
    /// Committed prefix length.
    pub committed: u8,
    /// Last committed (fencing index, owner).
    pub assignment: Option<(u8, u8)>,
    /// True when no further command or election entry fits.
    pub full: bool,
    /// Has this term committed an entry?
    pub current: bool,
}

fn number(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}
#[derive(Clone, Default, PartialEq, Eq)]
struct Log {
    committed: u8,
    entries: Vec<(u64, u8)>,
}
impl Log {
    fn last(&self) -> (u64, u8) {
        (
            self.entries.last().map_or(0, |e| e.0),
            u8::try_from(self.entries.len()).unwrap_or(LIMIT),
        )
    }
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend([self.committed, self.last().1]);
        for &(term, owner) in &self.entries {
            out.extend(term.to_le_bytes());
            out.push(owner);
        }
    }
    fn decode(bytes: &[u8], term: u64) -> Option<Self> {
        let (&[committed, count], rest) = bytes.split_first_chunk()?;
        if count > LIMIT || committed > count || rest.len() != usize::from(count) * 9 {
            return None;
        }
        let mut log = Self {
            committed,
            entries: Vec::new(),
        };
        for chunk in rest.chunks_exact(9) {
            let (&owner, raw) = chunk.split_last()?;
            let epoch = number(raw)?;
            if epoch == 0
                || epoch > term
                || epoch < log.last().0
                || (owner != NONE && !VOTERS.contains(&owner))
            {
                return None;
            }
            log.entries.push((epoch, owner));
        }
        Some(log)
    }
    fn reconcile(&mut self, other: &Self) -> Option<u8> {
        let common = self
            .entries
            .iter()
            .zip(&other.entries)
            .take_while(|(a, b)| a == b)
            .count();
        if let Some(new) = other.entries.get(common) {
            if common < usize::from(self.committed)
                || self.entries.get(common).is_some_and(|old| old.0 == new.0)
            {
                return None;
            }
            self.entries.truncate(common);
            self.entries.extend_from_slice(other.entries.get(common..)?);
        }
        // A delayed shorter append cannot discard or acknowledge a matching suffix.
        self.committed = self.committed.max(other.committed);
        Some(other.last().1)
    }
}
enum RemoteProcedureCall {
    Request(u64, u8),
    Vote(bool),
    Append(Log),
    Matched(u8),
}
impl RemoteProcedureCall {
    fn encode(&self, term: u64) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend(term.to_le_bytes());
        match self {
            Self::Request(last, index) => {
                out.extend([0, *index]);
                out.extend(last.to_le_bytes());
            }
            Self::Vote(granted) => out.extend([1, u8::from(*granted)]),
            Self::Append(log) => {
                out.push(2);
                log.encode(&mut out);
            }
            Self::Matched(index) => out.extend([3, *index]),
        }
        out
    }
    fn decode(bytes: &[u8]) -> Option<(u64, Self)> {
        let (raw, body) = bytes.strip_prefix(MAGIC)?.split_first_chunk::<8>()?;
        let term = number(raw)?;
        if term == 0 {
            return None;
        }
        let remote_procedure_call = match body {
            [0, index @ 0..=LIMIT, raw @ ..] => {
                let last = number(raw)?;
                if last > term || (last == 0) != (*index == 0) {
                    return None;
                }
                Self::Request(last, *index)
            }
            [1, granted @ 0..=1] => Self::Vote(*granted == 1),
            [2, raw @ ..] => Self::Append(Log::decode(raw, term)?),
            [3, index @ 0..=LIMIT] => Self::Matched(*index),
            _ => return None,
        };
        Some((term, remote_procedure_call))
    }
}
#[derive(Clone, Default, PartialEq, Eq)]
struct State {
    term: u64,
    vote: Option<u8>,
    log: Log,
}
/// One voter. Serialize inputs and durably replace the image before calling persisted.
pub struct Node {
    id: u8,
    state: State,
    role: Role,
    revision: u64,
    pending: Option<Messages>,
    deadline: u64,
    random: u64,
}
impl Node {
    /// Bootstrap once, with independent jitter seeds and monotonic nanoseconds.
    #[must_use]
    pub fn new(id: u8, now: u64, seed: u64) -> Option<Self> {
        if !VOTERS.contains(&id) {
            return None;
        }
        let mut node = Self {
            id,
            state: State::default(),
            role: Role::Follower,
            revision: 0,
            pending: None,
            deadline: 0,
            random: seed.wrapping_add(u64::from(id)),
        };
        node.reset(now);
        Some(node)
    }
    /// Load the latest integrity-checked image for the same voter configuration.
    #[must_use]
    pub fn restore(id: u8, now: u64, seed: u64, image: &[u8]) -> Option<Self> {
        let mut node = Self::new(id, now, seed)?;
        let (revision, rest) = image
            .strip_prefix(b"JRS1")?
            .strip_prefix(&[id])?
            .split_first_chunk::<8>()?;
        let (raw, rest) = rest.split_first_chunk::<8>()?;
        let (&vote, log) = rest.split_first()?;
        let term = number(raw)?;
        if vote != NONE && !VOTERS.contains(&vote) {
            return None;
        }
        node.revision = number(revision)?;
        node.state = State {
            term,
            vote: (vote != NONE).then_some(vote),
            log: Log::decode(log, term)?,
        };
        Some(node)
    }
    /// Compare all durable entries and the commit index independently of local votes.
    #[must_use]
    pub fn same_log(&self, other: &Self) -> bool {
        !self.saving() && !other.saving() && self.state.log == other.state.log
    }

    /// Complete replacement image and revision.
    #[must_use]
    pub fn image(&self) -> (u64, Vec<u8>) {
        let mut out = b"JRS1".to_vec();
        out.push(self.id);
        out.extend(self.revision.to_le_bytes());
        out.extend(self.state.term.to_le_bytes());
        out.push(self.state.vote.unwrap_or(NONE));
        self.state.log.encode(&mut out);
        (self.revision, out)
    }
    /// True while waiting for storage. Retry the same image if the reply is lost.
    #[must_use]
    pub const fn saving(&self) -> bool {
        self.pending.is_some()
    }
    /// Release deferred packets once for the matching durable revision.
    pub fn persisted(&mut self, revision: u64) -> Messages {
        if revision == self.revision {
            self.pending.take().unwrap_or_default()
        } else {
            Vec::new()
        }
    }
    /// Suppress observations until durable.
    #[must_use]
    pub fn view(&self) -> Option<View> {
        if self.saving() {
            return None;
        }
        let log = &self.state.log;
        let committed = log.committed;
        let prefix = log.entries.get(..usize::from(committed))?;
        let assignment = prefix
            .iter()
            .enumerate()
            .rev()
            .find(|(_, e)| e.1 != NONE)
            .and_then(|(i, e)| Some((u8::try_from(i + 1).ok()?, e.1)));
        Some(View {
            full: log.last().1 == LIMIT,
            role: self.role,
            term: self.state.term,
            last: log.last().1,
            committed,
            assignment,
            current: prefix.last().is_some_and(|e| e.0 == self.state.term),
        })
    }
    fn reset(&mut self, now: u64) {
        self.random = self
            .random
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        self.deadline = now.saturating_add(1_200_000_000 + (self.random >> 16) % 1_200_000_000);
    }
    fn broadcast(&self, remote_procedure_call: &RemoteProcedureCall, out: &mut Messages) {
        for peer in VOTERS.filter(|&p| p != self.id) {
            out.push((peer, remote_procedure_call.encode(self.state.term)));
        }
    }
    fn replicate(&mut self, now: u64, out: &mut Messages) {
        self.deadline = now.saturating_add(250_000_000);
        self.broadcast(&RemoteProcedureCall::Append(self.state.log.clone()), out);
    }
    fn append(&mut self, owner: u8, now: u64, out: &mut Messages) {
        if self.state.log.last().1 < LIMIT {
            self.state.log.entries.push((self.state.term, owner));
        }
        self.replicate(now, out);
    }
    /// Return immediately sendable packets. Check saving after every step.
    pub fn step(&mut self, now: u64, input: Input<'_>) -> Messages {
        let mut out = Vec::new();
        if self.saving() || self.revision == u64::MAX {
            return out;
        }
        let before = self.state.clone();
        match input {
            Input::Tick if now >= self.deadline => {
                if self.role == Role::Leader {
                    self.replicate(now, &mut out);
                } else if let Some(term) = self.state.term.checked_add(1) {
                    self.state.term = term;
                    self.role = Role::Candidate;
                    self.state.vote = Some(self.id);
                    self.reset(now);
                    let (last, index) = self.state.log.last();
                    self.broadcast(&RemoteProcedureCall::Request(last, index), &mut out);
                }
            }
            Input::Assign(owner) if self.role == Role::Leader && VOTERS.contains(&owner) => {
                self.append(owner, now, &mut out);
            }
            Input::Packet(from, bytes) if from != self.id && VOTERS.contains(&from) => {
                if let Some((term, remote_procedure_call)) = RemoteProcedureCall::decode(bytes) {
                    self.receive(now, from, term, remote_procedure_call, &mut out);
                }
            }
            _ => (),
        }
        if before != self.state {
            self.revision += 1;
            self.pending = Some(out);
            return Vec::new();
        }
        out
    }
    fn receive(
        &mut self,
        now: u64,
        from: u8,
        term: u64,
        remote_procedure_call: RemoteProcedureCall,
        out: &mut Messages,
    ) {
        if term < self.state.term {
            if matches!(
                remote_procedure_call,
                RemoteProcedureCall::Request(..) | RemoteProcedureCall::Append(_)
            ) {
                out.push((
                    from,
                    RemoteProcedureCall::Vote(false).encode(self.state.term),
                ));
            }
            return;
        }
        if term > self.state.term {
            self.state.term = term;
            self.state.vote = None;
            self.role = Role::Follower;
        }
        match remote_procedure_call {
            RemoteProcedureCall::Request(last, index) => {
                let grant = self.state.vote.is_none_or(|v| v == from)
                    && (last, index) >= self.state.log.last();
                if grant {
                    self.state.vote = Some(from);
                    self.reset(now);
                }
                out.push((from, RemoteProcedureCall::Vote(grant).encode(term)));
            }
            // Exactly three voters, so self plus one distinct peer is a majority.
            RemoteProcedureCall::Vote(true) if self.role == Role::Candidate => {
                self.role = Role::Leader;
                self.append(NONE, now, out);
            }
            RemoteProcedureCall::Append(log) if self.role != Role::Leader => {
                self.role = Role::Follower;
                self.reset(now);
                if let Some(index) = self.state.log.reconcile(&log) {
                    out.push((from, RemoteProcedureCall::Matched(index).encode(term)));
                }
            }
            RemoteProcedureCall::Matched(index)
                if self.role == Role::Leader && index > self.state.log.committed =>
            {
                if self
                    .state
                    .log
                    .entries
                    .get(usize::from(index - 1))
                    .is_some_and(|e| e.0 == term)
                {
                    self.state.log.committed = index;
                    self.replicate(now, out);
                }
            }
            _ => (),
        }
    }
}
