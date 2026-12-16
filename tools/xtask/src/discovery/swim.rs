//! Private Ethernet switch with deterministic partitions. Only the guests
//! run membership timers. The switch matches ciphertext to private guest receipts.
mod failover;
mod identity;
#[cfg(test)]
mod mesh_tests;
mod native;
mod raft;
mod replicas;
mod scaling;
mod spawning;
use super::{Board, Options, benchmark, build_board, decode, launch_network};
use distribution::swim::mesh::{fingerprint, station_pin};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::Child,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

enum Event {
    Serial(String),
    Ethernet(Vec<u8>),
    Observed(Vec<u8>, [u8; 18]),
    Closed,
}

fn destination(frame: &[u8], source: usize, count: usize) -> Result<usize, String> {
    if !(14..=1514).contains(&frame.len()) {
        return Err("invalid Ethernet size".into());
    }
    let target = match frame[5] {
        n if n > 0 && usize::from(n) <= count => usize::from(n - 1),
        _ => return Err("invalid destination".into()),
    };
    if frame[..5] != [0x52, 0x54, 0, 0x4a, 0x41]
        || frame[6..11] != frame[..5]
        || usize::from(frame[11]) != source + 1
        || frame[12..14] != [0x88, 0xb5]
    {
        return Err("invalid Ethernet header".into());
    }
    Ok(target)
}

fn listen(
    index: usize,
    guest: &mut Child,
    mut socket: UnixStream,
    events: mpsc::SyncSender<(usize, Event)>,
) -> Result<(), String> {
    let output = guest.stdout.take().ok_or("missing serial output")?;
    let serial = events.clone();
    thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            if serial.send((index, Event::Serial(line))).is_err() {
                return;
            }
        }
        let _ = serial.send((index, Event::Closed));
    });
    thread::spawn(move || {
        let mut prefix = [0; 4];
        while socket.read_exact(&mut prefix).is_ok() {
            let size = u32::from_be_bytes(prefix) as usize;
            if !(60..=1514).contains(&size) {
                break;
            }
            let mut frame = vec![0; size];
            if socket.read_exact(&mut frame).is_err()
                || events.send((index, Event::Ethernet(frame))).is_err()
            {
                break;
            }
        }
        let _ = events.send((index, Event::Closed));
    });
    Ok(())
}

fn write(guest: &mut Child, bytes: &[u8]) -> Result<(), String> {
    let input = guest.stdin.as_mut().ok_or("missing serial input")?;
    let size = u16::try_from(bytes.len()).map_err(|e| e.to_string())?;
    input
        .write_all(&size.to_be_bytes())
        .and_then(|()| input.write_all(bytes))
        .map_err(|e| e.to_string())
}

struct Pins {
    keys: Vec<[u8; 33]>,
    connected: Vec<Vec<bool>>,
}
fn config(
    identity: &identity::Identity,
    index: usize,
    keys: &[[u8; 33]],
) -> zeroize::Zeroizing<Vec<u8>> {
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(41 + 33 * keys.len()));
    bytes.extend(b"JM\x03\x00");
    bytes.extend(identity.epoch.to_le_bytes());
    bytes.push(index as u8);
    bytes.extend(&identity.seeds[index * 32..index * 32 + 32]);
    for key in keys {
        bytes.extend(key);
    }
    bytes
}
fn provision(guests: &mut [Child], sparse: bool, primary: usize) -> Result<Pins, String> {
    let identity = identity::reserve()?;
    let count = guests.len();
    let mut keys = Vec::new();
    for seed in identity.seeds.chunks_exact(32).take(count) {
        let pin = station_pin(seed.try_into().map_err(|_| "invalid seed size")?)
            .ok_or("identity derivation failed")?;
        if keys.len() == 1 {
            println!(
                "Reserved boot epoch {}. Node 1 hybrid identity {pin}",
                identity.epoch
            );
        }
        keys.push(pin.to_wire_bytes());
    }
    for (index, guest) in guests.iter_mut().enumerate() {
        let mut bytes = config(&identity, index, &keys);
        if sparse {
            bytes[3] = 2;
            bytes.truncate(41);
            bytes.push(count as u8);
        }
        write(guest, &bytes)?;
    }
    write(&mut guests[primary], &[b'P', 1])?;
    Ok(Pins {
        keys,
        connected: vec![vec![false; count]; count],
    })
}

fn reprovision(guests: &mut [Child], pins: &mut Pins) -> Result<u32, String> {
    let identity = identity::reserve()?;
    let pin = station_pin(
        identity.seeds[32..64]
            .try_into()
            .map_err(|_| "missing seed")?,
    )
    .ok_or("missing pin")?;
    if pin.to_wire_bytes() != pins.keys[1] {
        return Err("hybrid station identity changed".into());
    }
    let mut control = vec![b'R', 1];
    control.extend(identity.epoch.to_le_bytes());
    for (index, guest) in guests.iter_mut().enumerate() {
        pins.connected[index][1] = false;
        pins.connected[1][index] = false;
        if index != 1 {
            write(guest, &control)?;
        }
    }
    write(&mut guests[1], &config(&identity, 1, &pins.keys))?;
    write(&mut guests[1], &[b'P', 1])?;
    Ok(identity.epoch)
}

// Only forward encrypted traffic after matching the guest's private serial
// observation. Serial and Ethernet are independent streams and may race.
#[derive(Default)]
struct Audit {
    frames: std::collections::HashMap<(usize, [u8; 32]), Vec<u8>>,
    reports: std::collections::HashMap<(usize, [u8; 32]), [u8; 18]>,
}
impl Audit {
    fn pair(&mut self, source: usize, event: Event) -> Result<Option<Event>, String> {
        let (frame, observation) = match event {
            Event::Serial(ref line) if line.contains("Discovery frame 22 ") => {
                let data = decode(
                    line.split_once("Discovery frame 22 ")
                        .ok_or("missing receipt")?
                        .1,
                )?;
                let (fields, hash) = data.split_first_chunk::<18>().ok_or("short receipt")?;
                let key = (source, hash.try_into().map_err(|_| "bad digest")?);
                if let Some(frame) = self.frames.remove(&key) {
                    (frame, *fields)
                } else {
                    if self.reports.len() >= 512 || self.reports.insert(key, *fields).is_some() {
                        return Err("duplicate or excessive receipts".into());
                    }
                    return Ok(None);
                }
            }
            Event::Ethernet(frame) if frame[14..].starts_with(b"JAM-AE\x01\x03") => {
                let key = (source, fingerprint(&frame[14..]));
                if let Some(fields) = self.reports.remove(&key) {
                    (frame, fields)
                } else {
                    if self.frames.len() >= 512 || self.frames.insert(key, frame).is_some() {
                        return Err("duplicate or excessive unmatched frames".into());
                    }
                    return Ok(None);
                }
            }
            other => return Ok(Some(other)),
        };
        if observation[0].checked_add(1) != Some(frame[5]) {
            return Err("wrong encrypted destination".into());
        }
        Ok(Some(Event::Observed(frame, observation)))
    }
}

struct Network<'a> {
    output: &'a Path,
    options: &'a Options,
    sender: mpsc::SyncSender<(usize, Event)>,
}
impl Network<'_> {
    fn start(&self, index: usize, reader: usize) -> Result<(Child, UnixStream), String> {
        let (port, nic) = UnixStream::pair().map_err(|e| e.to_string())?;
        port.set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        let input = port.try_clone().map_err(|e| e.to_string())?;
        let mut guest = launch_network(self.output, index, &nic, self.options)?;
        if let Err(error) = listen(reader, &mut guest, input, self.sender.clone()) {
            let _ = benchmark::stop(&mut guest);
            return Err(error);
        }
        Ok((guest, port))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    Bootstrap,
    Joining,
    Indirect,
    Isolated,
    Healing,
    Leaving,
    Restarting,
    Rejoined,
}

fn exercise(
    network: &Network,
    guests: &mut [Child],
    ports: &mut [UnixStream],
    events: &mpsc::Receiver<(usize, Event)>,
) -> Result<(), String> {
    let count = guests.len();
    let mut rebooted = false;
    let mut epoch = 0;
    let mut leave_seen = false;
    let mut statistics = vec![[0u64; 8]; count];
    let mut ready = vec![false; count];
    let mut pins = None;
    let mut views = vec![vec![(0u8, 0u64); count]; count];
    let mut phase = Phase::Bootstrap;
    let mut echoes = EchoAudit::default();
    let mut success = false;
    let mut missing = false;
    let mut indirect = 0;
    let mut before = 0;
    let mut saw_suspicion = false;
    let mut failed_version = 0;
    // Require the entire helper exchange to carry the dropped probe's ID.
    let mut route = [
        (0, 1, 1, 1),
        (0, 2, 3, 1),
        (2, 1, 4, 0),
        (1, 2, 5, 0),
        (2, 0, 6, 1),
    ];
    let mut step = 0;
    let mut probe = 0;
    let mut dropped = 0;
    let mut verified = 0;
    let mut audit = Audit::default();
    let mut lost_handshake = false;
    let mut handshake_count = 0;
    let mut activated = false;
    let mut renewed = false;
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        let (source, event) = events
            .recv_timeout(
                deadline
                    .checked_duration_since(Instant::now())
                    .ok_or_else(||format!("membership {phase:?} timed out after {handshake_count} handshake frames"))?,
            )
            .map_err(|e| format!("membership {phase:?} {e}, views {views:?}"))?;
        // Retired readers may still have queued events from the old process.
        if rebooted && source == 1 {
            continue;
        }
        let source = source % count;
        let Some(event) = audit.pair(source, event)? else {
            continue;
        };
        match event {
            Event::Closed => return Err(format!("node {source} disconnected")),
            Event::Serial(line) => {
                if line.contains("Fatal:")
                    || line.contains("PANIC")
                    || line.contains(" fault on core ")
                {
                    return Err(line);
                }
                if line.contains("Userland ready:") {
                    if source == 1 && phase == Phase::Restarting {
                        epoch = reprovision(guests, pins.as_mut().ok_or("missing pins")?)?;
                        println!("Node 1 rebooted with its original key at epoch {epoch}.");
                        activated = false;
                        phase = Phase::Rejoined;
                        continue;
                    }
                    if ready[source] {
                        return Err("unexpected user_land restart".into());
                    }
                    ready[source] = true;
                    if ready.iter().all(|done| *done) {
                        pins = Some(provision(guests, false, 1)?);
                    }
                }
                if let Some((_, hex)) = line.split_once("Discovery frame 25 ") {
                    let pin = decode(hex)?;
                    let group = pins.as_mut().ok_or("unprovisioned station")?;
                    let peer = group
                        .keys
                        .iter()
                        .position(|p| p.as_slice() == pin)
                        .ok_or("unexpected hybrid identity")?;
                    if source == peer || group.connected[source][peer] {
                        return Err("invalid duplicate session".into());
                    }
                    group.connected[source][peer] = true;
                    if !activated
                        && group
                            .connected
                            .iter()
                            .enumerate()
                            .all(|(i, row)| row.iter().enumerate().all(|(j, ok)| i == j || *ok))
                    {
                        println!(
                            "All {} pairwise hybrid sessions established after {handshake_count} handshake frames.",
                            count * (count - 1) / 2
                        );
                        if !renewed {
                            println!("Renewing the live session between stations 0 and 1.");
                            renewed = true;
                            group.connected[0][1] = false;
                            group.connected[1][0] = false;
                            write(&mut guests[0], &[b'K', 1, 1, 0, 0, 0])?;
                            write(&mut guests[1], &[b'K', 0, 1, 0, 0, 0])?;
                            continue;
                        }
                        for (i, guest) in guests.iter_mut().enumerate() {
                            if (i == 1) == rebooted {
                                write(guest, b"G")?;
                            }
                        }
                        activated = true;
                    }
                    continue;
                }
                if let Some((_, hex)) = line.split_once("Discovery frame 9 ") {
                    let bytes = decode(hex)?;
                    if bytes.len() != 64 {
                        return Err("invalid detector statistics".into());
                    }
                    for (slot, word) in statistics[source].iter_mut().zip(bytes.chunks_exact(8)) {
                        *slot =
                            u64::from_le_bytes(word.try_into().map_err(|_| "invalid statistic")?);
                    }
                } else if let Some((_, hex)) = line.split_once("Discovery frame 8 ") {
                    let result = decode(hex)?;
                    if source != 0 || result.len() != 9 {
                        return Err("bad application report".into());
                    }
                    let id =
                        u64::from_le_bytes(result[..8].try_into().map_err(|_| "bad correlation")?);
                    if result[8] == 1 && echoes.report(id) {
                        success = true;
                    }
                    if result[8] == 0
                        && (phase == Phase::Bootstrap
                            || (phase == Phase::Isolated && views[0][1].0 == 3)
                            || (phase == Phase::Leaving && views[0][1].0 == 4))
                    {
                        missing = true;
                    }
                } else if let Some((_, hex)) = line.split_once("Discovery frame 6 ") {
                    let report = decode(hex)?;
                    if report.len() != 8 + 9 * count {
                        return Err("bad membership report".into());
                    }
                    if source == 0 {
                        indirect =
                            u64::from_le_bytes(report[..8].try_into().map_err(|_| "counter")?);
                    }
                    for (entry, record) in views[source].iter_mut().zip(report[8..].chunks_exact(9))
                    {
                        *entry = (
                            record[0],
                            u64::from_le_bytes(record[1..].try_into().map_err(|_| "version")?),
                        );
                    }
                } else {
                    continue;
                }
                let healthy = views
                    .iter()
                    .flatten()
                    .all(|&(state, version)| state == 1 && version > 0);
                match phase {
                    Phase::Bootstrap
                        if missing
                            && (0..count).filter(|i| *i != 1).all(|i| {
                                views[i]
                                    .iter()
                                    .enumerate()
                                    .all(|(j, v)| v.0 == u8::from(j != 1))
                            }) =>
                    {
                        println!(
                            "{} members converged without Peer.Echo. Admitting node 1.",
                            count - 1
                        );
                        write(&mut guests[1], b"G")?;
                        missing = false;
                        phase = Phase::Joining;
                    }
                    Phase::Joining if healthy && success => {
                        println!(
                            "All {count} nodes agree. tell_named_actor reached Peer.Echo. Dropping the direct link between 0 and 1."
                        );
                        before = indirect;
                        phase = Phase::Indirect;
                    }
                    Phase::Indirect
                        if healthy && step == route.len() && indirect > before && dropped > 0 =>
                    {
                        println!(
                            "Node 0 confirmed node 1 through node {}. Isolating node 1.",
                            route[1].1
                        );
                        phase = Phase::Isolated;
                    }
                    Phase::Isolated => {
                        if views[source][1].0 == 2 {
                            saw_suspicion = true;
                        }
                        // A survivor can learn Dead from gossip before it locally
                        // observes Suspect. Require evidence of suspicion and unanimous expiry.
                        if missing
                            && saw_suspicion
                            && (0..count).filter(|i| *i != 1).all(|i| {
                                views[i]
                                    .iter()
                                    .enumerate()
                                    .all(|(j, v)| v.0 == if j == 1 { 3 } else { 1 })
                            })
                        {
                            failed_version = (0..count)
                                .filter(|i| *i != 1)
                                .map(|i| views[i][1].1)
                                .max()
                                .unwrap_or_default();
                            println!(
                                "Suspicion confirmed. All survivors marked node 1 dead. tell_named_actor returned ActorNotFound. Restoring the link."
                            );
                            success = false;
                            echoes = EchoAudit::default();
                            phase = Phase::Healing;
                        }
                    }
                    Phase::Healing
                        if healthy
                            && success
                            && views.iter().all(|view| view == &views[0])
                            && views[0][1].1 > failed_version =>
                    {
                        println!("Partition healed. Requesting encrypted departure of node 1.");
                        missing = false;
                        write(&mut guests[1], b"L")?;
                        phase = Phase::Leaving;
                    }
                    Phase::Leaving
                        if leave_seen && missing && views.iter().all(|row| row[1].0 == 4) =>
                    {
                        println!("Graceful departure confirmed by every member. Route withdrawn.");
                        rebooted = true;
                        benchmark::stop(&mut guests[1])?;
                        (guests[1], ports[1]) = network.start(1, count + 1)?;
                        success = false;
                        echoes = EchoAudit::default();
                        statistics[1] = [0; 8];
                        phase = Phase::Restarting;
                    }
                    Phase::Rejoined
                        if healthy
                            && success
                            && activated
                            && views.iter().all(|view| view == &views[0])
                            && statistics.iter().all(|row| row[0] > 0)
                            && views[0][1].1 >> 32 == u64::from(epoch) =>
                    {
                        for (
                            index,
                            [
                                probes,
                                direct,
                                indirect,
                                misses,
                                stalls,
                                health,
                                rtt,
                                timeout,
                            ],
                        ) in statistics.iter().enumerate()
                        {
                            println!(
                                "node {index} probes {probes} direct {direct} indirect {indirect} missed {misses} stalls {stalls} health {health} smoothed RTT {rtt} ns timeout {timeout} ns"
                            );
                        }
                        println!(
                            "SWIM passed. All {count} nodes converged and tell_named_actor recovered after reboot, {verified} encrypted frames matched to guest receipts, {dropped} dropped."
                        );
                        return Ok(());
                    }
                    _ => (),
                }
            }
            event @ (Event::Ethernet(_) | Event::Observed(..)) => {
                let (frame, receipt) = match event {
                    Event::Ethernet(f) => (f, None),
                    Event::Observed(f, r) => (f, Some(r)),
                    _ => unreachable!(),
                };
                if pins.is_none() {
                    return Err("traffic before provisioning".into());
                }
                let target = destination(&frame, source, count)?;
                if phase == Phase::Restarting && target == 1 {
                    continue;
                }
                if let Some(fields) = receipt {
                    verified += 1;
                    let kind = fields[1];
                    let subject = fields[2];
                    let tag =
                        u64::from_le_bytes(fields[2..10].try_into().map_err(|_| "invalid tag")?);
                    let number =
                        u64::from_le_bytes(fields[10..].try_into().map_err(|_| "invalid receipt")?);
                    if kind == 0 {
                        echoes.observe(source, target, tag, number)?;
                    } else if phase == Phase::Leaving && source == 1 && [kind, subject] == [7, 1] {
                        leave_seen = true;
                    } else if phase == Phase::Indirect {
                        let hop = (source, target, kind, subject);
                        if hop == route[0] {
                            step = 1;
                            probe = number;
                            before = indirect;
                        } else if step == 1
                            && source == 0
                            && target >= 2
                            && [kind, subject] == [3, 1]
                            && number == probe
                        {
                            route[1] = (0, target, 3, 1);
                            route[2] = (target, 1, 4, 0);
                            route[3] = (1, target, 5, 0);
                            route[4] = (target, 0, 6, 1);
                            step = 2;
                        } else if route.get(step) == Some(&hop) && number == probe {
                            step += 1;
                        }
                    }
                } else {
                    if !frame[14..].starts_with(b"JAM-HS\x01")
                        || !matches!(frame.len(), 1239 | 1363 | 1360)
                    {
                        return Err("non-session Ethernet payload".into());
                    }
                    handshake_count += 1;
                    if !lost_handshake {
                        lost_handshake = true;
                        println!("Dropping the first handshake frame to exercise retransmission.");
                        continue;
                    }
                }
                if (phase == Phase::Indirect && source + target == 1)
                    || (phase == Phase::Isolated && (source == 1 || target == 1))
                {
                    dropped += 1;
                    continue;
                }
                let output = &mut ports[target];
                output
                    .write_all(&(frame.len() as u32).to_be_bytes())
                    .and_then(|()| output.write_all(&frame))
                    .map_err(|e| e.to_string())?;
            }
        }
    }
}

pub(crate) fn run(root: &Path, options: &Options, command: &str) -> Result<(), String> {
    let sparse = command != "swim";
    let graph = if sparse {
        Some(native::Topology::new(options)?)
    } else {
        None
    };
    let output = build_board(root, Board::Virtual, options)?;
    let mut guests = Vec::new();
    let mut ports = Vec::new();
    let (sender, events) = mpsc::sync_channel(256);
    let network = Network {
        output: &output,
        options,
        sender,
    };
    let result = (|| {
        for index in 0..options.nodes.unwrap_or(if sparse { 8 } else { 3 }) {
            let (guest, port) = network.start(index, index)?;
            guests.push(guest);
            ports.push(port);
        }
        if let Some(topology) = graph {
            native::exercise(&mut guests, &mut ports, &events, topology, command, root)
        } else {
            exercise(&network, &mut guests, &mut ports, &events)
        }
    })();
    let mut cleanup = Ok(());
    for guest in &mut guests {
        if let Err(error) = benchmark::stop(guest) {
            cleanup = Err(error);
        }
    }
    result.and(cleanup)
}

// Guest calls can overlap when QEMU falls behind. Retain the correlations
// for this phase only. A reply and its serial report are each single-use.
#[derive(Default)]
struct EchoAudit {
    calls: std::collections::BTreeMap<u64, bool>,
}

impl EchoAudit {
    fn observe(&mut self, source: usize, target: usize, tag: u64, id: u64) -> Result<(), String> {
        match (source, target, tag) {
            (0, 1, t) if t == ((74 << 16) | 2) => {
                if self.calls.len() >= 256 || self.calls.insert(id, false).is_some() {
                    return Err(format!("duplicate or excessive echo request {id}"));
                }
            }
            (1, 0, t) if t == ((74 << 16) | 3) => {
                let Some(replied @ false) = self.calls.get_mut(&id) else {
                    return Err(format!("unmatched or duplicate echo reply {id}"));
                };
                *replied = true;
            }
            _ => {
                return Err(format!(
                    "unexpected echo route {source} to {target}, tag {tag}, correlation {id}"
                ));
            }
        }
        Ok(())
    }
    fn report(&mut self, id: u64) -> bool {
        self.calls.remove(&id) == Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::EchoAudit;

    #[test]
    fn overlapping_echoes_must_match_their_own_request_and_report() {
        let mut audit = EchoAudit::default();
        let request = (74 << 16) | 2;
        let reply = (74 << 16) | 3;
        audit.observe(0, 1, request, 10).unwrap();
        audit.observe(0, 1, request, 11).unwrap();
        assert!(audit.observe(1, 0, reply, 12).is_err());
        audit.observe(1, 0, reply, 10).unwrap();
        assert!(audit.observe(1, 0, reply, 10).is_err());
        audit.observe(1, 0, reply, 11).unwrap();
        assert!(audit.report(11));
        assert!(audit.report(10));
        assert!(!audit.report(10));
        assert!(audit.observe(0, 1, reply, 10).is_err());
    }
}
