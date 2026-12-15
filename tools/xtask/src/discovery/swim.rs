//! Private Ethernet switch with deterministic partitions. Only the guests
//! run membership timers. The host validates signatures and observes reports.
use super::{
    Board, Options, benchmark, build_board, decode, launch_network, public_key, verify, write,
};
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
    Closed,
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

struct Pins {
    keys: Vec<[u8; 32]>,
    late: Vec<u8>,
    session: [u8; 16],
}

fn provision(guests: &mut [Child]) -> Result<Pins, String> {
    let mut random = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    let mut seeds = vec![[0; 32]; guests.len()];
    let mut session = [0; 16];
    for seed in &mut seeds {
        random.read_exact(seed).map_err(|e| e.to_string())?;
    }
    random.read_exact(&mut session).map_err(|e| e.to_string())?;
    let keys: Vec<_> = seeds.iter().map(public_key).collect();
    let mut late = Vec::new();
    for (index, (guest, seed)) in guests.iter_mut().zip(&mut seeds).enumerate() {
        let mut config = vec![0; 48 + 32 * keys.len()];
        config[..32].copy_from_slice(seed);
        config[32..48].copy_from_slice(&session);
        for (pin, key) in config[48..].chunks_exact_mut(32).zip(&keys) {
            pin.copy_from_slice(key);
        }
        if index == 1 {
            late = config.clone();
        } else {
            write(guest, &config)?;
        }
        config.fill(0);
        seed.fill(0);
    }
    Ok(Pins {
        keys,
        session,
        late,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    Bootstrap,
    Joining,
    Indirect,
    Isolated,
    Healing,
}

fn exercise(
    guests: &mut [Child],
    ports: &mut [UnixStream],
    events: &mpsc::Receiver<(usize, Event)>,
) -> Result<(), String> {
    let count = guests.len();
    let mut ready = vec![false; count];
    let mut pins = None;
    let mut views = vec![vec![(0u8, 0u64); count]; count];
    let mut phase = Phase::Bootstrap;
    let mut request = None;
    let mut reply = None;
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
    let deadline = Instant::now() + Duration::from_secs(100);
    loop {
        let (source, event) = events
            .recv_timeout(
                deadline
                    .checked_duration_since(Instant::now())
                    .ok_or("membership timed out")?,
            )
            .map_err(|e| format!("membership {phase:?} {e}, views {views:?}"))?;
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
                    if ready[source] {
                        return Err("unexpected userland restart".into());
                    }
                    ready[source] = true;
                    if ready.iter().all(|done| *done) {
                        pins = Some(provision(guests)?);
                    }
                }
                if let Some((_, hex)) = line.split_once("Discovery frame 8 ") {
                    let result = decode(hex)?;
                    if source != 0 || result.len() != 9 {
                        return Err("bad application report".into());
                    }
                    let id =
                        u64::from_le_bytes(result[..8].try_into().map_err(|_| "bad correlation")?);
                    if result[8] == 1 && reply == Some(id) {
                        success = true;
                    }
                    if result[8] == 0
                        && (phase == Phase::Bootstrap
                            || (phase == Phase::Isolated && views[0][1].0 == 3))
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
                        let config = &mut pins.as_mut().ok_or("missing provisioning")?.late;
                        write(&mut guests[1], config)?;
                        config.fill(0);
                        missing = false;
                        phase = Phase::Joining;
                    }
                    Phase::Joining if healthy && success => {
                        println!(
                            "All {count} nodes agree. tell_named reached Peer.Echo. Dropping the direct link between 0 and 1."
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
                                "Suspicion confirmed. All survivors marked node 1 dead. tell_named returned ActorNotFound. Restoring the link."
                            );
                            success = false;
                            reply = None;
                            request = None;
                            phase = Phase::Healing;
                        }
                    }
                    Phase::Healing
                        if healthy
                            && success
                            && views.iter().all(|view| view == &views[0])
                            && views[0][1].1 > failed_version =>
                    {
                        println!(
                            "SWIM passed. All {count} nodes converged and tell_named recovered, node 1 incarnation {}, {verified} signed frames checked, {dropped} dropped.",
                            views[0][1].1
                        );
                        return Ok(());
                    }
                    _ => (),
                }
            }
            Event::Ethernet(frame) => {
                let pins = pins.as_ref().ok_or("traffic before provisioning")?;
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
                let (_, body) = verify(
                    &pins.keys[source],
                    &pins.keys[target],
                    &pins.session,
                    &frame[14..],
                )
                .ok_or("invalid probe signature")?;
                verified += 1;
                if body.starts_with(b"APP\x01") {
                    if body.len() != 64
                        || &body[20..24] != b"JAM\x03"
                        || body[48..56] != body[56..64]
                    {
                        return Err("invalid application frame".into());
                    }
                    let id =
                        u64::from_le_bytes(body[48..56].try_into().map_err(|_| "correlation")?);
                    let tag = u64::from_le_bytes(body[40..48].try_into().map_err(|_| "tag")?);
                    match (source, target, tag) {
                        (0, 1, t) if t == ((74 << 16) | 2) => request = Some(id),
                        (1, 0, t) if t == ((74 << 16) | 3) && request == Some(id) => {
                            reply = Some(id)
                        }
                        _ => return Err("unexpected echo route".into()),
                    }
                } else if body.len() < 14 + 9 * count + 61 || !body.starts_with(b"SWM\x02") {
                    return Err("invalid SWIM body".into());
                } else if phase == Phase::Indirect {
                    let hop = (source, target, body[4], body[5]);
                    let number =
                        u64::from_le_bytes(body[6..14].try_into().map_err(|_| "probe number")?);
                    if hop == route[0] {
                        step = 1;
                        probe = number;
                        before = indirect;
                    } else if step == 1
                        && source == 0
                        && target >= 2
                        && body[4..6] == [3, 1]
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

pub(crate) fn run(root: &Path, options: &Options) -> Result<(), String> {
    let output = build_board(root, Board::Virtual, options)?;
    let mut guests = Vec::new();
    let mut ports = Vec::new();
    let (sender, events) = mpsc::sync_channel(256);
    let result = (|| {
        for index in 0..options.nodes.unwrap_or(3) {
            let (port, nic) = UnixStream::pair().map_err(|e| e.to_string())?;
            port.set_write_timeout(Some(Duration::from_secs(2)))
                .map_err(|e| e.to_string())?;
            guests.push(launch_network(&output, index, &nic, options)?);
            listen(
                index,
                &mut guests[index],
                port.try_clone().map_err(|e| e.to_string())?,
                sender.clone(),
            )?;
            ports.push(port);
        }
        exercise(&mut guests, &mut ports, &events)
    })();
    let mut cleanup = Ok(());
    for guest in &mut guests {
        if let Err(error) = benchmark::stop(guest) {
            cleanup = Err(error);
        }
    }
    result.and(cleanup)
}
