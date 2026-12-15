//! Verify discovery over a private Ethernet link on virt or a serial relay on Pi 4.
mod capture;
#[cfg(unix)]
pub(super) mod swim;
use super::{Board, Options, VIRTUAL_ARGUMENTS, benchmark, build_board};
use distribution::remote::{Exports, identity, public_key, verify};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

// Public Ed25519 test vectors, with independently computed JAM identifiers.
const KEYS: [&str; 2] = [
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
];
const IDENTITIES: [&str; 2] = [
    "01bcd1d56b5845f21e54ce5b764fc1d5520cc2c462e08fade2668dae9353621237",
    "01f1cde99f5266a116e0235e170f3fcd1a679732480eb5c1ecf4f179d02c72fbb8",
];

fn decode(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.is_ascii() || hex.len() % 2 != 0 {
        return Err("invalid frame length".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn write(guest: &mut Child, bytes: &[u8]) -> Result<(), String> {
    let input = guest.stdin.as_mut().ok_or("missing serial input")?;
    let size = u8::try_from(bytes.len()).map_err(|e| e.to_string())?;
    input
        .write_all(&[size])
        .and_then(|()| input.write_all(bytes))
        .map_err(|e| e.to_string())
}

fn endpoint(line: &str, prefix: &str) -> Result<u64, String> {
    let (_, rest) = line.split_once(prefix).ok_or("missing actor address")?;
    let (address, _) = rest.split_once('>').ok_or("invalid Registry")?;
    let (slot, generation) = address.split_once('.').ok_or("invalid local address")?;
    let parse = |word: &str| {
        word.parse::<u32>()
            .map(u64::from)
            .map_err(|e| e.to_string())
    };
    let generation = parse(generation)?;
    if generation == 0 {
        return Err("zero generation".into());
    }
    Ok((generation << 32) | parse(slot)?)
}

#[cfg(unix)]
fn launch_network(
    output: &Path,
    index: usize,
    socket: &std::os::unix::net::UnixStream,
    options: &Options,
) -> Result<Child, String> {
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    unsafe extern "C" {
        fn dup2(old: i32, new: i32) -> i32;
    }
    let source = socket.as_raw_fd();
    // dup2 must change the descriptor to clear close-on-exec.
    let target = if source == 3 { 4 } else { 3 };
    let mut arguments = VIRTUAL_ARGUMENTS;
    let remote = options.remote;
    if options.swim || (remote && index == 1) {
        let cores = arguments
            .iter()
            .position(|arg| *arg == "-smp")
            .ok_or("missing CPU count")?
            + 1;
        arguments[cores] = if options.swim { "2" } else { "4" };
    }
    let mut command = Command::new("qemu-system-aarch64");
    command
        .current_dir(output)
        .args(arguments)
        .args([
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-kernel",
            "kernel.elf",
            "-global",
            "virtio-mmio.force-legacy=false",
            "-netdev",
        ])
        .arg(format!("socket,id=wire,fd={target}"))
        .arg("-device")
        .arg(format!(
            "virtio-net-device,netdev=wire,mac=52:54:00:4a:41:{:02x}",
            index + 1
        ));
    if index == 0 {
        command.args([
            "-object",
            if options.swim {
                "filter-dump,id=capture,netdev=wire,file=swim.pcap"
            } else if remote {
                "filter-dump,id=capture,netdev=wire,file=remote.pcap"
            } else {
                "filter-dump,id=capture,netdev=wire,file=discovery.pcap"
            },
        ]);
    }
    // SAFETY: The socket lives through spawn. The child only calls the
    // async-signal-safe dup2 and reads errno on failure, without allocation.
    unsafe {
        command.pre_exec(move || {
            if dup2(source, target) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())
}

struct Exchange {
    announcements: [Vec<u8>; 2],
    proof: Option<capture::Proof>,
}

fn exchange(guests: &mut [Child], ethernet: bool, remote: bool) -> Result<Exchange, String> {
    let mut online = [false; 2];
    let mut observers = [None; 2];
    let mut applications = [0; 2];
    let mut keys = [[0; 32]; 2];
    let mut session = [0; 16];
    let mut identities = [decode(IDENTITIES[0])?, decode(IDENTITIES[1])?];
    let mut proof = None;
    let (sender, receiver) = mpsc::sync_channel(128);
    for (i, guest) in guests.iter_mut().enumerate() {
        let stream = guest.stdout.take().ok_or("missing serial output")?;
        let sender = sender.clone();
        thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                if sender.send((i, Some(line))).is_err() {
                    return;
                }
            }
            let _ = sender.send((i, None));
        });
    }
    drop(sender);
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut endpoints = [None; 2];
    let mut announcements: [Option<Vec<u8>>; 2] = [None, None];
    let mut verified = [false; 2];
    while (remote && proof.is_none())
        || !verified.iter().all(|done| *done)
        || announcements.iter().any(Option::is_none)
    {
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .ok_or("discovery timed out")?;
        let (i, line) = receiver
            .recv_timeout(timeout)
            .map_err(|e| format!("discovery failed: {e}"))?;
        let line = line.ok_or_else(|| format!("guest {i} exited before discovery"))?;
        if line.contains("Fatal:") || line.contains("PANIC") || line.contains(" fault on core ") {
            return Err(format!("guest {i}: {line}"));
        }
        if remote && line.contains("Multiprocessing initialised:") {
            let cores = if i == 0 { 8 } else { 4 };
            online[i] = line.contains(&format!("{cores} of {cores} cores online"));
            println!("[node {i}] {line}");
        }
        if line.contains("VirtIO Ethernet ready") {
            println!("[node {i}] {line}");
        }
        if line.contains("Userland ready:") {
            println!("[node {i}] {line}");
            if remote && !online[i] {
                return Err(format!("node {i} has unexpected core count"));
            }
            observers[i] = Some(endpoint(&line, "Observatory <0.")?);
            if endpoints[i]
                .replace(endpoint(&line, "Registry <0.")?)
                .is_some()
            {
                return Err("unexpected restart".into());
            }
            // Start both only after both NICs have posted receive buffers.
            if endpoints.iter().all(Option::is_some) {
                if remote {
                    // Only the private serial pipes carry seeds. Neither QEMU
                    // command lines nor the capture receive signing material.
                    let mut random =
                        std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
                    let mut seeds = [[0; 32]; 2];
                    for bytes in &mut seeds {
                        random.read_exact(bytes).map_err(|e| e.to_string())?;
                    }
                    random.read_exact(&mut session).map_err(|e| e.to_string())?;
                    seeds.sort_by_key(|seed| identity(&public_key(seed)).to_wire_bytes());
                    keys = seeds.each_ref().map(public_key);
                    identities = keys
                        .each_ref()
                        .map(|key| identity(key).to_wire_bytes().to_vec());
                    for (index, guest) in guests.iter_mut().enumerate() {
                        let mut config = [0; 80];
                        config[..32].copy_from_slice(&seeds[index]);
                        config[32..64].copy_from_slice(&keys[1 - index]);
                        config[64..].copy_from_slice(&session);
                        write(guest, &config)?;
                        config.fill(0);
                        seeds[index].fill(0);
                    }
                } else {
                    for (guest, key) in guests.iter_mut().zip(KEYS) {
                        let mut config = decode(key)?;
                        config.extend_from_slice(&1u64.to_le_bytes());
                        write(guest, &config)?;
                    }
                }
            }
        }
        let Some((_, frame)) = line.split_once("Discovery frame ") else {
            continue;
        };
        let (kind, hex) = frame.split_once(' ').ok_or("invalid frame")?;
        let data = decode(hex)?;
        match kind {
            "1" => {
                let mut expected = b"JAM\x01".to_vec();
                expected.extend(&identities[i]);
                for word in [1, 1, endpoints[i].ok_or("announcement before readiness")?] {
                    expected.extend_from_slice(&word.to_le_bytes());
                }
                if remote {
                    let (sequence, body) = verify(&keys[i], &keys[1 - i], &session, &data)
                        .ok_or("invalid announcement signature")?;
                    let (_, exports) =
                        Exports::decode(body, identity(&keys[i])).ok_or("invalid directory")?;
                    match (i, exports.lookup(b"Peer.Echo")) {
                        (1, Some(actor)) => applications[1] = actor.to_packed(),
                        (0, None) => (),
                        _ => return Err("unexpected echo export".into()),
                    }
                    if sequence != 1
                        || !body.starts_with(&expected)
                        || exports.lookup(b"Peer.Statistics").map(|a| a.to_packed()) != observers[i]
                    {
                        return Err("unexpected signed service directory".into());
                    }
                }
                if (!remote && data != expected) || announcements[i].is_some() {
                    return Err(format!("invalid announcement from node {i}: {hex}"));
                }
                announcements[i] = Some(data);
                if !ethernet {
                    if let [Some(a), Some(b)] = &announcements {
                        write(&mut guests[0], b)?;
                        write(&mut guests[1], a)?;
                    }
                }
            }
            "2" => {
                let other = 1 - i;
                let mut expected = vec![1];
                expected.extend(&identities[other]);
                expected
                    .extend_from_slice(&endpoints[other].ok_or("peer unavailable")?.to_le_bytes());
                if verified[i] || data != expected {
                    return Err(format!("node {i} returned an unexpected remote Registry"));
                }
                use std::fmt::Write as _;
                let mut identifier = String::new();
                for byte in &identities[other] {
                    write!(identifier, "{byte:02x}").map_err(|e| e.to_string())?;
                }
                println!("[node {i}] discovered node {other} {identifier}");
                verified[i] = true;
            }
            "4" if remote && i == 0 && proof.is_none() => {
                let (client, record) = data.split_first_chunk().ok_or("missing client address")?;
                applications[0] = u64::from_le_bytes(*client);
                if applications[0] >> 32 == 0 {
                    return Err("invalid client generation".into());
                }
                proof = Some(record.to_vec());
            }
            _ => return Err("unknown discovery frame".into()),
        }
    }
    let [Some(left), Some(right)] = announcements else {
        return Err("missing announcement".into());
    };
    Ok(Exchange {
        announcements: [left, right],
        proof: proof.map(|accepted| capture::Proof {
            keys,
            session,
            applications,
            observer: observers[1].unwrap_or_default(),
            accepted,
        }),
    })
}

pub(super) fn run(root: &Path, board: Board, options: &Options) -> Result<(), String> {
    let output = build_board(root, board, options)?;
    let mut guests = Vec::new();
    let ethernet = board == Board::Virtual;
    let result = (|| {
        if ethernet {
            #[cfg(unix)]
            {
                let (left, right) =
                    std::os::unix::net::UnixStream::pair().map_err(|e| e.to_string())?;
                guests.push(launch_network(&output, 0, &left, options)?);
                guests.push(launch_network(&output, 1, &right, options)?);
            }
            #[cfg(not(unix))]
            return Err("VirtIO discovery requires a Unix host".into());
        } else {
            for _ in 0..2 {
                guests.push(benchmark::launch_guest(&output, board, &[], true)?);
            }
        }
        exchange(&mut guests, ethernet, options.remote)
    })();
    let mut cleanup = Ok(());
    for guest in &mut guests {
        if let Err(error) = benchmark::stop(guest) {
            cleanup = Err(error);
        }
    }

    let frames = result?;
    cleanup?;
    if ethernet {
        capture::verify(&output, &frames.announcements, frames.proof.as_ref())?;
    }
    if !options.remote {
        println!("Discovery passed: two distinct nodes, two verified remote Registry addresses");
    }
    Ok(())
}
