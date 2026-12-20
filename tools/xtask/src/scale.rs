//! Multi-instance QEMU `virt` launcher for `cargo xtask run --board virtual --scale <N>`.
//!
//! Spawns `N` QEMU instances wired through an in-process Layer-2 hub using the
//! same 4-byte big-endian length-prefixed `UnixStream` socket protocol and
//! `52:54:00:4a:41:<station:02x>` MAC layout expected by `virtio_network` and
//! the Kernel Steward's Ethernet link. Once all nodes report `Userland ready:`,
//! reserves monotonic boot epoch + persistent hybrid identities and sends each
//! node its `JM\x03\x00` provisioning record over length-prefixed stdin.

use distribution::swim::{MINIMUM, mesh::station_pin};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        io::{AsRawFd, RawFd},
        net::UnixStream,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

unsafe extern "C" {
    fn dup2(oldfd: RawFd, newfd: RawFd) -> RawFd;
    fn flock(fd: i32, operation: i32) -> i32;
}

const MAX_NODES: usize = distribution::swim::COUNT;
const DISK_BYTES: u64 = 16 * 1024 * 1024;
const ORIGINAL_SEEDS: usize = 6 * 32;
const ALL_SEEDS: usize = MAX_NODES * 32;

struct ClusterIdentity {
    epoch: u32,
    seeds: [u8; ALL_SEEDS],
}

impl Drop for ClusterIdentity {
    fn drop(&mut self) {
        self.seeds.zeroize();
    }
}

enum Event {
    Serial(usize, String),
    Frame(usize, Vec<u8>),
    Closed(usize),
}

fn ensure_disk(path: &Path) -> Result<(), String> {
    if !path.exists() {
        let file = File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
        file.set_len(DISK_BYTES)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Reserves the next monotonic boot epoch and loads (or initializes) persistent
/// station root seeds using the same private `jam/swim` layout as `discovery/swim`.
fn reserve_identities() -> Result<ClusterIdentity, String> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/state")))
        .ok_or("missing host state directory")?;
    reserve_in(&base.join("jam/swim")).map_err(|e| format!("SWIM identity storage: {e}"))
}

fn reserve_in(directory: &Path) -> io::Result<ClusterIdentity> {
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(directory)?;
    let metadata = fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other("expected private state directory"));
    }
    let lock = File::open(directory)?;
    // SAFETY: `lock` remains open through the renames and fsync; dropping it releases the lock.
    if unsafe { flock(lock.as_raw_fd(), 2) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let path = directory.join("stations");
    let mut identity = ClusterIdentity {
        epoch: 0,
        seeds: [0; ALL_SEEDS],
    };
    match fs::symlink_metadata(&path) {
        Ok(info) => {
            if !info.is_file()
                || info.permissions().mode() & 0o077 != 0
                || info.len() != (ORIGINAL_SEEDS + 4) as u64
            {
                return Err(io::Error::other("invalid or non-private station state"));
            }
            let mut file = File::open(&path)?;
            let mut epoch = [0u8; 4];
            file.read_exact(&mut epoch)?;
            identity.epoch = u32::from_le_bytes(epoch);
            file.read_exact(&mut identity.seeds[..ORIGINAL_SEEDS])?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            crate::entropy::fill(&mut identity.seeds[..ORIGINAL_SEEDS])?;
        }
        Err(error) => return Err(error),
    }

    let extra = directory.join("stations.extra");
    let extension = &mut identity.seeds[ORIGINAL_SEEDS..];
    let previous = 10 * 32;
    let extend = match fs::symlink_metadata(&extra) {
        Ok(info) => {
            if !info.is_file()
                || info.permissions().mode() & 0o077 != 0
                || (info.len() != extension.len() as u64 && info.len() != previous as u64)
            {
                return Err(io::Error::other("invalid or non-private station extension"));
            }
            let length = usize::try_from(info.len()).map_err(io::Error::other)?;
            File::open(&extra)?.read_exact(&mut extension[..length])?;
            length
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    if extend < extension.len() {
        crate::entropy::fill(&mut extension[extend..])?;
        let staging = directory.join("stations.extra.next");
        if staging.try_exists()? {
            fs::remove_file(&staging)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)?;
        file.write_all(extension)?;
        file.sync_all()?;
        fs::rename(staging, extra)?;
        lock.sync_all()?;
    }

    identity.epoch = identity
        .epoch
        .checked_add(1)
        .ok_or_else(|| io::Error::other("boot epoch exhausted"))?;
    let staging = directory.join("stations.next");
    if staging.try_exists()? {
        fs::remove_file(&staging)?;
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&staging)?;
    file.write_all(&identity.epoch.to_le_bytes())?;
    file.write_all(&identity.seeds[..ORIGINAL_SEEDS])?;
    file.sync_all()?;
    fs::rename(&staging, path)?;
    lock.sync_all()?;
    Ok(identity)
}

fn write_link(guest: &mut Child, bytes: &[u8]) -> Result<(), String> {
    let input = guest.stdin.as_mut().ok_or("missing guest stdin")?;
    let size = u16::try_from(bytes.len()).map_err(|e| e.to_string())?;
    input
        .write_all(&size.to_be_bytes())
        .and_then(|()| input.write_all(bytes))
        .and_then(|()| input.flush())
        .map_err(|e| e.to_string())
}

fn build_config(
    identity: &ClusterIdentity,
    index: usize,
    keys: &[[u8; 33]],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let station = u8::try_from(index).map_err(|e| e.to_string())?;
    let start = index * 32;
    let seed = identity
        .seeds
        .get(start..start + 32)
        .ok_or("missing station seed")?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(41 + 33 * keys.len()));
    bytes.extend_from_slice(b"JM\x03\x00");
    bytes.extend_from_slice(&identity.epoch.to_le_bytes());
    bytes.push(station);
    bytes.extend_from_slice(seed);
    for key in keys {
        bytes.extend_from_slice(key);
    }
    Ok(bytes)
}

fn provision_cluster(guests: &mut [Child]) -> Result<(), String> {
    let identity = reserve_identities()?;
    let count = guests.len();
    let mut keys = Vec::with_capacity(count);
    for (index, seed) in identity.seeds.chunks_exact(32).take(count).enumerate() {
        let root: &[u8; 32] = seed.try_into().map_err(|_| "invalid seed size")?;
        let pin = station_pin(root).ok_or("identity derivation failed")?;
        if index == 0 {
            println!(
                "xtask: provisioning {count} nodes at boot epoch {} (node-01 pin: {pin})",
                identity.epoch
            );
        }
        keys.push(pin.to_wire_bytes());
    }
    for (index, guest) in guests.iter_mut().enumerate() {
        let config = build_config(&identity, index, &keys)?;
        write_link(guest, &config)?;
    }
    // Designate node-01 (index 0) as the initial primary candidate.
    if let Some(primary) = guests.first_mut() {
        write_link(primary, &[b'P', 1])?;
    }
    Ok(())
}

fn spawn_guest(
    output: &Path,
    disk_path: &Path,
    index: usize,
    source_fd: RawFd,
) -> Result<Child, String> {
    let target_fd = if source_fd == 3 { 4 } else { 3 };
    let drive = format!(
        "file={},format=raw,if=none,id=muledisk",
        disk_path.display()
    );
    let mac = format!(
        "virtio-net-device,netdev=wire,mac=52:54:00:4a:41:{:02x}",
        index + 1
    );
    let mut cmd = Command::new("qemu-system-aarch64");
    cmd.current_dir(output)
        .args([
            "-machine",
            "virt,gic-version=2",
            "-cpu",
            "cortex-a72",
            "-smp",
            "2",
            "-m",
            "1024M",
            "-nographic",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-global",
            "virtio-mmio.force-legacy=false",
            "-drive",
            &drive,
            "-device",
            "virtio-blk-device,drive=muledisk",
            "-netdev",
        ])
        .arg(format!("socket,id=wire,fd={target_fd}"))
        .arg("-device")
        .arg(mac)
        .args([
            "-object",
            "rng-random,id=entropy,filename=/dev/urandom",
            "-device",
            "virtio-rng-device,rng=entropy",
            "-kernel",
        ])
        .arg(output.join("kernel.elf"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    // SAFETY: `source_fd` remains open for the duration of `spawn`. The child
    // only invokes async-signal-safe `dup2`.
    unsafe {
        cmd.pre_exec(move || {
            if dup2(source_fd, target_fd) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    cmd.spawn()
        .map_err(|e| format!("failed to spawn QEMU node {index}: {e}"))
}

fn shutdown_guests(guests: &mut [Child]) {
    for guest in guests.iter_mut() {
        let _ = guest.kill();
        let _ = guest.wait();
    }
}

fn spawn_readers(
    index: usize,
    guest: &mut Child,
    mut sock: UnixStream,
    tx: mpsc::SyncSender<Event>,
) {
    if let Some(stdout) = guest.stdout.take() {
        let tx_serial = tx.clone();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx_serial.send(Event::Serial(index, line)).is_err() {
                    break;
                }
            }
            let _ = tx_serial.send(Event::Closed(index));
        });
    }
    thread::spawn(move || {
        let mut len_buf = [0u8; 4];
        while sock.read_exact(&mut len_buf).is_ok() {
            let size = u32::from_be_bytes(len_buf) as usize;
            if !(60..=1514).contains(&size) {
                break;
            }
            let mut frame = vec![0u8; size];
            if sock.read_exact(&mut frame).is_err() || tx.send(Event::Frame(index, frame)).is_err()
            {
                break;
            }
        }
    });
}

fn send_frame(sock: &mut UnixStream, frame: &[u8]) {
    let Ok(len) = u32::try_from(frame.len()) else {
        return;
    };
    let _ = sock.write_all(&len.to_be_bytes());
    let _ = sock.write_all(frame);
}

/// Boots `count` interconnected QEMU `virt` instances with shared L2 hub switching,
/// VirtIO RNG entropy, per-node Mule disk images, and boot-time `JM\x03\x00`
/// identity provisioning once all nodes reach `Userland ready:`.
pub fn run_cluster(
    root: &Path,
    output: &Path,
    count: usize,
    duration: Option<Duration>,
    pull_node: Option<usize>,
    pull_after: Option<Duration>,
) -> Result<(), String> {
    if count == 0 || count > MAX_NODES {
        return Err(format!("--scale must be between 1 and {MAX_NODES}"));
    }
    let pull_target = match pull_node {
        Some(node) if node == 0 || node > count => {
            return Err(format!("--pull-node must be between 1 and {count}"));
        }
        Some(node) => Some(node - 1), // convert 1-based CLI arg to 0-based index
        None => None,
    };
    fs::create_dir_all(output).map_err(|e| format!("{}: {e}", output.display()))?;

    let (tx, rx) = mpsc::sync_channel::<Event>(512);
    let mut guests: Vec<Child> = Vec::with_capacity(count);
    let mut hubs: Vec<UnixStream> = Vec::with_capacity(count);
    let mut ready = vec![false; count];
    let mut provisioned = false;
    let mut pull_at: Option<Instant> = None;
    let mut unplugged: Option<usize> = None;

    println!("xtask: launching {count} QEMU virt node(s) on shared Ethernet hub (Ctrl-C to stop)");

    for i in 0..count {
        let disk_path = root
            .join("target/virtual")
            .join(format!("mule-node-{}.img", i + 1));
        ensure_disk(&disk_path)?;

        let (hub_end, qemu_end) =
            UnixStream::pair().map_err(|e| format!("cannot create socket pair: {e}"))?;
        let reader_end = hub_end
            .try_clone()
            .map_err(|e| format!("cannot clone hub socket: {e}"))?;

        let mut guest = spawn_guest(output, &disk_path, i, qemu_end.as_raw_fd())?;
        drop(qemu_end);

        spawn_readers(i, &mut guest, reader_end, tx.clone());
        guests.push(guest);
        hubs.push(hub_end);
    }
    drop(tx);

    // Give slow CI runners up to 60s for all nodes to boot and provision; once provisioned,
    // run for the requested `--duration`.
    let mut deadline = duration.map(|_| Instant::now() + Duration::from_secs(60));
    let mut alive = count;
    let mut result = Ok(());

    while alive > 0 {
        // Trigger the plug pull if its timer has elapsed.
        if unplugged.is_none()
            && let (Some(target), Some(at)) = (pull_target, pull_at)
            && Instant::now() >= at
        {
            unplugged = Some(target);
            pull_at = None;
            println!(
                "xtask: *** PLUG PULL: disconnecting L2 link for node-{:02} ***",
                target + 1
            );
        }

        // Wait until the earliest of `deadline` or `pull_at`.
        let next_wakeup = match (deadline, pull_at) {
            (Some(d), Some(p)) => Some(d.min(p)),
            (Some(d), None) => Some(d),
            (None, Some(p)) => Some(p),
            (None, None) => None,
        };

        let event = match next_wakeup {
            Some(limit) => {
                let Some(remaining) = limit.checked_duration_since(Instant::now()) else {
                    if let Some(d) = deadline
                        && Instant::now() >= d
                    {
                        if !provisioned {
                            result =
                                Err("timed out waiting for all nodes to reach Userland ready"
                                    .into());
                        } else {
                            println!(
                                "xtask: completed {}s cluster run across {count} node(s)",
                                duration.unwrap_or_default().as_secs()
                            );
                        }
                        break;
                    }
                    continue;
                };
                match rx.recv_timeout(remaining) {
                    Ok(event) => event,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            None => match rx.recv() {
                Ok(event) => event,
                Err(_) => break,
            },
        };

        match event {
            Event::Serial(node, line) => {
                println!("[node-{:02}] {line}", node + 1);
                if line.contains("Fatal:") || line.contains("fault on core") {
                    result = Err(format!("node-{:02} faulted: {line}", node + 1));
                    break;
                }
                if !provisioned && line.contains("Userland ready:") {
                    if let Some(slot) = ready.get_mut(node) {
                        *slot = true;
                    }
                    if ready.iter().all(|done| *done) {
                        provisioned = true;
                        if count >= MINIMUM {
                            if let Err(err) = provision_cluster(&mut guests) {
                                result = Err(err);
                                break;
                            }
                        } else {
                            println!(
                                "xtask: skipping JM\\x03 provisioning ({count} < {MINIMUM} minimum nodes)"
                            );
                        }
                        // Now that provisioning is complete, start the actual cluster run timer.
                        deadline = duration.map(|d| Instant::now() + d);
                        if pull_target.is_some() {
                            let delay = pull_after.unwrap_or(Duration::from_secs(5));
                            pull_at = Some(Instant::now() + delay);
                        }
                    }
                }
            }
            Event::Frame(src, frame) => {
                if unplugged == Some(src) {
                    continue;
                }
                let destination = frame.get(0..6);
                let is_broadcast = destination == Some(&[0xff; 6]);
                for (dst, sock) in hubs.iter_mut().enumerate() {
                    if dst == src || unplugged == Some(dst) {
                        continue;
                    }
                    let expected_mac = [0x52, 0x54, 0x00, 0x4a, 0x41, (dst + 1) as u8];
                    if is_broadcast || destination == Some(&expected_mac[..]) {
                        send_frame(sock, &frame);
                    }
                }
            }
            Event::Closed(node) => {
                println!("[node-{:02}] exited", node + 1);
                alive = alive.saturating_sub(1);
                if duration.is_some() {
                    result = Err(format!("node-{:02} exited early", node + 1));
                    break;
                }
            }
        }
    }

    shutdown_guests(&mut guests);
    result
}
