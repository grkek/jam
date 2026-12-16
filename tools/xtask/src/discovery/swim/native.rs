//! Isolated Ethernet switch. Only this host-side harness knows the physical graph.
use super::*;

pub(super) struct Topology {
    edges: Vec<Vec<bool>>,
    failures: usize,
    loss: usize,
    samples: usize,
}
impl Topology {
    pub(super) fn new(options: &Options) -> Result<Self, String> {
        Self::build(
            options.nodes.unwrap_or(8),
            options.topology.as_deref().unwrap_or("ring"),
            options.failures.unwrap_or(1),
            options.loss_every.unwrap_or(0),
            options.samples.unwrap_or(5),
        )
    }
    fn build(
        n: usize,
        name: &str,
        failures: usize,
        loss: usize,
        samples: usize,
    ) -> Result<Self, String> {
        let mut edges = vec![vec![false; n]; n];
        let mut add = |i: usize, j: usize| -> Result<(), String> {
            if i >= n || j >= n || i == j || edges[i][j] {
                return Err(format!("invalid link {i}-{j}"));
            }
            edges[i][j] = true;
            edges[j][i] = true;
            Ok(())
        };
        match name {
            "ring" | "lanes" => {
                let width = if name == "ring" { 2 } else { 3 };
                if n < width + 2 {
                    return Err("too few nodes for this topology".into());
                }
                for lane in 0..width {
                    let mut previous = 0;
                    for i in (2 + lane..n).step_by(width) {
                        add(previous, i)?;
                        previous = i;
                    }
                    add(previous, 1)?;
                }
            }
            _ => {
                for pair in name.split(',') {
                    let (a, b) = pair
                        .split_once('-')
                        .ok_or("expected ring, lanes or comma-separated links")?;
                    add(
                        a.parse().map_err(|_| "bad link")?,
                        b.parse().map_err(|_| "bad link")?,
                    )?;
                }
            }
        }
        let graph = Self {
            edges,
            failures,
            loss,
            samples,
        };
        if !(2..=200).contains(&samples)
            || loss == 1
            || graph.reachable().contains(&false)
            || failures >= graph.edges[0].iter().filter(|&&x| x).count()
        {
            return Err("need a connected graph, 2..200 samples, loss interval zero or >=2 and a surviving link at node 0".into());
        }
        Ok(graph)
    }
    fn reachable(&self) -> Vec<bool> {
        let mut seen = vec![false; self.edges.len()];
        let mut stack = vec![0];
        seen[0] = true;
        while let Some(i) = stack.pop() {
            for (j, &link) in self.edges[i].iter().enumerate() {
                if link && !seen[j] {
                    seen[j] = true;
                    stack.push(j);
                }
            }
        }
        seen
    }
    fn cut(&mut self, last: usize) -> Result<Vec<usize>, String> {
        let mut lost = Vec::new();
        for peer in std::iter::once(last).chain(1..self.edges.len()) {
            if lost.len() == self.failures {
                break;
            }
            if !self.edges[0][peer] {
                continue;
            }
            self.edges[0][peer] = false;
            self.edges[peer][0] = false;
            if self.reachable()[1] {
                lost.push(peer);
            } else {
                self.edges[0][peer] = true;
                self.edges[peer][0] = true;
                if peer == last {
                    return Err("active link is a bridge, use --failures 0".into());
                }
            }
        }
        if lost.len() != self.failures {
            return Err("no surviving path for requested failures".into());
        }
        Ok(lost)
    }
}

fn deliver(port: &mut UnixStream, frame: &[u8]) -> Result<(), String> {
    port.write_all(&(frame.len() as u32).to_be_bytes())
        .and_then(|()| port.write_all(frame))
        .map_err(|e| e.to_string())
}

fn enroll(guests: &mut [Child], group: &Pins, late: bool) -> Result<(), String> {
    for (i, guest) in guests.iter_mut().enumerate() {
        for (j, key) in group.keys.iter().enumerate() {
            if i != j && (i == 1 || j == 1) == late {
                let mut record = vec![b'A', j as u8];
                record.extend(key);
                write(guest, &record)?;
            }
        }
    }
    Ok(())
}

pub(super) fn exercise(
    guests: &mut [Child],
    ports: &mut [UnixStream],
    events: &mpsc::Receiver<(usize, Event)>,
    mut topology: Topology,
    command: &str,
    root: &Path,
) -> Result<(), String> {
    let mut consensus = raft::Drill::default();
    let failover = command == "failover";
    let mut recovery = failover::Drill::default();
    let multiple = command == "replicas";
    let mut replicas = replicas::Drill::default();
    let autoscale = command == "autoscale";
    let registry = autoscale || matches!(command, "registry" | "placement");
    let mut scaling = scaling::Drill::default();
    let mut spawning = spawning::Drill::default();
    let mut placement = PlacementDrill::default();
    let mut drill = RegistryDrill::default();
    let count = guests.len();
    let mut ready = vec![false; count];
    let mut pins: Option<Pins> = None;
    let mut late = false;
    let mut active = false;
    let mut records = 0usize;
    let mut dropped = 0usize;
    let mut cut = None;
    let mut memory = vec![0usize; count];
    let mut samples = Vec::new();
    let mut last_sample = Duration::ZERO;
    let mut previous = 0;
    let mut measured = None;
    let mut since = Instant::now();
    let deadline = since + Duration::from_secs(180 + topology.samples as u64 * 3);
    loop {
        let (source, event) = events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|e| {
                format!("mesh {e}, late {late}, active {active}, {records} frames, {dropped} drops")
            })?;
        match event {
            Event::Serial(line) => {
                if command == "raft" && active && consensus.serial(source, &line, guests)? {
                    println!("Raft passed. {records} unicast frames, {dropped} dropped.");
                    return Ok(());
                }
                if failover
                    && active
                    && recovery.serial(
                        source,
                        &line,
                        pins.as_ref().ok_or("missing pins")?,
                        guests,
                    )?
                {
                    continue;
                }
                if line.contains("Fatal:")
                    || line.contains("PANIC")
                    || line.contains(" fault on core ")
                {
                    return Err(line);
                }
                if line.contains("Userland ready:") {
                    if ready[source] {
                        return Err("unexpected restart".into());
                    }
                    ready[source] = true;
                    if ready.iter().all(|&x| x) {
                        let group = provision(
                            guests,
                            true,
                            if autoscale || multiple || failover {
                                2
                            } else {
                                1
                            },
                        )?;
                        enroll(guests, &group, false)?;
                        pins = Some(group);
                        since = Instant::now();
                    }
                }
                if let Some((_, hex)) = line.split_once("Discovery frame 38 ") {
                    if multiple && active {
                        replicas.retired(source, &decode(hex)?, guests)?;
                        continue;
                    }
                    if !autoscale || source != 1 || !active {
                        return Err("unexpected retirement".into());
                    }
                    scaling.retired(&decode(hex)?, guests)?;
                }
                if let Some((_, hex)) = line.split_once("Discovery frame 36 ") {
                    if multiple && active {
                        replicas.census(source, &decode(hex)?, guests)?;
                        continue;
                    }
                    if autoscale && source == 1 && active {
                        scaling.census(&decode(hex)?, guests)?;
                        continue;
                    }
                    if command != "remote-spawn" || !active || source != 1 {
                        return Err("unexpected census".into());
                    }
                    if spawning.audit(&decode(hex)?, guests)? {
                        println!(
                            "Remote spawn passed. Two supervised workers served named calls and retired, {records} unicast frames."
                        );
                        return Ok(());
                    }
                }
                if let Some((_, hex)) = line.split_once("Discovery frame 35 ") {
                    if command != "remote-spawn" || !active {
                        return Err("unexpected spawn evidence".into());
                    }
                    spawning.observe(
                        source,
                        &decode(hex)?,
                        pins.as_ref().ok_or("missing pins")?,
                        guests,
                    )?;
                }
                if let Some((_, hex)) = line.split_once("Discovery frame 28 ") {
                    memory[source] = memory[source].max(
                        usize::try_from(u64::from_le_bytes(
                            decode(hex)?.try_into().map_err(|_| "memory")?,
                        ))
                        .map_err(|_| "memory overflow")?,
                    );
                }
                if let Some((_, hex)) = line.split_once("Discovery frame 25 ") {
                    let group = pins.as_mut().ok_or("session before boot")?;
                    let pin = decode(hex)?;
                    let peer = group
                        .keys
                        .iter()
                        .position(|k| k.as_slice() == pin)
                        .ok_or("unknown identity")?;
                    if group.connected[source][peer]
                        || !(topology.edges[source][peer]
                            || active && matches!((source, peer), (0, 1) | (1, 0))
                            || active && multiple && matches!((source, peer), (0, 4) | (4, 0)))
                    {
                        return Err("unexpected hybrid session".into());
                    }
                    group.connected[source][peer] = true;
                    if active && group.connected[0][1] && group.connected[1][0] {
                        println!("Endpoint session ready after lookup.");
                    }
                }
                if let Some((_, hex)) = line.split_once("Discovery frame 8 ") {
                    let report = decode(hex)?;
                    if source != 0 || !active || report.len() < 9 {
                        return Err("invalid echo report".into());
                    }
                    let id = u64::from_le_bytes(report[..8].try_into().map_err(|_| "echo")?);
                    if id <= previous {
                        continue;
                    }
                    if report[8] == 0 {
                        if command == "registry" && report.len() == 9 {
                            previous = id;
                            drill.observe(None, guests, &mut topology)?;
                        }
                        continue;
                    }
                    if !matches!(report.len(), 20 | 42) || report[8] != 1 {
                        return Err("bad echo result".into());
                    }
                    let provider = usize::from(report[19]);
                    let last = usize::from(report[9]);
                    let hops = report[10];
                    let latency =
                        u64::from_le_bytes(report[11..19].try_into().map_err(|_| "latency")?);
                    let group = pins.as_ref().ok_or("no group")?;
                    if !(provider == 1
                        || (registry || failover) && provider == 2
                        || multiple && matches!(provider, 2 | 4))
                        || !group.connected[0][provider]
                        || !group.connected[provider][0]
                        || last >= count
                        || hops == 0
                        || usize::from(hops) >= count
                    {
                        return Err("invalid endpoint path".into());
                    }
                    if !topology.edges[0][last] {
                        continue;
                    }
                    previous = id;
                    if failover {
                        if provider != last || hops != 1 {
                            return Err("unexpected failover route".into());
                        }
                        if recovery.echo(provider, guests)? {
                            println!(
                                "Failover passed. Worker replaced, standby promoted, former controller fenced and orphans reclaimed. {records} unicast frames, {dropped} dropped."
                            );
                            return Ok(());
                        }
                        continue;
                    }
                    if multiple {
                        if !matches!((provider, last, hops), (1, 3, 3) | (4, 3, 2) | (2, 2, 1)) {
                            return Err("invalid replica path".into());
                        }
                        if replicas.echo(provider, guests)? {
                            println!(
                                "Replica scaling passed. Both workers drained independently, {records} unicast frames."
                            );
                            return Ok(());
                        }
                        continue;
                    }
                    if registry {
                        if !matches!((provider, last, hops), (1, 3, 3) | (2, 2, 1)) {
                            return Err("unexpected provider path".into());
                        }
                        if autoscale {
                            if scaling.echo(id, provider, &report[20..], guests)? {
                                println!(
                                    "Autoscaling passed. Two complete replica lifecycles, {records} unicast frames."
                                );
                                return Ok(());
                            }
                            continue;
                        }
                        if command == "placement" {
                            if placement.observe(provider, guests, report[20..].try_into().ok())? {
                                println!(
                                    "Placement passed. Both replicas stayed published, {records} unicast frames."
                                );
                                return Ok(());
                            }
                            continue;
                        }
                        if drill.observe(Some(provider), guests, &mut topology)? {
                            println!(
                                "Registry passed. Five guests, {records} unicast frames, {dropped} dropped."
                            );
                            return Ok(());
                        }
                        continue;
                    }
                    if cut.is_none() {
                        println!(
                            "First authenticated Peer.Echo over {hops} hops after {:?} from provisioning.",
                            since.elapsed()
                        );
                        let lost = topology.cut(last)?;
                        println!("Removing links from 0 to {lost:?}.");
                        cut = Some(Instant::now());
                        continue;
                    }
                    if measured.is_none() {
                        println!(
                            "Fresh echo over {hops} hops after {:?}.",
                            cut.unwrap().elapsed()
                        );
                        measured = Some(Instant::now());
                    }
                    if samples.len() < topology.samples {
                        samples.push(latency);
                        last_sample = measured.unwrap().elapsed();
                    }
                    if samples.len() == topology.samples && !memory.contains(&0) {
                        let rate = (samples.len() - 1) as f64 / last_sample.as_secs_f64();
                        samples.sort_unstable();
                        let percentile = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1];
                        println!(
                            "Mesh passed. {count} guests, {records} unicast frames, {dropped} dropped. {} echo RTT samples, p50 {} us, p95 {} us, {:.2} completed calls/s at offered load. Peak reported routing and membership storage {} bytes per guest.",
                            samples.len(),
                            percentile(50) / 1000,
                            percentile(95) / 1000,
                            rate,
                            memory.iter().max().unwrap()
                        );
                        return Ok(());
                    }
                }
            }
            Event::Ethernet(frame) => {
                if pins.is_none() {
                    continue;
                }
                if frame[..6] == [255; 6] {
                    if frame.len() != 60
                        || frame[6..11] != [0x52, 0x54, 0, 0x4a, 0x41]
                        || usize::from(frame[11]) != source + 1
                        || frame[12..14] != [0x88, 0xb5]
                        || !frame[14..].starts_with(b"JAM-LINK\x01")
                    {
                        return Err("invalid beacon".into());
                    }
                    for (peer, port) in ports.iter_mut().enumerate() {
                        if topology.edges[source][peer]
                            && !recovery.blocked(source, peer)
                            && !consensus.blocked(source, peer)
                        {
                            deliver(port, &frame)?;
                        }
                    }
                } else {
                    let target = destination(&frame, source, count)?;
                    let payload = &frame[14..];
                    if !(payload.starts_with(b"JAM-HS\x01")
                        || matches!(payload.strip_prefix(b"JAM-AE\x01"), Some([3..=5, ..])))
                    {
                        return Err("unexpected wire records".into());
                    }
                    records += 1;
                    if !topology.edges[source][target]
                        || recovery.blocked(source, target)
                        || consensus.blocked(source, target)
                        || topology.loss != 0 && records % topology.loss == 0
                    {
                        dropped += 1;
                    } else {
                        deliver(&mut ports[target], &frame)?;
                    }
                }
            }
            _ => return Err(format!("node {source} disconnected")),
        }
        if !active {
            if let Some(group) = pins.as_ref() {
                let established = topology.edges.iter().enumerate().all(|(i, row)| {
                    row.iter().enumerate().all(|(j, &link)| {
                        !link || (!late && (i == 1 || j == 1)) || group.connected[i][j]
                    })
                });
                if established {
                    if !late {
                        println!(
                            "Initial adjacencies authenticated. Authorizing node 1 at runtime."
                        );
                        enroll(guests, group, true)?;
                        late = true;
                    } else {
                        println!(
                            "All neighbour sessions ready after {:?}. Starting lookups.",
                            since.elapsed()
                        );
                        if failover {
                            recovery.begin(group, guests)?;
                        }
                        if command == "raft" {
                            consensus.begin(root, group, guests)?;
                        }
                        if multiple {
                            replicas.begin(group, guests)?;
                        }
                        if autoscale {
                            scaling.begin(group, guests)?;
                        }
                        if command == "remote-spawn" {
                            spawning.begin(group, guests)?;
                        }
                        for guest in guests.iter_mut() {
                            write(guest, b"G")?;
                        }
                        active = true;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn custom_links_must_be_unique_connected_and_in_range() {
        for name in ["0-4,4-1", "0-2,2-0,3-1", "0-1,2-3", "0-0,0-2,2-3,3-1"] {
            assert!(Topology::build(4, name, 0, 0, 3).is_err());
        }
        let mut tree = Topology::build(4, "0-2,2-3,3-1", 0, 0, 3).unwrap();
        assert!(tree.cut(2).unwrap().is_empty());
        let mut graph = Topology::build(17, "lanes", 2, 23, 4).unwrap();
        assert_eq!(graph.cut(4).unwrap(), [4, 2]);
        assert!(graph.reachable()[1]);
    }
}

/// Only providers receive placement controls. The caller never sees the plan.
#[derive(Default)]
struct RegistryDrill {
    stage: usize,
    consecutive: usize,
}
impl RegistryDrill {
    fn observe(
        &mut self,
        provider: Option<usize>,
        guests: &mut [Child],
        topology: &mut Topology,
    ) -> Result<bool, String> {
        let expected = [Some(1), Some(2), Some(1), Some(2), Some(1), None, Some(1)];
        if provider != expected[self.stage] {
            self.consecutive = 0;
            return Ok(false);
        }
        self.consecutive += 1;
        if self.consecutive < 2 {
            return Ok(false);
        }
        self.consecutive = 0;
        match self.stage {
            0 => {
                println!("Peer.Echo reached node 1 over three hops. Publishing on node 2.");
                write(&mut guests[2], &[b'P', 1])?;
            }
            1 => {
                println!("Selected one-hop replica 2. Withdrawing its binding.");
                write(&mut guests[2], &[b'P', 0])?;
            }
            2 => {
                println!("Node 1 served calls after withdrawal. Restoring replica 2.");
                write(&mut guests[2], &[b'P', 1])?;
            }
            3 => {
                println!("Replica 2 selected again. Isolating it.");
                topology.edges[0][2] = false;
                topology.edges[2][0] = false;
            }
            4 => {
                println!(
                    "Node 1 served calls after partition. Withdrawing the last reachable binding."
                );
                write(&mut guests[1], &[b'P', 0])?;
            }
            5 => {
                println!("ActorNotFound confirmed. Restoring node 1 binding.");
                write(&mut guests[1], &[b'P', 1])?;
            }
            _ => return Ok(true),
        }
        self.stage += 1;
        Ok(false)
    }
}

/// The caller gets no placement commands. Require fresh authenticated
/// measurements from both providers and two distinct replies per transition.
#[derive(Default)]
struct PlacementDrill {
    stage: usize,
    consecutive: usize,
}
impl PlacementDrill {
    fn observe(
        &mut self,
        provider: usize,
        guests: &mut [Child],
        sample: Option<[u8; 22]>,
    ) -> Result<bool, String> {
        if self.stage == 0 {
            if provider == 1 {
                write(&mut guests[2], &[b'P', 1])?;
                println!("Three-hop service ready. Publishing adjacent replica.");
                self.stage = 1;
            }
            return Ok(false);
        }
        let Some(sample) = sample else {
            self.consecutive = 0;
            return Ok(false);
        };
        let (values, bytes) = sample.split_at(6);
        let mut costs = [0u32; 4];
        for (cost, field) in costs.iter_mut().zip(bytes.chunks_exact(4)) {
            *cost = u32::from_le_bytes(field.try_into().map_err(|_| "invalid cost")?);
        }
        let [near, far, near_score, far_score] = costs;
        let loaded = self.stage == 2;
        if values.iter().any(|&v| v > 100)
            || near == 0
            || far == 0
            || near_score < near
            || far_score < far
        {
            return Err("invalid placement evidence".into());
        }
        let matched = near < far
            && if loaded {
                provider == 1 && values[5] >= 60 && near_score > far_score
            } else {
                provider == 2 && values[5] < 10 && near_score < far_score
            };
        if !matched {
            self.consecutive = 0;
            return Ok(false);
        }
        self.consecutive += 1;
        if self.consecutive < 2 {
            return Ok(false);
        }
        self.consecutive = 0;
        println!(
            "Selected node {provider}. Node 2 CPU {}%, frames {}%, queue {}%, slots {}%, pool {}%, inbox {}%. Path costs {near}/{far}, scores {near_score}/{far_score}.",
            values[0], values[1], values[2], values[3], values[4], values[5]
        );
        if self.stage == 3 {
            return Ok(true);
        }
        write(&mut guests[2], &[b'Q', u8::from(!loaded)])?;
        self.stage += 1;
        Ok(false)
    }
}
