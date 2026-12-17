//! Run fresh benchmark guests and validate its serial records before publishing results.

mod affinity;
mod summary;
use super::{Board, Options, RASPBERRY_PI_4_DEVICE_TREE, VIRTUAL_ARGUMENTS, build_board};
use affinity::Mode;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read},
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const TIMINGS: [&str; 9] = [
    "spawn",
    "terminate_parked",
    "calibration",
    "same_core_rtt",
    "cross_core_rtt",
    "select_head",
    "select_eighth",
    "select_tail",
    "yield_handoff",
];
const VALUES: [(&str, &str); 20] = [
    ("online", "cores"),
    ("timer", "Hz"),
    ("inbox_limit", "messages"),
    ("pool_capacity", "messages"),
    ("tail_depth", "messages"),
    ("resident_workers", "actors"),
    ("resident_per_actor", "bytes"),
    ("worker_yields", "calls"),
    ("worker_elapsed", "ns"),
    ("dispatches", "count"),
    ("steal_scans", "count"),
    ("stolen_actors", "count"),
    ("migrations", "count"),
    ("queue_probes", "count"),
    ("queue_busy", "count"),
    ("burst_messages", "messages"),
    ("many_to_one_elapsed", "ns"),
    ("many_to_one", "messages/s"),
    ("many_to_many_elapsed", "ns"),
    ("many_to_many", "messages/s"),
];

#[derive(Default)]
struct Report {
    samples: BTreeMap<String, Vec<u64>>,
    values: BTreeMap<String, u64>,
}

fn number(field: &str) -> Result<u64, String> {
    field
        .trim()
        .parse()
        .map_err(|_| format!("invalid benchmark number {field}"))
}

impl Report {
    fn record(&mut self, line: &str) -> Result<bool, String> {
        let Some((_, record)) = line.split_once("JAM_BENCH ") else {
            if ["Fatal:", "PANIC", "panicked", "fault on core"]
                .iter()
                .any(|text| line.contains(text))
            {
                return Err(format!("benchmark guest failed: {line}"));
            }
            return Ok(false);
        };
        if record == "complete" {
            if self.samples.len() != TIMINGS.len() || self.values.len() != VALUES.len() {
                return Err("incomplete benchmark report".into());
            }
            return Ok(true);
        }
        if let Some((name, list)) = record
            .strip_prefix("samples ")
            .and_then(|s| s.split_once(" ["))
            .and_then(|(name, list)| Some((name, list.strip_suffix(']')?)))
        {
            let samples = list.split(',').map(number).collect::<Result<Vec<_>, _>>()?;
            if TIMINGS.contains(&name)
                && samples.len() == 100
                && samples.iter().filter(|&&x| x > 0).count() > 50
                && !self.samples.contains_key(name)
            {
                self.samples.insert(name.to_owned(), samples);
                return Ok(false);
            }
        } else if let ["value", name, unit, value] =
            record.split_whitespace().collect::<Vec<_>>().as_slice()
        {
            if VALUES.contains(&(*name, *unit)) && !self.values.contains_key(*name) {
                self.values.insert(name.to_string(), number(value)?);
                return Ok(false);
            }
        }
        Err(format!("invalid or duplicate record {record}"))
    }
}

fn percentiles(samples: &[u64]) -> [u64; 4] {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    [50, 95, 99, 100].map(|rank| sorted[(rank * sorted.len()).div_ceil(100) - 1])
}

fn message_rate(samples: &[u64]) -> u128 {
    2_000_000_000 * samples.len() as u128 / samples.iter().copied().map(u128::from).sum::<u128>()
}

fn capture(stdout: impl Read + Send + 'static) -> Result<Report, String> {
    let (sender, receiver) = mpsc::sync_channel(128);
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let mut report = Report::default();
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("benchmark timeout")?;
        let line = receiver
            .recv_timeout(remaining)
            .map_err(|e| format!("missing benchmark completion marker ({e})"))?
            .map_err(|e| e.to_string())?;
        if report.record(&line)? {
            return Ok(report);
        }
    }
}

pub(super) fn launch(
    output: &Path,
    board: Board,
    cpus: &[usize],
) -> Result<std::process::Child, String> {
    launch_guest(output, board, cpus, false)
}

pub(super) fn launch_guest(
    output: &Path,
    board: Board,
    cpus: &[usize],
    serial_input: bool,
) -> Result<std::process::Child, String> {
    let mut command = Command::new("qemu-system-aarch64");
    command.args(["-monitor", "none", "-serial"]);
    if cpus.is_empty() {
        command.arg("stdio").stdin(if serial_input {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    } else {
        command
            .args(["mon:stdio", "-S", "-name", "jam,debug-threads=on"])
            .stdin(Stdio::piped());
    }
    match board {
        Board::Virtual => {
            let disk_path = output.join("mule.img");
            if !disk_path.exists() {
                let file = std::fs::File::create(&disk_path)
                    .map_err(|e| format!("{}: {e}", disk_path.display()))?;
                file.set_len(16 * 1024 * 1024)
                    .map_err(|e| format!("{}: {e}", disk_path.display()))?;
            }
            let drive_argument = format!(
                "file={},format=raw,if=none,id=muledisk",
                disk_path.display()
            );
            command
                .args(VIRTUAL_ARGUMENTS)
                .args([
                    "-global",
                    "virtio-mmio.force-legacy=false",
                    "-drive",
                    &drive_argument,
                    "-device",
                    "virtio-blk-device,drive=muledisk",
                    "-nic",
                    "none",
                    "-kernel",
                ])
                .arg(output.join("kernel.elf"))
        }
        Board::RaspberryPi4 => command
            .args([
                "-M", "raspi4b", "-display", "none", "-serial", "null", "-kernel",
            ])
            .arg(output.join("kernel8.img"))
            .arg("-dtb")
            .arg(output.join(RASPBERRY_PI_4_DEVICE_TREE)),
    };
    let mut child = command
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("starting QEMU: {e}"))?;
    if !cpus.is_empty() {
        if let Err(error) = affinity::pin_and_start(&mut child, cpus) {
            stop(&mut child)?;
            return Err(error);
        }
    }
    Ok(child)
}

pub(super) fn stop(child: &mut std::process::Child) -> Result<(), String> {
    let _ = child.kill();
    child.wait().map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Debug)]
pub(super) struct Settings {
    trials: usize,
    affinity: Mode,
    csv: bool,
    save: bool,
    fail_above: Option<f64>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            trials: 5,
            affinity: Mode::Auto,
            csv: false,
            save: false,
            fail_above: None,
        }
    }
}
impl Settings {
    pub(super) fn parse(
        &mut self,
        flag: &str,
        args: &mut std::slice::Iter<'_, String>,
    ) -> Result<(), String> {
        let mut next = || {
            args.next()
                .map(String::as_str)
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag {
            "--csv" => self.csv = true,
            "--trials" => {
                self.trials = next()?
                    .parse()
                    .ok()
                    .filter(|n| (1..=1000).contains(n))
                    .ok_or("--trials must be 1 to 1000")?
            }
            "--affinity" => {
                self.affinity = match next()? {
                    "auto" => Mode::Auto,
                    "off" => Mode::Off,
                    "required" => Mode::Required,
                    _ => return Err("--affinity expects auto, off or required".into()),
                }
            }
            "--save-baseline" => self.save = true,
            "--fail-above" => {
                self.fail_above = Some(
                    next()?
                        .parse::<f64>()
                        .ok()
                        .filter(|x| x.is_finite() && *x >= 0.)
                        .ok_or("expected a nonnegative percentage")?,
                )
            }
            _ => return Err(format!("unknown benchmark option {flag}")),
        }
        if self.save && self.fail_above.is_some() {
            return Err("cannot replace a baseline while enforcing it".into());
        }
        Ok(())
    }
}

pub(super) fn run(
    root: &Path,
    board: Board,
    options: &Options,
    settings: Settings,
) -> Result<(), String> {
    let mut cpus = match settings.affinity {
        Mode::Off => Vec::new(),
        mode => match affinity::plan(board) {
            Ok(plan) => plan,
            Err(reason) if mode == Mode::Auto => {
                eprintln!("Affinity unavailable ({reason})");
                Vec::new()
            }
            Err(reason) => return Err(reason),
        },
    };
    let output = build_board(root, board, options)?;
    let profile = options.profile_directory();
    let stem = output.join(format!("benchmark-{profile}"));
    let baseline = stem.with_extension("baseline");
    if settings.fail_above.is_some() && !baseline.is_file() {
        return Err("no baseline, run with --save-baseline first".into());
    }
    let version = Command::new("qemu-system-aarch64")
        .arg("--version")
        .output()
        .map_err(|e| e.to_string())?;
    let version = String::from_utf8_lossy(&version.stdout);
    let version = version.lines().next().ok_or("QEMU version unavailable")?;
    let mut reports = Vec::new();
    let mut identity = String::new();
    println!(
        "JAM / {} / {profile} / {} trials",
        board.name(),
        settings.trials
    );
    for trial in 1..=settings.trials {
        let mut child = match launch(&output, board, &cpus) {
            Ok(child) => child,
            Err(error) if trial == 1 && !cpus.is_empty() && settings.affinity == Mode::Auto => {
                eprintln!("Affinity unavailable ({error}), restarting unpinned");
                cpus.clear();
                launch(&output, board, &cpus)?
            }
            Err(error) => return Err(error),
        };
        let placement = if cpus.is_empty() {
            "unpinned".to_owned()
        } else {
            format!("pinned {cpus:?}")
        };
        if trial == 1 {
            println!("CPU affinity  {placement}");
        }
        let result = capture(child.stdout.take().expect("piped QEMU stdout"));
        stop(&mut child)?;
        let report = result.map_err(|e| format!("trial {trial} failed: {e}"))?;
        let config = format!(
            "{} {version}",
            summary::identity(board, profile, &placement, &report)
        );
        if trial == 1 {
            identity = config;
        } else if identity != config {
            return Err("guest configuration changed between trials".into());
        }
        let median = |name: &str| percentiles(&report.samples[name])[0];
        let calibration = median("calibration");
        let rtt = median("same_core_rtt");
        let handoff = median("yield_handoff");
        println!(
            "Trial {trial:>2}   calibration {calibration} → {handoff} ns   same-core RTT {rtt} ns   {:.2}× calibration",
            rtt as f64 / calibration as f64
        );
        reports.push(report);
    }
    summary::publish(&reports, &stem, &identity, &settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nearest_rank_and_two_messages_per_exchange() {
        assert_eq!(
            percentiles(&(1..=100).rev().collect::<Vec<_>>()),
            [50, 95, 99, 100]
        );
        assert_eq!(message_rate(&[1000, 3000]), 1_000_000);
    }
    #[test]
    fn reject_partial_duplicate_and_malformed_records() {
        let mut report = Report::default();
        assert!(report.record("JAM_BENCH complete").is_err());
        assert!(report.record("JAM_BENCH samples spawn [1]").is_err());
        assert!(report.record("JAM_BENCH value timer Hz bad").is_err());
        assert!(!report.record("[0] JAM_BENCH value timer Hz 1").unwrap());
        assert!(report.record("JAM_BENCH value timer Hz 1").is_err());
        assert!(capture(&b""[..]).is_err());
    }
}

#[cfg(test)]
mod cli_tests {
    use crate::parse_options;
    #[test]
    fn benchmark_options_are_scoped_and_validated() {
        let parse = |args: &[&str], benchmark| {
            parse_options(
                &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                benchmark,
            )
        };
        let (_, settings) = parse(&[], true).unwrap();
        assert!(!settings.csv);
        assert_eq!(settings.trials, 5);
        assert!(parse(&["--csv"], false).is_err());
        assert!(parse(&["--trials", "0"], true).is_err());
        assert!(parse(&["--affinity", "unknown"], true).is_err());
        assert!(parse(&["--save-baseline", "--fail-above", "10"], true).is_err());
        assert!(parse(&["--fail-above", "NaN"], true).is_err());
        let (_, settings) = parse(&["--trials", "2", "--affinity", "off", "--csv"], true).unwrap();
        assert!(settings.csv);
        assert_eq!(settings.trials, 2);
    }
}
