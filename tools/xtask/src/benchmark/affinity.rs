//! Linux QEMU vCPU pinning. Boot remains paused until every placement is verified.

use super::{Board, Command};
use std::{
    fs,
    io::Write,
    path::Path,
    process::Child,
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Auto,
    Off,
    Required,
}

fn allowed(status: &str) -> Result<Vec<usize>, String> {
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .ok_or("no CPU affinity mask")?;
    let mut cpus = Vec::new();
    for item in list.trim().split(',') {
        let (start, end) = item.split_once('-').unwrap_or((item, item));
        let parse = |s: &str| s.parse::<usize>().map_err(|_| "invalid CPU list");
        let (start, end) = (parse(start)?, parse(end)?);
        if start > end || end > 1_048_575 {
            return Err("invalid CPU range".into());
        }
        cpus.extend(start..=end);
    }
    Ok(cpus)
}

fn status(path: &Path) -> Result<Vec<usize>, String> {
    allowed(&fs::read_to_string(path).map_err(|e| e.to_string())?)
}

pub(super) fn plan(board: Board) -> Result<Vec<usize>, String> {
    if !cfg!(target_os = "linux") {
        return Err("per-vCPU pinning needs Linux procfs and taskset".into());
    }
    let count = match board {
        Board::Virtual => 8,
        Board::RaspberryPi4 => 4,
    };
    let mut cpus = status(Path::new("/proc/self/status"))?;
    if cpus.len() < count {
        return Err(format!(
            "need {count} allowed host CPUs, found {}",
            cpus.len()
        ));
    }
    cpus.truncate(count);
    Ok(cpus)
}

fn threads(child: &Child, count: usize) -> Result<Vec<std::path::PathBuf>, String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let tasks = format!("/proc/{}/task", child.id());
    loop {
        let mut found = vec![None; count];
        for entry in fs::read_dir(&tasks).map_err(|e| e.to_string())?.flatten() {
            let path = entry.path();
            let Ok(name) = fs::read_to_string(path.join("comm")) else {
                continue;
            };
            let Some(index) = name
                .strip_prefix("CPU ")
                .and_then(|s| s.split_once('/'))
                .and_then(|(id, _)| id.parse::<usize>().ok())
            else {
                continue;
            };
            if let Some(slot) = found.get_mut(index) {
                *slot = Some(path);
            }
        }
        if found.iter().all(Option::is_some) {
            return Ok(found.into_iter().flatten().collect());
        }
        if Instant::now() >= deadline {
            return Err("could not identify all QEMU vCPU threads".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

pub(super) fn pin_and_start(child: &mut Child, cpus: &[usize]) -> Result<(), String> {
    for (task, &cpu) in threads(child, cpus.len())?.iter().zip(cpus) {
        let result = Command::new("taskset")
            .args(["-pc", &cpu.to_string()])
            .arg(task.file_name().ok_or("missing thread ID")?)
            .output()
            .map_err(|e| format!("taskset: {e}"))?;
        if !result.status.success() {
            return Err(String::from_utf8_lossy(&result.stderr).trim().to_owned());
        }
        if status(&task.join("status"))? != [cpu] {
            return Err(format!("affinity verification failed for CPU {cpu}"));
        }
    }
    // With mon:stdio, Ctrl-A c selects the monitor, then switches back to serial.
    child
        .stdin
        .as_mut()
        .ok_or("no QEMU monitor")?
        .write_all(b"\x01ccont\n\x01c")
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn noncontiguous_cpu_sets() {
        assert_eq!(
            allowed("Name: test\nCpus_allowed_list:\t2-3,7,9-10\n").unwrap(),
            [2, 3, 7, 9, 10]
        );
        assert!(allowed("Cpus_allowed_list: 5-2").is_err());
        assert!(allowed("").is_err());
    }
}
