//! Boot a fault-injecting user image and verify the ordered recovery reports.
use super::{Board, Options, boot};
use std::path::Path;

const STEPS: [&str; 5] = [
    "Kernel Steward started as ",
    "System Steward started as ",
    "Userland ready: ",
    "Service recovery passed: ",
    "Supervision recovery passed: ",
];

pub(super) fn run(root: &Path, board: Board, options: &Options) -> Result<(), String> {
    let mut progress = Progress::default();
    boot::verify(root, board, options, 45, |line| progress.observe(line))
        .map_err(|error| format!("recovery step {}: {error}", progress.step + 1))
}

#[derive(Default)]
struct Progress {
    step: usize,
    faults: Vec<String>,
    reports: Vec<[String; 3]>,
}

impl Progress {
    fn observe(&mut self, line: &str) -> Result<bool, String> {
        if line.contains("Fatal:") || line.contains("PANIC") {
            return Err("kernel failed during recovery".into());
        }
        // A fault on another core may print before EL1 reads the previous status.
        if let Some((prefix, details)) = line.split_once(" fault on core ") {
            let (_, actor) = prefix
                .rsplit_once("Actor ")
                .ok_or("missing fault address")?;
            if !details.contains("breakpoint instruction") || self.faults.len() >= 2 {
                return Err(format!("unexpected fault: {line}"));
            }
            self.faults.push(actor.to_owned());
        }
        let Some(index) = STEPS.iter().position(|marker| line.contains(marker)) else {
            return Ok(false);
        };
        if index != self.step {
            return Err(format!("expected {}", STEPS[self.step]));
        }
        if index >= 2 {
            let addresses: Vec<_> = line
                .split_whitespace()
                .filter_map(|word| {
                    let address = word.trim_end_matches(',');
                    (address.starts_with('<') && address.ends_with('>')).then(|| address.to_owned())
                })
                .collect();
            let report: [String; 3] = addresses
                .try_into()
                .map_err(|_| "missing service addresses")?;
            let [a, b, c] = &report;
            if a == b || a == c || b == c {
                return Err("duplicate actor identity".into());
            }
            self.reports.push(report);
        }
        self.step += 1;
        if self.step < STEPS.len() {
            return Ok(false);
        }
        let [initial, repaired, rebuilt] = self.reports.as_slice() else {
            return Err("missing reports".into());
        };
        if self.faults != [initial[2].clone(), initial[0].clone()]
            || initial[..2] != repaired[..2]
            || initial[2] == repaired[2]
            || rebuilt
                .iter()
                .any(|actor| initial.contains(actor) || repaired.contains(actor))
        {
            return Err(
                "fault or replacement identities did not match the supervision tree".into(),
            );
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn replay(fault: &str, sibling: &str, replacement: &str) -> Result<bool, String> {
        let mut progress = Progress::default();
        progress.observe(STEPS[0])?;
        progress.observe(STEPS[1])?;
        progress.observe(&format!(
            "Actor {fault} fault on core 1: breakpoint instruction"
        ))?;
        progress.observe(&format!(
            "{}Genesis <1>, Registry <2>, Observatory <3>",
            STEPS[2]
        ))?;
        progress.observe(&format!(
            "{}Genesis <1>, unchanged Registry {sibling}, replacement Observatory <4>",
            STEPS[3]
        ))?;
        progress.observe("Actor <1> fault on core 0: breakpoint instruction")?;
        progress.observe(&format!(
            "{}replacement Genesis {replacement}, Registry <6>, Observatory <7>",
            STEPS[4]
        ))
    }

    #[test]
    fn accepts_cross_core_logging_order() {
        assert_eq!(replay("<3>", "<2>", "<5>"), Ok(true));
    }

    #[test]
    fn rejects_wrong_fault_changed_sibling_and_stale_generation() {
        assert!(replay("<2>", "<2>", "<5>").is_err());
        assert!(replay("<3>", "<9>", "<5>").is_err());
        assert!(replay("<3>", "<2>", "<1>").is_err());
    }

    #[test]
    fn rejects_repeated_markers() {
        let mut progress = Progress::default();
        assert_eq!(progress.observe(STEPS[0]), Ok(false));
        assert!(progress.observe(STEPS[0]).is_err());
    }
}
