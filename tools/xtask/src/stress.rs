//! Validate the kernel's stress and residency plans on either QEMU board.
use super::{Board, Options, boot};
use std::path::Path;

const LIFECYCLE: &str = concat!(
    "Local actor lifecycle suite passed: 32 reincarnations, ",
    "16384 EL0 stale sends rejected, 4096 fresh messages and 8192 background messages validated, ",
    "zero frame/message drift, all actor slots clear"
);

pub(super) fn run(root: &Path, board: Board, options: &Options) -> Result<(), String> {
    let (suite, timeout) = if options.residency {
        ("residency", 300)
    } else {
        ("stress", 120)
    };
    let mut progress = Progress::default();
    boot::verify(root, board, options, timeout, |line| {
        progress.observe(line, options.residency)
    })
    .map_err(|error| format!("{suite} on {} failed: {error}", board.name()))?;
    println!("Boot test passed ({suite}).");
    Ok(())
}

#[derive(Default)]
struct Progress {
    booted: bool,
    faults: usize,
    core_complete: bool,
}

impl Progress {
    fn observe(&mut self, line: &str, residency: bool) -> Result<bool, String> {
        if ["panicked", "Fatal:", "PANIC"]
            .iter()
            .any(|marker| line.contains(marker))
        {
            return Err(line.to_owned());
        }
        self.booted |= line.contains("Kernel bootstrap sequence complete.");
        if !self.booted {
            return Ok(false);
        }
        if (residency && line.contains("Stress plan: beginning actor creation"))
            || (!residency && line.contains("Residency spawning actor "))
        {
            return Err("guest booted the wrong audit image".into());
        }
        if residency {
            // Intermediate lines can interleave across cores. Require the full final audit.
            return Ok(line.contains(LIFECYCLE));
        }
        if line.contains(" fault on core ") {
            self.faults += 1;
        }
        if let Some((_, report)) = line.split_once("Stress core complete: ") {
            if self.core_complete {
                return Err("duplicate core report".into());
            }
            verify_core(report, self.faults)?;
            println!(
                "Core checks passed with {} expected faults. Pool exhaustion may refuse later bootstraps.",
                self.faults
            );
            self.core_complete = true;
        }
        // The subsequent pool exhaustion deliberately permits refused bootstraps.
        if line.contains("Stress done:") {
            if !self.core_complete {
                return Err("missing stress core report".into());
            }
            return Ok(true);
        }
        Ok(false)
    }
}

fn verify_core(report: &str, faults: usize) -> Result<(), String> {
    let mut fields = report.split(", ");
    let mut count = |label: &str| {
        fields
            .next()
            .and_then(|field| field.split_once(' '))
            .filter(|(_, name)| *name == label)
            .and_then(|(value, _)| value.parse::<usize>().ok())
            .ok_or_else(|| format!("invalid field for {label}"))
    };
    if count("actors")? == 0 {
        return Err("no actors spawned".into());
    }
    for label in ["spawn failures", "stranded", "unfinished"] {
        let value = count(label)?;
        if value != 0 {
            return Err(format!("{value} {label}"));
        }
    }
    let expected = count("deliberate faults expected")?;
    if expected != faults {
        return Err(format!("expected {expected} faults, observed {faults}"));
    }
    let stale = count("stale messages accepted")?;
    if stale != 0 {
        return Err(format!("{stale} stale messages accepted"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: &str = "Kernel bootstrap sequence complete.";
    const CORE: &str = "Stress core complete: 3 actors, 0 spawn failures, 0 stranded, 0 unfinished, 1 deliberate faults expected, 0 stale messages accepted";
    const DONE: &str = "Stress done: 4 actors";

    #[test]
    fn requires_boot_and_checked_core_before_exhaustion() {
        let mut progress = Progress::default();
        assert!(!progress.observe(DONE, false).unwrap());
        assert!(!progress.observe(BOOT, false).unwrap());
        assert!(progress.observe(DONE, false).is_err());
        assert!(progress.observe(CORE, false).is_err());
        assert!(!progress.observe("Actor fault on core 3", false).unwrap());
        assert!(!progress.observe(CORE, false).unwrap());
        assert!(progress.observe(DONE, false).unwrap());
    }

    #[test]
    fn rejects_broken_reports_and_guest_failures() {
        for label in [
            "spawn failures",
            "stranded",
            "unfinished",
            "stale messages accepted",
        ] {
            let mut progress = Progress::default();
            progress.observe(BOOT, false).unwrap();
            progress.observe("Actor fault on core 1", false).unwrap();
            let invalid = CORE.replace(&format!("0 {label}"), &format!("1 {label}"));
            assert!(progress.observe(&invalid, false).is_err());
        }
        for residency in [false, true] {
            for error in ["PANIC", "kernel panicked", "Fatal: boot"] {
                assert!(Progress::default().observe(error, residency).is_err());
            }
        }
    }

    #[test]
    fn rejects_a_guest_running_the_other_suite() {
        let mut progress = Progress::default();
        progress.observe(BOOT, true).unwrap();
        assert!(
            progress
                .observe("Stress plan: beginning actor creation", true)
                .is_err()
        );
        assert!(
            progress
                .observe("Residency spawning actor 1", false)
                .is_err()
        );
    }

    #[test]
    fn residency_requires_the_complete_resource_audit() {
        let mut progress = Progress::default();
        for line in [LIFECYCLE, BOOT, DONE, "Local actor lifecycle suite passed:"] {
            assert!(!progress.observe(line, true).unwrap());
        }
        assert!(progress.observe(LIFECYCLE, true).unwrap());
    }
}
