//! Sample once per local directory update. No network work on the timer interrupt.
use distribution::{
    pressure::{Counters, Pressure},
    remote::Exports,
};
use runtime::observation::{read_census, read_core_pressure, read_statistics};

#[derive(Default)]
pub(super) struct Sampler(Option<Counters>);

impl Sampler {
    pub(super) fn measure(&mut self, exports: &Exports) -> Option<Pressure> {
        let mut current = Counters::default();
        let mut index = 0;
        loop {
            let ([_, _, online, queued, ticks, _, _, _, _, _, busy], limit) =
                read_core_pressure(index).ok()?;
            if online != 0 {
                current.cores += 1;
                current.ticks = current.ticks.checked_add(ticks)?;
                current.busy = current.busy.checked_add(busy)?;
                current.queued = current.queued.checked_add(queued)?;
            }
            index += 1;
            if index >= limit {
                break;
            }
        }
        let previous = self.0.replace(current)?;
        let mut sample = Pressure::sample(read_statistics().ok()?, previous, current)?;
        for (slot, target) in exports.targets().enumerate() {
            let ([_, packed, state, _, _, messages, _, limit], _) =
                read_census(u64::from(target.slot_index())).ok()?;
            if packed != target.to_packed() || !(1..=3).contains(&state) {
                return None;
            }
            sample.set_inbox(slot, messages, limit)?;
        }
        Some(sample)
    }
}
