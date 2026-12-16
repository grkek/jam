//! Receiver-local placement policy. All wire values are bounded percentages.
use foundation::{observation::StatisticsRecord, user_land::EXPORT_LIMIT};

/// Ignore aging load observations before the route's longer directory lease ends.
pub const FRESH_FOR: u64 = 5_000_000_000;
/// Five aggregate pressures followed by one inbox measurement per export.
pub const WIDTH: usize = 5 + EXPORT_LIMIT;

/// A complete sample in the same order as the authenticated directory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pressure {
    /// Busy ticks, used frames, queue saturation, occupied actor slots and pool use.
    pub node: [u8; 5],
    /// Inbox message occupancy, indexed by binding.
    pub inboxes: [u8; EXPORT_LIMIT],
}

fn percent(used: u64, total: u64) -> Option<u8> {
    if total == 0 || used > total {
        return None;
    }
    u8::try_from(u128::from(used) * 100 / u128::from(total)).ok()
}

/// Aggregate scheduler counters for the current sampling interval.
#[derive(Default, Copy, Clone)]
pub struct Counters {
    /// Online cores.
    pub cores: u64,
    /// Total timer samples.
    pub ticks: u64,
    /// Timer samples with an actor running.
    pub busy: u64,
    /// Runnable actors waiting in queues.
    pub queued: u64,
}

impl Pressure {
    /// Require a complete interval. Drop a sample on reset or topology change.
    #[must_use]
    pub fn sample(statistics: StatisticsRecord, old: Counters, new: Counters) -> Option<Self> {
        let [
            _,
            total,
            free,
            pool,
            allocated,
            _,
            online,
            capacity,
            occupied,
            _,
        ] = statistics;
        if online != new.cores || online != old.cores {
            return None;
        }
        let queue_limit = online.checked_mul(4)?;
        Some(Self {
            node: [
                percent(
                    new.busy.checked_sub(old.busy)?,
                    new.ticks.checked_sub(old.ticks)?,
                )?,
                percent(total.checked_sub(free)?, total)?,
                percent(new.queued.min(queue_limit), queue_limit)?,
                percent(occupied, capacity)?,
                percent(allocated, pool)?,
            ],
            ..Self::default()
        })
    }

    /// Use one inbox's occupancy, without charging unrelated services for it.
    pub fn set_inbox(&mut self, index: usize, messages: u64, capacity: u64) -> Option<()> {
        *self.inboxes.get_mut(index)? = percent(messages, capacity)?;
        Some(())
    }

    pub(crate) fn encode(self, bytes: &mut [u8]) -> Option<()> {
        let (node, inboxes) = bytes.split_at_mut_checked(5)?;
        node.copy_from_slice(&self.node);
        inboxes.copy_from_slice(&self.inboxes);
        bytes.iter().all(|&v| v <= 100).then_some(())
    }
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.iter().any(|&v| v > 100) {
            return None;
        }
        let (node, inboxes) = bytes.split_at_checked(5)?;
        Some(Self {
            node: node.try_into().ok()?,
            inboxes: inboxes.try_into().ok()?,
        })
    }

    /// Additive cost in the graph's five-millisecond units. Leave headroom
    /// for ordinary sampling noise and charge heavily for inbox congestion.
    #[must_use]
    pub fn penalty(&self, index: usize) -> u32 {
        let [cpu, memory, queue, actors, pool] = self.node.map(u32::from);
        let inbox = u32::from(self.inboxes.get(index).copied().unwrap_or_default());
        cpu.saturating_sub(85) / 3
            + queue.saturating_sub(25) / 3
            + memory.saturating_sub(75)
            + actors.saturating_sub(85)
            + pool.saturating_sub(75)
            + 2 * inbox.saturating_sub(25)
    }
}

/// Evidence used to choose one authenticated service generation.
pub struct Provider {
    /// Local monotonic time of the authenticated directory receipt.
    pub received_at: u64,
    /// Stable identity and actor generation.
    pub address: foundation::address::RemoteAddress,
    /// Measured route cost before load penalties.
    pub path: u32,
    /// Route cost plus current pressure.
    pub score: u32,
    /// Fresh node pressure and this service's inbox occupancy.
    pub sample: Option<([u8; 5], u8)>,
}
