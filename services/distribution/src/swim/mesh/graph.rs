//! Receiver-local link leases and bounded link-state anti-entropy.
//! All edges are learned from authenticated neighbours. Only reciprocal edges
//! participate in shortest-path selection. Forwarding a row preserves its serial.
use super::{super::table, fingerprint};
use alloc::vec::Vec;

const MILLISECOND: u64 = 1_000_000;
const PERIOD: u64 = 350 * MILLISECOND;
const LEASE: u64 = 1_800 * MILLISECOND;
const ROW_LEASE: u64 = 12_000 * MILLISECOND;
const HEADER: usize = 17;

pub(super) fn hint(name: &[u8]) -> u64 {
    fingerprint(name)
        .iter()
        .take(3)
        .fold(0, |bits, b| bits | (1u64 << (b % 64)))
}

#[derive(Default)]
struct Station {
    serial: u64,
    expires: u64,
    services: u64,
    visible_until: u64,
    confirmed_until: u64,
    sent: u64,
    latency: u64,
    cursor: usize,
    next: usize,
    cost: u32,
    settled: bool,
}

pub(super) struct Graph {
    own: usize,
    stations: Vec<Station>,
    costs: Vec<u8>,
    cursor: usize,
    refresh: u64,
    pub(super) beacon: u64,
}
impl Graph {
    pub(super) fn new(own: usize, count: usize) -> Option<Self> {
        if own >= count || count > super::COUNT {
            return None;
        }
        Some(Self {
            own,
            stations: table(count, Station::default)?,
            costs: table(count.checked_mul(count)?, || 0)?,
            cursor: 0,
            refresh: 0,
            beacon: 0,
        })
    }
    pub(super) fn bytes(&self) -> usize {
        self.stations.capacity() * size_of::<Station>() + self.costs.capacity()
    }
    pub(super) fn observe(&mut self, from: usize, now: u64) -> Option<()> {
        self.stations.get_mut(from)?.visible_until = now.saturating_add(LEASE * 2);
        Some(())
    }
    pub(super) fn visible(&self, index: usize, now: u64) -> bool {
        self.stations
            .get(index)
            .is_some_and(|peer| peer.visible_until > now)
    }
    pub(super) fn next(&self, to: usize) -> Option<usize> {
        let station = self.stations.get(to)?;
        (to != self.own && station.cost != u32::MAX && station.cost > 0).then_some(station.next)
    }
    pub(super) fn cost(&self, index: usize) -> Option<u32> {
        self.next(index)?;
        Some(self.stations.get(index)?.cost)
    }
    pub(super) fn candidate(&self, name: &[u8], eligible: impl Fn(usize) -> bool) -> Option<usize> {
        let mask = hint(name);
        self.stations
            .iter()
            .enumerate()
            .filter(|(i, s)| self.next(*i).is_some() && s.services & mask == mask && eligible(*i))
            .min_by_key(|(_, s)| s.cost)
            .map(|(i, _)| i)
    }
    pub(super) fn acknowledge(&mut self, from: usize, sent: u64, now: u64) -> Option<()> {
        // One advertisement per 25 ms timer turn. Allow three rounds on dense links.
        let degree = self
            .stations
            .iter()
            .filter(|s| s.visible_until > now)
            .count();
        let lease = LEASE.max(u64::try_from(degree).ok()? * 75 * MILLISECOND);
        let station = self.stations.get_mut(from)?;
        let sample = now.checked_sub(sent)?.max(1);
        if sent == 0 || sent != station.sent || sample >= LEASE {
            return None;
        }
        station.latency = if station.latency == 0 {
            sample
        } else {
            (station.latency * 7 + sample) / 8
        };
        station.confirmed_until = now.saturating_add(lease);
        Some(())
    }
    // One complete local row plus a rotating set of other live rows. The
    // cursor is per neighbour so packet loss cannot starve high indices.
    pub(super) fn advertisement(
        &mut self,
        now: u64,
        out: &mut [u8],
        connected: impl Fn(usize) -> bool,
    ) -> Option<(usize, usize)> {
        let n = self.stations.len();
        let peer = (0..n).map(|step| (self.cursor + step) % n).find(|&i| {
            self.visible(i, now)
                && connected(i)
                && self
                    .stations
                    .get(i)
                    .is_some_and(|s| s.sent == 0 || now.saturating_sub(s.sent) >= PERIOD)
        })?;
        self.cursor = (peer + 1) % n;
        let mut cursor = self.stations.get(peer)?.cursor;
        let mut size = 0;
        for turn in 0..=n {
            if out.len() - size < HEADER + n {
                break;
            }
            let i = if turn == 0 {
                self.own
            } else {
                let index = cursor;
                cursor = (cursor + 1) % n;
                if index == peer || index == self.own {
                    continue;
                }
                index
            };
            let row = self.stations.get(i)?;
            if row.expires <= now {
                continue;
            }
            let record = out.get_mut(size..size + HEADER + n)?;
            *record.first_mut()? = u8::try_from(i).ok()?;
            record
                .get_mut(1..9)?
                .copy_from_slice(&row.serial.to_le_bytes());
            record
                .get_mut(9..HEADER)?
                .copy_from_slice(&row.services.to_le_bytes());
            record
                .get_mut(HEADER..)?
                .copy_from_slice(self.costs.get(i * n..i * n + n)?);
            size += HEADER + n;
        }
        let station = self.stations.get_mut(peer)?;
        station.cursor = cursor;
        station.sent = now;
        Some((peer, size))
    }

    pub(super) fn learn(&mut self, from: usize, records: &[u8], now: u64) -> Option<()> {
        let n = self.stations.len();
        let width = HEADER + n;
        if records.len() % width != 0 || usize::from(*records.first()?) != from {
            return None;
        }
        let mut seen = [false; super::COUNT];
        for row in records.chunks_exact(width) {
            let i = usize::from(*row.first()?);
            if i >= n || *seen.get(i)? || *row.get(HEADER + i)? != 0 {
                return None;
            }
            *seen.get_mut(i)? = true;
        }
        for row in records.chunks_exact(width) {
            let i = usize::from(*row.first()?);
            let station = self.stations.get_mut(i)?;
            let serial = u64::from_le_bytes(row.get(1..9)?.try_into().ok()?);
            if i == self.own || serial <= station.serial {
                continue;
            }
            station.serial = serial;
            station.expires = now.saturating_add(ROW_LEASE);
            station.services = u64::from_le_bytes(row.get(9..HEADER)?.try_into().ok()?);
            self.costs
                .get_mut(i * n..i * n + n)?
                .copy_from_slice(row.get(HEADER..)?);
        }
        Some(())
    }

    pub(super) fn refresh(&mut self, now: u64, services: u64) -> Option<()> {
        if now < self.refresh {
            return Some(());
        }
        self.refresh = now.saturating_add(100 * MILLISECOND);
        let n = self.stations.len();
        let own = self.stations.get_mut(self.own)?;
        own.serial = own.serial.checked_add(1)?;
        own.services = services;
        own.expires = now.saturating_add(ROW_LEASE);
        for (i, station) in self.stations.iter_mut().enumerate() {
            // Quantise smoothed round trips in 5 ms units with one unit per hop.
            *self.costs.get_mut(self.own * n + i)? = if station.confirmed_until > now {
                u8::try_from((station.latency / (5 * MILLISECOND)).min(254) + 1).ok()?
            } else {
                0
            };
            station.settled = false;
            station.cost = if i == self.own { 0 } else { u32::MAX };
        }
        for _ in 0..n {
            let Some((i, source)) = self
                .stations
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.settled && s.cost != u32::MAX)
                .min_by_key(|(_, s)| s.cost)
            else {
                break;
            };
            let cost = source.cost;
            let first = source.next;
            self.stations.get_mut(i)?.settled = true;
            for (j, target) in self.stations.iter_mut().enumerate() {
                if target.settled || target.expires <= now {
                    continue;
                }
                let forward = *self.costs.get(i * n + j)?;
                let backward = *self.costs.get(j * n + i)?;
                if forward == 0 || backward == 0 {
                    continue;
                }
                let candidate = cost + u32::from(forward.max(backward));
                if candidate < target.cost {
                    target.cost = candidate;
                    target.next = if i == self.own { j } else { first };
                }
            }
        }
        Some(())
    }
}
