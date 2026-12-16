//! Only the private launcher can bootstrap, persist, restore or propose.
//! Raft packets travel exclusively through authenticated membership sessions.
extern crate alloc;
use super::{LocalAddress, inbox};
use alloc::vec::Vec;
use distribution::raft::{Input, Node, Role};
use foundation::user_land::DISCOVERY_LINK;

#[derive(Default)]
pub(super) struct Driver {
    node: Option<Node>,
    paused: Option<u64>,
    next_report: u64,
    outbound: Vec<(u8, Vec<u8>)>,
}
impl Driver {
    pub(super) fn control(&mut self, parent: LocalAddress, station: usize, bytes: &[u8], now: u64) {
        let Ok(id) = u8::try_from(station) else {
            return;
        };
        match bytes {
            b"ZB" if self.node.is_none() && self.paused.is_none() => {
                self.node = Node::new(id, now, now);
            }
            [b'Z', b'A', raw @ ..] => {
                if let (Some(node), Ok(data)) = (&mut self.node, raw.try_into()) {
                    self.outbound
                        .extend(node.persisted(u64::from_le_bytes(data)));
                    self.next_report = 0;
                }
            }
            [b'Z', b'P', owner] => self.step(parent, now, Input::Assign(*owner)),
            b"ZS" if self.node.as_ref().is_some_and(|n| !n.saving()) => {
                self.paused = self.node.take().map(|n| n.image().0);
                self.outbound.clear();
                let _ = inbox::tell_actor(parent, DISCOVERY_LINK, 42, &[id]);
            }
            [b'Z', b'R', image @ ..] if self.paused.is_some() => {
                if let Some(node) = Node::restore(id, now, now, image) {
                    if Some(node.image().0) != self.paused {
                        return;
                    }
                    self.node = Some(node);
                    self.paused = None;
                    self.next_report = 0;
                }
            }
            _ => (),
        }
    }
    pub(super) fn packet(&mut self, parent: LocalAddress, from: usize, body: &[u8], now: u64) {
        if let Ok(index) = u8::try_from(from) {
            self.step(parent, now, Input::Packet(index, body));
        }
    }
    fn step(&mut self, parent: LocalAddress, now: u64, input: Input<'_>) {
        let Some(node) = &mut self.node else {
            return;
        };

        let saving = node.saving();
        let packets = node.step(now, input);
        if self.outbound.len() < 8 {
            self.outbound.extend(packets);
        }
        if now < self.next_report && (saving || !node.saving()) {
            return;
        }
        self.next_report = now.saturating_add(300_000_000);
        if let Some(view) = node.view() {
            let mut status = alloc::vec![u8::from(view.role == Role::Leader)];
            status.extend(node.image().1);
            let _ = inbox::tell_actor(parent, DISCOVERY_LINK, 41, &status);
        } else {
            let _ = inbox::tell_actor(parent, DISCOVERY_LINK, 40, &node.image().1);
        }
    }
    pub(super) fn tick(&mut self, parent: LocalAddress, now: u64) -> Vec<(u8, Vec<u8>)> {
        self.step(parent, now, Input::Tick);
        core::mem::take(&mut self.outbound)
    }
}
