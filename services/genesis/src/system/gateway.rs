//! Shared application framing and one-shot reply admission for signed links.
use super::{LocalAddress, ReceivedMessage, Tag, address, inbox};
use distribution::remote::{Exports, valid};
use foundation::{
    address::{Address, RemoteAddress},
    node_identifier::NodeIdentifier,
    user_land::INBOUND,
};
use runtime::routing::remote;

pub(super) struct Gateway {
    pending: [Option<(LocalAddress, RemoteAddress, u64)>; 32],
    next: usize,
}
impl Gateway {
    pub(super) const fn new() -> Self {
        Self {
            pending: [None; 32],
            next: 0,
        }
    }
    #[cfg(feature = "swim")]
    pub(super) fn invalidate(&mut self, peer: NodeIdentifier) {
        for slot in &mut self.pending {
            if slot.is_some_and(|(_, actor, _)| actor.node_identifier() == peer) {
                *slot = None;
            }
        }
    }
    pub(super) fn transmit(
        &mut self,
        local: &Exports,
        input: &ReceivedMessage<'_>,
        send: impl FnOnce(NodeIdentifier, &[u8]) -> Option<()>,
    ) -> Option<()> {
        let message = remote::decode(input.payload, input.correlation).ok()?;
        let Address::Remote(target) = message.sender else {
            return None;
        };
        if !valid(input.sender) {
            return None;
        }
        // The caller supplies the destination only. Source comes from the kernel.
        let mut body = [0; 36 + foundation::user_land::REMOTE_PAYLOAD_LIMIT];
        let mut offset = 0;
        for part in [
            b"JAM\x03".as_slice(),
            &input.sender.to_packed().to_le_bytes()[..],
            &target.local_address().to_packed().to_le_bytes(),
            &message.tag.raw().to_le_bytes(),
            &input.correlation.to_le_bytes(),
            message.payload,
        ] {
            let end = offset + part.len();
            body.get_mut(offset..end)?.copy_from_slice(part);
            offset = end;
        }
        send(target.node_identifier(), body.get(..offset)?)?;
        // Unpublished callers admit one matching reply. Bound storage even
        // when the peer never replies, replacing the oldest outstanding entry.
        if !local.contains(input.sender) {
            *self.pending.get_mut(self.next)? = Some((input.sender, target, input.correlation));
            self.next = (self.next + 1) % self.pending.len();
        }
        Some(())
    }
    pub(super) fn deliver(
        &mut self,
        local: &Exports,
        peer: NodeIdentifier,
        frame: &[u8],
    ) -> Option<()> {
        let body = frame.strip_prefix(b"JAM\x03")?;
        let (source, rest) = body.split_first_chunk::<8>()?;
        let (target, rest) = rest.split_first_chunk::<8>()?;
        let (tag, rest) = rest.split_first_chunk()?;
        let (correlation, payload) = rest.split_first_chunk()?;
        let correlation = u64::from_le_bytes(*correlation);
        let source = address(source);
        let target = address(target);
        if !valid(source) || !valid(target) {
            return None;
        }
        if !local.contains(target) {
            let slot = self.pending.iter_mut().find(|slot| {
                **slot == Some((target, RemoteAddress::new(peer, source), correlation))
            })?;
            *slot = None;
        }
        let mut bytes = [0; remote::LIMIT];
        let envelope = remote::encode(
            Address::Remote(RemoteAddress::new(peer, source)),
            Tag::from_raw(u64::from_le_bytes(*tag)),
            payload,
            &mut bytes,
        )?;
        // Never inject peer-selected tags into a privileged local protocol.
        inbox::tell_actor(target, INBOUND, correlation, envelope).ok()
    }
}
