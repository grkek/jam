//! A bounded mailbox with selective receive, one per strand.
//!
//! The kernel gives each actor a single inbox. Every message for every strand inside the
//! actor lands there, so the runtime drains it eagerly into these mailboxes. That moves
//! overflow from "the whole actor ends" to "this strand overflows", which is the point of
//! having strands at all.

use alloc::{boxed::Box, collections::VecDeque};
use core::mem::size_of;

use foundation::tag::Tag;

use crate::address::StrandAddress;

/// Bookkeeping bytes charged against a mailbox for every queued message.
pub const MESSAGE_OVERHEAD_BYTE_COUNT: usize = size_of::<Message>();

/// One message in a strand's mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Who sent it. [`StrandAddress::NONE`] when the sender was not a strand.
    pub sender: StrandAddress,
    /// What kind of message it is. The meaning is up to the receiver.
    pub tag: Tag,
    /// The application bytes. They were copied when the message was sent.
    pub payload: Box<[u8]>,
}

impl Message {
    /// Copies `payload` into a new message.
    #[must_use]
    pub fn new(sender: StrandAddress, tag: Tag, payload: &[u8]) -> Self {
        Self {
            sender,
            tag,
            payload: Box::from(payload),
        }
    }

    /// What this message counts against a mailbox's byte budget.
    #[must_use]
    pub fn charge(&self) -> usize {
        MESSAGE_OVERHEAD_BYTE_COUNT.saturating_add(self.payload.len())
    }
}

/// Picks which queued message a receive should take. Unset fields match anything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Selector {
    /// Only messages from this sender.
    pub sender: Option<StrandAddress>,
    /// Only messages with this tag.
    pub tag: Option<Tag>,
}

impl Selector {
    /// Matches every message.
    pub const ANY: Self = Self {
        sender: None,
        tag: None,
    };

    /// Matches messages with `tag` from any sender.
    #[must_use]
    pub const fn tagged(tag: Tag) -> Self {
        Self {
            sender: None,
            tag: Some(tag),
        }
    }

    /// Whether `message` satisfies every field that is set.
    #[must_use]
    pub fn matches(&self, message: &Message) -> bool {
        self.sender.is_none_or(|sender| sender == message.sender)
            && self.tag.is_none_or(|tag| tag == message.tag)
    }
}

/// How much a mailbox may hold at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxBudget {
    /// Most messages queued at once.
    pub message_count: usize,
    /// Most bytes queued at once, counted as [`Message::charge`].
    pub byte_count: usize,
}

impl Default for MailboxBudget {
    /// Matches the kernel's per-actor inbox ceiling of 64 messages, with 64 KiB of charge.
    fn default() -> Self {
        Self {
            message_count: 64,
            byte_count: 64 * 1024,
        }
    }
}

/// What to do when a message does not fit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OverflowPolicy {
    /// End the receiving strand, so its steward can restart it.
    #[default]
    EndStrand,
    /// Discard the message that did not fit and keep the strand running.
    DropNewest,
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The mailbox already holds its maximum number of messages.
    TooManyMessages,
    /// The message would push the mailbox past its byte budget.
    TooManyBytes,
}

/// A first-in first-out queue that can also be read selectively.
#[derive(Debug)]
pub struct Mailbox {
    queue: VecDeque<Message>,
    charged: usize,
    budget: MailboxBudget,
}

impl Mailbox {
    /// An empty mailbox. It allocates nothing until the first message arrives.
    #[must_use]
    pub const fn new(budget: MailboxBudget) -> Self {
        Self {
            queue: VecDeque::new(),
            charged: 0,
            budget,
        }
    }

    /// Queues `message` behind the others.
    ///
    /// # Errors
    /// Returns a [`Rejection`] and drops the message when it does not fit the budget.
    pub fn push(&mut self, message: Message) -> Result<(), Rejection> {
        if self.queue.len() >= self.budget.message_count {
            return Err(Rejection::TooManyMessages);
        }
        let charge = message.charge();
        if self.charged.saturating_add(charge) > self.budget.byte_count {
            return Err(Rejection::TooManyBytes);
        }
        self.charged = self.charged.saturating_add(charge);
        self.queue.push_back(message);
        Ok(())
    }

    /// Removes and returns the oldest message `selector` matches.
    ///
    /// Messages that do not match stay queued in their original order.
    pub fn take_matching(&mut self, selector: &Selector) -> Option<Message> {
        let position = self
            .queue
            .iter()
            .position(|message| selector.matches(message))?;
        let message = self.queue.remove(position)?;
        self.charged = self.charged.saturating_sub(message.charge());
        Some(message)
    }

    /// How many messages are queued.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Bytes currently charged against the budget.
    #[must_use]
    pub const fn charged_byte_count(&self) -> usize {
        self.charged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(tag: u16, payload: &[u8]) -> Message {
        Message::new(StrandAddress::NONE, Tag::new(1, tag), payload)
    }

    fn roomy() -> MailboxBudget {
        MailboxBudget {
            message_count: 8,
            byte_count: 1 << 20,
        }
    }

    #[test]
    fn messages_come_out_in_order() {
        let mut mailbox = Mailbox::new(roomy());
        mailbox.push(message(1, b"a")).unwrap();
        mailbox.push(message(1, b"b")).unwrap();

        assert_eq!(
            &*mailbox.take_matching(&Selector::ANY).unwrap().payload,
            b"a"
        );
        assert_eq!(
            &*mailbox.take_matching(&Selector::ANY).unwrap().payload,
            b"b"
        );
        assert!(mailbox.take_matching(&Selector::ANY).is_none());
    }

    #[test]
    fn selective_receive_skips_without_reordering() {
        let mut mailbox = Mailbox::new(roomy());
        mailbox.push(message(1, b"one")).unwrap();
        mailbox.push(message(2, b"two")).unwrap();
        mailbox.push(message(1, b"three")).unwrap();

        let taken = mailbox
            .take_matching(&Selector::tagged(Tag::new(1, 2)))
            .unwrap();
        assert_eq!(&*taken.payload, b"two");
        assert_eq!(
            &*mailbox.take_matching(&Selector::ANY).unwrap().payload,
            b"one"
        );
        assert_eq!(
            &*mailbox.take_matching(&Selector::ANY).unwrap().payload,
            b"three"
        );
    }

    #[test]
    fn selector_can_require_a_sender() {
        let first = StrandAddress::new(1, 1);
        let second = StrandAddress::new(2, 1);
        let mut mailbox = Mailbox::new(roomy());
        mailbox
            .push(Message::new(first, Tag::new(1, 1), b"x"))
            .unwrap();
        mailbox
            .push(Message::new(second, Tag::new(1, 1), b"y"))
            .unwrap();

        let selector = Selector {
            sender: Some(second),
            tag: None,
        };
        assert_eq!(&*mailbox.take_matching(&selector).unwrap().payload, b"y");
        assert_eq!(mailbox.len(), 1);
    }

    #[test]
    fn message_count_budget_is_enforced() {
        let mut mailbox = Mailbox::new(MailboxBudget {
            message_count: 2,
            byte_count: 1 << 20,
        });
        mailbox.push(message(1, b"")).unwrap();
        mailbox.push(message(1, b"")).unwrap();

        assert_eq!(
            mailbox.push(message(1, b"")),
            Err(Rejection::TooManyMessages)
        );
        assert_eq!(mailbox.len(), 2);
    }

    #[test]
    fn byte_budget_is_enforced_and_released() {
        let one = message(1, &[0; 100]).charge();
        let mut mailbox = Mailbox::new(MailboxBudget {
            message_count: 8,
            byte_count: one + one / 2,
        });
        mailbox.push(message(1, &[0; 100])).unwrap();
        assert_eq!(
            mailbox.push(message(1, &[0; 100])),
            Err(Rejection::TooManyBytes)
        );
        assert_eq!(mailbox.charged_byte_count(), one);

        mailbox.take_matching(&Selector::ANY).unwrap();
        assert_eq!(mailbox.charged_byte_count(), 0);
        mailbox.push(message(1, &[0; 100])).unwrap();
    }
}
