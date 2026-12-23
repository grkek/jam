//! Typed, bounded intra-actor channels for strand-to-strand messaging.
//!
//! Unlike [`crate::strand::mailbox::Mailbox`], which carries byte payloads so it can cross actor and
//! network boundaries, a channel passes Rust values directly between strands in the same
//! actor without serialization or extra heap allocations per message.

use alloc::{collections::VecDeque, rc::Rc};
use core::{
    cell::RefCell,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use crate::strand::{address::StrandAddress, executor::StrandContext};

/// Why a typed send did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelSendError<T> {
    /// The channel already holds `capacity` values.
    Full(T),
    /// The receiving half has been dropped.
    Closed(T),
}

struct ChannelState<T> {
    queue: VecDeque<T>,
    capacity: usize,
    waiter: Option<StrandAddress>,
    sender_count: usize,
    receiver_alive: bool,
}

/// Sending half of a typed intra-actor channel.
pub struct Sender<T> {
    state: Rc<RefCell<ChannelState<T>>>,
    context: StrandContext,
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        {
            let mut state = self.state.borrow_mut();
            state.sender_count = state.sender_count.saturating_add(1);
        }
        Self {
            state: Rc::clone(&self.state),
            context: self.context.clone(),
        }
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        let waiter = {
            let mut state = self.state.borrow_mut();
            state.sender_count = state.sender_count.saturating_sub(1);
            if state.sender_count == 0 {
                state.waiter.take()
            } else {
                None
            }
        };
        if let Some(address) = waiter {
            self.context.wake(address);
        }
    }
}

impl<T> Sender<T> {
    /// Queues `value` for the receiver and wakes it if it is waiting.
    ///
    /// # Errors
    /// Returns [`ChannelSendError::Full`] when the channel is at capacity or
    /// [`ChannelSendError::Closed`] when the receiver has been dropped.
    pub fn send(&self, value: T) -> Result<(), ChannelSendError<T>> {
        let waiter = {
            let mut state = self.state.borrow_mut();
            if !state.receiver_alive {
                return Err(ChannelSendError::Closed(value));
            }
            if state.queue.len() >= state.capacity {
                return Err(ChannelSendError::Full(value));
            }
            state.queue.push_back(value);
            state.waiter.take()
        };
        if let Some(address) = waiter {
            self.context.wake(address);
        }
        Ok(())
    }

    /// Whether the receiving half has been dropped.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        !self.state.borrow().receiver_alive
    }
}

/// Receiving half of a typed intra-actor channel.
pub struct Receiver<T> {
    state: Rc<RefCell<ChannelState<T>>>,
}

impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        let queued = {
            let mut state = self.state.borrow_mut();
            state.receiver_alive = false;
            state.waiter = None;
            core::mem::take(&mut state.queue)
        };
        // Dropped only after the borrow ends: a value's destructor may use this channel.
        drop(queued);
    }
}

impl<T> Receiver<T> {
    /// Waits on `context` for the next value, or returns `None` once all senders have been
    /// dropped and the queue is empty.
    #[must_use]
    pub fn recv<'a>(&'a mut self, context: &'a StrandContext) -> Recv<'a, T> {
        Recv {
            receiver: self,
            context,
        }
    }

    /// Takes the next queued value without waiting.
    #[must_use]
    pub fn try_recv(&mut self) -> Option<T> {
        self.state.borrow_mut().queue.pop_front()
    }
}

/// Future returned by [`Receiver::recv`].
pub struct Recv<'a, T> {
    receiver: &'a mut Receiver<T>,
    context: &'a StrandContext,
}

impl<T> Future for Recv<'_, T> {
    type Output = Option<T>;

    fn poll(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<Option<T>> {
        let mut state = self.receiver.state.borrow_mut();
        if let Some(value) = state.queue.pop_front() {
            return Poll::Ready(Some(value));
        }
        if state.sender_count == 0 {
            return Poll::Ready(None);
        }
        state.waiter = Some(self.context.address());
        drop(state);
        self.context.park_waiting();
        Poll::Pending
    }
}

/// Creates a bounded typed channel bound to `context`'s executor.
///
/// A `capacity` of zero is treated as one.
#[must_use]
pub fn bounded<T>(context: &StrandContext, capacity: usize) -> (Sender<T>, Receiver<T>) {
    let capacity = capacity.max(1);
    let state = Rc::new(RefCell::new(ChannelState {
        queue: VecDeque::new(),
        capacity,
        waiter: None,
        sender_count: 1,
        receiver_alive: true,
    }));
    let sender = Sender {
        state: Rc::clone(&state),
        context: context.clone(),
    };
    let receiver = Receiver { state };
    (sender, receiver)
}

#[cfg(test)]
mod tests {
    use alloc::{rc::Rc, vec, vec::Vec};
    use core::cell::RefCell;

    use super::Sender;
    use crate::strand::executor::{Executor, ExecutorConfiguration, Slice, StrandOptions};

    #[derive(Debug, PartialEq, Eq)]
    struct Item {
        id: u32,
        weight: u64,
    }

    /// A queued value that owns a sender to the channel it is queued on.
    struct HoldsSender {
        _sender: Sender<HoldsSender>,
    }

    #[test]
    fn typed_channel_delivers_values_and_closes_when_sender_drops() {
        let mut executor = Executor::new(ExecutorConfiguration::default());
        let delivered = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&delivered);

        // Create the channel on one strand and hand its halves to two others.
        let slot = Rc::new(RefCell::new(None));
        let slot_out = Rc::clone(&slot);
        executor
            .spawn(StrandOptions::default(), move |context| async move {
                *slot_out.borrow_mut() = Some(context.channel::<Item>(2));
                Ok(())
            })
            .unwrap();
        let _ = executor.run(0, usize::MAX);
        let (sender, mut receiver) = slot.borrow_mut().take().unwrap();

        executor
            .spawn(StrandOptions::default(), move |context| async move {
                while let Some(item) = receiver.recv(&context).await {
                    sink.borrow_mut().push(item);
                }
                Ok(())
            })
            .unwrap();

        executor
            .spawn(StrandOptions::default(), move |_context| async move {
                sender.send(Item { id: 1, weight: 10 }).unwrap();
                sender.send(Item { id: 2, weight: 20 }).unwrap();
                Ok(())
            })
            .unwrap();

        while matches!(executor.run(0, usize::MAX), Slice::Busy) {}

        assert_eq!(
            *delivered.borrow(),
            vec![Item { id: 1, weight: 10 }, Item { id: 2, weight: 20 }]
        );
        assert_eq!(executor.live_count(), 0);
    }

    #[test]
    fn dropping_receiver_releases_queued_values_that_hold_a_sender() {
        let mut executor = Executor::new(ExecutorConfiguration::default());
        executor
            .spawn(StrandOptions::default(), |context| async move {
                let (sender, receiver) = context.channel::<HoldsSender>(1);
                let value = HoldsSender {
                    _sender: sender.clone(),
                };
                assert!(sender.send(value).is_ok());
                drop(receiver);
                assert!(sender.is_closed());
                Ok(())
            })
            .unwrap();
        let _ = executor.run(0, usize::MAX);
        assert_eq!(executor.live_count(), 0);
    }
}
