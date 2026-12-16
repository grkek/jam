//! Typed, bounded intra-actor channels for strand-to-strand messaging.
//!
//! Unlike [`crate::mailbox::Mailbox`], which carries byte payloads so it can cross actor and
//! network boundaries, a channel passes Rust values directly between strands in the same
//! actor without serialization or extra heap allocations per message.

use alloc::{collections::VecDeque, rc::Rc};
use core::{
    cell::RefCell,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use crate::{address::StrandAddress, executor::StrandContext};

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

    /// Whether the receiving half is still alive.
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
        let mut state = self.state.borrow_mut();
        state.receiver_alive = false;
        state.waiter = None;
        state.queue.clear();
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

    use crate::executor::{Executor, ExecutorConfig, Slice, StrandOptions};

    #[derive(Debug, PartialEq, Eq)]
    struct Item {
        id: u32,
        weight: u64,
    }

    #[test]
    fn typed_channel_delivers_values_and_closes_when_sender_drops() {
        let mut executor = Executor::new(ExecutorConfig::default());
        let received = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&received);

        executor
            .spawn(StrandOptions::default(), move |context| async move {
                let (sender, mut receiver) = context.channel::<Item>(2);
                let _ = sender;
                // Wait for a peer spawned below by keeping channel on this strand first:
                drop(receiver.try_recv());
                Ok(())
            })
            .unwrap();

        let _ = executor.run(0, usize::MAX);

        // Now test cross-strand delivery via a shared setup.
        let (tx_slot, rx_slot) = (Rc::new(RefCell::new(None)), Rc::new(RefCell::new(None)));
        let tx_out = Rc::clone(&tx_slot);
        let rx_out = Rc::clone(&rx_slot);

        executor
            .spawn(StrandOptions::default(), move |context| async move {
                let (sender, receiver) = context.channel::<Item>(2);
                *tx_out.borrow_mut() = Some(sender);
                *rx_out.borrow_mut() = Some(receiver);
                Ok(())
            })
            .unwrap();

        let _ = executor.run(0, usize::MAX);

        let mut receiver = rx_slot.borrow_mut().take().unwrap();
        let sender = tx_slot.borrow_mut().take().unwrap();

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

        loop {
            if !matches!(executor.run(0, usize::MAX), Slice::Busy) {
                break;
            }
        }

        assert_eq!(
            *received.borrow(),
            vec![Item { id: 1, weight: 10 }, Item { id: 2, weight: 20 }]
        );
        assert_eq!(executor.live_count(), 0);
    }
}
