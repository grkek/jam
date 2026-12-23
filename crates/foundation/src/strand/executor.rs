//! A cooperative, single-threaded scheduler for the strands of one actor.
//!
//! The executor owns every strand's future and polls one at a time, so no locking or
//! atomics are needed. It never installs a real waker. Instead the futures it hands out
//! ([`Receive`], [`ReceiveTimeout`], [`Sleep`], [`YieldNow`]) record in shared state what
//! the strand is waiting for, and the executor wakes the strand itself when a matching
//! message arrives or a deadline passes. That keeps the whole thing safe code.
//!
//! Time is whatever the caller says it is. [`Executor::run`] takes the current monotonic
//! time and a poll budget, and answers with a [`Slice`] that says whether to call again
//! at once or wait until the next deadline.

use alloc::{
    boxed::Box,
    collections::{BinaryHeap, VecDeque},
    rc::Rc,
    vec::Vec,
};
use core::{
    cell::RefCell,
    cmp::Reverse,
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use crate::{address::LocalAddress, tag::Tag};

use crate::strand::{
    address::{Envelope, StrandAddress},
    channel::{self, Receiver, Sender},
    mailbox::{Mailbox, MailboxBudget, Message, OverflowPolicy, Payload, Selector},
};

/// What a strand returns when it ends on its own.
pub type Exit = Result<(), Failure>;

/// A strand's future, boxed so one executor can hold strands of every shape.
pub type BoxedStrand = Pin<Box<dyn Future<Output = Exit>>>;

/// Why a strand chose to fail. The meaning of `code` is between the strand and its steward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// An application-defined reason.
    pub code: u64,
}

/// Why a strand ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrandCause {
    /// The strand returned `Ok`.
    Completed,
    /// The strand returned a [`Failure`].
    Failed(Failure),
    /// The host or a steward terminated it.
    Terminated,
    /// Its mailbox overflowed under [`OverflowPolicy::EndStrand`].
    MailboxOverflow,
}

impl StrandCause {
    /// Whether a steward should treat this ending as a failure.
    #[must_use]
    pub const fn is_abnormal(self) -> bool {
        !matches!(self, Self::Completed)
    }
}

/// Delivered to the host when a strand ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrandFarewell {
    /// The strand that ended. Its address is stale from now on.
    pub strand: StrandAddress,
    /// Why it ended.
    pub cause: StrandCause,
}

/// Why a message was not delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The address names no live strand: it ended, or its slot was reused.
    NoSuchStrand,
    /// The receiving mailbox had no room for the message.
    Overflow,
    /// The outbox for other actors is full.
    OutboxFull,
}

/// Why a strand could not be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnError {
    /// The executor already runs as many strands as it allows.
    LimitReached,
}

/// Limits for one executor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutorConfiguration {
    /// Most strands alive at once.
    pub strand_limit: usize,
    /// Most messages for other actors waiting to be sent.
    pub outbox_limit: usize,
}

impl Default for ExecutorConfiguration {
    fn default() -> Self {
        Self {
            strand_limit: 65_536,
            outbox_limit: 256,
        }
    }
}

/// What a strand is created with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StrandOptions {
    /// How much the strand's mailbox may hold.
    pub mailbox: MailboxBudget,
    /// What happens when it is full.
    pub overflow: OverflowPolicy,
}

/// A message a strand wants delivered to another actor. The host sends it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outbound {
    /// The actor to deliver to.
    pub actor: LocalAddress,
    /// The strand inside that actor, if the message is for one.
    pub destination: Option<StrandAddress>,
    /// The strand that sent it.
    pub sender: StrandAddress,
    /// What kind of message it is.
    pub tag: Tag,
    /// The application bytes, without an envelope.
    pub payload: Payload,
}

/// What [`Executor::run`] and [`Executor::status`] report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slice {
    /// Strands are ready to run; call [`Executor::run`] again at once.
    Busy,
    /// Nothing can run until a message arrives or `next_deadline` passes.
    Idle {
        /// Earliest time a sleeping strand wants to wake, if any. It may be early, never late.
        next_deadline: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Free,
    Ready,
    Running,
    Waiting,
}

struct Cell {
    generation: u32,
    state: State,
    /// Changes every time the strand starts waiting, so old timers can be recognised.
    epoch: u64,
    /// Set while the strand waits for a message.
    selector: Option<Selector>,
    mailbox: Mailbox,
    overflow: OverflowPolicy,
}

impl Cell {
    const fn vacant() -> Self {
        Self {
            generation: 1,
            state: State::Free,
            epoch: 0,
            selector: None,
            mailbox: Mailbox::new(MailboxBudget {
                message_count: 0,
                byte_count: 0,
            }),
            overflow: OverflowPolicy::EndStrand,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Timer {
    deadline: u64,
    address: StrandAddress,
    epoch: u64,
}

/// Everything strands and the executor both touch. Never borrowed across a poll.
struct Shared {
    cells: Vec<Cell>,
    free: Vec<u32>,
    ready: VecDeque<StrandAddress>,
    timers: BinaryHeap<Reverse<Timer>>,
    outbox: VecDeque<Outbound>,
    farewells: VecDeque<StrandFarewell>,
    /// Strands whose mailbox overflowed and that must end once nothing is borrowed.
    overflowed: VecDeque<StrandAddress>,
    now: u64,
    live: usize,
    config: ExecutorConfiguration,
}

impl Shared {
    fn cell_mut(&mut self, address: StrandAddress) -> Option<&mut Cell> {
        let cell = self.cells.get_mut(usize::try_from(address.index()).ok()?)?;
        (cell.generation == address.generation() && cell.state != State::Free).then_some(cell)
    }

    fn allocate(&mut self, options: StrandOptions) -> Result<StrandAddress, SpawnError> {
        if self.live >= self.config.strand_limit {
            return Err(SpawnError::LimitReached);
        }
        let index = if let Some(index) = self.free.pop() {
            index
        } else {
            let index = u32::try_from(self.cells.len()).map_err(|_| SpawnError::LimitReached)?;
            self.cells.push(Cell::vacant());
            index
        };
        let slot = usize::try_from(index).map_err(|_| SpawnError::LimitReached)?;
        let cell = self.cells.get_mut(slot).ok_or(SpawnError::LimitReached)?;
        cell.state = State::Ready;
        cell.selector = None;
        cell.mailbox = Mailbox::new(options.mailbox);
        cell.overflow = options.overflow;
        let address = StrandAddress::new(index, cell.generation);
        self.live = self.live.saturating_add(1);
        self.ready.push_back(address);
        Ok(address)
    }

    /// Moves a waiting strand to the back of the ready queue.
    fn make_ready(&mut self, address: StrandAddress) {
        let wake = self.cell_mut(address).is_some_and(|cell| {
            if cell.state == State::Waiting {
                cell.state = State::Ready;
                cell.selector = None;
                true
            } else {
                false
            }
        });
        if wake {
            self.ready.push_back(address);
        }
    }

    /// Puts the running strand at the back of the ready queue.
    fn requeue(&mut self, address: StrandAddress) {
        let queued = self.cell_mut(address).is_some_and(|cell| {
            cell.state = State::Ready;
            true
        });
        if queued {
            self.ready.push_back(address);
        }
    }

    /// Records that the running strand waits for a message, a deadline, or both.
    fn begin_wait(
        &mut self,
        address: StrandAddress,
        selector: Option<Selector>,
        deadline: Option<u64>,
    ) {
        let Some(cell) = self.cell_mut(address) else {
            return;
        };
        cell.state = State::Waiting;
        cell.epoch = cell.epoch.wrapping_add(1);
        cell.selector = selector;
        let epoch = cell.epoch;
        if let Some(deadline) = deadline {
            self.timers.push(Reverse(Timer {
                deadline,
                address,
                epoch,
            }));
            if self.timers.len() > self.live.saturating_mul(2).saturating_add(32) {
                self.prune_stale_timers();
            }
        }
    }

    fn is_timer_current(&self, timer: Timer) -> bool {
        let Some(slot) = usize::try_from(timer.address.index()).ok() else {
            return false;
        };
        self.cells.get(slot).is_some_and(|cell| {
            cell.generation == timer.address.generation()
                && cell.state == State::Waiting
                && cell.epoch == timer.epoch
        })
    }

    fn prune_stale_timers(&mut self) {
        let existing = core::mem::take(&mut self.timers);
        let retained: Vec<Reverse<Timer>> = existing
            .into_vec()
            .into_iter()
            .filter(|Reverse(timer)| self.is_timer_current(*timer))
            .collect();
        self.timers = BinaryHeap::from(retained);
    }

    fn next_deadline(&mut self) -> Option<u64> {
        while let Some(Reverse(timer)) = self.timers.peek().copied() {
            if self.is_timer_current(timer) {
                return Some(timer.deadline);
            }
            let _ = self.timers.pop();
        }
        None
    }

    fn deliver(&mut self, to: StrandAddress, message: Message) -> Result<(), SendError> {
        let Some(cell) = self.cell_mut(to) else {
            return Err(SendError::NoSuchStrand);
        };
        let wakes = cell.state == State::Waiting
            && cell
                .selector
                .is_some_and(|selector| selector.matches(&message));
        let overflow = cell.overflow;
        if cell.mailbox.push(message).is_err() {
            if overflow == OverflowPolicy::EndStrand {
                self.overflowed.push_back(to);
            }
            return Err(SendError::Overflow);
        }
        if wakes {
            self.make_ready(to);
        }
        Ok(())
    }

    fn fire_timers(&mut self) {
        while let Some(deadline) = self.timers.peek().map(|Reverse(timer)| timer.deadline) {
            if deadline > self.now {
                break;
            }
            let Some(Reverse(timer)) = self.timers.pop() else {
                break;
            };
            if self.is_timer_current(timer) {
                self.make_ready(timer.address);
            }
        }
    }

    fn pop_ready(&mut self) -> Option<StrandAddress> {
        while let Some(address) = self.ready.pop_front() {
            let runnable = self.cell_mut(address).is_some_and(|cell| {
                if cell.state == State::Ready {
                    cell.state = State::Running;
                    true
                } else {
                    false
                }
            });
            if runnable {
                return Some(address);
            }
        }
        None
    }

    /// Frees the slot and records the farewell. The future must already be dropped.
    fn finish(&mut self, address: StrandAddress, cause: StrandCause) {
        let Some(cell) = self.cell_mut(address) else {
            return;
        };
        cell.state = State::Free;
        cell.epoch = cell.epoch.wrapping_add(1);
        cell.selector = None;
        cell.mailbox = Mailbox::new(MailboxBudget {
            message_count: 0,
            byte_count: 0,
        });
        let next = cell.generation.wrapping_add(1);
        cell.generation = if next == 0 { 1 } else { next };
        self.free.push(address.index());
        self.live = self.live.saturating_sub(1);
        self.farewells.push_back(StrandFarewell {
            strand: address,
            cause,
        });
    }
}

/// Runs the strands of one actor.
pub struct Executor {
    shared: Rc<RefCell<Shared>>,
    /// Each strand's future, indexed like `Shared::cells`. Taken out while it is polled.
    strands: Vec<Option<BoxedStrand>>,
}

impl Executor {
    /// An executor with no strands.
    #[must_use]
    pub fn new(config: ExecutorConfiguration) -> Self {
        Self {
            shared: Rc::new(RefCell::new(Shared {
                cells: Vec::new(),
                free: Vec::new(),
                ready: VecDeque::new(),
                timers: BinaryHeap::new(),
                outbox: VecDeque::new(),
                farewells: VecDeque::new(),
                overflowed: VecDeque::new(),
                now: 0,
                live: 0,
                config,
            })),
            strands: Vec::new(),
        }
    }

    /// Creates a strand from `body`, which receives the strand's [`StrandContext`].
    ///
    /// The strand first runs on the next call to [`Self::run`].
    ///
    /// # Errors
    /// Returns [`SpawnError::LimitReached`] when the executor is full.
    pub fn spawn<F, Fut>(
        &mut self,
        options: StrandOptions,
        body: F,
    ) -> Result<StrandAddress, SpawnError>
    where
        F: FnOnce(StrandContext) -> Fut,
        Fut: Future<Output = Exit> + 'static,
    {
        self.spawn_boxed(options, |context| Box::pin(body(context)))
    }

    /// Like [`Self::spawn`] for a body that already returns a [`BoxedStrand`].
    ///
    /// # Errors
    /// Returns [`SpawnError::LimitReached`] when the executor is full.
    pub fn spawn_boxed<F>(
        &mut self,
        options: StrandOptions,
        body: F,
    ) -> Result<StrandAddress, SpawnError>
    where
        F: FnOnce(StrandContext) -> BoxedStrand,
    {
        let address = self.shared.borrow_mut().allocate(options)?;
        let context = StrandContext {
            shared: Rc::clone(&self.shared),
            me: address,
        };
        let future = body(context);
        let slot = usize::try_from(address.index()).map_err(|_| SpawnError::LimitReached)?;
        if self.strands.len() <= slot {
            self.strands.resize_with(slot.saturating_add(1), || None);
        }
        if let Some(entry) = self.strands.get_mut(slot) {
            *entry = Some(future);
        }
        Ok(address)
    }

    /// Delivers a message that arrived from another actor.
    ///
    /// # Errors
    /// Returns [`SendError::NoSuchStrand`] for a stale address and [`SendError::Overflow`]
    /// when the strand's mailbox is full.
    pub fn deliver(
        &mut self,
        envelope: Envelope,
        tag: Tag,
        payload: &[u8],
    ) -> Result<(), SendError> {
        let message = Message::new(envelope.sender, tag, payload);
        let result = self
            .shared
            .borrow_mut()
            .deliver(envelope.destination, message);
        self.reap();
        result
    }

    /// Ends a strand on behalf of its steward or the host. Returns whether it was alive.
    pub fn terminate(&mut self, address: StrandAddress) -> bool {
        self.kill(address, StrandCause::Terminated)
    }

    /// Whether `address` names a live strand.
    #[must_use]
    pub fn is_alive(&self, address: StrandAddress) -> bool {
        self.shared.borrow_mut().cell_mut(address).is_some()
    }

    /// How many strands are alive.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.shared.borrow().live
    }

    /// The next strand ending nobody has looked at yet.
    pub fn next_farewell(&mut self) -> Option<StrandFarewell> {
        self.shared.borrow_mut().farewells.pop_front()
    }

    /// The next message for another actor, in the order strands sent them.
    pub fn next_outbound(&mut self) -> Option<Outbound> {
        self.shared.borrow_mut().outbox.pop_front()
    }

    /// Whether to run again at once or wait.
    #[must_use]
    pub fn status(&self) -> Slice {
        let mut shared = self.shared.borrow_mut();
        if shared.ready.is_empty() {
            Slice::Idle {
                next_deadline: shared.next_deadline(),
            }
        } else {
            Slice::Busy
        }
    }

    /// Wakes whatever is due at `now`, then polls at most `budget` strands once each.
    ///
    /// `now` should never go backwards; if it does, the executor keeps its latest time.
    pub fn run(&mut self, now: u64, budget: usize) -> Slice {
        {
            let mut shared = self.shared.borrow_mut();
            shared.now = shared.now.max(now);
            shared.fire_timers();
        }
        let mut polled = 0_usize;
        while polled < budget {
            let next = self.shared.borrow_mut().pop_ready();
            let Some(address) = next else {
                break;
            };
            self.poll_one(address);
            self.reap();
            polled = polled.saturating_add(1);
        }
        self.status()
    }

    fn poll_one(&mut self, address: StrandAddress) {
        let Some(slot) = usize::try_from(address.index()).ok() else {
            return;
        };
        let Some(mut future) = self.strands.get_mut(slot).and_then(Option::take) else {
            return;
        };
        let mut context = Context::from_waker(Waker::noop());
        // No borrow of `shared` is held here: the strand calls back into it while it runs.
        match future.as_mut().poll(&mut context) {
            Poll::Ready(exit) => {
                drop(future);
                let cause = match exit {
                    Ok(()) => StrandCause::Completed,
                    Err(failure) => StrandCause::Failed(failure),
                };
                self.shared.borrow_mut().finish(address, cause);
            }
            Poll::Pending => {
                if let Some(entry) = self.strands.get_mut(slot) {
                    *entry = Some(future);
                }
                // A strand that is pending but registered nothing awaited a foreign future.
                // Nothing will ever wake it, so park it instead of leaving it marked running.
                let mut shared = self.shared.borrow_mut();
                if let Some(cell) = shared.cell_mut(address) {
                    if cell.state == State::Running {
                        cell.state = State::Waiting;
                    }
                }
            }
        }
    }

    /// Ends every strand whose mailbox overflowed under [`OverflowPolicy::EndStrand`].
    fn reap(&mut self) {
        let overflowed = {
            let mut shared = self.shared.borrow_mut();
            if shared.overflowed.is_empty() {
                return;
            }
            core::mem::take(&mut shared.overflowed)
        };
        for address in overflowed {
            self.kill(address, StrandCause::MailboxOverflow);
        }
    }

    fn kill(&mut self, address: StrandAddress, cause: StrandCause) -> bool {
        let alive = self.shared.borrow_mut().cell_mut(address).is_some();
        if !alive {
            return false;
        }
        // Drop the future first and outside any borrow: its destructors may use the context.
        let future = usize::try_from(address.index())
            .ok()
            .and_then(|slot| self.strands.get_mut(slot))
            .and_then(Option::take);
        drop(future);
        self.shared.borrow_mut().finish(address, cause);
        true
    }
}

/// A strand's handle on its executor. Cheap to clone.
#[derive(Clone)]
pub struct StrandContext {
    shared: Rc<RefCell<Shared>>,
    me: StrandAddress,
}

impl StrandContext {
    /// This strand's own address.
    #[must_use]
    pub const fn address(&self) -> StrandAddress {
        self.me
    }

    /// The time the executor was last run with.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.shared.borrow().now
    }

    /// Sends a copy of `payload` to another strand in this actor.
    ///
    /// # Errors
    /// Returns [`SendError::NoSuchStrand`] for a stale address and [`SendError::Overflow`]
    /// when the receiver's mailbox is full.
    pub fn send(&self, to: StrandAddress, tag: Tag, payload: &[u8]) -> Result<(), SendError> {
        let message = Message::new(self.me, tag, payload);
        self.shared.borrow_mut().deliver(to, message)
    }

    /// Queues a message for another actor. The host sends it after the slice.
    ///
    /// # Errors
    /// Returns [`SendError::OutboxFull`] when too many messages are already waiting.
    pub fn send_to_actor(
        &self,
        actor: LocalAddress,
        destination: Option<StrandAddress>,
        tag: Tag,
        payload: &[u8],
    ) -> Result<(), SendError> {
        let mut shared = self.shared.borrow_mut();
        if shared.outbox.len() >= shared.config.outbox_limit {
            return Err(SendError::OutboxFull);
        }
        shared.outbox.push_back(Outbound {
            actor,
            destination,
            sender: self.me,
            tag,
            payload: Payload::from(payload),
        });
        Ok(())
    }

    /// Waits for the oldest message `selector` matches.
    #[must_use]
    pub fn receive(&self, selector: Selector) -> Receive {
        Receive {
            shared: Rc::clone(&self.shared),
            me: self.me,
            selector,
        }
    }

    /// Like [`Self::receive`], but gives up after `ticks` and yields `None`.
    #[must_use]
    pub fn receive_timeout(&self, selector: Selector, ticks: u64) -> ReceiveTimeout {
        ReceiveTimeout {
            shared: Rc::clone(&self.shared),
            me: self.me,
            selector,
            ticks,
            deadline: None,
        }
    }

    /// Waits for `ticks` of the executor's clock.
    #[must_use]
    pub fn sleep(&self, ticks: u64) -> Sleep {
        Sleep {
            shared: Rc::clone(&self.shared),
            me: self.me,
            ticks,
            deadline: None,
        }
    }

    /// Lets every other ready strand run once before this one continues.
    #[must_use]
    pub fn yield_now(&self) -> YieldNow {
        YieldNow {
            shared: Rc::clone(&self.shared),
            me: self.me,
            yielded: false,
        }
    }

    /// Creates a bounded typed channel for zero-serialization messaging between strands in
    /// this actor.
    #[must_use]
    pub fn channel<T>(&self, capacity: usize) -> (Sender<T>, Receiver<T>) {
        channel::bounded(self, capacity)
    }

    pub(crate) fn wake(&self, address: StrandAddress) {
        self.shared.borrow_mut().make_ready(address);
    }

    pub(crate) fn park_waiting(&self) {
        self.shared.borrow_mut().begin_wait(self.me, None, None);
    }
}

/// Takes a matching message, or registers the wait and reports that none has arrived.
fn poll_receive(
    shared: &Rc<RefCell<Shared>>,
    me: StrandAddress,
    selector: &Selector,
    deadline: Option<u64>,
) -> Poll<Option<Message>> {
    let mut shared = shared.borrow_mut();
    let now = shared.now;
    let Some(cell) = shared.cell_mut(me) else {
        return Poll::Pending;
    };
    if let Some(message) = cell.mailbox.take_matching(selector) {
        return Poll::Ready(Some(message));
    }
    if deadline.is_some_and(|deadline| now >= deadline) {
        return Poll::Ready(None);
    }
    shared.begin_wait(me, Some(*selector), deadline);
    Poll::Pending
}

/// Waits for a message. Created by [`StrandContext::receive`].
pub struct Receive {
    shared: Rc<RefCell<Shared>>,
    me: StrandAddress,
    selector: Selector,
}

impl Future for Receive {
    type Output = Message;

    fn poll(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<Message> {
        match poll_receive(&self.shared, self.me, &self.selector, None) {
            Poll::Ready(Some(message)) => Poll::Ready(message),
            Poll::Ready(None) | Poll::Pending => Poll::Pending,
        }
    }
}

/// Waits for a message, but not forever. Created by [`StrandContext::receive_timeout`].
pub struct ReceiveTimeout {
    shared: Rc<RefCell<Shared>>,
    me: StrandAddress,
    selector: Selector,
    ticks: u64,
    deadline: Option<u64>,
}

impl Future for ReceiveTimeout {
    type Output = Option<Message>;

    fn poll(mut self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<Option<Message>> {
        let now = self.shared.borrow().now;
        let ticks = self.ticks;
        let deadline = *self
            .deadline
            .get_or_insert_with(|| now.saturating_add(ticks));
        poll_receive(&self.shared, self.me, &self.selector, Some(deadline))
    }
}

/// Waits for the clock. Created by [`StrandContext::sleep`].
pub struct Sleep {
    shared: Rc<RefCell<Shared>>,
    me: StrandAddress,
    ticks: u64,
    deadline: Option<u64>,
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<()> {
        let now = self.shared.borrow().now;
        let ticks = self.ticks;
        let deadline = *self
            .deadline
            .get_or_insert_with(|| now.saturating_add(ticks));
        if now >= deadline {
            return Poll::Ready(());
        }
        self.shared
            .borrow_mut()
            .begin_wait(self.me, None, Some(deadline));
        Poll::Pending
    }
}

/// Yields once. Created by [`StrandContext::yield_now`].
pub struct YieldNow {
    shared: Rc<RefCell<Shared>>,
    me: StrandAddress,
    yielded: bool,
}

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            return Poll::Ready(());
        }
        self.yielded = true;
        self.shared.borrow_mut().requeue(self.me);
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use alloc::{rc::Rc, string::String, vec};
    use core::cell::RefCell;

    use super::*;

    type Log = Rc<RefCell<Vec<String>>>;

    fn log() -> Log {
        Rc::new(RefCell::new(Vec::new()))
    }

    fn record(log: &Log, line: &str) {
        log.borrow_mut().push(String::from(line));
    }

    fn lines(log: &Log) -> Vec<String> {
        log.borrow().clone()
    }

    fn tag(operation: u16) -> Tag {
        Tag::new(1, operation)
    }

    fn executor() -> Executor {
        Executor::new(ExecutorConfiguration::default())
    }

    fn run_to_idle(executor: &mut Executor, now: u64) -> Slice {
        loop {
            let slice = executor.run(now, usize::MAX);
            if !matches!(slice, Slice::Busy) {
                return slice;
            }
        }
    }

    #[test]
    fn two_strands_exchange_messages() {
        let log = log();
        let mut executor = executor();

        let responder_log = Rc::clone(&log);
        let responder = executor
            .spawn(StrandOptions::default(), |context| async move {
                let ping = context.receive(Selector::tagged(tag(1))).await;
                record(&responder_log, "responder got ping");
                context.send(ping.sender, tag(2), b"pong").unwrap();
                Ok(())
            })
            .unwrap();

        let caller_log = Rc::clone(&log);
        executor
            .spawn(StrandOptions::default(), move |context| async move {
                context.send(responder, tag(1), b"ping").unwrap();
                let pong = context.receive(Selector::tagged(tag(2))).await;
                assert_eq!(&*pong.payload, b"pong");
                record(&caller_log, "caller got pong");
                Ok(())
            })
            .unwrap();

        assert_eq!(
            run_to_idle(&mut executor, 0),
            Slice::Idle {
                next_deadline: None
            }
        );
        assert_eq!(lines(&log), vec!["responder got ping", "caller got pong"]);
        assert_eq!(executor.live_count(), 0);
    }

    #[test]
    fn selective_receive_leaves_earlier_messages_queued() {
        let log = log();
        let mut executor = executor();

        let receiver_log = Rc::clone(&log);
        let receiver = executor
            .spawn(StrandOptions::default(), |context| async move {
                let second = context.receive(Selector::tagged(tag(2))).await;
                record(&receiver_log, "got two");
                assert_eq!(&*second.payload, b"b");
                let first = context.receive(Selector::tagged(tag(1))).await;
                record(&receiver_log, "got one");
                assert_eq!(&*first.payload, b"a");
                Ok(())
            })
            .unwrap();

        executor
            .spawn(StrandOptions::default(), move |context| async move {
                context.send(receiver, tag(1), b"a").unwrap();
                context.send(receiver, tag(2), b"b").unwrap();
                Ok(())
            })
            .unwrap();

        run_to_idle(&mut executor, 0);
        assert_eq!(lines(&log), vec!["got two", "got one"]);
    }

    #[test]
    fn yielding_strands_take_turns() {
        let log = log();
        let mut executor = executor();
        for name in ["a", "b"] {
            let strand_log = Rc::clone(&log);
            executor
                .spawn(StrandOptions::default(), move |context| async move {
                    for _ in 0..3 {
                        record(&strand_log, name);
                        context.yield_now().await;
                    }
                    Ok(())
                })
                .unwrap();
        }

        run_to_idle(&mut executor, 0);
        assert_eq!(lines(&log), vec!["a", "b", "a", "b", "a", "b"]);
    }

    #[test]
    fn budget_limits_how_many_strands_run_per_slice() {
        let mut executor = executor();
        for _ in 0..3 {
            executor
                .spawn(StrandOptions::default(), |_| async { Ok(()) })
                .unwrap();
        }

        assert_eq!(executor.run(0, 1), Slice::Busy);
        assert_eq!(executor.live_count(), 2);
        assert_eq!(executor.run(0, 1), Slice::Busy);
        assert_eq!(
            executor.run(0, 1),
            Slice::Idle {
                next_deadline: None
            }
        );
        assert_eq!(executor.live_count(), 0);
    }

    #[test]
    fn sleeping_strands_wake_only_when_the_clock_reaches_them() {
        let log = log();
        let mut executor = executor();
        let sleeper_log = Rc::clone(&log);
        executor
            .spawn(StrandOptions::default(), |context| async move {
                context.sleep(10).await;
                record(&sleeper_log, "awake");
                Ok(())
            })
            .unwrap();

        assert_eq!(
            run_to_idle(&mut executor, 0),
            Slice::Idle {
                next_deadline: Some(10)
            }
        );
        assert_eq!(
            run_to_idle(&mut executor, 9),
            Slice::Idle {
                next_deadline: Some(10)
            }
        );
        assert!(lines(&log).is_empty());

        run_to_idle(&mut executor, 10);
        assert_eq!(lines(&log), vec!["awake"]);
    }

    #[test]
    fn receive_timeout_gives_up_but_still_takes_a_message_that_arrived_first() {
        let log = log();
        let mut executor = executor();

        let lonely_log = Rc::clone(&log);
        executor
            .spawn(StrandOptions::default(), |context| async move {
                let nothing = context.receive_timeout(Selector::ANY, 5).await;
                record(
                    &lonely_log,
                    if nothing.is_none() {
                        "timed out"
                    } else {
                        "got"
                    },
                );
                Ok(())
            })
            .unwrap();

        let popular_log = Rc::clone(&log);
        let popular = executor
            .spawn(StrandOptions::default(), |context| async move {
                let something = context.receive_timeout(Selector::ANY, 5).await;
                record(
                    &popular_log,
                    if something.is_some() {
                        "popular got"
                    } else {
                        "popular timed out"
                    },
                );
                Ok(())
            })
            .unwrap();

        run_to_idle(&mut executor, 0);
        executor
            .deliver(
                Envelope {
                    destination: popular,
                    sender: StrandAddress::NONE,
                },
                tag(1),
                b"hi",
            )
            .unwrap();
        run_to_idle(&mut executor, 5);

        let mut seen = lines(&log);
        seen.sort();
        assert_eq!(seen, vec!["popular got", "timed out"]);
    }

    #[test]
    fn an_ended_strand_leaves_a_stale_address_even_when_its_slot_is_reused() {
        let mut executor = executor();
        let first = executor
            .spawn(StrandOptions::default(), |_| async { Ok(()) })
            .unwrap();
        run_to_idle(&mut executor, 0);
        assert!(!executor.is_alive(first));

        let second = executor
            .spawn(StrandOptions::default(), |context| async move {
                context.receive(Selector::ANY).await;
                Ok(())
            })
            .unwrap();
        assert_eq!(first.index(), second.index());
        assert_ne!(first.generation(), second.generation());

        run_to_idle(&mut executor, 0);
        let stale = Envelope {
            destination: first,
            sender: StrandAddress::NONE,
        };
        assert_eq!(
            executor.deliver(stale, tag(1), b"late"),
            Err(SendError::NoSuchStrand)
        );
        assert!(executor.is_alive(second));
    }

    #[test]
    fn failure_and_completion_are_reported_with_their_causes() {
        let mut executor = executor();
        let good = executor
            .spawn(StrandOptions::default(), |_| async { Ok(()) })
            .unwrap();
        let bad = executor
            .spawn(StrandOptions::default(), |_| async {
                Err(Failure { code: 7 })
            })
            .unwrap();

        run_to_idle(&mut executor, 0);
        assert_eq!(
            executor.next_farewell(),
            Some(StrandFarewell {
                strand: good,
                cause: StrandCause::Completed
            })
        );
        assert_eq!(
            executor.next_farewell(),
            Some(StrandFarewell {
                strand: bad,
                cause: StrandCause::Failed(Failure { code: 7 })
            })
        );
        assert_eq!(executor.next_farewell(), None);
    }

    #[test]
    fn terminate_ends_a_waiting_strand_and_reports_it() {
        let mut executor = executor();
        let waiting = executor
            .spawn(StrandOptions::default(), |context| async move {
                context.receive(Selector::ANY).await;
                Ok(())
            })
            .unwrap();
        run_to_idle(&mut executor, 0);

        assert!(executor.terminate(waiting));
        assert!(!executor.terminate(waiting));
        assert_eq!(
            executor.next_farewell(),
            Some(StrandFarewell {
                strand: waiting,
                cause: StrandCause::Terminated
            })
        );
    }

    fn tiny() -> StrandOptions {
        StrandOptions {
            mailbox: MailboxBudget {
                message_count: 2,
                byte_count: 1 << 20,
            },
            overflow: OverflowPolicy::EndStrand,
        }
    }

    #[test]
    fn overflow_ends_the_receiver_under_end_strand() {
        let mut executor = executor();
        let victim = executor
            .spawn(tiny(), |context| async move {
                context.receive(Selector::tagged(tag(99))).await;
                Ok(())
            })
            .unwrap();
        run_to_idle(&mut executor, 0);

        let envelope = Envelope {
            destination: victim,
            sender: StrandAddress::NONE,
        };
        assert_eq!(executor.deliver(envelope, tag(1), b""), Ok(()));
        assert_eq!(executor.deliver(envelope, tag(1), b""), Ok(()));
        assert_eq!(
            executor.deliver(envelope, tag(1), b""),
            Err(SendError::Overflow)
        );

        assert!(!executor.is_alive(victim));
        assert_eq!(
            executor.next_farewell(),
            Some(StrandFarewell {
                strand: victim,
                cause: StrandCause::MailboxOverflow
            })
        );
    }

    #[test]
    fn overflow_under_drop_newest_keeps_the_receiver() {
        let mut executor = executor();
        let options = StrandOptions {
            overflow: OverflowPolicy::DropNewest,
            ..tiny()
        };
        let survivor = executor
            .spawn(options, |context| async move {
                context.receive(Selector::tagged(tag(99))).await;
                Ok(())
            })
            .unwrap();
        run_to_idle(&mut executor, 0);

        let envelope = Envelope {
            destination: survivor,
            sender: StrandAddress::NONE,
        };
        executor.deliver(envelope, tag(1), b"").unwrap();
        executor.deliver(envelope, tag(1), b"").unwrap();
        assert_eq!(
            executor.deliver(envelope, tag(1), b""),
            Err(SendError::Overflow)
        );
        assert!(executor.is_alive(survivor));
        assert_eq!(executor.next_farewell(), None);
    }

    #[test]
    fn messages_for_other_actors_queue_in_the_outbox_up_to_its_limit() {
        let mut executor = Executor::new(ExecutorConfiguration {
            outbox_limit: 2,
            ..ExecutorConfiguration::default()
        });
        let results = Rc::new(RefCell::new(Vec::new()));
        let strand_results = Rc::clone(&results);
        executor
            .spawn(StrandOptions::default(), |context| async move {
                for sequence in 0..3_u8 {
                    let result =
                        context.send_to_actor(LocalAddress::new(9, 1), None, tag(1), &[sequence]);
                    strand_results.borrow_mut().push(result);
                }
                Ok(())
            })
            .unwrap();

        run_to_idle(&mut executor, 0);
        assert_eq!(
            *results.borrow(),
            vec![Ok(()), Ok(()), Err(SendError::OutboxFull)]
        );
        let first = executor.next_outbound().unwrap();
        assert_eq!(first.actor, LocalAddress::new(9, 1));
        assert_eq!(&*first.payload, &[0]);
        assert_eq!(executor.next_outbound().unwrap().payload.as_ref(), &[1]);
        assert!(executor.next_outbound().is_none());
    }

    #[test]
    fn the_strand_limit_is_enforced_and_released() {
        let mut executor = Executor::new(ExecutorConfiguration {
            strand_limit: 2,
            ..ExecutorConfiguration::default()
        });
        let park = |context: StrandContext| async move {
            context.receive(Selector::ANY).await;
            Ok(())
        };
        let first = executor.spawn(StrandOptions::default(), park).unwrap();
        executor.spawn(StrandOptions::default(), park).unwrap();
        assert_eq!(
            executor.spawn(StrandOptions::default(), park),
            Err(SpawnError::LimitReached)
        );

        run_to_idle(&mut executor, 0);
        executor.terminate(first);
        assert!(executor.spawn(StrandOptions::default(), park).is_ok());
    }

    #[test]
    fn external_delivery_wakes_a_waiting_strand() {
        let log = log();
        let mut executor = executor();
        let strand_log = Rc::clone(&log);
        let waiting = executor
            .spawn(StrandOptions::default(), |context| async move {
                let message = context.receive(Selector::ANY).await;
                record(
                    &strand_log,
                    if message.payload.as_ref() == b"hi" {
                        "hi"
                    } else {
                        "?"
                    },
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(
            run_to_idle(&mut executor, 0),
            Slice::Idle {
                next_deadline: None
            }
        );

        executor
            .deliver(
                Envelope {
                    destination: waiting,
                    sender: StrandAddress::NONE,
                },
                tag(1),
                b"hi",
            )
            .unwrap();
        assert_eq!(executor.status(), Slice::Busy);
        run_to_idle(&mut executor, 0);
        assert_eq!(lines(&log), vec!["hi"]);
    }

    #[test]
    fn early_wakeup_hides_stale_timer_deadline_and_prunes_heap() {
        let mut ex = executor();
        let receiver = ex
            .spawn(StrandOptions::default(), |context| async move {
                for _ in 0..80 {
                    let msg = context.receive_timeout(Selector::ANY, 1_000).await;
                    assert!(msg.is_some());
                }
                Ok(())
            })
            .unwrap();

        ex.spawn(StrandOptions::default(), move |context| async move {
            for _ in 0..80 {
                context.send(receiver, tag(1), b"ping").unwrap();
                context.yield_now().await;
            }
            Ok(())
        })
        .unwrap();

        assert_eq!(
            run_to_idle(&mut ex, 0),
            Slice::Idle {
                next_deadline: None
            }
        );
        assert!(ex.shared.borrow().timers.len() <= 34);
    }
}
