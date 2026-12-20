// Copyright 2026 Pinghub contributors
// SPDX-License-Identifier: Apache-2.0

//! A bounded pipe borrowed by the two halves of one try_join! exchange.
//! Exactly one producer and one consumer. Neither endpoint may be cloned.
//! Values live in the parent future, so no separate queue block or reference
//! count is needed. Hold the lock only for bookkeeping, never for user code,
//! polling a socket, waking a peer, dropping a message or awaiting a filter.

use super::{HttpTask, TASK_BUFFER_SIZE};
use std::future::{poll_fn, Future};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::task::{Poll, Waker};
use tokio::sync::mpsc::error::{SendError, TrySendError};
use tokio::task::coop::poll_proceed;

#[derive(Default)]
struct Queue {
    slots: [Option<HttpTask>; TASK_BUFFER_SIZE],
    head: usize,
    len: usize,
    reserved: usize,
    sender_done: bool,
    receiver_done: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Queue {
    // closed() also parks the sender here. A reader freeing space only
    // needs to wake a sender that could actually have blocked on capacity.
    fn releasing_capacity(&mut self) -> Option<Waker> {
        if self.full() {
            self.writer.take()
        } else {
            None
        }
    }

    fn pop(&mut self) -> Option<HttpTask> {
        if self.len == 0 {
            return None;
        }
        let task = self.slots[self.head].take();
        self.head = (self.head + 1) % TASK_BUFFER_SIZE;
        self.len -= 1;
        task
    }

    fn push(&mut self, task: HttpTask) -> Option<Waker> {
        let tail = (self.head + self.len) % TASK_BUFFER_SIZE;
        self.slots[tail] = Some(task);
        self.len += 1;
        self.reader.take()
    }

    fn full(&self) -> bool {
        self.len + self.reserved >= TASK_BUFFER_SIZE
    }
}

#[derive(Default)]
pub(super) struct Pipe<'a>(Mutex<Queue>, Option<&'a AtomicBool>);

/// Two halves of a single HTTP/1 task can deliver an item to one another
/// before returning to the executor. Only the two futures polled by the
/// same join can use this mode. External I/O, capacity and cancellation
/// continue to use the normal Tokio waker.
#[derive(Default)]
pub(super) struct Handoff {
    downstream: AtomicBool,
    upstream: AtomicBool,
    follow_up: AtomicBool,
}

impl Handoff {
    pub(super) fn pipes(&self) -> (Pipe<'_>, Pipe<'_>) {
        (
            Pipe(Mutex::default(), Some(&self.downstream)),
            Pipe(Mutex::default(), Some(&self.upstream)),
        )
    }

    // Both halves always run on an executor wake. During the extra local
    // turn only poll a half that has actually received a delivery. Do not
    // rearm the sender's socket, timer or spare permit for its own message.
    // A reply posted during that turn still sets the receiving half's flag.
    async fn side<T>(&self, delivery: &AtomicBool, half: impl Future<Output = T>) -> T {
        tokio::pin!(half);
        poll_fn(|cx| {
            if self.follow_up.load(Ordering::Relaxed) && !delivery.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            delivery.store(false, Ordering::Relaxed);
            half.as_mut().poll(cx)
        })
        .await
    }

    pub(super) async fn join<A, B, E>(
        &self,
        downstream: impl Future<Output = Result<A, E>>,
        upstream: impl Future<Output = Result<B, E>>,
    ) -> Result<(A, B), E> {
        let exchange = async {
            tokio::try_join!(
                self.side(&self.downstream, downstream),
                self.side(&self.upstream, upstream),
            )
        };
        tokio::pin!(exchange);
        poll_fn(|cx| {
            for follow_up in [false, true] {
                self.follow_up.store(follow_up, Ordering::Relaxed);
                if let Poll::Ready(value) = exchange.as_mut().poll(cx) {
                    return Poll::Ready(value);
                }
                if !self.downstream.load(Ordering::Relaxed)
                    && !self.upstream.load(Ordering::Relaxed)
                {
                    return Poll::Pending;
                }
            }
            // Still bounded to one extra turn, even for simultaneous sends.
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }
}

pub(super) struct Sender<'a> {
    pipe: &'a Pipe<'a>,
}
pub(super) struct Receiver<'a> {
    pipe: &'a Pipe<'a>,
}
pub(super) struct Permit<'a>(Option<&'a Pipe<'a>>);

impl Pipe<'_> {
    fn notify_reader(&self, waker: Option<Waker>) {
        if let Some(handoff) = self.1 {
            handoff.store(true, Ordering::Relaxed);
        } else {
            wake(waker);
        }
    }

    pub(super) fn split(&mut self) -> (Sender<'_>, Receiver<'_>) {
        (Sender { pipe: self }, Receiver { pipe: self })
    }
}

fn wake(waker: Option<Waker>) {
    if let Some(waker) = waker {
        waker.wake();
    }
}

fn register(slot: &mut Option<Waker>, waker: &Waker) {
    if slot.as_ref().is_none_or(|old| !old.will_wake(waker)) {
        *slot = Some(waker.clone());
    }
}

impl Sender<'_> {
    pub(super) fn is_closed(&self) -> bool {
        self.pipe.0.lock().unwrap().receiver_done
    }

    pub(super) async fn closed(&self) {
        poll_fn(|cx| {
            let mut q = self.pipe.0.lock().unwrap();
            if q.receiver_done {
                Poll::Ready(())
            } else {
                register(&mut q.writer, cx.waker());
                Poll::Pending
            }
        })
        .await
    }

    pub(super) fn try_reserve(&self) -> Result<Permit<'_>, TrySendError<()>> {
        let mut q = self.pipe.0.lock().unwrap();
        if q.receiver_done {
            return Err(TrySendError::Closed(()));
        }
        if q.full() {
            return Err(TrySendError::Full(()));
        }
        q.reserved += 1;
        Ok(Permit(Some(self.pipe)))
    }

    pub(super) async fn reserve(&self) -> Result<Permit<'_>, SendError<()>> {
        poll_fn(|cx| {
            let budget = std::task::ready!(poll_proceed(cx));
            let mut q = self.pipe.0.lock().unwrap();
            if q.receiver_done {
                return Poll::Ready(Err(SendError(())));
            }
            if q.full() {
                register(&mut q.writer, cx.waker());
                return Poll::Pending;
            }
            q.reserved += 1;
            budget.made_progress();
            Poll::Ready(Ok(Permit(Some(self.pipe))))
        })
        .await
    }

    pub(super) async fn send(&self, task: HttpTask) -> Result<(), SendError<()>> {
        // A task already in hand needs no separate capacity reservation.
        let mut task = Some(task);
        poll_fn(|cx| {
            let budget = std::task::ready!(poll_proceed(cx));
            let mut q = self.pipe.0.lock().unwrap();
            if q.receiver_done {
                return Poll::Ready(Err(SendError(())));
            }
            if q.full() {
                register(&mut q.writer, cx.waker());
                return Poll::Pending;
            }
            let reader = q.push(task.take().expect("polled after send"));
            drop(q);
            budget.made_progress();
            self.pipe.notify_reader(reader);
            Poll::Ready(Ok(()))
        })
        .await
    }
}

impl Permit<'_> {
    pub(super) fn send(mut self, task: HttpTask) {
        let pipe = self.0.take().unwrap();
        let mut q = pipe.0.lock().unwrap();
        q.reserved -= 1;
        if q.receiver_done {
            return;
        }
        let reader = q.push(task);
        drop(q);
        pipe.notify_reader(reader);
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Some(pipe) = self.0.take() {
            let mut q = pipe.0.lock().unwrap();
            let writer = q.releasing_capacity();
            q.reserved -= 1;
            drop(q);
            wake(writer);
        }
    }
}

// Most WebSocket reads deliver one payload. Keep that task inline
// through the same filters and writer used by coalesced batches.
pub(super) enum Batch {
    One(HttpTask),
    Pair([HttpTask; 2]),
    Many(Vec<HttpTask>),
}

impl Batch {
    pub(super) fn tasks(&mut self) -> &mut [HttpTask] {
        match self {
            Self::One(task) => std::slice::from_mut(task),
            Self::Pair(tasks) => tasks,
            Self::Many(tasks) => tasks,
        }
    }

    pub(super) fn truncate(&mut self, len: usize) {
        match self {
            Self::One(_) if len == 0 => *self = Self::Many(Vec::new()),
            Self::Pair(pair) if len < 2 => {
                *self = if len == 1 {
                    Self::One(std::mem::replace(&mut pair[0], HttpTask::Done))
                } else {
                    Self::Many(Vec::new())
                };
            }
            Self::Many(tasks) => tasks.truncate(len),
            _ => {}
        }
    }

    pub(super) fn into_vec(self) -> Vec<HttpTask> {
        match self {
            Self::One(task) => vec![task],
            Self::Pair(tasks) => Vec::from(tasks),
            Self::Many(tasks) => tasks,
        }
    }
}

impl Receiver<'_> {
    pub(super) async fn recv(&mut self) -> Option<HttpTask> {
        self.recv_head().await.map(|(task, _)| task)
    }

    // Snapshot the presence of a tail while holding the lock. A newly
    // arriving frame can always wait for the next receive. Never carry
    // this hint across a buffered task or a cache operation.
    pub(super) async fn recv_head(&mut self) -> Option<(HttpTask, bool)> {
        poll_fn(|cx| {
            let budget = std::task::ready!(poll_proceed(cx));
            let mut q = self.pipe.0.lock().unwrap();
            if let Some(delivery) = self.pipe.1 {
                // This half has observed a delivery made earlier in the
                // same turn. It needs no follow-up poll for that delivery.
                delivery.store(false, Ordering::Relaxed);
            }
            if q.len != 0 {
                let writer = q.releasing_capacity();
                let task = q.pop().expect("nonempty queue");
                let more = q.len != 0;
                drop(q);
                budget.made_progress();
                wake(writer);
                Poll::Ready(Some((task, more)))
            } else if q.sender_done {
                Poll::Ready(None)
            } else {
                if self.pipe.1.is_none() {
                    register(&mut q.reader, cx.waker());
                }
                Poll::Pending
            }
        })
        .await
    }

    // Snapshot the batch before any filter can yield. The first task may
    // have been buffered separately while a cache write was pending.
    pub(super) fn batch_or_one(&mut self, first: HttpTask) -> Batch {
        let mut q = self.pipe.0.lock().unwrap();
        if q.len == 0 {
            return Batch::One(first);
        }
        // Match the serial relay when the first payload is already queued.
        // Do not wait for a body or delay a streaming response to form a pair.
        if q.len == 1 {
            let writer = q.releasing_capacity();
            let next = q.pop().expect("one queued task");
            drop(q);
            wake(writer);
            return Batch::Pair([first, next]);
        }
        let mut batch = Vec::with_capacity(1 + q.len);
        batch.push(first);
        let writer = q.releasing_capacity();
        while let Some(task) = q.pop() {
            batch.push(task);
        }
        drop(q);
        wake(writer);
        Batch::Many(batch)
    }
}

impl Drop for Sender<'_> {
    fn drop(&mut self) {
        let mut q = self.pipe.0.lock().unwrap();
        q.sender_done = true;
        if q.receiver_done {
            return;
        }
        let reader = q.reader.take();
        drop(q);
        self.pipe.notify_reader(reader);
    }
}

impl Drop for Receiver<'_> {
    fn drop(&mut self) {
        let mut q = self.pipe.0.lock().unwrap();
        q.receiver_done = true;
        if let Some(flag) = self.pipe.1 {
            flag.store(false, Ordering::Relaxed);
        }
        let writer = q.writer.take();
        let pending = std::mem::take(&mut q.slots);
        q.len = 0;
        drop(q);
        wake(writer);
        drop(pending);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::time::Duration;
    use tokio::time::timeout;

    fn piece(i: u8) -> HttpTask {
        HttpTask::Body(Some(Bytes::from(vec![i])), false)
    }

    fn value(task: HttpTask) -> u8 {
        match task {
            HttpTask::Body(Some(data), false) => data[0],
            _ => panic!("unexpected task"),
        }
    }

    #[tokio::test]
    async fn draining_one_frame_wakes_capacity_only_when_full() {
        use std::sync::{atomic::AtomicUsize, Arc};
        use std::task::{Context, Wake};
        struct Counter(AtomicUsize);
        impl Wake for Counter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let count = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut pipe = Pipe::default();
        let (tx, mut rx) = pipe.split();
        let closing = tx.closed();
        tokio::pin!(closing);
        assert!(closing.as_mut().poll(&mut cx).is_pending());
        tx.send(piece(1)).await.unwrap();
        let (one, more) = rx.recv_head().await.unwrap();
        assert_eq!(value(one), 1);
        assert!(!more);
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        drop(rx);
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(closing.as_mut().poll(&mut cx).is_ready());

        let mut pipe = Pipe::default();
        let (tx, mut rx) = pipe.split();
        for _ in 0..TASK_BUFFER_SIZE {
            tx.send(piece(2)).await.unwrap();
        }
        let reserve = tx.reserve();
        tokio::pin!(reserve);
        assert!(reserve.as_mut().poll(&mut cx).is_pending());
        assert!(rx.recv_head().await.unwrap().1);
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
        assert!(reserve.as_mut().poll(&mut cx).is_ready());
    }

    #[test]
    fn filtered_pair_keeps_only_the_first_task() {
        let mut batch = Batch::Pair([piece(10), piece(11)]);
        batch.truncate(1);
        assert_eq!(batch.tasks().len(), 1);
        assert_eq!(value(batch.into_vec().pop().unwrap()), 10);
    }

    #[tokio::test]
    async fn joined_pipe_delivers_a_reply_across_the_turn_boundary() {
        let handoff = Handoff::default();
        let (mut a, mut b) = handoff.pipes();
        let (send, mut receive) = a.split();
        let (return_tx, mut return_rx) = b.split();
        let exchange = handoff.join(
            async {
                assert_eq!(value(receive.recv().await.unwrap()), 7);
                return_tx.try_reserve().unwrap().send(piece(9));
                Ok::<_, ()>(())
            },
            async {
                send.send(piece(7)).await.unwrap();
                assert_eq!(value(return_rx.recv().await.unwrap()), 9);
                Ok(())
            },
        );
        // One response can land on the second turn after its peer already
        // polled. It must arrange a real wake in that case.
        timeout(Duration::from_secs(1), exchange)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn joined_pipe_only_repolls_the_ready_receiver_and_honours_external_wakes() {
        let handoff = Handoff::default();
        let (mut pipe, _) = handoff.pipes();
        let (tx, mut rx) = pipe.split();
        let sent = std::cell::Cell::new(0);
        let received = std::cell::Cell::new(false);
        let exchange = handoff.join(
            async {
                received.set(value(rx.recv().await.unwrap()) == 17);
                Ok::<_, ()>(())
            },
            poll_fn(|_| {
                sent.set(sent.get() + 1);
                if sent.get() == 1 {
                    tx.try_reserve().unwrap().send(piece(17));
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(()))
                }
            }),
        );
        tokio::pin!(exchange);
        assert!(futures::poll!(&mut exchange).is_pending());
        assert!(received.get());
        assert_eq!(sent.get(), 1);
        assert!(matches!(
            futures::poll!(&mut exchange),
            Poll::Ready(Ok(((), ())))
        ));
        assert_eq!(sent.get(), 2);
    }

    #[tokio::test]
    async fn joined_pipe_bounds_repolls_and_preserves_close_and_backpressure() {
        let handoff = Handoff::default();
        let (mut a, mut b) = handoff.pipes();
        let (send, mut receive) = a.split();
        let (return_tx, mut return_rx) = b.split();
        let exchange = handoff.join(
            async move {
                for i in 0..512 {
                    assert_eq!(value(receive.recv().await.unwrap()), i as u8);
                    if i % 16 == 15 {
                        return_tx.try_reserve().unwrap().send(piece(i as u8));
                    }
                }
                assert!(receive.recv().await.is_none());
                Ok::<_, ()>(())
            },
            async move {
                for i in 0..512 {
                    send.send(piece(i as u8)).await.unwrap();
                    if i % 16 == 15 {
                        assert_eq!(value(return_rx.recv().await.unwrap()), i as u8);
                    }
                }
                drop(send);
                assert!(return_rx.recv().await.is_none());
                Ok(())
            },
        );
        tokio::pin!(exchange);
        assert!(futures::poll!(&mut exchange).is_pending());
        timeout(Duration::from_secs(2), exchange)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn backpressure_survives_reservation_cancellation_and_ring_wrap() {
        let mut pipe = Pipe::default();
        let (tx, mut rx) = pipe.split();
        let reserved = tx.try_reserve().unwrap();
        for i in 0..TASK_BUFFER_SIZE - 1 {
            tx.send(piece(i as u8)).await.unwrap();
        }
        assert!(matches!(tx.try_reserve(), Err(TrySendError::Full(_))));
        assert!(futures::poll!(Box::pin(tx.reserve())).is_pending());
        drop(reserved);
        tx.try_reserve()
            .unwrap()
            .send(piece((TASK_BUFFER_SIZE - 1) as u8));
        let send = async move {
            for i in TASK_BUFFER_SIZE..512 {
                tx.send(piece(i as u8)).await.unwrap();
            }
        };
        let read = async move {
            for i in 0..512 {
                assert_eq!(value(rx.recv().await.unwrap()), i as u8);
            }
            assert!(rx.recv().await.is_none());
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(send, read);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn buffered_first_task_can_precede_a_full_batch() {
        let mut pipe = Pipe::default();
        let (tx, mut rx) = pipe.split();
        for i in 1..=TASK_BUFFER_SIZE {
            tx.send(piece(i as u8)).await.unwrap();
        }
        let tasks = rx.batch_or_one(piece(0)).into_vec();
        assert_eq!(
            tasks.into_iter().map(value).collect::<Vec<_>>(),
            (0..=TASK_BUFFER_SIZE as u8).collect::<Vec<_>>()
        );
        tx.send(HttpTask::Done).await.unwrap();
        drop(tx);
        assert!(matches!(rx.recv().await, Some(HttpTask::Done)));
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn close_interrupts_backpressure_and_releases_pending_values() {
        let mut pipe = Pipe::default();
        let (tx, rx) = pipe.split();
        for _ in 0..TASK_BUFFER_SIZE {
            tx.send(HttpTask::Done).await.unwrap();
        }
        let (sent, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(tx.send(piece(1)), async move {
                tokio::task::yield_now().await;
                drop(rx);
            })
        })
        .await
        .unwrap();
        assert!(sent.is_err());
        assert!(tx.is_closed());
        assert!(matches!(tx.try_reserve(), Err(TrySendError::Closed(_))));
        tx.closed().await;
    }

    #[tokio::test]
    async fn cancelled_receive_keeps_data_and_closed_wakes_a_pending_reader() {
        let mut pipe = Pipe::default();
        let (tx, mut rx) = pipe.split();
        assert!(futures::poll!(Box::pin(rx.recv())).is_pending());
        tx.send(piece(42)).await.unwrap();
        assert_eq!(value(rx.recv().await.unwrap()), 42);
        timeout(Duration::from_secs(2), async {
            tokio::join!(tx.closed(), async move {
                tokio::task::yield_now().await;
                drop(rx);
            });
        })
        .await
        .unwrap();
    }
}
