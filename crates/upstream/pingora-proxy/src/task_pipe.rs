// Copyright 2026 Pinghub contributors
// SPDX-License-Identifier: Apache-2.0

//! A bounded pipe borrowed by the two halves of one try_join! exchange.
//! Exactly one producer and one consumer. Neither endpoint may be cloned.
//! Values live in the parent future, so no separate queue block or reference
//! count is needed. Hold the lock only for bookkeeping, never for user code,
//! polling a socket, waking a peer, dropping a message or awaiting a filter.

use super::{HttpTask, TASK_BUFFER_SIZE};
use std::future::poll_fn;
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
pub(super) struct Pipe(Mutex<Queue>);

pub(super) struct Sender<'a> {
    pipe: &'a Pipe,
}
pub(super) struct Receiver<'a> {
    pipe: &'a Pipe,
}
pub(super) struct Permit<'a>(Option<&'a Pipe>);

impl Pipe {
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
            wake(reader);
            Poll::Ready(Ok(()))
        })
        .await
    }
}

impl Permit<'_> {
    pub(super) fn send(mut self, task: HttpTask) {
        let mut q = self.0.take().unwrap().0.lock().unwrap();
        q.reserved -= 1;
        if q.receiver_done {
            return;
        }
        let reader = q.push(task);
        drop(q);
        wake(reader);
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Some(pipe) = self.0.take() {
            let mut q = pipe.0.lock().unwrap();
            q.reserved -= 1;
            let writer = q.writer.take();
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
        poll_fn(|cx| {
            let budget = std::task::ready!(poll_proceed(cx));
            let mut q = self.pipe.0.lock().unwrap();
            if let Some(task) = q.pop() {
                let writer = q.writer.take();
                drop(q);
                budget.made_progress();
                wake(writer);
                Poll::Ready(Some(task))
            } else if q.sender_done {
                Poll::Ready(None)
            } else {
                register(&mut q.reader, cx.waker());
                Poll::Pending
            }
        })
        .await
    }

    // Snapshot the batch before any filter can yield. The first task may
    // have been buffered separately while a cache write was pending.
    pub(super) fn batch(&mut self, first: HttpTask) -> Vec<HttpTask> {
        self.batch_or_one(first).into_vec()
    }

    pub(super) fn batch_or_one(&mut self, first: HttpTask) -> Batch {
        let mut q = self.pipe.0.lock().unwrap();
        if q.len == 0 {
            return Batch::One(first);
        }
        let mut batch = Vec::with_capacity(1 + q.len);
        batch.push(first);
        let writer = q.writer.take();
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
        let reader = q.reader.take();
        drop(q);
        wake(reader);
    }
}

impl Drop for Receiver<'_> {
    fn drop(&mut self) {
        let mut q = self.pipe.0.lock().unwrap();
        q.receiver_done = true;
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
        let tasks = rx.batch(piece(0));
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
