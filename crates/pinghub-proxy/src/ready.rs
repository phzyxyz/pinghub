//! Cooperative handoff on a single Linux worker. Tokio still owns each task,
//! its socket and cancellation. A stream wake is a hint to ordinary work
//! already ahead of it in the run queue, never an admission decision.
use std::cell::Cell;
use std::future::{poll_fn, Future};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Other,
    Ordinary,
    Accepted,
    Stream,
}

tokio::task_local! {
    static KIND: Cell<Kind>;
}

pub(super) fn mark(kind: Kind) {
    // No scope on multi-worker services, background work or other runtimes.
    let _ = KIND.try_with(|slot| slot.set(kind));
}

pub(super) fn stream_data() {
    let _ = KIND.try_with(|slot| {
        if slot.get() == Kind::Accepted {
            slot.set(Kind::Stream);
        }
    });
}

#[derive(Clone, Default)]
pub(super) struct Ready(Arc<AtomicUsize>);

impl Ready {
    pub(super) async fn run(self, task: impl Future<Output = ()>) {
        tokio::pin!(task);
        let mut kind = Kind::Other;
        let mut signal: Option<Registration> = None;
        let mut deferred = false;
        poll_fn(|cx| {
            if kind == Kind::Stream {
                // Only after an established stream has produced data. No
                // wrapper allocation per request, frame or pending wake.
                let signal = signal.get_or_insert_with(|| Registration::new(self.clone()));
                let waker = signal.arm(cx.waker());
                return task.as_mut().poll(&mut Context::from_waker(&waker));
            }
            if !deferred && kind == Kind::Ordinary && self.0.load(Relaxed) != 0 {
                // A self-notification during poll goes back onto Tokio's
                // runnable queue. Never wait on a particular stream, timer
                // or permit, and always poll on the very next turn.
                deferred = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            deferred = false;
            KIND.sync_scope(Cell::new(kind), || {
                let result = task.as_mut().poll(cx);
                kind = KIND.with(Cell::get);
                result
            })
        })
        .await
    }
}

// A task may register the same waker with both directions, timeouts and
// flow control. Count the first wake only, until poll or cancellation.
// The lock is private to one stream and never held across a wake or poll.
enum State {
    Armed(Waker),
    Ready,
    Closed,
}

struct Signal {
    count: Ready,
    state: Mutex<State>,
}

impl Signal {
    fn replace(&self, next: State) {
        let mut state = self.state.lock().unwrap();
        if matches!(*state, State::Ready) {
            self.count.0.fetch_sub(1, Relaxed);
        }
        let previous = std::mem::replace(&mut *state, next);
        drop(state);
        drop(previous);
    }
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let mut state = self.state.lock().unwrap();
        if matches!(*state, State::Armed(_)) {
            let State::Armed(owner) = std::mem::replace(&mut *state, State::Ready) else {
                unreachable!()
            };
            self.count.0.fetch_add(1, Relaxed);
            drop(state);
            owner.wake();
        }
    }
}

struct Registration(Arc<Signal>);

impl Registration {
    fn new(count: Ready) -> Self {
        Self(Arc::new(Signal {
            count,
            state: Mutex::new(State::Closed),
        }))
    }

    fn arm(&self, owner: &Waker) -> Waker {
        self.0.replace(State::Armed(owner.clone()));
        Waker::from(self.0.clone())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // A socket or timer can retain a clone after task cancellation.
        self.0.replace(State::Closed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::pin;

    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    #[test]
    fn coalesces_duplicate_wakes_and_clears_cancelled_siblings() {
        let ready = Ready::default();
        let calls = Arc::new(Counter::default());
        let parent = Waker::from(calls.clone());
        let one = Registration::new(ready.clone());
        let two = Registration::new(ready.clone());
        let held = one.arm(&parent);
        let other = two.arm(&parent);
        held.wake_by_ref();
        held.wake_by_ref();
        other.wake_by_ref();
        assert_eq!(calls.0.load(Relaxed), 2);
        assert_eq!(ready.0.load(Relaxed), 2);
        drop(two);
        other.wake();
        assert_eq!(ready.0.load(Relaxed), 1);
        let next = one.arm(&parent);
        assert_eq!(ready.0.load(Relaxed), 0);
        held.wake();
        next.wake_by_ref();
        assert_eq!(calls.0.load(Relaxed), 3);
        drop(one);
        next.wake();
        assert_eq!(ready.0.load(Relaxed), 0);
        assert_eq!(calls.0.load(Relaxed), 3);
        assert_eq!(Arc::strong_count(&calls), 2);
    }

    #[test]
    fn ordinary_work_can_defer_once_but_cannot_stall() {
        let ready = Ready::default();
        let calls = Arc::new(Counter::default());
        let parent = Waker::from(calls.clone());
        let mut cx = Context::from_waker(&parent);
        let polls = Cell::new(0);
        let ordinary = ready.clone().run(poll_fn(|_| {
            mark(Kind::Ordinary);
            polls.set(polls.get() + 1);
            Poll::Pending
        }));
        let mut ordinary = pin!(ordinary);
        let stream = Registration::new(ready.clone());
        let waker = stream.arm(&parent);
        for _ in 0..2 {
            assert!(ordinary.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(polls.get(), 2);
        waker.wake();
        for i in 2..6 {
            assert!(ordinary.as_mut().poll(&mut cx).is_pending());
            assert_eq!(polls.get(), i);
            assert!(ordinary.as_mut().poll(&mut cx).is_pending());
            assert_eq!(polls.get(), i + 1);
        }
        assert_eq!(calls.0.load(Relaxed), 5);
        drop(stream);
        assert!(ordinary.as_mut().poll(&mut cx).is_pending());
        assert_eq!(polls.get(), 7);
    }

    #[test]
    fn only_accepted_stream_data_arms_the_hint() {
        let ready = Ready::default();
        let calls = Arc::new(Counter::default());
        let parent = Waker::from(calls.clone());
        let mut cx = Context::from_waker(&parent);
        let stage = Cell::new(0);
        let last = Cell::new(None);
        let mut task = Box::pin(ready.clone().run(poll_fn(|cx| {
            match stage.get() {
                0 => stream_data(),
                1 => mark(Kind::Accepted),
                2 => stream_data(),
                _ => {}
            }
            last.set(Some(cx.waker().clone()));
            Poll::Pending
        })));
        for i in 0..4 {
            stage.set(i);
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(ready.0.load(Relaxed), 0);
            let w = last.take().unwrap();
            assert_eq!(w.will_wake(&parent), i < 3);
            w.wake();
        }
        assert_eq!(ready.0.load(Relaxed), 1);
        drop(task);
        assert_eq!(ready.0.load(Relaxed), 0);
        assert!(KIND.try_with(Cell::get).is_err());
    }

    #[tokio::test]
    async fn cross_thread_wake_returns_to_original_task() {
        let ready = Ready::default();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (armed, wait) = tokio::sync::oneshot::channel();
        let owner = std::thread::current().id();
        let task = tokio::spawn(ready.clone().run(async move {
            mark(Kind::Accepted);
            stream_data();
            tokio::task::yield_now().await;
            armed.send(()).unwrap();
            rx.await.unwrap();
            assert_eq!(owner, std::thread::current().id());
        }));
        wait.await.unwrap();
        std::thread::spawn(move || tx.send(()).unwrap())
            .join()
            .unwrap();
        assert_eq!(ready.0.load(Relaxed), 1);
        task.await.unwrap();
        assert_eq!(ready.0.load(Relaxed), 0);
    }
}
