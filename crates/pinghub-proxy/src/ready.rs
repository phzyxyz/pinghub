//! Cooperative handoff on a single Linux worker. Tokio still owns each task,
//! its socket and cancellation. A stream wake is a hint to ordinary work
//! already ahead of it in the run queue, never an admission decision.
use super::fairness::ACTIVITY_US;
use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Instant;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Other,
    Ordinary,
    Queued,
    Accepted,
    Stream,
    Tracking,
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

// All contention samples come from the same single-worker dispatcher.
// Wakes can arrive on any thread. These atomics are scheduling hints only.
struct Worker {
    epoch: Instant,
    first: AtomicU64,
    until: AtomicU64,
    pending: AtomicUsize,
}

impl Default for Worker {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            first: AtomicU64::new(0),
            until: AtomicU64::new(0),
            pending: AtomicUsize::new(0),
        }
    }
}

const MIN_SPAN_US: u64 = 2_000;

impl Worker {
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_micros() as u64 + 1
    }

    // A single batch of waiting requests does not establish sustained
    // contention. Require a second sample at least 2 ms later, within
    // the existing stream activity window. Only queue waits renew it.
    fn queued(&self, now: u64) {
        if now >= self.until.load(Relaxed) {
            let first = self.first.load(Relaxed);
            let span = now.saturating_sub(first);
            if first == 0 || span >= ACTIVITY_US {
                self.first.store(now, Relaxed);
                return;
            }
            if span < MIN_SPAN_US {
                return;
            }
            self.first.store(0, Relaxed);
        }
        self.until.store(now + ACTIVITY_US, Relaxed);
    }

    #[inline]
    fn active(&self) -> bool {
        let until = self.until.load(Relaxed);
        // No clock reads for quiet workers. An expiring observation must
        // never erase a concurrent renewal.
        if until == 0 {
            return false;
        }
        if self.now() < until {
            return true;
        }
        let _ = self.until.compare_exchange(until, 0, Relaxed, Relaxed);
        false
    }
}

#[derive(Clone, Default)]
pub(super) struct Ready(Arc<Worker>);

// Store the connection future in place from construction through its last
// poll. An async wrapper moving it into a pinned local can reserve space
// for both the incoming argument and the suspended copy.
pin_project_lite::pin_project! {
    struct Scheduled<F> {
        #[pin]
        task: F,
        ready: Ready,
        signal: Option<Registration>,
        kind: Kind,
        deferred: bool,
    }
}

impl Ready {
    pub(super) fn run(self, task: impl Future<Output = ()>) -> impl Future<Output = ()> {
        Scheduled {
            task,
            ready: self,
            signal: None,
            kind: Kind::Other,
            deferred: false,
        }
    }
}

impl<F: Future<Output = ()>> Future for Scheduled<F> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.project();
        let worker = &this.ready.0;
        let kind = this.kind;
        if matches!(*kind, Kind::Stream | Kind::Tracking) {
            if worker.active() {
                *kind = Kind::Tracking;
                let signal = this
                    .signal
                    .get_or_insert_with(|| Registration::new(this.ready.clone()));
                let waker = signal.arm(cx.waker());
                return this.task.poll(&mut Context::from_waker(&waker));
            }

            // This wrapper is the root of a spawned task. Its owner stays
            // the same while a timer or alternate I/O branch can retain
            // the old waker. Relay late wakes without counting them.
            if *kind == Kind::Tracking {
                *kind = Kind::Stream;
                if let Some(old) = this.signal.as_ref() {
                    old.forward(cx.waker());
                }
            }
            let result = this.task.poll(cx);
            if this
                .signal
                .as_ref()
                .is_some_and(|old| Arc::strong_count(&old.0) == 1)
            {
                *this.signal = None;
            }
            return result;
        }
        if !*this.deferred
            && *kind == Kind::Ordinary
            && worker.pending.load(Relaxed) != 0
            && worker.active()
        {
            // A self-notification during poll goes back onto Tokio's
            // runnable queue. Always run on the very next turn.
            *this.deferred = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        *this.deferred = false;
        KIND.sync_scope(Cell::new(*kind), || {
            let result = this.task.poll(cx);
            *kind = KIND.with(Cell::get);
            if *kind == Kind::Queued {
                if result.is_pending() {
                    worker.queued(worker.now());
                }
                *kind = Kind::Ordinary;
            }
            result
        })
    }
}

// A task may register the same waker with both directions, timeouts and
// flow control. Count the first wake only, until poll or cancellation.
// The lock is private to one stream and never held across a wake or poll.
enum State {
    Armed(Waker),
    Forward(Waker),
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
            self.count.0.pending.fetch_sub(1, Relaxed);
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
        let owner = match &*state {
            State::Armed(_) if self.count.0.active() => {
                let State::Armed(owner) = std::mem::replace(&mut *state, State::Ready) else {
                    unreachable!()
                };
                self.count.0.pending.fetch_add(1, Relaxed);
                owner
            }
            // A late wake during cooldown must still reach the task.
            State::Armed(owner) | State::Forward(owner) => owner.clone(),
            State::Ready | State::Closed => return,
        };
        drop(state);
        owner.wake();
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

    fn forward(&self, owner: &Waker) {
        self.0.replace(State::Forward(owner.clone()));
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
    use std::future::poll_fn;
    use std::pin::pin;

    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    fn active_worker() -> Ready {
        let ready = Ready::default();
        ready.0.until.store(u64::MAX, Relaxed);
        ready
    }

    #[test]
    fn pressure_requires_separated_waits_and_requalifies_after_a_gap() {
        let worker = Worker::default();
        assert!(!worker.active());
        worker.queued(1);
        worker.queued(MIN_SPAN_US);
        assert_eq!(worker.until.load(Relaxed), 0);
        // Two isolated bursts must not add up to a sustained queue.
        let start = 1 + ACTIVITY_US;
        worker.queued(start);
        worker.queued(start + 1);
        assert_eq!(worker.until.load(Relaxed), 0);
        let qualified = start + MIN_SPAN_US;
        worker.queued(qualified);
        assert_eq!(worker.until.load(Relaxed), qualified + ACTIVITY_US);
        worker.queued(qualified + 1);
        let expires = qualified + 1 + ACTIVITY_US;
        assert_eq!(worker.until.load(Relaxed), expires);
        worker.queued(expires);
        assert_eq!(worker.until.load(Relaxed), expires);
        worker.queued(expires + MIN_SPAN_US);
        assert_eq!(
            worker.until.load(Relaxed),
            expires + MIN_SPAN_US + ACTIVITY_US
        );
    }

    #[test]
    fn quiet_streams_use_native_wakes_and_late_notifications_survive_cooldown() {
        let ready = Ready::default();
        let calls = Arc::new(Counter::default());
        let parent = Waker::from(calls.clone());
        let mut cx = Context::from_waker(&parent);
        let last = Cell::new(None);
        let mut task = Box::pin(ready.clone().run(poll_fn(|cx| {
            mark(Kind::Accepted);
            stream_data();
            last.set(Some(cx.waker().clone()));
            Poll::Pending
        })));
        for _ in 0..3 {
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert!(last.take().unwrap().will_wake(&parent));
            assert_eq!(Arc::strong_count(&ready.0), 2);
        }
        ready.0.until.store(u64::MAX, Relaxed);
        assert!(task.as_mut().poll(&mut cx).is_pending());
        let stale = last.take().unwrap();
        assert!(!stale.will_wake(&parent));
        assert_eq!(Arc::strong_count(&ready.0), 3);
        stale.wake_by_ref();
        assert_eq!(ready.0.pending.load(Relaxed), 1);
        ready.0.until.store(1, Relaxed);
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert!(last.take().unwrap().will_wake(&parent));
        assert_eq!(ready.0.until.load(Relaxed), 0);
        assert_eq!(ready.0.pending.load(Relaxed), 0);
        stale.wake_by_ref();
        stale.wake();
        assert_eq!(calls.0.load(Relaxed), 3);
        assert_eq!(ready.0.pending.load(Relaxed), 0);
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert_eq!(Arc::strong_count(&ready.0), 2);
        ready.0.until.store(u64::MAX, Relaxed);
        assert!(task.as_mut().poll(&mut cx).is_pending());
        let active = last.take().unwrap();
        active.wake_by_ref();
        assert_eq!(ready.0.pending.load(Relaxed), 1);
        drop(task);
        active.wake();
        assert_eq!(calls.0.load(Relaxed), 4);
        assert_eq!(ready.0.pending.load(Relaxed), 0);
    }

    #[test]
    fn expiry_before_wake_neither_loses_delivery_nor_charges_a_turn() {
        let ready = active_worker();
        let calls = Arc::new(Counter::default());
        let parent = Waker::from(calls.clone());
        let reg = Registration::new(ready.clone());
        let old = reg.arm(&parent);
        ready.0.until.store(1, Relaxed);
        old.wake_by_ref();
        assert_eq!(calls.0.load(Relaxed), 1);
        assert_eq!(ready.0.pending.load(Relaxed), 0);
        reg.forward(&parent);
        drop(reg);
        old.wake();
        assert_eq!(calls.0.load(Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn only_waiters_at_the_real_http_gate_sample_pressure() {
        let ready = Ready::default();
        let gate = crate::fairness::Fairness::new();
        let time = Instant::now();
        gate.progress(time);
        gate.progress(time);
        let mut permits = Vec::new();
        for _ in 0..4 {
            ready
                .clone()
                .run(async {
                    permits.push(gate.turn(Instant::now()).await.unwrap());
                })
                .await;
        }
        assert_eq!(ready.0.first.load(Relaxed), 0);
        let mut next = Box::pin(ready.clone().run(async {
            assert!(gate.turn(Instant::now()).await.is_some());
        }));
        let parent = Waker::from(Arc::new(Counter::default()));
        let mut cx = Context::from_waker(&parent);
        assert!(next.as_mut().poll(&mut cx).is_pending());
        assert_ne!(ready.0.first.load(Relaxed), 0);
        assert!(!ready.0.active());
        drop(permits);
        assert!(next.as_mut().poll(&mut cx).is_ready());
        assert!(!ready.0.active());
    }

    #[test]
    fn only_a_suspended_queue_sample_qualifies() {
        let ready = Ready::default();
        let parent = Waker::from(Arc::new(Counter::default()));
        let mut cx = Context::from_waker(&parent);
        let mut immediate = pin!(ready.clone().run(async { mark(Kind::Queued) }));
        assert!(immediate.as_mut().poll(&mut cx).is_ready());
        assert_eq!(ready.0.first.load(Relaxed), 0);
        let mut waiting = pin!(ready.clone().run(async {
            mark(Kind::Queued);
            std::future::pending::<()>().await;
        }));
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        let first = ready.0.first.load(Relaxed);
        assert_ne!(first, 0);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        assert_eq!(ready.0.first.load(Relaxed), first);
        assert_eq!(ready.0.until.load(Relaxed), 0);
    }

    #[test]
    fn schedule_stores_one_copy_of_the_connection_future() {
        let buffer = [0u8; 8192];
        let task = async move {
            std::future::pending::<()>().await;
            std::hint::black_box(buffer);
        };
        let inner = std::mem::size_of_val(&task);
        let wrapped = Ready::default().run(task);
        let extra = std::mem::size_of_val(&wrapped) - inner;
        assert!(inner >= 8192);
        assert!(extra <= 4 * std::mem::size_of::<usize>(), "{extra} bytes");
    }

    #[test]
    fn coalesces_duplicate_wakes_and_clears_cancelled_siblings() {
        let ready = active_worker();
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
        assert_eq!(ready.0.pending.load(Relaxed), 2);
        drop(two);
        other.wake();
        assert_eq!(ready.0.pending.load(Relaxed), 1);
        let next = one.arm(&parent);
        assert_eq!(ready.0.pending.load(Relaxed), 0);
        held.wake();
        next.wake_by_ref();
        assert_eq!(calls.0.load(Relaxed), 3);
        drop(one);
        next.wake();
        assert_eq!(ready.0.pending.load(Relaxed), 0);
        assert_eq!(calls.0.load(Relaxed), 3);
        assert_eq!(Arc::strong_count(&calls), 2);
    }

    #[test]
    fn ordinary_work_can_defer_once_but_cannot_stall() {
        let ready = active_worker();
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
        let ready = active_worker();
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
            assert_eq!(ready.0.pending.load(Relaxed), 0);
            let w = last.take().unwrap();
            assert_eq!(w.will_wake(&parent), i < 3);
            w.wake();
        }
        assert_eq!(ready.0.pending.load(Relaxed), 1);
        drop(task);
        assert_eq!(ready.0.pending.load(Relaxed), 0);
        assert!(KIND.try_with(Cell::get).is_err());
    }

    #[tokio::test]
    async fn cross_thread_wake_returns_to_original_task() {
        let ready = active_worker();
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
        assert_eq!(ready.0.pending.load(Relaxed), 1);
        task.await.unwrap();
        assert_eq!(ready.0.pending.load(Relaxed), 0);
    }
}
