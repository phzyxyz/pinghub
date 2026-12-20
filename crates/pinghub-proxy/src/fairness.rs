//! On one CPU, avoid dispatching a large wave of new HTTP/1 exchanges
//! while a busy interactive stream is competing with the origin for CPU.
//! This is a short, work-conserving wait after admission, never a policy.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const PARALLEL: usize = 4;
const QUEUE: usize = 16;
const MAX_WAIT: Duration = Duration::from_millis(4);
pub(super) const ACTIVITY_US: u64 = 8_000;

pub(super) struct Fairness {
    epoch: Instant,
    last: AtomicU64,
    until: AtomicU64,
    turns: Arc<Semaphore>,
    waiting: Semaphore,
}

impl Fairness {
    pub(super) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last: AtomicU64::new(0),
            until: AtomicU64::new(0),
            turns: Arc::new(Semaphore::new(PARALLEL)),
            waiting: Semaphore::new(QUEUE),
        }
    }

    fn stamp(&self, at: Instant) -> u64 {
        at.saturating_duration_since(self.epoch).as_micros() as u64 + 1
    }

    // Require repeated response data. Neither a client header, a single
    // response nor an idle stream should hold the ordinary scheduler back.
    pub(super) fn progress(&self, at: Instant) {
        let now = self.stamp(at);
        let last = self.last.fetch_max(now, Relaxed);
        if last != 0 && last <= now && now - last <= ACTIVITY_US {
            self.until.fetch_max(now + ACTIVITY_US, Relaxed);
        }
    }

    #[inline]
    pub(super) fn busy(&self, started: Instant) -> bool {
        let until = self.until.load(Relaxed);
        until != 0 && self.stamp(started) < until
    }

    pub(super) async fn turn(&self, started: Instant) -> Option<OwnedSemaphorePermit> {
        let now = Instant::now();
        let left = MAX_WAIT.checked_sub(now.saturating_duration_since(started))?;
        if !self.busy(now) || left.is_zero() {
            return None;
        }
        if let Ok(turn) = self.turns.clone().try_acquire_owned() {
            return Some(turn);
        }
        // A slow or unavailable service must never serialize the server.
        // No spawned tasks. Both cancellation and expiry unlink the waiter.
        // Only the scheduling hint expires. Policy and peer limits still apply.
        let _position = self.waiting.try_acquire().ok()?;
        // A contested permit is only a sample if this poll actually
        // suspends. A full queue still bypasses scheduling immediately.
        super::ready::mark(super::ready::Kind::Queued);
        tokio::time::timeout(left, self.turns.clone().acquire_owned())
            .await
            .ok()?
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_reply_and_idle_streams_do_not_change_dispatch() {
        let f = Fairness::new();
        let start = f.epoch;
        let gap = Duration::from_micros(ACTIVITY_US);
        assert!(!f.busy(start));
        f.progress(start);
        assert!(!f.busy(start));
        f.progress(start + gap * 2);
        assert!(!f.busy(start + gap * 2));
        f.progress(start + gap * 2 + Duration::from_micros(1));
        assert!(f.busy(start + gap * 3));
        assert!(!f.busy(start + gap * 4));
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_is_bounded_and_releases_every_slot() {
        let f = Fairness::new();
        f.until.store(u64::MAX, Relaxed);
        let held = f.turns.try_acquire_many(PARALLEL as u32).unwrap();
        let wait = f.waiting.try_acquire_many(QUEUE as u32).unwrap();
        let clock = tokio::time::Instant::now();
        assert!(f.turn(Instant::now()).await.is_none());
        assert_eq!(clock.elapsed(), Duration::ZERO);
        drop(wait);
        assert!(f.turn(Instant::now()).await.is_none());
        assert!(clock.elapsed() >= MAX_WAIT);
        assert_eq!(f.waiting.available_permits(), QUEUE);
        drop(held);
        let turn = f.turn(Instant::now()).await.unwrap();
        assert_eq!(f.turns.available_permits(), PARALLEL - 1);
        drop(turn);
        assert_eq!(f.turns.available_permits(), PARALLEL);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_wait_does_not_consume_a_future_turn() {
        let f = Fairness::new();
        f.until.store(u64::MAX, Relaxed);
        let held = f.turns.try_acquire_many(PARALLEL as u32).unwrap();
        {
            let waiting = f.turn(Instant::now());
            tokio::pin!(waiting);
            tokio::select! {
                biased;
                _ = &mut waiting => panic!("should be waiting"),
                _ = std::future::ready(()) => {}
            }
            assert_eq!(f.waiting.available_permits(), QUEUE - 1);
        }
        drop(held);
        assert_eq!(f.turns.available_permits(), PARALLEL);
        assert_eq!(f.waiting.available_permits(), QUEUE);
    }
}
