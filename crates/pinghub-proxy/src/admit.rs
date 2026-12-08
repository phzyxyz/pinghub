//! Fixed-size ceilings on in-flight requests. The tables do not grow when
//! a client rotates addresses, so a flood cannot spend memory on the limiter.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

const CLIENT_SLOTS: usize = 256;

pub struct Admission {
    open: AtomicU32,
    clients: [AtomicU32; CLIENT_SLOTS],
}

pub struct Permit {
    admission: Arc<Admission>,
    client_slot: Option<usize>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.admission.open.fetch_sub(1, Ordering::Release);
        if let Some(slot) = self.client_slot {
            self.admission.clients[slot].fetch_sub(1, Ordering::Release);
        }
    }
}

impl Admission {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            open: AtomicU32::new(0),
            clients: std::array::from_fn(|_| AtomicU32::new(0)),
        })
    }

    pub fn try_acquire(self: &Arc<Self>, limit: u32) -> Option<Permit> {
        let limit = limit.max(1);
        let mut current = self.open.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return None;
            }
            match self.open.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Some(Permit { admission: Arc::clone(self), client_slot: None }),
                Err(actual) => current = actual,
            }
        }
    }

    #[cfg(test)]
    pub fn open(&self) -> u32 {
        self.open.load(Ordering::Relaxed)
    }
}

impl Permit {
    /// Count this client in a fixed hash slot. A second call does not double-count.
    pub fn claim_client(&mut self, ip: IpAddr, limit: u32) -> bool {
        if self.client_slot.is_some() {
            return true;
        }
        let limit = limit.max(1);
        let slot = client_slot(ip);
        let cell = &self.admission.clients[slot];
        let mut current = cell.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return false;
            }
            match cell.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    self.client_slot = Some(slot);
                    return true;
                }
                Err(actual) => current = actual,
            }
        }
    }
}

fn client_slot(ip: IpAddr) -> usize {
    let mixed = match ip {
        IpAddr::V4(ip) => u32::from(ip),
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            u32::from_be_bytes([octets[12], octets[13], octets[14], octets[15]])
                ^ u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]])
        }
    };
    (mixed as usize) % CLIENT_SLOTS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_process_refuses_the_next_request_until_one_finishes() {
        let admission = Admission::new();
        let first = admission.try_acquire(2).expect("first");
        let second = admission.try_acquire(2).expect("second");
        assert!(admission.try_acquire(2).is_none());
        assert_eq!(admission.open(), 2);
        drop(first);
        let third = admission.try_acquire(2).expect("after release");
        assert!(admission.try_acquire(2).is_none());
        drop(second);
        drop(third);
        assert_eq!(admission.open(), 0);
    }

    #[test]
    fn one_client_cannot_take_every_slot() {
        let admission = Admission::new();
        let ip = "203.0.113.9".parse().unwrap();
        let other = "203.0.113.10".parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut permit = admission.try_acquire(8).unwrap();
            assert!(permit.claim_client(ip, 2));
            held.push(permit);
        }
        let mut blocked = admission.try_acquire(8).unwrap();
        assert!(!blocked.claim_client(ip, 2));
        drop(blocked);
        let mut neighbor = admission.try_acquire(8).unwrap();
        assert!(neighbor.claim_client(other, 2));
        drop(held);
        drop(neighbor);
        assert_eq!(admission.open(), 0);
    }
}
