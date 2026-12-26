//! Upstream slots survive a config swap. Finding an existing slot shares the
//! map. A new or replaced upstream takes the exclusive lock.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use pinghub_config::{CompiledServer, Strategy, UpstreamTarget};
use sha2::{Digest, Sha256};

pub struct Slot {
    pub url: Arc<str>,
    key: Arc<str>,
    pub sticky: String,
    pub target: UpstreamTarget,
    pub weight: AtomicU32,
    pub healthy: AtomicBool,
    // A completed request must not clear a failed readiness probe.
    pub(crate) probe_blocked: AtomicBool,
    pub inflight: AtomicUsize,
    pub fails: AtomicU64,
    pub fail_limit: AtomicU64,
    consecutive: AtomicU32,
    /// Milliseconds since process start. Zero means the breaker is closed.
    open_until_ms: AtomicU64,
    /// Fresh DNS answers for this upstream. Hits do not take the shared map lock.
    dns: arc_swap::ArcSwapOption<SlotDns>,
    /// Parsed once when the upstream address is an IP. Later requests do not parse it again.
    literal: Option<SocketAddr>,
}

struct SlotDns {
    addrs: Vec<SocketAddr>,
    until: Instant,
    next: AtomicUsize,
}

const DNS_TTL: Duration = Duration::from_secs(30);
const DNS_FAIL_TTL: Duration = Duration::from_secs(1);
const DNS_CAP: usize = 1024;
const LOOKUP_SHARDS: usize = 16;

enum DnsEntry {
    Ready { addrs: Vec<SocketAddr>, until: Instant, next: AtomicUsize, touched: Instant, retry: Instant },
    Failed { until: Instant, touched: Instant },
}

struct LookupWait {
    notify: tokio::sync::Notify,
    done: AtomicBool,
}

enum LookupRole {
    Lead,
    Wait(Arc<LookupWait>),
    Alone,
}

struct Counters {
    random: arc_swap::ArcSwap<HashMap<Arc<str>, Arc<AtomicUsize>, NameBuild>>,
    round: arc_swap::ArcSwap<HashMap<Arc<str>, Arc<AtomicUsize>, NameBuild>>,
    weighted: arc_swap::ArcSwap<HashMap<Arc<str>, Arc<AtomicUsize>, NameBuild>>,
}

pub struct PeerTable {
    id: u64,
    slot_generation: AtomicU64,
    slots: RwLock<HashMap<Arc<str>, Arc<Slot>, NameBuild>>,
    rr: Counters,
    dns: RwLock<HashMap<String, DnsEntry, NameBuild>>,
    lookups: [Mutex<HashMap<String, Arc<LookupWait>, NameBuild>>; LOOKUP_SHARDS],
    lookup_used: AtomicUsize,
    capacity: tokio::sync::Notify,
    /// Requests blocked on a full upstream. A release wakes one only while this is set.
    waiters: AtomicUsize,
}

/// How long a request waits for an upstream slot before it is refused.
pub const UPSTREAM_QUEUE: Duration = Duration::from_millis(200);

struct EndLookup {
    table: Arc<PeerTable>,
    key: String,
}

impl Drop for EndLookup {
    fn drop(&mut self) {
        self.table.finish_lookup(&self.key);
    }
}

impl PeerTable {
    pub fn new() -> Self {
        static NEXT_TABLE: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT_TABLE.fetch_add(1, Ordering::Relaxed),
            slot_generation: AtomicU64::new(0),
            slots: RwLock::new(HashMap::with_hasher(NameBuild)),
            rr: Counters {
                random: arc_swap::ArcSwap::from_pointee(HashMap::with_hasher(NameBuild)),
                round: arc_swap::ArcSwap::from_pointee(HashMap::with_hasher(NameBuild)),
                weighted: arc_swap::ArcSwap::from_pointee(HashMap::with_hasher(NameBuild)),
            },
            dns: RwLock::new(HashMap::with_hasher(NameBuild)),
            lookups: std::array::from_fn(|_| Mutex::new(HashMap::with_hasher(NameBuild))),
            lookup_used: AtomicUsize::new(0),
            capacity: tokio::sync::Notify::new(),
            waiters: AtomicUsize::new(0),
        }
    }

    /// An address literal skips DNS. A fresh name is remembered for 30 seconds.
    /// An expired name keeps its last address while one lookup runs off the
    /// request worker, so a slow resolver does not stall the runtime.
    pub async fn resolve(self: &Arc<Self>, host: &str, port: u16) -> Option<SocketAddr> {
        self.resolve_with(host, port, system_lookup).await
    }

    pub async fn resolve_slot(self: &Arc<Self>, slot: &Slot) -> Option<SocketAddr> {
        self.resolve_slot_with(slot, system_lookup).await
    }

    async fn resolve_slot_with<F>(self: &Arc<Self>, slot: &Slot, lookup: F) -> Option<SocketAddr>
    where
        F: Fn(&str, u16) -> Vec<SocketAddr> + Copy + Send + Sync + 'static,
    {
        if let Some(address) = slot.literal {
            return Some(address);
        }
        if let Some(cached) = read_slot_dns(slot) {
            return cached;
        }
        let found = self.resolve_with(&slot.target.host, slot.target.port, lookup).await;
        self.store_slot_dns(slot);
        found
    }

    fn store_slot_dns(&self, slot: &Slot) {
        let stored = dns_key(&slot.target.host, slot.target.port);
        let cache = self.dns.read().unwrap_or_else(|poison| poison.into_inner());
        let Some(entry) = cache.get(stored.as_str()) else { return };
        let cached = match entry {
            DnsEntry::Ready { addrs, until, .. } if !addrs.is_empty() => {
                Arc::new(SlotDns { addrs: addrs.clone(), until: *until, next: AtomicUsize::new(0) })
            }
            DnsEntry::Failed { until, .. } => Arc::new(SlotDns { addrs: Vec::new(), until: *until, next: AtomicUsize::new(0) }),
            DnsEntry::Ready { .. } => return,
        };
        drop(cache);
        slot.dns.store(Some(cached));
    }

    async fn resolve_with<F>(self: &Arc<Self>, host: &str, port: u16, lookup: F) -> Option<SocketAddr>
    where
        F: Fn(&str, u16) -> Vec<SocketAddr> + Copy + Send + Sync + 'static,
    {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(SocketAddr::new(ip, port));
        }
        let stored = dns_key(host, port);
        let key = stored.as_str();
        let now = Instant::now();
        if let Some(found) = cached_address(&self.dns, key, now) {
            return found;
        }
        if let Some(addr) = stale_address(&self.dns, key) {
            self.refresh(host, port, key, lookup);
            return Some(addr);
        }
        self.lookup_once(host, port, key, lookup).await
    }

    fn refresh<F>(self: &Arc<Self>, host: &str, port: u16, key: &str, lookup: F)
    where
        F: Fn(&str, u16) -> Vec<SocketAddr> + Copy + Send + Sync + 'static,
    {
        let now = Instant::now();
        let cooling = self.dns.read().unwrap_or_else(|poison| poison.into_inner()).get(key).is_some_and(|entry| {
            matches!(entry, DnsEntry::Ready { retry, .. } if *retry > now)
        });
        if cooling {
            return;
        }
        if !matches!(self.begin_lookup(key), LookupRole::Lead) {
            return;
        }
        let table = Arc::clone(self);
        let host = host.to_string();
        let key = key.to_string();
        tokio::spawn(async move {
            let end = EndLookup { table: Arc::clone(&table), key: key.clone() };
            let addrs = run_lookup(lookup, host, port).await;
            table.store_lookup(key, addrs);
            drop(end);
        });
    }

    async fn lookup_once<F>(self: &Arc<Self>, host: &str, port: u16, key: &str, lookup: F) -> Option<SocketAddr>
    where
        F: Fn(&str, u16) -> Vec<SocketAddr> + Copy + Send + Sync + 'static,
    {
        match self.begin_lookup(key) {
            LookupRole::Wait(wait) => self.wait_lookup(key, wait).await,
            LookupRole::Alone => self.store_lookup(key.to_string(), run_lookup(lookup, host.to_string(), port).await),
            LookupRole::Lead => {
                let end = EndLookup { table: Arc::clone(self), key: key.to_string() };
                let addrs = run_lookup(lookup, host.to_string(), port).await;
                let found = self.store_lookup(key.to_string(), addrs);
                drop(end);
                found
            }
        }
    }

    fn begin_lookup(&self, key: &str) -> LookupRole {
        let mut flights = self.lookups[lookup_shard(key)].lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(wait) = flights.get(key) {
            return LookupRole::Wait(Arc::clone(wait));
        }
        let used = self.lookup_used.fetch_add(1, Ordering::Relaxed);
        if used >= DNS_CAP {
            self.lookup_used.fetch_sub(1, Ordering::Relaxed);
            return LookupRole::Alone;
        }
        let wait = Arc::new(LookupWait { notify: tokio::sync::Notify::new(), done: AtomicBool::new(false) });
        flights.insert(key.to_string(), Arc::clone(&wait));
        LookupRole::Lead
    }

    fn finish_lookup(&self, key: &str) {
        let wait = self.lookups[lookup_shard(key)].lock().unwrap_or_else(|poison| poison.into_inner()).remove(key);
        if let Some(wait) = wait {
            self.lookup_used.fetch_sub(1, Ordering::Relaxed);
            wait.done.store(true, Ordering::Release);
            wait.notify.notify_waiters();
        }
    }

    async fn wait_lookup(&self, key: &str, wait: Arc<LookupWait>) -> Option<SocketAddr> {
        let notified = wait.notify.notified();
        if wait.done.load(Ordering::Acquire) {
            return self.address_now(key);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notified).await;
        self.address_now(key)
    }

    fn address_now(&self, key: &str) -> Option<SocketAddr> {
        let now = Instant::now();
        match cached_address(&self.dns, key, now) {
            Some(found) => found,
            None => stale_address(&self.dns, key),
        }
    }

    fn store_lookup(&self, key: String, addrs: Vec<SocketAddr>) -> Option<SocketAddr> {
        let now = Instant::now();
        if addrs.is_empty() {
            let mut cache = self.dns.write().unwrap_or_else(|poison| poison.into_inner());
            if let Some(DnsEntry::Ready { retry, touched, .. }) = cache.get_mut(&key) {
                *retry = now + DNS_FAIL_TTL;
                *touched = now;
                return None;
            }
            cache.insert(key, DnsEntry::Failed { until: now + DNS_FAIL_TTL, touched: now });
            trim_dns(&mut cache, DNS_CAP);
            return None;
        }
        remember_addresses(&self.dns, key, addrs, now)
    }

    pub fn next_ticket(&self, service: &str) -> u32 {
        next_counter(&self.rr.weighted, service, true) as u32
    }

    pub fn slot(&self, server: &CompiledServer, fail_limit: u32) -> Arc<Slot> {
        if let Some(existing) = self.cached_slot(server, fail_limit) {
            return existing;
        }
        if let Some(existing) = self.shared_slot(server, fail_limit) {
            self.remember_slot(&existing);
            return existing;
        }
        let mut slots = self.slots.write().unwrap_or_else(|poison| poison.into_inner());
        if let Some(existing) = slots.get(server.slot_key()) {
            if existing.target == server.target {
                tune_slot(existing, server.weight, fail_limit);
                let existing = existing.clone();
                drop(slots);
                self.remember_slot(&existing);
                return existing;
            }
        }
        let url: Arc<str> = Arc::from(server.url.as_str());
        let key = server.tls_slot.as_deref().map(Arc::from).unwrap_or_else(|| Arc::clone(&url));
        let mut slot = Slot::open(
            Arc::clone(&url),
            server.target.clone(),
            server.weight.max(1),
            true,
            u64::from(fail_limit.max(1)),
        );
        slot.key = Arc::clone(&key);
        let slot = Arc::new(slot);
        let replaced = slots.insert(key, slot.clone()).is_some();
        drop(slots);
        if replaced {
            self.slot_generation.fetch_add(1, Ordering::Relaxed);
        }
        self.remember_slot(&slot);
        slot
    }

    fn cached_slot(&self, server: &CompiledServer, fail_limit: u32) -> Option<Arc<Slot>> {
        SLOT_HITS.with(|hits| {
            let hits = hits.borrow();
            if hits.table != self.id || hits.generation != self.slot_generation.load(Ordering::Relaxed) {
                return None;
            }
            let slot = hits.slots.get(server.slot_key())?;
            if slot.target != server.target {
                return None;
            }
            tune_slot(slot, server.weight, fail_limit);
            Some(Arc::clone(slot))
        })
    }

    fn remember_slot(&self, slot: &Arc<Slot>) {
        SLOT_HITS.with(|hits| {
            let mut hits = hits.borrow_mut();
            let generation = self.slot_generation.load(Ordering::Relaxed);
            if hits.table != self.id || hits.generation != generation {
                hits.table = self.id;
                hits.generation = generation;
                hits.slots.clear();
            }
            hits.slots.insert(Arc::clone(&slot.key), Arc::clone(slot));
        });
    }

    fn shared_slot(&self, server: &CompiledServer, fail_limit: u32) -> Option<Arc<Slot>> {
        let slots = self.slots.read().unwrap_or_else(|poison| poison.into_inner());
        let existing = slots.get(server.slot_key())?;
        if existing.target != server.target {
            return None;
        }
        tune_slot(existing, server.weight, fail_limit);
        Some(existing.clone())
    }

    pub fn retain(&self, live: &HashSet<String>) {
        self.slots.write().unwrap_or_else(|poison| poison.into_inner()).retain(|url, _| live.contains(url.as_ref()));
        self.slot_generation.fetch_add(1, Ordering::Relaxed);
    }

    pub fn retain_services(&self, live: &HashSet<String>) {
        retain_counters(&self.rr.random, live);
        retain_counters(&self.rr.round, live);
        retain_counters(&self.rr.weighted, live);
    }

    pub fn note_ok(&self, slot: &Slot) {
        let _ = self;
        if slot.fails.load(Ordering::Relaxed) != 0 {
            slot.fails.store(0, Ordering::Relaxed);
        }
        if slot.consecutive.load(Ordering::Relaxed) != 0 {
            slot.consecutive.store(0, Ordering::Relaxed);
        }
        if slot.open_until_ms.load(Ordering::Acquire) != 0 {
            slot.open_until_ms.store(0, Ordering::Release);
        }
        if !slot.healthy.load(Ordering::Relaxed) {
            slot.healthy.store(true, Ordering::Relaxed);
        }
    }

    pub fn note_fail(&self, slot: &Slot) {
        let _ = self;
        let fails = slot.fails.fetch_add(1, Ordering::Relaxed) + 1;
        let limit = slot.fail_limit.load(Ordering::Relaxed).max(1);
        if fails >= limit {
            slot.healthy.store(false, Ordering::Relaxed);
        }
        let streak = slot.consecutive.fetch_add(1, Ordering::Relaxed) + 1;
        let now = mono_ms();
        let until = slot.open_until_ms.load(Ordering::Acquire);
        if until > now {
            return;
        }
        let half_open = until != 0;
        if fails >= limit || streak >= 5 || half_open {
            if streak >= 5 || half_open {
                slot.consecutive.store(0, Ordering::Relaxed);
            }
            slot.open_until_ms.store(now.saturating_add(15_000).max(1), Ordering::Release);
        }
    }

    pub fn try_acquire(&self, slot: &Slot, cap: usize) -> bool {
        let cap = cap.max(1);
        let mut current = slot.inflight.load(Ordering::Relaxed);
        loop {
            if current >= cap {
                return false;
            }
            match slot.inflight.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    pub fn acquire(&self, slot: &Slot) {
        slot.inflight.fetch_add(1, Ordering::Relaxed);
    }

    pub fn release(&self, slot: &Slot) {
        slot.inflight.fetch_sub(1, Ordering::Release);
        if self.waiters.load(Ordering::Acquire) > 0 {
            self.capacity.notify_one();
        }
    }
}

struct Waiting<'a> {
    table: &'a PeerTable,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.table.waiters.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct HeldPeer {
    peers: Arc<PeerTable>,
    slot: Arc<Slot>,
}

impl HeldPeer {
    pub fn new(peers: Arc<PeerTable>, slot: Arc<Slot>) -> Self {
        Self { peers, slot }
    }
}

impl Drop for HeldPeer {
    fn drop(&mut self) {
        self.peers.release(&self.slot);
    }
}

impl PeerTable {

    /// Take a free upstream slot, waiting briefly if every server is already at its cap.
    pub async fn reserve(
        &self,
        service: &str,
        strategy: Strategy,
        servers: &[Arc<Slot>],
        cap: usize,
        client_ip: IpAddr,
        sticky: Option<&str>,
        tried: &[Arc<str>],
        wait: Duration,
    ) -> Result<Arc<Slot>, bool> {
        if let Some(slot) = self.try_reserve(service, strategy, servers, cap, client_ip, sticky, tried) {
            return Ok(slot);
        }
        let full = servers.iter().any(|slot| circuit_closed(slot));
        if !full || wait.is_zero() {
            return Err(full);
        }
        self.waiters.fetch_add(1, Ordering::Release);
        let _waiting = Waiting { table: self };
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let notified = self.capacity.notified();
            if let Some(slot) = self.try_reserve(service, strategy, servers, cap, client_ip, sticky, tried) {
                return Ok(slot);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(true);
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                _ = tokio::time::sleep_until(deadline) => {
                    return self
                        .try_reserve(service, strategy, servers, cap, client_ip, sticky, tried)
                        .ok_or(true);
                }
            }
        }
    }

    fn try_reserve(
        &self,
        service: &str,
        strategy: Strategy,
        servers: &[Arc<Slot>],
        cap: usize,
        client_ip: IpAddr,
        sticky: Option<&str>,
        tried: &[Arc<str>],
    ) -> Option<Arc<Slot>> {
        let cap = cap.max(1);
        if servers.is_empty() {
            return None;
        }
        if servers.len() == 1 {
            if servers[0].inflight.load(Ordering::Relaxed) >= cap {
                return None;
            }
            let slot = self.select(service, strategy, servers, client_ip, sticky, tried)?;
            return self.try_acquire(&slot, cap).then_some(slot);
        }
        for _ in 0..servers.len() {
            if servers.iter().all(|slot| slot.inflight.load(Ordering::Relaxed) < cap) {
                let slot = self.select(service, strategy, servers, client_ip, sticky, tried)?;
                if self.try_acquire(&slot, cap) {
                    return Some(slot);
                }
                continue;
            }
            let mut open = IndexBuf::new();
            for (index, slot) in servers.iter().enumerate() {
                if slot.inflight.load(Ordering::Relaxed) < cap {
                    open.push(index);
                }
            }
            if open.is_empty() {
                return None;
            }
            let slot = self.select_open(service, strategy, servers, open.as_slice(), client_ip, sticky, tried)?;
            if self.try_acquire(&slot, cap) {
                return Some(slot);
            }
        }
        None
    }

    pub fn select(
        &self,
        service: &str,
        strategy: Strategy,
        servers: &[Arc<Slot>],
        client_ip: IpAddr,
        sticky: Option<&str>,
        tried: &[Arc<str>],
    ) -> Option<Arc<Slot>> {
        if servers.is_empty() {
            return None;
        }
        if servers.len() == 1 && tried.is_empty() && circuit_closed(&servers[0]) {
            return Some(servers[0].clone());
        }
        let candidates = candidate_indexes(servers, tried);
        if candidates.is_empty() {
            return None;
        }
        if candidates.len() == 1 {
            return Some(servers[candidates.as_slice()[0]].clone());
        }
        pick_one(service, strategy, servers, candidates.as_slice(), client_ip, sticky, &self.rr)
    }

    fn select_open(
        &self,
        service: &str,
        strategy: Strategy,
        servers: &[Arc<Slot>],
        open: &[usize],
        client_ip: IpAddr,
        sticky: Option<&str>,
        tried: &[Arc<str>],
    ) -> Option<Arc<Slot>> {
        let candidates = candidate_indexes_in(servers, open, tried);
        if candidates.is_empty() {
            return None;
        }
        if candidates.len() == 1 {
            return Some(servers[candidates.as_slice()[0]].clone());
        }
        pick_one(service, strategy, servers, candidates.as_slice(), client_ip, sticky, &self.rr)
    }
}

const INDEX_CAP: usize = 16;

struct IndexBuf {
    inline: [usize; INDEX_CAP],
    len: usize,
    heap: Vec<usize>,
}

impl IndexBuf {
    fn new() -> Self {
        Self { inline: [0; INDEX_CAP], len: 0, heap: Vec::new() }
    }

    fn push(&mut self, value: usize) {
        if self.heap.is_empty() && self.len < INDEX_CAP {
            self.inline[self.len] = value;
            self.len += 1;
            return;
        }
        if self.heap.is_empty() {
            self.heap.extend_from_slice(&self.inline[..self.len]);
        }
        self.heap.push(value);
    }

    fn as_slice(&self) -> &[usize] {
        if self.heap.is_empty() { &self.inline[..self.len] } else { &self.heap }
    }

    fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

fn candidate_indexes(servers: &[Arc<Slot>], tried: &[Arc<str>]) -> IndexBuf {
    let mut fresh = IndexBuf::new();
    let mut closed = IndexBuf::new();
    for (index, slot) in servers.iter().enumerate() {
        push_candidate(&mut fresh, &mut closed, index, slot, tried);
    }
    prefer_healthy(servers, fresh, closed)
}

fn candidate_indexes_in(servers: &[Arc<Slot>], allowed: &[usize], tried: &[Arc<str>]) -> IndexBuf {
    let mut fresh = IndexBuf::new();
    let mut closed = IndexBuf::new();
    for &index in allowed {
        push_candidate(&mut fresh, &mut closed, index, &servers[index], tried);
    }
    prefer_healthy(servers, fresh, closed)
}

fn push_candidate(fresh: &mut IndexBuf, closed: &mut IndexBuf, index: usize, slot: &Slot, tried: &[Arc<str>]) {
    if !circuit_closed(slot) {
        return;
    }
    closed.push(index);
    if !tried.iter().any(|url| url.as_ref() == slot.url.as_ref()) {
        fresh.push(index);
    }
}

fn prefer_healthy(servers: &[Arc<Slot>], fresh: IndexBuf, closed: IndexBuf) -> IndexBuf {
    let pool = if fresh.is_empty() { closed } else { fresh };
    if pool.is_empty() {
        return pool;
    }
    let all_healthy = pool.as_slice().iter().all(|&index| servers[index].healthy.load(Ordering::Relaxed));
    if all_healthy {
        return pool;
    }
    let mut healthy = IndexBuf::new();
    for &index in pool.as_slice() {
        if servers[index].healthy.load(Ordering::Relaxed) {
            healthy.push(index);
        }
    }
    if healthy.is_empty() {
        return pool;
    }
    // The circuit has closed, so one down server gets a request and can recover
    // without waiting for an active health probe.
    if let Some(&index) = pool.as_slice().iter().find(|&&index| !servers[index].healthy.load(Ordering::Relaxed)) {
        healthy.push(index);
    }
    healthy
}

impl Default for PeerTable {
    fn default() -> Self {
        Self::new()
    }
}

struct DnsKey {
    inline: [u8; 288],
    len: u16,
    heap: Option<String>,
}

impl DnsKey {
    fn as_str(&self) -> &str {
        if let Some(heap) = &self.heap {
            return heap.as_str();
        }
        std::str::from_utf8(&self.inline[..self.len as usize]).unwrap_or("")
    }
}

fn dns_key(host: &str, port: u16) -> DnsKey {
    let mut inline = [0u8; 288];
    if let Some(len) = write_dns_key(host, port, &mut inline) {
        return DnsKey { inline, len: len as u16, heap: None };
    }
    DnsKey { inline, len: 0, heap: Some(format!("{host}:{port}")) }
}

fn write_dns_key(host: &str, port: u16, buf: &mut [u8]) -> Option<usize> {
    let host_bytes = host.as_bytes();
    let mut port_buf = [0u8; 5];
    let port_bytes = format_port(port, &mut port_buf);
    let need = host_bytes.len().saturating_add(1).saturating_add(port_bytes.len());
    if need > buf.len() {
        return None;
    }
    buf[..host_bytes.len()].copy_from_slice(host_bytes);
    buf[host_bytes.len()] = b':';
    buf[host_bytes.len() + 1..need].copy_from_slice(port_bytes);
    Some(need)
}

fn format_port(port: u16, buf: &mut [u8; 5]) -> &[u8] {
    let mut value = port;
    let mut index = buf.len();
    loop {
        index -= 1;
        buf[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    &buf[index..]
}

struct SlotHits {
    table: u64,
    generation: u64,
    slots: HashMap<Arc<str>, Arc<Slot>, NameBuild>,
}

thread_local! {
    static SLOT_HITS: RefCell<SlotHits> = RefCell::new(SlotHits {
        table: 0,
        generation: 0,
        slots: HashMap::with_hasher(NameBuild),
    });
}

#[derive(Clone, Copy, Default)]
struct NameBuild;

impl BuildHasher for NameBuild {
    type Hasher = NameHasher;

    fn build_hasher(&self) -> NameHasher {
        NameHasher(0xcbf29ce484222325)
    }
}

struct NameHasher(u64);

impl Hasher for NameHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
}

fn read_slot_dns(slot: &Slot) -> Option<Option<SocketAddr>> {
    let cached = slot.dns.load();
    let cached = cached.as_ref()?;
    if cached.until <= Instant::now() {
        return None;
    }
    if cached.addrs.is_empty() {
        return Some(None);
    }
    let cursor = cached.next.fetch_add(1, Ordering::Relaxed);
    Some(Some(cached.addrs[cursor % cached.addrs.len()]))
}

fn tune_slot(slot: &Slot, weight: u32, fail_limit: u32) {
    slot.weight.store(weight.max(1), Ordering::Relaxed);
    slot.fail_limit.store(u64::from(fail_limit.max(1)), Ordering::Relaxed);
}

fn cached_address<S: BuildHasher>(cache: &RwLock<HashMap<String, DnsEntry, S>>, key: &str, now: Instant) -> Option<Option<SocketAddr>> {
    let cache = cache.read().unwrap_or_else(|poison| poison.into_inner());
    match cache.get(key) {
        Some(DnsEntry::Ready { addrs, until, next, .. }) if *until > now && !addrs.is_empty() => {
            let cursor = next.fetch_add(1, Ordering::Relaxed);
            Some(Some(addrs[cursor % addrs.len()]))
        }
        Some(DnsEntry::Failed { until, .. }) if *until > now => Some(None),
        _ => None,
    }
}

fn remember_addresses<S: BuildHasher>(
    cache: &RwLock<HashMap<String, DnsEntry, S>>,
    key: String,
    addrs: Vec<SocketAddr>,
    now: Instant,
) -> Option<SocketAddr> {
    let mut cache = cache.write().unwrap_or_else(|poison| poison.into_inner());
    if addrs.is_empty() {
        cache.insert(key, DnsEntry::Failed { until: now + DNS_FAIL_TTL, touched: now });
        trim_dns(&mut cache, DNS_CAP);
        None
    } else {
        let addr = addrs[0];
        let until = now + DNS_TTL;
        cache.insert(key, DnsEntry::Ready { addrs, until, next: AtomicUsize::new(1), touched: now, retry: until });
        trim_dns(&mut cache, DNS_CAP);
        Some(addr)
    }
}

fn stale_address<S: BuildHasher>(cache: &RwLock<HashMap<String, DnsEntry, S>>, key: &str) -> Option<SocketAddr> {
    let cache = cache.read().unwrap_or_else(|poison| poison.into_inner());
    match cache.get(key) {
        Some(DnsEntry::Ready { addrs, next, .. }) if !addrs.is_empty() => {
            let cursor = next.fetch_add(1, Ordering::Relaxed);
            Some(addrs[cursor % addrs.len()])
        }
        _ => None,
    }
}

fn system_lookup(host: &str, port: u16) -> Vec<SocketAddr> {
    (host, port).to_socket_addrs().map(|iter| iter.collect()).unwrap_or_default()
}

async fn run_lookup<F>(lookup: F, host: String, port: u16) -> Vec<SocketAddr>
where
    F: Fn(&str, u16) -> Vec<SocketAddr> + Copy + Send + 'static,
{
    let task = crate::blocking(move || lookup(&host, port));
    match tokio::time::timeout(Duration::from_secs(5), task).await {
        Ok(Ok(addrs)) => addrs,
        _ => Vec::new(),
    }
}

fn trim_dns<S: BuildHasher>(cache: &mut HashMap<String, DnsEntry, S>, cap: usize) {
    while cache.len() > cap {
        let oldest = cache
            .iter()
            .min_by_key(|(_, entry)| match entry {
                DnsEntry::Ready { touched, .. } | DnsEntry::Failed { touched, .. } => *touched,
            })
            .map(|(key, _)| key.clone());
        let Some(key) = oldest else { break };
        cache.remove(&key);
    }
}

fn next_counter(map: &arc_swap::ArcSwap<HashMap<Arc<str>, Arc<AtomicUsize>, NameBuild>>, key: &str, previous: bool) -> usize {
    let loaded = map.load();
    if let Some(counter) = loaded.get(key) {
        let current = counter.fetch_add(1, Ordering::Relaxed);
        return if previous { current } else { current.wrapping_add(1) };
    }
    drop(loaded);
    let fresh = Arc::new(AtomicUsize::new(0));
    map.rcu(|current| {
        if current.contains_key(key) {
            return Arc::clone(current);
        }
        let mut next = HashMap::with_capacity_and_hasher(current.len() + 1, NameBuild);
        next.extend(current.iter().map(|(name, counter)| (Arc::clone(name), Arc::clone(counter))));
        next.insert(Arc::from(key), Arc::clone(&fresh));
        Arc::new(next)
    });
    let counter = map.load().get(key).cloned().unwrap_or(fresh);
    let current = counter.fetch_add(1, Ordering::Relaxed);
    if previous { current } else { current.wrapping_add(1) }
}

fn retain_counters(map: &arc_swap::ArcSwap<HashMap<Arc<str>, Arc<AtomicUsize>, NameBuild>>, live: &HashSet<String>) {
    let current = map.load();
    if current.keys().all(|name| live.contains(name.as_ref())) {
        return;
    }
    drop(current);
    map.rcu(|current| {
        let mut next = HashMap::with_capacity_and_hasher(current.len(), NameBuild);
        for (name, counter) in current.iter() {
            if live.contains(name.as_ref()) {
                next.insert(Arc::clone(name), Arc::clone(counter));
            }
        }
        Arc::new(next)
    });
}

fn mono_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn circuit_closed(slot: &Slot) -> bool {
    let until = slot.open_until_ms.load(Ordering::Acquire);
    !slot.probe_blocked.load(Ordering::Relaxed) && (until == 0 || mono_ms() >= until)
}

fn pick_one(
    service: &str,
    strategy: Strategy,
    servers: &[Arc<Slot>],
    candidates: &[usize],
    client_ip: IpAddr,
    sticky: Option<&str>,
    rr: &Counters,
) -> Option<Arc<Slot>> {
    if candidates.is_empty() {
        return None;
    }
    if let Some(token) = sticky {
        if let Some(&index) = candidates.iter().find(|&&index| servers[index].sticky == token) {
            return Some(servers[index].clone());
        }
    }
    let chosen = match strategy {
        Strategy::LeastConnections => candidates.iter().copied().min_by(|&left, &right| {
            servers[left]
                .inflight
                .load(Ordering::Relaxed)
                .cmp(&servers[right].inflight.load(Ordering::Relaxed))
                .then(servers[left].url.cmp(&servers[right].url))
        })?,
        Strategy::First => candidates[0],
        Strategy::Random => {
            let ticket = next_counter(&rr.random, service, false);
            candidates[ticket % candidates.len()]
        }
        Strategy::IpHash => candidates[address_index(client_ip, service, candidates.len())],
        Strategy::RoundRobin | Strategy::Weighted | Strategy::Cookie => {
            let total: u32 = candidates.iter().map(|&index| servers[index].weight.load(Ordering::Relaxed).max(1)).sum();
            let current = next_counter(&rr.round, service, true);
            let mut rest = (current as u32) % total.max(1);
            let mut chosen = candidates[candidates.len() - 1];
            for &index in candidates {
                let weight = servers[index].weight.load(Ordering::Relaxed).max(1);
                if rest < weight {
                    chosen = index;
                    break;
                }
                rest -= weight;
            }
            chosen
        }
    };
    Some(servers[chosen].clone())
}

fn lookup_shard(key: &str) -> usize {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize) % LOOKUP_SHARDS
}

fn address_index(ip: IpAddr, service: &str, len: usize) -> usize {
    let mut hash = 0xcbf29ce484222325u64;
    let mix = |hash: &mut u64, bytes: &[u8]| {
        for byte in bytes {
            *hash ^= u64::from(*byte);
            *hash = hash.wrapping_mul(0x100000001b3);
        }
    };
    match ip {
        IpAddr::V4(ip) => mix(&mut hash, &ip.octets()),
        IpAddr::V6(ip) => mix(&mut hash, &ip.octets()),
    }
    mix(&mut hash, service.as_bytes());
    (hash as usize) % len.max(1)
}

pub fn pick_child<'a>(children: &[(&'a str, u32)], ticket: u32) -> Option<&'a str> {
    if children.is_empty() {
        return None;
    }
    let total: u32 = children.iter().map(|(_, weight)| (*weight).max(1)).sum();
    let mut rest = ticket % total.max(1);
    for (name, weight) in children {
        let weight = (*weight).max(1);
        if rest < weight {
            return Some(*name);
        }
        rest -= weight;
    }
    children.last().map(|(name, _)| *name)
}

pub fn weighted_index(weights: &[u32], ticket: u32) -> usize {
    let mut rest = ticket;
    for (index, weight) in weights.iter().enumerate() {
        let weight = (*weight).max(1);
        if rest < weight {
            return index;
        }
        rest -= weight;
    }
    weights.len().saturating_sub(1)
}

pub fn sticky_token(url: &str) -> String {
    let digest = Sha256::digest(url.as_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

impl Slot {
    #[cfg(test)]
    fn close_circuit(&self) {
        self.open_until_ms.store(0, Ordering::Release);
    }

    fn open(url: impl Into<Arc<str>>, target: UpstreamTarget, weight: u32, healthy: bool, fail_limit: u64) -> Self {
        let url = url.into();
        let sticky = sticky_token(url.as_ref());
        let literal = target.host.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, target.port));
        Self {
            key: Arc::clone(&url),
            url,
            sticky,
            target,
            weight: AtomicU32::new(weight.max(1)),
            healthy: AtomicBool::new(healthy),
            probe_blocked: AtomicBool::new(false),
            inflight: AtomicUsize::new(0),
            fails: AtomicU64::new(0),
            fail_limit: AtomicU64::new(fail_limit.max(1)),
            consecutive: AtomicU32::new(0),
            open_until_ms: AtomicU64::new(0),
            dns: arc_swap::ArcSwapOption::from(None),
            literal,
        }
    }

    #[cfg(test)]
    pub(crate) fn bare(host: &str, port: u16) -> Arc<Self> {
        Arc::new(Self::open(
            format!("http://{host}:{port}"),
            UpstreamTarget { tls: false, host: host.to_string(), port, sni: String::new() },
            1,
            true,
            2,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pinghub_config::{CompiledServer, UpstreamTarget};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, RwLock};
    use std::time::{Duration, Instant};

    static ONCE_LOOKUPS: AtomicU32 = AtomicU32::new(0);
    static SLOW_LOOKUPS: AtomicU32 = AtomicU32::new(0);
    static EMPTY_LOOKUPS: AtomicU32 = AtomicU32::new(0);
    static SHARED_LOOKUPS: AtomicU32 = AtomicU32::new(0);

    fn slot(url: &str, weight: u32, healthy: bool) -> Arc<Slot> {
        Arc::new(Slot::open(
            url,
            UpstreamTarget {
                tls: false,
                host: "127.0.0.1".into(),
                port: 1,
                sni: String::new(),
            },
            weight,
            healthy,
            2,
        ))
    }

    static SLOT_DNS_HITS: AtomicU32 = AtomicU32::new(0);

    fn slot_dns_lookup(_host: &str, port: u16) -> Vec<SocketAddr> {
        SLOT_DNS_HITS.fetch_add(1, Ordering::SeqCst);
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), port)]
    }

    #[tokio::test]
    async fn a_slot_reuses_a_dns_answer_without_the_shared_map() {
        SLOT_DNS_HITS.store(0, Ordering::SeqCst);
        let table = Arc::new(PeerTable::new());
        let named = Slot::bare("app.test", 80);
        assert!(named.literal.is_none());
        let first = table.resolve_slot_with(&named, slot_dns_lookup).await.unwrap();
        let second = table.resolve_slot_with(&named, slot_dns_lookup).await.unwrap();
        assert_eq!(first, second);
        assert_eq!(first.port(), 80);
        assert_eq!(SLOT_DNS_HITS.load(Ordering::SeqCst), 1);
        let literal = Slot::bare("127.0.0.1", 9);
        assert_eq!(literal.literal, Some("127.0.0.1:9".parse().unwrap()));
        assert_eq!(table.resolve_slot_with(&literal, slot_dns_lookup).await, Some("127.0.0.1:9".parse().unwrap()));
        let v6 = Slot::bare("2001:db8::1", 443);
        assert_eq!(v6.literal, Some("[2001:db8::1]:443".parse().unwrap()));
        assert_eq!(SLOT_DNS_HITS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_worker_reuses_an_upstream_slot_without_the_map() {
        let table = PeerTable::new();
        let server = CompiledServer {
            tls_slot: None,
            url: "http://127.0.0.1:9".into(),
            weight: 2,
            target: UpstreamTarget { tls: false, host: "127.0.0.1".into(), port: 9, sni: String::new() },
        };
        let first = table.slot(&server, 2);
        let second = table.slot(&server, 4);
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(second.weight.load(Ordering::Relaxed), 2);
        assert_eq!(second.fail_limit.load(Ordering::Relaxed), 4);
        let moved = CompiledServer {
            tls_slot: None,
            target: UpstreamTarget { port: 10, ..server.target.clone() },
            ..server.clone()
        };
        let third = table.slot(&moved, 2);
        assert!(!Arc::ptr_eq(&first, &third));
        assert_eq!(third.target.port, 10);
        table.retain(&HashSet::new());
        let again = table.slot(&server, 2);
        assert!(!Arc::ptr_eq(&third, &again));
        assert_eq!(again.target.port, 9);
    }

    #[test]
    fn a_removed_service_drops_its_cursor() {
        let table = PeerTable::new();
        assert_eq!(table.next_ticket("gone"), 0);
        assert_eq!(table.next_ticket("stay"), 0);
        assert_eq!(table.next_ticket("stay"), 1);
        let mut live = std::collections::HashSet::new();
        live.insert("stay".into());
        table.retain_services(&live);
        assert_eq!(table.next_ticket("stay"), 2);
        assert_eq!(table.next_ticket("gone"), 0);
    }

    #[test]
    fn round_robin_tickets_advance_together() {
        let table = Arc::new(PeerTable::new());
        let mut threads = Vec::new();
        for _ in 0..8 {
            let table = Arc::clone(&table);
            threads.push(std::thread::spawn(move || {
                let mut got = Vec::new();
                for _ in 0..20 {
                    got.push(table.next_ticket("app"));
                }
                got
            }));
        }
        let mut all = Vec::new();
        for thread in threads {
            all.extend(thread.join().unwrap());
        }
        all.sort();
        let expected: Vec<u32> = (0..160).collect();
        assert_eq!(all, expected);
    }

    #[test]
    fn requests_share_an_upstream_slot() {
        let table = Arc::new(PeerTable::new());
        let server = CompiledServer {
            tls_slot: None,
            url: "http://app.test:80".into(),
            weight: 3,
            target: UpstreamTarget { tls: false, host: "app.test".into(), port: 80, sni: String::new() },
        };
        let mut threads = Vec::new();
        for _ in 0..8 {
            let table = Arc::clone(&table);
            let server = server.clone();
            threads.push(std::thread::spawn(move || table.slot(&server, 2)));
        }
        let slots: Vec<_> = threads.into_iter().map(|thread| thread.join().unwrap()).collect();
        assert!(slots.windows(2).all(|pair| Arc::ptr_eq(&pair[0], &pair[1])));
        assert!(Arc::ptr_eq(&slots[0].url, &slots[1].url));
        let shared = Arc::strong_count(&slots[0].url);
        assert!(shared >= 2);
        let logged = Arc::clone(&slots[0].url);
        assert_eq!(Arc::strong_count(&logged), shared + 1);
        assert_eq!(slots[0].weight.load(Ordering::Relaxed), 3);
        let moved = CompiledServer {
            tls_slot: None,
            url: server.url.clone(),
            weight: 1,
            target: UpstreamTarget { tls: false, host: "app.test".into(), port: 81, sni: String::new() },
        };
        let replaced = table.slot(&moved, 2);
        assert!(!Arc::ptr_eq(&slots[0], &replaced));
        assert_eq!(replaced.target.port, 81);
    }

    #[test]
    fn pick_child_follows_the_weight() {
        let children = [("app", 1u32), ("next", 3)];
        assert_eq!(pick_child(&children, 0), Some("app"));
        assert_eq!(pick_child(&children, 1), Some("next"));
        assert_eq!(pick_child(&children, 3), Some("next"));
    }

    #[test]
    fn the_quieter_upstream_is_chosen() {
        let table = PeerTable::new();
        let busy = slot("http://busy", 1, true);
        let quiet = slot("http://quiet", 1, true);
        busy.inflight.store(4, Ordering::Relaxed);
        let picked = table
            .select(
                "app",
                Strategy::LeastConnections,
                &[busy, quiet],
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                None,
                &[],
            )
            .unwrap();
        assert_eq!(picked.url.as_ref(), "http://quiet");
    }

    #[test]
    fn a_release_with_nobody_waiting_leaves_the_queue_idle() {
        let table = PeerTable::new();
        let slot = slot("http://only", 1, true);
        table.acquire(&slot);
        table.release(&slot);
        assert_eq!(slot.inflight.load(Ordering::Relaxed), 0);
        assert_eq!(table.waiters.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_request_is_woken_when_a_slot_frees() {
        let table = Arc::new(PeerTable::new());
        let upstream = slot("http://only", 1, true);
        assert!(table.try_acquire(&upstream, 1));
        let waiting = {
            let table = Arc::clone(&table);
            let upstream = Arc::clone(&upstream);
            tokio::spawn(async move {
                let got = table
                    .reserve(
                        "app",
                        Strategy::RoundRobin,
                        &[upstream],
                        1,
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        None,
                        &[],
                        Duration::from_millis(200),
                    )
                    .await
                    .expect("woken");
                (tokio::time::Instant::now(), got)
            })
        };
        while table.waiters.load(Ordering::Acquire) == 0 {
            assert!(!waiting.is_finished());
            tokio::task::yield_now().await;
        }
        let released = tokio::time::Instant::now();
        table.release(&upstream);
        let (resumed, got) = waiting.await.unwrap();
        assert_eq!(released, resumed, "the queue advanced through a timer despite the release notification");
        assert!(Arc::ptr_eq(&got, &upstream));
        assert_eq!(table.waiters.load(Ordering::Relaxed), 0);
        table.release(&got);
    }

    #[tokio::test]
    async fn a_single_upstream_is_reserved_on_its_own() {
        let peers = Arc::new(PeerTable::new());
        let upstream = slot("http://only", 1, true);
        let got = peers
            .reserve("app", Strategy::RoundRobin, &[upstream.clone()], 4, IpAddr::V4(Ipv4Addr::LOCALHOST), None, &[], Duration::ZERO)
            .await
            .expect("reserved");
        assert_eq!(got.url.as_ref(), "http://only");
        assert_eq!(upstream.inflight.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_full_upstream_is_skipped_for_the_open_one() {
        let peers = Arc::new(PeerTable::new());
        let full = slot("http://full", 1, true);
        let open = slot("http://open", 1, true);
        full.inflight.store(2, Ordering::Relaxed);
        let got = peers
            .reserve(
                "app",
                Strategy::RoundRobin,
                &[full.clone(), open.clone()],
                2,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                None,
                &[],
                Duration::ZERO,
            )
            .await
            .expect("reserved");
        assert_eq!(got.url.as_ref(), "http://open");
        assert_eq!(open.inflight.load(Ordering::Relaxed), 1);
        assert_eq!(full.inflight.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn a_full_upstream_stays_out_of_the_open_choice() {
        let peers = Arc::new(PeerTable::new());
        let full = slot("http://full", 1, true);
        let seen = slot("http://tried", 1, true);
        let left = slot("http://left", 1, true);
        full.inflight.store(1, Ordering::Relaxed);
        let got = peers
            .reserve(
                "app",
                Strategy::First,
                &[full.clone(), seen.clone(), left.clone()],
                1,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                None,
                &[Arc::clone(&seen.url)],
                Duration::ZERO,
            )
            .await
            .expect("reserved");
        assert_eq!(got.url.as_ref(), "http://left");
        assert_eq!(full.inflight.load(Ordering::Relaxed), 1);
        assert_eq!(seen.inflight.load(Ordering::Relaxed), 0);
        assert_eq!(left.inflight.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn two_healthy_upstreams_take_turns() {
        let table = PeerTable::new();
        let left = slot("http://a", 1, true);
        let right = slot("http://b", 1, true);
        let first = table
            .select("app", Strategy::RoundRobin, &[left.clone(), right.clone()], IpAddr::V4(Ipv4Addr::LOCALHOST), None, &[])
            .expect("first");
        let second = table
            .select("app", Strategy::RoundRobin, &[left, right], IpAddr::V4(Ipv4Addr::LOCALHOST), None, &[])
            .expect("second");
        assert_eq!(first.url.as_ref(), "http://a");
        assert_eq!(second.url.as_ref(), "http://b");
    }

    #[tokio::test]
    async fn a_dropped_request_frees_its_upstream_slot() {
        let peers = Arc::new(PeerTable::new());
        let upstream = slot("http://app", 1, true);
        let first = peers
            .reserve("app", Strategy::First, &[upstream.clone()], 1, IpAddr::V4(Ipv4Addr::LOCALHOST), None, &[], Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(upstream.inflight.load(Ordering::Relaxed), 1);
        drop(HeldPeer { peers: Arc::clone(&peers), slot: first });
        assert_eq!(upstream.inflight.load(Ordering::Relaxed), 0);
        assert!(peers
            .reserve("app", Strategy::First, &[upstream], 1, IpAddr::V4(Ipv4Addr::LOCALHOST), None, &[], Duration::ZERO)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn a_full_upstream_takes_the_next_request_when_a_slot_frees() {
        let table = PeerTable::new();
        let busy = slot("http://busy", 1, true);
        busy.inflight.store(1, Ordering::Relaxed);
        let waiting = slot("http://busy", 1, true);
        waiting.inflight.store(1, Ordering::Relaxed);
        let table = Arc::new(table);
        let released = Arc::clone(&busy);
        let notifier = Arc::clone(&table);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            notifier.release(&released);
        });
        let started = Instant::now();
        let got = table
            .reserve(
                "app",
                Strategy::RoundRobin,
                &[busy.clone()],
                1,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                None,
                &[],
                Duration::from_millis(200),
            )
            .await;
        assert!(got.is_ok());
        assert!(started.elapsed() < Duration::from_millis(150));
        assert_eq!(busy.inflight.load(Ordering::Relaxed), 1);
        let still = table
            .reserve(
                "app",
                Strategy::RoundRobin,
                &[waiting],
                1,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                None,
                &[],
                Duration::from_millis(40),
            )
            .await;
        assert!(still.is_err());
    }

    #[test]
    fn a_failure_is_counted_on_the_slot_itself() {
        let table = PeerTable::new();
        let upstream = slot("http://gone", 1, true);
        upstream.fail_limit.store(2, Ordering::Relaxed);
        table.note_fail(&upstream);
        table.note_fail(&upstream);
        assert!(!upstream.healthy.load(Ordering::Relaxed));
        table.note_ok(&upstream);
        assert!(upstream.healthy.load(Ordering::Relaxed));
        assert_eq!(upstream.fails.load(Ordering::Relaxed), 0);
        assert_eq!(upstream.consecutive.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_down_server_stays_out_until_its_circuit_closes() {
        let table = PeerTable::new();
        let sick = slot("http://sick", 1, true);
        let fine = slot("http://fine", 1, true);
        sick.fail_limit.store(2, Ordering::Relaxed);
        table.note_fail(&sick);
        table.note_fail(&sick);
        assert!(!sick.healthy.load(Ordering::Relaxed));
        let servers = vec![Arc::clone(&sick), Arc::clone(&fine)];
        let pick = |tried: &[Arc<str>]| {
            table.select("app", Strategy::RoundRobin, &servers, IpAddr::V4(Ipv4Addr::LOCALHOST), None, tried)
        };
        for _ in 0..6 {
            assert_eq!(pick(&[]).unwrap().url.as_ref(), "http://fine");
        }
        sick.close_circuit();
        let mut saw_sick = false;
        let mut saw_fine = false;
        for _ in 0..8 {
            match pick(&[]).unwrap().url.as_ref() {
                "http://sick" => saw_sick = true,
                "http://fine" => saw_fine = true,
                other => panic!("unexpected upstream {other}"),
            }
        }
        assert!(saw_sick && saw_fine);
    }

    #[test]
    fn five_connect_failures_open_the_circuit() {
        let table = PeerTable::new();
        let server = CompiledServer {
            tls_slot: None,
            url: "http://127.0.0.1:9".into(),
            weight: 1,
            target: UpstreamTarget { tls: false, host: "127.0.0.1".into(), port: 9, sni: String::new() },
        };
        let slot = table.slot(&server, 5);
        for _ in 0..5 {
            table.note_fail(&slot);
        }
        let picked = table.select("app", Strategy::RoundRobin, &[Arc::clone(&slot)], IpAddr::V4(Ipv4Addr::LOCALHOST), None, &[]);
        assert!(picked.is_none());
        table.note_ok(&slot);
        let again = table.select("app", Strategy::RoundRobin, &[slot], IpAddr::V4(Ipv4Addr::LOCALHOST), None, &[]);
        assert!(again.is_some());
    }

    #[test]
    fn a_repeated_ticket_reuses_the_counter() {
        let table = PeerTable::new();
        assert_eq!(table.next_ticket("app"), 0);
        assert_eq!(table.next_ticket("app"), 1);
        assert_eq!(table.next_ticket("other"), 0);
    }

    #[test]
    fn weight_ticket_walks_the_heavier_server() {
        assert_eq!(weighted_index(&[1, 3], 0), 0);
        assert_eq!(weighted_index(&[1, 3], 1), 1);
        assert_eq!(weighted_index(&[1, 3], 3), 1);
    }

    #[test]
    fn fail_open_when_every_server_is_marked_down() {
        let table = PeerTable::new();
        let servers = vec![slot("http://down", 1, false)];
        let picked = table.select(
            "app",
            Strategy::RoundRobin,
            &servers,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None,
            &[],
        );
        assert_eq!(picked.unwrap().url.as_ref(), "http://down");
    }

    #[test]
    fn sticky_cookie_pins_the_same_server() {
        let table = PeerTable::new();
        let servers = vec![slot("http://a", 1, true), slot("http://b", 1, true)];
        let token = sticky_token("http://b");
        let picked = table.select(
            "app",
            Strategy::Cookie,
            &servers,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some(&token),
            &[],
        );
        assert_eq!(picked.unwrap().url.as_ref(), "http://b");
    }

    #[test]
    fn an_address_hash_stays_on_the_same_server() {
        let table = PeerTable::new();
        let servers = vec![slot("http://a", 1, true), slot("http://b", 1, true)];
        let client = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let other = IpAddr::V6("2001:db8::1".parse().unwrap());
        let first = table.select("app", Strategy::IpHash, &servers, client, None, &[]).unwrap();
        let second = table.select("app", Strategy::IpHash, &servers, client, None, &[]).unwrap();
        assert_eq!(first.url, second.url);
        assert_eq!(super::address_index(client, "app", 2), super::address_index(client, "app", 2));
        assert!(super::address_index(other, "app", 2) < 2);
        assert_ne!(super::address_index(client, "app", 1 << 16), super::address_index(other, "app", 1 << 16));
    }

    fn cached_or_lookup(
        cache: &RwLock<HashMap<String, super::DnsEntry>>,
        key: &str,
        now: Instant,
        lookups: &mut usize,
        lookup: impl FnOnce() -> Vec<SocketAddr>,
    ) -> Option<SocketAddr> {
        if let Some(found) = super::cached_address(cache, key, now) {
            return found;
        }
        *lookups += 1;
        super::remember_addresses(cache, key.to_string(), lookup(), now)
    }

    #[test]
    fn an_address_is_reused_until_the_ttl_and_a_failure_is_remembered() {
        let cache = RwLock::new(HashMap::new());
        let now = Instant::now();
        let mut lookups = 0;
        let first = cached_or_lookup(&cache, "app", now, &mut lookups, || vec!["127.0.0.1:9".parse().unwrap(), "127.0.0.2:9".parse().unwrap()]);
        let second = cached_or_lookup(&cache, "app", now + Duration::from_secs(10), &mut lookups, || panic!("lookup during ttl"));
        assert_eq!(first, Some("127.0.0.1:9".parse().unwrap()));
        assert_eq!(second, Some("127.0.0.2:9".parse().unwrap()));
        assert_eq!(lookups, 1);
        let again = cached_or_lookup(&cache, "app", now + Duration::from_secs(31), &mut lookups, || vec!["127.0.0.3:9".parse().unwrap()]);
        assert_eq!(again, Some("127.0.0.3:9".parse().unwrap()));
        assert_eq!(lookups, 2);
        let failed = cached_or_lookup(&cache, "down", now, &mut lookups, || Vec::new());
        let still = cached_or_lookup(&cache, "down", now + Duration::from_millis(200), &mut lookups, || panic!("negative ttl"));
        assert_eq!(failed, None);
        assert_eq!(still, None);
        assert_eq!(lookups, 3);
        let cache = RwLock::new(HashMap::new());
        let now = Instant::now();
        super::remember_addresses(&cache, "a".into(), vec!["127.0.0.1:1".parse().unwrap()], now);
        super::remember_addresses(&cache, "b".into(), vec!["127.0.0.1:2".parse().unwrap()], now + Duration::from_millis(1));
        super::remember_addresses(&cache, "c".into(), vec!["127.0.0.1:3".parse().unwrap()], now + Duration::from_millis(2));
        super::trim_dns(&mut cache.write().unwrap(), 2);
        assert!(super::cached_address(&cache, "a", now).is_none());
        assert!(super::cached_address(&cache, "c", now).is_some());
    }

    #[test]
    fn cached_dns_hits_share_the_map() {
        let cache = Arc::new(RwLock::new(HashMap::new()));
        let now = Instant::now();
        super::remember_addresses(&cache, "app".into(), vec!["127.0.0.1:9".parse().unwrap(), "127.0.0.2:9".parse().unwrap()], now);
        let mut threads = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            threads.push(std::thread::spawn(move || {
                for _ in 0..40 {
                    assert!(super::cached_address(&cache, "app", now).unwrap().is_some());
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
    }

    fn refuse_lookup(_host: &str, _port: u16) -> Vec<SocketAddr> {
        panic!("an address literal must not ask DNS");
    }

    #[tokio::test]
    async fn a_literal_address_does_not_use_dns() {
        let table = Arc::new(PeerTable::new());
        assert_eq!(table.resolve_with("127.0.0.1", 9, refuse_lookup).await, Some("127.0.0.1:9".parse().unwrap()));
    }

    fn once_lookup(_host: &str, port: u16) -> Vec<SocketAddr> {
        ONCE_LOOKUPS.fetch_add(1, Ordering::SeqCst);
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)), port)]
    }

    #[test]
    fn a_dns_key_stays_on_the_stack() {
        let key = dns_key("origin.test", 8080);
        assert!(key.heap.is_none());
        assert_eq!(key.as_str(), "origin.test:8080");
        assert_eq!(dns_key("origin.test", 80).as_str(), "origin.test:80");
        assert_eq!(dns_key("origin.test", 65535).as_str(), "origin.test:65535");
        assert!(dns_key(&"a".repeat(300), 80).heap.is_some());
    }

    #[tokio::test]
    async fn a_cancelled_lookup_does_not_stick() {
        let table = Arc::new(PeerTable::new());
        assert!(matches!(table.begin_lookup("app.test:80"), LookupRole::Lead));
        drop(EndLookup { table: Arc::clone(&table), key: "app.test:80".into() });
        assert!(matches!(table.begin_lookup("app.test:80"), LookupRole::Lead));
    }

    #[test]
    fn dns_lookups_for_different_names_do_not_share_one_flight() {
        let table = PeerTable::new();
        for index in 0..16 {
            assert!(matches!(table.begin_lookup(&format!("n{index}.test:80")), LookupRole::Lead));
        }
        assert!(matches!(table.begin_lookup("n0.test:80"), LookupRole::Wait(_)));
        for index in 0..16 {
            table.finish_lookup(&format!("n{index}.test:80"));
        }
        assert!(matches!(table.begin_lookup("again.test:80"), LookupRole::Lead));
        table.finish_lookup("again.test:80");
        table.finish_lookup("again.test:80");
        assert!(matches!(table.begin_lookup("again.test:80"), LookupRole::Lead));
    }

    #[tokio::test]
    async fn a_cached_name_is_not_looked_up_again() {
        ONCE_LOOKUPS.store(0, Ordering::SeqCst);
        let table = Arc::new(PeerTable::new());
        let first = table.resolve_with("app.test", 80, once_lookup).await;
        let second = table.resolve_with("app.test", 80, once_lookup).await;
        assert_eq!(first, Some("203.0.113.8:80".parse().unwrap()));
        assert_eq!(second, first);
        assert_eq!(ONCE_LOOKUPS.load(Ordering::SeqCst), 1);
    }

    fn slow_lookup(_host: &str, port: u16) -> Vec<SocketAddr> {
        SLOW_LOOKUPS.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(200));
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), port)]
    }

    #[tokio::test]
    async fn an_expired_name_is_served_while_its_refresh_runs_off_the_worker() {
        SLOW_LOOKUPS.store(0, Ordering::SeqCst);
        let table = Arc::new(PeerTable::new());
        super::remember_addresses(
            &table.dns,
            "app.test:80".into(),
            vec!["203.0.113.5:80".parse().unwrap()],
            Instant::now() - Duration::from_secs(60),
        );
        let started = Instant::now();
        let addr = table.resolve_with("app.test", 80, slow_lookup).await;
        assert_eq!(addr, Some("203.0.113.5:80".parse().unwrap()));
        assert!(started.elapsed() < Duration::from_millis(50), "the request waited for DNS");
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(SLOW_LOOKUPS.load(Ordering::SeqCst), 1);
        assert_eq!(
            super::cached_address(&table.dns, "app.test:80", Instant::now()),
            Some(Some("203.0.113.9:80".parse().unwrap()))
        );
    }

    fn empty_lookup(_host: &str, _port: u16) -> Vec<SocketAddr> {
        EMPTY_LOOKUPS.fetch_add(1, Ordering::SeqCst);
        Vec::new()
    }

    #[tokio::test]
    async fn a_failed_refresh_keeps_the_last_address() {
        EMPTY_LOOKUPS.store(0, Ordering::SeqCst);
        let table = Arc::new(PeerTable::new());
        super::remember_addresses(
            &table.dns,
            "keep.test:80".into(),
            vec!["203.0.113.5:80".parse().unwrap()],
            Instant::now() - Duration::from_secs(60),
        );
        let first = table.resolve_with("keep.test", 80, empty_lookup).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let second = table.resolve_with("keep.test", 80, empty_lookup).await;
        assert_eq!(first, Some("203.0.113.5:80".parse().unwrap()));
        assert_eq!(second, first);
        assert_eq!(EMPTY_LOOKUPS.load(Ordering::SeqCst), 1);
    }

    fn shared_lookup(_host: &str, port: u16) -> Vec<SocketAddr> {
        SHARED_LOOKUPS.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(150));
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), port)]
    }

    #[tokio::test]
    async fn one_lookup_serves_every_waiter() {
        SHARED_LOOKUPS.store(0, Ordering::SeqCst);
        let table = Arc::new(PeerTable::new());
        let left = Arc::clone(&table);
        let right = Arc::clone(&table);
        let started = Instant::now();
        let (first, second) = tokio::join!(
            left.resolve_with("new.test", 80, shared_lookup),
            right.resolve_with("new.test", 80, shared_lookup),
        );
        assert_eq!(first, Some("203.0.113.7:80".parse().unwrap()));
        assert_eq!(second, first);
        assert_eq!(SHARED_LOOKUPS.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < Duration::from_millis(400), "the waiters looked up one after another");
    }

    #[test]
    fn a_full_upstream_refuses_another_request() {
        let table = PeerTable::new();
        let server = CompiledServer {
            tls_slot: None,
            url: "http://127.0.0.1:9".into(),
            weight: 1,
            target: UpstreamTarget { tls: false, host: "127.0.0.1".into(), port: 9, sni: String::new() },
        };
        let slot = table.slot(&server, 2);
        assert!(table.try_acquire(&slot, 1));
        assert!(!table.try_acquire(&slot, 1));
        table.release(&slot);
        assert!(table.try_acquire(&slot, 1));
    }
}
