//! Live admission counters. A policy change affects new work and existing
//! permits keep their accounting until their requests or connections finish.
use std::collections::{HashMap, hash_map::RandomState};
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use pinghub_config::{
    CompiledOverrides, CompiledSnapshot, ConcurrentOverride, OverrideCapacity, OverrideHold,
    SourceAddresses, TrafficLimit,
};
use pinghub_observe::{Metrics, ProtectionEvent};
use tokio::sync::watch;

const CLIENT_SLOTS: usize = 16;
const CLIENT_TABLE: usize = 4096;

pub struct CountHold(Arc<AtomicU32>);

impl Drop for CountHold {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

pub fn room(open: &AtomicU32, limit: Option<u32>) -> bool {
    open.load(Ordering::Acquire) < limit.unwrap_or(u32::MAX)
}

pub fn claim_count(open: &Arc<AtomicU32>, limit: Option<u32>) -> Option<CountHold> {
    let limit = limit.unwrap_or(u32::MAX);
    let mut current = open.load(Ordering::Relaxed);
    loop {
        if current >= limit {
            return None;
        }
        match open.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Some(CountHold(Arc::clone(open))),
            Err(actual) => current = actual,
        }
    }
}

pub struct Admission {
    open: Arc<AtomicU32>,
    clients: Arc<ClientBook>,
}

pub struct Permit {
    _process: CountHold,
    clients: Arc<ClientBook>,
    client: Option<ClientHold>,
    _overrides: Option<Box<OverrideHolds>>,
}

impl Admission {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            open: Arc::new(AtomicU32::new(0)),
            clients: Arc::new(ClientBook::new()),
        })
    }

    pub fn try_acquire(&self, limit: Option<u32>) -> Option<Permit> {
        Some(Permit {
            _process: claim_count(&self.open, limit)?,
            clients: self.clients.clone(),
            client: None,
            _overrides: None,
        })
    }

    #[cfg(test)]
    fn open(&self) -> u32 {
        self.open.load(Ordering::Relaxed)
    }
}

impl Permit {
    pub fn claim_client(&mut self, ip: IpAddr, limit: Option<u32>) -> Result<(), ClientRejection> {
        if self.client.is_none() {
            self.client = Some(self.clients.claim(ip, limit)?);
        }
        Ok(())
    }

    pub(crate) fn claim_client_with_overrides(
        &mut self,
        ip: IpAddr,
        limit: Option<u32>,
        policy: &CompiledOverrides<ConcurrentOverride>,
        sources: SourceAddresses,
    ) -> Result<(), ProtectionEvent> {
        if self.client.is_none() {
            let event = ProtectionEvent::InFlightRequestsPerIp;
            let (client, overrides) = claim_with_overrides(policy, sources, event,
                |address, limit| address != ip.to_canonical() || self.clients.room(ip, limit),
                |selection| {
                    let limit = match selection {
                        Some((address, limit)) if address == ip.to_canonical() => limit,
                        Some(_) => None,
                        None => limit,
                    };
                    self.clients.claim(ip, limit).map_err(|error| client_event(error, event))
                },
            )?;
            self.client = Some(client);
            self._overrides = overrides;
        }
        Ok(())
    }
}

struct OverrideHolds {
    _enforced: Option<OverrideHold>,
    _observed: Option<OverrideHold>,
}

fn client_event(error: ClientRejection, limit: ProtectionEvent) -> ProtectionEvent {
    match error {
        ClientRejection::Limit => limit,
        ClientRejection::Table => ProtectionEvent::ClientTableFull,
    }
}

fn claim_with_overrides<T>(
    policy: &CompiledOverrides<ConcurrentOverride>,
    sources: SourceAddresses,
    event: ProtectionEvent,
    room: impl FnOnce(IpAddr, Option<u32>) -> bool,
    claim: impl FnOnce(Option<(IpAddr, Option<u32>)>) -> Result<T, ProtectionEvent>,
) -> Result<(T, Option<Box<OverrideHolds>>), ProtectionEvent> {
    let selected = policy.select(sources);
    let per_ip = |limits: ConcurrentOverride| TrafficLimit::resolve(Some(limits.per_ip), u32::MAX);
    let observed = selected.observe.and_then(|(rule, address)| {
        if !room(address, per_ip(rule.limits)) {
            return None;
        }
        rule.runtime.try_hold(address, rule.limits).ok()
    });
    let mut enforced = None;
    let result = if let Some((rule, address)) = selected.enforce {
        let result = rule.runtime.try_hold(address, rule.limits).map_err(|error| match error {
            OverrideCapacity::PerIp => event,
            OverrideCapacity::Total => ProtectionEvent::SourceOverrideCapacity,
            OverrideCapacity::ClientTable => ProtectionEvent::ClientTableFull,
        }).and_then(|hold| {
            let admitted = claim(Some((address, per_ip(rule.limits))))?;
            enforced = Some(hold);
            Ok(admitted)
        });
        rule.runtime.record(result.is_ok());
        result
    } else {
        claim(None)
    };
    if let Some((rule, _)) = selected.observe {
        rule.runtime.observe(result.is_ok(), observed.is_some());
    }
    let holds = if enforced.is_some() || observed.is_some() {
        Some(Box::new(OverrideHolds { _enforced: enforced, _observed: observed }))
    } else {
        None
    };
    result.map(|admitted| (admitted, holds))
}

pub(crate) struct ClientBook {
    shards: [Mutex<HashMap<IpAddr, u32>>; CLIENT_SLOTS],
    hasher: RandomState,
    distinct: AtomicUsize,
    table: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ClientRejection {
    Limit,
    Table,
}

impl ClientBook {
    fn new() -> Self {
        Self::with_table(CLIENT_TABLE)
    }

    pub(crate) fn with_table(table: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            hasher: RandomState::new(),
            distinct: AtomicUsize::new(0),
            table,
        }
    }

    pub(crate) fn claim(self: &Arc<Self>, ip: IpAddr, limit: Option<u32>) -> Result<ClientHold, ClientRejection> {
        let mut counts = self.shard(ip);
        let limit = limit.unwrap_or(u32::MAX);
        if let Some(count) = counts.get_mut(&ip) {
            if *count >= limit {
                return Err(ClientRejection::Limit);
            }
            *count += 1;
        } else {
            self.distinct
                .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |current| (current < self.table).then_some(current + 1))
                .map_err(|_| ClientRejection::Table)?;
            counts.insert(ip, 1);
        }
        Ok(ClientHold { book: Arc::clone(self), ip })
    }

    fn room(&self, ip: IpAddr, limit: Option<u32>) -> bool {
        limit.is_none_or(|limit| self.shard(ip).get(&ip).copied().unwrap_or(0) < limit)
    }

    fn shard(&self, ip: IpAddr) -> std::sync::MutexGuard<'_, HashMap<IpAddr, u32>> {
        self.shards[(self.hasher.hash_one(ip) as usize) % CLIENT_SLOTS]
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

pub(crate) struct ClientHold {
    book: Arc<ClientBook>,
    ip: IpAddr,
}

impl Drop for ClientHold {
    fn drop(&mut self) {
        let mut counts = self.book.shard(self.ip);
        if let Some(count) = counts.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.ip);
                self.book.distinct.fetch_sub(1, Ordering::Release);
            }
        }
    }
}

pub(crate) struct Connections {
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    listeners: Mutex<HashMap<SocketAddr, Weak<ListenerAdmission>>>,
    clients: Arc<ClientBook>,
    default_per_ip: u32,
    metrics: Option<Arc<Metrics>>,
}

impl Connections {
    pub(crate) fn new(snapshot: Arc<ArcSwap<CompiledSnapshot>>, default_per_ip: u32, metrics: Option<Arc<Metrics>>) -> Self {
        Self {
            snapshot,
            listeners: Mutex::new(HashMap::new()),
            clients: Arc::new(ClientBook::new()),
            default_per_ip,
            metrics,
        }
    }

    pub(crate) fn listener(&self, address: SocketAddr) -> Arc<ListenerAdmission> {
        let mut listeners = self.listeners.lock().unwrap_or_else(|error| error.into_inner());
        listeners.retain(|_, entry| entry.strong_count() > 0);
        if let Some(entry) = listeners.get(&address).and_then(Weak::upgrade) {
            return entry;
        }
        let entry = Arc::new(ListenerAdmission {
            snapshot: self.snapshot.clone(),
            address,
            label: Arc::from(address.to_string()),
            open: Arc::new(AtomicU32::new(0)),
            process_clients: self.clients.clone(),
            listener_clients: Arc::new(ClientBook::new()),
            default_per_ip: self.default_per_ip,
            metrics: self.metrics.clone(),
        });
        listeners.insert(address, Arc::downgrade(&entry));
        entry
    }
}

pub(crate) struct ListenerAdmission {
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    address: SocketAddr,
    label: Arc<str>,
    open: Arc<AtomicU32>,
    process_clients: Arc<ClientBook>,
    listener_clients: Arc<ClientBook>,
    default_per_ip: u32,
    metrics: Option<Arc<Metrics>>,
}

#[derive(Clone, Copy)]
pub(crate) enum ConnectionProtocol {
    HttpTcp,
    Quic,
    Tunnel,
}

impl ConnectionProtocol {
    pub(crate) fn event(self) -> ProtectionEvent {
        match self {
            Self::HttpTcp => ProtectionEvent::TcpCapacity,
            Self::Quic => ProtectionEvent::QuicCapacity,
            Self::Tunnel => ProtectionEvent::TunnelCapacity,
        }
    }
}

pub(crate) struct ConnectionPolicy {
    pub(crate) process_total: Option<u32>,
    listener_total: Option<u32>,
    listener_per_ip: Option<TrafficLimit>,
    overrides: Option<Arc<CompiledOverrides<ConcurrentOverride>>>,
    process_per_ip: Option<u32>,
}

impl ListenerAdmission {
    pub(crate) fn quic_requests(&self, default: u32) -> Option<u32> {
        TrafficLimit::resolve(self.snapshot.load().config.traffic_protection.quic_requests, default)
    }

    pub(crate) fn metrics(&self) -> Option<&Metrics> {
        self.metrics.as_deref()
    }

    pub(crate) fn record(&self, event: ProtectionEvent) {
        if let Some(metrics) = &self.metrics {
            metrics.record_scoped_protection(event, self.label.clone());
        }
    }

    pub(crate) fn policy(&self, protocol: ConnectionProtocol, default_total: u32) -> ConnectionPolicy {
        let snapshot = self.snapshot.load();
        let protection = &snapshot.config.traffic_protection;
        let protocol_limit = match protocol {
            ConnectionProtocol::HttpTcp => protection.tcp_connections,
            ConnectionProtocol::Quic => protection.quic_connections,
            ConnectionProtocol::Tunnel => protection.tunnel_connections,
        };
        let listener = snapshot
            .listeners
            .get(&self.address.port())
            .and_then(|names| names.iter().filter_map(|name| snapshot.entry_points.get(name.as_ref()))
                .find(|entry| entry.listen == self.address))
            .map(|entry| &entry.connection_limits);
        let process_per_ip = match protocol {
            ConnectionProtocol::Tunnel => protection.connections_per_ip.and_then(|policy| TrafficLimit::resolve(Some(policy), 0)),
            _ => TrafficLimit::resolve(protection.connections_per_ip, self.default_per_ip),
        };
        ConnectionPolicy {
            process_total: TrafficLimit::resolve(protocol_limit, default_total),
            listener_total: TrafficLimit::resolve(listener.and_then(|limits| limits.total), u32::MAX),
            listener_per_ip: listener.and_then(|limits| limits.per_ip),
            overrides: if matches!(protocol, ConnectionProtocol::Quic) {
                None
            } else {
                listener.and_then(|limits| limits.source_overrides.compiled()).cloned()
            },
            process_per_ip,
        }
    }

    pub(crate) fn room(&self, policy: &ConnectionPolicy) -> bool {
        room(&self.open, policy.listener_total)
    }

    pub(crate) fn claim_total(self: &Arc<Self>, policy: &ConnectionPolicy) -> Option<ListenerHold> {
        Some(ListenerHold {
            _slot: claim_count(&self.open, policy.listener_total)?,
            _admission: self.clone(),
        })
    }

    /// A listener may finish accept while another listener fills the shared
    /// pool. Keep at most that one socket waiting for admission in this loop.
    pub(crate) async fn claim_tcp(
        self: &Arc<Self>,
        open: &Arc<AtomicU32>,
        protocol: ConnectionProtocol,
        default_total: u32,
        stop: &mut watch::Receiver<bool>,
        release: &AtomicBool,
    ) -> Option<(CountHold, ListenerHold, ConnectionPolicy)> {
        let mut previous = None;
        loop {
            if *stop.borrow() || crate::inherit::released(release) {
                return None;
            }
            let policy = self.policy(protocol, default_total);
            let event = if let Some(process) = claim_count(open, policy.process_total) {
                if let Some(listener) = self.claim_total(&policy) {
                    return Some((process, listener, policy));
                }
                ProtectionEvent::ListenerCapacity
            } else {
                protocol.event()
            };
            if previous != Some(event) {
                self.record(event);
                previous = Some(event);
            }
            tokio::select! {
                _ = stop.changed() => return None,
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
    }

    pub(crate) fn claim_client(
        &self,
        ip: IpAddr,
        policy: &ConnectionPolicy,
    ) -> Result<ConnectionClients, ProtectionEvent> {
        self.claim_client_from(ip, None, policy)
    }

    pub(crate) fn claim_client_from(
        &self,
        peer: IpAddr,
        proxy_client: Option<IpAddr>,
        policy: &ConnectionPolicy,
    ) -> Result<ConnectionClients, ProtectionEvent> {
        let ip = proxy_client.unwrap_or(peer);
        let event = ProtectionEvent::ConnectionsPerIp;
        let claim = |selection| {
            let (process, listener) = match selection {
                Some((address, limit)) if address == ip.to_canonical() => (None, limit),
                Some(_) => (None, None),
                None => match policy.listener_per_ip {
                    None => (policy.process_per_ip, None),
                    Some(limit) => (None, TrafficLimit::resolve(Some(limit), 0)),
                },
            };
            let global = self.process_clients.claim(ip, process).map_err(|error| client_event(error, event))?;
            let local = self.listener_clients.claim(ip, listener).map_err(|error| client_event(error, event))?;
            Ok((global, local))
        };
        let (clients, overrides) = if let Some(rules) = &policy.overrides {
            let sources = SourceAddresses { peer: Some(peer), proxy_client, forwarded_client: None };
            claim_with_overrides(rules, sources, event,
                |address, limit| address != ip.to_canonical() || self.listener_clients.room(ip, limit),
                claim,
            )?
        } else {
            (claim(None)?, None)
        };
        Ok(ConnectionClients { _clients: clients, _overrides: overrides })
    }
}

pub(crate) struct ConnectionClients {
    _clients: (ClientHold, ClientHold),
    _overrides: Option<Box<OverrideHolds>>,
}

pub(crate) struct ListenerHold {
    _slot: CountHold,
    // Keep the same listener counter alive while a retired handler drains.
    _admission: Arc<ListenerAdmission>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use pinghub_config::ListenerConnectionLimits;

    #[test]
    fn tightening_or_enabling_a_limit_keeps_existing_permits_counted() {
        let admission = Admission::new();
        let first = admission.try_acquire(None).unwrap();
        let second = admission.try_acquire(None).unwrap();
        assert!(admission.try_acquire(Some(1)).is_none());
        drop(first);
        assert!(admission.try_acquire(Some(1)).is_none());
        drop(second);
        assert_eq!(admission.open(), 0);
        assert!(admission.try_acquire(Some(1)).is_some());
    }

    #[test]
    fn enabling_a_listener_limit_counts_active_connections_and_keeps_other_listeners_available() {
        let config = pinghub_config::Config::default();
        let listen = config.entry_points["web"].address.parse().unwrap();
        let other = config.entry_points["websecure"].address.parse().unwrap();
        let snapshot = Arc::new(ArcSwap::from_pointee(pinghub_config::compile(&config, 1)));
        let connections = Connections::new(snapshot.clone(), 64, None);
        let first = connections.listener(listen);
        let second = connections.listener(other);
        let ip = "203.0.113.1".parse().unwrap();
        let before = first.policy(ConnectionProtocol::HttpTcp, 16384);
        let held = first.claim_total(&before).unwrap();
        let client = first.claim_client(ip, &before).unwrap();

        let mut next = config;
        let cap = Some(TrafficLimit::Count(1.try_into().unwrap()));
        next.entry_points.get_mut("web").unwrap().connection_limits = ListenerConnectionLimits { total: cap, per_ip: cap, ..Default::default() };
        snapshot.store(Arc::new(pinghub_config::compile(&next, 2)));
        let after = first.policy(ConnectionProtocol::HttpTcp, 16384);
        assert!(!first.room(&after));
        assert!(first.claim_total(&after).is_none());
        assert!(first.claim_client(ip, &after).is_err());
        assert!(second.claim_client(ip, &second.policy(ConnectionProtocol::HttpTcp, 16384)).is_ok());
        drop(held);
        drop(client);
        assert!(first.claim_total(&after).is_some());
        assert!(first.claim_client(ip, &after).is_ok());
    }

    #[test]
    fn source_connection_group_stays_bounded_across_apply_and_restore() {
        let config = pinghub_config::load_yaml(r#"
entryPoints:
  web:
    address: 127.0.0.1:8080
    connectionLimits:
      perIp: 1
      total: 8
      sourceOverrides:
        - name: runners
          sourceRange: [192.0.2.0/24]
          limits: { perIp: off, total: 2 }
"#).unwrap();
        let listen = config.entry_points["web"].address.parse().unwrap();
        let snapshot = Arc::new(ArcSwap::from_pointee(pinghub_config::compile(&config, 1)));
        let admission = Connections::new(snapshot.clone(), 64, None).listener(listen);
        let runner = "192.0.2.10".parse().unwrap();
        let ordinary = "198.51.100.15".parse().unwrap();
        let policy = admission.policy(ConnectionProtocol::HttpTcp, 16384);
        let first = admission.claim_client(runner, &policy).unwrap();
        let second = admission.claim_client(runner, &policy).unwrap();
        assert!(matches!(admission.claim_client("192.0.2.11".parse().unwrap(), &policy), Err(ProtectionEvent::SourceOverrideCapacity)));
        let other = admission.claim_client(ordinary, &policy).unwrap();
        assert!(matches!(admission.claim_client(ordinary, &policy), Err(ProtectionEvent::ConnectionsPerIp)));
        let mut changed = config.clone();
        changed.entry_points.get_mut("web").unwrap().connection_limits.source_overrides.rules.clear();
        snapshot.store(Arc::new(pinghub_config::compile_next(&changed, 2, &snapshot.load())));
        let policy = admission.policy(ConnectionProtocol::HttpTcp, 16384);
        assert!(matches!(admission.claim_client(runner, &policy), Err(ProtectionEvent::ConnectionsPerIp)));
        snapshot.store(Arc::new(pinghub_config::compile_next(&config, 3, &snapshot.load())));
        let policy = admission.policy(ConnectionProtocol::HttpTcp, 16384);
        assert!(matches!(admission.claim_client(runner, &policy), Err(ProtectionEvent::SourceOverrideCapacity)));
        drop(second);
        assert!(admission.claim_client(runner, &policy).is_ok());
        drop((first, other));
    }

    #[tokio::test]
    async fn a_socket_accepted_as_another_listener_fills_the_pool_waits_for_capacity() {
        let mut config = pinghub_config::Config::default();
        config.traffic_protection.tcp_connections = Some(TrafficLimit::Count(1.try_into().unwrap()));
        let listen = config.entry_points["web"].address.parse().unwrap();
        let snapshot = Arc::new(ArcSwap::from_pointee(pinghub_config::compile(&config, 1)));
        let admission = Connections::new(snapshot, 64, None).listener(listen);
        let open = Arc::new(AtomicU32::new(0));
        let other_listener = claim_count(&open, Some(1)).unwrap();
        let (_shutdown, mut stop) = watch::channel(false);
        let release = AtomicBool::new(false);
        let pending = admission.claim_tcp(&open, ConnectionProtocol::HttpTcp, 16384, &mut stop, &release);
        tokio::pin!(pending);
        assert!(tokio::time::timeout(Duration::from_millis(30), &mut pending).await.is_err());
        drop(other_listener);
        assert!(tokio::time::timeout(Duration::from_secs(1), pending).await.unwrap().is_some());
    }

    #[test]
    fn client_counters_do_not_merge_addresses_with_the_same_last_octet() {
        let admission = Admission::new();
        let mut first = admission.try_acquire(Some(8)).unwrap();
        let mut second = admission.try_acquire(Some(8)).unwrap();
        let mut other = admission.try_acquire(Some(8)).unwrap();
        let ip = "203.0.113.1".parse().unwrap();
        first.claim_client(ip, None).unwrap();
        assert!(second.claim_client(ip, Some(1)).is_err());
        assert!(other.claim_client("198.51.100.1".parse().unwrap(), Some(1)).is_ok());
        drop(first);
        assert!(second.claim_client(ip, Some(1)).is_ok());
    }
}
