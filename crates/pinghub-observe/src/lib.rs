//! In-process counters, a short latency sample, and a broadcast access log.
//! The console polls this. It is not a second data path into Pingora.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once, TryLockError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

mod traces;

pub use traces::{serve_traces, TraceHub, TraceIds, TraceInbox, TraceSpan, TraceTarget};

const WINDOW: usize = 15 * 60;
const SPARK: usize = 60;
const HISTORY: usize = 24 * 60;
const SHARDS: usize = 16;

// Stagger writers once at thread startup. Each still visits all the latency
// rings, even for a single worker, without sharing a per-request cursor.
fn request_shard() -> usize {
    static START: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static NEXT: std::cell::Cell<usize> =
            std::cell::Cell::new(START.fetch_add(1, Ordering::Relaxed) % SHARDS);
    }
    NEXT.with(|cursor| {
        let index = cursor.get();
        cursor.set((index + 1) % SHARDS);
        index
    })
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessEvent {
    pub at_unix_ms: u64,
    pub router: String,
    pub service: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    pub client_ip: String,
    pub upstream: String,
    pub request_id: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Default)]
struct LogCounters {
    drops: AtomicU64,
    errors: AtomicU64,
    last_ms: AtomicU64,
}

#[derive(Clone)]
pub struct LogHub {
    counters: Arc<LogCounters>,
    tx: broadcast::Sender<AccessEvent>,
    enabled: Arc<AtomicBool>,
    #[cfg_attr(not(test), allow(dead_code))]
    file: Arc<Mutex<AccessFile>>,
    disk: std::sync::mpsc::SyncSender<AccessEvent>,
}

struct AccessFile {
    path: PathBuf,
    file: Option<std::fs::File>,
    bytes: u64,
}

impl LogHub {
    pub fn new() -> Self {
        Self::open(Path::new("data"))
    }

    pub fn open(root: &Path) -> Self {
        let (tx, _) = broadcast::channel(512);
        let (disk, incoming) = std::sync::mpsc::sync_channel(256);
        let file = Arc::new(Mutex::new(AccessFile {
            path: root.join("access.jsonl"),
            file: None,
            bytes: 0,
        }));
        let counters = Arc::new(LogCounters::default());
        let stats = counters.clone();
        let writer = Arc::clone(&file);
        let _ = std::thread::Builder::new().name("pinghub-access".into()).spawn(move || {
            while let Ok(event) = incoming.recv() {
                let written = match writer.try_lock() {
                    Ok(mut guard) => guard.write(&event),
                    Err(TryLockError::Poisoned(poison)) => poison.into_inner().write(&event),
                    Err(TryLockError::WouldBlock) => {
                        stats.drops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };
                if written {
                    stats.last_ms.store(event.at_unix_ms, Ordering::Relaxed);
                } else {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        Self { tx, enabled: Arc::new(AtomicBool::new(false)), file, disk, counters }
    }

    pub fn write_health(&self) -> (u64, u64, u64) {
        let read = |c: &AtomicU64| c.load(Ordering::Relaxed);
        (read(&self.counters.drops), read(&self.counters.errors), read(&self.counters.last_ms))
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    /// File logging or a live console subscriber. The request path uses this to
    /// skip building an access event nobody will read.
    pub fn active(&self) -> bool {
        self.enabled.load(Ordering::Acquire) || self.tx.receiver_count() > 0
    }

    /// The live console always hears the event. Disk logging is handed to a
    /// background thread. A full queue or a busy write drops the line instead
    /// of holding the request.
    pub fn publish(&self, event: AccessEvent) {
        if self.enabled.load(Ordering::Acquire) {
            if self.disk.try_send(event.clone()).is_err() {
                self.counters.drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        let _ = self.tx.send(event);
    }

    #[cfg(test)]
    fn file_lock(&self) -> std::sync::MutexGuard<'_, AccessFile> {
        lock(&self.file)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AccessEvent> {
        self.tx.subscribe()
    }

    pub fn history_paths(root: &Path) -> Vec<PathBuf> {
        let path = root.join("access.jsonl");
        (1..=ACCESS_KEEP).map(|index| numbered(&path, index))
            .chain(std::iter::once(path.clone())).collect()
    }
}

impl Default for LogHub {
    fn default() -> Self {
        Self::new()
    }
}

const ACCESS_MAX: u64 = 10 * 1024 * 1024;
const ACCESS_KEEP: usize = 5;

impl AccessFile {
    fn write(&mut self, event: &AccessEvent) -> bool {
        if self.bytes >= ACCESS_MAX {
            self.file = None;
            if rotate_access(&self.path).is_err() { return false; }
            self.bytes = 0;
        }
        if self.file.is_none() {
            if let Some(parent) = self.path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            self.file = OpenOptions::new().create(true).append(true).open(&self.path).ok();
            self.bytes = std::fs::metadata(&self.path).map(|meta| meta.len()).unwrap_or(0);
        }
        let Some(file) = self.file.as_mut() else { return false };
        let Ok(line) = serde_json::to_string(event) else { return false };
        if writeln!(file, "{line}").is_ok() {
            self.bytes += line.len() as u64 + 1;
            true
        } else {
            self.file = None;
            false
        }
    }
}

fn rotate_access(path: &Path) -> std::io::Result<()> {
    let ignore_absent = |error: std::io::Error| {
        if error.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(error) }
    };
    std::fs::remove_file(numbered(path, ACCESS_KEEP)).or_else(ignore_absent)?;
    for index in (1..ACCESS_KEEP).rev() {
        std::fs::rename(numbered(path, index), numbered(path, index + 1)).or_else(ignore_absent)?;
    }
    std::fs::rename(path, numbered(path, 1)).or_else(ignore_absent)
}

fn numbered(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

/// One counter that can be reused by a later second without a shared lock.
/// A later second replaces the value. An in-flight add retries if that happens.
struct Cell {
    epoch: AtomicU64,
    state: AtomicU8,
    value: AtomicU64,
}

mod protocol;
pub use protocol::{ConnectEvent, GrpcOutcome, HttpVersion, ProtocolCount, ProtocolView, RequestProtocol};
use protocol::{ProtocolCounters, ProtocolTotals};

struct AtomicBucket {
    s2: Cell,
    s3: Cell,
    s4: Cell,
    s5: Cell,
    bytes_in: Cell,
    bytes_out: Cell,
}

struct AtomicMinute {
    requests: Cell,
    errors: Cell,
    bytes_in: Cell,
    bytes_out: Cell,
}

struct RouterSeries {
    cells: Vec<Cell>,
    errors: Vec<Cell>,
    out: Vec<Cell>,
    latency: LatencyRing,
    protocols: ProtocolCounters,
}

impl RouterSeries {
    fn new() -> Self {
        let cells = || (0..SPARK).map(|_| Cell::new()).collect();
        Self { cells: cells(), errors: cells(), out: cells(), latency: LatencyRing::with_capacity(32), protocols: ProtocolCounters::default() }
    }

    fn note(&self, time: u64, status: u16, duration: u64, bytes_out: u64) {
        let index = time as usize % SPARK;
        self.cells[index].add(time, 1);
        if status >= 400 {
            self.errors[index].add(time, 1);
        }
        self.out[index].add(time, bytes_out);
        self.latency.note(duration);
    }
}

struct LatencyRing {
    slots: Box<[AtomicU64]>,
    cursor: AtomicUsize,
}

struct Shard {
    buckets: Vec<AtomicBucket>,
    minutes: Vec<AtomicMinute>,
    latency: LatencyRing,
    routers: arc_swap::ArcSwap<HashMap<Arc<str>, Arc<RouterSeries>, NameBuild>>,
    failures: Mutex<VecDeque<StoredFailure>>,
    protocols: ProtocolCounters,
}

pub struct Metrics {
    shards: [Shard; SHARDS],
    upstreams: Mutex<HashMap<String, UpstreamStat>>,
    next_conn: AtomicU64,
    conn_shards: [Mutex<HashMap<u64, OpenConn>>; SHARDS],
    /// Ordinary HTTP requests are counted here. Longer lanes keep a row.
    http_open: AtomicU32,
    inspector_enabled: AtomicBool,
    inspected: Mutex<VecDeque<RequestSummary>>,
    sessions: Mutex<HashMap<String, SessionTotals>>,
    protections: [AtomicU64; ProtectionEvent::ALL.len()],
    protection_scopes: Mutex<HashMap<(ProtectionEvent, Arc<str>), u64>>,
    connect: [AtomicU64; ConnectEvent::ALL.len()],
}

/// Fixed labels keep protection telemetry independent of routes and client addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectionEvent {
    TcpCapacity,
    QuicCapacity,
    QuicRequests,
    TunnelCapacity,
    ListenerCapacity,
    ConnectionsPerIp,
    ClientTableFull,
    InFlightRequests,
    InFlightRequestsPerIp,
    RouteInFlightRequests,
    RateLimit,
    IpPolicy,
    RequestBody,
    LoginLockout,
    SourceOverrideCapacity,
    AccessUnauthorized,
    AccessForbidden,
    AccessKeysUnavailable,
    AccessCallerLimit,
}

impl ProtectionEvent {
    const ALL: [Self; 19] = [
        Self::TcpCapacity,
        Self::QuicCapacity,
        Self::QuicRequests,
        Self::TunnelCapacity,
        Self::ListenerCapacity,
        Self::ConnectionsPerIp,
        Self::ClientTableFull,
        Self::InFlightRequests,
        Self::InFlightRequestsPerIp,
        Self::RouteInFlightRequests,
        Self::RateLimit,
        Self::IpPolicy,
        Self::RequestBody,
        Self::LoginLockout,
        Self::SourceOverrideCapacity,
        Self::AccessUnauthorized,
        Self::AccessForbidden,
        Self::AccessKeysUnavailable,
        Self::AccessCallerLimit,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::TcpCapacity => "tcp_capacity",
            Self::QuicCapacity => "quic_capacity",
            Self::QuicRequests => "quic_requests",
            Self::TunnelCapacity => "tunnel_capacity",
            Self::ListenerCapacity => "listener_capacity",
            Self::ConnectionsPerIp => "connections_per_ip",
            Self::ClientTableFull => "client_table_full",
            Self::InFlightRequests => "in_flight_requests",
            Self::InFlightRequestsPerIp => "in_flight_requests_per_ip",
            Self::RouteInFlightRequests => "route_in_flight_requests",
            Self::RateLimit => "rate_limit",
            Self::IpPolicy => "ip_policy",
            Self::RequestBody => "request_body",
            Self::LoginLockout => "login_lockout",
            Self::SourceOverrideCapacity => "source_override_capacity",
            Self::AccessUnauthorized => "access_unauthorized",
            Self::AccessForbidden => "access_forbidden",
            Self::AccessKeysUnavailable => "access_keys_unavailable",
            Self::AccessCallerLimit => "access_caller_limit",
        }
    }
}

#[derive(Clone, Serialize)]
pub struct ProtectionCount {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub reason: &'static str,
    pub count: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestSummary {
    pub at_ms: u64,
    pub route: String,
    pub status: u16,
    pub duration_ms: u64,
    pub protocol: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_version: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grpc_status: Option<&'static str>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Http,
    Sse,
    Websocket,
    Grpc,
    Tcp,
    Connect,
}

impl Lane {
    pub fn as_str(self) -> &'static str {
        match self {
            Lane::Http => "http",
            Lane::Sse => "sse",
            Lane::Websocket => "websocket",
            Lane::Grpc => "grpc",
            Lane::Tcp => "tcp",
            Lane::Connect => "connect",
        }
    }

    /// Long-lived lanes use the service stream timeout instead of the HTTP response timeout.
    pub fn streams(self) -> bool {
        !matches!(self, Lane::Http)
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaneCounts {
    pub http: u32,
    pub sse: u32,
    pub websocket: u32,
    pub grpc: u32,
    pub tcp: u32,
    pub connect: u32,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveConnection {
    pub id: u64,
    pub lane: String,
    pub router: String,
    pub peer: String,
    pub age_ms: u64,
    pub opened_at_ms: u64,
    pub sampled_at_ms: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Default, Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub struct SessionTotals {
    pub opened: u64,
    pub closed: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

struct OpenConn {
    lane: Lane,
    router: Arc<str>,
    peer: std::net::IpAddr,
    opened_ms: u64,
    bytes: Arc<SessionBytes>,
}

#[derive(Default)]
pub struct SessionBytes {
    inbound: AtomicU64,
    outbound: AtomicU64,
}

impl SessionBytes {
    pub fn add_inbound(&self, count: u64) {
        self.inbound.fetch_add(count, Ordering::Relaxed);
    }

    pub fn add_outbound(&self, count: u64) {
        self.outbound.fetch_add(count, Ordering::Relaxed);
    }

    pub fn counts(&self) -> (u64, u64) {
        (self.inbound.load(Ordering::Relaxed), self.outbound.load(Ordering::Relaxed))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteMetrics {
    pub requests: u64,
    pub errors: u64,
    pub bytes_out: u64,
    pub p95_ms: Option<u32>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeStat {
    pub checked_at: u64,
    pub elapsed_ms: u64,
    pub status: Option<u16>,
    pub failure: Option<&'static str>,
    pub consecutive_failures: u32,
    pub blocked: bool,
    pub last_failure_at: Option<u64>,
    pub stale_after: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamStat {
    pub service: String,
    pub url: String,
    pub healthy: bool,
    pub in_flight: u64,
    pub fails: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeStat>,
    pub active_check: bool,
}

impl UpstreamStat {
    pub fn stale(&self, now: u64) -> bool {
        self.probe.as_ref().is_some_and(|p| now < p.checked_at || now > p.stale_after)
    }

    pub fn needs_attention(&self, now: u64) -> bool {
        !self.healthy || self.stale(now) || self.probe.as_ref().is_some_and(|p| p.failure.is_some())
    }
}

/// Read a bounded HTTP/1 status line across arbitrary TCP and TLS fragments.
/// Ignore the reason phrase, which may contain non-UTF8 octets.
pub async fn response_status(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<u16> {
    use tokio::io::AsyncReadExt;
    let mut bytes = [0u8; 1024];
    let mut used = 0;
    while used < bytes.len() {
        let n = stream.read(&mut bytes[used..]).await.ok()?;
        if n == 0 { return None; }
        if let Some(end) = bytes[used..used + n].iter().position(|b| *b == b'\n') {
            let line = bytes[..used + end].strip_suffix(b"\r")?;
            if line.len() < 12 || !(line.starts_with(b"HTTP/1.1 ") || line.starts_with(b"HTTP/1.0 "))
                || (line.len() > 12 && line[12] != b' ')
                || !line[9..12].iter().all(u8::is_ascii_digit)
                || line[12..].iter().any(|b| *b < 32 && *b != b'\t')
            { return None; }
            return std::str::from_utf8(&line[9..12]).ok()?.parse::<u16>().ok()
                .filter(|code| (100..=599).contains(code));
        }
        used += n;
    }
    None
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusPoint {
    pub t: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouterStat {
    pub name: String,
    pub spark: Vec<u64>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub rps: f64,
    pub p95_ms: u64,
    pub error_ratio: f64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub series: Vec<StatusPoint>,
    pub routers: Vec<RouterStat>,
    pub upstreams: Vec<UpstreamStat>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryPoint {
    pub t: u64,
    pub requests: u64,
    pub errors: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

struct StoredFailure {
    t: u64,
    router: Arc<str>,
    status: u16,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    pub t: u64,
    pub router: String,
    pub status: u16,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Insights {
    pub rps: f64,
    pub p95_ms: u64,
    pub error_ratio: f64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub series: Vec<StatusPoint>,
    pub history: Vec<HistoryPoint>,
    pub failures: Vec<Failure>,
    pub open: LaneCounts,
    pub connections: Vec<LiveConnection>,
    pub protections: Vec<ProtectionCount>,
    pub protocols: ProtocolView,
    pub connect: [ProtocolCount; ConnectEvent::ALL.len()],
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Shard::new()),
            upstreams: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(1),
            conn_shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            http_open: AtomicU32::new(0),
            inspector_enabled: AtomicBool::new(false),
            inspected: Mutex::new(VecDeque::new()),
            sessions: Mutex::new(HashMap::new()),
            protections: std::array::from_fn(|_| AtomicU64::new(0)),
            protection_scopes: Mutex::new(HashMap::new()),
            connect: Default::default(),
        }
    }

    pub fn record_protection(&self, event: ProtectionEvent) {
        self.protections[event as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_scoped_protection(&self, event: ProtectionEvent, scope: Arc<str>) {
        self.record_protection(event);
        if scope.is_empty() {
            return;
        }
        let mut scopes = lock(&self.protection_scopes);
        let can_insert = scopes.len() < 256;
        if let Some(count) = scopes.get_mut(&(event, scope.clone())) {
            *count += 1;
        } else if can_insert {
            scopes.insert((event, scope), 1);
        }
    }

    fn protection_view(&self) -> Vec<ProtectionCount> {
        let mut result: Vec<_> = self.protection_counts().collect();
        let scopes = lock(&self.protection_scopes);
        let mut largest: Vec<_> = scopes.iter().map(|((event, scope), count)| (*event, scope.clone(), *count)).collect();
        drop(scopes);
        largest.sort_unstable_by(|(left_event, left_scope, left_count), (right_event, right_scope, right_count)| {
            right_count.cmp(left_count).then_with(|| left_scope.cmp(right_scope)).then_with(|| left_event.as_str().cmp(right_event.as_str()))
        });
        result.extend(largest.into_iter().take(24).map(|(event, scope, count)| ProtectionCount {
            scope: Some(scope.to_string()),
            reason: event.as_str(),
            count,
        }));
        result
    }

    fn protection_counts(&self) -> impl Iterator<Item = ProtectionCount> + '_ {
        ProtectionEvent::ALL.iter().map(|event| ProtectionCount {
            scope: None,
            reason: event.as_str(),
            count: self.protections[*event as usize].load(Ordering::Relaxed),
        })
    }

    pub fn set_inspector(&self, enabled: bool) {
        self.inspector_enabled.store(enabled, Ordering::Release);
        if !enabled { lock(&self.inspected).clear(); }
    }

    pub fn inspector_enabled(&self) -> bool {
        self.inspector_enabled.load(Ordering::Acquire)
    }

    pub fn record_inspected(&self, event: RequestSummary) {
        if let Ok(mut buffer) = self.inspected.try_lock() {
            if self.inspector_enabled() {
                if buffer.len() >= 256 { buffer.pop_front(); }
                buffer.push_back(event);
            }
        }
    }

    pub fn inspected(&self, route: &str) -> Vec<RequestSummary> {
        let oldest = now_millis().saturating_sub(5 * 60 * 1000);
        let mut buffer = lock(&self.inspected);
        while buffer.front().is_some_and(|event| event.at_ms < oldest) {
            buffer.pop_front();
        }
        buffer.iter().rev().filter(|event| event.route == route).cloned().collect()
    }

    fn conn_shard(&self, id: u64) -> &Mutex<HashMap<u64, OpenConn>> {
        &self.conn_shards[(id as usize) % SHARDS]
    }

    pub fn open_connection(&self, lane: Lane, router: impl Into<Arc<str>>, peer: std::net::IpAddr, bytes_in: u64, bytes_out: u64) -> u64 {
        if lane == Lane::Http {
            self.http_open.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let router = router.into();
        {
            let mut sessions = lock(&self.sessions);
            if let Some(totals) = sessions.get_mut(router.as_ref()) {
                totals.opened += 1;
            } else if sessions.len() < 1024 {
                sessions.insert(router.to_string(), SessionTotals { opened: 1, ..Default::default() });
            }
        }
        let mut id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        }
        lock(self.conn_shard(id)).insert(id, OpenConn {
            lane,
            router,
            peer,
            opened_ms: now_millis(),
            bytes: Arc::new(SessionBytes { inbound: AtomicU64::new(bytes_in), outbound: AtomicU64::new(bytes_out) }),
        });
        id
    }

    /// A response that started as HTTP and then became a stream gets a row.
    pub fn promote_http(&self, lane: Lane, router: impl Into<Arc<str>>, peer: std::net::IpAddr, bytes_in: u64, bytes_out: u64) -> u64 {
        self.release_http();
        if lane == Lane::Http {
            self.http_open.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        self.open_connection(lane, router, peer, bytes_in, bytes_out)
    }

    pub fn close_connection(&self, id: u64, bytes_in: u64, bytes_out: u64) {
        if id == 0 {
            self.release_http();
            return;
        }
        let connection = lock(self.conn_shard(id)).remove(&id);
        if let Some(connection) = connection {
            if let Some(totals) = lock(&self.sessions).get_mut(connection.router.as_ref()) {
                totals.closed += 1;
                totals.bytes_in = totals.bytes_in.saturating_add(bytes_in);
                totals.bytes_out = totals.bytes_out.saturating_add(bytes_out);
            }
        }
    }

    pub fn session_totals(&self, names: &[&str]) -> SessionTotals {
        let book = lock(&self.sessions);
        let mut result = SessionTotals::default();
        for totals in names.iter().filter_map(|name| book.get(*name)) {
            result.opened = result.opened.saturating_add(totals.opened);
            result.closed = result.closed.saturating_add(totals.closed);
            result.bytes_in = result.bytes_in.saturating_add(totals.bytes_in);
            result.bytes_out = result.bytes_out.saturating_add(totals.bytes_out);
        }
        result
    }

    pub fn note_bytes(&self, id: u64, bytes_in: u64, bytes_out: u64) {
        if id == 0 {
            return;
        }
        if let Some(conn) = lock(self.conn_shard(id)).get(&id) {
            conn.bytes.inbound.store(bytes_in, Ordering::Relaxed);
            conn.bytes.outbound.store(bytes_out, Ordering::Relaxed);
        }
    }

    /// Obtain the byte counters once at stream setup. Body processing then
    /// updates them directly without taking the session registry lock.
    pub fn session_bytes(&self, id: u64) -> Option<Arc<SessionBytes>> {
        lock(self.conn_shard(id)).get(&id).map(|conn| conn.bytes.clone())
    }

    fn release_http(&self) {
        let _ = self.http_open.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| value.checked_sub(1));
    }

    pub fn set_lane(&self, id: u64, lane: Lane) {
        if let Some(conn) = lock(self.conn_shard(id)).get_mut(&id) {
            conn.lane = lane;
        }
    }

    pub fn connections(&self) -> (LaneCounts, Vec<LiveConnection>) {
        self.connection_view(None, 200)
    }

    pub fn connection_view(&self, names: Option<&[&str]>, limit: usize) -> (LaneCounts, Vec<LiveConnection>) {
        let now = now_millis();
        let mut counts = LaneCounts { http: 0, sse: 0, websocket: 0, grpc: 0, tcp: 0, connect: 0 };
        let mut rows = Vec::new();
        for shard in &self.conn_shards {
            for (id, conn) in lock(shard).iter() {
                if names.is_some_and(|names| !names.contains(&conn.router.as_ref())) {
                    continue;
                }
                match conn.lane {
                    Lane::Http => counts.http += 1,
                    Lane::Sse => counts.sse += 1,
                    Lane::Websocket => counts.websocket += 1,
                    Lane::Grpc => counts.grpc += 1,
                    Lane::Tcp => counts.tcp += 1,
                    Lane::Connect => counts.connect += 1,
                }
                if rows.len() >= limit {
                    continue;
                }
                let (bytes_in, bytes_out) = conn.bytes.counts();
                rows.push(LiveConnection {
                    id: *id,
                    lane: conn.lane.as_str().into(),
                    router: conn.router.to_string(),
                    peer: conn.peer.to_string(),
                    age_ms: now.saturating_sub(conn.opened_ms),
                    opened_at_ms: conn.opened_ms,
                    sampled_at_ms: now,
                    bytes_in,
                    bytes_out,
                });
            }
        }
        if names.is_none() {
            counts.http = counts.http.saturating_add(self.http_open.load(Ordering::Relaxed));
        }
        rows.sort_by(|left, right| right.age_ms.cmp(&left.age_ms));
        (counts, rows)
    }

    pub fn record(&self, router: &str, status: u16, duration_ms: u64) {
        self.record_io(router, status, duration_ms, 0, 0);
    }

    pub fn record_io(&self, router: &str, status: u16, duration_ms: u64, bytes_in: u64, bytes_out: u64) {
        self.record_shared(&Arc::from(router), status, duration_ms, bytes_in, bytes_out);
    }

    /// Record using the route name the request already holds.
    /// Status, byte, and latency counters are atomics. A successful request
    /// does not take the shard mutex.
    pub fn record_shared(&self, router: &Arc<str>, status: u16, duration_ms: u64, bytes_in: u64, bytes_out: u64) {
        self.record_request(router, status, duration_ms, bytes_in, bytes_out, RequestProtocol::default());
    }

    pub fn record_request(
        &self, router: &Arc<str>, status: u16, duration_ms: u64, bytes_in: u64, bytes_out: u64,
        protocol: RequestProtocol,
    ) {
        let now = now_secs();
        let shard = &self.shards[request_shard()];
        let bucket = &shard.buckets[(now as usize) % WINDOW];
        match status {
            200..=299 => bucket.s2.add(now, 1),
            300..=399 => bucket.s3.add(now, 1),
            400..=499 => bucket.s4.add(now, 1),
            _ => bucket.s5.add(now, 1),
        }
        bucket.bytes_in.add(now, bytes_in);
        bucket.bytes_out.add(now, bytes_out);
        let minute_id = now / 60;
        let minute = &shard.minutes[(minute_id as usize) % HISTORY];
        minute.requests.add(minute_id, 1);
        minute.bytes_in.add(minute_id, bytes_in);
        minute.bytes_out.add(minute_id, bytes_out);
        if status >= 400 {
            minute.errors.add(minute_id, 1);
        }
        if status >= 500 {
            let mut failures = lock(&shard.failures);
            if failures.len() == 40 {
                failures.pop_front();
            }
            failures.push_back(StoredFailure { t: now, router: Arc::clone(router), status });
        }
        shard.latency.note(duration_ms);
        shard.protocols.record(protocol);
        shard.bump_router(router, now, status, duration_ms, bytes_out, protocol);
    }

    pub fn upstream_stats(&self) -> Vec<UpstreamStat> {
        lock(&self.upstreams).values().cloned().collect()
    }

    pub fn set_upstream(&self, stat: UpstreamStat) {
        let mut upstreams = lock(&self.upstreams);
        let key = format!("{}|{}", stat.service, stat.url);
        upstreams.insert(key, stat);
    }

    pub fn retain_upstreams(&self, live: &std::collections::HashSet<String>) {
        lock(&self.upstreams).retain(|key, _| live.contains(key));
    }

    pub fn retain_routers(&self, live: &std::collections::HashSet<String>) {
        for shard in &self.shards {
            let current = shard.routers.load();
            if current.keys().all(|name| live.contains(name.as_ref())) {
                continue;
            }
            drop(current);
            shard.routers.rcu(|current| {
                let mut next = HashMap::with_capacity_and_hasher(current.len(), NameBuild);
                for (name, series) in current.iter() {
                    if live.contains(name.as_ref()) {
                        next.insert(Arc::clone(name), Arc::clone(series));
                    }
                }
                Arc::new(next)
            });
        }
    }

    pub fn route_metrics(&self, names: &[&str]) -> RouteMetrics {
        let now = now_secs();
        let mut requests = 0u64;
        let mut errors = 0u64;
        let mut bytes = 0u64;
        let mut samples = Vec::new();
        for shard in &self.shards {
            let map = shard.routers.load();
            for series in names.iter().filter_map(|name| map.get(*name)) {
                for age in 0..SPARK {
                    let second = now.saturating_sub(age as u64);
                    let index = second as usize % SPARK;
                    requests += series.cells[index].read(second);
                    errors += series.errors[index].read(second);
                    bytes += series.out[index].read(second);
                }
                samples.extend(series.latency.samples());
            }
        }
        samples.sort_unstable();
        let p95_ms = samples.len().checked_sub(1)
            .map(|last| samples[((last as f64) * 0.95).round() as usize]);
        RouteMetrics { requests, errors, bytes_out: bytes, p95_ms }
    }

    pub fn protocol_view(&self, names: Option<&[&str]>) -> ProtocolView {
        let mut totals = ProtocolTotals::default();
        for shard in &self.shards {
            if let Some(names) = names {
                let routes = shard.routers.load();
                for route in names.iter().filter_map(|name| routes.get(*name)) {
                    totals.add(&route.protocols);
                }
            } else {
                totals.add(&shard.protocols);
            }
        }
        totals.view()
    }

    pub fn record_connect(&self, event: ConnectEvent) {
        self.connect[event as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn connect_view(&self) -> [ProtocolCount; ConnectEvent::ALL.len()] {
        std::array::from_fn(|index| ProtocolCount {
            label: ConnectEvent::ALL[index].as_str(),
            count: self.connect[index].load(Ordering::Relaxed),
        })
    }

    pub fn overview(&self) -> Overview {
        self.fold(false).overview
    }

    pub fn insights(&self) -> Insights {
        self.insights_with(true, true)
    }

    pub fn insights_with(&self, history: bool, details: bool) -> Insights {
        let folded = self.fold(history);
        let (open, connections) = self.connection_view(None, if details { 200 } else { 0 });
        Insights {
            rps: folded.overview.rps,
            p95_ms: folded.overview.p95_ms,
            error_ratio: folded.overview.error_ratio,
            bytes_in: folded.overview.bytes_in,
            bytes_out: folded.overview.bytes_out,
            series: folded.overview.series,
            history: folded.history,
            failures: folded.failures,
            open,
            connections,
            protections: self.protection_view(),
            protocols: self.protocol_view(None),
            connect: self.connect_view(),
        }
    }

    fn fold(&self, include_history: bool) -> Folded {
        let now = now_secs();
        let mut series = Vec::with_capacity(WINDOW);
        for age in (0..WINDOW).rev() {
            series.push(StatusPoint {
                t: now.saturating_sub(age as u64),
                s2xx: 0,
                s3xx: 0,
                s4xx: 0,
                s5xx: 0,
                bytes_in: 0,
                bytes_out: 0,
            });
        }
        let mut recent = 0.0;
        let mut recent_errors = 0.0;
        let mut bytes_in = 0u64;
        let mut bytes_out = 0u64;
        let mut samples = Vec::new();
        let mut sparks: HashMap<String, Vec<u64>> = HashMap::new();
        let mut failures = Vec::new();
        let minute_now = now / 60;
        let mut history = vec![HistoryPoint { t: 0, requests: 0, errors: 0, bytes_in: 0, bytes_out: 0 }; if include_history { HISTORY } else { 0 }];
        for (age_index, point) in history.iter_mut().enumerate() {
            let age = HISTORY - 1 - age_index;
            point.t = minute_now.saturating_sub(age as u64) * 60;
        }
        for shard in &self.shards {
            for (age_index, point) in series.iter_mut().enumerate() {
                let age = WINDOW - 1 - age_index;
                let second = now.saturating_sub(age as u64);
                let bucket = &shard.buckets[(second as usize) % WINDOW];
                let s2 = bucket.s2.read(second);
                let s3 = bucket.s3.read(second);
                let s4 = bucket.s4.read(second);
                let s5 = bucket.s5.read(second);
                let in_bytes = bucket.bytes_in.read(second);
                let out_bytes = bucket.bytes_out.read(second);
                point.s2xx += s2;
                point.s3xx += s3;
                point.s4xx += s4;
                point.s5xx += s5;
                point.bytes_in += in_bytes;
                point.bytes_out += out_bytes;
                if age < 60 {
                    recent += (s2 + s3 + s4 + s5) as f64;
                    recent_errors += (s4 + s5) as f64;
                    bytes_in += in_bytes;
                    bytes_out += out_bytes;
                }
            }
            samples.extend(shard.latency.samples());
            let routers = shard.routers.load();
            for (name, router) in routers.iter() {
                let spark = sparks.entry(name.to_string()).or_insert_with(|| vec![0; SPARK]);
                for (index, age) in (0..SPARK).rev().enumerate() {
                    let second = now.saturating_sub(age as u64);
                    spark[index] += router.cells[(second as usize) % SPARK].read(second);
                }
            }
            drop(routers);
            failures.extend(lock(&shard.failures).iter().map(|item| Failure {
                t: item.t,
                router: item.router.to_string(),
                status: item.status,
            }));
            for age_index in 0..history.len() {
                let age = HISTORY - 1 - age_index;
                let id = minute_now.saturating_sub(age as u64);
                let slot = &shard.minutes[(id as usize) % HISTORY];
                history[age_index].requests += slot.requests.read(id);
                history[age_index].errors += slot.errors.read(id);
                history[age_index].bytes_in += slot.bytes_in.read(id);
                history[age_index].bytes_out += slot.bytes_out.read(id);
            }
        }
        samples.sort_unstable();
        let p95_ms = if samples.is_empty() {
            0
        } else {
            let index = ((samples.len() - 1) as f64 * 0.95).round() as usize;
            samples[index] as u64
        };
        let mut routers: Vec<_> = sparks
            .into_iter()
            .map(|(name, spark)| RouterStat { name, spark })
            .collect();
        routers.sort_by(|left, right| left.name.cmp(&right.name));
        let mut upstreams = self.upstream_stats();
        upstreams.sort_by(|left, right| left.service.cmp(&right.service).then(left.url.cmp(&right.url)));
        failures.sort_by_key(|failure| failure.t);
        if failures.len() > 40 {
            failures.drain(0..failures.len() - 40);
        }
        history.retain(|point| point.requests > 0);
        Folded {
            overview: Overview {
                rps: recent / 60.0,
                p95_ms,
                error_ratio: if recent == 0.0 { 0.0 } else { recent_errors / recent },
                bytes_in,
                bytes_out,
                series,
                routers,
                upstreams,
            },
            history,
            failures,
        }
    }

    pub fn prometheus(&self) -> String {
        let overview = self.overview();
        let mut out = String::new();
        out.push_str("# TYPE pinghub_requests_per_second gauge\n");
        out.push_str(&format!("pinghub_requests_per_second {}\n", overview.rps));
        out.push_str("# TYPE pinghub_latency_p95_ms gauge\n");
        out.push_str(&format!("pinghub_latency_p95_ms {}\n", overview.p95_ms));
        out.push_str("# TYPE pinghub_error_ratio gauge\n");
        out.push_str(&format!("pinghub_error_ratio {}\n", overview.error_ratio));
        out.push_str("# TYPE pinghub_bytes_in_60s gauge\n");
        out.push_str(&format!("pinghub_bytes_in_60s {}\n", overview.bytes_in));
        out.push_str("# TYPE pinghub_bytes_out_60s gauge\n");
        out.push_str(&format!("pinghub_bytes_out_60s {}\n", overview.bytes_out));
        let (open, _) = self.connection_view(None, 0);
        out.push_str("# TYPE pinghub_connections gauge\n");
        for (lane, count) in [
            ("http", open.http),
            ("sse", open.sse),
            ("websocket", open.websocket),
            ("grpc", open.grpc),
            ("tcp", open.tcp),
            ("connect", open.connect),
        ] {
            out.push_str(&format!("pinghub_connections{{lane=\"{lane}\"}} {count}\n"));
        }
        let protocols = self.protocol_view(None);
        out.push_str("# TYPE pinghub_http_version_requests_total counter\n");
        for row in protocols.http {
            out.push_str(&format!("pinghub_http_version_requests_total{{version=\"{}\"}} {}\n", row.label, row.count));
        }
        out.push_str("# TYPE pinghub_grpc_outcomes_total counter\n");
        for row in protocols.grpc {
            out.push_str(&format!("pinghub_grpc_outcomes_total{{status=\"{}\"}} {}\n", row.label, row.count));
        }
        out.push_str("# TYPE pinghub_connect_events_total counter\n");
        for row in self.connect_view() {
            out.push_str(&format!("pinghub_connect_events_total{{outcome=\"{}\"}} {}\n", row.label, row.count));
        }
        out.push_str("# TYPE pinghub_protection_events_total counter\n");
        for item in self.protection_counts() {
            out.push_str(&format!("pinghub_protection_events_total{{reason=\"{}\"}} {}\n", item.reason, item.count));
        }
        out.push_str("# TYPE pinghub_upstream_healthy gauge\n");
        for metric in ["in_flight", "failures", "probe_enabled", "probe_pending", "probe_success", "probe_duration_seconds",
            "probe_timestamp_seconds", "probe_consecutive_failures", "probe_blocked", "probe_stale"] {
            out.push_str(&format!("# TYPE pinghub_upstream_{metric} gauge\n"));
        }
        let now = now_secs();
        for upstream in &overview.upstreams {
            let labels = format!("service=\"{}\",url=\"{}\"", escape(&upstream.service), escape(&upstream.url));
            let mut gauge = |key: &str, value: f64| {
                use std::fmt::Write;
                let _ = writeln!(out, "pinghub_upstream_{key}{{{labels}}} {value}");
            };
            gauge("healthy", u8::from(upstream.healthy) as f64);
            gauge("in_flight", upstream.in_flight as f64);
            gauge("failures", upstream.fails as f64);
            gauge("probe_enabled", u8::from(upstream.active_check) as f64);
            gauge("probe_pending", u8::from(upstream.active_check && upstream.probe.is_none()) as f64);
            if let Some(p) = &upstream.probe {
                gauge("probe_success", u8::from(p.failure.is_none()) as f64);
                gauge("probe_duration_seconds", p.elapsed_ms as f64 / 1000.);
                gauge("probe_timestamp_seconds", p.checked_at as f64);
                gauge("probe_consecutive_failures", p.consecutive_failures as f64);
                gauge("probe_blocked", u8::from(p.blocked) as f64);
                gauge("probe_stale", u8::from(upstream.stale(now)) as f64);
            }
        }
        out
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

struct Folded {
    overview: Overview,
    history: Vec<HistoryPoint>,
    failures: Vec<Failure>,
}

const LATENCY_SLOTS: usize = 512;

impl Cell {
    fn new() -> Self {
        Self { epoch: AtomicU64::new(0), state: AtomicU8::new(0), value: AtomicU64::new(0) }
    }

    /// Add `amount` to the counter for `epoch`. A later epoch replaces the slot.
    fn add(&self, mut epoch: u64, amount: u64) {
        if amount == 0 {
            return;
        }
        loop {
            if self.state.load(Ordering::Acquire) == 1 {
                std::hint::spin_loop();
                continue;
            }
            let seen = self.epoch.load(Ordering::Acquire);
            if seen > epoch {
                epoch = seen;
                continue;
            }
            if seen != epoch {
                if self.state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    let current = self.epoch.load(Ordering::Relaxed);
                    if current > epoch {
                        self.state.store(0, Ordering::Release);
                        epoch = current;
                        continue;
                    }
                    if current != epoch {
                        self.value.store(amount, Ordering::Relaxed);
                        self.epoch.store(epoch, Ordering::Release);
                        self.state.store(0, Ordering::Release);
                        return;
                    }
                    self.state.store(0, Ordering::Release);
                }
                continue;
            }
            let current = self.value.load(Ordering::Relaxed);
            if self.state.load(Ordering::Acquire) != 0 || self.epoch.load(Ordering::Acquire) != epoch {
                continue;
            }
            if self
                .value
                .compare_exchange_weak(current, current.wrapping_add(amount), Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        }
    }

    fn read(&self, epoch: u64) -> u64 {
        loop {
            if self.state.load(Ordering::Acquire) == 1 {
                std::hint::spin_loop();
                continue;
            }
            let seen = self.epoch.load(Ordering::Acquire);
            let value = self.value.load(Ordering::Acquire);
            if self.state.load(Ordering::Acquire) == 0 && self.epoch.load(Ordering::Acquire) == seen {
                return if seen == epoch { value } else { 0 };
            }
        }
    }
}

impl AtomicBucket {
    fn new() -> Self {
        Self {
            s2: Cell::new(),
            s3: Cell::new(),
            s4: Cell::new(),
            s5: Cell::new(),
            bytes_in: Cell::new(),
            bytes_out: Cell::new(),
        }
    }
}

impl AtomicMinute {
    fn new() -> Self {
        Self { requests: Cell::new(), errors: Cell::new(), bytes_in: Cell::new(), bytes_out: Cell::new() }
    }
}

impl LatencyRing {
    fn with_capacity(capacity: usize) -> Self {
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(AtomicU64::new(0));
        }
        Self { slots: slots.into_boxed_slice(), cursor: AtomicUsize::new(0) }
    }

    fn note(&self, duration_ms: u64) {
        let index = self.cursor.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        self.slots[index].store(duration_ms.min(u32::MAX as u64).saturating_add(1), Ordering::Relaxed);
    }

    fn samples(&self) -> Vec<u32> {
        self.slots
            .iter()
            .filter_map(|slot| {
                let value = slot.load(Ordering::Relaxed);
                if value == 0 { None } else { Some((value - 1) as u32) }
            })
            .collect()
    }
}

impl Shard {
    fn new() -> Self {
        Self {
            buckets: (0..WINDOW).map(|_| AtomicBucket::new()).collect(),
            minutes: (0..HISTORY).map(|_| AtomicMinute::new()).collect(),
            latency: LatencyRing::with_capacity(LATENCY_SLOTS),
            routers: arc_swap::ArcSwap::from_pointee(HashMap::with_hasher(NameBuild)),
            failures: Mutex::new(VecDeque::new()),
            protocols: ProtocolCounters::default(),
        }
    }

    fn bump_router(&self, router: &Arc<str>, now: u64, status: u16, duration: u64, bytes_out: u64, protocol: RequestProtocol) {
        let map = self.routers.load();
        if let Some(series) = map.get(router.as_ref()) {
            series.note(now, status, duration, bytes_out);
            series.protocols.record(protocol);
            return;
        }
        drop(map);
        self.routers.rcu(|current| {
            if current.contains_key(router.as_ref()) {
                return Arc::clone(current);
            }
            let mut next = HashMap::with_capacity_and_hasher(current.len() + 1, NameBuild);
            next.extend(current.iter().map(|(name, series)| (Arc::clone(name), Arc::clone(series))));
            next.insert(Arc::clone(router), Arc::new(RouterSeries::new()));
            Arc::new(next)
        });
        if let Some(series) = self.routers.load().get(router.as_ref()) {
            series.note(now, status, duration, bytes_out);
            series.protocols.record(protocol);
        }
    }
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

fn now_secs() -> u64 {
    now_millis() / 1000
}

/// Wall time refreshed about ten times a second. Request accounting reads this
/// instead of asking the operating system for the clock on every request.
pub fn now_millis() -> u64 {
    static START: Once = Once::new();
    static MILLIS: AtomicU64 = AtomicU64::new(0);
    START.call_once(|| {
        MILLIS.store(wall_millis(), Ordering::Relaxed);
        let _ = std::thread::Builder::new().name("pinghub-clock".into()).spawn(|| {
            loop {
                std::thread::sleep(Duration::from_millis(100));
                MILLIS.store(wall_millis(), Ordering::Relaxed);
            }
        });
    });
    let cached = MILLIS.load(Ordering::Relaxed);
    if cached == 0 { wall_millis() } else { cached }
}

fn wall_millis() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|duration| duration.as_millis() as u64).unwrap_or(0)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn response_status_is_fragment_safe_and_bounded() {
        use tokio::io::AsyncWriteExt;
        let (mut tx, mut rx) = tokio::io::duplex(1);
        let writer = tokio::spawn(async move {
            tx.write_all(b"HTTP/1.1 204 \xff\r\n").await.unwrap();
        });
        assert_eq!(response_status(&mut rx).await, Some(204));
        writer.await.unwrap();
        for line in ["HTTP/1.1 2000 OK\r\n", "bad 200 OK\r\n", "HTTP/1.1 200", "HTTP/1.1 200 OK\n",
            "HTTP/1.1 600 Bad\r\n", "HTTP/1.1 200 A\rB\r\n"] {
            assert_eq!(response_status(&mut line.as_bytes()).await, None);
        }
        let huge = format!("HTTP/1.1 200 {}\r\n", "x".repeat(1024));
        assert_eq!(response_status(&mut huge.as_bytes()).await, None);
    }

    #[test]
    fn stale_readiness_is_visible_without_changing_eligibility() {
        let metrics = Metrics::new();
        let mut peer = UpstreamStat {
            service: "api".into(), url: "http://app".into(), active_check: true,
            healthy: true, in_flight: 1, fails: 0, probe: None,
        };
        metrics.set_upstream(peer.clone());
        assert!(!metrics.prometheus().contains("pinghub_upstream_probe_success{"));
        peer.probe = Some(ProbeStat {
            checked_at: 10, elapsed_ms: 8, status: Some(204), failure: None,
            consecutive_failures: 0, blocked: false, last_failure_at: None, stale_after: 20,
        });
        assert!(!peer.needs_attention(15));
        assert!(peer.needs_attention(21) && peer.healthy);
        metrics.set_upstream(peer);
        let text = metrics.prometheus();
        assert!(text.lines().any(|l| l.starts_with("pinghub_upstream_probe_stale{") && l.ends_with(" 1")));
    }

    #[test]
    fn protection_events_keep_process_totals_and_scope_breakdowns() {
        let metrics = Metrics::new();
        metrics.record_scoped_protection(ProtectionEvent::RateLimit, Arc::from("api"));
        metrics.record_protection(ProtectionEvent::RateLimit);
        let items = metrics.insights().protections;
        assert!(items.iter().any(|item| item.reason == "rate_limit" && item.scope.is_none() && item.count == 2));
        assert!(items.iter().any(|item| item.reason == "rate_limit" && item.scope.as_deref() == Some("api") && item.count == 1));
        assert!(metrics.prometheus().contains("pinghub_protection_events_total{reason=\"rate_limit\"} 2"));
    }

    #[test]
    fn a_failure_reuses_the_router_name() {
        let metrics = Metrics::new();
        let name: Arc<str> = Arc::from("app");
        metrics.record_shared(&name, 502, 1, 0, 0);
        metrics.record_shared(&name, 503, 1, 0, 0);
        let mut seen = Vec::new();
        for shard in &metrics.shards {
            for failure in lock(&shard.failures).iter() {
                seen.push(Arc::clone(&failure.router));
            }
        }
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|router| Arc::ptr_eq(router, &name)));
        let insights = metrics.insights();
        assert!(insights.failures.iter().any(|item| item.status == 503 && item.router == "app"));
    }

    #[test]
    fn records_a_request_into_the_overview() {
        let metrics = Metrics::new();
        metrics.record("app", 200, 12);
        metrics.record("app", 500, 40);
        let overview = metrics.overview();
        assert!(overview.rps > 0.0);
        assert!(overview.p95_ms >= 12);
        assert!(overview.routers.iter().any(|router| router.name == "app"));
        let text = metrics.prometheus();
        assert!(text.contains("pinghub_requests_per_second"));
        metrics.record_io("app", 502, 5, 100, 400);
        let insights = metrics.insights();
        assert!(insights.bytes_out >= 400);
        assert!(insights.failures.iter().any(|item| item.status == 502 && item.router == "app"));
        assert!(insights.history.iter().any(|item| item.requests >= 3));
    }

    #[test]
    fn the_request_clock_stays_near_the_wall_and_is_reused() {
        let wall = wall_millis();
        let first = now_millis();
        let mut distinct = 1u32;
        let mut previous = first;
        for _ in 0..64 {
            let sample = now_millis();
            if sample != previous {
                distinct += 1;
                previous = sample;
            }
        }
        assert!(distinct <= 2, "clock moved on {distinct} of 64 reads");
        let later = wall_millis();
        assert!(first + 1_000 >= wall && first <= later.saturating_add(1_000));
        assert_eq!(now_secs(), now_millis() / 1000);
    }

    #[test]
    fn a_router_name_is_shared_across_records() {
        let metrics = Metrics::new();
        let name: Arc<str> = Arc::from("app");
        let before = Arc::strong_count(&name);
        for _ in 0..64 {
            metrics.record_shared(&name, 200, 1, 0, 0);
        }
        let added = Arc::strong_count(&name) - before;
        assert!(added > 0);
        assert!(added <= SHARDS);
    }

    #[test]
    fn one_worker_uses_every_latency_ring() {
        let mut counts = [0; SHARDS];
        for _ in 0..2 * SHARDS {
            counts[super::request_shard()] += 1;
        }
        assert_eq!(counts, [2; SHARDS]);
    }

    #[test]
    fn requests_on_many_threads_add_up() {
        let metrics = Arc::new(Metrics::new());
        let mut threads = Vec::new();
        for _ in 0..8 {
            let metrics = metrics.clone();
            threads.push(std::thread::spawn(move || {
                for _ in 0..100 {
                    metrics.record("app", 200, 8);
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        let overview = metrics.overview();
        let total: u64 = overview.series.iter().map(|point| point.s2xx).sum();
        assert_eq!(total, 800);
        let spark: u64 = overview.routers.iter().find(|router| router.name == "app").expect("app").spark.iter().sum();
        assert_eq!(spark, 800);
    }

    #[test]
    fn a_busy_access_log_drops_the_line_instead_of_waiting() {
        let dir = std::env::temp_dir().join(format!("pinghub-access-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logs = LogHub::open(&dir);
        logs.set_enabled(true);
        let _held = logs.file_lock();
        let started = std::time::Instant::now();
        logs.publish(sample_event("busy"));
        assert!(started.elapsed() < std::time::Duration::from_millis(200));
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(_held);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let path = dir.join("access.jsonl");
        if path.exists() {
            let text = std::fs::read_to_string(path).unwrap();
            assert!(!text.contains("busy"), "{text}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_removed_upstream_leaves_the_overview() {
        let metrics = Metrics::new();
        metrics.set_upstream(UpstreamStat { service: "app".into(), url: "http://old".into(), healthy: true, in_flight: 0, fails: 0, probe: None, active_check: false });
        metrics.set_upstream(UpstreamStat { service: "app".into(), url: "http://new".into(), healthy: true, in_flight: 1, fails: 0, probe: None, active_check: false });
        let mut live = std::collections::HashSet::new();
        live.insert("app|http://new".into());
        metrics.retain_upstreams(&live);
        let upstreams = metrics.overview().upstreams;
        assert_eq!(upstreams.len(), 1);
        assert_eq!(upstreams[0].url, "http://new");
        assert_eq!(upstreams[0].in_flight, 1);
        metrics.record_io("old", 200, 1, 0, 0);
        metrics.record_io("new", 200, 1, 0, 0);
        let mut names = std::collections::HashSet::new();
        names.insert("new".into());
        metrics.retain_routers(&names);
        let left: Vec<_> = metrics.overview().routers.into_iter().map(|router| router.name).collect();
        assert_eq!(left, vec!["new".to_string()]);
    }

    #[test]
    fn an_open_connection_keeps_the_same_router_name() {
        let metrics = Metrics::new();
        let name: Arc<str> = Arc::from("app");
        let before = Arc::strong_count(&name);
        let http = metrics.open_connection(Lane::Http, Arc::clone(&name), "127.0.0.1".parse().unwrap(), 0, 0);
        assert_eq!(http, 0);
        assert_eq!(Arc::strong_count(&name), before);
        assert_eq!(metrics.connections().0.http, 1);
        assert!(metrics.connections().1.is_empty());
        metrics.close_connection(http, 0, 0);
        assert_eq!(metrics.connections().0.http, 0);
        let id = metrics.open_connection(Lane::Websocket, Arc::clone(&name), "127.0.0.1".parse().unwrap(), 0, 0);
        assert_eq!(Arc::strong_count(&name), before + 1);
        assert_eq!(metrics.connections().1[0].router, "app");
        metrics.close_connection(id, 0, 0);
        assert_eq!(Arc::strong_count(&name), before);
    }

    #[test]
    fn an_open_connection_is_counted_until_it_closes() {
        let metrics = Metrics::new();
        let socket = metrics.open_connection(Lane::Websocket, "app", "127.0.0.1".parse().unwrap(), 0, 0);
        let counted = metrics.open_connection(Lane::Http, "app", "127.0.0.1".parse().unwrap(), 5, 9);
        let stream = metrics.open_connection(Lane::Sse, "events", "10.0.0.4".parse().unwrap(), 0, 0);
        metrics.note_bytes(stream, 12, 80);
        let (open, rows) = metrics.connections();
        assert_eq!(open.http, 1);
        assert_eq!(open.websocket, 1);
        assert_eq!(open.sse, 1);
        assert_eq!(open.tcp, 0);
        assert!(rows.iter().any(|row| row.id == stream && row.bytes_out == 80 && row.lane == "sse" && row.peer == "10.0.0.4"));
        assert!(rows.iter().all(|row| row.id != counted));
        let promoted = metrics.promote_http(Lane::Grpc, "app", "127.0.0.1".parse().unwrap(), 5, 9);
        assert_ne!(promoted, 0);
        assert_eq!(metrics.connections().0.http, 0);
        assert_eq!(metrics.connections().0.grpc, 1);
        metrics.close_connection(promoted, 5, 9);
        metrics.set_lane(socket, Lane::Grpc);
        assert_eq!(metrics.connections().0.grpc, 1);
        metrics.close_connection(socket, 1, 2);
        metrics.close_connection(stream, 12, 80);
        assert_eq!(metrics.connections().0.websocket, 0);
        assert_eq!(metrics.connections().0.sse, 0);
        assert!(metrics.prometheus().contains("pinghub_connections{lane=\"tcp\"} 0"));
    }

    #[test]
    fn http_requests_are_counted_without_a_shared_row() {
        let metrics = Arc::new(Metrics::new());
        let mut threads = Vec::new();
        for _ in 0..8 {
            let metrics = Arc::clone(&metrics);
            threads.push(std::thread::spawn(move || {
                for _ in 0..50 {
                    let id = metrics.open_connection(Lane::Http, "app", "127.0.0.1".parse().unwrap(), 1, 1);
                    assert_eq!(id, 0);
                    metrics.close_connection(id, 1, 1);
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(metrics.connections().0.http, 0);
        assert!(metrics.connections().1.is_empty());
        let held = metrics.open_connection(Lane::Http, "app", "127.0.0.1".parse().unwrap(), 0, 0);
        assert_eq!(metrics.connections().0.http, 1);
        metrics.close_connection(held, 0, 0);
    }

    #[test]
    fn live_byte_counts_stay_on_their_own_connection() {
        let metrics = Arc::new(Metrics::new());
        let ids: Vec<u64> = (0..32).map(|index| metrics.open_connection(Lane::Sse, "events", format!("10.0.0.{index}").parse().unwrap(), 0, 0)).collect();
        let mut threads = Vec::new();
        for (index, id) in ids.iter().copied().enumerate() {
            let metrics = metrics.clone();
            threads.push(std::thread::spawn(move || metrics.note_bytes(id, index as u64, index as u64 * 10)));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        let (open, rows) = metrics.connections();
        assert_eq!(open.sse, 32);
        for (index, id) in ids.iter().copied().enumerate() {
            let row = rows.iter().find(|row| row.id == id).unwrap();
            assert_eq!(row.bytes_in, index as u64);
            assert_eq!(row.bytes_out, index as u64 * 10);
        }
    }

    #[test]
    fn an_idle_log_hub_does_not_want_events_until_someone_is_listening() {
        let logs = LogHub::open(std::path::Path::new("."));
        assert!(!logs.active());
        let live = logs.subscribe();
        assert!(logs.active());
        drop(live);
        assert!(!logs.active());
        logs.set_enabled(true);
        assert!(logs.active());
    }

    #[test]
    fn json_access_log_stays_off_until_enabled() {
        let dir = std::env::temp_dir().join(format!("pinghub-access-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logs = LogHub::open(&dir);
        let event = AccessEvent {
            at_unix_ms: 1,
            router: "whoami".into(),
            service: "whoami".into(),
            host: "localhost".into(),
            method: "GET".into(),
            path: "/".into(),
            status: 200,
            duration_ms: 3,
            client_ip: "127.0.0.1".into(),
            upstream: "http://127.0.0.1:3000".into(),
            request_id: "abc".into(),
            bytes_in: 0,
            bytes_out: 4,
        };
        logs.publish(event.clone());
        assert!(!dir.join("access.jsonl").exists());
        logs.set_enabled(true);
        logs.publish(event);
        let text = wait_for_line(&dir.join("access.jsonl"), "\"requestId\":\"abc\"");
        assert!(text.contains("\"requestId\":\"abc\""));
        assert!(!text.to_ascii_lowercase().contains("authorization"));
        assert!(!text.to_ascii_lowercase().contains("cookie"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn many_access_lines_do_not_wait_for_the_disk() {
        let dir = std::env::temp_dir().join(format!("pinghub-access-fast-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logs = LogHub::open(&dir);
        logs.set_enabled(true);
        let started = std::time::Instant::now();
        for index in 0..100 {
            logs.publish(sample_event(&format!("line-{index}")));
        }
        assert!(started.elapsed() < std::time::Duration::from_millis(200));
        let text = wait_for_line(&dir.join("access.jsonl"), "line-99");
        assert!(text.contains("line-0"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_event(id: &str) -> AccessEvent {
        AccessEvent {
            at_unix_ms: 1,
            router: "app".into(),
            service: "app".into(),
            host: "localhost".into(),
            method: "GET".into(),
            path: "/".into(),
            status: 200,
            duration_ms: 1,
            client_ip: "127.0.0.1".into(),
            upstream: String::new(),
            request_id: id.into(),
            bytes_in: 0,
            bytes_out: 0,
        }
    }

    fn wait_for_line(path: &std::path::Path, needle: &str) -> String {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if let Ok(text) = std::fs::read_to_string(path) {
                if text.contains(needle) {
                    return text;
                }
            }
            if std::time::Instant::now() > deadline {
                panic!("access log did not contain {needle}");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
