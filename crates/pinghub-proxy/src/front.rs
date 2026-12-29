//! HTTP listeners follow the live snapshot. A removed address stops accepting.
//! A request that already got in keeps its connection until it finishes.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::IpNet;

use arc_swap::ArcSwap;
use pinghub_config::{CompiledSnapshot, SourceAddresses};
use pinghub_observe::{ConnectEvent, Lane, Metrics, ProtectionEvent};
use pingora_core::apps::ServerApp;
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::protocols::l4::stream::Stream as Transport;
use pingora_core::protocols::raw_connect::ProxyDigest;
use pingora_core::protocols::{GetProxyDigest, GetSocketDigest, Stream};
use pingora_proxy::HttpProxy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::admit::{room, ConnectionProtocol, Connections, ListenerAdmission};
use crate::inherit::{bind_or_inherit, released, ListenerShare};
use crate::{resolver_handle, CertResolver, Hub};

#[cfg(any(target_os = "linux", windows))]
use crate::plain::Plain;
#[cfg(not(any(target_os = "linux", windows)))]
type Plain = Transport;

const TCP_CONNECTIONS: u32 = 16384;
const CLIENT_CONNECTIONS: u32 = 64;

// An isolated rejection should not hold up the next peer. When clients
// reconnect aggressively, keep the original per-refusal pause. Successful
// accepts must not let an over-limit client reset that backoff.
#[derive(Default)]
struct RefusalBudget {
    last: Option<tokio::time::Instant>,
}

impl RefusalBudget {
    const PERIOD: Duration = Duration::from_millis(5);
    const QUIET: Duration = Duration::from_millis(50);

    fn record(&mut self, now: tokio::time::Instant) -> Option<tokio::time::Instant> {
        let prior = self.last.replace(now)?;
        (now.duration_since(prior) < Self::QUIET).then(|| now + Self::PERIOD)
    }
}

pub async fn serve_http(
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    proxy: Arc<HttpProxy<Hub>>,
    resolver: Arc<CertResolver>,
    publish: Arc<dyn Fn(Vec<(String, bool)>) + Send + Sync>,
    shutdown: watch::Receiver<bool>,
) {
    serve_http_shared(snapshot, proxy, resolver, publish, Arc::new(ListenerShare::new()), shutdown).await;
}

/// Same as [`serve_http_shared`], and the listener set is refreshed as soon as `applied` changes.
pub async fn serve_http_when_applied(
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    proxy: Arc<HttpProxy<Hub>>,
    resolver: Arc<CertResolver>,
    publish: Arc<dyn Fn(Vec<(String, bool)>) + Send + Sync>,
    share: Arc<ListenerShare>,
    applied: watch::Receiver<u64>,
    shutdown: watch::Receiver<bool>,
) {
    serve_http_capped(snapshot, proxy, resolver, publish, share, applied, shutdown, TCP_CONNECTIONS, CLIENT_CONNECTIONS, None, 1).await;
}

pub async fn serve_http_with_metrics(
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    proxy: Arc<HttpProxy<Hub>>,
    resolver: Arc<CertResolver>,
    publish: Arc<dyn Fn(Vec<(String, bool)>) + Send + Sync>,
    share: Arc<ListenerShare>,
    applied: watch::Receiver<u64>,
    shutdown: watch::Receiver<bool>,
    metrics: Arc<Metrics>,
) {
    serve_http_on_workers(snapshot, proxy, resolver, publish, share, applied, shutdown, metrics, 1).await;
}

/// The daemon supplies its CPU budget. Embedders keep using their existing runtime.
pub async fn serve_http_on_workers(
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    proxy: Arc<HttpProxy<Hub>>,
    resolver: Arc<CertResolver>,
    publish: Arc<dyn Fn(Vec<(String, bool)>) + Send + Sync>,
    share: Arc<ListenerShare>,
    applied: watch::Receiver<u64>,
    shutdown: watch::Receiver<bool>,
    metrics: Arc<Metrics>,
    workers: usize,
) {
    serve_http_capped(snapshot, proxy, resolver, publish, share, applied, shutdown, TCP_CONNECTIONS, CLIENT_CONNECTIONS, Some(metrics), workers).await;
}

pub async fn serve_http_shared(
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    proxy: Arc<HttpProxy<Hub>>,
    resolver: Arc<CertResolver>,
    publish: Arc<dyn Fn(Vec<(String, bool)>) + Send + Sync>,
    share: Arc<ListenerShare>,
    shutdown: watch::Receiver<bool>,
) {
    let (apply_tx, apply_rx) = watch::channel(0u64);
    serve_http_capped(snapshot, proxy, resolver, publish, share, apply_rx, shutdown, TCP_CONNECTIONS, CLIENT_CONNECTIONS, None, 1).await;
    drop(apply_tx);
}

async fn serve_http_capped(
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    proxy: Arc<HttpProxy<Hub>>,
    resolver: Arc<CertResolver>,
    publish: Arc<dyn Fn(Vec<(String, bool)>) + Send + Sync>,
    share: Arc<ListenerShare>,
    mut applied: watch::Receiver<u64>,
    mut shutdown: watch::Receiver<bool>,
    limit: u32,
    client_limit: u32,
    metrics: Option<Arc<Metrics>>,
    workers: usize,
) {
    #[cfg(target_os = "linux")]
    let workers = share.workers.get_or_init(|| crate::workers::Workers::new(workers)).clone();
    #[cfg(not(target_os = "linux"))]
    let _ = workers;
    let open = Arc::new(AtomicU32::new(0));
    let connections = Connections::new(snapshot.clone(), client_limit, metrics);
    let mut tls = TlsSettings::intermediate("", "").expect("tls settings");
    tls.set_cert_resolver(resolver_handle(resolver.clone()));
    tls.enable_h2();
    let (pools, threads) = handshake_offload();
    tls.set_offload_threadpool(pools, threads);
    let acceptor = Arc::new(tls.build());
    let book = Arc::new(Book {
        open: Mutex::new(HashMap::new()),
        publish,
    });
    let mut running: HashMap<String, Running> = HashMap::new();
    let quic_lifetime = watch::Sender::new(());
    let mut quic: HashMap<String, crate::http3::QuicListener> = HashMap::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        sync_listeners(
            #[cfg(target_os = "linux")]
            &workers,
            &mut running, &snapshot, &proxy, &acceptor, &resolver, &shutdown,
            &book, &share, &open, limit, &connections,
        );
        crate::http3::sync(&mut quic, &snapshot, &proxy, &resolver, &shutdown, &connections, share.clone(), &quic_lifetime);
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            changed = applied.changed() => {
                if changed.is_err() {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
    }
    for (_, listener) in running {
        let _ = listener.stop.send(true);
    }
    for (_, listener) in quic {
        let _ = listener.stop.send(true);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        // Listeners hold an Arc across accept and admission, even after
        // removal by Apply. No new connection can appear after the last
        // listener and its CountHolds have dropped their references.
        let tcp_idle = Arc::strong_count(&open) == 1;
        let quic_idle = quic_lifetime.receiver_count() == 0;
        if tcp_idle && quic_idle {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct Running {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

struct Book {
    open: Mutex<HashMap<String, (String, bool)>>,
    publish: Arc<dyn Fn(Vec<(String, bool)>) + Send + Sync>,
}

impl Book {
    fn set(&self, key: String, value: (String, bool)) {
        let mut open = self.open.lock().unwrap_or_else(|poison| poison.into_inner());
        open.insert(key, value);
        self.emit(&open);
    }

    fn remove(&self, key: &str) {
        let mut open = self.open.lock().unwrap_or_else(|poison| poison.into_inner());
        if open.remove(key).is_some() {
            self.emit(&open);
        }
    }

    fn emit(&self, open: &HashMap<String, (String, bool)>) {
        let mut rows: Vec<_> = open.values().cloned().collect();
        rows.sort();
        (self.publish)(rows);
    }
}

struct Listed {
    key: String,
    book: Arc<Book>,
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.book.remove(&self.key);
    }
}

fn sync_listeners(
    #[cfg(target_os = "linux")] workers: &crate::workers::Workers,
    running: &mut HashMap<String, Running>,
    snapshot: &Arc<ArcSwap<CompiledSnapshot>>,
    proxy: &Arc<HttpProxy<Hub>>,
    acceptor: &Arc<pingora_core::listeners::tls::Acceptor>,
    resolver: &Arc<CertResolver>,
    shutdown: &watch::Receiver<bool>,
    book: &Arc<Book>,
    share: &Arc<ListenerShare>,
    open: &Arc<AtomicU32>,
    limit: u32,
    connections: &Connections,
) {
    let current = snapshot.load();
    let mut live = Vec::new();
    for entry in current.entry_points.values().filter(|entry| entry.tcp_target.is_none()) {
        live.push(listener_key(entry));
    }
    running.retain(|key, listener| {
        if listener.task.is_finished() {
            return false;
        }
        let still = live.iter().any(|item| item == key);
        if !still {
            let _ = listener.stop.send(true);
        }
        still
    });
    for entry in current.entry_points.values().filter(|entry| entry.tcp_target.is_none()) {
        let key = listener_key(entry);
        if running.contains_key(&key) {
            continue;
        }
        let (stop, watch_stop) = watch::channel(false);
        let task = tokio::spawn(serve_one(
            #[cfg(target_os = "linux")] workers.clone(),
            snapshot.clone(),
            key.clone(),
            entry.address.clone(),
            entry.listen,
            entry.tls,
            Arc::new(entry.proxy_protocol.clone()),
            acceptor.clone(),
            resolver.clone(),
            entry.client_ca_pem.clone(),
            proxy.clone(),
            watch_stop,
            shutdown.clone(),
            book.clone(),
            share.clone(),
            open.clone(),
            limit,
            connections.listener(entry.listen),
        ));
        running.insert(key, Running { stop, task });
    }
}

pub(crate) fn listener_key(entry: &pinghub_config::CompiledEntry) -> String {
    let mut hasher = DefaultHasher::new();
    entry.name.hash(&mut hasher);
    entry.listen.hash(&mut hasher);
    entry.tls.hash(&mut hasher);
    entry.client_ca_pem.hash(&mut hasher);
    for net in &entry.proxy_protocol {
        net.to_string().hash(&mut hasher);
    }
    format!("{:016x}", hasher.finish())
}

struct SharedHold {
    share: Arc<ListenerShare>,
    release: Arc<AtomicBool>,
}

impl Drop for SharedHold {
    fn drop(&mut self) {
        self.share.untrack(&self.release);
    }
}

async fn wait_release(flag: Arc<std::sync::atomic::AtomicBool>) {
    while !released(&flag) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn handshake_offload() -> (usize, usize) {
    let cores = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1);
    (1, cores.clamp(1, 4))
}

pub(crate) fn configured_connect(snapshot: &CompiledSnapshot, authority: &str) -> Option<String> {
    let (host, port) = split_connect(authority)?;
    for service in snapshot.services.values() {
        for server in &service.servers {
            if server.target.port == port && server.target.host.eq_ignore_ascii_case(host) {
                return Some(dial_authority(&server.target.host, port));
            }
        }
    }
    None
}

fn split_connect(authority: &str) -> Option<(&str, u16)> {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return (!host.is_empty()).then_some(()).and(port.parse().ok()).map(|port| (host, port));
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    Some((host, port.parse().ok()?))
}

fn dial_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

// Classify only the first plain HTTP request. Readiness does not imply that a
// whole line is available. In particular a timed peek can miss CONNECT on Windows.
async fn plain_transport(
    mut socket: TcpStream, snapshot: &ArcSwap<CompiledSnapshot>, peer: IpAddr, metrics: Option<&Metrics>,
) -> Option<Plain> {
    const METHOD: &[u8; 8] = b"CONNECT ";
    let mut prefix = [0; METHOD.len()];
    let idle = Duration::from_secs(60);
    #[cfg(unix)]
    {
        // Ordinary HTTP stays on the zero-copy peek path on Unix.
        let n = tokio::time::timeout(idle, socket.peek(&mut prefix)).await.ok()?.ok()?;
        if n == 0 {
            return None;
        }
        if !prefix[..n].eq_ignore_ascii_case(&METHOD[..n]) {
            return Some(Plain::from(socket));
        }
    }
    let mut n = tokio::time::timeout(idle, socket.read(&mut prefix)).await.ok()?.ok()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while n > 0 {
        if !prefix[..n].eq_ignore_ascii_case(&METHOD[..n]) {
            let mut transport = Plain::from(socket);
            transport.rewind(&prefix[..n]);
            return Some(transport);
        }
        if n == METHOD.len() {
            // Only a tunnel needs a header buffer and bidirectional copy state.
            Box::pin(handle_connect(socket, prefix, deadline, snapshot, peer, metrics)).await;
            return None;
        }
        let read = tokio::time::timeout_at(deadline, socket.read(&mut prefix[n..])).await.ok()?.ok()?;
        if read == 0 {
            break;
        }
        n += read;
    }
    None
}

fn connect_authority(head: &[u8]) -> Option<&str> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    if request.parse(head).ok()? != httparse::Status::Complete(head.len())
        || !request.method?.eq_ignore_ascii_case("CONNECT")
    {
        return None;
    }
    let mut length = false;
    for h in request.headers {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            if length || h.value != b"0" {
                return None;
            }
            length = true;
        }
    }
    let authority = request.path?;
    split_connect(authority)?;
    Some(authority)
}

async fn handle_connect(
    mut socket: TcpStream, prefix: [u8; 8], deadline: tokio::time::Instant,
    snapshot: &ArcSwap<CompiledSnapshot>, peer: IpAddr, metrics: Option<&Metrics>,
) {
    let mut buf = [0; 1024];
    buf[..prefix.len()].copy_from_slice(&prefix);
    let mut filled = prefix.len();
    while filled < buf.len() {
        let start = filled - 3;
        let Ok(Ok(n)) = tokio::time::timeout_at(deadline, socket.read(&mut buf[filled..])).await else { break };
        if n == 0 {
            break;
        }
        filled += n;
        let Some(offset) = buf[start..filled].windows(4).position(|w| w == b"\r\n\r\n") else { continue };
        let end = start + offset + 4;
        let Some(authority) = connect_authority(&buf[..end]) else { break };
        let Some(target) = configured_connect(&snapshot.load(), authority) else {
            if let Some(metrics) = metrics {
                metrics.record_connect(ConnectEvent::Rejected);
            }
            let _ = socket.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            return;
        };
        // A client may coalesce the first binary payload with its request.
        // Replay through the normal metered copy path, exactly once.
        let mut client = Transport::from(socket);
        client.rewind(&buf[end..filled]);
        let _ = open_connect_tunnel(client, &target, peer, metrics).await;
        return;
    }
    if let Some(metrics) = metrics {
        metrics.record_connect(ConnectEvent::InvalidPreface);
    }
    let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
}

async fn open_connect_tunnel(
    mut client: Transport, target: &str, peer: IpAddr, metrics: Option<&Metrics>,
) -> std::io::Result<()> {
    let record = |event| {
        if let Some(metrics) = metrics {
            metrics.record_connect(event);
        }
    };
    let mut upstream = match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target)).await {
        Ok(Ok(stream)) => stream,
        _ => {
            record(ConnectEvent::UpstreamFailed);
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    if let Err(error) = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await {
        record(ConnectEvent::ClientDisconnected);
        return Err(error);
    }
    if let Some(metrics) = metrics {
        record(ConnectEvent::Established);
        let live = crate::tunnel::TunnelLive::open(metrics, Lane::Connect, Arc::from("CONNECT"), peer);
        let _ = tokio::io::copy_bidirectional(&mut live.client(client), &mut live.upstream(upstream)).await;
    } else {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }
    Ok(())
}

async fn serve_one(
    #[cfg(target_os = "linux")] workers: crate::workers::Workers,
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    key: String,
    address: String,
    listen: SocketAddr,
    tls: bool,
    trusted: Arc<Vec<IpNet>>,
    acceptor: Arc<pingora_core::listeners::tls::Acceptor>,
    resolver: Arc<CertResolver>,
    client_ca: String,
    proxy: Arc<HttpProxy<Hub>>,
    mut stop: watch::Receiver<bool>,
    shutdown: watch::Receiver<bool>,
    book: Arc<Book>,
    share: Arc<ListenerShare>,
    open: Arc<AtomicU32>,
    limit: u32,
    admission: Arc<ListenerAdmission>,
) {
    let (listener, release) = match bind_or_inherit(&share, listen).await {
        Ok(bound) => bound,
        Err(error) => {
            tracing::error!(%error, %listen, "http listener did not bind");
            return;
        }
    };
    let _shared = SharedHold { share: share.clone(), release: release.clone() };
    let acceptor = if !tls || client_ca.is_empty() {
        acceptor
    } else {
        match crate::tls::client_verifier(&client_ca) {
            Ok(verifier) => {
                let mut settings = TlsSettings::intermediate("", "").expect("tls settings");
                settings.set_cert_resolver(resolver_handle(resolver));
                settings.set_client_cert_verifier(verifier);
                settings.enable_h2();
                let (pools, threads) = handshake_offload();
                settings.set_offload_threadpool(pools, threads);
                Arc::new(settings.build())
            }
            Err(error) => {
                tracing::error!(%error, %listen, "client CA was rejected");
                return;
            }
        }
    };
    tracing::info!(%listen, tls, "http listener");
    #[cfg(target_os = "linux")]
    let streams = tls.then(|| crate::workers::Multiplexed::new(&proxy, &workers));
    book.set(key.clone(), (address, tls));
    share.accepting(&release, crate::inherit::Accepting::Http(key.clone()));
    let _listed = Listed { key, book };
    let protocol = ConnectionProtocol::HttpTcp;
    let mut previous = None;
    let mut refusals = RefusalBudget::default();
    loop {
        if released(&release) {
            break;
        }
        let policy = admission.policy(protocol, limit);
        let blocked = if !room(&open, policy.process_total) {
            Some(protocol.event())
        } else if !admission.room(&policy) {
            Some(ProtectionEvent::ListenerCapacity)
        } else {
            None
        };
        if let Some(event) = blocked.filter(|event| Some(*event) != previous) {
            admission.record(event);
        }
        previous = blocked;
        let room = blocked.is_none();
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            _ = wait_release(release.clone()) => break,
            _ = tokio::time::sleep(Duration::from_millis(5)), if !room => {}
            accepted = listener.accept(), if room => {
                let Ok((socket, peer)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                };
                let Some((slot, listener_slot, policy)) = admission.claim_tcp(&open, protocol, limit, &mut stop, &release).await else {
                    break;
                };
                let client = if trusted.is_empty() {
                    match admission.claim_client(peer.ip(), &policy) {
                        Ok(hold) => Some(hold),
                        Err(event) => {
                            admission.record(event);
                            drop(socket);
                            drop(slot);
                            drop(listener_slot);
                            if let Some(deadline) = refusals.record(tokio::time::Instant::now()) {
                                tokio::time::sleep_until(deadline).await;
                            }
                            continue;
                        }
                    }
                } else {
                    None
                };
                prepare_socket(&socket);
                let local = socket.local_addr().unwrap_or(listen);
                let snapshot = snapshot.clone();
                let acceptor = acceptor.clone();
                let proxy = proxy.clone();
                let shutdown = shutdown.clone();
                let trusted = trusted.clone();
                let admission = admission.clone();
                #[cfg(target_os = "linux")]
                let streams = streams.clone();
                let serve = move |mut socket: TcpStream| async move {
                    let _slot = slot;
                    let _listener_slot = listener_slot;
                    let proxy_client = if trusted.is_empty() {
                        None
                    } else if !SourceAddresses::trusts(&trusted, peer.ip()) {
                        return;
                    } else {
                        match read_proxy_header(&mut socket).await {
                            Some(client) => client,
                            None => return,
                        }
                    };
                    let _client = if let Some(hold) = client {
                        hold
                    } else {
                        match admission.claim_client_from(peer.ip(), proxy_client.map(|addr| addr.ip()), &policy) {
                            Ok(hold) => hold,
                            Err(event) => {
                                admission.record(event);
                                return;
                            }
                        }
                    };
                    let digest = socket_digest(&socket, proxy_client.unwrap_or(peer), local);
                    let sources = (!trusted.is_empty()).then_some(SourceAddresses {
                        peer: Some(peer.ip()),
                        proxy_client: proxy_client.map(|addr| addr.ip()),
                        forwarded_client: None,
                    });
                    let io = if tls {
                        let mut transport = Transport::from(socket);
                        transport.set_socket_digest(digest);
                        if let Some(addresses) = sources {
                            set_source_addresses(&mut transport, addresses);
                        }
                        match tokio::time::timeout(Duration::from_secs(60), acceptor.tls_handshake(transport)).await {
                            Ok(Ok(stream)) => Box::new(stream) as Stream,
                            Ok(Err(error)) => {
                                tracing::debug!(%error, %peer, "tls handshake failed");
                                return;
                            }
                            Err(_) => {
                                tracing::debug!(%peer, "tls handshake timed out");
                                return;
                            }
                        }
                    } else {
                        let ip = proxy_client.unwrap_or(peer).ip();
                        let Some(mut transport) = plain_transport(socket, &snapshot, ip, admission.metrics()).await else {
                            return;
                        };
                        transport.set_socket_digest(digest);
                        if let Some(addresses) = sources {
                            set_source_addresses(&mut transport, addresses);
                        }
                        Box::new(transport)
                    };
                    #[cfg(target_os = "linux")]
                    if matches!(io.selected_alpn_proto(), Some(pingora_core::protocols::ALPN::H2)) {
                        if let Some(streams) = streams {
                            let _ = ServerApp::process_new(&streams, io, &shutdown).await;
                            return;
                        }
                    }
                    let mut reuse = ServerApp::process_new(&proxy, io, &shutdown).await;
                    while let Some(io) = reuse {
                        reuse = ServerApp::process_new(&proxy, io, &shutdown).await;
                    }
                };
                #[cfg(target_os = "linux")]
                workers.dispatch(socket, serve).await;
                #[cfg(not(target_os = "linux"))]
                tokio::spawn(serve(socket));
            }
        }
    }
}

pub(crate) fn prepare_socket(socket: &TcpStream) {
    if let Err(error) = socket.set_nodelay(true) {
        tracing::debug!(%error, "tcp nodelay was not set");
    }
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    if let Err(error) = socket2::SockRef::from(socket).set_tcp_keepalive(&keepalive) {
        tracing::debug!(%error, "tcp keepalive was not set");
    }
}

#[cfg(any(target_os = "linux", windows))]
pub(super) fn plain_stream(session: &pingora_proxy::Session) -> Option<&Plain> {
    session.as_downstream().stream()?.as_ref().as_any().downcast_ref::<Plain>()
}

const PROXY_V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";

async fn read_proxy_header(socket: &mut TcpStream) -> Option<Option<SocketAddr>> {
    let read = async {
        let mut first = [0u8; 1];
        socket.read_exact(&mut first).await.ok()?;
        if first[0] == b'P' {
            return read_proxy_v1(socket).await;
        }
        if first[0] == PROXY_V2[0] {
            return read_proxy_v2(socket).await;
        }
        None
    };
    tokio::time::timeout(Duration::from_secs(5), read).await.ok().flatten()
}

async fn read_proxy_v1(socket: &mut TcpStream) -> Option<Option<SocketAddr>> {
    let mut buf = [0u8; 107];
    buf[0] = b'P';
    let mut filled = 1usize;
    loop {
        if filled >= buf.len() {
            return None;
        }
        let peeked = socket.peek(&mut buf[filled..]).await.ok()?;
        if peeked == 0 {
            return None;
        }
        let seen = filled + peeked;
        if let Some(end) = buf[..seen].windows(2).position(|pair| pair == b"\r\n").map(|index| index + 2) {
            socket.read_exact(&mut buf[filled..end]).await.ok()?;
            return parse_proxy_v1(&buf[..end]);
        }
        socket.read_exact(&mut buf[filled..seen]).await.ok()?;
        filled = seen;
    }
}

fn parse_proxy_v1(line: &[u8]) -> Option<Option<SocketAddr>> {
    let text = std::str::from_utf8(line).ok()?.trim_end();
    let mut parts = text.split(' ');
    if parts.next() != Some("PROXY") {
        return None;
    }
    match parts.next() {
        Some("UNKNOWN") => Some(None),
        Some(family @ ("TCP4" | "TCP6")) => {
            let src: IpAddr = parts.next()?.parse().ok()?;
            let dst: IpAddr = parts.next()?.parse().ok()?;
            if src.is_ipv4() != (family == "TCP4") || src.is_ipv4() != dst.is_ipv4() {
                return None;
            }
            let sport: u16 = parts.next()?.parse().ok()?;
            let _dport: u16 = parts.next()?.parse().ok()?;
            if parts.next().is_some() {
                return None;
            }
            Some(Some(SocketAddr::new(src, sport)))
        }
        _ => None,
    }
}

async fn read_proxy_v2(socket: &mut TcpStream) -> Option<Option<SocketAddr>> {
    let mut header = [0u8; 15];
    socket.read_exact(&mut header).await.ok()?;
    if &header[..11] != &PROXY_V2[1..] {
        return None;
    }
    let ver_cmd = header[11];
    let family = header[12];
    let len = u16::from_be_bytes([header[13], header[14]]) as usize;
    if len > 2048 {
        return None;
    }
    if len <= 36 {
        let mut body = [0u8; 36];
        if len > 0 {
            socket.read_exact(&mut body[..len]).await.ok()?;
        }
        return proxy_v2_address(ver_cmd, family, &body[..len]);
    }
    let mut body = vec![0u8; len];
    socket.read_exact(&mut body).await.ok()?;
    proxy_v2_address(ver_cmd, family, &body)
}

fn proxy_v2_address(ver_cmd: u8, family: u8, body: &[u8]) -> Option<Option<SocketAddr>> {
    if ver_cmd >> 4 != 2 {
        return None;
    }
    match ver_cmd & 0x0f {
        0 => Some(None),
        1 if matches!(family, 0x11 | 0x21) => address_block(family >> 4, body).map(Some),
        1 => Some(None),
        _ => None,
    }
}

fn address_block(family: u8, body: &[u8]) -> Option<SocketAddr> {
    match family {
        1 if body.len() >= 12 => {
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let port = u16::from_be_bytes([body[8], body[9]]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        2 if body.len() >= 36 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[..16]);
            let port = u16::from_be_bytes([body[32], body[33]]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

// Only the listener sets this metadata. Incoming headers cannot set it.
pub(crate) fn set_source_addresses(transport: &mut impl GetProxyDigest, addresses: SourceAddresses) {
    let response = pingora_http::ResponseHeader::build(200, None).expect("valid status");
    transport.set_proxy_digest(ProxyDigest::new(Box::new(response), Some(Box::new(addresses))));
}

fn socket_digest(stream: &TcpStream, peer: SocketAddr, local: SocketAddr) -> pingora_core::protocols::SocketDigest {
    #[cfg(unix)]
    let digest = {
        use std::os::unix::io::AsRawFd;
        pingora_core::protocols::SocketDigest::from_raw_fd(stream.as_raw_fd())
    };
    #[cfg(windows)]
    let digest = {
        use std::os::windows::io::AsRawSocket;
        pingora_core::protocols::SocketDigest::from_raw_socket(stream.as_raw_socket())
    };
    let _ = digest.peer_addr.set(Some(peer.into()));
    let _ = digest.local_addr.set(Some(local.into()));
    digest
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use arc_swap::ArcSwap;
    use pinghub_acme::ChallengeStore;
    use pinghub_middleware::ChainEnv;
    use pinghub_observe::{LogHub, Metrics};
    use pingora_proxy::http_proxy;
    use pingora_core::server::configuration::ServerConf;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;

    use super::{serve_http, serve_http_shared, serve_http_when_applied};
    #[cfg(windows)]
    use crate::inherit::adopt_listener;
    use crate::inherit::ListenerShare;
    use crate::{CertResolver, Hub, PeerTable};

    fn compiled(yaml: &str) -> pinghub_config::CompiledSnapshot {
        let config = pinghub_config::load_yaml(yaml).unwrap_or_else(|errors| panic!("{errors:?}"));
        pinghub_config::compile(&config, 1)
    }

    #[test]
    fn refused_connections_share_a_bounded_pause() {
        let mut b = super::RefusalBudget::default();
        let start = tokio::time::Instant::now();
        assert_eq!(b.record(start), None);
        let mut now = start;
        for _ in 0..64 {
            let deadline = now + super::RefusalBudget::PERIOD;
            assert_eq!(b.record(now), Some(deadline));
            now = deadline;
        }
        let quiet = now + super::RefusalBudget::QUIET;
        assert_eq!(b.record(quiet), None);
        assert_eq!(b.record(quiet), Some(quiet + super::RefusalBudget::PERIOD));
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn only_complete_small_replies_arm_a_single_vectored_write() {
        use pingora_proxy::{ProxyHttp, Session};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let io = super::Plain::from(listener.accept().await.unwrap().0);
        let mut session = Session::new_h1(Box::new(io));
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        assert!(session.as_downstream_mut().read_request().await.unwrap());
        let hub = Hub::new(
            Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(addr, addr)))),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let mut ctx = hub.new_ctx();
        ctx.sized_out = true;
        ctx.bytes_out = 2;
        let mut body = Some(bytes::Bytes::from_static(b"ok"));
        hub.response_body_filter(&mut session, &mut body, false, &mut ctx).unwrap();
        assert!(!super::plain_stream(&session).unwrap().armed());
        ctx.lane = pinghub_observe::Lane::Sse;
        hub.response_body_filter(&mut session, &mut body, true, &mut ctx).unwrap();
        assert!(!super::plain_stream(&session).unwrap().armed());
        ctx.lane = pinghub_observe::Lane::Http;
        hub.response_body_filter(&mut session, &mut body, true, &mut ctx).unwrap();
        assert!(super::plain_stream(&session).unwrap().armed());
        hub.logging(&mut session, None, &mut ctx).await;
        assert!(!super::plain_stream(&session).unwrap().armed());
    }

    #[tokio::test]
    async fn a_proxy_v1_line_is_read_without_the_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            socket.write_all(b"PROXY TCP4 203.0.113.9 127.0.0.1 50000 8080\r\nGET / HTTP/1.1\r\n").await.unwrap();
            socket
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let mut first = [0u8; 1];
        server.read_exact(&mut first).await.unwrap();
        assert_eq!(first[0], b'P');
        let peer = super::read_proxy_v1(&mut server).await.unwrap().unwrap();
        assert_eq!(peer, "203.0.113.9:50000".parse::<SocketAddr>().unwrap());
        let mut rest = [0u8; 4];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"GET ");
        assert_eq!(super::parse_proxy_v1(b"PROXY UNKNOWN\r\n"), Some(None));
        assert!(super::parse_proxy_v1(b"PROXY TCP4 203.0.113.9\r\n").is_none());
        let v4 = [203, 0, 113, 9, 127, 0, 0, 1, 0xc3, 0x50, 0x1f, 0x90];
        assert_eq!(super::address_block(1, &v4), Some("203.0.113.9:50000".parse().unwrap()));
        let mut v6 = [0u8; 36];
        v6[0] = 0x20;
        v6[1] = 0x01;
        v6[15] = 1;
        v6[32] = 0x01;
        v6[33] = 0xbb;
        assert_eq!(super::address_block(2, &v6), Some("[2001::1]:443".parse().unwrap()));
        assert!(super::address_block(1, &[1, 2, 3]).is_none());
        assert_eq!(super::proxy_v2_address(0x20, 0x11, &[]), Some(None));
        client.await.unwrap();
    }

    #[tokio::test]
    async fn an_http_listener_moves_with_the_config_and_an_open_request_finishes() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (release, release_watch) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                let mut release_watch = release_watch.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    if socket.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    while !*release_watch.borrow() {
                        if release_watch.changed().await.is_err() {
                            return;
                        }
                    }
                    let body = b"ok";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                });
            }
        });

        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        drop(first);
        drop(second);

        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(first_addr, upstream_addr))));
        let logs = Arc::new(LogHub::open(std::path::Path::new(".")));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            logs,
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(
            snapshot.clone(),
            proxy,
            Arc::new(CertResolver::new()),
            Arc::new(|_| {}),
            shutdown,
        ));

        let mut client = None;
        for _ in 0..30 {
            if let Ok(mut socket) = TcpStream::connect(first_addr).await {
                socket
                    .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                client = Some(socket);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut client = client.expect("first listener accepted");
        tokio::time::sleep(Duration::from_millis(150)).await;

        snapshot.store(Arc::new(compiled(&config_yaml(second_addr, upstream_addr))));
        let mut moved = false;
        for _ in 0..30 {
            if TcpStream::connect(first_addr).await.is_err() {
                moved = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(moved, "the old http address stopped accepting");

        release.send(true).unwrap();
        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf))
            .await
            .expect("open request timed out")
            .unwrap();
        assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("ok"));

        let mut arrived = false;
        for _ in 0..30 {
            if let Ok(mut socket) = TcpStream::connect(second_addr).await {
                socket
                    .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                let mut buf = vec![0u8; 1024];
                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
                    if std::str::from_utf8(&buf[..n]).unwrap_or("").contains("ok") {
                        arrived = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(arrived, "the new http address is serving");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_full_listener_keeps_the_next_connection_queued() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (release, release_watch) = watch::channel(false);
        let first_request = Arc::new(AtomicBool::new(true));
        tokio::spawn(async move {
            let mut held_tx = Some(held_tx);
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                let mut buf = [0u8; 2048];
                if socket.read(&mut buf).await.unwrap_or(0) == 0 {
                    continue;
                }
                if first_request.swap(false, Ordering::AcqRel) {
                    let mut release_watch = release_watch.clone();
                    let _ = held_tx.take().map(|tx| tx.send(()));
                    while !*release_watch.borrow() {
                        if release_watch.changed().await.is_err() {
                            return;
                        }
                    }
                }
                let body = b"ok";
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body).await;
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (_apply_tx, apply_rx) = watch::channel(0u64);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(super::serve_http_capped(
            snapshot,
            proxy,
            Arc::new(CertResolver::new()),
            Arc::new(|_| {}),
            Arc::new(ListenerShare::new()),
            apply_rx,
            shutdown,
            1,
            super::CLIENT_CONNECTIONS,
            None,
            2,
        ));
        let mut first = None;
        for _ in 0..40 {
            if let Ok(mut socket) = TcpStream::connect(listen_addr).await {
                if socket
                    .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .await
                    .is_ok()
                {
                    first = Some(socket);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let first = first.expect("first connection");
        tokio::time::timeout(Duration::from_secs(2), held_rx)
            .await
            .expect("backend did not see the request")
            .unwrap();
        let queued = tokio::spawn(async move {
            let mut extra = TcpStream::connect(listen_addr).await.expect("the extra handshake was not accepted");
            extra
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .expect("the queued request was reset");
            // TCP can deliver headers and payload in separate reads. Both
            // test requests explicitly ask the server to close after the reply.
            let mut buf = Vec::new();
            extra.take(1024).read_to_end(&mut buf).await.unwrap();
            buf
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!queued.is_finished(), "a second connection was reset or served while the cap was full");
        release.send(true).unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), first.take(1024).read_to_end(&mut buf))
            .await
            .expect("the held request did not finish")
            .unwrap();
        assert!(buf.ends_with(b"\r\n\r\nok"));
        let queued_body = tokio::time::timeout(Duration::from_secs(3), queued)
            .await
            .expect("the queued connection was not served after a slot freed")
            .expect("queued connection task");
        assert!(queued_body.ends_with(b"\r\n\r\nok"), "{queued_body:?}");
        // The listener is still bound. Check one new connection and its
        // entire framed reply, even when the body arrives in a later read.
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut socket = TcpStream::connect(listen_addr).await.expect("reopen listener");
            socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await.expect("write on reopened connection");
            assert_eq!(fixture_body(&mut socket).await, "ok");
        }).await.expect("listener did not serve a new connection after the queued reply");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    // A reactor handoff can make headers and body visible in different
    // reads. These fixtures use a bounded header and an exact body length.
    async fn fixture_head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < 8192, "oversize test header");
            bytes.push(stream.read_u8().await.expect("incomplete test header"));
        }
        String::from_utf8(bytes).unwrap()
    }

    async fn fixture_body(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
        tokio::time::timeout(Duration::from_secs(3), async {
            let head = fixture_head(stream).await;
            assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
            let size = head.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap())
            }).expect("expected a sized reply");
            assert!(size <= 1024);
            let mut body = vec![0; size];
            stream.read_exact(&mut body).await.expect("incomplete test body");
            String::from_utf8(body).unwrap()
        }).await.expect("timed out waiting for test reply")
    }

    #[tokio::test]
    async fn fixture_reads_a_fragmented_identity() {
        let (mut rx, mut tx) = tokio::io::duplex(3);
        let data = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest";
        let (body, sent) = tokio::join!(fixture_body(&mut rx), tx.write_all(data));
        sent.unwrap();
        assert_eq!(body, "test");
    }

    #[tokio::test]
    async fn a_trusted_proxy_header_becomes_the_client_and_a_bare_request_is_closed() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                tokio::spawn(async move {
                    let text = fixture_head(&mut socket).await;
                    let client = text.lines().find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("x-forwarded-for").then(|| value.trim().to_string())
                    }).unwrap_or_default();
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", client.len());
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(client.as_bytes()).await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let yaml = format!(
            r#"
entryPoints:
  web:
    address: "{listen_addr}"
    proxyProtocol:
      trusted: ["127.0.0.1/32"]
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: http://{upstream_addr}
"#
        );
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&yaml)));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let (_apply, applied) = watch::channel(0);
        let task = tokio::spawn(super::serve_http_capped(
            snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}),
            Arc::new(super::ListenerShare::new()), applied, shutdown,
            super::TCP_CONNECTIONS, super::CLIENT_CONNECTIONS, None, 2,
        ));

        let mut saw = None;
        for _ in 0..30 {
            if let Ok(mut socket) = TcpStream::connect(listen_addr).await {
                let header = b"PROXY TCP4 203.0.113.9 127.0.0.1 50000 8080\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
                if socket.write_all(header).await.is_err() {
                    continue;
                }
                saw = Some(fixture_body(&mut socket).await);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(saw.as_deref(), Some("203.0.113.9"));

        let mut bare = TcpStream::connect(listen_addr).await.unwrap();
        bare.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut buf = vec![0u8; 128];
        let n = tokio::time::timeout(Duration::from_secs(2), bare.read(&mut buf)).await.unwrap().unwrap_or(0);
        assert_eq!(n, 0, "a request without a PROXY header was served");

        let mut v2 = TcpStream::connect(listen_addr).await.unwrap();
        let mut packet = Vec::from(&b"\r\n\r\n\0\r\nQUIT\n"[..]);
        packet.push(0x21);
        packet.push(0x11);
        packet.extend_from_slice(&12u16.to_be_bytes());
        packet.extend_from_slice(&[203, 0, 113, 10]);
        packet.extend_from_slice(&[127, 0, 0, 1]);
        packet.extend_from_slice(&40000u16.to_be_bytes());
        packet.extend_from_slice(&8080u16.to_be_bytes());
        packet.extend_from_slice(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        v2.write_all(&packet).await.unwrap();
        assert_eq!(fixture_body(&mut v2).await, "203.0.113.10");

        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn the_next_process_serves_the_same_port_after_the_listener_is_handed_off() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let body = b"handed";
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(body).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let logs = Arc::new(LogHub::open(std::path::Path::new(".")));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            logs,
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let share = Arc::new(ListenerShare::new());
        let (stop, shutdown) = watch::channel(false);
        let first = tokio::spawn(serve_http_shared(
            snapshot.clone(),
            proxy.clone(),
            Arc::new(CertResolver::new()),
            Arc::new(|_| {}),
            share.clone(),
            shutdown,
        ));
        let mut handed = None;
        for _ in 0..50 {
            if let Ok(items) = share.export_for(std::process::id()) {
                if let Some((addr, bytes)) = items.into_iter().next() {
                    handed = Some((addr, bytes));
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (addr, bytes) = handed.expect("listener was not ready to hand off");
        let next = Arc::new(ListenerShare::new());
        next.insert_pending(addr, adopt_listener(&bytes).unwrap());
        let (stop_next, shutdown_next) = watch::channel(false);
        let second = tokio::spawn(serve_http_shared(
            snapshot,
            proxy,
            Arc::new(CertResolver::new()),
            Arc::new(|_| {}),
            next,
            shutdown_next,
        ));
        share.release();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut body = String::new();
        for _ in 0..30 {
            if let Ok(mut socket) = TcpStream::connect(listen_addr).await {
                let _ = socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
                let mut buf = vec![0u8; 1024];
                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
                    body = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if body.contains("handed") {
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(body.contains("handed"), "{body}");
        let _ = stop.send(true);
        let _ = stop_next.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), first).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), second).await;
    }

    #[tokio::test]
    async fn a_chunked_body_past_the_limit_is_refused() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                tokio::spawn(async move {
                    // This fixture sends one chunk and no trailers. Closing with
                    // unread request bytes can reset the reply on macOS.
                    let mut buf = [0u8; 4096];
                    let mut used = 0;
                    while !buf[..used].ends_with(b"\r\n0\r\n\r\n") {
                        let Ok(n) = socket.read(&mut buf[used..]).await else { return };
                        if n == 0 {
                            return;
                        }
                        used += n;
                    }
                    let body = b"ok";
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let yaml = format!(
            r#"
entryPoints:
  web:
    address: "{listen_addr}"
    http:
      maxBodyBytes: 8
http:
  routers:
    app:
      rule: Host(`localhost`)
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: http://{upstream_addr}
"#
        );
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&yaml)));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));

        let mut small_text = String::new();
        for _ in 0..30 {
            if let Ok(mut small) = TcpStream::connect(listen_addr).await {
                if small.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nping\r\n0\r\n\r\n").await.is_ok() {
                    small_text = fixture_body(&mut small).await;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(small_text, "ok");

        let mut large = TcpStream::connect(listen_addr).await.unwrap();
        large.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n14\r\nxxxxxxxxxxxxxxxxxxxx\r\n0\r\n\r\n").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            let head = fixture_head(&mut large).await;
            assert!(head.starts_with("HTTP/1.1 413 "), "{head}");
            assert!(head.lines().any(|line| line.eq_ignore_ascii_case("content-length: 25")), "{head}");
            let mut body = [0u8; 25];
            large.read_exact(&mut body).await.expect("incomplete error body");
            assert_eq!(&body, b"request body is too large");
        }).await.expect("timed out waiting for the body limit error");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_tls_listener_requires_a_client_certificate_and_forwards_its_fingerprint() {

        use pinghub_acme::{ca_pem, issue_local, CertStore};
        use pingora_rustls::{ClientConfig, RootCertStore, ServerName, TlsConnector};
        use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        use rustls_pki_types::pem::PemObject;
        use sha2::{Digest, Sha256};

        let dir = std::env::temp_dir().join(format!("pinghub-mtls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(issue_local(&store, "localhost").unwrap()).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Pinghub Client CA");
        ca_params.distinguished_name = dn;
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem_text = ca.pem();
        let issuer = Issuer::from_ca_cert_pem(&ca_pem_text, KeyPair::from_pem(&ca_key.serialize_pem()).unwrap()).unwrap();
        let client_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["client".into()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let mut client_dn = DistinguishedName::new();
        client_dn.push(DnType::CommonName, "client");
        params.distinguished_name = client_dn;
        let client = params.signed_by(&client_key, &issuer).unwrap();
        let client_pem = client.pem();
        let client_der = rustls_pki_types::CertificateDer::pem_slice_iter(client_pem.as_bytes()).next().unwrap().unwrap();
        let fingerprint = Sha256::digest(client_der.as_ref()).iter().map(|byte| format!("{byte:02x}")).collect::<String>();

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                let text = fixture_head(&mut socket).await.to_ascii_lowercase();
                let value = text
                    .split("x-client-cert-sha256:")
                    .nth(1)
                    .and_then(|rest| rest.split("\r\n").next())
                    .unwrap_or("anon")
                    .trim()
                    .to_string();
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", value.len());
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(value.as_bytes()).await;
            }
        });

        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let pem_block = ca_pem_text.lines().map(|line| format!("          {line}")).collect::<Vec<_>>().join("\n");
        let yaml = format!(
            r#"
entryPoints:
  websecure:
    address: "{listen_addr}"
    http:
      tls:
        clientCaPem: |
{pem_block}
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [websecure]
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: http://{upstream_addr}
"#
        );
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&yaml)));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let (_apply, applied) = watch::channel(0);
        let task = tokio::spawn(super::serve_http_capped(
            snapshot, proxy, resolver, Arc::new(|_| {}),
            Arc::new(super::ListenerShare::new()), applied, shutdown,
            super::TCP_CONNECTIONS, super::CLIENT_CONNECTIONS, None, 2,
        ));

        let mut server_roots = RootCertStore::empty();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(ca_pem(&store).unwrap().as_bytes()) {
            server_roots.add(cert.unwrap()).unwrap();
        }
        let client_chain = rustls_pki_types::CertificateDer::pem_slice_iter(client_pem.as_bytes()).collect::<Result<Vec<_>, _>>().unwrap();
        let client_private = rustls_pki_types::PrivateKeyDer::from_pem_slice(client_key.serialize_pem().as_bytes()).unwrap();
        let mut with_cert = ClientConfig::builder()
            .with_root_certificates(server_roots.clone())
            .with_client_auth_cert(client_chain, client_private)
            .unwrap();
        with_cert.alpn_protocols = vec![b"http/1.1".to_vec()];
        let with_cert = TlsConnector::from(Arc::new(with_cert));
        let mut without_cert = ClientConfig::builder()
            .with_root_certificates(server_roots)
            .with_no_client_auth();
        without_cert.alpn_protocols = vec![b"http/1.1".to_vec()];
        let without_cert = TlsConnector::from(Arc::new(without_cert));
        let name = ServerName::try_from("localhost").unwrap();

        let mut body = None;
        for _ in 0..40 {
            if let Ok(socket) = TcpStream::connect(listen_addr).await {
                if let Ok(mut stream) = with_cert.connect(name.clone(), socket).await {
                    let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
                    body = Some(fixture_body(&mut stream).await);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(body.as_deref(), Some(fingerprint.as_str()));

        let socket = TcpStream::connect(listen_addr).await.expect("the listener stopped accepting");
        let mut rejected = without_cert.connect(name, socket).await.expect("tls setup");
        let wrote = rejected
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut buf = [0u8; 128];
        let read = if wrote.is_ok() { rejected.read(&mut buf).await } else { Err(std::io::Error::other("closed")) };
        assert!(!matches!(read, Ok(n) if n > 0), "a client without a certificate was served");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_stops_new_connections_and_lets_the_open_request_finish() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (release, mut release_watch) = watch::channel(false);
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let _ = held_tx.send(());
            while !*release_watch.borrow() {
                if release_watch.changed().await.is_err() {
                    return;
                }
            }
            let body = b"drained";
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(body).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let (_apply, applied) = watch::channel(0);
        let mut task = tokio::spawn(super::serve_http_capped(
            snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}),
            Arc::new(super::ListenerShare::new()), applied, shutdown,
            super::TCP_CONNECTIONS, super::CLIENT_CONNECTIONS, None, 2,
        ));
        let mut client = None;
        for _ in 0..40 {
            if let Ok(mut socket) = TcpStream::connect(listen_addr).await {
                if socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.is_ok() {
                    client = Some(socket);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut client = client.expect("listener accepted");
        tokio::time::timeout(Duration::from_secs(2), held_rx).await.expect("backend").unwrap();
        stop.send(true).unwrap();
        tokio::select! {
            result = &mut task => panic!("the proxy exited while a request was open: {result:?}"),
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
        let mut closed = false;
        for _ in 0..20 {
            if TcpStream::connect(listen_addr).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(closed, "shutdown kept accepting");
        release.send(true).unwrap();
        assert_eq!(fixture_body(&mut client).await, "drained");
        tokio::time::timeout(Duration::from_secs(2), task).await.expect("drain did not finish").unwrap();
    }

    #[tokio::test]
    async fn an_accepted_socket_sends_without_waiting_for_more_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            super::prepare_socket(&socket);
            assert!(socket.nodelay().unwrap());
            socket2::SockRef::from(&socket).keepalive().unwrap()
        });
        let _client = TcpStream::connect(addr).await.unwrap();
        assert!(task.await.unwrap());
    }

    #[test]
    fn tls_handshakes_use_a_small_dedicated_pool() {
        let (pools, threads) = super::handshake_offload();
        assert_eq!(pools, 1);
        assert!((1..=4).contains(&threads));
    }

    #[test]
    fn a_listener_key_changes_only_when_the_bind_changes() {
        let plain = listener("web", 8080, false, "", &[]);
        let again = listener("web", 8080, false, "", &[]);
        assert_eq!(super::listener_key(&plain), super::listener_key(&again));
        let tls = listener("web", 8080, true, "", &[]);
        assert_ne!(super::listener_key(&plain), super::listener_key(&tls));
        let ca = listener("web", 8080, true, "ca", &[]);
        assert_ne!(super::listener_key(&tls), super::listener_key(&ca));
    }

    fn listener(name: &str, port: u16, tls: bool, ca: &str, trusted: &[&str]) -> pinghub_config::CompiledEntry {
        pinghub_config::CompiledEntry {
            name: name.into(),
            address: format!("127.0.0.1:{port}"),
            listen: format!("127.0.0.1:{port}").parse().unwrap(),
            tls,
            redirect_to: None,
            max_body_bytes: Some(0),
            connection_limits: Default::default(),
            concurrency_overrides: Default::default(),
            tcp_target: None,
            proxy_protocol: trusted.iter().map(|item| item.parse().unwrap()).collect(),
            client_ca_pem: ca.into(),
        }
    }

    #[test]
    fn one_address_cannot_hold_every_connection() {
        let book = std::sync::Arc::new(crate::admit::ClientBook::with_table(2));
        let first = "10.0.0.1".parse().unwrap();
        let second = "10.0.0.2".parse().unwrap();
        let third = "10.0.0.3".parse().unwrap();
        let held = book.claim(first, Some(1));
        assert!(held.is_ok());
        assert!(book.claim(first, Some(1)).is_err());
        let other = book.claim(second, Some(1));
        assert!(other.is_ok());
        assert!(book.claim(third, Some(1)).is_err(), "a new address was accepted after the table filled");
        drop(held);
        let again = book.claim(first, Some(1));
        assert!(again.is_ok());
        assert!(book.claim(third, Some(1)).is_err());
    }

    #[test]
    fn client_addresses_share_one_table_across_shards() {
        let book = std::sync::Arc::new(crate::admit::ClientBook::with_table(16));
        let mut held = Vec::new();
        for n in 0..16u8 {
            let ip: std::net::IpAddr = format!("10.1.0.{n}").parse().unwrap();
            held.push(book.claim(ip, Some(2)).expect("slot"));
            assert!(book.claim(ip, Some(2)).is_ok(), "a second connection from the same address");
        }
        let extra: std::net::IpAddr = "10.2.0.1".parse().unwrap();
        assert!(book.claim(extra, Some(2)).is_err());
        drop(held);
        assert!(book.claim(extra, Some(2)).is_ok());
    }

    #[test]
    fn many_new_clients_keep_every_connection() {
        let book = std::sync::Arc::new(crate::admit::ClientBook::with_table(8));
        let mut threads = Vec::new();
        for n in 0..8u8 {
            let book = std::sync::Arc::clone(&book);
            threads.push(std::thread::spawn(move || {
                let ip: std::net::IpAddr = format!("10.9.0.{n}").parse().unwrap();
                let mut held = Vec::new();
                for _ in 0..4 {
                    held.push(book.claim(ip, Some(4)));
                }
                held
            }));
        }
        let mut accepted = 0;
        let mut kept = Vec::new();
        for thread in threads {
            for hold in thread.join().unwrap() {
                if hold.is_ok() {
                    accepted += 1;
                }
                kept.push(hold);
            }
        }
        assert_eq!(accepted, 32);
        let extra: std::net::IpAddr = "10.9.1.1".parse().unwrap();
        assert!(book.claim(extra, Some(4)).is_err());
        drop(kept);
    }

    #[tokio::test]
    async fn a_second_connection_from_the_same_client_is_closed() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                let mut release_rx = release_rx.clone();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    let n = seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n == 0 {
                        let _ = release_rx.changed().await;
                        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
                    } else {
                        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\nconnection: close\r\n\r\nSECOND").await;
                    }
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (_apply_tx, apply_rx) = watch::channel(0u64);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(super::serve_http_capped(
            snapshot,
            proxy,
            Arc::new(CertResolver::new()),
            Arc::new(|_| {}),
            Arc::new(ListenerShare::new()),
            apply_rx,
            shutdown,
            8,
            1,
            None,
            2,
        ));
        let mut first = None;
        for _ in 0..40 {
            if let Ok(mut socket) = TcpStream::connect(listen_addr).await {
                if socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.is_ok() {
                    first = Some(socket);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut first = first.expect("first connection");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut second = TcpStream::connect(listen_addr).await.expect("second connection was refused by the stack");
        let _ = second.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(1), second.read(&mut buf)).await.unwrap().unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(!text.contains("SECOND"), "a second connection from the same client was served: {text}");
        assert!(!text.contains("200"), "a second connection from the same client was served: {text}");
        let _ = release_tx.send(true);
        let mut body = vec![0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), first.read(&mut body)).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&body[..n]).contains("200"));
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_connection_closes_after_its_request_budget() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\nok").await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let mut proxy = http_proxy(&Arc::new(ServerConf::default()), hub);
        crate::limit_keepalive(&mut proxy, 1);
        let proxy = Arc::new(proxy);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let mut socket = None;
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(listen_addr).await {
                if client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.is_ok() {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await.unwrap().unwrap();
        let first = String::from_utf8_lossy(&buf[..n]);
        assert!(first.contains("200"), "{first}");
        assert!(first.to_ascii_lowercase().contains("connection: close"), "{first}");
        let second_write = socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        let second = if second_write.is_ok() {
            let n = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await.unwrap_or(Ok(0)).unwrap_or(0);
            String::from_utf8_lossy(&buf[..n]).into_owned()
        } else {
            String::new()
        };
        assert!(!second.contains("200"), "a second request was served after the connection budget: {second}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_expired_cache_is_served_while_the_origin_refreshes() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let hits = Arc::new(AtomicU32::new(0));
        let seen = hits.clone();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    let n = seen.fetch_add(1, Ordering::Relaxed);
                    if n > 0 {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    let body = if n == 0 { "v1" } else { "v2" };
                    let message = format!("HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n{body}");
                    let _ = socket.write_all(message.as_bytes()).await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&cache_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let first = request_once(listen_addr).await;
        assert!(first.contains("v1"), "{first}");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let started = std::time::Instant::now();
        let second = request_once(listen_addr).await;
        assert!(started.elapsed() < Duration::from_millis(250), "the stale response waited for the origin: {second}");
        assert!(second.contains("STALE"), "{second}");
        assert!(second.contains("v1"), "{second}");
        tokio::time::sleep(Duration::from_millis(800)).await;
        let third = request_once(listen_addr).await;
        assert!(third.contains("HIT"), "{third}");
        assert!(third.contains("v2"), "{third}");
        assert!(hits.load(Ordering::Relaxed) >= 2);
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_unchanged_origin_refreshes_without_a_new_body() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let saw = Arc::new(AtomicBool::new(false));
        let flag = saw.clone();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                let flag = flag.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let conditional = text.contains("If-None-Match");
                    if conditional {
                        flag.store(true, Ordering::Relaxed);
                    }
                    let message = if conditional {
                        "HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\nCache-Control: max-age=30\r\nContent-Length: 0\r\nconnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nETag: \"abc\"\r\ncontent-length: 2\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\nv1"
                    };
                    let _ = socket.write_all(message.as_bytes()).await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&cache_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let first = request_once(listen_addr).await;
        assert!(first.contains("v1"), "{first}");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let second = request_once(listen_addr).await;
        assert!(second.contains("STALE"), "{second}");
        assert!(second.contains("v1"), "{second}");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(saw.load(Ordering::Relaxed), "the refresh did not send the saved validator");
        let third = request_once(listen_addr).await;
        assert!(third.contains("HIT"), "{third}");
        assert!(third.contains("v1"), "{third}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    async fn request_once(addr: SocketAddr) -> String {
        let mut socket = None;
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(addr).await {
                if client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.is_ok() {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let mut buf = vec![0u8; 4096];
        let mut text = String::new();
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
            if n == 0 {
                break;
            }
            text.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        text
    }

    async fn request_path(addr: SocketAddr, path: &str) -> String {
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let mut socket = None;
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(addr).await {
                if client.write_all(request.as_bytes()).await.is_ok() {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let mut buf = vec![0u8; 4096];
        let mut text = String::new();
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
            if n == 0 {
                break;
            }
            text.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        text
    }

    fn cache_yaml(listen: SocketAddr, upstream: SocketAddr) -> String {
        format!(
            r#"
entryPoints:
  web:
    address: "{listen}"
http:
  middlewares:
    cache:
      responseCache:
        ttlSeconds: 1
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      middlewares: [cache]
      service: app
  services:
    app:
      loadBalancer:
        strategy: roundRobin
        servers:
          - url: http://{upstream}
"#
        )
    }

    #[tokio::test]
    async fn a_missing_page_and_a_redirect_are_remembered() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let hits = Arc::new(AtomicU32::new(0));
        let seen = hits.clone();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    seen.fetch_add(1, Ordering::Relaxed);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let message = if text.contains("GET /away ") {
                        "HTTP/1.1 301 Moved Permanently\r\nlocation: /next\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 404 Not Found\r\ncontent-length: 7\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\nmissing"
                    };
                    let _ = socket.write_all(message.as_bytes()).await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&cache_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let missing = request_path(listen_addr, "/gone").await;
        assert!(missing.contains("404"), "{missing}");
        assert!(missing.contains("missing"), "{missing}");
        let again = request_path(listen_addr, "/gone").await;
        assert!(again.contains("404"), "{again}");
        assert!(again.contains("HIT"), "{again}");
        assert!(again.contains("missing"), "{again}");
        let redirect = request_path(listen_addr, "/away").await;
        assert!(redirect.contains("301"), "{redirect}");
        assert!(redirect.to_ascii_lowercase().contains("location: /next"), "{redirect}");
        let redirected = request_path(listen_addr, "/away").await;
        assert!(redirected.contains("301"), "{redirected}");
        assert!(redirected.contains("HIT"), "{redirected}");
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_client_sends_the_body_only_after_it_is_told_to_continue() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = vec![0u8; 2048];
            let mut got = 0;
            while got < 4 {
                let n = socket.read(&mut buf[got..]).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                if let Some(pos) = buf[..got + n].windows(4).position(|window| window == b"\r\n\r\n") {
                    let body_at = pos + 4;
                    let have = got + n - body_at;
                    if have >= 4 {
                        break;
                    }
                }
                got += n;
                if got >= buf.len() {
                    return;
                }
            }
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\nbody").await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let mut socket = None;
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(listen_addr).await {
                if client
                    .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n")
                    .await
                    .is_ok()
                {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let mut buf = vec![0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.contains("100"), "the client was not told to send the body: {text}");
        socket.write_all(b"ping").await.unwrap();
        let mut rest = vec![0u8; 512];
        let mut full = text.to_string();
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut rest)).await {
            if n == 0 {
                break;
            }
            full.push_str(&String::from_utf8_lossy(&rest[..n]));
            if full.contains("body") {
                break;
            }
        }
        assert!(full.contains("200"), "{full}");
        assert!(full.contains("body"), "{full}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_oversized_body_is_refused_before_it_is_sent() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = upstream.accept().await {
                let mut buf = [0u8; 64];
                let _ = socket.read(&mut buf).await;
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&body_limit_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let mut socket = None;
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(listen_addr).await {
                if client
                    .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20\r\nExpect: 100-continue\r\n\r\n")
                    .await
                    .is_ok()
                {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let started = std::time::Instant::now();
        let mut buf = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(started.elapsed() < Duration::from_millis(500), "413 waited for the body");
        assert!(text.contains("413"), "{text}");
        assert!(!text.contains("100 Continue"), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    fn body_limit_yaml(listen: SocketAddr, upstream: SocketAddr) -> String {
        format!(
            r#"
entryPoints:
  web:
    address: "{listen}"
    http:
      maxBodyBytes: 4
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      service: app
  services:
    app:
      loadBalancer:
        strategy: roundRobin
        servers:
          - url: http://{upstream}
"#
        )
    }

    #[tokio::test]
    async fn a_bad_gateway_is_retried_on_the_next_server() {
        let bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad.local_addr().unwrap();
        let good_addr = good.local_addr().unwrap();
        let bad_hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let good_hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let bad_seen = bad_hits.clone();
        let good_seen = good_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = bad.accept().await {
                let bad_seen = bad_seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    bad_seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _ = socket.write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 3\r\nconnection: close\r\n\r\nbad").await;
                });
            }
        });
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = good.accept().await {
                let good_seen = good_seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    good_seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&two_upstream_yaml(listen_addr, bad_addr, good_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let mut socket = None;
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(listen_addr).await {
                if client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.is_ok() {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let mut buf = vec![0u8; 1024];
        let mut text = String::new();
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
            if n == 0 {
                break;
            }
            text.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        assert!(text.contains("200"), "{text}");
        assert!(text.contains("ok"), "{text}");
        assert_eq!(bad_hits.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(good_hits.load(std::sync::atomic::Ordering::Relaxed), 1);
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_upstream_that_does_not_answer_is_retried() {
        let bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad.local_addr().unwrap();
        let good_addr = good.local_addr().unwrap();
        let bad_hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let good_hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let bad_seen = bad_hits.clone();
        let good_seen = good_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = bad.accept().await {
                let bad_seen = bad_seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    bad_seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_secs(3)).await;
                });
            }
        });
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = good.accept().await {
                let good_seen = good_seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    good_seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let mut yaml = two_upstream_yaml(listen_addr, bad_addr, good_addr);
        yaml = yaml.replace("retries: 1", "retries: 1\n        responseTimeout: 400ms");
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&yaml)));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let mut socket = None;
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(listen_addr).await {
                if client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.is_ok() {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let started = std::time::Instant::now();
        let mut buf = vec![0u8; 1024];
        let mut text = String::new();
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
            if n == 0 {
                break;
            }
            text.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        assert!(text.contains("200"), "{text}");
        assert!(text.contains("ok"), "{text}");
        assert!(started.elapsed() < Duration::from_secs(2), "retry waited for the hung server");
        assert_eq!(bad_hits.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(good_hits.load(std::sync::atomic::Ordering::Relaxed), 1);
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    fn two_upstream_yaml(listen: SocketAddr, bad: SocketAddr, good: SocketAddr) -> String {
        format!(
            r#"
entryPoints:
  web:
    address: "{listen}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      service: app
  services:
    app:
      loadBalancer:
        strategy: roundRobin
        retries: 1
        servers:
          - url: http://{bad}
          - url: http://{good}
"#
        )
    }

    #[tokio::test]
    async fn a_cached_response_is_compressed_for_the_client_that_asked() {
        let body = b"hello hello hello hello hello hello hello!";
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = upstream.accept().await {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let message = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    std::str::from_utf8(body).unwrap()
                );
                let _ = socket.write_all(message.as_bytes()).await;
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&cache_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let first = http_get(listen_addr, "").await;
        let first_text = String::from_utf8_lossy(&first);
        assert!(first_text.contains("MISS"), "{first_text}");
        assert!(first_text.contains("hello hello"), "{first_text}");
        // A gzip-capable client must fill its own variant before reusing it.
        let fill = http_get(listen_addr, "Accept-Encoding: gzip\r\n").await;
        assert!(String::from_utf8_lossy(&fill).contains("MISS"));
        let second = http_get(listen_addr, "Accept-Encoding: gzip\r\n").await;
        let second_text = String::from_utf8_lossy(&second);
        assert!(second_text.to_ascii_lowercase().contains("content-encoding: gzip"), "{second_text}");
        assert!(second_text.contains("HIT"), "{second_text}");
        let split = second.windows(4).position(|window| window == b"\r\n\r\n").expect("headers");
        let compressed = &second[split + 4..];
        let mut decoder = flate2::read::GzDecoder::new(compressed);
        let mut plain = String::new();
        std::io::Read::read_to_string(&mut decoder, &mut plain).unwrap();
        assert_eq!(plain, "hello hello hello hello hello hello hello!");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    async fn http_get(addr: SocketAddr, extra: &str) -> Vec<u8> {
        let mut socket = None;
        let request = format!("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{extra}\r\n");
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(addr).await {
                if client.write_all(request.as_bytes()).await.is_ok() {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let mut buf = vec![0u8; 4096];
        let mut text = Vec::new();
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
            if n == 0 {
                break;
            }
            text.extend_from_slice(&buf[..n]);
        }
        text
    }

    #[tokio::test]
    async fn an_origin_error_serves_the_saved_response() {
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = hits.clone();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let saved = "saved saved saved saved saved saved saved";
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = upstream.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    let n = seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let message = if n == 0 {
                        format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{saved}", saved.len())
                    } else {
                        "HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/plain\r\ncontent-length: 3\r\nconnection: close\r\n\r\nbad".into()
                    };
                    let _ = socket.write_all(message.as_bytes()).await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&cache_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let first = http_get(listen_addr, "").await;
        let first_text = String::from_utf8_lossy(&first);
        assert!(first_text.contains("MISS"), "{first_text}");
        assert!(first_text.contains(saved), "{first_text}");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let second = http_get(listen_addr, "").await;
        let second_text = String::from_utf8_lossy(&second);
        assert!(second_text.contains("STALE"), "{second_text}");
        assert!(second_text.contains(saved), "{second_text}");
        assert!(!second_text.contains("bad"), "{second_text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_upstream_hop_header_is_not_forwarded() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close, x-secret\r\nx-secret: hidden\r\nkeep-alive: timeout=1\r\n\r\nok").await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "").await;
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("200"), "{text}");
        assert!(text.contains("ok"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("x-secret"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("keep-alive"), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_oversized_upstream_header_is_not_forwarded() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let big = "a".repeat(70 * 1024);
            let message = format!("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-big: {big}\r\n\r\nok");
            let _ = socket.write_all(message.as_bytes()).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "").await;
        let text = String::from_utf8_lossy(&raw);
        assert!(raw.len() < 2048, "the oversized header was forwarded, {} bytes", raw.len());
        assert!(text.contains("502"), "{text}");
        assert!(text.contains("upstream headers are too large"), "{text}");
        assert!(!text.contains(&"a".repeat(100)), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_unmodified_request_keeps_its_headers_and_drops_the_hops() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]);
            let message = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}", text.len());
            let _ = socket.write_all(message.as_bytes()).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "X-Trace: keep\r\nX-Drop: secret\r\nConnection: x-drop\r\nProxy-Connection: keep-alive\r\nTe: trailers\r\nForwarded: for=1.2.3.4\r\n").await;
        let text = String::from_utf8_lossy(&raw);
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
        let lower = body.to_ascii_lowercase();
        assert!(lower.contains("x-trace: keep"), "{body}");
        assert!(!lower.contains("x-drop"), "{body}");
        assert!(!lower.contains("secret"), "{body}");
        assert!(lower.lines().any(|line| line.starts_with("host: localhost")), "{body}");
        assert!(lower.lines().any(|line| line.starts_with("x-request-id:")), "{body}");
        assert!(lower.lines().any(|line| line.starts_with("x-forwarded-for:")), "{body}");
        assert!(lower.contains("for=127.0.0.1;proto=http;host=\"localhost\""), "{body}");
        assert!(!lower.contains("1.2.3.4"), "{body}");
        assert!(
            !lower.lines().any(|line| {
                let name = line.split(':').next().unwrap_or("");
                matches!(name, "connection" | "proxy-connection" | "te" | "expect")
            }),
            "{body}"
        );
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_plain_route_still_compresses_for_the_client() {
        let body = b"hello hello hello hello hello hello hello!";
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let message = format!(
                "HTTP/1.1 200 OK\r\netag: \"abc\"\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                std::str::from_utf8(body).unwrap()
            );
            let _ = socket.write_all(message.as_bytes()).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let yaml = format!(
            r#"
entryPoints:
  web:
    address: "{listen_addr}"
http:
  middlewares:
    pack:
      compress: {{}}
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      middlewares: [pack]
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: http://{upstream_addr}
"#
        );
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&yaml)));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "Accept-Encoding: gzip\r\n").await;
        let text = String::from_utf8_lossy(&raw);
        assert!(text.to_ascii_lowercase().contains("content-encoding: gzip"), "{text}");
        assert!(text.to_ascii_lowercase().contains("etag: w/\"abc\""), "{text}");
        let split = raw.windows(4).position(|window| window == b"\r\n\r\n").expect("headers");
        let mut decoder = flate2::read::GzDecoder::new(&raw[split + 4..]);
        let mut plain = String::new();
        std::io::Read::read_to_string(&mut decoder, &mut plain).unwrap();
        assert_eq!(plain, "hello hello hello hello hello hello hello!");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_early_hint_is_delivered_before_the_response() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let message = "HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
            let _ = socket.write_all(message.as_bytes()).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "").await;
        let text = String::from_utf8_lossy(&raw);
        let ok_at = text.find("200").unwrap_or(text.len());
        let hint = &text[..ok_at];
        assert!(hint.contains("103"), "{text}");
        assert!(hint.contains("</app.css>"), "{text}");
        assert!(!hint.to_ascii_lowercase().contains("x-request-id"), "{text}");
        assert!(text.contains("200"), "{text}");
        assert!(text.contains("ok"), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    fn routed_yaml(listen: SocketAddr, upstream: SocketAddr, auth: SocketAddr) -> String {
        format!(
            r#"
entryPoints:
  web:
    address: "{listen}"
http:
  middlewares:
    auth:
      forwardAuth:
        address: http://{auth}
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      middlewares: [auth]
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: http://{upstream}
"#
        )
    }

    #[tokio::test]
    async fn a_request_keeps_the_upstream_from_the_config_it_started_with() {
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = auth.accept().await else { return };
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let _ = seen_tx.send(());
            let _ = tokio::time::timeout(Duration::from_millis(1500), release_rx).await;
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
        });
        let old_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_addr = old_upstream.local_addr().unwrap();
        let new_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_addr = new_upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = old_upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\nold").await;
        });
        tokio::spawn(async move {
            let Ok((mut socket, _)) = new_upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\nnew").await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&routed_yaml(listen_addr, old_addr, auth_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot.clone(), proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let client = tokio::spawn(async move { http_get(listen_addr, "").await });
        tokio::time::timeout(Duration::from_secs(2), seen_rx).await.unwrap().unwrap();
        snapshot.store(Arc::new(compiled(&routed_yaml(listen_addr, new_addr, auth_addr))));
        let _ = release_tx.send(());
        let raw = tokio::time::timeout(Duration::from_secs(3), client).await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("old"), "{text}");
        assert!(!text.contains("new"), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_dot_segment_is_resolved_before_the_route_is_chosen() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]);
            let body = if text.contains("GET /admin ") { "admin" } else { "other" };
            let message = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            let _ = socket.write_all(message.as_bytes()).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let yaml = format!(
            r#"
entryPoints:
  web:
    address: "{listen_addr}"
http:
  routers:
    app:
      rule: Path(`/admin`)
      entryPoints: [web]
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: http://{upstream_addr}
"#
        );
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&yaml)));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let hidden = request_path(listen_addr, "/api/%2e%2e/admin").await;
        assert!(hidden.contains("200"), "{hidden}");
        assert!(hidden.contains("admin"), "{hidden}");
        assert!(!hidden.contains("other"), "{hidden}");
        let broken = request_path(listen_addr, "/api/%zz").await;
        assert!(broken.contains("400"), "{broken}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_origin_does_not_advertise_its_server() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let message = "HTTP/1.1 200 OK\r\nserver: secret-origin\r\nx-powered-by: PHP/1\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
            let _ = socket.write_all(message.as_bytes()).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "").await;
        let text = String::from_utf8_lossy(&raw);
        let headers = text.split("\r\n\r\n").next().unwrap_or("");
        let lower = headers.to_ascii_lowercase();
        assert!(lower.contains("server: pinghub"), "{text}");
        assert!(!lower.contains("secret-origin"), "{text}");
        assert!(!lower.contains("x-powered-by"), "{text}");
        assert!(text.contains("ok"), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_forwarding_loop_is_stopped_and_one_hop_is_recorded() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let hits = Arc::new(AtomicU32::new(0));
        let seen = hits.clone();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                let seen = seen.clone();
                tokio::spawn(async move {
                    seen.fetch_add(1, Ordering::Relaxed);
                    let mut buf = [0u8; 2048];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let message = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}", text.len());
                    let _ = socket.write_all(message.as_bytes()).await;
                });
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "Via: 1.1 edge\r\n").await;
        let text = String::from_utf8_lossy(&raw);
        let headers = text.split("\r\n\r\n").next().unwrap_or("");
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(body.to_ascii_lowercase().contains("via: 1.1 edge, 1.1 pinghub"), "{text}");
        assert!(headers.to_ascii_lowercase().contains("via: 1.1 pinghub"), "{text}");
        let many = (0..8).map(|index| format!("1.0 h{index}")).collect::<Vec<_>>().join(", ");
        let blocked = http_get(listen_addr, &format!("Via: {many}\r\n")).await;
        let blocked_text = String::from_utf8_lossy(&blocked);
        assert!(blocked_text.contains("508"), "{blocked_text}");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_long_request_target_is_refused_before_the_origin() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let hits = Arc::new(AtomicU32::new(0));
        let seen = hits.clone();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                seen.fetch_add(1, Ordering::Relaxed);
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let query = "q=".to_string() + &"a".repeat(9000);
        let long = request_path(listen_addr, &format!("/?{query}")).await;
        assert!(long.contains("414"), "{long}");
        assert!(long.contains("request target is too long"), "{long}");
        assert_eq!(hits.load(Ordering::Relaxed), 0);
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_ambiguous_upstream_response_is_not_forwarded() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let message = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nokSMUGGLED";
            let _ = socket.write_all(message.as_bytes()).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "").await;
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("SMUGGLED"), "{text}");
        assert!(!text.contains("upstream error 502"), "{text}");
        assert!(!text.contains("\r\n\r\nok"), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_generated_error_is_not_cacheable() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        drop(upstream);
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let mut socket = None;
        let request = b"GET / HTTP/1.1\r\nHost: other.example\r\nConnection: close\r\n\r\n";
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(listen_addr).await {
                if client.write_all(request).await.is_ok() {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.contains("404"), "{text}");
        assert!(text.contains("no route"), "{text}");
        assert!(text.to_ascii_lowercase().contains("cache-control: no-store"), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn connect_is_refused_without_calling_the_origin() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let hits = Arc::new(AtomicU32::new(0));
        let seen = hits.clone();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else { break };
                seen.fetch_add(1, Ordering::Relaxed);
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let mut socket = None;
        let request = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n";
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(listen_addr).await {
                if client.write_all(request).await.is_ok() {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.contains("405"), "{text}");
        assert!(text.to_ascii_lowercase().contains("cache-control:"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("connection established"), "{text}");
        assert_eq!(hits.load(Ordering::Relaxed), 0);
        assert_eq!(super::configured_connect(&compiled(&config_yaml(listen_addr, upstream_addr)), "example.com:443"), None);
        assert_eq!(
            super::configured_connect(&compiled(&config_yaml(listen_addr, upstream_addr)), &upstream_addr.to_string()),
            Some(upstream_addr.to_string())
        );
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[test]
    fn connect_rejects_ambiguous_framing() {
        let parse = super::connect_authority;
        assert_eq!(parse(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n"), Some("[::1]:443"));
        for header in ["Content-Length: 1", "Content-Length: 0\r\nContent-Length: 0", "Transfer-Encoding: chunked", "bad header"] {
            assert!(parse(format!("CONNECT app:443 HTTP/1.1\r\n{header}\r\n\r\n").as_bytes()).is_none());
        }
        assert!(parse(b"CONNECT app:443 HTTP/2.0\r\n\r\n").is_none());
        assert!(parse(b"CONNECT app:443 HTTP/1.1\r\n").is_none());
    }

    #[tokio::test]
    async fn partial_method_is_replayed_for_ordinary_http() {
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listen.local_addr().unwrap();
        let snapshot = ArcSwap::from_pointee(compiled(&config_yaml(addr, addr)));
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, peer) = listen.accept().await.unwrap();
        let write = async {
            client.write_all(b"CO").await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            client.write_all(b"PY / HTTP/1.1\r\n\r\n").await.unwrap();
            client.shutdown().await.unwrap();
        };
        let read = async {
            let mut stream = super::plain_transport(server, &snapshot, peer.ip(), None).await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"COPY / HTTP/1.1\r\n\r\n");
        };
        tokio::join!(write, read);
    }

    #[tokio::test]
    async fn connect_to_a_configured_upstream_is_tunneled() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 4];
            if socket.read_exact(&mut buf).await.is_ok() {
                let _ = socket.write_all(&buf).await;
                let _ = socket.read(&mut buf).await;
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let metrics = Arc::new(Metrics::new());
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::clone(&metrics),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let (_apply, applied) = watch::channel(0);
        let task = tokio::spawn(super::serve_http_on_workers(
            snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}),
            Arc::new(super::ListenerShare::new()), applied, shutdown, Arc::clone(&metrics), 2,
        ));
        let request = format!("CONNECT {upstream_addr} HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n");
        let mut socket = None;
        for _ in 0..40 {
            if let Ok(mut client) = TcpStream::connect(listen_addr).await {
                client.write_all(b"CON").await.unwrap();
                tokio::time::sleep(Duration::from_millis(15)).await;
                client.write_all(&request.as_bytes()[3..11]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(15)).await;
                let mut tail = request.as_bytes()[11..].to_vec();
                tail.extend_from_slice(b"\x00\xff\r\n");
                if client.write_all(&tail).await.is_ok() {
                    socket = Some(client);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut socket = socket.expect("listener accepted");
        let mut buf = vec![0u8; 128];
        let reply = b"HTTP/1.1 200 Connection Established\r\n\r\n\x00\xff\r\n";
        tokio::time::timeout(Duration::from_secs(2), socket.read_exact(&mut buf[..reply.len()])).await.unwrap().unwrap();
        assert_eq!(&buf[..reply.len()], reply);
        // MeteredStream increments the counter after the OS accepts a write.
        // The loopback reader on another worker can wake up in that interval.
        let rows = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let (counts, rows) = metrics.connections();
                assert_eq!(counts.connect, 1);
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].lane, "connect");
                if rows[0].bytes_out >= 4 {
                    break rows;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }).await.expect("CONNECT echo counted while the tunnel is open");
        assert_eq!((rows[0].bytes_in, rows[0].bytes_out), (4, 4));
        socket.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics.connections().0.connect > 0
                || !metrics.prometheus().contains("pinghub_connect_events_total{outcome=\"closed\"} 1\n")
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        let prometheus = metrics.prometheus();
        for outcome in ["established", "closed"] {
            assert!(prometheus.contains(&format!("pinghub_connect_events_total{{outcome=\"{outcome}\"}} 1\n")));
        }
        let mut rejected = TcpStream::connect(listen_addr).await.unwrap();
        rejected.write_all(b"CONNECT localhost:1 HTTP/1.1\r\nHost: localhost:1\r\nConnection: close\r\n\r\n").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), rejected.read(&mut buf)).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("405"));
        assert!(metrics.prometheus().contains("pinghub_connect_events_total{outcome=\"rejected\"} 1\n"));
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_origin_redirect_uses_the_public_host() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let message = format!("HTTP/1.1 302 Found\r\nlocation: http://{upstream_addr}/next\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            let _ = socket.write_all(message.as_bytes()).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "").await;
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("302"), "{text}");
        assert!(text.to_ascii_lowercase().contains("location: http://localhost/next"), "{text}");
        assert!(!text.to_ascii_lowercase().contains(&format!("location: http://{upstream_addr}/next")), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_origin_cookie_is_not_stuck_on_the_upstream_host() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let host = upstream_addr.ip().to_string();
            let message = format!("HTTP/1.1 200 OK\r\nset-cookie: id=1; Domain={host}; Path=/\r\nset-cookie: theme=dark; Path=/\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
            let _ = socket.write_all(message.as_bytes()).await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&config_yaml(listen_addr, upstream_addr))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "").await;
        let text = String::from_utf8_lossy(&raw);
        let lower = text.to_ascii_lowercase();
        assert!(lower.contains("set-cookie: id=1; domain=localhost"), "{text}");
        assert!(lower.contains("set-cookie: theme=dark"), "{text}");
        assert!(!lower.contains("secure"), "{text}");
        assert!(!lower.contains(&format!("domain={}", upstream_addr.ip())), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn an_upstream_response_over_the_cap_is_replaced() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\nconnection: close\r\n\r\n01234567").await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let yaml = format!(
            r#"
entryPoints:
  web:
    address: "{listen_addr}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      service: app
  services:
    app:
      loadBalancer:
        maxResponseBytes: 4
        servers:
          - url: http://{upstream_addr}
"#
        );
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&yaml)));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "").await;
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("502"), "{text}");
        assert!(text.contains("upstream response is too large"), "{text}");
        assert!(!text.contains("01234567"), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_stream_is_not_cut_by_the_response_cap() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: 8\r\nconnection: close\r\n\r\n01234567").await;
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let yaml = format!(
            r#"
entryPoints:
  web:
    address: "{listen_addr}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      service: app
  services:
    app:
      loadBalancer:
        maxResponseBytes: 4
        servers:
          - url: http://{upstream_addr}
"#
        );
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&yaml)));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http(snapshot, proxy, Arc::new(CertResolver::new()), Arc::new(|_| {}), shutdown));
        let raw = http_get(listen_addr, "").await;
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("200"), "{text}");
        assert!(text.contains("01234567"), "{text}");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_config_apply_opens_the_new_listener_without_waiting() {
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let parked = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parked_addr = parked.local_addr().unwrap();
        drop(parked);
        let snapshot = Arc::new(ArcSwap::from_pointee(compiled(&format!(
            r#"
entryPoints:
  web:
    address: "{parked_addr}"
"#
        ))));
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (apply_tx, apply_rx) = watch::channel(0u64);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http_when_applied(
            snapshot.clone(),
            proxy,
            Arc::new(CertResolver::new()),
            Arc::new(|_| {}),
            Arc::new(ListenerShare::new()),
            apply_rx,
            shutdown,
        ));
        tokio::time::sleep(Duration::from_millis(40)).await;
        snapshot.store(Arc::new(compiled(&format!(
            r#"
entryPoints:
  web:
    address: "{listen_addr}"
"#
        ))));
        let started = std::time::Instant::now();
        let _ = apply_tx.send(1);
        let mut connected = false;
        while started.elapsed() < Duration::from_millis(150) {
            if TcpStream::connect(listen_addr).await.is_ok() {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(connected, "new listener was not accepting after {:?}", started.elapsed());
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    fn config_yaml(listen: SocketAddr, upstream: SocketAddr) -> String {
        format!(
            r#"
entryPoints:
  web:
    address: "{listen}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      service: app
  services:
    app:
      loadBalancer:
        strategy: roundRobin
        servers:
          - url: http://{upstream}
"#
        )
    }
}
