//! TLS byte tunnel. The public port speaks TLS with the published certificate,
//! then copies raw bytes to a loopback listener such as a local database.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::AtomicU32;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use pinghub_config::CompiledSnapshot;
use pinghub_observe::{ConnectEvent, Lane, Metrics, ProtectionEvent, SessionBytes};
use pingora_rustls::{install_default_crypto_provider, ResolvesServerCert, ServerConfig, TlsAcceptor};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};

use crate::admit::{claim_count, room, ConnectionProtocol, Connections, ListenerAdmission};
use crate::CertResolver;

const TUNNEL_CONNECTIONS: u32 = 4096;
const TUNNEL_HANDSHAKE: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct Tunnel {
    pub name: Arc<str>,
    pub listen: SocketAddr,
    pub target: SocketAddr,
    pub resolver: Arc<CertResolver>,
    pub metrics: Arc<Metrics>,
    pub client_ca_pem: String,
}

pub async fn serve_tunnel(tunnel: Tunnel, shutdown: watch::Receiver<bool>) {
    serve_bound(tunnel, shutdown, None, Arc::new(AtomicU32::new(0)), TUNNEL_CONNECTIONS, TUNNEL_HANDSHAKE).await;
}

struct RunningTunnel {
    listen: SocketAddr,
    target: SocketAddr,
    client_ca: String,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Follow the live snapshot. A new database tunnel starts accepting within a
/// moment of Apply. Removing it stops new handshakes and leaves copies that
/// are already open to finish.
pub async fn serve_tunnels(
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    resolver: Arc<CertResolver>,
    metrics: Arc<Metrics>,
    shutdown: watch::Receiver<bool>,
) {
    let (apply_tx, apply_rx) = watch::channel(0u64);
    serve_tunnels_when_applied(snapshot, resolver, metrics, apply_rx, shutdown).await;
    drop(apply_tx);
}

/// Same as [`serve_tunnels`], and the tunnel set is refreshed as soon as `applied` changes.
pub async fn serve_tunnels_when_applied(
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    resolver: Arc<CertResolver>,
    metrics: Arc<Metrics>,
    applied: watch::Receiver<u64>,
    shutdown: watch::Receiver<bool>,
) {
    serve_tunnels_shared(snapshot, resolver, metrics, applied, shutdown, Arc::new(crate::ListenerShare::new())).await;
}

pub async fn serve_tunnels_shared(
    snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    resolver: Arc<CertResolver>,
    metrics: Arc<Metrics>,
    mut applied: watch::Receiver<u64>,
    mut shutdown: watch::Receiver<bool>,
    share: Arc<crate::ListenerShare>,
) {
    let mut running: HashMap<String, RunningTunnel> = HashMap::new();
    let open = Arc::new(AtomicU32::new(0));
    let connections = Connections::new(snapshot.clone(), 0, Some(metrics.clone()));
    loop {
        if *shutdown.borrow() {
            break;
        }
        sync_tunnels(&mut running, &snapshot, &resolver, &metrics, &open, &share, &connections);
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
    for (_, tunnel) in running {
        let _ = tunnel.stop.send(true);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    // Include acceptors still between accept() and claiming their slot.
    while Arc::strong_count(&open) > 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn sync_tunnels(
    running: &mut HashMap<String, RunningTunnel>,
    snapshot: &ArcSwap<CompiledSnapshot>,
    resolver: &Arc<CertResolver>,
    metrics: &Arc<Metrics>,
    open: &Arc<AtomicU32>,
    share: &Arc<crate::ListenerShare>,
    connections: &Connections,
) {
    let current = snapshot.load();
    running.retain(|name, tunnel| {
        if tunnel.task.is_finished() {
            return false;
        }
        let still = current.entry_points.get(name).is_some_and(|entry| {
            entry.tcp_target == Some(tunnel.target) && entry.listen == tunnel.listen && entry.client_ca_pem == tunnel.client_ca
        });
        if !still {
            let _ = tunnel.stop.send(true);
        }
        still
    });
    for entry in current.entry_points.values() {
        let Some(target) = entry.tcp_target else { continue };
        if running.contains_key(entry.name.as_ref()) {
            continue;
        }
        let client_ca = entry.client_ca_pem.clone();
        let (stop, watch_shutdown) = watch::channel(false);
        let tunnel = Tunnel {
            name: Arc::clone(&entry.name),
            listen: entry.listen,
            target,
            resolver: resolver.clone(),
            metrics: metrics.clone(),
            client_ca_pem: client_ca.clone(),
        };
        let task = tokio::spawn(serve_shared(
            share.clone(),
            tunnel,
            watch_shutdown,
            None,
            open.clone(),
            TUNNEL_CONNECTIONS,
            TUNNEL_HANDSHAKE,
            Some(connections.listener(entry.listen)),
        ));
        running.insert(entry.name.to_string(), RunningTunnel { listen: entry.listen, target, client_ca, stop, task });
    }
}

pub(crate) struct TunnelLive<'a> {
    metrics: &'a Metrics,
    id: u64,
    lane: Lane,
    bytes: Arc<SessionBytes>,
}

impl<'a> TunnelLive<'a> {
    pub(crate) fn open(metrics: &'a Metrics, lane: Lane, name: Arc<str>, peer: IpAddr) -> Self {
        let id = metrics.open_connection(lane, name, peer, 0, 0);
        let bytes = metrics.session_bytes(id).expect("a tunnel has a live row");
        Self { metrics, id, lane, bytes }
    }

    pub(crate) fn client<S>(&self, io: S) -> MeteredStream<'_, S> {
        MeteredStream { io, bytes: &self.bytes, inbound: false }
    }

    pub(crate) fn upstream<S>(&self, io: S) -> MeteredStream<'_, S> {
        MeteredStream { io, bytes: &self.bytes, inbound: true }
    }
}

impl Drop for TunnelLive<'_> {
    fn drop(&mut self) {
        let (inbound, outbound) = self.bytes.counts();
        self.metrics.close_connection(self.id, inbound, outbound);
        if self.lane == Lane::Connect {
            self.metrics.record_connect(ConnectEvent::Closed);
        }
    }
}

/// Count successful writes, including partial writes before an I/O error. Each
/// direction has its own counter and does not touch the session table.
pub(crate) struct MeteredStream<'a, S> {
    io: S,
    bytes: &'a SessionBytes,
    inbound: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for MeteredStream<'_, S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeteredStream<'_, S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, bytes);
        if let Poll::Ready(Ok(count)) = result {
            if self.inbound {
                self.bytes.add_inbound(count as u64);
            } else {
                self.bytes.add_outbound(count as u64);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

async fn serve_bound(
    tunnel: Tunnel,
    shutdown: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<SocketAddr>>,
    open: Arc<AtomicU32>,
    limit: u32,
    handshake: Duration,
) {
    serve_shared(Arc::new(crate::ListenerShare::new()), tunnel, shutdown, ready, open, limit, handshake, None).await;
}

async fn serve_shared(
    share: Arc<crate::ListenerShare>,
    tunnel: Tunnel,
    mut shutdown: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<SocketAddr>>,
    open: Arc<AtomicU32>,
    limit: u32,
    handshake: Duration,
    admission: Option<Arc<ListenerAdmission>>,
) {
    let (listener, release) = match crate::inherit::bind_or_inherit(&share, tunnel.listen).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%error, address = %tunnel.listen, "tcp tunnel did not bind");
            return;
        }
    };
    struct Registration(Arc<crate::ListenerShare>, Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Registration {
        fn drop(&mut self) { self.0.untrack(&self.1); }
    }
    let registration = Registration(share, release.clone());
    install_default_crypto_provider();
    let resolver: Arc<dyn ResolvesServerCert> = tunnel.resolver.clone();
    let config = if tunnel.client_ca_pem.is_empty() {
        ServerConfig::builder().with_no_client_auth().with_cert_resolver(resolver)
    } else {
        match crate::tls::client_verifier(&tunnel.client_ca_pem) {
            Ok(verifier) => ServerConfig::builder().with_client_cert_verifier(verifier).with_cert_resolver(resolver),
            Err(error) => {
                tracing::error!(%error, name = %tunnel.name, "tcp tunnel client CA was rejected");
                return;
            }
        }
    };
    let acceptor = TlsAcceptor::from(Arc::new(config));
    registration.0.accepting(&release, crate::inherit::Accepting::tunnel(
        &tunnel.name, tunnel.target, &tunnel.client_ca_pem,
    ));
    if let Some(ready) = ready {
        if ready.send(listener.local_addr().unwrap_or(tunnel.listen)).is_err() {
            return;
        }
    }
    tracing::info!(listen = %tunnel.listen, target = %tunnel.target, name = %tunnel.name, "tcp tunnel");
    let protocol = ConnectionProtocol::Tunnel;
    let mut previous = None;
    loop {
        if crate::inherit::released(&release) { break; }
        let policy = admission.as_ref().map(|item| item.policy(protocol, limit));
        let blocked = if !room(&open, policy.as_ref().map_or(Some(limit), |item| item.process_total)) {
            Some(protocol.event())
        } else if admission.as_ref().zip(policy.as_ref()).is_some_and(|(item, policy)| !item.room(policy)) {
            Some(ProtectionEvent::ListenerCapacity)
        } else {
            None
        };
        if let Some(event) = blocked.filter(|event| Some(*event) != previous) {
            tunnel.metrics.record_protection(event);
        }
        previous = blocked;
        let room = blocked.is_none();
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(5)), if !room => {}
            accepted = listener.accept(), if room => {
                let Ok((socket, peer)) = accepted else { continue };
                crate::front::prepare_socket(&socket);
                let (slot, holds) = if let Some(item) = &admission {
                    let Some((slot, listener_slot, policy)) = item.claim_tcp(&open, protocol, limit, &mut shutdown, &release).await else {
                        break;
                    };
                    match item.claim_client(peer.ip(), &policy) {
                        Ok(hold) => (slot, Some((listener_slot, hold))),
                        Err(event) => {
                            item.record(event);
                            continue;
                        }
                    }
                } else {
                    let Some(slot) = claim_count(&open, Some(limit)) else {
                        tunnel.metrics.record_protection(protocol.event());
                        continue;
                    };
                    (slot, None)
                };
                let acceptor = acceptor.clone();
                let target = tunnel.target;
                let name = Arc::clone(&tunnel.name);
                let metrics = tunnel.metrics.clone();
                // Keep both sockets on the tunnel service. One readiness pass
                // can serve many small replies without waking HTTP workers.
                tokio::spawn(async move {
                    let _slot = slot;
                    let _holds = holds;
                    let live = TunnelLive::open(&metrics, Lane::Tcp, name, peer.ip());
                    if let Err(error) = bridge(acceptor, socket, target, &live, handshake).await {
                        tracing::debug!(%error, %peer, "tcp tunnel closed");
                    }
                });
            }
        }
    }
}

async fn bridge(
    acceptor: TlsAcceptor,
    socket: TcpStream,
    target: SocketAddr,
    live: &TunnelLive<'_>,
    handshake: Duration,
) -> std::io::Result<()> {
    let tls = match tokio::time::timeout(handshake, acceptor.accept(socket)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "tls handshake timed out")),
    };
    let upstream = TcpStream::connect(target).await?;
    crate::front::prepare_socket(&upstream);
    relay(live, tls, upstream).await
}

// One task owns both streams. Tokio drains pending writes and propagates
// half-closes while the reverse direction stays open. Keep the meters on
// successful writes, including partial transfers before a connection error.
async fn relay<C, U>(live: &TunnelLive<'_>, client: C, upstream: U) -> std::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(&mut live.client(client), &mut live.upstream(upstream)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use arc_swap::ArcSwap;
    use pinghub_acme::{ca_pem, issue_local, CertStore};
    use pingora_rustls::{ClientConfig, RootCertStore, ServerName, TlsConnector, WebPkiServerVerifier};
    use rustls_pki_types::pem::PemObject;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn a_dropped_tunnel_closes_its_live_connection() {
        let metrics = Arc::new(Metrics::new());
        let live = TunnelLive::open(&metrics, Lane::Tcp, Arc::from("db"), "127.0.0.1".parse().unwrap());
        live.bytes.add_inbound(8);
        live.bytes.add_outbound(3);
        assert_eq!(metrics.connections().0.tcp, 1);
        drop(live);
        assert_eq!(metrics.connections().0.tcp, 0);
    }

    #[tokio::test]
    async fn relay_drains_a_delayed_reply_after_a_half_close_and_counts_partial_writes() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let metrics = Metrics::new();
            let live = TunnelLive::open(&metrics, Lane::Tcp, Arc::from("db"), "127.0.0.1".parse().unwrap());
            let (mut client, from_client) = tokio::io::duplex(61);
            let (mut store, to_store) = tokio::io::duplex(103);
            let request = vec![21; 24683];
            let response = vec![42; 33851];
            let send = async {
                client.write_all(&request).await.unwrap();
                client.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, response);
            };
            let receive = async {
                let mut received = Vec::new();
                store.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, request);
                store.write_all(&response).await.unwrap();
                store.shutdown().await.unwrap();
            };
            let (result, (), ()) = tokio::join!(relay(&live, from_client, to_store), send, receive);
            result.unwrap();
            assert_eq!(live.bytes.counts(), (request.len() as u64, response.len() as u64));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn relay_returns_on_a_failed_write_without_losing_partial_counts() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let metrics = Metrics::new();
            let live = TunnelLive::open(&metrics, Lane::Tcp, Arc::from("db"), "127.0.0.1".parse().unwrap());
            let (mut client, from_client) = tokio::io::duplex(32);
            let (mut store, to_store) = tokio::io::duplex(3);
            client.write_all(b"abcdef").await.unwrap();
            let disconnect = async move {
                let mut buf = [0; 3];
                store.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"abc");
                drop(store);
            };
            let (result, ()) = tokio::join!(relay(&live, from_client, to_store), disconnect);
            assert!(result.is_err());
            assert_eq!(live.bytes.counts(), (3, 0));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn a_tls_tunnel_copies_bytes_to_a_local_listener() {
        let dir = std::env::temp_dir().join(format!("pinghub-tunnel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        let record = issue_local(&store, "db.localhost").unwrap();
        store.put(record).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);

        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 4];
            socket.read_exact(&mut buf).await.unwrap();
            socket.write_all(&buf).await.unwrap();
            let mut rest = [0u8; 8];
            let _ = socket.read(&mut rest).await;
        });

        let metrics = Arc::new(Metrics::new());
        let tunnel = Tunnel {
            name: "db".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            target,
            resolver,
            metrics: metrics.clone(),
            client_ca_pem: String::new(),
        };
        let (tx, rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let task = tokio::spawn(serve_bound(
            tunnel,
            rx,
            Some(ready_tx),
            Arc::new(AtomicU32::new(0)),
            TUNNEL_CONNECTIONS,
            TUNNEL_HANDSHAKE,
        ));
        let listen = ready_rx.await.unwrap();

        let mut roots = RootCertStore::empty();
        let pem = ca_pem(&store).unwrap();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let verifier = WebPkiServerVerifier::builder(Arc::new(roots)).build().unwrap();
        let config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let name = ServerName::try_from("db.localhost").unwrap();

        let mut tls = None;
        for _ in 0..40 {
            if let Ok(socket) = TcpStream::connect(listen).await {
                if let Ok(stream) = connector.connect(name.clone(), socket).await {
                    tls = Some(stream);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let mut tls = tls.expect("tls tunnel handshake");
        tls.write_all(b"ping").await.unwrap();
        tls.flush().await.unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        let mut saw = false;
        for _ in 0..50 {
            let (open, rows) = metrics.connections();
            if open.tcp == 1 && rows.iter().any(|row| row.router == "db" && row.bytes_in >= 4 && row.bytes_out >= 4) {
                saw = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(saw, "open tcp connection with both directions");
        drop(tls);
        let mut closed = false;
        for _ in 0..50 {
            if metrics.connections().0.tcp == 0 {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(closed, "connection leaves the table when the client disconnects");
        let _ = tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_full_tunnel_queues_the_next_connection_and_a_stalled_handshake_releases_the_slot() {
        let dir = std::env::temp_dir().join(format!("pinghub-tunnel-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(issue_local(&store, "db.localhost").unwrap()).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = echo.accept().await else { return };
            let mut buf = [0u8; 4];
            if socket.read_exact(&mut buf).await.is_ok() {
                let _ = socket.write_all(&buf).await;
            }
            let mut rest = [0u8; 8];
            let _ = socket.read(&mut rest).await;
        });
        let tunnel = Tunnel {
            name: "db".into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            target,
            resolver,
            metrics: Arc::new(Metrics::new()),
            client_ca_pem: String::new(),
        };
        let (tx, rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let task = tokio::spawn(serve_bound(
            tunnel,
            rx,
            Some(ready_tx),
            Arc::new(AtomicU32::new(0)),
            1,
            Duration::from_millis(300),
        ));
        let listen = ready_rx.await.unwrap();
        let stalled = TcpStream::connect(listen).await.expect("stalled handshake");
        let mut extra = TcpStream::connect(listen).await.expect("extra handshake");
        let mut buf = [0u8; 8];
        let read = tokio::time::timeout(Duration::from_millis(200), extra.read(&mut buf)).await;
        assert!(read.is_err(), "a second tunnel connection was reset while the cap was full");
        drop(extra);
        drop(stalled);
        tokio::time::sleep(Duration::from_millis(400)).await;

        let mut roots = RootCertStore::empty();
        let pem = ca_pem(&store).unwrap();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let verifier = WebPkiServerVerifier::builder(Arc::new(roots)).build().unwrap();
        let config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let name = ServerName::try_from("db.localhost").unwrap();
        let mut tls = None;
        for _ in 0..20 {
            if let Ok(socket) = TcpStream::connect(listen).await {
                if let Ok(stream) = connector.connect(name.clone(), socket).await {
                    tls = Some(stream);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut tls = tls.expect("the slot did not reopen after the stalled handshake");
        tls.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        let _ = tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_keeps_a_tunnel_until_the_copy_closes() {
        let dir = std::env::temp_dir().join(format!("pinghub-tunnel-drain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(issue_local(&store, "localhost").unwrap()).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);
        let listen_port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let snapshot = Arc::new(ArcSwap::from_pointee(super::compiled_config(&format!(
            r#"
entryPoints:
  db:
    address: "127.0.0.1:{listen_port}"
    http:
      tls: {{}}
    tcp:
      target: "127.0.0.1:9"
"#
        ))));
        let (stop, shutdown) = watch::channel(false);
        let mut task = tokio::spawn(serve_tunnels(snapshot, resolver, Arc::new(Metrics::new()), shutdown));
        let mut held = None;
        for _ in 0..30 {
            if let Ok(socket) = TcpStream::connect(format!("127.0.0.1:{listen_port}")).await {
                held = Some(socket);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let held = held.expect("tunnel accepted");
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.send(true).unwrap();
        tokio::select! {
            result = &mut task => panic!("the tunnel exited while a connection was open: {result:?}"),
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
        drop(held);
        tokio::time::timeout(Duration::from_secs(2), task).await.expect("tunnel drain").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_database_tunnel_starts_and_stops_when_the_config_changes() {
        let dir = std::env::temp_dir().join(format!("pinghub-tunnel-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(issue_local(&store, "localhost").unwrap()).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);

        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 4];
            if socket.read_exact(&mut buf).await.is_ok() {
                let _ = socket.write_all(&buf).await;
            }
        });
        let listen_port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let metrics = Arc::new(Metrics::new());
        let snapshot = Arc::new(ArcSwap::from_pointee(super::compiled_config(&format!(
            r#"
entryPoints:
  web:
    address: "127.0.0.1:9"
"#
        ))));
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(serve_tunnels(snapshot.clone(), resolver, metrics, rx));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(TcpStream::connect(format!("127.0.0.1:{listen_port}")).await.is_err());

        snapshot.store(Arc::new(super::compiled_config(&format!(
            r#"
entryPoints:
  web:
    address: "127.0.0.1:9"
  db:
    address: "127.0.0.1:{listen_port}"
    http:
      tls: {{}}
    tcp:
      target: "{target}"
"#
        ))));
        let mut opened = false;
        for _ in 0..20 {
            if TcpStream::connect(format!("127.0.0.1:{listen_port}")).await.is_ok() {
                opened = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(opened, "apply opened the database tunnel");

        snapshot.store(Arc::new(super::compiled_config(
            r#"
entryPoints:
  web:
    address: "127.0.0.1:9"
"#,
        )));
        let mut closed = false;
        for _ in 0..20 {
            if TcpStream::connect(format!("127.0.0.1:{listen_port}")).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(closed, "removing the entrypoint stops new handshakes");
        let _ = tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
fn compiled_config(yaml: &str) -> pinghub_config::CompiledSnapshot {
    let config = pinghub_config::load_yaml(yaml).unwrap_or_else(|errors| panic!("{errors:?}"));
    pinghub_config::compile(&config, 1)
}
