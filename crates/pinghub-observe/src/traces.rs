//! OTLP/HTTP traces. A full queue drops the span. The request path never waits
//! on the collector.

use rustls_pki_types::pem::PemObject;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use rustls::ClientConfig;
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;

const QUEUE: usize = 256;
const BATCH: usize = 32;

#[derive(Clone)]
pub struct TraceIds {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: String,
    pub sampled: bool,
}

impl Default for TraceIds {
    fn default() -> Self {
        Self {
            trace_id: String::new(),
            span_id: String::new(),
            parent_span_id: String::new(),
            sampled: false,
        }
    }
}

#[derive(Clone)]
pub struct TraceSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: String,
    pub name: String,
    pub start_unix_ns: u128,
    pub end_unix_ns: u128,
    pub status: u16,
    pub method: String,
    pub host: String,
    pub path: String,
    pub router: String,
    pub upstream: String,
}

#[derive(Default)]
pub struct TraceTarget {
    endpoint: String,
    roots: Option<Arc<RootCertStore>>,
}

impl TraceTarget {
    pub fn prepare(endpoint: &str, pem: &str) -> Result<Self, &'static str> {
        let endpoint = endpoint.trim();
        if !endpoint.is_empty() && (parse_endpoint(endpoint).is_none()
            || endpoint.chars().any(|c| c.is_control() || c.is_whitespace())) {
            return Err("Invalid trace collector URL");
        }
        let roots = if pem.trim().is_empty() { None } else {
            Some(Arc::new(roots_from_pem(pem.trim()).ok_or("Invalid trace collector CA")?))
        };
        Ok(Self { endpoint: endpoint.to_owned(), roots })
    }
}

// A weak reference binds queued spans to a specific exporter revision without
// retaining retired CA stores during an outage.
type QueuedSpan = (std::sync::Weak<TraceTarget>, TraceSpan);

pub struct TraceHub {
    enabled: AtomicBool,
    target: Arc<ArcSwap<TraceTarget>>,
    tx: mpsc::Sender<QueuedSpan>,
    dropped: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
}

pub struct TraceInbox {
    rx: mpsc::Receiver<QueuedSpan>,
    target: Arc<ArcSwap<TraceTarget>>,
    dropped: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
}

impl TraceHub {
    pub fn open() -> (Arc<Self>, TraceInbox) {
        Self::with_queue(QUEUE)
    }

    fn with_queue(queue: usize) -> (Arc<Self>, TraceInbox) {
        let (tx, rx) = mpsc::channel(queue.max(1));
        let target = Arc::new(ArcSwap::from_pointee(TraceTarget::default()));
        let dropped = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let hub = Arc::new(Self {
            enabled: AtomicBool::new(false),
            target: target.clone(),
            tx,
            dropped: dropped.clone(),
            failed: failed.clone(),
        });
        (hub, TraceInbox { rx, target, dropped, failed })
    }

    pub fn configure(&self, target: TraceTarget) {
        let enabled = !target.endpoint.is_empty();
        self.target.store(Arc::new(target));
        self.enabled.store(enabled, Ordering::Release);
    }

    pub fn failed_exports(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }

    /// For callers changing only the endpoint. Use configure for combined updates.
    pub fn set_endpoint(&self, endpoint: &str) {
        let Ok(mut target) = TraceTarget::prepare(endpoint, "") else { return };
        target.roots = self.target.load().roots.clone();
        self.configure(target);
    }

    pub fn set_ca_pem(&self, pem: &str) -> bool {
        let Ok(next) = TraceTarget::prepare(&self.target.load().endpoint, pem) else { return false };
        self.configure(next);
        true
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn child(&self, incoming: Option<&str>) -> TraceIds {
        if let Some((trace_id, parent_span_id)) = incoming.and_then(parse_traceparent) {
            return TraceIds {
                trace_id,
                span_id: new_id(8),
                parent_span_id,
                sampled: self.enabled(),
            };
        }
        if !self.enabled() {
            return TraceIds::default();
        }
        TraceIds {
            trace_id: new_id(16),
            span_id: new_id(8),
            parent_span_id: String::new(),
            sampled: true,
        }
    }

    pub fn record(&self, span: TraceSpan) -> bool {
        if !self.enabled() {
            return false;
        }
        match self.tx.try_send((Arc::downgrade(&self.target.load()), span)) {
            Ok(()) => true,
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }
}

pub async fn serve_traces(mut inbox: TraceInbox, mut shutdown: watch::Receiver<bool>) {
    let mut batch = Vec::with_capacity(BATCH);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            item = inbox.rx.recv() => {
                let Some(first) = item else { break };
                let target = inbox.target.load_full();
                let key = Arc::downgrade(&target);
                for (owner, span) in std::iter::once(first)
                    .chain(std::iter::from_fn(|| inbox.rx.try_recv().ok())).take(BATCH) {
                    if !target.endpoint.is_empty() && owner.ptr_eq(&key) {
                        batch.push(span);
                    } else {
                        inbox.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if !batch.is_empty() {
                    let body = envelope(&batch);
                    let result = tokio::time::timeout(std::time::Duration::from_secs(2),
                        deliver(&target.endpoint, &body, target.roots.clone())).await;
                    if !matches!(result, Ok(true)) {
                        inbox.failed.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    }
                }
                batch.clear();
            }
        }
    }
}

fn envelope(spans: &[TraceSpan]) -> String {
    let mut body = String::from("{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"pinghub\"}}]},\"scopeSpans\":[{\"scope\":{\"name\":\"pinghub\"},\"spans\":[");
    for (index, span) in spans.iter().enumerate() {
        if index > 0 {
            body.push(',');
        }
        body.push_str(&span_json(span));
    }
    body.push_str("]}]}]}");
    body
}

fn span_json(span: &TraceSpan) -> String {
    let mut body = format!(
        "{{\"traceId\":\"{}\",\"spanId\":\"{}\",\"name\":{},\"kind\":2,\"startTimeUnixNano\":\"{}\",\"endTimeUnixNano\":\"{}\",\"attributes\":[{},{},{},{},{}],\"status\":{{\"code\":{}}}}}",
        span.trace_id,
        span.span_id,
        json_string(&span.name),
        span.start_unix_ns,
        span.end_unix_ns,
        attr("http.request.method", &span.method),
        attr("url.path", &span.path),
        attr("server.address", &span.host),
        attr("http.route", &span.router),
        attr_int("http.response.status_code", span.status as i64),
        if span.status >= 500 { 2 } else { 1 },
    );
    if !span.upstream.is_empty() {
        body.insert_str(
            body.rfind("],\"status\"").unwrap_or(body.len()),
            &format!(",{}", attr("network.peer.address", &span.upstream)),
        );
    }
    if !span.parent_span_id.is_empty() {
        body.insert_str(
            body.find("\"name\"").unwrap_or(body.len()),
            &format!("\"parentSpanId\":\"{}\",", span.parent_span_id),
        );
    }
    let _ = span.upstream;
    body
}

fn attr(key: &str, value: &str) -> String {
    format!("{{\"key\":\"{key}\",\"value\":{{\"stringValue\":{}}}}}", json_string(value))
}

fn attr_int(key: &str, value: i64) -> String {
    format!("{{\"key\":\"{key}\",\"value\":{{\"intValue\":\"{value}\"}}}}")
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars().take(160) {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_traceparent(raw: &str) -> Option<(String, String)> {
    let mut parts = raw.trim().split('-');
    let version = parts.next()?;
    let trace = parts.next()?;
    let span = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() || version != "00" || trace.len() != 32 || span.len() != 16 || flags.len() != 2 {
        return None;
    }
    if !is_hex(trace) || !is_hex(span) || trace.chars().all(|ch| ch == '0') || span.chars().all(|ch| ch == '0') {
        return None;
    }
    Some((trace.to_ascii_lowercase(), span.to_ascii_lowercase()))
}

fn is_hex(value: &str) -> bool {
    value.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn new_id(bytes: usize) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tick = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(1);
    let mut state = tick.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ n.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ (std::process::id() as u64);
    let mut out = String::with_capacity(bytes * 2);
    while out.len() < bytes * 2 {
        state = state.wrapping_mul(0x6C62_272E_07BB_0142).wrapping_add(0x517C_C1B7_2722_0A95);
        out.push_str(&format!("{state:016x}"));
    }
    out.truncate(bytes * 2);
    if out.chars().all(|ch| ch == '0') {
        out.replace_range(0..1, "1");
    }
    out
}

async fn deliver(endpoint: &str, body: &str, roots: Option<Arc<RootCertStore>>) -> bool {
    let Some((tls, host, port, path)) = parse_endpoint(endpoint) else { return false };
    let Ok(stream) = TcpStream::connect((host.as_str(), port)).await else { return false };
    if !tls {
        return write_http(stream, &host, port, &path, body).await;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let Some(name) = rustls::pki_types::ServerName::try_from(host.clone()).ok() else { return false };
    let roots = roots.unwrap_or_else(default_roots);
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let Ok(stream) = connector.connect(name, stream).await else { return false };
    write_http(stream, &host, port, &path, body).await
}

fn roots_from_pem(pem: &str) -> Option<RootCertStore> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    let mut added = false;
    for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.ok()?;
        roots.add(cert).ok()?;
        added = true;
    }
    added.then_some(roots)
}

fn default_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(roots)
        })
        .clone()
}

async fn write_http(mut stream: impl AsyncRead + AsyncWrite + Unpin, host: &str, port: u16, path: &str, body: &str) -> bool {
    let host_header = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    if stream.write_all(request.as_bytes()).await.is_err() {
        return false;
    }
    matches!(crate::response_status(&mut stream).await, Some(200..=299))
}

fn parse_endpoint(raw: &str) -> Option<(bool, String, u16, String)> {
    let raw = raw.trim();
    let (tls, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (false, rest)
    } else {
        return None;
    };
    if rest.is_empty() || rest.contains(['@', '#', '\\']) || rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if authority.contains('?') { return None; }
    let path = if path.is_empty() { "/v1/traces".into() } else { format!("/{path}") };
    let default = if tls { 443 } else { 4318 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (addr, suffix) = bracketed.split_once(']')?;
        let ip = addr.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if suffix.is_empty() { default } else { suffix.strip_prefix(':')?.parse().ok()? };
        (ip.to_string(), port)
    } else {
        if authority.contains(['[', ']']) { return None; }
        match authority.split_once(':') {
            Some((name, port)) => (name.to_owned(), port.parse().ok()?),
            None => (authority.to_owned(), default),
        }
    };
    if host.is_empty() || port == 0 { return None; }
    Some((tls, host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(name: &str) -> TraceSpan {
        TraceSpan {
            trace_id: "a".repeat(32),
            span_id: "b".repeat(16),
            parent_span_id: String::new(),
            name: name.into(),
            start_unix_ns: 1,
            end_unix_ns: 2,
            status: 200,
            method: "GET".into(),
            host: "localhost".into(),
            path: "/pay".into(),
            router: "app".into(),
            upstream: String::new(),
        }
    }

    #[test]
    fn an_exported_span_names_the_upstream() {
        let mut item = span("pay");
        item.upstream = "http://127.0.0.1:9".into();
        item.parent_span_id = "c".repeat(16);
        let json = span_json(&item);
        assert!(json.contains("\"network.peer.address\""));
        assert!(json.contains("http://127.0.0.1:9"));
        assert!(json.contains(&format!("\"parentSpanId\":\"{}\"", "c".repeat(16))));
        assert!(!span_json(&span("pay")).contains("network.peer.address"));
    }

    #[test]
    fn a_full_trace_queue_drops_the_span_and_tracing_stays_off_until_configured() {
        let (hub, inbox) = TraceHub::with_queue(1);
        let ids = hub.child(Some("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"));
        assert!(!ids.sampled);
        assert_eq!(ids.trace_id, "0123456789abcdef0123456789abcdef");
        assert!(!hub.record(span("off")));
        hub.set_endpoint("http://127.0.0.1:4318/v1/traces");
        assert!(hub.record(span("one")));
        assert!(!hub.record(span("two")));
        assert_eq!(hub.dropped(), 1);
        drop(inbox);
    }

    #[tokio::test]
    async fn rotation_drops_old_data_and_counts_rejected_spans_separately() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (hub, inbox) = TraceHub::open();
        hub.configure(TraceTarget::prepare("http://127.0.0.1:1", "").unwrap());
        assert!(hub.record(span("old-tenant")));
        hub.configure(TraceTarget::prepare(&format!("http://{addr}"), "").unwrap());
        assert!(hub.record(span("new-tenant")));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_traces(inbox, shutdown));
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut wire = Vec::new();
            while !wire.windows(10).any(|w| w == b"new-tenant") {
                assert!(socket.read_buf(&mut wire).await.unwrap() > 0 && wire.len() < 8192);
            }
            assert!(!wire.windows(10).any(|w| w == b"old-tenant"));
            socket.write_all(b"HTTP/1.1 503 Not 200 OK\r\n\r\n").await.unwrap();
            while hub.failed_exports() == 0 { tokio::task::yield_now().await; }
        }).await.unwrap();
        assert_eq!((hub.dropped(), hub.failed_exports()), (1, 1));
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_span_is_posted_to_the_collector() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (hub, inbox) = TraceHub::open();
        hub.set_endpoint(&format!("http://{addr}/v1/traces"));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_traces(inbox, shutdown));
        let mut span = span("GET /pay");
        span.trace_id = "0123456789abcdef0123456789abcdef".into();
        assert!(hub.record(span));
        let (mut socket, _) = tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept()).await.unwrap().unwrap();
        let mut buf = vec![0u8; 8192];
        let n = socket.read(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.contains("0123456789abcdef0123456789abcdef"), "{text}");
        assert!(text.contains("GET /pay"), "{text}");
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
        let _ = stop.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn a_span_is_posted_over_https() {
        use std::sync::Arc;

        use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
        use rustls::ServerConfig;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "localhost");
        params.distinguished_name = dn;
        let cert = params.self_signed(&key).unwrap();
        let mut roots = RootCertStore::empty();
        let der = rustls_pemfile_cert(cert.pem());
        roots.add(der).unwrap();
        let server_chain = vec![rustls_pemfile_cert(cert.pem())];
        let server_key = rustls_pemfile_key(key.serialize_pem());
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(server_chain, server_key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(socket).await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = tls.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
            text
        });
        let body = envelope(&[span("GET /pay")]);
        let posted = deliver(&format!("https://localhost:{}/v1/traces", addr.port()), &body, Some(Arc::new(roots))).await;
        let text = accepted.await.unwrap();
        assert!(posted, "collector did not accept the https post");
        assert!(text.contains("GET /pay"), "{text}");
    }

    #[tokio::test]
    async fn a_private_collector_uses_the_configured_ca() {
        use std::sync::Arc;

        use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
        use rustls::ServerConfig;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "localhost");
        params.distinguished_name = dn;
        let cert = params.self_signed(&key).unwrap();
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![rustls_pemfile_cert(cert.pem())], rustls_pemfile_key(key.serialize_pem()))
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move {
            let mut saw = String::new();
            for _ in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let Ok(mut tls) = acceptor.accept(socket).await else { continue };
                let mut buf = vec![0u8; 8192];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                saw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
            }
            saw
        });
        let (hub, _) = TraceHub::open();
        assert!(!hub.set_ca_pem("not a certificate"));
        assert!(hub.set_ca_pem(&cert.pem()));
        let endpoint = format!("https://localhost:{}/v1/traces", addr.port());
        let body = envelope(&[span("GET /pay")]);
        let rejected = deliver(&endpoint, &body, None).await;
        let roots = hub.target.load().roots.clone();
        let posted = deliver(&endpoint, &body, roots).await;
        let text = tokio::time::timeout(std::time::Duration::from_secs(3), accepted).await.unwrap().unwrap();
        assert!(!rejected, "a public CA accepted a private collector");
        assert!(posted, "the configured CA did not accept the collector");
        assert!(text.contains("GET /pay"), "{text}");
    }

    fn rustls_pemfile_cert(pem: String) -> rustls::pki_types::CertificateDer<'static> {
        rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()).next().unwrap().unwrap()
    }

    fn rustls_pemfile_key(pem: String) -> rustls::pki_types::PrivateKeyDer<'static> {
        rustls_pki_types::PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap()
    }
}
