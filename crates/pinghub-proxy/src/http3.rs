//! HTTP/3 on the same port as a TLS listener. QUIC is terminated here, then the
//! request is handed to the same proxy path as TCP.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use bytes::{Buf, Bytes};
use http::Request;
use pinghub_config::CompiledSnapshot;
use pingora_core::apps::ServerApp;
use pingora_core::protocols::l4::stream::Stream as Transport;
use pingora_core::protocols::l4::virt::{VirtualSocket, VirtualSocketStream, VirtualSockOpt};
use pingora_core::protocols::GetSocketDigest;
use pingora_proxy::HttpProxy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::admit::{claim_count, ConnectionProtocol, Connections, CountHold, ListenerAdmission};
use crate::{resolver_handle, CertResolver, Hub};

const BRIDGE: usize = 64 * 1024;
tokio::task_local! {
    // The synthetic H1 stream is private to this driver. HTTP headers supplied
    // by clients cannot opt into the downstream H3 classification.
    static H3_BRIDGE: ();
}

pub(crate) fn is_bridge() -> bool {
    H3_BRIDGE.try_with(|_| ()).is_ok()
}

const QUIC_CONNECTIONS: u32 = 4096;
const QUIC_WAITERS: u32 = 32;
const QUIC_WAIT: std::time::Duration = std::time::Duration::from_millis(100);
const QUIC_REQUESTS: u32 = 4096;
const QUIC_STREAMS: u32 = 32;
const CHUNK_LINE: usize = 64;

pub struct QuicListener {
    pub stop: watch::Sender<bool>,
    pub task: tokio::task::JoinHandle<()>,
}

pub fn sync(
    running: &mut HashMap<String, QuicListener>,
    snapshot: &ArcSwap<CompiledSnapshot>,
    proxy: &Arc<HttpProxy<Hub>>,
    resolver: &Arc<CertResolver>,
    shutdown: &watch::Receiver<bool>,
    connections: &Connections,
    share: Arc<crate::ListenerShare>,
    lifetime: &watch::Sender<()>,
) {
    let wanted: Vec<(String, SocketAddr)> = snapshot
        .load()
        .entry_points
        .values()
        .filter(|entry| entry.tls && entry.tcp_target.is_none() && entry.client_ca_pem.is_empty())
        .map(|entry| (entry.listen.to_string(), entry.listen))
        .collect();
    running.retain(|key, listener| {
        if listener.task.is_finished() {
            return false;
        }
        if !wanted.iter().any(|(wanted, _)| wanted == key) {
            let _ = listener.stop.send(true);
            return false;
        }
        true
    });
    for (key, listen) in wanted {
        if running.contains_key(&key) {
            continue;
        }
        let (stop, watch_stop) = watch::channel(false);
        let share = share.clone();
        let proxy = proxy.clone();
        let resolver = resolver.clone();
        let shutdown = shutdown.clone();
        let admission = connections.listener(listen);
        let live = lifetime.subscribe();
        let task = tokio::spawn(async move {
            let _live = live;
            let Ok(endpoint) =
                share.activate_udp(listen, |socket| bind_quic(listen, resolver, QUIC_STREAMS, socket))
            else { return };
            serve_endpoint(endpoint, listen, proxy, watch_stop, shutdown, QUIC_CONNECTIONS, QUIC_REQUESTS, Some(admission)).await;
            share.release_udp(listen);
        });
        running.insert(key, QuicListener { stop, task });
    }
}

#[cfg(test)]
async fn serve_quic(
    listen: SocketAddr,
    proxy: Arc<HttpProxy<Hub>>,
    resolver: Arc<CertResolver>,
    stop: watch::Receiver<bool>,
    shutdown: watch::Receiver<bool>,
    limit: u32,
    request_limit: u32,
    streams: u32,
    admission: Option<Arc<ListenerAdmission>>,
) {
    if let Ok(endpoint) = bind_quic(listen, resolver, streams, None) {
        serve_endpoint(endpoint, listen, proxy, stop, shutdown, limit, request_limit, admission).await;
    }
}

async fn serve_endpoint(
    endpoint: quinn::Endpoint,
    listen: SocketAddr,
    proxy: Arc<HttpProxy<Hub>>,
    mut stop: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
    limit: u32,
    request_limit: u32,
    admission: Option<Arc<ListenerAdmission>>,
) {
    let open = Arc::new(AtomicU32::new(0));
    let requests = Arc::new(AtomicU32::new(0));
    let waiters = Arc::new(AtomicU32::new(0));
    loop {
        if *stop.borrow() || *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { break; }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { break; }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                if let Some(slot) = claim_count(&open, quic_limit(admission.as_deref(), limit)) {
                    if !spawn_quic(incoming, slot, admission.as_ref(), proxy.clone(), shutdown.clone(), requests.clone(), request_limit, listen) {
                        continue;
                    }
                } else if waiters.load(Ordering::Acquire) >= QUIC_WAITERS {
                    if let Some(admission) = &admission { admission.record(ConnectionProtocol::Quic.event()); }
                    incoming.refuse();
                } else {
                    waiters.fetch_add(1, Ordering::AcqRel);
                    let open = open.clone();
                    let waiters = waiters.clone();
                    let admission = admission.clone();
                    let proxy = proxy.clone();
                    let shutdown = shutdown.clone();
                    let requests = requests.clone();
                    tokio::spawn(async move {
                        let slot = wait_quic_slot(&open, admission.as_deref(), limit).await;
                        waiters.fetch_sub(1, Ordering::AcqRel);
                        let Some(slot) = slot else {
                            if let Some(admission) = &admission { admission.record(ConnectionProtocol::Quic.event()); }
                            incoming.refuse();
                            return;
                        };
                        let _ = spawn_quic(incoming, slot, admission.as_ref(), proxy, shutdown, requests, request_limit, listen);
                    });
                }
            }
        }
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    // Pending admissions also own a reference and may still claim a slot.
    while Arc::strong_count(&open) > 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    endpoint.close(0u32.into(), b"closing");
}

fn spawn_quic(
    incoming: quinn::Incoming,
    slot: CountHold,
    admission: Option<&Arc<ListenerAdmission>>,
    proxy: Arc<HttpProxy<Hub>>,
    shutdown: watch::Receiver<bool>,
    requests: Arc<AtomicU32>,
    request_limit: u32,
    listen: SocketAddr,
) -> bool {
    let holds = if let Some(admission) = admission {
        let policy = admission.policy(ConnectionProtocol::Quic, QUIC_CONNECTIONS);
        let Some(slot) = admission.claim_total(&policy) else {
            admission.record(pinghub_observe::ProtectionEvent::ListenerCapacity);
            incoming.refuse();
            return false;
        };
        match admission.claim_client(incoming.remote_address().ip(), &policy) {
            Ok(client) => Some((slot, client)),
            Err(event) => {
                admission.record(event);
                incoming.refuse();
                return false;
            }
        }
    } else {
        None
    };
    let admission = admission.cloned();
    tokio::spawn(async move {
        let _slot = slot;
        let _holds = holds;
        if let Err(error) = accept_connection(incoming, listen, proxy, shutdown, requests, request_limit, admission).await {
            tracing::debug!(%error, "http3 connection closed");
        }
    });
    true
}

fn quic_limit(admission: Option<&ListenerAdmission>, default: u32) -> Option<u32> {
    admission.map_or(Some(default), |item| item.policy(ConnectionProtocol::Quic, default).process_total)
}

async fn wait_quic_slot(open: &Arc<AtomicU32>, admission: Option<&ListenerAdmission>, limit: u32) -> Option<CountHold> {
    let deadline = tokio::time::Instant::now() + QUIC_WAIT;
    loop {
        if let Some(slot) = claim_count(open, quic_limit(admission, limit)) {
            return Some(slot);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

fn bind_quic(listen: SocketAddr, resolver: Arc<CertResolver>, streams: u32, socket: Option<std::net::UdpSocket>) -> Result<quinn::Endpoint, String> {
    let mut crypto = pingora_rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver_handle(resolver));
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    crypto.max_early_data_size = u32::MAX;
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(crypto).map_err(|error| error.to_string())?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic));
    server.transport_config(Arc::new(quic_transport(streams)));
    let bound = match socket {
        Some(socket) => quinn::Endpoint::new(quinn::EndpointConfig::default(), Some(server), socket, Arc::new(quinn::TokioRuntime)),
        None => quinn::Endpoint::server(server, listen),
    };
    bound.map_err(|error| {
        tracing::error!(%error, %listen, "http3 did not bind");
        error.to_string()
    })
}

fn quic_transport(streams: u32) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(std::time::Duration::from_secs(60).try_into().expect("idle timeout")));
    transport.max_concurrent_bidi_streams(streams.into());
    transport.max_concurrent_uni_streams(8u32.into());
    transport.stream_receive_window((512 * 1024u32).into());
    transport.receive_window((2 * 1024 * 1024u32).into());
    transport.send_window(2 * 1024 * 1024);
    transport.datagram_receive_buffer_size(None);
    transport
}

async fn accept_connection(
    incoming: quinn::Incoming,
    local: SocketAddr,
    proxy: Arc<HttpProxy<Hub>>,
    shutdown: watch::Receiver<bool>,
    requests: Arc<AtomicU32>,
    request_limit: u32,
    admission: Option<Arc<ListenerAdmission>>,
) -> Result<(), String> {
    let connection = incoming.await.map_err(|error| error.to_string())?;
    let remote = connection.remote_address();
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(|error| error.to_string())?;
    loop {
        let request = h3.accept().await.map_err(|error| error.to_string())?;
        let Some(resolver) = request else { break };
        let limit = admission.as_ref().map_or(Some(request_limit), |item| item.quic_requests(request_limit));
        let Some(slot) = claim_count(&requests, limit) else {
            if let Some(item) = &admission {
                item.record(pinghub_observe::ProtectionEvent::QuicRequests);
            }
            if let Ok((_request, mut stream)) = resolver.resolve_request().await {
                if let Ok(response) = http::Response::builder().status(503).header("retry-after", "1").body(()) {
                    let _ = stream.send_response(response).await;
                    let _ = stream.finish().await;
                }
            }
            continue;
        };
        let proxy = proxy.clone();
        let shutdown = shutdown.clone();
        let connection = connection.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let Ok((request, stream)) = resolver.resolve_request().await else { return };
            let migrated = connection.remote_address().ip() != remote.ip();
            if let Err(error) = answer_stream(request, stream, remote, local, migrated, proxy, shutdown).await {
                tracing::debug!(%error, "http3 request failed");
            }
        });
    }
    Ok(())
}

async fn answer_stream<T>(
    request: Request<()>,
    mut stream: h3::server::RequestStream<T, Bytes>,
    remote: SocketAddr,
    local: SocketAddr,
    migrated: bool,
    proxy: Arc<HttpProxy<Hub>>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String>
where
    T: h3::quic::BidiStream<Bytes> + Send + 'static,
{
    let (client, server) = tokio::io::duplex(BRIDGE);
    let driver = {
        let shutdown = shutdown.clone();
        let proxy = proxy.clone();
        tokio::spawn(H3_BRIDGE.scope((), async move {
            let mut transport = Transport::from(VirtualSocketStream::new(Box::new(Bridge(server))));
            set_digest(&mut transport, remote, local);
            if migrated {
                // Quinn can expose a candidate path before its address has been validated.
                crate::front::set_source_addresses(&mut transport, pinghub_config::SourceAddresses::default());
            }
            let io: pingora_core::protocols::Stream = Box::new(transport);
            let mut reuse = ServerApp::process_new(&proxy, io, &shutdown).await;
            while let Some(io) = reuse {
                reuse = ServerApp::process_new(&proxy, io, &shutdown).await;
            }
        }))
    };
    let (mut reader, mut writer) = tokio::io::split(client);
    writer.write_all(http1_headers(&request).as_bytes()).await.map_err(|error| error.to_string())?;
    let mut headers = Vec::new();
    let mut response_started = false;
    let mut body_done = false;
    let mut decoder = BodyDecoder::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        tokio::select! {
            incoming = stream.recv_data(), if !body_done => {
                match incoming.map_err(|error| error.to_string())? {
                    Some(mut chunk) => {
                        if chunk.has_remaining() {
                            let piece = chunk.copy_to_bytes(chunk.remaining());
                            write_chunk(&mut writer, &piece).await?;
                        }
                    }
                    None => {
                        writer.write_all(b"0\r\n\r\n").await.map_err(|error| error.to_string())?;
                        body_done = true;
                    }
                }
            }
            read = reader.read(&mut buf) => {
                let n = read.map_err(|error| error.to_string())?;
                if n == 0 {
                    break;
                }
                if !response_started {
                    headers.extend_from_slice(&buf[..n]);
                    let Some(split) = headers.windows(4).position(|window| window == b"\r\n\r\n") else {
                        if headers.len() > 64 * 1024 {
                            return Err("http3 response headers are too large".into());
                        }
                        continue;
                    };
                    let response = open_response(&headers[..split], &mut decoder)?;
                    let body = decoder.push(&headers[split + 4..]);
                    headers.clear();
                    stream.send_response(response).await.map_err(|error| error.to_string())?;
                    response_started = true;
                    send_decoded(&mut stream, body).await?;
                } else {
                    send_decoded(&mut stream, decoder.push(&buf[..n])).await?;
                }
            }
        }
    }
    if !response_started {
        let response = http::Response::builder().status(502).body(()).map_err(|error| error.to_string())?;
        let _ = stream.send_response(response).await;
    }
    stream.finish().await.map_err(|error| error.to_string())?;
    let _ = driver.await;
    Ok(())
}

async fn write_chunk(writer: &mut (impl AsyncWriteExt + Unpin), data: &[u8]) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let mut prefix = [0u8; 18];
    let len = write_hex_prefix(data.len(), &mut prefix);
    writer.write_all(&prefix[..len]).await.map_err(|error| error.to_string())?;
    writer.write_all(data).await.map_err(|error| error.to_string())?;
    writer.write_all(b"\r\n").await.map_err(|error| error.to_string())?;
    Ok(())
}

fn write_hex_prefix(len: usize, buf: &mut [u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = len;
    let mut digits = [0u8; 16];
    let mut count = 0usize;
    if value == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while value > 0 {
            digits[count] = HEX[value & 0xf];
            value >>= 4;
            count += 1;
        }
    }
    for index in 0..count {
        buf[index] = digits[count - 1 - index];
    }
    buf[count] = b'\r';
    buf[count + 1] = b'\n';
    count + 2
}

async fn send_decoded<T>(stream: &mut h3::server::RequestStream<T, Bytes>, data: Vec<u8>) -> Result<(), String>
where
    T: h3::quic::BidiStream<Bytes> + Send + 'static,
{
    if data.is_empty() {
        return Ok(());
    }
    stream.send_data(Bytes::from(data)).await.map_err(|error| error.to_string())
}

fn http1_headers(request: &Request<()>) -> String {
    let method = request.method().as_str();
    let target = request.uri().path_and_query().map(|item| item.as_str()).unwrap_or("/");
    let host = request
        .uri()
        .authority()
        .map(|item| item.as_str())
        .or_else(|| request.headers().get(http::header::HOST).and_then(|value| value.to_str().ok()))
        .unwrap_or("localhost");
    let mut out = format!("{method} {target} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\ntransfer-encoding: chunked\r\n");
    for (name, value) in request.headers() {
        if name == http::header::HOST || name == http::header::CONNECTION || name == http::header::CONTENT_LENGTH || name == http::header::TRANSFER_ENCODING {
            continue;
        }
        if let Ok(value) = value.to_str() {
            out.push_str(name.as_str());
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out
}

fn open_response(head: &[u8], decoder: &mut BodyDecoder) -> Result<http::Response<()>, String> {
    let mut lines = head_lines(head);
    let status = lines.next().map(status_code).unwrap_or(502);
    let mut chunked = false;
    let mut length = None;
    let mut response = http::Response::builder();
    for line in lines {
        let Some((name, value)) = header_field(line) else { continue };
        if name.eq_ignore_ascii_case(b"transfer-encoding") && bytes_are_chunked(value) {
            chunked = true;
            continue;
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            length = ascii_usize(value);
            continue;
        }
        if hop_bytes(name) {
            continue;
        }
        let Ok(name) = http::HeaderName::from_bytes(name) else { continue };
        let Ok(value) = http::HeaderValue::from_bytes(value) else { continue };
        response = response.header(name, value);
    }
    decoder.chunked = chunked;
    if !chunked {
        decoder.remain = length;
    }
    response.status(status).body(()).map_err(|error| error.to_string())
}

fn head_lines(mut head: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if head.is_empty() {
            return None;
        }
        if let Some(pos) = head.windows(2).position(|window| window == b"\r\n") {
            let line = &head[..pos];
            head = &head[pos + 2..];
            Some(line)
        } else {
            let line = head;
            head = &[];
            Some(line)
        }
    })
}

fn status_code(line: &[u8]) -> u16 {
    let mut parts = line.split(|byte| byte.is_ascii_whitespace()).filter(|part| !part.is_empty());
    let _version = parts.next();
    ascii_usize(parts.next().unwrap_or(b"")).and_then(|code| u16::try_from(code).ok()).unwrap_or(502)
}

fn header_field(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|byte| *byte == b':')?;
    Some((trim_bytes(&line[..colon]), trim_bytes(&line[colon + 1..])))
}

fn trim_bytes(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(|byte| byte.is_ascii_whitespace()) {
        value = &value[1..];
    }
    while value.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
        value = &value[..value.len() - 1];
    }
    value
}

fn ascii_usize(value: &[u8]) -> Option<usize> {
    if value.is_empty() {
        return None;
    }
    let mut number = 0usize;
    for byte in value {
        let digit = byte.checked_sub(b'0')?;
        if digit > 9 {
            return None;
        }
        number = number.saturating_mul(10).saturating_add(digit as usize);
    }
    Some(number)
}

fn bytes_are_chunked(value: &[u8]) -> bool {
    value.split(|byte| *byte == b',').any(|part| trim_bytes(part).eq_ignore_ascii_case(b"chunked"))
}

struct BodyDecoder {
    chunked: bool,
    remain: Option<usize>,
    size_line: bool,
    pending: Vec<u8>,
    /// Bytes already consumed. The unread tail starts here, so a finished chunk does not shift the buffer.
    start: usize,
    done: bool,
}

impl BodyDecoder {
    fn new() -> Self {
        Self { chunked: false, remain: None, size_line: true, pending: Vec::new(), start: 0, done: false }
    }

    fn observe(&mut self, headers: &[(String, String)]) {
        let chunked = headers.iter().any(|(name, value)| name.eq_ignore_ascii_case("transfer-encoding") && encoding_is_chunked(value));
        let length = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, value)| value.parse().ok());
        self.chunked = chunked;
        if !chunked {
            self.remain = length;
        }
    }

    fn push(&mut self, data: &[u8]) -> Vec<u8> {
        if self.done {
            return Vec::new();
        }
        if !self.chunked {
            let take = match self.remain {
                Some(left) => data.len().min(left),
                None => data.len(),
            };
            if let Some(left) = self.remain.as_mut() {
                *left -= take;
                if *left == 0 {
                    self.done = true;
                }
            }
            return data[..take].to_vec();
        }
        self.pending.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.size_line {
                let found = {
                    let unread = &self.pending[self.start..];
                    unread.windows(2).position(|window| window == b"\r\n").map(|pos| {
                        let size = if pos > CHUNK_LINE { None } else { Some(chunk_size(&unread[..pos])) };
                        (pos, size)
                    })
                };
                match found {
                    Some((_pos, None)) => {
                        self.reset_pending();
                        self.done = true;
                        break;
                    }
                    Some((pos, Some(size))) => {
                        self.consume(pos + 2);
                        if size == 0 {
                            self.done = true;
                            self.reset_pending();
                            break;
                        }
                        self.remain = Some(size);
                        self.size_line = false;
                    }
                    None if self.pending.len() - self.start > CHUNK_LINE => {
                        self.reset_pending();
                        self.done = true;
                        break;
                    }
                    None => break,
                }
            } else {
                let left = self.remain.unwrap_or(0);
                if left > 0 {
                    let take = {
                        let unread = &self.pending[self.start..];
                        if unread.is_empty() {
                            None
                        } else {
                            let take = left.min(unread.len());
                            out.extend_from_slice(&unread[..take]);
                            Some(take)
                        }
                    };
                    let Some(take) = take else { break };
                    self.consume(take);
                    let rest = left - take;
                    self.remain = Some(rest);
                    if rest > 0 {
                        break;
                    }
                }
                if self.pending.len() - self.start < 2 {
                    break;
                }
                self.consume(2);
                self.remain = None;
                self.size_line = true;
            }
        }
        out
    }

    fn consume(&mut self, count: usize) {
        self.start += count;
        if self.start >= self.pending.len() {
            self.reset_pending();
        } else if self.start >= 1024 {
            self.pending.drain(..self.start);
            self.start = 0;
        }
    }

    fn reset_pending(&mut self) {
        self.pending.clear();
        self.start = 0;
    }
}

fn append_buf(body: &mut Vec<u8>, mut chunk: impl bytes::Buf) {
    while chunk.has_remaining() {
        let part = chunk.chunk();
        let size = part.len();
        body.extend_from_slice(part);
        chunk.advance(size);
    }
}

fn encoding_is_chunked(value: &str) -> bool {
    value.split(',').any(|part| part.trim().eq_ignore_ascii_case("chunked"))
}

fn chunk_size(line: &[u8]) -> usize {
    let hex = trim_bytes(line.split(|byte| *byte == b';').next().unwrap_or(b""));
    let mut size = 0usize;
    if hex.is_empty() {
        return 0;
    }
    for byte in hex {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return 0,
        };
        size = size.saturating_mul(16).saturating_add(digit as usize);
    }
    size
}

fn hop(name: &str) -> bool {
    hop_bytes(name.as_bytes())
}

fn hop_bytes(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"connection")
        || name.eq_ignore_ascii_case(b"keep-alive")
        || name.eq_ignore_ascii_case(b"proxy-connection")
        || name.eq_ignore_ascii_case(b"transfer-encoding")
        || name.eq_ignore_ascii_case(b"upgrade")
        || name.eq_ignore_ascii_case(b"content-length")
}

fn set_digest(stream: &mut Transport, peer: SocketAddr, local: SocketAddr) {
    #[cfg(unix)]
    let digest = pingora_core::protocols::SocketDigest::from_raw_fd(0);
    #[cfg(windows)]
    let digest = pingora_core::protocols::SocketDigest::from_raw_socket(0);
    let _ = digest.peer_addr.set(Some(peer.into()));
    let _ = digest.local_addr.set(Some(local.into()));
    stream.set_socket_digest(digest);
}

#[derive(Debug)]
struct Bridge(tokio::io::DuplexStream);

impl tokio::io::AsyncRead for Bridge {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Bridge {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl VirtualSocket for Bridge {
    fn set_socket_option(&self, _opt: VirtualSockOpt) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use arc_swap::ArcSwap;
    use pinghub_acme::{ca_pem, issue_local, CertStore};
    use pinghub_middleware::ChainEnv;
    use pinghub_observe::{LogHub, Metrics};
    use pingora_proxy::http_proxy;
    use pingora_core::server::configuration::ServerConf;
    use pingora_rustls::{ClientConfig, RootCertStore};
    use rustls_pki_types::pem::PemObject;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::{serve_http_shared, CertResolver, Hub, ListenerShare, PeerTable};

    // A free TCP port may already belong to another UDP service. Stage both
    // sockets before starting the client and hand them to the server intact.
    fn stage_h3(yaml: impl Fn(SocketAddr) -> String) -> (SocketAddr, Arc<ArcSwap<CompiledSnapshot>>, Arc<ListenerShare>) {
        let share = Arc::new(ListenerShare::new());
        let mut last = String::new();
        for _ in 0..32 {
            let addr = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            let config = pinghub_config::load_yaml(&yaml(addr)).unwrap_or_else(|errors| panic!("{errors:?}"));
            let snapshot = pinghub_config::compile(&config, 1);
            match share.stage(&snapshot) {
                Ok(install) => {
                    install();
                    return (addr, Arc::new(ArcSwap::from_pointee(snapshot)), share);
                }
                Err(error) => last = error,
            }
        }
        panic!("Could not stage loopback TCP and UDP listeners: {last}");
    }

    #[test]
    fn an_http3_request_chunk_keeps_its_buffer() {
        let original = Bytes::from(Vec::from(&b"hello-body"[..]));
        let shared = original.clone();
        let mut chunk = original;
        let taken = chunk.copy_to_bytes(chunk.remaining());
        assert_eq!(&taken[..], b"hello-body");
        assert_eq!(taken.as_ptr(), shared.as_ptr());
    }

    #[test]
    fn a_response_head_is_read_from_the_bytes() {
        let mut decoder = BodyDecoder::new();
        let response = open_response(
            b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n",
            &mut decoder,
        )
        .unwrap();
        assert_eq!(response.status(), 201);
        assert_eq!(response.headers().get("content-type").unwrap(), "text/plain");
        assert!(response.headers().get("connection").is_none());
        assert!(response.headers().get("content-length").is_none());
        assert_eq!(decoder.remain, Some(4));
        assert!(!decoder.chunked);
        let mut chunked = BodyDecoder::new();
        let _ = open_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n", &mut chunked).unwrap();
        assert!(chunked.chunked);
        assert!(chunked.remain.is_none());
        assert_eq!(chunk_size(b"1000"), 4096);
        assert_eq!(chunk_size(b" 5;ext=1"), 5);
        assert_eq!(chunk_size(b"0"), 0);
    }

    #[test]
    fn a_chunk_prefix_and_hop_header_do_not_allocate_a_lowercased_copy() {
        let mut buf = [0u8; 18];
        let zero = write_hex_prefix(0, &mut buf);
        assert_eq!(std::str::from_utf8(&buf[..zero]).unwrap(), "0\r\n");
        let byte = write_hex_prefix(255, &mut buf);
        assert_eq!(std::str::from_utf8(&buf[..byte]).unwrap(), "ff\r\n");
        let page = write_hex_prefix(4096, &mut buf);
        assert_eq!(std::str::from_utf8(&buf[..page]).unwrap(), "1000\r\n");
        assert!(hop("Connection"));
        assert!(hop("CONTENT-LENGTH"));
        assert!(!hop("content-type"));
        assert!(encoding_is_chunked("gzip, Chunked"));
        assert!(!encoding_is_chunked("notchunked"));
    }

    #[test]
    fn a_chunked_http3_response_is_not_held_until_the_chunk_ends() {
        let mut decoder = BodyDecoder::new();
        decoder.observe(&[("transfer-encoding".into(), "chunked".into())]);
        assert_eq!(decoder.push(b"100000\r\nhello"), b"hello");
        assert!(decoder.pending.len() <= 2);
        assert_eq!(decoder.start, 0);
        let mut finished = BodyDecoder::new();
        finished.observe(&[("transfer-encoding".into(), "chunked".into())]);
        let mut line = Vec::from(&b"5\r\n"[..]);
        line.extend(std::iter::repeat(b'a').take(5));
        line.extend_from_slice(b"\r\n");
        assert_eq!(finished.push(&line), vec![b'a'; 5]);
        assert!(finished.pending.is_empty());
        assert_eq!(finished.start, 0);
        assert_eq!(decoder.push(b"!"), b"!");
        let mut split = BodyDecoder::new();
        split.observe(&[("Transfer-Encoding".into(), "chunked".into())]);
        assert_eq!(split.push(b"5\r\nhe"), b"he");
        assert_eq!(split.push(b"llo\r\n0\r\n\r\n"), b"llo");
        assert!(split.done);
        let mut huge = BodyDecoder::new();
        huge.observe(&[("transfer-encoding".into(), "chunked".into())]);
        assert!(huge.push(&vec![b'1'; 80]).is_empty());
        assert!(huge.pending.is_empty());
        assert!(huge.done);
    }

    #[tokio::test]
    async fn an_http3_get_reaches_the_backend() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            // HTTP/3 is bridged as a chunked HTTP/1 request. Closing with
            // unread request bytes can reset the response on macOS.
            let mut buf = [0u8; 4096];
            let mut used = 0;
            loop {
                let n = socket.read(&mut buf[used..]).await.unwrap();
                assert_ne!(n, 0, "incomplete HTTP request from the bridge");
                used += n;
                if let Some(pos) = buf[..used].windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                    if !header.contains("transfer-encoding: chunked") || buf[pos+4..used].ends_with(b"0\r\n\r\n") {
                        break;
                    }
                }
            }
            let body = b"h3-ok";
            let head = format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(body).await;
        });
        let dir = std::env::temp_dir().join(format!("pinghub-h3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(issue_local(&store, "localhost").unwrap()).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);
        let storage = dir.display().to_string().replace('\\', "/");
        let yaml = |listen_addr| format!(
            r#"
entryPoints:
  websecure:
    address: "{listen_addr}"
    http:
      tls: {{}}
      concurrencyOverrides:
        - name: local-request
          sourceRange: [127.0.0.1]
          limits: {{ perIp: 2, total: 3 }}
certificatesResolvers:
  local:
    acme:
      ca: internal
      storage: "{storage}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [websecure]
      service: app
      tls:
        certResolver: local
  services:
    app:
      loadBalancer:
        servers:
          - url: http://{upstream_addr}
"#
        );
        let (listen_addr, snapshot, share) = stage_h3(yaml);
        let policy = snapshot.load().entry_points["websecure"]
            .concurrency_overrides.compiled().unwrap().clone();
        let metrics = Arc::new(Metrics::new());
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(pinghub_acme::ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::clone(&metrics),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http_shared(snapshot, proxy, resolver, Arc::new(|_| {}), share, shutdown));

        let mut roots = RootCertStore::empty();
        let pem = ca_pem(&store).unwrap();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let mut crypto = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

        let mut saw = None;
        for _ in 0..40 {
            if let Ok(connecting) = endpoint.connect(listen_addr, "localhost") {
                if let Ok(connection) = connecting.await {
                    if let Ok((mut driver, mut send)) = h3::client::new(h3_quinn::Connection::new(connection)).await {
                        tokio::spawn(async move {
                            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                        });
                        let request = Request::builder().uri("https://localhost/").body(()).unwrap();
                        if let Ok(mut stream) = send.send_request(request).await {
                            let _ = stream.finish().await;
                            if let Ok(response) = stream.recv_response().await {
                                let mut body = Vec::new();
                                loop {
                                    match stream.recv_data().await {
                                        Ok(Some(chunk)) => append_buf(&mut body, chunk),
                                        _ => break,
                                    }
                                }
                                let text = String::from_utf8_lossy(&body).into_owned();
                                if response.status() == 200 && text.contains("h3-ok") {
                                    saw = Some(text);
                                    break;
                                }
                                saw = Some(format!("status {} body {text}", response.status()));
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(saw.as_deref(), Some("h3-ok"));
        assert_eq!(policy.rules[0].runtime.stats().admitted, 1);
        for scope in [None, Some(&["app"][..])] {
            let versions = metrics.protocol_view(scope).http;
            assert_eq!(versions.iter().find(|row| row.label == "3").unwrap().count, 1);
            assert_eq!(versions.iter().find(|row| row.label == "1.1").unwrap().count, 0);
        }
    }

    #[tokio::test]
    async fn an_http3_body_reaches_the_backend_before_it_finishes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let seen = Arc::new(AtomicBool::new(false));
        let flag = seen.clone();
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            loop {
                let Ok(n) = socket.read(&mut tmp).await else { break };
                if n == 0 { break; }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|window| window == b"ping") {
                    flag.store(true, Ordering::Release);
                }
                if buf.windows(5).any(|window| window == b"0\r\n\r\n") {
                    break;
                }
            }
            let body = b"early";
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(body).await;
        });
        let (listen_addr, dir, stop, task, endpoint) = h3_server(upstream_addr).await;
        let mut saw = false;
        for _ in 0..40 {
            if let Ok(connecting) = endpoint.connect(listen_addr, "localhost") {
                if let Ok(connection) = connecting.await {
                    if let Ok((mut driver, mut send)) = h3::client::new(h3_quinn::Connection::new(connection)).await {
                        tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
                        let request = http::Request::builder().method("POST").uri("https://localhost/upload").body(()).unwrap();
                        if let Ok(mut stream) = send.send_request(request).await {
                            let _ = stream.send_data(Bytes::from_static(b"ping")).await;
                            for _ in 0..40 {
                                if seen.load(Ordering::Acquire) {
                                    saw = true;
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            let _ = stream.send_data(Bytes::from(vec![b'x'; 64 * 1024])).await;
                            let _ = stream.finish().await;
                            let _ = stream.recv_response().await;
                        }
                    }
                }
            }
            if saw { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(saw, "the backend did not see the first bytes until the body finished");
    }

    #[tokio::test]
    async fn a_full_http3_cap_refuses_the_next_connection() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen_addr = udp.local_addr().unwrap();
        drop(udp);
        let dir = std::env::temp_dir().join(format!("pinghub-h3-cap-{}", listen_addr.port()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(issue_local(&store, "localhost").unwrap()).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);
        let snapshot = Arc::new(ArcSwap::from_pointee(pinghub_config::compile(&pinghub_config::Config::default(), 1)));
        let hub = Hub::new(
            snapshot,
            Arc::new(PeerTable::new()),
            Arc::new(pinghub_acme::ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(super::serve_quic(listen_addr, proxy, resolver, stop_rx, stop.subscribe(), 1, 8, 32, None));
        let endpoint = client_endpoint(&store);
        let mut first = None;
        for _ in 0..40 {
            if let Ok(connecting) = endpoint.connect(listen_addr, "localhost") {
                if let Ok(connection) = connecting.await {
                    first = Some(connection);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let first = first.expect("first http3 connection");
        let mut refused = false;
        for _ in 0..10 {
            match endpoint.connect(listen_addr, "localhost") {
                Ok(connecting) => {
                    if connecting.await.is_err() {
                        refused = true;
                        break;
                    }
                }
                Err(_) => {
                    refused = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(refused, "a second connection was accepted while the cap was full");
        drop(first);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut reopened = false;
        for _ in 0..20 {
            if let Ok(connecting) = endpoint.connect(listen_addr, "localhost") {
                if connecting.await.is_ok() {
                    reopened = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(reopened, "a connection was not accepted after the first one closed");
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_keeps_an_open_http3_connection_until_it_closes() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen_addr = udp.local_addr().unwrap();
        drop(udp);
        let dir = std::env::temp_dir().join(format!("pinghub-h3-drain-{}", listen_addr.port()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(issue_local(&store, "localhost").unwrap()).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);
        let snapshot = Arc::new(ArcSwap::from_pointee(pinghub_config::compile(&pinghub_config::Config::default(), 1)));
        let hub = Hub::new(
            snapshot,
            Arc::new(PeerTable::new()),
            Arc::new(pinghub_acme::ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, stop_rx) = watch::channel(false);
        let mut task = tokio::spawn(super::serve_quic(listen_addr, proxy, resolver, stop_rx, stop.subscribe(), 8, 8, 32, None));
        let endpoint = client_endpoint(&store);
        let mut first = None;
        for _ in 0..40 {
            if let Ok(connecting) = endpoint.connect(listen_addr, "localhost") {
                if let Ok(connection) = connecting.await {
                    first = Some(connection);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let first = first.expect("http3 connection");
        stop.send(true).unwrap();
        tokio::select! {
            result = &mut task => panic!("http3 exited while a connection was open: {result:?}"),
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
        drop(first);
        tokio::time::timeout(Duration::from_secs(2), task).await.expect("http3 drain").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_full_http3_request_cap_answers_503() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = upstream.accept().await else { return };
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = held_tx.send(());
            std::future::pending::<()>().await
        });
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen_addr = udp.local_addr().unwrap();
        drop(udp);
        let dir = std::env::temp_dir().join(format!("pinghub-h3-req-{}", listen_addr.port()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(issue_local(&store, "localhost").unwrap()).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);
        let storage = dir.display().to_string().replace('\\', "/");
        let yaml = format!(
            r#"
entryPoints:
  websecure:
    address: "{listen_addr}"
    http:
      tls: {{}}
certificatesResolvers:
  local:
    acme:
      ca: internal
      storage: "{storage}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [websecure]
      service: app
      tls:
        certResolver: local
  services:
    app:
      loadBalancer:
        servers:
          - url: http://{upstream_addr}
"#
        );
        let config = pinghub_config::load_yaml(&yaml).unwrap_or_else(|errors| panic!("{errors:?}"));
        let snapshot = Arc::new(ArcSwap::from_pointee(pinghub_config::compile(&config, 1)));
        let hub = Hub::new(
            snapshot,
            Arc::new(PeerTable::new()),
            Arc::new(pinghub_acme::ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(super::serve_quic(listen_addr, proxy, resolver, stop_rx, stop.subscribe(), 8, 1, 32, None));
        let endpoint = client_endpoint(&store);
        let mut status = None;
        for _ in 0..40 {
            if let Ok(connecting) = endpoint.connect(listen_addr, "localhost") {
                if let Ok(connection) = connecting.await {
                    if let Ok((mut driver, mut send)) = h3::client::new(h3_quinn::Connection::new(connection)).await {
                        tokio::spawn(async move {
                            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                        });
                        let first = http::Request::builder().uri("https://localhost/one").body(()).unwrap();
                        if send.send_request(first).await.is_err() {
                            continue;
                        }
                        if tokio::time::timeout(Duration::from_secs(2), held_rx).await.is_err() {
                            break;
                        }
                        let second = http::Request::builder().uri("https://localhost/two").body(()).unwrap();
                        if let Ok(mut stream) = send.send_request(second).await {
                            let _ = stream.finish().await;
                            if let Ok(response) = stream.recv_response().await {
                                status = Some(response.status().as_u16());
                            }
                        }
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(status, Some(503));
    }

    fn client_endpoint(store: &CertStore) -> quinn::Endpoint {
        let mut roots = RootCertStore::empty();
        let pem = ca_pem(store).unwrap();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let mut crypto = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));
        endpoint
    }

    async fn h3_server(upstream_addr: std::net::SocketAddr) -> (std::net::SocketAddr, std::path::PathBuf, watch::Sender<bool>, tokio::task::JoinHandle<()>, quinn::Endpoint) {
        let dir = std::env::temp_dir().join(format!("pinghub-h3-{}-{}", std::process::id(), upstream_addr.port()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(issue_local(&store, "localhost").unwrap()).unwrap();
        let resolver = Arc::new(CertResolver::new());
        resolver.publish(&store);
        let storage = dir.display().to_string().replace('\\', "/");
        let yaml = |listen_addr| format!(
            r#"
entryPoints:
  websecure:
    address: "{listen_addr}"
    http:
      tls: {{}}
certificatesResolvers:
  local:
    acme:
      ca: internal
      storage: "{storage}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [websecure]
      service: app
      tls:
        certResolver: local
  services:
    app:
      loadBalancer:
        servers:
          - url: http://{upstream_addr}
"#
        );
        let (listen_addr, snapshot, share) = stage_h3(yaml);
        let hub = Hub::new(
            snapshot.clone(),
            Arc::new(PeerTable::new()),
            Arc::new(pinghub_acme::ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(serve_http_shared(snapshot, proxy, resolver, Arc::new(|_| {}), share, shutdown));
        let mut roots = RootCertStore::empty();
        let pem = ca_pem(&store).unwrap();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let mut crypto = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));
        (listen_addr, dir, stop, task, endpoint)
    }
}
