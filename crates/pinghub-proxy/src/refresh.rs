//! One background fetch replaces an expired cached response. The client that
//! found the expired entry is answered from the cache and does not wait.

use std::sync::Arc;
use std::time::Duration;

use pinghub_config::CompiledSnapshot;
use pingora_rustls::{install_default_crypto_provider, ClientConfig, RootCertStore, ServerName, TlsConnector};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::front::prepare_socket;
use crate::peers::{PeerTable, Slot};
use crate::upstream_tls;
use crate::{hop_by_hop, resolve_service};

const REFRESH_BUDGET: Duration = Duration::from_secs(5);
const HEADER_LIMIT: usize = 64 * 1024;

pub(crate) struct OriginResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub(crate) async fn fetch(
    snapshot: &CompiledSnapshot,
    peers: &Arc<PeerTable>,
    service_name: &str,
    host: &str,
    path: &str,
    query: &str,
    max_body: usize,
    etag: Option<&str>,
    modified: Option<&str>,
) -> Option<OriginResponse> {
    let service = resolve_service(snapshot, service_name, &[], peers)?;
    let limit = service.health_check.as_ref().map(|health| health.fails).unwrap_or(2);
    let servers: Vec<_> = service.servers.iter().map(|server| peers.slot(server, limit)).collect();
    let slot = peers.select(&service.name, service.strategy, &servers, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), None, &[])?;
    let cap = service.max_connections.max(1);
    if !peers.try_acquire(&slot, cap) {
        return None;
    }
    let _hold = SlotHold { peers: Arc::clone(peers), slot: slot.clone() };
    let address = peers.resolve(&slot.target.host, slot.target.port).await?;
    let target = if query.is_empty() { path.to_string() } else { format!("{path}?{query}") };
    let host_header = if service.pass_host_header {
        host.to_string()
    } else if slot.target.tls {
        slot.target.host.clone()
    } else {
        format!("{}:{}", slot.target.host, slot.target.port)
    };
    let request = refresh_request(&target, &host_header, etag, modified);
    let read = async {
        let tcp = TcpStream::connect(address).await.ok()?;
        prepare_socket(&tcp);
        if slot.target.tls {
            let config = tls_config(&service)?;
            let connector = TlsConnector::from(Arc::new(config));
            let name = ServerName::try_from(sni(&service, &slot)).ok()?.to_owned();
            let tls = connector.connect(name, tcp).await.ok()?;
            exchange(tls, &request, max_body).await
        } else {
            exchange(tcp, &request, max_body).await
        }
    };
    tokio::time::timeout(REFRESH_BUDGET, read).await.ok().flatten()
}

struct SlotHold {
    peers: Arc<PeerTable>,
    slot: Arc<Slot>,
}

impl Drop for SlotHold {
    fn drop(&mut self) {
        self.peers.release(&self.slot);
    }
}

fn sni(service: &pinghub_config::CompiledService, slot: &Slot) -> String {
    service
        .upstream_tls
        .as_ref()
        .map(|item| item.server_name.trim())
        .filter(|name| !name.is_empty())
        .unwrap_or(slot.target.host.as_str())
        .to_string()
}

fn tls_config(service: &pinghub_config::CompiledService) -> Option<ClientConfig> {
    if let Some(identity) = &service.upstream_tls {
        return upstream_tls::client_config(identity).ok();
    }
    install_default_crypto_provider();
    let mut roots = RootCertStore::empty();
    let _ = pingora_rustls::load_platform_certs_incl_env_into_store(&mut roots);
    Some(ClientConfig::builder().with_root_certificates(roots).with_no_client_auth())
}

pub(crate) fn refresh_request(target: &str, host: &str, etag: Option<&str>, modified: Option<&str>) -> String {
    let mut request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\nConnection: close\r\nUser-Agent: pinghub-cache\r\n");
    if let Some(etag) = etag.filter(|value| header_is_safe(value)) {
        request.push_str("If-None-Match: ");
        request.push_str(etag);
        request.push_str("\r\n");
    }
    if let Some(modified) = modified.filter(|value| header_is_safe(value)) {
        request.push_str("If-Modified-Since: ");
        request.push_str(modified);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request
}

fn header_is_safe(value: &str) -> bool {
    !value.bytes().any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
}

async fn exchange<S>(mut stream: S, request: &str, max_body: usize) -> Option<OriginResponse>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if buf.len() > HEADER_LIMIT.saturating_add(max_body) {
            return None;
        }
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
        if let Some(response) = parse_response(&buf, max_body, false) {
            return Some(response);
        }
    }
    parse_response(&buf, max_body, true)
}

fn parse_response(buf: &[u8], max_body: usize, closed: bool) -> Option<OriginResponse> {
    let end = buf.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    if end > HEADER_LIMIT {
        return None;
    }
    let head = std::str::from_utf8(&buf[..end - 4]).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split_whitespace().nth(1)?.parse::<u16>().ok()?;
    let mut headers = Vec::new();
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return None;
            }
            length = Some(value.parse::<usize>().ok()?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
        if !hop_by_hop(name) {
            headers.push((name.to_string(), value.to_string()));
        }
    }
    if chunked && length.is_some() {
        return None;
    }
    let raw = &buf[end..];
    let body = if let Some(length) = length {
        if length > max_body || raw.len() < length {
            return None;
        }
        raw[..length].to_vec()
    } else if chunked {
        decode_chunks(raw, max_body)?
    } else if closed {
        if raw.len() > max_body {
            return None;
        }
        raw.to_vec()
    } else {
        return None;
    };
    Some(OriginResponse { status, headers, body })
}

fn decode_chunks(mut raw: &[u8], max_body: usize) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = raw.windows(2).position(|window| window == b"\r\n")?;
        let line = std::str::from_utf8(&raw[..line_end]).ok()?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        raw = raw.get(line_end + 2..)?;
        if size == 0 {
            return Some(body);
        }
        if size > max_body || body.len().saturating_add(size) > max_body || raw.len() < size + 2 {
            return None;
        }
        body.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_content_length_body_is_taken_without_the_tail() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nv1EXTRA";
        let response = parse_response(raw, 1024, false).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"v1");
        assert!(response.headers.iter().any(|(name, value)| name == "Content-Type" && value == "text/plain"));
    }

    #[test]
    fn a_revalidation_asks_if_the_saved_response_is_current() {
        let request = refresh_request("/app", "localhost", Some("\"abc\""), Some("Tue, 01 Jan 2020 00:00:00 GMT"));
        assert!(request.contains("If-None-Match: \"abc\"\r\n"), "{request}");
        assert!(request.contains("If-Modified-Since: Tue, 01 Jan 2020 00:00:00 GMT\r\n"), "{request}");
        let plain = refresh_request("/app", "localhost", None, None);
        assert!(!plain.contains("If-None-Match"), "{plain}");
        let hostile = refresh_request("/app", "localhost", Some("\"x\"\r\nX-Injected: yes"), None);
        assert!(!hostile.contains("X-Injected"), "{hostile}");
    }

    #[test]
    fn a_not_modified_response_has_no_body() {
        let raw = b"HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\nCache-Control: max-age=30\r\n\r\n";
        let response = parse_response(raw, 1024, true).unwrap();
        assert_eq!(response.status, 304);
        assert!(response.body.is_empty());
    }

    #[test]
    fn a_chunked_body_is_joined() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nv1\r\n0\r\n\r\n";
        let response = parse_response(raw, 1024, true).unwrap();
        assert_eq!(response.body, b"v1");
        assert!(response.headers.iter().all(|(name, _)| !name.eq_ignore_ascii_case("transfer-encoding")));
    }
}
