//! Forward-auth checks reuse an idle connection when the previous response was
//! read completely. A broken or closed socket is dropped and the check connects
//! once more.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const IDLE_PER_TARGET: usize = 4;
const IDLE_TARGETS: usize = 64;
const IDLE_FOR: Duration = Duration::from_secs(15);

struct Idle {
    stream: TcpStream,
    seen: Instant,
}

static IDLE: Mutex<Option<HashMap<String, Vec<Idle>>>> = Mutex::new(None);

fn idle_pool() -> std::sync::MutexGuard<'static, Option<HashMap<String, Vec<Idle>>>> {
    IDLE.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn take_idle(key: &str) -> Option<TcpStream> {
    let mut pool = idle_pool();
    let slots = pool.as_mut()?.get_mut(key)?;
    let now = Instant::now();
    while let Some(idle) = slots.pop() {
        if now.duration_since(idle.seen) <= IDLE_FOR {
            return Some(idle.stream);
        }
    }
    None
}

fn store_idle(key: String, stream: TcpStream) {
    let mut guard = idle_pool();
    let pool = guard.get_or_insert_with(HashMap::new);
    if !pool.contains_key(&key) && pool.len() >= IDLE_TARGETS {
        return;
    }
    let slots = pool.entry(key).or_default();
    if slots.len() >= IDLE_PER_TARGET {
        return;
    }
    slots.push(Idle { stream, seen: Instant::now() });
}

use pinghub_middleware::RequestMut;

const IDENTITY: &[&str] = &[
    "remote-user",
    "remote-groups",
    "remote-name",
    "remote-email",
    "x-forwarded-user",
    "x-forwarded-groups",
    "x-remote-user",
    "x-auth-request-user",
    "x-auth-request-email",
    "x-auth-request-groups",
];

pub fn strip_identity(
    downstream: &mut pingora::http::RequestHeader,
    headers: &mut Vec<(String, String)>,
    extra: &[String],
) {
    // Both the normal proxy and the append-only HTTP/1 path start from
    // the wire headers. An auth approval can omit any or all identity fields.
    for name in IDENTITY.iter().copied().chain(extra.iter().map(String::as_str)) {
        downstream.remove_header(name);
    }
    headers.retain(|(name, _)| !identity(name, extra));
}

fn identity(name: &str, extra: &[String]) -> bool {
    IDENTITY.iter().any(|item| name.eq_ignore_ascii_case(item))
        || extra.iter().any(|item| name.eq_ignore_ascii_case(item))
}

pub async fn check(address: &str, request: &RequestMut, copy: &[String]) -> Result<Vec<(String, String)>, u16> {
    let address = address.to_string();
    let method = request.method.clone();
    let path = if request.query.is_empty() { request.path.clone() } else { format!("{}?{}", request.path, request.query) };
    let host = request.host.clone();
    let scheme = request.scheme.clone();
    let headers = request.headers.clone();
    let copy = copy.to_vec();
    crate::blocking(move || check_blocking(&address, &method, &path, &host, &scheme, &headers, &copy))
        .await
        .unwrap_or(Err(502))
}

fn check_blocking(
    address: &str,
    method: &str,
    path: &str,
    host: &str,
    scheme: &str,
    headers: &[(String, String)],
    copy: &[String],
) -> Result<Vec<(String, String)>, u16> {
    let rest = address.strip_prefix("http://").ok_or(500u16)?;
    let (authority, auth_path) = rest.split_once('/').map(|(host, path)| (host, format!("/{path}"))).unwrap_or((rest, "/".into()));
    let (target, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_string(), port.parse::<u16>().map_err(|_| 500u16)?)
    } else {
        (authority.to_string(), 80)
    };
    let key = format!("{target}:{port}");
    let mut idle = take_idle(&key);
    for attempt in 0..2 {
        let from_pool = idle.is_some();
        let mut stream = match idle.take() {
            Some(stream) => stream,
            None => connect_auth(&target, port)?,
        };
        match exchange(&mut stream, authority, &auth_path, method, path, host, scheme, headers, copy) {
            Exchange::Ready { copied, keep } => {
                if keep {
                    store_idle(key, stream);
                }
                return Ok(copied);
            }
            Exchange::Denied { status, keep } => {
                if keep {
                    store_idle(key, stream);
                }
                return Err(status);
            }
            Exchange::Transport if from_pool && attempt == 0 => continue,
            Exchange::Transport => return Err(502),
        }
    }
    Err(502)
}

fn connect_auth(target: &str, port: u16) -> Result<TcpStream, u16> {
    let stream = TcpStream::connect_timeout(&format!("{target}:{port}").parse().map_err(|_| 502u16)?, Duration::from_secs(2)).map_err(|_| 502u16)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(2))).map_err(|_| 502u16)?;
    stream.set_write_timeout(Some(Duration::from_secs(2))).map_err(|_| 502u16)?;
    Ok(stream)
}

enum Exchange {
    Ready { copied: Vec<(String, String)>, keep: bool },
    Denied { status: u16, keep: bool },
    Transport,
}

fn exchange(
    stream: &mut TcpStream,
    authority: &str,
    auth_path: &str,
    method: &str,
    path: &str,
    host: &str,
    scheme: &str,
    headers: &[(String, String)],
    copy: &[String],
) -> Exchange {
    let mut message = format!(
        "GET {auth_path} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\nX-Forwarded-Method: {method}\r\nX-Forwarded-Proto: {scheme}\r\nX-Forwarded-Host: {host}\r\nX-Forwarded-Uri: {path}\r\n"
    );
    for (name, value) in headers {
        if hop(name) || identity(name, copy) || name.eq_ignore_ascii_case("host") {
            continue;
        }
        if value.chars().any(|ch| ch == '\r' || ch == '\n') {
            continue;
        }
        message.push_str(name);
        message.push_str(": ");
        message.push_str(value);
        message.push_str("\r\n");
    }
    message.push_str("\r\n");
    if stream.write_all(message.as_bytes()).is_err() {
        return Exchange::Transport;
    }
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let end = loop {
        if buffer.len() >= 64 * 1024 {
            return Exchange::Transport;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Exchange::Transport,
            Ok(count) => {
                buffer.extend_from_slice(&chunk[..count]);
                if let Some(end) = header_end(&buffer) {
                    break end;
                }
            }
            Err(_) => return Exchange::Transport,
        }
    };
    let Some((status, response_headers)) = parse_response(&buffer[..end]) else {
        return Exchange::Transport;
    };
    let keep = drain_body(stream, &response_headers, &buffer[end..]);
    if !(200..300).contains(&status) {
        let status = if status == 401 || status == 403 { status } else { 401 };
        return Exchange::Denied { status, keep };
    }
    let wanted = if copy.is_empty() {
        IDENTITY.iter().map(|item| (*item).to_string()).collect::<Vec<_>>()
    } else {
        copy.to_vec()
    };
    let copied = response_headers.into_iter().filter(|(name, _)| wanted.iter().any(|item| name.eq_ignore_ascii_case(item))).collect();
    Exchange::Ready { copied, keep }
}

fn header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|item| item == b"\r\n\r\n").map(|index| index + 4)
}

fn drain_body(stream: &mut TcpStream, headers: &[(String, String)], leftover: &[u8]) -> bool {
    if headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("connection") && value.split(',').any(|part| part.trim().eq_ignore_ascii_case("close"))
    }) {
        return false;
    }
    if headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding")) {
        return false;
    }
    let Some((_, value)) = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("content-length")) else {
        return false;
    };
    let Ok(len) = value.parse::<usize>() else { return false };
    if len > 4096 || leftover.len() > len {
        return false;
    }
    let mut have = leftover.len();
    let mut chunk = [0u8; 1024];
    while have < len {
        match stream.read(&mut chunk) {
            Ok(0) => return false,
            Ok(count) => {
                have += count;
                if have > len {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

fn parse_response(bytes: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    let text = String::from_utf8_lossy(bytes);
    let (head, _) = text.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':')?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Some((status, headers))
}

fn hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "te" | "content-length"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_successful_auth_response_copies_only_identity_headers() {
        let raw = b"HTTP/1.1 200 OK\r\nRemote-User: ada\r\nX-Ignored: no\r\n\r\n";
        let (status, headers) = parse_response(raw).unwrap();
        assert_eq!(status, 200);
        assert_eq!(headers[0].1, "ada");
        let mut inbound = vec![("remote-user".into(), "forged".into()), ("accept".into(), "text/html".into())];
        let mut wire = pingora::http::RequestHeader::build("GET", b"/", None).unwrap();
        wire.append_header("Remote-User", "untrusted").unwrap();
        wire.append_header("remote-user", "duplicate").unwrap();
        wire.append_header("X-Team", "untrusted").unwrap();
        wire.append_header("Accept", "text/html").unwrap();
        inbound.push(("x-team".into(), "untrusted".into()));
        strip_identity(&mut wire, &mut inbound, &["X-Team".into()]);
        assert_eq!(wire.headers.len(), 1);
        assert_eq!(wire.headers["accept"], "text/html");
        assert_eq!(inbound, vec![("accept".into(), "text/html".into())]);
    }

    #[test]
    fn the_auth_server_is_a_fresh_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf);
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nRemote-User: ada\r\nContent-Length: 0\r\n\r\n");
        });
        let result = check_blocking(
            &format!("http://127.0.0.1:{port}/verify"),
            "GET",
            "/",
            "shop.test",
            "https",
            &[("remote-user".into(), "forged".into())],
            &[],
        ).unwrap();
        assert_eq!(result, vec![("Remote-User".into(), "ada".into())]);
    }

    #[test]
    fn two_auth_checks_share_one_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = accepted.clone();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            for _ in 0..2 {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let read = socket.read(&mut tmp).unwrap_or(0);
                    if read == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..read]);
                    if buf.windows(4).any(|item| item == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nRemote-User: ada\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let address = format!("http://127.0.0.1:{port}/verify");
        let first = check_blocking(&address, "GET", "/", "shop.test", "https", &[], &[]).unwrap();
        let second = check_blocking(&address, "GET", "/next", "shop.test", "https", &[], &[]).unwrap();
        assert_eq!(first, vec![("Remote-User".into(), "ada".into())]);
        assert_eq!(second, vec![("Remote-User".into(), "ada".into())]);
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
