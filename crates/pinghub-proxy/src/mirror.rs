//! Copy a request to a second address. An idle connection is reused when the
//! previous response was read completely. A request that already has a body is
//! not copied, so the bytes the primary upstream must read stay on that connection.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const IDLE_PER_TARGET: usize = 4;
const IDLE_TARGETS: usize = 32;
const IDLE_FOR: Duration = Duration::from_secs(15);

struct IdleMirror {
    stream: TcpStream,
    seen: Instant,
}

static MIRROR_IDLE: Mutex<Option<HashMap<String, Vec<IdleMirror>>>> = Mutex::new(None);

fn take_idle(key: &str) -> Option<TcpStream> {
    let mut guard = MIRROR_IDLE.lock().unwrap_or_else(|poison| poison.into_inner());
    let slots = guard.as_mut()?.get_mut(key)?;
    let now = Instant::now();
    while let Some(idle) = slots.pop() {
        if now.duration_since(idle.seen) <= IDLE_FOR {
            return Some(idle.stream);
        }
    }
    None
}

fn store_idle(key: String, stream: TcpStream) {
    let mut guard = MIRROR_IDLE.lock().unwrap_or_else(|poison| poison.into_inner());
    let pool = guard.get_or_insert_with(HashMap::new);
    if !pool.contains_key(&key) && pool.len() >= IDLE_TARGETS {
        return;
    }
    let slots = pool.entry(key).or_default();
    if slots.len() >= IDLE_PER_TARGET {
        return;
    }
    slots.push(IdleMirror { stream, seen: Instant::now() });
}

const MIRROR_CAP: usize = 64;
static MIRRORS: AtomicUsize = AtomicUsize::new(0);

pub struct MirrorPermit<'a> {
    count: &'a AtomicUsize,
}

impl Drop for MirrorPermit<'_> {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn admit() -> Option<MirrorPermit<'static>> {
    admit_into(&MIRRORS, MIRROR_CAP)
}

fn admit_into(count: &AtomicUsize, cap: usize) -> Option<MirrorPermit<'_>> {
    let mut current = count.load(Ordering::Relaxed);
    loop {
        if current >= cap {
            return None;
        }
        match count.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return Some(MirrorPermit { count }),
            Err(seen) => current = seen,
        }
    }
}

const HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "content-length",
    "host",
];

pub async fn send(address: &str, method: &str, path: &str, headers: &[(String, String)], include_body: bool) {
    if !should_send(headers, method, include_body) {
        return;
    }
    let address = address.to_string();
    let method = method.to_string();
    let path = path.to_string();
    let headers = headers.to_vec();
    let _ = tokio::task::spawn_blocking(move || send_blocking(&address, &method, &path, &headers)).await;
}

pub fn should_send(headers: &[(String, String)], method: &str, include_body: bool) -> bool {
    if !include_body {
        return true;
    }
    !request_has_body(headers, method)
}

fn request_has_body(headers: &[(String, String)], method: &str) -> bool {
    if headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding")) {
        return true;
    }
    if let Some((_, value)) = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("content-length")) {
        return value.parse::<u64>().ok().unwrap_or(1) > 0;
    }
    !matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
}

fn send_blocking(address: &str, method: &str, path: &str, headers: &[(String, String)]) {
    let Some(rest) = address.strip_prefix("http://") else {
        return;
    };
    let (authority, mirror_path) = rest.split_once('/').map(|(host, path)| (host, format!("/{path}"))).unwrap_or((rest, "/".into()));
    let (target, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        let Ok(port) = port.parse::<u16>() else { return };
        (host.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    let Ok(addr) = format!("{target}:{port}").parse() else { return };
    let key = format!("{target}:{port}");
    let mut idle = take_idle(&key);
    for attempt in 0..2 {
        let from_pool = idle.is_some();
        let mut stream = match idle.take() {
            Some(stream) => stream,
            None => match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                Ok(stream) => stream,
                Err(_) => return,
            },
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        match write_mirror(&mut stream, method, &mirror_path, authority, path, headers) {
            MirrorIo::Keep => {
                store_idle(key, stream);
                return;
            }
            MirrorIo::Done => return,
            MirrorIo::Failed if from_pool && attempt == 0 => continue,
            MirrorIo::Failed => return,
        }
    }
}

enum MirrorIo {
    Keep,
    Done,
    Failed,
}

fn write_mirror(stream: &mut TcpStream, method: &str, mirror_path: &str, authority: &str, path: &str, headers: &[(String, String)]) -> MirrorIo {
    let mut message = format!("{method} {mirror_path} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\nContent-Length: 0\r\nX-Pinghub-Mirror: 1\r\n");
    for (name, value) in headers {
        if HOP.iter().any(|hop| name.eq_ignore_ascii_case(hop)) {
            continue;
        }
        if value.chars().any(|ch| ch == '\r' || ch == '\n') || name.chars().any(|ch| ch == '\r' || ch == '\n' || ch == ':') {
            continue;
        }
        message.push_str(name);
        message.push_str(": ");
        message.push_str(value);
        message.push_str("\r\n");
    }
    if !path.is_empty() {
        message.push_str("X-Forwarded-Uri: ");
        message.push_str(&path.replace(['\r', '\n'], ""));
        message.push_str("\r\n");
    }
    message.push_str("\r\n");
    if stream.write_all(message.as_bytes()).is_err() {
        return MirrorIo::Failed;
    }
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let end = loop {
        if buffer.len() >= 64 * 1024 {
            return MirrorIo::Done;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return MirrorIo::Failed,
            Ok(count) => {
                buffer.extend_from_slice(&chunk[..count]);
                if let Some(end) = buffer.windows(4).position(|item| item == b"\r\n\r\n") {
                    break end + 4;
                }
            }
            Err(_) => return MirrorIo::Done,
        }
    };
    if reusable_mirror(&buffer[..end], &buffer[end..]) {
        MirrorIo::Keep
    } else {
        MirrorIo::Done
    }
}

fn reusable_mirror(head: &[u8], leftover: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(head) else { return false };
    if text.to_ascii_lowercase().contains("connection: close") {
        return false;
    }
    let Some(line) = text.lines().find(|line| line.to_ascii_lowercase().starts_with("content-length:")) else {
        return false;
    };
    let Some(value) = line.split(':').nth(1) else { return false };
    let Ok(len) = value.trim().parse::<usize>() else { return false };
    len <= 1024 && leftover.len() >= len
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn a_bodied_request_is_not_mirrored_when_the_body_was_requested() {
        assert!(should_send(&[], "GET", true));
        assert!(!should_send(&[("content-length".into(), "12".into())], "POST", true));
        assert!(should_send(&[("content-length".into(), "12".into())], "POST", false));
    }

    #[test]
    fn mirror_uses_a_fresh_connection_and_an_empty_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            listener.set_nonblocking(false).ok();
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|item| item == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&buf).to_string()
        });
        let address = format!("http://127.0.0.1:{port}/shadow");
        let headers = vec![
            ("x-request-id".into(), "abc".into()),
            ("content-length".into(), "99".into()),
            ("cookie".into(), "nope=1".into()),
        ];
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(send(&address, "POST", "/pay", &headers, false));
        let seen = handle.join().unwrap();
        assert!(seen.contains("POST /shadow HTTP/1.1"), "{seen}");
        assert!(seen.contains("Content-Length: 0"), "{seen}");
        assert!(seen.contains("x-request-id: abc"), "{seen}");
        assert!(!seen.to_ascii_lowercase().contains("content-length: 99"), "{seen}");
    }

    #[test]
    fn two_mirrors_share_one_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            count.fetch_add(1, Ordering::SeqCst);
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
                let _ = socket.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let address = format!("http://127.0.0.1:{port}/shadow");
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            send(&address, "GET", "/one", &[], false).await;
            send(&address, "GET", "/two", &[], false).await;
        });
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_full_mirror_budget_drops_the_extra_copy() {
        let count = AtomicUsize::new(0);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(admit_into(&count, 4).expect("slot"));
        }
        assert!(admit_into(&count, 4).is_none());
        assert_eq!(count.load(Ordering::Relaxed), 4);
        held.pop();
        assert!(admit_into(&count, 4).is_some());
    }
}
