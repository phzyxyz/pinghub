//! Each connection lane through a real pinghubd process.
//! Ordinary HTTP uses the short timeout. SSE, WebSocket, and gRPC stay up
//! through a longer silence. A database-shaped TCP listener is reached by
//! the TLS byte tunnel, and Insights shows the open rows.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pinghub_acme::ca_pem;
use pinghub_acme::CertStore;
use pingora_rustls::{ClientConfig, RootCertStore, ServerName, TlsConnector, WebPkiServerVerifier};
use rustls_pki_types::pem::PemObject;

struct Stop(Option<Child>);

impl Drop for Stop {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn each_lane_stays_open_and_a_database_uses_the_tls_tunnel() {
    let dir = std::env::temp_dir().join(format!("pinghub-lanes-{}", pinghub_private::random_hex::<16>().unwrap()));
    std::fs::create_dir(&dir).unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let grpc_origin = TcpListener::bind("127.0.0.1:0").unwrap();
    grpc_origin.set_nonblocking(true).unwrap();
    let origin_port = grpc_origin.local_addr().unwrap().port();
    let upstream_port = upstream.local_addr().unwrap().port();
    let echo_port = echo.local_addr().unwrap().port();
    let http_port = free_port();
    let db_port = free_port();
    let grpc_port = free_port();
    let admin_port = free_port();
    let host_port = free_port();
    thread::spawn(move || serve_upstream(upstream));
    thread::spawn(move || serve_echo(echo));
    thread::spawn(move || serve_grpc(grpc_origin));

    let storage = dir.join("certs");
    let storage_yaml = storage.display().to_string().replace('\\', "/");
    let yaml = format!(
        r#"
entryPoints:
  web:
    address: "127.0.0.1:{http_port}"
  grpc:
    address: "127.0.0.1:{grpc_port}"
    http:
      tls: {{}}
  db:
    address: "127.0.0.1:{db_port}"
    http:
      tls: {{}}
    tcp:
      target: "127.0.0.1:{echo_port}"
certificatesResolvers:
  local:
    acme:
      ca: internal
      storage: "{storage_yaml}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      service: app
      tls:
        certResolver: local
    rpc:
      rule: Host(`localhost`) && PathPrefix(`/lab.Echo/`)
      entryPoints: [grpc]
      service: rpc
      tls:
        certResolver: local
  services:
    rpc:
      loadBalancer:
        retries: 0
        responseTimeout: 1s
        streamTimeout: 30s
        servers:
          - url: http://127.0.0.1:{origin_port}
    app:
      loadBalancer:
        retries: 0
        responseTimeout: 1s
        streamTimeout: 30s
        dialTimeout: 3s
        servers:
          - url: http://127.0.0.1:{upstream_port}
admin:
  address: "127.0.0.1:{admin_port}"
"#
    );
    let config_path = dir.join("config.yaml");
    std::fs::write(&config_path, yaml).unwrap();
    let log_path = dir.join("pinghubd.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let bin = env!("CARGO_BIN_EXE_pinghubd");
    let password = pinghub_private::random_hex::<32>().unwrap();
    let child = Command::new(bin)
        .arg("--config")
        .arg(&config_path)
        .current_dir(&dir)
        .env("PINGHUB_ADMIN_PASSWORD", &password)
        .env("PINGHUB_HOST_ADDRESS", format!("127.0.0.1:{host_port}"))
        .env("RUST_LOG", "warn")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn pinghubd");
    let mut stop = Stop(Some(child));
    let log_path2 = log_path.clone();
    let fail = |message: String| -> ! {
        let log = std::fs::read_to_string(&log_path2).unwrap_or_default();
        let tail = log.chars().rev().take(2000).collect::<String>().chars().rev().collect::<String>();
        panic!("{message}\n--- pinghubd log ---\n{tail}");
    };

    if !wait_port(admin_port, Duration::from_secs(20)) {
        fail(format!("admin 127.0.0.1:{admin_port} did not open"));
    }
    // The management socket is reserved before the data plane starts.
    if !wait_port(http_port, Duration::from_secs(20)) {
        fail(format!("HTTP 127.0.0.1:{http_port} did not open"));
    }
    let (home, _) = exchange(&format!("127.0.0.1:{http_port}"), "GET / HTTP/1.1\r\nHost: localhost\r\nconnection: close\r\n\r\n", "ok", Duration::from_secs(3));
    if !home.contains("200") || !home.contains("ok") {
        fail(format!("plain http failed: {home:?}"));
    }
    let (http10, _) = exchange(&format!("127.0.0.1:{http_port}"), "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n", "ok", Duration::from_secs(3));
    assert!(http10.contains("200") && http10.contains("ok"), "{http10}");

    let arrived = Arc::new((Mutex::new(Vec::new()), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let mut joins = Vec::new();
    for (name, request, marker) in [
        (
            "sse",
            "GET /sse HTTP/1.1\r\nHost: localhost\r\naccept: text/event-stream\r\n\r\n".to_string(),
            "data: hi",
        ),
        (
            "websocket",
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n".to_string(),
            "ws-byte",
        ),
    ] {
        let address = format!("127.0.0.1:{http_port}");
        let arrived = arrived.clone();
        let release = release.clone();
        joins.push(thread::spawn(move || {
            let started = Instant::now();
            let (body, socket) = exchange(&address, &request, marker, Duration::from_secs(6));
            let elapsed = started.elapsed();
            let ok = body.contains(marker) && elapsed >= Duration::from_millis(1500);
            {
                let (lock, cv) = &*arrived;
                lock.lock().unwrap().push((name, ok, elapsed.as_millis(), body));
                cv.notify_all();
            }
            let (lock, cv) = &*release;
            let mut go = lock.lock().unwrap();
            while !*go {
                go = cv.wait(go).unwrap();
            }
            drop(socket);
        }));
    }
    let grpc_arrived = arrived.clone();
    let grpc_storage = storage.clone();
    joins.push(thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async move {
            let started = Instant::now();
            let result = tokio::time::timeout(Duration::from_secs(14), call_grpc(grpc_port, &grpc_storage, grpc_arrived)).await;
            assert!(result.is_ok_and(|status| status), "gRPC message, silence, or trailers failed after {:?}", started.elapsed());
        });
    }));
    let insights = {
        let (lock, cv) = &*arrived;
        let mut rows = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while rows.len() < 3 && Instant::now() < deadline {
            let wait = deadline.saturating_duration_since(Instant::now());
            let (next, timeout) = cv.wait_timeout(rows, wait).unwrap();
            rows = next;
            if timeout.timed_out() {
                break;
            }
        }
        insights(admin_port, &password)
    };
    {
        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    for join in joins {
        join.join().unwrap();
    }
    let rows = arrived.0.lock().unwrap().clone();
    for (name, ok, elapsed, body) in &rows {
        if !ok {
            fail(format!("{name} did not survive the 2s upstream silence ({elapsed} ms): {body:?}"));
        }
    }
    for lane in ["sse", "websocket", "grpc"] {
        if !lane_is_open(&insights, lane) {
            fail(format!("insights missed an open {lane} connection with age and bytes: {insights}"));
        }
    }
    let payload = self::insights(admin_port, &password);
    let data: serde_json::Value = serde_json::from_str(payload.split_once("\r\n\r\n").unwrap().1).unwrap();
    for (label, minimum) in [("1.0", 1), ("1.1", 1), ("2", 4)] {
        assert!(protocol_count(&data["protocols"]["http"], label) >= minimum, "{payload}");
    }
    for label in ["OK", "UNAVAILABLE", "PERMISSION_DENIED", "missing"] {
        assert_eq!(protocol_count(&data["protocols"]["grpc"], label), 1, "{payload}");
    }

    let (slow, _) = exchange(
        &format!("127.0.0.1:{http_port}"),
        "GET /slow HTTP/1.1\r\nHost: localhost\r\nconnection: close\r\n\r\n",
        "slow-ok",
        Duration::from_secs(4),
    );
    if slow.contains("200") && slow.contains("slow-ok") {
        fail(format!("plain http waited out a 2s silence with a 1s timeout: {slow:?}"));
    }

    let copied = tunnel_copy(db_port, &storage);
    if copied.as_deref() != Some("ping") {
        fail(format!("database tunnel returned {copied:?}"));
    }
    let _ = stop.0.as_mut().unwrap().kill();
    let _ = std::fs::remove_dir_all(&dir);
}

fn lane_is_open(insights: &str, lane: &str) -> bool {
    let needle = format!("\"lane\":\"{lane}\"");
    let Some(start) = insights.find(&needle) else { return false };
    let Some(object_start) = insights[..start].rfind('{') else { return false };
    let Some(relative_end) = insights[start..].find('}') else { return false };
    let window = &insights[object_start..start + relative_end];
    let age = json_number(window, "ageMs");
    let bytes_in = json_number(window, "bytesIn").unwrap_or(0);
    let bytes_out = json_number(window, "bytesOut").unwrap_or(0);
    age.is_some_and(|age| age > 0) && bytes_in + bytes_out > 0
}

fn protocol_count(rows: &serde_json::Value, label: &str) -> u64 {
    rows.as_array().unwrap().iter()
        .find(|row| row["label"] == label)
        .and_then(|row| row["count"].as_u64())
        .unwrap_or(0)
}

fn json_number(window: &str, key: &str) -> Option<u64> {
    let marker = format!("\"{key}\":");
    let rest = window.split(&marker).nth(1)?;
    let digits: String = rest.trim_start().chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_port(port: u16, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(200)).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

fn exchange(address: &str, request: &str, marker: &str, limit: Duration) -> (String, Option<TcpStream>) {
    let mut socket = match TcpStream::connect_timeout(&address.parse().unwrap(), Duration::from_secs(2)) {
        Ok(socket) => socket,
        Err(error) => return (format!("connect {error}"), None),
    };
    socket.set_read_timeout(Some(limit)).ok();
    socket.set_write_timeout(Some(Duration::from_secs(2))).ok();
    if socket.write_all(request.as_bytes()).is_err() {
        return ("write failed".into(), None);
    }
    let mut got = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        match socket.read(&mut buf) {
            Ok(0) => return (String::from_utf8_lossy(&got).into_owned(), None),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
        if !marker.is_empty() && String::from_utf8_lossy(&got).contains(marker) {
            break;
        }
    }
    (String::from_utf8_lossy(&got).into_owned(), Some(socket))
}

fn insights(admin_port: u16, password: &str) -> String {
    let body = serde_json::json!({"user": "admin", "password": password}).to_string();
    let login_request = format!(
        "POST /api/login HTTP/1.1\r\nHost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let (login, _) = exchange(&format!("127.0.0.1:{admin_port}"), &login_request, "pinghub_session=", Duration::from_secs(3));
    let cookie = login
        .split("pinghub_session=")
        .nth(1)
        .and_then(|rest| rest.split([';', '\r', '\n']).next())
        .unwrap_or("")
        .to_string();
    let (body, _) = exchange(
        &format!("127.0.0.1:{admin_port}"),
        &format!("GET /api/insights HTTP/1.1\r\nHost: localhost\r\ncookie: pinghub_session={cookie}\r\nconnection: close\r\n\r\n"),
        "",
        Duration::from_secs(3),
    );
    body
}

fn serve_upstream(listener: TcpListener) {
    for stream in listener.incoming() {
        let Ok(socket) = stream else { continue };
        thread::spawn(move || handle_upstream(socket));
    }
}

fn handle_upstream(mut socket: TcpStream) {
    let Ok(text) = read_http(&mut socket) else { return };
    let lower = text.to_ascii_lowercase();
    let response: &[u8] = if lower.contains("get /slow ") {
        thread::sleep(Duration::from_millis(2000));
        b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\nconnection: close\r\n\r\nslow-ok"
    } else if lower.contains("text/event-stream") {
        thread::sleep(Duration::from_millis(2000));
        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\n\r\ndata: hi\n\n"
    } else if lower.contains("upgrade: websocket") {
        thread::sleep(Duration::from_millis(2000));
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nws-byte"
    } else {
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
    };
    let _ = socket.write_all(response);
    thread::sleep(Duration::from_secs(5));
}

fn read_http(socket: &mut TcpStream) -> std::io::Result<String> {
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut got = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = socket.read(&mut buf)?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if let Some(end) = got.windows(4).position(|window| window == b"\r\n\r\n") {
            let header = String::from_utf8_lossy(&got[..=end + 3]).to_ascii_lowercase();
            let length = header
                .split("content-length:")
                .nth(1)
                .and_then(|rest| rest.split(['\r', '\n']).next())
                .and_then(|text| text.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let have = got.len().saturating_sub(end + 4);
            while got.len() < end + 4 + length {
                let n = socket.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                let _ = have;
            }
            break;
        }
    }
    Ok(String::from_utf8_lossy(&got).into_owned())
}

fn serve_echo(listener: TcpListener) {
    for stream in listener.incoming() {
        let Ok(mut socket) = stream else { continue };
        thread::spawn(move || {
            let mut buf = [0u8; 4];
            if socket.read_exact(&mut buf).is_ok() {
                let _ = socket.write_all(&buf);
            }
        });
    }
}

const FRAME: &[u8] = b"\x00\x00\x00\x00\x06\x0a\x04ping";

fn serve_grpc(listener: TcpListener) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut connection) = h2::server::handshake(socket).await else { return; };
                while let Some(Ok((request, mut responder))) = connection.accept().await {
                    tokio::spawn(async move {
                        let authority = request.uri().authority().map(|authority| authority.host());
                        let host = request.headers().get("host").and_then(|value| value.to_str().ok());
                        assert!(authority == Some("localhost") || host.is_some_and(|host| host.starts_with("localhost")));
                        let path = request.uri().path().to_owned();
                        let mut body = request.into_body();
                        let mut received = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await { received.extend_from_slice(&chunk); }
                        assert_eq!(received, FRAME);
                        let response = http::Response::builder().status(200).header("content-type", "application/grpc");
                        if path == "/lab.Echo/Denied" {
                            let response = response.header("grpc-status", "7").body(()).unwrap();
                            responder.send_response(response, true).unwrap();
                            return;
                        }
                        if path == "/lab.Echo/Missing" {
                            responder.send_response(response.body(()).unwrap(), true).unwrap();
                            return;
                        }
                        if path == "/lab.Echo/Ping" {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                        let response = response.body(()).unwrap();
                        let Ok(mut stream) = responder.send_response(response, false) else { return; };
                        stream.send_data(bytes::Bytes::from_static(FRAME), false).unwrap();
                        if path == "/lab.Echo/Ping" {
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                        let mut trailers = http::HeaderMap::new();
                        let status = if path == "/lab.Echo/Ping" { "0" } else { "14" };
                        trailers.insert("grpc-status", http::HeaderValue::from_static(status));
                        stream.send_trailers(trailers).unwrap();
                    });
                }
            });
        }
    });
}

async fn call_grpc(
    port: u16, storage: &std::path::Path,
    arrived: Arc<(Mutex<Vec<(&'static str, bool, u128, String)>>, Condvar)>,
) -> bool {
    let store = CertStore::open(storage).unwrap();
    let start = Instant::now();
    let mut tls = loop {
        if let Ok(pem) = ca_pem(&store) {
            let mut roots = RootCertStore::empty();
            for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) { roots.add(cert.unwrap()).unwrap(); }
            pingora_rustls::install_default_crypto_provider();
            let verifier = WebPkiServerVerifier::builder(Arc::new(roots)).build().unwrap();
            let mut config = ClientConfig::builder().dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth();
            config.alpn_protocols = vec![b"h2".to_vec()];
            let connector = TlsConnector::from(Arc::new(config));
            if let Ok(socket) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                if let Ok(connection) = connector.connect(ServerName::try_from("localhost").unwrap(), socket).await {
                    break connection;
                }
            }
        }
        if start.elapsed() >= Duration::from_secs(6) { return false; }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(tls.get_mut().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    let request = http::Request::builder().method("POST").uri(format!("https://localhost:{port}/lab.Echo/Ping"))
        .header("content-type", "application/grpc").header("te", "trailers").body(()).unwrap();
    let started = Instant::now();
    let (response, mut request_body) = sender.send_request(request, false).unwrap();
    request_body.send_data(bytes::Bytes::from_static(FRAME), true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let first = body.data().await.unwrap().unwrap();
    let elapsed = started.elapsed();
    {
        let (rows, signal) = &*arrived;
        rows.lock().unwrap().push(("grpc", &first[..] == FRAME && elapsed >= Duration::from_millis(1500),
            elapsed.as_millis(), format!("{first:?}")));
        signal.notify_all();
    }
    assert!(body.data().await.is_none());
    assert_eq!(body.trailers().await.unwrap().unwrap()["grpc-status"], "0");
    for path in ["Unavailable", "Denied", "Missing"] {
        sender = sender.ready().await.unwrap();
        let request = http::Request::builder().method("POST").uri(format!("https://localhost:{port}/lab.Echo/{path}"))
            .header("content-type", "application/grpc").header("te", "trailers").body(()).unwrap();
        let (response, mut request_body) = sender.send_request(request, false).unwrap();
        request_body.send_data(bytes::Bytes::from_static(FRAME), true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        if path == "Denied" {
            assert_eq!(response.headers()["grpc-status"], "7");
        }
        let mut body = response.into_body();
        while let Some(data) = body.data().await { data.unwrap(); }
        if path == "Unavailable" {
            assert_eq!(body.trailers().await.unwrap().unwrap()["grpc-status"], "14");
        }
    }
    true
}

fn tunnel_copy(port: u16, storage: &PathBuf) -> Option<String> {
    let store = CertStore::open(storage).ok()?;
    let pem = ca_pem(&store).ok()?;
    let mut roots = RootCertStore::empty();
    for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots.add(cert.ok()?).ok()?;
    }
    pingora_rustls::install_default_crypto_provider();
    let verifier = WebPkiServerVerifier::builder(Arc::new(roots)).build().ok()?;
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let runtime = tokio::runtime::Runtime::new().ok()?;
    runtime.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let name = ServerName::try_from("localhost").ok()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(socket) = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await {
                if let Ok(mut tls) = connector.connect(name.clone(), socket).await {
                    if tls.write_all(b"ping").await.is_ok() && tls.flush().await.is_ok() {
                        let mut buf = [0u8; 4];
                        if tls.read_exact(&mut buf).await.is_ok() {
                            return Some(String::from_utf8_lossy(&buf).into_owned());
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        None
    })
}
