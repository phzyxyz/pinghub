//! Active probes. A failed probe marks the slot down. Traffic still flows if
//! every slot is down, so a bad check cannot black-hole the service.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use pinghub_config::CompiledSnapshot;
use pinghub_observe::{Metrics, UpstreamStat};
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use pingora_rustls::{install_default_crypto_provider, ClientConfig, RootCertStore, ServerName, TlsConnector};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::peers::PeerTable;

const PROBE_FANOUT: usize = 8;

pub struct HealthLoop {
    pub snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    pub peers: Arc<PeerTable>,
    pub metrics: Arc<Metrics>,
    applied: watch::Receiver<u64>,
    due: Mutex<HashMap<String, Instant>>,
}

impl HealthLoop {
    pub fn new(
        snapshot: Arc<ArcSwap<CompiledSnapshot>>,
        peers: Arc<PeerTable>,
        metrics: Arc<Metrics>,
        applied: watch::Receiver<u64>,
    ) -> Self {
        Self { snapshot, peers, metrics, applied, due: Mutex::new(HashMap::new()) }
    }
}

#[async_trait::async_trait]
impl BackgroundService for HealthLoop {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut applied = self.applied.clone();
        loop {
            let pause = self.sweep().await;
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(pause) => {}
                _ = applied.changed() => {}
            }
        }
    }
}

struct DueProbe {
    service: String,
    slot: Arc<crate::peers::Slot>,
    path: String,
    timeout: Duration,
    accept: Vec<(u16, u16)>,
    identity: Option<pinghub_config::UpstreamTls>,
    proxy_protocol: bool,
}

fn claim_due(due: &mut HashMap<String, Instant>, url: &str, now: Instant, interval: Duration) -> bool {
    if due.get(url).is_some_and(|at| *at > now) {
        return false;
    }
    due.insert(url.to_string(), now + interval);
    true
}

impl HealthLoop {
    async fn sweep(&self) -> Duration {
        let snapshot = self.snapshot.load_full();
        let now = Instant::now();
        let mut live = HashSet::new();
        let mut rows = HashSet::new();
        let mut pause = Duration::from_secs(2);
        let mut probes = Vec::new();
        {
        let mut due = self.due.lock().unwrap_or_else(|poison| poison.into_inner());
        for service in snapshot.services.values() {
            let limit = service.health_check.as_ref().map(|health| health.fails).unwrap_or(2);
            if let Some(health) = &service.health_check {
                pause = pause.min(health.interval);
            }
            for server in &service.servers {
                rows.insert(format!("{}|{}", service.name, server.url));
                live.insert(server.slot_key().to_owned());
                let slot = self.peers.slot(server, limit);
                let queued = service.health_check.as_ref().is_some_and(|health| claim_due(&mut due, server.slot_key(), now, health.interval));
                if queued {
                    let health = service.health_check.as_ref().expect("due probe");
                    probes.push(DueProbe {
                        service: service.name.to_string(),
                        slot,
                        path: health.path.clone(),
                        timeout: health.timeout,
                        accept: health.statuses.clone(),
                        identity: service.upstream_tls.clone(),
                        proxy_protocol: service.proxy_protocol,
                    });
                    continue;
                }
                self.metrics.set_upstream(UpstreamStat {
                    service: service.name.to_string(),
                    url: slot.url.to_string(),
                    healthy: slot.healthy.load(std::sync::atomic::Ordering::Relaxed),
                    in_flight: slot.inflight.load(std::sync::atomic::Ordering::Relaxed) as u64,
                    fails: slot.fails.load(std::sync::atomic::Ordering::Relaxed),
                });
            }
        }
        due.retain(|url, _| live.contains(url));
        }
        let services: HashSet<String> = snapshot.services.keys().cloned().collect();
        self.peers.retain_services(&services);
        self.peers.retain(&live);
        let probed = run_probes(probes).await;
        if self.snapshot.load().version != snapshot.version {
            return Duration::ZERO;
        }
        for (service, slot, ok) in probed {
            if ok {
                self.peers.note_ok(&slot);
            } else {
                self.peers.note_fail(&slot);
            }
            self.metrics.set_upstream(UpstreamStat {
                service,
                url: slot.url.to_string(),
                healthy: slot.healthy.load(std::sync::atomic::Ordering::Relaxed),
                in_flight: slot.inflight.load(std::sync::atomic::Ordering::Relaxed) as u64,
                fails: slot.fails.load(std::sync::atomic::Ordering::Relaxed),
            });
        }
        self.metrics.retain_upstreams(&rows);
        let routers: HashSet<String> = snapshot.routers.iter().map(|router| router.name.to_string()).collect();
        self.metrics.retain_routers(&routers);
        pause.max(Duration::from_millis(200))
    }
}

async fn run_probes(probes: Vec<DueProbe>) -> Vec<(String, Arc<crate::peers::Slot>, bool)> {
    let permit = Arc::new(tokio::sync::Semaphore::new(PROBE_FANOUT));
    let mut tasks = Vec::with_capacity(probes.len());
    for probe_job in probes {
        let permit = permit.clone();
        tasks.push(tokio::spawn(async move {
            let _held = permit.acquire_owned().await.ok();
            let ok = probe(
                &probe_job.slot.target.host,
                probe_job.slot.target.port,
                probe_job.slot.target.tls,
                &probe_job.path,
                probe_job.timeout,
                probe_job.identity.as_ref(),
                probe_job.proxy_protocol,
                &probe_job.accept,
            )
            .await;
            (probe_job.service, probe_job.slot, ok)
        }));
    }
    let mut done = Vec::with_capacity(tasks.len());
    for task in tasks {
        if let Ok(item) = task.await {
            done.push(item);
        }
    }
    done
}

pub async fn probe(
    host: &str,
    port: u16,
    tls: bool,
    path: &str,
    budget: Duration,
    identity: Option<&pinghub_config::UpstreamTls>,
    proxy_protocol: bool,
    accept: &[(u16, u16)],
) -> bool {
    let path = if path.is_empty() { "/" } else { path };
    match timeout(budget, TcpStream::connect((host, port))).await {
        Ok(Ok(mut stream)) => {
            if proxy_protocol && !send_proxy_preface(&mut stream).await {
                return false;
            }
            if tls {
                https_status(stream, host, path, budget, identity, accept).await
            } else {
                http_status(stream, host, port, path, budget, accept).await
            }
        }
        _ => false,
    }
}

async fn send_proxy_preface(stream: &mut TcpStream) -> bool {
    let Ok(local) = stream.local_addr() else { return false };
    let Ok(peer) = stream.peer_addr() else { return false };
    let header = crate::proxy_preface(local.ip(), local.port(), peer.ip(), peer.port());
    stream.write_all(header.as_bytes()).await.is_ok()
}

async fn http_status(mut stream: TcpStream, host: &str, port: u16, path: &str, budget: Duration, accept: &[(u16, u16)]) -> bool {
    let mut buf = [0u8; 512];
    let request = health_request(&mut buf, host, Some(port), path);
    let read = async {
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.ok()?;
        status_accepted(&buf[..n], accept)
    };
    timeout(budget, read).await.ok().flatten().unwrap_or(false)
}

async fn https_status(
    stream: TcpStream,
    host: &str,
    path: &str,
    budget: Duration,
    identity: Option<&pinghub_config::UpstreamTls>,
    accept: &[(u16, u16)],
) -> bool {
    let handshake = async {
        let config = match identity {
            Some(identity) => crate::upstream_tls::client_config(identity).ok()?,
            None => {
                install_default_crypto_provider();
                let mut roots = RootCertStore::empty();
                let _ = pingora_rustls::load_platform_certs_incl_env_into_store(&mut roots);
                ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
            }
        };
        let connector = TlsConnector::from(Arc::new(config));
        let sni = identity.map(|item| item.server_name.trim()).filter(|name| !name.is_empty()).unwrap_or(host);
        let name = ServerName::try_from(sni).ok()?.to_owned();
        let mut tls = connector.connect(name, stream).await.ok()?;
        let mut request_buf = [0u8; 512];
        let request = health_request(&mut request_buf, host, None, path);
        tls.write_all(request.as_bytes()).await.ok()?;
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await.ok()?;
        status_accepted(&buf[..n], accept)
    };
    timeout(budget, handshake).await.ok().flatten().unwrap_or(false)
}

fn health_request<'a>(buf: &'a mut [u8], host: &str, port: Option<u16>, path: &str) -> Cow<'a, str> {
    use std::fmt::Write;
    struct Sink<'a> {
        buf: &'a mut [u8],
        len: usize,
    }
    impl Write for Sink<'_> {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            let bytes = text.as_bytes();
            if self.len + bytes.len() > self.buf.len() {
                return Err(std::fmt::Error);
            }
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            Ok(())
        }
    }
    let len = {
        let mut sink = Sink { buf, len: 0 };
        let ok = match port {
            Some(port) => write!(sink, "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nUser-Agent: pinghub-health\r\n\r\n").is_ok(),
            None => write!(sink, "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: pinghub-health\r\n\r\n").is_ok(),
        };
        if !ok {
            return match port {
                Some(port) => Cow::Owned(format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nUser-Agent: pinghub-health\r\n\r\n")),
                None => Cow::Owned(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: pinghub-health\r\n\r\n")),
            };
        }
        sink.len
    };
    Cow::Borrowed(std::str::from_utf8(&buf[..len]).unwrap_or(""))
}

fn status_ok(bytes: &[u8]) -> Option<bool> {
    status_accepted(bytes, &[])
}

fn status_accepted(bytes: &[u8], accept: &[(u16, u16)]) -> Option<bool> {
    let text = std::str::from_utf8(bytes).ok()?;
    let code = text.split_whitespace().nth(1)?.parse::<u16>().ok()?;
    Some(health_code_ok(code, accept))
}

fn health_code_ok(code: u16, accept: &[(u16, u16)]) -> bool {
    if accept.is_empty() {
        return (200..400).contains(&code);
    }
    accept.iter().any(|(start, end)| code >= *start && code <= *end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_health_request_fits_in_a_stack_buffer() {
        let mut buf = [0u8; 512];
        let request = health_request(&mut buf, "app.test", Some(8080), "/health");
        assert!(matches!(request, Cow::Borrowed(_)));
        assert_eq!(
            request.as_ref(),
            "GET /health HTTP/1.1\r\nHost: app.test:8080\r\nConnection: close\r\nUser-Agent: pinghub-health\r\n\r\n"
        );
        let tls = health_request(&mut buf, "app.test", None, "/health");
        assert!(matches!(tls, Cow::Borrowed(_)));
        assert_eq!(
            tls.as_ref(),
            "GET /health HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\nUser-Agent: pinghub-health\r\n\r\n"
        );
        let mut tiny = [0u8; 8];
        let long = health_request(&mut tiny, "app.test", Some(8080), "/health");
        assert!(matches!(long, Cow::Owned(_)));
        assert!(long.as_ref().starts_with("GET /health "));
    }

    #[test]
    fn a_server_is_not_probed_again_before_its_interval() {
        let mut due = HashMap::new();
        let now = Instant::now();
        assert!(claim_due(&mut due, "http://a", now, Duration::from_secs(10)));
        assert!(!claim_due(&mut due, "http://a", now + Duration::from_secs(1), Duration::from_secs(10)));
        assert!(claim_due(&mut due, "http://b", now, Duration::from_secs(10)));
        assert!(claim_due(&mut due, "http://a", now + Duration::from_secs(10), Duration::from_secs(10)));
    }

    #[tokio::test]
    async fn two_slow_probes_run_together() {
        async fn listen() -> u16 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
            });
            port
        }
        let first = listen().await;
        let second = listen().await;
        let probes = vec![first, second].into_iter().map(|port| DueProbe {
            service: "app".into(),
            slot: crate::peers::Slot::bare("127.0.0.1", port),
            path: "/".into(),
            timeout: Duration::from_secs(2),
            accept: Vec::new(),
            identity: None,
            proxy_protocol: false,
        }).collect();
        let started = Instant::now();
        let done = run_probes(probes).await;
        assert_eq!(done.len(), 2);
        assert!(done.iter().all(|(_, _, ok)| *ok));
        assert!(started.elapsed() < Duration::from_millis(550), "{:?}", started.elapsed());
    }

    #[test]
    fn reads_a_success_status() {
        assert_eq!(status_ok(b"HTTP/1.1 204 No Content\r\n"), Some(true));
        assert_eq!(status_ok(b"HTTP/1.1 503 Down\r\n"), Some(false));
        assert_eq!(status_accepted(b"HTTP/1.1 204 No Content\r\n", &[(200, 200)]), Some(false));
        assert_eq!(status_accepted(b"HTTP/1.1 200 OK\r\n", &[(200, 200), (204, 204)]), Some(true));
        assert_eq!(status_accepted(b"HTTP/1.1 301 Moved\r\n", &[(200, 299)]), Some(false));
        assert!(health_code_ok(350, &[(300, 399)]));
    }

    #[tokio::test]
    async fn probes_a_local_http_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let body = b"ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(body).await;
        });
        let ok = probe("127.0.0.1", addr.port(), false, "/", Duration::from_secs(2), None, false, &[]).await;
        assert!(ok);
    }

    #[tokio::test]
    async fn a_health_probe_sends_the_proxy_preface() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, BufReader};

            let (sock, _) = listener.accept().await.unwrap();
            let mut sock = BufReader::new(sock);
            let mut text = String::new();
            while sock.read_line(&mut text).await.unwrap() != 0 {
                if text.ends_with("\r\n\r\n") {
                    break;
                }
            }
            let _ = sock.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
            text
        });
        let ok = probe("127.0.0.1", addr.port(), false, "/health", Duration::from_secs(2), None, true, &[]).await;
        let text = seen.await.unwrap();
        assert!(ok, "{text}");
        assert!(text.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 "), "{text}");
        assert!(text.contains("\r\nGET /health "), "{text}");
    }

    #[tokio::test]
    async fn a_config_apply_drops_a_removed_service_without_waiting() {
        use pinghub_config::{compile, Config, LoadBalancer, Service};
        use pingora_core::services::background::BackgroundService;
        let mut both = Config::default();
        both.http.services.insert("stay".into(), Service { load_balancer: LoadBalancer::default(), weighted: None });
        both.http.services.insert("gone".into(), Service { load_balancer: LoadBalancer::default(), weighted: None });
        let mut left = Config::default();
        left.http.services.insert("stay".into(), Service { load_balancer: LoadBalancer::default(), weighted: None });
        let snapshot = Arc::new(ArcSwap::from_pointee(compile(&both, 1)));
        let peers = Arc::new(PeerTable::new());
        assert_eq!(peers.next_ticket("stay"), 0);
        assert_eq!(peers.next_ticket("gone"), 0);
        let (applied, applied_rx) = tokio::sync::watch::channel(0u64);
        let health = HealthLoop::new(snapshot.clone(), peers.clone(), Arc::new(Metrics::new()), applied_rx);
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move { BackgroundService::start(&health, shutdown).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        snapshot.store(Arc::new(compile(&left, 2)));
        let _ = applied.send(1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(peers.next_ticket("gone"), 0);
        assert_eq!(peers.next_ticket("stay"), 1);
        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
