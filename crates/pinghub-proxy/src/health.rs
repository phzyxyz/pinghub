//! Active readiness and passive transport failures are independent. A probe
//! that crosses the configured threshold needs a successful probe to recover.
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use pinghub_config::CompiledSnapshot;
use pinghub_observe::{Metrics, ProbeStat, UpstreamStat};
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use pingora_rustls::{install_default_crypto_provider, ClientConfig, RootCertStore, ServerName, TlsConnector};
#[cfg(test)]
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::peers::PeerTable;

const PROBE_FANOUT: usize = 8;

pub struct HealthLoop {
    pub snapshot: Arc<ArcSwap<CompiledSnapshot>>,
    pub peers: Arc<PeerTable>,
    pub metrics: Arc<Metrics>,
    applied: watch::Receiver<u64>,
}

impl HealthLoop {
    pub fn new(
        snapshot: Arc<ArcSwap<CompiledSnapshot>>,
        peers: Arc<PeerTable>,
        metrics: Arc<Metrics>,
        applied: watch::Receiver<u64>,
    ) -> Self {
        Self {
            snapshot,
            peers,
            metrics,
            applied,
        }
    }
}

#[async_trait::async_trait]
impl BackgroundService for HealthLoop {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut applied = self.applied.clone();
        let mut checks: HashMap<String, Check> = HashMap::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            let _ = applied.borrow_and_update();
            let snapshot = self.snapshot.load_full();
            let mut targets = Vec::new();
            let mut live = HashSet::new();
            let mut rows = HashSet::new();
            let mut schedule = BinaryHeap::new();
            for service in snapshot.services.values() {
                for server in &service.servers {
                    if !live.insert(server.slot_key().to_owned()) {
                        continue;
                    }
                    let limit = service.health_check.as_ref().map_or(2, |h| h.fails);
                    let slot = self.peers.slot(server, limit);
                    let check = checks.remove(server.slot_key()).unwrap_or_default();
                    if service.health_check.is_some() {
                        schedule.push(Reverse((check.next, targets.len())));
                    }
                    rows.insert(format!("{}|{}", service.name, slot.url));
                    targets.push(Target {
                        service,
                        server,
                        slot,
                        check,
                    });
                }
            }
            checks.clear();
            self.peers.retain_services(&snapshot.services.keys().cloned().collect());
            self.peers.retain(&live);
            self.metrics.retain_upstreams(&rows);
            drop((live, rows));
            let mut running = JoinSet::new();
            let mut refresh = tokio::time::interval(Duration::from_secs(2));
            refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if self.snapshot.load().version != snapshot.version {
                    break;
                }
                while running.len() < PROBE_FANOUT {
                    let Some(&Reverse((at, index))) = schedule.peek() else {
                        break;
                    };
                    if at > Instant::now() {
                        break;
                    }
                    schedule.pop();
                    let t = &targets[index];
                    let job = DueProbe {
                        slot: t.slot.clone(),
                        health: t.service.health_check.clone().expect("scheduled active check"),
                        identity: t.service.upstream_tls.clone(),
                        proxy_protocol: t.service.proxy_protocol,
                    };
                    running.spawn(async move { (index, job.run().await) });
                }
                let next = schedule.peek().map(|Reverse((at, _))| *at);
                tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() { return; }
                    }
                    update = applied.changed() => {
                        if update.is_err() { return; }
                        break;
                    }
                    _ = refresh.tick() => {
                        for target in &targets { target.publish(&self.metrics); }
                    }
                    result = running.join_next(), if !running.is_empty() => {
                        let Some(Ok((index, result))) = result else { break };
                        if self.snapshot.load().version != snapshot.version { break; }
                        let target = &mut targets[index];
                        let health = target.service.health_check.as_ref().unwrap();
                        target.check.record(result, health, &target.slot);
                        target.publish(&self.metrics);
                        schedule.push(Reverse((target.check.next, index)));
                    }
                    _ = tokio::time::sleep_until(next.unwrap_or_else(Instant::now).into()),
                        if next.is_some() && running.len() < PROBE_FANOUT => {}
                }
            }
            // Dropping JoinSet cancels stale network operations. Only the
            // identical service, endpoint, TLS and check policy keep history.
            running.shutdown().await;
            for target in targets {
                if target.service.health_check.is_some() {
                    checks.insert(target.server.slot_key().to_owned(), target.check);
                }
            }
        }
    }
}

struct Target<'a> {
    service: &'a pinghub_config::CompiledService,
    server: &'a pinghub_config::CompiledServer,
    slot: Arc<crate::peers::Slot>,
    check: Check,
}

impl Target<'_> {
    fn publish(&self, metrics: &Metrics) {
        metrics.set_upstream(UpstreamStat {
            service: self.service.name.to_string(),
            url: self.slot.url.to_string(),
            healthy: self.slot.healthy.load(Ordering::Relaxed) && !self.slot.probe_blocked.load(Ordering::Relaxed),
            in_flight: self.slot.inflight.load(Ordering::Relaxed) as u64,
            fails: self.slot.fails.load(Ordering::Relaxed),
            probe: self.check.last.clone(),
            active_check: self.service.health_check.is_some(),
        });
    }
}

struct Check {
    next: Instant,
    last: Option<ProbeStat>,
}

impl Default for Check {
    fn default() -> Self {
        Self {
            next: Instant::now(),
            last: None,
        }
    }
}

struct Outcome {
    result: Result<u16, &'static str>,
    elapsed: Duration,
}

impl Check {
    fn record(&mut self, outcome: Outcome, health: &pinghub_config::CompiledHealth, slot: &crate::peers::Slot) {
        let failure = match outcome.result {
            Ok(code) if health_code_ok(code, &health.statuses) => None,
            Ok(_) => Some("status"),
            Err(reason) => Some(reason),
        };
        let now = pinghub_observe::now_millis() / 1000;
        let prior = self.last.as_ref();
        let count = if failure.is_some() {
            prior.map_or(0, |p| p.consecutive_failures).saturating_add(1)
        } else {
            0
        };
        let blocked = count >= health.fails.max(1);
        slot.probe_blocked.store(blocked, Ordering::Relaxed);
        let interval = health.interval.max(Duration::from_millis(200));
        let instant = Instant::now();
        self.next = instant.checked_add(interval).unwrap_or(instant);
        self.last = Some(ProbeStat {
            checked_at: now,
            elapsed_ms: outcome.elapsed.as_millis() as u64,
            status: outcome.result.ok(),
            failure,
            consecutive_failures: count,
            blocked,
            last_failure_at: if failure.is_some() {
                Some(now)
            } else {
                prior.and_then(|p| p.last_failure_at)
            },
            stale_after: now
                .saturating_add(interval.as_secs())
                .saturating_add(health.timeout.as_secs())
                .saturating_add(3),
        });
    }
}

struct DueProbe {
    slot: Arc<crate::peers::Slot>,
    health: pinghub_config::CompiledHealth,
    identity: Option<pinghub_config::UpstreamTls>,
    proxy_protocol: bool,
}

impl DueProbe {
    async fn run(self) -> Outcome {
        let t = &self.slot.target;
        measure(
            &t.host,
            t.port,
            t.tls,
            &self.health.path,
            self.health.timeout,
            self.identity.as_ref(),
            self.proxy_protocol,
        )
        .await
    }
}

#[cfg(test)]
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
    measure(host, port, tls, path, budget, identity, proxy_protocol)
        .await
        .result
        .is_ok_and(|code| health_code_ok(code, accept))
}

async fn measure(
    host: &str,
    port: u16,
    tls: bool,
    path: &str,
    budget: Duration,
    identity: Option<&pinghub_config::UpstreamTls>,
    proxy_protocol: bool,
) -> Outcome {
    let started = Instant::now();
    let path = if path.is_empty() { "/" } else { path };
    let result = timeout(budget, async {
        let mut stream = TcpStream::connect((host, port)).await.map_err(|_| "connect")?;
        if proxy_protocol {
            let local = stream.local_addr().map_err(|_| "proxy")?;
            let peer = stream.peer_addr().map_err(|_| "proxy")?;
            let header = crate::proxy_preface(local.ip(), local.port(), peer.ip(), peer.port());
            stream.write_all(header.as_bytes()).await.map_err(|_| "proxy")?;
        }
        let authority = if host.contains(':') {
            Cow::Owned(format!("[{host}]"))
        } else {
            Cow::Borrowed(host)
        };
        let mut buf = [0u8; 512];
        let req = health_request(&mut buf, &authority, (!(tls && port == 443)).then_some(port), path);
        if !tls {
            return exchange(stream, &req).await;
        }
        let config = match identity {
            Some(identity) => crate::upstream_tls::client_config(identity).map_err(|_| "tls")?,
            None => {
                install_default_crypto_provider();
                let mut roots = RootCertStore::empty();
                let _ = pingora_rustls::load_platform_certs_incl_env_into_store(&mut roots);
                ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth()
            }
        };
        let connector = TlsConnector::from(Arc::new(config));
        let sni = identity
            .map(|item| item.server_name.trim())
            .filter(|name| !name.is_empty())
            .unwrap_or(host);
        let name = ServerName::try_from(sni).map_err(|_| "tls")?.to_owned();
        let stream = connector.connect(name, stream).await.map_err(|_| "tls")?;
        exchange(stream, &req).await
    })
    .await
    .unwrap_or(Err("timeout"));
    Outcome {
        result,
        elapsed: started.elapsed(),
    }
}

async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, req: &str) -> Result<u16, &'static str> {
    stream.write_all(req.as_bytes()).await.map_err(|_| "write")?;
    pinghub_observe::response_status(&mut stream).await.ok_or("response")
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
    fn active_failures_survive_successful_client_traffic() {
        let slot = crate::peers::Slot::bare("127.0.0.1", 80);
        let mut check = Check::default();
        let health = pinghub_config::CompiledHealth {
            path: "/".into(),
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(2),
            fails: 2,
            statuses: Vec::new(),
        };
        let sample = |code| Outcome {
            result: Ok(code),
            elapsed: Duration::from_millis(5),
        };
        let peers = PeerTable::new();
        check.record(sample(503), &health, &slot);
        assert!(!slot.probe_blocked.load(Ordering::Relaxed));
        peers.note_ok(&slot);
        check.record(sample(503), &health, &slot);
        peers.note_ok(&slot);
        assert!(slot.probe_blocked.load(Ordering::Relaxed));
        let select = || {
            peers.select(
                "api",
                pinghub_config::Strategy::RoundRobin,
                std::slice::from_ref(&slot),
                std::net::Ipv4Addr::LOCALHOST.into(),
                None,
                &[],
            )
        };
        assert!(select().is_none());
        assert!(check.next > Instant::now());
        check.record(sample(204), &health, &slot);
        assert!(!slot.probe_blocked.load(Ordering::Relaxed));
        assert!(select().is_some());
        assert!(check.last.unwrap().last_failure_at.is_some());
    }

    #[tokio::test]
    async fn probes_finish_independently_and_apply_cancels_obsolete_checks() {
        use pinghub_config::{compile, Config, HealthCheck, LoadBalancer, Service, UpstreamServer};
        let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        let mut lb = LoadBalancer::default();
        lb.health_check = Some(HealthCheck {
            path: "/health".into(),
            interval: "30s".into(),
            timeout: "20s".into(),
            fails: 1,
            statuses: vec![],
        });
        for listener in [&slow, &fast] {
            lb.servers.push(UpstreamServer {
                url: format!("http://{}", listener.local_addr().unwrap()),
                weight: 1,
            });
        }
        config.http.services.insert(
            "test".into(),
            Service {
                load_balancer: lb,
                weighted: None,
            },
        );
        let snapshot = Arc::new(ArcSwap::from_pointee(compile(&config, 1)));
        let metrics = Arc::new(Metrics::new());
        let (apply, updates) = watch::channel(0);
        let (stop, shutdown) = watch::channel(false);
        let health = HealthLoop::new(snapshot.clone(), Arc::new(PeerTable::new()), metrics.clone(), updates);
        let task = tokio::spawn(async move { health.start(shutdown).await });
        timeout(Duration::from_secs(5), async {
            let (mut stalled, _) = slow.accept().await.unwrap();
            let (mut responsive, _) = fast.accept().await.unwrap();
            let mut request = [0; 512];
            assert!(responsive.read(&mut request).await.unwrap() > 0);
            responsive.write_all(b"HTTP/1.1 204 OK\r\n\r\n").await.unwrap();
            loop {
                let stats = metrics.upstream_stats();
                if stats.len() == 2
                    && stats
                        .iter()
                        .any(|p| p.probe.as_ref().is_some_and(|p| p.status == Some(204)))
                {
                    assert_eq!(stats.iter().filter(|p| p.probe.is_none()).count(), 1);
                    break;
                }
                tokio::task::yield_now().await;
            }
            snapshot.store(Arc::new(compile(&Config::default(), 2)));
            apply.send(1).unwrap();
            let mut bytes = Vec::new();
            stalled.read_to_end(&mut bytes).await.unwrap();
            while !metrics.upstream_stats().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn reads_a_success_status() {
        assert!(health_code_ok(204, &[]));
        assert!(!health_code_ok(503, &[]));
        assert!(!health_code_ok(204, &[(200, 200)]));
        assert!(health_code_ok(200, &[(200, 200), (204, 204)]));
        assert!(!health_code_ok(301, &[(200, 299)]));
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
        let ok = probe(
            "127.0.0.1",
            addr.port(),
            false,
            "/",
            Duration::from_secs(2),
            None,
            false,
            &[],
        )
        .await;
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
            let _ = sock
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
            text
        });
        let ok = probe(
            "127.0.0.1",
            addr.port(),
            false,
            "/health",
            Duration::from_secs(2),
            None,
            true,
            &[],
        )
        .await;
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
        both.http.services.insert(
            "stay".into(),
            Service {
                load_balancer: LoadBalancer::default(),
                weighted: None,
            },
        );
        both.http.services.insert(
            "gone".into(),
            Service {
                load_balancer: LoadBalancer::default(),
                weighted: None,
            },
        );
        let mut left = Config::default();
        left.http.services.insert(
            "stay".into(),
            Service {
                load_balancer: LoadBalancer::default(),
                weighted: None,
            },
        );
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
