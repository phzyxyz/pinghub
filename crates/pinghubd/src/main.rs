//! One process: HTTP listeners, certificate issuer, health probes, and the
//! admin console. Listen addresses follow the live config.

use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use pinghub_acme::{CertStore, ChallengeStore};
use pinghub_admin::{serve as serve_admin, Admin, BoundListener};
use pinghub_config::{compile, load_yaml, HistoryStore};
use pinghub_middleware::ChainEnv;
use pinghub_observe::{serve_traces, LogHub, Metrics, TraceHub, TraceInbox};
use pinghub_proxy::{limit_keepalive, prepare_upstream_tls, serve_http_on_workers, serve_tunnels_shared, CertResolver, HealthLoop, Hub, IssuerLoop, KEEPALIVE_REQUESTS, ListenerShare, PeerTable};
use pinghub_host::{serve as serve_host, Host};
use pinghub_cicd::Hub as CicdHub;
use pinghub_supervisor::Supervisor;
use pingora_proxy::http_proxy;
use pingora_core::server::{Server, ShutdownWatch};
use pingora_core::services::background::{background_service, BackgroundService};
use pingora_core::services::Service;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SAMPLE: &str = include_str!("../../../config.example.yaml");
const SERVER: &str = include_str!("../../../config.server.yaml");

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    if let Err(error) = boot() {
        eprintln!("pinghubd: {error:#}");
        std::process::exit(1);
    }
}

fn boot() -> anyhow::Result<()> {
    let args = Args::from_env();
    let root = args.root.clone();
    // Only offer a root we generate ourselves in a fresh native demo.
    // Never elevate the server or infer consent from a pre-existing config.
    let fresh_demo = args.demo && !args.explicit && args.inherit.is_none()
        && create_demo_directory(&root)?;
    let offer = fresh_demo && !args.no_trust && pinghub_trust::can_offer()
        && args.admin_port.as_ref().is_none_or(|address| {
            address.parse::<std::net::SocketAddr>().is_ok_and(|addr| addr.ip().is_loopback())
        });
    std::fs::create_dir_all(&root)?;
    if args.explicit && !args.config_file.is_file() {
        bail!("configuration file {} does not exist", args.config_file.display());
    }
    let history = Arc::new(HistoryStore::for_file(args.config_file.clone()));
    let mut config = load_or_create(&history, &args)?;
    let offer = offer && load_yaml(SAMPLE).is_ok_and(|sample| sample == config);
    if let Some(address) = &args.admin_port {
        config.admin.address = address.clone();
    }
    // Reserve management before starting any worker or handing over traffic.
    let admin_socket = std::net::TcpListener::bind(&config.admin.address)
        .with_context(|| format!("bind admin listener {}", config.admin.address))?;
    admin_socket.set_nonblocking(true)?;
    let listeners = Arc::new(ListenerShare::new());
    if let Some(path) = &args.inherit {
        wait_for_file(path)?;
        listeners.load_handoff(path).map_err(|error| anyhow::anyhow!("inherit listeners: {error}"))?;
        if let Ok(ready) = env::var("PINGHUB_READY_FILE") {
            listeners.set_ready_file(PathBuf::from(ready));
        }
    }
    let compiled = compile(&config, history.list()?.last().map_or(1, |row| row.id + 1));
    let snapshot = Arc::new(ArcSwap::from_pointee(compiled));
    let cert_dir = config
        .certificates_resolvers
        .values()
        .next()
        .map(|resolver| PathBuf::from(&resolver.acme.storage))
        .unwrap_or_else(|| root.join("certs"));
    let certs = Arc::new(CertStore::open(&cert_dir).with_context(|| format!("open {}", cert_dir.display()))?);
    let challenges = Arc::new(ChallengeStore::new());
    let resolver = Arc::new(CertResolver::new());
    resolver.publish(&certs);
    let peers = Arc::new(PeerTable::new());
    let metrics = Arc::new(Metrics::new());
    metrics.set_inspector(config.observe.request_inspector);
    let logs = Arc::new(LogHub::open(&root));
    logs.set_enabled(config.observe.access_log);
    let (traces, trace_inbox) = TraceHub::open();
    traces.set_endpoint(&config.observe.traces);
    let _ = traces.set_ca_pem(&config.observe.traces_ca_pem);
    let chain = Arc::new(ChainEnv::new());

    let user = env::var("PINGHUB_ADMIN_USER").unwrap_or_else(|_| "admin".into());
    let password = if let Some(path) = env::var_os("PINGHUB_ADMIN_PASSWORD_FILE") {
        let secret = std::fs::read_to_string(path).context("read admin password file")?;
        let secret = secret.trim_end_matches(['\r', '\n']);
        if secret.is_empty() { bail!("admin password file is empty"); }
        secret.to_owned()
    } else {
        env::var("PINGHUB_ADMIN_PASSWORD").unwrap_or_default()
    };

    let bound = Arc::new(ArcSwap::from_pointee(Vec::<BoundListener>::new()));

    let host_addr = env::var("PINGHUB_HOST_ADDRESS").unwrap_or_else(|_| "127.0.0.1:9081".into());
    let host = Host::open(&root, host_addr).map_err(|error| anyhow::anyhow!("hosting: {error}"))?;
    let supervisor = Supervisor::open(&root).map_err(|error| anyhow::anyhow!("projects: {error}"))?;
    supervisor.set_budget(host.book());
    let cicd_default = match env::var("PINGHUB_CICD_ENABLED").as_deref() {
        Ok("true") => true,
        Ok("false") | Err(env::VarError::NotPresent) => false,
        _ => {
            tracing::warn!("PINGHUB_CICD_ENABLED must be true or false");
            false
        }
    };
    let cicd = CicdHub::configure(&root, cicd_default).unwrap_or_else(|error| {
        tracing::warn!(%error, "CI/CD is unavailable");
        CicdHub::inactive()
    });
    let promote = supervisor.clone();
    cicd.set_promoter(Arc::new(move |project, service| promote_service(&promote, project, service)));
    let publish_resolver = resolver.clone();
    let publish_certs = certs.clone();
    let mut admin = Admin::new(
        snapshot.clone(),
        history.clone(),
        certs.clone(),
        challenges.clone(),
        metrics.clone(),
        logs.clone(),
        traces.clone(),
        chain.clone(),
        user.clone(),
        password.clone(),
        bound.clone(),
        Arc::new(move || publish_resolver.publish(&publish_certs)),
        supervisor.clone(),
        host.clone(),
    )?;
    admin.configure_security().map_err(anyhow::Error::msg)?;
    admin.cicd = cicd;
    let reservations = listeners.clone();
    admin.stage_listeners = Some(Arc::new(move |next| reservations.stage(next)));
    let readiness = listeners.clone();
    admin.listeners_ready = Some(Arc::new(move |current| readiness.ready(current)));
    #[cfg(any(unix, windows))]
    {
        let handoff_listeners = listeners.clone();
        let handoff_config = args.config_file.clone();
        let handoff_demo = args.demo;
        let handoff_password = password.clone();
        admin.handoff = Some(Arc::new(move || {
            spawn_replacement(handoff_listeners.clone(), handoff_config.clone(), handoff_demo, handoff_password.clone())
        }));
    }
    let hub = Hub::new(
        snapshot.clone(),
        peers.clone(),
        challenges.clone(),
        chain.clone(),
        metrics.clone(),
        logs.clone(),
        traces.clone(),
    );
    let tls_book = hub.upstream_book();
    {
        let current = snapshot.load();
        prepare_upstream_tls(&tls_book, current.as_ref());
    }
    admin.prepare_tls = Some(Arc::new(move |next| prepare_upstream_tls(&tls_book, next)));
    let admin = Arc::new(admin);

    let workers = worker_threads();
    let conf = server_conf(workers);
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    let mut proxy = http_proxy(&server.configuration, hub);
    limit_keepalive(&mut proxy, KEEPALIVE_REQUESTS);
    let proxy = Arc::new(proxy);
    let publish_bound = bound.clone();

    let mut tunnel_lines = Vec::new();
    for entry in snapshot.load().entry_points.values() {
        if let Some(target) = entry.tcp_target {
            tunnel_lines.push(format!("  tunnel    {} {} -> {}", entry.name, entry.listen, target));
        }
    }
    server.add_service(background_service(
        "tunnels",
        TunnelSupervisor {
            listeners: listeners.clone(),
            snapshot: snapshot.clone(),
            resolver: resolver.clone(),
            metrics: metrics.clone(),
            applied: admin.applied.subscribe(),
        },
    ));

    let http_resolver = resolver.clone();
    let issuer = IssuerLoop {
        snapshot: snapshot.clone(),
        certs: certs.clone(),
        challenges,
        resolver,
    };
    let issuer_handle = server.add_service(background_service("certificates", issuer));
    let http_handle = server.add_service(HttpService {
        snapshot: snapshot.clone(),
        proxy,
        resolver: http_resolver,
        publish: Arc::new(move |rows| {
            let items = rows
                .into_iter()
                .map(|(address, tls)| BoundListener { address, tls })
                .collect();
            publish_bound.store(Arc::new(items));
        }),
        workers,
        listeners: listeners.clone(),
        applied: admin.applied.subscribe(),
        metrics: metrics.clone(),
    });
    http_handle.add_dependency(&issuer_handle);
    server.add_service(background_service(
        "health",
        HealthLoop::new(snapshot.clone(), peers, metrics, admin.applied.subscribe()),
    ));
    server.add_service(background_service("traces", TraceTask { inbox: std::sync::Mutex::new(Some(trace_inbox)) }));
    server.add_service(background_service("admin", AdminTask {
        admin: admin.clone(),
        socket: std::sync::Mutex::new(Some(admin_socket)),
    }));
    server.add_service(background_service("supervisor", SupervisorTask { supervisor }));
    let host_address = host.addr();
    server.add_service(background_service("host", HostTask { host }));
    if args.demo {
        server.add_service(background_service("whoami", Whoami));
    }

    if offer {
        let result = pinghub_acme::fresh_demo_ca(&certs).and_then(|pem| {
            pinghub_trust::offer(&pem, &cert_dir.join("ca.pem"))
        });
        if let Err(error) = result {
            eprintln!("Local HTTPS trust setup incomplete: {error:#}. Continuing startup.");
        }
    }
    if args.inherit.is_none() {
        listeners.reserve_http(&snapshot.load());
    }
    let admin_address = snapshot.load().config.admin.address.clone();
    println!("Pinghub");
    println!("  console   http://{admin_address}");
    println!("  config    {}", args.config_file.canonicalize().unwrap_or_else(|_| args.config_file.clone()).display());
    if let Some(code) = admin.setup_code() {
        println!("  setup code  {code}");
        println!("  Open the console to create your first administrator. Keep this code private.");
    } else {
        println!("  owner     {}", admin.user);
        println!("  password  {}", if password.is_empty() { "managed in Account security" } else if env::var_os("PINGHUB_ADMIN_PASSWORD_FILE").is_some() { "from PINGHUB_ADMIN_PASSWORD_FILE" } else { "from PINGHUB_ADMIN_PASSWORD" });
    }
    println!("  projects  {}", root.join("projects.yaml").display());
    println!("  routes    http://{admin_address}/#/routes");
    println!("  workers   {workers}");
    println!("  hosting   http://{host_address}");
    if args.demo {
        println!("  demo      https://localhost:8443  ->  http://127.0.0.1:3000");
        println!("  trust     pinghubctl trust --status --ca {:?}  (run on the client)", cert_dir.join("ca.pem"));
        println!("  For Docker or another device, open Certificates → Local HTTPS in the console.");
    }
    for line in &tunnel_lines {
        println!("{line}");
    }
    server.run_forever();
}

fn create_demo_directory(root: &std::path::Path) -> std::io::Result<bool> {
    let builder = &mut std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(root) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

fn load_or_create(history: &HistoryStore, args: &Args) -> anyhow::Result<pinghub_config::Config> {
    match history.load_current() {
        Ok(Some((config, _))) => Ok(config),
        Ok(None) => {
            let yaml = if args.demo { SAMPLE } else { SERVER };
            let config = load_yaml(yaml).map_err(|errors| anyhow::anyhow!(format_errors(&errors)))?;
            history.record(yaml, &config)?;
            Ok(config)
        }
        Err(errors) => bail!(format_errors(&errors)),
    }
}

fn format_errors(errors: &[pinghub_config::ValidationError]) -> String {
    errors
        .iter()
        .map(|error| {
            if error.path.is_empty() {
                error.message.clone()
            } else {
                format!("{}: {}", error.path, error.message)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::{load_yaml, SERVER};

    #[test]
    fn the_proxy_uses_one_worker_per_core_up_to_a_cap() {
        assert_eq!(super::worker_threads_from(0), 1);
        assert_eq!(super::worker_threads_from(1), 1);
        assert_eq!(super::worker_threads_from(8), 8);
        assert_eq!(super::worker_threads_from(128), 32);
        assert!(super::worker_threads() >= 1);
    }

    #[test]
    #[cfg(windows)]
    fn affinity_can_only_reduce_the_worker_budget() {
        assert_eq!(super::affinity_limit(8, 0b0011_1100), 4);
        assert_eq!(super::affinity_limit(8, 0b1000_0001), 2);
        assert_eq!(super::affinity_limit(2, 0xff), 2);
        assert_eq!(super::affinity_limit(8, 0), 8);
    }

    #[test]
    fn upstream_io_uses_the_platform_runtime_policy() {
        for (workers, pool) in [(1, (1, 1)), (4, (1, 4)), (32, (1, 4))] {
            let conf = super::server_conf(workers);
            let upstream = if cfg!(any(windows, target_os = "linux")) { None } else { Some(pool) };
            assert_eq!(conf.upstream_connect_offload_threadpool(), upstream);
            assert_eq!(conf.downstream_tls_offload_threadpool(), Some(pool));
        }
    }

    #[test]
    fn worker_and_connection_limits_stay_bounded() {
        let small = super::server_conf(1);
        assert_eq!(small.threads, 1);
        assert_eq!(small.listener_tasks_per_fd, 1);
        assert_eq!(small.upstream_keepalive_pool_size, 128);
        let large = super::server_conf(32);
        assert_eq!(large.listener_tasks_per_fd, 32);
        assert_eq!(large.upstream_keepalive_pool_size, 2048);
        assert_eq!(large.grace_period_seconds, Some(30));
        assert_eq!(large.graceful_shutdown_timeout_seconds, Some(15));
        assert_eq!(large.max_retries, 4);
        assert_eq!(large.max_blocking_threads, Some(64));
        assert!(large.work_stealing);
        assert_eq!(super::keepalive_pool(8), 512);
    }

    #[test]
    fn a_server_boot_listens_on_every_ipv4_interface() {
        let config = load_yaml(SERVER).expect("server config");
        assert!(config.entry_points.values().any(|entry| entry.address == "0.0.0.0:80"));
        assert!(config.entry_points.values().any(|entry| entry.address == "0.0.0.0:443"));
        assert_eq!(config.admin.address, "127.0.0.1:9080");
        let container = load_yaml(include_str!("../../../deploy/config.yaml")).expect("container config");
        assert!(container.entry_points.values().any(|entry| entry.address == "0.0.0.0:80"));
        assert_eq!(container.admin.address, "0.0.0.0:9080");
        assert!(container.http.services.is_empty());
        let demo = load_yaml(include_str!("../../../deploy/config.demo.yaml")).expect("demo config");
        assert_eq!(
            demo.http.services["whoami"].load_balancer.servers[0].url,
            "http://whoami:80"
        );
    }
}

fn server_conf(workers: usize) -> pingora_core::server::configuration::ServerConf {
    let workers = workers.max(1);
    let mut conf = pingora_core::server::configuration::ServerConf::default();
    conf.threads = 1;
    conf.listener_tasks_per_fd = workers;
    conf.work_stealing = true;
    // Pingora multiplies this by `threads`. The listener workers share one pool, so the field is the real size.
    conf.upstream_keepalive_pool_size = keepalive_pool(workers);
    // Pooled sockets stay registered with the runtime that connected them.
    // Dial on the owning HTTP reactor on Linux and Windows. Downstream
    // TLS handshakes retain their isolated runtime.
    if !cfg!(any(windows, target_os = "linux")) {
        conf.upstream_connect_offload_threadpools = Some(1);
        conf.upstream_connect_offload_thread_per_pool = Some(workers.clamp(1, 4));
    }
    conf.downstream_tls_offload_threadpools = Some(1);
    conf.downstream_tls_offload_thread_per_pool = Some(workers.clamp(1, 4));
    // Stop accepting, let in-flight work finish, then force the runtimes to leave.
    conf.grace_period_seconds = Some(30);
    conf.graceful_shutdown_timeout_seconds = Some(15);
    conf.max_retries = 4;
    // DNS, mirrors, and forward-auth use blocking threads. Cap the pool so a flood cannot spawn hundreds.
    conf.max_blocking_threads = Some(64);
    conf
}

fn keepalive_pool(workers: usize) -> usize {
    workers.max(1).saturating_mul(64).clamp(128, 2048)
}

fn worker_threads() -> usize {
    let cores = std::thread::available_parallelism().map(|count| count.get()).unwrap_or(1);
    #[cfg(windows)]
    let cores = {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessAffinityMask};
        let (mut process, mut system) = (0, 0);
        // SAFETY: the pseudo-handle is for this process. Both output masks
        // are distinct pointer-sized values valid for the entire call.
        let ok = unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut process, &mut system) };
        if ok != 0 { affinity_limit(cores, process) } else { cores }
    };
    worker_threads_from(cores)
}

#[cfg(windows)]
fn affinity_limit(cores: usize, mask: usize) -> usize {
    // A zero mask gives no usable bound on multi-group machines.
    match mask.count_ones() {
        0 => cores,
        count => cores.min(count as usize),
    }
}

fn worker_threads_from(cores: usize) -> usize {
    cores.clamp(1, 32)
}

struct HttpService {
    snapshot: Arc<ArcSwap<pinghub_config::CompiledSnapshot>>,
    proxy: Arc<pingora_proxy::HttpProxy<Hub>>,
    resolver: Arc<CertResolver>,
    publish: Arc<dyn Fn(Vec<(String, bool)>) + Send + Sync>,
    workers: usize,
    listeners: Arc<ListenerShare>,
    applied: tokio::sync::watch::Receiver<u64>,
    metrics: Arc<Metrics>,
}

#[async_trait]
impl Service for HttpService {
    async fn start_service(
        &mut self,
        #[cfg(unix)] _fds: Option<pingora_core::server::ListenFds>,
        shutdown: ShutdownWatch,
        _listeners_per_fd: usize,
    ) {
        serve_http_on_workers(
            self.snapshot.clone(),
            self.proxy.clone(),
            self.resolver.clone(),
            self.publish.clone(),
            self.listeners.clone(),
            self.applied.clone(),
            shutdown,
            self.metrics.clone(),
            self.workers,
        )
        .await;
    }

    fn name(&self) -> &str {
        "http"
    }

    fn threads(&self) -> Option<usize> {
        // Linux uses up to N connection reactors plus min(N, 4) listener
        // and QUIC workers, replacing N workers plus the dial offload pool.
        Some(if cfg!(target_os = "linux") { self.workers.min(4) } else { self.workers })
    }
}

struct TraceTask {
    inbox: std::sync::Mutex<Option<TraceInbox>>,
}

#[async_trait]
impl BackgroundService for TraceTask {
    async fn start(&self, shutdown: ShutdownWatch) {
        let Some(inbox) = self.inbox.lock().ok().and_then(|mut guard| guard.take()) else { return };
        serve_traces(inbox, shutdown).await;
    }
}

struct TunnelSupervisor {
    listeners: Arc<ListenerShare>,
    snapshot: Arc<arc_swap::ArcSwap<pinghub_config::CompiledSnapshot>>,
    resolver: Arc<CertResolver>,
    metrics: Arc<pinghub_observe::Metrics>,
    applied: tokio::sync::watch::Receiver<u64>,
}

#[async_trait]
impl BackgroundService for TunnelSupervisor {
    async fn start(&self, shutdown: ShutdownWatch) {
        serve_tunnels_shared(self.snapshot.clone(), self.resolver.clone(), self.metrics.clone(), self.applied.clone(), shutdown, self.listeners.clone()).await;
    }
}

fn promote_service(supervisor: &Supervisor, project: &str, service: &str) -> Result<(), String> {
    let inspect = || {
        supervisor.list().into_iter().find(|item| item.name == project)
            .and_then(|item| item.services.into_iter().find(|item| item.name == service))
    };
    let before = inspect().ok_or("the promotion target was not found")?;
    let previous: std::collections::HashSet<_> = before.running.iter().map(|item| item.pid).collect();
    let action = if previous.is_empty() { "start" } else { "reload" };
    supervisor.act(project, Some(service), action, None, None)?;
    let until = std::time::Instant::now() + Duration::from_secs(45);
    loop {
        let current = inspect().ok_or("the promotion target disappeared")?;
        if !current.running.is_empty() && current.running.len() >= previous.len()
            && current.running.iter().all(|item| item.ready && !previous.contains(&item.pid)) {
            return Ok(());
        }
        if std::time::Instant::now() >= until {
            return Err("the promotion target did not pass readiness".into());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

struct Args {
    explicit: bool,
    root: PathBuf,
    config_file: PathBuf,
    demo: bool,
    no_trust: bool,
    inherit: Option<PathBuf>,
    admin_port: Option<String>,
}

impl Args {
    fn from_env() -> Self {
        let mut root = PathBuf::from("data");
        let mut config_file = None;
        let mut demo = false;
        let mut no_trust = false;
        let mut inherit = None;
        let mut admin_port = None;
        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--demo" => demo = true,
                "--no-trust" => no_trust = true,
                "--inherit" => inherit = args.next().map(PathBuf::from),
                "--admin-port" => admin_port = args.next(),
                "--config" => {
                    let Some(path) = args.next() else {
                        eprintln!("--config requires a file path");
                        std::process::exit(2);
                    };
                    {
                        let path = PathBuf::from(path);
                        root = path.parent().unwrap_or(path.as_path()).to_path_buf();
                        if root.as_os_str().is_empty() {
                            root = PathBuf::from(".");
                        }
                        config_file = Some(path);
                    }
                }
                "--version" | "-V" => {
                    println!("pinghubd {} ({})", env!("CARGO_PKG_VERSION"), pinghub_admin::BUILD_ID);
                    std::process::exit(0);
                }
                "--help" | "-h" => {
                    println!("pinghubd [--config data/config.yaml] [--demo] [--no-trust]");
                    println!("  --no-trust skips the first interactive demo's optional CA trust offer");
                    println!("  POST /api/upgrade hands the listen sockets to a new process");
                    std::process::exit(0);
                }
                other => {
                    eprintln!("unknown argument {other}");
                    std::process::exit(2);
                }
            }
        }
        let config_file = config_file.or_else(|| env::var_os("PINGHUB_CONFIG").map(PathBuf::from));
        let explicit = config_file.is_some();
        let config_file = config_file.unwrap_or_else(|| root.join("config.yaml"));
        root = config_file.parent().filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new(".")).to_path_buf();
        Self { explicit, root, config_file, demo, no_trust, inherit, admin_port }
    }
}

fn wait_for_file(path: &std::path::Path) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    while !path.exists() {
        if started.elapsed() > std::time::Duration::from_secs(30) {
            bail!("timed out waiting for {}", path.display());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Ok(())
}

#[cfg(unix)]
fn spawn_replacement(listeners: Arc<ListenerShare>, config: PathBuf, demo: bool, password: String) -> Result<String, String> {
    let inherited = listeners.duplicate_for_child().map_err(|error| error.to_string())?;
    let dir = std::env::temp_dir().join(format!(
        "pinghub-handoff-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let sockets = dir.join("sockets.txt");
    pinghub_proxy::ListenerShare::save_fd_handoff(&sockets, &inherited).map_err(|error| error.to_string())?;
    let ready = dir.join("ready");
    let log_path = dir.join("child.log");
    let log = std::fs::File::create(&log_path).map_err(|error| error.to_string())?;
    let admin = free_port().map_err(|error| error.to_string())?;
    let host = free_port().map_err(|error| error.to_string())?;
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut command = std::process::Command::new(exe);
    command.arg("--config").arg(&config);
    if demo {
        command.arg("--demo");
    }
    command
        .arg("--inherit")
        .arg(&sockets)
        .arg("--admin-port")
        .arg(format!("127.0.0.1:{admin}"))
        .env("PINGHUB_HOST_ADDRESS", format!("127.0.0.1:{host}"))
        .env("PINGHUB_ADMIN_PASSWORD", password)
        .env("PINGHUB_READY_FILE", &ready)
        .stdout(std::process::Stdio::from(log.try_clone().map_err(|error| error.to_string())?))
        .stderr(std::process::Stdio::from(log));
    let spawned = command.spawn();
    if spawned.is_err() {
        for (_, fd) in &inherited {
            pinghub_proxy::close_inherited(*fd);
        }
    }
    let mut child = spawned.map_err(|error| error.to_string())?;
    let pid = child.id();
    let started = std::time::Instant::now();
    while !ready.exists() {
        if child.try_wait().ok().flatten().is_some() || started.elapsed() > std::time::Duration::from_secs(40) {
            let _ = child.kill();
            let _ = child.wait();
            for (_, fd) in &inherited {
                pinghub_proxy::close_inherited(*fd);
            }
            return Err(format!("child {pid} did not take the listeners\n{}", log_tail(&log_path)));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    for (_, fd) in &inherited {
        pinghub_proxy::close_inherited(*fd);
    }
    let management = std::net::SocketAddr::from(([127, 0, 0, 1], admin));
    if child.try_wait().ok().flatten().is_some() ||
        std::net::TcpStream::connect_timeout(&management, std::time::Duration::from_secs(2)).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Replacement failed management readiness. Original listeners retained.".into());
    }
    listeners.release();
    Ok(format!("child {pid} is serving the listeners, admin http://127.0.0.1:{admin}"))
}

#[cfg(windows)]
fn spawn_replacement(listeners: Arc<ListenerShare>, config: PathBuf, demo: bool, password: String) -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!(
        "pinghub-handoff-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let sockets = dir.join("sockets.txt");
    let ready = dir.join("ready");
    let log_path = dir.join("child.log");
    let log = std::fs::File::create(&log_path).map_err(|error| error.to_string())?;
    let admin = free_port().map_err(|error| error.to_string())?;
    let host = free_port().map_err(|error| error.to_string())?;
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut command = std::process::Command::new(exe);
    command.arg("--config").arg(&config);
    if demo {
        command.arg("--demo");
    }
    command
        .arg("--inherit")
        .arg(&sockets)
        .arg("--admin-port")
        .arg(format!("127.0.0.1:{admin}"))
        .env("PINGHUB_HOST_ADDRESS", format!("127.0.0.1:{host}"))
        .env("PINGHUB_ADMIN_PASSWORD", password)
        .env("PINGHUB_READY_FILE", &ready)
        .stdout(std::process::Stdio::from(log.try_clone().map_err(|error| error.to_string())?))
        .stderr(std::process::Stdio::from(log));
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let pid = child.id();
    if let Err(error) = listeners.save_handoff(&sockets, pid) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("{error}\n{}", log_tail(&log_path)));
    }
    let started = std::time::Instant::now();
    while !ready.exists() {
        if child.try_wait().ok().flatten().is_some() || started.elapsed() > std::time::Duration::from_secs(40) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("child {pid} did not take the listeners\n{}", log_tail(&log_path)));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let management = std::net::SocketAddr::from(([127, 0, 0, 1], admin));
    if child.try_wait().ok().flatten().is_some() ||
        std::net::TcpStream::connect_timeout(&management, std::time::Duration::from_secs(2)).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Replacement failed management readiness. Original listeners retained.".into());
    }
    listeners.release();
    Ok(format!("child {pid} is serving the listeners, admin http://127.0.0.1:{admin}"))
}

fn free_port() -> std::io::Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn log_tail(path: &std::path::Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let count = text.chars().count();
    text.chars().skip(count.saturating_sub(2000)).collect()
}

struct AdminTask {
    socket: std::sync::Mutex<Option<std::net::TcpListener>>,
    admin: Arc<Admin>,
}

#[async_trait]
impl BackgroundService for AdminTask {
    async fn start(&self, shutdown: ShutdownWatch) {
        // Hand Tokio the original nonblocking socket once. On Windows a cloned
        // listener can stall the admin runtime after accepting a connection.
        let socket = self.socket.lock().expect("admin socket").take().expect("admin started once");
        let keys = pinghub_admin::watch_access_keys(self.admin.clone(), shutdown.clone());
        let serve = serve_admin(self.admin.clone(), socket, wait_for_shutdown(shutdown.clone()));
        let pipelines = self.admin.cicd.serve(wait_for_shutdown(shutdown));
        tokio::join!(keys, serve, pipelines);
    }
}

async fn wait_for_shutdown(mut shutdown: ShutdownWatch) {
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}

struct SupervisorTask {
    supervisor: Supervisor,
}

#[async_trait]
impl BackgroundService for SupervisorTask {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        self.supervisor
            .run(async move {
                loop {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                    if *shutdown.borrow() {
                        break;
                    }
                }
            })
            .await;
    }
}

struct HostTask {
    host: Host,
}

#[async_trait]
impl BackgroundService for HostTask {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let host = self.host.clone();
        serve_host(host, async move {
            loop {
                if shutdown.changed().await.is_err() {
                    break;
                }
                if *shutdown.borrow() {
                    break;
                }
            }
        })
        .await;
    }
}

struct Whoami;

#[async_trait]
impl BackgroundService for Whoami {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let listener = match TcpListener::bind("127.0.0.1:3000").await {
            Ok(listener) => listener,
            Err(error) => {
                tracing::warn!(%error, "demo upstream 127.0.0.1:3000 is not available");
                return;
            }
        };
        tracing::info!("demo whoami on 127.0.0.1:3000");
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut socket, peer)) = accepted else { continue; };
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let n = socket.read(&mut buf).await.unwrap_or(0);
                        let request = String::from_utf8_lossy(&buf[..n]);
                        let body = format!("pinghub whoami\npeer {peer}\n\n{request}");
                        let response = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                    });
                }
            }
        }
    }
}
