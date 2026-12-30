//! Localhost control plane. Writes go through one lock: validate, keep the
//! previous basic-auth secrets, record history, then swap the snapshot.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use pinghub_acme::{ca_download, import_provided, reconcile, CertStore, ChallengeStore, PROVIDED_ISSUER};
use pinghub_config::{
    load_yaml, redact, Config, EntryPoint, HistoryStore, Middleware, Router as RouteSpec, Service,
    ValidationError,
};
use pinghub_middleware::ChainEnv;
use pinghub_observe::{LogHub, Metrics, TraceHub};
use pinghub_host::Host;
use pinghub_cicd::Hub;
use pinghub_supervisor::Supervisor;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};

mod access;
pub use access::watch_keys as watch_access_keys;
mod cicd;
mod deployment;
mod directories;
mod host;
mod migration;
mod migration_control;
mod migration_import;
mod proc;
mod protection;
mod workload;
mod workload_exporter;
mod workload_logs;
mod docker_discovery;
mod plugins;
mod diagnostics;
mod security;
use security::require_session;
use sha2::Digest;
use subtle::ConstantTimeEq;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

#[derive(Clone)]
pub struct BoundListener {
    pub address: String,
    pub tls: bool,
}

type InstallListeners = Box<dyn FnOnce() + Send>;
type StageListeners = Arc<dyn Fn(&pinghub_config::CompiledSnapshot) -> Result<InstallListeners, String> + Send + Sync>;
type ListenersReady = Arc<dyn Fn(&pinghub_config::CompiledSnapshot) -> bool + Send + Sync>;

pub const BUILD_ID: &str = env!("PINGHUB_BUILD_ID");

// Writers keep their read-modify-write lock while preparing a candidate.
// Once persistence starts, the task owns the publication gate even if the
// client disconnects. The next writer must wait before reading the snapshot.
#[derive(Default)]
struct ConfigWrites {
    serial: tokio::sync::Mutex<()>,
    publication: Arc<tokio::sync::Mutex<()>>,
}

impl ConfigWrites {
    async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        let guard = self.serial.lock().await;
        drop(self.publication.lock().await);
        guard
    }
}

pub struct Admin {
    pub snapshot: Arc<ArcSwap<pinghub_config::CompiledSnapshot>>,
    pub history: Arc<HistoryStore>,
    pub certs: Arc<CertStore>,
    pub challenges: Arc<ChallengeStore>,
    pub metrics: Arc<Metrics>,
    pub logs: Arc<LogHub>,
    pub traces: Arc<TraceHub>,
    pub chain: Arc<ChainEnv>,
    pub user: String,
    pub password: String,
    revision_epoch: String,
    pub bound: Arc<ArcSwap<Vec<BoundListener>>>,
    pub publish: Arc<dyn Fn() + Send + Sync>,
    pub supervisor: Supervisor,
    pub host: Host,
    pub cicd: Hub,
    pub handoff: Option<Arc<dyn Fn() -> Result<String, String> + Send + Sync>>,
    pub applied: tokio::sync::watch::Sender<u64>,
    /// Parses upstream certificates before the new snapshot is published.
    pub prepare_tls: Option<Arc<dyn Fn(&pinghub_config::CompiledSnapshot) + Send + Sync>>,
    pub stage_listeners: Option<StageListeners>,
    pub listeners_ready: Option<ListenersReady>,
    // A receiver keeps shutdown open for a transaction whose caller left.
    transactions: tokio::sync::watch::Sender<()>,
    write: ConfigWrites,
    migration: tokio::sync::Mutex<()>,
    deployment: tokio::sync::Mutex<()>,
    dashboard: tokio::sync::Mutex<Option<(Instant, Arc<Dash>)>>,
    sample_limit: tokio::sync::Semaphore,
    workloads: tokio::sync::Mutex<workload::Sampling>,
    plugins: plugins::Manager,
    docker_discovery: docker_discovery::Discovery,
    diagnostic_run: tokio::sync::Mutex<()>,
    access_preview: tokio::sync::Mutex<()>,
    log_readers: Arc<tokio::sync::Semaphore>,
    insights: tokio::sync::Mutex<HashMap<(bool, bool), (Instant, u64, Arc<serde_json::Value>)>>,
    security: security::Settings,
    access_slots: Arc<tokio::sync::Semaphore>,
    sessions: Mutex<HashMap<String, security::Session>>,
    lockouts: Mutex<LoginAttempts>,
}

impl Admin {
    fn spawn_transaction<F>(&self, work: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let ticket = self.transactions.subscribe();
        tokio::spawn(async move {
            let _ticket = ticket;
            work.await
        })
    }

    pub fn new(
        snapshot: Arc<ArcSwap<pinghub_config::CompiledSnapshot>>,
        history: Arc<HistoryStore>,
        certs: Arc<CertStore>,
        challenges: Arc<ChallengeStore>,
        metrics: Arc<Metrics>,
        logs: Arc<LogHub>,
        traces: Arc<TraceHub>,
        chain: Arc<ChainEnv>,
        user: String,
        password: String,
        bound: Arc<ArcSwap<Vec<BoundListener>>>,
        publish: Arc<dyn Fn() + Send + Sync>,
        supervisor: Supervisor,
        host: Host,
    ) -> std::io::Result<Self> {
        Ok(Self {
            plugins: plugins::Manager::new(history.root()),
            snapshot,
            history,
            certs,
            challenges,
            metrics,
            logs,
            traces,
            chain,
            user,
            password,
            revision_epoch: fresh_token()?,
            bound,
            publish,
            supervisor,
            host,
            cicd: Hub::inactive(),
            handoff: None,
            applied: tokio::sync::watch::channel(0).0,
            prepare_tls: None,
            stage_listeners: None,
            listeners_ready: None,
            transactions: tokio::sync::watch::Sender::new(()),
            write: ConfigWrites::default(),
            migration: tokio::sync::Mutex::new(()),
            deployment: tokio::sync::Mutex::new(()),
            dashboard: tokio::sync::Mutex::new(None),
            sample_limit: tokio::sync::Semaphore::new(4),
            workloads: tokio::sync::Mutex::new(workload::Sampling::default()),
            docker_discovery: docker_discovery::Discovery::from_env(),
            diagnostic_run: tokio::sync::Mutex::new(()),
            access_preview: tokio::sync::Mutex::new(()),
            log_readers: Arc::new(tokio::sync::Semaphore::new(2)),
            insights: tokio::sync::Mutex::new(HashMap::new()),
            security: Default::default(),
            access_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            sessions: Mutex::new(HashMap::new()),
            lockouts: Mutex::new(LoginAttempts::default()),
        })
    }
}

const MAX_LOGIN_CLIENTS: usize = 4096;

#[derive(Default)]
struct LoginAttempts {
    policy: pinghub_config::LoginLockout,
    clients: HashMap<IpAddr, LoginAttempt>,
    last_pruned: Option<Instant>,
}

struct LoginAttempt {
    failures: u32,
    last_failure: Instant,
}

impl LoginAttempts {
    fn check(
        &mut self,
        policy: pinghub_config::LoginLockout,
        ip: IpAddr,
        valid: bool,
        now: Instant,
    ) -> Result<bool, u64> {
        if self.policy != policy {
            self.clients.clear();
            self.policy = policy;
            self.last_pruned = None;
        }
        if !policy.enabled {
            return Ok(valid);
        }
        let window = Duration::from_secs(policy.lock_seconds.get());
        let expired = |attempt: &LoginAttempt| now.duration_since(attempt.last_failure) >= window;
        if self.clients.get(&ip).is_some_and(expired) {
            self.clients.remove(&ip);
        }
        if let Some(attempt) = self.clients.get(&ip) {
            if attempt.failures >= policy.failed_attempts.get() {
                return Err(policy.lock_seconds.get() - now.duration_since(attempt.last_failure).as_secs());
            }
        }
        if valid {
            self.clients.remove(&ip);
            return Ok(true);
        }
        if self.clients.len() >= MAX_LOGIN_CLIENTS && !self.clients.contains_key(&ip) {
            if self.last_pruned.is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1)) {
                self.clients.retain(|_, attempt| !expired(attempt));
                self.last_pruned = Some(now);
            }
            if self.clients.len() >= MAX_LOGIN_CLIENTS {
                return Err(1);
            }
        }
        let attempt = self.clients.entry(ip).or_insert(LoginAttempt { failures: 0, last_failure: now });
        attempt.failures += 1;
        attempt.last_failure = now;
        Ok(false)
    }
}

#[derive(RustEmbed)]
#[folder = "../../ui/dist/"]
// The binary embeds ui/dist. Listeners follow Apply. A TLS listener can require a client certificate.
struct Assets;

pub async fn serve(state: Arc<Admin>, socket: std::net::TcpListener, shutdown: impl std::future::Future<Output = ()> + Send + 'static) {
    let address = state.snapshot.load().config.admin.address.clone();
    let app = router(state.clone());
    let listener = tokio::net::TcpListener::from_std(socket).expect("register reserved admin listener");
    tracing::info!(%address, "admin console listening");
    migration::reconcile(state.clone()).await;
    deployment::reconcile(state.clone()).await;
    let monitor = tokio::spawn(plugins::monitor(state.clone()));
    let docker_worker = state.docker_discovery.enabled().then(|| {
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        (stop, tokio::spawn(docker_discovery::watch(state.clone(), shutdown)))
    });
    let service = app.into_make_service_with_connect_info::<SocketAddr>();
    if let Err(error) = axum::serve(listener, service)
        .with_graceful_shutdown(async move {
            shutdown.await;
            monitor.abort();
            let _ = monitor.await;
            if let Some((stop, worker)) = docker_worker {
                let _ = stop.send(true);
                let _ = worker.await;
            }
        })
        .await
    {
        tracing::error!(%error, "admin server stopped");
    }
    // Axum has stopped admission and joined all request handlers. Detached
    // transactions (including nested work) share the server's drain deadline.
    state.transactions.closed().await;
}

fn router(state: Arc<Admin>) -> Router {
    let app = security::routes(Router::new())
        .route("/api/overview", get(overview))
        .route("/api/config", get(config_view))
        .route("/api/config/validate", post(validate_only))
        .route("/api/config/diff", post(diff_yaml))
        .route("/api/config/apply", post(apply_body))
        .route("/api/config/nginx", get(nginx_view))
        .route("/api/config/nginx/validate", post(validate_nginx))
        .route("/api/config/nginx/diff", post(diff_nginx))
        .route("/api/config/nginx/apply", post(apply_nginx))
        .route("/api/explain", post(explain_request))
        .route("/api/history", get(history_list))
        .route("/api/history/{id}/restore", post(history_restore))
        .route("/api/history/{id}/diff", post(history_diff))
        .route("/api/routers/{name}", put(put_router).delete(delete_router))
        .route("/api/routers/{name}/access-policy", put(access::apply))
        .route("/api/routers/{name}/access-policy/preview", post(access::preview))
        .route("/api/services/{name}", put(put_service).delete(delete_service))
        .route("/api/middlewares/{name}", put(put_middleware).delete(delete_middleware))
        .route("/api/middlewares/{name}/purge", post(purge_middleware))
        .route("/api/config/access-log", post(set_access_log))
        .route("/api/config/traces", post(set_traces))
        .route("/api/config/traffic-protection", post(set_traffic_protection))
        .route("/api/upgrade", post(upgrade_process))
        .route("/api/about", get(diagnostics::about))
        .route("/api/diagnostics", post(diagnostics::run))
        .route("/api/entrypoints/{name}", put(put_entrypoint).delete(delete_entrypoint))
        .route("/api/certificates", get(certificates).post(install_certificate))
        .route("/api/certificates/{name}/renew", post(renew_certificate))
        .route("/api/ca", get(local_ca))
        .route("/api/logs", get(log_stream))
        .route("/metrics", get(metrics));
    let app = plugins::routes(app);
    let app = docker_discovery::routes(protection::routes(proc::routes(app)));
    let app = directories::routes(cicd::routes(app));
    host::routes(deployment::routes(migration::routes(workload::routes(app))))
        .fallback(assets)
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), require_session))
        // These two endpoints authenticate their own resource-specific key.
        .route("/api/releases/{kind}/{name}", get(deployment::publish::release).post(deployment::publish::release))
        .with_state(state)
}

async fn overview(State(state): State<Arc<Admin>>, axum::Extension(observer): axum::Extension<security::Observer>) -> Response {
    let render = |view: &Dash| {
        if !observer.0 { return Json(view).into_response(); }
        // Explicit subset: no endpoint URLs, names, provider details or certificate errors.
        let m = &view.metrics;
        Json(serde_json::json!({
            "rps": m.rps, "p95Ms": m.p95_ms, "errorRatio": m.error_ratio, "series": m.series,
            "bytesIn": m.bytes_in, "bytesOut": m.bytes_out, "routers": [], "upstreams": [],
            "system": view.system, "degraded": view.degraded, "certificateAlerts": view.certificate_alerts,
            "upstreamCount": view.upstream_count, "certificateCount": view.certificate_count,
            "unchecked": view.unchecked, "checking": view.checking, "sampledAt": view.sampled_at,
            "telemetryLoss": view.telemetry_loss
        })).into_response()
    };
    let mut cached = state.dashboard.lock().await;
    if let Some((_, view)) = cached.as_ref().filter(|(time, view)| view.revision == state.snapshot.load().version && time.elapsed() < Duration::from_secs(2)) {
        return render(view.as_ref());
    }
    let source = state.clone();
    match tokio::task::spawn_blocking(move || dashboard(&source)).await {
        Ok(next) => {
            let next = Arc::new(next);
            *cached = Some((Instant::now(), next.clone()));
            render(next.as_ref())
        }
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, Json(msg("Telemetry sampling was interrupted."))).into_response(),
    }
}

fn dashboard(state: &Admin) -> Dash {
    let snapshot = state.snapshot.load_full();
    let now = pinghub_acme::now_unix_public();
    let mut certificates: Vec<CertHealth> = state.certs.list().into_iter().map(|record| {
        let days_left = (record.not_after_unix - now) / 86_400;
        let attention = days_left < 14 || record.status == "failed" || record.error.as_ref().is_some_and(|error| !error.is_empty());
        CertHealth {
            name: record.name,
            days_left,
            status: record.status,
            error: record.error,
            attention,
        }
    }).collect();
    let certificate_alerts = certificates.iter().filter(|row| row.attention).count();
    certificates.sort_by_key(|row| (!row.attention, row.days_left));
    let certificate_count = certificates.len();
    certificates.truncate(100);
    let mut metrics = state.metrics.overview();
    let sampled_at = pinghub_observe::now_millis() / 1000;
    let upstream_count = metrics.upstreams.len();
    let unchecked = metrics.upstreams.iter().filter(|p| !p.active_check).count();
    let checking = metrics.upstreams.iter().filter(|p| p.active_check && p.probe.is_none()).count();
    metrics.upstreams.sort_by_key(|p| !p.needs_attention(sampled_at));
    let degraded = metrics.upstreams.iter().take_while(|p| p.needs_attention(sampled_at)).count();
    metrics.upstreams.truncate(100);
    metrics.routers.truncate(32);
    Dash {
        revision: snapshot.version,
        route_count: snapshot.config.http.routers.len(),
        upstream_count, certificate_count, checking, unchecked, sampled_at,
        telemetry_loss: telemetry_loss(state),
        plugins: state.plugins.summaries(),
        metrics,
        system: pinghub_host::system(),
        certificates,
        certificate_alerts,
        degraded,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Dash {
    #[serde(skip)]
    revision: u64,
    sampled_at: u64,
    upstream_count: usize,
    certificate_count: usize,
    checking: usize,
    unchecked: usize,
    telemetry_loss: TelemetryLoss,
    route_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    plugins: Vec<serde_json::Value>,
    #[serde(flatten)]
    metrics: pinghub_observe::Overview,
    system: pinghub_host::SystemSample,
    certificates: Vec<CertHealth>,
    certificate_alerts: usize,
    degraded: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertHealth {
    name: String,
    days_left: i64,
    status: String,
    error: Option<String>,
    attention: bool,
}

async fn explain_request(State(state): State<Arc<Admin>>, Json(body): Json<ExplainBody>) -> Response {
    let snapshot = state.snapshot.load_full();
    let host = pinghub_match::normalize_host(&body.host);
    let (path, query) = body.path.split_once('?').unwrap_or((&body.path, ""));
    let Ok(path) = pinghub_match::normalize_path(if path.is_empty() { "/" } else { path }) else {
        return (StatusCode::BAD_REQUEST, Json(msg("Invalid request path."))).into_response();
    };
    if !body.entry_point.is_empty() && !snapshot.entry_points.contains_key(body.entry_point.as_str()) {
        return (StatusCode::BAD_REQUEST, Json(msg("Choose a configured entrypoint."))).into_response();
    }
    if body.headers.len() > 32 || body.headers.iter().any(|(key, value)| {
        key.len() > 128 || value.len() > 2048 ||
            axum::http::HeaderName::from_bytes(key.as_bytes()).is_err() ||
            axum::http::HeaderValue::from_bytes(value.as_bytes()).is_err()
    }) {
        return (StatusCode::BAD_REQUEST, Json(msg("Supply at most 32 valid example headers."))).into_response();
    }
    let Ok(client_ip) = body.client_ip.as_deref().unwrap_or("127.0.0.1").parse() else {
        return (StatusCode::BAD_REQUEST, Json(msg("Enter a valid IPv4 or IPv6 client address."))).into_response();
    };
    let headers = body.headers.into_iter().collect::<Vec<_>>();
    let request = pinghub_match::Request {
        host: &host,
        path: &path,
        method: if body.method.is_empty() { "GET" } else { &body.method },
        query,
        client_ip,
        headers: &headers,
    };
    let mut seen_winner = false;
    let mut rows = Vec::new();
    for router in &snapshot.routers {
        let on_entry = body.entry_point.is_empty() || router.all_entry_points || router.entry_points.iter().any(|name| name == &body.entry_point);
        let matched = on_entry && pinghub_match::matches(&router.expr, &request);
        let winner = matched && !seen_winner;
        if winner {
            seen_winner = true;
        }
        let rule = snapshot.config.http.routers.get(router.name.as_ref()).map(|item| item.rule.clone()).unwrap_or_default();
        rows.push(ExplainRow {
            name: router.name.to_string(),
            rule,
            service: router.service.to_string(),
            entry_points: router.entry_points.clone(),
            on_entry,
            matched,
            winner,
            clauses: pinghub_match::explain(&router.expr, &request)
                .into_iter()
                .map(|clause| ExplainClause { text: clause.text, matched: clause.matched })
                .collect(),
        });
    }
    Json(ExplainView { winner: rows.iter().find(|row| row.winner).map(|row| row.name.clone()), routers: rows }).into_response()
}

// A boot nonce prevents an old client from reusing a revision after a restart.
fn revision(state: &Admin, version: u64) -> String {
    format!("{}-{version}", state.revision_epoch)
}

fn check_revision(state: &Admin, headers: &HeaderMap) -> Result<(), Response> {
    let Some(value) = headers.get(header::IF_MATCH) else {
        return Err((StatusCode::PRECONDITION_REQUIRED, Json(msg("Read the current configuration and supply If-Match."))).into_response());
    };
    let expected = revision(state, state.snapshot.load().version);
    if value.as_bytes() != format!("\"{expected}\"").as_bytes() {
        return Err((StatusCode::PRECONDITION_FAILED, Json(msg("Configuration changed. Reload and review your edits before applying."))).into_response());
    }
    Ok(())
}

async fn config_view(State(state): State<Arc<Admin>>) -> Json<ConfigView> {
    Json(view(&state))
}

fn check_trace_settings(config: &Config) -> Result<pinghub_observe::TraceTarget, Vec<ValidationError>> {
    let observe = &config.observe;
    pinghub_observe::TraceTarget::prepare(&observe.traces, &observe.traces_ca_pem)
        .map_err(|message| vec![ValidationError {
            path: "observe.tracesCaPem".into(), message: message.into(),
        }])
}

async fn validate_only(State(state): State<Arc<Admin>>, Json(body): Json<YamlBody>) -> Response {
    match load_yaml(&body.yaml).and_then(|mut draft| {
        restore_secrets(&mut draft, &state.snapshot.load().config);
        pinghub_config::require_resolved_credentials(&draft)?;
        check_trace_settings(&draft)
    }) {
        Ok(_) => Json(ValidateView { ok: true, errors: Vec::new() }).into_response(),
        Err(errors) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(ValidateView { ok: false, errors: field_errors(errors) }),
        )
            .into_response(),
    }
}

async fn diff_yaml(State(state): State<Arc<Admin>>, headers: HeaderMap, Json(body): Json<YamlBody>) -> Response {
    let _guard = state.write.lock().await;
    if let Err(response) = check_revision(&state, &headers) { return response; }
    let mut next = match load_yaml(&body.yaml) {
        Ok(config) => config,
        Err(errors) => return (StatusCode::UNPROCESSABLE_ENTITY, Json(ValidateView { ok: false, errors: field_errors(errors) })).into_response(),
    };
    let current = state.snapshot.load().config.clone();
    restore_secrets(&mut next, &current);
    if let Err(errors) = pinghub_config::require_resolved_credentials(&next).and_then(|_| check_trace_settings(&next)) {
        return errors_response(errors);
    }
    Json(pinghub_config::diff_configs(&current, &next)).into_response()
}

async fn diff_nginx(State(state): State<Arc<Admin>>, headers: HeaderMap, Json(body): Json<NginxBody>) -> Response {
    let _guard = state.write.lock().await;
    if let Err(response) = check_revision(&state, &headers) { return response; }
    let current = state.snapshot.load();
    match nginx_candidate(&body.nginx, &current.config) {
        Ok(next) => Json(pinghub_config::diff_configs(&current.config, &next)).into_response(),
        Err(error) => (StatusCode::UNPROCESSABLE_ENTITY, Json(msg(error))).into_response(),
    }
}

fn nginx_candidate(text: &str, current: &Config) -> Result<Config, String> {
    let exported = pinghub_config::to_nginx(&redact(current));
    if text == exported { return Ok(current.clone()); }
    let merge = |text: &str| {
        let mut next = pinghub_config::from_nginx(text).map_err(|e| e.to_string())?;
        preserve_traffic_protection(&mut next, current);
        let log = next.observe.access_log;
        next.observe = current.observe.clone();
        next.observe.access_log = log;
        next.managed_routes.clone_from(&current.managed_routes);
        restore_secrets(&mut next, current);
        pinghub_config::require_resolved_credentials(&next)
            .map_err(|_| "Unknown saved credentials. Reload or supply new values.")?;
        Ok::<_, String>(next)
    };
    if merge(&exported)? != *current {
        return Err("This configuration contains settings that the Nginx editor cannot preserve. Use YAML.".into());
    }
    merge(text)
}

async fn nginx_view(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    let snapshot = state.snapshot.load();
    Json(NginxView { revision: revision(&state, snapshot.version), nginx: pinghub_config::to_nginx(&redact(&snapshot.config)) })
}

async fn validate_nginx(Json(body): Json<NginxBody>) -> Response {
    match pinghub_config::from_nginx(&body.nginx) {
        Ok(_) => Json(ValidateView { ok: true, errors: Vec::new() }).into_response(),
        Err(error) => (StatusCode::UNPROCESSABLE_ENTITY, Json(msg(error))).into_response(),
    }
}

fn preserve_traffic_protection(next: &mut Config, current: &Config) {
    next.traffic_protection = current.traffic_protection.clone();
    next.observe.max_in_flight = current.observe.max_in_flight;
    next.observe.max_in_flight_per_client = current.observe.max_in_flight_per_client;
    for entry in next.entry_points.values_mut() {
        if let Some(previous) = current.entry_points.values().find(|item| item.address == entry.address) {
            entry.connection_limits = previous.connection_limits.clone();
            entry.http.disable_body_limit = previous.http.disable_body_limit;
            entry.http.concurrency_overrides = previous.http.concurrency_overrides.clone();
            entry.http.max_body_bytes = previous.http.max_body_bytes;
        }
    }
    for (name, middleware) in &mut next.http.middlewares {
        if let (
            Middleware::RateLimit { rate_limit },
            Some(Middleware::RateLimit { rate_limit: previous }),
        ) = (middleware, current.http.middlewares.get(name))
        {
            rate_limit.source_overrides = previous.source_overrides.clone();
        }
    }
}

async fn apply_nginx(State(state): State<Arc<Admin>>, headers: HeaderMap, Json(body): Json<NginxBody>) -> Response {
    let _guard = state.write.lock().await;
    if let Err(response) = check_revision(&state, &headers) { return response; }
    let current = state.snapshot.load_full();
    match nginx_candidate(&body.nginx, &current.config) {
        Ok(config) => commit_locked(&state, config).await,
        Err(error) => (StatusCode::UNPROCESSABLE_ENTITY, Json(msg(error))).into_response(),
    }
}

async fn apply_body(State(state): State<Arc<Admin>>, headers: HeaderMap, Json(body): Json<YamlBody>) -> Response {
    let _guard = state.write.lock().await;
    if let Err(response) = check_revision(&state, &headers) { return response; }
    let old = state.snapshot.load().config.clone();
    let mut config = match load_yaml(&body.yaml) {
        Ok(config) => config,
        Err(errors) => return errors_response(errors),
    };
    restore_secrets(&mut config, &old);
    commit_locked(&state, config).await
}

async fn history_list(State(state): State<Arc<Admin>>) -> Response {
    match state.history.list() {
        Ok(items) => Json(items).into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, Json(msg(error.to_string()))).into_response(),
    }
}

async fn history_diff(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(id): Path<u64>) -> Response {
    let _guard = state.write.lock().await;
    if let Err(response) = check_revision(&state, &headers) { return response; }
    let yaml = match state.history.load_yaml(id) {
        Ok(Some(yaml)) => yaml,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(msg("snapshot not found"))).into_response(),
        Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(msg(error.to_string()))).into_response(),
    };
    let current = state.snapshot.load();
    let mut candidate = match load_yaml(&yaml) {
        Ok(config) => config,
        Err(errors) => return errors_response(errors),
    };
    restore_secrets(&mut candidate, &current.config);
    Json(pinghub_config::diff_configs(&current.config, &candidate)).into_response()
}

async fn history_restore(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(id): Path<u64>) -> Response {
    let _guard = state.write.lock().await;
    if let Err(response) = check_revision(&state, &headers) { return response; }
    let yaml = match state.history.load_yaml(id) {
        Ok(Some(yaml)) => yaml,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(msg("snapshot not found"))).into_response(),
        Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(msg(error.to_string()))).into_response(),
    };
    let old = state.snapshot.load().config.clone();
    let mut config = match load_yaml(&yaml) {
        Ok(config) => config,
        Err(errors) => return errors_response(errors),
    };
    restore_secrets(&mut config, &old);
    commit_locked(&state, config).await
}

async fn put_router(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(name): Path<String>, Json(mut body): Json<RouteSpec>) -> Response {
    let key = name.clone();
    edit_checked(&state, &headers, |config| config.http.routers.contains_key(&key), |config| {
        if let Some(existing) = config.http.routers.get(&name) {
            body.access_policy.clone_from(&existing.access_policy);
        }
        config.http.routers.insert(name, body);
    })
    .await
}

async fn delete_router(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    edit(&state, &headers, |config| {
        config.http.routers.remove(&name);
    })
    .await
}

async fn put_service(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(name): Path<String>, Json(body): Json<Service>) -> Response {
    let key = name.clone();
    edit_checked(&state, &headers, |config| config.http.services.contains_key(&key), |config| {
        config.http.services.insert(name, body);
    })
    .await
}

async fn delete_service(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    edit(&state, &headers, |config| {
        config.http.services.remove(&name);
    })
    .await
}

async fn put_middleware(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(name): Path<String>, Json(body): Json<Middleware>) -> Response {
    let key = name.clone();
    edit_checked(&state, &headers, |config| config.http.middlewares.contains_key(&key), |config| {
        config.http.middlewares.insert(name, body);
    })
    .await
}

#[derive(Deserialize)]
struct AccessLogBody {
    enabled: bool,
}

#[derive(Deserialize)]
struct TracesBody {
    endpoint: String,
}

async fn upgrade_process(State(state): State<Arc<Admin>>) -> Response {
    // A dropped HTTP client must not release the write gates while a
    // blocking child spawn still owns the handoff.
    state.clone().spawn_transaction(handoff_process(state)).await.unwrap_or_else(|_| {
        (StatusCode::INTERNAL_SERVER_ERROR, Json(msg("Listener handoff interrupted."))).into_response()
    })
}

async fn handoff_process(state: Arc<Admin>) -> Response {
    let _plugins = state.plugins.change.lock().await;
    if state.plugins.busy() {
        return (StatusCode::CONFLICT, Json(msg("Monitor state prevents listener handoff. Use a supervised restart to preserve collection and history."))).into_response();
    }
    let _jobs = state.deployment.lock().await;
    let _write = state.write.lock().await;
    let cicd = state.cicd.execution_status();
    // Report every restart constraint together so operators can plan one outage.
    let mut reasons = Vec::new();
    if cicd.enabled || cicd.active_runs != 0 { reasons.push("CI/CD"); }
    if !state.supervisor.list().is_empty() { reasons.push("managed applications"); }
    if state.docker_discovery.enabled() { reasons.push("container discovery"); }
    if !state.host.list_sites().is_empty() { reasons.push("hosted sites"); }
    if !state.host.list_stacks().is_empty() { reasons.push("managed stacks"); }
    if deployment::has_records(&state) { reasons.push("deployment state"); }
    let snapshot = state.snapshot.load();
    if snapshot.config.entry_points.values().any(|entry| entry.tcp.is_some()) { reasons.push("TCP listeners"); }
    if snapshot.config.entry_points.values().any(|entry| entry.http.tls.is_some()) { reasons.push("TLS listeners"); }
    drop(snapshot);
    if !reasons.is_empty() {
        let reason = format!("Use a supervised restart. Listener handoff cannot transfer {}.", reasons.join(", "));
        return (StatusCode::CONFLICT, Json(msg(reason))).into_response();
    }
    let Some(handoff) = state.handoff.clone() else {
        return (StatusCode::NOT_IMPLEMENTED, Json(msg("this build cannot hand listeners to a new process"))).into_response();
    };
    let joined = tokio::task::spawn_blocking(move || handoff()).await;
    match joined {
        Ok(Ok(detail)) => {
            state.plugins.retire();
            Json(msg(detail)).into_response()
        }
        Ok(Err(error)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(msg(error))).into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, Json(msg(error.to_string()))).into_response(),
    }
}

async fn set_traffic_protection(
    State(state): State<Arc<Admin>>,
    headers: HeaderMap,
    Json(protection): Json<pinghub_config::TrafficProtection>,
) -> Response {
    edit(&state, &headers, |config| config.traffic_protection = protection).await
}

async fn set_traces(State(state): State<Arc<Admin>>, headers: HeaderMap, Json(body): Json<TracesBody>) -> Response {
    let endpoint = body.endpoint;
    edit(&state, &headers, move |config| {
        config.observe.traces = endpoint;
    })
    .await
}

async fn set_access_log(State(state): State<Arc<Admin>>, headers: HeaderMap, Json(body): Json<AccessLogBody>) -> Response {
    let enabled = body.enabled;
    edit(&state, &headers, move |config| {
        config.observe.access_log = enabled;
    })
    .await
}

#[derive(Deserialize, Default)]
struct PurgeBody {
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
}

async fn purge_middleware(
    State(state): State<Arc<Admin>>,
    Path(name): Path<String>,
    body: Option<Json<PurgeBody>>,
) -> Response {
    let cached = state.snapshot.load().config.http.middlewares.get(&name).cloned();
    let Some(middleware) = cached else {
        return (StatusCode::NOT_FOUND, Json(msg("unknown middleware"))).into_response();
    };
    if !matches!(middleware, Middleware::ResponseCache { .. }) {
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(msg("only a response cache can be purged"))).into_response();
    }
    let spec = body.map(|json| json.0).unwrap_or_default();
    let host = if spec.host.is_empty() {
        String::new()
    } else {
        pinghub_match::normalize_host(&spec.host)
    };
    let removed = state.chain.cache.purge(&host, &spec.path);
    Json(serde_json::json!({ "removed": removed })).into_response()
}

async fn delete_middleware(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    edit(&state, &headers, |config| {
        config.http.middlewares.remove(&name);
    })
    .await
}

async fn put_entrypoint(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(name): Path<String>, Json(body): Json<EntryPoint>) -> Response {
    let key = name.clone();
    edit_checked(&state, &headers, |config| config.entry_points.contains_key(&key), |config| {
        config.entry_points.insert(name, body);
    })
    .await
}

async fn delete_entrypoint(State(state): State<Arc<Admin>>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    edit(&state, &headers, |config| {
        config.entry_points.remove(&name);
    })
    .await
}

async fn certificates(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    let records: Vec<_> = state.certs.list().into_iter().map(|record| record.public_view()).collect();
    Json(records)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProvidedBody {
    name: String,
    cert_pem: String,
    key_pem: String,
}

async fn install_certificate(State(state): State<Arc<Admin>>, Json(body): Json<ProvidedBody>) -> Response {
    let record = match import_provided(&body.name, &body.cert_pem, &body.key_pem) {
        Ok(record) => record,
        Err(error) => return (StatusCode::BAD_REQUEST, Json(msg(error.to_string()))).into_response(),
    };
    let name = record.name.clone();
    let Ok(_guard) = state.certs.try_issuer() else {
        return (StatusCode::CONFLICT, Json(msg("Certificate update in progress. Retry shortly."))).into_response();
    };
    if let Err(error) = state.certs.put(record) {
        tracing::error!(%error, "could not save certificate");
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(msg("Could not persist the certificate. Check storage and permissions."))).into_response();
    }
    state.certs.clear_renew(&name);
    (state.publish)();
    Json(state.certs.list().into_iter().map(|record| record.public_view()).collect::<Vec<_>>()).into_response()
}

async fn renew_certificate(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    if state.certs.get(&name).is_some_and(|record| record.issuer == PROVIDED_ISSUER) {
        return (
            StatusCode::CONFLICT,
            Json(msg("this certificate was installed by you. Upload a new certificate and key to replace it.")),
        )
            .into_response();
    }
    state.certs.request_renew(&name);
    let snapshot = state.snapshot.load_full();
    let certs = state.certs.clone();
    let challenges = state.challenges.clone();
    let publish = state.publish.clone();
    state.spawn_transaction(async move {
        reconcile(&snapshot, &certs, &challenges, false).await;
        publish();
    });
    Json(msg("renewal started")).into_response()
}

async fn local_ca(State(state): State<Arc<Admin>>) -> Response {
    match ca_download(&state.certs) {
        Ok((pem, der)) => {
            let fingerprint = format!("{:x}", sha2::Sha256::digest(der));
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/x-pem-file"),
                    (header::CONTENT_DISPOSITION, "attachment; filename=\"pinghub-local-ca.pem\""),
                    (header::CACHE_CONTROL, "no-store"),
                    (header::HeaderName::from_static("x-pinghub-ca-sha256"), fingerprint.as_str()),
                ],
                pem,
            ).into_response()
        }
        Err(error) => (StatusCode::NOT_FOUND, Json(msg(error.to_string()))).into_response(),
    }
}

async fn log_stream(State(state): State<Arc<Admin>>) -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let stream = BroadcastStream::new(state.logs.subscribe()).filter_map(|item| match item {
        Ok(event) => serde_json::to_string(&event).ok().map(|data| Ok(Event::default().data(data))),
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TelemetryLoss {
    log_drops: u64,
    log_errors: u64,
    trace_drops: u64,
    trace_failures: u64,
}

fn telemetry_loss(state: &Admin) -> TelemetryLoss {
    let (log_drops, log_errors, _) = state.logs.write_health();
    TelemetryLoss {
        log_drops, log_errors,
        trace_drops: state.traces.dropped(),
        trace_failures: state.traces.failed_exports(),
    }
}

async fn metrics(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    use std::fmt::Write;
    let mut output = state.metrics.prometheus();
    let loss = telemetry_loss(&state);
    for (name, count) in [
        ("pinghub_access_log_dropped_total", loss.log_drops),
        ("pinghub_access_log_write_errors_total", loss.log_errors),
        ("pinghub_trace_dropped_total", loss.trace_drops),
        ("pinghub_trace_export_failed_spans_total", loss.trace_failures),
    ] {
        let _ = writeln!(output, "# TYPE {name} counter\n{name} {count}");
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], output)
}

async fn assets(uri: axum::http::Uri) -> Response {
    let mut response = console_asset(uri);
    let headers = response.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    headers.insert(header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'; base-uri 'none'; object-src 'none'".parse().unwrap());
    response
}

fn console_asset(uri: axum::http::Uri) -> Response {
    if uri.path() == "/api" || uri.path().starts_with("/api/") {
        return (StatusCode::NOT_FOUND, Json(msg("endpoint not found"))).into_response();
    }
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    if let Some(file) = Assets::get(path) {
        return (
            [(header::CONTENT_TYPE, pinghub_host::content_type_of(path.as_ref()))],
            file.data.into_owned(),
        )
            .into_response();
    }
    if let Some(file) = Assets::get("index.html") {
        return (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            file.data.into_owned(),
        )
            .into_response();
    }
    (StatusCode::NOT_FOUND, "console is not built").into_response()
}

async fn edit(state: &Arc<Admin>, headers: &HeaderMap, change: impl FnOnce(&mut Config)) -> Response {
    edit_checked(state, headers, |_| false, change).await
}

async fn edit_checked(state: &Arc<Admin>, headers: &HeaderMap, exists: impl FnOnce(&Config) -> bool, change: impl FnOnce(&mut Config)) -> Response {
    let _guard = state.write.lock().await;
    if let Err(response) = check_revision(state, headers) { return response; }
    let old = state.snapshot.load_full();
    if headers.get(header::IF_NONE_MATCH).is_some_and(|h| h == "*") && exists(&old.config) {
        return (StatusCode::CONFLICT, Json(msg("That name is already in use. Choose a different name or edit the existing item."))).into_response();
    }
    let mut config = old.config.clone();
    change(&mut config);
    restore_secrets(&mut config, &old.config);
    commit_locked(state, config).await
}

pub(crate) async fn mutate(state: &Arc<Admin>, change: impl FnOnce(&mut Config)) -> Response {
    let _guard = state.write.lock().await;
    let mut config = state.snapshot.load().config.clone();
    let old = config.clone();
    change(&mut config);
    restore_secrets(&mut config, &old);
    commit_locked(state, config).await
}

#[cfg(test)]
async fn commit(state: &Arc<Admin>, mut config: Config) -> Response {
    let _guard = state.write.lock().await;
    let latest = state.snapshot.load().config.clone();
    restore_secrets(&mut config, &latest);
    commit_locked(state, config).await
}

async fn commit_locked(state: &Arc<Admin>, config: Config) -> Response {
    let live = state.snapshot.load_full();
    let storage = |cfg: &Config| cfg.certificates_resolvers.values().next().map(|resolver| resolver.acme.storage.clone());
    if config.admin != live.config.admin || storage(&config) != storage(&live.config) {
        return (StatusCode::CONFLICT, Json(msg("Admin address and certificate storage require a restart. Edit the configuration file while stopped."))).into_response();
    }
    let version = live.version + 1;
    let checked = match tokio::task::spawn_blocking(move || checked_config(config)).await {
        Ok(checked) => checked,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(msg("config check was interrupted"))).into_response(),
    };
    let (yaml, config) = match checked {
        Ok(ready) => ready,
        Err(CheckError::Yaml(error)) => return (StatusCode::UNPROCESSABLE_ENTITY, Json(msg(error))).into_response(),
        Err(CheckError::Invalid(errors)) => return errors_response(errors),
    };
    let previous = state.snapshot.load_full();
    let actor = security::ACTOR.try_with(Clone::clone).unwrap_or_else(|_| state.user.clone());
    let audit = protection::audit(&previous.config, &config, &actor);
    let compiled = pinghub_config::compile_next(&config, version, &previous);
    if let Err(error) = access::warm_new(&previous, &compiled).await {
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(msg(error))).into_response();
    }
    let old = &previous.config.observe;
    let new = &config.observe;
    let next_traces = if old.traces != new.traces || old.traces_ca_pem != new.traces_ca_pem {
        match check_trace_settings(&config) {
            Ok(target) => Some(target),
            Err(errors) => return errors_response(errors),
        }
    } else { None };
    let install = match &state.stage_listeners {
        Some(stage) => match stage(&compiled) {
            Ok(install) => Some(install),
            Err(error) => return (StatusCode::CONFLICT, Json(msg(error))).into_response(),
        },
        None => None,
    };
    let publication = state.write.publication.clone().lock_owned().await;
    let state = state.clone();
    let ticket = state.transactions.subscribe();
    tokio::task::spawn_blocking(move || {
        let _ticket = ticket;
        let _publication = publication;
        let saved = state.history.record_with_audit(&yaml, audit);
        if let Err(error) = saved {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(msg(error.to_string()))).into_response();
        }
        if let Some(install) = install {
            install();
        }
        let observe = &compiled.config.observe;
        retain_applied(&state.metrics, &compiled);
        if let Some(prepare) = &state.prepare_tls {
            prepare(&compiled);
        }
        state.logs.set_enabled(observe.access_log);
        state.metrics.set_inspector(observe.request_inspector);
        if let Some(target) = next_traces { state.traces.configure(target); }
        state.snapshot.store(Arc::new(compiled));
        let generation = state.applied.borrow().wrapping_add(1);
        state.applied.send_replace(generation);
        let snapshot = state.snapshot.load_full();
        let certs = state.certs.clone();
        let challenges = state.challenges.clone();
        let publish = state.publish.clone();
        state.spawn_transaction(async move {
            reconcile(&snapshot, &certs, &challenges, false).await;
            publish();
        });
        Json(view(&state)).into_response()
    }).await.unwrap_or_else(|_| {
        (StatusCode::INTERNAL_SERVER_ERROR, Json(msg("Configuration publication interrupted. Check the active revision."))).into_response()
    })
}

enum CheckError {
    Yaml(String),
    Invalid(Vec<ValidationError>),
}

/// Encode and validate away from the accept loop.
fn checked_config(config: Config) -> Result<(String, Config), CheckError> {
    let yaml = serde_yaml::to_string(&config).map_err(|error| CheckError::Yaml(error.to_string()))?;
    load_yaml(&yaml).map_err(CheckError::Invalid)?;
    pinghub_config::require_resolved_credentials(&config).map_err(CheckError::Invalid)?;
    Ok((yaml, config))
}

fn retain_applied(metrics: &Metrics, snapshot: &pinghub_config::CompiledSnapshot) {
    let mut routers = HashSet::new();
    for router in &snapshot.routers {
        routers.insert(router.name.to_string());
    }
    metrics.retain_routers(&routers);
    let mut live = HashSet::new();
    for service in snapshot.services.values() {
        for server in &service.servers {
            live.insert(format!("{}|{}", service.name, server.url));
        }
    }
    metrics.retain_upstreams(&live);
}

fn view(state: &Admin) -> ConfigView {
    let snapshot = state.snapshot.load();
    let redacted = redact(&snapshot.config);
    let yaml = serde_yaml::to_string(&redacted).unwrap_or_default();
    ConfigView {
        revision: revision(state, snapshot.version),
        version: snapshot.version,
        yaml,
        config: redacted,
        warnings: listen_warnings(&state.bound.load(), &snapshot.config),
    }
}

fn listen_warnings(bound: &[BoundListener], config: &Config) -> Vec<String> {
    let mut warnings = Vec::new();
    for (name, entry) in &config.entry_points {
        if entry.tcp.is_some() {
            continue;
        }
        let tls = entry.http.tls.is_some();
        let live = bound.iter().any(|item| item.address == entry.address && item.tls == tls);
        if !live {
            warnings.push(format!(
                "entrypoint `{name}` on {} is waiting to bind",
                entry.address
            ));
        }
    }
    for item in bound {
        let still = config.entry_points.values().any(|entry| {
            entry.tcp.is_none() && entry.address == item.address && entry.http.tls.is_some() == item.tls
        });
        if !still {
            warnings.push(format!("{} is closing", item.address));
        }
    }
    warnings
}

fn restore_secrets(config: &mut Config, previous: &Config) {
    for (name, middleware) in config.http.middlewares.iter_mut() {
        let Middleware::BasicAuth { basic_auth } = middleware else {
            continue;
        };
        let Some(Middleware::BasicAuth { basic_auth: stored }) = previous.http.middlewares.get(name) else {
            continue;
        };
        for user in basic_auth.users.iter_mut() {
            let Some((id, secret)) = user.split_once(':') else {
                continue;
            };
            if secret != "***" {
                continue;
            }
            if let Some(found) = stored.users.iter().find(|item| item.split_once(':').is_some_and(|(stored_id, _)| stored_id == id)) {
                *user = found.clone();
            }
        }
    }
    for (name, middleware) in config.http.middlewares.iter_mut() {
        let Middleware::ApiKey { api_key } = middleware else {
            continue;
        };
        let Some(Middleware::ApiKey { api_key: stored }) = previous.http.middlewares.get(name) else {
            continue;
        };
        for key in api_key.keys.iter_mut() {
            let Some(label) = key.strip_suffix(":***") else { continue };
            let found = if let Some(index) = label.strip_prefix("saved-key-") {
                index.parse::<usize>().ok().and_then(|n| n.checked_sub(1))
                    .and_then(|i| stored.keys.get(i))
            } else if label.chars().count() == 4 {
                // An older console used four visible characters. Never
                // guess when two stored keys have the same prefix.
                let mut matches = stored.keys.iter().filter(|item| item.starts_with(label));
                let first = matches.next();
                first.filter(|_| matches.next().is_none())
            } else {
                None
            };
            if let Some(value) = found {
                key.clone_from(value);
            }
        }
    }
    for (name, service) in config.http.services.iter_mut() {
        let Some(tls) = &mut service.load_balancer.tls else { continue };
        if tls.key_pem != "***" {
            continue;
        }
        let Some(stored) = previous.http.services.get(name).and_then(|item| item.load_balancer.tls.as_ref()) else {
            continue;
        };
        tls.key_pem = stored.key_pem.clone();
    }
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let (key, value) = part.trim().split_once('=')?;
        if key == name {
            return Some(value.to_string());
        }
    }
    None
}

fn is_loopback(state: &Admin) -> bool {
    state
        .snapshot
        .load()
        .config
        .admin
        .address
        .parse::<SocketAddr>()
        .is_ok_and(|addr| addr.ip().is_loopback())
}

fn ct_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

fn fresh_token() -> std::io::Result<String> {
    pinghub_private::random_hex::<32>()
}

fn field_errors(errors: Vec<ValidationError>) -> Vec<FieldError> {
    errors
        .into_iter()
        .map(|error| FieldError { path: error.path, message: error.message })
        .collect()
}

fn errors_response(errors: Vec<ValidationError>) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(ValidateView { ok: false, errors: field_errors(errors) }),
    )
        .into_response()
}

fn msg(message: impl Into<String>) -> Message {
    Message { message: message.into() }
}

#[derive(Deserialize)]
struct YamlBody {
    yaml: String,
}

#[derive(serde::Deserialize)]
struct NginxBody {
    nginx: String,
}

#[derive(serde::Serialize)]
struct NginxView {
    revision: String,
    nginx: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExplainBody {
    #[serde(default)]
    method: String,
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    entry_point: String,
    client_ip: Option<String>,
    #[serde(default)]
    headers: std::collections::BTreeMap<String, String>,
}

#[derive(serde::Serialize)]
struct ExplainView {
    winner: Option<String>,
    routers: Vec<ExplainRow>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ExplainRow {
    name: String,
    rule: String,
    service: String,
    entry_points: Vec<String>,
    on_entry: bool,
    matched: bool,
    winner: bool,
    clauses: Vec<ExplainClause>,
}

#[derive(serde::Serialize)]
struct ExplainClause {
    text: String,
    matched: bool,
}

#[derive(Serialize)]
struct Message {
    message: String,
}

#[derive(Serialize)]
struct FieldError {
    path: String,
    message: String,
}

#[derive(Serialize)]
struct ValidateView {
    ok: bool,
    errors: Vec<FieldError>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigView {
    revision: String,
    version: u64,
    yaml: String,
    config: Config,
    warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use pinghub_config::BasicAuth;

    #[test]
    fn login_lockout_recovers_and_can_be_disabled_without_a_restart() {
        use std::num::{NonZeroU32, NonZeroU64};

        let ip = "127.0.0.1".parse().unwrap();
        let policy = pinghub_config::LoginLockout {
            enabled: true,
            failed_attempts: NonZeroU32::new(2).unwrap(),
            lock_seconds: NonZeroU64::new(10).unwrap(),
        };
        let now = Instant::now();
        let mut attempts = LoginAttempts::default();
        assert_eq!(attempts.check(policy, ip, false, now), Ok(false));
        assert_eq!(attempts.check(policy, ip, false, now), Ok(false));
        assert_eq!(attempts.check(policy, ip, true, now + Duration::from_secs(2)), Err(8));
        assert_eq!(attempts.check(policy, ip, true, now + Duration::from_secs(10)), Ok(true));
        assert_eq!(attempts.check(policy, ip, false, now + Duration::from_secs(11)), Ok(false));
        assert_eq!(attempts.check(policy, ip, false, now + Duration::from_secs(11)), Ok(false));
        assert_eq!(
            attempts.check(pinghub_config::LoginLockout { enabled: false, ..policy }, ip, true, now + Duration::from_secs(12)),
            Ok(true)
        );
    }

    #[test]
    fn redacted_basic_auth_keeps_the_stored_password() {
        let mut previous = Config::default();
        previous.http.middlewares.insert(
            "auth".into(),
            Middleware::BasicAuth {
                basic_auth: BasicAuth { users: vec!["ada:secret".into()] },
            },
        );
        let mut next = previous.clone();
        if let Middleware::BasicAuth { basic_auth } = next.http.middlewares.get_mut("auth").unwrap() {
            basic_auth.users = vec!["ada:***".into(), "bea:new".into()];
        }
        restore_secrets(&mut next, &previous);
        let Middleware::BasicAuth { basic_auth } = &next.http.middlewares["auth"] else {
            panic!("auth middleware");
        };
        assert_eq!(basic_auth.users, vec!["ada:secret".to_string(), "bea:new".to_string()]);
    }

    #[test]
    fn redactions_preserve_each_key_without_exposing_short_or_shared_prefixes() {
        let mut current = Config::default();
        let keys = ["same-left", "same-right", "xy", "last"];
        current.http.middlewares.insert("api".into(), Middleware::ApiKey {
            api_key: pinghub_config::ApiKeyMw {
                header: "x-api-key".into(),
                keys: keys.iter().map(|k| k.to_string()).collect(),
            },
        });
        let mut draft = redact(&current);
        let masked = &draft.http.middlewares["api"];
        let Middleware::ApiKey { api_key } = masked else { panic!() };
        assert_eq!(api_key.keys, ["saved-key-1:***", "saved-key-2:***", "saved-key-3:***", "saved-key-4:***"]);
        restore_secrets(&mut draft, &current);
        assert!(draft == current);
        for (label, expected) in [("same:***", None), ("***", None), ("saved-key-0:***", None),
                                  ("saved-key-9:***", None), ("last:***", Some("last")), ("saved-key-2:***", Some("same-right"))] {
            let Middleware::ApiKey { api_key } = draft.http.middlewares.get_mut("api").unwrap() else { panic!() };
            api_key.keys = vec![label.into()];
            restore_secrets(&mut draft, &current);
            assert_eq!(pinghub_config::require_resolved_credentials(&draft).is_ok(), expected.is_some());
            if let Some(key) = expected {
                let Middleware::ApiKey { api_key } = &draft.http.middlewares["api"] else { panic!() };
                assert!(api_key.keys == [key]);
            }
        }
    }

    fn admin_fixture() -> (std::path::PathBuf, Admin) {
        let root = std::env::temp_dir().join(format!("pinghub-admin-{}", pinghub_private::random_hex::<16>().unwrap()));
        std::fs::create_dir(&root).unwrap();
        let snapshot = Arc::new(arc_swap::ArcSwap::from_pointee(pinghub_config::compile(&Config::default(), 1)));
        let (traces, _) = TraceHub::open();
        let admin = Admin::new(
            snapshot,
            Arc::new(HistoryStore::new(root.join("history"))),
            Arc::new(CertStore::open(root.join("certs")).unwrap()),
            Arc::new(ChallengeStore::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::new()),
            traces,
            Arc::new(ChainEnv::new()),
            "admin".into(),
            pinghub_private::random_hex::<32>().unwrap(),
            Arc::new(arc_swap::ArcSwap::from_pointee(Vec::new())),
            Arc::new(|| {}),
            pinghub_supervisor::Supervisor::open(root.join("run")).unwrap(),
            Host::open(root.join("host"), "127.0.0.1:9").unwrap(),
        ).unwrap();
        (root, admin)
    }

    #[tokio::test]
    async fn shutdown_waits_for_a_disconnected_transaction_and_its_child() {
        let (root, admin) = admin_fixture();
        let state = Arc::new(admin);
        let (finish, wait) = tokio::sync::oneshot::channel();
        let (entered, child) = tokio::sync::oneshot::channel();
        let inner = state.clone();
        drop(state.spawn_transaction(async move {
            drop(inner.spawn_transaction(async move {
                entered.send(()).unwrap();
                let _ = wait.await;
            }));
        }));
        child.await.unwrap();
        assert!(state.transactions.receiver_count() > 0);
        finish.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), state.transactions.closed()).await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn only_successful_handoff_retires_the_monitor_writer() {
        let (root, mut admin) = admin_fixture();
        // The default fixture includes HTTPS, which must refuse handoff
        // before the fake child can exercise failure and success.
        let mut plain = Config::default();
        plain.entry_points.retain(|_, entry| entry.http.tls.is_none());
        for entry in plain.entry_points.values_mut() {
            entry.http.redirections = None;
        }
        admin.snapshot.store(Arc::new(pinghub_config::compile(&plain, 1)));
        admin.handoff = Some(Arc::new(|| Err("cannot bind".into())));
        let mut state = Arc::new(admin);
        assert_eq!(handoff_process(state.clone()).await.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!state.plugins.busy());
        Arc::get_mut(&mut state).unwrap().handoff = Some(Arc::new(|| Ok("ready".into())));
        assert_eq!(handoff_process(state.clone()).await.status(), StatusCode::OK);
        assert!(state.plugins.busy());
        assert_eq!(handoff_process(state).await.status(), StatusCode::CONFLICT);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn disconnected_writer_finishes_publication_before_the_next_edit() {
        let (root, mut admin) = admin_fixture();
        let (entered, started) = tokio::sync::oneshot::channel();
        let (resume, proceed) = std::sync::mpsc::channel();
        let gate = Mutex::new(Some((entered, proceed)));
        admin.stage_listeners = Some(Arc::new(move |_| {
            let gate = gate.lock().unwrap().take();
            Ok(Box::new(move || {
                if let Some((entered, proceed)) = gate {
                    let _ = entered.send(());
                    proceed.recv_timeout(Duration::from_secs(5)).unwrap();
                }
            }))
        }));
        let admin = Arc::new(admin);
        let first = admin.clone();
        let client = tokio::spawn(async move {
            mutate(&first, |config| config.observe.access_log = true).await
        });
        tokio::time::timeout(Duration::from_secs(5), started).await.unwrap().unwrap();
        client.abort();
        let _ = client.await;
        assert!(admin.write.publication.try_lock().is_err());
        resume.send(()).unwrap();
        let result = mutate(&admin, |config| config.observe.request_inspector = true).await;
        assert_eq!(result.status(), StatusCode::OK);
        let saved = admin.snapshot.load();
        assert!(saved.config.observe.access_log && saved.config.observe.request_inspector);
        assert_eq!(saved.version, 3);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn overview_prioritizes_problems_and_observers_only_get_counts() {
        let (root, admin) = admin_fixture();
        let admin = Arc::new(admin);
        for i in 0..105 {
            admin.metrics.set_upstream(pinghub_observe::UpstreamStat {
                service: format!("secret-{i:03}"), url: "http://private.internal".into(),
                healthy: i != 104, in_flight: 0, fails: 0, probe: None, active_check: i == 2,
            });
        }
        let dash = dashboard(&admin);
        assert_eq!(dash.metrics.upstreams.len(), 100);
        assert_eq!(dash.metrics.upstreams[0].service, "secret-104");
        assert_eq!((dash.degraded, dash.checking, dash.unchecked), (1, 1, 104));
        let response = overview(State(admin), axum::Extension(security::Observer(true))).await;
        let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        let data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(data["upstreamCount"], 105);
        assert_eq!(data["upstreams"], serde_json::json!([]));
        assert!(!data.to_string().contains("private.internal"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn two_config_edits_both_stick() {
        let (root, admin) = admin_fixture();
        let admin = Arc::new(admin);
        let invalid = mutate(&admin, |config| {
            config.observe.traces = "https://example.test".into();
            config.observe.traces_ca_pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into();
        }).await;
        assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(admin.snapshot.load().version, 1);
        assert!(!admin.traces.enabled());
        let left = admin.clone();
        let right = admin.clone();
        let (first, second) = tokio::join!(
            mutate(&left, |config| config.observe.access_log = true),
            mutate(&right, |config| config.observe.traces = "http://127.0.0.1:9/v1/traces".into()),
        );
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(second.status(), StatusCode::OK);
        let saved = admin.snapshot.load();
        assert!(saved.config.observe.access_log);
        assert_eq!(saved.config.observe.traces, "http://127.0.0.1:9/v1/traces");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_removed_route_leaves_the_overview_when_config_is_applied() {
        let root = std::env::temp_dir().join(format!("pinghub-admin-retain-{}", pinghub_private::random_hex::<16>().unwrap()));
        std::fs::create_dir(&root).unwrap();
        let snapshot = Arc::new(arc_swap::ArcSwap::from_pointee(pinghub_config::compile(&Config::default(), 1)));
        let (traces, _) = TraceHub::open();
        let metrics = Arc::new(Metrics::new());
        metrics.record_io("app", 200, 1, 0, 0);
        metrics.record_io("gone", 200, 1, 0, 0);
        metrics.set_upstream(pinghub_observe::UpstreamStat {
            service: "app".into(),
            url: "http://127.0.0.1:3000".into(),
            healthy: true,
            in_flight: 1,
            fails: 0,
            probe: None, active_check: false,
        });
        metrics.set_upstream(pinghub_observe::UpstreamStat {
            service: "old".into(),
            url: "http://old".into(),
            healthy: true,
            in_flight: 0,
            fails: 0,
            probe: None, active_check: false,
        });
        let admin = Arc::new(Admin::new(
            snapshot,
            Arc::new(HistoryStore::new(root.join("history"))),
            Arc::new(CertStore::open(root.join("certs")).unwrap()),
            Arc::new(ChallengeStore::new()),
            metrics,
            Arc::new(LogHub::new()),
            traces,
            Arc::new(ChainEnv::new()),
            "admin".into(),
            pinghub_private::random_hex::<32>().unwrap(),
            Arc::new(arc_swap::ArcSwap::from_pointee(Vec::new())),
            Arc::new(|| {}),
            pinghub_supervisor::Supervisor::open(root.join("run")).unwrap(),
            Host::open(root.join("host"), "127.0.0.1:9").unwrap(),
        ).unwrap());
        let config = load_yaml(
            r#"
entryPoints:
  web:
    address: ":8080"
http:
  routers:
    app:
      rule: Host(`localhost`)
      entryPoints: [web]
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:3000
"#,
        )
        .expect("config");
        let response = commit(&admin, config).await;
        assert_eq!(response.status(), StatusCode::OK);
        let overview = admin.metrics.overview();
        let names: Vec<_> = overview.routers.into_iter().map(|router| router.name).collect();
        assert_eq!(names, vec!["app".to_string()]);
        assert_eq!(overview.upstreams.len(), 1);
        assert_eq!(overview.upstreams[0].url, "http://127.0.0.1:3000");
        let _ = std::fs::remove_dir_all(&root);
    }
}
