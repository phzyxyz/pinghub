use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, Path as IdPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use pinghub_config::{compile, diff_configs, parse_listen, redact, write_atomic, Config};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;

use crate::migration_control::Control;
use crate::migration_import::translate;
use crate::{checked_config, commit_locked, fresh_token, msg, Admin};

const MAX_SOURCE: u64 = 2 * 1024 * 1024;
const MAX_JOBS: usize = 96;
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

pub fn routes(app: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    app.route("/api/migration", get(index).post(preview))
        .route("/api/migration/{id}", get(detail))
        .route("/api/migration/{id}/start", post(start))
        .route("/api/migration/{id}/cancel", post(cancel))
        .route("/api/migration/{id}/rollback", post(rollback))
        .layer(DefaultBodyLimit::max(MAX_SOURCE as usize + 128 * 1024))
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Source {
    kind: String,
    config: PathBuf,
    /// Exact systemd unit dedicated to the proxy. Absence keeps this source in preview mode.
    unit: Option<String>,
    control: Option<Control>,
    /// Optional executable used for Nginx -T or Caddy adapt.
    inspect_binary: Option<PathBuf>,
    /// Optional private CA for source and staged HTTPS probes.
    probe_ca: Option<PathBuf>,
    #[serde(default)]
    published_listeners: BTreeMap<String, String>,
}

impl Source {
    fn control(&self) -> Option<Control> {
        self.control.clone().or_else(|| {
            self.unit.as_ref().map(|unit| Control::Systemd {
                unit: unit.clone(),
                user: false,
            })
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Probe {
    listener: String,
    host: String,
    path: String,
    status: u16,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    stream: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Preview {
    kind: String,
    source: Option<String>,
    #[serde(default)]
    config: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    listen: String,
    #[serde(default)]
    probes: Vec<Probe>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Phase {
    Discovering,
    Reviewing,
    Blocked,
    Staging,
    MovingTraffic,
    Verifying,
    Successful,
    Failed,
    Cancelled,
    Reverting,
    Reverted,
    RecoveryRequired,
}

impl Phase {
    fn in_progress(self) -> bool {
        matches!(
            self,
            Self::Staging | Self::MovingTraffic | Self::Verifying | Self::Reverting
        )
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Step {
    phase: Phase,
    at_millis: u64,
    message: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Job {
    id: String,
    kind: String,
    source_id: Option<String>,
    source: Option<Source>,
    fingerprint: String,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    certificate_references: Vec<String>,
    phase: Phase,
    steps: Vec<Step>,
    checks: Vec<String>,
    blockers: Vec<String>,
    imported: Option<Config>,
    before: Option<Config>,
    candidate: Option<Config>,
    probes: Vec<Probe>,
    startup: Option<String>,
    source_stopped: bool,
    cutover_started: Option<u64>,
    interruption_ms: Option<u64>,
}

impl Job {
    fn route_names(&self) -> impl Iterator<Item = &str> {
        self.imported
            .iter()
            .flat_map(|config| config.http.routers.keys().map(String::as_str))
    }

    fn moved_addresses(&self) -> Vec<String> {
        self.imported
            .iter()
            .flat_map(|config| {
                config
                    .entry_points
                    .values()
                    .map(|entry| entry.address.clone())
            })
            .collect()
    }

    fn view(&self, include_export: bool) -> serde_json::Value {
        let changes = self
            .before
            .as_ref()
            .zip(self.candidate.as_ref())
            .map(|(before, candidate)| diff_configs(before, candidate));
        let export = include_export
            .then(|| {
                self.imported
                    .as_ref()
                    .and_then(|config| serde_yaml::to_string(&redact(config)).ok())
            })
            .flatten();
        let upstreams: BTreeSet<_> = self
            .imported
            .iter()
            .flat_map(|config| config.http.services.values())
            .flat_map(|service| service.load_balancer.servers.iter())
            .map(|server| redact_endpoint(&server.url))
            .collect();
        serde_json::json!({
            "id": self.id,
            "kind": self.kind,
            "source": self.source_id,
            "unit": self.source.as_ref().and_then(Source::control).map(|control| control.label()),
            "configPath": self.source.as_ref().map(|source| &source.config),
            "configFiles": self.files,
            "certificateReferences": self.certificate_references,
            "listenerNames": self.imported.as_ref().map(|config| config.entry_points.keys().collect::<Vec<_>>()),
            "phase": self.phase,
            "steps": self.steps,
            "checks": self.checks,
            "blockers": self.blockers,
            "listeners": self.moved_addresses(),
            "upstreams": upstreams,
            "routes": self.route_names().collect::<Vec<_>>(),
            "changes": changes,
            "probes": self.probes,
            "startup": self.startup,
            "interruptionMs": self.interruption_ms,
            "export": export,
        })
    }

    fn record(
        &mut self,
        state: &Admin,
        phase: Phase,
        message: impl Into<String>,
    ) -> Result<(), String> {
        self.phase = phase;
        self.steps.push(Step {
            phase,
            at_millis: now(),
            message: message.into(),
        });
        self.save(state)
    }

    fn save(&self, state: &Admin) -> Result<(), String> {
        let path = directory(state).join(format!("{}.json", self.id));
        write_atomic(
            &path,
            &serde_json::to_vec(self).map_err(|_| "Could not encode migration journal.")?,
        )
        .map_err(|_| "Could not save migration journal.".into())
    }
}

fn redact_endpoint(endpoint: &str) -> String {
    endpoint
        .split_once("://")
        .map(|(protocol, value)| {
            let authority = value.split(['/', '?', '#']).next().unwrap_or("");
            format!(
                "{protocol}://{}",
                authority.rsplit('@').next().unwrap_or("")
            )
        })
        .unwrap_or_default()
}

fn directory(state: &Admin) -> PathBuf {
    state.history.root().join("migrations")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn read_job(state: &Admin, id: &str) -> Result<Job, String> {
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Migration not found.".into());
    }
    let data = std::fs::read(directory(state).join(format!("{id}.json")))
        .map_err(|_| "Migration not found.")?;
    serde_json::from_slice(&data).map_err(|_| "Migration journal is unreadable.".into())
}

fn jobs(state: &Admin) -> Vec<Job> {
    let mut all = Vec::new();
    if let Ok(entries) = std::fs::read_dir(directory(state)) {
        for file in entries.flatten() {
            let path = file.path();
            if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
                if let Some(id) = path.file_stem().and_then(|stem| stem.to_str()) {
                    if let Ok(job) = read_job(state, id) {
                        all.push(job);
                    }
                }
            }
        }
    }
    all.sort_by_key(|job| std::cmp::Reverse(job.steps.first().map(|step| step.at_millis)));
    all
}

fn sources() -> Result<BTreeMap<String, Source>, String> {
    let mut approved: BTreeMap<String, Source> = match std::env::var_os("PINGHUB_MIGRATION_SOURCES")
    {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|_| "The approved source file could not be read.")?;
            serde_json::from_str(&text).map_err(|_| "The approved source file is invalid.")?
        }
        None => BTreeMap::new(),
    };
    let mut known: Vec<(&str, PathBuf, Option<PathBuf>)> = Vec::new();
    if cfg!(unix) {
        for (kind, path, tool) in [
            ("nginx", "/etc/nginx/nginx.conf", Some("/usr/sbin/nginx")),
            ("caddy", "/etc/caddy/Caddyfile", Some("/usr/bin/caddy")),
            ("caddy", "/etc/caddy/caddy.json", None),
            ("traefik", "/etc/traefik/traefik.yml", None),
            ("apache", "/etc/apache2/apache2.conf", None),
            ("apache", "/etc/httpd/conf/httpd.conf", None),
            ("tomcat", "/etc/tomcat/server.xml", None),
            ("tomcat", "/etc/tomcat11/server.xml", None),
            ("tomcat", "/etc/tomcat10/server.xml", None),
        ] {
            known.push((
                kind,
                PathBuf::from(path),
                tool.map(PathBuf::from).filter(|path| path.is_file()),
            ));
        }
    }
    if let Some(base) = std::env::var_os("CATALINA_BASE")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        known.push(("tomcat", base.join("conf").join("server.xml"), None));
    }
    for (index, (kind, config, inspect_binary)) in known.into_iter().enumerate() {
        if config.is_file() && approved.values().all(|source| source.config != config) {
            approved
                .entry(format!("local-{kind}-{}", index + 1))
                .or_insert_with(|| Source {
                    kind: kind.into(),
                    config,
                    inspect_binary,
                    unit: None,
                    control: None,
                    probe_ca: None,
                    published_listeners: BTreeMap::new(),
                });
        }
    }
    Ok(approved)
}

async fn index(State(state): State<Arc<Admin>>) -> Response {
    let (sources, registry_error) = match sources() {
        Ok(sources) => (sources, None),
        Err(error) => (BTreeMap::new(), Some(error)),
    };
    Json(serde_json::json!({
        "jobs": jobs(&state).iter().map(|job| job.view(false)).collect::<Vec<_>>(),
        "sources": sources.iter().map(|(id, source)| serde_json::json!({
            "id": id, "kind": source.kind, "unit": source.control().map(|control| control.label()), "config": source.config
        })).collect::<Vec<_>>(),
        "registryError": registry_error,
    })).into_response()
}

async fn detail(State(state): State<Arc<Admin>>, IdPath(id): IdPath<String>) -> Response {
    match read_job(&state, &id) {
        Ok(job) => Json(job.view(true)).into_response(),
        Err(error) => problem(StatusCode::NOT_FOUND, error),
    }
}

fn problem(code: StatusCode, message: impl Into<String>) -> Response {
    (code, Json(msg(message.into()))).into_response()
}

async fn preview(State(state): State<Arc<Admin>>, Json(body): Json<Preview>) -> Response {
    let _guard = state.migration.lock().await;
    let previous = jobs(&state);
    if previous.len() >= MAX_JOBS {
        return problem(
            StatusCode::CONFLICT,
            "Migration history is full. Archive completed journals before creating another plan.",
        );
    }
    let source = match body.source.as_deref() {
        Some(id) => match sources()
            .and_then(|mut sources| sources.remove(id).ok_or("Unknown approved source.".into()))
        {
            Ok(source) if source.kind == body.kind => Some(source),
            Ok(_) => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "The selected source uses a different proxy.",
                )
            }
            Err(error) => return problem(StatusCode::BAD_REQUEST, error),
        },
        None => None,
    };
    let mut job = Job {
        id: match fresh_token() {
            Ok(value) => value[..32].into(),
            Err(_) => return problem(StatusCode::SERVICE_UNAVAILABLE, "Secure randomness unavailable."),
        },
        kind: body.kind,
        source_id: body.source,
        source,
        fingerprint: String::new(),
        files: vec![],
        certificate_references: vec![],
        phase: Phase::Discovering,
        steps: vec![],
        checks: vec![],
        blockers: vec![],
        imported: None,
        before: None,
        candidate: None,
        probes: body.probes,
        startup: None,
        source_stopped: false,
        cutover_started: None,
        interruption_ms: None,
    };
    let result = async {
        std::fs::create_dir_all(directory(&state))
            .map_err(|_| "Could not open migration history.")?;
        job.record(&state, Phase::Discovering, "Reading the selected source")?;
        let text = match &job.source {
            Some(source) => inspect(source).await,
            None => Ok(body.config),
        };
        review(&state, &mut job, text, &body.host, &body.listen).await;
        let phase = if job.blockers.is_empty() {
            Phase::Reviewing
        } else {
            Phase::Blocked
        };
        let message = if phase == Phase::Reviewing {
            "Plan ready for review"
        } else {
            "Resolve the listed items before applying this plan"
        };
        job.record(&state, phase, message)
    }
    .await;
    match result {
        Ok(()) => (StatusCode::CREATED, Json(job.view(true))).into_response(),
        Err(error) => problem(StatusCode::INTERNAL_SERVER_ERROR, error),
    }
}

async fn review(
    state: &Arc<Admin>,
    job: &mut Job,
    text: Result<String, String>,
    host: &str,
    listen: &str,
) {
    let mut imported = match text.and_then(|text| {
        job.fingerprint = digest(&text);
        if job.kind == "nginx" {
            job.certificate_references = pinghub_config::nginx_certificate_references(&text);
            job.files = text
                .lines()
                .filter_map(|line| {
                    line.strip_prefix("# configuration file ")?
                        .strip_suffix(':')
                        .map(str::to_owned)
                })
                .take(64)
                .collect();
        }
        let translated = translate(&job.kind, &text, host, listen);
        if translated.is_err() && job.kind == "nginx" {
            job.imported = pinghub_config::partial_nginx_import(&text);
        }
        translated
    }) {
        Ok(config) => config,
        Err(error) => {
            job.blockers.push(error);
            return;
        }
    };
    if let Some(source) = &job.source {
        for (listener, published) in &source.published_listeners {
            let Some(entry) = imported.entry_points.get_mut(listener) else {
                job.blockers.push(format!(
                    "A published port maps to unknown listener {listener}."
                ));
                continue;
            };
            match parse_listen(published) {
                Some(address) if address.port() != 0 => entry.address = address.to_string(),
                _ => job
                    .blockers
                    .push("The source has an invalid published listener address.".into()),
            }
        }
    }
    let before = state.snapshot.load().config.clone();
    let merged = merge(
        &before,
        &imported,
        &format!("migration-{}", &job.id[..8]),
        &job.kind,
    );
    job.imported = Some(imported);
    let (candidate, probe_names) = match merged {
        Ok(merged) => merged,
        Err(error) => {
            job.blockers.push(error);
            return;
        }
    };
    job.before = Some(before);
    job.candidate = Some(candidate.clone());
    job.checks
        .push("Candidate configuration validated; existing routes preserved.".into());
    let imported = job.imported.as_ref().unwrap();
    match stage_certificates(state, imported, &job.probes) {
        Ok(records) if !records.is_empty() => job.checks.push("An installed Pinghub certificate covers each HTTPS probe. Staging verifies the certificates against the selected trust store.".into()),
        Ok(_) => {},
        Err(error) => job.blockers.push(error),
    }
    if let Err(error) = validate_probes(&candidate, &probe_names, &job.probes) {
        job.blockers.push(error);
    }
    if job.kind == "tomcat" {
        job.checks
            .push("Tomcat remains running as the upstream.".into());
        return;
    }
    let Some(control) = job.source.as_ref().and_then(Source::control) else {
        job.blockers
            .push("Select an operator-approved, dedicated proxy service to enable cutover.".into());
        return;
    };
    match control.confirm(&job.moved_addresses()).await {
        Ok(startup) => {
            job.checks
                .push("The selected source owns the reviewed listeners.".into());
            job.startup = Some(startup);
        }
        Err(error) => job.blockers.push(error),
    }
}

fn merge(
    before: &Config,
    imported: &Config,
    prefix: &str,
    kind: &str,
) -> Result<(Config, BTreeMap<String, Vec<String>>), String> {
    let mut candidate = before.clone();
    let mut probe_names = BTreeMap::new();
    for (name, entry) in &imported.entry_points {
        let address =
            parse_listen(&entry.address).ok_or_else(|| "Imported listener is invalid.")?;
        let overlaps = before.entry_points.iter().find(|(_, existing)| {
            parse_listen(&existing.address).is_some_and(|old| binds_overlap(address, old))
        });
        if let Some((old_name, existing)) = overlaps {
            if kind != "tomcat"
                || entry != existing
                || before.http.routers.values().any(|route| {
                    route.entry_points.is_empty() || route.entry_points.contains(old_name)
                })
            {
                return Err(format!(
                    "Listener {} conflicts with existing Pinghub listener {}.",
                    entry.address, old_name
                ));
            }
            probe_names.insert(name.clone(), vec![old_name.clone()]);
            continue;
        }
        if before
            .http
            .routers
            .values()
            .any(|route| route.entry_points.is_empty())
        {
            return Err("Assign explicit listeners to existing catch-all Pinghub routes before importing a listener.".into());
        }
        let mut entry = entry.clone();
        if let Some(redirect) = entry
            .http
            .redirections
            .as_mut()
            .and_then(|redirections| redirections.entry_point.as_mut())
        {
            redirect.to = format!("{prefix}-{}", redirect.to);
        }
        let new_name = format!("{prefix}-{name}");
        candidate.entry_points.insert(new_name.clone(), entry);
        probe_names.insert(name.clone(), vec![new_name]);
    }
    for (name, service) in &imported.http.services {
        if service.weighted.is_some() {
            return Err("Weighted service relationships require manual review.".into());
        }
        candidate
            .http
            .services
            .insert(format!("{prefix}-{name}"), service.clone());
    }
    for (name, middleware) in &imported.http.middlewares {
        candidate
            .http
            .middlewares
            .insert(format!("{prefix}-{name}"), middleware.clone());
    }
    for (name, route) in &imported.http.routers {
        let mut route = route.clone();
        route.service = format!("{prefix}-{}", route.service);
        route.entry_points = if route.entry_points.is_empty() {
            probe_names.values().flatten().cloned().collect()
        } else {
            route
                .entry_points
                .iter()
                .flat_map(|entry| probe_names.get(entry).into_iter().flatten().cloned())
                .collect()
        };
        for middleware in &mut route.middlewares {
            *middleware = format!("{prefix}-{middleware}");
        }
        candidate
            .http
            .routers
            .insert(format!("{prefix}-{name}"), route);
    }
    checked_config(candidate.clone())
        .map_err(|_| "Imported routes did not pass Pinghub validation.")?;
    Ok((candidate, probe_names))
}

fn binds_overlap(left: SocketAddr, right: SocketAddr) -> bool {
    left.port() == right.port()
        && (left.ip() == right.ip() || left.ip().is_unspecified() || right.ip().is_unspecified())
}

fn validate_probes(
    config: &Config,
    names: &BTreeMap<String, Vec<String>>,
    probes: &[Probe],
) -> Result<(), String> {
    if probes.is_empty() || probes.len() > 64 {
        return Err(
            "Provide between 1 and 64 GET probes covering all imported routes and listeners."
                .into(),
        );
    }
    let compiled = compile(config, 0);
    let mut covered = BTreeSet::new();
    for probe in probes {
        if !probe
            .host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
            || probe.host.is_empty()
            || probe.host.len() > 253
            || !probe.path.starts_with('/')
            || probe.path.contains('#')
            || probe
                .path
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
            || probe.path.len() > 1024
            || probe.stream.as_deref().is_some_and(|stream| match stream {
                "sse" => probe.status != 200,
                "websocket" => probe.status != 101,
                _ => true,
            })
            || probe.status != 101 && !(200..500).contains(&probe.status)
            || (300..400).contains(&probe.status) && probe.location.is_none()
        {
            return Err(
                "A probe has an invalid hostname, path, status, or redirect location.".into(),
            );
        }
        let Some(entry) = names.get(&probe.listener).and_then(|names| names.first()) else {
            return Err("A probe references an unknown imported listener.".into());
        };
        let (path, query) = probe.path.split_once('?').unwrap_or((&probe.path, ""));
        let request = pinghub_match::Request {
            host: &probe.host,
            path,
            query,
            method: "GET",
            client_ip: LOOPBACK,
            headers: &[] as &[(String, String)],
        };
        if let Some(route) = compiled.routers.iter().find(|route| {
            (route.all_entry_points || route.entry_points.contains(entry))
                && pinghub_match::matches(&route.expr, &request)
        }) {
            covered.insert((entry.clone(), route.name.to_string()));
        } else if config
            .entry_points
            .get(entry)
            .is_some_and(|entry| entry.http.redirections.is_some())
        {
            covered.insert((entry.clone(), String::new()));
        } else {
            return Err("A probe does not match any imported route.".into());
        }
    }
    for entry in names.values().flatten() {
        if !covered.iter().any(|(listener, _)| listener == entry)
            || compiled.routers.iter().any(|route| {
                route.entry_points.contains(entry)
                    && !covered.contains(&(entry.clone(), route.name.to_string()))
            })
        {
            return Err("Add probes so each imported route and listener is exercised.".into());
        }
    }
    Ok(())
}

async fn inspect(source: &Source) -> Result<String, String> {
    if !source.config.is_absolute() {
        return Err("Approved configuration paths must be absolute.".into());
    }
    if let Some(binary) = &source.inspect_binary {
        if !binary.is_absolute() {
            return Err("The source inspection executable must be an absolute path.".into());
        }
        let mut command = Command::new(binary);
        match source.kind.as_str() {
            "nginx" => {
                command.arg("-T").arg("-c").arg(&source.config);
            }
            "caddy" => {
                command
                    .arg("adapt")
                    .args(["--adapter", "caddyfile", "--config"])
                    .arg(&source.config);
            }
            _ => return Err("This source accepts an effective configuration export.".into()),
        }
        return stdout(command, "Source configuration inspection failed.", 15).await;
    }
    let metadata = tokio::fs::metadata(&source.config)
        .await
        .map_err(|_| "Source configuration is unreadable.")?;
    if !metadata.is_file() || metadata.len() > MAX_SOURCE {
        return Err(
            "The approved source must be a regular configuration file within the import limit."
                .into(),
        );
    }
    tokio::fs::read_to_string(&source.config)
        .await
        .map_err(|_| "Source configuration is unreadable.".into())
}

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

async fn run(mut command: Command, message: &str, seconds: u64) -> Result<Output, String> {
    pinghub_private::strip_secrets(command.as_std_mut());
    command.kill_on_drop(true).stdin(Stdio::null());
    let output = tokio::time::timeout(Duration::from_secs(seconds), command.output())
        .await
        .map_err(|_| format!("{message} Command timed out."))?
        .map_err(|_| message.to_owned())?;
    if !output.status.success() || output.stdout.len() > MAX_SOURCE as usize {
        return Err(message.into());
    }
    Ok(output)
}

pub(crate) async fn stdout(
    command: Command,
    message: &str,
    seconds: u64,
) -> Result<String, String> {
    String::from_utf8(run(command, message, seconds).await?.stdout).map_err(|_| message.into())
}

pub(crate) fn systemctl(unit: &str, user: bool, action: &str) -> Result<Command, String> {
    if !cfg!(target_os = "linux")
        || !unit.ends_with(".service")
        || unit.starts_with('-')
        || !unit
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@-".contains(&byte))
    {
        return Err("The approved service must be an exact systemd unit.".into());
    }
    let mut command = Command::new("systemctl");
    if user {
        command.arg("--user");
    }
    command.args(["--no-pager", "--no-ask-password", action, "--", unit]);
    Ok(command)
}

async fn unit_state(unit: &str, user: bool) -> Result<BTreeMap<String, String>, String> {
    let output = stdout(
        systemctl(unit, user, "show")?,
        "Could not read the approved systemd unit.",
        6,
    )
    .await?;
    Ok(output
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.into(), v.into()))
        .collect())
}

pub(crate) async fn verify_owner(
    unit: &str,
    user: bool,
    addresses: &[String],
) -> Result<String, String> {
    let unit_state = unit_state(unit, user).await?;
    let value = |key| unit_state.get(key).map(String::as_str).unwrap_or("");
    if value("Id") != unit
        || value("ActiveState") != "active"
        || !matches!(value("UnitFileState"), "enabled" | "disabled")
        || value("CanStop") != "yes"
        || value("TriggeredBy") != ""
    {
        return Err("The selected unit must be active, directly controllable, and have a reversible startup policy.".into());
    }
    let group = value("ControlGroup");
    if group.is_empty() || group == "/" {
        return Err("Could not verify the source unit's process group.".into());
    }
    let mut command = Command::new("ss");
    command.args(["-H", "-l", "-n", "-t", "-u", "-p"]);
    let sockets = stdout(command, "Could not inspect the current listener owners.", 6).await?;
    let mut found = BTreeSet::new();
    for line in sockets.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(local) = fields.get(4) else {
            continue;
        };
        let Some((ip, port)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let pids: Vec<u32> = line
            .match_indices("pid=")
            .filter_map(|(index, _)| {
                line[index + 4..]
                    .split(|ch: char| !ch.is_ascii_digit())
                    .next()?
                    .parse()
                    .ok()
            })
            .collect();
        let mut owners = Vec::new();
        for pid in pids {
            let cgroup = tokio::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .await
                .unwrap_or_default();
            let owned = cgroup
                .lines()
                .any(|line| line.rsplit_once(':').is_some_and(|(_, path)| path == group));
            owners.push(owned);
        }
        let matches_address = addresses.iter().find(|address| {
            parse_listen(address).is_some_and(|bind| {
                bind.port() == port
                    && (ip == bind.ip().to_string()
                        || ip == format!("[{}]", bind.ip())
                        || ip == "*" && bind.ip().is_unspecified())
            })
        });
        if let Some(address) = matches_address {
            if fields[0] != "tcp" || owners.is_empty() || owners.contains(&false) {
                return Err(format!(
                    "Listener {address} does not belong exclusively to {unit}."
                ));
            }
            found.insert(address);
        } else if owners.contains(&true) {
            return Err("The source also owns a listener outside the reviewed plan.".into());
        }
    }
    if found.len() != addresses.len() {
        return Err("Could not verify ownership of every reviewed listener. Check service privileges and bind addresses.".into());
    }
    Ok(value("UnitFileState").into())
}

async fn start(State(state): State<Arc<Admin>>, IdPath(id): IdPath<String>) -> Response {
    let _job_gate = state.migration.lock().await;
    let mut job = match read_job(&state, &id) {
        Ok(job) => job,
        Err(error) => return problem(StatusCode::NOT_FOUND, error),
    };
    if job.phase != Phase::Reviewing || another_running(&state, &id) {
        return problem(
            StatusCode::CONFLICT,
            "This plan cannot start in its current state.",
        );
    }
    if let Err(error) = job.record(
        &state,
        Phase::Staging,
        "Starting isolated candidate listeners",
    ) {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, error);
    }
    let response = (StatusCode::ACCEPTED, Json(job.view(true))).into_response();
    let state = state.clone();
    state.clone().spawn_transaction(async move {
        if let Err(error) = perform(&state, &mut job).await {
            tracing::warn!(job = %job.id, %error, "migration stopped");
            let _gate = state.migration.lock().await;
            if read_job(&state, &job.id).is_ok_and(|job| job.phase == Phase::Cancelled) {
                return;
            }
            if job.cutover_started.is_none() {
                let _ = job.record(&state, Phase::Failed, error);
                return;
            }
            let _ = job.record(&state, Phase::Reverting, error);
            drop(_gate);
            finish_recovery(&state, &mut job).await;
        }
    });
    response
}

fn another_running(state: &Admin, id: &str) -> bool {
    jobs(state).iter().any(|job| {
        job.id != id && (job.phase.in_progress() || job.phase == Phase::RecoveryRequired)
    })
}

async fn cancel(State(state): State<Arc<Admin>>, IdPath(id): IdPath<String>) -> Response {
    let _gate = state.migration.lock().await;
    let mut job = match read_job(&state, &id) {
        Ok(job) => job,
        Err(error) => return problem(StatusCode::NOT_FOUND, error),
    };
    if !matches!(job.phase, Phase::Reviewing | Phase::Staging) {
        return problem(StatusCode::CONFLICT, "The plan is no longer cancellable.");
    }
    match job.record(&state, Phase::Cancelled, "Cancelled before moving traffic") {
        Ok(()) => Json(job.view(true)).into_response(),
        Err(error) => problem(StatusCode::INTERNAL_SERVER_ERROR, error),
    }
}

async fn rollback(State(state): State<Arc<Admin>>, IdPath(id): IdPath<String>) -> Response {
    let _gate = state.migration.lock().await;
    let mut job = match read_job(&state, &id) {
        Ok(job) => job,
        Err(error) => return problem(StatusCode::NOT_FOUND, error),
    };
    if !matches!(job.phase, Phase::Successful | Phase::RecoveryRequired)
        || another_running(&state, &id)
    {
        return problem(
            StatusCode::CONFLICT,
            "This migration cannot roll back at present.",
        );
    }
    if let Err(error) = job.record(
        &state,
        Phase::Reverting,
        "Restoring the last verified configuration and startup policy",
    ) {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, error);
    }
    let response = (StatusCode::ACCEPTED, Json(job.view(true))).into_response();
    let state = state.clone();
    state.clone().spawn_transaction(async move { finish_recovery(&state, &mut job).await });
    response
}

async fn perform(state: &Arc<Admin>, job: &mut Job) -> Result<(), String> {
    let before = job
        .before
        .clone()
        .ok_or("Migration has no previous configuration.")?;
    let candidate = job
        .candidate
        .clone()
        .ok_or("Migration has no staged configuration.")?;
    let imported = job
        .imported
        .clone()
        .ok_or("Migration has no imported configuration.")?;
    let addresses = map_addresses(&imported)?;
    let source = job.source.clone();
    let ca = source
        .as_ref()
        .and_then(|source| source.probe_ca.as_deref());
    let control = source
        .as_ref()
        .and_then(Source::control)
        .filter(|_| job.kind != "tomcat");
    let startup = job.startup.clone().unwrap_or_default();

    stage(state, job, &imported).await?;
    {
        let _gate = state.migration.lock().await;
        if read_job(state, &job.id)?.phase != Phase::Staging {
            return Err("Staging stopped before moving traffic.".into());
        }
        job.checks
            .push("Isolated candidate returned the expected routing responses.".into());
        job.save(state)?;
    }
    if let Some(control) = &control {
        probe_all(
            &job.probes,
            &addresses,
            &addresses,
            ca,
            Duration::from_secs(12),
        )
        .await?;
        if control.confirm(&job.moved_addresses()).await? != startup {
            return Err("The old proxy's startup policy changed after review.".into());
        }
    }
    if let Some(source) = &source {
        let current = sources()?.remove(job.source_id.as_deref().unwrap_or_default());
        if current.as_ref() != Some(source) || digest(&inspect(source).await?) != job.fingerprint {
            return Err(
                "The approved source or its effective configuration changed after preview.".into(),
            );
        }
    }
    let _writes = state.write.lock().await;
    if state.snapshot.load().config != before {
        return Err("Pinghub configuration changed after review. Create a new preview.".into());
    }
    {
        let _gate = state.migration.lock().await;
        if read_job(state, &job.id)?.phase != Phase::Staging {
            return Err("The migration had been cancelled.".into());
        }
        job.cutover_started = Some(now());
        job.record(
            state,
            Phase::MovingTraffic,
            "Moving the reviewed listeners to Pinghub",
        )?;
    }
    let outage = if control.is_some() {
        job.probes
            .iter()
            .find(|probe| probe.stream.is_none())
            .and_then(|probe| {
                addresses
                    .get(&probe.listener)
                    .map(|address| watch_cutover(probe.clone(), *address, ca.map(Path::to_owned)))
            })
    } else {
        None
    };
    if let Some(control) = &control {
        control.stop(&startup).await?;
        job.source_stopped = true;
        job.save(state)?;
    }
    if !commit_locked(state, candidate).await.status().is_success() {
        return Err("Pinghub could not reserve and activate the production listeners.".into());
    }
    job.record(state, Phase::Verifying, "Probing production listeners")?;
    probe_all(
        &job.probes,
        &addresses,
        &addresses,
        ca,
        Duration::from_secs(20),
    )
    .await?;
    job.interruption_ms = if let Some((sender, task)) = outage {
        let _ = sender.send(());
        task.await.ok()
    } else {
        None
    };
    if let Some(control) = control {
        if control.is_running(&startup).await? {
            return Err("The old proxy did not stay inactive after traffic moved.".into());
        }
        control.startup(&startup, true).await?;
    }
    job.record(
        state,
        Phase::Successful,
        "Production probes passed; recovery is available",
    )
}

async fn finish_recovery(state: &Arc<Admin>, job: &mut Job) {
    let result = recover(state, job).await;
    let _gate = state.migration.lock().await;
    let record = match result {
        Ok(()) => job.record(
            state,
            Phase::Reverted,
            "Previous configuration and traffic restored",
        ),
        Err(error) => {
            let bound = state.bound.load();
            let details: Vec<_> = job
                .moved_addresses()
                .iter()
                .map(|address| {
                    let ownership = if bound.iter().any(|item| item.address == *address) {
                        "Pinghub listening"
                    } else if std::net::TcpListener::bind(address).is_ok() {
                        "port available"
                    } else {
                        "port occupied"
                    };
                    format!("{address} ({ownership})")
                })
                .collect();
            job.record(
                state,
                Phase::RecoveryRequired,
                format!("{error} Listeners: {}", details.join(", ")),
            )
        }
    };
    if let Err(error) = record {
        tracing::error!(job = %job.id, %error, "could not persist migration recovery");
    }
}

async fn recover(state: &Arc<Admin>, job: &Job) -> Result<(), String> {
    let before = job
        .before
        .clone()
        .ok_or("The saved Pinghub configuration is missing.")?;
    let _writes = state.write.lock().await;
    let live = state.snapshot.load().config.clone();
    if live != before {
        let candidate = job
            .candidate
            .as_ref()
            .ok_or("The reviewed configuration is missing.")?;
        let restored = restore_config(live.clone(), &before, candidate)?;
        if restored != live && !commit_locked(state, restored).await.status().is_success() {
            return Err("Could not restore the saved Pinghub configuration. Check references to the migrated routes and listeners.".into());
        }
    }
    let Some(control) = job
        .source
        .as_ref()
        .and_then(Source::control)
        .filter(|_| job.kind != "tomcat")
    else {
        return Ok(());
    };
    let startup = job
        .startup
        .as_deref()
        .ok_or("The saved startup policy is missing.")?;
    if !control.is_running(startup).await? {
        let listeners = job.moved_addresses();
        let deadline = Instant::now() + Duration::from_secs(12);
        while listeners
            .iter()
            .any(|address| std::net::TcpListener::bind(address).is_err())
        {
            if Instant::now() >= deadline {
                return Err("At least one production listener is still occupied. The original service remains stopped.".into());
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        control.start(startup).await?;
    }
    control.startup(startup, false).await?;
    if control.confirm(&job.moved_addresses()).await? != startup {
        return Err(
            "Traffic recovered, but the source startup policy did not match the review.".into(),
        );
    }
    let imported = job
        .imported
        .as_ref()
        .ok_or("The original listener map is missing.")?;
    let addresses = map_addresses(imported)?;
    let ca = job
        .source
        .as_ref()
        .and_then(|source| source.probe_ca.as_deref());
    probe_all(
        &job.probes,
        &addresses,
        &addresses,
        ca,
        Duration::from_secs(20),
    )
    .await
}

fn restore_config(mut live: Config, before: &Config, candidate: &Config) -> Result<Config, String> {
    if &live == candidate {
        return Ok(before.clone());
    }
    remove_import(
        &mut live.http.routers,
        &before.http.routers,
        &candidate.http.routers,
        "route",
    )?;
    remove_import(
        &mut live.http.services,
        &before.http.services,
        &candidate.http.services,
        "service",
    )?;
    remove_import(
        &mut live.http.middlewares,
        &before.http.middlewares,
        &candidate.http.middlewares,
        "middleware",
    )?;
    remove_import(
        &mut live.entry_points,
        &before.entry_points,
        &candidate.entry_points,
        "listener",
    )?;
    for migrated in candidate.entry_points.values().filter(|entry| {
        before
            .entry_points
            .values()
            .all(|previous| previous.address != entry.address)
    }) {
        if live
            .entry_points
            .values()
            .any(|entry| entry.address == migrated.address)
        {
            return Err(format!("Another Pinghub listener now uses {}. Resolve the listener conflict before recovery.", migrated.address));
        }
    }
    checked_config(live.clone()).map_err(|_| "New configuration depends on objects introduced by this migration. Resolve those links before recovery.")?;
    Ok(live)
}

fn remove_import<T: PartialEq>(
    live: &mut BTreeMap<String, T>,
    before: &BTreeMap<String, T>,
    candidate: &BTreeMap<String, T>,
    label: &str,
) -> Result<(), String> {
    for (name, reviewed) in candidate
        .iter()
        .filter(|(name, _)| !before.contains_key(*name))
    {
        if let Some(current) = live.get(name) {
            if current != reviewed {
                return Err(format!("The migrated {label} {name} changed after cutover. Review the current configuration before recovery."));
            }
            live.remove(name);
        }
    }
    Ok(())
}

pub async fn reconcile(state: Arc<Admin>) {
    for mut job in jobs(&state) {
        if matches!(job.phase, Phase::Discovering | Phase::Staging) {
            let _ = job.record(
                &state,
                Phase::Failed,
                "Daemon restarted before traffic moved. Create a new preview.",
            );
        } else if matches!(
            job.phase,
            Phase::MovingTraffic | Phase::Verifying | Phase::Reverting
        ) {
            let _ = job.record(
                &state,
                Phase::Reverting,
                "Daemon restarted during cutover; checking configuration and listener ownership",
            );
            finish_recovery(&state, &mut job).await;
        }
    }
}

#[derive(Clone, Copy)]
struct Listener {
    address: SocketAddr,
    tls: bool,
}

fn map_addresses(config: &Config) -> Result<BTreeMap<String, Listener>, String> {
    config
        .entry_points
        .iter()
        .map(|(name, entry)| {
            let address =
                parse_listen(&entry.address).ok_or_else(|| "An imported listener is invalid.")?;
            Ok((
                name.clone(),
                Listener {
                    address,
                    tls: entry.http.tls.is_some(),
                },
            ))
        })
        .collect()
}

fn stage_certificates(
    state: &Admin,
    imported: &Config,
    probes: &[Probe],
) -> Result<Vec<pinghub_acme::CertRecord>, String> {
    let all = state.certs.list();
    let expiry = pinghub_acme::now_unix_public();
    let mut selected = BTreeMap::new();
    for probe in probes {
        if !imported
            .entry_points
            .get(&probe.listener)
            .is_some_and(|entry| entry.http.tls.is_some())
        {
            continue;
        }
        let certificate = all.iter().find(|record| !record.cert_pem.is_empty() && !record.key_pem.is_empty()
            && record.not_after_unix > expiry
            && record.names.iter().any(|name| name.eq_ignore_ascii_case(&probe.host)
                || name.strip_prefix("*.").is_some_and(|suffix| probe.host.split_once('.')
                    .is_some_and(|(_, variant)| variant.eq_ignore_ascii_case(suffix)))))
            .ok_or_else(|| format!("Install a valid certificate in Pinghub for {} before starting an HTTPS migration.", probe.host))?;
        selected.insert(certificate.name.clone(), certificate.clone());
    }
    Ok(selected.into_values().collect())
}

async fn stage(state: &Admin, job: &Job, imported: &Config) -> Result<(), String> {
    // Exercise the very same merged rules, precedence and middleware that will go live.
    let mut candidate = job.candidate.clone().ok_or("Missing merged candidate.")?;
    let public = map_addresses(imported)?;
    let mapped = map_addresses(&candidate)?;
    let names: BTreeMap<_, _> = public.iter().map(|(name, target)| {
        mapped.iter().find(|(_, listener)| listener.address == target.address && listener.tls == target.tls)
            .map(|(key, _)| (name.clone(), key.clone())).ok_or("A reviewed listener is missing from the merged candidate.")
    }).collect::<Result<_, _>>()?;
    candidate.admin.address = reserve_address()?.to_string();
    candidate.certificates_resolvers.clear();
    let mut sockets = Vec::new();
    for entry in candidate.entry_points.values_mut() {
        let reservation = std::net::TcpListener::bind((LOOPBACK, 0))
            .map_err(|_| "Could not reserve an isolated staging listener.")?;
        entry.address = reservation
            .local_addr()
            .map_err(|_| "Isolated staging listener was unavailable.")?
            .to_string();
        sockets.push(reservation);
    }
    let staged = map_addresses(&candidate)?;
    let addresses = names.into_iter().map(|(name, key)| (name, staged[&key])).collect();
    let path = directory(state).join(format!("{}-stage", job.id));
    std::fs::create_dir(&path).map_err(|_| "Could not create isolated staging data.")?;
    let result = async {
        for (index, record) in stage_certificates(state, imported, &job.probes)?
            .into_iter()
            .enumerate()
        {
            let directory = path.join("certs").join("names").join(index.to_string());
            std::fs::create_dir_all(&directory)
                .map_err(|_| "Could not prepare isolated TLS certificates.")?;
            let data = serde_json::to_vec(&record)
                .map_err(|_| "Could not encode the staging certificate.")?;
            write_atomic(&directory.join("meta.json"), &data)
                .map_err(|_| "Could not save the staging certificate.")?;
        }
        let ca = job
            .source
            .as_ref()
            .and_then(|source| source.probe_ca.as_deref());
        stage_with_config(
            &candidate,
            &path,
            &job.probes,
            &public,
            &addresses,
            ca,
            sockets,
        )
        .await
    }
    .await;
    let _ = std::fs::remove_dir_all(path);
    result
}

fn reserve_address() -> Result<SocketAddr, String> {
    std::net::TcpListener::bind((LOOPBACK, 0))
        .and_then(|socket| socket.local_addr())
        .map_err(|_| "Could not allocate a local staging port.".into())
}

async fn stage_with_config(
    candidate: &Config,
    path: &Path,
    probes: &[Probe],
    public: &BTreeMap<String, Listener>,
    addresses: &BTreeMap<String, Listener>,
    ca: Option<&Path>,
    reservations: Vec<std::net::TcpListener>,
) -> Result<(), String> {
    let (yaml, _) = checked_config(candidate.clone())
        .map_err(|_| "The isolated candidate did not validate.")?;
    let config_path = path.join("config.yaml");
    write_atomic(&config_path, yaml.as_bytes())
        .map_err(|_| "Could not save the isolated configuration.")?;
    let executable =
        std::env::current_exe().map_err(|_| "Could not locate the local Pinghub daemon.")?;
    let host_address = reserve_address()?.to_string();
    let mut command = Command::new(executable);
    pinghub_private::strip_secrets(command.as_std_mut());
    command
        .arg("--config")
        .arg(config_path)
        .env_remove("PINGHUB_CONFIG")
        .env_remove("PINGHUB_READY_FILE")
        .env_remove("PINGHUB_ADMIN_PASSWORD_FILE")
        .env_remove("PINGHUB_ADMIN_TOTP_FILE")
        .env_remove("PINGHUB_ADMIN_CODE")
        .env_remove("PINGHUB_ADMIN_SECURE_COOKIE")
        .env_remove("PINGHUB_ADMIN_USER")
        .env_remove("PINGHUB_VIEWER_PASSWORD_FILE")
        .env_remove("PINGHUB_VIEWER_TOTP_FILE")
        .env_remove("PINGHUB_ENGINE_SOCKET")
        .env_remove("PINGHUB_DOCKER_DISCOVERY_HOST")
        .env("PINGHUB_CICD_ENABLED", "false")
        .env("PINGHUB_HOST_ADDRESS", host_address)
        .env("PINGHUB_ADMIN_PASSWORD", fresh_token().map_err(|e| e.to_string())?)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    drop(reservations);
    let mut child = command
        .spawn()
        .map_err(|_| "Could not start the isolated Pinghub daemon.")?;
    let result = probe_all(probes, public, addresses, ca, Duration::from_secs(18)).await;
    if child.try_wait().is_ok_and(|status| status.is_some()) {
        return Err("The isolated Pinghub daemon exited before staging completed.".into());
    }
    let _ = child.kill().await;
    result
}

fn watch_cutover(
    probe: Probe,
    listener: Listener,
    ca: Option<PathBuf>,
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<u64>,
) {
    let (stop, mut done) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut failed = None;
        let mut recovered = 0;
        let map = BTreeMap::new();
        loop {
            let start = now();
            let live = tokio::select! {
                result = probe_one(&probe, listener, listener, ca.as_deref(), &map, &map) => result,
                result = &mut done => return if result.is_ok() { failed.map_or(recovered, |first| now().saturating_sub(first)) } else { recovered },
            };
            if live {
                if let Some(first) = failed.take() {
                    recovered += now().saturating_sub(first);
                }
            } else if failed.is_none() {
                failed = Some(start);
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(125)) => {},
                result = &mut done => return if result.is_ok() { failed.map_or(recovered, |first| now().saturating_sub(first)) } else { recovered },
            }
        }
    });
    (stop, task)
}

async fn probe_all(
    probes: &[Probe],
    public: &BTreeMap<String, Listener>,
    target: &BTreeMap<String, Listener>,
    ca: Option<&Path>,
    budget: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + budget;
    for probe in probes {
        let local = target
            .get(&probe.listener)
            .ok_or("Probe listener disappeared.")?;
        let published = public
            .get(&probe.listener)
            .ok_or("Public listener disappeared.")?;
        while !probe_one(probe, *published, *local, ca, public, target).await {
            if Instant::now() >= deadline {
                return Err(format!(
                    "Probe failed on {} for {}.",
                    probe.listener, probe.host
                ));
            }
            tokio::time::sleep(Duration::from_millis(140)).await;
        }
    }
    Ok(())
}

// RFC 6455 requires a fresh, randomly selected 16-byte nonce for each handshake.
fn websocket_nonce() -> Option<String> {
    let mut nonce = [0; 16];
    getrandom::getrandom(&mut nonce).ok()?;
    Some(data_encoding::BASE64.encode(&nonce))
}

async fn probe_one(
    probe: &Probe,
    public: Listener,
    target: Listener,
    ca: Option<&Path>,
    public_listeners: &BTreeMap<String, Listener>,
    target_listeners: &BTreeMap<String, Listener>,
) -> bool {
    let mut address = target.address;
    if address.ip().is_unspecified() {
        address.set_ip(if address.is_ipv4() {
            LOOPBACK
        } else {
            Ipv6Addr::LOCALHOST.into()
        });
    }
    let host = &probe.host;
    let port = public.address.port();
    if !public.tls && probe.stream.is_none() {
        return tokio::time::timeout(Duration::from_secs(2), plain_http_probe(probe, port, address))
            .await
            .is_ok_and(|result| result.is_some_and(|(status, location)| {
                status == probe.status
                    && probe_location_matches(probe, &location, public_listeners, target_listeners)
            }));
    }
    let ip = address.ip();
    let ip = if ip.is_ipv4() {
        ip.to_string()
    } else {
        format!("[{ip}]")
    };
    let path = &probe.path;
    let scheme = if public.tls { "https" } else { "http" };
    let mut command = Command::new("curl");
    command
        .args([
            "-q",
            "--noproxy",
            "*",
            "--silent",
            "--max-time",
            "2",
            "--output",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        ])
        .args([
            "--write-out",
            "%{http_code}\\n%header{location}\\n%{size_download}\\n%{content_type}",
            "--connect-to",
        ])
        .arg(format!("{host}:{port}:{ip}:{}", address.port()));
    if let Some(ca) = ca.filter(|_| public.tls) {
        if !ca.is_absolute() {
            return false;
        }
        command.arg("--cacert").arg(ca);
    }
    if probe.stream.as_deref() == Some("sse") {
        command.args(["--no-buffer", "--header", "Accept: text/event-stream"]);
    } else if probe.stream.as_deref() == Some("websocket") {
        let Some(key) = websocket_nonce() else { return false };
        command.args([
            "--http1.1",
            "--header",
            "Connection: Upgrade",
            "--header",
            "Upgrade: websocket",
            "--header",
            "Sec-WebSocket-Version: 13",
            "--header",
            &format!("Sec-WebSocket-Key: {key}"),
        ]);
    }
    command.arg(format!("{scheme}://{host}:{port}{path}"));
    command.kill_on_drop(true).stdin(Stdio::null());
    let started = Instant::now();
    let Ok(Ok(output)) = tokio::time::timeout(Duration::from_secs(3), command.output()).await
    else {
        return false;
    };
    if !output.status.success() && !(probe.stream.is_some() && output.status.code() == Some(28)) {
        return false;
    }
    let Ok(output) = String::from_utf8(output.stdout) else {
        return false;
    };
    let mut fields = output.lines();
    let status = fields.next().unwrap_or("");
    let location = fields.next().unwrap_or("");
    let bytes = fields
        .next()
        .and_then(|bytes| bytes.parse::<u64>().ok())
        .unwrap_or_default();
    let content_type = fields.next().unwrap_or("");
    if probe.stream.is_some() && started.elapsed() < Duration::from_millis(950) {
        return false;
    }
    if probe.stream.as_deref() == Some("sse")
        && (!content_type.starts_with("text/event-stream") || bytes == 0)
    {
        return false;
    }
    status.parse::<u16>() == Ok(probe.status)
        && probe_location_matches(probe, location, public_listeners, target_listeners)
}

async fn plain_http_probe(probe: &Probe, port: u16, address: SocketAddr) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(address).await.ok()?;
    let host = if port == 80 {
        probe.host.clone()
    } else {
        format!("{}:{port}", probe.host)
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
        probe.path
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut response = Vec::with_capacity(1024);
    let mut chunk = [0; 1024];
    let mut start = 0;
    while response.len() < 16 * 1024 {
        let mut scan = start.max(response.len().saturating_sub(3));
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        response.extend_from_slice(&chunk[..read]);
        while let Some(end) = response[scan..].windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            let end = scan + end;
            let headers = String::from_utf8_lossy(&response[start..end]);
            let mut lines = headers.lines();
            let mut status_line = lines.next()?.split_ascii_whitespace();
            if !matches!(status_line.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
                return None;
            }
            let status = status_line.next()?.parse::<u16>().ok()?;
            if (100..200).contains(&status) && status != 101 {
                start = end + 4;
                scan = start;
                continue;
            }
            let location = lines
                .filter_map(|line| line.split_once(':'))
                .find_map(|(name, value)| name.eq_ignore_ascii_case("location").then(|| value.trim()))
                .unwrap_or_default()
                .to_owned();
            return Some((status, location));
        }
    }
    None
}

fn probe_location_matches(
    probe: &Probe,
    location: &str,
    public_listeners: &BTreeMap<String, Listener>,
    target_listeners: &BTreeMap<String, Listener>,
) -> bool {
    let host = &probe.host;
    probe.location.as_deref().is_none_or(|expected| {
        expected == location
            || target_listeners.iter().any(|(name, target)| {
                let Some(public) = public_listeners.get(name) else {
                    return false;
                };
                if target.address.port() == public.address.port() {
                    return false;
                }
                let scheme = if target.tls { "https" } else { "http" };
                let temporary = format!("{scheme}://{host}:{}", target.address.port());
                let destination = if matches!(
                    (public.tls, public.address.port()),
                    (true, 443) | (false, 80)
                ) {
                    format!("{scheme}://{host}")
                } else {
                    format!("{scheme}://{host}:{}", public.address.port())
                };
                location.strip_prefix(&temporary).is_some_and(|suffix| {
                    suffix.starts_with('/') && expected == format!("{destination}{suffix}")
                })
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_probes_use_independent_nonces() {
        let first = websocket_nonce().unwrap();
        assert_eq!(data_encoding::BASE64.decode(first.as_bytes()).unwrap().len(), 16);
        assert_ne!(first, websocket_nonce().unwrap());
    }

    #[tokio::test]
    async fn plain_http_probe_uses_the_status_after_early_hints() {
        let listener = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 512];
            assert_ne!(socket.read(&mut request).await.unwrap(), 0);
            socket
                .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </bundle.css>; rel=preload\r\n\r\nHTTP/1.1 308 Permanent Redirect\r\nLocation: https://edge.test/new\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let probe = Probe {
            listener: "web".into(),
            host: "edge.test".into(),
            path: "/old".into(),
            status: 308,
            location: Some("https://edge.test/new".into()),
            stream: None,
        };
        assert_eq!(
            plain_http_probe(&probe, address.port(), address).await,
            Some((308, "https://edge.test/new".into()))
        );
        origin.await.unwrap();
    }
}
