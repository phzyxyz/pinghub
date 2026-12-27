use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use pinghub_supervisor::{descendants, process_percent, sample_process, Kind, ProcessSample};
use serde::Serialize;
use serde_json::{json, Value};

use crate::{deployment, msg, workload_exporter, Admin};

const MAX_ROWS: usize = 200;
const CACHE_TTL: Duration = Duration::from_secs(2);

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Workload {
    id: String,
    name: String,
    group: String,
    profile: &'static str,
    state: String,
    routes: Vec<String>,
}

#[derive(Default)]
pub(crate) struct Sampling {
    index: Option<(Instant, u64, Vec<Workload>)>,
    details: HashMap<String, (Instant, Arc<Value>)>,
    process: HashMap<u32, ProcessSample>,
    database: HashMap<String, (Instant, u64)>,
    exporter: HashMap<String, (Instant, workload_exporter::Reading)>,
}

pub fn routes(app: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    app.route("/api/workloads", get(index))
        .route("/api/workloads/{id}", get(detail))
        .route("/api/workloads/{id}/requests", get(requests))
        .route("/api/workloads/{id}/logs", get(crate::workload_logs::history))
        .route("/api/workloads/{id}/logs/stream", get(crate::workload_logs::access_stream))
}

pub(crate) fn process_routes(snapshot: &pinghub_config::CompiledSnapshot, project: &str, service: &str) -> Vec<String> {
    snapshot.config.observe.workload_routes.get(&format!("{project}/{service}"))
        .cloned()
        .unwrap_or_else(|| vec![format!("stack-{project}-{service}")])
        .into_iter()
        .filter(|name| snapshot.config.http.routers.contains_key(name))
        .take(64)
        .collect()
}

async fn requests(State(state): State<Arc<Admin>>, Path(id): Path<String>) -> Response {
    if !state.metrics.inspector_enabled() {
        return (
            StatusCode::NOT_FOUND,
            Json(msg(
                "Request inspection is disabled in the active configuration.",
            )),
        )
            .into_response();
    }
    let mut sampling = state.workloads.lock().await;
    let Some(row) = sample_index(&state, &mut sampling)
        .await
        .into_iter()
        .find(|row| row.id == id)
    else {
        return (StatusCode::NOT_FOUND, Json(msg("Workload not found."))).into_response();
    };
    let mut events = Vec::new();
    for route in row.routes {
        events.extend(state.metrics.inspected(&route));
    }
    events.sort_unstable_by_key(|item| std::cmp::Reverse(item.at_ms));
    events.truncate(256);
    Json(events).into_response()
}

fn inventory(state: &Admin) -> Vec<Workload> {
    let snapshot = state.snapshot.load_full();
    let mut rows = Vec::new();
    let now = pinghub_observe::now_millis() / 1000;
    let mut health = HashMap::new();
    for peer in state.metrics.upstream_stats() {
        let warning = peer.needs_attention(now);
        let (any_warning, complete) = health.entry(peer.service).or_insert((false, true));
        *any_warning |= warning;
        *complete &= peer.probe.is_some();
    }
    let readiness = |service: &str| {
        let active = snapshot.services.get(service).is_some_and(|s| s.health_check.is_some());
        match health.get(service) {
            Some((true, _)) => "degraded",
            _ if !active => "configured",
            Some((_, true)) => "healthy",
            _ => "checking",
        }
    };
    for (name, routes) in snapshot.config.http.routers.iter() {
        let protocol = snapshot
            .config
            .http
            .services
            .get(&routes.service)
            .map(|service| {
                if service
                    .load_balancer
                    .servers
                    .iter()
                    .any(|server| server.url.starts_with("h2c://"))
                {
                    "grpc"
                } else {
                    "http"
                }
            })
            .unwrap_or("http");
        let profile = snapshot
            .config
            .observe
            .workload_profiles
            .get(name)
            .map(|profile| profile.as_str())
            .unwrap_or_else(|| {
                if ["site-", "img-", "file-"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
                {
                    "static"
                } else {
                    protocol
                }
            });
        if !name.starts_with("deployment-") {
            rows.push(Workload {
                id: format!("route:{name}"),
                name: name.clone(),
                group: "Proxy route".into(),
                profile,
                state: readiness(&routes.service).into(),
                routes: vec![name.clone()],
            });
        }
    }
    for (name, entry) in &snapshot.config.entry_points {
        if entry.tcp.is_some() {
            rows.push(Workload {
                id: format!("tcp:{name}"),
                name: name.clone(),
                group: "TLS tunnel".into(),
                profile: "tcp",
                state: "configured".into(),
                routes: vec![name.clone()],
            });
        }
    }
    for project in state.supervisor.list() {
        for service in project.services {
            let profile = match service.spec.kind {
                Kind::Backend | Kind::Frontend => "http",
                Kind::Database => "database",
                Kind::Cron | Kind::Worker => "worker",
            };
            let key = format!("{}/{}", project.name, service.name);
            let routes = process_routes(&snapshot, &project.name, &service.name);
            let profile = snapshot
                .config
                .observe
                .workload_profiles
                .get(&key)
                .map(|profile| profile.as_str())
                .unwrap_or(profile);
            rows.push(Workload {
                id: format!("process:{}:{}", project.name, service.name),
                name: service.name,
                group: project.name.clone(),
                profile,
                state: service.status,
                routes,
            });
        }
    }
    for (name, profile, status) in deployment::workloads(state) {
        let route_name = format!("deployment-{name}");
        let status = if matches!(status.as_str(), "deployed" | "external")
            && snapshot.config.http.routers.get(&route_name).is_some_and(|r| readiness(&r.service) == "degraded") {
            "degraded".to_owned()
        } else { status };
        let routes = if snapshot.config.http.routers.contains_key(&route_name) {
            vec![route_name]
        } else {
            vec![]
        };
        rows.push(Workload {
            id: format!("deployment:{name}"),
            name,
            group: "Deployment".into(),
            profile,
            state: status,
            routes,
        });
    }
    rows
}

async fn sample_index(state: &Arc<Admin>, sampling: &mut Sampling) -> Vec<Workload> {
    let revision = state.snapshot.load().version;
    if let Some((_, _, rows)) = sampling
        .index
        .as_ref()
        .filter(|(at, version, _)| *version == revision && at.elapsed() < CACHE_TTL)
    {
        return rows.clone();
    }
    let state = state.clone();
    let rows = tokio::task::spawn_blocking(move || inventory(&state))
        .await
        .unwrap_or_default();
    sampling.index = Some((Instant::now(), revision, rows.clone()));
    rows
}

#[derive(serde::Deserialize)]
struct Page {
    offset: Option<usize>,
    profile: Option<String>,
}

async fn index(State(state): State<Arc<Admin>>, Query(page): Query<Page>) -> Response {
    let mut sampling = state.workloads.lock().await;
    let mut rows = sample_index(&state, &mut sampling).await;
    if let Some(profile) = page.profile.filter(|v| !v.is_empty()) {
        rows.retain(|row| row.profile == profile);
    }
    if let Some(offset) = page.offset {
        let total = rows.len();
        let rows: Vec<_> = rows.into_iter().skip(offset).take(MAX_ROWS).collect();
        return Json(json!({"total": total, "rows": rows, "plugins": state.plugins.summaries()})).into_response();
    }
    rows.truncate(MAX_ROWS);
    Json(rows).into_response()
}

async fn detail(State(state): State<Arc<Admin>>, Path(id): Path<String>) -> Response {
    let mut sampling = state.workloads.lock().await;
    sampling
        .details
        .retain(|_, (time, _)| time.elapsed() < CACHE_TTL);
    if let Some((_, view)) = sampling.details.get(&id) {
        return Json(view.as_ref()).into_response();
    }
    let Some(row) = sample_index(&state, &mut sampling)
        .await
        .into_iter()
        .find(|row| row.id == id)
    else {
        return (StatusCode::NOT_FOUND, Json(msg("Workload not found."))).into_response();
    };
    drop(sampling);
    let _permit = match state.sample_limit.try_acquire() {
        Ok(p) => p,
        Err(_) => return (StatusCode::TOO_MANY_REQUESTS, Json(msg("Workload sampling busy. Retry shortly."))).into_response(),
    };
    let hosts: Vec<_> = row.routes.iter().map(String::as_str).collect();
    let proxy =
        (!hosts.is_empty() && row.profile != "tcp").then(|| state.metrics.route_metrics(&hosts));
    let (connections, sessions) = state.metrics.connection_view(Some(&hosts), 60);
    let session_totals = state.metrics.session_totals(&hosts);
    let mut processes = Vec::new();
    let mut exit = None;
    let mut asset_cache = None;
    if let Some(path) = row
        .id
        .strip_prefix("process:")
        .and_then(|path| path.split_once(':'))
    {
        let owned = (path.0.to_owned(), path.1.to_owned());
        let source = state.clone();
        let result =
            tokio::task::spawn_blocking(move || inspect_processes(&source, &owned.0, &owned.1))
                .await;
        if let Ok((mut roots, children, last_exit)) = result {
            let mut sampling = state.workloads.lock().await;
            sampling
                .process
                .retain(|_, previous| previous.at.elapsed() < Duration::from_secs(20));
            for (parent, pid, reading) in children {
                let cpu = sampling
                    .process
                    .insert(pid, reading)
                    .filter(|last| last.cpu <= reading.cpu)
                    .map(|last| process_percent(&last, &reading));
                roots
                    .push(json!({"pid": pid, "parent": parent, "cpu": cpu, "memory": reading.rss}));
            }
            exit = last_exit;
            processes = roots;
        }
    } else if row.profile == "static" {
        if let Some(name) = row.name.strip_prefix("img-") {
            let source = state.clone();
            let name = name.to_string();
            asset_cache = tokio::task::spawn_blocking(move || source.host.list_image_cdns().into_iter()
                .find(|item| item.name == name).map(|item| json!({
                    "hits": item.cdn.hits, "misses": item.cdn.misses, "bytesOut": item.cdn.bytes_out, "files": item.cache_files
                }))).await.ok().flatten();
        }
    }
    let exporter_key = exporter_key(&row);
    let config = state
        .snapshot
        .load()
        .config
        .observe
        .workload_metrics
        .get(&exporter_key)
        .cloned();
    let exported = if let Some(config) = config {
        let reading = workload_exporter::read(&config).await;
        let mut sampling = state.workloads.lock().await;
        reading.map(|value| {
            sampling.exporter.retain(|_, (last, _)| last.elapsed() < Duration::from_secs(60));
            let now = Instant::now();
            let previous = sampling.exporter.get(&row.id);
            let old = |select: fn(&workload_exporter::Reading) -> Option<f64>| {
                previous.and_then(|(_, old)| select(old))
            };
            let seconds = previous.map(|(at, _)| at.elapsed().as_secs_f64()).unwrap_or_default();
            let worker_throughput = processes.iter().filter_map(|process| {
                let pid = process.get("pid")?.as_u64()?.try_into().ok()?;
                let current = *value.workers.get(&pid)?;
                let prior = previous.and_then(|(_, old)| old.workers.get(&pid)).copied();
                Some(json!({"pid": pid, "requestRate": per_second(prior, Some(current), seconds)}))
            }).collect::<Vec<_>>();
            let result = json!({
                "connections": value.connections,
                "operationsPerSecond": per_second(old(|reading| reading.operations), value.operations, seconds),
                "requestsPerSecond": per_second(old(|reading| reading.requests), value.requests, seconds),
                "workers": worker_throughput,
            });
            sampling.exporter.insert(row.id.clone(), (now, value));
            result
        })
    } else {
        None
    };
    let database = if row.profile == "database" && exported.is_none() {
        if let Some(name) = row.id.strip_prefix("deployment:") {
            let counters = deployment::database_counters(&state, name).await;
            let mut sampling = state.workloads.lock().await;
            counters.map(|(connections, transactions)| {
                let now = Instant::now();
                let rate = sampling.database.insert(name.to_owned(), (now, transactions))
                    .filter(|(_, last)| *last <= transactions)
                    .map(|(time, last)| (transactions - last) as f64 / now.duration_since(time).as_secs_f64().max(0.1));
                json!({"connections": connections, "transactions": transactions, "transactionsPerSecond":rate})
            })
        } else {
            None
        }
    } else {
        None
    };
    let view = Arc::new(json!({
        "plugins": state.plugins.summaries(),
        "workload": row, "http": proxy, "processes": processes, "connections": connections,
        "sessions": sessions, "sessionTotals": session_totals, "protocols": state.metrics.protocol_view(Some(&hosts)), "lastExit": exit, "database": database, "exported": exported, "assetCache": asset_cache,
        "inspector": state.metrics.inspector_enabled() && !hosts.is_empty() && row.profile != "tcp",
    }));
    let mut sampling = state.workloads.lock().await;
    if sampling.details.len() < MAX_ROWS {
        sampling.details.insert(id, (Instant::now(), view.clone()));
    }
    Json(view.as_ref()).into_response()
}

fn exporter_key(workload: &Workload) -> String {
    if let Some(path) = workload.id.strip_prefix("process:") {
        path.replace(':', "/")
    } else if workload.id.starts_with("deployment:") {
        format!("deployment/{}", workload.name)
    } else {
        workload.name.clone()
    }
}

fn per_second(previous: Option<f64>, current: Option<f64>, seconds: f64) -> Option<f64> {
    let previous = previous?;
    let current = current?;
    (current >= previous && seconds >= 0.1).then(|| (current - previous) / seconds)
}

fn inspect_processes(
    state: &Admin,
    project: &str,
    service: &str,
) -> (Vec<Value>, Vec<(u32, u32, ProcessSample)>, Option<i32>) {
    let selected = state
        .supervisor
        .list()
        .into_iter()
        .find(|item| item.name == project)
        .and_then(|item| item.services.into_iter().find(|item| item.name == service));
    let Some(selected) = selected else {
        return (vec![], vec![], None);
    };
    let mut roots = Vec::new();
    let mut children = Vec::new();
    for instance in selected.running.iter().take(32) {
        roots.push(json!(instance));
        if children.len() >= 128 {
            continue;
        }
        for (parent, child) in descendants(instance.pid, 128 - children.len()) {
            if let Some(reading) = sample_process(child) {
                children.push((parent, child, reading));
            }
        }
    }
    (roots, children, selected.last_exit)
}
