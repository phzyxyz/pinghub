//! Admin routes for sites, project image CDNs, project file CDNs, objects, quotas, insights, and stacks.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use pinghub_config::{LoadBalancer, Router as RouteSpec, RouterTls, Service, UpstreamServer};
use pinghub_host::{system, Bucket, Quota, Share, Site, Stack};
use pinghub_supervisor::{Desired, Instances, Kind, ServiceSpec};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::Admin;

pub fn routes(router: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    router
        .route("/api/insights", get(insights))
        .route("/api/sites", get(sites).post(save_site))
        .route("/api/sites/{name}", axum::routing::delete(delete_site))
        .route("/api/sites/{name}/file", put(site_file))
        .route("/api/sites/{name}/archive", post(site_zip))
        .route("/api/sites/{name}/rollback", post(rollback_site))
        .route("/api/shares", get(shares).post(save_share))
        .route("/api/shares/{name}", axum::routing::delete(delete_share))
        .route("/api/shares/{name}/file", put(share_file))
        .route("/api/images", get(images))
        .route("/api/images/{name}", put(put_image).delete(delete_image))
        .route("/api/buckets", get(buckets).post(save_bucket))
        .route("/api/buckets/{name}", axum::routing::delete(delete_bucket))
        .route("/api/buckets/{name}/object", put(put_object).delete(delete_object))
        .route("/api/storage/keys", get(keys).post(rotate_keys))
        .route("/api/quotas", get(quotas).put(set_quota))
        .route("/api/stacks", get(stacks))
        .route("/api/stacks/runtimes", get(runtimes))
        .route("/api/stacks/{name}", put(save_stack).delete(delete_stack))
        .route("/api/stacks/{name}/plan", post(plan_stack))
        .route("/api/stacks/{name}/apply", post(apply_stack))
        .route("/api/stacks/{name}/rollback", post(rollback_stack))
        .route("/api/image-cdns", get(image_cdns).post(save_image_cdn))
        .route("/api/image-cdns/{name}", axum::routing::delete(delete_image_cdn))
        .route("/api/image-cdns/{name}/asset", put(put_image_asset).delete(delete_image_asset))
        .route("/api/image-cdns/{name}/archive", post(image_zip))
        .route("/api/image-cdns/{name}/purge", post(purge_images))
        .route("/api/image-cdns/{name}/sign", post(sign_image))
        .route("/api/file-cdns", get(file_cdns).post(save_file_cdn))
        .route("/api/file-cdns/{name}", axum::routing::delete(delete_file_cdn))
        .route("/api/file-cdns/{name}/asset", put(put_file_asset).delete(delete_file_asset))
        .route("/api/file-cdns/{name}/archive", post(file_zip))
        .route("/api/file-cdns/{name}/sign", post(sign_file))
}

#[derive(Deserialize)]
struct InsightsQuery {
    history: Option<bool>,
    connections: Option<bool>,
}

async fn insights(State(state): State<Arc<Admin>>, Query(query): Query<InsightsQuery>) -> Response {
    let key = (query.history.unwrap_or(true), query.connections.unwrap_or(true));
    let mut cache = state.insights.lock().await;
    let revision = state.snapshot.load().version;
    if let Some((_, _, body)) = cache.get(&key).filter(|(at, version, _)| *version == revision && at.elapsed() < std::time::Duration::from_secs(2)) {
        return Json(body.as_ref()).into_response();
    }
    let source = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut body = serde_json::to_value(source.metrics.insights_with(key.0, key.1)).unwrap_or(Value::Null);
        if let Some(map) = body.as_object_mut() {
            map.insert("system".into(), serde_json::to_value(system()).unwrap_or(Value::Null));
            map.insert("host".into(), json!(source.host.addr()));
        }
        body
    }).await;
    match result {
        Ok(body) => {
            let body = Arc::new(body);
            cache.insert(key, (std::time::Instant::now(), revision, body.clone()));
            Json(body.as_ref()).into_response()
        }
        Err(_) => fail("Telemetry sampling was interrupted.".into()),
    }
}

async fn sites(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(state.host.list_sites())
}

async fn save_site(State(state): State<Arc<Admin>>, Json(body): Json<Named<Site>>) -> Response {
    match state.host.upsert_site(&body.name, body.item) {
        Ok(()) => {
            if let Some(site) = state.host.list_sites().into_iter().find(|site| site.name == body.name) {
                {
                    let attached = attach(&state, &format!("site-{}", body.name), &site.site.host, &format!("http://{}", state.host.addr())).await;
                    if !attached.status().is_success() {
                        return route_error("Site saved", attached).await;
                    }
                }
            }
            Json(state.host.list_sites()).into_response()
        }
        Err(error) => fail(error),
    }
}

async fn delete_site(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.host.delete_site(&name) {
        Ok(()) => {
            let result = detach(&state, &format!("site-{name}")).await;
            if !result.status().is_success() { return route_error("Content removed", result).await; }
            Json(state.host.list_sites()).into_response()
        }
        Err(error) => fail(error),
    }
}

async fn site_file(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<PathQuery>, body: Bytes) -> Response {
    let Some(path) = query.path else { return fail("path query is required".into()) };
    match state.host.write_site_file(&name, &path, &body) {
        Ok(()) => Json(state.host.list_sites()).into_response(),
        Err(error) => fail(error),
    }
}

async fn site_zip(State(state): State<Arc<Admin>>, Path(name): Path<String>, body: Bytes) -> Response {
    let host = state.host.clone();
    match tokio::task::spawn_blocking(move || host.import_site_zip(&name, &body)).await {
        Ok(Ok(count)) => Json(json!({ "files": count, "sites": state.host.list_sites() })).into_response(),
        Ok(Err(error)) => fail(error),
        Err(_) => fail("Site publication interrupted.".into()),
    }
}

async fn rollback_site(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.host.rollback_site(&name) {
        Ok(()) => Json(state.host.list_sites()).into_response(),
        Err(error) => fail(error)
    }
}

async fn shares(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(state.host.list_shares())
}

async fn save_share(State(state): State<Arc<Admin>>, Json(body): Json<Named<Share>>) -> Response {
    match state.host.upsert_share(&body.name, body.item) {
        Ok(()) => Json(state.host.list_shares()).into_response(),
        Err(error) => fail(error),
    }
}

async fn delete_share(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.host.delete_share(&name) {
        Ok(()) => Json(state.host.list_shares()).into_response(),
        Err(error) => fail(error),
    }
}

async fn share_file(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<PathQuery>, body: Bytes) -> Response {
    let Some(path) = query.path else { return fail("path query is required".into()) };
    match state.host.write_share_file(&name, &path, &body) {
        Ok(()) => Json(state.host.list_shares()).into_response(),
        Err(error) => fail(error),
    }
}

async fn images(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(json!({ "images": state.host.list_images(), "base": format!("http://{}/img", state.host.addr()) }))
}

async fn put_image(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<ProjectQuery>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let content_type = headers.get(axum::http::header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or("application/octet-stream");
    match state.host.put_image(&name, query.project.as_deref().unwrap_or(""), content_type, &body) {
        Ok(()) => Json(state.host.list_images()).into_response(),
        Err(error) => fail(error),
    }
}

async fn delete_image(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.host.delete_image(&name) {
        Ok(()) => Json(state.host.list_images()).into_response(),
        Err(error) => fail(error),
    }
}

async fn buckets(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    let access = state.host.access_key();
    Json(json!({ "buckets": state.host.list_buckets(), "accessKey": access, "endpoint": format!("http://{}/s3", state.host.addr()) }))
}

async fn save_bucket(State(state): State<Arc<Admin>>, Json(body): Json<Named<Bucket>>) -> Response {
    match state.host.upsert_bucket(&body.name, body.item) {
        Ok(()) => Json(state.host.list_buckets()).into_response(),
        Err(error) => fail(error),
    }
}

async fn delete_bucket(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.host.delete_bucket(&name) {
        Ok(()) => Json(state.host.list_buckets()).into_response(),
        Err(error) => fail(error),
    }
}

async fn put_object(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<PathQuery>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let Some(key) = query.path else { return fail("path query is required".into()) };
    let content_type = headers.get(axum::http::header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or("application/octet-stream");
    match state.host.put_object(&name, &key, content_type, &body) {
        Ok(()) => Json(state.host.list_buckets()).into_response(),
        Err(error) => fail(error),
    }
}

async fn delete_object(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<PathQuery>) -> Response {
    let Some(key) = query.path else { return fail("path query is required".into()) };
    match state.host.delete_object(&name, &key) {
        Ok(()) => Json(state.host.list_buckets()).into_response(),
        Err(error) => fail(error),
    }
}

async fn keys(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    let (access, secret) = state.host.keys();
    Json(json!({ "accessKey": access, "secretKey": secret, "endpoint": format!("http://{}/s3", state.host.addr()) }))
}

async fn rotate_keys(State(state): State<Arc<Admin>>) -> Response {
    match state.host.rotate_keys() {
        Ok((access, secret)) => Json(json!({ "accessKey": access, "secretKey": secret })).into_response(),
        Err(error) => fail(error),
    }
}

async fn quotas(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(state.host.list_quotas())
}

async fn set_quota(State(state): State<Arc<Admin>>, Json(body): Json<QuotaBody>) -> Response {
    match state.host.set_quota(&body.project, body.quota) {
        Ok(()) => Json(state.host.list_quotas()).into_response(),
        Err(error) => fail(error),
    }
}

async fn stacks(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(state.host.list_stacks())
}

async fn runtimes(State(state): State<Arc<Admin>>) -> Response {
    match tokio::task::spawn_blocking(move || state.host.runtimes()).await {
        Ok(info) => Json(info).into_response(),
        Err(_) => fail("Runtime detection was interrupted.".into()),
    }
}

async fn save_stack(State(state): State<Arc<Admin>>, Path(name): Path<String>, headers: axum::http::HeaderMap, Json(stack): Json<Stack>) -> Response {
    let _gate = state.deployment.lock().await;
    if headers.get("if-none-match").is_some_and(|value| value == "*")
        && state.host.stack_inventory().iter().any(|(existing, _)| existing == &name)
    {
        return (StatusCode::PRECONDITION_FAILED, Json(json!({"message":"A service group with this name already exists."}))).into_response();
    }
    if stack.workloads.len() > 16 {
        return fail("A service group supports up to 16 services.".into());
    }
    match state.host.upsert_stack(&name, stack) {
        Ok(()) => Json(state.host.list_stacks()).into_response(),
        Err(error) => fail(error),
    }
}

async fn delete_stack(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    let _gate = state.deployment.lock().await;
    if state.host.list_stacks().iter().any(|s| s.name == name && s.recovery_required) {
        return fail("Recover the interrupted service group before deleting it.".into());
    }
    if let Ok(Some(old)) = state.host.stack_active(&name) {
        if let Err(e) = require_runtime(old.runtime) { return fail(e); }
        let empty = Stack { runtime: old.runtime, project: old.project.clone(), ..Stack::default() };
        if let Err(error) = activate_stack(&state, &name, empty, Some(old)).await { return fail(error); }
    }
    match state.host.delete_stack(&name) {
        Ok(_) => Json(state.host.list_stacks()).into_response(),
        Err(error) => fail(error),
    }
}

async fn plan_stack(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.host.plan_stack(&name) {
        Ok(lines) => Json(json!({ "lines": lines })).into_response(),
        Err(error) => fail(error),
    }
}

async fn apply_stack(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    change_stack(state, name, false).await
}

async fn rollback_stack(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    change_stack(state, name, true).await
}

fn require_runtime(runtime: pinghub_host::StackRuntime) -> Result<(),String> {
    match runtime {
        pinghub_host::StackRuntime::Docker if std::env::var("PINGHUB_DEPLOYMENT_ENGINE").as_deref()!=Ok("docker") =>
            Err("Docker management requires explicit host engine approval.".into()),
        _ => Ok(())
    }
}

async fn change_stack(state: Arc<Admin>, name: String, rollback: bool) -> Response {
    // Finish the transaction even when the browser disconnects.
    let task = state.clone().spawn_transaction(async move {
        let _gate = state.deployment.lock().await;
        if let Some(saved) = state.host.list_stacks().into_iter().find(|s| s.name == name) {
            if let Err(e) = require_runtime(saved.stack.runtime) { return fail(e); }
        }
        let (target, previous, recovering) = match state.host.stage_stack(&name, rollback) {
            Ok(pair) => pair,
            Err(error) => return fail(error),
        };
        if !recovering && target.runtime == pinghub_host::StackRuntime::Native {
            let project = if target.project.is_empty() { &name } else { &target.project };
            for w in &target.workloads {
                if state.supervisor.has_service(project, &w.name) &&
                    !previous.as_ref().is_some_and(|p| p.workloads.iter().any(|active| active.name == w.name)) {
                    if let Err(error) = state.host.finish_stack(&name, false, false) { return fail(error); }
                    return fail(format!("A service named {} already exists outside this service group.", w.name));
                }
            }
        }
        let result = activate_stack(&state, &name, target.clone(), previous.clone()).await
            .and_then(|lines| state.host.finish_stack(&name, rollback, !recovering).map(|_| lines));
        match result {
            Ok(lines) => Json(json!({"lines": lines, "stacks": state.host.list_stacks()})).into_response(),
            Err(error) if recovering => fail(format!("Recovery required. {error}")),
            Err(error) => {
                let restore = previous.unwrap_or_else(|| Stack {
                    runtime: target.runtime, project: target.project.clone(), ..Stack::default()
                });
                let recovery = activate_stack(&state, &name, restore, Some(target)).await
                    .and_then(|_| state.host.finish_stack(&name, false, false));
                match recovery {
                    Ok(()) => fail(format!("{error} Restored the prior runtime.")),
                    Err(reason) => fail(format!("{error} Recovery required. {reason}")),
                }
            }
        }
    });
    task.await.unwrap_or_else(|_| fail("Service group change interrupted. Check recovery status.".into()))
}

async fn activate_stack(state: &Arc<Admin>, name: &str, target: Stack, previous: Option<Stack>) -> Result<Vec<String>, String> {
    let host = state.host.clone();
    let stack_name = name.to_owned();
    let project = if target.project.is_empty() { name.to_owned() } else { target.project.clone() };
    let native = target.runtime == pinghub_host::StackRuntime::Native;
    let stale: Vec<_> = previous.iter().flat_map(|p| &p.workloads)
        .filter(|old| !old.host.is_empty() && !target.workloads.iter().any(|w| w.name == old.name && !w.host.is_empty()))
        .map(|old| format!("stack-{name}-{}", old.name)).collect();
    let report = tokio::task::spawn_blocking(move || host.converge_stack(&stack_name, target, previous))
        .await.map_err(|_| "Runtime task interrupted.")??;
    if native && !report.native.is_empty() && !state.supervisor.list().iter().any(|p| p.name == project) {
        state.supervisor.upsert_project(&project, "stack")?;
    }
    for w in &report.native {
        let lookup = || state.supervisor.list().into_iter().find(|p| p.name == project)
            .and_then(|p| p.services.into_iter().find(|s| s.name == w.name));
        let prior: Vec<_> = lookup().into_iter().flat_map(|s| s.running).map(|i| i.pid).filter(|pid| *pid != 0).collect();
        state.supervisor.upsert_service(&project, &w.name, native_spec(w))?;
        state.supervisor.act(&project, Some(&w.name), if prior.is_empty() { "start" } else { "restart" }, None, None)?;
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let ready = lookup().is_some_and(|s| s.running.len() == w.replicas as usize
                && s.running.iter().all(|p| {
                    // Only services requesting a ready signal emit one. Routed
                    // processes must also pass the TCP probe below.
                    p.pid != 0 && p.status == "online" && (!s.spec.wait_ready || p.ready)
                        && p.uptime_ms >= 500 && !prior.contains(&p.pid)
                }));
            if ready { break; }
            if std::time::Instant::now() >= until { return Err(format!("{} failed process readiness.", w.name)); }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
    }
    for route in &report.routes {
        let endpoint = route.upstream.trim_start_matches("http://");
        let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
        while !matches!(tokio::time::timeout(std::time::Duration::from_secs(1), tokio::net::TcpStream::connect(endpoint)).await, Ok(Ok(_))) {
            if std::time::Instant::now() >= until { return Err(format!("{} did not accept connections.", route.host)); }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
    {
        let _write = state.write.lock().await;
        let mut candidate = state.snapshot.load().config.clone();
        for route in stale {
            if candidate.managed_routes.contains_key(&route) { remove_route(&mut candidate, &route)?; }
        }
        for route in &report.routes {
            update_route(&mut candidate, &route.name, &route.host, &route.upstream)?;
        }
        if candidate != state.snapshot.load().config && !crate::commit_locked(state, candidate).await.status().is_success() {
            return Err("Could not publish the service group routes.".into());
        }
    }
    if native {
        for service in report.remove_native {
            if state.supervisor.has_service(&project, &service) { state.supervisor.delete_service(&project, &service)?; }
        }
    }
    Ok(report.lines)
}

fn native_spec(workload: &pinghub_host::NativeWorkload) -> ServiceSpec {
    let mut spec = ServiceSpec::default();
    spec.kind = Kind::Worker;
    spec.script = workload.script.clone();
    spec.args = workload.args.clone();
    spec.cwd = workload.cwd.clone();
    spec.env = workload.env.clone();
    spec.instances = Instances::Fixed(workload.replicas.max(1));
    spec.desired = Desired::Online;
    spec.autorestart = true;
    spec
}

pub(crate) async fn attach(state: &Arc<Admin>, name: &str, host: &str, upstream: &str) -> Response {
    attach_restoring(state, name, host, upstream, None).await
}

pub(crate) async fn attach_restoring(state: &Arc<Admin>, name: &str, host: &str, upstream: &str, saved: Option<&RouteSpec>) -> Response {
    if host.trim().is_empty() { return detach(state, name).await; }
    let _guard = state.write.lock().await;
    attach_locked(state, name, host, upstream, saved, "", "").await
}

// Caller holds the configuration writer through ownership checks and commit.
pub(super) async fn attach_locked(state: &Arc<Admin>, name: &str, host: &str, upstream: &str,
    saved: Option<&RouteSpec>, resolver: &str, email: &str) -> Response {
    let mut config = state.snapshot.load().config.clone();
    let host = pinghub_match::normalize_host(host);
    if host.is_empty() || host.len() > 253 || host.split('.').any(|label| {
        label.is_empty() || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') ||
            label.starts_with('-') || label.ends_with('-')
    }) {
        return fail("Enter a valid hostname for the attached route.".into());
    }
    let result = update_route(&mut config, name, &host, upstream).and_then(|_| {
        if saved.is_some() { return Ok(()); }
        choose_certificate(state, &mut config, name, &host, resolver, email)
    });
    if let Err(error) = result {
        return (StatusCode::CONFLICT, Json(json!({"message": error}))).into_response();
    }
    if let Some(saved) = saved {
        if saved.service != name || saved.rule != format!("Host(`{host}`)") { return fail("Saved route no longer matches.".into()); }
        config.http.routers.insert(name.to_owned(), saved.clone());
    }
    if config == state.snapshot.load().config { return StatusCode::NO_CONTENT.into_response(); }
    crate::commit_locked(state, config).await
}

/// Preview and attachment share this check. No writes, challenges or issuer calls in preview.
pub(crate) fn choose_certificate(state: &Admin, config: &mut pinghub_config::Config, name: &str,
    host: &str, requested: &str, email: &str) -> Result<(), String> {
    if requested.is_empty() { return Ok(()); }
    let tls = config.http.routers.get_mut(name).and_then(|router| router.tls.as_mut())
        .ok_or("Enable an HTTPS listener before selecting an issuer.")?;
    let resolvers = &mut config.certificates_resolvers;
    let choice = if requested == "@public" {
        // Preserve the first resolver, also used for existing implicit routes and storage.
        let (last, _) = resolvers.last_key_value().ok_or("Configure certificate storage in Config first.")?;
        let key = resolvers.iter().find(|(_, r)| r.acme.ca == "letsencrypt" && r.acme.email == email && r.acme.http_challenge.is_some())
            .map(|(key, _)| key.clone());
        if let Some(key) = key { key } else {
            if resolvers.values().any(|r| r.acme.ca == "letsencrypt") {
                return Err("Select the existing Let's Encrypt issuer or update its account in Config.".into());
            }
            let key = if last.as_str() < "public" { "public".to_string() } else { format!("{last}-public") };
            let storage = resolvers.values().next().unwrap().acme.storage.clone();
            let point = config.entry_points.iter().find(|(_, e)| e.tcp.is_none() && e.http.tls.is_none())
                .ok_or("HTTP-01 needs a plain HTTP listener reachable on public port 80.")?.0.clone();
            let (user, domain) = email.split_once('@').unwrap_or_default();
            if user.is_empty() || !domain.contains('.') || domain.contains('@') || email.len() > 254 ||
                email.bytes().any(|b| !b.is_ascii_graphic()) {
                return Err("Enter a valid email for the ACME account.".into());
            }
            resolvers.insert(key.clone(), pinghub_config::CertResolver { acme: pinghub_config::AcmeConfig {
                ca: "letsencrypt".into(), storage, email: email.into(), dns_challenge: None,
                http_challenge: Some(pinghub_config::HttpChallenge { entry_point: point }),
            }});
            key
        }
    } else { requested.to_owned() };
    let ca = &resolvers.get(&choice).ok_or("Issuer changed. Review the available issuers.")?.acme.ca;
    if ca != "internal" && (pinghub_acme::is_local_name(host) || !host.contains('.')) {
        return Err("Use the private issuer for a local name or IP address.".into());
    }
    if let Some(record) = state.certs.get(host) {
        if !record.cert_pem.is_empty() && record.issuer != *ca {
            return Err("An existing certificate uses a different issuer. Review Certificates before changing trust.".into());
        }
    }
    tls.cert_resolver = Some(choice);
    Ok(())
}

pub(super) fn owned(config: &pinghub_config::Config, name: &str) -> Result<bool, String> {
    let route = config.http.routers.get(name);
    let service = config.http.services.get(name);
    let Some(owner) = config.managed_routes.get(name) else {
        if route.is_some() || service.is_some() {
            return Err(format!("{name} is not managed by this attachment. Resolve the name conflict first."));
        }
        return Ok(false);
    };
    let matches = route.is_some_and(|r| r.service == name && r.rule == format!("Host(`{}`)", owner.host))
        && service.is_some_and(|s| s.weighted.is_none() && s.load_balancer.servers.len() == 1
            && s.load_balancer.servers[0].url == owner.upstream);
    if !matches { return Err(format!("Managed route {name} was edited. Review its host and service before continuing.")); }
    Ok(true)
}

pub(crate) fn update_route(config: &mut pinghub_config::Config, name: &str, host: &str, upstream: &str) -> Result<(), String> {
    let existing = owned(config, name)?;
    let open = |entry: &pinghub_config::EntryPoint| entry.tcp.is_none() &&
        entry.http.redirections.as_ref().and_then(|rule| rule.entry_point.as_ref()).is_none();
    let selected = config.entry_points.get_key_value("websecure").filter(|(_, entry)| open(entry) && entry.http.tls.is_some())
        .or_else(|| config.entry_points.iter().find(|(_, entry)| open(entry) && entry.http.tls.is_some()))
        .or_else(|| config.entry_points.iter().find(|(_, entry)| open(entry)));
    let Some((entry_name, entry)) = selected else {
        return Err("Configure an HTTP or HTTPS listener before attaching a route.".into());
    };
    let rule = format!("Host(`{host}`)");
    if config.http.routers.iter().any(|(existing, route)| {
        existing != name && route.rule == rule && (route.entry_points.is_empty() ||
            config.http.routers.get(name).map_or_else(|| route.entry_points.contains(entry_name),
                |ours| ours.entry_points.is_empty() || ours.entry_points.iter().any(|point| route.entry_points.contains(point))))
    }) {
        return Err("A route already claims this hostname on the selected listener.".into());
    }
    config.managed_routes.insert(name.to_owned(), pinghub_config::ManagedRoute {
        host: host.to_owned(), upstream: upstream.to_owned(),
    });
    if existing {
        config.http.routers.get_mut(name).unwrap().rule = rule;
        config.http.services.get_mut(name).unwrap().load_balancer.servers[0].url = upstream.to_owned();
        return Ok(());
    }
    let resolver = config.certificates_resolvers.keys().next().cloned();
    let tls = entry.http.tls.as_ref().map(|_| RouterTls { cert_resolver: resolver });
    config.http.services.insert(name.to_string(), Service {
        load_balancer: LoadBalancer {
            servers: vec![UpstreamServer { url: upstream.into(), weight: 1 }],
            ..LoadBalancer::default()
        },
        weighted: None,
    });
    let access_policy = config.http.routers.get(name).and_then(|route| route.access_policy.clone());
    config.http.routers.insert(name.to_string(), RouteSpec {
        access_policy,
        rule, entry_points: vec![entry_name.clone()], middlewares: Vec::new(),
        service: name.to_string(), priority: Some(200), tls,
    });
    Ok(())
}

fn remove_route(config: &mut pinghub_config::Config, name: &str) -> Result<bool, String> {
    if !owned(config, name)? { return Ok(false); }
    config.http.routers.remove(name);
    config.http.services.remove(name);
    config.managed_routes.remove(name);
    Ok(true)
}

pub(crate) async fn detach(state: &Arc<Admin>, name: &str) -> Response {
    let _guard = state.write.lock().await;
    detach_locked(state, name).await
}

pub(super) async fn detach_locked(state: &Arc<Admin>, name: &str) -> Response {
    let mut config = state.snapshot.load().config.clone();
    match remove_route(&mut config, name) {
        Ok(true) => crate::commit_locked(state, config).await,
        Ok(false) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => (StatusCode::CONFLICT, Json(json!({"message": error}))).into_response(),
    }
}

async fn image_cdns(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(json!({ "cdns": state.host.list_image_cdns(), "base": format!("http://{}", state.host.addr()) }))
}
async fn save_image_cdn(State(state): State<Arc<Admin>>, Json(body): Json<Named<pinghub_host::ImageCdn>>) -> Response {
    let _ = state.supervisor.upsert_project(&body.item.project, "image cdn");
    match state.host.upsert_image_cdn(&body.name, body.item.clone()) {
        Ok(()) => {
            {
                let attached = attach(&state, &format!("img-{}", body.name), &body.item.host, &format!("http://{}", state.host.addr())).await;
                    if !attached.status().is_success() {
                        return route_error("Image CDN saved", attached).await;
                    }
            }
            Json(state.host.list_image_cdns()).into_response()
        }
        Err(error) => fail(error),
    }
}
async fn delete_image_cdn(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.host.delete_image_cdn(&name) {
        Ok(()) => { let result = detach(&state, &format!("img-{name}")).await;
            if !result.status().is_success() { return route_error("Content removed", result).await; } Json(state.host.list_image_cdns()).into_response() }
        Err(error) => fail(error),
    }
}
async fn put_image_asset(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<PathQuery>, body: Bytes) -> Response {
    let Some(path) = query.path else { return fail("path query is required".into()) };
    match state.host.put_image_asset(&name, &path, &body) {
        Ok(asset) => Json(asset).into_response(),
        Err(error) => fail(error),
    }
}
async fn delete_image_asset(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<PathQuery>) -> Response {
    let Some(path) = query.path else { return fail("path query is required".into()) };
    match state.host.delete_image_asset(&name, &path) { Ok(()) => Json(state.host.list_image_cdns()).into_response(), Err(error) => fail(error) }
}
async fn image_zip(State(state): State<Arc<Admin>>, Path(name): Path<String>, body: Bytes) -> Response {
    match state.host.import_image_zip(&name, &body) { Ok(count) => Json(json!({ "files": count })).into_response(), Err(error) => fail(error) }
}
async fn purge_images(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<PathQuery>) -> Response {
    match state.host.purge_image_cdn(&name, query.path.as_deref()) { Ok(removed) => Json(json!({ "removed": removed })).into_response(), Err(error) => fail(error) }
}
async fn sign_image(State(state): State<Arc<Admin>>, Path(name): Path<String>, Json(body): Json<SignBody>) -> Response {
    match state.host.sign_image(&name, &body.path, body.seconds.unwrap_or(3600)) {
        Ok(path) => Json(json!({ "url": format!("http://{}{path}", state.host.addr()) })).into_response(),
        Err(error) => fail(error),
    }
}
async fn file_cdns(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(json!({ "cdns": state.host.list_file_cdns(), "base": format!("http://{}", state.host.addr()) }))
}
async fn save_file_cdn(State(state): State<Arc<Admin>>, Json(body): Json<Named<pinghub_host::FileCdn>>) -> Response {
    let _ = state.supervisor.upsert_project(&body.item.project, "file cdn");
    match state.host.upsert_file_cdn(&body.name, body.item.clone()) {
        Ok(()) => {
            {
                let attached = attach(&state, &format!("file-{}", body.name), &body.item.host, &format!("http://{}", state.host.addr())).await;
                    if !attached.status().is_success() {
                        return route_error("File CDN saved", attached).await;
                    }
            }
            Json(state.host.list_file_cdns()).into_response()
        }
        Err(error) => fail(error),
    }
}
async fn delete_file_cdn(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.host.delete_file_cdn(&name) {
        Ok(()) => { let result = detach(&state, &format!("file-{name}")).await;
            if !result.status().is_success() { return route_error("Content removed", result).await; } Json(state.host.list_file_cdns()).into_response() }
        Err(error) => fail(error),
    }
}
async fn put_file_asset(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<PathQuery>, headers: axum::http::HeaderMap, body: Bytes) -> Response {
    let Some(path) = query.path else { return fail("path query is required".into()) };
    let content_type = headers.get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    match state.host.put_file_asset(&name, &path, content_type, &body) { Ok(asset) => Json(asset).into_response(), Err(error) => fail(error) }
}
async fn delete_file_asset(State(state): State<Arc<Admin>>, Path(name): Path<String>, Query(query): Query<PathQuery>) -> Response {
    let Some(path) = query.path else { return fail("path query is required".into()) };
    match state.host.delete_file_asset(&name, &path) { Ok(()) => Json(state.host.list_file_cdns()).into_response(), Err(error) => fail(error) }
}
async fn file_zip(State(state): State<Arc<Admin>>, Path(name): Path<String>, body: Bytes) -> Response {
    match state.host.import_file_zip(&name, &body) { Ok(count) => Json(json!({ "files": count })).into_response(), Err(error) => fail(error) }
}
async fn sign_file(State(state): State<Arc<Admin>>, Path(name): Path<String>, Json(body): Json<SignBody>) -> Response {
    match state.host.sign_file(&name, &body.path, body.seconds.unwrap_or(3600)) {
        Ok(path) => Json(json!({ "url": format!("http://{}{path}", state.host.addr()) })).into_response(),
        Err(error) => fail(error),
    }
}

async fn route_error(operation: &str, response: Response) -> Response {
    let status = response.status();
    let detail = axum::body::to_bytes(response.into_body(), 64 * 1024).await
        .ok().and_then(|body| serde_json::from_slice::<Value>(&body).ok());
    let message = detail.as_ref().and_then(|value| value.get("message").and_then(Value::as_str))
        .unwrap_or("the configuration was rejected");
    (status, Json(json!({
        "message": format!("{operation}, but Pinghub could not attach its route: {message}."),
        "routeError": detail,
    }))).into_response()
}

fn fail(error: String) -> Response {
    let status = if error.contains("not found") { StatusCode::NOT_FOUND } else { StatusCode::UNPROCESSABLE_ENTITY };
    (status, Json(json!({ "message": error }))).into_response()
}

#[derive(Deserialize)]
struct Named<T> {
    name: String,
    #[serde(flatten)]
    item: T,
}

#[derive(Deserialize)]
struct PathQuery {
    path: Option<String>,
}

#[derive(Deserialize)]
struct ProjectQuery {
    project: Option<String>,
}

#[derive(Deserialize)]
struct QuotaBody {
    project: String,
    #[serde(flatten)]
    quota: Quota,
}

#[derive(Deserialize)]
struct SignBody {
    path: String,
    seconds: Option<u64>,
}
