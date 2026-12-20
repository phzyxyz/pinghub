use rustls_pki_types::pem::PemObject;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use pinghub_config::access::{AccessPolicy, JwtVerifier, JWKS_REFRESH};
use pinghub_config::{CompiledSnapshot, Config};
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::{commit_locked, errors_response, msg, Admin};

const RESPONSE_LIMIT: usize = 64 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_CONCURRENCY: usize = 4;
type HttpsClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Draft {
    version: u64,
    policy: Option<AccessPolicy>,
}

pub(crate) async fn preview(
    State(state): State<Arc<Admin>>,
    Path(name): Path<String>,
    Json(body): Json<Draft>,
) -> Response {
    let _operation = match state.access_preview.try_lock() {
        Ok(operation) => operation,
        Err(_) => {
            return failure(
                StatusCode::CONFLICT,
                "An access policy preview is already running.",
            )
        }
    };
    let snapshot = state.snapshot.load_full();
    let candidate = match draft(&snapshot, &name, &body) {
        Ok(config) => config,
        Err(response) => return response,
    };
    let errors = pinghub_config::validate(&candidate);
    if !errors.is_empty() {
        return errors_response(errors);
    }
    let compiled = pinghub_config::compile_next(&candidate, snapshot.version + 1, &snapshot);
    if let Err(message) = warm_new(&snapshot, &compiled).await {
        return failure(StatusCode::UNPROCESSABLE_ENTITY, message);
    }
    if state.snapshot.load().version != body.version {
        return stale();
    }
    let route = &candidate.http.routers[&name];
    let previous = &snapshot.config.http.routers[&name].access_policy;
    let signing_keys_ready = compiled
        .routers
        .iter()
        .find(|route| route.name.as_ref() == name)
        .and_then(|route| route.access_policy.as_ref()?.jwt.as_ref())
        .map(|jwt| jwt.ready());
    let policy = route.access_policy.as_ref();
    let affected = |old: &AccessPolicy| {
        old.api_keys
            .iter()
            .filter(|(name, key)| {
                policy
                    .and_then(|current| current.api_keys.get(*name))
                    .is_none_or(|next| next != *key)
            })
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>()
    };
    let listeners = if route.entry_points.is_empty() {
        candidate
            .entry_points
            .iter()
            .filter(|(_, entry)| entry.tcp.is_none())
            .map(|(name, _)| name.clone())
            .collect()
    } else {
        route.entry_points.clone()
    };
    let other_routes = candidate
        .http
        .routers
        .iter()
        .filter(|(other, config)| other.as_str() != name && config.service == route.service)
        .map(|(other, _)| other)
        .take(12)
        .collect::<Vec<_>>();
    Json(json!({
        "otherRoutes": other_routes,
        "version": body.version, "route": name, "rule": route.rule, "service": route.service,
        "listeners": listeners, "enabled": policy.is_some(),
        "jwt": policy.and_then(|item| item.jwt.as_ref()).map(|jwt| json!({
            "issuer": jwt.issuer, "audience": jwt.audience, "tokenType": jwt.token_type,
        })),
        "signingKeysReady": signing_keys_ready,
        "keys": policy.map(|item| item.api_keys.keys().cloned().collect::<Vec<_>>()).unwrap_or_default(),
        "changedKeys": previous.as_ref().map(affected).unwrap_or_default(),
        "requiredScopes": policy.map(|item| item.required_scopes.as_slice()).unwrap_or_default(),
        "callerLimit": policy.and_then(|item| item.caller_limit.as_ref()),
    })).into_response()
}

pub(crate) async fn apply(
    State(state): State<Arc<Admin>>,
    Path(name): Path<String>,
    Json(body): Json<Draft>,
) -> Response {
    let _guard = state.write.lock().await;
    let snapshot = state.snapshot.load_full();
    let candidate = match draft(&snapshot, &name, &body) {
        Ok(config) => config,
        Err(response) => return response,
    };
    commit_locked(&state, candidate).await
}

fn draft(snapshot: &CompiledSnapshot, name: &str, body: &Draft) -> Result<Config, Response> {
    if snapshot.version != body.version {
        return Err(stale());
    }
    let mut candidate = snapshot.config.clone();
    let Some(route) = candidate.http.routers.get_mut(name) else {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "This route no longer exists.",
        ));
    };
    route.access_policy.clone_from(&body.policy);
    for (group, approval) in &mut candidate.docker_discovery {
        if crate::docker_discovery::object_name(group) == name {
            approval.access_policy.clone_from(&body.policy);
            break;
        }
    }
    Ok(candidate)
}

fn stale() -> Response {
    failure(
        StatusCode::CONFLICT,
        "Configuration changed. Refresh and preview the route again.",
    )
}

fn failure(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(msg(message))).into_response()
}

pub(crate) async fn warm_new(
    previous: &CompiledSnapshot,
    candidate: &CompiledSnapshot,
) -> Result<(), String> {
    let groups = group(candidate, |jwt| {
        !jwt.ready()
            && !previous.routers.iter().any(|router| {
                router
                    .access_policy
                    .as_ref()
                    .and_then(|policy| policy.jwt.as_ref())
                    .is_some_and(|old| Arc::ptr_eq(old, jwt))
            })
    });
    refresh(groups)
        .await
        .into_iter()
        .next()
        .map_or(Ok(()), |(routes, error)| {
            Err(format!(
                "JWT keys for {} could not be checked. {error}",
                routes.join(", ")
            ))
        })
}

type Group = BTreeMap<String, Vec<(Arc<str>, Arc<JwtVerifier>)>>;

fn group(snapshot: &CompiledSnapshot, include: impl Fn(&Arc<JwtVerifier>) -> bool) -> Group {
    let mut groups = Group::new();
    for route in &snapshot.routers {
        if let Some(jwt) = route
            .access_policy
            .as_ref()
            .and_then(|policy| policy.jwt.as_ref())
            .filter(|jwt| include(jwt))
        {
            groups
                .entry(jwt.settings.jwks_url.clone())
                .or_default()
                .push((route.name.clone(), jwt.clone()));
        }
    }
    groups
}

pub async fn watch_keys(state: Arc<Admin>, mut shutdown: watch::Receiver<bool>) {
    let mut applied = state.applied.subscribe();
    while !*shutdown.borrow() {
        let snapshot = state.snapshot.load_full();
        let enabled = snapshot.routers.iter().any(|route| {
            route
                .access_policy
                .as_ref()
                .is_some_and(|p| p.jwt.is_some())
        });
        let groups = group(&snapshot, |jwt| jwt.refresh_due());
        drop(snapshot);
        tokio::select! {
            result = refresh(groups) => {
                for (routes, error) in result {
                    tracing::warn!(?routes, error, "JWT signing keys could not be refreshed");
                }
            }
            _ = shutdown.changed() => return,
        }
        tokio::select! {
            _ = tokio::time::sleep(JWKS_REFRESH), if enabled => {}
            result = applied.changed() => if result.is_err() { return; },
            _ = shutdown.changed() => return,
        }
    }
}

async fn refresh(groups: Group) -> Vec<(Vec<Arc<str>>, &'static str)> {
    if groups.is_empty() {
        return Vec::new();
    }
    let client = match client() {
        Ok(client) => client,
        Err(message) => {
            return vec![(
                groups
                    .values()
                    .flatten()
                    .map(|(name, _)| name.clone())
                    .collect(),
                message,
            )]
        }
    };
    let mut jobs = JoinSet::new();
    let mut groups = groups.into_iter();
    let mut errors = Vec::new();
    loop {
        while jobs.len() < FETCH_CONCURRENCY {
            let Some((url, routes)) = groups.next() else {
                break;
            };
            let client = client.clone();
            jobs.spawn(async move {
                let response = tokio::time::timeout(FETCH_TIMEOUT, fetch(client, &url))
                    .await
                    .map_err(|_| "The JWKS fetch timed out.")
                    .and_then(|response| response);
                match response {
                    Ok(body) => routes
                        .into_iter()
                        .filter_map(|(name, jwt)| {
                            jwt.replace_keys(&body)
                                .err()
                                .map(|error| (vec![name], error))
                        })
                        .collect(),
                    Err(error) => vec![(routes.into_iter().map(|(name, _)| name).collect(), error)],
                }
            });
        }
        match jobs.join_next().await {
            Some(Ok(result)) => errors.extend(result),
            Some(Err(_)) => errors.push((Vec::new(), "The JWKS fetch was interrupted.")),
            None => return errors,
        }
    }
}

fn client() -> Result<HttpsClient, &'static str> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = std::env::var_os("PINGHUB_JWKS_ROOT_CA") {
        let file = std::io::BufReader::new(
            std::fs::File::open(path).map_err(|_| "Could not open the private JWKS CA.")?,
        );
        let certificates = rustls_pki_types::CertificateDer::pem_reader_iter(file)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "The private JWKS CA is invalid.")?;
        if certificates.is_empty()
            || certificates
                .into_iter()
                .any(|cert| roots.add(cert).is_err())
        {
            return Err("The private JWKS CA is invalid.");
        }
    }
    let config =
        ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions()
            .expect("supported TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(config)
        .https_only()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(connector))
}

async fn fetch(client: HttpsClient, url: &str) -> Result<Vec<u8>, &'static str> {
    let uri: Uri = url.parse().map_err(|_| "The JWKS URL is invalid.")?;
    let response = client
        .get(uri)
        .await
        .map_err(|_| "Could not reach the JWKS HTTPS endpoint.")?;
    if response.status() != StatusCode::OK {
        return Err("The JWKS endpoint must return HTTP 200.");
    }
    let mut body = response.into_body();
    let mut contents = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| "Could not read the JWKS response.")?;
        if let Ok(data) = frame.into_data() {
            if contents.len() + data.len() > RESPONSE_LIMIT {
                return Err("The JWKS response exceeds 64 KiB.");
            }
            contents.extend_from_slice(&data);
        }
    }
    Ok(contents)
}
