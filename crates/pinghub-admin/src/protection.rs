use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Query, State, rejection::JsonRejection};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use pinghub_config::{
    AddressSource, CompiledOverrides, ConcurrentOverride, Config, HistoryAudit, Middleware,
    RateOverride, SourceAddresses, SourceOverrides,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Admin, errors_response};

pub(crate) fn routes(app: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    app.route("/api/protection/overrides", axum::routing::get(stats))
        .route("/api/protection/preview", axum::routing::post(preview))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Preview {
    draft: Draft,
    peer: Option<IpAddr>,
    proxy_client: Option<IpAddr>,
    forwarded_for: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "scope", rename_all = "camelCase")]
enum Draft {
    Connection {
        rules: SourceOverrides<ConcurrentOverride>,
        #[serde(default, rename = "trustedPeers")]
        trusted_peers: Vec<String>,
        #[serde(default)]
        tunnel: bool,
    },
    Request {
        rules: SourceOverrides<ConcurrentOverride>,
        #[serde(default, rename = "trustedPeers")]
        trusted_peers: Vec<String>,
    },
    Rate {
        rules: SourceOverrides<RateOverride>,
        #[serde(default, rename = "trustedPeers")]
        trusted_peers: Vec<String>,
    },
}

async fn preview(
    State(state): State<Arc<Admin>>,
    body: Result<Json<Preview>, JsonRejection>,
) -> Response {
    let Json(body) = match body {
        Ok(body) => body,
        Err(error) => return (error.status(), Json(crate::msg(error.body_text()))).into_response(),
    };
    use AddressSource::{ForwardedClient, Peer, ProxyClient};

    let snapshot = state.snapshot.load();
    let addresses = |trusted_peers: &[String], http: bool| {
        let blocked = !trusted_peers.is_empty()
            && body
                .peer
                .is_some_and(|ip| !SourceAddresses::trusts_configured(trusted_peers, ip));
        if blocked {
            return (SourceAddresses::default(), true);
        }
        let proxy_client = body
            .proxy_client
            .filter(|_| body.peer.is_some() && !trusted_peers.is_empty());
        let forwarded_client = http
            .then(|| {
                let sender = proxy_client.or(body.peer)?;
                if body.proxy_client.is_some() && proxy_client.is_none() {
                    return None;
                }
                SourceAddresses::forwarded(
                    &snapshot.trusted_proxies,
                    sender,
                    body.forwarded_for.as_deref()?,
                )
            })
            .flatten();
        (
            SourceAddresses {
                peer: body.peer,
                proxy_client,
                forwarded_client,
            },
            false,
        )
    };
    match body.draft {
        Draft::Connection {
            rules,
            trusted_peers,
            tunnel,
        } => {
            let trusted_peers = if tunnel { &[][..] } else { &trusted_peers[..] };
            let supported = if trusted_peers.is_empty() {
                &[Peer][..]
            } else {
                &[Peer, ProxyClient][..]
            };
            preview_rules(rules, supported, addresses(trusted_peers, false))
        }
        Draft::Request {
            rules,
            trusted_peers,
        } => {
            let supported = if trusted_peers.is_empty() {
                &[Peer, ForwardedClient][..]
            } else {
                &[Peer, ProxyClient, ForwardedClient][..]
            };
            preview_rules(rules, supported, addresses(&trusted_peers, true))
        }
        Draft::Rate {
            rules,
            trusted_peers,
        } => preview_rules(
            rules,
            &[Peer, ForwardedClient, ProxyClient],
            addresses(&trusted_peers, true),
        ),
    }
}

fn preview_rules<L: Copy + Serialize>(
    rules: SourceOverrides<L>,
    supported: &[AddressSource],
    (sources, blocked): (SourceAddresses, bool),
) -> Response {
    let rules = match rules.prepare_preview(supported) {
        Ok(rules) => rules,
        Err(errors) => return errors_response(errors),
    };
    let selected = rules.select(sources);
    let describe = |selection: Option<(&pinghub_config::CompiledOverride<L>, IpAddr)>| {
        selection.map(|(rule, address)| json!({
            "name": rule.name.as_ref(), "source": rule.source, "address": address, "limits": rule.limits,
        }))
    };
    Json(json!({
        "blocked": blocked,
        "enforce": describe(selected.enforce),
        "observe": describe(selected.observe),
        "addresses": { "peer": sources.peer, "proxyClient": sources.proxy_client, "forwardedClient": sources.forwarded_client },
    })).into_response()
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    offset: usize,
}

async fn stats(State(state): State<Arc<Admin>>, Query(page): Query<Page>) -> Json<Value> {
    const PAGE_SIZE: usize = 64;
    let snapshot = state.snapshot.load();
    let mut next = Vec::new();
    let mut seen = 0;
    let mut entries: Vec<_> = snapshot.entry_points.iter().collect();
    entries.sort_unstable_by_key(|(name, _)| *name);
    for (name, entry) in entries {
        rows(
            "connection",
            name,
            entry.connection_limits.source_overrides.compiled(),
            page.offset,
            &mut seen,
            &mut next,
        );
        rows(
            "request",
            name,
            entry.concurrency_overrides.compiled(),
            page.offset,
            &mut seen,
            &mut next,
        );
    }
    for (name, rules) in &snapshot.rate_overrides {
        rows(
            "rate",
            name,
            rules.compiled(),
            page.offset,
            &mut seen,
            &mut next,
        );
    }
    fn rows<L>(
        scope: &str,
        name: &str,
        rules: Option<&Arc<CompiledOverrides<L>>>,
        offset: usize,
        seen: &mut usize,
        output: &mut Vec<Value>,
    ) {
        let Some(rules) = rules else { return };
        for rule in &rules.rules {
            let visible = *seen >= offset && output.len() < PAGE_SIZE;
            *seen += 1;
            if visible {
                output.push(json!({
                    "scope": scope, "scopeName": name, "name": rule.name.as_ref(), "source": rule.source,
                    "mode": rule.mode, "expired": rule.expired(), "stats": rule.runtime.stats(),
                }));
            }
        }
    }

    Json(json!({
        "items": next,
        "total": seen,
        "nextOffset": (seen > page.offset.saturating_add(PAGE_SIZE)).then(|| page.offset + PAGE_SIZE),
    }))
}

pub(crate) fn audit(current: &Config, next: &Config, actor: &str) -> Option<HistoryAudit> {
    fn scopes(config: &Config) -> BTreeMap<String, Value> {
        let mut scopes = BTreeMap::new();
        for (name, entry) in &config.entry_points {
            if !entry.connection_limits.source_overrides.is_empty() {
                scopes.insert(
                    format!("connection:{name}"),
                    json!(entry.connection_limits.source_overrides),
                );
            }
            if !entry.http.concurrency_overrides.is_empty() {
                scopes.insert(
                    format!("request:{name}"),
                    json!(entry.http.concurrency_overrides),
                );
            }
        }
        for (name, middleware) in &config.http.middlewares {
            if let Middleware::RateLimit { rate_limit } = middleware {
                if !rate_limit.source_overrides.is_empty() {
                    scopes.insert(format!("rate:{name}"), json!(rate_limit.source_overrides));
                }
            }
        }
        scopes
    }
    let old = scopes(current);
    let new = scopes(next);
    let source_scopes: Vec<_> = old
        .iter()
        .filter(|(key, value)| new.get(*key) != Some(*value))
        .map(|(key, _)| key.clone())
        .chain(new.keys().filter(|key| !old.contains_key(*key)).cloned())
        .collect();
    (!source_scopes.is_empty()).then(|| HistoryAudit {
        actor: actor.to_owned(),
        source_scopes,
    })
}
