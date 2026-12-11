//! The bounded, read-only subset of the Docker-compatible API used on Unix.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use axum::http::{header, Request, StatusCode};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use pinghub_config::{DiscoveryEngine, DiscoveryNetwork, DockerApproval};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::net::UnixStream;
use tokio::task::JoinSet;

use super::engine::{
    self, Attachment, Binding, Bridge, Container, INCOMPLETE, MAX_OUTPUT, UNAVAILABLE,
};
use super::Inventory;

const CONTAINER_FILTER: &str =
    "/containers/json?filters=%7B%22label%22%3A%5B%22pinghub.discovery%3Dtrue%22%5D%7D";
const INSPECT_CONCURRENCY: usize = 8;

pub(super) struct Api {
    path: String,
    prefix: String,
    kind: DiscoveryEngine,
}

impl Api {
    pub(super) async fn connect(
        path: &str,
        expected: DiscoveryEngine,
    ) -> Result<Self, &'static str> {
        let version: Version = get(path, "/version").await?.ok_or(UNAVAILABLE)?;
        let actual = if version
            .components
            .iter()
            .any(|component| component.name == "Podman Engine")
        {
            DiscoveryEngine::Podman
        } else {
            DiscoveryEngine::Docker
        };
        if actual != expected {
            return Err(
                "The socket reported a different engine type. Existing routes were retained.",
            );
        }
        let max = minor(&version.api_version).ok_or(INCOMPLETE)?;
        let min = version
            .min_api_version
            .as_deref()
            .and_then(minor)
            .unwrap_or(24)
            .max(24);
        if min > max {
            return Err("The engine did not advertise a supported API version.");
        }
        Ok(Self {
            path: path.into(),
            prefix: format!("/v1.{}", 44u16.clamp(min, max)),
            kind: actual,
        })
    }

    pub(super) async fn identity(&self) -> Result<String, &'static str> {
        let info: Info = self.get("/info").await?.ok_or(UNAVAILABLE)?;
        info.identity(self.kind)
            .ok_or("The engine did not report its identity. Existing routes were retained.")
    }

    pub(super) async fn scan(self, allowed: &BTreeSet<String>) -> Result<Inventory, &'static str> {
        let engine_id = self.identity().await?;
        let list: Vec<Brief> = self.get(CONTAINER_FILTER).await?.ok_or(INCOMPLETE)?;
        let ids = engine::checked_ids(list.into_iter().map(|row| row.id))?;
        let bridges = self.bridges(allowed).await?;
        let api = Arc::new(self);
        let containers = api.inspect(&ids).await?;
        if api.identity().await? != engine_id {
            return Err("The engine changed during inspection. Existing routes were retained.");
        }
        engine::assemble(api.kind, engine_id, ids, containers, bridges)
    }

    async fn get<T: DeserializeOwned>(&self, route: &str) -> Result<Option<T>, &'static str> {
        get(&self.path, &format!("{}{route}", self.prefix)).await
    }

    async fn inspect(
        self: &Arc<Self>,
        ids: &BTreeSet<String>,
    ) -> Result<Vec<Container>, &'static str> {
        let mut containers = Vec::with_capacity(ids.len());
        let mut remaining = ids.iter();
        let mut jobs = JoinSet::new();
        loop {
            while jobs.len() < INSPECT_CONCURRENCY {
                let Some(id) = remaining.next() else { break };
                let route = format!("/containers/{id}/json");
                let api = Arc::clone(self);
                jobs.spawn(async move {
                    api.get::<Inspection>(&route)
                        .await?
                        .map(Into::into)
                        .ok_or(INCOMPLETE)
                });
            }
            match jobs.join_next().await {
                Some(result) => containers.push(result.map_err(|_| INCOMPLETE)??),
                None => return Ok(containers),
            }
        }
    }

    async fn bridges(
        &self,
        allowed: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, Bridge>, &'static str> {
        let mut networks: BTreeMap<String, Bridge> = BTreeMap::new();
        for name in allowed {
            let record: Option<Network> = self.get(&format!("/networks/{name}")).await?;
            if let Some(bridge) = record.and_then(|record| record.bridge(name)) {
                networks.insert(name.clone(), bridge);
            }
        }
        let overlap: BTreeSet<_> = networks
            .iter()
            .filter(|(name, bridge)| {
                networks
                    .iter()
                    .any(|(other_name, other)| *name != other_name && bridge.overlaps(other))
            })
            .map(|(name, _)| name.clone())
            .collect();
        networks.retain(|name, _| !overlap.contains(name));
        Ok(networks)
    }
}

async fn get<T: DeserializeOwned>(socket: &str, route: &str) -> Result<Option<T>, &'static str> {
    let stream = UnixStream::connect(socket).await.map_err(|_| UNAVAILABLE)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| UNAVAILABLE)?;
    let request = Request::builder()
        .uri(route)
        .header(header::HOST, "localhost")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|_| INCOMPLETE)?;
    let exchange = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| UNAVAILABLE)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Ok(None),
            _ => return Err(UNAVAILABLE),
        }
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| UNAVAILABLE)?;
            if let Ok(data) = frame.into_data() {
                if bytes.len() + data.len() > MAX_OUTPUT {
                    return Err(INCOMPLETE);
                }
                bytes.extend_from_slice(&data);
            }
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| INCOMPLETE)
    };
    tokio::pin!(connection, exchange);
    tokio::select! {
        result = &mut exchange => result,
        result = &mut connection => {
            result.map_err(|_| UNAVAILABLE)?;
            exchange.await
        }
    }
}

fn minor(version: &str) -> Option<u16> {
    version.strip_prefix("1.")?.parse().ok()
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Version {
    #[serde(rename = "ApiVersion")]
    api_version: String,
    #[serde(rename = "MinAPIVersion")]
    min_api_version: Option<String>,
    #[serde(default)]
    components: Vec<Component>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Component {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Info {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    docker_root_dir: String,
    #[serde(default)]
    driver: String,
}

impl Info {
    fn identity(self, kind: DiscoveryEngine) -> Option<String> {
        if kind == DiscoveryEngine::Docker {
            return DockerApproval::valid_engine_id(&self.id).then_some(self.id);
        }
        // Podman 5 can give each compatible /info request a fresh ID. Bind to
        // the engine base and verify the private network ID separately.
        let parts = [self.name, self.docker_root_dir, self.driver];
        if parts
            .iter()
            .any(|part| part.is_empty() || part.len() > 1024 || part.chars().any(char::is_control))
            || !parts[1].starts_with('/')
        {
            return None;
        }
        let mut hash = Sha256::new();
        for part in parts {
            hash.update(part.as_bytes());
            hash.update([0]);
        }
        Some(format!("podman-{:x}", hash.finalize()))
    }
}

#[derive(Deserialize)]
struct Brief {
    #[serde(rename = "Id")]
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inspection {
    id: String,
    state: State,
    config: Config,
    network_settings: Settings,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct State {
    running: bool,
    #[serde(default)]
    paused: bool,
    health: Option<Health>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Health {
    status: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Config {
    labels: Option<Labels>,
}

#[derive(Default, Deserialize)]
struct Labels {
    #[serde(rename = "pinghub.discovery", default)]
    enabled: String,
    #[serde(rename = "pinghub.discovery.service", default)]
    group: String,
    #[serde(rename = "pinghub.discovery.host", default)]
    host: String,
    #[serde(rename = "pinghub.discovery.port", default)]
    port: String,
    #[serde(rename = "pinghub.discovery.network", default)]
    network: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Settings {
    ports: Option<BTreeMap<String, Option<Vec<Binding>>>>,
    networks: Option<BTreeMap<String, Attachment>>,
}

impl From<Inspection> for Container {
    fn from(inspection: Inspection) -> Self {
        let labels = inspection.config.labels.unwrap_or_default();
        Self {
            id: inspection.id,
            running: inspection.state.running,
            paused: inspection.state.paused,
            health: inspection
                .state
                .health
                .map(|health| health.status)
                .filter(|status| !status.is_empty()),
            enabled: labels.enabled,
            group: labels.group,
            host: labels.host,
            port: labels.port,
            network: labels.network,
            bindings: inspection.network_settings.ports,
            attachments: inspection.network_settings.networks.unwrap_or_default(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Network {
    name: String,
    id: String,
    driver: String,
    scope: String,
    #[serde(rename = "IPAM")]
    ipam: Ipam,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Ipam {
    config: Option<Vec<Subnet>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Subnet {
    subnet: String,
    gateway: Option<String>,
}

impl Network {
    fn bridge(self, expected: &str) -> Option<Bridge> {
        if self.name != expected
            || self.driver != "bridge"
            || self.scope != "local"
            || !DiscoveryNetwork::valid_id(&self.id)
        {
            return None;
        }
        let subnets = self.ipam.config?;
        if subnets.is_empty() || subnets.len() > 16 {
            return None;
        }
        let subnets = subnets
            .into_iter()
            .map(|item| {
                let gateway = match item.gateway.as_deref() {
                    None | Some("") => None,
                    Some(raw) => Some(raw.parse::<IpAddr>().ok()?),
                };
                Some((item.subnet.parse().ok()?, gateway))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Bridge {
            id: self.id,
            subnets,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn podman_uses_stable_storage_identity_when_compatible_ids_change() {
        let fields = |id: &str, root: &str| Info {
            id: id.into(),
            name: "host".into(),
            docker_root_dir: root.into(),
            driver: "overlay".into(),
        };
        let first = fields("one", "/home/a/storage")
            .identity(DiscoveryEngine::Podman)
            .unwrap();
        assert_eq!(
            first,
            fields("two", "/home/a/storage")
                .identity(DiscoveryEngine::Podman)
                .unwrap()
        );
        assert_ne!(
            first,
            fields("one", "/home/b/storage")
                .identity(DiscoveryEngine::Podman)
                .unwrap()
        );
        assert_eq!(
            fields("one", "")
                .identity(DiscoveryEngine::Docker)
                .as_deref(),
            Some("one")
        );
    }
}
