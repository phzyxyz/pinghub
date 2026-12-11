use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::Ipv4Addr;
use std::process::Stdio;
use std::time::Duration;

use pinghub_config::{DockerApproval, DOCKER_DISCOVERY_GROUPS, DOCKER_DISCOVERY_REPLICAS};
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::{Group, Inventory};

const MAX_CONTAINERS: usize = 96;
const MAX_OUTPUT: usize = 256 * 1024;
const SCAN_TIMEOUT: Duration = Duration::from_secs(8);

// Inspect only the fields used for routing. Never return environment variables,
// image configuration, mounts, or arbitrary container labels to the console.
const FORMAT: &str = r#"{"id":{{json .Id}},"running":{{json .State.Running}},"paused":{{json .State.Paused}},"health":{{with (index .State "Health")}}{{json .Status}}{{else}}null{{end}},"enabled":{{json (index .Config.Labels "pinghub.discovery")}},"group":{{json (index .Config.Labels "pinghub.discovery.service")}},"host":{{json (index .Config.Labels "pinghub.discovery.host")}},"port":{{json (index .Config.Labels "pinghub.discovery.port")}},"bindings":{{json (index .NetworkSettings "Ports")}}}"#;

#[derive(Deserialize)]
struct Container {
    id: String,
    running: bool,
    paused: bool,
    health: Option<String>,
    enabled: String,
    group: String,
    host: String,
    port: String,
    bindings: Option<BTreeMap<String, Option<Vec<Binding>>>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Binding {
    host_ip: String,
    host_port: String,
}

pub(super) fn local_endpoint(value: &str) -> bool {
    if value.len() > 512 || value.chars().any(char::is_control) {
        return false;
    }
    value
        .strip_prefix("unix://")
        .is_some_and(|path| path.starts_with('/') && path.len() > 1)
        || value
            .strip_prefix("npipe:////./pipe/")
            .is_some_and(|pipe| !pipe.is_empty() && !pipe.contains(['/', '\\']))
}

pub(super) async fn inventory(endpoint: &str) -> Result<Inventory, &'static str> {
    tokio::time::timeout(SCAN_TIMEOUT, scan(endpoint))
        .await
        .map_err(|_| "Docker inventory timed out. Existing routes were retained.")?
}

async fn scan(endpoint: &str) -> Result<Inventory, &'static str> {
    let engine = identity(endpoint).await?;
    let list = docker(
        endpoint,
        &[
            "container",
            "ls",
            "--no-trunc",
            "--filter",
            "label=pinghub.discovery=true",
            "--filter",
            "status=running",
            "--format",
            "{{.ID}}",
        ],
    )
    .await?;
    let ids: BTreeSet<_> = list.lines().filter(|line| !line.is_empty()).collect();
    if ids.len() > MAX_CONTAINERS || ids.iter().any(|id| !container_id(id)) {
        return Err("Docker returned an invalid or oversized container inventory. Existing routes were retained.");
    }
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();
    let mut ignored = 0;
    if !ids.is_empty() {
        let mut args = vec!["container", "inspect", "--format", FORMAT];
        args.extend(ids.iter().copied());
        let lines = docker(endpoint, &args).await?;
        let mut seen = BTreeSet::new();
        for line in lines.lines().filter(|line| !line.is_empty()) {
            let current: Container = serde_json::from_str(line).map_err(|_| {
                "Docker returned an incomplete inspection. Existing routes were retained."
            })?;
            if !ids.contains(current.id.as_str())
                || !seen.insert(current.id.clone())
                || current.enabled != "true"
                || !current.running
            {
                return Err("Docker changed during inspection. Existing routes were retained.");
            }
            if !DockerApproval::valid_group(&current.group) {
                ignored += 1;
                continue;
            }
            add(&mut groups, current);
        }
        if seen.len() != ids.len() || groups.len() > DOCKER_DISCOVERY_GROUPS {
            return Err("Docker returned an incomplete or oversized inspection. Existing routes were retained.");
        }
    }
    if identity(endpoint).await? != engine {
        return Err("Docker changed during inspection. Existing routes were retained.");
    }
    for group in groups.values_mut() {
        group.members.sort_unstable();
        if group.members.len() > DOCKER_DISCOVERY_REPLICAS {
            group.block("A service can have up to 16 replicas.");
        } else {
            let ports: BTreeSet<_> = group.members.iter().map(|(_, port)| port).collect();
            if ports.len() != group.members.len() {
                group.block("Replicas must have distinct published ports.");
            }
        }
    }
    Ok(Inventory {
        engine,
        groups,
        ignored,
    })
}

fn add(groups: &mut BTreeMap<String, Group>, current: Container) {
    let host = current.host.to_ascii_lowercase();
    let host = DockerApproval::valid_hostname(&host).then_some(host);
    let port = current.port.parse::<u16>().ok().filter(|port| *port != 0);
    let published = port.and_then(|port| current.binding(port));
    let group = groups.entry(current.group).or_insert_with(|| Group {
        hostname: host.clone(),
        container_port: port,
        members: Vec::new(),
        blocked: None,
    });
    if host.is_none() || port.is_none() || group.hostname != host || group.container_port != port {
        group.block("Replicas need matching exact hostnames and TCP port labels.");
    }
    if current.paused || current.health.is_some_and(|health| health != "healthy") {
        group.block("Wait for Docker to report a running, healthy container.");
    }
    if let Some(published) = published {
        group.members.push((current.id, published));
    } else {
        group.block("Publish this TCP port once on 127.0.0.1.");
    }
}

impl Container {
    fn binding(&self, port: u16) -> Option<u16> {
        let entries = self
            .bindings
            .as_ref()?
            .get(&format!("{port}/tcp"))?
            .as_ref()?;
        let [binding] = entries.as_slice() else {
            return None;
        };
        (binding.host_ip == "127.0.0.1")
            .then(|| {
                binding
                    .host_port
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
            })
            .flatten()
    }
}

fn container_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) async fn identity(endpoint: &str) -> Result<String, &'static str> {
    let id = docker(endpoint, &["info", "--format", "{{.ID}}"]).await?;
    let id = id.trim();
    DockerApproval::valid_engine_id(id)
        .then(|| id.to_owned())
        .ok_or("Docker did not report its engine identity. Existing routes were retained.")
}

async fn docker(endpoint: &str, args: &[&str]) -> Result<String, &'static str> {
    const FAILURE: &str = "Docker is unavailable. Existing routes were retained.";
    let mut child = Command::new("docker");
    child
        .args(["--host", endpoint])
        .args(args)
        .env_remove("DOCKER_CONTEXT")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true);
    let mut child = child.spawn().map_err(|_| FAILURE)?;
    let stdout = child.stdout.take().ok_or(FAILURE)?;
    let mut bytes = Vec::new();
    stdout
        .take(MAX_OUTPUT as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| FAILURE)?;
    if bytes.len() > MAX_OUTPUT {
        return Err("Docker returned too much inventory data. Existing routes were retained.");
    }
    if !child.wait().await.map_err(|_| FAILURE)?.success() {
        return Err(FAILURE);
    }
    String::from_utf8(bytes).map_err(|_| FAILURE)
}

pub(super) async fn reachable(ports: &[u16]) -> bool {
    let mut probes = tokio::task::JoinSet::new();
    for &port in ports {
        probes.spawn(async move {
            let dial = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port));
            tokio::time::timeout(Duration::from_millis(650), dial)
                .await
                .is_ok_and(|result: io::Result<_>| result.is_ok())
        });
    }
    while let Some(result) = probes.join_next().await {
        if !result.unwrap_or(false) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_explicit_local_endpoints() {
        assert!(local_endpoint("unix:///var/run/docker.sock"));
        assert!(local_endpoint("npipe:////./pipe/docker_engine"));
        for endpoint in [
            "",
            "tcp://127.0.0.1:2375",
            "ssh://engine",
            "unix://relative",
            "unix:///tmp/docker\nsock",
        ] {
            assert!(!local_endpoint(endpoint), "{endpoint}");
        }
    }

    #[test]
    fn validates_the_actual_published_binding_and_replica_labels() {
        let raw = r#"{
          "id":"container","running":true,"paused":false,"health":null,
          "enabled":"true","group":"site","host":"site.localhost","port":"8080",
          "bindings":{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"40123"}]}
        }"#;
        let mut groups = BTreeMap::new();
        add(&mut groups, serde_json::from_str(raw).unwrap());
        assert_eq!(groups["site"].ports(), [40123]);
        assert_eq!(groups["site"].blocked, None);
        let all_interfaces = raw
            .replace("127.0.0.1", "0.0.0.0")
            .replace("container", "second");
        add(&mut groups, serde_json::from_str(&all_interfaces).unwrap());
        assert!(groups["site"].blocked.is_some());
    }
}
