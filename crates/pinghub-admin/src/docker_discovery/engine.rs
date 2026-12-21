use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::time::Duration;

use ipnet::IpNet;
use pinghub_config::{
    DiscoveryEngine, DiscoveryNetwork, DockerApproval, DOCKER_DISCOVERY_GROUPS,
    DOCKER_DISCOVERY_REPLICAS,
};
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::{Group, Inventory};

pub(super) const MAX_CONTAINERS: usize = 96;
pub(super) const MAX_OUTPUT: usize = 256 * 1024;
const SCAN_TIMEOUT: Duration = Duration::from_secs(8);
pub(super) const UNAVAILABLE: &str = "The engine is unavailable. Existing routes were retained.";
pub(super) const INCOMPLETE: &str =
    "The engine returned an incomplete or oversized inventory. Existing routes were retained.";

#[derive(Debug)]
pub(super) struct Engine {
    pub kind: DiscoveryEngine,
    pub endpoint: String,
    pub networks: BTreeSet<String>,
}

// The legacy local Windows pipe adapter uses the existing Docker CLI.
const FORMAT: &str = r#"{"id":{{json .Id}},"running":{{json .State.Running}},"paused":{{json .State.Paused}},"health":{{with (index .State "Health")}}{{json .Status}}{{else}}null{{end}},"enabled":{{json (index .Config.Labels "pinghub.discovery")}},"group":{{json (index .Config.Labels "pinghub.discovery.service")}},"host":{{json (index .Config.Labels "pinghub.discovery.host")}},"port":{{json (index .Config.Labels "pinghub.discovery.port")}},"network":{{json (index .Config.Labels "pinghub.discovery.network")}},"bindings":{{json (index .NetworkSettings "Ports")}}}"#;

#[derive(Deserialize)]
pub(super) struct Container {
    pub id: String,
    pub running: bool,
    pub paused: bool,
    pub health: Option<String>,
    pub enabled: String,
    pub group: String,
    pub host: String,
    pub port: String,
    #[serde(default)]
    pub network: String,
    pub bindings: Option<BTreeMap<String, Option<Vec<Binding>>>>,
    #[serde(default)]
    pub attachments: BTreeMap<String, Attachment>,
}

#[derive(Deserialize)]
pub(super) struct Attachment {
    #[serde(rename = "NetworkID")]
    pub network_id: String,
    #[serde(rename = "IPAddress", default)]
    pub ipv4: String,
    #[serde(rename = "GlobalIPv6Address", default)]
    pub ipv6: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Binding {
    host_ip: String,
    host_port: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Bridge {
    pub id: String,
    pub subnets: Vec<(IpNet, Option<IpAddr>)>,
}

impl Bridge {
    fn contains(&self, address: IpAddr) -> bool {
        DiscoveryNetwork::private_address(address)
            && self.subnets.iter().any(|(subnet, gateway)| {
                subnet.contains(&address) && Some(address) != *gateway
                    && address != subnet.network()
                    && !matches!(subnet, IpNet::V4(subnet) if address == IpAddr::V4(subnet.broadcast()))
            })
    }

    pub(super) fn overlaps(&self, other: &Self) -> bool {
        self.subnets.iter().any(|(left, _)| {
            other.subnets.iter().any(|(right, _)| {
                left.contains(&right.network()) || right.contains(&left.network())
            })
        })
    }
}

pub(super) fn local_endpoint(value: &str) -> bool {
    if value.len() > 512 || value.chars().any(char::is_control) {
        return false;
    }
    unix_socket(value).is_some()
        || value
            .strip_prefix("npipe:////./pipe/")
            .is_some_and(|pipe| !pipe.is_empty() && !pipe.contains(['/', '\\']))
}

pub(super) fn unix_socket(endpoint: &str) -> Option<&str> {
    endpoint
        .strip_prefix("unix://")
        .filter(|path| path.starts_with('/') && path.len() > 1)
}

impl Engine {
    pub(super) async fn inventory(&self) -> Result<Inventory, &'static str> {
        tokio::time::timeout(SCAN_TIMEOUT, self.scan())
            .await
            .map_err(|_| "Engine inventory timed out. Existing routes were retained.")?
    }

    pub(super) async fn identity(&self) -> Result<String, &'static str> {
        #[cfg(unix)]
        if let Some(path) = unix_socket(&self.endpoint) {
            return super::socket::Api::connect(path, self.kind)
                .await?
                .identity()
                .await;
        }
        cli_identity(&self.endpoint).await
    }

    async fn scan(&self) -> Result<Inventory, &'static str> {
        #[cfg(unix)]
        if let Some(path) = unix_socket(&self.endpoint) {
            return super::socket::Api::connect(path, self.kind)
                .await?
                .scan(&self.networks)
                .await;
        }
        legacy_scan(&self.endpoint).await
    }
}

async fn legacy_scan(endpoint: &str) -> Result<Inventory, &'static str> {
    let id = cli_identity(endpoint).await?;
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
    let ids = checked_ids(
        list.lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned),
    )?;
    let mut containers = Vec::new();
    if !ids.is_empty() {
        let mut args = vec!["container", "inspect", "--format", FORMAT];
        args.extend(ids.iter().map(String::as_str));
        let lines = docker(endpoint, &args).await?;
        containers = lines
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).map_err(|_| INCOMPLETE))
            .collect::<Result<_, _>>()?;
    }
    if cli_identity(endpoint).await? != id {
        return Err("The engine changed during inspection. Existing routes were retained.");
    }
    assemble(
        DiscoveryEngine::Docker,
        id,
        ids,
        containers,
        BTreeMap::new(),
    )
}

pub(super) fn checked_ids(
    ids: impl IntoIterator<Item = String>,
) -> Result<BTreeSet<String>, &'static str> {
    let mut checked = BTreeSet::new();
    for id in ids {
        if checked.len() == MAX_CONTAINERS
            || !DiscoveryNetwork::valid_id(&id)
            || !checked.insert(id)
        {
            return Err(INCOMPLETE);
        }
    }
    Ok(checked)
}

pub(super) fn assemble(
    kind: DiscoveryEngine,
    engine: String,
    mut ids: BTreeSet<String>,
    containers: Vec<Container>,
    bridges: BTreeMap<String, Bridge>,
) -> Result<Inventory, &'static str> {
    let mut groups = BTreeMap::new();
    let mut ignored = 0;
    for current in containers {
        if !ids.remove(&current.id) || current.enabled != "true" || !current.running {
            return Err("Containers changed during inspection. Existing routes were retained.");
        }
        if !DockerApproval::valid_group(&current.group) {
            ignored += 1;
            continue;
        }
        add(&mut groups, &bridges, current);
    }
    if !ids.is_empty() || groups.len() > DOCKER_DISCOVERY_GROUPS {
        return Err(INCOMPLETE);
    }
    for group in groups.values_mut() {
        group.members.sort_unstable();
        if group.members.len() > DOCKER_DISCOVERY_REPLICAS {
            group.block("A service can have up to 16 replicas.");
        } else {
            let endpoints = group
                .members
                .iter()
                .map(|(_, address)| address)
                .collect::<BTreeSet<_>>();
            if endpoints.len() != group.members.len() {
                group.block("Replicas must have distinct upstream endpoints.");
            }
        }
    }
    Ok(Inventory {
        kind,
        engine,
        groups,
        bridges,
        ignored,
    })
}

fn add(
    groups: &mut BTreeMap<String, Group>,
    bridges: &BTreeMap<String, Bridge>,
    current: Container,
) {
    let host = current.host.to_ascii_lowercase();
    let host = DockerApproval::valid_hostname(&host).then_some(host);
    let port = current.port.parse::<u16>().ok().filter(|port| *port != 0);
    let name = (!current.network.is_empty()).then_some(current.network.as_str());
    let bridge = name.and_then(|name| bridges.get(name));
    let target = port.map(|port| current.target(port, bridge));
    let group = groups.entry(current.group).or_insert_with(|| Group {
        hostname: host.clone(),
        container_port: port,
        network: name.map(str::to_owned),
        members: Vec::new(),
        blocked: None,
    });
    if host.is_none() || port.is_none() || group.hostname != host || group.container_port != port {
        group.block("Replicas need matching exact hostnames and TCP port labels.");
    }
    if group.network.as_deref() != name {
        group.block("Replicas must select the same network and exposure mode.");
    }
    if current.paused || current.health.is_some_and(|health| health != "healthy") {
        group.block("Wait for the engine to report a running, healthy container.");
    }
    match target {
        Some(Ok(address)) => group.members.push((current.id, address)),
        Some(Err(reason)) => group.block(reason),
        None => {}
    }
}

impl Container {
    fn target(&self, port: u16, bridge: Option<&Bridge>) -> Result<SocketAddr, &'static str> {
        let bindings = self
            .bindings
            .as_ref()
            .and_then(|ports| ports.get(&format!("{port}/tcp")))
            .and_then(Option::as_ref)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if self.network.is_empty() {
            if let [binding] = bindings {
                if binding.host_ip == "127.0.0.1" {
                    if let Some(port) = binding
                        .host_port
                        .parse::<u16>()
                        .ok()
                        .filter(|port| *port != 0)
                    {
                        return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
                    }
                }
            }
            return Err("Publish this TCP port once on 127.0.0.1.");
        }
        let bridge =
            bridge.ok_or("Select an allow-listed, available bridge with a distinct subnet.")?;
        if !bindings.is_empty() {
            return Err("Remove the published mapping for this private TCP port.");
        }
        let attachment = self
            .attachments
            .get(&self.network)
            .filter(|attachment| attachment.network_id == bridge.id)
            .ok_or("Attach the container to the selected private bridge.")?;
        [&attachment.ipv4, &attachment.ipv6]
            .into_iter()
            .filter_map(|value| value.parse().ok())
            .find(|address| bridge.contains(*address))
            .map(|address| SocketAddr::new(address, port))
            .ok_or("The container needs a private IP in the selected bridge subnet.")
    }
}

async fn cli_identity(endpoint: &str) -> Result<String, &'static str> {
    let id = docker(endpoint, &["info", "--format", "{{.ID}}"]).await?;
    let id = id.trim();
    DockerApproval::valid_engine_id(id)
        .then(|| id.to_owned())
        .ok_or("Docker did not report its engine identity. Existing routes were retained.")
}

async fn docker(endpoint: &str, args: &[&str]) -> Result<String, &'static str> {
    let mut command = Command::new("docker");
    pinghub_private::strip_secrets(command.as_std_mut());
    let mut child = command
        .args(["--host", endpoint])
        .args(args)
        .env_remove("DOCKER_CONTEXT")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| UNAVAILABLE)?;
    let stdout = child.stdout.take().ok_or(UNAVAILABLE)?;
    let mut bytes = Vec::new();
    stdout
        .take(MAX_OUTPUT as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| UNAVAILABLE)?;
    if bytes.len() > MAX_OUTPUT {
        return Err(INCOMPLETE);
    }
    if !child.wait().await.map_err(|_| UNAVAILABLE)?.success() {
        return Err(UNAVAILABLE);
    }
    String::from_utf8(bytes).map_err(|_| INCOMPLETE)
}

pub(super) async fn unreachable(
    targets: impl IntoIterator<Item = SocketAddr>,
) -> Result<BTreeSet<SocketAddr>, &'static str> {
    let targets = targets.into_iter().collect::<BTreeSet<_>>();
    let mut failed = BTreeSet::new();
    let mut probes = tokio::task::JoinSet::new();
    let mut targets = targets.into_iter();
    loop {
        while probes.len() < 16 {
            let Some(address) = targets.next() else { break };
            probes.spawn(async move {
                let dial = tokio::net::TcpStream::connect(address);
                let reachable = tokio::time::timeout(Duration::from_millis(650), dial)
                    .await
                    .is_ok_and(|result| result.is_ok());
                (address, reachable)
            });
        }
        match probes.join_next().await {
            Some(Ok((address, false))) => {
                failed.insert(address);
            }
            Some(Ok((_, true))) => {}
            Some(Err(_)) => return Err("The upstream probes were interrupted."),
            None => return Ok(failed),
        }
    }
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
    fn verifies_bindings_and_private_addresses() {
        let raw = r#"{
          "id":"container","running":true,"paused":false,"health":null,
          "enabled":"true","group":"site","host":"site.localhost","port":"8080",
          "bindings":{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"40123"}]}
        }"#;
        let mut container: Container = serde_json::from_str(raw).unwrap();
        assert_eq!(
            container.target(8080, None).unwrap().to_string(),
            "127.0.0.1:40123"
        );
        container.network = "app-edge".into();
        let bridge = Bridge {
            id: "approved".into(),
            subnets: vec![
                (
                    "10.88.0.0/24".parse().unwrap(),
                    Some("10.88.0.1".parse().unwrap()),
                ),
                (
                    "fd33:88::/64".parse().unwrap(),
                    Some("fd33:88::1".parse().unwrap()),
                ),
            ],
        };
        assert!(container.target(8080, Some(&bridge)).is_err());
        container.bindings = None;
        container.attachments.insert(
            "app-edge".into(),
            Attachment {
                network_id: "approved".into(),
                ipv4: "10.88.0.2".into(),
                ipv6: "fd33:88::2".into(),
            },
        );
        assert_eq!(
            container.target(8080, Some(&bridge)).unwrap().to_string(),
            "10.88.0.2:8080"
        );
        let attachment = container.attachments.get_mut("app-edge").unwrap();
        attachment.ipv4 = "10.88.0.1".into();
        assert_eq!(
            container.target(8080, Some(&bridge)).unwrap().to_string(),
            "[fd33:88::2]:8080"
        );
        container
            .attachments
            .get_mut("app-edge")
            .unwrap()
            .network_id = "different".into();
        assert!(container.target(8080, Some(&bridge)).is_err());
    }
}
