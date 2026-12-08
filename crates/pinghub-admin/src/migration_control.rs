use std::path::PathBuf;

use pinghub_config::parse_listen;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;

use crate::migration::{stdout, systemctl, verify_owner};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "manager", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum Control {
    Systemd {
        unit: String,
        #[serde(default)]
        user: bool,
    },
    Windows {
        service: String,
    },
    Compose {
        engine: String,
        file: PathBuf,
        project: String,
        service: String,
    },
}

impl Control {
    pub(crate) fn label(&self) -> String {
        match self {
            Self::Systemd { unit, .. } => unit.clone(),
            Self::Windows { service } => service.clone(),
            Self::Compose {
                project, service, ..
            } => format!("{project}/{service}"),
        }
    }

    pub(crate) async fn confirm(&self, addresses: &[String]) -> Result<String, String> {
        match self {
            Self::Systemd { unit, user } => verify_owner(unit, *user, addresses).await,
            Self::Windows { service } => {
                let state = windows(service, "inspect").await?;
                require_listeners(&state, addresses)?;
                if state["running"].as_bool() != Some(true) {
                    return Err("The Windows proxy service is not running.".into());
                }
                state["startup"]
                    .as_str()
                    .filter(|policy| matches!(*policy, "Auto" | "Manual" | "Disabled" | "Delayed"))
                    .map(str::to_owned)
                    .ok_or_else(|| "The Windows startup policy could not be determined.".into())
            }
            Self::Compose { .. } => {
                let (id, state) = self.container().await?;
                if state["State"]["Running"].as_bool() != Some(true) {
                    return Err("The approved Compose proxy container is not running.".into());
                }
                let label = state["Config"]["Labels"]["com.docker.compose.service"]
                    .as_str()
                    .or_else(|| state["Config"]["Labels"]["io.podman.compose.service"].as_str());
                let project = state["Config"]["Labels"]["com.docker.compose.project"]
                    .as_str()
                    .or_else(|| state["Config"]["Labels"]["io.podman.compose.project"].as_str());
                if let Self::Compose {
                    service,
                    project: approved,
                    ..
                } = self
                {
                    if label != Some(service) || project != Some(approved) {
                        return Err("The proxy container labels do not match the reviewed Compose project and service.".into());
                    }
                }
                let ports = state["NetworkSettings"]["Ports"]
                    .as_object()
                    .ok_or("The container does not publish any ports.")?;
                let mut bound = Vec::new();
                for (port, bindings) in ports {
                    let Some(bindings) = bindings.as_array() else {
                        continue;
                    };
                    if !port.ends_with("/tcp") && !bindings.is_empty() {
                        return Err("The Compose service also exposes non-TCP listeners.".into());
                    }
                    for binding in bindings {
                        let ip = binding["HostIp"].as_str().unwrap_or("");
                        let port = binding["HostPort"].as_str().unwrap_or("");
                        let address = if ip.contains(':') {
                            format!("[{ip}]:{port}")
                        } else {
                            format!("{ip}:{port}")
                        };
                        bound.push(json_address(&address)?);
                    }
                }
                let reviewed = addresses
                    .iter()
                    .map(|address| json_address(address))
                    .collect::<Result<Vec<_>, _>>()?;
                if bound.len() != reviewed.len()
                    || !bound.iter().all(|address| reviewed.contains(address))
                {
                    return Err(
                        "The published Compose ports differ from the reviewed listener set.".into(),
                    );
                }
                let policy = state["HostConfig"]["RestartPolicy"]["Name"]
                    .as_str()
                    .unwrap_or("");
                let retries = state["HostConfig"]["RestartPolicy"]["MaximumRetryCount"]
                    .as_u64()
                    .unwrap_or(0);
                if !matches!(
                    policy,
                    "no" | "always" | "unless-stopped" | "on-failure" | ""
                ) {
                    return Err(
                        "The container restart policy cannot be restored automatically.".into(),
                    );
                }
                let policy = if policy.is_empty() { "no" } else { policy };
                Ok(format!("{policy}:{retries}@{id}"))
            }
        }
    }

    pub(crate) async fn is_running(&self, reviewed: &str) -> Result<bool, String> {
        match self {
            Self::Systemd { unit, user } => {
                let values = stdout(
                    systemctl(unit, *user, "show")?,
                    "Could not read the approved systemd unit.",
                    8,
                )
                .await?;
                Ok(values.lines().any(|field| field == "ActiveState=active"))
            }
            Self::Windows { service } => {
                Ok(windows(service, "inspect").await?["running"].as_bool() == Some(true))
            }
            Self::Compose { .. } => {
                let (id, state) = self.container().await?;
                self.same_container(reviewed, &id)?;
                Ok(state["State"]["Running"].as_bool() == Some(true))
            }
        }
    }

    pub(crate) async fn stop(&self, reviewed: &str) -> Result<(), String> {
        match self {
            Self::Systemd { unit, user } => {
                stdout(
                    systemctl(unit, *user, "stop")?,
                    "Could not stop the approved systemd service.",
                    45,
                )
                .await?;
            }
            Self::Windows { service } => {
                windows(service, "stop").await?;
            }
            Self::Compose { service, .. } => {
                let (id, _) = self.container().await?;
                self.same_container(reviewed, &id)?;
                let mut command = self.compose()?;
                command.args(["stop", "--timeout", "25", service]);
                stdout(command, "Could not stop the approved Compose proxy.", 45).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn start(&self, reviewed: &str) -> Result<(), String> {
        match self {
            Self::Systemd { unit, user } => {
                stdout(
                    systemctl(unit, *user, "start")?,
                    "Could not restart the approved systemd service.",
                    45,
                )
                .await?;
            }
            Self::Windows { service } => {
                if windows(service, "inspect").await?["startup"].as_str() == Some("Disabled") {
                    windows(service, "manual").await?;
                }
                windows(service, "start").await?;
            }
            Self::Compose { service, .. } => {
                let (id, _) = self.container().await?;
                self.same_container(reviewed, &id)?;
                let mut command = self.compose()?;
                command.args(["start", service]);
                stdout(command, "Could not restart the approved Compose proxy.", 45).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn startup(&self, reviewed: &str, retire: bool) -> Result<(), String> {
        match self {
            Self::Systemd { unit, user } => {
                let action = if !retire && reviewed == "enabled" {
                    "enable"
                } else {
                    "disable"
                };
                stdout(
                    systemctl(unit, *user, action)?,
                    "Could not update the source startup policy.",
                    18,
                )
                .await?;
            }
            Self::Windows { service } => {
                let action = if retire {
                    "disabled"
                } else {
                    match reviewed {
                        "Auto" => "auto",
                        "Disabled" => "disabled",
                        "Delayed" => "delayed",
                        "Manual" => "manual",
                        _ => return Err("The reviewed Windows startup policy is invalid.".into()),
                    }
                };
                windows(service, action).await?;
            }
            Self::Compose { engine, .. } => {
                let (id, _) = self.container().await?;
                self.same_container(reviewed, &id)?;
                let (policy, _) = reviewed
                    .split_once('@')
                    .ok_or("The reviewed container policy is missing.")?;
                let (name, retries) = policy
                    .split_once(':')
                    .ok_or("The reviewed container policy is invalid.")?;
                let restored = if name == "on-failure" && retries != "0" {
                    format!("{name}:{retries}")
                } else {
                    name.to_owned()
                };
                let policy = if retire { "no" } else { &restored };
                let mut command = Command::new(engine);
                command.args(["update", "--restart", policy, &id]);
                stdout(
                    command,
                    "Could not update the Compose proxy restart policy.",
                    18,
                )
                .await?;
            }
        }
        Ok(())
    }

    fn same_container(&self, reviewed: &str, id: &str) -> Result<(), String> {
        if reviewed
            .split_once('@')
            .is_some_and(|(_, pinned)| pinned == id)
        {
            Ok(())
        } else {
            Err("The reviewed Compose container was replaced. Leave the current container and inspect its listeners.".into())
        }
    }

    fn compose(&self) -> Result<Command, String> {
        let Self::Compose {
            engine,
            file,
            project,
            service,
        } = self
        else {
            return Err("This source is not managed by Compose.".into());
        };
        if !matches!(engine.as_str(), "docker" | "podman")
            || !file.is_absolute()
            || !name(project)
            || !name(service)
        {
            return Err("The approved Compose source requires an absolute file and exact project and service names.".into());
        }
        let mut command = Command::new(engine);
        if let Some(parent) = file.parent() {
            command.current_dir(parent);
        }
        command.args(["compose", "-p", project, "-f"]).arg(file);
        Ok(command)
    }

    async fn container(&self) -> Result<(String, Value), String> {
        let Self::Compose {
            engine, service, ..
        } = self
        else {
            return Err("This source is not managed by Compose.".into());
        };
        let mut command = self.compose()?;
        command.args(["ps", "-a", "-q", service]);
        let id = stdout(command, "Could not locate the approved Compose proxy.", 10).await?;
        let id = id.trim().to_owned();
        if !(12..=64).contains(&id.len()) || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("The Compose source needs exactly one dedicated proxy container.".into());
        }
        let mut command = Command::new(engine);
        command.args(["inspect", "--format", "{{json .}}", &id]);
        let text = stdout(command, "Could not read the approved proxy container.", 10).await?;
        let state: Value =
            serde_json::from_str(&text).map_err(|_| "Could not parse the container state.")?;
        Ok((id, state))
    }
}

fn json_address(address: &str) -> Result<std::net::SocketAddr, String> {
    parse_listen(address).ok_or_else(|| format!("Invalid reported listener address {address}."))
}

fn require_listeners(state: &Value, reviewed: &[String]) -> Result<(), String> {
    let listening = state["listeners"]
        .as_array()
        .ok_or("Windows could not enumerate the proxy listeners.")?;
    let actual: Vec<_> = listening.iter().filter_map(Value::as_str).collect();
    if state["datagrams"].as_u64().unwrap_or(0) != 0
        || actual.len() != reviewed.len()
        || actual
            .iter()
            .any(|address| !reviewed.iter().any(|expected| expected == address))
    {
        return Err("Windows service ownership differs from the reviewed listener set.".into());
    }
    Ok(())
}

fn name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

async fn windows(service: &str, action: &str) -> Result<Value, String> {
    if !cfg!(windows) || !name(service) {
        return Err("Select an exact service on a Windows host.".into());
    }
    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$safeName = $env:PINGHUB_MIGRATION_SERVICE
$action = $env:PINGHUB_MIGRATION_ACTION
if ($action -eq 'inspect') {
    $service = Get-CimInstance Win32_Service -Filter "Name='$safeName'"
    if (!$service -or $service.Name -cne $safeName) { throw 'Service identity changed' }
    $policy = $service.StartMode
    $key = Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $safeName)
    if ($policy -eq 'Auto' -and $key.DelayedAutoStart -eq 1) { $policy = 'Delayed' }
    $ports = @()
    $udp = 0
    if ($service.ProcessId -gt 0) {
        $ports = @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
            Where-Object OwningProcess -eq $service.ProcessId | ForEach-Object {
                $ip = $_.LocalAddress
                if ($ip.Contains(':')) { $ip = '[' + $ip + ']' }
                "$($ip):$($_.LocalPort)"
            })
        $udp = @(Get-NetUDPEndpoint -ErrorAction Stop | Where-Object OwningProcess -eq $service.ProcessId).Count
    }
    @{running=($service.State -eq 'Running'); startup=$policy; listeners=$ports; datagrams=$udp} | ConvertTo-Json -Compress
} elseif ($action -eq 'stop') {
    Stop-Service -Name $safeName
    (Get-Service -Name $safeName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    '{}'
} elseif ($action -eq 'start') {
    Start-Service -Name $safeName
    (Get-Service -Name $safeName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    '{}'
} else {
    $policy = @{ auto='auto'; disabled='disabled'; delayed='delayed-auto'; manual='demand' }[$action]
    if (!$policy) { throw 'Unknown startup policy' }
    & sc.exe config $safeName start= $policy | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not restore startup policy' }
    '{}'
}
"#;
    let mut command = Command::new("powershell.exe");
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            SCRIPT,
        ])
        .env("PINGHUB_MIGRATION_SERVICE", service)
        .env("PINGHUB_MIGRATION_ACTION", action);
    let output = stdout(
        command,
        "Windows could not complete the reviewed service action.",
        40,
    )
    .await?;
    serde_json::from_str(output.trim())
        .map_err(|_| "Windows returned invalid service information.".into())
}
