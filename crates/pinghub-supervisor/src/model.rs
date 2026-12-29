//! Saved process catalog. One file, `projects.yaml`, independent of the proxy
//! document so a process edit does not reload routes.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize};

use crate::cron::Cron;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Catalog {
    #[serde(default)]
    pub projects: BTreeMap<String, Project>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Project {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceSpec>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Frontend,
    Backend,
    Database,
    Worker,
    Cron,
}

impl Default for Kind {
    fn default() -> Self {
        Self::Worker
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ExecMode {
    Fork,
    Cluster,
}

impl Default for ExecMode {
    fn default() -> Self {
        Self::Fork
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Desired {
    Online,
    Stopped,
}

impl Default for Desired {
    fn default() -> Self {
        Self::Online
    }
}

/// `1`, `"max"` (one per CPU), or `"-1"` (all but one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instances {
    Fixed(u32),
    Max,
    MaxMinusOne,
}

impl Default for Instances {
    fn default() -> Self {
        Self::Fixed(1)
    }
}

pub(crate) const MAX_LOG_BACKUPS: u8 = 20;

/// Rotation policy for each stdout or stderr file, including unmerged instances.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct LogRetention {
    pub file_mib: u32,
    pub backups: u8,
}

impl Default for LogRetention {
    fn default() -> Self {
        Self { file_mib: 10, backups: 5 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceSpec {
    #[serde(default)]
    pub kind: Kind,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub interpreter: String,
    #[serde(default)]
    pub interpreter_args: Vec<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Named profile merged on top of `env`, the same idea as PM2's `--env`.
    #[serde(default)]
    pub env_name: String,
    #[serde(default)]
    pub envs: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub instances: Instances,
    #[serde(default)]
    pub exec_mode: ExecMode,
    #[serde(default = "yes")]
    pub autorestart: bool,
    #[serde(default = "min_uptime")]
    pub min_uptime_ms: u64,
    #[serde(default = "max_restarts")]
    pub max_restarts: u32,
    #[serde(default)]
    pub restart_delay_ms: u64,
    #[serde(default)]
    pub exp_backoff: bool,
    /// Empty, or a size such as `300M`. The process is restarted above this RSS.
    #[serde(default)]
    pub max_memory: String,
    #[serde(default = "kill_timeout")]
    pub kill_timeout_ms: u64,
    #[serde(default)]
    pub cron_restart: String,
    /// For `kind: cron`, when the command runs. It is not left running.
    #[serde(default)]
    pub schedule: String,
    #[serde(default)]
    pub watch: bool,
    #[serde(default)]
    pub watch_paths: Vec<String>,
    #[serde(default)]
    pub ignore_watch: Vec<String>,
    #[serde(default = "yes")]
    pub autostart: bool,
    #[serde(default)]
    pub desired: Desired,
    #[serde(default = "yes")]
    pub merge_logs: bool,
    #[serde(default = "yes")]
    pub time_prefix: bool,
    #[serde(default, skip_serializing_if = "default_log_retention")]
    pub log_retention: LogRetention,
    #[serde(default)]
    pub filter_env: Vec<String>,
    #[serde(default)]
    pub increment_var: String,
    #[serde(default)]
    pub wait_ready: bool,
    #[serde(default = "listen_timeout")]
    pub listen_timeout_ms: u64,
    #[serde(default)]
    pub out_log: String,
    #[serde(default)]
    pub error_log: String,
}

fn yes() -> bool {
    true
}

fn default_log_retention(retention: &LogRetention) -> bool {
    *retention == LogRetention::default()
}
fn min_uptime() -> u64 {
    1000
}
fn max_restarts() -> u32 {
    16
}
fn kill_timeout() -> u64 {
    10_000
}
fn listen_timeout() -> u64 {
    3000
}

impl Default for ServiceSpec {
    fn default() -> Self {
        Self {
            kind: Kind::Worker,
            script: String::new(),
            args: Vec::new(),
            interpreter: String::new(),
            interpreter_args: Vec::new(),
            cwd: String::new(),
            env: BTreeMap::new(),
            env_name: String::new(),
            envs: BTreeMap::new(),
            instances: Instances::Fixed(1),
            exec_mode: ExecMode::Fork,
            autorestart: true,
            min_uptime_ms: 1000,
            max_restarts: 16,
            restart_delay_ms: 0,
            exp_backoff: false,
            max_memory: String::new(),
            kill_timeout_ms: 10_000,
            cron_restart: String::new(),
            schedule: String::new(),
            watch: false,
            watch_paths: Vec::new(),
            ignore_watch: Vec::new(),
            autostart: true,
            desired: Desired::Online,
            merge_logs: true,
            time_prefix: true,
            log_retention: LogRetention::default(),
            filter_env: Vec::new(),
            increment_var: String::new(),
            wait_ready: false,
            listen_timeout_ms: 3000,
            out_log: String::new(),
            error_log: String::new(),
        }
    }
}

impl ServiceSpec {
    pub fn validate(&self) -> Result<(), String> {
        if self.script.trim().is_empty() {
            return Err("script is required".into());
        }
        if self.script.contains('\0') || self.args.iter().any(|arg| arg.contains('\0')) {
            return Err("script and args cannot contain a null byte".into());
        }
        if self.kind == Kind::Cron && self.schedule.trim().is_empty() {
            return Err("a cron service needs a schedule".into());
        }
        if !self.schedule.trim().is_empty() {
            Cron::parse(&self.schedule)?;
        }
        if !self.cron_restart.trim().is_empty() {
            Cron::parse(&self.cron_restart)?;
        }
        if !self.max_memory.trim().is_empty() {
            parse_bytes(&self.max_memory)?;
        }
        if !(1..=64).contains(&self.log_retention.file_mib) || self.log_retention.backups > MAX_LOG_BACKUPS {
            return Err("log retention requires a file size of 1–64 MiB and 0–20 backups".into());
        }
        match self.instances {
            Instances::Fixed(0) => return Err("instances must be at least 1".into()),
            Instances::Fixed(n) if n > 32 => return Err("instances are capped at 32".into()),
            _ => {}
        }
        for key in self.env.keys().chain(self.envs.values().flat_map(|map| map.keys())) {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(format!("bad environment name `{key}`"));
            }
        }
        if !self.env_name.is_empty() && !self.envs.contains_key(&self.env_name) {
            return Err(format!("unknown env profile `{}`", self.env_name));
        }
        Ok(())
    }

    pub fn memory_limit(&self) -> Option<u64> {
        let raw = self.max_memory.trim();
        if raw.is_empty() {
            None
        } else {
            parse_bytes(raw).ok()
        }
    }

    pub fn instance_count(&self) -> u32 {
        if self.kind == Kind::Cron {
            return 1;
        }
        let cpus = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
        // Cluster and fork both start N operating-system processes. Pinghub
        // does not inject Node's cluster IPC; put the ports behind a router.
        let raw = match self.instances {
            Instances::Fixed(n) => n,
            Instances::Max => cpus,
            Instances::MaxMinusOne => cpus.saturating_sub(1).max(1),
        };
        raw.clamp(1, 32)
    }
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(format!("`{name}` must be letters, numbers, dashes, or underscores"))
    }
}

pub fn parse_bytes(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("memory size is empty".into());
    }
    let (number, mult) = match raw.as_bytes().last().map(|b| b.to_ascii_uppercase()) {
        Some(b'K') => (&raw[..raw.len() - 1], 1024u64),
        Some(b'M') => (&raw[..raw.len() - 1], 1024 * 1024),
        Some(b'G') => (&raw[..raw.len() - 1], 1024 * 1024 * 1024),
        _ => (raw, 1u64),
    };
    let number: u64 = number.trim().parse().map_err(|_| format!("bad memory size `{raw}`"))?;
    number.checked_mul(mult).ok_or_else(|| format!("memory size `{raw}` overflows"))
}

impl Serialize for Instances {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Instances::Fixed(n) => serializer.serialize_u32(*n),
            Instances::Max => serializer.serialize_str("max"),
            Instances::MaxMinusOne => serializer.serialize_str("-1"),
        }
    }
}

impl Instances {
    fn from_number(value: i64) -> Result<Self, &'static str> {
        match value {
            -1 => Ok(Self::MaxMinusOne),
            1..=32 => Ok(Self::Fixed(value as u32)),
            _ => Err("instances must be 1..=32, max, or -1"),
        }
    }

    fn from_text(value: &str) -> Result<Self, &'static str> {
        match value {
            "max" => Ok(Self::Max),
            "-1" => Ok(Self::MaxMinusOne),
            other => Self::from_number(other.parse::<u32>().map_err(|_| "bad instance count")?.into()),
        }
    }

    // The action body was decoded by the HTTP layer. Only inspect a scalar here.
    pub(crate) fn from_action(value: &serde_json::Value) -> Result<Self, &'static str> {
        if let Some(text) = value.as_str() {
            return Self::from_text(text);
        }
        Self::from_number(value.as_i64().ok_or("expected an instance count, max, or -1")?)
    }
}

impl<'de> Deserialize<'de> for Instances {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Instances, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Instances;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str(r#"an instance count, "max", or "-1""#)
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Instances, E> {
                let count = i64::try_from(value).map_err(|_| E::custom("instances must be 1..=32"))?;
                Instances::from_number(count).map_err(E::custom)
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Instances, E> {
                Instances::from_number(value).map_err(E::custom)
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Instances, E> {
                Instances::from_text(value).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_actions_and_saved_specs_accept_the_same_counts() {
        use serde_json::json;
        for (value, expected) in [
            (json!(1), Instances::Fixed(1)),
            (json!("32"), Instances::Fixed(32)),
            (json!(-1), Instances::MaxMinusOne),
            (json!("-1"), Instances::MaxMinusOne),
            (json!("max"), Instances::Max),
        ] {
            assert_eq!(Instances::from_action(&value).unwrap(), expected);
            assert_eq!(serde_json::from_value::<Instances>(value).unwrap(), expected);
        }
        for value in [
            json!(0), json!(33), json!(-2), json!(u64::MAX), json!(1.0), json!("1.0"),
            json!("33"), json!("MAX"), json!(true), json!([1]), json!({"n": 1}), json!(null),
        ] {
            assert!(Instances::from_action(&value).is_err(), "{value}");
            assert!(serde_json::from_value::<Instances>(value).is_err());
        }
    }

    #[test]
    fn memory_units() {
        assert_eq!(parse_bytes("10").unwrap(), 10);
        assert_eq!(parse_bytes("2K").unwrap(), 2048);
        assert_eq!(parse_bytes("300M").unwrap(), 300 * 1024 * 1024);
    }

    #[test]
    fn short_service_json_fills_defaults() {
        let spec: ServiceSpec = serde_json::from_str(r#"{"kind":"backend","script":"node","args":["server.js"]}"#).unwrap();
        assert_eq!(spec.kind, Kind::Backend);
        assert!(spec.autorestart);
        assert_eq!(spec.instances, Instances::Fixed(1));
        assert_eq!(spec.max_restarts, 16);
    }

    #[test]
    fn cron_kind_requires_a_schedule() {
        let mut spec = ServiceSpec::default();
        spec.kind = Kind::Cron;
        spec.script = "echo".into();
        assert!(spec.validate().is_err());
        spec.schedule = "0 * * * *".into();
        assert!(spec.validate().is_ok());
    }
}
