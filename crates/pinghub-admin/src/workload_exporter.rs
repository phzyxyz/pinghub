use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use pinghub_config::WorkloadMetrics;
use tokio::process::Command;

const MAX_BODY: usize = 256 * 1024;

#[derive(Default)]
pub(crate) struct Reading {
    pub connections: Option<f64>,
    pub operations: Option<f64>,
    pub requests: Option<f64>,
    pub workers: BTreeMap<u32, f64>,
}

pub(crate) async fn read(config: &WorkloadMetrics) -> Option<Reading> {
    let mut command = Command::new("curl");
    pinghub_private::strip_secrets(command.as_std_mut());
    command
        .args([
            "-q",
            "--silent",
            "--fail",
            "--noproxy",
            "*",
            "--max-time",
            "2",
            "--max-filesize",
            "262144",
            "--proto",
            "=http,https",
            "--",
        ])
        .arg(&config.endpoint)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let result = tokio::time::timeout(Duration::from_millis(2200), command.output())
        .await
        .ok()?
        .ok()?;
    if !result.status.success() || result.stdout.len() > MAX_BODY {
        return None;
    }
    parse(std::str::from_utf8(&result.stdout).ok()?, config)
}

fn parse(text: &str, config: &WorkloadMetrics) -> Option<Reading> {
    let mut result = Reading::default();
    let mut seen = false;
    let mut has_worker_series = false;
    for line in text.lines().take(8192) {
        let Some((metric, labels, value)) = sample(line) else {
            continue;
        };
        if config.connections.as_deref() == Some(metric) {
            if value >= 0.0 {
                result.connections = Some(result.connections.unwrap_or_default() + value);
                seen = true;
            }
        }
        if config.operations.as_deref() == Some(metric) {
            if value >= 0.0 {
                result.operations = Some(result.operations.unwrap_or_default() + value);
                seen = true;
            }
        }
        if config.requests.as_deref() == Some(metric) && value >= 0.0 {
            let label = config.worker_pid_label.as_deref();
            if let Some(pid) = label.and_then(|name| pid_label(labels, name)) {
                has_worker_series = true;
                if result.workers.len() < 128 || result.workers.contains_key(&pid) {
                    *result.workers.entry(pid).or_default() += value;
                }
                seen = true;
            } else if config.worker_pid_label.is_none() || labels.is_empty() {
                result.requests = Some(result.requests.unwrap_or_default() + value);
                seen = true;
            }
        }
    }
    if seen {
        if result.requests.is_none() && has_worker_series {
            result.requests = Some(result.workers.values().sum());
        }
        Some(result)
    } else {
        None
    }
}

fn sample(line: &str) -> Option<(&str, &str, f64)> {
    let line = line.trim();
    if line.starts_with('#') || line.is_empty() {
        return None;
    }
    let first = line.find(|ch: char| ch == '{' || ch.is_whitespace())?;
    let metric = &line[..first];
    let tail = &line[first..];
    let (labels, number) = if tail.starts_with('{') {
        let mut string = false;
        let mut escaped = false;
        let end = tail.char_indices().find_map(|(index, ch)| {
            if escaped {
                escaped = false;
                return None;
            }
            match ch {
                '\\' if string => escaped = true,
                '"' => string = !string,
                '}' if !string => return Some(index),
                _ => {}
            }
            None
        })?;
        (&tail[1..end], &tail[end + 1..])
    } else {
        ("", tail)
    };
    let value = number.split_whitespace().next()?.parse::<f64>().ok()?;
    value.is_finite().then_some((metric, labels, value))
}

fn pid_label(mut labels: &str, name: &str) -> Option<u32> {
    while !labels.is_empty() {
        let (key, tail) = labels.split_once('=')?;
        let quoted = tail.trim_start().strip_prefix('"')?;
        let mut escaped = false;
        let index = quoted.char_indices().find_map(|(index, ch)| {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Some(index);
            }
            None
        })?;
        if key.trim() == name {
            return quoted[..index].parse::<u32>().ok().filter(|pid| *pid > 0);
        }
        labels = quoted[index + 1..]
            .trim_start()
            .strip_prefix(',')
            .unwrap_or_default()
            .trim_start();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exporter_attributes_requests_only_to_identified_worker_pids() {
        let config = WorkloadMetrics {
            endpoint: "http://localhost:1234/metrics".into(),
            connections: Some("db_connected".into()),
            operations: Some("db_queries_total".into()),
            requests: Some("app_requests_total".into()),
            worker_pid_label: Some("pid".into()),
        };
        let metrics = r#"
# TYPE app_requests_total counter
app_requests_total{route="/x,}",pid="123"} 43
app_requests_total{route="/x\"}",pid="123"} 2
app_requests_total{route="/x",pid="456"} 11
app_requests_total{route="/x"} 99
db_queries_total 1000
db_connected 2
"#;
        let read = parse(metrics, &config).unwrap();
        assert_eq!(read.workers, BTreeMap::from([(123, 45.0), (456, 11.0)]));
        assert_eq!(read.requests, Some(56.0));
        assert_eq!(read.connections, Some(2.0));
        assert_eq!(read.operations, Some(1000.0));
    }
}
