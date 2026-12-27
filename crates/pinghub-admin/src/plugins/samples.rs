use super::{input, now, runner, Admin, Result, Revision};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

pub(super) fn fresh(r: &Revision) -> bool {
    let limit = if r.source() == "hostinger" {
        (r.interval + 600).max(900)
    } else {
        r.interval * 2 + 10
    };
    let at = now();
    r.latest["timestamp"]
        .as_u64()
        .is_some_and(|t| t <= at && at - t <= limit)
}
pub(super) fn matches_vm(a: &Value, b: &Value) -> bool {
    a["id"].as_u64().is_some_and(|id| id > 0)
        && a["id"] == b["id"]
        && a["created"].as_str().is_some_and(|s| !s.trim().is_empty())
        && a["created"] == b["created"]
}

fn window(r: &Revision, rows: impl IntoIterator<Item = Value>) -> Vec<Value> {
    let end = now();
    let start = end.saturating_sub(r.retention * 86400);
    let mut unique = BTreeMap::new();
    for row in rows {
        if let Some(t) = row[0].as_u64().filter(|t| *t >= start && *t <= end) {
            unique.insert(t, row);
        }
    }
    let mut out: Vec<_> = unique.into_values().rev().take(2016).collect();
    out.reverse();
    out
}
pub(super) fn trim(r: &mut Revision) {
    let rows = std::mem::take(&mut r.history);
    r.history = window(r, rows);
    if r.history.is_empty() {
        r.latest = Value::Null
    }
}

// Only the admin UI sees this local context. A provider module gets no workload data.
fn local_context(s: &Admin, cores: Option<u64>) -> Value {
    let metrics = s.metrics.overview();
    let routes: Vec<_> = metrics
        .routers
        .iter()
        .filter(|r| r.spark.iter().any(|v| *v > 0))
        .take(8)
        .map(|r| {
            let recent = s.metrics.route_metrics(&[&r.name]);
            json!({"name":r.name,"requests":recent.requests,"errors":recent.errors,
                "rps":recent.requests as f64 / r.spark.len().max(1) as f64,"p95Ms":recent.p95_ms})
        })
        .collect();
    let mut rows = Vec::new();
    for project in s.supervisor.list() {
        for service in project.services {
            for process in service.running {
                rows.push((process.cpu,json!({"project":project.name,"service":service.name,
                    "pid":process.pid,"ready":process.ready,"memory":process.memory,
                    "corePercent":process.cpu,"hostPercent":cores.filter(|v|*v>0).map(|v|process.cpu/v as f32)})));
            }
        }
    }
    rows.sort_by(|a, b| b.0.total_cmp(&a.0));
    json!({"at":now(),"routes":routes,"rps":metrics.rps,"p95Ms":metrics.p95_ms,"errorRatio":metrics.error_ratio,
        "processes":rows.into_iter().take(5).map(|r|r.1).collect::<Vec<_>>()})
}

pub(super) async fn collect(s: &Arc<Admin>, r: &mut Revision, enrolling: bool) -> Result<()> {
    let mut latest = json!({});
    let mut rows = Vec::new();
    let mut binding = r.binding.clone();
    let data = match r.source() {
        "hostinger" => {
            let machine = binding.as_ref().ok_or("Confirm your VPS first")?;
            let id = machine["id"].as_u64().ok_or("Invalid VPS ID")?;
            let vm = if enrolling {
                machine.clone()
            } else {
                s.plugins.broker.details(id).await?
            };
            if !matches_vm(machine, &vm) {
                return Err("VPS identity changed. Reconnect to continue.".into());
            }
            super::policy::check(r).await?;
            let data = s.plugins.broker.sample(id).await?;
            let p = &data["point"];
            if r.latest["timestamp"].as_u64() > p["timestamp"].as_u64() {
                return Err("Provider returned an older sample".into());
            }
            let state = s.clone();
            let cores = vm["cpus"].as_u64();
            let local = tokio::task::spawn_blocking(move || local_context(&state, cores))
                .await
                .map_err(|_| "Workload summary unavailable")?;
            latest = json!({"timestamp":p["timestamp"],"cpu":p["cpu_usage"]["avg"],"limit":p["cpu_limit"],
                "throttled":p["cpu_usage_throttled"]["avg"],"local":local});
            rows = data["series"].as_array().cloned().unwrap_or_default();
            let input = json!({"point":p,"machine":{"cpus":vm["cpus"],"memoryMB":vm["memoryMB"],"diskMB":vm["diskMB"],"bandwidthMB":vm["bandwidthMB"]}});
            binding = Some(vm);
            input
        }
        "system" => {
            let metrics = s.metrics.clone();
            tokio::task::spawn_blocking(move||{
                let sample=pinghub_host::system();
                let overview=metrics.overview();
                json!({"memoryUsed":sample.memory_used,"memoryTotal":sample.memory_total,"rps":overview.rps,"p95Ms":overview.p95_ms})
            }).await.map_err(|_|"Local sampling interrupted")?
        }
        "feed" => {
            let dir = std::env::var_os("PINGHUB_PLUGIN_FEEDS")
                .ok_or("Set PINGHUB_PLUGIN_FEEDS on the server")?;
            let path = PathBuf::from(dir).join(format!("{}.json", r.id()));
            let (bytes, meta) = input(&path, 65536, false, true)
                .await
                .map_err(|_| "Feed unavailable")?;
            if !meta.is_file() {
                return Err("Feed must be a regular file".into());
            }
            let modified = meta
                .modified()
                .ok()
                .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                .ok_or("Missing feed timestamp")?
                .as_secs();
            if modified > now() + 5 {
                return Err("Feed timestamp is in the future".into());
            }
            latest["timestamp"] = json!(modified.min(now()));
            if now().saturating_sub(modified) > r.interval * 2 + 10 {
                return Err("Feed is stale. Check the writer.".into());
            }
            let feed: Value = serde_json::from_slice(&bytes).map_err(|_| "Invalid feed JSON")?;
            latest["alert"] = json!(feed["alert"].as_u64() == Some(1));
            feed
        }
        _ => return Err("Unsupported source".into()),
    };
    let mut info = runner::evaluate(r, data).await?;
    let values = info["values"].take();
    info["values"] = r.info["values"].clone();
    if info != r.info {
        return Err("Package metadata mismatch".into());
    }
    if latest["timestamp"].is_null() {
        latest["timestamp"] = json!(now());
    }
    if rows.is_empty() {
        let mut point = vec![latest["timestamp"].clone()];
        point.extend(values.as_array().ok_or("Invalid output")?.iter().cloned());
        rows.push(Value::Array(point));
    }
    latest["collectedAt"] = json!(now());
    latest["values"] = values;
    // Keep one prior local sample for impact comparison, never a nested history.
    if r.latest["local"].is_object() && r.latest["timestamp"] != latest["timestamp"] {
        latest["before"] = r.latest["local"].clone();
    } else if r.latest["before"].is_object() {
        latest["before"] = r.latest["before"].clone();
    }
    let old = std::mem::take(&mut r.history);
    r.history = window(r, old.into_iter().chain(rows));
    r.latest = latest;
    r.binding = binding;
    Ok(())
}
