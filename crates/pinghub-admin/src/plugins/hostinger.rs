//! Fixed, read-only provider broker. Neither a package nor the browser supplies a URL.
use super::{now, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

#[derive(Default)]
pub(super) struct Broker {
    retry: AtomicU64,
    next: tokio::sync::Mutex<u64>,
    #[cfg(test)]
    responses: Option<std::collections::BTreeMap<String, Value>>,
}
fn valid_id(id: u64) -> Result<u64> {
    if id == 0 || id > 9_007_199_254_740_991 {
        return Err("Invalid VM ID".into());
    }
    Ok(id)
}
fn text(v: &Value) -> Value {
    v.as_str()
        .filter(|s| s.len() <= 256 && !s.chars().any(char::is_control))
        .map_or(Value::Null, |s| json!(s))
}
pub(super) fn machine(v: &Value) -> Result<Value> {
    let id = valid_id(v["id"].as_u64().unwrap_or_default())?;
    let created = text(&v["created_at"]);
    if !created.as_str().is_some_and(|s| !s.trim().is_empty()) {
        return Err("Missing VPS creation time. Cannot verify identity.".into());
    }
    let mut ips = Vec::new();
    for group in ["ipv4", "ipv6"] {
        for ip in v[group].as_array().into_iter().flatten().take(4) {
            if let Some(addr) = ip["address"]
                .as_str()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            {
                ips.push(addr.to_string());
            }
        }
    }
    Ok(
        json!({"id":id,"hostname":text(&v["hostname"]),"plan":text(&v["plan"]),"state":text(&v["state"]),
        "created":created,"cpus":v["cpus"].as_u64().filter(|n|*n>0),"memoryMB":v["memory"].as_u64(),
        "diskMB":v["disk"].as_u64(),"bandwidthMB":v["bandwidth"].as_u64(),"ips":ips,"firewall":v["firewall_group_id"].as_u64()}),
    )
}

fn percent(v: &Value) -> Option<f64> {
    v.as_f64().filter(|n| (0.0..=100.0).contains(n))
}
fn stats(v: &Value) -> Value {
    json!({"avg":percent(&v["avg"]),"min":percent(&v["min"]),"max":percent(&v["max"])})
}
pub(super) fn metrics(v: &Value, at: u64) -> Result<Value> {
    if v["period"] != "daily" || v["resolution"] != "5m" {
        return Err("Unexpected provider time resolution".into());
    }
    let points = v["points"].as_array().ok_or("Missing provider readings")?;
    let mut data = std::collections::BTreeMap::new();
    for p in points {
        let Some(t) = p["timestamp"]
            .as_u64()
            .filter(|t| *t > 0 && *t <= at && at - *t <= 86400)
        else {
            continue;
        };
        let cpu = stats(&p["cpu_usage"]);
        let throttle = stats(&p["cpu_usage_throttled"]);
        let limit = percent(&p["cpu_limit"]);
        data.insert(t,json!({"timestamp":t,"cpu_usage":cpu,"cpu_usage_throttled":throttle,"cpu_limit":limit,
            "memory":{"used_avg":p["memory"]["used_avg"].as_u64(),"used_max":p["memory"]["used_max"].as_u64(),"total":p["memory"]["total"].as_u64()},
            "disk":{"used_avg":p["disk"]["used_avg"].as_u64(),"used_max":p["disk"]["used_max"].as_u64()},
            "bandwidth":{"in":p["bandwidth"]["in"].as_u64(),"out":p["bandwidth"]["out"].as_u64(),"total":p["bandwidth"]["total"].as_u64()},
            "uptime":p["uptime"].as_u64()}));
    }
    let point = data.last_key_value().ok_or("No recent provider sample")?.1;
    let series: Vec<_> = data
        .values()
        .rev()
        .take(288)
        .map(|p| {
            json!([
                p["timestamp"],
                p["cpu_usage"]["avg"],
                p["cpu_usage_throttled"]["avg"],
                p["cpu_limit"]
            ])
        })
        .collect();
    Ok(json!({"point":point,"series":series.into_iter().rev().collect::<Vec<_>>() }))
}

impl Broker {
    async fn get(&self, path: &str) -> Result<Value> {
        #[cfg(test)]
        if let Some(responses) = &self.responses {
            return responses
                .get(path)
                .cloned()
                .ok_or_else(|| "Unexpected endpoint".into());
        }
        // Shared across enrollment, all instances and manual refreshes.
        {
            let mut next = self.next.lock().await;
            let now = now();
            if self.retry.load(Ordering::Relaxed) > now {
                return Err("Hostinger requested a polling pause".into());
            }
            if *next > now {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            if self.retry.load(Ordering::Relaxed) > super::now() {
                return Err("Hostinger requested a polling pause".into());
            }
            *next = super::now() + 1;
        }
        tokio::time::timeout(Duration::from_secs(5), self.fetch(path))
            .await
            .map_err(|_| "Hostinger request timed out".to_string())?
    }

    async fn fetch(&self, path: &str) -> Result<Value> {
        let secret = token().await?;
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls =
            ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
                .with_safe_default_protocol_versions()
                .map_err(|_| "TLS configuration failed")?
                .with_root_certificates(roots)
                .with_no_client_auth();
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        let client = Client::builder(TokioExecutor::new()).build::<_, Empty<Bytes>>(connector);
        let mut auth = axum::http::HeaderValue::from_str(&format!("Bearer {secret}"))
            .map_err(|_| "Invalid token")?;
        auth.set_sensitive(true);
        let req =
            axum::http::Request::get(format!("https://developers.hostinger.com/api/vps/{path}"))
                .header("Authorization", auth)
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .body(Empty::new())
                .map_err(|_| "Invalid provider request")?;
        let response = client
            .request(req)
            .await
            .map_err(|_| "Hostinger network or TLS failure")?;
        match response.status().as_u16() {
            200 => {}
            401 | 403 => {
                return Err("Access denied. Check Hostinger token permissions and expiry.".into())
            }
            404 if path.ends_with("/snapshot") => return Ok(Value::Null),
            404 => return Err("VPS unavailable. Verify the selected instance.".into()),
            429 => {
                let wait = response
                    .headers()
                    .get("retry-after")
                    .and_then(|h| h.to_str().ok())
                    .and_then(|h| h.parse::<u64>().ok())
                    .unwrap_or(300);
                self.retry
                    .fetch_max(now().saturating_add(wait.max(60)), Ordering::Relaxed);
                return Err("Hostinger rate limit reached. Collection paused.".into());
            }
            _ => return Err("Hostinger rejected the request".into()),
        }
        let mut body = response.into_body();
        let mut buf = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(chunk) = frame
                .map_err(|_| "Incomplete provider response")?
                .into_data()
            {
                if buf.len() + chunk.len() > 1_048_576 {
                    return Err("Provider response exceeds 1 MiB".into());
                }
                buf.extend_from_slice(&chunk);
            }
        }
        serde_json::from_slice(&buf).map_err(|_| "Invalid Hostinger response".into())
    }
    pub(super) async fn machines(&self) -> Result<Value> {
        let data = self.get("v1/virtual-machines").await?;
        let rows = data
            .as_array()
            .ok_or("Invalid VPS list")?
            .iter()
            .take(256)
            .map(machine)
            .collect::<Result<Vec<_>>>()?;
        Ok(json!(rows))
    }
    pub(super) async fn details(&self, id: u64) -> Result<Value> {
        let row = machine(
            &self
                .get(&format!("v1/virtual-machines/{}", valid_id(id)?))
                .await?,
        )?;
        if row["id"] != id {
            return Err("Hostinger returned a different VM".into());
        }
        Ok(row)
    }
    pub(super) async fn sample(&self, id: u64) -> Result<Value> {
        let v = self
            .get(&format!(
                "v2/virtual-machines/{}/metrics?period=daily",
                valid_id(id)?
            ))
            .await?;
        metrics(&v, now())
    }
    pub(super) async fn inventory(&self, binding: &Value) -> Result<Value> {
        let id = binding["id"].as_u64().ok_or("No VM selected")?;
        let actual = self.details(id).await?;
        if !super::samples::matches_vm(binding, &actual) {
            return Err("VPS identity changed. Reconnect to continue.".into());
        }
        let path = format!("v1/virtual-machines/{}", valid_id(id)?);
        let backups = self.get(&format!("{path}/backups")).await?;
        let snapshot = self.get(&format!("{path}/snapshot")).await?;
        let actions = self.get(&format!("{path}/actions")).await?;
        let times: Vec<_> = backups["data"]
            .as_array()
            .ok_or("Invalid backup response")?
            .iter()
            .map(|b| text(&b["created_at"]))
            .take(10)
            .collect();
        let actions:Vec<_>=actions["data"].as_array().ok_or("Invalid action response")?.iter().take(5).map(|a|json!({"name":text(&a["name"]),"state":text(&a["state"]),"at":text(&a["created_at"])})).collect();
        Ok(
            json!({"backups":times,"snapshot":text(&snapshot["created_at"]),"expires":text(&snapshot["expires_at"]),"actions":actions}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enrollment_metrics_and_inventory_follow_the_provider_schema() {
        let vm = json!({"id":42,"cpus":4,"memory":8192,"disk":51200,"bandwidth":1000000,"plan":"KVM 4","hostname":"example.test","created_at":"2026-11-30","ipv4":[{"address":"192.0.2.2"}]});
        let mut responses = std::collections::BTreeMap::new();
        responses.insert("v1/virtual-machines".into(), json!([vm]));
        responses.insert("v1/virtual-machines/42".into(), vm);
        responses.insert(
            "v2/virtual-machines/42/metrics?period=daily".into(),
            json!({
            "period":"daily","resolution":"5m","points":[{
                "timestamp":now()-300,"cpu_usage":{"avg":66.5},"cpu_usage_throttled":{"avg":0.8},
                "cpu_limit":66,"memory":{"used_avg":143},"bandwidth":{"out":132},"uptime":900
            }]}),
        );
        responses.insert(
            "v1/virtual-machines/42/backups".into(),
            json!({"data":[{"created_at":"yesterday","id":7}]}),
        );
        responses.insert("v1/virtual-machines/42/snapshot".into(), Value::Null);
        responses.insert("v1/virtual-machines/42/actions".into(),json!({"data":[{"name":"stop","state":"success","created_at":"today","private":"secret"}]}));
        let broker = Broker {
            responses: Some(responses),
            ..Default::default()
        };
        let chosen = &broker.machines().await.unwrap()[0];
        assert_eq!(chosen, &broker.details(42).await.unwrap());
        assert!(broker.details(41).await.is_err());
        let sample = broker.sample(42).await.unwrap();
        assert_eq!(sample["point"]["cpu_usage"]["avg"], 66.5);
        assert_eq!(sample["point"]["bandwidth"]["out"], 132);
        let mut replaced = chosen.clone();
        replaced["created"] = json!("different");
        assert!(broker
            .inventory(&replaced)
            .await
            .unwrap_err()
            .contains("identity changed"));
        let inventory = broker.inventory(chosen).await.unwrap();
        assert!(inventory["snapshot"].is_null());
        assert_eq!(inventory["backups"][0], "yesterday");
        assert!(!inventory.to_string().contains("secret"));
    }
    #[test]
    fn missing_identity_is_never_a_match() {
        for missing in [Value::Null, json!(""), json!(" "), json!(false)] {
            let vm = json!({"id":42, "created":missing, "created_at":missing});
            assert!(machine(&vm).is_err());
            assert!(!super::super::samples::matches_vm(&vm, &vm));
        }
    }

    #[tokio::test]
    async fn rate_limit_blocks_requests_across_operations() {
        let broker = Broker::default();
        broker.retry.store(now() + 60, Ordering::Relaxed);
        assert!(broker.machines().await.unwrap_err().contains("pause"));
        assert!(broker
            .inventory(&json!({"id":42}))
            .await
            .unwrap_err()
            .contains("pause"));
    }
}

pub(super) async fn token() -> Result<String> {
    let path = std::env::var_os("PINGHUB_HOSTINGER_TOKEN_FILE")
        .ok_or("Set PINGHUB_HOSTINGER_TOKEN_FILE on the server")?;
    let (bytes, _) = super::input(std::path::Path::new(&path), 8192, true, false)
        .await
        .map_err(|_| "Cannot read Hostinger token. Check ownership and permissions.")?;
    let secret = std::str::from_utf8(&bytes)
        .map_err(|_| "Invalid token file")?
        .trim();
    if secret.is_empty() || !secret.bytes().all(|c| c.is_ascii_graphic()) {
        return Err("Invalid Hostinger token".into());
    }
    Ok(secret.to_string())
}
