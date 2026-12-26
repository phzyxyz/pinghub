use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::{msg, Admin};

const MAX_TARGETS: usize = 24;
const PARALLEL_PROBES: usize = 6;
const PROBE_TIMEOUT: Duration = Duration::from_millis(800);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct About {
    pinghub: &'static str,
    revision: &'static str,
    pingora: &'static str,
    platform: &'static str,
    architecture: &'static str,
}

fn build() -> About {
    About {
        revision: crate::BUILD_ID,
        pinghub: env!("CARGO_PKG_VERSION"),
        pingora: env!("PINGHUB_PINGORA_VERSION"),
        platform: std::env::consts::OS,
        architecture: std::env::consts::ARCH,
    }
}

pub(crate) async fn about() -> Json<About> {
    Json(build())
}

#[derive(Serialize)]
struct Check {
    name: &'static str,
    status: &'static str,
    detail: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    build: About,
    at_unix: i64,
    checks: Vec<Check>,
}

pub(crate) async fn run(State(state): State<Arc<Admin>>) -> Response {
    let Ok(_run) = state.diagnostic_run.try_lock() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(msg("A diagnostic run is in progress.")),
        )
            .into_response();
    };
    let snapshot = state.snapshot.load_full();
    let targets = snapshot
        .services
        .values()
        .flat_map(|service| service.servers.iter())
        .map(|server| (server.target.host.clone(), server.target.port))
        .chain(
            snapshot
                .entry_points
                .values()
                .filter_map(|entry| entry.tcp_target)
                .map(|target| (target.ip().to_string(), target.port())),
        )
        .collect();
    let now = pinghub_acme::now_unix_public();
    let certificates = certificate_status(&state, &snapshot, now);
    let (listeners, upstreams, disk, (docker, docker_detail)) = tokio::join!(
        listener_check(&state, &snapshot),
        tcp_check("Upstream reachability", targets),
        disk_check(state.history.root()),
        state.docker_discovery.diagnostic(),
    );
    let (dropped, errors, last) = state.logs.write_health();
    let log_status = if errors > 0 || dropped > 0 { "warning" } else if last == 0 { "skipped" } else { "pass" };
    let config = state.history.config_path();
    let writable = config.parent().is_some_and(|root| {
        let Ok(id) = crate::fresh_token() else { return false };
        let probe = root.join(format!(".write-check-{id}"));
        pinghub_config::write_atomic(&probe, b"").is_ok() && std::fs::remove_file(&probe).is_ok()
    });
    let pending = state.host.list_stacks().iter().filter(|record| record.recovery_required).count();
    let deployments = match crate::deployment::recovery_counts(&state).await {
        Some((interrupted, unreadable)) => check("Deployment recovery",
            if interrupted + unreadable == 0 { "pass" } else { "warning" },
            format!("{interrupted} require recovery · {unreadable} unreadable records")),
        None => check("Deployment recovery", "warning", "Could not read deployment records"),
    };
    let loss = crate::telemetry_loss(&state);
    let disabled = !snapshot.config.observe.traces.trim().is_empty() && !state.traces.enabled();
    let tracing = if disabled || loss.trace_drops > 0 || loss.trace_failures > 0 { "warning" }
        else if state.traces.enabled() { "pass" } else { "skipped" };
    let peers = state.metrics.upstream_stats();
    let active = peers.iter().filter(|p| p.active_check).count();
    let waiting = peers.iter().filter(|p| p.active_check && p.probe.is_none()).count();
    let warnings = peers.iter().filter(|p| p.active_check && p.needs_attention(now as u64)).count();
    Json(Report {
        build: build(),
        at_unix: now,
        checks: vec![
            listeners,
            check("Configuration storage", if writable { "pass" } else { "fail" },
                format!("{} · live revision {}", config.display(), snapshot.version)),
            check("Stack recovery", if pending == 0 { "pass" } else { "warning" }, format!("{pending} interrupted changes")),
            deployments,
            check("Active readiness", if warnings > 0 { "warning" } else if active == 0 || waiting > 0 { "skipped" } else { "pass" },
                format!("{active} monitored · {waiting} awaiting a result · {warnings} need attention")),
            check("Trace delivery", tracing,
                if disabled { "Trace export disabled. Check the collector URL and CA.".to_owned() }
                else { format!("Since startup · {} spans dropped · {} spans failed to export", loss.trace_drops, loss.trace_failures) }),
            check("Access log", log_status,
                format!("{dropped} dropped · {errors} write errors · last recorded event (Unix ms) {last}")),
            certificates,
            upstreams,
            disk,
            check(state.docker_discovery.diagnostic_title(), docker, docker_detail),
        ],
    })
    .into_response()
}

async fn listener_check(state: &Admin, snapshot: &pinghub_config::CompiledSnapshot) -> Check {
    let mut expected = 0;
    let mut bound = 0;
    let mut tunnels = BTreeSet::new();
    {
        let active = state.bound.load();
        for entry in snapshot.entry_points.values() {
            if entry.tcp_target.is_some() {
                let address = loopback(entry.listen);
                tunnels.insert((address.ip().to_string(), address.port()));
            } else {
                expected += 1;
                if active
                    .iter()
                    .any(|item| item.address == entry.address && item.tls == entry.tls)
                {
                    bound += 1;
                }
            }
        }
    }
    let tunnels = tcp_check("Tunnel listeners", tunnels).await;
    let status = if bound < expected || tunnels.status == "fail" {
        "fail"
    } else if tunnels.status == "warning" {
        "warning"
    } else {
        "pass"
    };
    let detail = format!("{bound}/{expected} HTTP listeners bound by Pinghub.");
    if tunnels.status == "skipped" {
        check("Listeners", status, detail)
    } else {
        check(
            "Listeners",
            status,
            format!("{detail} Tunnel listeners: {}", tunnels.detail),
        )
    }
}

fn loopback(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => (Ipv4Addr::LOCALHOST, address.port()).into(),
        IpAddr::V6(ip) if ip.is_unspecified() => (Ipv6Addr::LOCALHOST, address.port()).into(),
        _ => address,
    }
}

async fn tcp_check(name: &'static str, targets: BTreeSet<(String, u16)>) -> Check {
    let total = targets.len();
    if total == 0 {
        return check(name, "skipped", "No targets configured.");
    }
    let mut probed = 0;
    let mut reachable = 0;
    let mut tasks = JoinSet::new();
    for (host, port) in targets.into_iter().take(MAX_TARGETS) {
        tasks.spawn(async move {
            tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect((host.as_str(), port)))
                .await
                .is_ok_and(|result| result.is_ok())
        });
        probed += 1;
        if tasks.len() >= PARALLEL_PROBES {
            reachable += usize::from(
                tasks
                    .join_next()
                    .await
                    .is_some_and(|result| result.unwrap_or(false)),
            );
        }
    }
    while let Some(result) = tasks.join_next().await {
        reachable += usize::from(result.unwrap_or(false));
    }
    let status = if reachable < probed {
        "fail"
    } else if probed < total {
        "warning"
    } else {
        "pass"
    };
    check(
        name,
        status,
        format!(
            "{reachable}/{probed} tested TCP targets reachable. {} skipped.",
            total - probed
        ),
    )
}

fn certificate_status(
    state: &Admin,
    snapshot: &pinghub_config::CompiledSnapshot,
    now: i64,
) -> Check {
    let certs = state.certs.list();
    let expected: BTreeSet<_> = snapshot
        .routers
        .iter()
        .filter(|route| route.cert_resolver.is_some())
        .flat_map(|route| &route.certificate_names)
        .collect();
    let missing = expected
        .iter()
        .filter(|name| {
            !certs.iter().any(|record| {
                !record.cert_pem.is_empty()
                    && record
                        .names
                        .iter()
                        .any(|pattern| certificate_covers(pattern, name))
            })
        })
        .count();
    let failed = certs
        .iter()
        .filter(|record| record.status == "failed")
        .count();
    let expiring = certs
        .iter()
        .filter(|record| {
            let remaining = record.not_after_unix.saturating_sub(now);
            record.not_after_unix > 0
                && remaining <= 14 * 86_400
                && remaining <= pinghub_acme::certificate_window(record, 14 * 86_400)
        })
        .count();
    let pending = state.certs.dns_cleanup_pending();
    let status = if missing != 0 || failed != 0 || expiring != 0 || pending {
        "warning"
    } else if certs.is_empty() {
        "skipped"
    } else {
        "pass"
    };
    let cleanup = if pending {
        " · DNS-01 TXT cleanup pending"
    } else {
        ""
    };
    check("Certificates", status, format!(
        "{} stored · {missing} expected names missing · {expiring} near expiry or expired · {failed} renewal failures{cleanup}",
        certs.len()
    ))
}

fn certificate_covers(pattern: &str, name: &str) -> bool {
    if pattern.eq_ignore_ascii_case(name) {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    name.split_once('.')
        .is_some_and(|(label, host)| label != "*" && host.eq_ignore_ascii_case(suffix))
}

async fn disk_check(path: &Path) -> Check {
    let Some((free, total)) = disk_space(path).await.filter(|(_, total)| *total != 0) else {
        return check(
            "Data disk space",
            "skipped",
            "Free space could not be measured.",
        );
    };
    let percent = free.saturating_mul(100) / total;
    let status = if free == 0 {
        "fail"
    } else if percent < 5 || free < 512 * 1024 * 1024 {
        "warning"
    } else {
        "pass"
    };
    check(
        "Data disk space",
        status,
        format!(
            "{:.2} GiB free · {percent}% available",
            free as f64 / 1_073_741_824.0
        ),
    )
}

#[cfg(unix)]
async fn disk_space(path: &Path) -> Option<(u64, u64)> {
    let path = std::path::absolute(path).ok()?;
    let mut command = tokio::process::Command::new("/bin/df");
    command
        .args(["-Pk"])
        .arg(path)
        .env("LC_ALL", "C")
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(2), command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    let fields: Vec<_> = text.lines().nth(1)?.split_whitespace().collect();
    let bytes = |index: usize| fields.get(index)?.parse::<u64>().ok()?.checked_mul(1024);
    Some((bytes(3)?, bytes(1)?))
}

#[cfg(windows)]
async fn disk_space(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            path: *const u16,
            available: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
    }
    let path = path.to_owned();
    tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || {
            let path = std::path::absolute(path).ok()?;
            let wide: Vec<_> = path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let (mut available, mut total) = (0, 0);
            // The path is a NUL-terminated UTF-16 string and both outputs are writable.
            let status = unsafe {
                GetDiskFreeSpaceExW(
                    wide.as_ptr(),
                    &mut available,
                    &mut total,
                    std::ptr::null_mut(),
                )
            };
            (status != 0).then_some((available, total))
        }),
    )
    .await
    .ok()?
    .ok()?
}

#[cfg(not(any(unix, windows)))]
async fn disk_space(_: &Path) -> Option<(u64, u64)> {
    None
}

fn check(name: &'static str, status: &'static str, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_covers_one_label_and_its_own_identifier() {
        assert!(certificate_covers("*.example.test", "*.example.test"));
        assert!(certificate_covers("*.example.test", "App.example.test"));
        assert!(!certificate_covers(
            "*.example.test",
            "sub.app.example.test"
        ));
        assert!(!certificate_covers("*.example.test", "example.test"));
    }
}
