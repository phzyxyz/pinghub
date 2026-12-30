//! Certificate issuance. Public names go through ACME (HTTP-01 or DNS-01). Names that
//! are not on the public Internet (`localhost`, addresses, `.internal`) are
//! signed by a local CA that the console can download.
//!
//! A failed renewal leaves the previous certificate in place.

mod acme;
mod dns;
mod local;
mod provided;
mod store;

pub use local::{ca_download, ca_pem, fresh_demo_ca, issue as issue_local};
pub use provided::{import as import_provided, ISSUER as PROVIDED_ISSUER};
pub use store::{CertRecord, CertStore, ChallengeStore};

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pinghub_config::{AcmeConfig, CompiledSnapshot};
use tracing::{info, warn};

const RENEW_WITHIN_SECS: i64 = 30 * 24 * 60 * 60;

pub async fn reconcile(
    snapshot: &CompiledSnapshot,
    store: &Arc<CertStore>,
    challenges: &Arc<ChallengeStore>,
    local_only: bool,
) {
    let Ok(_issuer) = store.issuer.try_lock() else { return };
    if !local_only {
        let hooks = snapshot.config.certificates_resolvers.values()
            .filter_map(|resolver| resolver.acme.dns_challenge.as_ref().map(|dns| dns.hook_env.as_str()));
        if let Err(error) = dns::recover(store.dir(), hooks).await {
            warn!(%error, "DNS-01 cleanup pending");
        }
    }
    let mut visited = std::collections::HashSet::new();
    for router in &snapshot.routers {
        let Some(resolver_name) = &router.cert_resolver else {
            continue;
        };
        let Some(resolver) = snapshot.config.certificates_resolvers.get(resolver_name) else {
            continue;
        };
        if router.certificate_names.is_empty() {
            continue;
        }
        for name in &router.certificate_names {
            let local = resolver.acme.ca == "internal" || is_local_name(name);
            if local_only && !local {
                continue;
            }
            if !visited.insert(name.as_str()) || !needs_issue(store, name, local) {
                continue;
            }
            store.mark(name, "renewing", None);
            let result = issue_one(&resolver.acme, name, store, challenges).await
                .and_then(|record| {
                    let issuer = record.issuer.clone();
                    store.put(record)?;
                    Ok(issuer)
                });
            store.clear_renew(name);
            match result {
                Ok(issuer) => info!(name, %issuer, "certificate ready"),
                Err(error) => {
                    store.retry_later(name);
                    warn!(name, error = %error, "certificate issuance failed");
                    store.mark(name, "failed", Some(error.to_string()));
                }
            }
        }
    }
}

fn needs_issue(store: &CertStore, name: &str, local: bool) -> bool {
    if let Some(record) = store.get(name) {
        if record.issuer == PROVIDED_ISSUER && !record.cert_pem.is_empty() {
            return false;
        }
    }
    if store.renew_requested(name) {
        return true;
    }
    if !store.retry_allowed(name) {
        return false;
    }
    match store.get(name) {
        None => true,
        // Pre-trust releases used rcgen's default expiry and omitted the
        // authority key identifier required by strict TLS clients. Reissue
        // only these local leaves. Keep the CA and uploaded chains intact.
        Some(record) => legacy_local_leaf(&record, local) || renewal_due(&record, now_unix()),
    }
}

fn legacy_local_leaf(record: &CertRecord, local: bool) -> bool {
    local && record.issuer == "internal"
        && record.not_after_unix == rcgen::date_time_ymd(4096, 1, 1).unix_timestamp()
}

fn renewal_due(record: &CertRecord, now: i64) -> bool {
    let remaining = record.not_after_unix.saturating_sub(now);
    if record.cert_pem.is_empty() || remaining <= 0 {
        return true;
    }
    if remaining > RENEW_WITHIN_SECS {
        return false;
    }
    let window = certificate_window(record, RENEW_WITHIN_SECS);
    remaining <= window
}

/// Cap renewal and operator warnings at the final third of a short-lived leaf.
pub fn certificate_window(record: &CertRecord, limit: i64) -> i64 {
    local::validity_unix(&record.cert_pem).map_or(limit, |(start, end)| {
        (end.saturating_sub(start) / 3).max(1).min(limit)
    })
}

async fn issue_one(
    acme: &AcmeConfig,
    name: &str,
    store: &CertStore,
    challenges: &ChallengeStore,
) -> anyhow::Result<CertRecord> {
    if acme.ca == "internal" || is_local_name(name) {
        return local::issue(store, name);
    }
    acme::issue(acme, store.dir(), name, challenges).await
}

pub fn is_local_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("localhost")
        || name.ends_with(".localhost")
        || name.ends_with(".internal")
        || name.ends_with(".local")
        || name.parse::<std::net::IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_legacy_internal_leaves_get_a_one_time_reissue() {
        let dir = std::env::temp_dir().join(format!("pinghub-legacy-ca-{}", std::process::id()));
        let store = CertStore::open(&dir).unwrap();
        let mut leaf = issue_local(&store, "localhost").unwrap();
        assert!(!legacy_local_leaf(&leaf, true));
        leaf.not_after_unix = rcgen::CertificateParams::default().not_after.unix_timestamp();
        assert!(legacy_local_leaf(&leaf, true));
        assert!(!legacy_local_leaf(&leaf, false));
        leaf.issuer = PROVIDED_ISSUER.to_string();
        assert!(!legacy_local_leaf(&leaf, true));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_short_lived_certificate_renews_in_its_final_third() {
        let mut params = rcgen::CertificateParams::new(vec!["example.test".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2025, 1, 7);
        let end = params.not_after.unix_timestamp();
        let key = rcgen::KeyPair::generate().unwrap();
        let record = CertRecord {
            name: "example.test".into(),
            names: vec!["example.test".into()],
            cert_pem: params.self_signed(&key).unwrap().pem(),
            key_pem: key.serialize_pem(),
            not_after_unix: end,
            issuer: "acme".into(),
            status: "valid".into(),
            error: None,
        };
        assert!(!renewal_due(&record, end - 4 * 86_400));
        assert!(renewal_due(&record, end - 86_400));
        assert!(renewal_due(&record, end));
    }

    #[test]
    fn failed_renewal_preserves_the_pair_and_allows_an_explicit_retry() {
        let dir = std::env::temp_dir().join(format!("pinghub-retry-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let name = "app.example.com";
        let store = CertStore::open(&dir).unwrap();
        let issue = || {
            let params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            CertRecord {
                name: name.into(), names: vec![name.into()],
                cert_pem: params.self_signed(&key).unwrap().pem(), key_pem: key.serialize_pem(),
                not_after_unix: now_unix() + 86400, issuer: "acme".into(),
                status: "valid".into(), error: None,
            }
        };
        let old = issue();
        store.put(old.clone()).unwrap();
        store.retry_later(name);
        store.mark(name, "failed", Some("issuer unavailable".into()));
        assert!(!needs_issue(&store, name, false));
        assert_eq!(store.get(name).unwrap().cert_pem, old.cert_pem);
        assert_eq!(CertStore::open(&dir).unwrap().get(name).unwrap().key_pem, old.key_pem);
        store.request_renew(name);
        assert!(needs_issue(&store, name, false));
        let new = issue();
        store.put(new.clone()).unwrap();
        store.clear_renew(name);
        assert!(store.retry_allowed(name));
        let current = CertStore::open(&dir).unwrap().get(name).unwrap();
        assert_eq!((current.cert_pem, current.key_pem), (new.cert_pem, new.key_pem));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_provided_certificate_is_not_replaced_by_renewal() {
        let dir = std::env::temp_dir().join(format!("pinghub-keep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        store.put(CertRecord {
            name: "app.example.com".into(),
            names: vec!["app.example.com".into()],
            cert_pem: "BEGIN CERTIFICATE".into(),
            key_pem: "BEGIN PRIVATE KEY".into(),
            not_after_unix: 1,
            issuer: PROVIDED_ISSUER.into(),
            status: "valid".into(),
            error: None,
        }).unwrap();
        store.request_renew("app.example.com");
        assert!(!needs_issue(&store, "app.example.com", false));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_unix_public() -> i64 {
    now_unix()
}
