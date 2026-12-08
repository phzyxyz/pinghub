//! Certificate issuance. Public names go through ACME (HTTP-01). Names that
//! are not on the public Internet (`localhost`, addresses, `.internal`) are
//! signed by a local CA that the console can download.
//!
//! A failed renewal leaves the previous certificate in place.

mod acme;
mod local;
mod provided;
mod store;

pub use local::{ca_pem, issue as issue_local};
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
            if !needs_issue(store, name) {
                continue;
            }
            store.mark(name, "renewing", None);
            let result = issue_one(&resolver.acme, name, store, challenges).await;
            store.clear_renew(name);
            match result {
                Ok(record) => {
                    info!(name, issuer = %record.issuer, "certificate ready");
                    store.put(record);
                }
                Err(error) => {
                    warn!(name, error = %error, "certificate issuance failed");
                    store.mark(name, "failed", Some(error.to_string()));
                }
            }
        }
    }
}

fn needs_issue(store: &CertStore, name: &str) -> bool {
    if let Some(record) = store.get(name) {
        if record.issuer == PROVIDED_ISSUER && !record.cert_pem.is_empty() {
            return false;
        }
    }
    if store.renew_requested(name) {
        return true;
    }
    match store.get(name) {
        None => true,
        Some(record) => {
            let now = now_unix();
            record.not_after_unix - now < RENEW_WITHIN_SECS || record.cert_pem.is_empty()
        }
    }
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
        });
        store.request_renew("app.example.com");
        assert!(!needs_issue(&store, "app.example.com"));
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
