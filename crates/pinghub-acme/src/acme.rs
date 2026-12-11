use std::path::Path;
use std::time::Duration;

use anyhow::Context;
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    RetryPolicy,
};
use serde::{Deserialize, Serialize};

use crate::local::not_after_unix;
use crate::store::{CertRecord, ChallengeStore};
use pinghub_config::AcmeConfig;

#[derive(Serialize, Deserialize)]
struct StoredAccount {
    credentials: instant_acme::AccountCredentials,
    directory: String,
}

pub async fn issue(
    config: &AcmeConfig,
    dir: &Path,
    name: &str,
    challenges: &ChallengeStore,
) -> anyhow::Result<CertRecord> {
    let mut dns = None;
    let result = tokio::time::timeout(
        Duration::from_secs(420),
        issue_order(config, dir, name, challenges, &mut dns),
    )
    .await
    .context("ACME order timed out");
    if let Some(dns) = dns {
        if let Err(error) = dns.cleanup(dir).await {
            tracing::warn!(%error, "DNS-01 cleanup will retry");
        }
    }
    result?
}

async fn issue_order(
    config: &AcmeConfig,
    dir: &Path,
    name: &str,
    challenges: &ChallengeStore,
    dns: &mut Option<crate::dns::Record>,
) -> anyhow::Result<CertRecord> {
    let directory = directory_url(config);
    let account = load_or_create_account(dir, &config.email, &directory).await?;
    let identifier = Identifier::Dns(name.to_string());
    let mut order = account
        .new_order(&NewOrder::new(&[identifier]))
        .await
        .context("create ACME order")?;

    let mut tokens = HttpTokens {
        store: challenges,
        active: Vec::new(),
    };
    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        let mut authz = authz.context("authorization")?;
        if authz.status == AuthorizationStatus::Valid {
            continue;
        }
        let kind = if config.dns_challenge.is_some() {
            ChallengeType::Dns01
        } else {
            ChallengeType::Http01
        };
        let mut challenge = authz
            .challenge(kind)
            .context("configured ACME challenge is not offered")?;
        let key_auth = challenge.key_authorization();
        if let Some(settings) = &config.dns_challenge {
            // Each order has one identifier. Refuse another pending authorization
            // rather than losing the identity of a TXT record we already created.
            if dns.is_some() {
                anyhow::bail!("unexpected additional DNS-01 authorization");
            }
            let record = crate::dns::Record::new(&settings.hook_env, name, key_auth.dns_value())?;
            dns.insert(record).present(dir).await?;
        } else {
            let token = challenge.token.clone();
            challenges.insert(&token, key_auth.as_str());
            tokens.active.push(token);
        }
        challenge
            .set_ready()
            .await
            .context("mark challenge ready")?;
    }
    drop(authorizations);

    let policy = RetryPolicy::new()
        .initial_delay(Duration::from_secs(2))
        .timeout(Duration::from_secs(90));
    let status = order
        .poll_ready(&policy)
        .await
        .context("order did not become ready")?;
    drop(tokens);
    if status != instant_acme::OrderStatus::Ready && status != instant_acme::OrderStatus::Valid {
        anyhow::bail!("ACME order status is {status:?}");
    }
    let key_pem = order.finalize().await.context("finalize order")?;
    let cert_pem = order
        .poll_certificate(&policy)
        .await
        .context("download certificate")?;
    let not_after_unix = not_after_unix(&cert_pem).context("validate ACME certificate expiry")?;
    Ok(CertRecord {
        name: name.to_string(),
        names: vec![name.to_string()],
        cert_pem,
        key_pem,
        not_after_unix,
        issuer: config.ca.clone(),
        status: "valid".into(),
        error: None,
    })
}

struct HttpTokens<'a> {
    store: &'a ChallengeStore,
    active: Vec<String>,
}

impl Drop for HttpTokens<'_> {
    fn drop(&mut self) {
        for token in &self.active {
            self.store.remove(token);
        }
    }
}

fn directory_url(config: &AcmeConfig) -> String {
    match config.ca.as_str() {
        "letsencrypt" => LetsEncrypt::Production.url().to_string(),
        "letsencrypt-staging" => LetsEncrypt::Staging.url().to_string(),
        other => other.to_string(),
    }
}

async fn load_or_create_account(
    dir: &Path,
    email: &str,
    directory: &str,
) -> anyhow::Result<Account> {
    let path = dir.join("account.json");
    if path.exists() {
        let text = std::fs::read_to_string(&path)?;
        let stored: StoredAccount = serde_json::from_str(&text).context("account file")?;
        if stored.directory == directory {
            return account_builder(directory)?
                .from_credentials(stored.credentials)
                .await
                .context("restore ACME account");
        }
    }
    let contact = format!("mailto:{email}");
    let (account, credentials) = account_builder(directory)?
        .create(
            &NewAccount {
                contact: &[&contact],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.to_string(),
            None,
        )
        .await
        .context("create ACME account")?;
    let stored = StoredAccount {
        credentials,
        directory: directory.to_string(),
    };
    pinghub_config::write_atomic(&path, &serde_json::to_vec_pretty(&stored)?)?;
    Ok(account)
}

fn account_builder(directory: &str) -> anyhow::Result<instant_acme::AccountBuilder> {
    if directory != LetsEncrypt::Production.url() && directory != LetsEncrypt::Staging.url() {
        if let Some(path) = std::env::var_os("PINGHUB_ACME_ROOT_CA") {
            return Account::builder_with_root(path)
                .context("load custom ACME directory trust root");
        }
    }
    Account::builder().context("account builder")
}

#[cfg(test)]
mod tests {
    use super::directory_url;
    use pinghub_config::AcmeConfig;

    fn config(ca: &str) -> AcmeConfig {
        AcmeConfig {
            email: "ops@example.com".into(),
            ca: ca.into(),
            storage: "./data/certs".into(),
            http_challenge: None,
            dns_challenge: None,
        }
    }

    #[test]
    fn letsencrypt_is_the_production_directory() {
        assert_eq!(
            directory_url(&config("letsencrypt")),
            "https://acme-v02.api.letsencrypt.org/directory"
        );
        assert_eq!(
            directory_url(&config("letsencrypt-staging")),
            "https://acme-staging-v02.api.letsencrypt.org/directory"
        );
        assert_eq!(
            directory_url(&config("https://acme.example/directory")),
            "https://acme.example/directory"
        );
    }
}
