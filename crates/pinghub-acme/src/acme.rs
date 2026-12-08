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
    let directory = directory_url(config);
    let account = load_or_create_account(dir, &config.email, &directory).await?;
    let identifier = Identifier::Dns(name.to_string());
    let mut order = account
        .new_order(&NewOrder::new(&[identifier]))
        .await
        .context("create ACME order")?;

    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        let mut authz = authz.context("authorization")?;
        if authz.status == AuthorizationStatus::Valid {
            continue;
        }
        let mut challenge = authz
            .challenge(ChallengeType::Http01)
            .context("HTTP-01 challenge is not offered")?;
        let key_auth = challenge.key_authorization();
        let token = challenge.token.clone();
        challenges.insert(&token, key_auth.as_str());
        let ready = challenge.set_ready().await;
        challenges.remove(&token);
        ready.context("mark challenge ready")?;
    }
    drop(authorizations);

    let policy = RetryPolicy::new()
        .initial_delay(Duration::from_secs(2))
        .timeout(Duration::from_secs(90));
    let status = order
        .poll_ready(&policy)
        .await
        .context("order did not become ready")?;
    if status != instant_acme::OrderStatus::Ready && status != instant_acme::OrderStatus::Valid {
        anyhow::bail!("ACME order status is {status:?}");
    }
    let key_pem = order.finalize().await.context("finalize order")?;
    let cert_pem = order
        .poll_certificate(&policy)
        .await
        .context("download certificate")?;
    let not_after_unix = not_after_unix(&cert_pem).unwrap_or(0);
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

fn directory_url(config: &AcmeConfig) -> String {
    match config.ca.as_str() {
        "letsencrypt" => LetsEncrypt::Production.url().to_string(),
        "letsencrypt-staging" => LetsEncrypt::Staging.url().to_string(),
        other => other.to_string(),
    }
}

async fn load_or_create_account(dir: &Path, email: &str, directory: &str) -> anyhow::Result<Account> {
    let path = dir.join("account.json");
    if path.exists() {
        let text = std::fs::read_to_string(&path)?;
        let stored: StoredAccount = serde_json::from_str(&text).context("account file")?;
        if stored.directory == directory {
            return Account::builder()
                .context("account builder")?
                .from_credentials(stored.credentials)
                .await
                .context("restore ACME account");
        }
    }
    let contact = format!("mailto:{email}");
    let (account, credentials) = Account::builder()
        .context("account builder")?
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
    std::fs::write(path, serde_json::to_vec_pretty(&stored)?)?;
    Ok(account)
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
