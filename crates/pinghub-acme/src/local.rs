pub(crate) mod status;

use std::fs;

use anyhow::{ensure, Context};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use x509_parser::pem::parse_x509_pem;

use crate::store::{CertRecord, CertStore};

pub fn issue(store: &CertStore, name: &str) -> anyhow::Result<CertRecord> {
    let issuer = load_or_create_ca(store)?;
    let leaf_key = KeyPair::generate().context("generate leaf key")?;
    let mut params = CertificateParams::new(vec![name.to_string()]).context("leaf params")?;
    let now = time::OffsetDateTime::now_utc();
    params.use_authority_key_identifier_extension = true;
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(90);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    params.distinguished_name = dn;
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    let leaf = params.signed_by(&leaf_key, &issuer).context("sign leaf")?;
    let cert_pem = leaf.pem();
    let key_pem = leaf_key.serialize_pem();
    let not_after_unix = not_after_unix(&cert_pem).unwrap_or(0);
    Ok(CertRecord {
        name: name.to_string(),
        names: vec![name.to_string()],
        cert_pem,
        key_pem,
        not_after_unix,
        issuer: "internal".into(),
        status: "valid".into(),
        error: None,
    })
}

pub fn ca_pem(store: &CertStore) -> anyhow::Result<String> {
    Ok(ca_pair(store, CaMode::LoadOrCreate)?.1)
}

pub fn ca_download(store: &CertStore) -> anyhow::Result<(String, Vec<u8>)> {
    let pem = ca_pem(store)?;
    let der = parse_x509_pem(pem.as_bytes())
        .context("invalid local CA")?
        .1
        .contents;
    Ok((pem, der))
}

/// Used only before starting the first interactive demo. Never offer an
/// existing root, even if another process created it during bootstrap.
pub fn fresh_demo_ca(store: &CertStore) -> anyhow::Result<String> {
    Ok(ca_pair(store, CaMode::Fresh)?.1)
}

fn load_or_create_ca(store: &CertStore) -> anyhow::Result<Issuer<'static, KeyPair>> {
    Ok(ca_pair(store, CaMode::LoadOrCreate)?.0)
}

enum CaMode {
    Fresh,
    LoadOrCreate,
    Existing,
}

fn ca_pair(store: &CertStore, mode: CaMode) -> anyhow::Result<(Issuer<'static, KeyPair>, String)> {
    let dir = store.dir();
    // Serialize creation with concurrent issuer, download and handoff processes.
    let guard = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".ca.lock"))?;
    // Never wait indefinitely on another process from a console request.
    guard
        .try_lock()
        .context("Local CA is busy. Retry in a moment")?;
    let cert_path = dir.join("ca.pem");
    let key_path = dir.join("ca.key");
    let has_cert = cert_path.try_exists()?;
    ensure!(
        has_cert == key_path.try_exists()?,
        "Local CA pair incomplete. Restore the matching ca.pem and ca.key from backup."
    );
    if has_cert {
        ensure!(
            !matches!(mode, CaMode::Fresh),
            "Refusing automatic trust of a pre-existing root"
        );
        let cert_pem = fs::read_to_string(&cert_path)?;
        let key_pem = fs::read_to_string(&key_path)?;
        let key = KeyPair::from_pem(&key_pem).context("parse CA key")?;
        let (rest, pem) =
            parse_x509_pem(cert_pem.as_bytes()).context("parse CA public certificate")?;
        ensure!(
            pem.label == "CERTIFICATE"
                && cert_pem
                    .trim_start()
                    .starts_with("-----BEGIN CERTIFICATE-----")
                && rest.iter().all(u8::is_ascii_whitespace),
            "Invalid local CA file"
        );
        let cert = pem.parse_x509().context("parse CA public key")?;
        ensure!(
            cert.is_ca()
                && cert.public_key().subject_public_key.data.as_ref() == key.public_key_raw(),
            "Local CA certificate and key do not match. Restore the original pair."
        );
        let issuer = Issuer::from_ca_cert_pem(&cert_pem, key).context("parse CA certificate")?;
        return Ok((issuer, cert_pem));
    }
    ensure!(!matches!(mode, CaMode::Existing), "Missing local CA");
    ensure!(
        !store
            .list()
            .iter()
            .any(|r| r.issuer == "internal" && !r.cert_pem.is_empty()),
        "Missing local CA. Restore the original ca.pem and ca.key from backup."
    );
    let key = KeyPair::generate().context("generate CA key")?;
    let mut params = CertificateParams::new(Vec::new()).context("CA params")?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Pinghub Local CA");
    params.distinguished_name = dn;
    let cert = params.self_signed(&key).context("sign CA")?;
    pinghub_config::write_atomic(&cert_path, cert.pem().as_bytes())?;
    let key_pem = key.serialize_pem();
    pinghub_config::write_atomic(&key_path, key_pem.as_bytes())?;
    let key = KeyPair::from_pem(&key_pem).context("reload CA key")?;
    let issuer = Issuer::from_ca_cert_pem(&cert.pem(), key).context("issuer from new CA")?;
    Ok((issuer, cert.pem()))
}

pub fn not_after_unix(cert_pem: &str) -> anyhow::Result<i64> {
    Ok(validity_unix(cert_pem)?.1)
}

pub(crate) fn validity_unix(cert_pem: &str) -> anyhow::Result<(i64, i64)> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).context("parse certificate pem")?;
    let cert = pem.parse_x509().context("parse certificate der")?;
    let validity = cert.validity();
    Ok((
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::CertStore;

    #[test]
    fn never_offer_or_silently_replace_an_existing_root() {
        let dir = std::env::temp_dir().join(format!("pinghub-pair-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let store = CertStore::open(&dir).unwrap();
        let first = fresh_demo_ca(&store).unwrap();
        assert!(fresh_demo_ca(&store).is_err());
        let (pem, der) = ca_download(&store).unwrap();
        assert_eq!(first, pem);
        assert_eq!(parse_x509_pem(first.as_bytes()).unwrap().1.contents, der);
        let key = dir.join("ca.key");
        std::fs::remove_file(&key).unwrap();
        assert!(issue(&store, "localhost").is_err());
        assert!(!key.exists());
        std::fs::write(&key, KeyPair::generate().unwrap().serialize_pem()).unwrap();
        assert!(ca_pem(&store).is_err());
        assert_eq!(std::fs::read_to_string(dir.join("ca.pem")).unwrap(), first);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_ca_signs_localhost() {
        let dir = std::env::temp_dir().join(format!("pinghub-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::open(&dir).unwrap();
        let record = issue(&store, "localhost").unwrap();
        assert!(record.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(record.not_after_unix > 0);
        assert_eq!(record.issuer, "internal");
        let again = issue(&store, "localhost").unwrap();
        assert!(again.cert_pem.contains("BEGIN CERTIFICATE"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
