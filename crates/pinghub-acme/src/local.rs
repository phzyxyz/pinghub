use std::fs;

use anyhow::Context;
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
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    params.distinguished_name = dn;
    params
        .key_usages
        .push(KeyUsagePurpose::DigitalSignature);
    let leaf = params
        .signed_by(&leaf_key, &issuer)
        .context("sign leaf")?;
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
    let path = store.dir().join("ca.pem");
    if !path.exists() {
        let _ = load_or_create_ca(store)?;
    }
    Ok(fs::read_to_string(path)?)
}

fn load_or_create_ca(store: &CertStore) -> anyhow::Result<Issuer<'static, KeyPair>> {
    let dir = store.dir();
    fs::create_dir_all(dir)?;
    let cert_path = dir.join("ca.pem");
    let key_path = dir.join("ca.key");
    if cert_path.exists() && key_path.exists() {
        let cert_pem = fs::read_to_string(&cert_path)?;
        let key_pem = fs::read_to_string(&key_path)?;
        let key = KeyPair::from_pem(&key_pem).context("parse CA key")?;
        return Issuer::from_ca_cert_pem(&cert_pem, key).context("parse CA certificate");
    }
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
    Issuer::from_ca_cert_pem(&cert.pem(), key).context("issuer from new CA")
}

pub fn not_after_unix(cert_pem: &str) -> anyhow::Result<i64> {
    Ok(validity_unix(cert_pem)?.1)
}

pub(crate) fn validity_unix(cert_pem: &str) -> anyhow::Result<(i64, i64)> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).context("parse certificate pem")?;
    let cert = pem.parse_x509().context("parse certificate der")?;
    let validity = cert.validity();
    Ok((validity.not_before.timestamp(), validity.not_after.timestamp()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::CertStore;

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
