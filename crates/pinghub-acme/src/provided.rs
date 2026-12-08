//! A certificate and key the operator already has. Renewal does not replace it.

use anyhow::Context;
use rcgen::KeyPair;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::parse_x509_pem;

use crate::store::CertRecord;

pub const ISSUER: &str = "provided";

pub fn import(name: &str, cert_pem: &str, key_pem: &str) -> anyhow::Result<CertRecord> {
    let name = name.trim();
    let cert_pem = cert_pem.trim();
    let key_pem = key_pem.trim();
    if name.is_empty() {
        anyhow::bail!("name the hostname this certificate is for");
    }
    if !cert_pem.contains("BEGIN CERTIFICATE") {
        anyhow::bail!("paste a PEM certificate, including the BEGIN CERTIFICATE line");
    }
    if !key_pem.contains("PRIVATE KEY") {
        anyhow::bail!("paste a PEM private key, including the BEGIN PRIVATE KEY line");
    }
    let key = KeyPair::from_pem(key_pem).context("the private key PEM could not be read")?;
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).context("the certificate PEM could not be read")?;
    let cert = pem.parse_x509().context("the certificate could not be parsed")?;
    if !key_matches(cert.public_key().subject_public_key.data.as_ref(), key.public_key_raw()) {
        anyhow::bail!("the private key does not match this certificate");
    }
    let mut names = san_names(&cert);
    if !names.iter().any(|item| item.eq_ignore_ascii_case(name)) {
        names.insert(0, name.to_string());
    }
    Ok(CertRecord {
        name: name.to_string(),
        names,
        cert_pem: cert_pem.to_string(),
        key_pem: key_pem.to_string(),
        not_after_unix: cert.validity().not_after.timestamp(),
        issuer: ISSUER.into(),
        status: "valid".into(),
        error: None,
    })
}

fn key_matches(cert_key: &[u8], private_key_public: &[u8]) -> bool {
    cert_key == private_key_public
        || cert_key.windows(private_key_public.len()).any(|window| window == private_key_public)
        || private_key_public.windows(cert_key.len()).any(|window| window == cert_key)
}

fn san_names(cert: &x509_parser::certificate::X509Certificate<'_>) -> Vec<String> {
    let mut names = Vec::new();
    for extension in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = extension.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::DNSName(dns) = name {
                    let dns = dns.to_string();
                    if !names.iter().any(|item: &String| item.eq_ignore_ascii_case(&dns)) {
                        names.push(dns);
                    }
                }
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local;

    #[test]
    fn a_matching_pair_is_kept_and_a_different_key_is_refused() {
        let dir = std::env::temp_dir().join(format!("pinghub-provided-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = crate::store::CertStore::open(&dir).unwrap();
        let issued = local::issue(&store, "app.example.com").unwrap();
        let other = local::issue(&store, "other.example.com").unwrap();
        let record = import("app.example.com", &issued.cert_pem, &issued.key_pem).unwrap();
        assert_eq!(record.issuer, ISSUER);
        assert!(record.names.iter().any(|name| name == "app.example.com"));
        assert!(record.not_after_unix > 0);
        let refused = import("app.example.com", &issued.cert_pem, &other.key_pem);
        assert!(refused.is_err(), "a key from another certificate was accepted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
