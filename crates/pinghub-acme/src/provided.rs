//! A certificate and key the operator already has. Renewal does not replace it.

use anyhow::Context;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::parse_x509_certificate;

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
    let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>().context("the certificate PEM could not be read")?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("the private key PEM could not be read")?;
    let pair = rustls::sign::CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())
        .context("the private key does not match this certificate")?;
    pair.keys_match().context("could not verify certificate and private key")?;
    let leaf = pair.end_entity_cert().context("missing leaf certificate")?;
    let certs = pair.cert.iter().map(|der| {
        let (rest, cert) = parse_x509_certificate(der.as_ref()).map_err(|_| anyhow::anyhow!("invalid certificate"))?;
        if !rest.is_empty() || !cert.validity().is_valid() {
            anyhow::bail!("certificate is malformed, expired or not yet valid");
        }
        Ok(cert)
    }).collect::<anyhow::Result<Vec<_>>>()?;
    for chain in certs.windows(2) {
        if chain[0].issuer() != chain[1].subject() || !chain[1].is_ca() {
            anyhow::bail!("supply the leaf followed by its issuing certificates");
        }
        chain[0].verify_signature(Some(chain[1].public_key())).context("invalid certificate chain signature")?;
    }
    let cert = &certs[0];
    let mut names = san_names(cert);
    let identity = if let Some(suffix) = name.strip_prefix("*.") {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            anyhow::bail!("wildcard name is absent from the certificate");
        }
        format!("check.{suffix}")
    } else { name.to_owned() };
    let peer = ServerName::try_from(identity).context("invalid server name")?;
    webpki::EndEntityCert::try_from(leaf).context("invalid server certificate")?
        .verify_is_valid_for_subject_name(&peer).context("certificate does not cover that name")?;
    if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) { names.push(name.to_owned()); }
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
        assert!(import("other.example.com", &issued.cert_pem, &issued.key_pem).is_err());
        assert!(import("*.example.com", &issued.cert_pem, &issued.key_pem).is_err());
        assert_eq!(record.issuer, ISSUER);
        assert!(record.names.iter().any(|name| name == "app.example.com"));
        assert!(record.not_after_unix > 0);
        let refused = import("app.example.com", &issued.cert_pem, &other.key_pem);
        assert!(refused.is_err(), "a key from another certificate was accepted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
