//! SNI lookup. The handshake only reads an already published map.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use pinghub_acme::CertStore;
use pingora_rustls::sign::CertifiedKey;
use pingora_rustls::{
    install_default_crypto_provider, ClientCertVerifier, ClientHello, CryptoProvider, ResolvesServerCert, RootCertStore,
    WebPkiClientVerifier,
};
use rustls_pki_types::pem::PemObject;

pub(crate) fn client_verifier(pem: &str) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let mut roots = RootCertStore::empty();
    let mut found = false;
    for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.map_err(|error| error.to_string())?;
        roots.add(cert).map_err(|error| error.to_string())?;
        found = true;
    }
    if !found {
        return Err("client CA has no certificate".into());
    }
    WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map(|verifier| verifier as Arc<dyn ClientCertVerifier>)
        .map_err(|error| error.to_string())
}

pub struct CertResolver {
    map: Arc<ArcSwap<HashMap<String, Arc<CertifiedKey>>>>,
}

impl std::fmt::Debug for CertResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<_> = self.map.load().keys().cloned().collect();
        formatter.debug_struct("CertResolver").field("names", &names).finish()
    }
}

impl CertResolver {
    pub fn new() -> Self {
        install_default_crypto_provider();
        Self {
            map: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        }
    }

    pub fn publish(&self, store: &CertStore) {
        let mut map = HashMap::new();
        for record in store.list() {
            if record.cert_pem.is_empty() || record.key_pem.is_empty() {
                continue;
            }
            let Some(mut key) = certified(&record.cert_pem, &record.key_pem) else {
                continue;
            };
            if record.issuer == "internal" && key.cert.len() == 1 && key.keys_match().is_ok() {
                match store.local_staple(&record.name, key.cert[0].as_ref()) {
                    Ok(response) => key.ocsp = response,
                    Err(error) => tracing::warn!(name = %record.name, %error, "local OCSP unavailable"),
                }
            }
            let key = Arc::new(key);
            map.insert(record.name.to_ascii_lowercase(), key.clone());
            for name in &record.names {
                map.insert(name.to_ascii_lowercase(), key.clone());
            }
        }
        self.map.store(Arc::new(map));
        crate::ocsp::refresh(self.map.clone());
    }
}

impl Default for CertResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let map = self.map.load();
        if let Some(name) = client_hello.server_name() {
            if let Some(key) = lookup_sni(&map, name) {
                return Some(Arc::clone(key));
            }
        }
        if map.len() == 1 {
            return map.values().next().cloned();
        }
        None
    }
}

/// Exact name first. A lowercase name is used as it arrived. One leading label can match `*.suffix`.
fn lookup_sni<'a, T>(map: &'a HashMap<String, T>, name: &str) -> Option<&'a T> {
    let mut lower = [0u8; 255];
    let mut wild = [0u8; 255];
    let key = sni_key(name, &mut lower)?;
    if let Some(found) = map.get(key) {
        return Some(found);
    }
    let star = wildcard_key(key, &mut wild)?;
    map.get(star)
}

fn sni_key<'a>(name: &'a str, buf: &'a mut [u8]) -> Option<&'a str> {
    if name.is_empty() || name.len() > buf.len() {
        return None;
    }
    if name.bytes().all(|byte| !byte.is_ascii_uppercase()) {
        return Some(name);
    }
    for (index, byte) in name.bytes().enumerate() {
        buf[index] = byte.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..name.len()]).ok()
}

fn wildcard_key<'a>(name: &str, buf: &'a mut [u8]) -> Option<&'a str> {
    let (label, suffix) = name.split_once('.')?;
    if label.is_empty() || label == "*" || suffix.is_empty() || !suffix.contains('.') {
        return None;
    }
    let needed = 2 + suffix.len();
    if needed > buf.len() {
        return None;
    }
    buf[0] = b'*';
    buf[1] = b'.';
    buf[2..needed].copy_from_slice(suffix.as_bytes());
    std::str::from_utf8(&buf[..needed]).ok()
}

fn certified(cert_pem: &str, key_pem: &str) -> Option<CertifiedKey> {
    install_default_crypto_provider();
    let chain = rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if chain.is_empty() {
        return None;
    }
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).ok()?;
    let provider = CryptoProvider::get_default()?;
    let signing = provider.key_provider.load_private_key(key).ok()?;
    Some(CertifiedKey::new(chain, signing))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn book() -> HashMap<String, u8> {
        let mut map = HashMap::new();
        map.insert("www.example.com".into(), 1);
        map.insert("*.example.com".into(), 2);
        map
    }

    #[test]
    fn a_lowercase_name_is_reused_and_a_wildcard_covers_the_rest() {
        let map = book();
        let exact = "www.example.com";
        let mut buf = [0u8; 255];
        let key = sni_key(exact, &mut buf).unwrap();
        assert_eq!(key.as_ptr(), exact.as_ptr());
        assert_eq!(lookup_sni(&map, "WWW.Example.COM"), Some(&1));
        assert_eq!(lookup_sni(&map, "api.example.com"), Some(&2));
        assert_eq!(lookup_sni(&map, "a.b.example.com"), None);
        assert_eq!(lookup_sni(&map, "example.com"), None);
        assert!(sni_key("", &mut buf).is_none());
        assert!(wildcard_key("*.example.com", &mut buf).is_none());
    }
}
