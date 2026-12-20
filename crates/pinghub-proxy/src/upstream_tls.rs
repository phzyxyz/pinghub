//! Client certificate and private CA for HTTPS backends. Parsed once per
//! config version, then reused for every dial.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use pinghub_config::{CompiledSnapshot, UpstreamTls};
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::utils::tls::{parse_x509, CertKey, WrappedX509};
use pingora_rustls::{install_default_crypto_provider, CertificateDer, ClientConfig, PrivateKeyDer, RootCertStore};
use rustls_pki_types::pem::PemObject;
use x509_parser::prelude::FromDer;

pub struct UpstreamMaterial {
    pub cert: Option<Arc<CertKey>>,
    pub ca: Option<Arc<[WrappedX509]>>,
    pub server_name: String,
    /// Hashed once from the CA. A request mixes this with its own pool key.
    pool_key: u64,
}

pub struct Book {
    pub version: u64,
    ready: Arc<HashMap<String, Result<Arc<UpstreamMaterial>, ()>>>,
    /// The previous config generation, so a request already in flight keeps its certificate.
    previous: Option<(u64, Arc<HashMap<String, Result<Arc<UpstreamMaterial>, ()>>>)>,
}

impl Default for Book {
    fn default() -> Self {
        Self { version: 0, ready: Arc::new(HashMap::new()), previous: None }
    }
}

pub fn book() -> ArcSwap<Book> {
    ArcSwap::from_pointee(Book::default())
}

/// Parse every upstream certificate for this config generation. Apply calls this
/// before the new snapshot is published, so a request does not parse PEM.
pub fn prepare(book: &ArcSwap<Book>, snapshot: &CompiledSnapshot) {
    let current = book.load();
    if current.version == snapshot.version {
        return;
    }
    let ready = Arc::new(parse_services(snapshot));
    let previous = (current.version != 0).then(|| (current.version, Arc::clone(&current.ready)));
    book.store(Arc::new(Book { version: snapshot.version, ready, previous }));
}

pub fn material_for(
    book: &ArcSwap<Book>,
    snapshot: &CompiledSnapshot,
    service: &str,
) -> Result<Option<Arc<UpstreamMaterial>>, ()> {
    let current = book.load();
    if let Some(found) = lookup(&current, snapshot.version, service) {
        return found;
    }
    match snapshot.services.get(service).and_then(|item| item.upstream_tls.as_ref()) {
        Some(tls) => parse_upstream_tls(tls).map(|item| Some(Arc::new(item))).map_err(|_| ()),
        None => Ok(None),
    }
}

fn parse_services(snapshot: &CompiledSnapshot) -> HashMap<String, Result<Arc<UpstreamMaterial>, ()>> {
    let mut ready = HashMap::new();
    for (name, item) in &snapshot.services {
        if let Some(tls) = &item.upstream_tls {
            ready.insert(name.clone(), parse_upstream_tls(tls).map(Arc::new).map_err(|_| ()));
        }
    }
    ready
}

fn lookup(book: &Book, version: u64, service: &str) -> Option<Result<Option<Arc<UpstreamMaterial>>, ()>> {
    let ready = if book.version == version {
        Some(book.ready.as_ref())
    } else {
        book.previous.as_ref().filter(|(stored, _)| *stored == version).map(|(_, ready)| ready.as_ref())
    }?;
    Some(match ready.get(service) {
        Some(Ok(item)) => Ok(Some(Arc::clone(item))),
        Some(Err(())) => Err(()),
        None => Ok(None),
    })
}

pub fn apply_upstream_tls(peer: &mut HttpPeer, material: &UpstreamMaterial) {
    if let Some(cert) = &material.cert {
        peer.client_cert_key = Some(cert.clone());
    }
    if let Some(ca) = &material.ca {
        peer.options.ca = Some(ca.clone());
    }
    if material.pool_key != 0 {
        let mixed = peer.group_key ^ material.pool_key;
        peer.group_key = if mixed == 0 { material.pool_key } else { mixed };
    }
    if !material.server_name.is_empty() {
        peer.sni = material.server_name.clone();
    }
}

pub fn client_config(tls: &UpstreamTls) -> Result<ClientConfig, ()> {
    let material = parse_upstream_tls(tls)?;
    install_default_crypto_provider();
    let mut roots = RootCertStore::empty();
    if let Some(ca) = &material.ca {
        for item in ca.iter() {
            let der = CertificateDer::from(item.borrow_raw_cert().to_vec());
            roots.add(der).map_err(|_| ())?;
        }
    } else {
        let _ = pingora_rustls::load_platform_certs_incl_env_into_store(&mut roots);
    }
    let builder = ClientConfig::builder().with_root_certificates(roots);
    let mut config = if let Some(cert) = &material.cert {
        let mut chain = vec![CertificateDer::from(cert.leaf().borrow_raw_cert().to_vec())];
        for mid in cert.intermediates() {
            chain.push(CertificateDer::from(mid.borrow_raw_cert().to_vec()));
        }
        let key = PrivateKeyDer::try_from(cert.key().clone()).map_err(|_| ())?;
        builder.with_client_auth_cert(chain, key).map_err(|_| ())?
    } else {
        builder.with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn pool_key(ca: &[WrappedX509]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for item in ca {
        item.borrow_raw_cert().hash(&mut hasher);
    }
    hasher.finish()
}

fn parse_upstream_tls(tls: &UpstreamTls) -> Result<UpstreamMaterial, ()> {
    let ca = if tls.ca_pem.trim().is_empty() {
        None
    } else {
        let ders = rustls_pki_types::CertificateDer::pem_slice_iter(tls.ca_pem.as_bytes()).collect::<Result<Vec<_>, _>>().map_err(|_| ())?;
        if ders.is_empty() {
            return Err(());
        }
        let mut wrapped = Vec::with_capacity(ders.len());
        for der in ders {
            let raw = der.as_ref().to_vec();
            if x509_parser::certificate::X509Certificate::from_der(&raw).is_err() {
                return Err(());
            }
            wrapped.push(WrappedX509::new(raw, parse_x509));
        }
        Some(Arc::<[WrappedX509]>::from(wrapped))
    };
    let cert = if tls.cert_pem.trim().is_empty() {
        None
    } else {
        let ders = rustls_pki_types::CertificateDer::pem_slice_iter(tls.cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>().map_err(|_| ())?;
        if ders.is_empty() {
            return Err(());
        }
        let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(tls.key_pem.as_bytes()).map_err(|_| ())?;
        let mut chain = Vec::with_capacity(ders.len());
        for der in ders {
            let raw = der.as_ref().to_vec();
            if x509_parser::certificate::X509Certificate::from_der(&raw).is_err() {
                return Err(());
            }
            chain.push(raw);
        }
        Some(Arc::new(CertKey::new(chain, key.secret_der().to_vec())))
    };
    let mut pool_key = ca.as_deref().map(pool_key).unwrap_or(0);
    if let Some(cert) = cert.as_ref() {
        use std::hash::{Hash, Hasher};
        let mut identity = std::collections::hash_map::DefaultHasher::new();
        cert.leaf().borrow_raw_cert().hash(&mut identity);
        pool_key ^= identity.finish();
    }
    Ok(UpstreamMaterial {
        cert,
        ca,
        server_name: tls.server_name.trim().to_string(),
        pool_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prepared_book_keeps_the_certificate_an_in_flight_request_started_with() {
        let book = book();
        let first = named_snapshot(1, "one.internal");
        let second = named_snapshot(2, "two.internal");
        prepare(&book, &first);
        prepare(&book, &second);
        let old = material_for(&book, &first, "app").unwrap().unwrap();
        let new = material_for(&book, &second, "app").unwrap().unwrap();
        assert_eq!(old.server_name, "one.internal");
        assert_eq!(new.server_name, "two.internal");
        let again = material_for(&book, &second, "app").unwrap().unwrap();
        assert!(Arc::ptr_eq(&new, &again));
        assert_eq!(book.load().version, 2);
    }

    fn named_snapshot(version: u64, name: &str) -> pinghub_config::CompiledSnapshot {
        let yaml = format!(
            r#"
entryPoints:
  web:
    address: "127.0.0.1:9"
http:
  services:
    app:
      loadBalancer:
        servers:
          - url: https://127.0.0.1:443
        tls:
          serverName: {name}
"#
        );
        let config = pinghub_config::load_yaml(&yaml).unwrap_or_else(|errors| panic!("{errors:?}"));
        pinghub_config::compile(&config, version)
    }

    #[test]
    fn a_broken_client_pem_is_refused() {
        let tls = UpstreamTls {
            ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into(),
            cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----".into(),
            server_name: "backend.internal".into(),
        };
        assert!(parse_upstream_tls(&tls).is_err());
    }

    #[test]
    fn different_upstream_cas_do_not_share_a_connection_pool() {
        use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose};
        let one = ca_pem("One");
        let two = ca_pem("Two");
        let again = parse_upstream_tls(&only_ca(&one)).unwrap();
        let other = parse_upstream_tls(&only_ca(&two)).unwrap();
        let mut first = HttpPeer::new("127.0.0.1:443", true, "backend.internal".into());
        let mut second = HttpPeer::new("127.0.0.1:443", true, "backend.internal".into());
        let mut third = HttpPeer::new("127.0.0.1:443", true, "backend.internal".into());
        apply_upstream_tls(&mut first, &again);
        apply_upstream_tls(&mut second, &other);
        apply_upstream_tls(&mut third, &parse_upstream_tls(&only_ca(&one)).unwrap());
        assert_ne!(first.group_key, 0);
        assert_ne!(first.group_key, second.group_key);
        assert_eq!(first.group_key, third.group_key);
        let mut pinned = HttpPeer::new("127.0.0.1:443", true, "backend.internal".into());
        pinned.group_key = 0x1000_0001;
        apply_upstream_tls(&mut pinned, &again);
        assert_eq!(pinned.group_key, 0x1000_0001 ^ again.pool_key);
        assert_ne!(pinned.group_key, again.pool_key);
        fn ca_pem(name: &str) -> String {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, name);
            params.distinguished_name = dn;
            params.self_signed(&key).unwrap().pem()
        }
        fn only_ca(pem: &str) -> UpstreamTls {
            UpstreamTls { ca_pem: pem.into(), cert_pem: String::new(), key_pem: String::new(), server_name: String::new() }
        }
    }

    #[tokio::test]
    async fn a_backend_that_requires_a_client_certificate_accepts_the_proxy() {
        use std::time::Duration;

        use pinghub_acme::ChallengeStore;
        use pinghub_middleware::ChainEnv;
        use pinghub_observe::{LogHub, Metrics};
        use pingora_proxy::http_proxy;
        use pingora_core::server::configuration::ServerConf;
        use pingora_rustls::{install_default_crypto_provider, CertificateDer, RootCertStore, ServerConfig, TlsAcceptor, WebPkiClientVerifier};
        use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
        use rustls_pki_types::pem::PemObject;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        install_default_crypto_provider();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Pinghub Upstream CA");
        ca_params.distinguished_name = dn;
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca.pem();
        let ca_key_pem = ca_key.serialize_pem();

        let (server_pem, server_key) = signed(&ca_pem, &ca_key_pem, "backend.internal", ExtendedKeyUsagePurpose::ServerAuth);
        let (client_pem, client_key) = signed(&ca_pem, &ca_key_pem, "pinghub", ExtendedKeyUsagePurpose::ClientAuth);

        let mut roots = RootCertStore::empty();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build().unwrap();
        let server_chain: Vec<CertificateDer> = rustls_pki_types::CertificateDer::pem_slice_iter(server_pem.as_bytes()).collect::<Result<Vec<_>, _>>().unwrap();
        let server_private = rustls_pki_types::PrivateKeyDer::from_pem_slice(server_key.as_bytes()).unwrap();
        let mut server_config = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_chain, server_private)
            .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = backend.accept().await else { break };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(socket).await else { return };
                    let mut buf = vec![0u8; 2048];
                    if tls.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let body = b"mtls-ok";
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(body).await;
                });
            }
        });

        let identity = pinghub_config::UpstreamTls {
            ca_pem: ca_pem.clone(),
            cert_pem: client_pem.clone(),
            key_pem: client_key.clone(),
            server_name: "backend.internal".into(),
        };
        let opened = crate::health::probe("127.0.0.1", backend_addr.port(), true, "/", Duration::from_secs(2), Some(&identity), false, &[]).await;
        assert!(opened, "health probe with the client certificate");
        let ca_only = pinghub_config::UpstreamTls { cert_pem: String::new(), key_pem: String::new(), ..identity.clone() };
        let refused = crate::health::probe("127.0.0.1", backend_addr.port(), true, "/", Duration::from_secs(2), Some(&ca_only), false, &[]).await;
        assert!(!refused, "a probe without a client certificate was accepted");

        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listen.local_addr().unwrap();
        drop(listen);
        let snapshot = Arc::new(arc_swap::ArcSwap::from_pointee(compiled(1, &listen_addr.to_string(), &backend_addr.to_string(), &ca_pem, &client_pem, &client_key, true)));
        let hub = crate::Hub::new(
            snapshot.clone(),
            Arc::new(crate::PeerTable::new()),
            Arc::new(ChallengeStore::new()),
            Arc::new(ChainEnv::new()),
            Arc::new(Metrics::new()),
            Arc::new(LogHub::open(std::path::Path::new("."))),
            pinghub_observe::TraceHub::open().0,
        );
        let proxy = Arc::new(http_proxy(&Arc::new(ServerConf::default()), hub));
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(crate::serve_http(snapshot.clone(), proxy, Arc::new(crate::CertResolver::new()), Arc::new(|_| {}), shutdown));

        let body = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let Some(body) = request(listen_addr).await {
                    break body;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }).await.expect("proxied response");
        assert!(body.contains("mtls-ok"), "{body}");

        snapshot.store(Arc::new(compiled(2, &listen_addr.to_string(), &backend_addr.to_string(), &ca_pem, "", "", false)));
        let mut denied = false;
        for _ in 0..20 {
            if let Some(body) = request(listen_addr).await {
                if !body.contains("mtls-ok") {
                    denied = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(denied, "dropping the client certificate still reached the backend");
        let (new_cert, new_key) = signed(&ca_pem, &ca_key_pem, "other-client", rcgen::ExtendedKeyUsagePurpose::ClientAuth);
        snapshot.store(Arc::new(compiled(3, &listen_addr.to_string(), &backend_addr.to_string(), &ca_pem, &new_cert, &new_key, true)));
        let rotated = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if request(listen_addr).await.is_some_and(|body| body.contains("mtls-ok")) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
        }).await;
        assert_eq!(rotated.ok(), Some(true), "rotated client identity did not recover traffic");

        let _ = stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    fn signed(ca_pem: &str, ca_key_pem: &str, name: &str, purpose: rcgen::ExtendedKeyUsagePurpose) -> (String, String) {
        use rcgen::{CertificateParams, DistinguishedName, DnType, Issuer, KeyPair, KeyUsagePurpose};
        let issuer = Issuer::from_ca_cert_pem(ca_pem, KeyPair::from_pem(ca_key_pem).unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![purpose];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        params.distinguished_name = dn;
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn compiled(version: u64, listen: &str, upstream: &str, ca: &str, cert: &str, key: &str, with_cert: bool) -> pinghub_config::CompiledSnapshot {
        let cert_yaml = if with_cert {
            format!("          certPem: |\n{}\n          keyPem: |\n{}\n", indent(cert), indent(key))
        } else {
            String::new()
        };
        let yaml = format!(
            r#"
entryPoints:
  web:
    address: "{listen}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: https://{upstream}
        tls:
          caPem: |
{ca}
{cert_yaml}          serverName: backend.internal
"#,
            ca = indent(ca),
        );
        let config = pinghub_config::load_yaml(&yaml).unwrap_or_else(|errors| panic!("{errors:?}\n{yaml}"));
        pinghub_config::compile(&config, version)
    }

    fn indent(pem: &str) -> String {
        pem.lines().map(|line| format!("            {line}")).collect::<Vec<_>>().join("\n")
    }

    async fn request(addr: std::net::SocketAddr) -> Option<String> {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        let mut socket = TcpStream::connect(addr).await.ok()?;
        socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.ok()?;
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(3), socket.read(&mut buf)).await.ok()?.ok()?;
        Some(String::from_utf8_lossy(&buf[..n]).into_owned())
    }
}
