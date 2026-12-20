//! OCSP stapling. A certificate with an HTTP or HTTPS responder gets one response,
//! cached on the handshake key. The fetch runs off the request path.
//! A failed fetch waits five minutes. A staple is fetched again at its
//! nextUpdate, or after six hours when the response does not say.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use pingora_rustls::sign::CertifiedKey;
use pingora_rustls::{install_default_crypto_provider, ClientConfig, RootCertStore, ServerName, TlsConnector};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use sha1::{Digest, Sha1};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::{FromDer, ParsedExtension};

const OCSP_LIMIT: usize = 64 * 1024;
const OCSP_REFRESH: Duration = Duration::from_secs(6 * 60 * 60);
const OCSP_RETRY: Duration = Duration::from_secs(5 * 60);
const OCSP_MAX: Duration = Duration::from_secs(7 * 24 * 60 * 60);
static BUSY: AtomicBool = AtomicBool::new(false);
#[cfg(not(test))]
static ARMED: AtomicBool = AtomicBool::new(false);
static ATTEMPTS: LazyLock<Mutex<HashMap<Vec<u8>, Instant>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

struct BusyGuard;

impl Drop for BusyGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

pub(crate) fn refresh(map: Arc<ArcSwap<HashMap<String, Arc<CertifiedKey>>>>) {
    let jobs = jobs(&map);
    if jobs.is_empty() {
        arm(map);
        return;
    }
    if BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    std::thread::spawn(move || {
        let guard = BusyGuard;
        apply(&map, jobs);
        drop(guard);
        refresh(map);
    });
}

#[cfg(not(test))]
fn arm(map: Arc<ArcSwap<HashMap<String, Arc<CertifiedKey>>>>) {
    if attempts().is_empty() {
        return;
    }
    if ARMED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    std::thread::spawn(move || {
        std::thread::sleep(next_wait());
        ARMED.store(false, Ordering::Release);
        refresh(map);
    });
}

#[cfg(test)]
fn arm(_map: Arc<ArcSwap<HashMap<String, Arc<CertifiedKey>>>>) {}

fn attempts() -> std::sync::MutexGuard<'static, HashMap<Vec<u8>, Instant>> {
    ATTEMPTS.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn due(leaf: &[u8], now: Instant) -> bool {
    due_at(&attempts(), leaf, now)
}

fn due_at(book: &HashMap<Vec<u8>, Instant>, leaf: &[u8], now: Instant) -> bool {
    book.get(leaf).is_none_or(|until| *until <= now)
}

fn remember(leaf: &[u8], now: Instant, response: Option<&[u8]>) {
    let wait = response.map(|body| staple_lifetime(body, SystemTime::now())).unwrap_or(OCSP_RETRY);
    remember_wait(&mut attempts(), leaf, now, wait);
}

fn remember_at(book: &mut HashMap<Vec<u8>, Instant>, leaf: &[u8], now: Instant, ok: bool) {
    remember_wait(book, leaf, now, if ok { OCSP_REFRESH } else { OCSP_RETRY });
}

fn remember_wait(book: &mut HashMap<Vec<u8>, Instant>, leaf: &[u8], now: Instant, wait: Duration) {
    if book.len() >= 256 && !book.contains_key(leaf) {
        if let Some(oldest) = book.iter().min_by_key(|(_, until)| *until).map(|(key, _)| key.clone()) {
            book.remove(&oldest);
        }
    }
    book.insert(leaf.to_vec(), now + wait);
}

#[cfg(not(test))]
fn next_wait() -> Duration {
    let now = Instant::now();
    let book = attempts();
    let mut wait = OCSP_REFRESH;
    for until in book.values() {
        if *until <= now {
            return Duration::ZERO;
        }
        if let Some(left) = until.checked_duration_since(now) {
            wait = wait.min(left);
        }
    }
    wait
}

fn jobs(map: &ArcSwap<HashMap<String, Arc<CertifiedKey>>>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let current = map.load();
    let mut jobs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for key in current.values() {
        if key.cert.len() < 2 || key.ocsp.is_some() {
            continue;
        }
        let leaf = key.cert[0].as_ref();
        if jobs.iter().any(|(have, _)| have.as_slice() == leaf) {
            continue;
        }
        if ocsp_url(leaf).is_none() || !due(leaf, Instant::now()) {
            continue;
        }
        jobs.push((leaf.to_vec(), key.cert[1].as_ref().to_vec()));
    }
    jobs
}

fn apply(map: &ArcSwap<HashMap<String, Arc<CertifiedKey>>>, jobs: Vec<(Vec<u8>, Vec<u8>)>) {
    for (leaf, issuer) in jobs {
        let Some(response) = staple(&leaf, &issuer) else {
            remember(&leaf, Instant::now(), None);
            continue;
        };
        remember(&leaf, Instant::now(), Some(&response));
        let current = map.load();
        let mut next = (**current).clone();
        let mut changed = false;
        for key in next.values_mut() {
            if key.cert.first().is_some_and(|cert| cert.as_ref() == leaf.as_slice()) {
                let mut updated = (**key).clone();
                updated.ocsp = Some(response.clone());
                *key = Arc::new(updated);
                changed = true;
            }
        }
        if changed {
            map.store(Arc::new(next));
        }
    }
}

pub(crate) fn staple(leaf: &[u8], issuer: &[u8]) -> Option<Vec<u8>> {
    let url = ocsp_url(leaf)?;
    let request = ocsp_request(leaf, issuer)?;
    fetch(&url, &request)
}

fn ocsp_url(leaf: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(leaf).ok()?;
    for extension in cert.extensions() {
        let ParsedExtension::AuthorityInfoAccess(access) = extension.parsed_extension() else { continue };
        for description in &access.accessdescs {
            if description.access_method.to_id_string() != "1.3.6.1.5.5.7.48.1" {
                continue;
            }
            if let x509_parser::extensions::GeneralName::URI(url) = &description.access_location {
                if url.starts_with("http://") || url.starts_with("https://") {
                    return Some((*url).to_string());
                }
            }
        }
    }
    None
}

fn ocsp_request(leaf: &[u8], issuer: &[u8]) -> Option<Vec<u8>> {
    let (_, leaf) = X509Certificate::from_der(leaf).ok()?;
    let (_, issuer) = X509Certificate::from_der(issuer).ok()?;
    let name_hash = Sha1::digest(issuer.subject().as_raw());
    let key_hash = Sha1::digest(issuer.public_key().subject_public_key.data.as_ref());
    let algorithm = der_seq(&[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00]);
    let cert_id = der_seq_parts(&[
        &algorithm,
        &der_tlv(0x04, &name_hash),
        &der_tlv(0x04, &key_hash),
        &der_int(leaf.raw_serial()),
    ]);
    let request = der_seq(&cert_id);
    let request_list = der_seq(&request);
    let tbs = der_seq(&request_list);
    Some(der_seq(&tbs))
}

fn fetch(url: &str, request: &[u8]) -> Option<Vec<u8>> {
    install_default_crypto_provider();
    let mut roots = RootCertStore::empty();
    let _ = pingora_rustls::load_platform_certs_incl_env_into_store(&mut roots);
    fetch_with(url, request, &roots)
}

fn fetch_with(url: &str, request: &[u8], roots: &RootCertStore) -> Option<Vec<u8>> {
    let https = url.starts_with("https://");
    let rest = if https { url.strip_prefix("https://")? } else { url.strip_prefix("http://")? };
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".into()),
    };
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        if port.bytes().all(|byte| byte.is_ascii_digit()) {
            (host, port.parse().ok()?)
        } else {
            (authority, if https { 443 } else { 80 })
        }
    } else {
        (authority, if https { 443 } else { 80 })
    };
    if host.is_empty() {
        return None;
    }
    let mut stream = TcpStream::connect((host, port)).ok()?;
    if !https {
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        stream.set_write_timeout(Some(Duration::from_secs(2))).ok()?;
    }
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/ocsp-request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        request.len()
    );
    if https {
        stream.set_nonblocking(true).ok()?;
        https_exchange(stream, host, roots, &head, request)
    } else {
        plain_exchange(&mut stream, &head, request)
    }
}

fn plain_exchange(stream: &mut TcpStream, head: &str, request: &[u8]) -> Option<Vec<u8>> {
    stream.write_all(head.as_bytes()).ok()?;
    stream.write_all(request).ok()?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        if buf.len() > OCSP_LIMIT {
            return None;
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    http_body(&buf)
}

fn https_exchange(stream: TcpStream, host: &str, roots: &RootCertStore, head: &str, request: &[u8]) -> Option<Vec<u8>> {
    install_default_crypto_provider();
    let config = ClientConfig::builder().with_root_certificates(roots.clone()).with_no_client_auth();
    let name = ServerName::try_from(host).ok()?.to_owned();
    let head = head.to_string();
    let request = request.to_vec();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
    runtime.block_on(async move {
        let exchange = async move {
            let stream = tokio::net::TcpStream::from_std(stream).ok()?;
            let connector = TlsConnector::from(Arc::new(config));
            let mut tls = connector.connect(name, stream).await.ok()?;
            tls.write_all(head.as_bytes()).await.ok()?;
            tls.write_all(&request).await.ok()?;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            loop {
                if buf.len() > OCSP_LIMIT {
                    return None;
                }
                match tls.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            http_body(&buf)
        };
        tokio::time::timeout(Duration::from_secs(3), exchange).await.ok().flatten()
    })
}

fn http_body(buf: &[u8]) -> Option<Vec<u8>> {
    let split = buf.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(buf.get(..split)?).ok()?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return None;
    }
    let body = buf.get(split + 4..)?.to_vec();
    if body.is_empty() || body.len() > OCSP_LIMIT { None } else { Some(body) }
}

fn der_seq(contents: &[u8]) -> Vec<u8> {
    der_tlv(0x30, contents)
}

fn der_seq_parts(parts: &[&[u8]]) -> Vec<u8> {
    let mut contents = Vec::new();
    for part in parts {
        contents.extend_from_slice(part);
    }
    der_seq(&contents)
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        body.push(0);
    }
    body.extend_from_slice(bytes);
    der_tlv(0x02, &body)
}

fn der_tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(contents.len() + 4);
    out.push(tag);
    let len = contents.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(contents);
    out
}

fn staple_lifetime(response: &[u8], now: SystemTime) -> Duration {
    let Some(at) = next_update(response) else { return OCSP_REFRESH };
    let Some(until) = at.duration_since(now).ok() else { return OCSP_RETRY };
    until.saturating_sub(Duration::from_secs(60)).clamp(OCSP_RETRY, OCSP_MAX)
}

fn next_update(response: &[u8]) -> Option<SystemTime> {
    let mut outer = Der::new(response);
    let mut seq = outer.read_seq()?;
    let (status, _) = seq.read_tlv()?;
    if status != 0x0a {
        return None;
    }
    let (tag, bytes_body) = seq.read_tlv()?;
    if tag != 0xa0 {
        return None;
    }
    let mut bytes = Der::new(bytes_body);
    let mut response_bytes = bytes.read_seq()?;
    let _oid = response_bytes.read_tlv()?;
    let (octet, basic) = response_bytes.read_tlv()?;
    if octet != 0x04 {
        return None;
    }
    next_update_in_basic(basic)
}

fn next_update_in_basic(basic: &[u8]) -> Option<SystemTime> {
    let mut basic = Der::new(basic);
    let mut signed = basic.read_seq()?;
    let mut data = signed.read_seq()?;
    if data.peek() == Some(0xa0) {
        let _ = data.read_tlv()?;
    }
    let _responder = data.read_tlv()?;
    let _produced = data.read_tlv()?;
    let mut responses = data.read_seq()?;
    let mut single = responses.read_seq()?;
    let _cert_id = single.read_seq()?;
    let _status = single.read_tlv()?;
    let (this_update, _) = single.read_tlv()?;
    if this_update != 0x18 && this_update != 0x17 {
        return None;
    }
    let (next_tag, next_body) = single.read_tlv()?;
    if next_tag != 0xa0 {
        return None;
    }
    let mut explicit = Der::new(next_body);
    let (time_tag, time_body) = explicit.read_tlv()?;
    parse_time(time_tag, time_body)
}

struct Der<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn read_seq(&mut self) -> Option<Der<'a>> {
        let (tag, body) = self.read_tlv()?;
        if tag != 0x30 {
            return None;
        }
        Some(Der::new(body))
    }

    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = self.peek()?;
        self.pos += 1;
        let (len, used) = der_len(&self.input[self.pos..])?;
        self.pos += used;
        if self.pos + len > self.input.len() {
            return None;
        }
        let body = &self.input[self.pos..self.pos + len];
        self.pos += len;
        Some((tag, body))
    }
}

fn der_len(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first < 128 {
        return Some((first as usize, 1));
    }
    let octets = (first & 0x7f) as usize;
    if octets == 0 || octets > 2 || input.len() < 1 + octets {
        return None;
    }
    let mut len = 0usize;
    for byte in &input[1..1 + octets] {
        len = (len << 8) | *byte as usize;
    }
    Some((len, 1 + octets))
}

fn parse_time(tag: u8, body: &[u8]) -> Option<SystemTime> {
    let text = std::str::from_utf8(body).ok()?.trim_end_matches('Z');
    let (year, rest) = if tag == 0x17 {
        let (year, rest) = text.split_at_checked(2)?;
        let year: i32 = year.parse().ok()?;
        (if year >= 50 { 1900 + year } else { 2000 + year }, rest)
    } else if tag == 0x18 {
        let (year, rest) = text.split_at_checked(4)?;
        (year.parse().ok()?, rest)
    } else {
        return None;
    };
    let rest = rest.split('.').next()?;
    if rest.len() < 10 {
        return None;
    }
    civil_unix(
        year,
        rest[0..2].parse().ok()?,
        rest[2..4].parse().ok()?,
        rest[4..6].parse().ok()?,
        rest[6..8].parse().ok()?,
        rest[8..10].parse().ok()?,
    )
}

fn civil_unix(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<SystemTime> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = (year - era * 400) as u32;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era as i64 * 146097 + doe as i64 - 719468;
    let secs = days.checked_mul(86_400)?.checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?;
    if secs < 0 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
}

pub(crate) fn authority_extension(url: &str) -> Vec<u8> {
    let method = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);
    let location = der_tlv(0x86, url.as_bytes());
    let mut description = Vec::new();
    description.extend(method);
    description.extend(location);
    let description = der_seq(&description);
    der_seq(&description)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, BasicConstraints};
    use std::io::{BufRead, BufReader};

    fn respond(socket: &mut TcpStream, response: &[u8]) -> std::io::Result<()> {
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        let mut body_length = 0;
        while reader.read_line(&mut line)? != 0 {
            if line == "\r\n" {
                let mut body = vec![0; body_length];
                reader.read_exact(&mut body)?;
                return reader.get_mut().write_all(response);
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    body_length = value.trim().parse().expect("request body length");
                }
            }
            line.clear();
        }
        Ok(())
    }

    #[test]
    fn a_staple_is_kept_for_six_hours_and_a_failure_retries_sooner() {
        let mut book = HashMap::new();
        let now = Instant::now();
        let leaf = b"leaf";
        assert!(due_at(&book, leaf, now));
        remember_at(&mut book, leaf, now, true);
        assert!(!due_at(&book, leaf, now + Duration::from_secs(60)));
        assert!(due_at(&book, leaf, now + OCSP_REFRESH));
        remember_at(&mut book, leaf, now, false);
        assert!(!due_at(&book, leaf, now + Duration::from_secs(30)));
        assert!(due_at(&book, leaf, now + OCSP_RETRY));
    }

    #[test]
    fn a_staple_is_refreshed_at_its_next_update() {
        assert_eq!(civil_unix(1970, 1, 1, 0, 0, 0), Some(UNIX_EPOCH));
        assert_eq!(civil_unix(2000, 1, 1, 0, 0, 0), UNIX_EPOCH.checked_add(Duration::from_secs(946_684_800)));
        let at = parse_time(0x18, b"20261023180000Z").expect("time");
        let now = at.checked_sub(Duration::from_secs(2 * 60 * 60)).expect("before");
        let response = sample_ocsp(Some(b"20261023180000Z"));
        assert_eq!(staple_lifetime(&response, now), Duration::from_secs(2 * 60 * 60 - 60));
        assert_eq!(staple_lifetime(&sample_ocsp(None), now), OCSP_REFRESH);
        assert_eq!(staple_lifetime(&response, at), OCSP_RETRY);
        let early = at.checked_sub(Duration::from_secs(30 * 24 * 60 * 60)).expect("month before");
        assert_eq!(staple_lifetime(&response, early), OCSP_MAX);
    }

    fn sample_ocsp(next: Option<&[u8]>) -> Vec<u8> {
        let cert_id = der_seq(&[0x02, 0x01, 0x01]);
        let status = der_tlv(0x80, &[]);
        let this_update = der_tlv(0x18, b"20261023160000Z");
        let mut single_body = Vec::new();
        single_body.extend(cert_id);
        single_body.extend(status);
        single_body.extend(this_update);
        if let Some(next) = next {
            single_body.extend(der_tlv(0xa0, &der_tlv(0x18, next)));
        }
        let responses = der_seq(&der_seq(&single_body));
        let mut data = Vec::new();
        data.extend(der_tlv(0xa2, &[0x04, 0x01, 0xaa]));
        data.extend(der_tlv(0x18, b"20261023160000Z"));
        data.extend(responses);
        let mut basic = Vec::new();
        basic.extend(der_seq(&data));
        basic.extend(der_seq(&[0x05, 0x00]));
        basic.extend(der_tlv(0x03, &[0x00]));
        let mut response_bytes = Vec::new();
        response_bytes.extend(der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]));
        response_bytes.extend(der_tlv(0x04, &der_seq(&basic)));
        let mut outer = Vec::new();
        outer.extend(der_tlv(0x0a, &[0x00]));
        outer.extend(der_tlv(0xa0, &der_seq(&response_bytes)));
        der_seq(&outer)
    }

    #[test]
    fn an_ocsp_response_is_stapled_from_the_certificate_url() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            respond(&mut socket, b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\nconnection: close\r\n\r\nstapled").unwrap();
        });
        let url = format!("http://127.0.0.1:{port}/ocsp");
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Pinghub OCSP CA");
        ca_params.distinguished_name = dn;
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_ca_cert_pem(&ca.pem(), KeyPair::from_pem(&ca_key.serialize_pem()).unwrap()).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.custom_extensions = vec![CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], authority_extension(&url))];
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, "localhost");
        params.distinguished_name = leaf_dn;
        let leaf = params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_der = pem_der(&leaf.pem());
        let ca_der = pem_der(&ca.pem());
        let response = staple(&leaf_der, &ca_der).expect("staple");
        assert_eq!(response, b"stapled");
    }

    #[test]
    fn an_https_ocsp_responder_is_fetched() {
        use std::net::Ipv4Addr;
        use pingora_rustls::{CertificateDer, ServerConfig, TlsAcceptor};
        use rcgen::{ExtendedKeyUsagePurpose, SanType};
        use rustls_pki_types::pem::PemObject;

        install_default_crypto_provider();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Pinghub OCSP HTTPS");
        ca_params.distinguished_name = dn;
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_ca_cert_pem(&ca.pem(), KeyPair::from_pem(&ca_key.serialize_pem()).unwrap()).unwrap();
        let server_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.subject_alt_names = vec![SanType::IpAddress(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mut server_dn = DistinguishedName::new();
        server_dn.push(DnType::CommonName, "127.0.0.1");
        params.distinguished_name = server_dn;
        let server = params.signed_by(&server_key, &issuer).unwrap();
        let mut chain: Vec<CertificateDer> = rustls_pki_types::CertificateDer::pem_slice_iter(server.pem().as_bytes()).map(|item| item.unwrap()).collect();
        chain.extend(rustls_pki_types::CertificateDer::pem_slice_iter(ca.pem().as_bytes()).map(|item| item.unwrap()));
        let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(server_key.serialize_pem().as_bytes()).unwrap();
        let config = ServerConfig::builder().with_no_client_auth().with_single_cert(chain, key).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let (port_tx, port_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                port_tx.send(listener.local_addr().unwrap().port()).unwrap();
                let (socket, _) = listener.accept().await.unwrap();
                let Ok(mut tls) = acceptor.accept(socket).await else { return };
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\nconnection: close\r\n\r\nstapled").await;
                let _ = tls.shutdown().await;
            });
        });
        let port = port_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let mut roots = RootCertStore::empty();
        for cert in rustls_pki_types::CertificateDer::pem_slice_iter(ca.pem().as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let url = format!("https://127.0.0.1:{port}/ocsp");
        let body = fetch_with(&url, b"req", &roots).expect("https ocsp");
        assert_eq!(body, b"stapled");
        let (leaf, _, _) = issued(&url);
        assert_eq!(ocsp_url(&leaf).as_deref(), Some(url.as_str()));
    }

    #[test]
    fn one_fetch_covers_every_name_and_a_second_refresh_waits() {
        use std::sync::atomic::AtomicU32;

        use pingora_rustls::sign::CertifiedKey;
        use pingora_rustls::CryptoProvider;
        use rustls_pki_types::pem::PemObject;

        let hits = Arc::new(AtomicU32::new(0));
        let seen = hits.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut socket, _)) = listener.accept() {
                seen.fetch_add(1, Ordering::Relaxed);
                respond(&mut socket, b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\nconnection: close\r\n\r\nstapled").unwrap();
            }
        });
        let url = format!("http://127.0.0.1:{port}/ocsp");
        let (leaf_der, ca_der, key_pem) = issued(&url);
        pingora_rustls::install_default_crypto_provider();
        let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let signing = CryptoProvider::get_default().unwrap().key_provider.load_private_key(key).unwrap();
        let certified = Arc::new(CertifiedKey::new(vec![leaf_der.into(), ca_der.into()], signing));
        let mut book = HashMap::new();
        book.insert("localhost".into(), certified.clone());
        book.insert("www.localhost".into(), certified);
        let map = Arc::new(ArcSwap::from_pointee(book));
        let _gate = refresh_gate();
        refresh(map.clone());
        refresh(map.clone());
        let mut stapled = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let current = map.load();
            if current.values().all(|key| key.ocsp.as_deref() == Some(b"stapled".as_slice())) {
                stapled = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(stapled, "both names did not receive the same OCSP response");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_failed_fetch_does_not_retry_immediately() {
        use std::sync::atomic::AtomicU32;

        use pingora_rustls::sign::CertifiedKey;
        use pingora_rustls::CryptoProvider;
        use rustls_pki_types::pem::PemObject;

        let hits = Arc::new(AtomicU32::new(0));
        let seen = hits.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut socket, _)) = listener.accept() {
                seen.fetch_add(1, Ordering::Relaxed);
                respond(&mut socket, b"HTTP/1.1 500 NO\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").unwrap();
            }
        });
        let url = format!("http://127.0.0.1:{port}/ocsp");
        let (leaf_der, ca_der, key_pem) = issued(&url);
        pingora_rustls::install_default_crypto_provider();
        let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let signing = CryptoProvider::get_default().unwrap().key_provider.load_private_key(key).unwrap();
        let certified = Arc::new(CertifiedKey::new(vec![leaf_der.into(), ca_der.into()], signing));
        let mut book = HashMap::new();
        book.insert("localhost".into(), certified);
        let map = Arc::new(ArcSwap::from_pointee(book));
        let _gate = refresh_gate();
        refresh(map.clone());
        let mut saw = 0;
        for _ in 0..50 {
            saw = hits.load(Ordering::Relaxed);
            if saw >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(hits.load(Ordering::Relaxed), 1, "a failed OCSP fetch was retried immediately, saw {saw}");
        assert!(map.load().values().all(|key| key.ocsp.is_none()));
    }

    fn refresh_gate() -> std::sync::MutexGuard<'static, ()> {
        static GATE: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
        GATE.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn issued(url: &str) -> (Vec<u8>, Vec<u8>, String) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Pinghub OCSP CA");
        ca_params.distinguished_name = dn;
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_ca_cert_pem(&ca.pem(), KeyPair::from_pem(&ca_key.serialize_pem()).unwrap()).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.custom_extensions = vec![CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], authority_extension(url))];
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, "localhost");
        params.distinguished_name = leaf_dn;
        let leaf = params.signed_by(&leaf_key, &issuer).unwrap();
        (pem_der(&leaf.pem()), pem_der(&ca.pem()), leaf_key.serialize_pem())
    }

    fn pem_der(pem: &str) -> Vec<u8> {
        let mut der = None;
        for line in pem.lines() {
            if line.starts_with("-----") {
                if der.is_some() {
                    break;
                }
                der = Some(Vec::new());
                continue;
            }
            if let Some(body) = der.as_mut() {
                body.extend(base64_decode(line.trim()));
            }
        }
        der.unwrap()
    }

    fn base64_decode(input: &str) -> Vec<u8> {
        fn value(byte: u8) -> Option<u8> {
            match byte {
                b'A'..=b'Z' => Some(byte - b'A'),
                b'a'..=b'z' => Some(byte - b'a' + 26),
                b'0'..=b'9' => Some(byte - b'0' + 52),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        }
        let bytes = input.as_bytes();
        let mut out = Vec::new();
        let mut index = 0;
        while index + 4 <= bytes.len() {
            let Some(a) = value(bytes[index]) else { break };
            let Some(b) = value(bytes[index + 1]) else { break };
            out.push((a << 2) | (b >> 4));
            if bytes[index + 2] != b'=' {
                let Some(c) = value(bytes[index + 2]) else { break };
                out.push((b << 4) | (c >> 2));
                if bytes[index + 3] != b'=' {
                    let Some(d) = value(bytes[index + 3]) else { break };
                    out.push((c << 6) | d);
                }
            }
            index += 4;
        }
        out
    }
}
