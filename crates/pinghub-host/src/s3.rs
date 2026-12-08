//! AWS Signature Version 4 for the object API, plus a bearer token.
//! The signer and the checker share one implementation so a request this
//! process signs is a request this process accepts.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn payload_hash(body: &[u8]) -> String {
    hex(&Sha256::digest(body))
}

pub fn sign(secret: &str, date: &str, region: &str, service: &str, string_to_sign: &str) -> String {
    let stamp = &date[..8.min(date.len())];
    let mut key = Vec::from(format!("AWS4{secret}").as_bytes());
    for part in [stamp, region, service, "aws4_request"] {
        key = hmac(&key, part.as_bytes());
    }
    hex(&hmac(&key, string_to_sign.as_bytes()))
}

pub fn canonical(method: &str, uri: &str, query: &str, headers: &[(String, String)], signed: &[&str], payload: &str) -> String {
    let mut names: Vec<String> = signed.iter().map(|name| name.to_ascii_lowercase()).collect();
    names.sort();
    let mut canonical_headers = String::new();
    for name in &names {
        let value = headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
            .unwrap_or("");
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(value);
        canonical_headers.push('\n');
    }
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method,
        uri,
        query,
        canonical_headers,
        names.join(";"),
        payload
    )
}

pub fn string_to_sign(date: &str, region: &str, service: &str, canonical_request: &str) -> String {
    let scope = format!("{}/{region}/{service}/aws4_request", &date[..8.min(date.len())]);
    format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", hex(&Sha256::digest(canonical_request.as_bytes())))
}

pub fn bearer_ok(header: Option<&str>, secret: &str) -> bool {
    header.is_some_and(|value| value.trim() == format!("Bearer {secret}"))
}

pub fn signature_ok(header: Option<&str>, secret: &str, date: &str, region: &str, service: &str, canonical_request: &str) -> bool {
    let Some(header) = header else { return false };
    let Some(presented) = header.split("Signature=").nth(1).map(|value| value.trim().trim_matches(',')) else {
        return false;
    };
    let expect = sign(secret, date, region, service, &string_to_sign(date, region, service, canonical_request));
    presented.eq_ignore_ascii_case(&expect)
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signed_request_verifies() {
        let headers = vec![
            ("host".into(), "127.0.0.1:9081".into()),
            ("x-amz-date".into(), "20261022T010000Z".into()),
        ];
        let canonical = canonical("PUT", "/s3/photos/a.jpg", "", &headers, &["host", "x-amz-date"], &payload_hash(b"hi"));
        let ok = signature_ok(
            Some(&format!(
                "AWS4-HMAC-SHA256 Credential=pinghub/20261022/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature={}",
                sign("secret", "20261022T010000Z", "us-east-1", "s3", &string_to_sign("20261022T010000Z", "us-east-1", "s3", &canonical))
            )),
            "secret",
            "20261022T010000Z",
            "us-east-1",
            "s3",
            &canonical,
        );
        assert!(ok);
        assert!(bearer_ok(Some("Bearer secret"), "secret"));
        assert!(!bearer_ok(Some("Bearer other"), "secret"));
    }
}
