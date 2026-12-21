//! AWS Signature Version 4 for the object API, plus a bearer token.
//! The signer and the checker share one implementation so a request this
//! process signs is a request this process accepts.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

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

pub fn canonical(
    method: &str,
    uri: &str,
    query: &str,
    headers: &[(String, String)],
    signed: &[&str],
    payload: &str,
) -> String {
    let mut names: Vec<String> = signed
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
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
    let scope = format!(
        "{}/{region}/{service}/aws4_request",
        &date[..8.min(date.len())]
    );
    format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical_request.as_bytes()))
    )
}

pub fn bearer_ok(header: Option<&str>, secret: &str) -> bool {
    !secret.is_empty()
        && header
            .and_then(|v| v.trim().strip_prefix("Bearer "))
            .is_some_and(|token| bool::from(token.as_bytes().ct_eq(secret.as_bytes())))
}

pub(crate) fn matches_signature(expected: &str, presented: &str) -> bool {
    if presented.len() != 64 || !presented.is_ascii() {
        return false;
    }
    let mut bytes = [0; 64];
    bytes.copy_from_slice(presented.as_bytes());
    bytes.make_ascii_lowercase();
    bool::from(bytes.ct_eq(expected.as_bytes()))
}

/// The storage API supports the host + x-amz-date subset of SigV4.
/// Validate all fields against that scope before accepting a signature.
pub fn parse_signature<'a>(header: &'a str, access: &str, date: &str, now: i64) -> Option<&'a str> {
    if date.len() != 16 || !date.is_ascii() || !date.ends_with('Z') || access.is_empty() {
        return None;
    }
    let stamp =
        jiff::Timestamp::strptime("%Y%m%dT%H%M%S%z", format!("{}+0000", &date[..15])).ok()?;
    if now.abs_diff(stamp.as_second()) > 900 {
        return None;
    }
    let mut fields = header
        .strip_prefix("AWS4-HMAC-SHA256 ")?
        .split(',')
        .map(str::trim);
    let scope = fields.next()?.strip_prefix("Credential=")?;
    if scope != format!("{access}/{}/us-east-1/s3/aws4_request", &date[..8])
        || fields.next()? != "SignedHeaders=host;x-amz-date"
    {
        return None;
    }
    let sig = fields.next()?.strip_prefix("Signature=")?;
    (fields.next().is_none() && sig.len() == 64 && sig.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(sig)
}

pub fn signature_ok(presented: &str, secret: &str, date: &str, canonical_request: &str) -> bool {
    if secret.is_empty() || date.len() != 16 || !date.is_ascii() {
        return false;
    }
    let message = string_to_sign(date, "us-east-1", "s3", canonical_request);
    matches_signature(&sign(secret, date, "us-east-1", "s3", &message), presented)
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
        let canonical = canonical(
            "PUT",
            "/s3/photos/a.jpg",
            "",
            &headers,
            &["host", "x-amz-date"],
            &payload_hash(b"hi"),
        );
        let date = "20261022T010000Z";
        let now = "2026-10-22T01:00:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_second();
        let sig = sign(
            "secret",
            date,
            "us-east-1",
            "s3",
            &string_to_sign(date, "us-east-1", "s3", &canonical),
        );
        let header = format!("AWS4-HMAC-SHA256 Credential=pinghub/20261022/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature={sig}");
        for offset in [-900, 0, 900] {
            let value = parse_signature(&header, "pinghub", date, now + offset).unwrap();
            assert!(signature_ok(value, "secret", date, &canonical));
            assert!(signature_ok(
                &value.to_uppercase(),
                "secret",
                date,
                &canonical
            ));
            assert!(!signature_ok(value, "replacement", date, &canonical));
            assert!(!signature_ok(value, "secret", date, "other"));
        }
        for offset in [-901, 901] {
            assert!(parse_signature(&header, "pinghub", date, now + offset).is_none());
        }
        for bad in ["", "20261022", "20261322T010000Z", "20261022T010000x"] {
            assert!(parse_signature(&header, "pinghub", bad, now).is_none());
        }
        assert!(parse_signature(&header, "other", date, now).is_none());
        assert!(
            parse_signature(&header.replace("us-east-1", "other"), "pinghub", date, now).is_none()
        );
        assert!(parse_signature(&header.replace("host;", ""), "pinghub", date, now).is_none());
        assert!(
            parse_signature(&format!("{header}, Signature={sig}"), "pinghub", date, now).is_none()
        );
        assert!(!bearer_ok(Some("Bearer "), ""));
        assert!(bearer_ok(Some("Bearer secret"), "secret"));
        assert!(!bearer_ok(Some("Bearer other"), "secret"));
    }
}
