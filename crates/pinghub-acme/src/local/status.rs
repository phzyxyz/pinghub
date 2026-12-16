//! Offline OCSP for Pinghub's own local issuer. The active store record is the
//! issuer's status source. No network responder, client input or handshake I/O.
use std::{collections::HashMap, sync::Mutex};

use anyhow::{ensure, Context, Result};
use rcgen::{KeyPair, SigningKey, PKCS_ECDSA_P256_SHA256};
use sha1::{Digest, Sha1};
use time::OffsetDateTime;
use x509_parser::prelude::{parse_x509_certificate, parse_x509_pem, ASN1Time, X509Certificate};
use yasna::models::{GeneralizedTime, ObjectIdentifier};
use yasna::Tag;

use super::{ca_pair, CaMode, CertStore};

const LIFETIME: i64 = 3600;
const REFRESH_MARGIN: i64 = 900;

#[derive(Default)]
pub(crate) struct Cache(Mutex<HashMap<String, Staple>>);

struct Staple {
    leaf: Vec<u8>,
    produced: i64,
    expires: i64,
    response: Vec<u8>,
}

impl CertStore {
    /// Called by the certificate publisher. Recheck eligibility even for a
    /// cached response. A failed renewal keeps the previous valid leaf active.
    pub fn local_staple(&self, name: &str, der: &[u8]) -> Result<Option<Vec<u8>>> {
        self.staple_at(name, der, OffsetDateTime::now_utc().unix_timestamp())
    }

    fn staple_at(&self, name: &str, der: &[u8], now: i64) -> Result<Option<Vec<u8>>> {
        let Some(record) = self.get(name) else {
            return Ok(None);
        };
        if record.issuer != "internal"
            || !matches!(record.status.as_str(), "valid" | "renewing" | "failed")
        {
            return Ok(None);
        }
        let (rest, pem) = parse_x509_pem(record.cert_pem.as_bytes()).context("parse local leaf")?;
        if pem.label != "CERTIFICATE"
            || !rest.iter().all(u8::is_ascii_whitespace)
            || pem.contents != der
        {
            return Ok(None);
        }
        let mut cache = self.staples.0.lock().unwrap_or_else(|e| e.into_inner());
        let previous = cache
            .get(name)
            .filter(|s| s.leaf == der && s.produced <= now && now < s.expires);
        if let Some(s) = previous.filter(|s| now < s.expires - REFRESH_MARGIN) {
            return Ok(Some(s.response.clone()));
        }
        match sign_current(self, der, now) {
            Ok(s) => {
                let response = s.response.clone();
                cache.insert(name.to_owned(), s);
                Ok(Some(response))
            }
            Err(error) => {
                if let Some(s) = previous {
                    tracing::warn!(%name, %error, "keeping an unexpired local OCSP response");
                    return Ok(Some(s.response.clone()));
                }
                Err(error)
            }
        }
    }
}

fn sign_current(store: &CertStore, der: &[u8], now: i64) -> Result<Staple> {
    let (issuer, pem) = ca_pair(store, CaMode::Existing)?;
    let (_, root) = parse_x509_pem(pem.as_bytes()).context("parse local root")?;
    let ca = root.parse_x509().context("parse local issuer")?;
    let (rest, leaf) = parse_x509_certificate(der).context("parse local certificate")?;
    let at = ASN1Time::from_timestamp(now)?;
    ensure!(
        rest.is_empty()
            && !leaf.is_ca()
            && leaf.issuer() == ca.subject()
            && ca.issuer() == ca.subject()
            && ca.validity().is_valid_at(at)
            && leaf.validity().is_valid_at(at)
            && leaf
                .extended_key_usage()?
                .is_some_and(|u| u.value.server_auth),
        "not a current local HTTPS certificate"
    );
    ca.verify_signature(None)
        .context("invalid local root signature")?;
    leaf.verify_signature(Some(ca.public_key()))
        .context("wrong local issuer")?;
    let expires = (now + LIFETIME)
        .min(leaf.validity().not_after.timestamp())
        .min(ca.validity().not_after.timestamp());
    ensure!(expires > now, "local certificate expired");
    let response = encode(&ca, &leaf, issuer.key(), now, expires)?;
    Ok(Staple {
        leaf: der.to_vec(),
        produced: now,
        expires,
        response,
    })
}

fn timestamp(seconds: i64) -> Result<GeneralizedTime> {
    GeneralizedTime::from_datetime_opt(OffsetDateTime::from_unix_timestamp(seconds)?)
        .context("invalid OCSP time")
}

// RFC 6960 section 4.2. SHA-1 identifies the issuer in CertID for Schannel
// interoperability (RFC 5019). Only ECDSA with SHA-256 signs the response.
fn encode(
    ca: &X509Certificate<'_>,
    leaf: &X509Certificate<'_>,
    key: &KeyPair,
    now: i64,
    expires: i64,
) -> Result<Vec<u8>> {
    ensure!(
        key.algorithm() == &PKCS_ECDSA_P256_SHA256,
        "unsupported local signing key"
    );
    let name = ca.subject().as_raw();
    let public_key = ca.public_key().subject_public_key.data.as_ref();
    let produced = timestamp(now)?;
    let this_update = timestamp((now - 60).max(leaf.validity().not_before.timestamp()))?;
    let next_update = timestamp(expires)?;
    let data = yasna::construct_der(|w| {
        w.write_sequence(|data| {
            data.next()
                .write_tagged(Tag::context(1), |w| w.write_der(name));
            data.next().write_generalized_time(&produced);
            data.next().write_sequence(|responses| {
                responses.next().write_sequence(|single| {
                    single.next().write_sequence(|id| {
                        id.next().write_sequence(|alg| {
                            alg.next()
                                .write_oid(&ObjectIdentifier::from_slice(&[1, 3, 14, 3, 2, 26]));
                            alg.next().write_null();
                        });
                        id.next().write_bytes(&Sha1::digest(name));
                        id.next().write_bytes(&Sha1::digest(public_key));
                        id.next().write_bigint_bytes(leaf.raw_serial(), true);
                    });
                    single
                        .next()
                        .write_tagged_implicit(Tag::context(0), |w| w.write_null()); // good
                    single.next().write_generalized_time(&this_update);
                    single
                        .next()
                        .write_tagged(Tag::context(0), |w| w.write_generalized_time(&next_update));
                })
            });
        })
    });
    let signature = key.sign(&data)?;
    let basic = yasna::construct_der(|w| {
        w.write_sequence(|body| {
            body.next().write_der(&data);
            body.next().write_sequence(|alg| {
                alg.next()
                    .write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 4, 3, 2]))
            });
            body.next()
                .write_bitvec_bytes(&signature, signature.len() * 8);
        })
    });
    Ok(yasna::construct_der(|w| {
        w.write_sequence(|response| {
            response.next().write_enum(0); // successful
            response.next().write_tagged(Tag::context(0), |w| {
                w.write_sequence(|bytes| {
                    bytes.next().write_oid(&ObjectIdentifier::from_slice(&[
                        1, 3, 6, 1, 5, 5, 7, 48, 1, 1,
                    ]));
                    bytes.next().write_bytes(&basic);
                })
            });
        })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{issue_local, CertRecord};
    use std::fs;

    fn fixture(test: &str, run: impl FnOnce(&CertStore, CertRecord, Vec<u8>, i64)) {
        let dir = std::env::temp_dir().join(format!("ph-ocsp-{}-{test}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let store = CertStore::open(&dir).unwrap();
        let record = issue_local(&store, "localhost").unwrap();
        let der = parse_x509_pem(record.cert_pem.as_bytes())
            .unwrap()
            .1
            .contents;
        store.put(record.clone()).unwrap();
        run(
            &store,
            record,
            der,
            OffsetDateTime::now_utc().unix_timestamp(),
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refreshes_before_expiry_and_never_extends_on_failure() {
        fixture("refresh", |store, record, der, now| {
            let at = |t| store.staple_at("localhost", &der, t);
            let first = at(now).unwrap().unwrap();
            assert_eq!(at(now + 30).unwrap().unwrap(), first);
            let refresh = now + LIFETIME - REFRESH_MARGIN;
            let second = at(refresh).unwrap().unwrap();
            assert_ne!(second, first);
            assert!(at(record.not_after_unix).is_err());
            assert!(at(now - 3600).is_err());
            let end = record.not_after_unix - 120;
            assert!(at(end).unwrap().is_some());
            assert_eq!(
                store.staples.0.lock().unwrap()["localhost"].expires,
                record.not_after_unix
            );
            let saved = at(now).unwrap().unwrap();
            fs::remove_file(store.dir().join("ca.key")).unwrap();
            assert_eq!(at(refresh).unwrap().unwrap(), saved);
            assert!(at(now + LIFETIME).is_err());
            fs::remove_file(store.dir().join("ca.pem")).unwrap();
            assert!(at(now + LIFETIME).is_err());
            assert!(!store.dir().join("ca.key").exists());
        });
    }

    #[test]
    fn only_the_current_internal_leaf_can_get_a_staple() {
        fixture("rotation", |store, record, der, now| {
            let first = store.local_staple("localhost", &der).unwrap().unwrap();
            assert!(store.local_staple("unknown", &der).unwrap().is_none());
            store.mark("localhost", "revoked", None);
            assert!(store.local_staple("localhost", &der).unwrap().is_none());
            for issuer in ["provided", "acme"] {
                store
                    .put(CertRecord {
                        issuer: issuer.into(),
                        ..record.clone()
                    })
                    .unwrap();
                assert!(store.local_staple("localhost", &der).unwrap().is_none());
            }
            let next = issue_local(store, "localhost").unwrap();
            let next_der = parse_x509_pem(next.cert_pem.as_bytes()).unwrap().1.contents;
            store.put(next).unwrap();
            assert!(store.local_staple("localhost", &der).unwrap().is_none());
            let second = store
                .staple_at("localhost", &next_der, now)
                .unwrap()
                .unwrap();
            assert_ne!(first, second);
            assert_eq!(store.staples.0.lock().unwrap().len(), 1);
            store.mark("localhost", "failed", Some("renewal failed".into()));
            assert_eq!(
                store.local_staple("localhost", &next_der).unwrap().unwrap(),
                second
            );
        });
    }

    #[test]
    fn same_named_foreign_issuer_and_tampered_leaf_are_rejected() {
        fixture("issuer", |store, mut record, mut der, _| {
            *der.last_mut().unwrap() ^= 1;
            assert!(sign_current(store, &der, OffsetDateTime::now_utc().unix_timestamp()).is_err());
            let other = CertStore::open(store.dir().join("other")).unwrap();
            record.cert_pem = issue_local(&other, "localhost").unwrap().cert_pem;
            let foreign = parse_x509_pem(record.cert_pem.as_bytes())
                .unwrap()
                .1
                .contents;
            store.put(record).unwrap();
            assert!(store.local_staple("localhost", &foreign).is_err());
        });
    }
}
