use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use x509_parser::prelude::parse_x509_certificate;

const MAX_PEM: u64 = 16 * 1024;
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

pub(crate) struct Root {
    pub id: String,
    pub pem: String,
    pub der: Vec<u8>,
}

pub(crate) fn fingerprint(value: &str) -> Result<String> {
    let id = value.replace(':', "").to_ascii_lowercase();
    ensure!(
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Expected the full SHA-256 certificate fingerprint (64 hex digits)."
    );
    Ok(id)
}

impl Root {
    pub fn read(path: &Path, installing: bool) -> Result<Self> {
        let meta = path.symlink_metadata().with_context(|| {
            format!(
                "Cannot read {}. Start the local demo or use --ca FILE",
                path.display()
            )
        })?;
        ensure!(
            meta.is_file() && meta.len() <= MAX_PEM,
            "Expected a small, regular CA file."
        );
        let mut pem = String::new();
        File::open(path)?
            .take(MAX_PEM + 1)
            .read_to_string(&mut pem)?;
        Self::parse(&pem, installing)
    }

    pub fn parse(pem: &str, installing: bool) -> Result<Self> {
        ensure!(pem.len() <= MAX_PEM as usize, "CA file is too large.");
        let block = pem
            .trim()
            .strip_prefix(BEGIN)
            .and_then(|s| s.strip_suffix(END))
            .context("Supply exactly one PEM certificate. Never supply a private key.")?;
        let der = STANDARD
            .decode(block.split_ascii_whitespace().collect::<String>())
            .context("Invalid or combined PEM. Supply only the Pinghub root.")?;
        let (rest, cert) = parse_x509_certificate(&der)
            .map_err(|_| anyhow::anyhow!("Invalid X.509 certificate."))?;
        let mut names = cert.subject().iter_common_name();
        ensure!(
            rest.is_empty()
                && cert.subject() == cert.issuer()
                && names.next().and_then(|cn| cn.as_str().ok()) == Some("Pinghub Local CA")
                && names.next().is_none()
                && cert.basic_constraints()?.is_some_and(|bc| bc.value.ca)
                && cert.key_usage()?.is_some_and(|ku| ku.value.key_cert_sign()),
            "Expected a Pinghub local CA, not a server certificate or a different issuer."
        );
        cert.verify_signature(None)
            .context("Invalid CA self-signature.")?;
        ensure!(
            !installing || cert.validity().is_valid(),
            "The CA is expired or not yet valid."
        );
        drop(names);
        let id = format!("{:x}", Sha256::digest(&der));
        // Regenerate PEM from the checked DER. Never hand the OS the original input path.
        let mut pem = format!("{BEGIN}\n");
        for line in STANDARD.encode(&der).as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line)?);
            pem.push('\n');
        }
        pem.push_str(END);
        pem.push('\n');
        Ok(Self { id, pem, der })
    }
}
