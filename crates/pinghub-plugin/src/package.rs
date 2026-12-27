//! Canonical, stored-only ZIP. Nothing from the archive is extracted to disk.
use anyhow::{bail, ensure, Context, Result};
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read, Write},
    path::Path,
};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

pub const LIMIT: usize = 512 * 1024;
const DOMAIN: &[u8] = b"pinghub.phplug.v1\0";
const FILES: [&str; 5] = [
    "manifest.json",
    "config.schema.json",
    "panels.json",
    "LICENSE",
    "plugin.wasm",
];
pub(super) type Files = BTreeMap<String, Vec<u8>>;
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_version: u16,
    pub source: String,
    pub permissions: Vec<String>,
    pub minimum_interval_seconds: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Panel {
    pub label: String,
    pub unit: String,
    pub inputs: Vec<String>,
    #[serde(default)]
    pub transform: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub interval_seconds: u64,
    pub retention_days: u8,
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn safe(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}
fn describe(files: &Files, signer: &[u8]) -> Result<Value> {
    let m: Manifest = serde_json::from_slice(&files["manifest.json"])?;
    ensure!(
        m.api_version == 1
            && m.id.len() <= 64
            && m.id.split('.').all(|s| !s.is_empty()
                && s.as_bytes()[0].is_ascii_lowercase()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')),
        "Invalid package ID or API version"
    );
    ensure!(
        safe(&m.name, 48) && m.version.len() <= 40,
        "Invalid name or version"
    );
    semver::Version::parse(&m.version)?;
    for part in m.id.split('.') {
        ensure!(
            !matches!(part, "con" | "prn" | "aux" | "nul")
                && !(part.len() == 4
                    && matches!(&part[..3], "com" | "lpt")
                    && part.as_bytes()[3].is_ascii_digit()),
            "Reserved package ID"
        );
    }
    let mut required = match m.source.as_str() {
        "hostinger" => vec!["provider.vm.details.read", "provider.vm.metrics.read"],
        "system" => vec!["host.summary.read"],
        "feed" => vec!["feed.read"],
        _ => bail!("Unsupported source"),
    };
    required.push("dashboard.panel");
    if files.contains_key("plugin.wasm") {
        required.push("wasm.compute")
    }
    ensure!(
        m.permissions.len() == required.len()
            && required
                .iter()
                .all(|p| m.permissions.iter().any(|s| s == p)),
        "Required permissions: {}",
        required.join(", ")
    );
    let c: Config = serde_json::from_slice(&files["config.schema.json"])?;
    let floor = if m.source == "hostinger" { 300 } else { 30 };
    ensure!(
        (floor..=86400).contains(&m.minimum_interval_seconds)
            && (m.minimum_interval_seconds..=86400).contains(&c.interval_seconds)
            && (1..=7).contains(&c.retention_days),
        "Invalid schedule or retention"
    );
    let panels: Vec<Panel> = serde_json::from_slice(&files["panels.json"])?;
    ensure!(
        (1..=12).contains(&panels.len()),
        "Expected 1 to 12 readings"
    );
    let mut seen = BTreeSet::new();
    for p in &panels {
        ensure!(
            safe(&p.label, 48)
                && seen.insert(&p.label)
                && safe(&p.unit, 16)
                && (1..=4).contains(&p.inputs.len())
                && p.inputs.iter().all(|s| s.starts_with('/') && safe(s, 128)),
            "Invalid panel"
        );
        ensure!(
            if p.transform {
                files.contains_key("plugin.wasm")
            } else {
                p.inputs.len() == 1
            },
            "A computed panel needs plugin.wasm"
        );
    }
    ensure!(!files["LICENSE"].is_empty(), "Missing license");
    Ok(json!({"manifest":m,"defaults":c,"panels":panels,"publisher":crate::encode(signer)}))
}

fn checksums(files: &Files) -> Result<Vec<u8>> {
    let entries = files
        .iter()
        .map(|(n, b)| (n, digest(b)))
        .collect::<BTreeMap<_, _>>();
    Ok(serde_json::to_vec(&entries)?)
}
fn zip(files: &Files) -> Result<Vec<u8>> {
    let mut out = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in files {
        // The ZIP host byte defaults to DOS on Windows. Pin it so a package
        // rebuilt by the verifier has identical bytes on every platform.
        let opts = SimpleFileOptions::default()
            .system(zip::System::Unix)
            .last_modified_time(zip::DateTime::default())
            .compression_method(CompressionMethod::Stored)
            .unix_permissions(0o644);
        out.start_file(name.as_str(), opts)?;
        out.write_all(bytes)?;
    }
    Ok(out.finish()?.into_inner())
}
pub fn load(dir: &Path) -> Result<Files> {
    let mut files = Files::new();
    for name in FILES {
        let path = dir.join(name);
        let input = pinghub_private::read_author_input(&path, LIMIT);
        if name == "plugin.wasm"
            && input
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        files.insert(name.to_string(), input.with_context(|| name)?);
    }
    Ok(files)
}
pub fn pack(mut files: Files, key: &Ed25519KeyPair) -> Result<Vec<u8>> {
    describe(&files, key.public_key().as_ref())?;
    let sums = checksums(&files)?;
    let sig = key.sign(&[DOMAIN, &sums].concat());
    files.insert("checksums.json".into(), sums);
    files.insert(
        "signature.ed25519".into(),
        [key.public_key().as_ref(), sig.as_ref()].concat(),
    );
    let bytes = zip(&files)?;
    ensure!(bytes.len() <= LIMIT, "Package exceeds 512 KiB");
    Ok(bytes)
}
pub fn open(bytes: &[u8], trusted: Option<&[String]>) -> Result<(Value, Files)> {
    ensure!(bytes.len() <= LIMIT, "Package exceeds 512 KiB");
    let mut archive = ZipArchive::new(Cursor::new(bytes)).context("Invalid ZIP")?;
    ensure!((6..=7).contains(&archive.len()), "Unexpected file count");
    let mut files = Files::new();
    let mut total = 0;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = std::str::from_utf8(entry.name_raw())?.to_string();
        ensure!(
            (FILES.contains(&name.as_str())
                || matches!(name.as_str(), "checksums.json" | "signature.ed25519"))
                && !files.contains_key(&name),
            "Unexpected or duplicate entry"
        );
        ensure!(
            entry.compression() == CompressionMethod::Stored
                && !entry.is_symlink()
                && !entry.encrypted()
                && entry.size() == entry.compressed_size()
                && entry.size() <= LIMIT as u64,
            "Invalid file type"
        );
        total += entry.size();
        ensure!(total <= LIMIT as u64, "Unpacked file limit exceeded");
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        files.insert(name, data);
    }
    ensure!(
        FILES[..4].iter().all(|k| files.contains_key(*k)) && zip(&files)? == bytes,
        "Noncanonical archive"
    );
    let sig = files
        .remove("signature.ed25519")
        .context("Missing signature")?;
    ensure!(sig.len() == 96, "Invalid signature length");
    let (publisher, signature) = sig.split_at(32);
    let sums = files
        .remove("checksums.json")
        .context("Missing checksums")?;
    ensure!(checksums(&files)? == sums, "Checksum mismatch");
    signature::UnparsedPublicKey::new(&signature::ED25519, publisher)
        .verify(&[DOMAIN, &sums].concat(), signature)
        .map_err(|_| anyhow::anyhow!("Invalid package signature"))?;
    if let Some(keys) = trusted {
        ensure!(
            keys.contains(&crate::encode(publisher)),
            "Publisher is not in the server trust file"
        )
    }
    let mut info = describe(&files, publisher)?;
    info["digest"] = json!(digest(bytes));
    Ok((info, files))
}

pub fn evaluate(files: &Files, data: &Value) -> Result<Vec<Option<f64>>> {
    let panels: Vec<Panel> = serde_json::from_slice(&files["panels.json"])?;
    let mut vm = files
        .get("plugin.wasm")
        .map(|b| crate::sandbox::Machine::new(b))
        .transpose()?;
    panels
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut args = [0.0; 4];
            for (j, path) in p.inputs.iter().enumerate() {
                let Some(n) = data.pointer(path).and_then(Value::as_f64) else {
                    return Ok(None);
                };
                args[j] = n;
            }
            let value = if p.transform {
                vm.as_mut()
                    .context("Missing Wasm runtime")?
                    .metric(i as i32, args)?
            } else {
                args[0]
            };
            ensure!(value.is_finite(), "Non-finite result");
            Ok(Some(value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn starter() -> Files {
        load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("starter")).unwrap()
    }
    fn key() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[6; 32]).unwrap()
    }
    #[test]
    fn reproducible_and_trust_required() {
        let k = key();
        let bytes = pack(starter(), &k).unwrap();
        assert_eq!(bytes, pack(starter(), &k).unwrap());
        use zip::read::HasZipMetadata;
        let mut archive = ZipArchive::new(Cursor::new(&bytes)).unwrap();
        for index in 0..archive.len() {
            assert_eq!(
                archive.by_index(index).unwrap().get_metadata().system,
                zip::System::Unix
            );
        }
        assert!(open(&bytes, Some(&[])).is_err());
        let (info, files) = open(&bytes, Some(&[crate::encode(k.public_key().as_ref())])).unwrap();
        assert_eq!(info["manifest"]["id"], "local.system-example");
        assert_eq!(
            evaluate(&files, &json!({"memoryUsed":46})).unwrap(),
            vec![Some(46.0), None, None]
        );
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(open(&extra, None).is_err());
        let mut corrupt = bytes.clone();
        let index = corrupt.windows(4).position(|w| w == b"SPDX").unwrap();
        corrupt[index] = b'P';
        assert!(open(&corrupt, None).is_err());
        assert!(open(&bytes[..bytes.len() - 20], None).is_err());
        assert!(open(&vec![0; LIMIT + 1], None).is_err());
    }
    #[test]
    fn rejects_unapproved_capabilities_paths_and_schedules() {
        for (file, k, val) in [
            (
                "manifest.json",
                "permissions",
                json!(["dashboard.panel", "secrets.read"]),
            ),
            ("manifest.json", "id", json!("../evil")),
            ("manifest.json", "source", json!("https://example.invalid")),
            ("manifest.json", "apiVersion", json!(42)),
            ("config.schema.json", "intervalSeconds", json!(1)),
            ("config.schema.json", "retentionDays", json!(100)),
        ] {
            let mut files = starter();
            let mut obj: Value = serde_json::from_slice(&files[file]).unwrap();
            obj[k] = val;
            files.insert(file.into(), serde_json::to_vec(&obj).unwrap());
            assert!(pack(files, &key()).is_err());
        }
        let mut files = starter();
        files.insert("../x".into(), vec![0]);
        assert!(open(&pack(files, &key()).unwrap(), None).is_err());
    }
    #[test]
    fn built_in_fixtures() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for path in ["starter", "../../plugins/hostinger"] {
            crate::check(&root.join(path)).unwrap();
        }
    }
}
