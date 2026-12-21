//! An image CDN and a file CDN are their own products. Each one belongs to a
//! project, holds many assets, and is delivered from the hosting port.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use image::imageops::FilterType;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{safe_rel, validate_name, Host};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImagePreset {
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default = "cover")]
    pub fit: String,
    #[serde(default = "webp")]
    pub format: String,
    #[serde(default = "q80")]
    pub quality: u8,
    #[serde(default = "center")]
    pub gravity: String,
    #[serde(default)]
    pub blur: u8,
    #[serde(default)]
    pub sharpen: bool,
    #[serde(default)]
    pub rotate: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageCdn {
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub sign: bool,
    #[serde(default = "hour")]
    pub cache_seconds: u64,
    #[serde(default)]
    pub referrers: Vec<String>,
    #[serde(default = "default_presets")]
    pub presets: BTreeMap<String, ImagePreset>,
    #[serde(default)]
    pub hits: u64,
    #[serde(default)]
    pub misses: u64,
    #[serde(default)]
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCdn {
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub listing: bool,
    #[serde(default = "hour")]
    pub cache_seconds: u64,
    #[serde(default)]
    pub referrers: Vec<String>,
    #[serde(default)]
    pub hits: u64,
    #[serde(default)]
    pub bytes_out: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageAsset {
    pub path: String,
    pub bytes: u64,
    pub width: u32,
    pub height: u32,
    pub content_type: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageCdnView {
    pub name: String,
    #[serde(flatten)]
    pub cdn: ImageCdn,
    pub assets: Vec<ImageAsset>,
    pub cache_files: u32,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileAsset {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    pub content_type: String,
    pub downloads: u64,
    pub version: u32,
    pub versions: Vec<u32>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCdnView {
    pub name: String,
    #[serde(flatten)]
    pub cdn: FileCdn,
    pub assets: Vec<FileAsset>,
}

pub(crate) enum ImageOpen {
    File(OriginalImage),
    Inline(Delivery),
}

pub(crate) struct OriginalImage {
    pub path: PathBuf,
    pub len: u64,
    pub content_type: String,
    pub cache_seconds: u64,
    pub modified_secs: u64,
    pub cdn: String,
    pub project: String,
    pub cache_hit: bool,
}

pub(crate) struct ImageSend {
    pub path: PathBuf,
    pub content_type: String,
    pub cache_seconds: u64,
    pub status: u16,
    pub start: u64,
    pub take: u64,
    pub etag: ShortText,
    pub last_modified: ShortText,
    pub content_range: RangeText,
}

const IMAGE_CAP: u64 = 32 * 1024 * 1024;

fn image_over_cap(len: u64) -> bool {
    len > IMAGE_CAP
}

fn modified_secs(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|time| time.as_secs())
        .unwrap_or(0)
}

struct ImageStat {
    len: u64,
    modified_secs: u64,
    content_type: std::sync::Arc<str>,
}

const IMAGE_STAT_SHARDS: usize = 16;
const IMAGE_STAT_PER_SHARD: usize = 64;

fn image_stat_cache() -> &'static [std::sync::Mutex<std::collections::HashMap<PathBuf, std::sync::Arc<ImageStat>>>; IMAGE_STAT_SHARDS] {
    static CACHE: std::sync::OnceLock<[std::sync::Mutex<std::collections::HashMap<PathBuf, std::sync::Arc<ImageStat>>>; IMAGE_STAT_SHARDS]> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| std::sync::Mutex::new(std::collections::HashMap::new())))
}

fn image_stat_shard(path: &Path) -> usize {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in path.as_os_str().as_encoded_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize) % IMAGE_STAT_SHARDS
}

fn cached_image_stat(path: &Path) -> Option<std::sync::Arc<ImageStat>> {
    image_stat_cache()[image_stat_shard(path)].lock().unwrap_or_else(|error| error.into_inner()).get(path).cloned()
}

fn publish_image(path: &Path, len: u64, modified_secs: u64, content_type: &str) {
    let mut map = image_stat_cache()[image_stat_shard(path)].lock().unwrap_or_else(|error| error.into_inner());
    if map.len() >= IMAGE_STAT_PER_SHARD && !map.contains_key(path) {
        map.clear();
    }
    map.insert(path.to_path_buf(), std::sync::Arc::new(ImageStat { len, modified_secs, content_type: std::sync::Arc::from(content_type) }));
}

fn forget_image_stat(path: &Path) {
    image_stat_cache()[image_stat_shard(path)].lock().unwrap_or_else(|error| error.into_inner()).remove(path);
}

fn forget_image_stat_under(root: &Path) {
    for shard in image_stat_cache() {
        shard.lock().unwrap_or_else(|error| error.into_inner()).retain(|path, _| !path.starts_with(root));
    }
}

fn recall_image(path: &Path) -> Option<std::sync::Arc<ImageStat>> {
    if let Some(stat) = cached_image_stat(path) {
        return Some(stat);
    }
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let content_type = image_type(path);
    publish_image(path, meta.len(), modified_secs(&meta), &content_type);
    cached_image_stat(path)
}

fn opened_file(path: PathBuf, len: u64, modified_secs: u64, content_type: String, cache_seconds: u64, cdn: &str, project: &str, cache_hit: bool) -> OriginalImage {
    OriginalImage {
        path,
        len,
        content_type,
        cache_seconds,
        modified_secs,
        cdn: cdn.to_string(),
        project: project.to_string(),
        cache_hit,
    }
}

fn image_tag_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|part| {
        let part = part.trim();
        let part = part.strip_prefix("W/").unwrap_or(part).trim();
        part == "*" || part == etag
    })
}

fn image_fresh_since(header: &str, modified_secs: u64) -> bool {
    let Ok(since) = httpdate::parse_http_date(header) else { return false };
    let Ok(age) = since.duration_since(std::time::UNIX_EPOCH) else { return false };
    modified_secs <= age.as_secs()
}

struct ImageRequest {
    sign: bool,
    secret: String,
    project: String,
    cache_seconds: u64,
    variant: Variant,
}

struct FileRequest {
    private: bool,
    secret: String,
    project: String,
    cache_seconds: u64,
}

fn variant_is_original(variant: &Variant) -> bool {
    variant.width == 0 && variant.height == 0 && variant.blur == 0 && !variant.sharpen && variant.rotate == 0 && variant.format == "original"
}

pub(crate) struct FileOpen {
    pub path: PathBuf,
    pub status: u16,
    pub start: u64,
    pub take: u64,
    pub content_type: String,
    pub cache_seconds: u64,
    pub etag: ShortText,
    pub content_range: RangeText,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Delivery {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub cache_seconds: u64,
    pub etag: String,
    pub status: u16,
    pub content_range: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImageMetaFile {
    width: u32,
    height: u32,
    bytes: u64,
    content_type: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct FileMetaFile {
    bytes: u64,
    sha256: String,
    content_type: String,
    downloads: u64,
    version: u32,
    versions: Vec<u32>,
}

#[derive(Clone, Debug)]
pub struct Variant {
    pub width: u32,
    pub height: u32,
    pub fit: String,
    pub format: String,
    pub quality: u8,
    pub gravity: String,
    pub blur: u8,
    pub sharpen: bool,
    pub rotate: u16,
}

fn cover() -> String { "cover".into() }
fn webp() -> String { "webp".into() }
fn q80() -> u8 { 80 }
fn center() -> String { "center".into() }
fn hour() -> u64 { 3600 }

fn default_presets() -> BTreeMap<String, ImagePreset> {
    let mut presets = BTreeMap::new();
    presets.insert("thumb".into(), preset(320, 320, "cover", "webp", 75));
    presets.insert("card".into(), preset(800, 600, "cover", "webp", 80));
    presets.insert("hero".into(), preset(1600, 900, "cover", "webp", 82));
    presets.insert("avatar".into(), preset(256, 256, "cover", "webp", 80));
    presets.insert("og".into(), preset(1200, 630, "cover", "jpeg", 85));
    presets
}

fn preset(width: u32, height: u32, fit: &str, format: &str, quality: u8) -> ImagePreset {
    ImagePreset { width, height, fit: fit.into(), format: format.into(), quality, gravity: "center".into(), blur: 0, sharpen: false, rotate: 0 }
}

impl Host {
    pub fn list_image_cdns(&self) -> Vec<ImageCdnView> {
        let state = self.lock();
        state.image_cdns.iter().map(|(name, cdn)| self.image_view(&state, name, cdn)).collect()
    }

    pub fn image_cdns_for(&self, project: &str) -> Vec<String> {
        self.lock().image_cdns.iter().filter(|(_, cdn)| cdn.project == project).map(|(name, _)| name.clone()).collect()
    }

    pub fn upsert_image_cdn(&self, name: &str, mut cdn: ImageCdn) -> Result<(), String> {
        validate_name(name)?;
        if cdn.project.is_empty() { cdn.project = name.to_string(); }
        validate_name(&cdn.project)?;
        if cdn.presets.is_empty() { cdn.presets = default_presets(); }
        std::fs::create_dir_all(self.image_orig(name)).map_err(|e| e.to_string())?;
        let mut state = self.lock();
        if let Some(old) = state.image_cdns.get(name) {
            cdn.hits = old.hits;
            cdn.misses = old.misses;
            cdn.bytes_out = old.bytes_out;
        }
        state.image_cdns.insert(name.to_string(), cdn);
        self.save(&state)
    }

    pub fn delete_image_cdn(&self, name: &str) -> Result<(), String> {
        let mut state = self.lock();
        state.image_cdns.remove(name).ok_or("image cdn not found")?;
        self.inner.traffic.images[traffic_shard(name)].lock().unwrap_or_else(|poison| poison.into_inner()).remove(name);
        let _ = std::fs::remove_dir_all(self.inner.root.join("cdn-img").join(name));
        self.save(&state)
    }

    pub fn put_image_asset(&self, cdn_name: &str, path: &str, bytes: &[u8]) -> Result<ImageAsset, String> {
        if bytes.len() > 32 * 1024 * 1024 { return Err("image is larger than 32 MB".into()); }
        let project = self.image_project(cdn_name)?;
        let rel = safe_rel(path)?;
        if rel.as_os_str().is_empty() { return Err("a file path is required".into()); }
        let decoded = image::load_from_memory(bytes).map_err(|e| format!("not an image: {e}"))?;
        self.book().admit_disk(&project, bytes.len() as u64)?;
        let full = self.image_orig(cdn_name).join(&rel);
        if let Some(parent) = full.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        std::fs::write(&full, bytes).map_err(|e| e.to_string())?;
        forget_image_stat(&full);
        let meta = ImageMetaFile { width: decoded.width(), height: decoded.height(), bytes: bytes.len() as u64, content_type: sniff_image(bytes) };
        std::fs::write(meta_path(&full), serde_json::to_vec(&meta).unwrap_or_default()).map_err(|e| e.to_string())?;
        self.purge_image_cache(cdn_name, &rel);
        Ok(ImageAsset { path: rel.to_string_lossy().replace('\\', "/"), bytes: meta.bytes, width: meta.width, height: meta.height, content_type: meta.content_type })
    }

    pub fn import_image_zip(&self, cdn_name: &str, bytes: &[u8]) -> Result<usize, String> {
        self.image_project(cdn_name)?;
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
        let mut count = 0;
        for index in 0..archive.len() {
            let mut file = archive.by_index(index).map_err(|e| e.to_string())?;
            if file.is_dir() { continue; }
            let name = file.name().map_err(|e| e.to_string())?.into_owned();
            let lower = name.to_ascii_lowercase();
            if !(lower.ends_with(".png") || lower.ends_with(".jpg") || lower.ends_with(".jpeg") || lower.ends_with(".gif") || lower.ends_with(".webp")) {
                continue;
            }
            if file.size() > 32 * 1024 * 1024 { continue; }
            let Some(buf) = read_capped(&mut file, 32 * 1024 * 1024)? else { continue };
            if self.put_image_asset(cdn_name, &name, &buf).is_ok() { count += 1; }
        }
        Ok(count)
    }

    pub fn delete_image_asset(&self, cdn_name: &str, path: &str) -> Result<(), String> {
        let rel = safe_rel(path)?;
        let full = self.image_orig(cdn_name).join(&rel);
        let bytes = std::fs::metadata(&full).map(|m| m.len()).unwrap_or(0);
        let project = self.image_project(cdn_name)?;
        let _ = std::fs::remove_file(&full);
        forget_image_stat(&full);
        let _ = std::fs::remove_file(meta_path(&full));
        self.book().release_disk(&project, bytes);
        self.purge_image_cache(cdn_name, &rel);
        Ok(())
    }

    pub fn purge_image_cdn(&self, cdn_name: &str, path: Option<&str>) -> Result<u32, String> {
        self.image_project(cdn_name)?;
        if let Some(path) = path {
            let rel = safe_rel(path)?;
            return Ok(self.purge_image_cache(cdn_name, &rel));
        }
        let dir = self.inner.root.join("cdn-img").join(cdn_name).join("cache");
        let n = count_files(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        forget_image_stat_under(&dir);
        Ok(n)
    }

    #[cfg(test)]
    pub(crate) fn original_image(&self, cdn_name: &str, path: &str, query: &VariantQuery, accept: &str, referrer: &str, now: u64) -> Result<Option<OriginalImage>, String> {
        let gate = self.image_request(cdn_name, query, accept, referrer)?;
        if gate.sign { LinkKind::Image.verify(&gate.secret, cdn_name, path, query.exp, &query.sig, now)?; }
        if !variant_is_original(&gate.variant) {
            return Ok(None);
        }
        let rel = safe_rel(path)?;
        let source = self.image_orig(cdn_name).join(&rel);
        let Some(stat) = recall_image(&source) else { return Err("image not found".into()) };
        if image_over_cap(stat.len) {
            return Err("image is larger than 32 MB".into());
        }
        Ok(Some(opened_file(source, stat.len, stat.modified_secs, stat.content_type.to_string(), gate.cache_seconds, cdn_name, &gate.project, true)))
    }

    pub(crate) fn open_image(&self, cdn_name: &str, path: &str, query: &VariantQuery, accept: &str, referrer: &str, now: u64) -> Result<ImageOpen, String> {
        let gate = self.image_request(cdn_name, query, accept, referrer)?;
        if gate.sign { LinkKind::Image.verify(&gate.secret, cdn_name, path, query.exp, &query.sig, now)?; }
        let rel = safe_rel(path)?;
        let source = self.image_orig(cdn_name).join(&rel);
        let Some(source_stat) = recall_image(&source) else { return Err("image not found".into()) };
        if variant_is_original(&gate.variant) {
            if image_over_cap(source_stat.len) {
                return Err("image is larger than 32 MB".into());
            }
            return Ok(ImageOpen::File(opened_file(source, source_stat.len, source_stat.modified_secs, source_stat.content_type.to_string(), gate.cache_seconds, cdn_name, &gate.project, true)));
        }
        let cache = self.image_cache_file(cdn_name, &gate.variant, &rel);
        if let Some(stat) = recall_image(&cache) {
            if image_over_cap(stat.len) {
                return Err("image is larger than 32 MB".into());
            }
            return Ok(ImageOpen::File(opened_file(
                cache,
                stat.len,
                stat.modified_secs,
                mime(&gate.variant.format).into(),
                gate.cache_seconds,
                cdn_name,
                &gate.project,
                true,
            )));
        }
        let source_len = source_stat.len;
        if image_over_cap(source_len) {
            return Err("image is larger than 32 MB".into());
        }
        let raw = std::fs::read(&source).map_err(|e| e.to_string())?;
        let encoded = render_variant(&raw, &gate.variant)?;
        if let Some(parent) = cache.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        std::fs::write(&cache, &encoded).map_err(|e| e.to_string())?;
        if let Ok(meta) = std::fs::metadata(&cache) {
            publish_image(&cache, meta.len(), modified_secs(&meta), mime(&gate.variant.format));
        }
        self.book().admit_disk(&gate.project, encoded.len() as u64)?;
        self.note_image(cdn_name, false, encoded.len() as u64, &gate.project)?;
        Ok(ImageOpen::Inline(delivery(encoded, &mime(&gate.variant.format), gate.cache_seconds, 200, "")))
    }

    fn image_request(&self, cdn_name: &str, query: &VariantQuery, accept: &str, referrer: &str) -> Result<ImageRequest, String> {
        let state = self.lock();
        let cdn = state.image_cdns.get(cdn_name).ok_or("image cdn not found")?;
        check_referrer(&cdn.referrers, referrer)?;
        let project = if cdn.project.is_empty() { cdn_name.to_string() } else { cdn.project.clone() };
        Ok(ImageRequest {
            sign: cdn.sign,
            secret: if cdn.sign { state.secret_key.clone() } else { String::new() },
            project,
            cache_seconds: if cdn.sign || !cdn.referrers.is_empty() { 0 } else { cdn.cache_seconds },
            variant: resolve_variant(cdn, query, accept),
        })
    }

    pub fn deliver_image(&self, cdn_name: &str, path: &str, query: &VariantQuery, accept: &str, referrer: &str, now: u64) -> Result<Delivery, String> {
        match self.open_image(cdn_name, path, query, accept, referrer, now)? {
            ImageOpen::Inline(body) => Ok(body),
            ImageOpen::File(open) => {
                self.note_image(&open.cdn, open.cache_hit, open.len, &open.project)?;
                let bytes = std::fs::read(&open.path).map_err(|e| e.to_string())?;
                Ok(delivery(bytes, &open.content_type, open.cache_seconds, 200, ""))
            }
        }
    }

    /// A browser can reuse or slice an original (or a cached variant file) without reading the whole image.
    pub(crate) fn send_original(
        &self,
        image: OriginalImage,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
        range: Option<(u64, u64)>,
        head: bool,
        if_range: Option<&str>,
    ) -> Result<ImageSend, String> {
        let etag = ShortText::mtime(image.modified_secs, image.len);
        let last_modified = ShortText::date(image.modified_secs);
        if if_none_match.is_some_and(|header| image_tag_matches(header, etag.as_str()))
            || (if_none_match.is_none() && if_modified_since.is_some_and(|header| image_fresh_since(header, image.modified_secs)))
        {
            return Ok(ImageSend {
                path: image.path,
                content_type: image.content_type,
                cache_seconds: image.cache_seconds,
                status: 304,
                start: 0,
                take: 0,
                etag,
                last_modified,
                content_range: RangeText::empty(),
            });
        }
        let range = applicable_range(range, if_range, etag.as_str(), Some(last_modified.as_str()));
        let (status, start, take, content_range) = plan_range(image.len, range)?;
        if !head && status != 416 {
            self.note_image(&image.cdn, image.cache_hit, take, &image.project)?;
        }
        Ok(ImageSend {
            path: image.path,
            content_type: image.content_type,
            cache_seconds: image.cache_seconds,
            status,
            start,
            take,
            etag,
            last_modified,
            content_range,
        })
    }

    pub fn sign_image(&self, cdn_name: &str, path: &str, seconds: u64) -> Result<String, String> {
        safe_rel(path)?;
        let state = self.lock();
        if !state.image_cdns.contains_key(cdn_name) { return Err("image cdn not found".into()); }
        let secret = state.secret_key.clone();
        drop(state);
        Ok(LinkKind::Image.url(&secret, cdn_name, path, seconds))
    }

    pub fn list_file_cdns(&self) -> Vec<FileCdnView> {
        let state = self.lock();
        state.file_cdns.iter().map(|(name, cdn)| {
            let mut cdn = cdn.clone();
            self.add_file_counts(name, &mut cdn);
            FileCdnView { name: name.clone(), assets: file_assets(&self.file_root(name)), cdn }
        }).collect()
    }

    pub fn file_cdns_for(&self, project: &str) -> Vec<String> {
        self.lock().file_cdns.iter().filter(|(_, cdn)| cdn.project == project).map(|(name, _)| name.clone()).collect()
    }

    pub fn upsert_file_cdn(&self, name: &str, mut cdn: FileCdn) -> Result<(), String> {
        validate_name(name)?;
        if cdn.project.is_empty() { cdn.project = name.to_string(); }
        validate_name(&cdn.project)?;
        std::fs::create_dir_all(self.file_root(name).join("current")).map_err(|e| e.to_string())?;
        let mut state = self.lock();
        if let Some(old) = state.file_cdns.get(name) {
            cdn.hits = old.hits;
            cdn.bytes_out = old.bytes_out;
        }
        state.file_cdns.insert(name.to_string(), cdn);
        self.save(&state)
    }

    pub fn delete_file_cdn(&self, name: &str) -> Result<(), String> {
        let mut state = self.lock();
        state.file_cdns.remove(name).ok_or("file cdn not found")?;
        self.inner.traffic.files[traffic_shard(name)].lock().unwrap_or_else(|poison| poison.into_inner()).remove(name);
        forget_file_meta_under(&self.inner.root.join("cdn-file").join(name));
        let _ = std::fs::remove_dir_all(self.inner.root.join("cdn-file").join(name));
        self.save(&state)
    }

    pub fn put_file_asset(&self, cdn_name: &str, path: &str, content_type: &str, bytes: &[u8]) -> Result<FileAsset, String> {
        if bytes.len() > 64 * 1024 * 1024 { return Err("file is larger than 64 MB".into()); }
        let project = self.file_project(cdn_name)?;
        let rel = safe_rel(path)?;
        if rel.as_os_str().is_empty() { return Err("a file path is required".into()); }
        self.book().admit_disk(&project, bytes.len() as u64)?;
        let current = self.file_root(cdn_name).join("current").join(&rel);
        let mut meta = (*read_file_meta(&self.file_root(cdn_name), &rel)).clone();
        if current.exists() {
            let version_dir = self.file_root(cdn_name).join("versions").join(&rel);
            std::fs::create_dir_all(&version_dir).map_err(|e| e.to_string())?;
            let n = meta.version.max(1);
            let _ = std::fs::rename(&current, version_dir.join(n.to_string()));
            if !meta.versions.contains(&n) { meta.versions.push(n); }
            meta.version = n.saturating_add(1);
        } else if meta.version == 0 {
            meta.version = 1;
        }
        if let Some(parent) = current.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        std::fs::write(&current, bytes).map_err(|e| e.to_string())?;
        meta.bytes = bytes.len() as u64;
        meta.sha256 = hex(&Sha256::digest(bytes));
        meta.content_type = if content_type.is_empty() { crate::content_type_of(&current).into() } else { content_type.into() };
        write_file_meta(&self.file_root(cdn_name), &rel, &meta)?;
        Ok(file_asset(&rel, &meta))
    }

    pub fn import_file_zip(&self, cdn_name: &str, bytes: &[u8]) -> Result<usize, String> {
        self.file_project(cdn_name)?;
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
        let mut count = 0;
        for index in 0..archive.len() {
            let mut file = archive.by_index(index).map_err(|e| e.to_string())?;
            if file.is_dir() { continue; }
            let name = file.name().map_err(|e| e.to_string())?.into_owned();
            if file.size() > 64 * 1024 * 1024 { continue; }
            let Some(buf) = read_capped(&mut file, 64 * 1024 * 1024)? else { continue };
            if self.put_file_asset(cdn_name, &name, "", &buf).is_ok() { count += 1; }
        }
        Ok(count)
    }

    pub fn delete_file_asset(&self, cdn_name: &str, path: &str) -> Result<(), String> {
        let rel = safe_rel(path)?;
        let project = self.file_project(cdn_name)?;
        let current = self.file_root(cdn_name).join("current").join(&rel);
        let bytes = std::fs::metadata(&current).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_file(&current);
        let _ = std::fs::remove_dir_all(self.file_root(cdn_name).join("versions").join(&rel));
        let meta_file = file_meta_path(&self.file_root(cdn_name), &rel);
        forget_file_meta(&meta_file);
        let _ = std::fs::remove_file(meta_file);
        self.book().release_disk(&project, bytes);
        Ok(())
    }

    pub fn deliver_file(&self, cdn_name: &str, path: &str, version: Option<u32>, range: Option<(u64, u64)>, referrer: &str, exp: u64, sig: &str, now: u64) -> Result<Delivery, String> {
        let open = self.locate_file(cdn_name, path, version, range, referrer, exp, sig, now, None, false, None)?;
        let body = read_span(&open.path, open.start, open.take)?;
        Ok(delivery(body, &open.content_type, open.cache_seconds, open.status, open.content_range.as_str()))
    }

    pub(crate) fn locate_file(
        &self,
        cdn_name: &str,
        path: &str,
        version: Option<u32>,
        range: Option<(u64, u64)>,
        referrer: &str,
        exp: u64,
        sig: &str,
        now: u64,
        if_none_match: Option<&str>,
        head: bool,
        if_range: Option<&str>,
    ) -> Result<FileOpen, String> {
        let gate = self.file_request(cdn_name, referrer)?;
        if gate.private { LinkKind::File.verify(&gate.secret, cdn_name, path, exp, sig, now)?; }
        let rel = safe_rel(path)?;
        let file = if let Some(version) = version {
            self.file_root(cdn_name).join("versions").join(&rel).join(version.to_string())
        } else {
            self.file_root(cdn_name).join("current").join(&rel)
        };
        let meta = read_file_meta(&self.file_root(cdn_name), &rel);
        let len = if version.is_none() && !meta.sha256.is_empty() {
            meta.bytes
        } else {
            std::fs::metadata(&file).map_err(|_| "file not found".to_string())?.len()
        };
        let prefix = meta.sha256.len().min(16);
        let etag = ShortText::copy(&meta.sha256[..prefix]);
        let mut quoted_buf = [0u8; 20];
        let quoted_len = etag.len() + 2;
        quoted_buf[0] = b'"';
        quoted_buf[1..1 + etag.len()].copy_from_slice(etag.as_bytes());
        quoted_buf[1 + etag.len()] = b'"';
        let quoted = std::str::from_utf8(&quoted_buf[..quoted_len]).unwrap_or("\"\"");
        if if_none_match.is_some_and(|header| quoted_etag_matches(header, etag.as_str())) {
            return Ok(FileOpen {
                path: file,
                status: 304,
                start: 0,
                take: 0,
                content_type: meta.content_type.clone(),
                cache_seconds: gate.cache_seconds,
                etag,
                content_range: RangeText::empty(),
            });
        }
        let range = applicable_range(range, if_range, quoted, None);
        let (status, start, take, content_range) = plan_range(len, range)?;
        if !head && status != 416 {
            self.book().admit_bandwidth(&gate.project, take)?;
            self.note_file(cdn_name, take);
        }
        Ok(FileOpen {
            path: file,
            status,
            start,
            take,
            content_type: meta.content_type.clone(),
            cache_seconds: gate.cache_seconds,
            etag,
            content_range,
        })
    }

    fn file_request(&self, cdn_name: &str, referrer: &str) -> Result<FileRequest, String> {
        let state = self.lock();
        let cdn = state.file_cdns.get(cdn_name).ok_or("file cdn not found")?;
        check_referrer(&cdn.referrers, referrer)?;
        let project = if cdn.project.is_empty() { cdn_name.to_string() } else { cdn.project.clone() };
        Ok(FileRequest {
            private: cdn.private,
            secret: if cdn.private { state.secret_key.clone() } else { String::new() },
            project,
            cache_seconds: if cdn.private || !cdn.referrers.is_empty() { 0 } else { cdn.cache_seconds },
        })
    }

    pub fn sign_file(&self, cdn_name: &str, path: &str, seconds: u64) -> Result<String, String> {
        safe_rel(path)?;
        let state = self.lock();
        if !state.file_cdns.contains_key(cdn_name) { return Err("file cdn not found".into()); }
        let secret = state.secret_key.clone();
        drop(state);
        Ok(LinkKind::File.url(&secret, cdn_name, path, seconds))
    }

    pub fn file_listing(&self, cdn_name: &str) -> Result<Vec<String>, String> {
        let state = self.lock();
        let cdn = state.file_cdns.get(cdn_name).ok_or("file cdn not found")?;
        if !cdn.listing || cdn.private || !cdn.referrers.is_empty() { return Err("listing is off".into()); }
        Ok(file_assets(&self.file_root(cdn_name)).into_iter().map(|item| item.path).collect())
    }

    pub fn image_cdn_host(&self, host: &str) -> Option<String> {
        let host = host.split(':').next().unwrap_or(host);
        self.lock().image_cdns.iter().find(|(_, cdn)| !cdn.host.is_empty() && cdn.host.eq_ignore_ascii_case(host)).map(|(name, _)| name.clone())
    }

    pub fn file_cdn_host(&self, host: &str) -> Option<String> {
        let host = host.split(':').next().unwrap_or(host);
        self.lock().file_cdns.iter().find(|(_, cdn)| !cdn.host.is_empty() && cdn.host.eq_ignore_ascii_case(host)).map(|(name, _)| name.clone())
    }

    fn image_view(&self, state: &crate::Catalog, name: &str, cdn: &ImageCdn) -> ImageCdnView {
        let _ = state;
        let mut cdn = cdn.clone();
        self.add_image_counts(name, &mut cdn);
        ImageCdnView {
            name: name.to_string(),
            assets: image_assets(&self.image_orig(name)),
            cache_files: count_files(&self.inner.root.join("cdn-img").join(name).join("cache")),
            cdn,
        }
    }

    fn image_project(&self, name: &str) -> Result<String, String> {
        let state = self.lock();
        let cdn = state.image_cdns.get(name).ok_or("image cdn not found")?;
        Ok(if cdn.project.is_empty() { name.to_string() } else { cdn.project.clone() })
    }

    fn file_project(&self, name: &str) -> Result<String, String> {
        let state = self.lock();
        let cdn = state.file_cdns.get(name).ok_or("file cdn not found")?;
        Ok(if cdn.project.is_empty() { name.to_string() } else { cdn.project.clone() })
    }

    fn image_orig(&self, name: &str) -> PathBuf { self.inner.root.join("cdn-img").join(name).join("orig") }
    fn file_root(&self, name: &str) -> PathBuf { self.inner.root.join("cdn-file").join(name) }

    fn image_cache_file(&self, cdn: &str, variant: &Variant, rel: &Path) -> PathBuf {
        let key = format!("{}x{}-{}-{}-q{}-{}-b{}-s{}-r{}", variant.width, variant.height, variant.fit, variant.format, variant.quality, variant.gravity, variant.blur, variant.sharpen as u8, variant.rotate);
        self.inner.root.join("cdn-img").join(cdn).join("cache").join(key).join(rel)
    }

    fn purge_image_cache(&self, cdn: &str, rel: &Path) -> u32 {
        let root = self.inner.root.join("cdn-img").join(cdn).join("cache");
        let mut removed = 0;
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                if entry.path().is_dir() { stack.push(entry.path()); }
                else if entry.path().ends_with(rel) {
                    if std::fs::remove_file(entry.path()).is_ok() { removed += 1; }
                }
            }
        }
        forget_image_stat_under(&root);
        removed
    }

    fn note_image(&self, name: &str, hit: bool, bytes: u64, project: &str) -> Result<(), String> {
        self.book().admit_bandwidth(project, bytes)?;
        let mut counts = self.inner.traffic.images[traffic_shard(name)].lock().unwrap_or_else(|poison| poison.into_inner());
        let slot = counts.entry(name.to_string()).or_insert(crate::ImageCount { hits: 0, misses: 0, bytes: 0 });
        if hit { slot.hits = slot.hits.saturating_add(1); } else { slot.misses = slot.misses.saturating_add(1); }
        slot.bytes = slot.bytes.saturating_add(bytes);
        Ok(())
    }

    fn note_file(&self, name: &str, bytes: u64) {
        let mut counts = self.inner.traffic.files[traffic_shard(name)].lock().unwrap_or_else(|poison| poison.into_inner());
        let slot = counts.entry(name.to_string()).or_insert(crate::FileCount { hits: 0, bytes: 0 });
        slot.hits = slot.hits.saturating_add(1);
        slot.bytes = slot.bytes.saturating_add(bytes);
    }

    fn add_file_counts(&self, name: &str, cdn: &mut FileCdn) {
        let counts = self.inner.traffic.files[traffic_shard(name)].lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(slot) = counts.get(name) {
            cdn.hits = cdn.hits.saturating_add(slot.hits);
            cdn.bytes_out = cdn.bytes_out.saturating_add(slot.bytes);
        }
    }

    fn add_image_counts(&self, name: &str, cdn: &mut ImageCdn) {
        let counts = self.inner.traffic.images[traffic_shard(name)].lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(slot) = counts.get(name) {
            cdn.hits = cdn.hits.saturating_add(slot.hits);
            cdn.misses = cdn.misses.saturating_add(slot.misses);
            cdn.bytes_out = cdn.bytes_out.saturating_add(slot.bytes);
        }
    }
}

fn traffic_shard(name: &str) -> usize {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize) % 16
}

#[derive(Clone, Default)]
pub struct VariantQuery {
    pub preset: String,
    pub width: u32,
    pub height: u32,
    pub fit: String,
    pub format: String,
    pub quality: u8,
    pub gravity: String,
    pub blur: u8,
    pub sharpen: bool,
    pub rotate: u16,
    pub exp: u64,
    pub sig: String,
}

fn resolve_variant(cdn: &ImageCdn, query: &VariantQuery, accept: &str) -> Variant {
    let base = cdn.presets.get(&query.preset);
    let mut variant = Variant {
        width: base.map(|p| p.width).unwrap_or(0),
        height: base.map(|p| p.height).unwrap_or(0),
        fit: base.map(|p| p.fit.clone()).unwrap_or_else(|| "contain".into()),
        format: base.map(|p| p.format.clone()).unwrap_or_else(|| "original".into()),
        quality: base.map(|p| p.quality).unwrap_or(80),
        gravity: base.map(|p| p.gravity.clone()).unwrap_or_else(center),
        blur: base.map(|p| p.blur).unwrap_or(0),
        sharpen: base.map(|p| p.sharpen).unwrap_or(false),
        rotate: base.map(|p| p.rotate).unwrap_or(0),
    };
    if query.width > 0 { variant.width = query.width.min(4096); }
    if query.height > 0 { variant.height = query.height.min(4096); }
    if !query.fit.is_empty() { variant.fit = query.fit.clone(); }
    if !query.format.is_empty() { variant.format = query.format.clone(); }
    if query.quality > 0 { variant.quality = query.quality.clamp(1, 100); }
    if !query.gravity.is_empty() { variant.gravity = query.gravity.clone(); }
    if query.blur > 0 { variant.blur = query.blur; }
    if query.sharpen { variant.sharpen = true; }
    if query.rotate > 0 { variant.rotate = query.rotate; }
    if variant.format == "auto" {
        variant.format = if accept.to_ascii_lowercase().contains("image/webp") { "webp".into() } else { "jpeg".into() };
    }
    variant
}

fn render_variant(bytes: &[u8], variant: &Variant) -> Result<Vec<u8>, String> {
    let mut image = image::load_from_memory(bytes).map_err(|e| e.to_string())?;
    image = match variant.rotate { 90 => image.rotate90(), 180 => image.rotate180(), 270 => image.rotate270(), _ => image };
    if variant.width > 0 || variant.height > 0 {
        let tw = if variant.width == 0 { image.width() } else { variant.width };
        let th = if variant.height == 0 { image.height() } else { variant.height };
        image = match variant.fit.as_str() {
            "cover" => cover_crop(image, tw, th, &variant.gravity),
            "fill" => image.resize_exact(tw, th, FilterType::Lanczos3),
            _ => image.resize(tw, th, FilterType::Lanczos3),
        };
    }
    if variant.blur > 0 { image = image.blur(variant.blur as f32); }
    if variant.sharpen { image = image.unsharpen(1.2, 4); }
    encode(&image, &variant.format, variant.quality)
}

fn cover_crop(image: image::DynamicImage, tw: u32, th: u32, gravity: &str) -> image::DynamicImage {
    let (sw, sh) = (image.width().max(1) as f32, image.height().max(1) as f32);
    let scale = (tw as f32 / sw).max(th as f32 / sh);
    let nw = (sw * scale).ceil() as u32;
    let nh = (sh * scale).ceil() as u32;
    let image = image.resize_exact(nw.max(1), nh.max(1), FilterType::Lanczos3);
    let x = if gravity.contains("west") { 0 } else if gravity.contains("east") { nw.saturating_sub(tw) } else { nw.saturating_sub(tw) / 2 };
    let y = if gravity.contains("north") { 0 } else if gravity.contains("south") { nh.saturating_sub(th) } else { nh.saturating_sub(th) / 2 };
    image.crop_imm(x, y, tw.min(nw), th.min(nh))
}

fn encode(image: &image::DynamicImage, format: &str, quality: u8) -> Result<Vec<u8>, String> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    match format {
        "png" => image.write_with_encoder(image::codecs::png::PngEncoder::new(&mut cursor)).map_err(|e| e.to_string())?,
        "webp" => image.write_with_encoder(image::codecs::webp::WebPEncoder::new_lossless(&mut cursor)).map_err(|e| e.to_string())?,
        "original" => return Err("original is served without a re-encode".into()),
        _ => image.write_with_encoder(image::codecs::jpeg::JpegEncoder::new_with_quality(&mut cursor, quality.clamp(1, 100))).map_err(|e| e.to_string())?,
    }
    Ok(cursor.into_inner())
}

fn delivery(bytes: Vec<u8>, content_type: &str, cache_seconds: u64, status: u16, content_range: &str) -> Delivery {
    let etag = hex(&Sha256::digest(&bytes))[..16].to_string();
    Delivery { bytes, content_type: content_type.into(), cache_seconds, etag, status, content_range: content_range.into() }
}

fn mime(format: &str) -> &'static str {
    match format { "png" => "image/png", "webp" => "image/webp", "gif" => "image/gif", _ => "image/jpeg" }
}

fn image_type(path: &Path) -> String {
    if let Some(meta) = std::fs::read_to_string(meta_path(path)).ok().and_then(|text| serde_json::from_str::<ImageMetaFile>(&text).ok()) {
        if !meta.content_type.is_empty() {
            return meta.content_type;
        }
    }
    let mut buf = [0u8; 16];
    let Ok(mut file) = std::fs::File::open(path) else { return "application/octet-stream".into() };
    let Ok(read) = file.read(&mut buf) else { return "application/octet-stream".into() };
    sniff_image(&buf[..read])
}

fn sniff_image(bytes: &[u8]) -> String {
    if bytes.starts_with(b"\x89PNG") { "image/png" } else if bytes.starts_with(b"GIF") { "image/gif" } else if bytes.len() > 12 && &bytes[8..12] == b"WEBP" { "image/webp" } else { "image/jpeg" }.into()
}

fn check_referrer(allow: &[String], referrer: &str) -> Result<(), String> {
    if allow.is_empty() { return Ok(()); }
    let host = referrer.split("://").nth(1).unwrap_or(referrer).split('/').next().unwrap_or("").split(':').next().unwrap_or("");
    if allow.iter().any(|item| item.eq_ignore_ascii_case(host)) { Ok(()) } else { Err("referrer is not allowed".into()) }
}

// The image and file catalogs have independent namespaces. A grant is
// valid only in the catalog that issued it, even if names and paths match.
#[derive(Clone, Copy)]
enum LinkKind {
    Image,
    File,
}

impl LinkKind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Image => "/cdn/i/",
            Self::File => "/cdn/f/",
        }
    }

    fn signature(self, secret: &str, cdn: &str, path: &str, exp: u64) -> String {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac");
        mac.update(self.prefix().as_bytes());
        mac.update(cdn.as_bytes());
        mac.update(b"/");
        mac.update(path.as_bytes());
        mac.update(&exp.to_be_bytes());
        hex(&mac.finalize().into_bytes())
    }

    fn url(self, secret: &str, cdn: &str, path: &str, seconds: u64) -> String {
        let exp = now_secs().saturating_add(seconds.max(1));
        let sig = self.signature(secret, cdn, path, exp);
        format!("{}{cdn}/{}?exp={exp}&sig={sig}", self.prefix(), url_path(path))
    }

    fn verify(self, secret: &str, cdn: &str, path: &str, exp: u64, sig: &str, now: u64) -> Result<(), String> {
        if exp == 0 || now >= exp { return Err("signed url has expired".into()); }
        let expect = self.signature(secret, cdn, path, exp);
        if crate::s3::matches_signature(&expect, sig) { Ok(()) } else { Err("bad signature".into()) }
    }
}

pub(crate) fn url_path(path: &str) -> impl std::fmt::Display + '_ {
    use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
    const RESERVED: &AsciiSet = &NON_ALPHANUMERIC.remove(b'/').remove(b'-').remove(b'_').remove(b'.').remove(b'~');
    utf8_percent_encode(path, RESERVED)
}

fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes { out.push(D[(byte >> 4) as usize] as char); out.push(D[(byte & 0xf) as usize] as char); }
    out
}

fn now_secs() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

fn meta_path(file: &Path) -> PathBuf {
    let mut path = file.to_path_buf();
    path.set_extension(format!("{}.meta.json", file.extension().and_then(|e| e.to_str()).unwrap_or("bin")));
    path
}

fn image_assets(dir: &Path) -> Vec<ImageAsset> {
    walk(dir).into_iter().filter(|path| !path.ends_with(".meta.json") && !path.contains(".meta.json")).filter_map(|path| {
        let full = dir.join(&path);
        let text = std::fs::read_to_string(meta_path(&full)).ok()?;
        let meta: ImageMetaFile = serde_json::from_str(&text).ok()?;
        Some(ImageAsset { path, bytes: meta.bytes, width: meta.width, height: meta.height, content_type: meta.content_type })
    }).collect()
}

fn file_assets(root: &Path) -> Vec<FileAsset> {
    walk(&root.join("current")).into_iter().map(|path| {
        let rel = PathBuf::from(&path);
        let meta = read_file_meta(root, &rel);
        file_asset(&rel, &meta)
    }).collect()
}

fn file_asset(rel: &Path, meta: &FileMetaFile) -> FileAsset {
    FileAsset {
        path: rel.to_string_lossy().replace('\\', "/"),
        bytes: meta.bytes,
        sha256: meta.sha256.clone(),
        content_type: meta.content_type.clone(),
        downloads: meta.downloads,
        version: meta.version,
        versions: meta.versions.clone(),
    }
}

fn file_meta_path(root: &Path, rel: &Path) -> PathBuf {
    root.join("meta").join(format!("{}.json", rel.to_string_lossy().replace('\\', "/")))
}

const FILE_META_SHARDS: usize = 16;
const FILE_META_PER_SHARD: usize = 64;

fn file_meta_cache() -> &'static [std::sync::Mutex<std::collections::HashMap<PathBuf, std::sync::Arc<FileMetaFile>>>; FILE_META_SHARDS] {
    static CACHE: std::sync::OnceLock<[std::sync::Mutex<std::collections::HashMap<PathBuf, std::sync::Arc<FileMetaFile>>>; FILE_META_SHARDS]> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| std::sync::Mutex::new(std::collections::HashMap::new())))
}

fn file_meta_shard(path: &Path) -> usize {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in path.as_os_str().as_encoded_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize) % FILE_META_SHARDS
}

fn remember_file_meta(path: &Path, meta: &FileMetaFile) {
    let mut map = file_meta_cache()[file_meta_shard(path)].lock().unwrap_or_else(|error| error.into_inner());
    if map.len() >= FILE_META_PER_SHARD && !map.contains_key(path) {
        map.clear();
    }
    map.insert(path.to_path_buf(), std::sync::Arc::new(meta.clone()));
}

fn forget_file_meta(path: &Path) {
    file_meta_cache()[file_meta_shard(path)].lock().unwrap_or_else(|error| error.into_inner()).remove(path);
}

fn forget_file_meta_under(root: &Path) {
    for shard in file_meta_cache() {
        shard.lock().unwrap_or_else(|error| error.into_inner()).retain(|path, _| !path.starts_with(root));
    }
}

fn read_file_meta(root: &Path, rel: &Path) -> std::sync::Arc<FileMetaFile> {
    let path = file_meta_path(root, rel);
    if let Some(hit) = file_meta_cache()[file_meta_shard(&path)].lock().unwrap_or_else(|error| error.into_inner()).get(&path).cloned() {
        return hit;
    }
    let Ok(text) = std::fs::read_to_string(&path) else { return std::sync::Arc::new(FileMetaFile::default()) };
    let meta: FileMetaFile = serde_json::from_str(&text).unwrap_or_default();
    let shared = std::sync::Arc::new(meta);
    let mut map = file_meta_cache()[file_meta_shard(&path)].lock().unwrap_or_else(|error| error.into_inner());
    if map.len() >= FILE_META_PER_SHARD && !map.contains_key(&path) {
        map.clear();
    }
    map.insert(path, std::sync::Arc::clone(&shared));
    shared
}

fn write_file_meta(root: &Path, rel: &Path, meta: &FileMetaFile) -> Result<(), String> {
    let path = file_meta_path(root, rel);
    if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    std::fs::write(&path, serde_json::to_vec(meta).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    remember_file_meta(&path, meta);
    Ok(())
}

fn walk(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((path, prefix)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else { continue };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let next = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            if entry.path().is_dir() { stack.push((entry.path(), next)); } else { out.push(next); }
        }
    }
    out.sort();
    out
}

fn count_files(dir: &Path) -> u32 { walk(dir).len() as u32 }

const DELIVER_CAP: u64 = 64 * 1024 * 1024;

fn read_capped(reader: &mut impl Read, cap: u64) -> Result<Option<Vec<u8>>, String> {
    let mut buf = Vec::new();
    reader.take(cap.saturating_add(1)).read_to_end(&mut buf).map_err(|error| error.to_string())?;
    if buf.len() as u64 > cap {
        Ok(None)
    } else {
        Ok(Some(buf))
    }
}

/// A range is kept when `If-Range` is absent or names this representation. A weak tag or a mismatch sends the whole file.
pub(crate) fn applicable_range(range: Option<(u64, u64)>, if_range: Option<&str>, etag: &str, last_modified: Option<&str>) -> Option<(u64, u64)> {
    let range = range?;
    range_applies(if_range, etag, last_modified).then_some(range)
}

pub(crate) fn range_applies(if_range: Option<&str>, etag: &str, last_modified: Option<&str>) -> bool {
    let Some(validator) = if_range.map(str::trim).filter(|value| !value.is_empty()) else {
        return true;
    };
    if validator.len() >= 2 && validator.as_bytes()[..2].eq_ignore_ascii_case(b"W/") {
        return false;
    }
    if validator.as_bytes().first() == Some(&b'"') {
        return validator == etag;
    }
    let Some(modified) = last_modified else { return false };
    same_http_date(validator, modified)
}

fn same_http_date(left: &str, right: &str) -> bool {
    if left.trim() == right.trim() {
        return true;
    }
    let Ok(left) = httpdate::parse_http_date(left.trim()) else { return false };
    let Ok(right) = httpdate::parse_http_date(right.trim()) else { return false };
    left == right
}

#[derive(Clone, Copy)]
pub(crate) struct RangeText {
    buf: [u8; 80],
    len: u8,
}

impl RangeText {
    pub(crate) fn empty() -> Self {
        Self { buf: [0; 80], len: 0 }
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len as usize]).unwrap_or("")
    }
}

impl PartialEq<str> for RangeText {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for RangeText {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for RangeText {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShortText {
    buf: [u8; 64],
    len: u8,
}

impl ShortText {
    fn empty() -> Self {
        Self { buf: [0; 64], len: 0 }
    }

    fn copy(text: &str) -> Self {
        let bytes = text.as_bytes();
        let n = bytes.len().min(self_cap());
        let mut text = Self::empty();
        text.buf[..n].copy_from_slice(&bytes[..n]);
        text.len = n as u8;
        text
    }

    pub(crate) fn date(secs: u64) -> Self {
        use std::fmt::Write;
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        let mut text = Self::empty();
        let mut cursor = RangeSink { buf: &mut text.buf, len: 0 };
        if write!(cursor, "{}", httpdate::HttpDate::from(time)).is_ok() {
            text.len = u8::try_from(cursor.len).unwrap_or(0);
        }
        text
    }

    pub(crate) fn mtime(modified: u64, len: u64) -> Self {
        use std::fmt::Write;
        let mut text = Self::empty();
        let mut cursor = RangeSink { buf: &mut text.buf, len: 0 };
        if write!(cursor, "\"{modified}-{len}\"").is_ok() {
            text.len = u8::try_from(cursor.len).unwrap_or(0);
        }
        text
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len as usize]).unwrap_or("")
    }
}

fn self_cap() -> usize {
    63
}

struct RangeSink<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl std::fmt::Write for RangeSink<'_> {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        let bytes = text.as_bytes();
        if self.len + bytes.len() > self.buf.len() {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

impl std::ops::Deref for ShortText {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Display for ShortText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::fmt::Debug for ShortText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::fmt::Debug for RangeText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn range_line(start: Option<u64>, end: Option<u64>, len: u64) -> RangeText {
    use std::fmt::Write;
    struct Sink<'a> {
        buf: &'a mut [u8],
        len: usize,
    }
    impl Write for Sink<'_> {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            let bytes = text.as_bytes();
            if self.len + bytes.len() > self.buf.len() {
                return Err(std::fmt::Error);
            }
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            Ok(())
        }
    }
    let mut text = RangeText::empty();
    let written = {
        let mut cursor = Sink { buf: &mut text.buf, len: 0 };
        let ok = match (start, end) {
            (Some(start), Some(end)) => write!(cursor, "bytes {start}-{end}/{len}").is_ok(),
            _ => write!(cursor, "bytes */{len}").is_ok(),
        };
        ok.then_some(cursor.len)
    };
    if let Some(len) = written {
        text.len = u8::try_from(len).unwrap_or(0);
    }
    text
}

pub(crate) fn plan_range(len: u64, range: Option<(u64, u64)>) -> Result<(u16, u64, u64, RangeText), String> {
    let Some((start, end)) = range else {
        if len > DELIVER_CAP {
            return Err("file is larger than 64 MB".into());
        }
        return Ok((200, 0, len, RangeText::empty()));
    };
    if start == u64::MAX {
        if len == 0 || end == 0 {
            return Ok((416, 0, 0, range_line(None, None, len)));
        }
        let take = end.min(len);
        let start = len - take;
        let end = len - 1;
        return Ok((206, start, take, range_line(Some(start), Some(end), len)));
    }
    if len == 0 || start >= len || end < start {
        return Ok((416, 0, 0, range_line(None, None, len)));
    }
    let end = end.min(len.saturating_sub(1));
    let take = end - start + 1;
    if take > DELIVER_CAP {
        return Err("file is larger than 64 MB".into());
    }
    Ok((206, start, take, range_line(Some(start), Some(end), len)))
}

fn read_span(path: &Path, start: u64, take: u64) -> Result<Vec<u8>, String> {
    if take == 0 {
        return Ok(Vec::new());
    }
    let mut file = std::fs::File::open(path).map_err(|_| "file not found".to_string())?;
    if start > 0 {
        file.seek(SeekFrom::Start(start)).map_err(|error| error.to_string())?;
    }
    let mut buf = vec![0u8; take as usize];
    file.read_exact(&mut buf).map_err(|error| error.to_string())?;
    Ok(buf)
}

#[cfg(test)]
fn read_file_range(path: &Path, len: u64, range: Option<(u64, u64)>) -> Result<(u16, Vec<u8>, RangeText), String> {
    let (status, start, take, content_range) = plan_range(len, range)?;
    if take == 0 {
        return Ok((status, Vec::new(), content_range));
    }
    let body = read_span(path, start, take)?;
    Ok((status, body, content_range))
}

fn quoted_etag_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|part| {
        let part = part.trim();
        let part = part.strip_prefix("W/").unwrap_or(part).trim();
        if part == "*" || part == etag {
            return true;
        }
        part.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) == Some(etag)
    })
}

pub const RANGE_LIST_CAP: usize = 8;
pub const RANGE_BOUNDARY: &str = "3d6b6a416f9b4c1c";
pub const RANGE_CLOSE: &[u8] = b"--3d6b6a416f9b4c1c--\r\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeQuery {
    Absent,
    One(u64, u64),
    List([(u64, u64); RANGE_LIST_CAP], u8),
    TooWide,
}

impl From<Option<(u64, u64)>> for RangeQuery {
    fn from(range: Option<(u64, u64)>) -> Self {
        match range {
            Some((start, end)) => RangeQuery::One(start, end),
            None => RangeQuery::Absent,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedRanges {
    Full,
    One(Span),
    Many([Span; RANGE_LIST_CAP], u8),
    Invalid,
}

pub fn parse_range(header: &str) -> Option<(u64, u64)> {
    match parse_range_query(header)? {
        RangeQuery::One(start, end) => Some((start, end)),
        _ => None,
    }
}

pub fn parse_range_query(header: &str) -> Option<RangeQuery> {
    let rest = header.trim().strip_prefix("bytes=")?;
    if !rest.contains(',') {
        return parse_byte_spec(rest.trim()).map(|(start, end)| RangeQuery::One(start, end));
    }
    let mut items = [(0u64, 0u64); RANGE_LIST_CAP];
    let mut count = 0u8;
    for part in rest.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        if count as usize == RANGE_LIST_CAP {
            return Some(RangeQuery::TooWide);
        }
        items[count as usize] = parse_byte_spec(part)?;
        count += 1;
    }
    match count {
        0 => None,
        1 => Some(RangeQuery::One(items[0].0, items[0].1)),
        _ => Some(RangeQuery::List(items, count)),
    }
}

fn parse_byte_spec(rest: &str) -> Option<(u64, u64)> {
    let (start, end) = rest.split_once('-')?;
    if start.is_empty() {
        let suffix = end.parse().ok()?;
        return (suffix > 0).then_some((u64::MAX, suffix));
    }
    let start = start.parse().ok()?;
    let end = if end.is_empty() { u64::MAX } else { end.parse().ok()? };
    Some((start, end))
}

pub(crate) fn resolved_spans(query: RangeQuery, len: u64) -> ResolvedRanges {
    match query {
        RangeQuery::Absent => ResolvedRanges::Full,
        RangeQuery::TooWide => ResolvedRanges::Invalid,
        RangeQuery::One(start, end) => one_span(start, end, len).map(ResolvedRanges::One).unwrap_or(ResolvedRanges::Invalid),
        RangeQuery::List(items, count) => {
            let mut spans = [Span { start: 0, end: 0 }; RANGE_LIST_CAP];
            let mut kept = 0u8;
            let mut bytes = 0u64;
            for spec in items.iter().take(count as usize) {
                let Some(span) = one_span(spec.0, spec.1, len) else { continue };
                let take = span.end - span.start + 1;
                if bytes.saturating_add(take) > DELIVER_CAP {
                    return ResolvedRanges::Invalid;
                }
                bytes += take;
                spans[kept as usize] = span;
                kept += 1;
            }
            match kept {
                0 => ResolvedRanges::Invalid,
                1 => ResolvedRanges::One(spans[0]),
                _ => ResolvedRanges::Many(spans, kept),
            }
        }
    }
}

fn one_span(start: u64, end: u64, len: u64) -> Option<Span> {
    if start == u64::MAX {
        if len == 0 || end == 0 {
            return None;
        }
        let take = end.min(len);
        let start = len - take;
        return Some(Span { start, end: len - 1 });
    }
    if len == 0 || start >= len || (end != u64::MAX && end < start) {
        return None;
    }
    let end = end.min(len - 1);
    (end >= start).then_some(Span { start, end })
}

pub(crate) fn write_part_header(buf: &mut [u8], content_type: &str, span: Span, file_len: u64) -> Option<usize> {
    use std::fmt::Write;
    struct Sink<'a> {
        buf: &'a mut [u8],
        len: usize,
    }
    impl Write for Sink<'_> {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            let bytes = text.as_bytes();
            if self.len + bytes.len() > self.buf.len() {
                return Err(std::fmt::Error);
            }
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            Ok(())
        }
    }
    let mut cursor = Sink { buf, len: 0 };
    write!(
        cursor,
        "--{RANGE_BOUNDARY}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {}-{}/{file_len}\r\n\r\n",
        span.start, span.end
    )
    .ok()?;
    Some(cursor.len)
}

pub(crate) fn multipart_length(spans: &[Span], content_type: &str, file_len: u64) -> Option<u64> {
    let mut total = 0u64;
    let mut buf = [0u8; 256];
    for span in spans {
        let header = write_part_header(&mut buf, content_type, *span, file_len)?;
        total = total.saturating_add(header as u64);
        total = total.saturating_add(span.end - span.start + 1);
        total = total.saturating_add(2);
    }
    Some(total.saturating_add(RANGE_CLOSE.len() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> Host {
        let root = crate::test_directory("cdn");
        let _ = std::fs::remove_dir_all(&root);
        Host::open(&root, "127.0.0.1:9").unwrap()
    }

    #[test]
    fn key_rotation_invalidates_signed_links_even_before_their_expiry() {
        let host = host();
        let cdn: FileCdn = serde_json::from_str(r#"{"private":true}"#).unwrap();
        host.upsert_file_cdn("docs", cdn).unwrap();
        let check = |url: &str| {
            let (_, query) = url.split_once("?exp=").unwrap();
            let (exp, sig) = query.split_once("&sig=").unwrap();
            LinkKind::File.verify(&host.secret(), "docs", "file", exp.parse().unwrap(), sig, now_secs())
        };
        let old = host.sign_file("docs", "file", 600).unwrap();
        assert!(check(&old).is_ok());
        host.rotate_keys().unwrap();
        assert!(check(&old).is_err());
        assert!(check(&host.sign_file("docs", "file", 600).unwrap()).is_ok());
        std::fs::remove_dir_all(&host.inner.root).unwrap();
    }

    fn png() -> Vec<u8> {
        let mut image = image::RgbImage::new(4, 2);
        image.put_pixel(0, 0, image::Rgb([10, 20, 30]));
        let mut bytes = Vec::new();
        image::DynamicImage::ImageRgb8(image).write_to(&mut std::io::Cursor::new(&mut bytes), image::ImageFormat::Png).unwrap();
        bytes
    }

    #[test]
    fn an_image_cdn_holds_many_assets_and_a_preset() {
        let host = host();
        host.upsert_image_cdn("photos", ImageCdn {
            project: "shop".into(), host: String::new(), note: String::new(), sign: true,
            cache_seconds: 60, referrers: vec!["shop.test".into()], presets: default_presets(), hits: 0, misses: 0, bytes_out: 0,
        }).unwrap();
        host.put_image_asset("photos", "blog/one.png", &png()).unwrap();
        host.put_image_asset("photos", "blog/two.png", &png()).unwrap();
        assert_eq!(host.list_image_cdns()[0].assets.len(), 2);
        let open = host.deliver_image("photos", "blog/one.png", &VariantQuery { preset: "thumb".into(), ..VariantQuery::default() }, "", "https://shop.test/x", 0);
        assert!(open.is_err());
        let url = host.sign_image("photos", "blog/one.png", 60).unwrap();
        assert!(url.contains("sig="));
        let exp = url.split("exp=").nth(1).unwrap().split('&').next().unwrap().parse().unwrap();
        let sig = url.split("sig=").nth(1).unwrap();
        assert!(LinkKind::File.verify(&host.secret(), "photos", "blog/one.png", exp, sig, now_secs()).is_err());
        assert!(LinkKind::Image.verify(&host.secret(), "photos", "blog/one.png", exp, sig, exp).is_err());
        let ok = host.deliver_image("photos", "blog/one.png", &VariantQuery { preset: "thumb".into(), exp, sig: sig.into(), ..VariantQuery::default() }, "image/webp", "https://shop.test/", now_secs()).unwrap();
        assert_eq!(ok.cache_seconds, 0);
        assert_eq!(&ok.bytes[..4], b"RIFF");
        let again = host.deliver_image("photos", "blog/one.png", &VariantQuery { preset: "thumb".into(), exp, sig: sig.into(), ..VariantQuery::default() }, "", "https://shop.test/", now_secs()).unwrap();
        assert_eq!(ok.bytes, again.bytes);
        assert!(host.list_image_cdns()[0].cdn.hits >= 1);
        match host.open_image("photos", "blog/one.png", &VariantQuery { preset: "thumb".into(), exp, sig: sig.into(), ..VariantQuery::default() }, "", "https://shop.test/", now_secs()).unwrap() {
            ImageOpen::File(open) => {
                assert_eq!(open.content_type, "image/webp");
                assert_eq!(open.len, ok.bytes.len() as u64);
            }
            ImageOpen::Inline(_) => panic!("a cached thumbnail was loaded into memory"),
        }
        let plain = host.original_image("photos", "blog/one.png", &VariantQuery { exp, sig: sig.into(), ..VariantQuery::default() }, "", "https://shop.test/", now_secs()).unwrap().unwrap();
        assert_eq!(plain.content_type, "image/png");
        assert_eq!(plain.len, std::fs::metadata(&plain.path).unwrap().len());
        assert!(host.original_image("photos", "blog/one.png", &VariantQuery { preset: "thumb".into(), exp, sig: sig.into(), ..VariantQuery::default() }, "", "https://shop.test/", now_secs()).unwrap().is_none());
        assert!(image_over_cap(32 * 1024 * 1024 + 1));
        assert!(!image_over_cap(32 * 1024 * 1024));
    }

    #[test]
    fn a_file_tag_matches_without_building_a_quoted_copy() {
        assert!(quoted_etag_matches("\"abcd\"", "abcd"));
        assert!(quoted_etag_matches("W/\"abcd\", \"other\"", "abcd"));
        assert!(quoted_etag_matches("*", "abcd"));
        assert!(quoted_etag_matches("abcd", "abcd"));
        assert!(!quoted_etag_matches("\"ab\"", "abcd"));
        assert!(!quoted_etag_matches("\"abcd-extra\"", "abcd"));
    }

    #[test]
    fn an_http_date_matches_the_fixed_format() {
        let date = ShortText::date(784111777);
        assert_eq!(date.as_str(), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(date.as_str(), &httpdate::fmt_http_date(std::time::UNIX_EPOCH + std::time::Duration::from_secs(784111777)));
    }

    #[test]
    fn a_file_cdn_keeps_the_previous_version() {
        let host = host();
        host.upsert_file_cdn("docs", FileCdn { project: "shop".into(), private: true, ..empty_file() }).unwrap();
        host.put_file_asset("docs", "guide/a.txt", "text/plain", b"one").unwrap();
        let replaced = host.put_file_asset("docs", "guide/a.txt", "text/plain", b"two").unwrap();
        assert_eq!(replaced.version, 2);
        assert_eq!(replaced.versions, vec![1]);
        let url = host.sign_file("docs", "guide/a.txt", 30).unwrap();
        let exp = url.split("exp=").nth(1).unwrap().split('&').next().unwrap().parse().unwrap();
        let sig = url.split("sig=").nth(1).unwrap().to_string();
        let body = host.deliver_file("docs", "guide/a.txt", None, Some((0, 1)), "", exp, &sig, now_secs()).unwrap();
        assert_eq!(body.status, 206);
        assert_eq!(body.bytes, b"tw");
        assert_eq!(body.content_range, "bytes 0-1/3");
        let tail = crate::test_directory("file-cdn-range-file");
        std::fs::write(&tail, vec![7u8; 1024 * 1024]).unwrap();
        let (status, bytes, range) = read_file_range(&tail, 1024 * 1024, Some((1024 * 1024 - 4, u64::MAX))).unwrap();
        assert_eq!(status, 206);
        assert_eq!(bytes, vec![7u8; 4]);
        assert_eq!(range, format!("bytes {}-{}/{}", 1024 * 1024 - 4, 1024 * 1024 - 1, 1024 * 1024));
        assert!(parse_range("bytes=0-1,5-6").is_none());
        assert_eq!(
            parse_range_query("bytes=0-1,6-7"),
            Some(RangeQuery::List([(0, 1), (6, 7), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0)], 2))
        );
        assert!(matches!(parse_range_query("bytes=0-0,1-1,2-2,3-3,4-4,5-5,6-6,7-7,8-8"), Some(RangeQuery::TooWide)));
        assert_eq!(resolved_spans(parse_range_query("bytes=0-1,6-7").unwrap(), 11), ResolvedRanges::Many([
            Span { start: 0, end: 1 },
            Span { start: 6, end: 7 },
            Span { start: 0, end: 0 },
            Span { start: 0, end: 0 },
            Span { start: 0, end: 0 },
            Span { start: 0, end: 0 },
            Span { start: 0, end: 0 },
            Span { start: 0, end: 0 },
        ], 2));
        let spans = [Span { start: 0, end: 1 }, Span { start: 6, end: 7 }];
        let total = multipart_length(&spans, "text/plain", 11).unwrap();
        let mut body = Vec::new();
        let mut header = [0u8; 256];
        for span in spans {
            let len = write_part_header(&mut header, "text/plain", span, 11).unwrap();
            body.extend_from_slice(&header[..len]);
            body.extend_from_slice(&b"hello world"[span.start as usize..=span.end as usize]);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(RANGE_CLOSE);
        assert_eq!(body.len() as u64, total);
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("Content-Range: bytes 0-1/11"));
        assert!(text.contains("Content-Range: bytes 6-7/11"));
        assert!(text.contains("he"));
        assert!(text.contains("wo"));
        assert_eq!(parse_range("bytes=0-4"), Some((0, 4)));
        let (suffix_status, suffix_bytes, suffix_range) = read_file_range(&tail, 1024 * 1024, parse_range("bytes=-4")).unwrap();
        assert_eq!(suffix_status, 206);
        assert_eq!(suffix_bytes, vec![7u8; 4]);
        assert_eq!(suffix_range, format!("bytes {}-{}/{}", 1024 * 1024 - 4, 1024 * 1024 - 1, 1024 * 1024));
        let (missing, empty, note) = read_file_range(&tail, 1024 * 1024, Some((1024 * 1024, 1024 * 1024))).unwrap();
        assert_eq!(missing, 416);
        assert!(empty.is_empty());
        assert_eq!(note, "bytes */1048576");
        let err = read_file_range(&tail, 64 * 1024 * 1024 + 1, None).unwrap_err();
        assert!(err.contains("64 MB"), "{err}");
        let wide = read_file_range(&tail, 64 * 1024 * 1024 + 8, Some((0, 64 * 1024 * 1024))).unwrap_err();
        assert!(wide.contains("64 MB"), "{wide}");
        let _ = std::fs::remove_file(&tail);
        let old = host.deliver_file("docs", "guide/a.txt", Some(1), None, "", exp, &sig, now_secs()).unwrap();
        assert_eq!(old.bytes, b"one");
    }

    #[test]
    fn a_download_keeps_its_count_in_memory() {
        let root = std::env::temp_dir().join(format!("pinghub-cdn-nosave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let host = Host::open(&root, "127.0.0.1:9").unwrap();
        host.upsert_file_cdn("docs", FileCdn { project: "shop".into(), ..empty_file() }).unwrap();
        host.put_file_asset("docs", "a.txt", "text/plain", b"hello").unwrap();
        let saved = std::fs::read(root.join("host.yaml")).unwrap();
        let body = host.deliver_file("docs", "a.txt", None, None, "", 0, "", now_secs()).unwrap();
        assert_eq!(body.bytes, b"hello");
        assert_eq!(std::fs::read(root.join("host.yaml")).unwrap(), saved);
        let listed = host.list_file_cdns();
        assert!(listed[0].cdn.hits >= 1);
        assert!(listed[0].cdn.bytes_out >= 5);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_zip_entry_over_the_cap_is_not_stored() {
        let mut small = std::io::Cursor::new(vec![9u8; 4]);
        assert_eq!(read_capped(&mut small, 10).unwrap().unwrap(), vec![9, 9, 9, 9]);
        let mut big = std::io::Cursor::new(vec![9u8; 40]);
        assert!(read_capped(&mut big, 10).unwrap().is_none());
    }

    #[test]
    fn a_matching_cdn_tag_does_not_send_or_count_the_body() {
        let host = host();
        host.upsert_file_cdn("docs", FileCdn { project: "shop".into(), ..empty_file() }).unwrap();
        host.put_file_asset("docs", "a.txt", "text/plain", b"hello").unwrap();
        let open = host.locate_file("docs", "a.txt", None, None, "", 0, "", now_secs(), None, false, None).unwrap();
        assert_eq!(open.status, 200);
        assert_eq!(open.take, 5);
        let bytes = host.list_file_cdns()[0].cdn.bytes_out;
        let again = host.locate_file("docs", "a.txt", None, None, "", 0, "", now_secs(), Some(&format!("\"{}\"", open.etag)), false, None).unwrap();
        assert_eq!(again.status, 304);
        assert_eq!(again.take, 0);
        assert_eq!(host.list_file_cdns()[0].cdn.bytes_out, bytes);
        let head = host.locate_file("docs", "a.txt", None, None, "", 0, "", now_secs(), None, true, None).unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(head.take, 5);
        assert_eq!(host.list_file_cdns()[0].cdn.bytes_out, bytes);
    }

    #[test]
    fn a_file_cdn_reuses_published_metadata() {
        let root = std::env::temp_dir().join(format!("pinghub-cdn-meta-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let host = Host::open(&root, "127.0.0.1:9").unwrap();
        host.upsert_file_cdn("docs", FileCdn { project: "shop".into(), ..empty_file() }).unwrap();
        host.put_file_asset("docs", "a.txt", "text/plain", b"hello").unwrap();
        let open = host.locate_file("docs", "a.txt", None, None, "", 0, "", now_secs(), None, false, None).unwrap();
        assert_eq!(open.take, 5);
        let etag = open.etag.clone();
        let current = root.join("cdn-file").join("docs").join("current").join("a.txt");
        std::fs::write(&current, b"hello!!").unwrap();
        let meta = root.join("cdn-file").join("docs").join("meta").join("a.txt.json");
        std::fs::write(&meta, r#"{"bytes":9,"sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","contentType":"text/plain","version":1}"#).unwrap();
        let cached = host.locate_file("docs", "a.txt", None, None, "", 0, "", now_secs(), None, false, None).unwrap();
        assert_eq!(cached.etag, etag);
        assert_eq!(cached.take, 5);
        host.put_file_asset("docs", "a.txt", "text/plain", b"hello!!").unwrap();
        let replaced = host.locate_file("docs", "a.txt", None, None, "", 0, "", now_secs(), None, false, None).unwrap();
        assert_ne!(replaced.etag, etag);
        assert_eq!(replaced.take, 7);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_original_image_answers_a_range_without_counting_a_match() {
        let root = std::env::temp_dir().join(format!("pinghub-cdn-image-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let host = Host::open(&root, "127.0.0.1:9").unwrap();
        host.upsert_image_cdn("photos", ImageCdn {
            project: "shop".into(), host: String::new(), note: String::new(), sign: false,
            cache_seconds: 60, referrers: vec![], presets: default_presets(), hits: 0, misses: 0, bytes_out: 0,
        }).unwrap();
        let bytes = png();
        host.put_image_asset("photos", "a.png", &bytes).unwrap();
        let open = || match host.open_image("photos", "a.png", &VariantQuery::default(), "", "", 0).unwrap() {
            ImageOpen::File(file) => file,
            ImageOpen::Inline(_) => panic!("original was decoded"),
        };
        let slice = host.send_original(open(), None, None, Some((0, 3)), false, None).unwrap();
        assert_eq!(slice.status, 206);
        assert_eq!(slice.take, 4);
        assert_eq!(slice.content_range, format!("bytes 0-3/{}", bytes.len()));
        assert!(slice.etag.ends_with(&format!("-{}\"", bytes.len())), "{}", slice.etag);
        assert_eq!(host.list_image_cdns()[0].cdn.bytes_out, 4);
        let matched = host.send_original(open(), Some(&slice.etag), None, None, false, None).unwrap();
        assert_eq!(matched.status, 304);
        assert_eq!(matched.take, 0);
        assert_eq!(host.list_image_cdns()[0].cdn.bytes_out, 4);
        let head = host.send_original(open(), None, None, None, true, None).unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(head.take, bytes.len() as u64);
        assert_eq!(host.list_image_cdns()[0].cdn.bytes_out, 4);
        let fresh = host.send_original(open(), None, Some(&head.last_modified), None, false, None).unwrap();
        assert_eq!(fresh.status, 304);
        assert_eq!(host.list_image_cdns()[0].cdn.bytes_out, 4);
        let missing = host.send_original(open(), None, None, Some((bytes.len() as u64 + 8, bytes.len() as u64 + 9)), false, None).unwrap();
        assert_eq!(missing.status, 416);
        assert_eq!(missing.content_range, format!("bytes */{}", bytes.len()));
        assert_eq!(host.list_image_cdns()[0].cdn.bytes_out, 4);
        let full = host.send_original(open(), None, Some("Thu, 01 Jan 1970 00:00:00 GMT"), None, false, None).unwrap();
        assert_eq!(full.status, 200);
        assert_eq!(full.take, bytes.len() as u64);
        assert_eq!(host.list_image_cdns()[0].cdn.bytes_out, 4 + bytes.len() as u64);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_image_keeps_its_size_until_the_asset_is_published_again() {
        let root = std::env::temp_dir().join(format!("pinghub-cdn-image-stat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let host = Host::open(&root, "127.0.0.1:9").unwrap();
        host.upsert_image_cdn("photos", ImageCdn {
            project: "shop".into(), host: String::new(), note: String::new(), sign: false,
            cache_seconds: 60, referrers: vec![], presets: default_presets(), hits: 0, misses: 0, bytes_out: 0,
        }).unwrap();
        let bytes = png();
        host.put_image_asset("photos", "a.png", &bytes).unwrap();
        let open = || match host.open_image("photos", "a.png", &VariantQuery::default(), "", "", 0).unwrap() {
            ImageOpen::File(file) => file,
            ImageOpen::Inline(_) => panic!("original was decoded"),
        };
        let first = open();
        let published = first.len;
        std::fs::write(&first.path, vec![9u8; published as usize + 32]).unwrap();
        assert_eq!(open().len, published);
        let mut wide = image::RgbImage::new(8, 2);
        wide.put_pixel(0, 0, image::Rgb([1, 2, 3]));
        let mut larger = Vec::new();
        image::DynamicImage::ImageRgb8(wide).write_to(&mut std::io::Cursor::new(&mut larger), image::ImageFormat::Png).unwrap();
        host.put_image_asset("photos", "a.png", &larger).unwrap();
        let replaced = open();
        assert_ne!(replaced.len, published);
        assert_eq!(replaced.len, larger.len() as u64);
        let thumb = VariantQuery { preset: "thumb".into(), ..VariantQuery::default() };
        match host.open_image("photos", "a.png", &thumb, "", "", 0).unwrap() {
            ImageOpen::Inline(_) => {}
            ImageOpen::File(_) => panic!("the first thumbnail was already a file"),
        }
        let cached = match host.open_image("photos", "a.png", &thumb, "", "", 0).unwrap() {
            ImageOpen::File(file) => file,
            ImageOpen::Inline(_) => panic!("the thumbnail was rendered again"),
        };
        std::fs::write(&cached.path, vec![3u8; cached.len as usize + 24]).unwrap();
        match host.open_image("photos", "a.png", &thumb, "", "", 0).unwrap() {
            ImageOpen::File(file) => assert_eq!(file.len, cached.len),
            ImageOpen::Inline(_) => panic!("the cached thumbnail was rendered again"),
        }
        host.put_image_asset("photos", "a.png", &bytes).unwrap();
        match host.open_image("photos", "a.png", &thumb, "", "", 0).unwrap() {
            ImageOpen::Inline(_) => {}
            ImageOpen::File(_) => panic!("a replaced image kept the old thumbnail"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    fn empty_file() -> FileCdn {
        FileCdn { project: String::new(), host: String::new(), note: String::new(), private: false, listing: false, cache_seconds: 60, referrers: vec![], hits: 0, bytes_out: 0 }
    }
}
