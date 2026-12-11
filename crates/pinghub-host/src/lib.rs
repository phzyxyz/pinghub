//! Sites, files, images, object storage, quotas, and stacks.
//! Public reads are served on the host port. Writes go through the admin API.

mod cdn;
mod quota;
mod s3;
mod serve;
mod stacks;

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

pub use cdn::{Delivery, FileCdn, FileCdnView, ImageCdn, ImageCdnView, ImagePreset};
pub use quota::{system, Book, Mode, Quota, QuotaView, SystemSample};
pub use serve::serve;
pub use stacks::{Runtime as StackRuntime, ApplyReport, NativeWorkload, RouteBind, RuntimeInfo, Stack, Workload};

const DISK_CAP: u64 = 200 * 1024 * 1024;
const FILE_CAP: u64 = 32 * 1024 * 1024;
static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct Host {
    inner: Arc<Inner>,
}

struct Inner {
    root: PathBuf,
    pub addr: String,
    book: Arc<Book>,
    state: Mutex<Catalog>,
    traffic: Traffic,
}

pub(crate) struct FileCount {
    pub hits: u64,
    pub bytes: u64,
}

pub(crate) struct ImageCount {
    pub hits: u64,
    pub misses: u64,
    pub bytes: u64,
}

pub(crate) struct Traffic {
    pub files: [Mutex<HashMap<String, FileCount>>; 16],
    pub images: [Mutex<HashMap<String, ImageCount>>; 16],
}

impl Traffic {
    fn new() -> Self {
        Self {
            files: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            images: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Catalog {
    #[serde(default)]
    sites: BTreeMap<String, Site>,
    #[serde(default)]
    shares: BTreeMap<String, Share>,
    #[serde(default)]
    buckets: BTreeMap<String, Bucket>,
    #[serde(default)]
    images: BTreeMap<String, ImageMeta>,
    #[serde(default)]
    stacks: BTreeMap<String, stacks::StackRecord>,
    #[serde(default)]
    access_key: String,
    #[serde(default)]
    secret_key: String,
    #[serde(default)]
    quotas: BTreeMap<String, Quota>,
    #[serde(default)]
    pub(crate) image_cdns: BTreeMap<String, cdn::ImageCdn>,
    #[serde(default)]
    pub(crate) file_cdns: BTreeMap<String, cdn::FileCdn>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Site {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub spa: bool,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Share {
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ObjectOpen {
    pub path: PathBuf,
    pub len: u64,
    pub content_type: String,
    pub project: String,
    #[serde(default)]
    pub modified_secs: u64,
}

pub(crate) struct ObjectSend {
    pub path: PathBuf,
    pub content_type: String,
    pub status: u16,
    pub start: u64,
    pub take: u64,
    pub etag: crate::cdn::ShortText,
    pub last_modified: crate::cdn::ShortText,
    pub content_range: crate::cdn::RangeText,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Bucket {
    #[serde(default)]
    pub public: bool,
    #[serde(default)]
    pub project: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ImageMeta {
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub bytes: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteView {
    pub name: String,
    #[serde(flatten)]
    pub site: Site,
    pub files: u32,
    pub bytes: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareView {
    pub name: String,
    #[serde(flatten)]
    pub share: Share,
    pub files: Vec<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectInfo {
    pub key: String,
    pub bytes: u64,
    pub content_type: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketView {
    pub name: String,
    pub public: bool,
    pub project: String,
    pub objects: Vec<ObjectInfo>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageView {
    pub name: String,
    pub project: String,
    pub content_type: String,
    pub bytes: u64,
    pub cache_files: u32,
}

#[derive(Clone)]
pub struct Body {
    pub bytes: Vec<u8>,
    pub content_type: String,
}

impl Host {
    pub fn open(root: impl Into<PathBuf>, addr: impl Into<String>) -> Result<Self, String> {
        let root = root.into();
        std::fs::create_dir_all(&root).map_err(|error| error.to_string())?;
        let mut catalog = load_catalog(&root)?;
        if catalog.access_key.is_empty() {
            catalog.access_key = "pinghub".into();
            catalog.secret_key = token();
            save_catalog(&root, &catalog)?;
        }
        let saved: std::collections::HashMap<String, Quota> = catalog.quotas.clone().into_iter().collect();
        let book = Arc::new(Book::new(saved));
        Ok(Self {
            inner: Arc::new(Inner {
                root,
                addr: addr.into(),
                book,
                state: Mutex::new(catalog),
                traffic: Traffic::new(),
            }),
        })
    }

    pub fn addr(&self) -> String {
        self.inner.addr.clone()
    }

    pub fn book(&self) -> Arc<Book> {
        self.inner.book.clone()
    }

    pub fn keys(&self) -> (String, String) {
        let state = self.lock();
        (state.access_key.clone(), state.secret_key.clone())
    }

    pub fn rotate_keys(&self) -> Result<(String, String), String> {
        let mut state = self.lock();
        state.secret_key = token();
        let pair = (state.access_key.clone(), state.secret_key.clone());
        self.save(&state)?;
        Ok(pair)
    }

    pub fn list_quotas(&self) -> Vec<QuotaView> {
        self.inner.book.list()
    }

    pub fn set_quota(&self, project: &str, quota: Quota) -> Result<(), String> {
        validate_name(project)?;
        self.inner.book.set(project, quota.clone());
        let mut state = self.lock();
        state.quotas.insert(project.to_string(), quota);
        self.save(&state)
    }

    pub fn list_sites(&self) -> Vec<SiteView> {
        let state = self.lock();
        state
            .sites
            .iter()
            .map(|(name, site)| {
                let (files, bytes) = tally(&self.inner.root.join("sites").join(name));
                SiteView { name: name.clone(), site: site.clone(), files, bytes }
            })
            .collect()
    }

    pub fn upsert_site(&self, name: &str, site: Site) -> Result<(), String> {
        validate_name(name)?;
        let mut state = self.lock();
        std::fs::create_dir_all(self.inner.root.join("sites").join(name)).map_err(|error| error.to_string())?;
        state.sites.insert(name.to_string(), site);
        self.save(&state)
    }

    pub fn delete_site(&self, name: &str) -> Result<(), String> {
        let mut state = self.lock();
        let project = project_of(state.sites.get(name).map(|site| site.project.as_str()).unwrap_or(""), name);
        state.sites.remove(name);
        let dir = self.inner.root.join("sites").join(name);
        let bytes = dir_size(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        self.inner.book.release_disk(&project, bytes);
        self.save(&state)
    }

    pub fn write_site_file(&self, name: &str, path: &str, bytes: &[u8]) -> Result<(), String> {
        self.write_tree("sites", name, path, bytes, |state| state.sites.get(name).map(|site| site.project.clone()))
    }

    pub fn import_site_zip(&self, name: &str, bytes: &[u8]) -> Result<usize, String> {
        self.import_zip("sites", name, bytes, |state| state.sites.get(name).map(|item| item.project.clone()))
    }

    pub fn list_shares(&self) -> Vec<ShareView> {
        let state = self.lock();
        state
            .shares
            .iter()
            .map(|(name, share)| ShareView {
                name: name.clone(),
                share: share.clone(),
                files: list_rel(&self.inner.root.join("shares").join(name)),
            })
            .collect()
    }

    pub fn upsert_share(&self, name: &str, share: Share) -> Result<(), String> {
        validate_name(name)?;
        let mut state = self.lock();
        std::fs::create_dir_all(self.inner.root.join("shares").join(name)).map_err(|error| error.to_string())?;
        state.shares.insert(name.to_string(), share);
        self.save(&state)
    }

    pub fn delete_share(&self, name: &str) -> Result<(), String> {
        let mut state = self.lock();
        let project = project_of(state.shares.get(name).map(|share| share.project.as_str()).unwrap_or(""), name);
        state.shares.remove(name);
        let dir = self.inner.root.join("shares").join(name);
        let bytes = dir_size(&dir);
        let _ = std::fs::remove_dir_all(dir);
        self.inner.book.release_disk(&project, bytes);
        self.save(&state)
    }

    pub fn write_share_file(&self, name: &str, path: &str, bytes: &[u8]) -> Result<(), String> {
        self.write_tree("shares", name, path, bytes, |state| state.shares.get(name).map(|share| share.project.clone()))
    }

    pub fn list_buckets(&self) -> Vec<BucketView> {
        let state = self.lock();
        state
            .buckets
            .iter()
            .map(|(name, bucket)| BucketView {
                name: name.clone(),
                public: bucket.public,
                project: bucket.project.clone(),
                objects: list_objects(&self.inner.root.join("objects").join(name)),
            })
            .collect()
    }

    pub fn upsert_bucket(&self, name: &str, bucket: Bucket) -> Result<(), String> {
        validate_name(name)?;
        let mut state = self.lock();
        std::fs::create_dir_all(self.inner.root.join("objects").join(name)).map_err(|error| error.to_string())?;
        state.buckets.insert(name.to_string(), bucket);
        self.save(&state)
    }

    pub fn delete_bucket(&self, name: &str) -> Result<(), String> {
        let mut state = self.lock();
        let project = project_of(state.buckets.get(name).map(|bucket| bucket.project.as_str()).unwrap_or(""), name);
        state.buckets.remove(name);
        let dir = self.inner.root.join("objects").join(name);
        let bytes = dir_size(&dir);
        let _ = std::fs::remove_dir_all(dir);
        self.inner.book.release_disk(&project, bytes);
        self.save(&state)
    }

    /// Destination for a new object, plus a temporary file outside the bucket listing.
    pub(crate) fn stage_object(&self, bucket: &str, key: &str) -> Result<(PathBuf, PathBuf), String> {
        let rel = safe_rel(key)?;
        if !self.lock().buckets.contains_key(bucket) {
            return Err("bucket not found".into());
        }
        let dest = self.inner.root.join("objects").join(bucket).join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let uploads = self.inner.root.join("uploads");
        std::fs::create_dir_all(&uploads).map_err(|error| error.to_string())?;
        let temp = uploads.join(format!("{}.part", UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed)));
        Ok((dest, temp))
    }

    /// Move a streamed upload into the bucket once its size is known.
    pub(crate) fn commit_object_file(&self, bucket: &str, key: &str, content_type: &str, temp: &Path, len: u64) -> Result<(), String> {
        if len > FILE_CAP {
            let _ = std::fs::remove_file(temp);
            return Err("object is larger than 32 MB".into());
        }
        let project = {
            let state = self.lock();
            if !state.buckets.contains_key(bucket) {
                let _ = std::fs::remove_file(temp);
                return Err("bucket not found".into());
            }
            project_of(state.buckets.get(bucket).map(|item| item.project.as_str()).unwrap_or(""), bucket)
        };
        if let Err(error) = self.inner.book.admit_disk(&project, len) {
            let _ = std::fs::remove_file(temp);
            return Err(error);
        }
        let rel = match safe_rel(key) {
            Ok(rel) => rel,
            Err(error) => {
                self.inner.book.release_disk(&project, len);
                let _ = std::fs::remove_file(temp);
                return Err(error);
            }
        };
        let path = self.inner.root.join("objects").join(bucket).join(rel);
        if let Some(parent) = path.parent() {
            if let Err(error) = std::fs::create_dir_all(parent) {
                self.inner.book.release_disk(&project, len);
                let _ = std::fs::remove_file(temp);
                return Err(error.to_string());
            }
        }
        if let Err(error) = install_temp(temp, &path) {
            self.inner.book.release_disk(&project, len);
            let _ = std::fs::remove_file(temp);
            return Err(error);
        }
        let mut meta = path;
        meta.set_extension("pinghub-meta");
        std::fs::write(meta, content_type).map_err(|error| error.to_string())
    }

    pub fn put_object(&self, bucket: &str, key: &str, content_type: &str, bytes: &[u8]) -> Result<(), String> {
        let project = {
            let state = self.lock();
            if !state.buckets.contains_key(bucket) {
                return Err("bucket not found".into());
            }
            project_of(state.buckets.get(bucket).map(|item| item.project.as_str()).unwrap_or(""), bucket)
        };
        let rel = safe_rel(key)?;
        if bytes.len() as u64 > FILE_CAP {
            return Err("object is larger than 32 MB".into());
        }
        self.inner.book.admit_disk(&project, bytes.len() as u64)?;
        let path = self.inner.root.join("objects").join(bucket).join(&rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        std::fs::write(&path, bytes).map_err(|error| error.to_string())?;
        let mut meta = path.clone();
        meta.set_extension("pinghub-meta");
        std::fs::write(meta, content_type).map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn delete_object(&self, bucket: &str, key: &str) -> Result<(), String> {
        let rel = safe_rel(key)?;
        let path = self.inner.root.join("objects").join(bucket).join(&rel);
        let bytes = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        let project = {
            let state = self.lock();
            project_of(state.buckets.get(bucket).map(|item| item.project.as_str()).unwrap_or(""), bucket)
        };
        let _ = std::fs::remove_file(&path);
        let mut meta = path;
        meta.set_extension("pinghub-meta");
        let _ = std::fs::remove_file(meta);
        self.inner.book.release_disk(&project, bytes);
        Ok(())
    }

    pub fn read_object(&self, bucket: &str, key: &str, public_only: bool) -> Result<Body, String> {
        let open = self.locate_object(bucket, key, public_only)?;
        let bytes = std::fs::read(&open.path).map_err(|_| "object not found".to_string())?;
        self.inner.book.admit_bandwidth(&open.project, bytes.len() as u64)?;
        Ok(Body { bytes, content_type: open.content_type })
    }

    pub(crate) fn locate_object(&self, bucket: &str, key: &str, public_only: bool) -> Result<ObjectOpen, String> {
        let state = self.lock();
        let Some(found) = state.buckets.get(bucket) else { return Err("bucket not found".into()) };
        if public_only && !found.public {
            return Err("object is private".into());
        }
        let project = project_of(&found.project, bucket);
        drop(state);
        let rel = safe_rel(key)?;
        let path = self.inner.root.join("objects").join(bucket).join(rel);
        let meta = std::fs::metadata(&path).map_err(|_| "object not found".to_string())?;
        let len = meta.len();
        if len > FILE_CAP {
            return Err("object is larger than 32 MB".into());
        }
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|time| time.as_secs())
            .unwrap_or(0);
        let mut meta_path = path.clone();
        meta_path.set_extension("pinghub-meta");
        let content_type = std::fs::read_to_string(meta_path).unwrap_or_else(|_| "application/octet-stream".into());
        Ok(ObjectOpen { path, len, content_type, project, modified_secs })
    }

    /// A client can reuse or slice an object. Only the bytes that will be sent are charged.
    pub(crate) fn send_object(
        &self,
        open: ObjectOpen,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
        range: Option<(u64, u64)>,
        head: bool,
        if_range: Option<&str>,
    ) -> Result<ObjectSend, String> {
        let etag = crate::cdn::ShortText::mtime(open.modified_secs, open.len);
        let last_modified = crate::cdn::ShortText::date(open.modified_secs);
        if if_none_match.is_some_and(|header| object_tag_matches(header, etag.as_str()))
            || (if_none_match.is_none() && if_modified_since.is_some_and(|header| object_fresh_since(header, open.modified_secs)))
        {
            return Ok(ObjectSend {
                path: open.path,
                content_type: open.content_type,
                status: 304,
                start: 0,
                take: 0,
                etag,
                last_modified,
                content_range: crate::cdn::RangeText::empty(),
            });
        }
        let range = crate::cdn::applicable_range(range, if_range, etag.as_str(), Some(last_modified.as_str()));
        let (status, start, take, content_range) = crate::cdn::plan_range(open.len, range)?;
        if !head && status != 416 {
            self.inner.book.admit_bandwidth(&open.project, take)?;
        }
        Ok(ObjectSend {
            path: open.path,
            content_type: open.content_type,
            status,
            start,
            take,
            etag,
            last_modified,
            content_range,
        })
    }

    pub fn bucket_exists(&self, name: &str) -> bool {
        self.lock().buckets.contains_key(name)
    }

    pub fn object_keys(&self, bucket: &str) -> Vec<ObjectInfo> {
        list_objects(&self.inner.root.join("objects").join(bucket))
    }

    pub fn authorized(&self, header: Option<&str>) -> bool {
        let secret = self.lock().secret_key.clone();
        s3::bearer_ok(header, &secret)
    }

    pub fn secret(&self) -> String {
        self.lock().secret_key.clone()
    }

    pub fn list_images(&self) -> Vec<ImageView> {
        let state = self.lock();
        state
            .images
            .iter()
            .map(|(name, meta)| ImageView {
                name: name.clone(),
                project: meta.project.clone(),
                content_type: meta.content_type.clone(),
                bytes: meta.bytes,
                cache_files: list_rel(&self.inner.root.join("image-cache").join(name)).len() as u32,
            })
            .collect()
    }

    pub fn put_image(&self, name: &str, project: &str, content_type: &str, bytes: &[u8]) -> Result<(), String> {
        validate_name(name)?;
        if bytes.len() as u64 > FILE_CAP {
            return Err("image is larger than 32 MB".into());
        }
        image::load_from_memory(bytes).map_err(|error| format!("not an image: {error}"))?;
        let project = project_of(project, name);
        self.inner.book.admit_disk(&project, bytes.len() as u64)?;
        let path = self.inner.root.join("images").join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        std::fs::write(&path, bytes).map_err(|error| error.to_string())?;
        let _ = std::fs::remove_dir_all(self.inner.root.join("image-cache").join(name));
        let mut state = self.lock();
        state.images.insert(
            name.to_string(),
            ImageMeta { project, content_type: content_type.to_string(), bytes: bytes.len() as u64 },
        );
        self.save(&state)
    }

    pub fn delete_image(&self, name: &str) -> Result<(), String> {
        let mut state = self.lock();
        let Some(meta) = state.images.remove(name) else { return Err("image not found".into()) };
        let _ = std::fs::remove_file(self.inner.root.join("images").join(name));
        let cache = self.inner.root.join("image-cache").join(name);
        let extra = dir_size(&cache);
        let _ = std::fs::remove_dir_all(cache);
        self.inner.book.release_disk(&meta.project, meta.bytes.saturating_add(extra));
        self.save(&state)
    }

    pub fn render_image(&self, name: &str, width: u32, height: u32, format: &str, quality: u8) -> Result<Body, String> {
        let (project, source) = {
            let state = self.lock();
            let Some(meta) = state.images.get(name) else { return Err("image not found".into()) };
            (project_of(&meta.project, name), self.inner.root.join("images").join(name))
        };
        let width = width.min(4096);
        let height = height.min(4096);
        let quality = quality.clamp(1, 100);
        let format = if format.is_empty() { "jpeg" } else { format };
        if width == 0 && height == 0 && format == "original" {
            let bytes = std::fs::read(&source).map_err(|error| error.to_string())?;
            self.inner.book.admit_bandwidth(&project, bytes.len() as u64)?;
            return Ok(Body { content_type: mime_of(format), bytes });
        }
        let cache_name = format!("{width}x{height}-{format}-q{quality}");
        let cache = self.inner.root.join("image-cache").join(name).join(&cache_name);
        if let Ok(bytes) = std::fs::read(&cache) {
            self.inner.book.admit_bandwidth(&project, bytes.len() as u64)?;
            return Ok(Body { bytes, content_type: mime_of(format) });
        }
        let original = std::fs::read(&source).map_err(|error| error.to_string())?;
        let format_name = format.to_string();
        let encoded_format = format_name.clone();
        let encoded = std::thread::spawn(move || encode_image(&original, width, height, &encoded_format, quality))
            .join()
            .map_err(|_| "image encoder stopped".to_string())??;
        self.inner.book.admit_disk(&project, encoded.len() as u64)?;
        if let Some(parent) = cache.parent() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        std::fs::write(cache, &encoded).map_err(|error| error.to_string())?;
        self.inner.book.admit_bandwidth(&project, encoded.len() as u64)?;
        Ok(Body { bytes: encoded, content_type: mime_of(&format_name) })
    }

    pub fn resolve_site(&self, host: &str, path: &str) -> Result<PathBuf, String> {
        let host = host.split(':').next().unwrap_or(host);
        let direct = path.trim_start_matches('/');
        let (mut file, base, project, spa, index) = {
            let state = self.lock();
            let owned_name = if direct.starts_with("s/") {
                None
            } else {
                state.sites.iter().find(|(_, site)| !site.host.is_empty() && site.host.eq_ignore_ascii_case(host)).map(|(name, _)| name.clone())
            };
            let (site_name, rest) = if let Some(rest) = direct.strip_prefix("s/") {
                let (name, tail) = rest.split_once('/').unwrap_or((rest, ""));
                (name, tail)
            } else if let Some(name) = owned_name.as_deref() {
                (name, direct)
            } else {
                return Err("site not found".into());
            };
            let Some(site) = state.sites.get(site_name) else {
                return Err("site not found".into());
            };
            let spa = site.spa;
            let project = project_of(site.project.as_str(), site_name);
            let rel = safe_rel(rest).unwrap_or_default();
            let base = self.inner.root.join("sites").join(site_name);
            let file = base.join(&rel);
            (file, base, project, spa, rest.is_empty())
        };
        if index || file.is_dir() {
            file = file.join("index.html");
        }
        if !file.exists() && spa {
            file = base.join("index.html");
        }
        if !file.starts_with(&base) {
            return Err("path escapes the site".into());
        }
        if let Ok(meta) = std::fs::metadata(&file) {
            let _ = self.inner.book.admit_bandwidth(&project, meta.len());
        }
        Ok(file)
    }

    pub fn resolve_share(&self, name: &str, path: &str) -> Result<PathBuf, String> {
        if !self.lock().shares.contains_key(name) {
            return Err("share not found".into());
        }
        let rel = safe_rel(path).unwrap_or_default();
        let file = self.inner.root.join("shares").join(name).join(rel);
        Ok(file)
    }

    pub fn share_index(&self, name: &str) -> Result<Vec<String>, String> {
        if !self.lock().shares.contains_key(name) {
            return Err("share not found".into());
        }
        Ok(list_rel(&self.inner.root.join("shares").join(name)))
    }

    pub fn charge(&self, project: &str, bytes: u64) -> Result<(), String> {
        self.inner.book.admit_bandwidth(project, bytes)
    }

    fn write_tree(
        &self,
        kind: &str,
        name: &str,
        path: &str,
        bytes: &[u8],
        project_of_kind: impl FnOnce(&Catalog) -> Option<String>,
    ) -> Result<(), String> {
        if bytes.len() as u64 > FILE_CAP {
            return Err("file is larger than 32 MB".into());
        }
        let project = {
            let state = self.lock();
            let Some(owned) = project_of_kind(&state) else { return Err(format!("{kind} not found")) };
            project_of(&owned, name)
        };
        let rel = safe_rel(path)?;
        if rel.as_os_str().is_empty() {
            return Err("a file path is required".into());
        }
        self.inner.book.admit_disk(&project, bytes.len() as u64)?;
        let full = self.inner.root.join(kind).join(name).join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        std::fs::write(full, bytes).map_err(|error| error.to_string())
    }

    fn import_zip(
        &self,
        kind: &str,
        name: &str,
        bytes: &[u8],
        project_of_kind: impl FnOnce(&Catalog) -> Option<String>,
    ) -> Result<usize, String> {
        let project = {
            let state = self.lock();
            let Some(owned) = project_of_kind(&state) else { return Err(format!("{kind} not found")) };
            project_of(&owned, name)
        };
        if bytes.len() as u64 > DISK_CAP {
            return Err("archive is larger than 200 MB".into());
        }
        let cursor = std::io::Cursor::new(bytes);
        let mut archive = zip::ZipArchive::new(cursor).map_err(|error| error.to_string())?;
        let mut count = 0usize;
        let mut total = 0u64;
        for index in 0..archive.len() {
            let file = archive.by_index(index).map_err(|error| error.to_string())?;
            if file.is_dir() {
                continue;
            }
            if file.size() > FILE_CAP {
                continue;
            }
            let rel = safe_rel(&file.name().map_err(|e| e.to_string())?)?;
            let mut buf = Vec::new();
            file.take(FILE_CAP.saturating_add(1)).read_to_end(&mut buf).map_err(|error| error.to_string())?;
            if buf.len() as u64 > FILE_CAP {
                continue;
            }
            total = total.saturating_add(buf.len() as u64);
            if total > DISK_CAP {
                return Err("archive expands past 200 MB".into());
            }
            count += 1;
            if count > 4000 {
                return Err("archive has more than 4000 files".into());
            }
            self.inner.book.admit_disk(&project, buf.len() as u64)?;
            let full = self.inner.root.join(kind).join(name).join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
            std::fs::write(full, buf).map_err(|error| error.to_string())?;
        }
        Ok(count)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Catalog> {
        self.inner.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn save(&self, catalog: &Catalog) -> Result<(), String> {
        save_catalog(&self.inner.root, catalog)
    }
}

fn encode_image(bytes: &[u8], width: u32, height: u32, format: &str, quality: u8) -> Result<Vec<u8>, String> {
    let mut image = image::load_from_memory(bytes).map_err(|error| error.to_string())?;
    if width > 0 || height > 0 {
        let (src_w, src_h) = (image.width().max(1), image.height().max(1));
        let target_w = if width == 0 { src_w } else { width };
        let target_h = if height == 0 { src_h } else { height };
        image = image.resize(target_w, target_h, image::imageops::FilterType::Lanczos3);
    }
    let mut cursor = std::io::Cursor::new(Vec::new());
    match format {
        "png" => {
            let encoder = image::codecs::png::PngEncoder::new(&mut cursor);
            image.write_with_encoder(encoder).map_err(|error| error.to_string())?;
        }
        "webp" => {
            let encoder = image::codecs::webp::WebPEncoder::new_lossless(&mut cursor);
            image.write_with_encoder(encoder).map_err(|error| error.to_string())?;
        }
        _ => {
            let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut cursor, quality);
            image.write_with_encoder(encoder).map_err(|error| error.to_string())?;
        }
    }
    Ok(cursor.into_inner())
}

fn mime_of(format: &str) -> String {
    match format {
        "png" => "image/png",
        "webp" => "image/webp",
        "gif" => "image/gif",
        _ => "image/jpeg",
    }
    .into()
}

pub fn content_type_of(path: &Path) -> &'static str {
    let ext = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
    if ext.eq_ignore_ascii_case("html") {
        "text/html; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("css") {
        "text/css; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("js") {
        "text/javascript; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json"
    } else if ext.eq_ignore_ascii_case("svg") {
        "image/svg+xml"
    } else if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "image/jpeg"
    } else if ext.eq_ignore_ascii_case("webp") {
        "image/webp"
    } else if ext.eq_ignore_ascii_case("gif") {
        "image/gif"
    } else if ext.eq_ignore_ascii_case("txt") || ext.eq_ignore_ascii_case("md") {
        "text/plain; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("wasm") {
        "application/wasm"
    } else if ext.eq_ignore_ascii_case("woff2") {
        "font/woff2"
    } else {
        "application/octet-stream"
    }
}

fn project_of(explicit: &str, name: &str) -> String {
    if explicit.is_empty() { name.to_string() } else { explicit.to_string() }
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok { Ok(()) } else { Err(format!("`{name}` must be letters, numbers, dashes, or underscores")) }
}

fn safe_rel(path: &str) -> Result<PathBuf, String> {
    let path = path.trim().trim_start_matches(['/', '\\']);
    if path.is_empty() {
        return Ok(PathBuf::new());
    }
    let rel = PathBuf::from(path);
    if rel.is_absolute() || rel.components().any(|component| matches!(component, Component::ParentDir | Component::Prefix(_))) {
        return Err("path escapes the folder".into());
    }
    Ok(rel)
}

fn load_catalog(root: &Path) -> Result<Catalog, String> {
    let path = root.join("host.yaml");
    if !path.exists() {
        return Ok(Catalog::default());
    }
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    if text.trim().is_empty() {
        return Ok(Catalog::default());
    }
    serde_yaml::from_str(&text).map_err(|error| format!("host.yaml: {error}"))
}

fn save_catalog(root: &Path, catalog: &Catalog) -> Result<(), String> {
    let yaml = serde_yaml::to_string(catalog).map_err(|error| error.to_string())?;
    let tmp = root.join("host.yaml.tmp");
    std::fs::write(&tmp, yaml).map_err(|error| error.to_string())?;
    std::fs::rename(&tmp, root.join("host.yaml")).map_err(|error| error.to_string())
}

fn tally(dir: &Path) -> (u32, u64) {
    let mut files = 0u32;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(meta) = entry.metadata() {
                files += 1;
                bytes += meta.len();
            }
        }
    }
    (files, bytes)
}

fn dir_size(dir: &Path) -> u64 {
    tally(dir).1
}

fn list_rel(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((path, prefix)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else { continue };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".pinghub-meta") {
                continue;
            }
            let next = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            if entry.path().is_dir() {
                stack.push((entry.path(), next));
            } else {
                out.push(next);
            }
        }
    }
    out.sort();
    out
}

fn list_objects(dir: &Path) -> Vec<ObjectInfo> {
    list_rel(dir)
        .into_iter()
        .map(|key| {
            let path = dir.join(&key);
            let bytes = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
            let mut meta = path;
            meta.set_extension("pinghub-meta");
            let content_type = std::fs::read_to_string(meta).unwrap_or_else(|_| "application/octet-stream".into());
            ObjectInfo { key, bytes, content_type }
        })
        .collect()
}

fn object_tag_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|part| {
        let part = part.trim();
        let part = part.strip_prefix("W/").unwrap_or(part).trim();
        part == "*" || part == etag
    })
}

fn object_fresh_since(header: &str, modified_secs: u64) -> bool {
    let Ok(since) = httpdate::parse_http_date(header) else { return false };
    let Ok(age) = since.duration_since(std::time::UNIX_EPOCH) else { return false };
    modified_secs <= age.as_secs()
}

fn install_temp(temp: &Path, dest: &Path) -> Result<(), String> {
    if std::fs::rename(temp, dest).is_ok() {
        return Ok(());
    }
    std::fs::copy(temp, dest).map_err(|error| error.to_string())?;
    let _ = std::fs::remove_file(temp);
    Ok(())
}

fn token() -> String {
    let tick = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let mut state = tick ^ (std::process::id() as u128) << 17;
    (0..24)
        .map(|_| {
            state = state.wrapping_mul(0x6c62272e07bb0142).wrapping_add(0x517cc1b727220a95);
            format!("{:02x}", (state >> 33) as u8)
        })
        .collect()
}

use std::time::SystemTime;

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> Host {
        let root = test_directory("host");
        let _ = std::fs::remove_dir_all(&root);
        Host::open(&root, "127.0.0.1:9").unwrap()
    }

    #[test]
    fn a_site_file_rejects_a_parent_path() {
        let host = host();
        host.upsert_site("web", Site { host: "app.test".into(), spa: true, project: "shop".into(), note: String::new() }).unwrap();
        assert!(host.write_site_file("web", "../secret", b"no").is_err());
        host.write_site_file("web", "index.html", b"<h1>hi</h1>").unwrap();
        let path = host.resolve_site("app.test", "/").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "<h1>hi</h1>");
        let explicit = host.resolve_site("other.test", "/s/web/index.html").unwrap();
        assert_eq!(explicit, path);
        assert_eq!(content_type_of(Path::new("App.HTML")), "text/html; charset=utf-8");
        assert_eq!(content_type_of(Path::new("pic.JPEG")), "image/jpeg");
        assert_eq!(content_type_of(Path::new("app.WASM")), "application/wasm");
        assert_eq!(content_type_of(Path::new("file.bin")), "application/octet-stream");
    }

    #[test]
    fn an_object_over_32_mb_is_refused() {
        let host = host();
        host.upsert_bucket("box", Bucket { public: true, project: "shop".into() }).unwrap();
        let err = host.put_object("box", "big.bin", "application/octet-stream", &vec![1u8; FILE_CAP as usize + 1]).unwrap_err();
        assert!(err.contains("32 MB"), "{err}");
        host.put_object("box", "ok.bin", "text/plain", b"hi").unwrap();
        assert_eq!(host.read_object("box", "ok.bin", false).unwrap().bytes, b"hi");
    }

    #[tokio::test]
    async fn an_object_download_is_read_in_pieces() {
        let root = std::env::temp_dir().join(format!("pinghub-object-stream-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let host = Host::open(&root, "127.0.0.1:9").unwrap();
        host.upsert_bucket("box", Bucket { public: true, project: "shop".into() }).unwrap();
        host.upsert_bucket("hid", Bucket { public: false, project: "shop".into() }).unwrap();
        let bytes = vec![4u8; 70_000];
        host.put_object("box", "wide.bin", "application/octet-stream", &bytes).unwrap();
        host.put_object("hid", "secret.bin", "text/plain", b"no").unwrap();
        assert!(host.locate_object("hid", "secret.bin", true).is_err());
        let open = host.locate_object("box", "wide.bin", true).unwrap();
        assert_eq!(open.len, 70_000);
        assert_eq!(open.content_type, "application/octet-stream");
        let chunks = crate::serve::read_file_chunks(&open.path, 0, open.len).await.unwrap();
        assert!(chunks.len() > 1, "{}", chunks.len());
        assert!(chunks.iter().all(|chunk| chunk.len() <= 64 * 1024));
        assert_eq!(chunks.concat(), bytes);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_object_range_is_counted_and_a_match_is_not() {
        let root = std::env::temp_dir().join(format!("pinghub-object-range-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let host = Host::open(&root, "127.0.0.1:9").unwrap();
        host.upsert_bucket("box", Bucket { public: true, project: "shop".into() }).unwrap();
        host.set_quota("shop", Quota::default()).unwrap();
        host.put_object("box", "note.bin", "text/plain", b"hello").unwrap();
        let open = || host.locate_object("box", "note.bin", true).unwrap();
        let used = || host.list_quotas().into_iter().find(|item| item.project == "shop").unwrap().bandwidth_bytes;
        let slice = host.send_object(open(), None, None, Some((1, 3)), false, None).unwrap();
        assert_eq!(slice.status, 206);
        assert_eq!(slice.start, 1);
        assert_eq!(slice.take, 3);
        assert_eq!(slice.content_range, "bytes 1-3/5");
        assert!(slice.etag.ends_with("-5\""), "{}", slice.etag);
        assert_eq!(used(), 3);
        let kept = host.send_object(open(), None, None, Some((1, 3)), false, Some(&slice.etag)).unwrap();
        assert_eq!(kept.status, 206);
        assert_eq!(kept.take, 3);
        let weak = host.send_object(open(), None, None, Some((1, 3)), false, Some(&format!("W/{}", slice.etag))).unwrap();
        assert_eq!(weak.status, 200);
        assert_eq!(weak.take, 5);
        let matched = host.send_object(open(), Some(&slice.etag), None, None, false, None).unwrap();
        assert_eq!(matched.status, 304);
        assert_eq!(matched.take, 0);
        assert_eq!(used(), 11);
        let head = host.send_object(open(), None, None, None, true, None).unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(head.take, 5);
        assert_eq!(used(), 11);
        let fresh = host.send_object(open(), None, Some(&head.last_modified), None, false, Some(&head.last_modified)).unwrap();
        assert_eq!(fresh.status, 304);
        assert_eq!(used(), 11);
        let missing = host.send_object(open(), None, None, Some((40, 50)), false, None).unwrap();
        assert_eq!(missing.status, 416);
        assert_eq!(missing.content_range, "bytes */5");
        assert_eq!(used(), 11);
        let full = host.send_object(open(), None, Some("Thu, 01 Jan 1970 00:00:00 GMT"), None, false, Some("\"not-the-etag\"")).unwrap();
        assert_eq!(full.status, 200);
        assert_eq!(full.take, 5);
        assert_eq!(used(), 16);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_image_resize_is_cached() {
        let host = host();
        let mut image = image::RgbImage::new(2, 2);
        image.put_pixel(0, 0, image::Rgb([255, 0, 0]));
        let mut bytes = Vec::new();
        image::DynamicImage::ImageRgb8(image)
            .write_to(&mut std::io::Cursor::new(&mut bytes), image::ImageFormat::Png)
            .unwrap();
        host.put_image("mark", "shop", "image/png", &bytes).unwrap();
        let first = host.render_image("mark", 1, 1, "jpeg", 80).unwrap();
        assert_eq!(&first.bytes[..2], &[0xff, 0xd8]);
        let second = host.render_image("mark", 1, 1, "jpeg", 80).unwrap();
        assert_eq!(first.bytes, second.bytes);
        assert_eq!(host.list_images()[0].cache_files, 1);
    }
}


#[cfg(test)]
fn test_directory(name: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static ID: AtomicU64 = AtomicU64::new(0);
    let index = ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("pinghub-{name}-{}-{index}", std::process::id()))
}
