//! Shared handling of daemon-generated credentials and private state files.
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

pub fn random_hex<const N: usize>() -> io::Result<String> {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| io::Error::other("Operating system randomness unavailable."))?;
    const HEX: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(N * 2);
    for b in bytes {
        result.push(HEX[(b >> 4) as usize] as char);
        result.push(HEX[(b & 15) as usize] as char);
    }
    Ok(result)
}

/// Keep an existing destination intact on errors. An exclusive create must
/// succeed before we have any right to clean up the temporary path.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_file_name(format!(".pinghub-{}.tmp", random_hex::<16>()?));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written.and_then(|()| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    // After the rename, callers must commit their in-memory state as well.
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let _ = fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

/// Check each daemon-managed directory below the trusted operator root.
/// Reject redirects including Windows junctions before accessing children.
pub fn state_directory(path: &Path) -> io::Result<()> {
    let meta = path.symlink_metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(io::Error::other("State directory cannot be a reparse point."));
        }
    }
    if !meta.is_dir() {
        return Err(io::Error::other("Expected a regular state directory."));
    }
    Ok(())
}

/// Read a daemon-owned catalog. Only a genuinely absent file is new.
/// Tighten old Unix permissions through the open descriptor before use.
pub fn read_private(path: &Path) -> io::Result<Option<String>> {
    let (mut file, meta) = match open_regular(path, usize::MAX) {
        Ok(pair) => pair,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        // SAFETY: the file stays open and the output struct contains only
        // integer fields. Inspect this handle, never reopen by pathname.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.nNumberOfLinks != 1 {
            return Err(io::Error::other("Private files must not have hard links."));
        }
        let _ = meta;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.nlink() != 1 {
            return Err(io::Error::other("Private files must not have hard links."));
        }
        if meta.mode() & 0o177 != 0 {
            file.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o600))?;
        }
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(Some(text))
}

/// Strip daemon-scoped secrets before invoking workloads or compose.
pub fn reserved_env(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_uppercase();
    name == "PINGHUB_PUBLISH_TOKEN"
        || [
            "PINGHUB_SECRET_",
            "PH_SECRET_",
            "PINGHUB_DEPLOYMENT_",
            "PINGHUB_PLUGIN_",
            "PINGHUB_HOSTINGER_",
            "PINGHUB_ADMIN_",
            "PINGHUB_VIEWER_",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

pub fn strip_secrets(command: &mut std::process::Command) {
    for (name, _) in std::env::vars_os() {
        if reserved_env(&name) {
            command.env_remove(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_state_is_replaced_and_failed_writes_leave_no_plaintext_behind() {
        let dir = std::env::temp_dir().join(random_hex::<16>().unwrap());
        fs::create_dir(&dir).unwrap();
        let file = dir.join("state.yaml");
        assert!(read_private(&file).unwrap().is_none());
        write_atomic(&file, b"first").unwrap();
        write_atomic(&file, b"second").unwrap();
        assert_eq!(read_private(&file).unwrap().as_deref(), Some("second"));
        let blocked = dir.join("blocked");
        fs::create_dir(&blocked).unwrap();
        assert!(write_atomic(&blocked, b"secret").is_err());
        assert!(blocked.is_dir());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn upgrades_protect_the_original_and_refuse_linked_catalogs() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(random_hex::<16>().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("state");
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        write_atomic(&path, b"original").unwrap();
        assert_eq!(mode(), 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&path, dir.join("link")).unwrap();
        assert!(read_private(&dir.join("link")).is_err());
        fs::hard_link(&path, dir.join("other")).unwrap();
        assert!(read_private(&path).is_err());
        assert_eq!(mode(), 0o644);
        fs::remove_file(dir.join("other")).unwrap();
        assert_eq!(read_private(&path).unwrap().as_deref(), Some("original"));
        assert_eq!(mode(), 0o600);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuse_even_regular_files_with_a_second_name() {
        let dir = std::env::temp_dir().join(random_hex::<16>().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("catalog");
        write_atomic(&path, b"saved").unwrap();
        let alias = dir.join("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(read_private(&alias).is_err());
        assert!(state_directory(&alias).is_err());
        fs::remove_file(alias).unwrap();
        assert_eq!(read_private(&path).unwrap().as_deref(), Some("saved"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reserved_names_are_case_insensitive_and_provider_settings_remain_available() {
        for name in [
            "ph_secret_x",
            "Pinghub_Secret_app_key",
            "PINGHUB_PUBLISH_TOKEN",
            "PINGHUB_ADMIN_PASSWORD",
            "PINGHUB_VIEWER_PASSWORD_FILE",
            "PINGHUB_HOSTINGER_TOKEN_FILE",
            "PINGHUB_PLUGIN_KEYS",
            "PINGHUB_DEPLOYMENT_NETWORK",
        ] {
            assert!(reserved_env(name.as_ref()));
        }
        for name in [
            "PATH",
            "DOCKER_HOST",
            "DOCKER_CONFIG",
            "PINGHUB_PROJECT",
            "PINGHUB_JOB",
        ] {
            assert!(!reserved_env(name.as_ref()));
        }
    }
}

/// Read-only external inputs. Validate the handle used for the read, including
/// its timestamp. Do not chmod externally managed files or follow leaf links.
pub fn bounded_input(
    path: &Path,
    limit: usize,
    secret: bool,
    feed: bool,
) -> io::Result<(Vec<u8>, fs::Metadata)> {
    let bad = || io::Error::other("Unsafe input file");
    if !path.is_absolute() {
        return Err(bad());
    }
    let parent = fs::symlink_metadata(path.parent().ok_or_else(bad)?)?;
    if !parent.is_dir() {
        return Err(bad());
    }
    let (file, meta) = open_regular(path, limit)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid takes no arguments and has no preconditions.
        let uid = unsafe { libc::geteuid() };
        if meta.mode() & (if secret { 0o027 } else { 0o022 }) != 0
            || parent.mode() & 0o022 != 0
            || (!feed
                && [meta.uid(), parent.uid()]
                    .iter()
                    .any(|v| *v != 0 && *v != uid))
            || (feed && meta.uid() != uid && meta.uid() != 0 && meta.uid() != parent.uid())
        {
            return Err(bad());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let _ = (secret, feed);
        if parent.file_attributes() & 0x400 != 0 {
            return Err(bad());
        }
    }
    read_opened(file, meta, limit)
}

/// Read public authoring inputs without imposing daemon ownership or
/// directory-mode restrictions. Never use this for secrets or live feeds.
pub fn read_author_input(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let (file, meta) = open_regular(path, limit)?;
    read_opened(file, meta, limit).map(|(bytes, _)| bytes)
}

fn open_regular(path: &Path, limit: usize) -> io::Result<(fs::File, fs::Metadata)> {
    let bad = || io::Error::other("Unsafe input file");
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err(bad());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(bad());
        }
    }
    Ok((file, meta))
}

fn read_opened(
    file: fs::File,
    meta: fs::Metadata,
    limit: usize,
) -> io::Result<(Vec<u8>, fs::Metadata)> {
    let bad = || io::Error::other("Unsafe input file");
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit || bytes.len() as u64 != meta.len() {
        return Err(bad());
    }
    Ok((bytes, meta))
}

#[cfg(unix)]
pub fn owned(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid takes no arguments and has no preconditions.
    meta.uid() == unsafe { libc::geteuid() }
}
