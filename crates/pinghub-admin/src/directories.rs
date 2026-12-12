//! Read-only folder listing for the pipeline source picker. Only subfolder
//! names leave the process: no file names, sizes, or contents.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::{msg, Admin};

/// Caps the answer when a folder holds thousands of subfolders.
const MAX_ENTRIES: usize = 500;
const MAX_SCANNED: usize = 8_192;
static DIRECTORY_READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

pub fn routes(router: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    router.route("/api/directories", get(list))
}

#[derive(Deserialize, Default)]
struct DirectoryQuery {
    #[serde(default)]
    path: Option<String>,
}

#[derive(Serialize)]
struct DirectoryView {
    path: String,
    parent: Option<String>,
    breadcrumbs: Vec<DirectoryEntry>,
    entries: Vec<DirectoryEntry>,
    truncated: bool,
}

#[derive(Serialize)]
struct DirectoryEntry {
    name: String,
    path: String,
}

async fn list(Query(query): Query<DirectoryQuery>) -> Response {
    let Ok(permit) = DIRECTORY_READS.try_acquire() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(msg("Folder browsing is busy. Try again in a moment.")),
        )
            .into_response();
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let start = std::env::current_dir().ok();
        let home =
            std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
        browse(query.path.as_deref(), start.as_deref(), home.as_deref())
    })
    .await;
    match result {
        Ok(Ok(view)) => Json(view).into_response(),
        Ok(Err(error)) => (StatusCode::NOT_FOUND, Json(msg(error))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(msg("Could not read this folder.")),
        )
            .into_response(),
    }
}

/// Resolves `requested` and lists its subfolders. An empty `requested` lists `start`.
fn browse(
    requested: Option<&str>,
    start: Option<&Path>,
    home: Option<&Path>,
) -> Result<DirectoryView, String> {
    let start = start.or(home).unwrap_or(Path::new("/"));
    let target = match requested.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => {
            let path = expand_home(value, home);
            if path.is_absolute() {
                path
            } else {
                start.join(path)
            }
        }
        None => start.to_path_buf(),
    };
    let missing = || format!("{} is not a folder", plain(&target));
    // Symlinks resolve, so the picker hands back a path the pipeline can open.
    let folder = std::fs::canonicalize(&target).map_err(|_| missing())?;
    if !folder.is_dir() {
        return Err(missing());
    }
    let (entries, truncated) = subfolders(&folder, MAX_ENTRIES, MAX_SCANNED)?;
    let mut breadcrumbs: Vec<_> = folder
        .ancestors()
        .map(|ancestor| DirectoryEntry {
            name: ancestor
                .file_name()
                .map_or_else(|| plain(ancestor), |name| name.to_string_lossy())
                .into_owned(),
            path: plain(ancestor).into_owned(),
        })
        .collect();
    breadcrumbs.reverse();
    Ok(DirectoryView {
        path: plain(&folder).into_owned(),
        parent: folder.parent().map(|parent| plain(parent).into_owned()),
        breadcrumbs,
        entries,
        truncated,
    })
}

fn expand_home(value: &str, home: Option<&Path>) -> PathBuf {
    match home {
        Some(home) if value == "~" => home.to_path_buf(),
        Some(home) if value.starts_with("~/") || (cfg!(windows) && value.starts_with("~\\")) => {
            home.join(&value[2..])
        }
        _ => PathBuf::from(value),
    }
}

/// Names of the subfolders in `folder`, folders only, in case-insensitive order.
fn subfolders(
    folder: &Path,
    limit: usize,
    scan_limit: usize,
) -> Result<(Vec<DirectoryEntry>, bool), String> {
    let mut entries = std::fs::read_dir(folder)
        .map_err(|error| format!("{} could not be read: {error}", plain(folder)))?;
    let mut names: Vec<_> = entries
        .by_ref()
        .take(scan_limit)
        .flatten()
        .filter(|entry| {
            entry
                .file_type()
                .is_ok_and(|kind| kind.is_dir() || (kind.is_symlink() && entry.path().is_dir()))
        })
        .filter_map(|entry| entry.file_name().into_string().ok())
        .map(|name| (name.to_lowercase(), name))
        .collect();
    let truncated = names.len() > limit || entries.next().is_some();
    names.sort_unstable();
    names.truncate(limit);
    let entries = names
        .into_iter()
        .map(|(_, name)| DirectoryEntry {
            path: plain(&folder.join(&name)).into_owned(),
            name,
        })
        .collect();
    Ok((entries, truncated))
}

/// A path as an operator would type it. Windows canonical paths drop the `\\?\` prefix.
fn plain(path: &Path) -> Cow<'_, str> {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return Cow::Owned(format!(r"\\{rest}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) => Cow::Owned(rest.to_owned()),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("pinghub-directories-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn assert_folder(displayed: &str, expected: &Path) {
        // Windows canonicalization adds a verbatim prefix. The picker returns
        // a normal path that must still resolve to the same directory.
        assert!(!displayed.starts_with(r"\\?\"));
        assert!(Path::new(displayed).is_absolute());
        assert_eq!(
            std::fs::canonicalize(displayed).unwrap(),
            std::fs::canonicalize(expected).unwrap()
        );
    }

    #[test]
    fn lists_only_subfolders_in_case_insensitive_order() {
        let root = scratch("order");
        for name in ["Zeta", "alpha", "Beta"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        std::fs::write(root.join("notes.txt"), "x").unwrap();
        let view = browse(None, Some(&root), None).unwrap();
        let names: Vec<&str> = view
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, ["alpha", "Beta", "Zeta"]);
        assert!(!view.truncated);
        for entry in &view.entries {
            assert_folder(&entry.path, &root.join(&entry.name));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parent_is_the_folder_above_and_the_top_has_none() {
        let root = scratch("parent");
        std::fs::create_dir_all(root.join("app")).unwrap();
        let view = browse(Some("app"), Some(&root), None).unwrap();
        assert_folder(&view.path, &root.join("app"));
        assert_folder(view.parent.as_deref().unwrap(), &root);
        let top = root.ancestors().last().unwrap().to_path_buf();
        assert_eq!(
            browse(Some(&top.to_string_lossy()), None, None)
                .unwrap()
                .parent,
            None
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_or_a_missing_path_is_not_a_folder() {
        let root = scratch("missing");
        std::fs::write(root.join("notes.txt"), "x").unwrap();
        assert!(browse(Some("notes.txt"), Some(&root), None)
            .err()
            .is_some_and(|error| error.contains("is not a folder")));
        assert!(browse(Some("nowhere"), Some(&root), None)
            .err()
            .is_some_and(|error| error.contains("is not a folder")));
        assert!(browse(Some("  "), Some(&root), None).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_relative_path_is_read_against_the_start_and_a_tilde_against_home() {
        let root = scratch("paths");
        std::fs::create_dir_all(root.join("apps")).unwrap();
        std::fs::create_dir_all(root.join("home").join("deploy")).unwrap();
        let home = root.join("home");
        assert_folder(
            &browse(Some("apps"), Some(&root), Some(&home)).unwrap().path,
            &root.join("apps"),
        );
        assert_folder(
            &browse(Some("~/deploy"), None, Some(&home)).unwrap().path,
            &home.join("deploy"),
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_long_listing_is_capped_and_says_so() {
        let root = scratch("cap");
        for index in 0..5 {
            std::fs::create_dir_all(root.join(format!("folder-{index}"))).unwrap();
        }
        let (entries, truncated) = subfolders(&root, 3, MAX_SCANNED).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(truncated);
        let (entries, truncated) = subfolders(&root, MAX_ENTRIES, MAX_SCANNED).unwrap();
        assert_eq!(entries.len(), 5);
        assert!(!truncated);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn breadcrumbs_run_from_root_through_parent_to_the_selected_folder() {
        let root = scratch("breadcrumbs");
        let folder = root.join("apps").join("sample app");
        std::fs::create_dir_all(&folder).unwrap();

        let view = browse(Some("apps/sample app"), Some(&root), None).unwrap();
        let canonical = folder.canonicalize().unwrap();
        assert_eq!(
            view.breadcrumbs.first().unwrap().path,
            plain(canonical.ancestors().last().unwrap())
        );
        assert_eq!(view.breadcrumbs.last().unwrap().name, "sample app");
        assert_eq!(view.breadcrumbs.last().unwrap().path, view.path);
        assert_eq!(
            view.breadcrumbs[view.breadcrumbs.len() - 2].path,
            view.parent.unwrap()
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn scan_budget_marks_the_listing_incomplete_even_below_the_output_cap() {
        let root = scratch("scan");
        for index in 0..7 {
            std::fs::create_dir(root.join(format!("folder-{index}"))).unwrap();
        }

        let (entries, truncated) = subfolders(&root, MAX_ENTRIES, 3).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(truncated);

        let (entries, truncated) = subfolders(&root, MAX_ENTRIES, 7).unwrap();
        assert_eq!(entries.len(), 7);
        assert!(!truncated);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn windows_canonical_prefixes_are_dropped() {
        assert_eq!(plain(Path::new(r"\\?\C:\apps")), Cow::Borrowed(r"C:\apps"));
        assert_eq!(
            plain(Path::new(r"\\?\UNC\server\apps")),
            Cow::Borrowed(r"\\server\apps")
        );
        assert_eq!(plain(Path::new("/srv/apps")), Cow::Borrowed("/srv/apps"));
    }
}
