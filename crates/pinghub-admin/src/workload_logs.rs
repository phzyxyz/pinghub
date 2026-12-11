use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path as FilePath, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use pinghub_observe::{AccessEvent, LogHub};
use pinghub_supervisor::parse_log_line;
use serde::{Deserialize, Serialize};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

use crate::{msg, workload::process_routes, Admin};

const READ_BYTES: u64 = 24 * 1024 * 1024;
const ROWS: usize = 200;
const BLOCK: usize = 32 * 1024;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Source {
    Process,
    Stdout,
    Stderr,
    Access,
}

#[derive(Deserialize)]
pub(crate) struct LogQuery {
    source: Source,
    from: u64,
    to: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryLine {
    at_unix_ms: u64,
    stream: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance: Option<u32>,
    text: String,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct History {
    lines: Vec<HistoryLine>,
    more: bool,
    scan_limited: bool,
    untimestamped: bool,
    custom_paths: bool,
    shared_names: bool,
    unreadable: bool,
    access_recording: Option<bool>,
}

enum Scope<'a> {
    Process(&'a str, &'a str),
    Access(HashSet<String>),
}

fn scope<'a>(state: &Admin, id: &'a str, access: bool) -> Option<Scope<'a>> {
    let snapshot = state.snapshot.load();
    if let Some((project, service)) = id
        .strip_prefix("process:")
        .and_then(|tail| tail.split_once(':'))
    {
        if !state.supervisor.has_service(project, service) {
            return None;
        }
        if !access {
            return Some(Scope::Process(project, service));
        }
        let routes: HashSet<String> = process_routes(&snapshot, project, service)
            .into_iter()
            .collect();
        return (!routes.is_empty()).then_some(Scope::Access(routes));
    }
    if !access {
        return None;
    }
    let route = if let Some(name) = id.strip_prefix("route:") {
        name.to_owned()
    } else {
        format!("deployment-{}", id.strip_prefix("deployment:")?)
    };
    snapshot
        .config
        .http
        .routers
        .contains_key(&route)
        .then(|| Scope::Access(HashSet::from([route])))
}

pub(crate) async fn history(
    State(state): State<Arc<Admin>>,
    Path(id): Path<String>,
    Query(query): Query<LogQuery>,
) -> Response {
    if query.from >= query.to {
        return (
            StatusCode::BAD_REQUEST,
            Json(msg("Choose an end time after the start time.")),
        )
            .into_response();
    }
    let Some(scope) = scope(&state, &id, query.source == Source::Access) else {
        return (
            StatusCode::NOT_FOUND,
            Json(msg("This workload has no logs for the selected source.")),
        )
            .into_response();
    };
    let Ok(permit) = state.log_readers.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(msg("Log history is busy. Try again shortly.")),
        )
            .into_response();
    };
    let root = state.history.root().to_path_buf();
    let (folder, files, routes, initial) = match scope {
        Scope::Access(routes) => (
            root.clone(),
            LogHub::history_paths(&root)
                .into_iter()
                .map(|path| (path, "access"))
                .collect(),
            routes,
            History {
                access_recording: Some(state.snapshot.load().config.observe.access_log),
                ..History::default()
            },
        ),
        Scope::Process(project, service) => {
            let selected = match query.source {
                Source::Stdout => Some("out"),
                Source::Stderr => Some("err"),
                _ => None,
            };
            let Some(paths) = state.supervisor.log_files(project, service, selected) else {
                return (StatusCode::NOT_FOUND, Json(msg("Service not found."))).into_response();
            };
            let lines = if paths.recent_streams.is_empty() {
                Vec::new()
            } else {
                state
                    .supervisor
                    .tail(project, service, 400)
                    .into_iter()
                    .filter_map(|line| {
                        let stream = paths
                            .recent_streams
                            .iter()
                            .copied()
                            .find(|stream| *stream == line.stream)?;
                        (query.from..query.to)
                            .contains(&line.at_unix_ms)
                            .then(|| HistoryLine {
                                at_unix_ms: line.at_unix_ms,
                                stream,
                                instance: Some(line.instance),
                                text: line.text,
                            })
                    })
                    .collect()
            };
            (
                paths.root,
                paths.files,
                HashSet::new(),
                History {
                    lines,
                    custom_paths: paths.custom_paths,
                    shared_names: paths.shared_names,
                    ..History::default()
                },
            )
        }
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read_history(&root, &folder, files, &routes, &query, initial)
    })
    .await
    {
        Ok(history) => Json(history).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(msg("Log history could not be read.")),
        )
            .into_response(),
    }
}

pub(crate) async fn access_stream(
    State(state): State<Arc<Admin>>,
    Path(id): Path<String>,
) -> Response {
    let Some(Scope::Access(routes)) = scope(&state, &id, true) else {
        return (
            StatusCode::NOT_FOUND,
            Json(msg("This workload has no proxy access logs.")),
        )
            .into_response();
    };
    let stream = BroadcastStream::new(state.logs.subscribe()).filter_map(move |item| match item {
        Ok(event) if routes.contains(&event.router) => serde_json::to_string(&event)
            .ok()
            .map(|data| Ok::<_, Infallible>(Event::default().data(data))),
        Ok(_) => None,
        Err(_) => Some(Ok(Event::default().event("gap").data("backlog"))),
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

fn read_history(
    root: &FilePath,
    folder: &FilePath,
    files: Vec<(PathBuf, &'static str)>,
    routes: &HashSet<String>,
    query: &LogQuery,
    mut output: History,
) -> History {
    output.lines.sort_by_key(|line| line.at_unix_ms);
    if output.lines.len() > ROWS {
        output.lines.drain(..output.lines.len() - ROWS);
        output.more = true;
    }
    // Catalog and route names determine the paths. Follow the daemon's data
    // root but reject redirected subdirectories and non-regular files.
    let inside = folder.strip_prefix(root).ok().and_then(|relative| {
        let canonical = root.canonicalize().ok()?;
        Some(canonical.join(relative).components().collect::<PathBuf>())
    });
    match folder.canonicalize() {
        Ok(found) if inside.as_ref() == Some(&found) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return output,
        _ => {
            output.unreadable = true;
            return output;
        }
    }
    let mut candidates = Vec::new();
    for (path, stream) in files {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let modified = meta.modified().ok();
                if modified
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .is_none_or(|time| time.as_millis() >= u128::from(query.from))
                {
                    candidates.push((Reverse(modified), path, stream));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => output.unreadable = true,
        }
    }
    candidates.sort_unstable();
    let mut remaining = READ_BYTES;
    let recent = std::mem::take(&mut output.lines);
    let recent_keys: HashSet<_> = recent.iter().map(line_key).collect();
    let mut order = recent.len() as u64;
    let mut lines = BTreeMap::new();
    for (_, path, stream) in candidates {
        if remaining == 0 {
            output.scan_limited = true;
            break;
        }
        let result = (|| {
            let mut file = File::open(&path)?;
            let len = file.metadata()?.len();
            if starts_after(&mut file, stream, query.to, &mut remaining)? {
                return Ok::<_, io::Error>(true);
            }
            scan_backwards(&mut file, len, &mut remaining, |raw| {
                let Some(line) = decode(raw, stream, routes, &mut output.untimestamped) else {
                    return;
                };
                if (query.from..query.to).contains(&line.at_unix_ms)
                    && !recent_keys.contains(&line_key(&line))
                {
                    // A file is visited newest first. Preserve its write order
                    // when adjacent timestamps are equal.
                    lines.insert((line.at_unix_ms, Reverse(order)), line);
                    order += 1;
                    if lines.len() > ROWS {
                        lines.pop_first();
                        output.more = true;
                    }
                }
            })
        })();
        match result {
            Ok(complete) => output.scan_limited |= !complete,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => output.unreadable = true,
        }
    }
    for (index, line) in recent.into_iter().rev().enumerate() {
        lines.insert((line.at_unix_ms, Reverse(index as u64)), line);
        if lines.len() > ROWS {
            lines.pop_first();
            output.more = true;
        }
    }
    output.lines = lines.into_values().collect();
    output
}

fn line_key(line: &HistoryLine) -> (u64, &'static str, Option<u32>, &str) {
    (line.at_unix_ms, line.stream, line.instance, &line.text)
}

// Reading the first complete record lets a narrow historical query skip
// newer rotations cheaply. Missing timestamps fall back to a bounded scan.
fn starts_after(file: &mut File, stream: &str, end: u64, budget: &mut u64) -> io::Result<bool> {
    let mut first = [0; 8192];
    let cap = first.len().min(*budget as usize);
    let n = file.read(&mut first[..cap])?;
    *budget -= n as u64;
    let Some(end_of_line) = first[..n].iter().position(|&byte| byte == b'\n') else {
        return Ok(false);
    };
    let line = &first[..end_of_line];
    let time = if stream == "access" {
        serde_json::from_slice::<AccessEvent>(line)
            .ok()
            .map(|event| event.at_unix_ms)
    } else {
        std::str::from_utf8(line)
            .ok()
            .and_then(parse_log_line)
            .and_then(|(time, _, _)| time)
    };
    Ok(time.is_some_and(|time| time >= end))
}

fn scan_backwards(
    file: &mut File,
    mut end: u64,
    budget: &mut u64,
    mut visit: impl FnMut(&[u8]),
) -> io::Result<bool> {
    let mut block = [0; BLOCK];
    let mut line = Vec::new();
    let mut complete = false;
    while end > 0 && *budget > 0 {
        let n = end.min(BLOCK as u64).min(*budget) as usize;
        end -= n as u64;
        file.seek(SeekFrom::Start(end))?;
        file.read_exact(&mut block[..n])?;
        *budget -= n as u64;
        for &byte in block[..n].iter().rev() {
            if byte == b'\n' {
                if complete && !line.is_empty() && line.len() <= BLOCK {
                    line.reverse();
                    visit(&line);
                }
                line.clear();
                complete = true;
            } else if complete && line.len() <= BLOCK {
                line.push(byte);
            }
        }
    }
    if end == 0 && complete && !line.is_empty() && line.len() <= BLOCK {
        line.reverse();
        visit(&line);
    }
    Ok(end == 0)
}

fn decode(
    raw: &[u8],
    stream: &'static str,
    routes: &HashSet<String>,
    untimestamped: &mut bool,
) -> Option<HistoryLine> {
    if stream == "access" {
        let event: AccessEvent = serde_json::from_slice(raw).ok()?;
        return routes.contains(&event.router).then(|| HistoryLine {
            at_unix_ms: event.at_unix_ms,
            stream,
            instance: None,
            text: format!(
                "{} {} {} · {} ms · {}",
                event.status, event.method, event.path, event.duration_ms, event.request_id
            ),
        });
    }
    let line = std::str::from_utf8(raw).ok()?.trim_end_matches('\r');
    let (time, instance, text) = parse_log_line(line)?;
    let Some(at_unix_ms) = time else {
        *untimestamped = true;
        return None;
    };
    Some(HistoryLine {
        at_unix_ms,
        stream,
        instance: Some(instance),
        text: text.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_reads_rotations_with_inclusive_start_and_exclusive_end() {
        let root =
            std::env::temp_dir().join(format!("pinghub-workload-log-range-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let active = root.join("api.out.log");
        let archive = root.join("api.out.log.1");
        fs::write(
            &archive,
            concat!(
                "1970-01-01T00:00:00.999Z [0] before\n",
                "1970-01-01T00:00:01.000Z [1] first\n",
                "[0] untimed\n",
                "1970-01-01T00:00:01.500Z [0] inside\n",
                "1970-01-01T00:00:02.000Z [2] end\n",
            ),
        )
        .unwrap();
        fs::write(&active, "1970-01-01T00:00:03.000Z [0] newer\n").unwrap();
        let result = read_history(
            &root,
            &root,
            vec![(active, "out"), (archive, "out")],
            &HashSet::new(),
            &LogQuery {
                source: Source::Process,
                from: 1000,
                to: 2000,
            },
            History::default(),
        );
        assert!(result.untimestamped);
        assert!(!result.more && !result.scan_limited);
        assert_eq!(
            result
                .lines
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>(),
            ["first", "inside"]
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reverse_reader_bounds_bytes_and_ignores_partial_records() {
        let path =
            std::env::temp_dir().join(format!("pinghub-workload-log-scan-{}", std::process::id()));
        let old = "a".repeat(BLOCK);
        fs::write(&path, format!("{old}\nmatching entry\npartial")).unwrap();
        let mut file = File::open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        let mut rows = Vec::new();
        let mut budget = 40;
        assert!(
            !scan_backwards(&mut file, len, &mut budget, |row| rows.push(row.to_vec())).unwrap()
        );
        assert_eq!(budget, 0);
        assert_eq!(rows, [b"matching entry".as_slice()]);
        drop(file);
        fs::remove_file(path).unwrap();
    }
}
