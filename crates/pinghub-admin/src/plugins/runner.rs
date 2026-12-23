use super::{limited_file, Result};
use serde_json::{json, Value};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) async fn trust() -> Result<Vec<String>> {
    let path = std::env::var_os("PINGHUB_PLUGIN_KEYS")
        .ok_or("Set PINGHUB_PLUGIN_KEYS to a trusted public-key file on this server.")?;
    let data = limited_file(Path::new(&path), 16 * 1024)
        .await
        .map_err(|_| "Cannot read plugin trust file")?;
    let keys = std::str::from_utf8(&data)
        .map_err(|_| "Invalid trust file")?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect::<Vec<_>>();
    if keys.iter().any(|k| {
        !data_encoding::BASE64
            .decode(k.as_bytes())
            .is_ok_and(|b| b.len() == 32)
    }) {
        return Err("Invalid plugin trust file".into());
    }
    if keys.is_empty() {
        return Err("No trusted publisher keys".into());
    }
    Ok(keys)
}

// Parse the entire untrusted envelope outside the daemon. Recheck the trust file
// and signature on every invocation. The worker only sees explicitly selected data.
pub(super) async fn inspect(package: &str) -> Result<Value> {
    run(package, Value::Null, None).await
}
pub(super) async fn evaluate(r: &super::Revision, data: Value) -> Result<Value> {
    super::policy::check(r).await?;
    run(
        &r.package,
        data,
        Some([r.info["publisher"].as_str().ok_or("Missing signer")?]),
    )
    .await
}
async fn run(package: &str, data: Value, keys: Option<[&str; 1]>) -> Result<Value> {
    if package.len() > 699_052 {
        return Err("Package exceeds 512 KiB".into());
    }

    let path = std::env::current_exe()
        .map_err(|_| "Runner path unavailable")?
        .with_file_name(format!("pinghub-plugin{}", std::env::consts::EXE_SUFFIX));
    let req = serde_json::to_vec(&json!({"package":package,"trusted":keys,"data":data}))
        .map_err(|_| "Cannot encode plugin request")?;
    tokio::time::timeout(Duration::from_secs(4), async {
        let mut cmd = tokio::process::Command::new(path);
        cmd.env_clear();
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
        let mut child = cmd
            .arg("--worker")
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Install pinghub-plugin beside pinghubd")?;
        let mut stdin = child.stdin.take().ok_or("Worker input unavailable")?;
        stdin
            .write_all(&req)
            .await
            .map_err(|_| "Worker input failed")?;
        drop(stdin);
        let mut buf = Vec::new();
        child
            .stdout
            .take()
            .ok_or("Worker output unavailable")?
            .take(32769)
            .read_to_end(&mut buf)
            .await
            .map_err(|_| "Worker read failed")?;
        if buf.len() > 32768 || !child.wait().await.is_ok_and(|s| s.success()) {
            return Err("Plugin worker failed".into());
        }
        let reply: Value = serde_json::from_slice(&buf).map_err(|_| "Invalid worker reply")?;
        if let Some(e) = reply["error"].as_str() {
            return Err(e.to_string());
        }
        let info = &reply["result"];
        if !info["digest"].is_string() || !info["manifest"]["id"].is_string() {
            return Err("Invalid package metadata".into());
        }
        Ok(info.clone())
    })
    .await
    .map_err(|_| "Plugin worker timed out".to_owned())?
}
