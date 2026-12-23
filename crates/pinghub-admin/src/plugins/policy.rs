use super::{limited_file, runner, Result, Revision};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Policy {
    disable_builtins: bool,
    revoked_digests: Vec<String>,
    revoked_publishers: Vec<String>,
    // Absent preserves the original keys file. An explicit empty array
    // disables every local signer.
    scopes: Option<Vec<Scope>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Scope {
    publisher: String,
    ids: Vec<String>,
    sources: Vec<String>,
    grants: Vec<String>,
}
impl Policy {
    fn accepts(&self, info: &Value, builtin: bool) -> Result<()> {
        let key = info["publisher"].as_str().ok_or("Missing publisher")?;
        let m = &info["manifest"];
        if self.revoked_digests.iter().any(|v| info["digest"] == *v)
            || self.revoked_publishers.iter().any(|v| v == key)
        {
            return Err("Revoked plugin or publisher. Contact your operator.".into());
        }
        if builtin {
            if self.disable_builtins {
                return Err("Bundled packages disabled by policy".into());
            }
        } else if let Some(rules) = &self.scopes {
            if !rules.iter().any(|r| {
                r.publisher == key
                    && r.ids.iter().any(|id| m["id"] == *id)
                    && r.sources.iter().any(|src| m["source"] == *src)
                    && m["permissions"]
                        .as_array()
                        .is_some_and(|p| p.iter().all(|g| r.grants.iter().any(|v| g == v)))
            }) {
                return Err("Publisher outside approved plugin scope".into());
            }
        }
        Ok(())
    }
}
async fn read() -> Result<Policy> {
    let Some(path) = std::env::var_os("PINGHUB_PLUGIN_POLICY") else {
        return Ok(Policy::default());
    };
    let bytes = limited_file(Path::new(&path), 32768)
        .await
        .map_err(|_| "Cannot read plugin policy")?;
    let p: Policy = serde_json::from_slice(&bytes).map_err(|_| "Invalid plugin policy")?;
    if p.revoked_digests.iter().any(|d| {
        d.len() != 64
            || !d
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    }) || p.revoked_publishers.iter().any(|v| {
        !data_encoding::BASE64
            .decode(v.as_bytes())
            .is_ok_and(|b| b.len() == 32)
    }) {
        return Err("Invalid plugin policy revocation list".into());
    }
    Ok(p)
}
fn bundles() -> Vec<Value> {
    serde_json::from_slice(include_bytes!(concat!(env!("OUT_DIR"), "/bundled.json")))
        .unwrap_or_default()
}
pub(super) fn catalog() -> Vec<Value> {
    bundles()
        .into_iter()
        .map(|mut b| {
            b.as_object_mut().unwrap().remove("package");
            b
        })
        .collect()
}
pub(super) fn bundled(id: &str) -> Result<String> {
    bundles()
        .into_iter()
        .find(|b| b["manifest"]["id"] == id)
        .and_then(|b| b["package"].as_str().map(String::from))
        .ok_or_else(|| "No such bundled monitor".into())
}
fn official(package: &str, info: &Value) -> bool {
    bundles().iter().any(|b| {
        b["package"] == package
            && b["publisher"] == info["publisher"]
            && b["digest"] == info["digest"]
            && b["manifest"] == info["manifest"]
    })
}
pub(super) async fn authorize(package: &str, info: &Value) -> Result<()> {
    let policy = read().await?;
    let builtin = official(package, info);
    policy.accepts(info, builtin)?;
    if !builtin
        && !runner::trust()
            .await?
            .iter()
            .any(|k| info["publisher"] == *k)
    {
        return Err("Publisher is not in the server trust file".into());
    }
    Ok(())
}
pub(super) async fn inspect(package: &str) -> Result<Value> {
    let mut v = runner::inspect(package).await?;
    let key = data_encoding::BASE64
        .decode(v["publisher"].as_str().ok_or("Missing signer")?.as_bytes())
        .map_err(|_| "Invalid signer")?;
    let error = authorize(package, &v).await.err();
    v["review"] = json!({"signatureValid":true,"compatible":true,"trusted":error.is_none(),"reason":error,
        "bundled":official(package,&v),"fingerprint":format!("{:x}",Sha256::digest(key))});
    Ok(v)
}
pub(super) async fn check(r: &Revision) -> Result<()> {
    authorize(&r.package, &r.info)
        .await
        .map_err(|e| format!("Authorization paused. {e}"))
}
pub(super) async fn doctor() -> Value {
    let policy = read().await;
    let helper = std::env::current_exe().is_ok_and(|p| {
        p.with_file_name(format!("pinghub-plugin{}", std::env::consts::EXE_SUFFIX))
            .is_file()
    });
    let feed = std::env::var_os("PINGHUB_PLUGIN_FEEDS").is_some_and(|v| {
        Path::new(&v).is_absolute() && Path::new(&v).symlink_metadata().is_ok_and(|m| m.is_dir())
    });
    json!({"helper":helper,"policy":policy.is_ok(),"builtins":policy.is_ok_and(|p|!p.disable_builtins)&&!bundles().is_empty(),
        "localKeys":runner::trust().await.is_ok(),"feedDirectory":feed,"providerToken":super::hostinger::token().await.is_ok()})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scopes_never_combine_and_revocation_wins() {
        let info = json!({"publisher":"A","digest":"D","manifest":{"id":"local.a","source":"feed","permissions":["feed.read","dashboard.panel"]}});
        let mut p:Policy=serde_json::from_value(json!({"scopes":[{"publisher":"A","ids":["local.a"],"sources":["feed"],"grants":["feed.read"]}]})).unwrap();
        assert!(p.accepts(&info, false).is_err());
        p.scopes.as_mut().unwrap()[0]
            .grants
            .push("dashboard.panel".into());
        assert!(p.accepts(&info, false).is_ok());
        p.revoked_digests.push("D".into());
        assert!(p.accepts(&info, false).is_err());
        assert!(p.accepts(&info, true).is_err());
    }
}
