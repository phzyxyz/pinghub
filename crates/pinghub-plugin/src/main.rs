//! Local developer CLI and one-shot monitor worker. No sockets or daemon privileges needed.
mod package;
mod sandbox;
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{Read, Write},
    path::Path,
};

fn encode(b: &[u8]) -> String {
    STANDARD.encode(b)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invocation {
    package: String,
    trusted: Vec<String>,
    data: Value,
}

fn worker() -> Result<Value> {
    let mut raw = Vec::new();
    std::io::stdin().take(1_200_001).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 1_200_000, "Request exceeds worker budget");
    let input: Invocation = serde_json::from_slice(&raw)?;
    let bytes = STANDARD.decode(input.package)?;
    let (mut info, files) = package::open(&bytes, Some(&input.trusted))?;
    info["values"] = json!(package::evaluate(&files, &input.data)?);
    Ok(info)
}

fn check(dir: &Path) -> Result<Value> {
    let files = package::load(dir)?;
    // Dry runs use a throwaway key and never need a trusted publisher or real secret.
    let key = Ed25519KeyPair::from_seed_unchecked(&[0; 32]).unwrap();
    let bytes = package::pack(files, &key)?;
    let (_, files) = package::open(&bytes, None)?;
    let fixture: Value = serde_json::from_slice(&fs::read(dir.join("fixture.json"))?)?;
    let values = json!(package::evaluate(&files, &fixture["data"])?);
    ensure!(
        values == fixture["expected"],
        "Fixture mismatch. Computed {values}"
    );
    // Every panel must tolerate a completely missing sample.
    ensure!(
        package::evaluate(&files, &Value::Null)?
            .iter()
            .all(Option::is_none),
        "Missing values must stay missing"
    );
    Ok(values)
}
fn new_project(name: &str, wasm: bool) -> Result<()> {
    ensure!(
        name.starts_with(|c: char| c.is_ascii_lowercase())
            && name.len() <= 48
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        "Use a lower-case project name"
    );
    let root = Path::new(name);
    fs::create_dir(root)?;
    for (file, contents) in [
        ("manifest.json", include_str!("../starter/manifest.json")),
        (
            "config.schema.json",
            include_str!("../starter/config.schema.json"),
        ),
        ("panels.json", include_str!("../starter/panels.json")),
        ("fixture.json", include_str!("../starter/fixture.json")),
        ("LICENSE", include_str!("../starter/LICENSE")),
        ("metric.rs", include_str!("../starter/metric.rs")),
    ] {
        let mut text = contents.replace("system-example", name);
        if wasm && file.ends_with(".json") {
            let mut value: Value = serde_json::from_str(&text)?;
            match file {
                "manifest.json" => {
                    value["name"] = json!("Memory and requests");
                    value["permissions"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("wasm.compute"));
                }
                "panels.json" => {
                    value[0] = json!({"label":"Memory used","unit":"%",
                    "inputs":["/memoryUsed","/memoryTotal"],"transform":true})
                }
                "fixture.json" => value["expected"][0] = json!(50.0),
                _ => {}
            }
            text = serde_json::to_string_pretty(&value)? + "\n";
        }
        fs::write(root.join(file), text)?;
    }
    Ok(())
}
fn keygen(path: &str) -> Result<String> {
    let key = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("Key generation failed"))?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(key.as_ref())?;
    Ok(encode(
        Ed25519KeyPair::from_pkcs8(key.as_ref())
            .unwrap()
            .public_key()
            .as_ref(),
    ))
}
fn run() -> Result<()> {
    let a: Vec<String> = env::args().skip(1).collect();
    let args: Vec<_> = a.iter().map(String::as_str).collect();
    match args.as_slice(){
        ["--version"|"-V"]=>println!("pinghub-plugin {} ({})",env!("CARGO_PKG_VERSION"),option_env!("PINGHUB_BUILD_ID").unwrap_or("local")),
        ["new",name]=>new_project(name,false)?,
        ["new",name,"--wasm"]=>new_project(name,true)?,
        ["keygen",file]=>println!("{}",keygen(file)?),
        ["public-key",file]=>println!("{}",encode(key(file)?.public_key().as_ref())),
        ["test"|"dev",dir]=>println!("Fixture passed: {}",check(Path::new(dir))?),
        ["pack",dir,keyfile,dest]=>{
            check(Path::new(dir))?;
            let bytes=package::pack(package::load(Path::new(dir))?,&key(keyfile)?)?;
            let (info,_)=package::open(&bytes,None)?;
            fs::OpenOptions::new().write(true).create_new(true).open(dest)?.write_all(&bytes)?;
            println!("{}",serde_json::to_string_pretty(&info)?)
        }
        ["inspect",file]=>{
            ensure!(fs::metadata(file)?.len()<=package::LIMIT as u64,"Package exceeds 512 KiB");
            println!("{}",serde_json::to_string_pretty(&package::open(&fs::read(file)?,None)?.0)?)
        }
        _=>bail!("Usage: pinghub-plugin new NAME [--wasm] | keygen PRIVATE.key | public-key PRIVATE.key | dev DIR | test DIR | pack DIR PRIVATE.key OUTPUT.phplug | inspect FILE"),
    }
    Ok(())
}
fn key(path: &str) -> Result<Ed25519KeyPair> {
    Ed25519KeyPair::from_pkcs8(&fs::read(path).context("Read publisher key")?)
        .map_err(|_| anyhow::anyhow!("Invalid publisher key"))
}
fn main() -> Result<()> {
    if env::args().nth(1).as_deref() == Some("--worker") {
        let reply = match worker() {
            Ok(data) => json!({"result":data}),
            Err(e) => json!({"error":e.to_string().chars().take(200).collect::<String>()}),
        };
        println!("{reply}");
        return Ok(());
    }
    run()
}
