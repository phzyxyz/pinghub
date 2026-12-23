//! Local developer CLI and one-shot monitor worker. No sockets or daemon privileges needed.
mod author;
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
    trusted: Option<Vec<String>>,
    data: Value,
}

fn worker() -> Result<Value> {
    let mut raw = Vec::new();
    std::io::stdin().take(1_200_001).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 1_200_000, "Request exceeds worker budget");
    let input: Invocation = serde_json::from_slice(&raw)?;
    let bytes = STANDARD.decode(input.package)?;
    let (mut info, files) = package::open(&bytes, input.trusted.as_deref())?;
    if input.data.is_null() {
        info["values"] = json!(vec![Value::Null; info["panels"].as_array().unwrap().len()]);
        return Ok(info);
    }
    ensure!(
        input.trusted.is_some(),
        "Execution requires a trusted publisher"
    );
    info["values"] = json!(package::evaluate(&files, &input.data)?);
    Ok(info)
}

fn check(dir: &Path) -> Result<Value> {
    Ok(author::fixtures(dir)?["cases"][0]["values"].clone())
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
    fs::create_dir(root.join(".vscode"))?;
    let mut associations = vec![];
    for (name, file, contents) in [
        (
            "config",
            "config.schema.json",
            include_str!("../../../plugins/schemas/config.json"),
        ),
        (
            "panels",
            "panels.json",
            include_str!("../../../plugins/schemas/panels.json"),
        ),
        (
            "manifest",
            "manifest.json",
            include_str!("../../../plugins/schemas/manifest.json"),
        ),
    ] {
        let path = format!(".vscode/{name}.json");
        fs::write(root.join(&path), contents)?;
        associations.push(json!({"fileMatch":[file],"url":format!("./{path}")}));
    }
    fs::write(
        root.join(".vscode/settings.json"),
        serde_json::to_vec_pretty(&json!({"json.schemas":associations}))?,
    )?;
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
        ["new",name,"--source","feed"]=>author::feed(name)?,
        ["preview",dir]=>author::preview(dir)?,
        ["lint",dir] | ["test",dir,"--json"]=>{
            match author::fixtures(Path::new(dir)){
                Ok(report)=>println!("{report}"),
                Err(e)=>{println!("{}",json!({"error":format!("{e:#}")}));bail!("Invalid package or fixtures")}
            }
        }
        ["compare",dir,file]=>println!("{}",author::compare(dir,file)?),
        ["diff",a,b]=>{
            let old=author::inspect(a)?;
            let next=author::inspect(b)?;
            let mut changes=json!({});
            for field in ["manifest","publisher","defaults","panels","digest"]{
                if old[field]!=next[field]{changes[field]=json!({"from":old[field],"to":next[field]});}
            }
            println!("{changes}");
        }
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
            println!("{}",serde_json::to_string_pretty(&author::inspect(file)?)?)
        }
        _=>bail!("Usage: pinghub-plugin new NAME [--wasm | --source feed] | keygen PRIVATE.key | public-key PRIVATE.key | dev DIR | test DIR [--json] | preview DIR | lint DIR | compare DIR FILE | diff OLD NEW | pack DIR PRIVATE.key OUTPUT.phplug | inspect FILE"),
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
