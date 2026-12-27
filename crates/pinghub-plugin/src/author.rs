use super::*;
use sha2::{Digest, Sha256};

pub fn feed(name: &str) -> Result<()> {
    new_project(name, false)?;
    let root = Path::new(name);
    for (file, text) in [
        ("manifest.json", include_str!("../feed/manifest.json")),
        ("panels.json", include_str!("../feed/panels.json")),
        ("fixture.json", include_str!("../feed/fixture.json")),
    ] {
        fs::write(
            root.join(file),
            text.replace("example.queue", &format!("local.{name}")),
        )?;
    }
    fs::remove_file(root.join("metric.rs"))?;
    fs::create_dir(root.join("fixtures"))?;
    for (case, value) in [
        ("missing", Value::Null),
        ("wrong-type", json!("unknown")),
        ("zero", json!(0)),
    ] {
        let data = json!({"queued":value,"oldestWaitSeconds":value,"failedLastFiveMinutes":value,"workersReady":value});
        let expected = if case == "zero" {
            json!([0.0, 0.0, 0.0, 0.0])
        } else {
            json!([null, null, null, null])
        };
        fs::write(
            root.join(format!("fixtures/{case}.json")),
            serde_json::to_vec_pretty(&json!({"data":data,"expected":expected}))?,
        )?;
    }
    fs::write(root.join("README.md"),format!("# {name}\n\nEdit manifest.json and panels.json. The feed file is local.{name}.json. Keep credentials out of it. From the parent directory run pinghub-plugin test {name} --json then pinghub-plugin preview {name}. See docs/plugins.md for signing and installation.\n"))?;
    Ok(())
}

pub fn fixtures(dir: &Path) -> Result<Value> {
    Ok(checked_source(dir)?.0)
}

// The exact files that pass fixture evaluation are the files we sign.
pub fn checked_source(dir: &Path) -> Result<(Value, package::Files)> {
    let files = package::load(dir)?;
    let key = Ed25519KeyPair::from_seed_unchecked(&[0; 32]).unwrap();
    let (info, files) = package::open(&package::pack(files, &key)?, None)?;
    let mut cases = vec![dir.join("fixture.json")];
    let sub = dir.join("fixtures");
    if sub.try_exists()? {
        ensure!(
            sub.symlink_metadata()?.is_dir(),
            "Expected a fixtures directory"
        );
        for file in fs::read_dir(sub)? {
            let path = file?.path();
            if path.extension().is_some_and(|e| e == "json") {
                ensure!(cases.len() < 65, "At most 64 additional fixtures");
                cases.push(path);
            }
        }
        cases[1..].sort();
    }
    let mut results = vec![];
    for path in cases {
        let case = path.strip_prefix(dir)?.to_string_lossy();
        let input = pinghub_private::read_author_input(&path, 65536)
            .with_context(|| format!("{case}: expected a regular fixture up to 64 KiB"))?;
        let f: Value =
            serde_json::from_slice(&input).with_context(|| format!("{case}: invalid JSON"))?;
        ensure!(f.get("data").is_some(), "{case}: missing data");
        let values = package::evaluate(&files, &f["data"])
            .with_context(|| format!("{case}: evaluation failed"))?;
        let expected = f["expected"]
            .as_array()
            .context(format!("{case}: missing expected array"))?;
        ensure!(
            values.len() == expected.len(),
            "{case}: expected one result per panel"
        );
        for (i, (v, e)) in values.iter().zip(expected).enumerate() {
            ensure!(
                (e.is_null() || e.is_number()) && *v == e.as_f64(),
                "{case}: expected[{i}] for {} differs. Computed {v:?}",
                info["panels"][i]["label"]
            );
        }
        results.push(json!({"case":case,"values":values}));
    }
    ensure!(
        package::evaluate(&files, &Value::Null)?
            .iter()
            .all(Option::is_none),
        "Missing values must stay missing"
    );
    Ok((
        json!({"manifest":info["manifest"],"panels":info["panels"],"cases":results}),
        files,
    ))
}

pub fn inspect(path: &str) -> Result<Value> {
    Ok(open_signed(path)?.0)
}

fn open_signed(path: &str) -> Result<(Value, package::Files)> {
    let bytes = pinghub_private::read_author_input(Path::new(path), package::LIMIT)
        .context("Expected a regular package up to 512 KiB")?;
    let (mut info, files) = package::open(&bytes, None)?;
    info["fingerprint"] = json!(format!(
        "{:x}",
        Sha256::digest(STANDARD.decode(info["publisher"].as_str().unwrap())?)
    ));
    Ok((info, files))
}

pub fn compare(dir: &str, path: &str) -> Result<Value> {
    let (info, files) = open_signed(path)?;
    ensure!(
        package::load(Path::new(dir))? == files,
        "Source files differ from signed package"
    );
    Ok(info)
}

pub fn preview(dir: &str) -> Result<()> {
    let f = fixtures(Path::new(dir))?;
    let data = serde_json::to_string(&f)?.replace('<', "\\u003c");
    let dest = Path::new(dir).join("preview.html");
    let html = include_str!("preview.html").replace("PH_FIXTURES", &data);
    match dest.symlink_metadata() {
        Ok(m) => ensure!(m.is_file(), "Expected a regular preview file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    pinghub_private::write_atomic(&dest, html.as_bytes())?;
    println!("{}", dest.display());
    Ok(())
}
