fn main() {
    let bundle = "src/plugins/bundled.json";
    println!("cargo:rerun-if-changed={bundle}");
    let bytes = match std::fs::read(bundle) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => b"[]".to_vec(),
        Err(e) => panic!("Cannot read bundled monitors: {e}"),
    };
    assert!(bytes.len() <= 256 * 1024);
    std::fs::write(
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("bundled.json"),
        bytes,
    )
    .unwrap();
    println!("cargo:rerun-if-env-changed=PINGHUB_BUILD_ID");
    let id = std::env::var("PINGHUB_BUILD_ID").unwrap_or_else(|_| "local".into());
    println!("cargo:rustc-env=PINGHUB_BUILD_ID={id}");
    println!("cargo:rerun-if-changed=../../ui/dist");
    println!("cargo:rerun-if-changed=../../Cargo.lock");
    let lock = include_str!("../../Cargo.lock");
    let pingora = lock
        .split("[[package]]")
        .find(|entry| entry.lines().any(|line| line == "name = \"pingora-core\""))
        .and_then(|entry| {
            entry.lines().find_map(|line| {
                line.strip_prefix("version = \"")
                    .and_then(|rest| rest.strip_suffix('"'))
            })
        })
        .expect("Pingora version in Cargo.lock");
    println!("cargo:rustc-env=PINGHUB_PINGORA_VERSION={pingora}");
}
