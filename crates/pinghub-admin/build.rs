fn main() {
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
