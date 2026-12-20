"""Collect the same offline notices for native archives and container images."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LOCAL_PINGORA = {"pingora-core", "pingora-http", "pingora-pool", "pingora-proxy", "pingora-rustls", "pingora-timeout"}
PREFIXES = ("LICENSE", "LICENCE", "COPYING", "UNLICENSE", "NOTICE", "COPYRIGHT", "AUTHORS")
# These packages offer Apache-2.0 but omit the text from their published crates.
APACHE = {
    "asn1-rs-impl-0.2.0", "jni-0.22.4", "jni-macros-0.22.4", "jni-sys-macros-0.4.1",
    "kbkdf-0.1.0-rc.1", "r-efi-5.3.0", "r-efi-6.0.0", "rustls-platform-verifier-android-0.2.0",
    "wasmi-2.0.6", "wasmi_collections-2.0.6", "wasmi_core-2.0.6", "wasmi_ir-2.0.6",
    "wasmparser-0.228.0",
}


def checked_bytes(path):
    if path.is_symlink() or not path.is_file() or not (data := path.read_bytes()).strip():
        raise ValueError(f"Missing or invalid release notice {path}")
    return data


def cargo_notices(package, checksum, files):
    folder = Path(package["manifest_path"]).parent
    key = package["name"] + "-" + package["version"]
    license_id = package["license"]
    if package["source"] != REGISTRY or folder.name != key or not license_id:
        raise ValueError(f"Review source and license for {key}")
    row = dict(ecosystem="cargo", name=package["name"], version=package["version"],
               license=license_id, notices=[])
    # Read the actual locked registry archive. Never sweep a developer's working directory.
    data = (folder.parents[2] / "cache" / folder.parent.name / (key + ".crate")).read_bytes()
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError(f"Cargo archive checksum mismatch for {key}")
    mpl = license_id == "MPL-2.0"
    if "MPL" in license_id and not mpl:
        raise ValueError(f"Review source distribution for {key}")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            rel = PurePosixPath(member.name).relative_to(key)
            if ".." in rel.parts or "\\" in member.name or ":" in member.name:
                raise ValueError(f"Invalid notice path in {key}")
            if mpl and archive.extractfile(member).read() != (folder / rel).read_bytes():
                raise ValueError(f"Distribute the modified source of {key} before releasing")
            if rel.name.upper().startswith(PREFIXES):
                path = "licenses/" + member.name
                files[path] = archive.extractfile(member).read()
                row["notices"].append(path)
        if key == "qrcodegen-1.8.0":
            source = archive.extractfile(key + "/src/lib.rs").read()
            header, end, _ = source.partition(b"*/")
            if not end or b"Project Nayuki" not in header or b"Permission is hereby granted" not in header:
                raise ValueError("Review the QR code library's embedded notice")
            path = f"licenses/{key}/LICENSE"
            files[path] = header + end + b"\n"
            row["notices"].append(path)
    if mpl:
        path = f"licenses/sources/{key}.crate"
        files[path] = data
        row.update(sourceArchive=path, sha256=checksum)
        row["notices"].append("licenses/MPL-2.0.txt")
    elif key in APACHE and "Apache-2.0" in license_id:
        row["notices"].append("LICENSE")
    elif key in {"alloc-stdlib-0.2.4", "valuable-0.1.1"}:
        path = f"licenses/{key}.txt"
        files[path] = checked_bytes(ROOT / path)
        row["notices"].append(path)
    if not any(PurePosixPath(p).name.upper().startswith(("LICEN", "COPYING", "UNLICENSE"))
               or p.endswith(".txt") for p in row["notices"]):
        raise ValueError(f"Review missing license text for {key}")
    return row


def npm_notices(ui, files):
    packages = json.loads((ui / "package-lock.json").read_bytes())["packages"]
    for path, dep in packages.items():
        if not path:
            continue
        name = path.split("node_modules/")[-1]
        row = dict(ecosystem="npm", name=name, version=dep["version"],
                   license=dep.get("license"), dev=dep.get("dev", False))
        if not row["dev"]:
            if path not in {"node_modules/react", "node_modules/react-dom", "node_modules/scheduler"}:
                raise ValueError(f"Review new dashboard dependency {path}")
            installed = json.loads((ui / path / "package.json").read_bytes())
            if (installed["name"], installed["version"], installed["license"]) != (name, row["version"], "MIT") or row["license"] != "MIT":
                raise ValueError(f"Check the locked version and license for {name}")
            notice = f"licenses/{name}/LICENSE"
            files[notice] = checked_bytes(ui / path / "LICENSE")
            row["notices"] = [notice]
        yield row


def local_pingora_notices(packages, files):
    # Cargo gives path dependencies a null source. Keep the six vendored
    # dependencies visible and fail if a registry update bypassed a patch.
    by_id = {p["id"]: p for p in packages["packages"]}
    resolved = {n["id"]: set(n["dependencies"]) for n in packages["resolve"]["nodes"]}
    core, = (p for p in by_id.values() if p["name"] == "pingora-core")
    pingora, = (p for p in by_id.values() if p["name"] == "pinghub-proxy")
    for name in sorted(LOCAL_PINGORA):
        parent = pingora if name in {"pingora-core", "pingora-proxy"} else core
        package, = (p for p in by_id.values() if p["name"] == name)
        folder = ROOT / "crates" / "upstream" / name
        if (package["source"] is not None or package["license"] != "Apache-2.0"
                or package["version"] != core["version"]
                or package["id"] not in resolved[parent["id"]]
                or Path(package["manifest_path"]).resolve() != (folder / "Cargo.toml").resolve()):
            raise ValueError(f"Review local Pingora patch for {name}")
        path = f"licenses/{name}-{package['version']}/LICENSE"
        files[path] = checked_bytes(folder / "LICENSE")
        yield dict(ecosystem="cargo", name=name, version=package["version"],
                   license=package["license"], notices=[path], modified=True)


def collect():
    files = {p: checked_bytes(ROOT / p) for p in
             ("LICENSE", "NOTICE", "TRADEMARKS.md", "THIRD_PARTY.md", "licenses/MPL-2.0.txt")}
    cargo = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT))
    with (ROOT / "Cargo.lock").open("rb") as f:
        checksums = {(p["name"], p["version"]): p["checksum"] for p in tomllib.load(f)["package"]
                     if p.get("source") == REGISTRY}
    packages = [cargo_notices(p, checksums[p["name"], p["version"]], files)
                for p in cargo["packages"] if p["source"]]
    packages.extend(local_pingora_notices(cargo, files))
    packages.extend(npm_notices(ROOT / "ui", files))
    files["dependencies.json"] = json.dumps(packages, sort_keys=True, indent=2).encode()
    rust = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()) / "share/doc/rust"
    files["licenses/rust/COPYRIGHT-library.html"] = checked_bytes(rust / "COPYRIGHT-library.html")
    for path in (rust / "licenses").glob("*.txt"):
        files["licenses/rust/licenses/" + path.name] = checked_bytes(path)
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output
    for name, data in collect().items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(data)
