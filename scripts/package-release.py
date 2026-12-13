"""Package previously validated locked binaries without publishing them."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tarfile
import tempfile

root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser()
parser.add_argument("out", type=Path)
parser.add_argument("--signing-key", type=Path)
args = parser.parse_args()
revision = os.environ["PINGHUB_BUILD_ID"]
if not re.fullmatch("[a-f0-9]{40}", revision):
    raise SystemExit("Use the complete reviewed source commit for PINGHUB_BUILD_ID.")
target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")) / "release"
args.out.mkdir(exist_ok=True, parents=True)
machine = platform.system().lower() + "-" + platform.machine().lower()
stem = "pinghub-" + revision[:12] + "-" + machine
out = args.out / (stem + ".tar.gz")
files = {}
suffix = ".exe" if os.name == "nt" else ""
binaries = [name + suffix for name in ("pinghubd", "pinghubctl", "pinghub-plugin")]
for name in binaries:
    exe = target / name
    info = subprocess.check_output([str(exe), "--version"], text=True)
    if revision not in info:
        raise SystemExit("Build identifier mismatch in " + name)
    files[name] = exe.read_bytes()
# Only ship reviewed files. A publisher's working directory may also contain keys.
for name in (
    "README.md", "LICENSE", "CHANGELOG.md", "config.server.yaml", "scripts/publish.py",
    "docs/first-use.md", "docs/operations.md", "docs/cicd-switch.md", "docs/docker-discovery.md",
    "docs/deployment-plan.md", "docs/deployment-validation.md", "docs/stabilization.md",
    "docs/stabilization-validation.md", "docs/stabilization-performance.json", "docs/plugins.md",
    "plugins/hostinger/manifest.json", "plugins/hostinger/config.schema.json",
    "plugins/hostinger/fixture.json", "plugins/hostinger/panels.json", "plugins/hostinger/LICENSE",
):
    files[name] = (root / name).read_bytes()
cargo = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"], cwd=root))
packages = [{"name": p["name"], "version": p["version"], "license": p["license"], "ecosystem": "cargo"}
            for p in cargo["packages"] if p["source"]]
for name, dep in json.loads((root / "ui/package-lock.json").read_text())["packages"].items():
    if name:
        packages.append({"name": name.split("node_modules/")[-1], "version": dep["version"],
                         "license": dep.get("license"), "ecosystem": "npm", "dev": dep.get("dev", False)})
files["dependencies.json"] = json.dumps(packages, sort_keys=True, indent=2).encode()
for package in cargo["packages"]:
    if not package["source"]:
        continue
    folder = Path(package["manifest_path"]).parent
    for entry in folder.iterdir():
        if entry.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")) and entry.is_file():
            files["licenses/" + package["name"] + "-" + package["version"] + "/" + entry.name] = entry.read_bytes()
for name in ["react", "react-dom", "scheduler"]:
    license_file = root / "ui/node_modules" / name / "LICENSE"
    if license_file.is_file():
        files["licenses/" + name + "/LICENSE"] = license_file.read_bytes()
def sha(data):
    return hashlib.sha256(data).hexdigest()
metadata = {"revision": revision, "platform": machine, "rustc": subprocess.check_output(["rustc", "-V"], text=True).strip(),
            "inputs": {name: sha((root / name).read_bytes()) for name in ["Cargo.lock", "ui/package-lock.json"]},
            "files": {name: sha(data) for name, data in files.items()}}
files["manifest.json"] = json.dumps(metadata, sort_keys=True, indent=2).encode()
with out.open("xb") as dest, gzip.GzipFile(fileobj=dest, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as archive:
    for name, data in sorted(files.items()):
        info = tarfile.TarInfo(stem + "/" + name)
        info.size = len(data)
        info.mode = 0o755 if name in binaries else 0o644
        archive.addfile(info, io.BytesIO(data))
receipt = Path(str(out) + ".sha256")
# Write identical LF-terminated bytes on every host before optional signing.
# Some Unix checksum readers treat a Windows CR as part of the filename.
receipt.write_bytes((sha(out.read_bytes()) + "  " + out.name + "\n").encode("utf-8"))
if args.signing_key:
    subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(args.signing_key), "-out", str(receipt) + ".sig", str(receipt)], check=True)
with tempfile.TemporaryDirectory() as tmp, tarfile.open(out) as archive:
    archive.extractall(tmp, filter="data")
    for name, expected in metadata["files"].items():
        if sha((Path(tmp) / stem / name).read_bytes()) != expected:
            raise SystemExit("Archive verification failed for " + name)
    for name in binaries:
        subprocess.run([str(Path(tmp) / stem / name), "--version"], check=True)
    # Exercise the documented offline example using only the extracted files.
    subprocess.run([str(Path(tmp) / stem / ("pinghub-plugin" + suffix)), "test", "plugins/hostinger"],
                   cwd=Path(tmp) / stem, check=True)
print(receipt.read_text().strip())
