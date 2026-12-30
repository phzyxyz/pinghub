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
import tomllib

import linux_abi
from release_signature import stem as release_stem, write_receipt

from release_notices import collect

root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser()
parser.add_argument("out", type=Path)
args = parser.parse_args()
revision = os.environ["PINGHUB_BUILD_ID"]
if not re.fullmatch("[a-f0-9]{40}", revision):
    raise SystemExit("Use the complete reviewed source commit for PINGHUB_BUILD_ID.")
target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")) / "release"
args.out.mkdir(exist_ok=True, parents=True)
machine = platform.system().lower() + "-" + platform.machine().lower()
version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
stem = release_stem(version, revision, machine)
out = args.out / (stem + ".tar.gz")
for suffix_path in (".sha256", ".sha256.sig"):
    sibling = Path(str(out) + suffix_path)
    if sibling.exists() or sibling.is_symlink():
        raise FileExistsError(sibling)
files = {}
suffix = ".exe" if os.name == "nt" else ""
binaries = [name + suffix for name in ("pinghubd", "pinghubctl", "pinghub-plugin")]
requirements = {}
if platform.system() == "Linux":
    for name in binaries:
        try:
            requirements[name] = linux_abi.check_binary(target / name, platform.machine().lower())
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            raise SystemExit(f"Linux ABI check failed for {name}: {exc}") from exc
        print(f"{name} requires glibc {requirements[name]}")
for name in binaries:
    exe = target / name
    info = subprocess.check_output([str(exe), "--version"], text=True)
    if info.strip() != f"{exe.stem} {version} ({revision})":
        raise SystemExit("Build identifier mismatch in " + name)
    files[name] = exe.read_bytes()
operations = tuple(json.loads((root / "plugins/operations/catalog.json").read_text()))
if set(operations) != {"storage", "containers", "postgres", "mysql", "redis", "cloudflare", "kuma", "delivery"}:
    raise SystemExit("Review the operations catalog before packaging")
# Only ship reviewed files. A publisher's working directory may also contain keys.
for name in (
    "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "docs/runtime.md",
    "docs/releases.md", "docs/local-https.md", "release/pinghub-release.pub", "scripts/release_signature.py",
    "config.server.yaml", "scripts/publish.py",
    "docs/first-use.md", "docs/docker-release.md", "docs/operations.md", "docs/cicd-switch.md", "docs/docker-discovery.md",
    "docs/deployment-plan.md", "docs/deployment-validation.md", "docs/stabilization.md",
    "docs/stabilization-validation.md", "docs/stabilization-performance.json", "docs/plugins.md",
    "docs/operations-monitors.md", "docs/production-reliability.md",
    "plugins/operations/catalog.json", "plugins/operations/example.json", "plugins/operations/ops.py",
    "docs/operational-checks.md", "docs/monitor-review.md",
    "docs/monitor-author.md", "plugins/README.md", "plugins/backup/restic.py", "plugins/queue/write.py", "plugins/queue/write.mjs",
    *(f"plugins/{folder}/{file}" for folder in ("queue", "system", "backup", *operations) for file in ("LICENSE","manifest.json","config.schema.json","panels.json","fixture.json")),
    *(f"plugins/{folder}/fixtures/{case}.json" for folder in ("queue", "backup", *operations)
      for case in ("zero", "missing")),
    "plugins/backup/fixtures/failed.json", "plugins/backup/fixtures/wrong-type.json",
    "plugins/queue/fixtures/wrong-type.json",
    "plugins/hostinger/manifest.json", "plugins/hostinger/config.schema.json",
    "plugins/hostinger/fixture.json", "plugins/hostinger/panels.json", "plugins/hostinger/LICENSE",
):
    files[name] = (root / name).read_bytes()
files.update(collect())

def sha(data):
    return hashlib.sha256(data).hexdigest()
metadata = {"version": version, "revision": revision, "platform": machine, "rustc": subprocess.check_output(["rustc", "-V"], text=True).strip(),
            "inputs": {name: sha((root / name).read_bytes()) for name in ["Cargo.lock", "ui/package-lock.json"]},
            "files": {name: sha(data) for name, data in files.items()}}
if requirements:
    metadata["linux"] = {"glibcBaseline": linux_abi.dotted(linux_abi.BASELINE), "requiredGlibc": requirements}
files["manifest.json"] = json.dumps(metadata, sort_keys=True, indent=2).encode()
with out.open("xb") as dest, gzip.GzipFile(fileobj=dest, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as archive:
    for name, data in sorted(files.items()):
        info = tarfile.TarInfo(stem + "/" + name)
        info.size = len(data)
        info.mode = 0o755 if name in binaries else 0o644
        archive.addfile(info, io.BytesIO(data))
with tempfile.TemporaryDirectory() as tmp, tarfile.open(out) as archive:
    archive.extractall(tmp, filter="data")
    for name, expected in metadata["files"].items():
        if sha((Path(tmp) / stem / name).read_bytes()) != expected:
            raise SystemExit("Archive verification failed for " + name)
    for name in binaries:
        subprocess.run([str(Path(tmp) / stem / name), "--version"], check=True)
    # Exercise the exact offline examples from the extracted release.
    tool = Path(tmp) / stem / ("pinghub-plugin" + suffix)
    for folder in ("hostinger", "system", "queue", "backup", *operations):
        subprocess.run([str(tool), "test", "plugins/" + folder], cwd=tool.parent, check=True)
print(write_receipt(out))
