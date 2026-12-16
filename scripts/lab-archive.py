"""Select a locally built, unsigned rehearsal archive for the live server tests."""
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import tarfile
import tomllib

from release_signature import receipt_bytes, stem

root = Path(__file__).resolve().parents[1]
folder = Path(sys.argv[1]).resolve()
revision = os.environ["PINGHUB_BUILD_ID"]
version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
machine = platform.system().lower() + "-" + platform.machine().lower()
name = stem(version, revision, machine)
archive = folder / (name + ".tar.gz")
if (folder / (archive.name + ".sha256")).read_bytes() != receipt_bytes(archive):
    sys.exit("Archive checksum mismatch")
dest = folder / "extracted"
dest.mkdir()
with tarfile.open(archive) as bundle:
    bundle.extractall(dest, filter="data")
release = dest / name
manifest = json.loads((release / "manifest.json").read_bytes())
if (manifest["version"], manifest["revision"], manifest["platform"]) != (version, revision, machine):
    sys.exit("Wrong package for this run")
for filename, digest in manifest["files"].items():
    if hashlib.sha256((release / filename).read_bytes()).hexdigest() != digest:
        sys.exit("Package file mismatch: " + filename)
daemon = release / ("pinghubd.exe" if os.name == "nt" else "pinghubd")
print(f"Testing {archive.name} on {platform.platform()}", file=sys.stderr)
print(f"PINGHUB_BIN={daemon}")
