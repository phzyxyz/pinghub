"""Check dependency and embedded dashboard features used for releases."""
import json
import re
import subprocess
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
# Published install links may intentionally lag a candidate. Check only
# examples that are inputs to building, signing or verifying this revision.
def read(name):
    return (root / name).read_text(encoding="utf-8")


version = tomllib.loads(read("Cargo.toml"))["workspace"]["package"]["version"]
lock = json.loads(read("ui/package-lock.json"))
expected = {
    "ui/package.json": [json.loads(read("ui/package.json"))["version"]],
    "ui/package-lock.json": [lock["version"], lock["packages"][""]["version"]],
    "CITATION.cff": re.findall(r'^version:\s*"([^"]+)"', read("CITATION.cff"), re.M),
    "CHANGELOG.md": re.findall(r"^## \[([0-9.]+)\]", read("CHANGELOG.md"), re.M)[:1],
    "docs/releases.md": re.findall(r"--release\s+([0-9][^\s]*)", read("docs/releases.md")),
    "docs/docker-release.md": re.findall(r"^version=(\S+)", read("docs/docker-release.md"), re.M),
}
for name, versions in expected.items():
    if not versions or set(versions) != {version}:
        raise SystemExit(f"{name} must match the workspace version {version}, found {versions}")
print("Checked candidate versions and signing examples", version)

tree = subprocess.check_output([
    "cargo", "tree", "--locked", "--offline", "--workspace", "--target", "all",
    "--edges", "normal,build,dev", "--prefix", "none", "--format", "{p}",
], cwd=root, text=True)
names = {line.split()[0] for line in tree.splitlines() if line.strip()}
required = {"pinghubd", "pingora-core", "pingora-rustls", "yaml_serde", "rustls-pki-types", "jiff"}
if missing := required - names:
    raise SystemExit(f"Incomplete release dependency graph, missing {sorted(missing)}")
if active := names & {"derivative", "rustls-pemfile", "unsafe-libyaml", "chrono"}:
    raise SystemExit(f"Review unmaintained dependencies in the active graph {sorted(active)}")
print("Checked workspace features for all targets, including build and test dependencies")

# Check the daemon alone so a test-only dependency cannot supply this feature.
daemon = subprocess.check_output([
    "cargo", "tree", "--locked", "--offline", "-p", "pinghubd",
    "--edges", "normal,build", "--prefix", "none", "--format", "{p}|{f}|",
], cwd=root, text=True)
embedders = [line.split("|")[1].split(",")
             for line in daemon.splitlines() if line.startswith("rust-embed ")]
if not embedders or any("deterministic-timestamps" not in features for features in embedders):
    raise SystemExit("Enable deterministic-timestamps for all dashboard embeds in pinghubd")
print("Checked deterministic dashboard timestamps in the daemon")
