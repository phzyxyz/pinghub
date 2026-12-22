"""Check dependency and embedded dashboard features used for releases."""
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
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
