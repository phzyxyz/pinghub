#!/usr/bin/env python3
"""Check the offline Pingora snapshot or import one reviewed fork commit."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
TREE = ROOT / "crates/upstream"
PIN = TREE / "snapshot.json"
CRATES = ["pingora-" + s for s in ("core", "http", "pool", "proxy", "rustls", "timeout")]
REFERENCE = "ebf4bd67ca1a0c70caed46c83cfccef9a13ec046"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def digest(files):
    h = hashlib.sha256()
    for path, data in sorted(files.items()):
        h.update(path.encode("utf-8") + b"\0" + hashlib.sha256(data).digest())
    return h.hexdigest()


def read_tree():
    items = {}
    for name in CRATES:
        root = TREE / name
        require(root.is_dir() and not root.is_symlink(), f"Invalid directory {root}")
        for path in root.rglob("*"):
            require(not path.is_symlink(), f"Unexpected symlink {path}")
            if path.is_file():
                key = path.relative_to(TREE).as_posix()
                require((path.parent == root and path.name in ("Cargo.toml", "LICENSE"))
                        or (key.startswith(name + "/src/") and path.suffix == ".rs"),
                        f"Unexpected file {path}")
                items[key] = path.read_bytes()
        for suffix in ("Cargo.toml", "LICENSE", "src/lib.rs"):
            require(name + "/" + suffix in items, f"Missing {name}/{suffix}")
    return items


def checksums(files):
    return {name: digest({p: b for p, b in files.items() if p.startswith(name + "/")})
            for name in CRATES}


def check():
    pin = json.loads(PIN.read_bytes())
    require(re.fullmatch("[0-9a-f]{40}", pin["commit"]), "Expected a full commit")
    require(pin["reference"] == REFERENCE, "Review the change of fork lineage")
    require(not PIN.is_symlink() and not TREE.is_symlink(), "Refusing redirected snapshot")
    require({p.name for p in TREE.glob("pingora-*")} == set(CRATES), "Unexpected crate list")
    installed = read_tree()
    require(checksums(installed) == pin["sha256"], "Pingora snapshot differs from its pin")
    print("Verified", pin["commit"], len(installed), "files")
    return installed


def import_snapshot(repo, commit):
    require(re.fullmatch("[0-9a-f]{40}", commit), "Specify a full fork commit ID")
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", repo, *args])
    git("merge-base", "--is-ancestor", REFERENCE, commit)
    review = json.loads(git("show", commit + ":maintenance/review.json"))
    require(review["reference"] == REFERENCE, "Unexpected reference")
    git("merge-base", "--is-ancestor", review["base"], commit)
    for rev in review["backports"]:
        git("merge-base", "--is-ancestor", rev, review["reviewed"])
    current = check()
    paths = [name + "/" + sub for name in CRATES for sub in ("src", "LICENSE")]
    archive = git("archive", "--format=tar", commit, "--", *paths)
    incoming = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for item in tar:
            if item.isdir():
                continue
            key = item.name
            require(item.isfile() and key in current and key not in incoming
                    and not key.endswith("/Cargo.toml"), f"Review new or unsafe file {key}")
            incoming[key] = tar.extractfile(item).read()
    expected = {k for k in current if not k.endswith("/Cargo.toml")}
    require(set(incoming) == expected, "File set changed. Review additions and removals manually")
    for k in expected:
        if k.endswith("/LICENSE"):
            require(incoming[k] == current[k], f"Review license change for {k}")
    # A reviewed update may change the Cargo dependency graph. Keep the
    # packaging manifests local and show manifest diffs for manual review.
    before = json.loads(PIN.read_bytes())["commit"]
    git("merge-base", "--is-ancestor", before, commit)
    diff = git("diff", "--no-ext-diff", "--no-textconv", before, commit, "--",
               "Cargo.toml", *(n + "/Cargo.toml" for n in CRATES))
    require(not diff, "Fork manifests changed. Reconcile the dependency graph and pin manually")
    pin = {k: review[k] for k in ("base", "reference", "reviewed", "backports")}
    pin.update(commit=commit, sha256=checksums({**current, **incoming}))
    for path, data in incoming.items():
        if data != current[path]:
            (TREE / path).write_bytes(data)
    PIN.write_bytes((json.dumps(pin, sort_keys=True, indent=2) + "\n").encode())
    check()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("check")
    update = commands.add_parser("import")
    update.add_argument("repo", type=Path)
    update.add_argument("commit")
    options = parser.parse_args()
    if options.action == "check":
        check()
    else:
        import_snapshot(options.repo, options.commit)
