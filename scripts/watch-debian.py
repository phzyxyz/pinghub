"""Compare release source-package records with Debian. No automatic waivers."""
import argparse
import json
from pathlib import Path
import sys
from urllib.request import urlopen

BASELINE = Path(__file__).resolve().parents[1] / "release" / "debian-review.json"
TRACKER = "https://security-tracker.debian.org/tracker/data/json"


def inventory(db, packages, series):
    result = {}
    for source in packages:
        pending = {}
        for cve, advisory in db[source].items():
            state = advisory.get("releases", {}).get(series)
            if state and state.get("status") != "resolved":
                pending[cve] = {k: state[k] for k in ("status", "urgency", "nodsa", "nodsa_reason",
                                                       "fixed_version", "repositories") if k in state}
        result[source] = pending
    return result


def changes(before, after):
    for package, old in before.items():
        new = after[package]
        for identifier in sorted(old.keys() | new.keys()):
            if old.get(identifier) != new.get(identifier):
                kind = "added" if identifier not in old else "removed" if identifier not in new else "changed"
                yield f"{package} {identifier} {kind}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", type=Path, help="Local Debian tracker JSON for an offline check")
    args = parser.parse_args()
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    with args.file.open("rb") if args.file else urlopen(TRACKER, timeout=90) as response:
        db = json.load(response)
    before = baseline["sources"]
    after = inventory(db, before, baseline["suite"])
    print("Source records reviewed for", baseline["image"], sum(map(len, before.values())))
    delta = list(changes(before, after))
    if delta:
        for change in delta:
            print(change)
        sys.exit("Review Debian changes and rescan the signed images. Never update this baseline automatically.")


if __name__ == "__main__":
    main()
