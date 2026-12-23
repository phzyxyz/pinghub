"""Run after restic backup --json, then tick independently once per minute."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time


def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode='w', delete=False) as tmp:
        json.dump(data, tmp, allow_nan=False)
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


parser = argparse.ArgumentParser()
parser.add_argument("state", type=Path, help="private state file outside the feed directory")
parser.add_argument("--exit-code", type=int, help="restic exit status. Omit on timer ticks")
args = parser.parse_args()
state = json.loads(args.state.read_text()) if args.state.exists() else {}
now = int(time.time())
if args.exit_code is not None:
    summary = {}
    for line in sys.stdin:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get("message_type") == "summary":
            summary = row
    if args.exit_code == 0 and not summary.get("snapshot_id"):
        sys.exit("No completed snapshot in restic output")
    state = dict(last=now if args.exit_code == 0 else state.get("last"),
                 success=int(args.exit_code == 0),
                 sizeBytes=summary.get("total_bytes_processed"),
                 durationSeconds=summary.get("total_duration"))
    replace(args.state, state)
if not state:
    sys.exit("No completed backup attempt")
last = state.pop("last", None)
if last is not None and last <= now:
    state["ageSeconds"] = now - last
replace(Path(os.environ["PINGHUB_PLUGIN_FEEDS"]) / "org.pinghub.backup-status.json", state)
