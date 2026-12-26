"""Offline only. The caller supplies a separate plugin signing identity."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument('tool', type=Path)
p.add_argument('private_key', type=Path)
args = p.parse_args()
target = Path('crates/pinghub-admin/src/plugins/bundled.json')
if target.exists():
    raise SystemExit("Review and move the previous bundle before replacing it")
items = []
with tempfile.TemporaryDirectory() as tmp:
    for name in ['system', 'backup', 'hostinger', *json.loads(Path('plugins/operations/catalog.json').read_text())]:
        output = Path(tmp) / (name + '.phplug')
        info = json.loads(subprocess.check_output([args.tool, "pack", "plugins/"+name, args.private_key, output]))
        items.append(dict(manifest=info['manifest'], publisher=info['publisher'], digest=info['digest'],
                          package=base64.b64encode(output.read_bytes()).decode()))
target.write_text(json.dumps(items, indent=2)+'\n')
