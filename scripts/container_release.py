"""Prepare a single-layer runtime from an immutable application tag."""
import argparse
import io
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def recipe(rev):
    if not re.fullmatch(r'[0-9a-f]{40}', rev):
        raise ValueError('Use the full application revision')
    source = git('show', rev + ':deploy/Dockerfile')
    stages = re.findall(rb'^FROM (\S+)', source, re.M)
    if len(stages) != 3 or not stages[-1].startswith(b'debian:trixie-slim@sha256:'):
        raise ValueError('Review the release stage and source collector for this Dockerfile')
    return source + (ROOT / 'deploy/Dockerfile.release').read_bytes()


def context(rev, destination):
    dockerfile = recipe(rev)
    with tarfile.open(fileobj=io.BytesIO(git('archive', rev))) as source, \
            tarfile.open(destination, 'x') as archive:
        for item in source:
            item.pax_headers = {}  # Do not turn Git global comments into leading per-file headers.
            stream = source.extractfile(item) if item.isfile() else None
            if item.name == 'deploy/Dockerfile':
                item.size = len(dockerfile)
                stream = io.BytesIO(dockerfile)
            archive.addfile(item, stream)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('revision')
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    version = tomllib.loads(git('show', args.revision + ':Cargo.toml').decode())['workspace']['package']['version']
    if git('rev-parse', 'v' + version + '^{commit}').decode().strip() != args.revision:
        raise SystemExit('Application revision must match the release tag')
    context(args.revision, args.destination)
    print('Release build context', version, args.revision)
