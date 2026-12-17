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
    current = (ROOT / 'deploy/Dockerfile').read_bytes()
    # Freeze everything through the tagged UI and Rust builds. Only the
    # operating system, HTTP client and container launcher come from packaging.
    boundary = b'RUN --mount=type=bind,from=ui,source=/ui,target=/src/ui python3 scripts/release_notices.py /notices\n'
    if (source.count(boundary) != 1 or current.count(boundary) != 1
            or source.partition(boundary)[0] != current.partition(boundary)[0]):
        raise ValueError('Review changes to the application build before packaging')
    return current


def context(rev, destination):
    dockerfile = recipe(rev)
    with tarfile.open(fileobj=io.BytesIO(git('archive', rev))) as source, \
            tarfile.open(destination, 'x') as archive:
        for item in source:
            item.pax_headers = {}  # Do not turn Git global comments into leading per-file headers.
            stream = source.extractfile(item) if item.isfile() else None
            if item.name in ('deploy/Dockerfile', 'deploy/entrypoint.sh', 'docs/docker-release.md'):
                data = dockerfile if item.name == 'deploy/Dockerfile' else (ROOT / item.name).read_bytes()
                item.size = len(data)
                stream = io.BytesIO(data)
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
