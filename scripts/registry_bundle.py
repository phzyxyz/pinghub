"""Authenticate a pair of signed distribution bundles before registry publication."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

from release_signature import process, stem, validate_version


def check_inputs(version, revision, hashes):
    validate_version(version, revision)
    if not re.fullmatch(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)", version, re.ASCII):
        raise ValueError("Expected a stable release version without a v prefix")
    if any(not re.fullmatch("[0-9a-f]{64}", h) for h in hashes):
        raise ValueError("Expected the reviewed SHA-256 of each outer bundle")


def unpack(path, version, revision, arch, digest, destination):
    process(path, version, revision)
    if Path(str(path) + ".sha256").read_bytes() != f"{digest}  {path.name}\n".encode():
        raise ValueError(f"Unexpected {arch} bundle hash")
    # Never extract archive-supplied paths into the runner workspace.
    with tarfile.open(path, "r:") as archive:
        def member(name):
            entries = [e for e in archive if e.name == path.stem + "/" + name]
            if len(entries) != 1 or not entries[0].isfile():
                raise ValueError(f"Expected one regular {name}")
            return archive.extractfile(entries[0])

        inventory = json.load(member("inventory.json"))
        config = inventory["configDigest"]
        if (inventory["platform"] != "linux/" + arch or not re.fullmatch("sha256:[0-9a-f]{64}", config)
                or not inventory["sources"] or not inventory["upstream"]):
            raise ValueError(f"Invalid {arch} inventory")
        target = destination / (arch + ".tar")
        with member("image.tar") as source, target.open("xb") as output:
            shutil.copyfileobj(source, output)
        with target.open("rb") as image:
            if hashlib.file_digest(image, "sha256").hexdigest() != inventory["imageSha256"]:
                raise ValueError("Saved image checksum mismatch")
        (destination / (arch + ".config")).write_text(config + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("version", "revision", "amd64", "arm64"):
        parser.add_argument(option)
    args = parser.parse_args()
    hashes = (args.amd64, args.arm64)
    check_inputs(args.version, args.revision, hashes)
    repo = "https://github.com/phzyxyz/pinghub"
    tag = "v" + args.version
    refs = subprocess.check_output(["git", "ls-remote", "--exit-code", repo + ".git",
                                    "refs/tags/" + tag, "refs/tags/" + tag + "^{}"], text=True)
    revisions = {name: sha for sha, name in (line.split() for line in refs.splitlines())}
    ref = "refs/tags/" + tag
    if revisions.get(ref + "^{}", revisions.get(ref)) != args.revision:
        raise ValueError("Tag does not resolve to the reviewed revision")
    for arch, digest in zip(("amd64", "arm64"), hashes):
        path = Path(stem(args.version, args.revision, "linux-" + arch + "-docker") + ".tar")
        for suffix in (".sha256", ".sha256.sig", ""):
            name = path.name + suffix
            subprocess.run(["curl", "-qfsSL", "--proto", "=https", "--retry", "3",
                            "--max-time", "180", "-o", name, f"{repo}/releases/download/{tag}/{name}"],
                           check=True)
        unpack(path, args.version, args.revision, arch, digest, Path.cwd())
        print("Verified", path.name, digest)


if __name__ == "__main__":
    main()
