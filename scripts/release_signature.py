"""Sign a reviewed Pinghub receipt locally or verify a download before extraction."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "release/pinghub-release.pub"
FINGERPRINT = "c99dd35c11809474362ad9dec701bf629bed7f7ef512589ddc24d89d061ccfc8"


def validate_version(version, revision):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?", version):
        raise ValueError("Expected a release version such as 0.1.0-rc.3")
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Expected a full lowercase Git revision")


def stem(version, revision, platform):
    validate_version(version, revision)
    if not re.fullmatch("[a-z0-9_]+-[a-z0-9_]+(?:-docker)?", platform):
        raise ValueError("Invalid platform name")
    return f"pinghub-{version}-{revision[:12]}-{platform}"


def receipt_bytes(path):
    with path.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    return f"{digest}  {path.name}\n".encode("ascii")


def write_receipt(path):
    data = receipt_bytes(path)
    with Path(str(path) + ".sha256").open("xb") as file:
        file.write(data)
    return data.decode("ascii").strip()


def small_file(path, limit):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= limit:
        raise ValueError(f"Missing or invalid file: {path.name}")
    return path.read_bytes()


def openssl(*args, data):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def authenticate(data, signature, public=PUBLIC, fingerprint=FINGERPRINT):
    # Check and use the same public key bytes, independent of PEM line endings.
    pem = small_file(public, 1024)
    der = openssl("pkey", "-pubin", "-outform", "DER", data=pem)
    if hashlib.sha256(der).hexdigest() != fingerprint:
        raise ValueError("Unexpected release key fingerprint")
    with tempfile.TemporaryDirectory() as tmp:
        key, sig = Path(tmp) / "key.der", Path(tmp) / "sig"
        key.write_bytes(der)
        sig.write_bytes(signature)
        openssl("dgst", "-sha256", "-keyform", "DER", "-verify", str(key),
                "-signature", str(sig), data=data)


def inspect_package(path, version, revision):
    """Only read metadata after signature or independent digest verification."""
    docker = path.name.endswith("-docker.tar")
    suffix, record = (".tar", "inventory.json") if docker else (".tar.gz", "manifest.json")
    if not path.name.startswith(f"pinghub-{version}-{revision[:12]}-"):
        raise ValueError("Archive name does not match the expected release version or revision")
    folder = path.name.removesuffix(suffix)
    with tarfile.open(path, "r:" if docker else "r:gz") as package:
        matches = [entry for entry in package if entry.name == f"{folder}/{record}"]
        if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= 2**20:
            raise ValueError("Expected one regular package manifest")
        metadata = json.load(package.extractfile(matches[0]))
    if not isinstance(metadata, dict) or (metadata.get("version"), metadata.get("revision")) != (version, revision):
        raise ValueError("Unexpected release version or full source revision")
    platform = metadata.get("platform")
    if not isinstance(platform, str) or docker != platform.startswith("linux/"):
        raise ValueError("Unexpected release platform")
    if docker:
        platform = platform.replace("/", "-") + "-docker"
    if path.name != stem(version, revision, platform) + suffix:
        raise ValueError("Archive name does not match its contents")


def process(path, version, revision, *, signer=None, handle=None, reviewed=None,
            public=PUBLIC, fingerprint=FINGERPRINT):
    validate_version(version, revision)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular archive")
    receipt = Path(str(path) + ".sha256")
    detached = Path(str(receipt) + ".sig")
    data = small_file(receipt, 256)
    if signer is None:
        authenticate(data, small_file(detached, 128), public, fingerprint)
    else:
        if not reviewed or not re.fullmatch("[a-f0-9]{64}", reviewed):
            raise ValueError("Supply the independently reviewed archive SHA-256")
        if detached.exists() or detached.is_symlink():
            raise FileExistsError(detached)
        if data != f"{reviewed}  {path.name}\n".encode("ascii"):
            raise ValueError("Receipt conflicts with reviewed filename or digest")
    if data != receipt_bytes(path):
        raise ValueError("Archive digest or name mismatch")
    inspect_package(path, version, revision)
    if signer is not None:
        command = [str(signer.resolve(strict=True)), "sign", str(handle.absolute())]
        signature = subprocess.run(command, input=data, stdout=subprocess.PIPE, check=True).stdout
        authenticate(data, signature, public, fingerprint)
        with detached.open("xb") as out:
            out.write(signature)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ("verify", "sign"):
        cmd = sub.add_parser(mode)
        cmd.add_argument("archive", type=Path)
        cmd.add_argument("--release", required=True)
        cmd.add_argument("--revision", required=True)
        if mode == "sign":
            cmd.add_argument("--sha256", required=True)
            cmd.add_argument("--signer", type=Path, required=True)
            cmd.add_argument("--handle", type=Path, required=True)
    args = parser.parse_args()
    kwargs = {}
    if args.mode == "sign":
        kwargs.update(signer=args.signer, handle=args.handle, reviewed=args.sha256)
    try:
        process(args.archive, args.release, args.revision, **kwargs)
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Release {args.mode} failed: {error}\n")
    print(f"{'Signed and verified' if kwargs else 'Verified'} {args.archive.name} ({args.revision})")


if __name__ == "__main__":
    main()
