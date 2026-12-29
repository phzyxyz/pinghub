"""Transfer verified CI archives to the operator. No signing or registry access."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from release_signature import receipt_bytes


# The public key is supplied on manual dispatch. The private identity stays offline.
VERSION = "v1.4.0"
DIGESTS = {
    "darwin-arm64": "4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876",
    "linux-amd64": "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd",
    "linux-arm64": "2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436",
    "windows-amd64": "127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f",
}


def tool(folder):
    platform = {"Linux": "linux", "macOS": "darwin", "Windows": "windows"}[os.environ["RUNNER_OS"]]
    arch = {"X64": "amd64", "ARM64": "arm64"}[os.environ["RUNNER_ARCH"]]
    target = f"{platform}-{arch}"
    expected = DIGESTS[target]
    suffix = "zip" if platform == "windows" else "tar.gz"
    url = f"https://github.com/FiloSottile/age/releases/download/{VERSION}/age-{VERSION}-{target}.{suffix}"
    bundle = folder / "download"
    subprocess.run(["curl", "--proto", "=https", "-fsSL", "--retry", "3", "--max-time", "120",
                    "-o", bundle, url], check=True)
    if hashlib.sha256(bundle.read_bytes()).hexdigest() != expected:
        raise ValueError("Unexpected age download")
    if platform == "windows":
        exe = folder / "age.exe"
        with zipfile.ZipFile(bundle) as archive:
            exe.write_bytes(archive.read("age/age.exe"))
    else:
        exe = folder / "age"
        with tarfile.open(bundle) as archive:
            exe.write_bytes(archive.extractfile("age/age").read())
        exe.chmod(0o700)
    return exe


def main(kind):
    recipient = os.environ["REVIEW_RECIPIENT"]
    if not re.fullmatch(r"age1pq1[a-z0-9]{1952}", recipient):
        raise ValueError("Supply the public hybrid recipient from age-keygen")
    temp = Path(os.environ["RUNNER_TEMP"])
    directory, suffix = {"native": ("pinghub-package", "tar.gz"), "image": ("release", "tar")}[kind]
    package, = (temp / directory).glob(f"pinghub-*.{suffix}")
    receipt = Path(str(package) + ".sha256")
    if receipt.read_bytes() != receipt_bytes(package):
        raise ValueError("Checksum does not match the tested package")
    print(receipt.read_text().strip())
    files = [package, receipt]
    if kind == "image":
        files.append(temp / "scan.json")
    out = temp / "sealed"
    out.mkdir()
    with tempfile.TemporaryDirectory(dir=temp) as folder:
        age = tool(Path(folder))
        for path in files:
            dest = out / (path.name + ".age")
            subprocess.run([age, "-r", recipient, "-o", dest, path], check=True)
            with dest.open("rb") as stream:
                print(hashlib.file_digest(stream, "sha256").hexdigest(), dest.name)


if __name__ == "__main__":
    main(*sys.argv[1:])
