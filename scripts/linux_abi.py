"""Check the dynamic loader and versioned glibc imports of native Linux releases."""
import os
from pathlib import Path
import re
import subprocess

BASELINE = (2, 34)
LOADERS = {
    "x86_64": (62, "/lib64/ld-linux-x86-64.so.2"),
    "aarch64": (183, "/lib/ld-linux-aarch64.so.1"),
}


def required_glibc(report):
    # Read imports, not exported versions or incidental strings in the binary.
    needs = report.partition("Version needs section ")[2]
    names = re.findall(r"\bName:\s+(GLIBC_\S+)", needs)
    if not names:
        raise ValueError("missing glibc version requirements")
    versions = []
    for name in names:
        # Also reject GLIBC_PRIVATE and non-numeric features such as
        # GLIBC_ABI_DT_RELR, which requires a newer loader.
        if not re.fullmatch(r"GLIBC_[0-9]+(?:\.[0-9]+)+", name):
            raise ValueError(f"unsupported glibc requirement {name}")
        versions.append(tuple(map(int, name[6:].split("."))))
    highest = max(versions)
    if highest > BASELINE:
        raise ValueError(f"requires GLIBC_{dotted(highest)} above the {dotted(BASELINE)} baseline")
    return dotted(highest)


def dotted(parts):
    return ".".join(map(str, parts))


def check_binary(path: Path, arch: str):
    if arch not in LOADERS:
        raise ValueError(f"unsupported Linux architecture {arch}")
    machine, loader = LOADERS[arch]
    with path.open("rb") as f:
        header = f.read(20)
    if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != machine:
        raise ValueError(f"expected a Linux {arch} ELF64 binary")
    report = subprocess.check_output(
        ["readelf", "--wide", "--program-headers", "--version-info", str(path)],
        env={**os.environ, "LC_ALL": "C"}, text=True,
    )
    if f"[Requesting program interpreter: {loader}]" not in report:
        raise ValueError(f"expected dynamic loader {loader}")
    return required_glibc(report)
