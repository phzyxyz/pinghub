"""Review an unfiltered Grype report against the stock 0.2.1 image only.

This does not authorize publication. Recheck the five Debian advisories and
their evidence whenever the package versions, scanner or image recipe change.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PINS = {
    "deploy/Dockerfile": "982d4be7cf69d270535cd811c25d521870c95f08e00d12ea808da9a85554955e",
    "deploy/entrypoint.sh": "1bd994df8e22a52ef03593e43e937b1f83eb538732fa721099fc42f2d3e108e9",
}
# See docs/container-review.md. The gcc-14 source and libgcc-s1 binary
# are two scanner records for the same unwinder.
REVIEW = {
    "CVE-2026-95619": ({"gcc-14", "libgcc-s1"}, "14.2.0-19"),
    "CVE-2026-102010": ({"gcc-14", "libgcc-s1"}, "14.2.0-19"),
    "CVE-2026-146837": ({"libc6"}, "2.41-12+deb13u6"),
    "CVE-2026-146838": ({"libc6"}, "2.41-12+deb13u6"),
    "CVE-2026-120664": ({"libssl3t64"}, "3.5.10-1~deb13u1"),
}


def reviewed(match):
    v, a = match["vulnerability"], match["artifact"]
    names, version = REVIEW.get(v["id"], (set(), None))
    return (v["severity"] == "High" and v["fix"]["state"] == "wont-fix"
            and not v["fix"].get("versions") and a["type"] == "deb"
            and a["name"] in names and a["version"] == version)


def verify_image(image):
    for name, expected in PINS.items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected:
            raise ValueError("Review the changed image recipe before accepting findings")
    config = json.loads(subprocess.check_output(["docker", "image", "inspect", image]))[0]["Config"]
    if (config["Labels"]["org.opencontainers.image.version"] != "0.2.1"
            or config["Entrypoint"] != ["/usr/local/bin/pinghub-entrypoint"]
            or "LC_ALL=C" not in config["Env"]):
        raise ValueError("Unexpected image configuration")
    cid = subprocess.check_output(["docker", "create", image], text=True).strip()
    found = set()
    try:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "runtime.tar"
            subprocess.run(["docker", "export", "-o", path, cid], check=True)
            with tarfile.open(path) as archive:
                for entry in archive:
                    if re.search(r"libstdc\+\+|/(gconv|locales?|locale-archive)(/|$)", entry.name):
                        raise ValueError(entry.name)
                    if not entry.isfile():
                        continue
                    with archive.extractfile(entry) as stream:
                        if stream.read(4) != b"\x7fELF":
                            continue
                        obj = Path(folder) / "binary"
                        obj.write_bytes(b"\x7fELF" + stream.read())
                    symbols = subprocess.check_output(
                        ["readelf", "-W", "-d", "--dyn-syms", obj], text=True)
                    if re.search(r"GLIBCXX_|CXXABI_|\bUND\s+(__)?catopen(@|$)", symbols, re.M):
                        raise ValueError(entry.name)
                    if re.search(r"NEEDED.*\[lib(ssl|crypto)\.", symbols):
                        if entry.name not in {"usr/local/bin/curl"} and not entry.name.endswith("/libssl.so.3"):
                            raise ValueError("Review OpenSSL consumer " + entry.name)
                    found.add(Path(entry.name).name)
        if not {"pinghubd", "pinghubctl", "pinghub-plugin", "curl", "libc.so.6", "libgcc_s.so.1",
                "libssl.so.3", "libcrypto.so.3"} <= found:
            raise ValueError("Incomplete image inventory")
        print("Reviewed runtime objects", sorted(found))
    finally:
        subprocess.run(["docker", "rm", "-v", cid], check=True, stdout=subprocess.DEVNULL)


def main(report, image, saved):
    data = json.loads(Path(report).read_text())
    with tarfile.open(saved) as archive:
        manifest, = json.load(archive.extractfile("manifest.json"))
        config = archive.extractfile(manifest["Config"]).read()
        if data["source"]["target"]["imageID"] != "sha256:" + hashlib.sha256(config).hexdigest():
            raise ValueError("Image and scan differ")
        local = json.loads(subprocess.check_output(["docker", "image", "inspect", image]))[0]
        if (json.loads(config)["rootfs"]["diff_ids"] != local["RootFS"]["Layers"]
                or json.loads(config)["config"]["Labels"] != local["Config"]["Labels"]):
            raise ValueError("Local image differs from scanned archive")
    if (data["descriptor"]["version"] != "0.124.0" or data.get("ignoredMatches")
            or data["distro"]["name"] != "debian" or data["distro"]["version"].split(".")[0] != "13"):
        raise ValueError("Review the scanner, distribution and exclusions")
    matches = data["matches"]
    if not matches:
        raise ValueError("No findings returned. Inspect scanner coverage.")
    pending = []
    for m in matches:
        v, a = m["vulnerability"], m["artifact"]
        print(v["severity"], v["id"], a["name"], a["version"], v.get("fix", {}).get("state"))
        if v["severity"] not in ("Negligible", "Low", "Medium") and not reviewed(m):
            pending.append(v["id"])
    if pending:
        raise ValueError("Unreviewed findings " + ", ".join(pending))
    verify_image(image)
    print("::warning::Reviewed Debian findings remain in the scan. See docs/container-review.md.")


if __name__ == "__main__":
    main(*sys.argv[1:])
