"""Bundle a local single-platform Pinghub image with its matching Debian sources."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.request

from release_signature import stem as release_stem, write_receipt

ROOT = Path(__file__).resolve().parent.parent
# No mounts or Docker socket. Only the disposable Debian helper uses the network.
FETCH = r"""
set -eu
sed -i 's/^Types: deb$/Types: deb-src/' /etc/apt/sources.list.d/debian.sources
apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update >&2
mkdir /tmp/src
cd /tmp/src
chown _apt /tmp/src
for package do echo "${package%%=*}"; done | xargs apt-cache showsrc --only-source > /tmp/index
apt-get -o Acquire::Retries=3 --only-source --download-only source "$@" >&2
tar cf - -C /tmp index src
"""
INVENTORY = r"""
set -eu
cd /usr/share/pinghub
for path in LICENSE NOTICE TRADEMARKS.md THIRD_PARTY.md dependencies.json licenses/MPL-2.0.txt; do
    test -s "$path"
done
if test -s runtime.tsv; then
    test -s /usr/share/doc/curl/copyright
    test -s /var/lib/dpkg/status
    while read -r package rest; do
        test -s "/usr/share/doc/$package/copyright" || exit 1
    done < runtime.tsv
    cat runtime.tsv
    exit 0
fi
for package in $(dpkg-query -W -f='${Package} '); do
    test -s "/usr/share/doc/$package/copyright" || { echo "Missing copyright for $package" >&2; exit 1; }
done
dpkg-query -W -f='${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n'
"""


def source_helper(dockerfile):
    """Mirror the runtime repositories and require a reviewed, digest-pinned base."""
    base = re.search(r"^FROM (debian:(bookworm|trixie)-slim@sha256:[a-f0-9]{64})$", dockerfile, re.M)
    if not base:
        raise ValueError("Review the Debian source helper for this base image")
    fetch = FETCH
    if base[2] == "trixie" and "curl/trixie-backports" in dockerfile:
        backports = ("echo 'deb-src http://deb.debian.org/debian trixie-backports main' "
                     "> /etc/apt/sources.list.d/pinghub-backports.list")
        fetch = fetch.replace("set -eu", "set -eu\n" + backports, 1)
    return base[1], fetch


def client_source(dockerfile, version):
    match = re.search(r"^ADD --checksum=sha256:([a-f0-9]{64}) "
                      r"(https://curl\.se/download/curl-(\d+\.\d+\.\d+)\.tar\.xz) /tmp/curl\.tar\.xz$",
                      dockerfile, re.M)
    if not match or match[3] != version:
        raise ValueError("Expected the pinned HTTP client source for the image version")
    return dict(name="curl", version=version, sha256=match[1], url=match[2])


def bundle_client(root, client):
    directory = root / "upstream"
    directory.mkdir()
    dest = directory / client["url"].rsplit("/", 1)[1]
    with urllib.request.urlopen(client["url"], timeout=45) as response, dest.open("xb") as file:
        shutil.copyfileobj(response, file)
    if sha(dest) != client["sha256"]:
        raise ValueError("Unexpected curl source checksum")


def sha(path):
    with path.open("rb") as fp:
        return hashlib.file_digest(fp, "sha256").hexdigest()


def inventory(text):
    rows = []
    for line in text.splitlines():
        name, arch, version, source, sv, status = line.split("\t")
        if (status != "installed" or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", source)
                or not re.fullmatch(r"[0-9][a-zA-Z0-9.+:~-]*", sv)):
            raise ValueError(f"Review package state for {name}")
        rows.append(dict(name=name, architecture=arch, version=version, source=source, sourceVersion=sv))
    if not rows:
        raise ValueError("No installed packages found")
    return rows


def source_plan(index, required):
    """Select complete source records from the same authenticated APT transaction."""
    plan = {}
    for block in index.split("\n\n"):
        fields = dict(re.findall(r"^(Package|Version): (.+)$", block, re.M))
        key = (fields.get("Package"), fields.get("Version"))
        if key not in required:
            continue
        files = {}
        lines = block.split("\nChecksums-Sha256:\n", 1)
        if len(lines) != 2:
            raise ValueError(f"Missing source checksums for {key}")
        for line in lines[1].splitlines():
            if not line.startswith(" "):
                break
            digest, size, name = line.split()
            if (not re.fullmatch(r"[0-9a-f]{64}", digest) or int(size) <= 0 or
                    not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+_.~-]*", name) or name in files):
                raise ValueError(f"Invalid source metadata for {key}")
            files[name] = dict(sha256=digest, bytes=int(size))
        if len(files) < 2 or sum(f.endswith(".dsc") for f in files) != 1:
            raise ValueError(f"Incomplete source record for {key}")
        if key in plan and plan[key] != files:
            raise ValueError(f"Conflicting source records for {key}")
        plan[key] = files
    if required != plan.keys():
        raise ValueError(f"Missing exact source versions {sorted(required - plan.keys())}")
    return plan


def collect_sources(archive, required, out):
    with tarfile.open(archive, "r:") as tar:
        index = tar.extractfile("index").read().decode()
        plan = source_plan(index, required)
        expected = {}
        for files in plan.values():
            for name, details in files.items():
                if expected.setdefault(name, details) != details:
                    raise ValueError(f"Conflicting source files for {name}")
        out.mkdir()
        for name, details in expected.items():
            entry = tar.getmember("src/" + name)
            if not entry.isfile() or entry.size != details["bytes"]:
                raise ValueError(f"Unexpected source size or type for {name}")
            with (out / name).open("xb") as fp:
                shutil.copyfileobj(tar.extractfile(entry), fp)
            if sha(out / name) != details["sha256"]:
                raise ValueError(f"Source checksum mismatch for {name}")
    return [dict(name=n, version=v, files=plan[n, v]) for n, v in sorted(plan)]


def capture(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True)


def check_layers(layers):
    # BuildKit may emit an empty WORKDIR tar after the runtime copy.
    empty = "sha256:" + hashlib.sha256(bytes(1024)).hexdigest()
    if not layers or layers[0] == empty or layers[1:] not in ([], [empty]):
        raise ValueError("Unexpected extra filesystem content in release image")


def check_runtime(config, paths):
    """Fail closed when a distribution changes the reviewed locale or library set."""
    env = config.get("Env") or []
    if (env.count("LANG=C") != 1 or env.count("LC_ALL=C") != 1
            or any(item not in ("LANG=C", "LC_ALL=C", "PINGHUB_ADMIN_USER=admin")
                   and not item.startswith("PATH=") for item in env)):
        raise ValueError("Review container environment and locale settings")
    for path in paths:
        parts = Path(path).parts
        if ({"locale", "locales", "locale-archive", "gconv", "check-locales"} & set(parts)
                or any(p.startswith(("libstdc++", "libc++", "libsupc++", "gconv-modules",
                                     "CP1255.", "CP1258.")) for p in parts)
                or path.endswith((".mo", ".gmo", ".cat"))):
            raise ValueError(f"Review unexpected C++ or locale content: {path}")


def write_distribution(root, rev):
    from container_release import recipe
    (root / "deploy/Dockerfile").write_bytes(recipe(rev))
    (root / "docs/local-https.md").write_bytes(
        subprocess.check_output(["git", "show", f"{rev}:docs/local-https.md"], cwd=ROOT))
    for path in ("scripts/package-image.py", "scripts/container_release.py",
                 "deploy/entrypoint.sh", "docs/docker-release.md", "deploy/compose.release.yaml",
                 "docs/container-install.md"):
        shutil.copyfile(ROOT / path, root / path)
    (root / "README.md").write_text(
        "# Pinghub container bundle\n\n"
        "Follow the [installation and recovery guide](docs/container-install.md) "
        "from this directory. Check the signed receipt with an independently "
        "trusted verifier before loading the image. Keep inventory.json and "
        "the matching sources with this bundle.\n")


def build(image, output, *, distribution=False):
    info, = json.loads(capture("docker", "image", "inspect", image))
    image_id = info["Id"]
    labels = info["Config"]["Labels"] or {}
    rev = labels.get("org.opencontainers.image.revision", "")
    if not re.fullmatch("[a-f0-9]{40}", rev) or info["Os"] != "linux":
        raise ValueError("Build the Linux release with a full PINGHUB_BUILD_ID")
    version = tomllib.loads(capture("git", "show", f"{rev}:Cargo.toml"))["workspace"]["package"]["version"]
    if distribution:
        check_layers(info["RootFS"]["Layers"])
        if (capture("git", "rev-parse", f"v{version}^{{commit}}").strip() != rev
                or info["Architecture"] not in ("amd64", "arm64")
                or info["Config"]["User"] != "10001:10001"
                or labels.get("org.opencontainers.image.version") != version
                or labels.get("org.opencontainers.image.source") != "https://github.com/phzyxyz/pinghub"):
            raise ValueError("Expected the single-layer release image for the selected version")
    arch = info["Architecture"]
    platform = "linux/" + arch
    run = ["docker", "run", "--rm", "--network=none", "--read-only", "--platform", platform]
    for binary in ("pinghubd", "pinghubctl", "pinghub-plugin"):
        if capture(*run, "--entrypoint", binary, image_id, "--version").strip() != f"{binary} {version} ({rev})":
            raise ValueError(f"Image revision mismatch in {binary}")
    packages = inventory(capture(*run, "--entrypoint", "sh", image_id, "-ec", INVENTORY))
    client = None
    client_version = labels.get("xyz.phzyx.pinghub.curl")
    if distribution or client_version:
        client = client_source((ROOT / "deploy/Dockerfile").read_text(), client_version)
        client_info = capture(*run, "--entrypoint", "curl", image_id, "--version")
        if (not client_info.startswith(f"curl {client_version} ")
                or "Protocols: http https" not in client_info.splitlines()
                or any(p["source"] == "curl" for p in packages)):
            raise ValueError("Unexpected HTTP client version, protocols or duplicate package")
    required = {(r["source"], r["sourceVersion"]) for r in packages}
    stem = release_stem(version, rev, f"linux-{arch}-docker")
    output.mkdir(parents=True, exist_ok=True)
    dest = output / (stem + ".tar")
    receipt = dest.with_suffix(".tar.sha256")
    if any(p.exists() or p.is_symlink() for p in (dest, receipt, Path(str(receipt) + ".sig"))):
        raise FileExistsError(dest)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        work = Path(tmp)
        root = work / stem
        root.mkdir()
        for path in ("LICENSE", "NOTICE", "THIRD_PARTY.md", "TRADEMARKS.md", "deploy/Dockerfile",
                     "deploy/entrypoint.sh", "deploy/config.yaml", "deploy/config.demo.yaml",
                     "licenses/MPL-2.0.txt", "licenses/alloc-stdlib-0.2.4.txt", "licenses/valuable-0.1.1.txt",
                     "scripts/release_notices.py", "scripts/package-image.py", "docs/docker-release.md",
                     "scripts/release_signature.py", "docs/releases.md", "release/pinghub-release.pub"):
            (root / path).parent.mkdir(exist_ok=True)
            (root / path).write_bytes(subprocess.check_output(["git", "show", f"{rev}:{path}"], cwd=ROOT))
        if distribution:
            write_distribution(root, rev)
        else:
            (root / "README.md").write_bytes((root / "docs/docker-release.md").read_bytes())
        if client:
            if client != client_source((root / "deploy/Dockerfile").read_text(), client_version):
                raise ValueError("The packaged recipe must match the pinned client")
            bundle_client(root, client)
        base, fetch = source_helper((root / "deploy/Dockerfile").read_text())
        source_tar = work / "sources.tar"
        print(f"Fetching {len(required)} source packages for {len(packages)} binaries", flush=True)
        with source_tar.open("xb") as output_tar:
            subprocess.run(["docker", "run", "--rm", "-i", base, "sh", "-s", "--",
                            *(f"{n}={v}" for n, v in sorted(required))], input=fetch.encode(),
                           stdout=output_tar, check=True)
        sources = collect_sources(source_tar, required, root / "sources")
        source_tar.unlink()
        saved = root / "image.tar"
        subprocess.run(["docker", "image", "save", "-o", str(saved), image_id], check=True)
        with tarfile.open(saved) as archive:
            manifest, = json.load(archive.extractfile("manifest.json"))
            config = archive.extractfile(manifest["Config"]).read()
            data = json.loads(config)
            if (data["architecture"] != arch or data["rootfs"]["diff_ids"] != info["RootFS"]["Layers"]
                    or data["config"]["Labels"] != labels):
                raise ValueError("Saved image does not match the inventory")
            if distribution or client_version:
                check_layers(data["rootfs"]["diff_ids"])
                if len(manifest["Layers"]) != len(data["rootfs"]["diff_ids"]):
                    raise ValueError("Unexpected layer count in saved image")
                for layer in manifest["Layers"]:
                    with tarfile.open(fileobj=archive.extractfile(layer), mode="r|*") as files:
                        check_runtime(data["config"], (entry.name for entry in files))
        report = dict(version=version, revision=rev, platform=platform, imageId=image_id,
                      configDigest="sha256:" + hashlib.sha256(config).hexdigest(),
                      imageSha256=sha(saved), packages=packages, sources=sources)
        if client:
            report["upstream"] = [client]
        (root / "inventory.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        (root / "SHA256SUMS").write_bytes("".join(
            f"{sha(p)}  {p.relative_to(root).as_posix()}\n" for p in sorted(root.rglob("*"))
            if p.is_file()).encode())
        pending = work / dest.name
        with tarfile.open(pending, "w") as tar:
            tar.add(root, arcname=stem)
        pending.rename(dest)
        print(f"Verified {len(list((root / 'sources').iterdir()))} source files for {platform}")
        print(write_receipt(dest))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="Trusted local Pinghub release image built from this repository")
    parser.add_argument("output", type=Path)
    parser.add_argument("--distribution", action="store_true", help="Require the release overlay and include Compose")
    args = parser.parse_args()
    build(args.image, args.output.resolve(), distribution=args.distribution)
