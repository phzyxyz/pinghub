"""Publish one approved image digest or static release from existing CI."""
import argparse
import io
import json
import os
from pathlib import Path
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def site_bytes(source):
    path = Path(source)
    if path.is_symlink():
        raise ValueError("Refusing links to static output.")
    if path.is_file():
        if path.stat().st_size > 64 * 1024**2:
            raise ValueError("ZIP exceeds 64 MiB")
        if not zipfile.is_zipfile(path):
            raise ValueError("Expected a ZIP archive.")
        return path.read_bytes()
    if not path.is_dir() or path.is_symlink():
        raise ValueError("Expected a static output directory or ZIP.")
    result = io.BytesIO()
    count = total = 0
    with zipfile.ZipFile(result, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for child in sorted(path.rglob("*")):
            if child.is_symlink() or child.name in (".git", ".env") or child.name.startswith(".env."):
                raise ValueError("Refusing links, Git metadata and environment files in static output.")
            if child.is_dir():
                continue
            count += 1
            size = child.stat().st_size
            total += size
            if count > 4000 or size > 32 * 1024**2 or total > 200 * 1024**2:
                raise ValueError("Site exceeds publication limits.")
            meta = zipfile.ZipInfo(child.relative_to(path).as_posix())
            archive.writestr(meta, child.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    if not count or result.tell() > 64 * 1024**2:
        raise ValueError("Empty or oversized ZIP.")
    return result.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("endpoint", help="Full HTTPS release URL or local tunnel URL")
    parser.add_argument("artifact", nargs="?", help="Registry digest, ZIP file or static output directory")
    parser.add_argument("--expected", help="Revision read before building the artifact")
    args = parser.parse_args()
    url = urllib.parse.urlsplit(args.endpoint)
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("127.0.0.1", "::1", "localhost")):
        parser.error("Use HTTPS or a loopback tunnel.")
    if url.username or url.password or url.query or url.fragment or not re.fullmatch(r"/api/releases/(apps|sites)/[\w-]+", url.path):
        parser.error("Supply the exact scoped release endpoint.")
    key = os.environ.get("PINGHUB_PUBLISH_TOKEN")
    if not key:
        parser.error("Set PINGHUB_PUBLISH_TOKEN in the pipeline secret store.")
    client = urllib.request.build_opener(NoRedirect())
    site = "/sites/" in url.path

    def request(body=None):
        headers = {"Authorization": "Bearer " + key}
        if body is not None:
            headers["If-Match"] = json.dumps(args.expected)
            headers["Content-Type"] = "application/zip" if site else "application/json"
        req = urllib.request.Request(args.endpoint, headers=headers, data=body)
        try:
            with client.open(req, timeout=100) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            raise SystemExit(f"Release rejected (HTTP {error.code}). Check the token, revision and artifact.") from None

    if not args.artifact:
        print(request()["revision"])
        return
    if not args.expected:
        parser.error("Fetch the release revision before building, then pass --expected REVISION.")
    body = site_bytes(args.artifact) if site else json.dumps({"image": args.artifact}).encode()
    result = request(body)
    deadline = time.monotonic() + 480
    while result.get("active") and time.monotonic() < deadline:
        time.sleep(2)
        result = request()
    if result["phase"] != ("published" if site else "healthy") or (not site and result.get("image") != args.artifact):
        raise SystemExit("Release unconfirmed. Check deployment history.")
    print("Published revision", result["revision"])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, zipfile.BadZipFile) as err:
        raise SystemExit(str(err)) from None
