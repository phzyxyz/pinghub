"""Offline fixtures for source matching and failed Docker release assembly."""
import hashlib
import io
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

tool = runpy.run_path(str(Path(__file__).with_name("package-image.py")))
plan = tool["source_plan"]
collect = tool["collect_sources"]
inventory = tool["inventory"]
key = ("sample", "1:1.2-3")
files = {"sample_1.2-3.dsc": b"descriptor", "sample_1.2.orig.tar.xz": b"upstream",
         "sample_1.2-3.debian.tar.xz": b"debian"}


def index(items=files):
    header = "Package: sample\nVersion: 1:1.2-3\nChecksums-Sha256:\n"
    return header + "".join(f" {hashlib.sha256(data).hexdigest()} {len(data)} {name}\n"
                            for name, data in items.items()) + "Directory: pool/main/s/sample\n"


def archive(items):
    fp = io.BytesIO()
    with tarfile.open(fileobj=fp, mode="w") as tar:
        for name, data in [("index", index().encode()), *(("src/" + n, d) for n, d in items.items())]:
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return fp.getvalue()


class SourceRelease(unittest.TestCase):
    def test_runtime_advisory_boundaries(self):
        check = tool["check_runtime"]
        env = ["LANG=C", "LC_ALL=C", "PATH=/usr/bin", "PINGHUB_ADMIN_USER=admin"]
        check({"Env": env}, ["lib/libgcc_s.so.1", "usr/bin/dash"])
        for override in ("LANG=other", "LC_ALL=C.UTF-8", "GCONV_PATH=/tmp",
                         "LOCPATH=/tmp", "NLSPATH=/tmp", "LD_PRELOAD=extra.so"):
            with self.subTest(override=override), self.assertRaises(ValueError):
                check({"Env": env + [override]}, [])
        with self.assertRaises(ValueError):
            check({"Env": env[1:]}, [])
        for path in ("usr/lib/locale/locale-archive", "lib/gconv/CP1255.so",
                     "lib/gconv/CP1258.so", "usr/lib/libstdc++.so.6",
                     "usr/share/messages.mo", "usr/lib/libc++.so"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                check({"Env": env}, [path])

    def test_release_overlay(self):
        empty = "sha256:" + hashlib.sha256(bytes(1024)).hexdigest()
        for tail in ([], [empty]):
            tool["check_layers"](["runtime", *tail])
        for layers in ([], [empty], ["base", "upgrade"], ["base", empty, "extra"]):
            with self.assertRaises(ValueError):
                tool["check_layers"](layers)

    def test_runtime_source_repositories(self):
        recipe = (Path(__file__).resolve().parents[1] / "deploy/Dockerfile").read_text()
        base, script = tool["source_helper"](recipe)
        self.assertIn("FROM " + base, recipe)
        self.assertNotIn("trixie-backports", script)
        _, legacy = tool["source_helper"](recipe + "\ncurl/trixie-backports")
        self.assertIn("deb-src http://deb.debian.org/debian trixie-backports main", legacy)
        _, old = tool["source_helper"]("FROM debian:bookworm-slim@sha256:" + "a" * 64)
        self.assertNotIn("backports", old)
        for tag in ("trixie-slim", "testing-slim@sha256:" + "b" * 64):
            with self.assertRaises(ValueError):
                tool["source_helper"]("FROM debian:" + tag)

    def test_pinned_http_client(self):
        recipe = (Path(__file__).resolve().parents[1] / "deploy/Dockerfile").read_text()
        client = tool["client_source"](recipe, "8.24.0")
        self.assertEqual(len(client["sha256"]), 64)
        for bad in (recipe.replace("curl.se", "other.invalid"), recipe.replace("sha256:", "sha512:"),
                    recipe.replace("curl-8.24.0", "curl-8.23.0")):
            with self.assertRaises(ValueError):
                tool["client_source"](bad, "8.24.0")

    def test_binary_rebuild_and_epoch(self):
        rows = inventory("libsample\tamd64\t1:1.2-3+b2\tsample\t1:1.2-3\tinstalled\n"
                         "sample-doc\tall\t1:1.2-3\tsample\t1:1.2-3\tinstalled\n")
        required = {(r["source"], r["sourceVersion"]) for r in rows}
        self.assertEqual(required, {key})
        self.assertEqual(len(plan(index(), required)[key]), 3)

    def test_incomplete_inventory(self):
        for data in ["", "foo\tamd64\t2\tfoo\t2\tunpacked", "foo\tamd64\t2\t-x\t2\tinstalled"]:
            with self.assertRaises(ValueError):
                inventory(data)

    def test_no_version_fallback_or_partial_sources(self):
        with self.assertRaises(ValueError):
            plan(index(), {("sample", "1.2-3")})
        with self.assertRaises(ValueError):
            plan(index({"a.dsc": b"one"}), {key})
        with self.assertRaises(ValueError):
            plan(index() + "\n" + index(dict(files, extra=b"change")), {key})
        with self.assertRaises(ValueError):
            plan(index().replace("sample_1.2-3.dsc", "../sample.dsc"), {key})

    def test_hash_and_missing_file(self):
        for changed in [dict(files), {**files, "sample_1.2-3.dsc": b"wrong hash"},
                        {n: v for n, v in files.items() if not n.endswith(".dsc")}]:
            with tempfile.TemporaryDirectory() as d:
                path = Path(d) / "raw.tar"
                path.write_bytes(archive(changed))
                dest = Path(d) / "sources"
                if changed == files:
                    rows = collect(path, {key}, dest)
                    self.assertEqual(set(rows[0]["files"]), set(files))
                    self.assertEqual({p.name: p.read_bytes() for p in dest.iterdir()}, files)
                else:
                    with self.assertRaises((ValueError, KeyError)):
                        collect(path, {key}, dest)


if __name__ == "__main__":
    unittest.main(verbosity=2)
