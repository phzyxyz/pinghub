"""Offline signature fixtures. No release identity or personal keys are used."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import sys
import unittest
from unittest.mock import patch

import release_signature as release


VERSION = "0.1.0-rc.3"
REV = "cafe" * 10


class Signatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = Path(temp.name)
        cls.private = cls.folder / "fixture.key"
        cls.public = cls.folder / "fixture.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-out", cls.private], check=True)
        subprocess.run(["openssl", "pkey", "-in", cls.private, "-pubout",
                        "-out", cls.public], check=True)
        cls.fingerprint = hashlib.sha256(release.openssl(
            "pkey", "-pubin", "-outform", "DER", data=cls.public.read_bytes())).hexdigest()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def bundle(self, target="darwin-arm64", duplicate=False):
        docker = target.startswith("linux/")
        platform = target.replace("/", "-") + ("-docker" if docker else "")
        stem = release.stem(VERSION, REV, platform)
        path = self.work / (stem + (".tar" if docker else ".tar.gz"))
        data = json.dumps(dict(version=VERSION, revision=REV, platform=target)).encode()
        with tarfile.open(path, "w" if docker else "w:gz") as tar:
            item = tarfile.TarInfo(stem + ("/inventory.json" if docker else "/manifest.json"))
            item.size = len(data)
            for _ in range(2 if duplicate else 1):
                tar.addfile(item, io.BytesIO(data))
        release.write_receipt(path)
        return path

    def verify(self, path, version=VERSION, revision=REV):
        release.process(path, version, revision, public=self.public, fingerprint=self.fingerprint)

    def sign(self, path):
        receipt = Path(str(path) + ".sha256")
        sig = Path(str(receipt) + ".sig")
        signature = release.openssl("dgst", "-sha256", "-sign", str(self.private), data=receipt.read_bytes())
        sig.write_bytes(signature)
        return receipt, sig

    def test_release_key_pin(self):
        der = release.openssl("pkey", "-pubin", "-outform", "DER", data=release.PUBLIC.read_bytes())
        self.assertEqual(hashlib.sha256(der).hexdigest(), release.FINGERPRINT)

    def test_both_formats_and_windows_names(self):
        for target in ("darwin-arm64", "linux-x86_64", "windows-amd64", "linux/arm64", "linux/amd64"):
            with self.subTest(target=target):
                path = self.bundle(target)
                receipt, _ = self.sign(path)
                self.assertNotIn(b"\r", receipt.read_bytes())
                self.verify(path)

    def test_archive_changed(self):
        path = self.bundle()
        self.sign(path)
        path.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "digest"):
            self.verify(path)

    def test_receipt_and_signature_changed(self):
        path = self.bundle()
        receipt, sig = self.sign(path)
        for target in (receipt, sig):
            before = target.read_bytes()
            target.write_bytes(before[:-1] + bytes([before[-1] ^ 1]))
            with self.assertRaises(subprocess.CalledProcessError):
                self.verify(path)
            target.write_bytes(before)

    def test_unsigned_or_different_key(self):
        path = self.bundle()
        with self.assertRaises(ValueError):
            self.verify(path)
        self.sign(path)
        with self.assertRaises(subprocess.CalledProcessError):
            release.process(path, VERSION, REV)
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            release.process(path, VERSION, REV, public=self.public)

    def test_signed_but_invalid_receipt(self):
        path = self.bundle()
        receipt = Path(str(path) + ".sha256")
        receipt.write_bytes(receipt.read_bytes() + b"second entry\n")
        self.sign(path)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.verify(path)

    def test_same_prefix_wrong_revision_or_version(self):
        path = self.bundle("linux/amd64")
        self.sign(path)
        for ver, rev in ((VERSION, REV[:-1] + "a"), ("0.1.0", REV)):
            with self.assertRaisesRegex(ValueError, "revision"):
                self.verify(path, ver, rev)

    def test_renamed_or_ambiguous(self):
        path = self.bundle(duplicate=True)
        self.sign(path)
        with self.assertRaisesRegex(ValueError, "manifest"):
            self.verify(path)
        renamed = self.bundle("linux-x86_64").rename(self.work / "unrelated.tar.gz")
        release.write_receipt(renamed)
        self.sign(renamed)
        with self.assertRaisesRegex(ValueError, "name"):
            self.verify(renamed)

    @unittest.skipIf(sys.platform == "win32", "Uses a temporary POSIX signer")
    def test_signer_verified_before_writing(self):
        path = self.bundle("linux/arm64")
        signer = self.work / "fixture-signer"
        signer.write_text('#!/bin/sh\nexec openssl dgst -sha256 -sign "$2"\n')
        signer.chmod(0o700)
        kwargs = dict(signer=signer, handle=self.private, reviewed=hashlib.sha256(path.read_bytes()).hexdigest())
        with self.assertRaises(subprocess.CalledProcessError):
            release.process(path, VERSION, REV, **kwargs)
        self.assertFalse(Path(str(path) + ".sha256.sig").exists())
        release.process(path, VERSION, REV, public=self.public, fingerprint=self.fingerprint, **kwargs)
        self.verify(path)

    def test_review_required_and_existing_signature_retained(self):
        path = self.bundle()
        with patch.object(release, "inspect_package") as inspect:
            with self.assertRaisesRegex(ValueError, "reviewed"):
                release.process(path, VERSION, REV, signer=self.public, reviewed="0" * 64)
            inspect.assert_not_called()
        self.sign(path)
        with self.assertRaises(FileExistsError):
            release.process(path, VERSION, REV, signer=self.public, reviewed="0" * 64)
        self.verify(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
