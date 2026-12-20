"""Offline release notice tests. Run after cargo fetch --locked and npm ci."""
import hashlib
import json
from pathlib import Path
import tempfile
import tomllib
import unittest

from release_notices import ROOT, collect, npm_notices


class Notices(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = collect()
        cls.packages = json.loads(cls.files["dependencies.json"])

    def test_project_license_and_standalone_plugins(self):
        license_text = self.files["LICENSE"].replace(b"\r\n", b"\n")
        notice = self.files["NOTICE"].replace(b"\r\n", b"\n")
        for path in ("crates/pinghub-plugin/starter/LICENSE", "plugins/hostinger/LICENSE"):
            contents = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
            self.assertIn(license_text, contents)
            self.assertIn(notice, contents)
        self.assertIn(b"Apache License", license_text)
        self.assertIn("TRADEMARKS.md", self.files)
        self.assertIn("THIRD_PARTY.md", self.files)
        with (ROOT / "Cargo.toml").open("rb") as f:
            self.assertEqual(tomllib.load(f)["workspace"]["package"]["license"], "Apache-2.0")
        for name in ("package.json", "package-lock.json"):
            data = json.loads((ROOT / "ui" / name).read_bytes())
            self.assertEqual(data.get("packages", {"": data})[""]["license"], "Apache-2.0")

    def test_all_locked_crates_and_dashboard_runtime_have_notices(self):
        with (ROOT / "Cargo.lock").open("rb") as f:
            expected = {(p["name"], p["version"]) for p in tomllib.load(f)["package"] if "source" in p}
        crates = {(p["name"], p["version"]) for p in self.packages if p["ecosystem"] == "cargo"}
        local = {("pingora-core", "0.9.1"), ("pingora-http", "0.9.1"), ("pingora-pool", "0.9.1"), ("pingora-proxy", "0.9.1"), ("pingora-rustls", "0.9.1"), ("pingora-timeout", "0.9.1")}
        self.assertEqual({(p["name"], p["version"]) for p in self.packages if p.get("modified")}, local)
        self.assertEqual(crates, expected | local)
        runtime = [p for p in self.packages if p["ecosystem"] == "npm" and not p["dev"]]
        self.assertEqual({p["name"] for p in runtime}, {"react", "react-dom", "scheduler"})
        for p in self.packages:
            if not p.get("dev"):
                self.assertTrue(p["notices"], p)
                for name in p["notices"]:
                    self.assertTrue(self.files[name].strip(), name)
        self.assertIn("licenses/rust/COPYRIGHT-library.html", self.files)
        self.assertTrue(any(k.endswith("/src/zlib-ng/LICENSE.md") for k in self.files))
        self.assertIn(b"Project Nayuki", self.files["licenses/qrcodegen-1.8.0/LICENSE"])

    def test_corresponding_source_matches_lock(self):
        with (ROOT / "Cargo.lock").open("rb") as f:
            locked = {(p["name"], p["version"]): p["checksum"]
                      for p in tomllib.load(f)["package"] if "checksum" in p}
        sources = [p for p in self.packages if p["license"] == "MPL-2.0"]
        self.assertEqual({p["name"] for p in sources}, {
            "crypto-glue", "webauthn-rs", "webauthn-rs-core", "webauthn-rs-proto",
            "webauthn-attestation-ca",
        })
        for p in sources:
            self.assertIn("licenses/MPL-2.0.txt", p["notices"])
            data = self.files[p["sourceArchive"]]
            self.assertEqual(hashlib.sha256(data).hexdigest(), locked[p["name"], p["version"]])
            self.assertEqual(p["sha256"], hashlib.sha256(data).hexdigest())

    def test_missing_dashboard_license_stops_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            ui = Path(tmp)
            folder = ui / "node_modules/react"
            folder.mkdir(parents=True)
            package = dict(name="react", version="1", license="MIT")
            (folder / "package.json").write_text(json.dumps(package))
            (ui / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/react": package}}))
            with self.assertRaisesRegex(ValueError, "Missing or invalid release notice"):
                list(npm_notices(ui, {}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
