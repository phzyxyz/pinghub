"""Exercise real packages on a disposable daemon. No Hostinger account or network needed."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("lab", root / "scripts/lab-reliability.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


@unittest.skipUnless(lab.BIN, "Set PINGHUB_BIN")
class PluginTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pinghub-plugins-")
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.keys = self.path / "keys"
        self.bin = Path(lab.BIN).resolve()
        self.suffix = self.bin.suffix
        self.key = self.path / "test.key"
        self.pub = self.tool("keygen", self.key)
        self.keys.write_text(self.pub)
        self.tool("new", "example")
        env = patch.dict(os.environ, PINGHUB_PLUGIN_KEYS=str(self.keys),
                         PINGHUB_PLUGIN_FEEDS=str(self.path),
                         PINGHUB_HOSTINGER_TOKEN_FILE=str(self.path / "absent"))
        env.start()
        self.addCleanup(env.stop)
        self.test = lab.ReliabilityTest("test_external_route_ownership")
        self.addCleanup(self.test.doCleanups)
        self.test.setUp()
        self.f = self.test.fixture

    def tool(self, *args):
        return subprocess.check_output([self.bin.with_name("pinghub-plugin" + self.suffix), *args],
                                       cwd=self.path, text=True)

    def ctl(self, *args):
        return json.loads(subprocess.check_output(
            [self.bin.with_name("pinghubctl" + self.suffix), "plugins", *args],
            cwd=self.path, text=True, env={**os.environ, "PINGHUB_ADMIN_URL": self.f.base,
                                           "PINGHUB_ADMIN_PASSWORD": lab.PASSWORD}))

    def bundle(self, src, name):
        path = self.path / (name + ".phplug")
        info = json.loads(self.tool("pack", src, self.key, path))
        return dict(action="install", id=info["manifest"]["id"], generation=0, digest=info["digest"],
                    grants=info["manifest"]["permissions"], package=base64.b64encode(path.read_bytes()).decode())

    def call(self, data, expected=200, path="plugins"):
        status, result, _ = self.f.request(path, data)
        self.assertEqual(status, expected, str(result)[:300])
        return result

    def test_lifecycle(self):
        f = self.f
        self.assertIn(f.request("plugins", auth=False)[0], [401, 403])
        self.assertEqual(self.ctl("list")["plugins"], [])
        self.assertNotIn("plugins",self.call(None,path="overview"))
        pkg = self.bundle("example", "first")
        self.assertEqual(self.ctl("inspect", "first.phplug")["digest"], pkg["digest"])
        self.keys.write_text("unknown")
        self.call(pkg, 400)
        self.keys.write_text(self.pub)
        self.call({**pkg, "grants":[]}, 400)
        self.call({**pkg, "digest":"other"}, 400)
        self.call({**pkg, "package":pkg["package"][:-8]}, 400)
        approval = {k:v for k,v in pkg.items() if k not in ("action","package")}
        (self.path / "approval.json").write_text(json.dumps(approval))
        first = self.ctl("install", "first.phplug", "approval.json")
        self.assertFalse(first["enabled"])
        self.call(pkg, 400)
        cmd = {**approval, "generation":1, "action":"enable"}
        self.assertTrue(self.call(cmd)["enabled"])
        uri = "plugins/" + pkg["id"]
        detail = self.call(None, path=uri)
        self.assertTrue(detail["latest"]["timestamp"])
        self.assertEqual(len(detail["history"]), 1)
        self.assertTrue(self.call(None, path=uri+"?after="+detail["cursor"])["unchanged"])
        self.assertNotIn("package", detail)
        self.assertEqual(f.proxied(), (200,b"ok"))
        self.call({**cmd,"action":"uninstall","generation":2},400)
        f.stop()
        f.start(self.test.log)
        self.assertTrue(self.ctl("show", pkg["id"])["enabled"])
        self.assertEqual(self.call(None,path="overview")["plugins"][0]["id"],pkg["id"])
        self.assertEqual(self.call(None,path="workloads?offset=0")["plugins"][0]["id"],pkg["id"])
        settings = dict(cmd, generation=2, action="configure", interval=30, retention=2, alerts=True)
        self.call({**settings,"interval":1},400)
        self.call(settings)
        self.keys.write_text("revoked")
        self.call(dict(cmd,generation=3,action="disable"))
        self.call(dict(cmd,generation=4),400)
        self.keys.write_text(self.pub)
        m = self.path / "example/manifest.json"
        m.write_text(json.dumps({**json.loads(m.read_text()),"version":"0.2.0"}))
        update = self.bundle("example","second")
        self.call(dict(update,generation=4))
        rollback = self.call(dict(cmd,action="rollback",generation=5))
        self.assertFalse(rollback["enabled"])
        self.assertEqual(rollback["info"]["digest"],pkg["digest"])
        self.assertEqual(len(self.call(None,path=uri)["history"]),1)
        self.call(dict(cmd,action="uninstall",generation=6))
        self.assertEqual(self.ctl("list")["plugins"],[])
        self.assertEqual(f.proxied(), (200,b"ok"))

    @unittest.skipUnless(os.environ.get("PINGHUB_TEST_PLUGIN_UI"), "Enable the Playwright checks explicitly")
    def test_browser(self):
        self.bundle("example", "local")
        self.bundle(root/"plugins/hostinger", "hostinger")
        subprocess.run(["node", str(root/"scripts/playwright-plugins.mjs"), self.f.base,
                        str(self.path/"local.phplug"), str(self.path/"hostinger.phplug")],
                       env={**os.environ, "PINGHUB_ADMIN_PASSWORD":lab.PASSWORD}, check=True,timeout=100)

    def test_provider_no_credentials(self):
        pkg = self.bundle(root/"plugins/hostinger", "vps")
        self.call(pkg)
        cmd = dict(pkg,generation=1)
        self.call(dict(cmd,action="enable"),400)
        error = self.call(dict(cmd,action="machines"),400)
        self.assertNotIn(str(self.path),str(error))
        self.assertFalse(self.ctl("show",pkg["id"])["enabled"])
        self.assertEqual(self.f.proxied(),(200,b"ok"))

    @unittest.skipUnless(os.environ.get("PINGHUB_TEST_WASM"), "Install wasm32-unknown-unknown and enable the SDK checks")
    def test_wasm(self):
        self.tool("new", "usage", "--wasm")
        subprocess.run(["rustc", "--target=wasm32-unknown-unknown", "--crate-type=cdylib",
                        "-C", "opt-level=s", "-C", "panic=abort", "metric.rs", "-o", "plugin.wasm"],
                       cwd=self.path/"usage",check=True)
        self.tool("test", "usage")
        pkg = self.bundle("usage","usage")
        self.call(pkg)
        self.call(dict(pkg,generation=1,action="enable"))
        detail = self.call(None,path="plugins/" + pkg["id"])
        self.assertTrue(0 <= detail["latest"]["values"][0] <= 100)
        self.assertEqual(self.f.proxied(), (200,b"ok"))

    def test_feed_and_scheduled_failure(self):
        src = self.path / "example"
        m = src / "manifest.json"
        m.write_text(json.dumps({**json.loads(m.read_text()),"source":"feed",
                                 "permissions":["feed.read","dashboard.panel"]}))
        (src / "config.schema.json").write_text('{"intervalSeconds":30,"retentionDays":1}')
        pkg = self.bundle(src,"feed")
        self.call(pkg)
        cmd = dict(pkg,generation=1,action="enable")
        self.call(cmd,400)
        feed = self.path / "local.example.json"
        feed.write_text('{"memoryUsed":123,"sensitive":"private"}')
        self.call(cmd)
        feed.unlink()
        uri = "plugins/" + pkg["id"]
        lab.wait_until(lambda: self.call(None,path=uri)["failures"] > 0, seconds=42)
        detail = self.call(None,path=uri)
        self.assertEqual(detail["latest"]["values"][0],123)
        self.assertNotIn("private",json.dumps(detail))
        self.assertEqual(detail["summary"]["state"],"unavailable")
        self.assertEqual(self.f.proxied(),(200,b"ok"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
