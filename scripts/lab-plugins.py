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
        if os.name != "nt":
            # External inputs belong to the operator. Use private creation modes
            # without changing the daemon's inherited directory umask.
            self.addCleanup(os.umask,os.umask(0o077))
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
        self.policy=self.path / "policy.json"
        self.policy.write_text('{}')
        env = patch.dict(os.environ, PINGHUB_PLUGIN_POLICY=str(self.policy), PINGHUB_PLUGIN_KEYS=str(self.keys),
                         PINGHUB_PLUGIN_FEEDS=str(self.path),
                         PINGHUB_HOSTINGER_TOKEN_FILE=str(self.path / "absent"))
        env.start()
        self.addCleanup(env.stop)
        self.test = lab.ReliabilityTest("test_external_route_ownership")
        self.addCleanup(self.test.doCleanups)
        if os.name != "nt":
            os.umask(0o002)
        self.test.setUp()
        if os.name != "nt":
            os.umask(0o077)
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

    @unittest.skipIf(os.name=="nt","Unix permissions")
    def test_private_state_and_inputs(self):
        pkg=self.bundle("example","private")
        self.policy.chmod(0o664)
        self.call(pkg,400)
        self.policy.chmod(0o600)
        self.call(pkg)
        state=next(self.f.path.rglob("local.example.json"))
        self.assertEqual(state.parent.stat().st_mode & 0o777,0o700)
        self.assertEqual(state.stat().st_mode & 0o777,0o600)
        self.keys.chmod(0o664)
        self.call(dict(pkg,generation=1,action="enable"),400)
        self.keys.chmod(0o600)
        self.call(dict(pkg,generation=1,action="enable"))

    def test_operations_packages(self):
        catalog = self.ctl("browse")
        for item in catalog[3:]:
            identity = item["manifest"]["id"]
            key = identity.split(".")[-1]
            value = json.loads((root/"plugins"/key/"fixture.json").read_text())
            feed = self.path / (identity + ".json")
            feed.write_text(json.dumps({**value["data"],"alert":1}))
            feed.chmod(0o600)
            args = dict(id=identity,generation=0,digest=item["digest"],grants=item["manifest"]["permissions"])
            trial = self.call(dict(args, builtin=identity, action="try"))
            self.assertEqual(trial["latest"]["values"], value["expected"])
            self.assertTrue(trial["latest"]["alert"])
            self.call(dict(args, action="cancel", ticket=trial["ticket"]))
        self.assertEqual(self.call(None)["plugins"], [])

    def test_offline_trial_and_revocation(self):
        self.keys.unlink()
        catalog = self.ctl("browse")
        self.assertEqual(len(catalog), 11)
        self.assertFalse(self.ctl("doctor")["localKeys"])
        item = catalog[0]
        identity = item["manifest"]["id"]
        self.assertEqual(identity, "org.pinghub.system")
        review = self.call({"builtin":identity}, path="plugins/inspect")
        self.assertTrue(review["review"]["bundled"])
        approve = dict(id=identity,generation=0,digest=item["digest"],grants=item["manifest"]["permissions"])
        trial = self.call(dict(approve, builtin=identity,action="try"))
        self.assertEqual(self.call(None)["plugins"],[])
        self.assertTrue(trial["latest"]["collectedAt"])
        self.call({}, 409, "upgrade")
        activate = dict(approve, action="activate",ticket=trial["ticket"])
        self.call(dict(activate,ticket="bad"),400)
        self.call(dict(activate,grants=[]),400)
        self.assertTrue(self.call(activate)["enabled"])
        self.call(activate,400)
        self.assertTrue(self.call(None,path="plugins/tools/doctor")["handoffBlocked"])
        refusal = self.call({}, 409, "upgrade")
        self.assertIn("supervised restart", str(refusal))
        self.assertEqual(self.f.proxied(), (200,b"ok"))
        self.call(dict(approve,generation=1,action="disable"))
        for rule in ({"disableBuiltins":True},{"revokedDigests":[item["digest"]]},
                     {"revokedPublishers":[item["publisher"]]}):
            self.policy.write_text(json.dumps(rule))
            view=self.call({"builtin":identity},path="plugins/inspect")
            self.assertFalse(view["review"]["trusted"])
            self.call(dict(approve,generation=2,action="enable"),400)
        self.assertEqual(self.f.proxied(),(200,b"ok"))

    def test_review_is_separate_from_authority(self):
        pkg=self.bundle("example","first")
        self.policy.write_text('{"scopes":[]}')
        result=self.call({"package":pkg["package"]},path="plugins/inspect")
        self.assertTrue(result["review"]["signatureValid"])
        self.assertFalse(result["review"]["trusted"])
        self.call(pkg,400)
        self.policy.write_text(json.dumps({"scopes":[dict(publisher=self.pub.strip(),ids=[pkg["id"]],
                                                        grants=pkg["grants"],sources=["system"])]}))
        trial=self.call(dict(pkg,action="try"))
        final=dict(pkg,action="activate",ticket=trial["ticket"])
        self.policy.write_text('{"scopes":[]}')
        self.call(final,400)
        self.assertEqual(self.call(None)["plugins"],[])
        self.policy.write_text('{}')
        self.call(final,400)
        self.call(pkg)

    def test_live_update_preserves_settings_and_rollback(self):
        first=self.bundle("example","first")
        self.call(first)
        self.call(dict(first,generation=1,action="configure",interval=90,retention=3,alerts=True))
        self.call(dict(first,generation=2,action="enable"))
        path=self.path/"example/manifest.json"
        path.write_text(json.dumps({**json.loads(path.read_text()),"version":"0.2.0"}))
        second=dict(self.bundle("example","second"),generation=3,action="try")
        self.call(dict(second,grants=[]),400)
        trial=self.call(second)
        self.assertEqual(self.call(None)["plugins"][0]["info"]["digest"],first["digest"])
        self.call(dict(second,ticket=trial["ticket"],action="cancel"))
        self.call(dict(second,ticket=trial["ticket"],action="update"),400)
        trial=self.call(second)
        update=dict(second,action="update",ticket=trial["ticket"])
        updated=self.call(update)
        self.assertEqual((updated["interval"],updated["retention"],updated["alerts"]),(90,3,True))
        self.assertTrue(updated["enabled"])
        self.call(update,400)
        rollback=dict(first,generation=4,action="rollback")
        self.policy.write_text(json.dumps({"revokedDigests":[first["digest"]]}))
        self.call(rollback,400)
        self.policy.write_text("{}")
        self.assertTrue(self.call(rollback)["enabled"])
        self.assertEqual(self.call(None)["plugins"][0]["info"]["digest"],first["digest"])

        # Both retained slots are occupied. The third package must survive
        # a review without replacing either, even when no upload is repeated.
        path.write_text(json.dumps({**json.loads(path.read_text()),"version":"0.3.0"}))
        third=dict(self.bundle("example","third"),generation=5,action="try")
        confirm={k:v for k,v in third.items() if k!="package"}
        trial=self.call(third)
        self.call(dict(confirm,action="cancel",ticket=trial["ticket"]))
        self.assertEqual(self.call(None)["plugins"][0]["previous"]["digest"],second["digest"])
        trial=self.call(third)
        self.call(dict(confirm,action="update",ticket=trial["ticket"],grants=[]),400)
        self.assertTrue(self.call(dict(confirm,action="update",ticket=trial["ticket"]))["enabled"])
        self.assertEqual(self.call(None)["plugins"][0]["info"]["digest"],third["digest"])
        self.assertTrue(self.call(dict(first,generation=6,action="rollback"))["enabled"])
        self.assertFalse(list(self.f.path.rglob(".review-*")))

    def test_interrupted_review_and_committed_update(self):
        def restart():
            self.f.stop(abrupt=True)
            self.f.start(self.test.log)
            self.assertEqual(self.f.proxied(), (200, b"ok"))
            return self.call(None)["plugins"][0]

        first = self.bundle("example", "first")
        self.call(first)
        self.call(dict(first, action="enable", generation=1))
        manifest = self.path / "example/manifest.json"
        for generation, version in [(2, "0.2.0"), (3, "0.3.0")]:
            manifest.write_text(json.dumps({**json.loads(manifest.read_text()), "version": version}))
            trial = dict(self.bundle("example", version), generation=generation, action="try")
            confirm = {k: v for k, v in trial.items() if k != "package"}
            before = self.call(None)["plugins"][0]
            ticket = self.call(trial)["ticket"]
            after = restart()
            for key in ("info", "generation", "previous", "enabled"):
                self.assertEqual(after.get(key), before.get(key))
            self.call(dict(confirm, action="update", ticket=ticket), 400)
            ticket = self.call(trial)["ticket"]
            self.call(dict(confirm, action="update", ticket=ticket))
            saved = restart()
            self.assertEqual(saved["generation"], generation + 1)
            self.assertEqual(saved["info"]["digest"], trial["digest"])
            self.assertEqual(saved["previous"]["digest"], before["info"]["digest"])
            self.assertTrue(saved["enabled"])
            self.assertFalse(list(self.f.path.rglob(".review-*")))

    def test_publisher_rotation_requires_a_clean_install(self):
        original = self.bundle("example", "old")
        self.call(original)
        self.call(dict(original, action="enable", generation=1))
        self.call(dict(original, action="disable", generation=2))
        self.key = self.path / "replacement.key"
        replacement = self.tool("keygen", self.key)
        self.keys.write_text(self.pub.strip() + "\n" + replacement)
        manifest = self.path / "example/manifest.json"
        manifest.write_text(json.dumps({**json.loads(manifest.read_text()), "version": "0.2.0"}))
        new = self.bundle("example", "replacement")
        self.call(dict(new, generation=3, action="try"), 400)
        self.call(dict(new, generation=3), 400)
        self.assertEqual(self.call(None)["plugins"][0]["info"]["digest"], original["digest"])
        self.policy.write_text(json.dumps({"revokedPublishers": [self.pub.strip()]}))
        self.call(dict(original, action="enable", generation=3), 400)
        self.call(dict(original, action="uninstall", generation=3))
        self.call(original, 400)
        saved = self.call(new)
        self.assertFalse(saved["enabled"])
        self.assertIsNone(saved.get("previous"))
        self.assertEqual(saved["info"]["publisher"], replacement.strip())
        self.assertEqual(self.call(None, path="plugins/" + new["id"])["history"], [])
        self.call(dict(new, action="enable", generation=1))
        self.assertEqual(self.f.proxied(), (200, b"ok"))

    def test_damage_isolation_and_feed_freshness(self):
        first=self.bundle("example","first")
        self.call(first)
        self.f.stop()
        state=next(self.f.path.rglob('local.example.json'))
        damage=state.with_name("local.broken.json")
        damage.write_text("{")
        self.f.start(self.test.log)
        listing=self.call(None)
        self.assertEqual(listing['damaged'],['local.broken'])
        self.assertEqual(listing['plugins'][0]['info']['digest'],first['digest'])
        self.assertEqual(damage.read_text(),"{")
        self.tool("new","queue","--source","feed")
        q=dict(self.bundle('queue','queue'),action='try')
        feed=self.path/'local.queue.json'
        feed.write_text('{"queued":0}')
        os.utime(feed,(1,1))
        self.call(q,400)
        feed.write_text('{"queued":false}')
        self.call(q,400)
        feed.write_text('{"queued":0}')
        if os.name!='nt':
            link=feed.with_suffix(".bak")
            feed.rename(link)
            feed.symlink_to(link)
            self.call(q,400)
            feed.unlink()
            link.rename(feed)
        trial=self.call(q)
        self.assertEqual(trial["latest"]["values"],[0,None,None,None])
        self.f.stop()
        self.f.start(self.test.log)
        self.call(dict(q,action="activate",ticket=trial["ticket"]),400)
        self.assertEqual(self.f.proxied(),(200,b"ok"))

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
