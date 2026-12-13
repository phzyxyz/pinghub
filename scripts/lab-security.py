"""Exercise the local account lifecycle on a disposable, loopback-only console."""
import base64
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
import unittest

spec = importlib.util.spec_from_file_location("first", Path(__file__).with_name("lab-first-use.py"))
first = importlib.util.module_from_spec(spec)
spec.loader.exec_module(first)
lab = first.lab


@unittest.skipUnless(lab.BIN, "Set PINGHUB_BIN to a test daemon")
class Console(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.dir = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="pinghub-console-access-")))
        with contextlib.ExitStack() as ports:
            numbers = [ports.enter_context(lab.reserve()).getsockname()[1] for _ in range(4)]
        self.f = lab.Fixture(self.dir, *numbers)
        self.password = secrets.token_hex(20)
        self.log = self.stack.enter_context((self.dir / "server.log").open("wb"))
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PINGHUB_")}
        self.env.update(PINGHUB_HOST_ADDRESS=f"127.0.0.1:{self.f.host}")
        self.config = self.dir / "config.yaml"
        self.config.write_text(self.f.config(self.f.listener))
        self.stack.callback(self.f.stop)
        self.start()

    def start(self):
        self.f.daemon = subprocess.Popen([lab.BIN, "--config", str(self.config)], cwd=self.dir, env=self.env,
                                         stdout=self.log, stderr=self.log)
        lab.wait_until(lambda: self.f.request("session")[0] == 200)
        self.token = None
        if self.f.request("session")[1]["setup"]:
            def token():
                matches = re.findall(rb"setup code +([0-9a-f]{64})", (self.dir/"server.log").read_bytes())
                return matches[-1].decode() if matches else None
            self.token = lab.wait_until(token)

    def call(self, path, data=None, expected=200):
        status, body, headers = self.f.request(path, data)
        self.assertEqual(status,expected,path)
        if "Set-Cookie" in headers:
            self.f.cookie = headers["Set-Cookie"].split(";")[0]
        return body

    def owner(self):
        return self.call("setup",dict(user="alice",password=self.password,token=self.token))

    def test_private_setup_and_restart(self):
        self.assertTrue(self.call("session")["setup"])
        self.call("setup",dict(user="alice",password=self.password,token="invalid"),400)
        self.call("setup",dict(user="alice",password="short",token=self.token),400)
        self.assertEqual(self.owner()["user"],"alice")
        self.call("setup",dict(user="bob",password=self.password,token=self.token),409)
        self.call("config")
        db=self.dir/".console"/"accounts.json"
        self.assertFalse(self.password in db.read_text())
        self.assertFalse(self.token in db.read_text())
        self.assertIn("$argon2id$",db.read_text())
        if os.name=="posix":
            self.assertEqual(db.stat().st_mode & 0o777,0o600)
        self.f.stop()
        self.start()
        self.assertFalse(self.call("session")["setup"])
        self.assertFalse(self.call("session")["authenticated"])
        self.call("login",dict(user="alice",password=self.password))
        self.assertTrue(self.call("security")["owner"])

    def test_authenticator_recovery_and_regeneration(self):
        setup=dict(user="alice",token=self.token)
        qr=self.call("setup",dict(setup,enroll=True))
        self.assertGreater(qr["size"],25)
        def code(q):
            return first.otp(base64.b32decode(q["secret"]),int(time.time())//30)
        self.call("setup",dict(setup,password=self.password,id=qr["id"],code="invalid"),400)
        done=self.call("setup",dict(setup,password=self.password,id=qr["id"],code=code(qr)))
        codes=done["codes"]
        self.assertTrue(done["mfa"])
        self.assertEqual(len(set(codes)),10)
        self.assertFalse(any(c in (self.dir/".console"/"accounts.json").read_text() for c in codes))
        auth=dict(user="alice",password=self.password)
        self.call("logout",{})
        self.call("login",auth,401)
        self.call("login",dict(auth,code=codes[0]))
        self.assertEqual(self.call("security")["remaining"],9)
        self.f.stop()
        self.start()
        self.call("login",dict(auth,code=codes[0]),401)
        self.call("login",dict(auth,code=codes[1]))
        new=self.call("security",dict(action="regenerate"))["codes"]
        self.call("logout",{})
        self.call("login",dict(auth,code=codes[2]),401)
        self.call("login",dict(auth,code=new[0]))
        self.call("security",dict(action="disable"))
        self.call("logout",{})
        self.assertFalse(self.call("login",auth)["mfa"])

    def test_sessions_and_login_history(self):
        self.owner()
        self.call("login",dict(user="alice",password="wrong"),401)
        old=self.f.cookie
        self.f.cookie=""
        self.call("login",dict(user="alice",password=self.password))
        now=self.f.cookie
        info=self.call("security")
        self.assertEqual(len(info["sessions"]),2)
        self.assertEqual([e["result"] for e in info["history"]][:2],["Signed in","Failed"])
        self.assertFalse(any(c.split("=")[1] in json.dumps(info) for c in (old,now)))
        other=next(s for s in info["sessions"] if not s["current"])
        self.call("security",dict(action="revoke",id=other["id"]))
        self.f.cookie=old
        self.assertFalse(self.call("session")["authenticated"])
        self.f.cookie=now
        self.call("security",dict(action="endOthers"))
        self.assertEqual(len(self.call("security")["sessions"]),1)
        self.f.stop()
        self.start()
        self.call("login",dict(user="alice",password=self.password))
        self.assertTrue(any(e["result"]=="Failed" for e in self.call("security")["history"]))

    def test_named_roles_and_individual_controls(self):
        self.owner()
        owner=self.f.cookie
        first=self.call("security",dict(action="create",user="sam",viewer=True))["temporary"]
        self.call("security",dict(action="delete",user="alice"),403)
        owner_id=self.call("security")["sessions"][0]["id"]
        self.f.cookie=""
        self.assertTrue(self.call("login",dict(user="sam",password=first))["changePassword"])
        self.call("overview",expected=403)
        pw=secrets.token_hex(20)
        self.call("security",dict(action="password",password=pw))
        self.call("overview")
        self.call("config",expected=403)
        view=self.call("security")
        self.assertEqual(view["accounts"],[])
        self.assertTrue(all(x["user"]=="sam" for x in view["history"]+view["sessions"]))
        self.call("security",dict(action="revoke",id=owner_id),400)
        self.call("security",dict(action="create",user="max",viewer=False),403)
        viewer=self.f.cookie
        self.f.cookie=owner
        self.call("security",dict(action="role",user="sam",viewer=False))
        self.f.cookie=viewer
        self.assertFalse(self.call("session")["authenticated"])
        self.call("login",dict(user="sam",password=pw))
        self.call("config")
        self.call("security",dict(action="reset",user="alice"),403)
        self.f.cookie=owner
        self.call("security",dict(action="reset",user="sam"))
        self.call("login",dict(user="sam",password=pw),401)
        self.call("security",dict(action="delete",user="sam"))
        self.assertEqual(len(self.call("security")["accounts"]),1)

    def test_host_managed_security(self):
        self.f.stop()
        self.env.update(PINGHUB_ADMIN_PASSWORD=self.password, PINGHUB_ADMIN_ORIGIN="https://console.example.org")
        self.start()
        session=self.call("login",dict(user="admin",password=self.password))
        self.assertTrue(session["secureCookie"])
        data=self.call("security")
        self.assertTrue(data["external"])
        self.assertFalse(data["canRegister"])
        self.call("security",dict(action="password",password=secrets.token_hex(16)),400)

    @unittest.skipUnless(os.environ.get("PINGHUB_FIRST_USE_BROWSER"),"Enable browser tests")
    def test_setup_and_passkeys_in_browser(self):
        subprocess.run(["node",str(Path(__file__).with_name("playwright-security.mjs"))],
                       input=json.dumps(dict(url=f"http://localhost:{self.f.admin}",token=self.token,password=self.password)),
                       text=True,check=True,timeout=150)


if __name__ == "__main__":
    unittest.main(verbosity=2)
