"""Exercise the local account lifecycle on a disposable, loopback-only console."""
import base64
import contextlib
import datetime
import hashlib
import hmac
import importlib.util
import http.client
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

    def test_metrics_on_private_and_forwarded_consoles(self):
        def scrape(expected, **headers):
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1", self.f.admin, timeout=5)) as client:
                client.request("GET", "/metrics", headers=headers)
                response = client.getresponse()
                self.assertEqual(response.status, expected)
                response.read()

        scrape(401)
        self.owner()
        scrape(200, Cookie=self.f.cookie)
        self.f.stop()
        self.env["PINGHUB_ADMIN_ORIGIN"] = "https://console.example.org"
        self.start()
        self.assertTrue(self.call("session")["secureCookie"])
        for forwarded in ({}, {"CF-Connecting-IP": "192.0.2.1"}, {"X-Forwarded-For": "127.0.0.1"}):
            scrape(401, Host="console.example.org", **forwarded)
        self.f.stop()
        self.env["PINGHUB_LOCAL_METRICS"] = "1"
        invalid = subprocess.run([lab.BIN, "--config", str(self.config)], cwd=self.dir,
                                 env=self.env, timeout=15, capture_output=True)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn(b"PINGHUB_LOCAL_METRICS", invalid.stderr)
        del self.env["PINGHUB_ADMIN_ORIGIN"]
        self.start()
        scrape(200)
        self.f.stop()
        self.env["PINGHUB_CONSOLE_RECOVERY"] = "loopback"
        self.start()
        scrape(401)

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

    def test_masked_api_keys_round_trip_and_unresolved_placeholders_cannot_apply(self):
        self.owner()
        raw = ["same-" + secrets.token_hex(15), "same-" + secrets.token_hex(15)]
        keys = {"apiKey": {"header": "x-api-key", "keys": raw}}
        status, view, _ = self.f.request("middlewares/team", keys, method="PUT",
                                         revision=self.call("config")["revision"], create=True)
        self.assertEqual(status, 200)
        self.assertTrue(all(value not in json.dumps(view) for value in raw))
        values = view["config"]["http"]["middlewares"]["team"]["apiKey"]["keys"]
        self.assertEqual(values, ["saved-key-1:***", "saved-key-2:***"])
        valid = {"yaml": view["yaml"]}
        self.call("config/validate", valid)
        self.call("config/apply", valid)
        self.assertTrue(all(value in self.config.read_text() for value in raw))
        for old in ["same:***", "saved-key-99:***"]:
            invalid = {"yaml": view["yaml"].replace("saved-key-1:***", old)}
            for endpoint in ["config/validate", "config/diff", "config/apply"]:
                self.call(endpoint, invalid, 422)
        self.assertTrue(all(value in self.config.read_text() for value in raw))

    def test_storage_rotation_survives_restart_and_retires_both_auth_methods(self):
        self.call("storage/keys", expected=401)
        self.owner()
        self.assertNotIn("secretKey", self.call("buckets"))
        status, initial, headers = self.f.request("storage/keys")
        self.assertEqual(status, 200)
        self.assertIn("no-store", headers["Cache-Control"])
        secret = initial["secretKey"]
        self.assertTrue(bool(re.fullmatch("[a-f0-9]{48}", secret)))
        if os.name == "posix":
            self.assertEqual((self.dir / "host.yaml").stat().st_mode & 0o777, 0o600)

        def request(headers):
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1", self.f.host, timeout=5)) as c:
                c.request("GET", "/s3", headers=headers)
                response = c.getresponse()
                self.assertIn("no-store", response.getheader("Cache-Control", ""))
                return response.status

        def signed(key, age=0):
            now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=age)
            date = now.strftime("%Y%m%dT%H%M%SZ")
            scope = date[:8] + "/us-east-1/s3/aws4_request"
            names = "host;x-amz-date"
            canonical = (f"GET\n/s3\n\nhost:127.0.0.1:{self.f.host}\nx-amz-date:{date}\n\n"
                         f"{names}\n{hashlib.sha256(b'').hexdigest()}")
            message = f"AWS4-HMAC-SHA256\n{date}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
            signing = ("AWS4" + key).encode()
            for part in scope.split("/"):
                signing = hmac.digest(signing, part.encode(), "sha256")
            signature = hmac.digest(signing, message.encode(), "sha256").hex()
            return {"x-amz-date": date, "Authorization": (
                f"AWS4-HMAC-SHA256 Credential={initial['accessKey']}/{scope}, "
                f"SignedHeaders={names}, Signature={signature}")}

        def verify(key, expected):
            self.assertEqual(request({"Authorization": "Bearer " + key}), expected)
            self.assertEqual(request(signed(key)), expected)

        self.assertEqual(request({}), 403)
        verify(secret, 200)
        self.assertEqual(request(signed(secret, age=1200)), 403)
        replacement = self.call("storage/keys", {})["secretKey"]
        self.assertTrue(secret != replacement)
        verify(secret, 403)
        verify(replacement, 200)
        self.f.stop()
        self.start()
        verify(secret, 403)
        verify(replacement, 200)
        log = (self.dir / "server.log").read_bytes()
        self.assertTrue(all(key.encode() not in log for key in [secret, replacement]))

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

    def test_password_challenge_and_session_rotation(self):
        self.owner()
        codes = self.enroll()
        auth = dict(user="alice", password=self.password, step="password")
        original = self.f.cookie
        self.f.cookie = ""
        self.assertNotIn("codeAvailable", self.call("session"))
        self.assertEqual(self.call("login", dict(auth, password="wrong"), 401),
                         self.call("login", dict(auth, user="missing"), 401))
        status, result, headers = self.f.request("login", auth)
        self.assertEqual(status, 202)
        self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(set(result), {"authenticated", "challenge", "recovery"})
        self.assertFalse(result["authenticated"])
        self.assertTrue(result["recovery"])
        self.assertFalse(self.call("session")["authenticated"])
        self.call("config", expected=401)
        proof = dict(user="alice", challenge=result["challenge"], step="verify", code=codes[0])
        self.call("login", dict(proof, user="someone"), 410)
        self.call("login", dict(proof, password=self.password), 422)
        self.f.cookie = original
        self.call("reauth", proof, 410)
        self.f.cookie = ""
        self.call("login", dict(proof, code="bad"), 401)
        self.assertTrue(self.call("login", proof)["authenticated"])
        self.call("login", dict(proof, code=codes[1]), 410)
        self.assertEqual(self.call("security")["remaining"], 9)
        self.assertEqual(self.call("security")["history"][0]["method"], "Recovery code")
        second = self.f.cookie
        proof.update(challenge=self.call("reauth", auth, 202)["challenge"], code=codes[1])
        self.f.cookie = original
        self.call("reauth", proof, 410)
        self.f.cookie = second
        self.call("login", proof, 410)
        self.call("reauth", proof)
        self.assertNotEqual(self.f.cookie, second)
        self.f.cookie = second
        self.call("config", expected=401)

    def test_challenge_cancellation_attempt_limit_and_revocation(self):
        self.owner()
        codes = self.enroll()
        auth = dict(user="alice", password=self.password, step="password")
        def begin():
            return dict(user="alice", step="verify", code=codes[0],
                        challenge=self.call("login", auth, 202)["challenge"])
        proof = begin()
        self.call("login", dict(user="alice", step="cancel", challenge=proof["challenge"]))
        self.call("login", proof, 410)
        proof = begin()
        for status in [401, 401, 410]:
            self.call("login", dict(proof, code="invalid"), status)
        self.call("login", proof, 410)
        self.assertEqual(self.call("security")["remaining"], 10)
        proof = begin()
        self.call("security", dict(action="regenerate"))
        self.call("login", proof, 410)
        proof = begin()
        self.call("logout/all", {})
        self.call("login", proof, 410)
        proof = begin()
        self.f.stop()
        self.start()
        self.call("login", proof, 410)
        self.assertFalse(self.call("session")["authenticated"])

    def test_password_success_does_not_reset_factor_failure_limit(self):
        self.owner()
        codes = self.enroll()
        self.call("logout", {})
        auth = dict(user="alice", password=self.password, step="password")
        for _ in range(5):
            challenge = self.call("login", auth, 202)["challenge"]
            self.call("login", dict(user="alice", step="verify", code="invalid",
                                    challenge=challenge), 401)
        self.call("login", auth, 429)
        self.call("login", dict(user="alice", step="verify", code=codes[0],
                                challenge=challenge), 429)
        self.assertFalse(self.call("session")["authenticated"])

    def test_exhausted_recovery_codes_and_password_change(self):
        self.owner()
        codes = self.enroll()
        auth = dict(user="alice", password=self.password, step="password")
        for code in codes:
            ticket = self.call("login", auth, 202)
            self.assertTrue(ticket["recovery"])
            self.call("login", dict(user="alice", step="verify", challenge=ticket["challenge"], code=code))
        ticket = self.call("login", auth, 202)
        self.assertFalse(ticket["recovery"])
        self.call("security", dict(action="password", password=secrets.token_hex(20)))
        self.call("login", dict(user="alice", step="verify", challenge=ticket["challenge"], code=codes[0]), 410)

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
        self.call("storage/keys",expected=403)
        self.call("storage/keys",{},403)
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

    def policy(self, **changes):
        settings=self.call("security")["policy"]
        return dict(settings,**changes)

    def save_policy(self, **changes):
        draft=self.policy(**changes)
        plan=self.call("security",dict(action="previewPolicy",policy=draft))
        self.call("security",dict(action="applyPolicy",id=plan["id"],backup=True))
        return plan

    def enroll(self):
        qr=self.call("security",dict(action="enroll"))
        otp=first.otp(base64.b32decode(qr["secret"]),int(time.time())//30)
        return self.call("security",dict(action="confirm",id=qr["id"],code=otp))["codes"]

    def test_require_mfa_and_safe_promotion(self):
        self.owner()
        self.call("security",dict(action="previewPolicy",policy=self.policy(requireMfa=True)),400)
        codes=self.enroll()
        plan=self.call("security",dict(action="previewPolicy",policy=self.policy(requireMfa=True)))
        self.call("security",dict(action="applyPolicy",id=plan["id"]),400)
        owner=self.f.cookie
        self.f.cookie=""
        self.call("login",dict(user="alice",password=self.password,code=codes[0]))
        other=self.f.cookie
        self.f.cookie=owner
        self.assertEqual(self.save_policy(requireMfa=True)["ending"],1)
        self.f.cookie=other
        self.call("config",expected=401)
        self.f.cookie=owner
        self.call("security",dict(action="disable"),400)
        self.call("security",dict(action="create",user="pat",viewer=False),400)
        temp=self.call("security",dict(action="create",user="pat",viewer=True))["temporary"]
        promote=dict(action="role",user="pat",viewer=False)
        self.call("security",promote,400)
        self.f.cookie=""
        self.call("login",dict(user="pat",password=temp))
        password=secrets.token_hex(18)
        self.call("security",dict(action="password",password=password))
        backup=self.enroll()
        self.f.cookie=owner
        self.call("security",promote)
        self.call("security",dict(action="reset",user="pat"),400)
        self.f.stop()
        self.start()
        self.call("login",dict(user="pat",password=password),401)
        self.call("login",dict(user="pat",password=password,code=backup[0]))
        self.assertIsNone(self.call("security")["policy"])
        self.call("security",dict(action="previewPolicy",policy=plan["policy"]),403)
        self.call("login",dict(user="alice",password=self.password,code=codes[1]))
        self.save_policy(requireMfa=False)
        self.call("security",dict(action="disable"))

    def test_network_preview_recovery_and_older_store(self):
        self.owner()
        file=self.dir/".console"/"accounts.json"
        self.f.stop()
        data=json.loads(file.read_text())
        for k in ["generation","policy","alerts"]:
            data.pop(k,None)
        for a in data["accounts"].values():
            for k in ["devices","seen"]:
                a.pop(k,None)
        file.write_text(json.dumps(data))
        self.start()
        auth=dict(user="alice",password=self.password)
        self.call("login",auth)
        self.assertFalse(self.policy()["restrict"])
        def plan(items,expected=200):
            return self.call("security",dict(action="previewPolicy",policy=self.policy(restrict=True,networks=items)),expected)
        for items in [[],["bad"],["192.0.2.4"],["127.0.0.1/8"],["0.0.0.0/0"]]:
            plan(items,400)
        stale=plan(["127.0.0.1"])
        good=plan(["127.0.0.1","::1","127.0.0.1/32"])
        self.assertEqual(good["peer"],"127.0.0.1")
        self.assertEqual(good["policy"]["networks"],["127.0.0.1/32","::1/128"])
        self.call("security",dict(action="applyPolicy",id=good["id"]))
        for p in [good,stale]:
            self.call("security",dict(action="applyPolicy",id=p["id"]),400)
        self.f.stop()
        self.start()
        self.call("login",auth)
        self.assertTrue(self.policy()["restrict"])
        # Simulate an operator's address changing between starts.
        self.f.stop()
        data=json.loads(file.read_text())
        data["policy"]["networks"]=["192.0.2.0/24"]
        file.write_text(json.dumps(data))
        self.f.daemon=subprocess.Popen([lab.BIN,"--config",str(self.config)],cwd=self.dir,env=self.env,
                                       stdout=self.log,stderr=self.log)
        lab.wait_until(lambda:self.f.request("session")[0]==403)
        self.call("login",auth,403)
        self.f.stop()
        self.env["PINGHUB_CONSOLE_RECOVERY"]="loopback"
        self.start()
        self.call("security",expected=401)
        self.call("login",auth)
        self.assertTrue(self.call("security")["recoveryMode"])
        self.save_policy(restrict=False,networks=[])
        self.f.stop()
        self.env.pop("PINGHUB_CONSOLE_RECOVERY")
        self.start()
        self.call("login",auth)
        self.assertFalse(self.call("security")["recoveryMode"])

    def test_alerts_audit_scope_and_retention(self):
        self.owner()
        self.save_policy(failures=2,minutes=2,auditLimit=32)
        owner=self.f.cookie
        temp=self.call("security",dict(action="create",user="watch",viewer=True))["temporary"]
        self.f.cookie=""
        self.call("login",dict(user="watch",password=temp))
        self.call("security",dict(action="password",password=secrets.token_hex(18)))
        self.call("security/activity",expected=403)
        self.call("security",dict(action="delete",user="alice"),403)
        for _ in range(3):
            self.call("login",dict(user="alice",password="invalid"),401)
        self.assertEqual(self.call("security")["alerts"],[])
        self.f.cookie=owner
        alerts=self.call("security")["alerts"]
        self.assertEqual([a["kind"] for a in alerts],["Repeated sign-in failures"])
        self.call("login",dict(user="alice",password=self.password))
        notices=self.call("security")["alerts"]
        self.assertEqual(notices[0]["kind"],"Sign-in after repeated failures")
        self.call("security",dict(action="acknowledge",through=notices[0]["id"]))
        self.assertEqual(self.call("session")["alerts"],0)
        info=self.call("security/activity")
        self.assertTrue(info["healthy"])
        self.assertTrue(any(x["user"]=="watch" and x["status"]==403 for x in info["entries"]))
        self.assertTrue(any("Create viewer" in x["action"] for x in info["entries"]))
        for _ in range(34):
            self.call("security",dict(action="endOthers"))
        self.assertEqual(len(self.call("security/activity")["entries"]),32)
        self.save_policy(auditLimit=0,newDevice=False,suspicious=False)
        previous=self.call("security/activity")["entries"]
        self.call("security",dict(action="endOthers"))
        self.assertEqual(previous,self.call("security/activity")["entries"])
        self.f.stop()
        self.start()
        self.call("login",dict(user="alice",password=self.password))
        self.assertEqual(self.call("session")["alerts"],0)
        self.assertEqual(previous,self.call("security/activity")["entries"])
        path=self.dir/".console"/"activity.json"
        for secret in [self.password,temp,owner.split("=")[-1]]:
            self.assertNotIn(secret,path.read_text())
        if os.name=="posix":
            self.assertEqual(path.stat().st_mode&0o777,0o600)

    def test_end_all_sessions_scope(self):
        self.owner()
        owner=self.f.cookie
        temp=self.call("security",dict(action="create",user="watch",viewer=True))["temporary"]
        self.f.cookie=""
        self.call("login",dict(user="watch",password=temp))
        viewer=self.f.cookie
        self.f.cookie=""
        self.call("login",dict(user="alice",password=self.password))
        second=self.f.cookie
        self.call("logout/all",{})
        for session in (owner,second):
            self.f.cookie=session
            self.assertFalse(self.call("session")["authenticated"])
        self.f.cookie=viewer
        self.assertTrue(self.call("session")["authenticated"])
        self.call("logout/all",{})
        self.assertFalse(self.call("session")["authenticated"])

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
