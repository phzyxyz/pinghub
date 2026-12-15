"""First-use checks on disposable, loopback-only listeners. No public issuance."""
import base64
import contextlib
import errno
import hashlib
import hmac
import http.server
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

module = importlib.util.spec_from_file_location("lab", Path(__file__).with_name("lab-reliability.py"))
lab = importlib.util.module_from_spec(module)
module.loader.exec_module(lab)


def reserve_tls_port(sockets):
    # HTTPS and HTTP/3 need the same port number on TCP and UDP.
    for _ in range(16):
        tcp = sockets.enter_context(lab.reserve())
        udp = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        try:
            udp.bind(tcp.getsockname())
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
            continue
        return tcp.getsockname()[1]
    raise RuntimeError("No free TCP and UDP listener pair for the first-use test")


class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/health" else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def otp(key, step):
    digest = hmac.digest(key, step.to_bytes(8, "big"), hashlib.sha1)
    offset = digest[-1] & 15
    return "%06d" % ((int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff) % 1000000)


@unittest.skipUnless(lab.BIN, "Set PINGHUB_BIN")
class FirstUse(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="pinghub-first-")))
        app = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
        stack.callback(app.server_close)
        threading.Thread(target=app.serve_forever, daemon=True).start()
        stack.callback(app.shutdown)
        sockets = stack.enter_context(contextlib.ExitStack())
        ports = [sockets.enter_context(lab.reserve()).getsockname()[1] for _ in range(3)]
        ports.append(reserve_tls_port(sockets))
        f = self.f = lab.Fixture(root, *ports[:3], app.server_port)
        self.app = f"http://127.0.0.1:{app.server_port}"
        self.viewer = secrets.token_hex(20)
        self.key = secrets.token_bytes(20)
        (root / "factor").write_text(base64.b32encode(self.key).decode())
        (root / "viewer").write_text(self.viewer)
        cfg = (Path(__file__).resolve().parents[1] / "config.example.yaml").read_text()
        for before, after in [(8080,f.listener),(8443,ports[3]),(9080,f.admin),(3000,app.server_port)]:
            cfg = cfg.replace(f":{before}", f":{after}")
        if self._testMethodName == "test_viewer_console_and_admin_factor":
            cfg = (f"admin:\n  address: 127.0.0.1:{f.admin}\nentryPoints:\n"
                   f"  web:\n    address: 127.0.0.1:{f.listener}\n"
                   f"  websecure:\n    address: 127.0.0.1:{ports[3]}\n    http:\n      tls: {{}}\n"
                   "certificatesResolvers:\n  local:\n    acme:\n      ca: internal\n      storage: ./certs\n")
        (root / "config.yaml").write_text(cfg)
        self.log = stack.enter_context((root / "daemon.log").open("wb"))
        self.env = {k:v for k,v in os.environ.items() if not k.startswith("PINGHUB_")}
        self.env.update(PINGHUB_ADMIN_PASSWORD=lab.PASSWORD, PINGHUB_ADMIN_TOTP_FILE=str(root / "factor"),
                        PINGHUB_VIEWER_PASSWORD_FILE=str(root / "viewer"), PINGHUB_ADMIN_SECURE_COOKIE="1",
                        PINGHUB_HOST_ADDRESS=f"127.0.0.1:{f.host}")
        self.cmd = [str(Path(lab.BIN).resolve()), "--config", str(root / "config.yaml")]
        sockets.close()
        f.daemon = subprocess.Popen(self.cmd, cwd=root, env=self.env, stdout=self.log, stderr=self.log)
        stack.callback(f.stop)
        lab.wait_until(lambda: f.request("session")[0] == 200)
        self.step = int(time.time()) // 30
        self.admin = {"user":"admin", "password":lab.PASSWORD, "code":otp(self.key, self.step)}
        status, result, headers = f.request("login", self.admin)
        self.assertEqual(status, 200)
        self.assertTrue(result["mfa"])
        for flag in ("Secure", "HttpOnly", "SameSite=Strict"):
            self.assertIn(flag, headers["Set-Cookie"])
        f.cookie = headers["Set-Cookie"].split(";")[0]

    def test_credential_requests_have_a_separate_size_limit(self):
        oversized = {"user": "admin", "password": "x" * 65536}
        for route in ("login", "reauth"):
            status, body, _ = self.f.request(route, oversized, auth=route == "reauth")
            self.assertEqual(status, 413)
            self.assertIn("64 KiB", body["message"])
            status, body, _ = self.f.request(route, {}, auth=route == "reauth")
            self.assertEqual(status, 422)
            self.assertIn("JSON", body["message"])
        self.assertTrue(self.f.request("session")[1]["authenticated"])

    def test_replay_rotation_and_logout(self):
        f = self.f
        self.assertEqual(f.request("login", self.admin)[0], 401)
        self.assertEqual(f.request("login", {**self.admin,"code":""})[0], 401)
        status, _, headers = f.request("reauth", {**self.admin,"code":otp(self.key,self.step+1)})
        self.assertEqual(status, 200)
        self.assertEqual(f.request("config")[0], 401)
        f.cookie = headers["Set-Cookie"].split(";")[0]
        self.assertEqual(f.request("config")[0], 200)
        req = urllib.request.Request(f.base + "/api/logout", data=b"", headers={"Cookie":f.cookie, "Origin":"https://other.invalid"})
        with self.assertRaises(urllib.error.HTTPError) as exc:
            f.client.open(req, timeout=3)
        exc.exception.close()
        self.assertEqual(exc.exception.code, 403)
        self.assertEqual(f.request("logout", {})[0], 200)
        self.assertFalse(f.request("session")[1]["authenticated"])

    def test_viewer_is_restricted_on_server(self):
        f = self.f
        status, result, headers = f.request("login", {"user":"viewer","password":self.viewer})
        self.assertEqual(status, 200)
        self.assertTrue(result["viewer"])
        self.assertEqual(f.request("config")[0], 401)
        f.cookie = headers["Set-Cookie"].split(";")[0]
        status, overview, _ = f.request("overview")
        self.assertEqual(status, 200)
        self.assertFalse(overview["upstreams"])
        self.assertNotIn("plugins", overview)
        self.assertNotIn(self.app, json.dumps(overview))
        for path in ("config","history","workloads","logs","certificates","projects","deployments","about"):
            self.assertEqual(f.request(path)[0],403, path)
        self.assertEqual(f.request("config/apply", {"yaml":""}, revision="old")[0],403)

    @unittest.skipUnless(os.environ.get("PINGHUB_FIRST_USE_BROWSER"), "Set PINGHUB_FIRST_USE_BROWSER to run the browser check")
    def test_viewer_console_and_admin_factor(self):
        # Credentials go through stdin, outside arguments and logs.
        subprocess.run(["node", str(Path(__file__).with_name("playwright-first-use.mjs"))],
                       input=json.dumps({"url":self.f.base,"app":self.app,"viewer":self.viewer,"admin":lab.PASSWORD,
                                         "code":otp(self.key,self.step+1)}),
                       text=True,check=True,timeout=55)

    def test_invalid_factor_stops_startup(self):
        self.f.stop()
        (self.f.path / "factor").write_text("invalid")
        result = subprocess.run(self.cmd, cwd=self.f.path, env=self.env, timeout=12, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"PINGHUB_ADMIN_TOTP_FILE", result.stderr + result.stdout)

    def test_create_only_and_revision(self):
        f = self.f
        view = f.request("config")[1]
        rev = view["revision"]
        for kind, items in (("entrypoints", view["config"]["entryPoints"]), ("routers",view["config"]["http"]["routers"]),
                            ("services",view["config"]["http"]["services"])):
            key = next(iter(items))
            self.assertEqual(f.request(kind+"/"+key,items[key],"PUT",revision=rev,create=True)[0],409)
        self.assertEqual(f.request("config")[1]["revision"],rev)
        item = {"compress":{}}
        path = "middlewares/firstuse"
        status, result, _ = f.request(path,item,"PUT",revision=rev,create=True)
        self.assertEqual(status, 200, result.get("message") if isinstance(result, dict) else None)
        self.assertEqual(f.request(path,item,"PUT",revision=rev)[0],412)
        new = f.request("config")[1]["revision"]
        self.assertEqual(f.request(path,item,"PUT",revision=new,create=True)[0],409)

    def test_preview_readiness_and_disconnect(self):
        f = self.f
        p = "deployments/preview-plan"
        start = f.request("config")[1]["revision"]
        spec = {"recipe":"image","version":"image","engine":"docker","existing":self.app,
                "hostname":"first.example.org","certificateResolver":"@public","acmeEmail":"ops@example.org"}
        body = {"name":"first","spec":spec,"createOnly":True}
        status, preview, _ = f.request(p,body)
        self.assertEqual(status, 200, preview)
        self.assertEqual(preview["listener"]["issuer"],"letsencrypt")
        self.assertEqual(f.request("config")[1]["revision"],start)
        self.assertEqual(f.request("deployments/first")[0],404)
        spec.update(hostname="first.localhost")
        self.assertEqual(f.request(p,body)[0],409)
        spec.update(certificateResolver="local", acmeEmail="")
        self.assertEqual(f.request(p,body)[1]["listener"]["issuer"],"internal")
        self.assertEqual(f.request("deployments",{**body,"reviewedRevision":"outdated","start":True})[0],409)
        self.assertEqual(f.request("deployments",{**body,"reviewedRevision":start,"start":True})[0],202)

        def detail():
            return f.request("deployments/first")[1]
        lab.wait_until(lambda: detail()["phase"] == "failed")
        self.assertIn("HTTP 404",detail()["lastAction"]["message"])
        self.assertEqual(f.request("config")[1]["revision"],start)
        spec.update(readiness="/health")
        status, result, _ = f.request("deployments",{"name":"first","spec":spec,"generation":detail()["generation"]})
        self.assertIn(status,(200,201),result)
        self.assertEqual(f.request("deployments/first/apply",{})[0],202)
        lab.wait_until(lambda: detail()["phase"] == "healthy")
        lab.wait_until(lambda: (detail()["listener"]["current"] or {}).get("issuer") == "internal")
        self.assertIn("deployment-first", f.request("config")[1]["config"]["managedRoutes"])
        status, _, _ = f.request("deployments/first/actions/disconnect", {"generation":detail()["generation"]})
        self.assertIn(status, (200,202))
        lab.wait_until(lambda: "deployment-first" not in f.request("config")[1]["config"].get("managedRoutes",{}))
        with f.client.open(self.app+"/health",timeout=3) as r:
            self.assertEqual(r.status,200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
