"""Run control-plane regressions against an isolated native Pinghub daemon."""
import base64
import contextlib
import concurrent.futures
import gzip
import http.client
import http.server
import io
import json
import os
import signal
import shlex
import shutil
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.error
import urllib.request
import zipfile


BIN = os.environ.get("PINGHUB_BIN")
PASSWORD = "pinghub-reliability-fixture"


@contextlib.contextmanager
def block_record_write(path):
    """Force atomic replacement to fail, independent of temporary filenames."""
    saved = path.with_name(path.name + ".saved")
    if path.exists():
        path.rename(saved)
    try:
        path.mkdir()
        try:
            yield
        finally:
            path.rmdir()
    finally:
        if saved.exists():
            saved.rename(path)


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/drain":
            self.server.arrived.set()
            self.server.release.wait(10)
        if self.path == "/slow":
            self.server.arrived.set()
            self.server.release.wait(5)
            return
        data = b"ok"
        if self.path == "/variant" and "gzip" in self.headers.get("Accept-Encoding", ""):
            data = gzip.compress(data)
        failed = self.path == "/down"
        if self.path == "/unstable":
            self.server.readiness_calls += 1
            failed = self.server.readiness_calls > 1
        self.send_response(503 if failed else 200)
        if self.path == "/variant":
            self.send_header("Vary", "Accept-Encoding")
            if data != b"ok":
                self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", "0" if self.path in ("/ready", "/down") else str(len(data)))
        self.end_headers()
        if self.path not in ("/ready", "/down"):
            self.wfile.write(data)

    def log_message(self, *_args):
        pass


def reserve():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    return listener


def wait_until(callback, seconds=25):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = callback()
            if result:
                return result
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.15)
    raise TimeoutError("The lab assertion timed out.")


FASTAPI = """
import os
from pathlib import Path
from fastapi import FastAPI, Response
from fastapi.responses import PlainTextResponse
app = FastAPI()
pid = os.getpid()
requests = 0
folder = Path("worker-requests")
folder.mkdir(exist_ok=True)

@app.get("/")
async def index(response: Response):
    global requests
    response.headers["Connection"] = "close"
    requests += 1
    value = folder / str(pid)
    temp = value.with_suffix(".tmp")
    temp.write_text(str(requests))
    temp.replace(value)
    return {"pid": pid}

@app.get("/metrics", response_class=PlainTextResponse)
def metrics():
    rows = []
    for path in folder.iterdir():
        if path.name.isdecimal():
            rows.append('worker_requests_total{pid="' + path.name + '"} ' + path.read_text())
    return '\\n'.join(rows) + '\\n'
"""


class Fixture:
    def __init__(self, path, admin, listener, host, origin):
        self.path = path
        self.admin = admin
        self.listener = listener
        self.host = host
        self.origin = origin
        self.base = f"http://127.0.0.1:{admin}"
        self.cookie = ""
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.daemon = None

    def config(self, listener, extra=""):
        return f"""admin:
  address: 127.0.0.1:{self.admin}
entryPoints:
  edge:
    address: 127.0.0.1:{listener}
http:
  routers:
    fixture:
      rule: PathPrefix(\x60/\x60)
      service: fixture
      entryPoints: [edge]
  services:
    fixture:
      loadBalancer:
        servers: [{{url: "http://127.0.0.1:{self.origin}"}}]
{extra}
"""

    def request(self, path, payload=None, method=None, auth=True, revision=None, key=None, create=False):
        headers = {"Content-Type": "application/json"}
        if create:
            headers["If-None-Match"] = "*"
        if key is not None:
            headers["Idempotency-Key"] = key
        if revision is not None:
            headers["If-Match"] = json.dumps(revision)
        elif path in ("config/apply", "config/nginx/apply", "config/diff", "config/nginx/diff") or (path.startswith("history/") and method == "POST"):
            headers["If-Match"] = '"' + self.request("config")[1]["revision"] + '"'
        if auth and self.cookie:
            headers["Cookie"] = self.cookie
        request = urllib.request.Request(self.base + "/api/" + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            method=method, headers=headers)
        try:
            with self.client.open(request, timeout=60 if path.startswith("stacks/") else 10) as response:
                return response.status, json.load(response), response.headers
        except urllib.error.HTTPError as error:
            with error:
                raw = error.read()
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = raw.decode(errors="replace")
                return error.code, body, error.headers

    def start(self, log, *, path=None):
        self.daemon = subprocess.Popen([BIN, "--config", str(self.path / getattr(self, "filename", "config.yaml"))],
            stdout=log, stderr=log, env={
                **os.environ, **({"PATH":path} if path is not None else {}), "PINGHUB_CICD_ENABLED": "false", "PINGHUB_ADMIN_PASSWORD": PASSWORD,
                "PINGHUB_SECRET_LAB_KEY": "fixture-only",
                "PINGHUB_HOST_ADDRESS": f"127.0.0.1:{self.host}",
            })
        wait_until(lambda: self.request("session", auth=False)[0] == 200)
        status, _, headers = self.request("login", {"user": "admin", "password": PASSWORD})
        assert status == 200, status
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]

    def stop(self, abrupt=False):
        if self.daemon and self.daemon.poll() is None:
            if abrupt:
                self.daemon.kill()
            else:
                self.daemon.terminate()
            try:
                self.daemon.wait(timeout=6)
            except subprocess.TimeoutExpired:
                self.daemon.kill()
                self.daemon.wait(timeout=6)

    def proxied(self, listener=None, host="fixture.test"):
        conn = http.client.HTTPConnection("127.0.0.1", listener or self.listener, timeout=2)
        try:
            conn.request("GET", "/", headers={"Host": host})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def stop_service(self, project, service):
        # Stop is asynchronous. Let the supervisor reap the process tree
        # before terminating the fixture daemon and deleting the working directory.
        def current():
            return next((s for p in self.request("projects")[1] if p["name"] == project
                         for s in p["services"] if s["name"] == service), None)
        if current() is None:
            return
        status, body, _ = self.request(f"projects/{project}/services/{service}/action", {"action": "stop"})
        assert status == 200, body
        # A stopped service still has a placeholder row with PID zero.
        def stopped():
            row = current()
            return row is None or (row["status"] == "stopped" and not any(p["pid"] for p in row["running"]))
        wait_until(stopped)


@unittest.skipUnless(BIN, "set PINGHUB_BIN to the native test daemon")
class ReliabilityTest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        path = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="pinghub-control-")))
        origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        origin.arrived = threading.Event()
        origin.release = threading.Event()
        self.origin = origin
        self.stack.callback(origin.server_close)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.stack.callback(origin.shutdown)
        with contextlib.ExitStack() as ports:
            numbers = [ports.enter_context(reserve()).getsockname()[1] for _ in range(3)]
        self.fixture = Fixture(path, *numbers, origin.server_port)
        self.log = self.stack.enter_context((path / "pinghub.log").open("w+"))
        self.stack.callback(self.fixture.stop)
        (path / "config.yaml").write_text(self.fixture.config(self.fixture.listener), encoding="utf-8")
        self.fixture.start(self.log)
        wait_until(lambda: self.fixture.proxied() == (200, b"ok"))

    def test_registration_and_compatible_container_plans(self):
        f = self.fixture
        project = f.path / "native"
        project.mkdir()
        (project / "package.json").write_text(json.dumps({"scripts": {
            "start": "node missing.js", "install": "exit 1"}}))
        body = {"directory":str(project), "id":"node-http"}
        self.assertEqual(f.request("projects/test/template", {**body,"preview":True})[0],200)
        self.assertFalse(f.request("projects")[1])
        self.assertEqual(f.request("projects/test/template", body)[0],200)
        self.assertFalse((project / "package-lock.json").exists())
        self.assertGreaterEqual(f.request("projects/test/template", body)[0],400)
        recipes = [r["id"] for r in f.request("deployments")[1]["catalog"]]
        self.assertCountEqual(recipes, ["image", "worker", "mysql", "postgres", "pgvector", "qdrant", "valkey"])
        self.assertIn(f.request("deployments/templates/streamlit/dockerfile")[0], (404, 405))
        for options in [{"workers":2}, {"connectMongo":True}, {"recipe":"llama-cpp"},
                        {"recipe":"postgres", "version":"17", "existing":"127.0.0.1:5432"},
                        {"recipe":"tcp-check"}, {"recipe":"fastapi"}]:
            removed = {"recipe":"image", "version":"image", "engine":"docker", **options}
            for route in ("deployments", "deployments/preview-plan"):
                self.assertIn(f.request(route, {"name":"retired","spec":removed})[0], (400, 422))
        spec = {"recipe":"image","version":"image","engine":"docker","containerPort":9001,
                "environment":{"MODE":"production","PLAIN":"$HOME"},"secretRefs":["API_KEY"],
                "command":["node","dist/server.js"],"storagePath":"/data","graceSeconds":25}
        request = {"name":"generic","spec":spec}
        preview = f.request("deployments/preview-plan",request)[1]
        self.assertTrue(preview["inPlace"])
        self.assertFalse(f.request("deployments")[1]["deployments"])
        code, plan, _ = f.request("deployments",request)
        self.assertEqual(code,200,plan)
        for value in ["9001", "PH_SECRET_API_KEY","$$HOME","appdata:/data","25s","dist/server.js"]:
            self.assertIn(value,plan["compose"])
        summary = f.request("deployments?summary=true")[1]
        self.assertNotIn("secretRefs",summary["deployments"][0]["spec"])
        self.assertNotIn("environment",summary["deployments"][0]["spec"])
        self.assertTrue(any(row["name"]=="test" and row["type"]=="projects" for row in summary["related"]))
        self.assertEqual(f.request("deployments/preview-plan",{**request,"createOnly":True})[0],409)
        self.assertEqual(f.request("deployments",{**request,"generation":0})[0],409)
        for invalid in [{"storagePath":"/../x"},{"secretRefs":["MODE"]},{"containerPort":0},{"recipe":"mern","version":"22"}]:
            self.assertGreaterEqual(f.request("deployments",{"name":"other","spec":{**spec,**invalid}})[0],400)
        worker = f.request("deployments",{"name":"job","spec":{"recipe":"worker","version":"image","engine":"podman"}})[1]
        self.assertNotIn("ports:",worker["compose"])
        self.assertNotIn("expose:",worker["compose"])

    @unittest.skipUnless(shutil.which("node") and shutil.which("npm"), "requires installed Node and npm")
    def test_prepared_node_service_starts_only_on_request(self):
        f = self.fixture
        with reserve() as sock:
            port = sock.getsockname()[1]
        project = f.path / "service"
        project.mkdir()
        (project / "package.json").write_text(json.dumps({"scripts":{"start":"node app.mjs"}}))
        (project / "app.mjs").write_text(
            "import http from 'node:http';import fs from 'node:fs';"
            "if(process.env.PINGHUB_SECRET_LAB_KEY)process.exit(1);"
            "fs.writeFileSync('started','1');"
            f"http.createServer((req,res)=>res.end('from node')).listen({port},'127.0.0.1');")
        body = {"directory":str(project), "id":"node-http"}
        preview = f.request("projects/shop/template", {**body,"preview":True})[1]
        self.assertEqual(f.request("projects/shop/template", body)[1], preview)
        self.assertFalse((project/"started").exists())
        process = "projects/shop/services/web/action"
        self.assertLess(f.request(process, {"action":"start"})[0], 300)
        try:
            wait_until(lambda: (project/"started").exists(), 15)
            endpoint = {"name":"shop","spec":{"recipe":"image","version":"image","engine":"docker",
                        "hostname":"shop.localhost","existing":f"http://127.0.0.1:{port}"}}
            self.assertEqual(f.request("deployments",{**endpoint,"start":True})[0],202)
            wait_until(lambda:f.proxied(host="shop.localhost")== (200,b"from node"),15)
            active = f.request("deployments/shop")[1]
            self.assertEqual(f.request("deployments/shop/actions/disconnect", {"generation":active["generation"]})[0],202)
            wait_until(lambda:f.request("deployments/shop")[1]["phase"]=="disconnected")
            self.assertEqual(f.proxied(listener=port), (200,b"from node"))
        finally:
            f.stop_service("shop", "web")

    @unittest.skipUnless((Path(__file__).resolve().parents[1]/"ui/dist/index.html").is_file(), "requires a Vite build")
    def test_publish_compiled_static_site(self):
        f = self.fixture
        dist = Path(__file__).resolve().parents[1]/"ui/dist"
        self.assertEqual(f.request("sites",{"name":"vite","host":"static.localhost","spa":True})[0],200)
        key = f.request("publishers/sites/vite",{})[1]["token"]
        endpoint = f.base+"/api/releases/sites/vite"
        command = [sys.executable,str(Path(__file__).with_name("publish.py")),endpoint]
        env = {**os.environ, "PINGHUB_PUBLISH_TOKEN":key}
        version = subprocess.check_output(command,env=env,text=True,timeout=10).strip()
        subprocess.run(command+[str(dist),"--expected",version],env=env,timeout=20,check=True,stdout=subprocess.DEVNULL)
        self.assertEqual(f.proxied(host="static.localhost"),(200,(dist/"index.html").read_bytes()))
        asset = next((dist/"assets").glob("index-*.js"))
        with f.client.open(f"http://127.0.0.1:{f.host}/s/vite/assets/{asset.name}",timeout=8) as response:
            self.assertEqual(response.read(),asset.read_bytes())
        # A missing icon can silently return the SPA's HTML with status 200.
        icons = {"favicon.ico": "image/x-icon", "favicon.png": "image/png",
                 "apple-touch-icon.png": "image/png", "site.webmanifest": "application/manifest+json",
                 "icon-192.png": "image/png", "icon-512.png": "image/png"}
        for origin in (f.base, f"http://127.0.0.1:{f.host}/s/vite"):
            for name, mime in icons.items():
                with self.subTest(origin=origin, icon=name):
                    with urllib.request.urlopen(f"{origin}/{name}", timeout=8) as response:
                        self.assertEqual(response.headers.get_content_type(), mime)
                        self.assertEqual(response.read(), (dist / name).read_bytes())

    def test_post_switch_failure_restores_the_previous_destination(self):
        f = self.fixture
        candidate = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        candidate.readiness_calls = 0
        self.stack.callback(candidate.server_close)
        threading.Thread(target=candidate.serve_forever, daemon=True).start()
        self.stack.callback(candidate.shutdown)
        path = "deployments/cutover"
        old = f"http://127.0.0.1:{f.origin}"
        spec = {"recipe":"image", "version":"image", "engine":"docker",
                "hostname":"cutover.localhost", "existing":old, "readiness":"/ready"}
        self.assertEqual(f.request("deployments", {"name":"cutover", "spec":spec, "start":True})[0], 202)
        wait_until(lambda: f.request(path)[1]["phase"] == "healthy")
        new = {**spec, "existing":f"http://127.0.0.1:{candidate.server_port}", "readiness":"/unstable"}
        code, draft, _ = f.request("deployments", {"name":"cutover", "spec":new,
                                                 "generation":f.request(path)[1]["generation"]})
        self.assertEqual(code, 200, draft)
        self.assertEqual(f.request(path + "/apply", {}, revision=str(draft["generation"]))[0], 202)
        wait_until(lambda: f.request(path)[1]["phase"] in ("healthy", "failed", "recoveryRequired"), 15)
        self.assertEqual(f.request(path)[1]["phase"], "failed")
        self.assertEqual(candidate.readiness_calls, 2)
        live = f.request("config")[1]["config"]["http"]["services"]["deployment-cutover"]
        self.assertEqual(live["loadBalancer"]["servers"][0]["url"], old)
        self.assertEqual(f.proxied(host="cutover.localhost"), (200, b"ok"))

    def test_external_route_ownership(self):
        f = self.fixture
        service = {"name":"outside","spec":{"recipe":"image","version":"image","engine":"docker",
                   "hostname":"outside.localhost","existing":f"http://127.0.0.1:{f.origin}"}}
        self.assertEqual(f.request("deployments/preview-plan",service)[0],200)
        self.assertEqual(f.request("deployments",{**service,"start":True})[0],202)
        path = "deployments/outside"
        wait_until(lambda: f.request(path)[1]["phase"]=="healthy")
        release = f.request(path)[1]
        self.assertEqual(release["runtime"],"external")
        self.assertEqual(f.request(path+"/check",{})[0],200)
        self.assertEqual(f.request("publishers/apps/outside",{})[0],409)
        change = {"generation":release["generation"]}
        self.assertEqual(f.request(path+"/actions/stop",change)[0],409)
        self.assertEqual(f.request(path+"/actions/disconnect",change)[0],202)
        wait_until(lambda:f.request(path)[1]["phase"]=="disconnected")
        self.assertEqual(f.proxied(),(200,b"ok"))
        self.assertNotIn("deployment-outside",f.request("config")[1]["config"]["http"]["routers"])
        self.assertEqual(f.request(path+"/archive",{},revision=str(release["generation"]))[0],412)
        latest = f.request(path)[1]
        self.assertEqual(latest["phase"], "disconnected")
        self.assertEqual(f.request(path+"/archive",{},revision=str(latest["generation"]))[0],200)

    def test_scoped_site_release_rollback_and_replay(self):
        f = self.fixture
        for name in ["first","other"]:
            self.assertEqual(f.request("sites",{"name":name,"spa":False})[0],200)
        key = f.request("publishers/sites/first",{})[1]["token"]
        def publish(body=None, version=None, name="first"):
            headers={"Authorization":"Bearer "+key}
            if version is not None:
                headers["If-Match"]=json.dumps(version)
            req=urllib.request.Request(f.base+"/api/releases/sites/"+name, data=body, headers=headers)
            try:
                with f.client.open(req,timeout=5) as response:
                    return response.status,json.load(response)
            except urllib.error.HTTPError as e:
                e.close()
                return e.code,None
        def archive(files):
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w") as z:
                for file, content in files.items():
                    z.writestr(file,content)
            return buf.getvalue()
        def live(path="index.html"):
            with f.client.open(f"http://127.0.0.1:{f.host}/s/first/"+path,timeout=3) as response:
                return response.read()
        self.assertEqual(publish(name="other")[0],401)
        old=publish()[1]["revision"]
        one=archive({"index.html":"one","obsolete.txt":"old"})
        self.assertEqual(publish(one)[0],428)
        first=publish(one,old)
        self.assertEqual(first[0],200)
        self.assertNotEqual(first[1]["revision"],old)
        self.assertEqual(first[1]["revision"],publish()[1]["revision"])
        self.assertEqual(publish(one,old),first)
        self.assertEqual(live(),b"one")
        two=archive({"index.html":"two"})
        self.assertEqual(publish(two,old)[0],409)
        current=first[1]["revision"]
        self.assertEqual(publish(archive({"index.html":"half","../bad":"invalid"}),current)[0],409)
        self.assertEqual(live(),b"one")
        self.assertEqual(publish(two,current)[0],200)
        self.assertEqual(live(),b"two")
        with self.assertRaises(urllib.error.HTTPError) as missing:
            live("obsolete.txt")
        with missing.exception as response:
            self.assertEqual(response.code, 404)
        f.stop()
        f.start(self.log)
        self.assertEqual(live(),b"two")
        self.assertEqual(f.request("sites/first/rollback",{})[0],200)
        self.assertEqual(live(),b"one")
        before=publish()[1]["revision"]
        for reserved in (".env", " .ENV ", "nested/.env ", ".git./config"):
            self.assertEqual(publish(archive({"index.html":"bad",reserved:"refuse"}),before)[0],409)
        self.assertEqual(publish()[1]["revision"],before)
        self.assertEqual(live(),b"one")
        build=f.path/"dist"
        build.mkdir()
        (build/"index.html").write_text("from CLI")
        client=[sys.executable,str(Path(__file__).with_name("publish.py")),f.base+"/api/releases/sites/first",str(build),"--expected",before]
        for _ in range(2):
            subprocess.run(client,env={**os.environ,"PINGHUB_PUBLISH_TOKEN":key},timeout=10,check=True,stdout=subprocess.DEVNULL)
        self.assertEqual(live(),b"from CLI")
        self.assertEqual(f.request("publishers/sites/first",method="DELETE")[0],200)
        self.assertEqual(publish()[0],401)

    def test_concurrent_site_publications_and_key_rotation(self):
        f = self.fixture
        self.assertEqual(f.request("sites", {"name":"race"})[0], 200)
        url = f.base + "/api/releases/sites/race"
        token = f.request("publishers/sites/race", {})[1]["token"]
        def submit(label, token, version=None):
            headers = {"Authorization":"Bearer " + token}
            data = None
            if version is not None:
                headers["If-Match"] = json.dumps(version)
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as z:
                    z.writestr("index.html", label)
                data = buf.getvalue()
            request = urllib.request.Request(url, data=data, headers=headers)
            client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with client.open(request, timeout=8) as response:
                    return response.status, json.load(response)
            except urllib.error.HTTPError as error:
                with error:
                    return error.code, None
        version = submit("", token)[1]["revision"]
        start = threading.Barrier(2, timeout=5)
        def publish(label):
            start.wait()
            return submit(label, token, version)[0]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            codes = list(executor.map(publish, ["A", "B"]))
        self.assertEqual(sorted(codes), [200,409])
        with f.client.open(f"http://127.0.0.1:{f.host}/s/race/index.html",timeout=5) as response:
            self.assertEqual(response.read(), [b"A", b"B"][codes.index(200)])
        rotated = f.request("publishers/sites/race", {})[1]["token"]
        self.assertEqual(submit("", token)[0],401)
        self.assertEqual(submit("stale", rotated, version)[0],409)
        self.assertEqual(submit("", rotated)[0],200)

    def test_stale_edits_and_generated_route_ownership(self):
        f = self.fixture
        before = f.request("config")[1]
        site = {"name": "sample", "host": "sample.localhost"}
        self.assertEqual(f.request("sites", site)[0], 200)
        view = f.request("config")[1]
        self.assertIn("site-sample", view["config"]["http"]["routers"])
        self.assertEqual(f.request("config/apply", {"yaml": before["yaml"]}, revision=before["revision"])[0], 412)
        self.assertEqual(f.request("config")[1]["revision"], view["revision"])
        self.assertEqual(f.request("middlewares/cached", {"responseCache": {"ttlSeconds": 90}}, "PUT", revision=view["revision"])[0], 200)
        view = f.request("config")[1]
        route = view["config"]["http"]["routers"]["site-sample"]
        route["middlewares"] = ["cached"]
        self.assertEqual(f.request("routers/site-sample", route, "PUT", revision=view["revision"])[0], 200)
        self.assertEqual(f.request("sites", {**site, "note": "new note"})[0], 200)
        self.assertEqual(f.request("config")[1]["config"]["http"]["routers"]["site-sample"]["middlewares"], ["cached"])
        self.assertEqual(f.request("sites", {**site, "host": ""})[0], 200)
        last = f.request("config")[1]
        self.assertNotIn("site-sample", last["config"]["http"]["routers"])
        f.stop(abrupt=True)
        f.start(self.log)
        self.assertEqual(f.request("config/apply", {"yaml": last["yaml"]}, revision=last["revision"])[0], 412)

    def test_preview_and_nginx_round_trip(self):
        f = self.fixture
        doc = f.config(f.listener, "observe:\n  requestInspector: true\n  workloadRoutes:\n    alpha/backend: [fixture]\n")
        self.assertEqual(f.request("config/apply", {"yaml": doc})[0], 200)
        changed = doc.replace(":" + str(f.admin), ":9102")
        self.assertTrue(f.request("config/diff", {"yaml": changed})[1]["changed"])
        self.assertEqual(f.request("config/apply", {"yaml": changed})[0], 409)
        before = f.request("config")[1]["config"]
        export = f.request("config/nginx")[1]
        self.assertEqual(f.request("config/nginx/apply", {"nginx": export["nginx"]})[0], 200)
        self.assertEqual(f.request("config")[1]["config"], before)

    def test_shared_origin_health_and_removed_service(self):
        f = self.fixture
        original = f.config(f.listener).replace("        servers:", "        healthCheck: {path: /ready, interval: 1s, timeout: 500ms, fails: 1}\n        servers:")
        extra = original.split("  services:\n")[1].replace("fixture:", "second:").replace("/ready", "/down")
        self.assertEqual(f.request("config/apply", {"yaml": original + extra})[0], 200)
        def status():
            return {row["service"]: row["healthy"] for row in f.request("overview")[1]["upstreams"]}
        wait_until(lambda: status() == {"fixture": True, "second": False}, 10)
        rows = f.request("overview")[1]["upstreams"]
        self.assertEqual(rows[0]["service"], "second")
        self.assertEqual(rows[0]["probe"]["status"], 503)
        self.assertGreaterEqual(rows[0]["probe"]["consecutiveFailures"], 1)
        self.assertTrue(rows[0]["activeCheck"])
        self.assertEqual(f.request("config/apply", {"yaml": original})[0], 200)
        wait_until(lambda: status() == {"fixture": True}, 10)

    def test_certificate_storage_and_identity(self):
        f = self.fixture
        cert, key = f.path / "pub.crt", f.path / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                        "-days", "1", "-subj", "/CN=review.test", "-addext", "subjectAltName=DNS:review.test"],
                       check=True, stderr=subprocess.DEVNULL)
        pair = {"name": "review.test", "certPem": cert.read_text(), "keyPem": key.read_text()}
        self.assertEqual(f.request("certificates", {**pair, "name": "other.test"})[0], 400)
        blocked = f.path / "certs/names/review.test"
        blocked.write_text("simulated storage failure")
        self.assertEqual(f.request("certificates", pair)[0], 500)
        self.assertFalse(any(row["name"] == "review.test" for row in f.request("certificates")[1]))
        blocked.unlink()
        self.assertEqual(f.request("certificates", pair)[0], 200)
        f.stop(abrupt=True)
        f.start(self.log)
        self.assertTrue(any(row["name"] == "review.test" for row in f.request("certificates")[1]))

    def test_disconnect_keeps_the_healthy_upstream_available(self):
        f = self.fixture
        try:
            for _ in range(3):
                self.origin.arrived.clear()
                with socket.create_connection(("127.0.0.1", f.listener), timeout=2) as client:
                    client.sendall(b"GET /slow HTTP/1.1\r\nHost: fixture.test\r\n\r\n")
                    self.assertTrue(self.origin.arrived.wait(2))
                time.sleep(.15)
            self.assertEqual(f.proxied(), (200, b"ok"))
        finally:
            self.origin.release.set()

    def test_cache_generation_and_variants(self):
        f = self.fixture
        doc = f.config(f.listener).replace("  routers:", "  middlewares:\n    cached:\n      responseCache:\n        ttlSeconds: 90\n  routers:").replace("      service: fixture", "      middlewares: [cached]\n      service: fixture")
        self.assertEqual(f.request("config/apply", {"yaml": doc})[0], 200)
        def get(encoding):
            client = http.client.HTTPConnection("127.0.0.1", f.listener, timeout=4)
            try:
                client.request("GET", "/variant", headers={"Accept-Encoding": encoding})
                response = client.getresponse()
                return response.getheader("x-cache"), response.read()
            finally:
                client.close()
        self.assertEqual(gzip.decompress(get("gzip")[1]), b"ok")
        self.assertEqual(get("identity")[1], b"ok")
        self.assertEqual(get("identity"), ("HIT", b"ok"))
        self.assertEqual(f.request("config/apply", {"yaml": doc + "observe:\n  requestInspector: true\n"})[0], 200)
        self.assertEqual(get("identity"), ("MISS", b"ok"))

    def test_cli_honors_custom_config_file(self):
        f = self.fixture
        f.stop(abrupt=True)
        with reserve() as port:
            other = port.getsockname()[1]
        f.filename = "different.yaml"
        (f.path / f.filename).write_text(f.config(other))
        f.start(self.log)
        wait_until(lambda: f.proxied(other) == (200, b"ok"))
        self.assertEqual(f.request("config/apply", {"yaml": f.config(other, "observe:\n  requestInspector: true\n")})[0], 200)
        self.assertIn("requestInspector: true", (f.path / f.filename).read_text())
        self.assertNotIn("requestInspector: true", (f.path / "config.yaml").read_text())

    def test_custom_history_and_stale_restore(self):
        f = self.fixture
        f.stop(abrupt=True)
        sibling = f.path / "config.yaml"
        untouched = sibling.read_bytes()
        f.filename = "primary.yaml"
        selected = f.path / f.filename
        doc = f.config(f.listener)
        selected.write_text(doc)
        f.start(self.log)
        self.assertEqual(f.request("config/apply", {"yaml":doc + "observe:\n  accessLog: true\n"})[0], 200)
        items = f.request("history")[1]
        initial = items[-1]["id"]
        key = f"history/{initial}/"
        old = f.request("config")[1]["revision"]
        self.assertEqual(f.request("config/apply", {"yaml":doc})[0], 200)
        self.assertEqual(f.request(key + "restore", {}, "POST", revision=old)[0], 412)
        self.assertTrue(f.request(key + "diff", {}, "POST")[1]["changed"])
        self.assertEqual(f.request(key + "restore", {}, "POST")[0], 200)
        f.stop(abrupt=True)
        f.start(self.log)
        self.assertTrue(f.request("config")[1]["config"]["observe"]["accessLog"])
        self.assertTrue(selected.is_file())
        self.assertEqual(sibling.read_bytes(), untouched)
        wait_until(lambda: f.proxied() == (200, b"ok"))

    def test_stored_and_deflated_site_and_cdn_archives(self):
        f = self.fixture
        pixel = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
        for collection, suffix in (("sites", "html"), ("image-cdns", "png"), ("file-cdns", "txt")):
            status, detail, _ = f.request(collection, {"name": "assets", "project": "static"})
            self.assertEqual(status, 200, detail)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                for i, kind in enumerate((zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED)):
                    archive.writestr(f"folder/item{i}.{suffix}", pixel if suffix == "png" else b"hello", kind)
            req = urllib.request.Request(f.base + "/api/" + collection + "/assets/archive", data=buf.getvalue(),
                headers={"Cookie": f.cookie, "Content-Type": "application/zip"})
            with f.client.open(req, timeout=5) as response:
                self.assertEqual(json.load(response)["files"], 2)

    def test_manual_route_collision_is_never_adopted(self):
        f = self.fixture
        manual = f.config(f.listener).replace("fixture:", "site-manual:").replace("service: fixture", "service: site-manual")
        self.assertEqual(f.request("config/apply", {"yaml": manual})[0], 200)
        before = f.request("config")[1]
        self.assertGreaterEqual(f.request("sites", {"name": "manual", "host": "other.localhost"})[0], 400)
        self.assertEqual(f.request("config")[1]["revision"], before["revision"])
        self.assertEqual(f.request("config")[1]["config"]["http"], before["config"]["http"])
        self.assertEqual(f.proxied(), (200, b"ok"))

    def test_explain_matches_configured_listener_path_query_and_client(self):
        f = self.fixture
        with contextlib.closing(reserve()) as port:
            other = port.getsockname()[1]
        doc = f.config(f.listener).replace("entryPoints:\n", "entryPoints:\n  second:\n    address: 127.0.0.1:" + str(other) + "\n")
        doc = doc.replace("  routers:\n", """  routers:
    conditional:
      rule: Path(\x60/api\x60) && Query(\x60q\x60, \x601\x60) && Header(\x60X-Region\x60, \x60west\x60) && ClientIP(\x60192.0.2.0/24\x60)
      priority: 25
      service: fixture
""")
        code, result, _ = f.request("config/apply", {"yaml":doc})
        self.assertEqual(code, 200, result)
        request = {"host":"fixture.test", "entryPoint":"second", "path":"/api?q=1",
                   "headers":{"x-region":"west"}, "clientIp":"192.0.2.7"}
        code, result, _ = f.request("explain", request)
        self.assertEqual(code, 200, result)
        self.assertEqual(result["winner"], "conditional")
        self.assertEqual({r["name"]:r["onEntry"] for r in result["routers"]}, {"fixture":False,"conditional":True})
        for change in [{"path":"/api"}, {"headers":{}}, {"clientIp":"127.0.0.1"}]:
            self.assertIsNone(f.request("explain", {**request, **change})[1]["winner"])
        self.assertEqual(f.request("explain", {**request, "headers":{}, "entryPoint":"edge"})[1]["winner"],"fixture")
        self.assertEqual(f.request("explain", {**request, "entryPoint":"missing"})[0],400)
        code, body, _ = f.request("explain", {**request, "clientIp":"wrong"})
        self.assertEqual(code,400)
        self.assertIn("IPv4",body["message"])
        self.assertEqual(f.request("explain", {**request, "headers":{str(i):"x" for i in range(33)}})[0],400)

    @unittest.skipUnless(os.name == "posix", "requires PATH isolation")
    def test_missing_readiness_tool_is_reported_promptly(self):
        f = self.fixture
        f.stop()
        f.start(self.log, path=str(f.path))
        spec = {"recipe":"image", "version":"image", "engine":"docker",
                "hostname":"new.localhost", "existing":f"http://127.0.0.1:{f.origin}"}
        self.assertEqual(f.request("deployments",{"name":"missing-tool","spec":spec,"start":True})[0],202)
        def failed():
            view = f.request("deployments/missing-tool")[1]
            return view["events"] if view["phase"] == "failed" else None
        events = wait_until(failed, 8)
        self.assertTrue(any("curl" in event["message"] for event in events))
        self.assertNotIn("deployment-missing-tool", f.request("config")[1]["config"]["http"]["routers"])
        self.assertEqual(f.proxied(),(200,b"ok"))

    def test_tls_tunnel_refuses_handoff_and_keeps_existing_proxy(self):
        f = self.fixture
        f.stop()
        with reserve() as sock:
            port = sock.getsockname()[1]
        tunnel = (f"  tunnel:\n    address: 127.0.0.1:{port}\n"
                  f"    http:\n      tls: {{}}\n    tcp:\n      target: 127.0.0.1:{f.origin}\n")
        config = f.config(f.listener).replace("entryPoints:\n", "entryPoints:\n" + tunnel)
        (f.path / "config.yaml").write_text(config, encoding="utf-8")
        f.cookie = ""
        f.start(self.log)
        wait_until(lambda: f.proxied() == (200, b"ok"))
        code, body, _ = f.request("upgrade", {})
        self.assertEqual(code, 409, body)
        for text in ("TLS listeners", "TCP listeners", "supervised restart"):
            self.assertIn(text, body["message"])
        self.assertIsNone(f.daemon.poll())
        self.assertEqual(f.proxied(), (200, b"ok"))

    def test_unsupported_deployment_record_is_preserved(self):
        f = self.fixture
        request = {"name":"saved", "spec":{"recipe":"image", "version":"image", "engine":"docker"}}
        self.assertEqual(f.request("deployments",request)[0],200)
        f.stop()
        path = f.path / "deployments" / "saved" / "deployment.json"
        saved = json.loads(path.read_bytes())
        saved["draft"]["recipe"] = "unsupported"
        path.write_text(json.dumps(saved))
        original = path.read_bytes()
        f.start(self.log)
        view = f.request("deployments?summary=true")[1]
        self.assertEqual(view["unreadable"],1)
        self.assertFalse(view["deployments"])
        code, body, _ = f.request("upgrade", {})
        self.assertEqual(code, 409, body)
        self.assertIn("deployment state", body["message"])
        self.assertIn("supervised restart", body["message"])
        for route in ("deployments/preview-plan","deployments"):
            self.assertEqual(f.request(route,request)[0],409)
        self.assertEqual(path.read_bytes(),original)
        self.assertEqual(f.proxied(),(200,b"ok"))

    def test_service_group_ownership_and_runtime(self):
        f = self.fixture
        self.assertEqual(set(f.request("stacks/runtimes")[1]), {"native", "docker"})
        spec = {"runtime":"native","workloads":[{"name":"api","script":"do-not-start"}]}
        self.assertEqual(f.request("stacks/one",spec,"PUT",create=True)[0],200)
        self.assertEqual(f.request("stacks/one",spec,"PUT",create=True)[0],412)
        self.assertEqual(f.request("stacks/old",{**spec,"runtime":"kubernetes"},"PUT")[0],422)
        self.assertEqual(f.request("stacks/one/plan",{})[0],200)
        self.assertFalse(f.request("projects")[1])
        groups = [row["name"] for row in f.request("deployments?summary=true")[1]["related"] if row["type"]=="stacks"]
        self.assertEqual(groups, ["one"])
        self.assertEqual(f.request("stacks/one",method="DELETE")[0],200)

    def test_stack_rollback_and_revision_boundary(self):
        f = self.fixture
        for name in ["A", "B"]:
            self.assertEqual(f.request("stacks/sample", {"description": name, "runtime": "native", "workloads": []}, "PUT")[0], 200)
            self.assertEqual(f.request("stacks/sample/apply", {})[0], 200)
        self.assertEqual(f.request("stacks/sample/rollback", {})[1]["stacks"][0]["description"], "A")
        self.assertGreaterEqual(f.request("stacks/sample/rollback", {})[0], 400)

    def test_native_stack_restores_the_serving_process(self):
        f = self.fixture
        self.stack.callback(f.stop_service, "rehearsal", "app")
        with reserve() as sock:
            port = sock.getsockname()[1]
        def apply(revision):
            folder = f.path / revision
            folder.mkdir()
            (folder / "index.html").write_text(revision)
            spec = {"runtime": "native", "description": revision, "workloads": [{
                "name": "app", "script": sys.executable, "cwd": str(folder),
                # Bind directly on loopback. HTTPServer.server_bind performs
                # a reverse DNS lookup before it can accept the first request.
                "args": ["-c", (
                    "import http.server, os, socketserver, sys\n"
                    "assert 'PINGHUB_SECRET_LAB_KEY' not in os.environ\n"
                    "socketserver.TCPServer.allow_reuse_address = True\n"
                    "address = ('127.0.0.1', int(sys.argv[1]))\n"
                    "with socketserver.TCPServer(address, http.server.SimpleHTTPRequestHandler) as server:\n"
                    "    server.serve_forever()"
                ), str(port)],
                "port": port, "host": "stack.localhost"
            }]}
            status, detail, _ = f.request("stacks/rehearsal", spec, "PUT")
            self.assertEqual(status, 200, detail)
            status, detail, _ = f.request("stacks/rehearsal/apply", {})
            self.assertEqual(status, 200, detail)
            wait_until(lambda: f.proxied(host="stack.localhost") == (200, revision.encode()), 5)
        apply("first")
        apply("second")
        status, detail, _ = f.request("stacks/rehearsal/rollback", {})
        self.assertEqual(status, 200, detail)
        wait_until(lambda: f.proxied(host="stack.localhost") == (200, b"first"), 5)
        self.assertGreaterEqual(f.request("stacks/rehearsal/rollback", {})[0], 400)
        self.assertEqual(f.proxied(host="stack.localhost"), (200, b"first"))
        related = f.request("deployments?summary=true")[1]["related"]
        self.assertEqual([r["type"] for r in related if r["name"]=="rehearsal"], ["stacks"])

    def test_ci_rejection_and_approval(self):
        f = self.fixture
        self.assertEqual(f.request("cicd", {"enabled": True}, "PUT")[0], 200)
        for d in ("A", "B"):
            (f.path / d).mkdir()
        def save(folder, approval):
            jobs = [{"name": "finish", "steps": [{"run": {"command": "echo completed > receipt"}}]}]
            if approval:
                jobs[0]["requires"] = ["hold"]
                jobs.insert(0, {"name": "hold", "kind": "approval"})
            doc = {"source": {"kind": "path", "path": str(f.path / folder)}, "triggers": ["manual"],
                   "workflows": [{"name": "ship", "jobs": jobs}]}
            return f.request("pipelines/review", {"yaml": json.dumps(doc)}, "PUT")[0]
        self.assertEqual(save("A", False), 200)
        with block_record_write(f.path / "cicd/next-run-id"):
            self.assertEqual(f.request("pipelines/review/run", {})[0], 503)
            time.sleep(2.1)
            self.assertFalse((f.path / "A/receipt").exists())
        self.assertEqual(save("A", True), 200)
        first = f.request("pipelines/review/run", {}, key="attempt-one")[1]["id"]
        self.assertEqual(f.request("pipelines/review/run", {}, key="attempt-one")[1]["id"], first)
        run = "runs/" + first
        wait_until(lambda: f.request(run)[1]["jobs"][0]["status"] == "holding")
        self.assertEqual(f.request("cicd", {"enabled": False}, "PUT")[0], 200)
        self.assertGreaterEqual(save("B", True), 400)
        self.assertGreaterEqual(f.request("pipelines/review", method="DELETE")[0], 400)
        with block_record_write(f.path / "cicd/runs" / (first + ".json")):
            self.assertEqual(f.request(run + "/jobs/hold/approve", {})[0], 503)
            self.assertEqual(f.request(run)[1]["jobs"][0]["status"], "holding")
            self.assertFalse((f.path / "A/receipt").exists())
        self.assertEqual(f.request(run + "/jobs/hold/approve", {})[0], 200)
        wait_until(lambda: f.request(run)[1]["status"] == "success")
        self.assertTrue((f.path / "A/receipt").is_file())
        self.assertFalse((f.path / "B/receipt").exists())

    def test_ci_queue_claim_and_completion_writes(self):
        f = self.fixture
        self.assertFalse(f.request("cicd")[1]["enabled"])
        self.assertEqual(f.request("cicd", {"enabled": True}, "PUT")[0], 200)
        directory = f.path / "worker"
        directory.mkdir()
        # Use the lab interpreter so cmd.exe and sh run the same queue fixture.
        (directory / "claim.py").write_text("""\
import os, time
from pathlib import Path
if os.getenv("PINGHUB_SECRET_LAB_KEY") or os.getenv("PINGHUB_ADMIN_PASSWORD"):
    raise SystemExit(2)
with Path("executions").open("a") as journal:
    journal.write("run\\n")
for _ in range(80):
    if Path("release").exists():
        raise SystemExit(0)
    time.sleep(.1)
raise SystemExit(1)
""")
        args = [sys.executable, "claim.py"]
        cmd = subprocess.list2cmdline(args) if os.name == "nt" else shlex.join(args)
        doc = {"source": {"kind": "path", "path": str(directory)}, "triggers": ["manual"],
               "workflows": [{"name": "deploy", "jobs": [{"name": "job", "steps": [{"run": {"command": cmd}}]}]}]}
        self.assertEqual(f.request("pipelines/claim", {"yaml": json.dumps(doc)}, "PUT")[0], 200)
        first = f.request("pipelines/claim/run", {})[1]["id"]
        journal = directory / "executions"
        wait_until(journal.exists)
        second = f.request("pipelines/claim/run", {})[1]["id"]
        self.assertEqual(f.request("runs/" + second)[1]["status"], "queued")
        self.assertEqual(f.request("cicd", {"enabled": False}, "PUT")[0], 200)
        self.assertGreaterEqual(f.request("pipelines/claim/run", {})[0], 400)
        records = f.path / "cicd/runs"
        with block_record_write(records / (first + ".json")):
            (directory / "release").touch()
            wait_until(lambda: f.request("runs/" + first)[1]["status"] == "interrupted")
        f.stop(abrupt=True)
        f.start(self.log)
        self.assertEqual(f.request("runs/" + first)[1]["status"], "interrupted")
        self.assertFalse(f.request("cicd")[1]["enabled"])
        self.assertEqual(f.request("runs/" + second)[1]["status"], "queued")
        with block_record_write(records / (second + ".json")):
            self.assertEqual(f.request("cicd", {"enabled": True}, "PUT")[0], 200)
            time.sleep(2.2)
            self.assertEqual(journal.read_text().splitlines(), ["run"])
            self.assertEqual(f.request("runs/" + second)[1]["status"], "queued")
        wait_until(lambda: f.request("runs/" + second)[1]["status"] == "success")
        self.assertEqual(journal.read_text().splitlines(), ["run", "run"])

    def test_rejected_apply_leaves_current_listener_and_history(self):
        fixture = self.fixture
        before = fixture.request("config")[1]
        history = fixture.request("history")[1]
        with reserve() as occupied:
            occupied.listen(4)
            status, reply, _ = fixture.request("config/apply", {"yaml": fixture.config(occupied.getsockname()[1])})
            self.assertEqual(409, status, reply)
        self.assertEqual(fixture.request("config")[1]["version"], before["version"])
        self.assertEqual(fixture.request("history")[1], history)
        self.assertEqual(fixture.proxied(), (200, b"ok"))

    def test_readiness_tracks_a_busy_listener_without_blocking_repairs(self):
        f = self.fixture
        def probe():
            try:
                result = f.client.open(f.base + "/api/session?ready=1", timeout=2)
            except urllib.error.HTTPError as error:
                result = error
            with result:
                self.assertEqual(result.read(), b"")
                self.assertEqual(result.headers.get("Cache-Control"), "no-store")
                return result.status

        self.assertEqual(probe(), 204)
        f.stop(abrupt=True)
        with reserve() as occupied:
            occupied.listen(4)
            port = occupied.getsockname()[1]
            config = f.config(f.listener).replace(
                "entryPoints:\n", f"entryPoints:\n  busy:\n    address: 127.0.0.1:{port}\n")
            (f.path / "config.yaml").write_text(config, encoding="utf-8")
            f.start(self.log)
            wait_until(lambda: f.proxied() == (200, b"ok"))
            self.assertEqual(f.request("session", auth=False)[0], 200)
            self.assertEqual(f.request("config", auth=False)[0], 401)
            self.assertEqual(f.request("config")[0], 200)
            self.assertEqual(probe(), 503)
        wait_until(lambda: probe() == 204)
        self.assertEqual(f.proxied(), (200, b"ok"))
        self.assertEqual(f.request("config/apply", {"yaml": f.config(port)})[0], 200)
        wait_until(lambda: probe() == 204 and f.proxied(port) == (200, b"ok"))

    def test_webhook_rejects_large_bodies_before_verification(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.fixture.admin, timeout=5)
        try:
            conn.request("POST", "/api/pipelines/lab/webhook", b" " * (2 * 1024 * 1024 + 1))
            self.assertEqual(conn.getresponse().status, 413)
        finally:
            conn.close()

    def test_disabled_pipeline_and_bounded_inspector(self):
        fixture = self.fixture
        self.assertEqual(fixture.request("pipelines", auth=False)[0], 401)
        self.assertFalse(fixture.request("cicd")[1]["enabled"])
        self.assertEqual(fixture.request("session")[1]["cicdEnabled"], False)
        self.assertEqual(fixture.request("workloads/route%3Afixture/requests")[0], 404)
        active = fixture.config(fixture.listener, "observe:\n  requestInspector: true\n")
        self.assertEqual(fixture.request("config/apply", {"yaml": active})[0], 200)
        for _ in range(270):
            self.assertEqual(fixture.proxied(), (200, b"ok"))
        status, rows, _ = fixture.request("workloads/route%3Afixture/requests")
        self.assertEqual(status, 200)
        self.assertEqual(len(rows), 256)
        self.assertTrue(all(row["status"] == 200 and row["route"] == "fixture" for row in rows))
        self.assertNotIn("path", rows[0])
        self.assertNotIn("host", rows[0])

    @unittest.skipUnless(os.environ.get("PINGHUB_FASTAPI_PYTHON"),
                         "requires an interpreter with FastAPI and Uvicorn")
    def test_fastapi_workers_report_individual_requests_and_replacement(self):
        fixture = self.fixture
        (fixture.path / "app.py").write_text(FASTAPI, encoding="utf-8")
        with reserve() as listener:
            port = listener.getsockname()[1]
        config = fixture.config(fixture.listener, f"""observe:
  workloadRoutes:
    fastapi/api: [fixture]
  workloadMetrics:
    fastapi/api:
      endpoint: http://127.0.0.1:{port}/metrics
      requests: worker_requests_total
      workerPidLabel: pid
""").replace(f"http://127.0.0.1:{fixture.origin}", f"http://127.0.0.1:{port}")
        self.assertEqual(fixture.request("config/apply", {"yaml": config})[0], 200)
        self.assertLess(fixture.request("projects", {"name": "fastapi", "description": "Uvicorn workers"})[0], 300)
        path = "projects/fastapi/services/api"
        workload = "workloads/" + urllib.parse.quote("process:fastapi:api", safe="")
        try:
            for count in (2, 4):
                specification = {
                    "kind": "backend", "script": os.environ["PINGHUB_FASTAPI_PYTHON"],
                    "args": ["-m", "uvicorn", "app:app", "--port", str(port), "--workers", str(count)],
                    "cwd": str(fixture.path), "killTimeoutMs": 1200,
                    "autorestart": True, "desired": "stopped", "instances": 1,
                }
                self.assertLess(fixture.request(path, specification, method="PUT")[0], 300)
                self.assertLess(fixture.request(path + "/action", {"action": "start"})[0], 300)

                def traffic():
                    replies = set()
                    for _ in range(60):
                        status, body = fixture.proxied()
                        if status == 200:
                            replies.add(json.loads(body)["pid"])
                    return replies if len(replies) == count else None

                original = wait_until(traffic, 40)

                def with_all_workers():
                    status, data, _ = fixture.request(workload)
                    reported = set(worker["pid"] for worker in data.get("exported", {}).get("workers", [])) if data.get("exported") else set()
                    return data if status == 200 and original.issubset(reported) else None

                view = wait_until(with_all_workers, 20)
                measured = {process["pid"] for process in view["processes"] if process["memory"] > 0}
                self.assertTrue(original.issubset(measured), view["processes"])
                self.assertGreater(view["http"]["requests"], 0)
                if count == 4:
                    stopped = next(iter(original))
                    os.kill(stopped, signal.SIGTERM)

                    def replacement():
                        pids = traffic()
                        if pids and stopped not in pids and pids - original:
                            return pids
                        return None

                    changed = wait_until(replacement, 40)
                    self.assertEqual(len(changed - original), 1)
                self.assertLess(fixture.request(path + "/action", {"action": "stop"})[0], 300)
                time.sleep(2)
        except Exception:
            print(fixture.request("projects")[1])
            print(fixture.request(path + "/logs")[1])
            raise
        finally:
            fixture.stop_service("fastapi", "api")

    def test_tomcat_connector_joins_and_rolls_back_without_stopping_origin(self):
        fixture = self.fixture
        with reserve() as reservation:
            port = reservation.getsockname()[1]
        status, planned, _ = fixture.request("migration", {"kind": "tomcat",
            "config": f'<Server><Service name="Catalina"><Connector port="{fixture.origin}" protocol="HTTP/1.1"/></Service></Server>',
            "host": "tomcat.test", "listen": f"127.0.0.1:{port}",
            "probes": [{"listener": "listen-1", "host": "tomcat.test", "path": "/", "status": 200}],
        })
        self.assertLess(status, 300, planned)
        self.assertEqual(planned["phase"], "reviewing", planned)
        path = "migration/" + planned["id"]
        self.assertEqual(202, fixture.request(path + "/start", {})[0])
        terminal = {"successful", "failed", "reverted", "recoveryRequired"}

        def finished():
            job = fixture.request(path)[1]
            return job if job["phase"] in terminal else None

        cli = Path(BIN).with_name("pinghubctl.exe" if os.name == "nt" else "pinghubctl")
        if cli.is_file():
            watched = subprocess.check_output([str(cli), "migrate", "watch", planned["id"]], text=True, timeout=45,
                env={**os.environ, "PINGHUB_ADMIN_URL": fixture.base, "PINGHUB_ADMIN_PASSWORD": PASSWORD})
            self.assertIn("successful", watched, watched)
            shown = json.loads(subprocess.check_output([str(cli), "migrate", "show", planned["id"]], text=True, timeout=15,
                env={**os.environ, "PINGHUB_ADMIN_URL": fixture.base, "PINGHUB_ADMIN_PASSWORD": PASSWORD}))
            self.assertEqual(shown["phase"], "successful")
        first = wait_until(finished)
        self.assertEqual(first["phase"], "successful", first)
        self.assertEqual(fixture.proxied(port, "tomcat.test"), (200, b"ok"))
        yaml = fixture.request("config")[1]["yaml"].replace("requestInspector: false", "requestInspector: true")
        self.assertEqual(fixture.request("config/apply", {"yaml": yaml})[0], 200)
        self.assertEqual(fixture.request(path + "/rollback", {})[0], 202)
        second = wait_until(finished)
        self.assertEqual(second["phase"], "reverted", second)
        self.assertTrue(fixture.request("config")[1]["config"]["observe"]["requestInspector"])
        self.assertEqual(fixture.proxied(fixture.origin), (200, b"ok"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
