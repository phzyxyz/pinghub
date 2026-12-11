"""Run control-plane regressions against an isolated native Pinghub daemon."""
import base64
import contextlib
import gzip
import http.client
import http.server
import io
import json
import os
import signal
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


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":
            self.server.arrived.set()
            self.server.release.wait(5)
            return
        data = b"ok"
        if self.path == "/variant" and "gzip" in self.headers.get("Accept-Encoding", ""):
            data = gzip.compress(data)
        self.send_response(503 if self.path == "/down" else 200)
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

    def request(self, path, payload=None, method=None, auth=True, revision=None, key=None):
        headers = {"Content-Type": "application/json"}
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

    def start(self, log):
        self.daemon = subprocess.Popen([BIN, "--config", str(self.path / getattr(self, "filename", "config.yaml"))],
            stdout=log, stderr=log, env={
                **os.environ, "PINGHUB_CICD_ENABLED": "false", "PINGHUB_ADMIN_PASSWORD": PASSWORD,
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

    def test_stack_rollback_and_revision_boundary(self):
        f = self.fixture
        for name in ["A", "B"]:
            self.assertEqual(f.request("stacks/sample", {"description": name, "runtime": "native", "workloads": []}, "PUT")[0], 200)
            self.assertEqual(f.request("stacks/sample/apply", {})[0], 200)
        self.assertEqual(f.request("stacks/sample/rollback", {})[1]["stacks"][0]["description"], "A")
        self.assertGreaterEqual(f.request("stacks/sample/rollback", {})[0], 400)

    def test_native_stack_restores_the_serving_process(self):
        f = self.fixture
        with reserve() as sock:
            port = sock.getsockname()[1]
        def apply(revision):
            folder = f.path / revision
            folder.mkdir()
            (folder / "index.html").write_text(revision)
            spec = {"runtime": "native", "description": revision, "workloads": [{
                "name": "app", "script": sys.executable, "cwd": str(folder),
                "args": ["-m", "http.server", str(port), "--bind", "127.0.0.1"],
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
        blocked = f.path / "cicd/next-run-id.tmp"
        blocked.mkdir()
        self.assertEqual(f.request("pipelines/review/run", {})[0], 503)
        time.sleep(2.1)
        self.assertFalse((f.path / "A/receipt").exists())
        blocked.rmdir()
        self.assertEqual(save("A", True), 200)
        first = f.request("pipelines/review/run", {}, key="attempt-one")[1]["id"]
        self.assertEqual(f.request("pipelines/review/run", {}, key="attempt-one")[1]["id"], first)
        run = "runs/" + first
        wait_until(lambda: f.request(run)[1]["jobs"][0]["status"] == "holding")
        self.assertEqual(f.request("cicd", {"enabled": False}, "PUT")[0], 200)
        self.assertGreaterEqual(save("B", True), 400)
        self.assertGreaterEqual(f.request("pipelines/review", method="DELETE")[0], 400)
        unavailable = f.path / "cicd/runs" / (first + ".tmp")
        unavailable.mkdir()
        self.assertEqual(f.request(run + "/jobs/hold/approve", {})[0], 503)
        self.assertEqual(f.request(run)[1]["jobs"][0]["status"], "holding")
        self.assertFalse((f.path / "A/receipt").exists())
        unavailable.rmdir()
        self.assertEqual(f.request(run + "/jobs/hold/approve", {})[0], 200)
        wait_until(lambda: f.request(run)[1]["status"] == "success")
        self.assertTrue((f.path / "A/receipt").is_file())
        self.assertFalse((f.path / "B/receipt").exists())

    @unittest.skipUnless(os.name == "posix", "uses a shell command to synchronize claim and completion")
    def test_ci_queue_claim_and_completion_writes(self):
        f = self.fixture
        self.assertFalse(f.request("cicd")[1]["enabled"])
        self.assertEqual(f.request("cicd", {"enabled": True}, "PUT")[0], 200)
        directory = f.path / "worker"
        directory.mkdir()
        cmd = "echo run >> executions; for i in $(seq 1 80); do test -e release && exit 0; sleep .1; done; exit 1"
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
        blocked = f.path / "cicd/runs" / (first + ".tmp")
        blocked.mkdir()
        (directory / "release").touch()
        wait_until(lambda: f.request("runs/" + first)[1]["status"] == "interrupted")
        blocked.rmdir()
        f.stop(abrupt=True)
        f.start(self.log)
        self.assertEqual(f.request("runs/" + first)[1]["status"], "interrupted")
        self.assertFalse(f.request("cicd")[1]["enabled"])
        self.assertEqual(f.request("runs/" + second)[1]["status"], "queued")
        blocked = blocked.with_name(second + ".tmp")
        blocked.mkdir()
        self.assertEqual(f.request("cicd", {"enabled": True}, "PUT")[0], 200)
        time.sleep(2.2)
        self.assertEqual(journal.read_text().splitlines(), ["run"])
        self.assertEqual(f.request("runs/" + second)[1]["status"], "queued")
        blocked.rmdir()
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

    @unittest.skipUnless(os.environ.get("PINGHUB_FASTAPI_PYTHON") and os.name == "posix",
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
            fixture.request(path + "/action", {"action": "stop"})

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
