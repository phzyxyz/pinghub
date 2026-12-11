"""Run control-plane regressions against an isolated native Pinghub daemon."""
import contextlib
import http.client
import http.server
import json
import os
import signal
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.error
import urllib.request


BIN = os.environ.get("PINGHUB_BIN")
PASSWORD = "pinghub-reliability-fixture"


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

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

    def request(self, path, payload=None, method=None, auth=True):
        headers = {"Content-Type": "application/json"}
        if auth and self.cookie:
            headers["Cookie"] = self.cookie
        request = urllib.request.Request(self.base + "/api/" + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            method=method, headers=headers)
        try:
            with self.client.open(request, timeout=10) as response:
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
        self.daemon = subprocess.Popen([BIN, "--config", str(self.path / "config.yaml")],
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
