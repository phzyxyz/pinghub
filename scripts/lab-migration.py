"""Run migration against dedicated disposable Compose proxies.

Supply a Pinghub daemon built from this workspace using PINGHUB_BIN. The
fixtures use private administration and loopback published proxy ports.
"""

import contextlib
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request


BIN = os.environ.get("PINGHUB_BIN")
ENGINE = os.environ.get("PINGHUB_LAB_ENGINE", "docker")
PASSWORD = "pinghub-migration-fixture"


class OriginHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"pinghub lab origin"
        via_pinghub = "pinghub" in self.headers.get("Via", "").lower()
        verifying = False
        journal = self.server.verify_hold
        if via_pinghub and journal and journal.exists():
            verifying = json.loads(journal.read_text(encoding="utf-8"))["phase"] == "verifying"
        self.send_response(503 if via_pinghub and (self.server.hold.is_set() or verifying) else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_until(action, limit=75):
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        try:
            value = action()
            if value:
                return value
        except (OSError, urllib.error.HTTPError):
            pass
        time.sleep(0.2)
    raise TimeoutError("The lab condition was not reached.")


def proxy_config(kind, origin):
    if kind == "nginx":
        content = f"events {{}}\nhttp {{ server {{ listen 18080; server_name fixture.test; location / {{ proxy_pass http://{origin}; }} }} }}\n"
        return "nginx:alpine", "edge.conf", content, content, [], "/etc/nginx/nginx.conf", "ep_18080"
    if kind == "caddy":
        config = {"apps": {"http": {"servers": {"fixture": {"listen": [":18080"], "automatic_https": {"disable": True},
                  "routes": [{"match": [{"host": ["fixture.test"]}],
                              "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": origin}]}]}]}}}}}
        content = json.dumps(config)
        return "caddy:2-alpine", "edge.json", content, content, ["caddy", "run", "--config", "/etc/caddy/edge.json"], "/etc/caddy/edge.json", "listen-1"
    if kind == "traefik":
        dynamic = {"http": {"routers": {"fixture": {"entryPoints": ["public"], "rule": "Host(\x60fixture.test\x60)", "service": "fixture"}},
                            "services": {"fixture": {"loadBalancer": {"servers": [{"url": "http://" + origin}]}}}}}
        export = {"entryPoints": {"public": {"address": ":18080"}}, **dynamic}
        return ("traefik:v3.6", "edge.yml", json.dumps(dynamic), json.dumps(export),
                ["--entrypoints.public.address=:18080", "--providers.file.filename=/edge.yml"], "/edge.yml", "public")
    export = f"""Listen 18080
<VirtualHost *:18080>
    ServerName fixture.test
    ProxyPass / http://{origin}/
    ProxyPassReverse / http://{origin}/
</VirtualHost>
"""
    config = "\n".join([
        'ServerRoot "/usr/local/apache2"',
        'LoadModule mpm_event_module modules/mod_mpm_event.so',
        'LoadModule unixd_module modules/mod_unixd.so',
        'LoadModule authz_core_module modules/mod_authz_core.so',
        'LoadModule proxy_module modules/mod_proxy.so',
        'LoadModule proxy_http_module modules/mod_proxy_http.so',
        'User www-data',
        'Group www-data',
        'ServerName fixture.test',
        'ErrorLog /proc/self/fd/2',
        '<Location />',
        '    Require all granted',
        '</Location>',
        export,
    ])
    return "httpd:2.4", "edge.conf", config, export, [], "/usr/local/apache2/conf/httpd.conf", "listen-1"


@unittest.skipUnless(BIN, "set PINGHUB_BIN to the test daemon")
class MigrationTest(unittest.TestCase):
    def run_migration(self, kind, scenario="cutover"):
        # Docker Desktop and OrbStack keep the Docker bridge inside a VM.
        # Both addresses below lead to the same loopback-only fixture origin.
        desktop = sys.platform == "darwin"
        gateway = "127.0.0.1" if desktop else subprocess.check_output(
            [ENGINE, "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"],
            text=True, timeout=15,
        ).strip()
        with tempfile.TemporaryDirectory(prefix="pinghub-migrate-") as work, contextlib.ExitStack() as cleanup:
            root = Path(work)
            origin = http.server.ThreadingHTTPServer((gateway, 0), OriginHandler)
            origin.hold = threading.Event()
            origin.verify_hold = None
            cleanup.callback(origin.server_close)
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            cleanup.callback(origin.shutdown)
            image, filename, source, export, command, container_path, listener = proxy_config(
                kind, f"{gateway}:{origin.server_port}")
            if desktop:
                source = source.replace(f"{gateway}:{origin.server_port}", f"host.docker.internal:{origin.server_port}")
            (root / filename).write_text(source, encoding="utf-8")
            (root / "effective.conf").write_text(export, encoding="utf-8")
            host_port, admin, pinghub_port, host = (free_port() for _ in range(4))
            project = "pinghub-lab-" + kind + "-" + root.name.split("-")[-1].lower()
            compose = root / "compose.json"
            service = {"image": image, "restart": "unless-stopped", "ports": [f"127.0.0.1:{host_port}:18080"],
                       "volumes": [f"{root / filename}:{container_path}:ro"]}
            if command:
                service["command"] = command
            compose.write_text(json.dumps({"services": {"proxy": service}}), encoding="utf-8")
            compose_command = [ENGINE, "compose", "-p", project, "-f", str(compose)]
            cleanup.callback(subprocess.run, compose_command + ["down", "--timeout", "5"], timeout=30, check=False)
            subprocess.run(compose_command + ["up", "-d"], timeout=180, check=True)
            config = root / "config.yaml"
            config.write_text(f'admin:\n  address: 127.0.0.1:{admin}\nentryPoints:\n  base:\n    address: 127.0.0.1:{pinghub_port}\n', encoding="utf-8")
            manifest = root / "sources.json"
            manifest.write_text(json.dumps({"fixture": {
                "kind": kind, "config": str(root / "effective.conf"),
                "control": {"manager": "compose", "engine": ENGINE, "file": str(compose), "project": project, "service": "proxy"},
                "publishedListeners": {listener: f"127.0.0.1:{host_port}"},
            }}), encoding="utf-8")
            log = cleanup.enter_context((root / "daemon.log").open("w+"))
            def boot():
                return subprocess.Popen([BIN, "--config", str(config)], env={
                    **os.environ, "PINGHUB_CICD_ENABLED": "false", "PINGHUB_ADMIN_PASSWORD": PASSWORD,
                    "PINGHUB_HOST_ADDRESS": f"127.0.0.1:{host}", "PINGHUB_MIGRATION_SOURCES": str(manifest),
                }, stdout=log, stderr=log)

            daemon = boot()

            def stop_daemon():
                if daemon.poll() is None:
                    daemon.terminate()
                    try:
                        daemon.wait(timeout=7)
                    except subprocess.TimeoutExpired:
                        daemon.kill()
                        daemon.wait(timeout=7)

            cleanup.callback(stop_daemon)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())

            def api(path, data=None):
                payload = json.dumps(data).encode() if data is not None else None
                request = urllib.request.Request(f"http://127.0.0.1:{admin}/api/{path}", data=payload,
                                                 headers={"Content-Type": "application/json"})
                with opener.open(request, timeout=12) as response:
                    return json.load(response)

            def traffic():
                request = urllib.request.Request(f"http://127.0.0.1:{host_port}/", headers={"Host": "fixture.test"})
                with opener.open(request, timeout=3) as response:
                    return response.read() == b"pinghub lab origin"

            try:
                wait_until(lambda: api("session"))
                api("login", {"user": "admin", "password": PASSWORD})
                wait_until(traffic, 25)
                plan = api("migration", {"kind": kind, "source": "fixture", "probes": [
                    {"listener": listener, "host": "fixture.test", "path": "/", "status": 200}
                ]})
                self.assertEqual(plan["phase"], "reviewing", plan)
                path = "migration/" + plan["id"]
                if scenario == "changed-source":
                    with (root / "effective.conf").open("a", encoding="utf-8") as changed:
                        changed.write("\n# edited after review\n")
                if scenario == "failed-stage":
                    origin.hold.set()
                if scenario in {"failed-verify", "restart"}:
                    origin.verify_hold = root / "migrations" / (plan["id"] + ".json")
                api(path + "/start", {})

                def terminal():
                    job = api(path)
                    return job if job["phase"] in ("successful", "failed", "reverted", "recoveryRequired") else None

                if scenario == "restart":
                    def verifying():
                        result = api(path)
                        return result["phase"] == "verifying"
                    wait_until(verifying, 25)
                    daemon.kill()
                    daemon.wait(timeout=5)
                    origin.verify_hold = None
                    daemon = boot()
                    wait_until(lambda: api("session"))
                    api("login", {"user": "admin", "password": PASSWORD})
                    recovery = wait_until(terminal, 90)
                    self.assertEqual(recovery["phase"], "reverted", recovery)
                    self.assertTrue(traffic())
                    return
                result = wait_until(terminal, 100)
                if scenario in {"changed-source", "failed-stage"}:
                    self.assertEqual(result["phase"], "failed", result)
                    self.assertTrue(traffic())
                    return
                if scenario == "failed-verify":
                    self.assertEqual(result["phase"], "reverted", result)
                    phases = [step["phase"] for step in result["steps"]]
                    self.assertIn("verifying", phases)
                    self.assertIn("reverting", phases)
                    self.assertTrue(traffic())
                    return
                self.assertEqual(result["phase"], "successful", result)
                self.assertTrue(traffic())
                print(f"{kind} interruption {result['interruptionMs']} ms", flush=True)
                api(path + "/rollback", {})
                result = wait_until(terminal, 100)
                self.assertEqual(result["phase"], "reverted", result)
                self.assertTrue(traffic())
            except Exception:
                subprocess.run(compose_command + ["logs", "--tail", "50"], timeout=15, check=False)
                log.seek(0)
                print(log.read()[-10000:], flush=True)
                raise

    def test_nginx(self):
        self.run_migration("nginx")

    def test_caddy(self):
        self.run_migration("caddy")

    def test_traefik(self):
        self.run_migration("traefik")

    def test_changed_source(self):
        self.run_migration("nginx", "changed-source")

    def test_failed_stage(self):
        self.run_migration("nginx", "failed-stage")

    def test_failed_live_verification_restores_source(self):
        self.run_migration("nginx", "failed-verify")

    def test_restart_during_cutover(self):
        self.run_migration("nginx", "restart")

    def test_apache(self):
        self.run_migration("apache")


if __name__ == "__main__":
    unittest.main(verbosity=2)
