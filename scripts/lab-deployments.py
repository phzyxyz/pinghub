"""Validate isolated deployments with a managed Compose provider."""

from contextlib import ExitStack
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.request
import urllib.error

BIN = os.environ.get("PINGHUB_BIN")
ENGINE = os.environ.get("PINGHUB_LAB_ENGINE", "docker")


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def until(action, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = action()
            if result:
                return result
        except (ConnectionError, urllib.error.URLError):
            pass
        time.sleep(0.4)
    raise TimeoutError("Deployment condition did not arrive")


@unittest.skipUnless(BIN, "set PINGHUB_BIN to a Pinghub daemon")
class DeploymentTest(unittest.TestCase):
    def deploy(self, recipe, version, operation, *, start=False):
        with tempfile.TemporaryDirectory(prefix="pinghub-deploy-") as folder, ExitStack() as cleanup:
            root = Path(folder)
            name = "db-" + recipe + "-" + root.name.split("-")[-1].lower().replace("_", "x")
            web, admin, host = port(), port(), port()
            config = root / "config.yaml"
            config.write_text(f"admin:\n  address: 127.0.0.1:{admin}\nentryPoints:\n  web:\n    address: 127.0.0.1:{web}\n")
            log = cleanup.enter_context((root / "daemon.log").open("w+"))
            job = root / "deployments" / name
            project = [ENGINE, "compose", "-p", "pinghub-" + name, "-f", "compose.yaml", "--env-file", "credentials.env"]
            daemon = subprocess.Popen([BIN, "--config", str(config)], stdout=log, stderr=log, env={
                **os.environ, "PINGHUB_CICD_ENABLED": "false", "PINGHUB_DEPLOYMENT_ENGINE": ENGINE,
                "PINGHUB_ADMIN_PASSWORD": "pinghub-deployment-fixture", "PINGHUB_DEPLOYMENT_DB_METRICS": "true",
                "PINGHUB_HOST_ADDRESS": f"127.0.0.1:{host}",
            })

            def release():
                daemon.terminate()
                try:
                    daemon.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=5)
                if (job / "compose.yaml").exists():
                    subprocess.run(project + ["down", "-v", "--timeout", "8"], cwd=job, timeout=40, check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            cleanup.callback(release)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())

            def api(path, data=None):
                request = urllib.request.Request(f"http://127.0.0.1:{admin}/api/{path}",
                    data=json.dumps(data).encode() if data is not None else None, headers={"Content-Type": "application/json"})
                with opener.open(request, timeout=12) as response:
                    return json.load(response)

            def status():
                result = api(path)
                return result if result["phase"] in {"healthy", "failed", "recoveryRequired"} else None

            def engine(*args):
                return subprocess.check_output(project + list(args), cwd=job, timeout=40, text=True).strip()

            def container():
                return subprocess.check_output([
                    ENGINE, "ps", "--quiet",
                    "--filter", "label=com.docker.compose.project=pinghub-" + name,
                    "--filter", "label=com.docker.compose.service=app",
                ], timeout=12, text=True).strip()

            try:
                until(lambda: api("session"), 20)
                api("login", {"user": "admin", "password": "pinghub-deployment-fixture"})
                draft = api("deployments", {
                    "name": name, "start": start, "createOnly": True,
                    "spec": {"recipe": recipe, "version": version, "engine": ENGINE},
                })
                path = "deployments/" + name
                if start:
                    self.assertEqual(draft["phase"], "queued")
                    with self.assertRaises(urllib.error.HTTPError) as duplicate:
                        api("deployments", {"name": name, "start": True, "spec": draft["spec"]})
                    with duplicate.exception as response:
                        self.assertEqual(response.code, 409)
                else:
                    api(path + "/apply", {})
                result = until(status, 520 if recipe == "llama-cpp" else 255)
                self.assertEqual(result["phase"], "healthy", result["events"])
                self.assertIn("@sha256:", result["healthy"])
                self.assertIn("volumes:", result["compose"])
                self.assertNotIn("ports:", result["compose"])
                self.assertEqual(result["connection"]["network"], f"pinghub-{name}_default")
                cid = container()
                published = json.loads(subprocess.check_output(
                    [ENGINE, "inspect", "--format", "{{json .HostConfig.PortBindings}}", cid], text=True, timeout=12))
                self.assertFalse(published)
                operation(engine, cid, job)
                if recipe in {"postgres", "pgvector"}:
                    metrics = api("workloads/deployment%3A" + name)
                    self.assertGreater(metrics["database"]["transactions"], 0, metrics)
            except Exception:
                log.seek(0)
                print(log.read()[-5000:], flush=True)
                raise

    @unittest.skipUnless(ENGINE == "docker", "fixture publishes digests to a temporary Docker registry")
    def test_application_readiness_and_rollback(self):
        with tempfile.TemporaryDirectory(prefix="pinghub-application-") as folder, ExitStack() as cleanup:
            root = Path(folder)
            suffix = root.name.split("-")[-1].lower().replace("_", "x")
            app = "lab-app-" + suffix
            registry = "pinghub-validation-registry-" + suffix
            web, admin, host, push = port(), port(), port(), port()
            config = root / "config.yaml"
            config.write_text(f"admin:\n  address: 127.0.0.1:{admin}\nentryPoints:\n  web:\n    address: 127.0.0.1:{web}\n")
            subprocess.run(["docker", "run", "-d", "--name", registry, "-p", f"127.0.0.1:{push}:5000", "registry:3"],
                           check=True, stdout=subprocess.DEVNULL, timeout=180)
            cleanup.callback(subprocess.run, ["docker", "rm", "-f", "-v", registry], check=False, stdout=subprocess.DEVNULL, timeout=20)
            urlopen = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            until(lambda: urlopen.open(f"http://127.0.0.1:{push}/v2/", timeout=4).status == 200, 25)

            image_tags = []

            def cleanup_revisions():
                rows = subprocess.check_output(["docker", "ps", "-a", "--format", "{{.ID}} {{.Names}}"], text=True)
                for row in rows.splitlines():
                    id, name = row.split(maxsplit=1)
                    if name.startswith("pinghub-" + app + "-"):
                        subprocess.run(["docker", "rm", "-f", "-v", id], stdout=subprocess.DEVNULL, timeout=20, check=False)
                rows = subprocess.check_output(["docker", "network", "ls", "--format", "{{.ID}} {{.Name}}"], text=True)
                for row in rows.splitlines():
                    id, name = row.split(maxsplit=1)
                    if name.startswith("pinghub-" + app + "-"):
                        subprocess.run(["docker", "network", "rm", id], stdout=subprocess.DEVNULL, timeout=20, check=False)
                if image_tags:
                    subprocess.run(["docker", "image", "rm", *image_tags], stdout=subprocess.DEVNULL,
                                   timeout=25, check=False)

            cleanup.callback(cleanup_revisions)
            (root / "Dockerfile").write_text("FROM node:24-bookworm-slim\nCOPY app.mjs /app.mjs\nCMD [\"node\",\"/app.mjs\"]\n")
            source = root / "app.mjs"
            images = []
            for body in ("revision-one", "revision-two"):
                source.write_text("import http from 'node:http'; http.createServer((req,res) => res.end(" +
                                  repr(body) + ")).listen(3000, '0.0.0.0');")
                tag = f"localhost:{push}/fixture:{body}"
                subprocess.run(["docker", "build", "-t", tag, str(root)], timeout=180, check=True, stdout=subprocess.DEVNULL)
                image_tags.append(tag)
                pushed = subprocess.check_output(["docker", "push", tag], text=True, timeout=90)
                digest = next(line.split()[line.split().index("digest:") + 1] for line in pushed.splitlines() if "digest:" in line)
                images.append(f"localhost:{push}/fixture@{digest}")
            log = cleanup.enter_context((root / "daemon.log").open("w+"))
            daemon = subprocess.Popen([BIN, "--config", str(config)], stdout=log, stderr=log, env={
                **os.environ, "PINGHUB_CICD_ENABLED": "false", "PINGHUB_DEPLOYMENT_ENGINE": "docker",
                "PINGHUB_ADMIN_PASSWORD": "pinghub-deployment-fixture",
                "PINGHUB_HOST_ADDRESS": f"127.0.0.1:{host}",
            })

            def stop():
                daemon.terminate()
                try:
                    daemon.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=5)
            cleanup.callback(stop)
            client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())

            def api(path, body=None):
                req = urllib.request.Request(f"http://127.0.0.1:{admin}/api/{path}",
                    data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json"})
                with client.open(req, timeout=12) as response:
                    return json.load(response)

            def active():
                view = api("deployments/" + app)
                return view if view["phase"] in {"healthy", "failed", "recoveryRequired"} else None

            def proxy():
                conn = http.client.HTTPConnection("127.0.0.1", web, timeout=3)
                try:
                    conn.request("GET", "/", headers={"Host": "application.fixture"})
                    response = conn.getresponse()
                    return response.read().decode() if response.status == 200 else ""
                finally:
                    conn.close()

            try:
                until(lambda: api("session"), 20)
                api("login", {"user":"admin", "password":"pinghub-deployment-fixture"})
                for image, expected in zip(images, ("revision-one", "revision-two")):
                    api("deployments", {"name": app, "spec": {
                        "recipe": "express", "version": "24", "engine": "docker",
                        "image": image, "hostname": "application.fixture", "readiness": "/",
                    }})
                    api("deployments/" + app + "/apply", {})
                    result = until(active, 120)
                    self.assertEqual(result["phase"], "healthy", result["events"])
                    self.assertEqual(proxy(), expected)
                api("deployments/" + app + "/rollback", {})
                result = until(active, 120)
                self.assertEqual(result["phase"], "healthy", result["events"])
                self.assertEqual(proxy(), "revision-one")
            except Exception:
                log.seek(0)
                print(log.read()[-5000:], flush=True)
                raise

    def test_postgres(self):
        def operation(engine, _cid, job):
            args = ("exec", "-T", "app", "psql", "-Atq", "-U", "pinghub", "-d", "app", "-c")
            engine(*args, "CREATE TABLE durability (id int); INSERT INTO durability VALUES (42)")
            subprocess.run(
                [ENGINE, "compose", "-p", "pinghub-" + job.name, "-f", "compose.yaml",
                 "--env-file", "credentials.env", "up", "-d", "--force-recreate", "--no-build"],
                cwd=job, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=True,
            )
            value = until(lambda: try_sql(engine, args, "SELECT id FROM durability"), 35)
            self.assertEqual(value, "42")
        self.deploy("postgres", "17", operation)

    def test_pgvector(self):
        def operation(engine, _cid, _job):
            value = engine("exec", "-T", "app", "psql", "-Atq", "-U", "pinghub", "-d", "app", "-c",
                "CREATE EXTENSION vector; CREATE TABLE items(v vector(2));"
                "INSERT INTO items VALUES ('[2,1]'), ('[1,1]'); SELECT v FROM items ORDER BY v <-> '[1,0]' LIMIT 1")
            self.assertEqual(value, "[1,1]")
        self.deploy("pgvector", "pg17", operation)

    def test_mysql(self):
        def operation(engine, _cid, _job):
            value = engine("exec", "-T", "app", "sh", "-c",
                'export MYSQL_PWD="$MYSQL_PASSWORD"; exec mysql -u pinghub -NB app -e "$1"', "mysql",
                "CREATE TABLE lab (n int); INSERT INTO lab VALUES (42); SELECT n FROM lab;")
            self.assertEqual(value, "42")
        self.deploy("mysql", "8.4", operation)

    def test_valkey(self):
        def operation(engine, _cid, job):
            alias = f"pinghub-{job.name}-app"
            probe = ("exec", "-T", "app", "valkey-cli", "-h", alias)
            self.assertIn("NOAUTH", engine(*probe, "ping"))
            authenticated = (
                "exec", "-T", "app", "sh", "-ec",
                'REDISCLI_AUTH="$VALKEY_PASSWORD" exec valkey-cli -h "$@"', "valkey-fixture", alias,
            )
            self.assertEqual(engine(*authenticated, "set", "fixture", "42"), "OK")
            engine("up", "-d", "--force-recreate", "--no-build")

            def persisted():
                try:
                    return engine(*authenticated, "get", "fixture") == "42"
                except subprocess.CalledProcessError:
                    return False

            self.assertTrue(until(persisted, 25))

        self.deploy("valkey", "8.1-alpine", operation, start=True)

    @unittest.skipUnless(os.environ.get("PINGHUB_LAB_AI") == "true", "downloads the starter AI model")
    def test_local_ai(self):
        def operation(engine, _cid, job):
            url = f"http://pinghub-{job.name}-app:8080"
            code = engine("exec", "-T", "app", "curl", "-qsS", "-o", "/dev/null", "-w", "%{http_code}", url + "/v1/models")
            self.assertEqual(code, "401")
            request = json.dumps({
                "model": "qwen2.5-0.5b-instruct", "messages": [{"role": "user", "content": "Say hello."}],
                "max_tokens": 8, "temperature": 0,
            })
            result = engine(
                "exec", "-T", "app", "sh", "-ec",
                'exec curl -qfsS -m 30 -H "Authorization: Bearer $LLAMA_API_KEY" '
                '-H "Content-Type: application/json" --data-binary "$1" "$2"',
                "ai-fixture", request, url + "/v1/chat/completions",
            )
            self.assertTrue(json.loads(result)["choices"][0]["message"]["content"])

        self.deploy("llama-cpp", "server-b12921", operation, start=True)

    def test_qdrant(self):
        def operation(_engine, cid, job):
            networks = json.loads(subprocess.check_output(
                [ENGINE, "inspect", "--format", "{{json .NetworkSettings.Networks}}", cid], text=True, timeout=12))
            address = next(iter(networks.values()))["IPAddress"]
            keys = dict(line.split("=", 1) for line in (job / "credentials.env").read_text().splitlines())
            key = keys["QDRANT_API_KEY"].strip("'")
            client = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def qdrant(method, suffix, payload):
                req = urllib.request.Request(f"http://{address}:6333{suffix}", method=method,
                    headers={"api-key": key, "Content-Type": "application/json"}, data=json.dumps(payload).encode())
                with client.open(req, timeout=8) as response:
                    return json.load(response)

            qdrant("PUT", "/collections/lab", {"vectors": {"size": 2, "distance": "Cosine"}})
            qdrant("PUT", "/collections/lab/points?wait=true", {"points": [{"id": 1, "vector": [1, 0]}]})
            result = qdrant("POST", "/collections/lab/points/query", {"query": [1, 0], "limit": 1})
            self.assertEqual(result["result"]["points"][0]["id"], 1)
        self.deploy("qdrant", "v1.16.3", operation)


def try_sql(engine, args, statement):
    try:
        return engine(*args, statement)
    except subprocess.CalledProcessError:
        return None


if __name__ == "__main__":
    unittest.main(verbosity=2)
