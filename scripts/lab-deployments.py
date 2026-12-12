"""Validate isolated deployments with a managed Compose provider."""

from contextlib import ExitStack
import http.client
import io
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
    def deploy(self, recipe, version, operation, *, start=False, app_image=None):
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
                for bundle in job.glob("compose*.yaml"):
                    slot = bundle.stem[len("compose"):]
                    cmd = [ENGINE, "compose", "-p", "pinghub-" + name + slot, "-f", bundle.name, "--env-file", "credentials.env"]
                    subprocess.run(cmd + ["down", "-v", "--timeout", "8"], cwd=job, timeout=40, check=False,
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
                spec = {"recipe": recipe, "version": version, "engine": ENGINE}
                if app_image:
                    spec.update(image=app_image, containerPort=4123, readiness="/health", hostname="custom.fixture",
                                environment={"MODE": "production"}, command=["python", "-c",
                                "from pathlib import Path; import os,http.server; "
                                "Path('health').write_text(os.environ['MODE']); "
                                "http.server.HTTPServer(('0.0.0.0',4123),http.server.SimpleHTTPRequestHandler).serve_forever()"])
                draft = api("deployments", {"name": name, "start": start, "createOnly": True, "spec":spec})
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
                if app_image:
                    self.assertIn("4123",result["compose"])
                    connection = http.client.HTTPConnection("127.0.0.1", web, timeout=5)
                    try:
                        connection.request("GET","/health",headers={"Host":"custom.fixture"})
                        response = connection.getresponse()
                        self.assertEqual((response.status,response.read()),(200,b"production"))
                    finally:
                        connection.close()
                    self.assertEqual(api(path+"/check",{})["status"],"HTTP ready")
                    api(path+"/actions/remove",{"generation":result["generation"]})
                    until(lambda:api(path)["phase"]=="removed",60)
                    return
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
                if recipe == "postgres":
                    def change(action, confirm=""):
                        current = api(path)
                        api(path + "/actions/" + action, {"generation": current["generation"], "confirm": confirm})
                        def completed():
                            view = api(path)
                            return view if view["phase"] != "changing" else None
                        return until(completed, 120)
                    removed = change("remove")
                    self.assertTrue(removed["retired"], removed["events"])
                    self.assertFalse(removed["canArchive"])
                    self.assertTrue((job / "credentials.env").exists())
                    with self.assertRaises(urllib.error.HTTPError) as denied:
                        change("purge", "wrong-name")
                    with denied.exception as response:
                        self.assertEqual(response.code, 409)
                    restored = change("restore")
                    self.assertEqual(restored["phase"], "healthy", restored["events"])
                    args = ("exec", "-T", "app", "psql", "-Atq", "-U", "pinghub", "-d", "app", "-c")
                    self.assertEqual(engine(*args, "SELECT id FROM durability"), "42")
                    self.assertTrue(change("remove")["retired"])
                    purged = change("purge", name)
                    self.assertTrue(purged["canArchive"], purged["events"])
                    self.assertFalse((job / "credentials.env").exists())
                    volumes = subprocess.check_output([ENGINE, "volume", "ls", "-q"], text=True).splitlines()
                    self.assertNotIn(f"pinghub-{name}_data", volumes)
            except Exception:
                log.seek(0)
                print(log.read()[-5000:], flush=True)
                raise

    @unittest.skipUnless(os.environ.get("PINGHUB_LAB_PYTHON_IMAGE"), "set a digest for a Python 3 image")
    def test_generic_http_service(self):
        self.deploy("image", "image", None, start=True, app_image=os.environ["PINGHUB_LAB_PYTHON_IMAGE"])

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
                                  repr(body) + ")).listen(Number(process.env.PORT || 3000), '0.0.0.0');")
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
                "PINGHUB_SECRET_" + app.upper().replace("-", "_") + "_WORKER_API_KEY": "worker-fixture-only",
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

            def api(path, body=None, method=None):
                req = urllib.request.Request(f"http://127.0.0.1:{admin}/api/{path}", method=method,
                    data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json"})
                with client.open(req, timeout=140 if path.startswith("stacks/") else 12) as response:
                    return json.load(response)

            def active():
                view = api("deployments/" + app)
                return view if view["phase"] in {"healthy", "failed", "recoveryRequired"} else None

            def proxy(hostname="application.fixture"):
                conn = http.client.HTTPConnection("127.0.0.1", web, timeout=3)
                try:
                    conn.request("GET", "/", headers={"Host": hostname})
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
                target = "deployments/" + app
                key = api("publishers/apps/" + app, {})["token"]
                url = f"http://127.0.0.1:{admin}/api/releases/apps/{app}"
                client_env = {**os.environ, "PINGHUB_PUBLISH_TOKEN":key}
                publisher = ["python3", str(Path(__file__).with_name("publish.py")), url]
                rev = subprocess.check_output(publisher, env=client_env, text=True).strip()
                def rejected(artifact, expected, reason):
                    command = subprocess.run(publisher + [artifact, "--expected", expected], env=client_env,
                                             capture_output=True, text=True, timeout=130)
                    self.assertNotEqual(command.returncode, 0)
                    self.assertIn(reason, command.stderr)
                    self.assertEqual(proxy(), "revision-one")
                rejected(images[1].replace("/fixture@", "/other@"), rev, "409")
                rejected(images[1], "0", "412")
                missing = images[1].split("@")[0] + "@sha256:" + "a" * 64
                rejected(missing, rev, "unconfirmed")
                self.assertFalse(api(target)["pendingChanges"])
                rev = subprocess.check_output(publisher, env=client_env, text=True).strip()
                subprocess.run(publisher + [images[1], "--expected", rev], env=client_env, check=True, timeout=130)
                self.assertEqual(proxy(), "revision-two")
                for action, phase in [("stop","stopped"),("start","healthy"),("restart","healthy"),("remove","removed")]:
                    view = api(target)
                    api(target + "/actions/" + action, {"generation":view["generation"]})
                    def completed():
                        status = api(target)
                        return status if status["phase"] != "changing" else None
                    done = until(completed, 100)
                    self.assertEqual(done["phase"],phase,done["events"])
                    if phase=="healthy":
                        self.assertEqual(proxy(), "revision-two")
                    else:
                        self.assertEqual(proxy(), "")
                self.assertTrue(api(target)["canArchive"])
                worker = app + "-worker"
                worker_path = "deployments/" + worker
                api("deployments", {"name":worker, "start":True, "spec":{
                    "recipe":"worker", "version":"image","engine":"docker", "image":images[0],
                    "command":["node","-e","if(process.env.MODE!=='queue'||!process.env.API_KEY?.endsWith('-only'))process.exit(1);setInterval(()=>{},1000)"],
                    "environment":{"MODE":"queue"}, "secretRefs":["API_KEY"],
                }})
                def worker_done():
                    result = api(worker_path)
                    return result if result["phase"] in {"healthy","failed","removed","recoveryRequired"} else None
                ready = until(worker_done, 120)
                self.assertEqual(ready["phase"],"healthy",ready["events"])
                self.assertNotIn("worker-fixture-only", json.dumps(ready))
                self.assertIn("PH_SECRET_API_KEY",ready["compose"])
                self.assertEqual(api(worker_path+"/check",{})["status"],"Running · no health check")
                api(worker_path+"/actions/remove",{"generation":ready["generation"]})
                self.assertEqual(until(worker_done,120)["phase"],"removed")
                # Generated stacks use their own persistent Compose project name.
                stack = "stacks/" + app
                workloads = [{"name": "svc" + str(i), "image": image, "port": number,
                              "host": f"svc{i}.fixture", "env": {"PORT": str(number)}}
                             for i, (number, image) in enumerate(zip((port(), port()), images))]
                api(stack, {"runtime":"docker", "workloads": workloads}, "PUT")
                try:
                    api(stack + "/apply", {})
                    self.assertEqual(proxy("svc0.fixture"), "revision-one")
                    self.assertEqual(proxy("svc1.fixture"), "revision-two")
                    workloads[0]["image"] = images[1]
                    api(stack, {"runtime":"docker", "workloads": workloads}, "PUT")
                    api(stack + "/apply", {})
                    self.assertEqual(proxy("svc0.fixture"), "revision-two")
                    api(stack + "/rollback", {})
                    self.assertEqual(proxy("svc0.fixture"), "revision-one")
                finally:
                    api(stack, method="DELETE")
                self.assertEqual(proxy("svc0.fixture"), "")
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
                'export MYSQL_PWD="$MYSQL_PASSWORD"; exec mysql --protocol=TCP -h127.0.0.1 -u pinghub -NB app -e "$1"', "mysql",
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
                if ENGINE == "podman":
                    # A rootless network has no host-routable bridge. Probe
                    # from inside the private service without publishing a port.
                    script = r"""exec 3<>/dev/tcp/127.0.0.1/6333 || exit 1
printf '%s %s HTTP/1.1\r\nHost: localhost\r\napi-key: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' "$1" "$2" "$QDRANT__SERVICE__API_KEY" "${#3}" "$3" >&3
cat <&3"""
                    raw = subprocess.check_output([ENGINE, "exec", cid, "bash", "-c", script, "probe",
                                                   method, suffix, json.dumps(payload)], timeout=12)
                    class Reply:
                        def makefile(self, _mode):
                            return io.BytesIO(raw)
                    with http.client.HTTPResponse(Reply()) as response:
                        response.begin()
                        self.assertEqual(response.status, 200)
                        return json.load(response)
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
