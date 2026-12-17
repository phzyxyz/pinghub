"""Sequential Docker comparison with a shared origin and a mixed Pinghub soak."""

import argparse
import hashlib
import re
import contextlib
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
IMAGES = {
    "origin": "node:24-bookworm-slim",
    "nginx": "nginx:stable-alpine",
    "caddy": "caddy:2-alpine",
    "traefik": "traefik:v3.6",
    "tomcat": "tomcat:11-jdk21-temurin",
    "base": "ubuntu:26.04",
}
PORTS = {"origin": 18081, "tomcat": 8080}
HTTP_PORT = 18080
PROXIES = ["pinghub", "nginx", "caddy", "traefik", "tomcat"]

ORIGIN = r"""
import http from "node:http";
const small = Buffer.alloc(256, 120);
const large = Buffer.alloc(32768, 120);
const server = http.createServer((req, res) => {
  if (req.url === "/stream") {
    res.writeHead(200, {"content-type":"text/event-stream", "cache-control":"no-cache"});
    res.write("data: x\n\n");
    setTimeout(() => res.end("data: y\n\n"), 1000);
  } else {
    const body = req.url === "/large" ? large : small;
    res.writeHead(200, {"content-type":"application/octet-stream", "content-length":body.length});
    res.end(body);
  }
});
server.keepAliveTimeout = 75000;
server.listen(18081, "0.0.0.0");
"""

NGINX = """
worker_processes 2;
events { worker_connections 1024; }
http {
    access_log off;
    upstream bench_origin { server origin:18081; keepalive 64; }
    server {
        listen 18080;
        location / {
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $http_host;
            proxy_pass http://bench_origin;
        }
    }
}
"""

CADDY = """
{
    admin off
    auto_https off
}
:18080 {
    reverse_proxy origin:18081
}
"""

TRAEFIK = {
    "http": {
        "routers": {"bench": {"rule": "PathPrefix(\x60/\x60)", "service": "bench"}},
        "services": {"bench": {"loadBalancer": {"servers": [{"url": "http://origin:18081"}]}}},
    }
}

PINGHUB = """
admin:
  address: "0.0.0.0:19080"
entryPoints:
  web:
    address: "0.0.0.0:18080"
http:
  routers:
    bench:
      rule: PathPrefix(\x60/\x60)
      service: bench
      entryPoints: [web]
  services:
    bench:
      loadBalancer:
        retries: 0
        servers:
          - url: http://origin:18081
"""

JAVA = r"""
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public final class BenchmarkForwarder extends HttpServlet {
    private final HttpClient client = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(3)).version(HttpClient.Version.HTTP_1_1).build();

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            var uri = URI.create("http://origin:18081" + request.getRequestURI());
            var upstream = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(6)).GET().build();
            var result = client.send(upstream, HttpResponse.BodyHandlers.ofByteArray());
            response.setStatus(result.statusCode());
            String contentType = result.headers().firstValue("content-type").orElse("application/octet-stream");
            response.setContentType(contentType);
            response.setContentLength(result.body().length);
            response.getOutputStream().write(result.body());
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            response.sendError(502);
        }
    }
}
"""

WEB_XML = """<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.1">
  <servlet><servlet-name>benchmark</servlet-name><servlet-class>BenchmarkForwarder</servlet-class></servlet>
  <servlet-mapping><servlet-name>benchmark</servlet-name><url-pattern>/*</url-pattern></servlet-mapping>
</web-app>
"""


def command(*args, timeout=60, **kwargs):
    return subprocess.run(args, timeout=timeout, check=True, text=True, **kwargs)


def output(*args, timeout=60):
    return command(*args, timeout=timeout, stdout=subprocess.PIPE).stdout.strip()


def inspect(ref, format_spec):
    return output("docker", "image", "inspect", "--format", format_spec, ref)


def port_for(name, internal):
    published = output("docker", "port", name, str(internal) + "/tcp")
    return int(published.splitlines()[0].rsplit(":", 1)[-1])


def probe(port):
    until = time.monotonic() + 60
    while time.monotonic() < until:
        try:
            request = urllib.request.Request(f"http://127.0.0.1:{port}/small", headers={"Host": "pinghub-bench.test"})
            with urllib.request.urlopen(request, timeout=2) as response:
                if response.read() == b"x" * 256:
                    return
        except OSError:
            pass
        time.sleep(0.3)
    raise TimeoutError(f"Never received the expected backend response on port {port}")


def pull_images():
    pins = {}
    for name, ref in IMAGES.items():
        command("docker", "pull", ref, timeout=450)
        digest = json.loads(inspect(ref, "{{json .RepoDigests}}"))
        if not digest:
            raise RuntimeError(f"Could not resolve image digest for {ref}")
        pins[name] = digest[0]
    return pins


def replay_pins(path):
    pins = json.loads(path.read_text())
    if set(pins) != set(IMAGES):
        raise ValueError("Specify every comparison image")
    for name, digest in pins.items():
        repository = IMAGES[name].split(":")[0]
        if not re.fullmatch(re.escape(repository) + r"@sha256:[0-9a-f]{64}", digest):
            raise ValueError("Unexpected digest for " + name)
        if subprocess.run(["docker", "image", "inspect", digest], capture_output=True).returncode:
            command("docker", "pull", digest, timeout=450)
    return pins


def build_images(path, pins, binary, label):
    root = path / "images"
    root.mkdir()
    tomcat = root / "tomcat"
    tomcat.mkdir()
    (tomcat / "BenchmarkForwarder.java").write_text(JAVA)
    (tomcat / "web.xml").write_text(WEB_XML)
    (tomcat / "Dockerfile").write_text(f"""FROM {pins["tomcat"]}
COPY BenchmarkForwarder.java /tmp/BenchmarkForwarder.java
COPY web.xml /usr/local/tomcat/webapps/ROOT/WEB-INF/web.xml
RUN mkdir -p /usr/local/tomcat/webapps/ROOT/WEB-INF/classes && \\
    javac -cp /usr/local/tomcat/lib/servlet-api.jar -d /usr/local/tomcat/webapps/ROOT/WEB-INF/classes /tmp/BenchmarkForwarder.java
""")
    pinghub = root / "pinghub"
    pinghub.mkdir()
    shutil.copy2(binary, pinghub / "pinghubd")
    (pinghub / "Dockerfile").write_text(f"""FROM {pins["base"]}
COPY pinghubd /usr/local/bin/pinghubd
ENTRYPOINT ["/usr/local/bin/pinghubd"]
""")
    for fixture, name in [(pinghub, "pinghub"), (tomcat, "tomcat")]:
        command("docker", "buildx", "build", "--load", "--label", f"com.pinghub.lab={label}", "-t", f"{label}-{name}:local", str(fixture), timeout=450)


@contextlib.contextmanager
def container(path, label, network, kind, image):
    name = f"{label}-{kind}"
    internal = PORTS.get(kind, HTTP_PORT)
    params = ["docker", "run", "-d", "--name", name, "--label", f"com.pinghub.lab={label}",
              "--network", network, "--network-alias", kind, "--cpus", "2", "--memory", "768m",
              "--pids-limit", "384", "--log-driver", "none", "-p", f"127.0.0.1::{internal}"]
    command_args = []
    if kind == "nginx":
        params += ["-v", f"{path / 'nginx.conf'}:/etc/nginx/nginx.conf:ro"]
    if kind == "caddy":
        params += ["-v", f"{path / 'Caddyfile'}:/etc/caddy/Caddyfile:ro"]
    if kind == "traefik":
        params += ["-v", f"{path / 'traefik.yml'}:/edge.yml:ro"]
        command_args = ["--entrypoints.web.address=:18080", "--providers.file.filename=/edge.yml"]
    if kind == "origin":
        params += ["-v", f"{path / 'origin.mjs'}:/fixture/origin.mjs:ro"]
        command_args = ["node", "/fixture/origin.mjs"]
    if kind == "tomcat":
        params += ["-e", "JAVA_OPTS=-Xms128m -Xmx384m -XX:ActiveProcessorCount=2"]
    if kind == "pinghub":
        params += ["-v", f"{path / 'pinghub.yaml'}:/fixture/config.yaml:ro", "-p", "127.0.0.1::19080",
                   "-e", "RUST_LOG=off", "-e", "PINGHUB_CICD_ENABLED=false",
                   "-e", "PINGHUB_ADMIN_PASSWORD=pinghub-lab-bench",
                   "-e", "PINGHUB_HOST_ADDRESS=127.0.0.1:19081", "-v", f"{path / 'pinghub.yaml'}:/fixture-source.yaml:ro"]
        command_args = ["--config", "/fixture/config.yaml"]
    output(*(params + [image] + command_args), timeout=60)
    try:
        port = port_for(name, internal)
        probe(port)
        yield name, port
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=25)


def stats(container_name, origin_name, rows, stop):
    while not stop.wait(4):
        try:
            lines = output("docker", "stats", "--no-stream", "--format", "{{json .}}",
                           container_name, origin_name, timeout=12)
            rows.append({"at": time.time(), "stats": [json.loads(line) for line in lines.splitlines()]})
        except (OSError, ValueError, subprocess.SubprocessError):
            pass


def load(name, origin_name, port, seconds, rate, mix="http"):
    samples = []
    stop = threading.Event()
    watcher = threading.Thread(target=stats, args=(name, origin_name, samples, stop), daemon=True)
    watcher.start()
    try:
        raw = output("node", str(ROOT / "lab-request-load.mjs"), str(port), str(seconds), str(rate), mix,
                     timeout=seconds + 25)
        result = json.loads(raw)
    finally:
        stop.set()
        watcher.join(timeout=15)
    result["dockerStats"] = samples
    if samples:
        primary = [sample for entry in samples for sample in entry["stats"] if sample.get("Name") == name]
        if primary:
            result["medianCPUPercent"] = statistics.median(float(row["CPUPerc"].rstrip("%")) for row in primary)
            result["maxMemoryUsage"] = max((row["MemUsage"].split(" / ")[0] for row in primary), key=parse_memory)
    return result


def parse_memory(display):
    for suffix, multiplier in [("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024), ("B", 1)]:
        if display.endswith(suffix):
            return float(display[:-len(suffix)]) * multiplier
    return 0


class Console:
    def __init__(self, base):
        self.proc = subprocess.Popen(["node", str(ROOT / "lab-benchmark-browser.mjs"), base],
                                     text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.read()

    def read(self):
        raw = self.proc.stdout.readline()
        if not raw:
            raise RuntimeError("Browser controller stopped.")
        answer = json.loads(raw)
        if "error" in answer:
            raise RuntimeError(answer["error"])
        return answer

    def send(self, **request):
        self.proc.stdin.write(json.dumps(request) + "\n")
        self.proc.stdin.flush()
        return self.read()

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.write('{"exit":true}\n')
            self.proc.stdin.flush()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                self.proc.wait(timeout=5)


def record(path, row):
    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(row) + "\n")
    view = {k: v for k, v in row.items() if k not in {"dockerStats"}}
    print(json.dumps(view), flush=True)


def misses_target(row, count):
    return row["offered"] != count or row["n"] != count or row["shed"] or row["errors"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--duration", type=int, default=75)
    parser.add_argument("--soak", type=int, default=3600)
    parser.add_argument("--rate", type=int, default=1500)
    parser.add_argument("--comparison-only", action="store_true",
                        help="Stop after the direct baseline and fixed-load proxy rounds")
    parser.add_argument("--pins", type=Path, help="Use the exact JSON image map from an earlier run")
    settings = parser.parse_args()
    if min(settings.rounds, settings.rate, settings.duration) < 1:
        parser.error("Rounds, rate and duration must be positive")
    if settings.comparison_only:
        settings.soak = 0
    settings.results = settings.results.resolve()
    if settings.results.exists():
        raise RuntimeError("Use a fresh results path.")
    label = f"pinghub-bench-{os.getpid()}"
    network = label + "-net"
    pins = replay_pins(settings.pins) if settings.pins else pull_images()
    record(settings.results, {"area": "environment", "label": label, "digests": pins,
                              "binarySha256": hashlib.sha256(settings.binary.read_bytes()).hexdigest(),
                              "rate": settings.rate, "rounds": settings.rounds, "duration": settings.duration,
                              "soak": settings.soak, "resourceLimits": {"cpus": 2, "memory": "768m"}})
    with tempfile.TemporaryDirectory(prefix=label + "-") as work, contextlib.ExitStack() as cleanup:
        path = Path(work)
        configs = {"origin.mjs": ORIGIN, "nginx.conf": NGINX, "Caddyfile": CADDY,
                   "traefik.yml": json.dumps(TRAEFIK), "pinghub.yaml": PINGHUB}
        for name, value in configs.items():
            (path / name).write_text(value, encoding="utf-8")
        build_images(path, pins, settings.binary.resolve(), label)
        for kind in ("pinghub", "tomcat"):
            tag = f"{label}-{kind}:local"
            cleanup.callback(subprocess.run, ["docker", "image", "rm", tag], stdout=subprocess.DEVNULL, check=False)
        output("docker", "network", "create", "--label", f"com.pinghub.lab={label}", network)
        cleanup.callback(subprocess.run, ["docker", "network", "rm", network], stdout=subprocess.DEVNULL, check=False)
        origin, origin_port = cleanup.enter_context(container(path, label, network, "origin", pins["origin"]))
        direct = load(origin, origin, origin_port, 10, settings.rate)
        record(settings.results, {"area": "control", "server": "origin-direct", **direct})
        failed = set()
        incomplete = set()
        if misses_target(direct, 10 * settings.rate):
            incomplete.add("origin-direct")
        for attempt in range(1, settings.rounds + 1):
            order = random.Random(5819 + attempt).sample(PROXIES, len(PROXIES))
            for kind in order:
                if settings.comparison_only and kind in failed:
                    continue
                image = f"{label}-{kind}:local" if kind in {"pinghub", "tomcat"} else pins[kind]
                try:
                    with container(path, label, network, kind, image) as (name, port):
                        warm = output("node", str(ROOT / "lab-request-load.mjs"), str(port), "10",
                                      str(settings.rate), "http", timeout=35)
                        if settings.comparison_only:
                            warmup = json.loads(warm)
                            record(settings.results, {"area": "warmup", "round": attempt, "server": kind, **warmup})
                            if misses_target(warmup, 10 * settings.rate):
                                incomplete.add(kind)
                        measured = load(name, origin, port, settings.duration, settings.rate)
                        if misses_target(measured, settings.duration * settings.rate):
                            incomplete.add(kind)
                        record(settings.results, {"area": "comparison", "round": attempt, "server": kind, **measured})
                except Exception as error:
                    failed.add(kind)
                    record(settings.results, {"area": "comparison", "round": attempt, "server": kind, "failure": str(error)})
        if settings.comparison_only:
            record(settings.results, {"area": "complete", "failed": sorted(failed),
                                      "missedTarget": sorted(incomplete)})
            if failed or incomplete:
                raise SystemExit("Incomplete comparison")
            return
        with container(path, label, network, "pinghub", f"{label}-pinghub:local") as (name, port):
            try:
                console = Console(f"http://127.0.0.1:{port_for(name, 19080)}")
                try:
                    for mode in ("closed", "visible", "hidden", "visible", "closed"):
                        before = console.send(mode=mode)
                        measured = load(name, origin, port, settings.duration, settings.rate)
                        after = console.send()
                        record(settings.results, {"area": "console", "mode": mode, "visibility": after["visibility"],
                            "adminRequests": after["requests"] - before["requests"], **measured})
                finally:
                    console.close()
            except Exception as error:
                record(settings.results, {"area": "console", "failure": str(error)})
            if settings.soak:
                # Report increments during the continuous run so monitoring can
                # confirm it is active. The container remains alive between samples.
                for elapsed in range(0, settings.soak, 300):
                    span = min(300, settings.soak - elapsed)
                    measured = load(name, origin, port, span, settings.rate, "mixed")
                    record(settings.results, {"area": "soak", "throughSeconds": elapsed + span, **measured})
    record(settings.results, {"area": "complete"})


if __name__ == "__main__":
    main()
