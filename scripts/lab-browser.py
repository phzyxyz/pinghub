"""Run the dashboard and end-to-end suites against disposable native instances."""
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

from lab_ports import reserve_tls_port

ROOT = Path(__file__).resolve().parent.parent


def exercise(suite):
    with tempfile.TemporaryDirectory(prefix="pinghub-console-") as directory:
        base = Path(directory)
        with ExitStack() as stack:
            ports = []
            for _ in range(3):
                listener = stack.enter_context(socket.socket())
                listener.bind(("127.0.0.1", 0))
                ports.append(listener.getsockname()[1])
            ports.insert(1, reserve_tls_port(stack))
            # --demo serves its own whoami. Never rely on someone else's service.
            probe = stack.enter_context(socket.socket())
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", 3000))
            probe.listen()
        edge, tls, admin, host = ports
        config = (ROOT / "config.example.yaml").read_text()
        for old, new in zip((8080, 8443, 9080), ports):
            config = config.replace(f":{old}", f":{new}")
        data = base / "data"
        data.mkdir()
        path = data / "config.yaml"
        path.write_text(config)
        env = {k: v for k, v in os.environ.items() if not k.startswith("PINGHUB_")}
        env.update(PINGHUB_ADMIN_PASSWORD=secrets.token_hex(16), PINGHUB_CICD_ENABLED="true",
                   PINGHUB_URL=f"http://127.0.0.1:{admin}", PINGHUB_PROXY_URL=f"http://127.0.0.1:{edge}",
                   PINGHUB_TLS_URL=f"https://localhost:{tls}", PINGHUB_HOST_ADDRESS=f"127.0.0.1:{host}",
                   PINGHUB_HOST_URL=f"http://127.0.0.1:{host}",
                   PINGHUB_BROWSER_ARTIFACTS=os.environ.get("PINGHUB_BROWSER_ARTIFACTS", directory),
                   PINGHUB_TEST_BROWSER=suite.removesuffix("-smoke"),
                   PINGHUB_BROWSER_SMOKE="1" if suite.endswith("-smoke") else "0")
        binary = Path(os.environ["PINGHUB_BIN"]).resolve()
        with (base / "server.log").open("wb") as log:
            process = subprocess.Popen([str(binary), "--demo", "--config", str(path)], cwd=directory,
                                       env=env, stdout=log, stderr=log)
            try:
                client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                for _ in range(150):
                    if process.poll() is not None:
                        raise RuntimeError("The console exited during startup.")
                    try:
                        with client.open(env["PINGHUB_URL"] + "/api/session", timeout=1):
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    raise TimeoutError("Management listener did not start.")
                file = "playwright-e2e.mjs" if suite == "e2e" else "playwright-ui.mjs"
                result = subprocess.run(["node", str(ROOT / "scripts" / file)], cwd=base, env=env, timeout=480)
                return result.returncode == 0
            finally:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    failures = []
    for suite in sys.argv[1:] or ["chromium", "e2e"]:
        print("Running", suite, flush=True)
        if not exercise(suite):
            failures.append(suite)
    if failures:
        sys.exit("Failed suites " + ", ".join(failures))
