"""Test local TLS and the CLI without changing trust on the host.

The opt-in system test requires a disposable Ubuntu container. Never run it
on the user's normal machine or a production server.
"""
from contextlib import ExitStack
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ["PINGHUB_BIN"]).resolve()
CTL = BIN.with_name("pinghubctl" + BIN.suffix)
MUTATE = sys.argv[1:] == ["--disposable-ubuntu"]
if MUTATE and not (sys.platform == "linux" and Path("/.dockerenv").exists()
                   and "ID=ubuntu" in Path("/etc/os-release").read_text()):
    sys.exit("The system trust test requires a disposable Ubuntu Docker container.")


def exercise(base):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PINGHUB_")}
    with ExitStack() as stack:
        ports = []
        for _ in range(4):
            listener = stack.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            ports.append(listener.getsockname()[1])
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
    env.update(PINGHUB_ADMIN_PASSWORD=secrets.token_hex(20), PINGHUB_HOST_ADDRESS=f"127.0.0.1:{host}")
    if MUTATE:
        env["HOME"] = str(base)
    ca = data / "certs" / "ca.pem"

    def cli(*args, ok=True):
        p = subprocess.run([CTL, *args], cwd=base, env=env, timeout=25, text=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if (p.returncode == 0) != ok:
            raise AssertionError(f"{args[0]} exit {p.returncode}: {p.stdout}")
        assert "PRIVATE KEY" not in p.stdout
        return p.stdout

    def https(context):
        client = http.client.HTTPSConnection("localhost", tls, context=context, timeout=4)
        try:
            client.request("GET", "/")
            r = client.getresponse()
            assert r.status == 200, r.status
            r.read()
        finally:
            client.close()

    def untrusted():
        try:
            https(ssl.create_default_context())
        except ssl.SSLCertVerificationError:
            return
        raise AssertionError("Unexpected trust for a fresh private root")

    def api(method, route, body=None, cookie=None):
        client = http.client.HTTPConnection("127.0.0.1", admin, timeout=5)
        try:
            headers = {"Content-Type": "application/json"}
            if cookie:
                headers["Cookie"] = cookie
            client.request(method, "/api/" + route, json.dumps(body) if body else None, headers)
            r = client.getresponse()
            return r.status, r.headers, r.read()
        finally:
            client.close()

    with (base / "server.log").open("wb") as log:
        server = subprocess.Popen([BIN, "--demo", "--config", path], cwd=base, env=env,
                                  stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            for _ in range(200):
                if server.poll() is not None:
                    raise RuntimeError("Daemon exited during startup")
                if ca.is_file():
                    try:
                        https(ssl.create_default_context(cafile=str(ca)))
                        break
                    except ssl.SSLCertVerificationError:
                        raise
                    except (OSError, http.client.HTTPException):
                        pass
                time.sleep(.1)
            else:
                raise TimeoutError("Could not verify demo HTTPS")
            untrusted()
            pem = ca.read_bytes()
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode())).hexdigest()
            assert api("GET", "ca")[0] in (401, 403)
            status, headers, _ = api("POST", "login", {"user": "admin", "password": env["PINGHUB_ADMIN_PASSWORD"]})
            assert status == 200, status
            status, headers, downloaded = api("GET", "ca", cookie=headers["Set-Cookie"].split(";")[0])
            assert status == 200 and downloaded == pem and headers["X-Pinghub-CA-SHA256"] == pin
            assert headers["Cache-Control"] == "no-store" and b"PRIVATE KEY" not in downloaded
            assert "Absent" in cli("trust", "--status")
            assert pin in cli("trust", "--status")
            assert "interactive" in cli("trust", ok=False)
            assert "mismatch" in cli("trust", "--yes", "--fingerprint", "0" * 64, ok=False)
            assert "requires" in cli("trust", "--yes", ok=False)
            assert "Already absent" in cli("untrust")
            print("PASS verified HTTPS, private download, SHA-256, default refusal and wrong pin")
            if MUTATE:
                original = Path("/etc/ssl/certs/ca-certificates.crt").read_bytes()
                flags = ["--yes", "--fingerprint", pin]
                try:
                    print(cli("trust", *flags))
                    https(ssl.create_default_context())
                    assert "Already present" in cli("trust", *flags)
                    assert pin in cli("trust", "--list")
                    ca.unlink()
                    assert "Present" in cli("trust", "--status", "--fingerprint", pin)
                finally:
                    if pin in cli("trust", "--list"):
                        print(cli("untrust", *flags))
                untrusted()
                assert pin not in cli("trust", "--list")
                assert Path("/etc/ssl/certs/ca-certificates.crt").read_bytes() == original
                print("PASS system bundle, verified connection, idempotence, offline removal, original bundle restored")
        finally:
            server.terminate()
            try:
                server.wait(timeout=8)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="pinghub-trust-") as directory:
        exercise(Path(directory))
