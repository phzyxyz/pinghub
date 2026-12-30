"""Exercise portable recovery with disposable credentials and an empty destination.

Runs on Linux and macOS. Never pass a real backup or a real identity.
"""
from contextlib import ExitStack
from io import BytesIO
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile


def run(*args, **kwargs):
    return subprocess.check_output(args, timeout=30, **kwargs)


def main():
    if os.name != 'posix':
        raise SystemExit("Use the Unix lab. Native Windows has a separate migration suite.")
    binary = Path(os.environ["PINGHUB_BIN"]).resolve(strict=True)
    tool = binary.with_name("pinghub-plugin")
    os.environ["PINGHUB_BIN"] = str(binary)
    os.umask(0o077)
    console = runpy.run_path(str(Path(__file__).with_name("lab-security.py")))["Console"]
    with ExitStack() as stack:
        trial = console("test_private_setup_and_restart")
        stack.callback(trial.doCleanups)
        trial.setUp()
        trial.owner()
        trial.call("config")
        trial.f.stop()
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="pinghub-restore-")))
        source, destination = trial.dir, work / "empty"
        identity = work / "recipient"
        run("age-keygen", "-pq", "-o", identity, stderr=subprocess.PIPE)
        recipient = run("age-keygen", "-y", identity).decode().strip()
        run(tool, "new", "queue", "--source", "feed", cwd=work)
        run(tool, "keygen", source / "pilot.phkey", cwd=work)
        run(tool, "pack", "queue", source/"pilot.phkey", "before.phplug", cwd=work)
        # Separate inventories in production. No session, log or setup token
        # should be restored, and the signer never enters a server archive.
        grouped = [["config.yaml", ".console/accounts.json"], ["pilot.phkey"]]
        encrypted = []
        for names in grouped:
            data = BytesIO()
            with tarfile.open(fileobj=data, mode="w:gz") as archive:
                for name in names:
                    archive.add(source/name, arcname=name)
            encrypted.append(run("age", "-r", recipient, input=data.getvalue()))
            for name in names:
                (source/name).unlink()
        damaged = encrypted[0][:-1] + bytes([encrypted[0][-1] ^ 1])
        failed = subprocess.run(["age", "-d", "-i", identity], input=damaged,
                                capture_output=True, timeout=30)
        if not failed.returncode:
            raise RuntimeError("Damaged backup accepted")
        # Authenticate the complete stream before using any bytes.
        for names, sealed, folder in zip(grouped, encrypted, [destination, work/"publisher"]):
            data = run("age", "-d", "-i", identity, input=sealed)
            folder.mkdir()
            with tarfile.open(fileobj=BytesIO(data)) as archive:
                if archive.getnames() != names or not all(m.isfile() for m in archive):
                    raise RuntimeError("Unexpected files")
                archive.extractall(folder, filter="data")
        run(tool, "pack", "queue", work/"publisher/pilot.phkey", "after.phplug", cwd=work)
        if (work/"before.phplug").read_bytes() != (work/"after.phplug").read_bytes():
            raise RuntimeError("Recovery changed package identity")
        trial.dir = trial.f.path = destination
        trial.config = destination / "config.yaml"
        trial.f.cookie = ""
        trial.start()
        session = trial.call("session")
        if session["setup"] or session["authenticated"]:
            raise RuntimeError("Restored instance must require login and preserve the owner")
        trial.call("login", dict(user="alice", password=trial.password))
        trial.call("config")
        print("PASS encrypted clean-directory restore, tamper rejection, fresh owner login and identical test package")


if __name__ == "__main__":
    main()
