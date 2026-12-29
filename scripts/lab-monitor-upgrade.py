"""Exercise a verified release -> candidate -> rollback -> candidate with live monitoring.

Supply PINGHUB_BIN and PINGHUB_PREVIOUS_BIN as absolute paths to pinghubd.
Uses the packaged monitor and a private loopback origin. No provider credentials.
"""
import concurrent.futures
import http.client
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time
from unittest.mock import patch

fixture = runpy.run_path(str(Path(__file__).with_name("lab-plugins.py")))
PluginTest, lab = fixture["PluginTest"], fixture["lab"]


def stop_gracefully(process):
    if sys.platform == "win32":
        # The child owns a private console. Never send a console event to
        # the runner's console or to any process outside the fixture.
        subprocess.run([sys.executable, "-c", """
import ctypes, os, sys, time
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.FreeConsole()
if not k.AttachConsole(int(sys.argv[1])): raise ctypes.WinError(ctypes.get_last_error())
members = (ctypes.c_uint32 * 3)()
count = k.GetConsoleProcessList(members, len(members))
if count != 2 or set(members[:count]) != {os.getpid(), int(sys.argv[1])}:
    raise RuntimeError("Refusing to signal a shared or missing test console")
if not k.SetConsoleCtrlHandler(None, True): raise ctypes.WinError(ctypes.get_last_error())
if not k.GenerateConsoleCtrlEvent(0, 0): raise ctypes.WinError(ctypes.get_last_error())
time.sleep(0.1)
""", str(process.pid)], check=True, timeout=5)
    else:
        process.terminate()


def slow(port):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=12)
    try:
        c.request("GET", "/drain", headers={"Host": "fixture.test", "Connection": "close"})
        response = c.getresponse()
        return response.status, response.read()
    finally:
        c.close()


def main():
    candidate = str(Path(os.environ["PINGHUB_BIN"]).resolve(strict=True))
    previous = str(Path(os.environ["PINGHUB_PREVIOUS_BIN"]).resolve(strict=True))
    test = PluginTest("test_operations_packages")
    if os.name == "nt":
        # OpenSSH can pass down the inheritable ignore-Ctrl+C flag even
        # with CREATE_NEW_CONSOLE. Reset it in this fixture before launch.
        import ctypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        if not kernel.SetConsoleCtrlHandler(None, False):
            raise ctypes.WinError(ctypes.get_last_error())
    initial = subprocess.Popen

    def launch(args, **kwargs):
        if os.name == "nt" and str(args[0]) in (previous, candidate):
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = 0
            kwargs.update(creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup)
        return initial(args, **kwargs)

    with patch.object(subprocess, "Popen", launch):
        lab.BIN = previous
        try:
            test.setUp()
            f = test.f
            item = next(p for p in test.ctl("browse") if p["manifest"]["id"] == "org.pinghub.system")
            identity = item["manifest"]["id"]
            approval = dict(id=identity, generation=0, digest=item["digest"],
                            grants=item["manifest"]["permissions"])
            trial = test.call(dict(approval, action="try", builtin=identity))
            test.call(dict(approval, action="activate", ticket=trial["ticket"]))

            def detail():
                return test.call(None, path="plugins/" + identity)

            saved = detail()
            for step, binary in [("upgrade", candidate), ("rollback", previous), ("re-upgrade", candidate)]:
                start = time.monotonic()
                stop_gracefully(f.daemon)
                test.assertEqual(f.daemon.wait(55), 0)
                stopped = time.monotonic()
                f.cookie = ""
                lab.BIN = binary
                f.start(test.test.log)
                lab.wait_until(lambda: f.proxied() == (200, b"ok"))
                print(step, "stop %.3fs, through login and first good proxy response %.3fs" %
                      (stopped - start, time.monotonic() - start), flush=True)
                if step == "rollback":
                    test.assertLess(stopped - start, 10)
                current = detail()
                test.assertTrue(current["enabled"])
                test.assertEqual(current["generation"], saved["generation"])
                test.assertEqual(current["history"][:len(saved["history"])], saved["history"])
                test.assertIsNone(current["error"])
                test.call({}, 409, "upgrade")
                test.assertEqual(f.proxied(), (200, b"ok"))
            lab.wait_until(lambda: len(detail()["history"]) > len(saved["history"]),
                           seconds=current["interval"] + 15)
            test.assertIsNone(detail()["error"])
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                origin = test.test.origin
                future = pool.submit(slow, f.listener)
                try:
                    test.assertTrue(origin.arrived.wait(4))
                    start = time.monotonic()
                    stop_gracefully(f.daemon)
                    time.sleep(0.5)
                    test.assertIsNone(f.daemon.poll())
                finally:
                    origin.release.set()
                test.assertEqual(future.result(8), (200, b"ok"))
                test.assertEqual(f.daemon.wait(10), 0)
                print("PASS active request drained in %.3fs, monitor history and sampling preserved" %
                      (time.monotonic() - start))
        finally:
            test.doCleanups()
            lab.BIN = candidate


if __name__ == "__main__":
    main()
