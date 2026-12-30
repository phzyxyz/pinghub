"""Exercise a disposable daemon inside a network-isolated cgroup v2 container."""
from pathlib import Path
import os
import runpy
import time


def main():
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise SystemExit("The cgroup integration test needs Linux cgroup v2")
    mode = os.environ["PINGHUB_LAB_GROUP"]
    if mode not in ("limited", "shared"):
        raise SystemExit("Set PINGHUB_LAB_GROUP to limited or shared")
    lab = runpy.run_path(str(Path(__file__).with_name("lab-reliability.py")))
    test = lab["ReliabilityTest"]("test_external_route_ownership")
    try:
        test.setUp()
        f = test.fixture

        def resources(endpoint):
            code, response, _ = f.request(endpoint)
            test.assertEqual(code, 200)
            return response["system"]

        early = resources("overview")
        start = time.monotonic()
        while time.monotonic() - start < 0.3:
            test.assertEqual(f.proxied(), (200, b"ok"))
        time.sleep(2.2)
        for endpoint in ("overview", "insights?history=false&connections=false"):
            data = resources(endpoint)
            print(mode, endpoint, data, flush=True)
            test.assertFalse(data.get("cpuWarming", False))
            test.assertTrue(0 < data["cpuPercent"] <= 100)
            test.assertTrue(0 < data["memoryUsed"] <= data["memoryTotal"])
            test.assertEqual(data["cpuCapacity"], early["cpuCapacity"])
            if mode == "limited":
                test.assertEqual(data["memoryTotal"], 128 * 1024 * 1024)
                test.assertEqual(data["cpuCapacity"], 0.5)
                test.assertEqual(data["memoryScope"], "limit")
            else:
                test.assertEqual(data["memoryScope"], "shared")
                test.assertGreater(data["cpuCapacity"], 0)
    finally:
        test.doCleanups()


if __name__ == "__main__":
    main()
