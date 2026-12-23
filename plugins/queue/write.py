"""Run once per minute from the application's metrics job."""
import json
import os
from pathlib import Path
import tempfile


def write(queued, oldest, failed, ready):
    data = dict(queued=queued, oldestWaitSeconds=oldest,
                failedLastFiveMinutes=failed, workersReady=ready)
    if any(type(v) is not int or v < 0 for v in data.values()):
        raise ValueError("Expected non-negative integer counts and seconds")
    root = Path(os.environ["PINGHUB_PLUGIN_FEEDS"])
    with tempfile.NamedTemporaryFile(dir=root, mode='w', delete=False) as tmp:
        json.dump(data, tmp, allow_nan=False)
    try:
        os.replace(tmp.name, root / 'example.queue.json')
    finally:
        Path(tmp.name).unlink(missing_ok=True)


if __name__ == '__main__':
    write(128, 84, 3, 4)
