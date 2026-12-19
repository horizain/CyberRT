#!/usr/bin/env python3
"""Exercise the offline check on private fixtures, without touching live rings."""

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def check(name, version, expected, status=None):
    env = dict(os.environ, CYBER_FUTEX_NOTIFIER_SHM=name,
               CYBER_FUTEX_NOTIFIER_VERSION=str(version))
    result = subprocess.run([sys.argv[1], "shm", "check", "--json"],
                            capture_output=True, text=True, timeout=5, env=env)
    if result.returncode != expected:
        raise RuntimeError(f"{name} v{version}: {result}")
    if status:
        report = json.loads(result.stdout)
        if (report["status"], report["version"], report["ok"]) != (
                status, version, expected == 0):
            raise RuntimeError(report)


def main():
    # tempfile reserves a unique slot. The check must not create a missing one.
    with tempfile.NamedTemporaryFile(dir="/dev/shm", prefix="cyber_check_") as f:
        path = Path(f.name)
        name = "/" + path.name
        for version, size in [(3, 196632), (4, 266304)]:
            check(name, version, 1, "incompatible")
            f.seek(0)
            f.write(struct.pack("=II", 0x43594654, version))
            f.truncate(size)
            f.flush()
            before = path.read_bytes()
            check(name, version, 0, "compatible")
            check(name, 7 - version, 1, "incompatible")
            if path.read_bytes() != before:
                raise RuntimeError("SHM check modified its input")
            f.seek(0)
            f.write(struct.pack("=I", 0))
            f.flush()
            check(name, version, 1, "incompatible")
    check(name, 4, 0, "absent")
    if path.exists():
        raise RuntimeError("SHM check created a notifier")
    check(name, 5, 2)
    check("/cyber_futex_notifier_v11_v3", 4, 2)
    check("/cyber_futex_notifier_v11_v4", 3, 2)


if __name__ == "__main__":
    main()
