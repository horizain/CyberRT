#!/usr/bin/env python3
"""Smoke-test a staged Linux Edge install with native plugins and Python OFF.

Run in a fresh process with no build or SDK paths in the environment. Accepts
either /usr from an installed DEB or the relocated prefix of an extracted TGZ.
"""

import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def verify(prefix):
    lib, = prefix.glob("lib*/**/libcyber.so")
    core = lib.parent / "libcyber.so.11"
    require(lib.is_symlink() and core.is_symlink() and lib.samefile(core),
            f"Missing core SONAME links in {lib.parent}")
    require(core.resolve().name == "libcyber.so.11.0.0", str(core.resolve()))
    plugins = lib.parent / "cyber" / "plugins"
    # The DSOs must resolve via their installed RUNPATH or the system loader.
    handles = []
    for name in ("iceoryx2", "zenoh"):
        path = plugins / f"libcyber_transport_{name}.so"
        handle = ctypes.CDLL(str(path))
        handles.append(handle)
        require(handle.cyber_transport_plugin_abi_version() == 6, str(path))
        print("Loaded", path)
    mappings = Path("/proc/self/maps").read_text().splitlines()
    loaded = {Path(line.split(maxsplit=5)[-1]) for line in mappings if "/libcyber.so" in line}
    require(loaded == {core.resolve()}, f"Unexpected core mappings: {loaded}")
    # A build machine can otherwise hide a missing runtime dependency.
    for line in mappings:
        if "/libzenohc.so" in line:
            path = Path(line.split(maxsplit=5)[-1])
            require(path.parent == plugins.resolve(), f"External Zenoh runtime: {path}")

    bin_dir = prefix / "bin"
    for cmd in ("cyber_channel", "cyber_node", "cyber_service"):
        require(not (bin_dir / cmd).exists(), f"Python bindings disabled but installed {cmd}")
    with tempfile.TemporaryDirectory() as home:
        env = {"PATH": "/usr/bin:/bin", "HOME": home, "LANG": "C.UTF-8",
               "CYBER_PATH": str(prefix / "share"), "PYTHONDONTWRITEBYTECODE": "1",
               "CYBER_FUTEX_NOTIFIER_SHM": f"/cyber_package_check_{os.getpid()}"}
        for cmd in ("cyber_v11_ctl", "cyber_monitor", "cyber_recorder", "cyber_launch",
                    "cyber_timesync", "cyber_bridge", "mainboard"):
            result = subprocess.run([bin_dir / cmd, "--help"], cwd=home, env=env,
                                    capture_output=True, text=True, timeout=10)
            require(result.returncode == 0 and result.stdout + result.stderr,
                    f"{cmd} --help failed: {result}")
            print("OK", cmd, "--help")
        raw = subprocess.check_output([bin_dir / "cyber_v11_ctl", "--json", "shm", "check"],
                                      env=env, cwd=home, timeout=5)
        report = json.loads(raw)
        require(report["ok"] and report["version"] == 4, str(report))


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve())
