#!/usr/bin/env python3
"""Exercise the benchmark gate CLI with controlled reports and a real SHM run."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


GATE = Path(__file__).resolve().parents[1] / "cyber/benchmark/ci_gate.py"
GOOD = dict(mode="shm", ready=True, warmup_received=20, prepare_us=5000,
            expected=200, sent=200, received=200, missing=0, payload_bytes=65536,
            acquire_failed=0, notify_failed=0, duplicates=0, out_of_order=0, invalid=0,
            elapsed_ms=120, rss_mb=64,
            latency_us=dict(min=10, avg=35, p50=25, p99=500, p999=750, max=750))


def run(binary, *options, status=0, **env):
    cmd = [sys.executable, "-B", str(GATE), "--bin", str(binary), *options]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15,
                          env={**os.environ, **env})
    if (proc.returncode != status or "Traceback" in proc.stderr
            or ("[CI-GATE PASS]" in proc.stdout) != (status == 0)
            or (status == 1 and "[CI-GATE FAIL]" not in proc.stderr)):
        raise AssertionError(f"{cmd} {env}: expected {status}, got {proc.returncode}"
                             f"\n{proc.stdout}\n{proc.stderr}")
    return proc


def synthetic(fake):
    fake.write_text(f"""#!{sys.executable}
import os, sys
args = ["--count", "200", "--bytes", "65536"]
if os.environ["PARTIAL"] == "1":
    args.append("--allow-partial")
if sys.argv[1:] != args:
    sys.exit(99)
print(os.environ["REPORT"])
sys.exit(int(os.environ["EXIT_CODE"]))
""")
    fake.chmod(0o700)

    def check(report, ratio=None, status=1, child=0):
        options = [] if ratio is None else ["--min-delivery-ratio", str(ratio)]
        proc = run(fake, *options, status=status, EXIT_CODE=str(child),
                   PARTIAL="1" if ratio is not None and ratio < 1 else "0",
                   REPORT=report if isinstance(report, str) else json.dumps(report))
        if child and f"benchmark exited with {child}" not in proc.stderr:
            raise AssertionError(proc.stderr)

    check(GOOD, status=0)  # Both performance limits are inclusive.
    check(GOOD, 1, status=0)
    check(GOOD, child=7)
    partial = dict(GOOD, received=190, missing=10)
    check(partial)
    check(partial, 0.95, status=0)
    check(partial, 0.951)
    check(dict(partial, sent=190), 0.95)
    check(dict(partial, write_failed=1), 0.95)
    check(dict(GOOD, received=0, missing=200), 0)
    for key in ("acquire_failed", "notify_failed", "duplicates", "out_of_order", "invalid"):
        check(dict(partial, **{key: 1}), 0.95)
    for change in (
        dict(mode="intra"), dict(ready=False), dict(ready=1), dict(warmup_received=19),
        dict(expected=199), dict(payload_bytes=1024), dict(received=201), dict(missing=1),
        dict(sent=200.0), dict(invalid=False), dict(elapsed_ms=float("inf")),
        dict(prepare_us=-1), dict(rss_mb=0), dict(rss_mb=64.01), dict(latency_us=None),
    ):
        check(dict(GOOD, **change))
    for change in (dict(p99=500.01), dict(p99=None), dict(p99=float("nan")),
                   dict(p50="25"), dict(p999=499), dict(avg=-1)):
        check(dict(GOOD, latency_us=dict(GOOD["latency_us"], **change)))
    check({k: v for k, v in GOOD.items() if k != "notify_failed"})
    for malformed in ("", "{", "[]", '{"invalid":1,' + json.dumps(GOOD)[1:]):
        check(malformed)
    for option in ("--min-delivery-ratio=nan", "--min-delivery-ratio=1.1",
                   "--min-delivery-ratio=-0.1", "--max-p99-us=inf", "--max-rss-mb=nan",
                   "--count=0", "--bytes=15"):
        run(fake, option, status=2)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        synthetic(Path(tmp) / "bench")
    invalid = subprocess.run([sys.argv[1], "--count", "0"], capture_output=True, timeout=5)
    if invalid.returncode != 2:
        raise AssertionError(f"invalid count: expected 2, got {invalid.returncode}")
    # Shared runners have variable scheduling latency. Still require full delivery.
    run(sys.argv[1], "--count", "8", "--bytes", "1024",
        "--max-p99-us", "1000000", "--max-rss-mb", "512")
