#!/usr/bin/env python3
"""Exercise the actual native Reader, trace and audit together on a CI host."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import reader_timing


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def exercise(args, directory, dedicated, image=False):
    name = "dedicated" if dedicated else "default"
    prefix = directory / ("image" if image else name)
    # The integration test checks completeness and trace accounting on shared
    # runners. The normal benchmark still defaults to skip and zero tolerance.
    cmd = [sys.executable, "-B", str(Path(__file__).with_name("mixed_benchmark.py")),
           "--exe", args.exe, "--iox", args.iox, "--zenoh", args.zenoh,
           "--mode", "mixed", "--sub-mode", "reader", "--seconds", "1",
           "--overrun", "catch-up", "--max-ctrl-late", "1000",
           "--trace-prefix", str(prefix), "--ctrl-delivery", name]
    cpus = sorted(os.sched_getaffinity(0))
    if dedicated:
        for i, role in enumerate(("pub", "rx", "worker")):
            cmd.extend([f"--ctrl-{role}-cpu", str(cpus[i % len(cpus)])])
        cmd.extend(["--ctrl-spin-us", "25", "--timer-cpu", str(cpus[-1])])
    if image:
        cmd.extend(["--perc-bytes", "4096", "--perc-phase-us", "7000",
                    "--perc-workload", "image"])
    run = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, timeout=40)
    print(run.stdout, flush=True)
    run.check_returncode()
    log = prefix.with_suffix(".jsonl")
    log.write_text(run.stdout, encoding="utf-8")
    report = reader_timing.audit(log, prefix, max_windows=2)
    require(report["ok"], report["errors"])
    require(report["ctrl_rx"] == 1000, report)
    tx, rx = reader_timing.reports(log)
    require(rx["ctrl_delivery"] == name, rx)
    require(tx["ctrl_spin_us"] == (25 if dedicated else 0), tx)
    for i, role in enumerate(("pub", "rx", "worker")):
        side = tx if role == "pub" else rx
        expected = cpus[i % len(cpus)] if dedicated else -1
        require(side[f"ctrl_{role}_cpu"] == expected, side)
    require(tx["trace_version"] == rx["trace_version"] == 2, tx)
    if dedicated:
        require(tx["timer_ok"] and tx["timer_rows"] == 1000, tx)
        require(report["timer_reference"] is not None, report)
    if image:
        require(tx["perc_fill_samples"] == rx["perc_processing_samples"] == 30, rx)
        require(rx["perc_result"] > 0 and rx["perc_payload_invalid"] == 0, rx)
    for stream, size in (("ctrl", 1024), ("perc", 4096 if image else 4 * 1024 * 1024)):
        # Each path must also have received at least one full-size ACK probe.
        n = rx[f"{stream}_raw_handoffs"]
        require(n > rx[f"{stream}_rx"], rx)
        require(rx[f"{stream}_raw_handoff_bytes"] == n * size, rx)
        require(0 <= rx[f"{stream}_raw_buffer_reuses"] < n, rx)
        require(rx[f"{stream}_raw_payload_allocations"] > 0, rx)
        require(rx[f"{stream}_raw_payload_allocations"] +
                rx[f"{stream}_raw_buffer_reuses"] >= n, rx)
    # Mutating any identity in a valid trace must make the audit fail.
    trace = prefix.with_suffix(".rx.csv")
    lines = trace.read_text(encoding="utf-8").splitlines()
    lines[1] = "0," + lines[1].partition(",")[2]
    trace.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        reader_timing.audit(log, prefix)
    except ValueError:
        return
    raise RuntimeError("audit accepted a different run ID")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("exe", "iox", "zenoh"):
        parser.add_argument("--" + arg, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="reader-timing-") as directory:
        for dedicated in (False, True):
            exercise(args, Path(directory), dedicated)
        exercise(args, Path(directory), True, image=True)
        for option in ("--timer-cpu=0", "--perc-bytes=4095", "--perc-phase-us=33333",
                       "--perc-workload=image"):
            cmd = [sys.executable, "-B", str(Path(__file__).with_name("mixed_benchmark.py")),
                   "--exe", args.exe, "--iox", args.iox, "--zenoh", args.zenoh, option]
            require(subprocess.run(cmd, capture_output=True, timeout=5).returncode == 2, option)


if __name__ == "__main__":
    main()
