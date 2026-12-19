#!/usr/bin/env python3
"""Run both native benchmark processes and require consistent TX/RX reports."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
import select
import socket
import subprocess
import sys
import tempfile
import time


CTRL_DEADLINE_US = 1000
MAX_DURATION_US = (2**63 - 1) / 1000  # Native durations are signed int64 nanoseconds.


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate benchmark report key")
    return obj


def finite_number(token):
    number = float(token)
    if not math.isfinite(number):
        raise ValueError("Non-finite benchmark metric")
    return number


def parse_result(output, role):
    lines = [line for line in output.splitlines() if line.lstrip().startswith("{")]
    if len(lines) != 1:
        raise RuntimeError(f"Invalid {role} report: {output}")
    report = json.loads(lines[0], object_pairs_hook=unique_object,
                        parse_constant=finite_number, parse_float=finite_number)
    if report.get("role") != role:
        raise RuntimeError(f"Invalid {role} report: {output}")
    return report


def output_text(output):
    # TimeoutExpired.stdout may be bytes even with text=True.
    return output.decode(errors="replace") if isinstance(output, bytes) else output or ""


def emit_reports(output):
    for line in output_text(output).splitlines():
        if line.lstrip().startswith("{"):
            print(line, flush=True)


def timed_out(role, *outputs):
    for output in outputs:
        emit_reports(output)
    print(f"{role} timed out", file=sys.stderr)
    raise SystemExit(124)


def check_children(*children):
    # Preserve the original JSONL even on a failed deadline. Do not let a
    # missing/malformed report hide the native exit status.
    failure = 0
    for role, output, code, expected in children:
        emit_reports(output)
        if code != expected:
            print(f"{role} exited with {code}, expected {expected}", file=sys.stderr)
            failure = failure or code or 1
    if failure:
        raise SystemExit(failure if failure > 0 else 128 - failure)


def extra_options(args, role):
    # None means omitted. Even the default values are unknown to older binaries.
    # The native CLI rejects tuning options for the other process.
    keys = ["trace_prefix", "ctrl_spin_us" if role == "pub" else "ctrl_delivery"]
    keys += ["perc_bytes", "perc_phase_us", "perc_workload"]
    if role == "pub":
        keys.append("timer_cpu")
    threads = ("pub",) if role == "pub" else ("rx", "worker")
    keys += [f"ctrl_{thread}_{setting}" for thread in threads
             for setting in ("cpu", "fifo")]
    return [f"--{key.replace('_', '-')}={getattr(args, key)}" for key in keys
            if getattr(args, key, None) is not None]


def require(report, prefix="", **expected):
    for key, value in expected.items():
        key = prefix + key
        if type(report.get(key)) is not type(value) or report[key] != value:
            raise RuntimeError(f"{report['role']} {key}={report.get(key)!r}, expected {value!r}")


def check_options(args, tx, rx):
    if getattr(args, "timer_cpu", None) is not None:
        require(tx, timer_cpu=args.timer_cpu, timer_rows=tx["ctrl_expected"],
                timer_ok=True, timer_path=args.trace_prefix + ".timer.csv")
        missed = tx.get("timer_missed")
        if type(missed) is not int or not 0 <= missed <= tx["ctrl_expected"]:
            raise RuntimeError("Invalid timer reference count")
    for key in ("perc_bytes", "perc_phase_us", "perc_workload"):
        value = getattr(args, key, None)
        if value is not None:
            for report in (tx, rx):
                require(report, **{key: value})
    if "ctrl_epoch_ns" in tx:
        if type(tx["ctrl_epoch_ns"]) is not int or tx["ctrl_epoch_ns"] <= 0:
            raise RuntimeError("Invalid control epoch")
        if tx["mode"] == "mixed":
            require(tx, cloud_epoch_ns=tx["ctrl_epoch_ns"],
                    perc_epoch_ns=tx["ctrl_epoch_ns"] + tx["perc_phase_us"] * 1000)
    if getattr(args, "perc_workload", None) == "image":
        n = tx["perc_expected"]
        require(tx, perc_fill_samples=n)
        require(rx, perc_processing_samples=n, perc_finish_samples=n, perc_payload_invalid=0)
        if type(rx.get("perc_result")) is not int or rx["perc_result"] <= 0:
            raise RuntimeError("Missing image brightness sum")
    if args.ctrl_spin_us is not None:
        require(tx, ctrl_spin_us=args.ctrl_spin_us)
    if args.ctrl_delivery is not None and rx["sub_mode"] == "reader":
        require(rx, ctrl_delivery=args.ctrl_delivery)
    for role, report in (("pub", tx), ("rx", rx), ("worker", rx)):
        prefix = f"ctrl_{role}_"
        cpu, fifo = getattr(args, prefix + "cpu"), getattr(args, prefix + "fifo")
        if cpu is None and fifo is None:
            continue
        cpu = -1 if cpu is None else cpu
        fifo = 0 if fifo is None else fifo
        state = "default" if (cpu, fifo) == (-1, 0) else "applied"
        require(report, prefix, cpu=cpu, fifo=fifo, thread=state)


def benchmark_env():
    # Reader/Writer may load environment routes after the benchmark sets its own.
    return {k: v for k, v in os.environ.items() if not k.startswith("CYBER_TRANSPORT_")}


def check_control(rx):
    # run_pair has verified the exact counts and budget. Even the negative
    # smoke case receives seq 1..sent, followed by a known missing suffix.
    received, missing = rx["ctrl_rx"], rx["ctrl_missing"]
    late = rx.get("ctrl_late")
    if type(late) is not int or not 0 <= late <= min(received, rx["max_ctrl_late"]):
        raise RuntimeError(f"Invalid ctrl_late={late!r} for ctrl_rx={received}, "
                           f"max_ctrl_late={rx['max_ctrl_late']}")

    first, maximum = rx.get("ctrl_first_us"), rx.get("ctrl_max_us")
    if (type(first) not in (int, float) or type(maximum) not in (int, float)
            or not 0 <= first <= maximum <= MAX_DURATION_US):
        raise RuntimeError("Invalid ctrl_first_us or ctrl_max_us")
    first_late = first > CTRL_DEADLINE_US
    if ((maximum > CTRL_DEADLINE_US) != (late > 0) or (late == received and not first_late)
            or (first_late and late == 1 and first != maximum)):
        raise RuntimeError("ctrl_first_us or ctrl_max_us contradicts ctrl_late")

    misses = missing + late
    pct = rx.get("ctrl_miss_gt_1ms_pct")
    expected_pct = 100.0 * misses / rx["ctrl_expected"]
    if type(pct) not in (int, float) or pct != expected_pct:
        raise RuntimeError(f"ctrl_miss_gt_1ms_pct={pct!r}, expected {expected_pct}")

    # Each on-time tick can precede one run. A late first tick starts an
    # additional run, separate from a missing suffix if any tick was on time.
    longest = rx.get("ctrl_longest_miss_run")
    on_time = received - late
    max_runs = on_time + int(first_late)
    shortest = max(missing, (misses + max_runs - 1) // max_runs)
    longest_possible = misses - int(first_late and missing > 0 and on_time > 0)
    if type(longest) is not int or not shortest <= longest <= longest_possible:
        raise RuntimeError(f"ctrl_longest_miss_run={longest!r}, "
                           f"expected {shortest}..{longest_possible}")


def run_publisher(cmd, timeout, env):
    # On POSIX run() kills and reaps on timeout, but TimeoutExpired can
    # omit all output if stdout closed before exit. Keep an anonymous copy.
    with tempfile.TemporaryFile() as log:
        try:
            pub = subprocess.run(cmd, stdout=log, timeout=timeout, env=env)
        except subprocess.TimeoutExpired as exc:
            log.seek(0)
            exc.output = log.read() or exc.output
            raise
        log.seek(0)
        pub.stdout = output_text(log.read() or pub.stdout)
        return pub


def wait_for_subscriber(sub):
    # An unbuffered pipe avoids reading past SUB_READY into the first report.
    # Bound the whole line even if the child stalls before the newline.
    deadline = time.monotonic() + 15
    first = ""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([sub.stdout], [], [], remaining)[0]:
            out, _ = collect_sub(sub, 0)
            timed_out("sub startup", first + out)
        part = output_text(sub.stdout.readline(1))
        first += part
        if not part or first.endswith("\n") or not "SUB_READY\r\n".startswith(first):
            break
    if first.strip() != "SUB_READY":
        out, expired = collect_sub(sub, 2)
        if expired:
            timed_out("sub startup", first + out)
        check_children(("sub", first + out, sub.returncode, 0))
        raise RuntimeError("Subscriber startup failed")


def collect_sub(sub, timeout):
    try:
        out, _ = sub.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as initial:
        sub.kill()
        # Retrying communicate returns the full output, including the prefix
        # captured before timeout. Never concatenate the two snapshots.
        try:
            out, _ = sub.communicate(timeout=1)
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout
        return output_text(out or initial.stdout), True
    return output_text(out), False


def run_pair(args, mode, reader, seconds, *, missing=False):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # CI tests correctness on shared runners. The normal budget defaults to
    # zero. Loss and sequence errors always fail outside the negative test.
    budget = 1000 * seconds if args.smoke else args.max_ctrl_late
    policy = "catch-up" if args.smoke else args.overrun
    cmd = [args.exe, f"--iox-plugin={args.iox}", f"--zenoh-plugin={args.zenoh}",
           f"--mode={mode}", f"--sub-mode={reader}", f"--zenoh-port={port}",
           f"--max-ctrl-late={budget}", f"--overrun={policy}"]
    rx_seconds = seconds + int(missing)
    env = benchmark_env()
    sub = subprocess.Popen(cmd + ["--role=sub", f"--duration-sec={rx_seconds}",
                                  *extra_options(args, "sub")],
                           stdout=subprocess.PIPE, bufsize=0, env=env)
    try:
        wait_for_subscriber(sub)
        # Both clocks start together. Drain RX while TX runs so a full pipe
        # cannot block shutdown. This grace never changes native deadlines.
        timeout = rx_seconds + args.timeout_grace_sec
        with ThreadPoolExecutor(max_workers=1) as pool:
            rx_output = pool.submit(collect_sub, sub, timeout)
            try:
                pub = run_publisher(cmd + ["--role=pub", f"--duration-sec={seconds}",
                                           *extra_options(args, "pub")], timeout, env)
            except subprocess.TimeoutExpired as exc:
                sub.kill()
                out, expired = rx_output.result()
                timed_out("pub and sub" if expired else "pub", exc.stdout, out)
            except BaseException:
                sub.kill()
                raise
            out, expired = rx_output.result()
            if expired:
                timed_out("sub", pub.stdout, out)
    finally:
        if sub.poll() is None:
            sub.kill()
        sub.wait()

    check_children(("pub", pub.stdout, pub.returncode, 0),
                   ("sub", out, sub.returncode, int(missing)))
    tx = parse_result(pub.stdout, "pub")
    rx = parse_result(out, "sub")
    if type(tx.get("run")) is not int or tx["run"] <= 0:
        raise RuntimeError("Readiness handshake failed")
    require(tx, ready=True, ok=True, mode=mode, overrun=policy)
    require(rx, ready=True, ok=not missing, mode=mode, sub_mode=reader,
            run=tx["run"], max_ctrl_late=budget)
    check_options(args, tx, rx)
    if args.trace_prefix is not None:
        require(tx, trace_ok=True, trace_rows=seconds * 1000,
                trace_path=args.trace_prefix + ".tx.csv")
        require(rx, trace_ok=True, trace_rows=rx_seconds * 1000,
                trace_path=args.trace_prefix + ".rx.csv")
    for stream, hz in (("ctrl", 1000), ("perc", 30), ("cloud", 20)):
        if mode == "solo" and stream != "ctrl":
            continue
        sent = seconds * hz
        require(tx, stream + "_", expected=sent, attempted=sent, sent=sent,
                skipped=0, loan_failed=0, write_failed=0)
        require(rx, stream + "_", expected=rx_seconds * hz, rx=sent,
                missing=(rx_seconds - seconds) * hz, invalid=0, duplicates=0, out_of_order=0)
    check_control(rx)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True)
    parser.add_argument("--iox", required=True)
    parser.add_argument("--zenoh", required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--mode", choices=["solo", "mixed"], default="mixed")
    parser.add_argument("--sub-mode", choices=["reader", "zc"], default="zc")
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--timeout-grace-sec", type=int, default=60,
                        help="extra wall time for handshake, trace writes and shutdown (default 60)")
    parser.add_argument("--max-ctrl-late", type=int, default=0)
    parser.add_argument("--overrun", choices=["skip", "catch-up"], default="skip")
    parser.add_argument("--trace-prefix", help="Write PREFIX.tx.csv and PREFIX.rx.csv (reader)")
    parser.add_argument("--timer-cpu", type=int, help="extra timer on this CPU (requires tracing)")
    parser.add_argument("--perc-bytes", type=int, help="perception frame size, 4096..4194304")
    parser.add_argument("--perc-phase-us", type=int, help="perception release offset, 0..33332")
    parser.add_argument("--perc-workload", choices=("marker", "image"),
                        help="image writes, verifies and sums the entire pixel region")
    parser.add_argument("--ctrl-delivery", choices=("default", "dedicated"))
    parser.add_argument("--ctrl-spin-us", type=int, help="0..300 (native default 0)")
    for role in ("pub", "rx", "worker"):
        parser.add_argument(f"--ctrl-{role}-cpu", type=int, help="CPU index (native default -1)")
        parser.add_argument(f"--ctrl-{role}-fifo", type=int, help="0..99 (native default 0)")
    args = parser.parse_args(argv)
    if not 1 <= args.seconds <= 3600:
        parser.error("--seconds must be between 1 and 3600")
    if not 1 <= args.timeout_grace_sec <= 3600:
        parser.error("--timeout-grace-sec must be between 1 and 3600")
    if not 0 <= args.max_ctrl_late <= 3600000:
        parser.error("--max-ctrl-late must be between 0 and 3600000")
    if args.trace_prefix == "":
        parser.error("--trace-prefix must be nonempty")
    if args.timer_cpu is not None:
        if not 0 <= args.timer_cpu < 1024 or not args.trace_prefix or args.sub_mode != "reader":
            parser.error("--timer-cpu needs a valid CPU, --trace-prefix and --sub-mode=reader")
    if any(v is not None for v in (args.perc_phase_us, args.perc_bytes, args.perc_workload)):
        if args.mode != "mixed" or args.smoke:
            parser.error("perception options require a single mixed run")
    if args.perc_phase_us is not None and not 0 <= args.perc_phase_us <= 33332:
        parser.error("--perc-phase-us must be between 0 and 33332")
    if args.perc_bytes is not None and not 4096 <= args.perc_bytes <= 4194304:
        parser.error("--perc-bytes must be between 4096 and 4194304")
    if args.perc_workload == "image" and args.sub_mode != "reader":
        parser.error("--perc-workload=image requires --sub-mode=reader")
    if args.ctrl_spin_us is not None and not 0 <= args.ctrl_spin_us <= 300:
        parser.error("--ctrl-spin-us must be between 0 and 300")
    for role in ("pub", "rx", "worker"):
        cpu, fifo = getattr(args, f"ctrl_{role}_cpu"), getattr(args, f"ctrl_{role}_fifo")
        if cpu is not None and cpu < -1:
            parser.error(f"--ctrl-{role}-cpu must be -1 or a CPU index")
        if fifo is not None and not 0 <= fifo <= 99:
            parser.error(f"--ctrl-{role}-fifo must be between 0 and 99")
    if not args.smoke:
        run_pair(args, args.mode, args.sub_mode, args.seconds)
        return

    run_pair(args, "mixed", "zc", 1)
    run_pair(args, "mixed", "reader", 1)
    run_pair(args, "solo", "zc", 1, missing=True)
    # With no subscriber, the sender must time out and send no data.
    try:
        orphan = run_publisher([args.exe, "--role=pub", "--mode=solo",
                                "--ready-timeout-ms=400", f"--iox-plugin={args.iox}",
                                *extra_options(args, "pub")], 10, benchmark_env())
    except subprocess.TimeoutExpired as exc:
        timed_out("orphan pub", exc.stdout)
    check_children(("pub", orphan.stdout, orphan.returncode, 1))
    report = parse_result(orphan.stdout, "pub")
    require(report, ready=False, ok=False, ctrl_attempted=0, ctrl_sent=0)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError, RecursionError) as exc:
        sys.exit(str(exc))
