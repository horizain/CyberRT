#!/usr/bin/env python3
"""CyberRT V11 CI benchmark regression gate."""

import argparse
import json
import math
import os
import pathlib
import subprocess
import sys


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def metric(obj, key):
    value = obj[key]
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"invalid {key}={value!r}")
    return value


def validate(report, args):
    received = report["received"]
    if type(received) is not int or not 0 < received <= args.count:
        raise ValueError(f"invalid received={received!r}")

    # Partial delivery never excuses a failed write or a sequence error.
    required = dict(mode="shm", ready=True, warmup_received=20,
                    payload_bytes=args.bytes, expected=args.count, sent=args.count,
                    missing=args.count - received, acquire_failed=0, notify_failed=0,
                    duplicates=0, out_of_order=0, invalid=0)
    for key, want in required.items():
        actual = report[key]
        if type(actual) is not type(want) or actual != want:
            raise ValueError(f"{key}={actual!r}, expected {want!r}")
    extra = report.keys() - required.keys() - {
        "received", "prepare_us", "elapsed_ms", "rss_mb", "latency_us"}
    if extra:
        raise ValueError(f"unexpected report fields: {sorted(extra)}")

    rss = metric(report, "rss_mb")
    if not rss or not metric(report, "prepare_us") or not metric(report, "elapsed_ms"):
        raise ValueError("missing RSS or timing measurement")
    latency = report["latency_us"]
    keys = ("min", "p50", "p99", "p999", "max", "avg")
    if not isinstance(latency, dict) or latency.keys() != set(keys):
        raise ValueError("invalid latency_us fields")
    lo, p50, p99, p999, hi, avg = (metric(latency, key) for key in keys)
    if not (lo <= p50 <= p99 <= p999 <= hi and lo <= avg <= hi):
        raise ValueError("inconsistent latency_us statistics")

    ratio = received / report["expected"]
    if ratio < args.min_delivery_ratio:
        raise ValueError(f"delivery={ratio:.2%} < limit {args.min_delivery_ratio:.2%}")
    if p99 > args.max_p99_us:
        raise ValueError(f"p99={p99} us > limit {args.max_p99_us} us")
    if rss > args.max_rss_mb:
        raise ValueError(f"rss={rss} MB > limit {args.max_rss_mb} MB")
    return f"p99={p99} us, rss={rss:.2f} MB, delivery={ratio:.2%}"


def main():
    parser = argparse.ArgumentParser(description="Run CyberRT V11 benchmark gate")
    parser.add_argument("--bin", required=True, help="Path to cyber_v11_bench")
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--bytes", type=int, default=65536)
    parser.add_argument("--max-p99-us", type=float, default=500.0)
    parser.add_argument("--max-rss-mb", type=float, default=64.0)
    parser.add_argument("--min-delivery-ratio", type=float, default=1.0,
                        help="Minimum received/expected (default: 1, require all)")
    args = parser.parse_args()
    if not 1 <= args.count <= 10_000_000 or not 16 <= args.bytes <= 32 * 1024 * 1024:
        parser.error("expected 1..10000000 messages and 16..33554432 bytes")
    if not 0 <= args.min_delivery_ratio <= 1:
        parser.error("--min-delivery-ratio must be in [0, 1]")
    if not all(math.isfinite(x) and x >= 0 for x in (args.max_p99_us, args.max_rss_mb)):
        parser.error("latency and RSS limits must be finite and non-negative")

    cmd = [args.bin, "--count", str(args.count), "--bytes", str(args.bytes)]
    if args.min_delivery_ratio < 1:
        cmd.append("--allow-partial")
    env = os.environ.copy()
    env.setdefault("CYBER_PATH", str(pathlib.Path(__file__).resolve().parents[1]))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
        if proc.returncode:
            raise ValueError(f"benchmark exited with {proc.returncode}\n{proc.stderr}{proc.stdout}")
        report = json.loads(proc.stdout, object_pairs_hook=unique_object)
        print(json.dumps(report, indent=2, allow_nan=False))
        summary = validate(report, args)
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError) as exc:
        print(f"[CI-GATE FAIL] {exc}", file=sys.stderr)
        return 1

    print(f"[CI-GATE PASS] {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
