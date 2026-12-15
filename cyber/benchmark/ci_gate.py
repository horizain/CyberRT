#!/usr/bin/env python3
"""CyberRT V11 CI benchmark regression gate."""

import argparse
import json
import os
import pathlib
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description="Run CyberRT V11 benchmark gate")
    parser.add_argument("--bin", required=True, help="Path to cyber_v11_bench")
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--bytes", type=int, default=65536)
    parser.add_argument("--max-p99-us", type=float, default=500.0)
    parser.add_argument("--max-rss-mb", type=float, default=64.0)
    parser.add_argument("--min-delivery-ratio", type=float, default=0.95)
    args = parser.parse_args()

    env = os.environ.copy()
    if 'CYBER_PATH' not in env:
        env['CYBER_PATH'] = str(pathlib.Path(__file__).resolve().parents[1])
    proc = subprocess.run(
        [args.bin, "--count", str(args.count), "--bytes", str(args.bytes)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        print(f"[CI-GATE FAIL] benchmark exited with {proc.returncode}:\n{proc.stderr}", file=sys.stderr)
        sys.exit(1)

    report = json.loads(proc.stdout)
    print(json.dumps(report, indent=2))

    p99 = report["latency_us"]["p99"]
    rss = report["rss_mb"]
    ratio = report["received"] / max(1, report["sent"])

    failed = False
    if p99 > args.max_p99_us:
        print(f"[CI-GATE FAIL] p99={p99} us > limit {args.max_p99_us} us", file=sys.stderr)
        failed = True
    if rss > args.max_rss_mb:
        print(f"[CI-GATE FAIL] rss={rss:.2f} MB > limit {args.max_rss_mb} MB", file=sys.stderr)
        failed = True
    if ratio < args.min_delivery_ratio:
        print(f"[CI-GATE FAIL] delivery={ratio:.2%} < limit {args.min_delivery_ratio:.2%}", file=sys.stderr)
        failed = True

    if failed:
        sys.exit(1)
    print(f"[CI-GATE PASS] p99={p99} us, rss={rss:.2f} MB, delivery={ratio:.2%}")


if __name__ == "__main__":
    main()
