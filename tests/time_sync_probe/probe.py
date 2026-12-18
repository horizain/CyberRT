#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measure a CyberRT clock on a trusted Linux LAN or replay a recorded CSV."""

import argparse
import csv
import socket
import statistics
import struct
import sys
import time
from collections import deque
from types import SimpleNamespace

MAGIC = 0x4354535041495231
# Linux 64-bit SO_TIMESTAMPING_OLD and TX_SOFTWARE/RX_SOFTWARE/SOFTWARE/OPT_ID.
SO_TIMESTAMPING = 37
FLAGS = (1 << 1) | (1 << 3) | (1 << 4) | (1 << 7)
FIELDS = ("seq t1 t1post k1 k4 t4 h1raw h4raw k2 t2 b2raw locked synced "
          "after delta uncertainty age b3raw t3").split()


def timestamp(ancillary):
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPING:
            sec, nsec = struct.unpack_from("=qq", data)
            return sec * 1_000_000_000 + nsec
    return 0


def exchange(sock, seq):
    msg = struct.pack("<qq", MAGIC, seq)
    h1raw = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
    t1 = time.time_ns()
    sock.send(msg)
    sent = time.time_ns()
    while True:
        data, ancillary, _, _ = sock.recvmsg(256, 512)
        t4 = time.time_ns()
        h4raw = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)
        reply = struct.unpack("<13q", data)
        if reply[:2] == (MAGIC, seq):
            break
        if h4raw - h1raw > 200_000_000:
            raise TimeoutError("no matching probe")
    rx = timestamp(ancillary)
    tx = 0
    while True:
        try:
            buf, ctrl, _, _ = sock.recvmsg(
                512, 512, socket.MSG_ERRQUEUE | socket.MSG_DONTWAIT)
        except BlockingIOError:
            break
        if buf.endswith(msg):
            tx = timestamp(ctrl)
    return (seq, t1, sent, tx, rx, t4, h1raw, h4raw, *reply[2:])


def record(args):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPING, FLAGS)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO,
                        struct.pack("=qq", 0, 160000))
        sock.bind((args.bind, 0))
        sock.connect((args.peer, args.port))
        with open(args.csv, "x", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(FIELDS)
            due = time.monotonic()
            for seq in range(1, args.count + 1):
                time.sleep(max(0, due - time.monotonic()))
                due = max(time.monotonic(), due) + 0.05
                try:
                    writer.writerow(exchange(sock, seq))
                except (OSError, struct.error) as exc:
                    print(seq, exc, file=sys.stderr)


def measurements(rows, mode):
    # The estimate is causal. Keep the measured clock correction for the
    # current packet, even when a previous exchange had lower delay.
    history = deque()
    for row in rows:
        s = SimpleNamespace(**{k: int(row[k]) for k in FIELDS})
        if not s.locked or not (s.k1 and s.k2 and s.k4):
            history.clear()
            yield s, None
            continue
        s.rtt = (s.k4 - s.k1) - (s.t3 - s.k2)
        if s.rtt < 0:
            history.clear()
            yield s, None
            continue
        if history:
            p = history[-1]
            # The two host wall/RAW pairs bracket the offset between clocks.
            jump = (s.t4 - s.h4raw > p.t1 - p.h1raw + 500000 or
                    s.t1 - s.h1raw < p.t4 - p.h4raw - 500000 or
                    abs((s.t2 - s.b2raw) - (p.t2 - p.b2raw)) > 500000)
            if s.seq != p.seq + 1 or not 0 < s.h1raw - p.h1raw <= 200000000 or jump:
                history.clear()
        while history and s.h1raw - history[0].h1raw > 1_000_000_000:
            history.popleft()
        delta = s.delta if mode == "virtual" else 0
        s.raw = ((s.k2 - s.k1) + (s.t3 - s.k4)) / 2
        history.append(s)
        best = sorted(history, key=lambda x: x.rtt)[:3]
        yield s, {
            "application": ((s.t2 - s.t1) + (s.t3 - s.t4)) / 2 + (s.synced - s.after),
            "kernel_rx_host_tx": s.raw + delta,
            "clock_estimate": statistics.median(x.raw for x in best) + delta,
            "host_rx_wait": s.t4 - s.k4,
            "peer_rx_wait": s.t2 - s.k2,
            "round_trip": s.rtt,
            "chrony_uncertainty": s.uncertainty,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv")
    parser.add_argument("--mode", choices=("virtual", "system"), required=True)
    parser.add_argument("--peer", help="omit to analyse an existing CSV")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=41486)
    parser.add_argument("--count", type=int, default=1800)
    args = parser.parse_args()
    if args.count < 1 or not 0 < args.port < 65536:
        parser.error("invalid count or port")
    if args.peer:
        record(args)
    with open(args.csv, newline="") as f:
        results = list(measurements(csv.DictReader(f), args.mode))
    valid = [m for _, m in results if m]
    print(f"expected={args.count} received={len(results)} "
          f"locked={sum(s.locked for s, _ in results)} valid={len(valid)}")
    if not valid:
        return 1
    print("absolute ms                     P50       P95       P99       max")
    for key in valid[0]:
        values = sorted(abs(m[key]) / 1e6 for m in valid)
        print(f"{key:25}", *(f"{values[min(len(values)-1, int(q*len(values)))]:9.6f}"
                              for q in (0.50, 0.95, 0.99, 1)))
    return int(len(valid) != args.count or len(results) != args.count or
               any(s.seq != i for i, (s, _) in enumerate(results, 1)))


if __name__ == "__main__":
    sys.exit(main())
