#!/usr/bin/env python3
"""Sample Linux TCP kernel counters for explicit peer ports with `ss -tinH`."""

import argparse
import ipaddress
import json
import math
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field

FIELDS = ("send_q", "notsent", "rtt_ms", "retrans")
INT_RE = re.compile(r"^\d+$")
NOTSENT_RE = re.compile(r"\bnotsent:(\d+)\b")
RTT_RE = re.compile(r"\brtt:([0-9]+(?:\.[0-9]+)?)/")
RETRANS_RE = re.compile(r"\bretrans:(\d+)/(\d+)\b")


@dataclass
class PortState:
    samples: int = 0
    missing_samples: int = 0
    missing_fields: dict = field(default_factory=lambda: {k: 0 for k in FIELDS})
    values: dict = field(default_factory=lambda: {k: [] for k in FIELDS})

    def add_missing_sample(self):
        self.missing_samples += 1

    def add_row(self, row):
        self.samples += 1
        for k in FIELDS:
            v = row.get(k)
            if v is None:
                self.missing_fields[k] += 1
            else:
                self.values[k].append(v)


def parse_endpoint(text):
    host, sep, port = text.rpartition(":")
    if not sep or not INT_RE.match(port):
        return None
    host = host.strip("[]")
    zone = host.find("%")
    if zone >= 0:
        host = host[:zone]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip, int(port)


def parse_ss(output, peer_ip, ports):
    port_set = set(ports)
    rows = []
    current = None
    for raw in output.splitlines():
        if not raw.strip():
            current = None
            continue
        if raw[0].isspace():
            if current is not None:
                current["detail"] = (current["detail"] + " " + raw.strip()).strip()
            continue
        tokens = raw.split()
        if len(tokens) < 5 or tokens[0] == "State":
            current = None
            continue
        local = parse_endpoint(tokens[3])
        remote = parse_endpoint(tokens[4])
        current = None
        if tokens[0] != "ESTAB" or local is None or remote is None:
            continue
        if remote[0] != peer_ip or remote[1] not in port_set:
            continue
        if not INT_RE.match(tokens[2]):
            continue
        current = {
            "port": remote[1],
            "send_q": int(tokens[2]),
            "detail": "",
            "notsent": None,
            "rtt_ms": None,
            "retrans": None,
        }
        rows.append(current)
    for row in rows:
        detail = row.pop("detail")
        m = NOTSENT_RE.search(detail)
        if m:
            row["notsent"] = int(m.group(1))
        m = RTT_RE.search(detail)
        if m:
            row["rtt_ms"] = float(m.group(1))
        m = RETRANS_RE.search(detail)
        if m:
            row["retrans"] = int(m.group(2))
    return rows


def build_filter(peer_ip, ports):
    port_clause = " or ".join(f"dport = :{port}" for port in ports)
    return f"dst {peer_ip} and ( {port_clause} )"


def run_ss(ss_bin, peer_ip, ports):
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    try:
        proc = subprocess.run(
            [ss_bin, "-tinH", build_filter(peer_ip, ports)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"ss failed: {exc}") from exc
    if proc.returncode != 0:
        msg = proc.stderr.strip() or f"exit {proc.returncode}"
        raise RuntimeError(f"ss failed: {msg}")
    return parse_ss(proc.stdout, peer_ip, ports)


def collect(states, rows):
    seen = set()
    for row in rows:
        port = row["port"]
        states[port].add_row(row)
        seen.add(port)
    for port in states:
        if port not in seen:
            states[port].add_missing_sample()


def p95(values):
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[idx]


def summarize(state):
    out = {
        "samples": state.samples,
        "missing_samples": state.missing_samples,
        "metrics": {},
    }
    for k in FIELDS:
        vals = state.values[k]
        out["metrics"][k] = {
            "count": len(vals),
            "missing": state.missing_fields[k],
            "p95": p95(vals),
            "max": max(vals) if vals else None,
        }
    return out


def fmt(value):
    if value is None:
        return "N/A"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def print_table(report):
    for port in sorted(report["ports"]):
        s = report["ports"][port]
        print(f"port {port}: samples={s['samples']} missing_samples={s['missing_samples']}")
        for k in FIELDS:
            m = s["metrics"][k]
            print(
                f"  {k}: count={m['count']} missing={m['missing']} "
                f"p95={fmt(m['p95'])} max={fmt(m['max'])}"
            )


def parse_args(argv):
    p = argparse.ArgumentParser(
        description=(
            "Sample local TCP sockets connected to explicit peer ports using ss -tinH. "
            "Reads kernel metadata only (no payloads)."
        )
    )
    p.add_argument("--peer-ip", required=True, help="literal peer IP (e.g. 127.0.0.1)")
    p.add_argument("--ports", required=True, nargs="+", type=int, help="peer TCP ports")
    p.add_argument("--seconds", type=float, default=5.0, help="sampling duration (default 5)")
    p.add_argument("--interval", type=float, default=0.5, help="seconds between samples (default 0.5)")
    p.add_argument("--ss", default="ss", metavar="SS_BIN", help="ss executable path (default ss)")
    p.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = p.parse_args(argv)
    try:
        peer = ipaddress.ip_address(args.peer_ip)
    except ValueError as exc:
        p.error(f"invalid --peer-ip: {exc}")
    if peer.is_unspecified or peer.is_multicast:
        p.error("--peer-ip must be a specific loopback or peer unicast IP")
    if len(set(args.ports)) != len(args.ports):
        p.error("--ports must not contain duplicates")
    if any(port < 1 or port > 65535 for port in args.ports):
        p.error("--ports values must be within 1..65535")
    if not math.isfinite(args.seconds) or not math.isfinite(args.interval):
        p.error("--seconds and --interval must be finite")
    if args.seconds <= 0 or args.interval <= 0:
        p.error("--seconds and --interval must be positive")
    args.peer_ip = peer
    return args


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    states = {port: PortState() for port in args.ports}
    deadline = time.monotonic() + args.seconds
    while True:
        try:
            rows = run_ss(args.ss, args.peer_ip, args.ports)
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        collect(states, rows)
        now = time.monotonic()
        if now >= deadline:
            break
        time.sleep(min(args.interval, deadline - now))
    report = {
        "peer_ip": str(args.peer_ip),
        "ports": {str(port): summarize(states[port]) for port in sorted(states)},
        "seconds": args.seconds,
        "interval": args.interval,
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"peer {args.peer_ip} seconds={args.seconds} interval={args.interval}")
        print_table(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
