#!/usr/bin/env python3
"""Multiprocess correctness and performance test for dynamic POD IPC + Zenoh PB bridge.

Launches independent OS processes: local writer and reader (iceoryx2 zero-copy
loans), a bridge (iceoryx2 in, serialized protobuf over Zenoh out) and remote
Zenoh client processes that parse dynexample::Scan. The default run exercises
no-demand -> join -> leave -> rejoin -> leave while local traffic stays live.
--cold adds a shorter smoke where fresh remote processes connect after IPC
startup, exit, and verify the bridge becomes inactive before reconnecting.
"""

import argparse
import collections
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time


PREFIX = "DYN_"


class BenchError(RuntimeError):
    pass


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Proc:
    def __init__(self, name, argv):
        self.name = name
        self.logs = collections.deque(maxlen=120)
        self._reply_seq = 0
        self._lock = threading.Lock()
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        self.queue = queue.Queue()
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()

    def _read_loop(self):
        try:
            for line in self.proc.stdout:
                line = line.rstrip("\n")
                if not line:
                    continue
                with self._lock:
                    self.logs.append(line)
                self.queue.put(line)
        except Exception as exc:  # pragma: no cover
            with self._lock:
                self.logs.append(f"[reader-error] {exc}")
        finally:
            self.queue.put(None)

    def _recent_logs(self):
        with self._lock:
            return list(self.logs)[-20:]

    def wait_ready(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BenchError(
                    f"{self.name}: timed out waiting for ready; recent logs:\n"
                    + "\n".join(self._recent_logs())
                )
            try:
                line = self.queue.get(timeout=remaining)
            except queue.Empty:
                continue
            if line is None:
                rc = self.proc.poll()
                raise BenchError(
                    f"{self.name}: exited before ready (rc={rc}); logs:\n"
                    + "\n".join(self._recent_logs())
                )
            if line.startswith(PREFIX + "FATAL "):
                raise BenchError(f"{self.name}: fatal: {line}")
            if line.startswith(PREFIX + "READY "):
                parts = line.split(" ", 2)
                if len(parts) < 3:
                    raise BenchError(f"{self.name}: malformed ready: {line}")
                return json.loads(parts[2])

    def command(self, cmd, arg=None, timeout=6.0):
        self._reply_seq += 1
        rid = str(self._reply_seq)
        payload = f"{rid} {cmd}" + (f" {arg}" if arg is not None else "")
        if self.proc.poll() is not None:
            raise BenchError(
                f"{self.name}: process exited rc={self.proc.returncode}; logs:\n"
                + "\n".join(self._recent_logs())
            )
        try:
            self.proc.stdin.write(payload + "\n")
            self.proc.stdin.flush()
        except Exception as exc:
            raise BenchError(
                f"{self.name}: failed to send command '{payload}': {exc}"
            ) from exc
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BenchError(
                    f"{self.name}: timeout waiting for reply to '{payload}'; "
                    "logs:\n" + "\n".join(self._recent_logs())
                )
            try:
                line = self.queue.get(timeout=remaining)
            except queue.Empty:
                continue
            if line is None:
                rc = self.proc.poll()
                raise BenchError(
                    f"{self.name}: exited waiting reply to '{payload}' "
                    f"(rc={rc}); logs:\n" + "\n".join(self._recent_logs())
                )
            if line.startswith(PREFIX + "FATAL "):
                raise BenchError(f"{self.name}: fatal: {line}")
            prefix = f"{PREFIX}REPLY {rid} "
            if line.startswith(prefix):
                return json.loads(line[len(prefix):])

    def status(self, timeout=6.0):
        return self.command("status", timeout=timeout)

    def quit(self):
        try:
            if self.proc.poll() is None and self.proc.stdin:
                self._reply_seq += 1
                self.proc.stdin.write(f"{self._reply_seq} quit\n")
                self.proc.stdin.flush()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=2.0)
        except Exception:
            self.terminate()

    def terminate(self):
        if self.proc.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(self.proc.pid), 15)
        except Exception:
            try:
                self.proc.terminate()
            except Exception:
                pass
        try:
            self.proc.wait(timeout=1.5)
        except Exception:
            try:
                os.killpg(os.getpgid(self.proc.pid), 9)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            try:
                self.proc.wait(timeout=1.0)
            except Exception:
                pass

    def logs_text(self):
        return "\n".join(self._recent_logs())


def wait_until(procs, predicate, timeout, what, poll_s=0.05):
    deadline = time.monotonic() + timeout
    while True:
        snapshot = {name: p.status() for name, p in procs.items()}
        if predicate(snapshot):
            return snapshot
        if time.monotonic() >= deadline:
            raise BenchError(
                f"timeout waiting for {what} after {timeout:.1f}s; last statuses: "
                + json.dumps(snapshot, sort_keys=True)
            )
        time.sleep(poll_s)


def final_snapshot(procs):
    """Stop the writer, drain the local reader, then verify exact accounting."""
    sent = procs["writer"].command("stop")["sent"]
    snap = wait_until(
        procs,
        lambda s: s["reader"]["last_seq"] >= sent,
        4.0,
        "local reader drain to final writer sent",
    )
    w, r = snap["writer"], snap["reader"]
    if not (r["received"] == r["last_seq"] == w["last_seq"] == w["sent"] == sent):
        raise BenchError(
            f"local final drain mismatch: sent={sent} writer={w} reader={r}"
        )
    return snap


def check_bridge_quiet(snap, label):
    if snap.get("active", 1) != 0:
        raise BenchError(f"bridge active in quiet phase ({label}): {snap}")
    if snap.get("dropped", 1) != 0:
        raise BenchError(f"bridge drops in quiet phase ({label}): {snap}")
    if snap.get("errors", 1) != 0:
        raise BenchError(f"bridge errors in quiet phase ({label}): {snap}")
    if snap.get("converted", 0) != snap.get("sent", 0) + snap.get(
        "cancelled", 0
    ):
        raise BenchError(
            "bridge converted != sent + cancelled in quiet phase "
            f"({label}): {snap}"
        )


def quiet_check(procs, settle_s, window_s, reader_live):
    """Verify the bridge is inactive and frozen, with zero drops."""
    time.sleep(settle_s)
    bridge = procs["bridge"]
    reader = procs["reader"]
    remote = procs.get("remote")
    b0 = bridge.status()
    r0 = reader.status()
    rem0 = remote.status() if remote else None
    time.sleep(window_s)
    b1 = bridge.status()
    r1 = reader.status()
    rem1 = remote.status() if remote else None
    for label, snap in (("start", b0), ("end", b1)):
        check_bridge_quiet(snap, label)
    for field in ("converted", "sent", "cancelled", "last_sent_seq"):
        if b1[field] != b0[field]:
            raise BenchError(
                f"bridge {field} changed in quiet phase: "
                f"before={b0[field]} after={b1[field]}"
            )
    if remote and rem1["received"] != rem0["received"]:
        raise BenchError(
            f"remote received frames in quiet phase: {rem0['received']} -> "
            f"{rem1['received']}"
        )
    if reader_live and r1["received"] <= r0["received"]:
        raise BenchError(
            "local reader stalled in quiet phase: "
            f"{r0['received']} -> {r1['received']}"
        )
    return {
        "bridge_converted": b1["converted"],
        "bridge_sent": b1["sent"],
        "bridge_cancelled": b1["cancelled"],
        "bridge_last_sent_seq": b1["last_sent_seq"],
        "bridge_active": b1["active"],
        "bridge_dropped": b1["dropped"],
        "bridge_errors": b1["errors"],
        "remote_received": rem1["received"] if rem1 else None,
        "local_delta": r1["received"] - r0["received"],
        "reader": r1,
    }


def check_session_accounting(rem, bridge_snap, sent_before, last_sent_before,
                             label):
    """Verify one joined session after its live leave, with no hidden gaps."""
    received = rem["session_received"]
    first = rem["session_first_seq"]
    last = rem["session_last_seq"]
    sent_delta = bridge_snap["sent"] - sent_before
    last_sent_seq = bridge_snap["last_sent_seq"]
    tail = last_sent_seq - last
    if rem.get("session_invalid", 1) != 0 or rem.get("seq_mismatch", 1) != 0:
        raise BenchError(f"{label}: remote invalid/seq-mismatch frames: {rem}")
    if rem.get("session_lost", 1) != 0:
        raise BenchError(f"{label}: remote session sequence gap: {rem}")
    if rem.get("session_duplicates", 1) != 0:
        raise BenchError(f"{label}: remote session duplicates: {rem}")
    if received <= 0 or first <= 0 or last < first:
        raise BenchError(f"{label}: missing session prefix/first seq: {rem}")
    if first <= last_sent_before:
        raise BenchError(
            f"{label}: stale session first seq {first} <= "
            f"last_sent_before {last_sent_before}: {rem}"
        )
    if received != last - first + 1:
        raise BenchError(
            f"{label}: session received={received} does not match "
            f"seq range {first}..{last}"
        )
    if sent_delta <= 0 or last_sent_seq <= last_sent_before or tail < 0:
        raise BenchError(
            f"{label}: bridge seq snapshot sent_delta={sent_delta} "
            f"last_sent_seq={last_sent_seq} (before={last_sent_before}) "
            f"tail={tail}"
        )
    if sent_delta != received + tail:
        raise BenchError(
            f"{label}: sent_delta={sent_delta} != received={received} + "
            f"tail={tail} (last_sent_seq={last_sent_seq}, "
            f"session_last_seq={last})"
        )
    return {
        "label": label,
        "session_received": received,
        "session_first_seq": first,
        "session_last_seq": last,
        "session_lost": rem["session_lost"],
        "session_invalid": rem["session_invalid"],
        "session_duplicates": rem["session_duplicates"],
        "seq_mismatch": rem["seq_mismatch"],
        "bridge_sent_delta": sent_delta,
        "bridge_cancelled": bridge_snap["cancelled"],
        "bridge_last_sent_seq": last_sent_seq,
        "tail": tail,
    }


def poll_reader_live(procs, timeout, min_messages=1):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = procs["reader"].status()
        if last["received"] >= min_messages:
            return last
        time.sleep(0.05)
    raise BenchError(
        f"local reader received no frames within {timeout:.1f}s: {last}"
    )


def start_workers(procs, base, iox, zenoh, listen_ep):
    reader = Proc("reader", base + ["--role", "reader", "--iox", iox])
    procs["reader"] = reader
    reader.wait_ready(8.0)
    writer = Proc("writer", base + ["--role", "writer", "--iox", iox])
    procs["writer"] = writer
    writer.wait_ready(8.0)
    bridge = Proc(
        "bridge",
        base
        + ["--role", "bridge", "--iox", iox, "--zenoh", zenoh,
           "--listen", listen_ep],
    )
    procs["bridge"] = bridge
    bridge.wait_ready(8.0)


def cleanup_after_error(procs):
    for p in procs.values():
        p.terminate()
    for name, p in procs.items():
        logs = p.logs_text()
        if logs:
            print(f"[{name} logs]\n{logs}", file=sys.stderr, flush=True)


def finish_procs(procs):
    for p in reversed(list(procs.values())):
        p.quit()
    for p in procs.values():
        p.terminate()


def require_active(snap, label):
    if snap.get("active", 0) != 1:
        raise BenchError(f"bridge not active during {label}: {snap}")


def run_scenario(args, scenario_index, bytes_target, hz):
    quick = args.quick
    settle_s = 0.5 if quick else 0.8
    quiet_s = 0.5 if quick else 3.0
    active_s = 0.9 if quick else 4.2
    phase_settle_s = 0.15 if quick else 0.25
    rejoin_active_s = 0.7 if quick else 4.2
    join_timeout = 6.0 if quick else 8.0

    port = find_free_port()
    channel = f"/dynbench/{os.getpid()}/{time.time_ns()}/s{scenario_index}"
    listen_ep = f"tcp/127.0.0.1:{port}"
    exe = os.path.abspath(args.exe)
    iox = os.path.abspath(args.iox)
    zenoh = os.path.abspath(args.zenoh)
    base = [exe, "--channel", channel, "--bytes", str(bytes_target),
            "--hz", str(hz)]

    procs = {}
    try:
        print(
            f"[scenario {scenario_index}] bytes={bytes_target} hz={hz} "
            f"channel={channel} tcp_port={port}",
            flush=True,
        )
        start_workers(procs, base, iox, zenoh, listen_ep)
        reader = procs["reader"]
        bridge = procs["bridge"]
        remote = Proc(
            "remote",
            base + ["--role", "remote", "--zenoh", zenoh,
                    "--connect", listen_ep],
        )
        procs["remote"] = remote
        remote.wait_ready(8.0)

        reader.command("phase", "idle")
        poll_reader_live(procs, 5.0, 1)

        # Phase 0: no demand. Local traffic is live, bridge must stay quiet.
        no_demand = quiet_check(
            procs, 0.35 if quick else 0.5, quiet_s, reader_live=True
        )
        if (
            no_demand["bridge_converted"] != 0
            or no_demand["bridge_sent"] != 0
            or no_demand["bridge_cancelled"] != 0
            or no_demand["bridge_last_sent_seq"] != 0
        ):
            raise BenchError(
                f"bridge conversions/sends before first join: {no_demand}"
            )
        b_pre = bridge.status()
        if (
            b_pre["converted"] != 0
            or b_pre["sent"] != 0
            or b_pre["cancelled"] != 0
            or b_pre["last_sent_seq"] != 0
            or b_pre["active"] != 0
            or b_pre["dropped"] != 0
            or b_pre["errors"] != 0
        ):
            raise BenchError(
                "bridge must be inactive with zero conversions before join: "
                f"{b_pre}"
            )

        # Phase 1: remote joins.
        join1 = remote.command("join")
        if not join1.get("ok"):
            raise BenchError(f"remote join failed: {join1}")
        st = wait_until(
            procs,
            lambda s: (
                s["remote"]["session_received"] > 0
                and s["bridge"]["sent"] > 0
                and s["bridge"]["active"] == 1
                and s["writer"]["sent"] > 0
            ),
            join_timeout,
            "first remote frame after join",
            poll_s=0.01,
        )
        join_first_delay_us = st["remote"]["first_frame_delay_us"]
        reader.command("phase", "active")
        time.sleep(phase_settle_s)
        reader.command("clear_latency")
        active_start = time.monotonic()
        s_start = {
            "reader": reader.status(),
            "remote": remote.status(),
            "bridge": bridge.status(),
        }
        time.sleep(active_s)
        s_end = {
            "reader": reader.status(),
            "remote": remote.status(),
            "bridge": bridge.status(),
        }
        active_elapsed = max(1e-3, time.monotonic() - active_start)
        require_active(s_start["bridge"], "active start")
        require_active(s_end["bridge"], "active end")
        if s_end["remote"]["session_invalid"] != 0:
            raise BenchError(f"remote invalid frames after join: {s_end['remote']}")
        if s_end["remote"]["session_lost"] != 0:
            raise BenchError(f"remote PB stream loss after join: {s_end['remote']}")
        if s_end["remote"]["duplicates"] != 0:
            raise BenchError(f"remote duplicate frames: {s_end['remote']}")
        if s_end["reader"]["lost"] != 0:
            raise BenchError(f"local reader stream loss: {s_end['reader']}")
        if s_end["reader"]["invalid"] != 0:
            raise BenchError(f"local reader invalid frames: {s_end['reader']}")
        if s_end["reader"]["duplicates"] != 0:
            raise BenchError(f"local reader duplicate frames: {s_end['reader']}")
        active_reader = s_end["reader"]
        if active_reader["active_samples"] <= 0:
            raise BenchError(f"no active latency samples: {active_reader}")
        remote_delta = (
            s_end["remote"]["session_received"]
            - s_start["remote"]["session_received"]
        )
        remote_payload_delta = (
            s_end["remote"]["payload_bytes"] - s_start["remote"]["payload_bytes"]
        )
        local_delta = s_end["reader"]["received"] - s_start["reader"]["received"]
        if remote_delta <= 0:
            raise BenchError("remote stopped receiving during active phase")
        if remote_payload_delta <= 0:
            raise BenchError("no remote serialized payload bytes during active")
        if local_delta <= 0:
            raise BenchError("local reader stopped during active phase")

        # Phase 2: disconnect (leave). Counters must stop growing.
        leave1 = remote.command("leave")
        if not leave1.get("ok"):
            raise BenchError(f"remote leave failed: {leave1}")
        reader.command("phase", "idle")
        time.sleep(phase_settle_s)
        reader.command("clear_latency")
        quiet1 = quiet_check(procs, settle_s, quiet_s, reader_live=True)
        idle_reader = quiet1["reader"]
        if idle_reader["idle_samples"] <= 0:
            raise BenchError(f"no idle latency samples: {idle_reader}")
        join_session = check_session_accounting(
            remote.status(), bridge.status(), 0, 0, "join"
        )

        # Phase 3: rejoin.
        sent_before_rejoin = bridge.status()["sent"]
        join2 = remote.command("join")
        if not join2.get("ok"):
            raise BenchError(f"remote rejoin failed: {join2}")
        st2 = wait_until(
            procs,
            lambda s: (
                s["remote"]["session_received"] > 0
                and s["remote"]["join_count"] >= 2
                and s["bridge"]["sent"] > sent_before_rejoin
                and s["bridge"]["active"] == 1
            ),
            join_timeout,
            "first remote frame after rejoin",
            poll_s=0.01,
        )
        rejoin_first_delay_us = st2["remote"]["first_frame_delay_us"]
        reader.command("phase", "active")
        time.sleep(phase_settle_s)
        reader.command("clear_latency")
        r_s_start = {
            "reader": reader.status(),
            "remote": remote.status(),
            "bridge": bridge.status(),
        }
        time.sleep(rejoin_active_s)
        r_s_end = {
            "reader": reader.status(),
            "remote": remote.status(),
            "bridge": bridge.status(),
        }
        require_active(r_s_start["bridge"], "rejoin start")
        require_active(r_s_end["bridge"], "rejoin end")
        if r_s_end["remote"]["session_invalid"] != 0:
            raise BenchError(
                f"remote invalid frames after rejoin: {r_s_end['remote']}"
            )
        if r_s_end["remote"]["session_lost"] != 0:
            raise BenchError(
                f"remote PB stream loss after rejoin: {r_s_end['remote']}"
            )
        if r_s_end["reader"]["duplicates"] != 0:
            raise BenchError(f"local duplicates after rejoin: {r_s_end['reader']}")
        rejoin_remote_delta = (
            r_s_end["remote"]["session_received"]
            - r_s_start["remote"]["session_received"]
        )
        if rejoin_remote_delta <= 0:
            raise BenchError("remote stopped receiving during rejoin phase")

        # Phase 4: disconnect again.
        leave2 = remote.command("leave")
        if not leave2.get("ok"):
            raise BenchError(f"remote second leave failed: {leave2}")
        reader.command("phase", "idle")
        time.sleep(phase_settle_s)
        reader.command("clear_latency")
        quiet2 = quiet_check(procs, settle_s, quiet_s, reader_live=True)
        rejoin_session = check_session_accounting(
            remote.status(), bridge.status(), sent_before_rejoin,
            quiet1["bridge_last_sent_seq"], "rejoin"
        )
        sessions = [join_session, rejoin_session]

        final = final_snapshot(procs)
        w = final["writer"]
        r = final["reader"]
        b = final["bridge"]
        rem = final["remote"]
        if w.get("loan_fail", 1) != 0:
            raise BenchError(f"zero-copy loan failures: {w}")
        if w.get("nonzero_loans", 1) != 0:
            raise BenchError(f"non-zero-copy loans observed: {w}")
        if w.get("write_fail", 1) != 0:
            raise BenchError(f"loaned writes failed: {w}")
        if w.get("sent", 0) <= 0:
            raise BenchError(f"writer sent no frames: {w}")
        if w.get("first_seq", 0) != 1:
            raise BenchError(f"writer seq must start at 1: {w}")
        if r.get("invalid", 1) != 0:
            raise BenchError(f"local reader invalid frames: {r}")
        if r.get("first_seq", 0) != 1:
            raise BenchError(f"local reader missing first frame (seq 1): {r}")
        if r.get("lost", 1) != 0:
            raise BenchError(f"local reader lost frames: {r}")
        if r.get("duplicates", 1) != 0:
            raise BenchError(f"local reader duplicates: {r}")
        if r.get("active_received", 0) <= 0:
            raise BenchError(f"no local active latency samples: {r}")
        if r.get("idle_received", 0) <= 0:
            raise BenchError(f"no local idle latency samples: {r}")
        if rem.get("invalid", 1) != 0:
            raise BenchError(f"remote invalid PB frames: {rem}")
        if rem.get("lost", 1) != 0:
            raise BenchError(f"remote lost PB frames: {rem}")
        if rem.get("duplicates", 1) != 0:
            raise BenchError(f"remote duplicate PB frames: {rem}")
        if rem.get("seq_mismatch", 1) != 0:
            raise BenchError(f"remote info.seq_num != PB seq: {rem}")
        if rem.get("join_count", 0) != 2:
            raise BenchError(f"expected exactly two joins: {rem}")
        if rem.get("payload_max_bytes", 0) <= 0:
            raise BenchError(f"no remote serialized payload bytes: {rem}")
        if b.get("errors", 1) != 0:
            raise BenchError(f"bridge errors: {b}")
        if b.get("dropped", 1) != 0:
            raise BenchError(f"bridge drops under normal load: {b}")
        if b.get("converted", 0) <= 0 or b.get("sent", 0) <= 0:
            raise BenchError(f"bridge did not convert/send: {b}")
        if b.get("sent", 0) > b.get("converted", 0):
            raise BenchError(f"bridge sent exceeds converted: {b}")
        if b.get("converted", 0) != b.get("sent", 0) + b.get("cancelled", 0):
            raise BenchError(f"bridge converted != sent + cancelled: {b}")
        if quiet1["bridge_active"] != 0 or quiet2["bridge_active"] != 0:
            raise BenchError("bridge active in a quiet snapshot")
        if quiet1["bridge_dropped"] != 0 or quiet2["bridge_dropped"] != 0:
            raise BenchError("bridge dropped frames in a quiet snapshot")
        if quiet1["bridge_converted"] <= 0 or quiet2["bridge_converted"] <= 0:
            raise BenchError("bridge had no conversions before disconnect checks")

        local_rate = local_delta / active_elapsed
        remote_rate = remote_delta / active_elapsed
        remote_bytes_rate = remote_payload_delta / active_elapsed
        mbps = remote_bytes_rate / 1e6
        print(f"  PASS bytes={bytes_target} hz={hz}")
        print(
            "  local latency: active p50={:.1f}us p99={:.1f}us (n={}) "
            "idle p50={:.1f}us p99={:.1f}us (n={})".format(
                active_reader["active_p50_us"],
                active_reader["active_p99_us"],
                active_reader["active_samples"],
                idle_reader["idle_p50_us"],
                idle_reader["idle_p99_us"],
                idle_reader["idle_samples"],
            )
        )
        print(
            "  remote latency: p50={:.1f}us ({:.3f}ms) "
            "p99={:.1f}us ({:.3f}ms) (n={})".format(
                rem["p50_us"],
                rem["p50_us"] / 1000.0,
                rem["p99_us"],
                rem["p99_us"] / 1000.0,
                rem["latency_samples"],
            )
        )
        print(
            "  remote steady latency (send_ns >= first_callback + 500ms): "
            "p50={:.1f}us ({:.3f}ms) p99={:.1f}us ({:.3f}ms) (n={})".format(
                rem["steady_p50_us"],
                rem["steady_p50_us"] / 1000.0,
                rem["steady_p99_us"],
                rem["steady_p99_us"] / 1000.0,
                rem["steady_samples"],
            )
        )
        print(
            "  remote serialized payload: avg={}B min={}B max={}B".format(
                rem["payload_avg_bytes"],
                rem["payload_min_bytes"],
                rem["payload_max_bytes"],
            )
        )
        print(
            "  first-frame join delay: join={:.1f}us rejoin={:.1f}us".format(
                join_first_delay_us, rejoin_first_delay_us
            )
        )
        print(
            "  join/rejoin sessions: "
            + "; ".join(
                "{label}: sent_delta={bridge_sent_delta} received="
                "{session_received} first_seq={session_first_seq} "
                "last_seq={session_last_seq} tail={tail} "
                "last_sent_seq={bridge_last_sent_seq} "
                "cancelled_cumulative={bridge_cancelled}".format(**s)
                for s in sessions
            )
        )
        print(
            "  throughput active: local={:.1f}msg/s remote={:.1f}msg/s "
            "remote_payload={:.2f}MB/s".format(local_rate, remote_rate, mbps)
        )
        print(
            "  messages: writer_sent={} reader_recv={} bridge_converted={} "
            "bridge_sent={} bridge_cancelled={} bridge_last_sent_seq={} "
            "bridge_dropped={} remote_recv={}".format(
                w["sent"], r["received"], b["converted"], b["sent"],
                b["cancelled"], b["last_sent_seq"], b["dropped"],
                rem["received"],
            )
        )
        print(
            "  bridge cancellation: no_demand={} disconnect1={} "
            "disconnect2={} final={}".format(
                no_demand["bridge_cancelled"], quiet1["bridge_cancelled"],
                quiet2["bridge_cancelled"], b["cancelled"],
            )
        )
        print(
            "  loss/invalid/errors: reader_lost={} reader_invalid={} "
            "reader_duplicates={} remote_lost={} remote_invalid={} "
            "remote_duplicates={} bridge_errors={} bridge_dropped={} "
            "writer_loan_fail={} write_fail={} nonzero_loans={}".format(
                r["lost"], r["invalid"], r["duplicates"], rem["lost"],
                rem["invalid"], rem["duplicates"], b["errors"], b["dropped"],
                w["loan_fail"], w["write_fail"], w["nonzero_loans"],
            )
        )
        print(
            "  quiet windows: no_demand converted={} sent={} active={}; "
            "disconnect1 converted={} sent={} active={} local_delta={}; "
            "disconnect2 converted={} sent={} active={} local_delta={}".format(
                no_demand["bridge_converted"], no_demand["bridge_sent"],
                no_demand["bridge_active"],
                quiet1["bridge_converted"], quiet1["bridge_sent"],
                quiet1["bridge_active"], quiet1["local_delta"],
                quiet2["bridge_converted"], quiet2["bridge_sent"],
                quiet2["bridge_active"], quiet2["local_delta"],
            )
        )
        print(
            "  counters: writer={} reader={} bridge={} remote={}".format(
                json.dumps(w, sort_keys=True),
                json.dumps(r, sort_keys=True),
                json.dumps(b, sort_keys=True),
                json.dumps(rem, sort_keys=True),
            )
        )
        return {
            "bytes": bytes_target,
            "hz": hz,
            "local_active_p50_us": active_reader["active_p50_us"],
            "local_active_p99_us": active_reader["active_p99_us"],
            "local_active_samples": active_reader["active_samples"],
            "local_idle_p50_us": idle_reader["idle_p50_us"],
            "local_idle_p99_us": idle_reader["idle_p99_us"],
            "local_idle_samples": idle_reader["idle_samples"],
            "remote_p50_us": rem["p50_us"],
            "remote_p99_us": rem["p99_us"],
            "remote_latency_samples": rem["latency_samples"],
            "remote_steady_p50_us": rem["steady_p50_us"],
            "remote_steady_p99_us": rem["steady_p99_us"],
            "remote_steady_samples": rem["steady_samples"],
            "remote_payload_avg_bytes": rem["payload_avg_bytes"],
            "remote_payload_min_bytes": rem["payload_min_bytes"],
            "remote_payload_max_bytes": rem["payload_max_bytes"],
            "first_frame_join_us": join_first_delay_us,
            "first_frame_rejoin_us": rejoin_first_delay_us,
            "sessions": sessions,
            "local_msg_per_s": local_rate,
            "remote_msg_per_s": remote_rate,
            "remote_mb_per_s": mbps,
            "messages": {
                "writer_sent": w["sent"],
                "reader_received": r["received"],
                "bridge_converted": b["converted"],
                "bridge_sent": b["sent"],
                "bridge_cancelled": b["cancelled"],
                "bridge_last_sent_seq": b["last_sent_seq"],
                "bridge_dropped": b["dropped"],
                "remote_received": rem["received"],
            },
            "loss": {
                "reader_lost": r["lost"],
                "reader_invalid": r["invalid"],
                "reader_duplicates": r["duplicates"],
                "remote_lost": rem["lost"],
                "remote_invalid": rem["invalid"],
                "remote_duplicates": rem["duplicates"],
                "bridge_errors": b["errors"],
                "bridge_dropped": b["dropped"],
            },
            "bridge": b,
            "reader": r,
            "remote": rem,
            "writer": w,
        }
    except Exception:
        cleanup_after_error(procs)
        raise
    finally:
        finish_procs(procs)


def run_cold_smoke(args, bytes_target, hz):
    quick = args.quick
    settle_s = 0.45 if quick else 0.7
    quiet_s = 0.5 if quick else 0.7
    join_timeout = 8.0

    port = find_free_port()
    channel = f"/dynbench/{os.getpid()}/{time.time_ns()}/cold"
    listen_ep = f"tcp/127.0.0.1:{port}"
    base = [
        os.path.abspath(args.exe),
        "--channel", channel,
        "--bytes", str(bytes_target),
        "--hz", str(hz),
    ]
    iox = os.path.abspath(args.iox)
    zenoh = os.path.abspath(args.zenoh)

    procs = {}
    try:
        print(
            f"[cold scenario] bytes={bytes_target} hz={hz} "
            f"channel={channel} tcp_port={port}",
            flush=True,
        )
        start_workers(procs, base, iox, zenoh, listen_ep)
        reader = procs["reader"]
        bridge = procs["bridge"]
        reader.command("phase", "idle")
        poll_reader_live(procs, 5.0, 1)

        init_quiet = quiet_check(
            procs, 0.35 if quick else 0.5, quiet_s, reader_live=True
        )
        if (
            init_quiet["bridge_converted"] != 0
            or init_quiet["bridge_sent"] != 0
            or init_quiet["bridge_cancelled"] != 0
            or init_quiet["bridge_last_sent_seq"] != 0
        ):
            raise BenchError(
                "bridge conversions/sends before any remote process: "
                f"{init_quiet}"
            )
        b_pre = bridge.status()
        if (
            b_pre["converted"] != 0
            or b_pre["sent"] != 0
            or b_pre["cancelled"] != 0
            or b_pre["last_sent_seq"] != 0
            or b_pre["active"] != 0
            or b_pre["dropped"] != 0
            or b_pre["errors"] != 0
        ):
            raise BenchError(
                "bridge not idle with zero conversions before cold sessions: "
                f"{b_pre}"
            )

        def launch_cold_session(index, prior_sent):
            launch_ns = time.monotonic_ns()
            remote = Proc(
                f"remote-cold-{index}",
                base + ["--role", "remote", "--zenoh", zenoh,
                        "--connect", listen_ep],
            )
            procs["remote"] = remote
            remote.wait_ready(8.0)
            join = remote.command("join")
            if not join.get("ok"):
                raise BenchError(f"cold session {index} join failed: {join}")
            st = wait_until(
                procs,
                lambda s: (
                    s["remote"]["session_received"] > 0
                    and s["bridge"]["sent"] > prior_sent
                    and s["bridge"]["active"] == 1
                ),
                join_timeout,
                f"cold session {index} first remote frame",
                poll_s=0.005,
            )
            first_callback_ns = st["remote"]["first_callback_ns"]
            launch_to_first_ms = (first_callback_ns - launch_ns) / 1e6
            if launch_to_first_ms <= 0:
                raise BenchError(
                    f"cold session {index} non-positive launch->first frame "
                    f"latency: callback_ns={first_callback_ns} "
                    f"launch_ns={launch_ns}"
                )
            require_active(st["bridge"], f"cold session {index}")
            rem = remote.status()
            if (
                rem["session_invalid"] != 0
                or rem["seq_mismatch"] != 0
                or rem["session_lost"] != 0
                or rem["session_duplicates"] != 0
                or rem["duplicates"] != 0
            ):
                raise BenchError(f"cold session {index} remote errors: {rem}")
            if (
                rem["session_first_seq"] <= 0
                or rem["session_received"]
                != rem["session_last_seq"] - rem["session_first_seq"] + 1
            ):
                raise BenchError(f"cold session {index} seq gap: {rem}")
            if rem["payload_max_bytes"] <= 0:
                raise BenchError(f"cold session {index} saw no payload: {rem}")
            if st["reader"]["invalid"] != 0 or st["reader"]["lost"] != 0:
                raise BenchError(f"cold session {index} reader errors: {st['reader']}")
            return remote, launch_to_first_ms, rem

        remote1, cold1_ms, rem1 = launch_cold_session(1, 0)
        bridge_active = bridge.status()
        require_active(bridge_active, "cold session 1 active check")
        remote1.quit()
        procs.pop("remote")
        wait_until(
            procs,
            lambda s: s["bridge"]["active"] == 0,
            join_timeout,
            "bridge inactive after cold session 1 exit",
            poll_s=0.02,
        )
        quiet1 = quiet_check(procs, settle_s, quiet_s, reader_live=True)
        if quiet1["bridge_converted"] <= 0:
            raise BenchError(f"bridge converted nothing in cold session 1: {quiet1}")

        prior_sent = bridge.status()["sent"]
        remote2, cold2_ms, rem2 = launch_cold_session(2, prior_sent)
        bridge_active2 = bridge.status()
        require_active(bridge_active2, "cold session 2 active check")
        remote2.quit()
        procs.pop("remote")
        wait_until(
            procs,
            lambda s: s["bridge"]["active"] == 0,
            join_timeout,
            "bridge inactive after cold session 2 exit",
            poll_s=0.02,
        )
        quiet2 = quiet_check(procs, settle_s, quiet_s, reader_live=True)
        if quiet2["bridge_converted"] <= quiet1["bridge_converted"]:
            raise BenchError(
                f"bridge did not convert after reconnect: {quiet1} -> {quiet2}"
            )

        final = final_snapshot(procs)
        w = final["writer"]
        r = final["reader"]
        b = final["bridge"]
        if w.get("loan_fail", 1) != 0:
            raise BenchError(f"cold zero-copy loan failures: {w}")
        if w.get("nonzero_loans", 1) != 0:
            raise BenchError(f"cold non-zero-copy loans: {w}")
        if w.get("write_fail", 1) != 0:
            raise BenchError(f"cold loaned writes failed: {w}")
        if w.get("sent", 0) <= 0:
            raise BenchError(f"cold writer sent no frames: {w}")
        if w.get("first_seq", 0) != 1:
            raise BenchError(f"cold writer seq must start at 1: {w}")
        if r.get("invalid", 1) != 0 or r.get("lost", 1) != 0:
            raise BenchError(f"cold local reader errors: {r}")
        if r.get("first_seq", 0) != 1:
            raise BenchError(f"cold local reader missing first frame (seq 1): {r}")
        if r.get("duplicates", 1) != 0:
            raise BenchError(f"cold local reader duplicates: {r}")
        if b.get("errors", 1) != 0:
            raise BenchError(f"cold bridge errors: {b}")
        if b.get("dropped", 1) != 0:
            raise BenchError(f"cold bridge drops under normal load: {b}")
        if b.get("converted", 0) <= 0 or b.get("sent", 0) <= 0:
            raise BenchError(f"cold bridge did not convert/send: {b}")
        if b.get("sent", 0) > b.get("converted", 0):
            raise BenchError(f"cold bridge sent exceeds converted: {b}")
        if b.get("converted", 0) != b.get("sent", 0) + b.get("cancelled", 0):
            raise BenchError(f"cold bridge converted != sent + cancelled: {b}")
        if quiet1["bridge_active"] != 0 or quiet2["bridge_active"] != 0:
            raise BenchError("bridge active in a cold quiet snapshot")

        print("  PASS cold smoke")
        print(
            "  cold launch->first frame: session1={:.1f}ms session2={:.1f}ms".format(
                cold1_ms, cold2_ms
            )
        )
        print(
            "  remote serialized payload: session1 avg={}B min={}B max={}B; "
            "session2 avg={}B min={}B max={}B".format(
                rem1["payload_avg_bytes"],
                rem1["payload_min_bytes"],
                rem1["payload_max_bytes"],
                rem2["payload_avg_bytes"],
                rem2["payload_min_bytes"],
                rem2["payload_max_bytes"],
            )
        )
        print(
            "  cold quiet windows: before converted={} sent={} active={}; "
            "after1 converted={} sent={} active={}; "
            "after2 converted={} sent={} active={}".format(
                init_quiet["bridge_converted"], init_quiet["bridge_sent"],
                init_quiet["bridge_active"],
                quiet1["bridge_converted"], quiet1["bridge_sent"],
                quiet1["bridge_active"],
                quiet2["bridge_converted"], quiet2["bridge_sent"],
                quiet2["bridge_active"],
            )
        )
        print(
            "  cold cancellation: before={} after1={} after2={} final={} "
            "last_sent_seq={}".format(
                init_quiet["bridge_cancelled"], quiet1["bridge_cancelled"],
                quiet2["bridge_cancelled"], b["cancelled"],
                b["last_sent_seq"],
            )
        )
        print(
            "  loss/invalid/errors: reader_lost={} reader_invalid={} "
            "reader_duplicates={} bridge_errors={} bridge_dropped={} "
            "writer_loan_fail={} write_fail={} nonzero_loans={}".format(
                r["lost"], r["invalid"], r["duplicates"], b["errors"],
                b["dropped"], w["loan_fail"], w["write_fail"],
                w["nonzero_loans"],
            )
        )
        return {
            "bytes": bytes_target,
            "hz": hz,
            "cold_session1_launch_to_first_ms": cold1_ms,
            "cold_session2_launch_to_first_ms": cold2_ms,
            "cold_session1_payload_avg_bytes": rem1["payload_avg_bytes"],
            "cold_session1_payload_min_bytes": rem1["payload_min_bytes"],
            "cold_session1_payload_max_bytes": rem1["payload_max_bytes"],
            "cold_session2_payload_avg_bytes": rem2["payload_avg_bytes"],
            "cold_session2_payload_min_bytes": rem2["payload_min_bytes"],
            "cold_session2_payload_max_bytes": rem2["payload_max_bytes"],
            "messages": {
                "writer_sent": w["sent"],
                "reader_received": r["received"],
                "bridge_converted": b["converted"],
                "bridge_sent": b["sent"],
                "bridge_cancelled": b["cancelled"],
                "bridge_last_sent_seq": b["last_sent_seq"],
                "bridge_dropped": b["dropped"],
            },
            "loss": {
                "reader_lost": r["lost"],
                "reader_invalid": r["invalid"],
                "reader_duplicates": r["duplicates"],
                "bridge_errors": b["errors"],
                "bridge_dropped": b["dropped"],
            },
            "bridge": b,
            "reader": r,
            "writer": w,
        }
    except Exception:
        cleanup_after_error(procs)
        raise
    finally:
        finish_procs(procs)


def default_hz(bytes_target):
    if bytes_target <= 4096:
        return 100
    if bytes_target <= 131072:
        return 60
    return 30


def main():
    parser = argparse.ArgumentParser(
        description="Multiprocess dynamic POD IPC + Zenoh PB bridge test"
    )
    parser.add_argument("--exe", required=True, help="dynamic_bench executable")
    parser.add_argument("--iox", required=True, help="iceoryx2 plugin .so")
    parser.add_argument("--zenoh", required=True, help="zenoh plugin .so")
    parser.add_argument("--quick", action="store_true", help="short CTest run")
    parser.add_argument("--bytes", type=int, default=None, help="frame size")
    parser.add_argument("--hz", type=int, default=None, help="publish rate")
    parser.add_argument(
        "--cold",
        action="store_true",
        help="run cold Zenoh session launch/exit/reconnect smoke",
    )
    parser.add_argument("extra", nargs="*", help=argparse.SUPPRESS)
    args = parser.parse_args()

    for path in (args.exe, args.iox, args.zenoh):
        if not os.path.exists(path):
            print(f"DYN_RESULT FAIL missing required path: {path}", flush=True)
            return 2

    started = time.monotonic()
    if args.cold:
        if args.bytes is not None:
            b = max(64, args.bytes)
            h = args.hz if args.hz is not None else default_hz(b)
        else:
            b = 256
            h = args.hz if args.hz is not None else 100
        try:
            results = [run_cold_smoke(args, b, max(1, h))]
        except Exception as exc:
            elapsed = time.monotonic() - started
            print(
                f"DYN_RESULT FAIL elapsed={elapsed:.2f}s reason={exc}",
                flush=True,
            )
            return 1
        elapsed = time.monotonic() - started
        print(
            f"DYN_RESULT PASS cold=True scenarios={len(results)} "
            f"elapsed={elapsed:.2f}s "
            f"summary={json.dumps(results, sort_keys=True)}",
            flush=True,
        )
        return 0

    scenarios = []
    if args.bytes is not None:
        b = max(64, args.bytes)
        h = args.hz if args.hz is not None else default_hz(b)
        scenarios = [(b, max(1, h))]
    elif args.quick:
        h = args.hz if args.hz is not None else 100
        scenarios = [(256, max(1, h))]
    else:
        defaults = [(256, 200), (65536, 100), (524288, 30)]
        scenarios = [
            (b, max(1, args.hz if args.hz is not None else h))
            for b, h in defaults
        ]

    results = []
    try:
        for i, (b, h) in enumerate(scenarios):
            results.append(run_scenario(args, i, b, h))
    except Exception as exc:
        elapsed = time.monotonic() - started
        print(
            f"DYN_RESULT FAIL elapsed={elapsed:.2f}s reason={exc}",
            flush=True,
        )
        return 1
    elapsed = time.monotonic() - started
    print(
        f"DYN_RESULT PASS scenarios={len(results)} elapsed={elapsed:.2f}s "
        f"summary={json.dumps(results, sort_keys=True)}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
