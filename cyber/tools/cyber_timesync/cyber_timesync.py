#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""One foreground supervisor per host. No Python dependencies outside stdlib."""

import argparse
import csv
import ctypes
import fcntl
import ipaddress
import math
import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import sys
import tempfile
import time


PREFIX = Path(__file__).resolve().parents[1]
RUN = Path(os.environ.get("CYBER_TIMESYNC_DIR") or "/run/cyber-timesync")
NS = 1_000_000_000
STOP = False
SYSTEM_SOCKET = Path("/run/chrony/chronyd.sock")


class Conflict(RuntimeError):
    """Do not retry or take over an externally owned resource."""


def load_config(path):
    # Intentionally limited to one level of unquoted YAML scalars.
    values = {}
    keys = {"enabled", "backend", "mode", "role", "master", "allow", "bind",
            "port", "system_owner", "max_uncertainty_ms", "sync_timeout_ms", "step_on_start", "profile"}
    lines = [s.split("#", 1)[0].rstrip() for s in path.read_text().splitlines()]
    lines = [s for s in lines if s]
    if not lines or lines[0] != "time_sync:":
        raise ValueError("expected time_sync: section")
    for line in lines[1:]:
        key, sep, value = line.strip().partition(":")
        if (not sep or not line.startswith("  ") or key not in keys
                or key in values or not value.strip()):
            raise ValueError(f"bad or duplicate setting: {line}")
        values[key] = value.strip()
    for key in ("enabled", "step_on_start"):
        flag = values.get(key, "false")
        if flag not in ("true", "false"):
            raise ValueError(f"{key} must be true or false")
        values[key] = flag == "true"
    if values.get("backend", "chrony") != "chrony":
        raise ValueError("expected backend chrony")
    if values.get("mode") not in ("system", "virtual"):
        raise ValueError("expected system or virtual mode")
    if values["mode"] == "system":
        if values.setdefault("system_owner", "external") not in ("external", "cyber"):
            raise ValueError("expected system_owner external or cyber")
        if values["system_owner"] == "external" and values.get("role") != "client":
            raise ValueError("external chronyd requires a client")
    elif "system_owner" in values:
        raise ValueError("system_owner requires system mode")
    if values["step_on_start"] and (values.get("system_owner") != "cyber"
                                   or values.get("role") != "client"):
        raise ValueError("step_on_start requires a CyberRT-managed system client")
    values.setdefault("profile", "standard")
    if values["profile"] not in ("standard", "lan"):
        raise ValueError("expected standard or lan profile")
    if values["profile"] == "lan" and values.get("role") != "client":
        raise ValueError("lan profile requires a client")
    if values["profile"] == "lan" and values.get("system_owner") == "external":
        raise ValueError("configure LAN polling on the external chronyd")
    if values.get("role") == "client":
        values["master"] = str(ipaddress.IPv4Address(values.get("master", "")))
        if "allow" in values or "bind" in values:
            raise ValueError("allow and bind are master-only")
    elif values.get("role") == "master":
        values["allow"] = str(ipaddress.IPv4Network(values.get("allow", "")))
        values["bind"] = str(ipaddress.IPv4Address(values.get("bind", "")))
        if "master" in values:
            raise ValueError("master address is client-only")
    else:
        raise ValueError("expected client or master role")
    for key, default, lower, upper in (("port", 123, 1, 65535),
                                       ("sync_timeout_ms", 10000, 1000, 86400000)):
        values[key] = int(values.get(key, default))
        if not lower <= values[key] <= upper:
            raise ValueError(f"invalid {key}")
    limit = float(values.get("max_uncertainty_ms", 5))
    if not 0.000001 <= limit <= 1000:
        raise ValueError("invalid max_uncertainty_ms")
    values["limit_ns"] = round(limit * 1e6)
    return values


def executable(name):
    for directory in (PREFIX / "libexec/cyber", Path("/usr/sbin"), Path("/usr/bin")):
        path = directory / name
        if os.access(path, os.X_OK):
            return str(path)
    raise FileNotFoundError(f"{name} not installed")


def chrony_args(cfg, private, step):
    if cfg["mode"] == "system" and cfg.get("system_owner") != "cyber":
        raise Conflict("cannot start a read-only system client as a clock writer")
    args = [executable("chronyd"), "-d", "-4", "-f", str(private / "chrony.conf")]
    if cfg["mode"] == "virtual":
        args += ["-x", "-U"]
    lines = ["cmdport 0", f"bindcmdaddress {private}/control.sock",
             f"pidfile {private}/chronyd.pid", f"user {pwd.getpwuid(os.getuid()).pw_name}"]
    if cfg["role"] == "master":
        lines += ["local stratum 10", f"port {cfg['port']}",
                  f"bindaddress {cfg['bind']}", f"allow {cfg['allow']}"]
    else:
        polling = "minpoll 0 maxpoll 1"
        if cfg["profile"] == "lan":
            # Private low-RTT links only. Keep short bursts of queueing out of
            # the servo, without treating small USB jitter as a source outage.
            polling = ("minpoll -3 maxpoll -3 xleave filter 7 "
                       "maxdelay 0.004 maxdelaydevratio 50")
        lines += ["port 0", "minsamples 4",
                  f"server {cfg['master']} port {cfg['port']} iburst {polling}"]
        if step and cfg["step_on_start"]:
            lines.append("makestep 0.1 1")
    (private / "chrony.conf").write_text("\n".join(lines) + "\n")
    return args


def clock_writers(exclude_pid=None, proc=Path("/proc")):
    for entry in proc.glob("[0-9]*/comm"):
        if entry.parent.name == str(exclude_pid):
            continue
        try:
            name = entry.read_text(errors="replace").strip()
            if name == "chronyd":
                args = entry.with_name("cmdline").read_bytes().split(b"\x00")
                if b"-x" in args or b"-Q" in args:
                    continue
            elif name not in ("ntpd", "ntpdate", "run_ntpd.sh", "systemd-timesyn",
                              "phc2sys", "ptp4l"):
                continue
            yield name
        except (FileNotFoundError, ProcessLookupError):
            continue


def check_owner(cfg, child=None):
    if cfg["mode"] != "system":
        return
    writers = list(clock_writers(child.pid if child else None))
    if cfg["system_owner"] == "external":
        if writers != ["chronyd"] or not SYSTEM_SOCKET.is_socket():
            raise Conflict(f"expected one system chronyd at {SYSTEM_SOCKET}, found {writers}")
    elif writers:
        raise Conflict("system clock already managed by " + ", ".join(writers))


def check_master_port(cfg, running):
    if cfg["role"] != "master":
        return
    address, port = cfg["bind"], cfg["port"]
    if not running:
        # chronyd enables SO_REUSEPORT, allowing two servers to
        # silently share requests. Probe without either reuse option.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.bind((address, port))
            except OSError as exc:
                raise Conflict(f"cannot reserve UDP {address}:{port}: {exc}") from exc
        return
    # Detect another server joining the port after the probe. chronyd uses -4.
    local = int.from_bytes(socket.inet_aton(address), sys.byteorder)
    matches = []
    with open("/proc/net/udp") as table:
        next(table)
        for line in table:
            fields = line.split()
            addr, number = (int(v, 16) for v in fields[1].split(":"))
            if number == port and (not local or addr in (0, local)):
                matches.append(addr)
    if matches != [local]:
        raise Conflict(f"expected exclusive UDP listener on {address}:{port}")


def report(cfg, row, wall_ns):
    # chronyc -n -c tracking reports current_correction (NTP minus raw
    # system time), not Last offset. Frequency is positive for a fast clock.
    if len(row) != 14:
        raise ValueError("unexpected chronyc tracking columns")
    ref, source, stratum, stamp, correction, _, _, freq, _, skew, delay, dispersion, _, leap = row
    nums = [float(v) for v in (stamp, correction, freq, skew, delay, dispersion)]
    if not all(math.isfinite(v) for v in nums):
        raise ValueError("non-finite tracking report")
    stamp, correction, freq, skew, delay, dispersion = nums
    if skew < 0 or dispersion < 0 or stamp < 0:
        raise ValueError("bad tracking report")
    local = cfg["role"] == "master"
    offset = round(correction * NS)
    age = 0 if local else max(0, wall_ns + offset - round(stamp * NS))
    error = dispersion + abs(delay) / 2
    if cfg["mode"] == "system":
        error += abs(correction)
    error_ns = math.ceil(error * NS)
    state = "locked"
    if not 1 <= int(stratum) <= 15 or leap not in ("Normal", "Insert second", "Delete second"):
        state = "syncing"
        age = 0
    elif (local and ref.upper() != "7F7F0101") or (not local and source != cfg["master"]):
        state = "fault"
    elif not local and (stamp == 0 or round(stamp * NS) > wall_ns + offset + NS):
        state = "fault"
    elif age >= cfg["sync_timeout_ms"] * 1000000:
        state = "holdover"
    elif error_ns > cfg["limit_ns"]:
        state = "syncing"
    return state, offset, round(freq * 1000), math.ceil(skew * 1000), error_ns, age


def publish(cfg, mono, wall, result):
    state, offset, freq, skew, error, age = result
    fields = ("CTS1", cfg["mode"], state, int(cfg["role"] == "master"),
              mono, wall, offset, freq, skew, error, cfg["limit_ns"], age,
              cfg["sync_timeout_ms"] * 1000000)
    with tempfile.NamedTemporaryFile(mode="w", dir=RUN, delete=False) as f:
        f.write(" ".join(map(str, fields)) + "\n")
        os.fchmod(f.fileno(), 0o644)
    os.replace(f.name, RUN / "status")


def track(cfg, sock, child):
    cmd = [executable("chronyc"), "-n", "-c", "-h", str(sock), "tracking"]
    last = None
    previous = None
    failures = 0
    while not STOP:
        if child is not None and child.poll() is not None:
            raise RuntimeError(f"chronyd exited with code {child.returncode}")
        check_owner(cfg, child)
        check_master_port(cfg, running=True)
        before = time.monotonic_ns()
        try:
            output = subprocess.check_output(cmd, timeout=0.8, text=True,
                                             stderr=subprocess.DEVNULL)
            wall = time.time_ns()
            mono = time.monotonic_ns()
            result = report(cfg, next(csv.reader([output.strip()])), wall)
            if mono - before > NS // 10:
                raise ValueError("slow tracking query")
            if previous is not None and abs(wall - mono - previous) > 2_000_000:
                # Discard the old -x frequency/offset model on external steps.
                if cfg["mode"] == "virtual":
                    raise RuntimeError("system time jumped, restarting virtual clock")
                result = ("syncing", 0, 0, 0, 0, 0)
            previous = wall - mono
            failures = 0
        except (subprocess.SubprocessError, ValueError, csv.Error) as exc:
            failures += 1
            if failures >= 6:
                raise RuntimeError("cannot query chronyd") from exc
            result = ("fault", 0, 0, 0, 0, 0)
            mono, wall = time.monotonic_ns(), time.time_ns()
        publish(cfg, mono, wall, result)
        if last != result[0]:
            print(f"{cfg['mode']} {result[0]} offset_ns={result[1]} error_ns={result[4]}",
                  flush=True)
            last = result[0]
        time.sleep(0.5)


def shutdown(*_):
    global STOP
    STOP = True


def supervise(cfg):
    private = RUN / "chrony"
    if (not RUN.is_absolute() or len(os.fsencode(private)) > 90 or
            any(c.isspace() for c in str(private))):
        raise ValueError("use a short absolute runtime path without whitespace")
    for directory in (RUN, private):
        directory.mkdir(mode=0o755 if directory == RUN else 0o700, exist_ok=True)
        if (directory.is_symlink() or directory.stat().st_uid != os.geteuid()
                or directory.stat().st_mode & 0o022):
            raise RuntimeError(f"unsafe runtime directory: {directory}")
    with (private / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        (RUN / "status").unlink(missing_ok=True)
        # Serialize managed supervisors even with different runtime paths.
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as owner:
            if cfg.get("system_owner") == "cyber":
                if os.geteuid() != 0:
                    raise RuntimeError("managed system mode requires root")
                owner.bind("\0cyber-timesync-system")
            run_service(cfg, private)


def run_service(cfg, private):
    attempt = 0
    first_start = True
    while not STOP:
        check_owner(cfg)
        check_master_port(cfg, running=False)
        child = None
        start = time.monotonic()
        try:
            if cfg.get("system_owner") == "external":
                sock = SYSTEM_SOCKET
                print(f"reusing {sock} (read-only)", flush=True)
            else:
                sock = private / "control.sock"
                args = chrony_args(cfg, private, first_start)
                first_start = False
                parent = os.getpid()

                def stop_with_parent():
                    # Linux PR_SET_PDEATHSIG, including parent death during fork.
                    if ctypes.CDLL(None).prctl(1, signal.SIGTERM, 0, 0, 0) or os.getppid() != parent:
                        os._exit(1)

                child = subprocess.Popen(args, preexec_fn=stop_with_parent)
                # Avoid reporting a startup fault before the socket exists.
                for _ in range(20):
                    if STOP or sock.exists() or child.poll() is not None:
                        break
                    time.sleep(0.025)
            track(cfg, sock, child)
        except Conflict:
            raise
        except RuntimeError as exc:
            print(exc, file=sys.stderr, flush=True)
            if time.monotonic() - start > 60:
                attempt = 0
            attempt += 1
            if attempt > 3:
                raise
        finally:
            (RUN / "status").unlink(missing_ok=True)
            if child and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        if not STOP:
            time.sleep(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    default = Path(os.getenv("CYBER_PATH", PREFIX / "share")) / "conf/time_sync.yaml"
    parser.add_argument("--config", type=Path, default=default)
    args = parser.parse_args()
    cfg = load_config(args.config)
    if not cfg["enabled"]:
        print("time_sync disabled")
        return
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    supervise(cfg)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as error:
        sys.exit(f"cyber_timesync: {error}")
