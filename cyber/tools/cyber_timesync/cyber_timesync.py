#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""One foreground supervisor per host. No Python dependencies outside stdlib."""

import argparse
import csv
import ctypes
import fcntl
import ipaddress
import math
import mmap
import os
from pathlib import Path
import platform
import pwd
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


PREFIX = Path(__file__).resolve().parents[1]
PRIVATE_BIN = PREFIX / "libexec/cyber"
SYSTEM_BIN = (Path("/usr/bin"), Path("/usr/sbin"))
if (PRIVATE_BIN / "cyber_ptp.py").is_file():
    sys.path.insert(0, str(PRIVATE_BIN))
from cyber_ptp import PtpSource, PTP_REF, STALE

RUN = Path(os.environ.get("CYBER_TIMESYNC_DIR") or "/run/cyber-timesync")
NS = 1_000_000_000
STOP = False
STOP_EVENT = threading.Event()
SYSTEM_SOCKET = Path("/run/chrony/chronyd.sock")


class Conflict(RuntimeError):
    """Do not retry or take over an externally owned resource."""


def load_config(path):
    # Intentionally limited to one level of unquoted YAML scalars.
    values = {}
    keys = {"enabled", "backend", "ptp_interface", "ptp_domain", "mode", "role", "master", "allow", "bind",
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
    if values.setdefault("backend", "chrony") not in ("chrony", "ptp_chrony"):
        raise ValueError("expected backend chrony or ptp_chrony")
    if values["backend"] == "ptp_chrony":
        if (values.get("role") != "client" or
                not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", values.get("ptp_interface", ""))):
            raise ValueError("ptp_chrony requires a client and ptp_interface")
        values["ptp_domain"] = int(values.get("ptp_domain", 0))
        if not 0 <= values["ptp_domain"] <= 127:
            raise ValueError("invalid ptp_domain")
    elif "ptp_interface" in values or "ptp_domain" in values:
        raise ValueError("PTP settings require backend ptp_chrony")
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


def executable(name, system=False):
    # Never fill a partial private installation with tools from another release.
    pair = ("chronyc", "chronyd") if name.startswith("chrony") else ("pmc", "ptp4l")
    bundled = not system and any((PRIVATE_BIN / tool).exists() for tool in pair)
    for directory in (PRIVATE_BIN,) if bundled else SYSTEM_BIN:
        path = directory / name
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    raise FileNotFoundError(f"{'private' if bundled else 'system'} {name} not installed")


def tool_output(path, option):
    try:
        return subprocess.check_output([path, option], timeout=2, text=True,
                                       stderr=subprocess.STDOUT)
    except subprocess.SubprocessError as exc:
        raise RuntimeError(f"cannot query {path} {option}") from exc


def validate_tools(cfg):
    external = cfg.get("system_owner") == "external"
    client = executable("chronyc", system=external)
    if external:
        # The host may have a patched daemon. Use the distribution client
        # and validate the actual tracking response, not a release whitelist.
        print(f"external: {client} (read-only)", flush=True)
        return
    daemon = executable("chronyd")
    versions = [tool_output(tool, "-v") for tool in (daemon, client)]
    tags = [re.search(r"\bversion (\S+)", v) for v in versions]
    if not all(tags) or tags[0][1] != tags[1][1]:
        raise RuntimeError("chronyd and chronyc must be a matching pair")
    print(f"managed: {daemon} + {client} ({tags[0][1]})", flush=True)
    if cfg["backend"] == "ptp_chrony" and (
            "+REFCLOCK" not in versions[0] or "selectopts" not in tool_output(client, "help")):
        raise RuntimeError("hybrid needs Chrony SOCK refclock and chronyc selectopts")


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
        if cfg["backend"] == "ptp_chrony":
            # Start on NTP. Feed only validated samples and leave the NTP
            # source online while PTP is preferred.
            lines.append(f"refclock SOCK {private}/ptp.sock refid PTP poll 0 "
                         "filter 1 precision 1e-6 delay 0.00025 prefer noselect")
        if step and cfg["step_on_start"]:
            lines.append("makestep 0.1 1")
    (private / "chrony.conf").write_text("\n".join(lines) + "\n")
    return args


def clock_writers(exclude_pid=None, proc=Path("/proc"), ptp_pid=None):
    for entry in proc.glob("[0-9]*/comm"):
        if entry.parent.name in (str(exclude_pid), str(ptp_pid)):
            continue
        try:
            name = entry.read_text(errors="replace").strip()
            if name == "chronyd":
                args = entry.with_name("cmdline").read_bytes().split(b"\x00")
                if b"-x" in args or b"-Q" in args:
                    continue
            elif name not in ("ntpd", "ntpdate", "run_ntpd.sh", "systemd-timesyn",
                              "phc2sys", "ptp4l", "ts2phc", "timemaster", "ptpd", "ptpd2"):
                continue
            yield name
        except (FileNotFoundError, ProcessLookupError):
            continue


def check_owner(cfg, child=None, ptp=None):
    if cfg["mode"] != "system":
        return
    exclude = {"ptp_pid": ptp.child.pid} if ptp and ptp.child else {}
    writers = list(clock_writers(child.pid if child else None, **exclude))
    if cfg["system_owner"] == "external":
        if cfg["backend"] == "ptp_chrony" and "ptp4l" in writers:
            writers.remove("ptp4l")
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


def report(cfg, row, wall_ns, ptp_locked=False):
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
    ptp = cfg["backend"] == "ptp_chrony" and (ref.upper(), source) == PTP_REF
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
    elif ptp and (not ptp_locked or age >= STALE):
        state = "holdover"
    elif (local and ref.upper() != "7F7F0101") or (not local and not ptp and source != cfg["master"]):
        state = "fault"
    elif not local and (stamp == 0 or round(stamp * NS) > wall_ns + offset + NS):
        state = "fault"
    elif age >= cfg["sync_timeout_ms"] * 1000000:
        state = "holdover"
    elif error_ns > cfg["limit_ns"]:
        state = "syncing"
    return state, offset, round(freq * 1000), math.ceil(skew * 1000), error_ns, age


def source_name(cfg, row):
    if cfg["role"] == "master":
        return "local"
    if cfg["backend"] == "ptp_chrony":
        if (row[0].upper(), row[1]) == PTP_REF:
            return "ptp"
        return "ntp_fallback" if row[1] == cfg["master"] else "none"
    return "ntp" if row[1] == cfg["master"] else "none"


_SHM_MAGIC = 0x4D535443  # "CTSM" little-endian
_SHM_VERSION = 1
_SHM_SIZE = 128
_SHM_BODY_STRUCT = struct.Struct("<BBBBIqqqqqqqqqQ3Q")
_SHM_HEADER_STRUCT = struct.Struct("<II")
_SHM_MODE_MAP = {"system": 0, "virtual": 1}
_SHM_STATE_MAP = {"unsynced": 0, "syncing": 1, "locked": 2, "holdover": 3, "fault": 4}
_SHM_SOURCE_MAP = {"none": 0, "local": 1, "ntp": 2, "ptp": 3, "ntp_fallback": 4}
_SHM_HANDLE = {"path": None, "fd": None, "mm": None, "seq_cell": None, "seq": 0}
_LIBC = ctypes.CDLL(None, use_errno=True)
_SYS_MEMBARRIER = {"x86_64": 324, "aarch64": 283}.get(platform.machine())
_MEMBARRIER_CMD_GLOBAL = 1


def _full_memory_barrier(mm):
    """Issue a cross-core full memory barrier for seqlock ordering (x86_64 & ARM64)."""
    if _SYS_MEMBARRIER is not None:
        if _LIBC.syscall(_SYS_MEMBARRIER, _MEMBARRIER_CMD_GLOBAL, 0) == 0:
            return
    try:
        mm.flush()
    except OSError:
        pass


def _close_shm(mark_unsynced=False):
    mm = _SHM_HANDLE["mm"]
    fd = _SHM_HANDLE["fd"]
    seq_cell = _SHM_HANDLE["seq_cell"]
    if mm is not None:
        try:
            if mark_unsynced and seq_cell is not None:
                seq = (_SHM_HANDLE["seq"] + 2) if _SHM_HANDLE["seq"] else 2
                seq_cell.value = seq - 1
                _full_memory_barrier(mm)
                mm[17] = 0  # state = kUnsynced
                _full_memory_barrier(mm)
                seq_cell.value = seq
                _SHM_HANDLE["seq"] = seq
        except OSError:
            pass
        # Release ctypes buffer view before closing mmap to avoid BufferError.
        _SHM_HANDLE["seq_cell"] = None
        del seq_cell
        try:
            mm.close()
        except OSError:
            pass
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass
    _SHM_HANDLE["path"] = None
    _SHM_HANDLE["fd"] = None
    _SHM_HANDLE["mm"] = None
    _SHM_HANDLE["seq_cell"] = None


def _ensure_shm():
    target = RUN / "status.shm"
    if _SHM_HANDLE["mm"] is not None and _SHM_HANDLE["path"] == target:
        return _SHM_HANDLE["mm"], _SHM_HANDLE["seq_cell"]
    _close_shm(mark_unsynced=False)
    # Create a fresh preallocated 128B file and atomically replace target so
    # active readers never hit SIGBUS from in-place truncation or TOCTOU links.
    tmp_path = RUN / f".status.shm.{os.getpid()}.{time.monotonic_ns()}.tmp"
    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(tmp_path, flags, 0o644)
    try:
        os.fchmod(fd, 0o644)
        try:
            os.posix_fallocate(fd, 0, _SHM_SIZE)
        except (AttributeError, OSError):
            os.write(fd, b"\x00" * _SHM_SIZE)
        os.fsync(fd)
        mm = mmap.mmap(fd, _SHM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        seq_cell = ctypes.c_uint64.from_buffer(mm, 8)
        _SHM_HEADER_STRUCT.pack_into(mm, 0, _SHM_MAGIC, _SHM_VERSION)
        seq_cell.value = 0
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    _SHM_HANDLE["path"] = target
    _SHM_HANDLE["fd"] = fd
    _SHM_HANDLE["mm"] = mm
    _SHM_HANDLE["seq_cell"] = seq_cell
    _SHM_HANDLE["seq"] = 0
    return mm, seq_cell


def _publish_shm(cfg, mono, wall, result, source, timeout_ns):
    state, offset, freq, skew, error, age = result
    mm, seq_cell = _ensure_shm()
    seq = _SHM_HANDLE["seq"] + 2
    seq_cell.value = seq - 1
    _full_memory_barrier(mm)
    _SHM_HEADER_STRUCT.pack_into(mm, 0, _SHM_MAGIC, _SHM_VERSION)
    flags = 1 if cfg["backend"] == "ptp_chrony" else 0
    _SHM_BODY_STRUCT.pack_into(
        mm,
        16,
        _SHM_MODE_MAP.get(cfg["mode"], 0),
        _SHM_STATE_MAP.get(state, 4),
        _SHM_SOURCE_MAP.get(source, 0),
        int(cfg["role"] == "master"),
        flags,
        mono,
        wall,
        offset,
        freq,
        skew,
        error,
        cfg["limit_ns"],
        age,
        timeout_ns,
        os.getpid(),
        0,
        0,
        0,
    )
    _full_memory_barrier(mm)
    seq_cell.value = seq
    _SHM_HANDLE["seq"] = seq


def _clear_status():
    _close_shm(mark_unsynced=True)
    (RUN / "status.shm").unlink(missing_ok=True)
    (RUN / "status").unlink(missing_ok=True)


def publish(cfg, mono, wall, result, source):
    state, offset, freq, skew, error, age = result
    timeout_ns = cfg["sync_timeout_ms"] * 1000000
    fields = ("CTS1", cfg["mode"], state, int(cfg["role"] == "master"),
              mono, wall, offset, freq, skew, error, cfg["limit_ns"], age,
              timeout_ns)
    if cfg["backend"] == "ptp_chrony":
        timeout_ns = min(timeout_ns, STALE) if source == "ptp" else timeout_ns
        fields = ("CTS2", *fields[1:-1], timeout_ns, source)
    _publish_shm(cfg, mono, wall, result, source, timeout_ns)
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=RUN, delete=False) as f:
            tmp_name = f.name
            f.write(" ".join(map(str, fields)) + "\n")
            os.fchmod(f.fileno(), 0o644)
        os.replace(tmp_name, RUN / "status")
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def track(cfg, sock, child, ptp):
    client = executable("chronyc", system=cfg.get("system_owner") == "external")
    cmd = [client, "-n", "-c", "-h", str(sock), "tracking"]
    last = None
    previous = None
    failures = 0
    while not STOP:
        if child is not None and child.poll() is not None:
            raise RuntimeError(f"chronyd exited with code {child.returncode}")
        check_owner(cfg, child, ptp)
        check_master_port(cfg, running=True)
        ptp_locked = ptp.update(client) if ptp else False
        source = "none"
        before = time.monotonic_ns()
        try:
            output = subprocess.check_output(cmd, timeout=0.8, text=True,
                                             stderr=subprocess.DEVNULL)
            wall = time.time_ns()
            mono = time.monotonic_ns()
            row = next(csv.reader([output.strip()]))
            result = report(cfg, row, wall, ptp_locked)
            source = source_name(cfg, row)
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
                raise RuntimeError(f"invalid tracking from {client} via {sock}: {exc}") from exc
            result = ("fault", 0, 0, 0, 0, 0)
            mono, wall = time.monotonic_ns(), time.time_ns()
        publish(cfg, mono, wall, result, source)
        if last != (result[0], source):
            print(f"{cfg['mode']} {result[0]} source={source} "
                  f"offset_ns={result[1]} error_ns={result[4]}", flush=True)
            last = result[0], source
        STOP_EVENT.wait(0.5)


def shutdown(*_):
    global STOP
    STOP = True
    STOP_EVENT.set()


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
        _clear_status()
        # Serialize managed supervisors even with different runtime paths.
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as owner:
            if cfg.get("system_owner") == "cyber":
                if os.geteuid() != 0:
                    raise RuntimeError("managed system mode requires root")
                owner.bind("\0cyber-timesync-system")
            run_service(cfg, private)


def spawn(args):
    parent = os.getpid()

    def stop_with_parent():
        # Linux PR_SET_PDEATHSIG, including parent death during fork.
        if ctypes.CDLL(None).prctl(1, signal.SIGTERM, 0, 0, 0) or os.getppid() != parent:
            os._exit(1)

    return subprocess.Popen(args, preexec_fn=stop_with_parent)


def stop_child(child):
    if child and child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def run_service(cfg, private):
    attempt = 0
    first_start = True
    while not STOP:
        check_owner(cfg)
        check_master_port(cfg, running=False)
        child = None
        ptp = PtpSource(cfg, private, executable, spawn) if cfg["backend"] == "ptp_chrony" else None
        start = time.monotonic()
        try:
            if cfg.get("system_owner") == "external":
                sock = SYSTEM_SOCKET
                print(f"reusing {sock} (read-only)", flush=True)
            else:
                sock = private / "control.sock"
                args = chrony_args(cfg, private, first_start)
                first_start = False
                child = spawn(args)
                # Avoid reporting a startup fault before the socket exists.
                for _ in range(20):
                    if STOP or sock.exists() or child.poll() is not None:
                        break
                    time.sleep(0.025)
            track(cfg, sock, child, ptp)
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
            _clear_status()
            stop_child(child)
            if ptp:
                stop_child(ptp.child)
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
    validate_tools(cfg)
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    supervise(cfg)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as error:
        sys.exit(f"cyber_timesync: {error}")
