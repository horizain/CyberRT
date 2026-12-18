# SPDX-License-Identifier: Apache-2.0
"""Hardware PTP input for a Chrony SOCK refclock. Linux, Python 3.8+."""

import ctypes
import fcntl
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time


NS = 1_000_000_000
STALE = 3 * NS
MAX_OFFSET = 100_000  # ns, PHC vs grandmaster
REQUIRED = 3
PTP_REF = ("50545000", "PTP")


def phc_device(interface):
    # SIOCETHTOOL / ETHTOOL_GET_TS_INFO. Never infer the PHC number from
    # the interface name, or assume that /dev/ptp0 belongs to this NIC.
    info = (ctypes.c_uint32 * 11)(0x41)
    req = struct.pack("@16sP16x", interface.encode("ascii"), ctypes.addressof(info))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        fcntl.ioctl(sock, 0x8946, req)
    # SOF_TIMESTAMPING_{TX_HARDWARE,RX_HARDWARE,RAW_HARDWARE}
    if (info[1] & 0x45) != 0x45 or info[2] >= 2**31:
        raise ValueError(f"no hardware TX/RX timestamps and PHC on {interface}")
    return f"/dev/ptp{info[2]}"


def read_phc(device):
    # Linux FD_TO_CLOCKID. Bound the userspace cross-timestamp uncertainty
    # by keeping the shortest non-negative CLOCK_REALTIME bracket.
    fd = os.open(device, os.O_RDONLY | os.O_CLOEXEC)
    try:
        clock_id = (~fd << 3) | 3
        samples = []
        for _ in range(5):
            before = time.time_ns()
            phc = time.clock_gettime_ns(clock_id)
            after = time.time_ns()
            if 0 <= after - before <= 50_000:
                samples.append((after - before, (before + after) // 2, phc))
        if not samples:
            raise ValueError("slow PHC cross timestamp")
        _, wall, phc = min(samples)
        return wall, phc
    finally:
        os.close(fd)


def measurement(output, interface, device):
    # pmc prints one key per line. Reject ambiguous multi-port responses.
    fields = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        key, value = parts
        if key in fields:
            raise ValueError("ambiguous pmc response")
        fields[key] = value
    if (fields["interface"] != interface or fields["timestamping"] != "HARDWARE"
            or fields["portState"] not in ("SLAVE", "CLIENT")
            or fields["gmPresent"] != "true" or fields["ptpTimescale"] != "1"
            or fields["currentUtcOffsetValid"] != "1"
            or fields["leap59"] != "0" or fields["leap61"] != "0"):
        raise ValueError("PTP port, GM or UTC not ready")
    utc = int(fields["currentUtcOffset"])
    ingress = int(fields["ingress_time"])
    if not 0 < utc < 128 or abs(int(fields["master_offset"])) > MAX_OFFSET:
        raise ValueError("invalid UTC offset or excessive PTP offset")
    wall, phc = read_phc(device)
    if ingress <= 0 or not 0 <= phc - ingress < STALE:
        raise ValueError("stale PTP sync message")
    return (fields["gmIdentity"], utc), ingress, wall, phc - utc * NS - wall


def feed(path, wall, delta):
    # Chrony's native struct sock_sample (refclock_sock.c).
    sample = struct.pack("@lldiiii", wall // NS, wall % NS // 1000,
                         delta / NS, 0, 0, 0, 0x534F434B)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        sock.sendto(sample, str(path))


class PtpSource:
    """Own ptp4l only with explicit system ownership. Never run phc2sys."""

    def __init__(self, cfg, private, executable, spawn):
        self.interface = cfg["ptp_interface"]
        self.domain = str(cfg["ptp_domain"])
        self.private = private
        self.managed = cfg.get("system_owner") == "cyber"
        self.read_only = cfg.get("system_owner") == "external"
        # linuxptp 4.4 rejects GET PORT_PROPERTIES_NP on the RO socket.
        # We send only GET requests, on the full management socket.
        self.uds = private / "ptp.rw" if self.managed else Path("/run/ptp4l")
        self.executable = executable
        self.spawn = spawn
        self.child = None
        self.next_start = 0
        self.identity = None
        self.ingress = 0
        self.last_sync = 0
        self.fresh = 0
        self.locked = False
        self.error = None

    def sample(self):
        device = phc_device(self.interface)
        pmc = self.executable("pmc")
        if self.managed:
            if self.child and self.child.poll() is not None:
                self.child = None
                self.next_start = time.monotonic() + 5
                raise ValueError("ptp4l exited")
            if not self.child:
                if time.monotonic() < self.next_start:
                    raise ValueError("waiting to restart ptp4l")
                # Do not join another domain listener with SO_REUSEADDR.
                for port in (319, 320):
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                        probe.bind(("0.0.0.0", port))
                self.child = self.spawn([self.executable("ptp4l"), "-H", "-s", "-4",
                                         "-i", self.interface, "-p", device,
                                         "--domainNumber", self.domain,
                                         "--uds_address", str(self.uds),
                                         "--uds_ro_address", str(self.private / "ptp.ro"), "-q", "-m"])
        if not self.uds.is_socket():
            raise ValueError("ptp4l management socket unavailable")
        cmd = [pmc, "-u", "-b", "0", "-d", self.domain, "-s", str(self.uds),
               "-i", str(self.private / "pmc.sock"), "GET PORT_PROPERTIES_NP",
               "GET TIME_STATUS_NP", "GET TIME_PROPERTIES_DATA_SET"]
        output = subprocess.check_output(cmd, timeout=0.4, text=True,
                                         stderr=subprocess.DEVNULL)
        return measurement(output, self.interface, device)

    def update(self, chronyc):
        was_locked = self.locked
        try:
            identity, ingress, wall, delta = self.sample()
            now = time.monotonic_ns()
            if self.identity != identity or ingress < self.ingress or now - self.last_sync >= STALE:
                self.fresh = 0
            if ingress != self.ingress:
                self.last_sync = now
                self.fresh = min(REQUIRED, self.fresh + 1)
            elif now - self.last_sync >= STALE:
                # A stopped PHC can otherwise make stale ingress look fresh.
                raise ValueError("PTP ingress did not advance")
            self.identity, self.ingress = identity, ingress
            if not self.read_only:
                feed(self.private / "ptp.sock", wall, delta)
            self.locked = self.fresh >= REQUIRED
            error = None
        except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
            self.fresh = 0
            self.locked = False
            error = str(exc)
        if error != self.error:
            self.error = error
            print(f"PTP unavailable: {error}" if error else "PTP samples restored",
                  file=sys.stderr, flush=True)
        if was_locked != self.locked and not self.read_only:
            # Only ever issue commands to the private chronyd. Keep NTP warm.
            option = "-noselect" if self.locked else "+noselect"
            cmd = [chronyc, "-n", "-h", str(self.private / "control.sock")]
            try:
                for change in (f"selectopts PTP {option}", "reselect"):
                    subprocess.run(cmd + [change], check=True, timeout=0.5,
                                   stdout=subprocess.DEVNULL)
            except (OSError, subprocess.SubprocessError) as exc:
                raise RuntimeError("cannot change private PTP selection") from exc
        return self.locked
