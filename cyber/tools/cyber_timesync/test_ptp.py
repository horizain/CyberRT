#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""No PHC, clock privileges, or external time servers are required."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import cyber_ptp as ptp
import cyber_timesync as sync

BIN = Path(sys.argv.pop(1)).resolve()
TOOLS = BIN.parent / "libexec/cyber"

PMC = """sending: GET PORT_PROPERTIES_NP
    000000.fffe.000000-1 seq 0 RESPONSE MANAGEMENT PORT_PROPERTIES_NP
        portIdentity 000000.fffe.000000-1
        portState SLAVE
        timestamping HARDWARE
        interface eth1
    000000.fffe.000000-0 seq 1 RESPONSE MANAGEMENT TIME_STATUS_NP
        master_offset -120
        ingress_time 1036999999999
        gmPresent true
        gmIdentity aabbcc.fffe.112233
    000000.fffe.000000-0 seq 2 RESPONSE MANAGEMENT TIME_PROPERTIES_DATA_SET
        currentUtcOffset 37
        leap61 0
        leap59 0
        currentUtcOffsetValid 1
        ptpTimescale 1
"""


class HybridTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="ptp-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "client.yaml"
        self.template = ("time_sync:\n  enabled: true\n  mode: virtual\n"
                         "  role: client\n  master: 127.0.0.1\n"
                         "  backend: ptp_chrony\n  ptp_interface: eth1\n")
        self.file.write_text(self.template)
        self.cfg = sync.load_config(self.file)

    def test_config(self):
        self.assertEqual(self.cfg["ptp_domain"], 0)
        for template in (self.template.replace("eth1", "../../dev/ptp0"),
                         self.template.replace("ptp_chrony", "chrony"),
                         self.template.replace("client", "master"),
                         self.template + "  ptp_domain: 128\n"):
            self.file.write_text(template)
            with self.assertRaises(ValueError):
                sync.load_config(self.file)

    @patch.object(ptp, "read_phc", return_value=(1000 * ptp.NS, 1037 * ptp.NS + 99))
    def test_hardware_lock_timescale_and_freshness(self, read):
        self.assertEqual(ptp.measurement(PMC, "eth1", "/dev/ptp7")[-1], 99)
        for bad in ("portState LISTENING", "timestamping SOFTWARE", "interface eth2",
                    "master_offset -100001", "gmPresent false", "ingress_time 1",
                    "ptpTimescale 0", "currentUtcOffsetValid 0", "leap61 1"):
            key = bad.split()[0]
            old = next(line.strip() for line in PMC.splitlines() if line.strip().startswith(key))
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ptp.measurement(PMC.replace(old, bad), "eth1", "/dev/ptp7")
        with self.assertRaises(ValueError):
            ptp.measurement(PMC + "interface eth1\n", "eth1", "/dev/ptp7")

    @patch.object(ptp.subprocess, "run")
    def test_external_is_read_only_and_counts_distinct_syncs(self, run):
        self.cfg.update(mode="system", system_owner="external")
        spawn = Mock()
        source = ptp.PtpSource(self.cfg, self.root, sync.executable, spawn)
        source.sample = Mock(side_effect=[(gm, i, 0, 0) for gm, i in
                             [("a", 1), ("a", 1), ("a", 2), ("a", 3),
                              ("b", 4), ("b", 5), ("b", 6)]] + [ValueError("lost")])
        self.assertEqual([source.update("chronyc") for _ in range(8)],
                         [False, False, False, True, False, False, True, False])
        run.assert_not_called()
        spawn.assert_not_called()
        row = "50545000,PTP,1,1000,0,0,0,0,0,0,0,0,1,Normal".split(",")
        for locked, age, expected in [(False, 0, "holdover"), (True, 0, "locked"),
                                       (True, 3, "holdover")]:
            self.assertEqual(sync.report(self.cfg, row, (1000 + age) * ptp.NS,
                                         locked)[0], expected)
        row[1] = "127.0.0.2"
        self.assertEqual(sync.report(self.cfg, row, 1000 * ptp.NS, True)[0], "fault")

    def test_frozen_phc_cannot_hide_stale_ingress(self):
        self.cfg.update(mode="system", system_owner="external")
        source = ptp.PtpSource(self.cfg, self.root, sync.executable, Mock())
        source.sample = Mock(side_effect=[("GM", i, 0, 0) for i in (1, 2, 3, 3, 4)])
        with patch.object(ptp.time, "monotonic_ns", side_effect=[
                second * ptp.NS for second in (0, 1, 2, 5, 6)]):
            self.assertEqual([source.update("chronyc") for _ in range(5)],
                             [False, False, True, False, False])

    @patch.object(ptp, "phc_device", side_effect=ValueError("no PHC"))
    def test_no_hardware_never_starts_ptp4l(self, _):
        self.cfg.update(mode="system", system_owner="cyber")
        spawn = Mock()
        source = ptp.PtpSource(self.cfg, self.root, sync.executable, spawn)
        self.assertFalse(source.update("chronyc"))
        spawn.assert_not_called()

    @patch.object(ptp, "phc_device", return_value="/dev/ptp7")
    def test_hardware_only_client_private_sockets(self, _):
        self.cfg.update(mode="system", system_owner="cyber")
        spawn = Mock()
        source = ptp.PtpSource(self.cfg, self.root, str, spawn)
        with patch.object(ptp.socket, "socket"):
            self.assertFalse(source.update("chronyc"))
        cmd = spawn.call_args[0][0]
        self.assertEqual(cmd[:8], ["ptp4l", "-H", "-s", "-4", "-i", "eth1",
                                   "-p", "/dev/ptp7"])
        for key in ("--uds_address", "--uds_ro_address"):
            self.assertEqual(Path(cmd[cmd.index(key) + 1]).parent, self.root)

    def test_no_version_mixing_or_automatic_takeover(self):
        private = self.root / "private"
        private.mkdir()
        host = self.root / "chronyc"
        host.touch(mode=0o755)
        (private / "chronyd").touch(mode=0o755)
        with patch.object(sync, "PRIVATE_BIN", private), patch.object(
                sync, "SYSTEM_BIN", (self.root,)):
            with self.assertRaisesRegex(FileNotFoundError, "private"):
                sync.executable("chronyc")
            (private / "chronyc").touch(mode=0o755)
            self.assertEqual(sync.executable("chronyc", system=True), str(host))
            with patch.object(sync, "tool_output", side_effect=["version 4.9", "version 4.2"]):
                with self.assertRaisesRegex(RuntimeError, "matching pair"):
                    sync.validate_tools(self.cfg)
            with patch.object(sync, "tool_output", return_value="version 4.2 -REFCLOCK"):
                with self.assertRaisesRegex(RuntimeError, "refclock"):
                    sync.validate_tools(self.cfg)
            host.unlink()
            with self.assertRaisesRegex(FileNotFoundError, "system"):
                sync.validate_tools(dict(self.cfg, system_owner="external", mode="system"))

    def test_live_chrony_switches_both_ways(self):
        # Only the PTP hardware input is simulated. Both chronyd processes,
        # selectopts, NTP, SOCK refclock and the C++ reader are real.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        master = self.root / "master.yaml"
        master.write_text("time_sync:\n  enabled: true\n  mode: virtual\n"
                          "  role: master\n  bind: 127.0.0.1\n"
                          f"  allow: 127.0.0.1/32\n  port: {port}\n")
        server = subprocess.Popen([BIN / "cyber_timesync", "--config", master],
                                  env=dict(os.environ, CYBER_TIMESYNC_DIR=str(self.root / "srv")))
        self.addCleanup(sync.stop_child, server)
        self.cfg.update(port=port, profile="lan")
        directory = self.root / "cli"
        expected = ["ntp_fallback", "ptp", "ntp_fallback", "ptp"]
        seen = []
        deadline = time.monotonic() + 40

        def next_sample():
            self.assertIsNone(server.poll())
            if time.monotonic() > deadline:
                self.fail(f"timed out after {seen}")
            if (directory / "status").exists():
                result = subprocess.run([BIN / "cyber_time_status"], timeout=2,
                                        capture_output=True, text=True,
                                        env=dict(os.environ, CYBER_TIMESYNC_DIR=str(directory)))
                if result.returncode == 0:
                    actual = next(word[7:] for word in result.stdout.split()
                                  if word.startswith("source="))
                    if not seen or seen[-1] != actual:
                        seen.append(actual)
                        self.assertEqual(seen, expected[:len(seen)])
                        if seen == expected:
                            sync.shutdown()
            if len(seen) in (0, 2):
                raise ValueError("simulated GM unavailable")
            now = time.time_ns()
            return ("test", 37), now, now, 2000

        with patch.object(sync, "RUN", directory), patch.object(sync, "PRIVATE_BIN", TOOLS), \
                patch.object(sync, "STOP", False), patch.object(ptp.PtpSource, "sample",
                                                               side_effect=next_sample):
            sync.validate_tools(self.cfg)
            sync.supervise(self.cfg)
        self.assertEqual(seen, expected)
        self.assertFalse((directory / "status").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
