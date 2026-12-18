#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Process tests only start virtual clocks on a private loopback port."""

import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import cyber_timesync as sync

BIN = Path(sys.argv.pop(1))


class ChronyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="cts-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.client = self.root / "client.yaml"
        self.client.write_text("time_sync:\n  enabled: true\n  mode: virtual\n"
                               "  role: client\n  master: 127.0.0.1\n")
        self.cfg = sync.load_config(self.client)
        self.row = ("7F000001,127.0.0.1,11,1008,8.25,-0.01,0.01,"
                    "-20.0,1,4,0.002,0.0001,1,Normal").split(",")

    def test_tracking_sign_and_error(self):
        state, offset, freq, skew, error, age = sync.report(self.cfg, self.row, 1000 * sync.NS)
        self.assertEqual((state, offset, freq, skew, age),
                         ("locked", 8250000000, -20000, 4000, 250000000))
        self.assertAlmostEqual(error, 1100000, delta=1)
        self.cfg["mode"] = "system"
        self.assertEqual(sync.report(self.cfg, self.row, 1000 * sync.NS)[0], "syncing")

    def test_bad_source_and_holdover(self):
        self.assertEqual(sync.report(self.cfg, self.row, 1020 * sync.NS)[0], "holdover")
        self.row[1] = "127.0.0.2"
        self.assertEqual(sync.report(self.cfg, self.row, 1000 * sync.NS)[0], "fault")
        self.row[-1] = "Not synchronised"
        self.assertEqual(sync.report(self.cfg, self.row, 1000 * sync.NS)[0], "syncing")
        self.row[4] = "nan"
        with self.assertRaises(ValueError):
            sync.report(self.cfg, self.row, 1000 * sync.NS)

    def test_config_rejects_unsafe_or_ambiguous_values(self):
        template = self.client.read_text()
        for extra in ("profile: unknown", "step_on_start: true", "port: 65536", "enabled: false",
                      "max_uncertainty_ms: nan", "port: 123 allow all"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.client.write_text(template + "  " + extra + "\n")
                sync.load_config(self.client)

    @patch.object(sync, "executable", return_value="chronyd")
    def test_lan_is_opt_in_for_private_clients(self, _):
        conf = self.root / "chrony.conf"
        sync.chrony_args(self.cfg, self.root, True)
        self.assertIn("iburst minpoll 0 maxpoll 1", conf.read_text())
        self.assertNotIn("xleave", conf.read_text())
        self.client.write_text(self.client.read_text() + "  profile: lan\n")
        cfg = sync.load_config(self.client)
        for mode in ("system", "virtual"):
            cfg["mode"] = mode
            if mode == "system":
                cfg["system_owner"] = "cyber"
            args = sync.chrony_args(cfg, self.root, True)
            self.assertEqual("-x" in args, mode == "virtual")
            self.assertIn("minpoll -3 maxpoll -3 xleave filter 7", conf.read_text())
            self.assertIn("maxdelay 0.004 maxdelaydevratio 50", conf.read_text())
            self.assertNotIn("makestep", conf.read_text())
        self.client.write_text("time_sync:\n  role: master\n  mode: virtual\n"
                               "  bind: 127.0.0.1\n  allow: 127.0.0.1/32\n  profile: lan\n")
        with self.assertRaisesRegex(ValueError, "requires a client"):
            sync.load_config(self.client)

    @patch.object(sync, "executable", return_value="chronyd")
    def test_step_only_on_explicit_first_system_start(self, _):
        args = sync.chrony_args(self.cfg, self.root, True)
        self.assertIn("-x", args)
        conf = self.root / "chrony.conf"
        self.assertNotIn("makestep", conf.read_text())
        self.cfg.update(mode="system", system_owner="cyber", step_on_start=True)
        self.assertNotIn("-x", sync.chrony_args(self.cfg, self.root, True))
        self.assertIn("makestep 0.1 1", conf.read_text())
        sync.chrony_args(self.cfg, self.root, False)
        self.assertNotIn("makestep", conf.read_text())

    def test_system_owner_is_explicit(self):
        template = self.client.read_text().replace("virtual", "system")
        self.client.write_text(template)
        self.assertEqual(sync.load_config(self.client)["system_owner"], "external")
        for extra in ("system_owner: auto", "step_on_start: true", "profile: lan"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                self.client.write_text(template + "  " + extra + "\n")
                sync.load_config(self.client)
        self.client.write_text(template + "  system_owner: cyber\n  step_on_start: true\n")
        self.assertTrue(sync.load_config(self.client)["step_on_start"])
        self.client.write_text(template.replace("system", "virtual") + "  system_owner: cyber\n")
        with self.assertRaises(ValueError):
            sync.load_config(self.client)

    def test_clock_writers_skip_virtual_and_own_child(self):
        for pid, name, args in [(1, "chronyd", "-x"), (2, "chronyd", "-d"),
                                (3, "chronyd", "-Q"), (4, "systemd-timesyn", ""),
                                (5, "ntpd", ""), (6, "chronyd", "-f")]:
            directory = self.root / str(pid)
            directory.mkdir()
            (directory / "comm").write_text(name + "\n")
            (directory / "cmdline").write_text(name + "\x00" + args + "\x00")
        self.assertCountEqual(sync.clock_writers(2, self.root),
                              ["chronyd", "systemd-timesyn", "ntpd"])

    @patch.object(sync.subprocess, "Popen")
    def test_missing_or_lost_external_service_never_becomes_managed(self, spawn):
        self.client.write_text(self.client.read_text().replace("virtual", "system"))
        cfg = sync.load_config(self.client)
        path = self.root / "external.sock"
        with patch.object(sync, "RUN", self.root), patch.object(
                sync, "SYSTEM_SOCKET", path), patch.object(
                sync, "clock_writers", return_value=["chronyd"]) as writers:
            with self.assertRaisesRegex(sync.Conflict, "expected one"):
                sync.supervise(cfg)
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                sock.bind(str(path))
                writers.side_effect = [["chronyd"], ["chronyd"], []]
                with patch.object(sync, "executable", return_value="chronyc"), patch.object(
                        sync.subprocess, "check_output", return_value=",".join(self.row)) as query, \
                        patch.object(sync.time, "sleep"):
                    with self.assertRaisesRegex(sync.Conflict, "expected one"):
                        sync.supervise(cfg)
                    self.assertEqual(query.call_args[0][0],
                                     ["chronyc", "-n", "-c", "-h", str(path), "tracking"])
        self.assertFalse((self.root / "status").exists())
        self.assertFalse((self.root / "chrony/chrony.conf").exists())
        spawn.assert_not_called()

    @patch.object(sync, "executable", return_value="chronyd")
    @patch.object(sync.time, "sleep")
    @patch.object(sync.subprocess, "Popen")
    def test_managed_yields_to_existing_and_late_clock_writer(self, spawn, *_):
        self.cfg.update(mode="system", system_owner="cyber")
        # Run without real root permissions or touching the system clock.
        private = self.root / "chrony"
        private.mkdir()
        spawn.return_value.poll.return_value = None
        with patch.object(sync, "RUN", self.root), patch.object(
                sync, "clock_writers", side_effect=[["chronyd"], [], ["phc2sys"]]) as writers:
            with self.assertRaisesRegex(sync.Conflict, "chronyd"):
                sync.run_service(self.cfg, private)
            spawn.assert_not_called()
            with self.assertRaisesRegex(sync.Conflict, "phc2sys"):
                sync.run_service(self.cfg, private)
            writers.assert_called_with(spawn.return_value.pid)
        spawn.assert_called_once()
        spawn.return_value.terminate.assert_called_once()
        self.assertFalse((self.root / "status").exists())

    def test_master_detects_port_reuse_before_and_after_start(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as first, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            for sock in (first, other):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            first.bind(("127.0.0.1", 0))
            addr, port = first.getsockname()
            cfg = dict(role="master", bind=addr, port=port)
            with self.assertRaises(sync.Conflict):
                sync.check_master_port(cfg, running=False)
            sync.check_master_port(cfg, running=True)
            other.bind((addr, port))
            with self.assertRaises(sync.Conflict):
                sync.check_master_port(cfg, running=True)

    @patch.object(sync, "executable", return_value="chronyd")
    @patch.object(sync.time, "sleep")
    @patch.object(sync.subprocess, "Popen")
    def test_retry_never_steps_again(self, spawn, _sleep, _executable):
        self.cfg.update(mode="system", system_owner="cyber", step_on_start=True)
        spawn.return_value.poll.return_value = 1
        conf = self.root / "chrony/chrony.conf"
        steps = []

        def fail(*_):
            steps.append("makestep" in conf.read_text())
            raise RuntimeError("daemon failed")

        private = self.root / "chrony"
        private.mkdir()
        with patch.object(sync, "RUN", self.root), patch.object(
                sync, "clock_writers", return_value=[]), patch.object(
                sync, "track", side_effect=fail):
            with self.assertRaisesRegex(RuntimeError, "daemon failed"):
                sync.run_service(self.cfg, private)
        self.assertEqual(steps, [True, False, False, False])

    def start(self, config, directory):
        env = dict(os.environ, CYBER_TIMESYNC_DIR=str(directory))
        proc = subprocess.Popen([BIN / "cyber_timesync", "--config", config], env=env)
        self.addCleanup(self.stop, proc)
        return proc

    @staticmethod
    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)

    def wait_locked(self, proc, directory):
        env = dict(os.environ, CYBER_TIMESYNC_DIR=str(directory))
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            self.assertIsNone(proc.poll())
            p = subprocess.run([BIN / "cyber_time_status"], env=env, text=True,
                               stdout=subprocess.PIPE, timeout=3)
            if p.returncode == 0:
                self.assertIn("state=locked mode=virtual", p.stdout)
                return
            time.sleep(0.2)
        self.fail(p.stdout)

    def test_loopback_pair_and_child_recovery(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        master = self.root / "master.yaml"
        master.write_text("time_sync:\n  enabled: true\n  mode: virtual\n"
                          "  role: master\n  bind: 127.0.0.1\n"
                          f"  allow: 127.0.0.1/32\n  port: {port}\n")
        self.client.write_text(self.client.read_text() + f"  port: {port}\n  profile: lan\n")
        srv = self.root / "srv"
        cli = self.root / "cli"
        server = self.start(master, srv)
        self.wait_locked(server, srv)
        client = self.start(self.client, cli)
        self.wait_locked(client, cli)
        pid = cli / "chrony/chronyd.pid"
        old = int(pid.read_text())
        os.kill(old, signal.SIGTERM)
        for _ in range(50):
            if not (cli / "status").exists():
                break
            time.sleep(.05)
        self.assertFalse((cli / "status").exists())
        self.wait_locked(client, cli)
        self.assertNotEqual(int(pid.read_text()), old)
        self.stop(client)
        self.assertFalse((cli / "status").exists())
        self.assertFalse(pid.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
