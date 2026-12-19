#!/usr/bin/env python3
"""Exercise the outer watchdog with real short-lived children, no plugins."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import mixed_benchmark as runner


ARGS = ["--exe=bench", "--iox=iox", "--zenoh=zenoh", "--mode=solo", "--seconds=1"]
COMMON = dict(run=42, ready=True, ok=True, mode="solo", ctrl_expected=1000)
TX = dict(COMMON, role="pub", overrun="skip", ctrl_attempted=1000, ctrl_sent=1000,
          ctrl_skipped=0, ctrl_loan_failed=0, ctrl_write_failed=0)
RX = dict(COMMON, role="sub", sub_mode="zc", max_ctrl_late=0, ctrl_rx=1000,
          ctrl_missing=0, ctrl_invalid=0, ctrl_duplicates=0, ctrl_out_of_order=0,
          ctrl_first_us=10, ctrl_max_us=1000, ctrl_late=0, ctrl_miss_gt_1ms_pct=0,
          ctrl_longest_miss_run=0)


class ShortChild(subprocess.Popen):
    """Exercise real pipe and wait timeouts without spending the full grace."""

    requested_timeout = None

    def communicate(self, input=None, timeout=None):
        if self.requested_timeout is None:
            self.requested_timeout = timeout
        return super().communicate(input, timeout=min(timeout, 0.6))


class TimeoutTest(unittest.TestCase):
    def exercise(self, *, stalls=(), startup=False, silent=(), sub_code=0, rx=RX,
                 expected=0, close_stdout=False, grace=1):
        children = {}
        reports = {role: "  " + json.dumps(report, separators=(",", ":")) + "  \n"
                   for role, report in (("pub", TX), ("sub", rx)) if role not in silent}

        def start(cmd, **kwargs):
            role = "sub" if "--role=sub" in cmd else "pub"
            self.assertNotIn(role, children)
            self.assertFalse(any(s.startswith("--timeout-grace") for s in cmd))
            code = "import os, sys, time\n"
            output = reports.get(role, "")
            if role == "sub" and not startup:
                # Coalesce readiness and the report, then fill the pipe.
                output = "SUB_READY\n" + output
            code += f"sys.stdout.write({output!r})\nsys.stdout.flush()\n"
            if role == "sub" and not startup:
                code += "sys.stdout.write('x' * 262144 + '\\n')\nsys.stdout.flush()\n"
            if role in stalls:
                if close_stdout:
                    code += "os.close(1)\n"
                code += "time.sleep(10)\n"
            if role == "sub":
                code += f"sys.exit({sub_code})\n"
            children[role] = ShortChild([sys.executable, "-B", "-c", code], **kwargs)
            return children[role]

        err = io.StringIO()
        with (patch.object(runner.socket, "socket") as sock,
              patch.object(runner.subprocess, "Popen", start),
              tempfile.TemporaryFile(mode="w+") as saved,
              redirect_stdout(saved), redirect_stderr(err)):
            sock.return_value.__enter__.return_value.getsockname.return_value = ("local", 1)
            try:
                runner.main(ARGS if grace is None else ARGS + [f"--timeout-grace-sec={grace}"])
            except SystemExit as exc:
                self.assertEqual(exc.code, expected)
            else:
                self.assertEqual(expected, 0)
            saved.seek(0)
            roles = ("sub",) if startup else ("pub", "sub")
            self.assertEqual(saved.read(), "".join(reports.get(r, "") for r in roles))
            self.assertCountEqual(children, roles)
            for child in children.values():
                self.assertEqual(child.requested_timeout, 2 if startup else 1 + (grace or 60))
                self.assertIsNotNone(child.returncode)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(child.pid, os.WNOHANG)
        self.assertNotIn("Traceback", err.getvalue())
        return err.getvalue()

    def test_normal_and_native_failure(self):
        self.assertEqual(self.exercise(grace=None), "")
        self.assertIn("sub exited with 7", self.exercise(sub_code=7, expected=7))

    def test_zero_exit_cannot_hide_deadline_violation(self):
        with self.assertRaisesRegex(RuntimeError, "ctrl_late"):
            self.exercise(rx=dict(RX, ctrl_late=1, ctrl_max_us=1001))

    def test_both_stall_after_reports(self):
        self.assertIn("timed out", self.exercise(stalls=("pub", "sub"), expected=124))

    def test_publisher_closes_stdout_before_stalling(self):
        self.assertIn("pub timed out", self.exercise(stalls=("pub",), close_stdout=True,
                                                     expected=124))

    def test_subscriber_timeout_preserves_both_reports(self):
        self.assertIn("sub timed out", self.exercise(stalls=("sub",), expected=124))

    def test_only_one_report_exists(self):
        for role in ("pub", "sub"):
            with self.subTest(role=role):
                error = self.exercise(stalls=(role,), silent=(role,), expected=124)
                self.assertIn(f"{role} timed out", error)

    def test_partial_readiness_is_bounded(self):
        with (subprocess.Popen([sys.executable, "-B", "-c",
                                "import time; print('S', end='', flush=True); time.sleep(10)"],
                               stdout=subprocess.PIPE, bufsize=0) as sub,
              patch.object(runner.select, "select", side_effect=[([sub.stdout], [], []),
                                                                 ([], [], [])]),
              redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised):
            runner.wait_for_subscriber(sub)
        self.assertEqual(raised.exception.code, 124)
        self.assertIsNotNone(sub.returncode)

    def test_startup_timeout_keeps_first_report(self):
        self.assertIn("sub startup timed out", self.exercise(startup=True, stalls=("sub",),
                                                             expected=124))

    def test_orphan_timeout_keeps_partial_output_and_fails_smoke(self):
        log, err = io.StringIO(), io.StringIO()
        report = b'  {"role":"pub","ok":false}  \n'
        timeout = subprocess.TimeoutExpired("bench", 10, output=report)
        with (patch.object(runner, "run_pair"), patch.object(subprocess, "run", side_effect=timeout),
              redirect_stdout(log), redirect_stderr(err), self.assertRaises(SystemExit) as raised):
            runner.main(ARGS + ["--smoke"])
        self.assertEqual(raised.exception.code, 124)
        self.assertEqual(log.getvalue(), report.decode())
        self.assertIn("orphan pub timed out", err.getvalue())

    def test_invalid_grace(self):
        for value in ("0", "-1", "3601", "nan"):
            with self.subTest(value=value), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as raised:
                runner.main(ARGS + ["--timeout-grace-sec=" + value])
            self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
