#!/usr/bin/env python3
"""Offline regression tests. No native binaries, plugins or sockets required."""

from contextlib import redirect_stderr, redirect_stdout
import csv
import io
from itertools import groupby
import json
import math
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import mixed_benchmark as runner
import reader_timing as timing


RUN = 2**53 + 123  # Catch loss of integer precision in timestamps and IDs.
NORMAL = 100_000
LIMIT = 1_000_000


def fixture(delays, budget=0, statuses=None, mixed=False):
    """Construct a pair of native-style reports independently of the audit."""
    n = len(delays)
    statuses = statuses or ["sent"] * n
    common = dict(run=RUN, ready=True, mode="mixed" if mixed else "solo", sub_mode="reader",
                  trace_rows=n, trace_ok=True, ctrl_expected=n)
    skipped = statuses.count("skipped") + statuses.count("sleep_error")
    tx = dict(common, role="pub", trace_path="/device/a.tx.csv", overrun="skip",
              ctrl_pub_cpu=-1, ctrl_pub_fifo=0, ctrl_pub_thread="default", ctrl_spin_us=0,
              ctrl_skipped=skipped, ctrl_attempted=n - skipped, ctrl_sent=statuses.count("sent"),
              ctrl_loan_failed=statuses.count("loan_failed"),
              ctrl_write_failed=statuses.count("write_failed"), ok=statuses.count("sent") == n)
    received = sorted(d for d in delays if d is not None)
    missing = n - len(received)
    late = sum(d > LIMIT for d in received)
    runs = groupby(d is None or d > LIMIT for d in delays)
    longest = max((len(list(group)) for miss, group in runs if miss), default=0)
    rx = dict(common, role="sub", trace_path="/device/a.rx.csv", ctrl_delivery="default",
              ctrl_rx_cpu=-1, ctrl_rx_fifo=0, ctrl_rx_thread="default",
              ctrl_worker_cpu=-1, ctrl_worker_fifo=0, ctrl_worker_thread="default",
              max_ctrl_late=budget, ctrl_rx=len(received), ctrl_late=late, ctrl_missing=missing,
              ctrl_invalid=0, ctrl_duplicates=0, ctrl_out_of_order=0, ctrl_longest_miss_run=longest,
              ctrl_first_us=None if delays[0] is None else delays[0] / 1000,
              ctrl_miss_gt_1ms_pct=100 * (missing + late) / n, ok=not missing and late <= budget,
              ctrl_wake_p99_us=10 if received else None, ctrl_loan_p99_us=10 if received else None)
    for key, pct in (("p50", 500), ("p99", 990), ("p999", 999), ("max", 1000)):
        index = math.ceil(len(received) * pct / 1000) - 1
        rx[f"ctrl_{key}_us"] = received[index] / 1000 if received else None
    rx["ctrl_transport_p99_us"] = round(rx["ctrl_p99_us"] - 20, 3) if received else None
    if mixed:
        for p, hz in (("perc_", 30), ("cloud_", 20)):
            count = n * hz // 1000
            for key in ("expected", "attempted", "sent", "skipped", "loan_failed", "write_failed"):
                tx[p + key] = count if key in ("expected", "attempted", "sent") else 0
            for key in ("expected", "rx", "missing", "duplicates", "invalid", "out_of_order",
                        "late", "longest_miss_run"):
                rx[p + key] = count if key in ("expected", "rx") else 0
    pubs, subs = [], []
    for seq, (delay, status) in enumerate(zip(delays, statuses, strict=True), 1):
        plan = RUN + 10 * LIMIT + (seq - 1) * LIMIT
        wake = plan + (LIMIT if status == "skipped" else 10_000)
        pub = dict(run=RUN, seq=seq, planned_ns=plan, before_ns=plan, wake_ns=wake,
                   loan_ns=-1 if status in ("skipped", "sleep_error") else plan + 20_000,
                   send_ns=plan + 400_000 if status in ("sent", "write_failed") else -1,
                   rc=22 if status == "sleep_error" else 0, status=status, pub_cpu=1)
        sub = dict(run=RUN, seq=seq, ingress_ns=plan + 30_000, copied_ns=plan + 40_000,
                   enqueued_ns=plan + 50_000, dequeued_ns=plan + 60_000, parsed_ns=plan + 70_000,
                   callback_ns=plan + (delay or 0), ingress_cpu=2, callback_cpu=3)
        if delay is None:
            sub.update({k: -1 for k in sub if k not in ("run", "seq")})
        pubs.append(pub)
        subs.append(sub)
    return tx, rx, pubs, subs


def v2_fixture(delays, *, spin_us=25, dedicated=False, perc_bytes=4194304, perc_phase_us=0,
               perc_workload="marker", **options):
    tx, rx, pubs, subs = fixture(delays, **options)
    epoch = pubs[0]["planned_ns"]
    tx.update(trace_version=2, ctrl_spin_us=spin_us, ctrl_epoch_ns=epoch)
    rx.update(trace_version=2, ctrl_delivery="dedicated" if dedicated else "default")
    if tx["mode"] == "mixed":
        tx.update(cloud_epoch_ns=epoch, perc_epoch_ns=epoch + perc_phase_us * 1000)
        for report in (tx, rx):
            report.update(perc_bytes=perc_bytes, perc_phase_us=perc_phase_us,
                          perc_workload=perc_workload)
        if perc_workload == "image":
            samples = tx["perc_expected"]
            tx.update(perc_fill_samples=samples, perc_fill_p99_us=10, perc_fill_max_us=10)
            rx.update(perc_processing_samples=samples, perc_processing_p99_us=20.5,
                      perc_processing_max_us=20.5, perc_finish_samples=samples,
                      perc_finish_p99_us=100, perc_finish_max_us=100,
                      perc_finish_late=0, perc_payload_invalid=0, perc_result=9507000)
    for pub, sub in zip(pubs, subs, strict=True):
        pub.update(sleep_until_ns=pub["planned_ns"] - spin_us * 1000, pub_tid=101)
        if sub["callback_ns"] == -1:
            sub.update(ingress_tid=-1, callback_tid=-1)
        else:
            sub.update(ingress_tid=201, callback_tid=202 if dedicated else 202 + sub["seq"] % 2)
    return tx, rx, pubs, subs


def add_timer(tx, pubs, delays, cpu=15):
    tx.update(timer_cpu=cpu, timer_path="/device/a.timer.csv", timer_rows=len(pubs),
              timer_ok=True, timer_missed=sum(delay > LIMIT for delay in delays))
    timers = []
    last = 0
    for pub, delay in zip(pubs, delays, strict=True):
        planned = pub["planned_ns"]
        timers.append(dict(run=RUN, seq=pub["seq"], planned_ns=planned,
                           before_ns=max(last, planned - 1000), wake_ns=planned + delay,
                           rc=0, cpu=cpu, tid=301))
        last = planned + delay
    return timers


class AuditTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.prefix = Path(tmp.name) / "copy of run"
        self.jsonl = self.prefix.with_suffix(".jsonl")
        self.args = [str(self.jsonl), str(self.prefix)]

    def save_reports(self, tx, rx):
        self.jsonl.write_text(f"{json.dumps(tx)}\n{json.dumps(rx)}\n", encoding="utf-8")

    def save(self, tx, rx, pubs, subs, timers=None):
        self.save_reports(tx, rx)
        for suffix, records in ((".tx.csv", pubs), (".rx.csv", subs), (".timer.csv", timers)):
            if records is None:
                continue
            with self.prefix.with_suffix(suffix).open("w", newline="", encoding="utf-8") as out:
                writer = csv.DictWriter(out, fieldnames=list(records[0]))
                writer.writeheader()
                writer.writerows(records)

    def cli(self, code, *options):
        out = io.StringIO()
        with redirect_stdout(out):
            result = timing.main([*self.args, *options])
        obj = json.loads(out.getvalue())
        self.assertEqual(result, code, obj)
        self.assertIs(obj["ok"], code == 0)
        self.assertEqual(bool(obj["errors"]), code != 0)
        return obj

    def test_inclusive_limit_and_send_after_callback(self):
        self.save(*fixture([NORMAL, LIMIT, NORMAL]))
        obj = self.cli(0)
        self.assertEqual(obj["run"], RUN)
        self.assertEqual(obj["ctrl_late"], 0)
        self.assertTrue(obj["deadline_met"])
        self.assertEqual(obj["windows"], [])
        segments = obj["segments_ns"]
        self.assertEqual(segments["write"]["max"], 380_000)
        self.assertEqual(segments["scheduled"]["p99"], LIMIT)
        self.assertEqual(segments["transport"]["p50"], 80_000)
        self.assertEqual(segments["queue"]["p50"], 10_000)

    def test_rows_autodetects_both_versions_and_legacy_column_order(self):
        for make in (fixture, v2_fixture):
            tx, rx, pubs, subs = make([NORMAL, NORMAL])
            if make is fixture:
                pubs = [dict(reversed(row.items())) for row in pubs]
                subs = [dict(reversed(row.items())) for row in subs]
            self.save(tx, rx, pubs, subs)
            for suffix, fields, expected in ((".tx.csv", timing.TX, pubs),
                                             (".rx.csv", timing.RX, subs)):
                rows = timing.rows(self.prefix.with_suffix(suffix), fields, RUN, 2)
                self.assertEqual(list(rows), expected)
            result = self.cli(0)
            self.assertNotIn("timer_reference", result)
            self.assertEqual(result.get("trace_version"), tx.get("trace_version"))

    def test_headers_must_agree_with_both_reports(self):
        old_tx, old_rx, old_pubs, old_subs = fixture([NORMAL])
        tx, rx, pubs, subs = v2_fixture([NORMAL])
        for case in ((tx, old_rx, pubs, subs), (old_tx, rx, pubs, subs),
                     (tx, rx, old_pubs, subs), (tx, rx, pubs, old_subs),
                     (old_tx, old_rx, pubs, subs), (tx, dict(rx, trace_version=1), pubs, subs),
                     (tx, rx, [dict(reversed(pubs[0].items()))], subs),
                     (tx, rx, pubs, [dict(reversed(subs[0].items()))])):
            with self.subTest(case=case):
                self.save(*case)
                self.cli(1)
        for version in (False, True, 0, 2.0, 3, "2", None):
            with self.subTest(version=version):
                self.save(dict(tx, trace_version=version), dict(rx, trace_version=version),
                          pubs, subs)
                self.cli(1)

    def test_v2_spin_and_delivery_threads(self):
        for dedicated in (False, True):
            tx, rx, pubs, subs = v2_fixture([NORMAL, NORMAL], spin_us=300, dedicated=dedicated)
            # First request precedes the spin target. The next is already late
            # entering sleep, but still starts after the planned time.
            pubs[0]["before_ns"] = pubs[0]["sleep_until_ns"] - 1
            self.save(tx, rx, pubs, subs)
            self.assertEqual(self.cli(0)["segments_ns"]["wake"]["p99"], 10_000)
            for key, bad in (("sleep_until_ns", pubs[1]["planned_ns"]), ("pub_tid", 0),
                             ("pub_tid", 102), ("ingress_tid", -1), ("ingress_tid", 211),
                             ("callback_tid", 0), ("callback_tid", -1)):
                with self.subTest(dedicated=dedicated, key=key, bad=bad):
                    row = pubs[1] if key in pubs[1] else subs[1]
                    with patch.dict(row, {key: bad}):
                        self.save(tx, rx, pubs, subs)
                        self.assertIn(key, self.cli(1)["errors"][0])
        subs[1]["callback_tid"] += 1
        self.save(tx, rx, pubs, subs)
        self.assertIn("callback_tid", self.cli(1)["errors"][0])

    def test_first_thread_ids_and_post_spin_wake(self):
        tx, rx, pubs, subs = v2_fixture([NORMAL], dedicated=True)
        timers = add_timer(tx, pubs, [NORMAL])
        for row, key in ((pubs[0], "pub_tid"), (subs[0], "ingress_tid"),
                         (subs[0], "callback_tid"), (timers[0], "tid")):
            for bad in (-1, 0):
                with self.subTest(key=key, bad=bad), patch.dict(row, {key: bad}):
                    self.save(tx, rx, pubs, subs, timers)
                    self.assertIn(key, self.cli(1)["errors"][0])
        pub = pubs[0]
        pub.update(before_ns=pub["sleep_until_ns"] - 1, wake_ns=pub["planned_ns"] - 1)
        self.save(tx, rx, pubs, subs, timers)
        self.assertIn("wake time", self.cli(1)["errors"][0])

    def test_v2_missing_thread_sentinels_and_skipped_sender(self):
        case = v2_fixture([None, NORMAL, None, NORMAL], spin_us=0, dedicated=True,
                          statuses=["skipped", "sent", "sent", "sent"])
        self.save(*case)
        obj = self.cli(1)
        self.assertEqual(obj["ctrl_missing"], 2)
        self.assertEqual(obj["lost_after_send"], 1)
        for row, key in ((case[2][0], "pub_tid"), (case[3][0], "ingress_tid"),
                         (case[3][2], "callback_tid"), (case[3][3], "callback_tid")):
            with self.subTest(key=key), patch.dict(row, {key: 999}):
                self.save(*case)
                with self.assertRaises(ValueError):
                    timing.audit(self.jsonl, self.prefix)

    def test_v2_perception_settings(self):
        for size, phase, workload in ((4096, 33332, "image"), (4194304, 0, "marker")):
            settings = dict(perc_bytes=size, perc_phase_us=phase, perc_workload=workload)
            tx, rx, pubs, subs = v2_fixture([NORMAL] * 1000, mixed=True, **settings)
            self.save(tx, rx, pubs, subs)
            obj = self.cli(0)
            self.assertEqual({k: obj[k] for k in settings}, settings)
        for key, value in (("perc_bytes", 4095), ("perc_bytes", 4194305),
                           ("perc_phase_us", -1), ("perc_phase_us", 33333),
                           ("perc_phase_us", False), ("perc_workload", "other")):
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, key):
                timing.validate_reports(dict(tx, **{key: value}), dict(rx, **{key: value}), [])
        for key in settings:
            for report in (tx, rx):
                with self.subTest(key=key, role=report["role"]), patch.dict(report):
                    del report[key]
                    with self.assertRaisesRegex(ValueError, key):
                        timing.validate_reports(tx, rx, [])
        with self.assertRaisesRegex(ValueError, "perc_bytes"):
            timing.validate_reports(tx, dict(rx, perc_bytes=4096), [])

    def test_solo_epoch_must_match_first_plan_without_other_streams(self):
        tx, rx, pubs, subs = v2_fixture([NORMAL])
        epoch = pubs[0]["planned_ns"]
        self.save(tx, rx, pubs, subs)
        self.assertEqual(self.cli(0)["ctrl_epoch_ns"], epoch)
        for key, value in (("ctrl_epoch_ns", epoch + 1), ("ctrl_epoch_ns", float(epoch)),
                           ("cloud_epoch_ns", epoch), ("perc_epoch_ns", None)):
            with self.subTest(key=key, value=value):
                self.save_reports(dict(tx, **{key: value}), rx)
                self.assertIn(key, self.cli(1)["errors"][0])
        del tx["ctrl_epoch_ns"]
        self.save_reports(tx, rx)
        self.assertIn("ctrl_epoch_ns", self.cli(1)["errors"][0])
        self.save_reports(dict(tx, perc_epoch_ns=epoch), rx)
        self.assertIn("ctrl_epoch_ns", self.cli(1)["errors"][0])
        self.save_reports(tx, dict(rx, ctrl_epoch_ns=epoch))
        self.assertIn("sub epoch", self.cli(1)["errors"][0])

    def test_mixed_epochs_are_complete_and_phase_aligned(self):
        tx, rx, pubs, subs = v2_fixture([NORMAL] * 1000, mixed=True, perc_phase_us=33332,
                                         perc_bytes=4096, perc_workload="image")
        epoch = pubs[0]["planned_ns"]
        starts = dict(ctrl_epoch_ns=epoch, cloud_epoch_ns=epoch, perc_epoch_ns=epoch + 33_332_000)
        timers = add_timer(tx, pubs, [NORMAL] * 999 + [LIMIT + 1])
        self.save(tx, rx, pubs, subs, timers)
        result = self.cli(0)
        self.assertEqual({k: result[k] for k in starts}, starts)
        self.assertEqual(result["timer_reference"]["wake_ns"]["p999"], NORMAL)
        self.assertEqual(result["timer_reference"]["wake_ns"]["max"], LIMIT + 1)
        for key, correct in starts.items():
            with self.subTest(key=key):
                self.save_reports(dict(tx, **{key: correct + 1}), rx)
                self.assertIn(key, self.cli(1)["errors"][0])
                with patch.dict(tx):
                    del tx[key]
                    self.save_reports(tx, rx)
                    self.assertIn(key, self.cli(1)["errors"][0])
        self.save_reports({k: v for k, v in tx.items() if k not in starts}, rx)
        self.assertIn("ctrl_epoch_ns", self.cli(1)["errors"][0])
        # Shifting all reported starts together preserves their relative
        # phases, but violates the absolute control plan in the local CSV.
        tx.update({key: value + LIMIT for key, value in starts.items()})
        self.save_reports(tx, rx)
        self.assertIn("ctrl_epoch_ns", self.cli(1)["errors"][0])

    def test_config_required_on_both_sides_only_for_v2_mixed(self):
        tx, rx, pubs, subs = fixture([NORMAL] * 1000, mixed=True)
        self.save(dict(tx, trace_version=1), dict(rx, trace_version=1), pubs, subs)
        self.assertEqual(self.cli(0)["trace_version"], 1)
        tx, rx, _, _ = v2_fixture([NORMAL] * 1000, mixed=True)
        for key in ("perc_bytes", "perc_phase_us", "perc_workload"):
            with self.subTest(key=key), patch.dict(tx), patch.dict(rx):
                del tx[key], rx[key]
                with self.assertRaisesRegex(ValueError, key):
                    timing.validate_reports(tx, rx, [])
        tx, rx, _, _ = v2_fixture([NORMAL])
        with self.assertRaisesRegex(ValueError, "perc_workload"):
            timing.validate_reports(dict(tx, perc_workload="image"),
                                    dict(rx, perc_workload="image"), [])

    def test_image_requires_typed_counts_and_measured_times(self):
        tx, rx, _, _ = v2_fixture([NORMAL] * 1000, mixed=True, perc_workload="image")
        for report, keys in ((tx, ("perc_fill_samples", "perc_fill_p99_us", "perc_fill_max_us")),
                             (rx, ("perc_processing_samples", "perc_processing_p99_us",
                                   "perc_processing_max_us", "perc_finish_samples",
                                   "perc_finish_p99_us", "perc_finish_max_us", "perc_finish_late",
                                   "perc_payload_invalid", "perc_result"))):
            for key in keys:
                with self.subTest(missing=key), patch.dict(report):
                    del report[key]
                    with self.assertRaisesRegex(ValueError, key):
                        timing.validate_reports(tx, rx, [])
                invalid = [None, False, True, "1", -1]
                invalid += [math.inf, 1e20] if key.endswith("_us") else [float(report[key])]
                for value in invalid:
                    with self.subTest(key=key, value=value), patch.dict(report, {key: value}):
                        with self.assertRaisesRegex(ValueError, key):
                            timing.validate_reports(tx, rx, [])

    def test_image_rejects_inconsistent_samples_and_times(self):
        tx, rx, _, _ = v2_fixture([NORMAL] * 1000, mixed=True, perc_workload="image")
        for report, key, bad in ((tx, "perc_fill_samples", 29), (tx, "perc_fill_p99_us", 11),
                                 (rx, "perc_processing_samples", 29),
                                 (rx, "perc_processing_samples", 31),
                                 (rx, "perc_finish_samples", 29), (rx, "perc_finish_late", 31),
                                 (rx, "perc_finish_late", 1), (rx, "perc_result", 0),
                                 (rx, "perc_processing_max_us", 19),
                                 (rx, "perc_finish_p99_us", 101), (rx, "perc_finish_max_us", 40000),
                                 (rx, "perc_finish_p99_us", 10)):
            with self.subTest(key=key, bad=bad), patch.dict(report, {key: bad}):
                with self.assertRaisesRegex(ValueError, "perc_"):
                    timing.validate_reports(tx, rx, [])
        with self.assertRaisesRegex(ValueError, "perc_processing_samples"):
            timing.validate_reports(tx, dict(rx, perc_payload_invalid=1,
                                            perc_processing_samples=28, perc_finish_samples=28), [])
        with self.assertRaisesRegex(ValueError, "image metric"):
            timing.validate_reports(dict(tx, perc_workload="marker"),
                                    dict(rx, perc_workload="marker"), [])

    def test_image_finish_late_is_diagnostic(self):
        tx, rx, pubs, subs = v2_fixture([NORMAL] * 1000, mixed=True, perc_workload="image")
        for duration, late in ((33333.333, 0), (33333.334, 1)):
            rx.update(perc_finish_p99_us=duration, perc_finish_max_us=duration,
                      perc_finish_late=late)
            self.save(tx, rx, pubs, subs)
            result = self.cli(0)
            self.assertEqual(result["perc_finish_late"], late)
            self.assertEqual(result["perc_result"], rx["perc_result"])
            self.assertTrue(result["deadline_met"])

    def test_image_finish_late_matches_native_percentile_rank(self):
        tx, rx, _, _ = v2_fixture([NORMAL] * 4000, mixed=True, perc_workload="image")
        # At 120 samples exactly one late finish can lie above the p99.
        rx.update(perc_finish_late=1, perc_finish_max_us=40000)
        errors = []
        timing.validate_reports(tx, rx, errors)
        self.assertEqual(errors, [])
        with self.assertRaisesRegex(ValueError, "perc_finish_p99_us"):
            timing.validate_reports(tx, dict(rx, perc_finish_late=2), [])
        with self.assertRaisesRegex(ValueError, "perc_finish_late"):
            timing.validate_reports(tx, dict(rx, perc_late=2, perc_longest_miss_run=2), [])

    def test_bad_images_and_probes_keep_control_diagnostics_even_if_ok_claimed(self):
        tx, rx, pubs, subs = v2_fixture([LIMIT + 1] + [NORMAL] * 999, mixed=True, budget=1,
                                         perc_workload="image")
        timers = add_timer(tx, pubs, [NORMAL] * 1000)
        self.save(tx, rx, pubs, subs, timers)
        # Bad data is still received. Bad probes only increase the invalid count.
        for processed, invalid, ok in ((29, 1, False), (29, 2, False), (30, 1, True)):
            with self.subTest(processed=processed, invalid=invalid):
                # A late, corrupt frame has no corresponding finish sample.
                rejected = 30 - processed
                self.save_reports(tx, dict(rx, ok=ok, perc_processing_samples=processed,
                                           perc_finish_samples=processed, perc_late=rejected,
                                           perc_longest_miss_run=rejected,
                                           perc_payload_invalid=invalid))
                obj = self.cli(1)
                self.assertIn(f"perc_payload_invalid={invalid}", obj["errors"])
                self.assertEqual(obj["perc_rx"], 30)
                self.assertEqual(obj["perc_processing_samples"], processed)
                self.assertEqual(obj["timer_reference"]["rows"], 1000)
                self.assertEqual(obj["segments_ns"]["scheduled"]["count"], 1000)
                self.assertEqual(obj["windows"][0]["seq"], 1)

    def test_image_fill_counts_writes_but_excludes_skips_and_failed_loans(self):
        tx, rx, pubs, subs = v2_fixture([NORMAL] * 1000, mixed=True, perc_workload="image")
        tx.update(ok=False, perc_attempted=29, perc_skipped=1, perc_loan_failed=1,
                  perc_write_failed=1, perc_sent=27, perc_fill_samples=28)
        rx.update(ok=False, perc_rx=27, perc_missing=3, perc_longest_miss_run=3,
                  perc_processing_samples=27, perc_finish_samples=27)
        self.save(tx, rx, pubs, subs)
        obj = self.cli(1)
        self.assertIn("perc: planned=30, sent=27, received=27", obj["errors"])
        for reason in ("perc_skipped=1", "perc_loan_failed=1", "perc_write_failed=1"):
            self.assertIn(reason, obj["errors"])
        self.assertEqual(obj["perc_fill_samples"], 28)
        self.assertEqual(obj["ctrl_rx"], 1000)
        for wrong in (27, 29, 30):
            with self.assertRaisesRegex(ValueError, "perc_fill_samples"):
                timing.validate_reports(dict(tx, perc_fill_samples=wrong), rx, [])

    def test_image_no_valid_samples_requires_null_times_and_zero_result(self):
        tx, rx, pubs, subs = v2_fixture([NORMAL] * 1000, mixed=True, perc_workload="image")
        rx.update(ok=False, perc_processing_samples=0, perc_finish_samples=0,
                  perc_payload_invalid=31, perc_result=0, perc_processing_p99_us=None,
                  perc_processing_max_us=None, perc_finish_p99_us=None, perc_finish_max_us=None)
        self.save(tx, rx, pubs, subs)
        self.assertEqual(self.cli(1)["perc_processing_samples"], 0)
        for key in ("perc_result", "perc_processing_p99_us", "perc_finish_max_us"):
            with self.assertRaisesRegex(ValueError, key):
                timing.validate_reports(tx, dict(rx, **{key: 1}), [])
        tx.update(ok=False, perc_attempted=0, perc_sent=0, perc_skipped=30, perc_fill_samples=0,
                  perc_fill_p99_us=None, perc_fill_max_us=None)
        rx.update(perc_rx=0, perc_missing=30, perc_longest_miss_run=30, perc_payload_invalid=0)
        self.save_reports(tx, rx)
        self.assertIsNone(self.cli(1)["perc_fill_max_us"])

    def test_timer_reference_backlog_overlap_and_budget(self):
        case = v2_fixture([NORMAL, LIMIT + 1, NORMAL, LIMIT + 1, NORMAL, NORMAL], budget=2)
        tx, rx, pubs, subs = case
        # Native timer expands a backlog into consecutive planned ticks with
        # equal observed times. Exactly 1 ms of delay is still on time.
        delays = [2 * LIMIT + 1, LIMIT + 1, 1, LIMIT, 0, LIMIT + 2]
        timers = add_timer(tx, pubs, delays, cpu=0)
        for row in timers[1:3]:
            self.assertEqual(row["before_ns"], timers[0]["wake_ns"])
            self.assertEqual(row["wake_ns"], timers[0]["wake_ns"])
        self.save(*case, timers)
        obj = self.cli(0, "--window=0")
        self.assertEqual(obj["timer_reference"], dict(
            cpu=0, tid=301, rows=6, missed=3, overlap=1,
            wake_ns=dict(count=6, p50=LIMIT, p99=2 * LIMIT + 1,
                         p999=2 * LIMIT + 1, max=2 * LIMIT + 1)))
        tick = obj["windows"][0]["rows"][0]
        self.assertEqual(tick["timer"], timers[1])
        self.assertEqual(tick["tx"], pubs[1])
        self.assertEqual(tick["rx"], subs[1])
        self.assertEqual(self.cli(0, "--max-windows=0")["timer_reference"],
                         obj["timer_reference"])
        rx.update(max_ctrl_late=1, ok=False)
        self.save(*case, timers)
        self.assertEqual(self.cli(1)["timer_reference"], obj["timer_reference"])

    def test_timer_only_misses_never_change_control_gate(self):
        case = v2_fixture([NORMAL, NORMAL])
        timers = add_timer(case[0], case[2], [LIMIT, LIMIT + 1], cpu=1023)
        self.save(*case, timers)
        obj = self.cli(0)
        self.assertTrue(obj["deadline_met"])
        self.assertEqual(obj["windows"], [])
        self.assertEqual(obj["timer_reference"]["missed"], 1)
        self.assertEqual(obj["timer_reference"]["overlap"], 0)
        case = v2_fixture([NORMAL, None])
        timers = add_timer(case[0], case[2], [NORMAL, LIMIT + 1])
        self.save(*case, timers)
        self.assertEqual(self.cli(1)["timer_reference"]["overlap"], 1)

    def test_timer_is_only_read_from_local_prefix(self):
        case = v2_fixture([NORMAL])
        timers = add_timer(case[0], case[2], [NORMAL])
        local = self.prefix.with_suffix(".timer.csv")
        other = local.with_name("other.timer.csv")
        case[0]["trace_path"] = str(local.with_name("other.tx.csv"))
        case[1]["trace_path"] = str(local.with_name("other.rx.csv"))
        case[0]["timer_path"] = str(other)
        self.save(*case, timers)
        other.write_text("invalid\n", encoding="utf-8")
        self.assertEqual(self.cli(0)["timer_reference"]["rows"], 1)
        other.write_bytes(local.read_bytes())
        local.unlink()
        with self.assertRaises(FileNotFoundError) as error:
            timing.audit(self.jsonl, self.prefix)
        self.assertEqual(error.exception.filename, str(local))
        # A leftover file alone never enables the reference.
        local.write_text("invalid\n", encoding="utf-8")
        self.save(*v2_fixture([NORMAL]))
        self.assertNotIn("timer_reference", self.cli(0))

    def test_timer_report_integrity(self):
        tx, rx, pubs, subs = v2_fixture([NORMAL, NORMAL])
        timers = add_timer(tx, pubs, [NORMAL, LIMIT + 1])
        for key in ("timer_rows", "timer_missed", "timer_cpu", "timer_path", "timer_ok"):
            with self.subTest(missing=key), patch.dict(tx):
                del tx[key]
                self.save(tx, rx, pubs, subs, timers)
                self.assertIn(key, self.cli(1)["errors"][0])
        for key, value in (("timer_cpu", -1), ("timer_cpu", 1024), ("timer_cpu", False),
                           ("timer_path", None), ("timer_path", "run.tx.csv"),
                           ("timer_path", "/device/other.timer.csv"),
                           ("timer_rows", 1), ("timer_rows", 2.0), ("timer_ok", False),
                           ("timer_ok", 1), ("timer_missed", 0), ("timer_missed", 3),
                           ("timer_missed", True)):
            with self.subTest(key=key, value=value):
                self.save(dict(tx, **{key: value}), rx, pubs, subs, timers)
                self.assertIn(key, self.cli(1)["errors"][0])
        self.save(tx, dict(rx, timer_cpu=15), pubs, subs, timers)
        self.assertIn("sub timer", self.cli(1)["errors"][0])

    def test_timer_row_integrity(self):
        case = v2_fixture([NORMAL, NORMAL])
        timers = add_timer(case[0], case[2], [NORMAL, NORMAL])
        second = timers[1]
        planned = second["planned_ns"]
        for key, value in (("run", RUN + 1), ("seq", 1), ("planned_ns", planned + 1),
                           ("rc", 1), ("cpu", 3), ("tid", 0), ("tid", 302),
                           ("before_ns", timers[0]["wake_ns"] - 1),
                           ("before_ns", second["wake_ns"] + 1), ("wake_ns", planned - 1)):
            with self.subTest(key=key, value=value), patch.dict(second, {key: value}):
                self.save(*case, timers)
                self.cli(1, "--max-windows=0")
        self.save(*case, timers)
        path = self.prefix.with_suffix(".timer.csv")
        header, first, last = path.read_text().splitlines()
        for lines in ((header, first), (header, first, last, last),
                      (header, first, last + ",0")):
            with self.subTest(lines=lines):
                path.write_text("\n".join(lines))
                self.cli(1)
        # Even a consistent permutation of header and data is not the
        # native timer format.
        self.save(*case, [dict(reversed(row.items())) for row in timers])
        self.assertIn("invalid header", self.cli(1)["errors"][0])

    def test_first_late_stage_and_windows(self):
        tx, rx, pubs, subs = fixture([LIMIT + 1, NORMAL, LIMIT + 30, LIMIT + 1], budget=3)
        plan = pubs[2]["planned_ns"]
        subs[2].update(dequeued_ns=plan + LIMIT + 1, parsed_ns=plan + LIMIT + 2)
        self.save(tx, rx, pubs, subs)
        obj = self.cli(0, "--before=1", "--after=2")
        self.assertFalse(obj["deadline_met"])  # Explicit budget only affects ok.
        self.assertEqual(obj["first_late_seq"], 1)
        self.assertEqual(obj["first_overdue_stage_counts"], {"callback": 2, "dequeued": 1})
        self.assertEqual(obj["ctrl_longest_miss_run"], 2)
        self.assertEqual(obj["longest_miss_start_seq"], 3)
        self.assertEqual([[t["seq"] for t in w["rows"]] for w in obj["windows"]],
                         [[1, 2, 3], [2, 3, 4], [3, 4]])
        obj = self.cli(0, "--window=0", "--max-windows=1")
        self.assertEqual(len(obj["windows"][0]["rows"]), 1)
        self.assertEqual(obj["windows_omitted"], 2)
        rx.update(max_ctrl_late=2, ok=False)
        self.save(tx, rx, pubs, subs)
        self.assertEqual(self.cli(1)["ctrl_late"], 3)

    def test_catch_up_prior_overrun(self):
        tx, rx, pubs, subs = fixture([LIMIT + NORMAL], budget=1)
        pub, sub = pubs[0], subs[0]
        for row in (pub, sub):
            for key in row:
                if key.endswith("_ns") and key not in ("planned_ns", "callback_ns"):
                    row[key] += LIMIT
        pub["before_ns"] += 1
        rx.update(ctrl_wake_p99_us=1010, ctrl_transport_p99_us=80)
        self.save(tx, rx, pubs, subs)
        self.cli(1)  # The skip policy may not send this tick.
        self.save(dict(tx, overrun="catch-up"), rx, pubs, subs)
        obj = self.cli(0)
        self.assertEqual(obj["first_overdue_stage_counts"], {"before": 1})
        ns = obj["windows"][0]["rows"][0]["intervals_ns"]
        self.assertEqual(ns["prior_overrun"] + ns["wake_delay"], ns["wake"])
        self.assertEqual(ns["wake"] + ns["loan"] + ns["transport"], ns["scheduled"])

    def test_missing_runs_and_empty_percentiles(self):
        self.save(*fixture([None, NORMAL, LIMIT + 1, None, LIMIT + 1, NORMAL], budget=2))
        obj = self.cli(1, "--max-windows=0")
        self.assertEqual(obj["ctrl_longest_miss_run"], 3)
        self.assertEqual(obj["lost_after_send"], 2)
        self.assertEqual(obj["windows_omitted"], 4)
        self.assertEqual(obj["segments_ns"]["scheduled"]["count"], 4)
        self.save(*fixture([None] * 5, statuses=[
            "sleep_error", "skipped", "loan_failed", "write_failed", "sent"]))
        obj = self.cli(1)
        self.assertEqual(obj["ctrl_longest_miss_run"], 5)
        self.assertEqual(obj["lost_after_send"], 1)
        self.assertIn("sleep_error=1", obj["errors"])
        self.assertEqual(obj["windows"][1]["rows"][1]["intervals_ns"]["wake"], LIMIT)
        self.assertIsNone(obj["segments_ns"]["scheduled"]["p99"])
        self.assertEqual(obj["segments_ns"]["write"]["count"], 2)

    def test_mixed_and_thread_receipts(self):
        tx, rx, pubs, subs = fixture([NORMAL] * 999 + [LIMIT], mixed=True)
        tx.update(ctrl_pub_thread="applied", ctrl_pub_cpu=1, ctrl_pub_errno=0, ctrl_spin_us=300)
        rx.update(ctrl_delivery="dedicated", ctrl_worker_thread="applied", ctrl_worker_cpu=3,
                  ctrl_rx_thread="applied", ctrl_rx_cpu=2, ctrl_rx_fifo=99)
        self.args = ["--jsonl", self.args[0], "--trace-prefix", self.args[1]]
        self.save(tx, rx, pubs, subs)
        self.assertEqual(self.cli(0)["segments_ns"]["scheduled"]["p999"], NORMAL)
        for change in (dict(ctrl_worker_cpu=4), dict(ctrl_delivery="default"),
                       dict(ctrl_delivery_requested="default"),
                       dict(ctrl_rx_thread="pending"), dict(cloud_invalid=1),
                       dict(perc_rx=29), dict(perc_expected=29)):
            with self.subTest(change=change):
                self.save(tx, dict(rx, **change), pubs, subs)
                self.cli(1)

    def test_forged_reports(self):
        tx, rx, pubs, subs = fixture([NORMAL, LIMIT + 1, NORMAL], budget=1)
        for change in (dict(run=True), dict(ctrl_expected=3.0), dict(ctrl_attempted=2),
                       dict(ctrl_sent=2), dict(ctrl_skipped=1), dict(ready=1), dict(ok=False),
                       dict(trace_rows=0), dict(trace_ok=False), dict(ctrl_pub_errno=1)):
            with self.subTest(pub=change):
                self.save(dict(tx, **change), rx, pubs, subs)
                self.cli(1)
        for change in (dict(run=RUN + 1), dict(ctrl_missing=1), dict(ctrl_duplicates=1),
                       dict(ctrl_out_of_order=1), dict(ctrl_invalid=False), dict(ctrl_late=0),
                       dict(ctrl_longest_miss_run=0), dict(ctrl_first_us=None), dict(ok=1),
                       dict(ctrl_miss_gt_1ms_pct=0), dict(ctrl_wake_p99_us=False),
                       dict(ctrl_p99_us=1000), dict(ctrl_transport_p99_us=1),
                       dict(max_ctrl_late=0), dict(trace_path="/wrong.rx.csv")):
            with self.subTest(sub=change):
                self.save(tx, dict(rx, **change), pubs, subs)
                self.cli(1)

    def test_bad_json_and_csv_structure(self):
        self.save(*fixture([NORMAL, NORMAL]))
        good = self.jsonl.read_text()
        for bad in ("", "[]\n", good * 2, good.splitlines()[0], good + "junk",
                    '{"run":0,' + good[1:], '{"foo":NaN,' + good[1:],
                    '{"foo":[1e999],' + good[1:]):
            self.jsonl.write_text(bad)
            self.cli(1)
        self.jsonl.write_text(good)
        for suffix in (".tx.csv", ".rx.csv"):
            path = self.prefix.with_suffix(suffix)
            header, first, last = path.read_text().splitlines()
            for lines in ((header, first), (header, first, first), (header, last, first),
                          (header, first, last, last), (header, first, last + ",0"),
                          (header.replace("seq", "run"), first, last)):
                path.write_text("\n".join(lines))
                self.cli(1)
            path.write_text("\n".join((header, first, last)))

    def test_forged_ticks(self):
        for side, changes in (
            (2, [dict(run=1), dict(seq=0), dict(rc=4), dict(status="unknown"),
                 dict(status="sleep_error"), dict(status="skipped"), dict(loan_ns=-1),
                 dict(send_ns=1), dict(planned_ns=RUN), dict(before_ns=RUN)]),
            (3, [dict(ingress_ns=RUN), dict(copied_ns=-1), dict(ingress_cpu=-2),
                 dict(dequeued_ns=RUN), dict(parsed_ns="-1.0"), dict(callback_ns=-1)]),
        ):
            for change in changes:
                with self.subTest(side=side, change=change):
                    case = fixture([NORMAL, NORMAL])
                    case[side][1].update(change)
                    self.save(*case)
                    self.cli(1)
        self.save(*fixture([2 * LIMIT, NORMAL], budget=1))
        self.assertIn("callback out of order", self.cli(1)["errors"][0])

    def test_totals_cannot_hide_the_wrong_missing_tick(self):
        tx, rx, pubs, subs = fixture([NORMAL, None], statuses=["sent", "write_failed"])
        # Keep JSON counts and TX status totals unchanged, but move the
        # failure to the tick which has a callback.
        pubs[0]["status"], pubs[1]["status"] = "write_failed", "sent"
        self.save(tx, rx, pubs, subs)
        self.assertIn("callback for unsent tick", self.cli(1)["errors"][0])
        tx, rx, pubs, subs = fixture([NORMAL, None], statuses=["sent", "sleep_error"])
        pubs[1]["rc"] = 0
        self.save(tx, rx, pubs, subs)
        self.assertIn("invalid sleep error", self.cli(1)["errors"][0])

    def test_invalid_cli(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            timing.main([*self.args, "--window=-1"])
        self.assertEqual(raised.exception.code, 2)


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.args = ["--exe=bench", "--iox=iox", "--zenoh=zenoh", "--mode=solo",
                     "--sub-mode=reader", "--seconds=1"]
        self.tx, self.rx, _, _ = fixture([NORMAL] * 1000)
        self.pub = MagicMock(returncode=0)
        self.sub = MagicMock(returncode=0)
        self.sub.stdout.readline.return_value = "SUB_READY\n"
        self.out, self.err = io.StringIO(), io.StringIO()

    def invoke(self, *options, raw_sub=None):
        self.pub.stdout = json.dumps(self.tx)
        self.sub.communicate.return_value = (json.dumps(self.rx) if raw_sub is None else raw_sub,
                                             None)
        with (patch.object(runner.socket, "socket") as sock,
              patch.object(runner.select, "select", return_value=([1], [], [])),
              patch.object(runner.subprocess, "Popen", return_value=self.sub) as start,
              patch.object(runner.subprocess, "run", return_value=self.pub) as publish,
              redirect_stdout(self.out), redirect_stderr(self.err)):
            sock.return_value.__enter__.return_value.getsockname.return_value = ("local", 12345)
            runner.main(self.args + list(options))
        return publish.call_args.args[0], start.call_args.args[0]

    def test_legacy_without_new_options(self):
        for report in (self.tx, self.rx):
            for key in list(report):
                if key.startswith(("trace_", "ctrl_pub_", "ctrl_rx_", "ctrl_worker_",
                                   "ctrl_spin_", "ctrl_delivery")):
                    del report[key]
        del self.tx["sub_mode"]
        for argv in self.invoke():
            self.assertFalse(any(arg.startswith(("--ctrl-", "--trace-")) for arg in argv))
        self.assertEqual(self.out.getvalue().splitlines(),
                         [json.dumps(self.tx), json.dumps(self.rx)])
        self.rx.update(ctrl_first_us=1000.001, ctrl_max_us=1000.001,
                       ctrl_miss_gt_1ms_pct=0.1, ctrl_longest_miss_run=1)
        with self.assertRaises(RuntimeError):
            self.invoke()

    def test_deadline_boundary_and_explicit_budget(self):
        for delays, budget in (([LIMIT] + [NORMAL] * 999, 0),
                               ([LIMIT + 1] + [NORMAL] * 999, 1),
                               ([NORMAL] * 999 + [LIMIT + 1], 1),
                               ([LIMIT + 1] * 1000, 1000)):
            with self.subTest(first=delays[0], budget=budget):
                self.tx, self.rx, _, _ = fixture(delays, budget=budget)
                self.invoke(f"--max-ctrl-late={budget}")
        self.rx.update(max_ctrl_late=999, ok=True)
        with self.assertRaises(RuntimeError):
            self.invoke("--max-ctrl-late=999")

    def test_trace_runner_uses_only_reports_and_planned_denominator(self):
        self.tx, self.rx, _, _ = fixture([LIMIT + 1] + [NORMAL] * 2999, budget=1)
        with patch.object(timing, "audit", side_effect=AssertionError("offline audit only")):
            self.invoke("--seconds=3", "--max-ctrl-late=1", "--trace-prefix=/device/a")
            self.rx["ctrl_miss_gt_1ms_pct"] = 0.1
            with self.assertRaisesRegex(RuntimeError, "ctrl_miss_gt_1ms_pct"):
                self.invoke("--seconds=3", "--max-ctrl-late=1", "--trace-prefix=/device/a")

    def test_inconsistent_control_metrics_preserve_reports(self):
        for change in (dict(ctrl_first_us=None), dict(ctrl_max_us=None),
                       dict(ctrl_first_us=-1), dict(ctrl_first_us=True),
                       dict(ctrl_first_us=101), dict(ctrl_max_us=1000.001),
                       dict(ctrl_late=False), dict(ctrl_late=-1), dict(ctrl_missing=1),
                       dict(ctrl_miss_gt_1ms_pct=False), dict(ctrl_miss_gt_1ms_pct=0.1),
                       dict(ctrl_longest_miss_run=False), dict(ctrl_longest_miss_run=1),
                       dict(max_ctrl_late=1)):
            with self.subTest(change=change), patch.dict(self.rx, change):
                with self.assertRaises(RuntimeError):
                    self.invoke()
                self.assertEqual(self.out.getvalue().splitlines()[-2:],
                                 [json.dumps(self.tx), json.dumps(self.rx)])
        for key in ("ctrl_first_us", "ctrl_max_us", "ctrl_miss_gt_1ms_pct",
                    "ctrl_longest_miss_run", "ctrl_late", "ctrl_missing"):
            with self.subTest(omitted=key), patch.dict(self.rx):
                del self.rx[key]
                with self.assertRaises(RuntimeError):
                    self.invoke()

    def test_late_and_longest_must_be_possible_even_with_budget(self):
        self.tx, self.rx, _, _ = fixture([LIMIT + 1] + [NORMAL] * 999, budget=1001)
        for change in (dict(ctrl_max_us=1000.002), dict(ctrl_max_us=1000, ctrl_first_us=1000),
                       dict(ctrl_longest_miss_run=0), dict(ctrl_longest_miss_run=2),
                       dict(ctrl_miss_gt_1ms_pct=0), dict(ctrl_miss_gt_1ms_pct=0.1001),
                       dict(ctrl_late=1001, ctrl_miss_gt_1ms_pct=100.1),
                       dict(ctrl_late=1000, ctrl_miss_gt_1ms_pct=100,
                            ctrl_longest_miss_run=1000, ctrl_first_us=1000),
                       dict(ctrl_late=999, ctrl_miss_gt_1ms_pct=99.9,
                            ctrl_longest_miss_run=499)):
            with self.subTest(change=change), patch.dict(self.rx, change):
                with self.assertRaises(RuntimeError):
                    self.invoke("--max-ctrl-late=1001")

    def test_failed_deadline_keeps_native_exit_before_validation(self):
        self.tx, self.rx, _, _ = fixture([LIMIT + 1] + [NORMAL] * 999)
        self.sub.returncode = 1
        for change in ({}, dict(ctrl_first_us=None, ctrl_miss_gt_1ms_pct=0)):
            with self.subTest(change=change), patch.dict(self.rx, change):
                raw = "  " + json.dumps(self.rx, separators=(",", ":")) + "  "
                with self.assertRaises(SystemExit) as raised:
                    self.invoke(raw_sub=raw)
                self.assertEqual(raised.exception.code, 1)
                self.assertEqual(self.out.getvalue().splitlines()[-2:],
                                 [json.dumps(self.tx), raw])

    def test_native_option_routing(self):
        prefix = "--trace-prefix=/device/a"
        pub = ["--ctrl-pub-cpu=1", "--ctrl-pub-fifo=99", "--ctrl-spin-us=300"]
        sub = ["--ctrl-delivery=dedicated", "--ctrl-rx-cpu=2", "--ctrl-rx-fifo=0",
               "--ctrl-worker-cpu=3", "--ctrl-worker-fifo=1"]
        self.tx.update(ctrl_pub_cpu=1, ctrl_pub_fifo=99, ctrl_spin_us=300, ctrl_pub_thread="applied")
        self.rx.update(ctrl_delivery="dedicated", ctrl_rx_cpu=2, ctrl_worker_cpu=3,
                       ctrl_worker_fifo=1, ctrl_rx_thread="applied", ctrl_worker_thread="applied")
        tx, rx = self.invoke(prefix, *pub, *sub)
        for argv, expected in ((tx, pub), (rx, sub)):
            self.assertCountEqual([a for a in argv if a.startswith(("--ctrl-", "--trace-"))],
                                  [prefix, *expected])

    def test_explicit_defaults_and_ranges(self):
        pub, sub = self.invoke("--ctrl-pub-cpu=-1", "--ctrl-delivery=default", "--ctrl-spin-us=0")
        self.assertIn("--ctrl-pub-cpu=-1", pub)
        self.assertIn("--ctrl-spin-us=0", pub)
        self.assertIn("--ctrl-delivery=default", sub)
        for option in ("--ctrl-spin-us=301", "--ctrl-spin-us=-1", "--ctrl-rx-cpu=-2",
                       "--ctrl-rx-fifo=100", "--ctrl-pub-fifo=-1", "--ctrl-delivery=invalid",
                       "--trace-prefix="):
            with self.subTest(option=option), self.assertRaises(SystemExit) as raised:
                self.invoke(option)
            self.assertEqual(raised.exception.code, 2)

    def test_exit_codes_and_raw_reports(self):
        for pub, sub, expected in ((0, 7, 7), (2, 1, 2), (-9, 1, 137)):
            self.pub.returncode, self.sub.returncode = pub, sub
            with self.subTest(pub=pub, sub=sub), self.assertRaises(SystemExit) as raised:
                self.invoke()
            self.assertEqual(raised.exception.code, expected)
            self.assertEqual(self.out.getvalue().splitlines()[-2:],
                             [json.dumps(self.tx), json.dumps(self.rx)])
        self.sub.stdout.readline.return_value = ""
        self.sub.returncode = 6
        with self.assertRaises(SystemExit) as raised:
            self.invoke()
        self.assertEqual(raised.exception.code, 6)
        with redirect_stderr(self.err), self.assertRaises(SystemExit) as raised:
            runner.check_children(("pub", "bad output", 17, 0))
        self.assertEqual(raised.exception.code, 17)

    def test_zero_exit_does_not_override_integrity(self):
        for change in (dict(ctrl_duplicates=1), dict(ctrl_invalid=False), dict(ctrl_late=1),
                       dict(ready=1), dict(ok=False), dict(ctrl_rx=1000.0), dict(trace_ok=False)):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                with patch.dict(self.rx, change):
                    self.invoke("--trace-prefix=/device/a")
        with self.assertRaises(ValueError):
            runner.parse_result('{"role":"pub","ok":false,"ok":true}', "pub")
        with self.assertRaises(ValueError):
            runner.parse_result('{"role":"pub","values":[1e500]}', "pub")
        with self.assertRaises(RuntimeError):
            self.invoke("--ctrl-pub-cpu=1")

    def invoke_smoke(self, **negative_changes):
        pubs, subs = [], []
        for mode, reader in (("mixed", "zc"), ("mixed", "reader"), ("solo", "zc")):
            tx, rx, _, _ = fixture([NORMAL] * 1000, budget=1000, mixed=mode == "mixed")
            tx.update(overrun="catch-up", sub_mode=reader)
            rx.update(sub_mode=reader)
            if mode == "solo":
                rx.update(ok=False, ctrl_expected=2000, ctrl_missing=1000,
                          ctrl_longest_miss_run=1000, ctrl_miss_gt_1ms_pct=50)
                rx.update(negative_changes)
            pubs.append(MagicMock(returncode=0, stdout=json.dumps(tx)))
            sub = MagicMock(returncode=int(mode == "solo"))
            sub.stdout.readline.return_value = "SUB_READY\n"
            sub.communicate.return_value = (json.dumps(rx), None)
            subs.append(sub)
        orphan = dict(role="pub", ready=False, ok=False, ctrl_attempted=0, ctrl_sent=0)
        pubs.append(MagicMock(returncode=1, stdout=json.dumps(orphan)))
        with (patch.object(runner.socket, "socket") as sock,
              patch.object(runner.select, "select", return_value=([1], [], [])),
              patch.object(runner.subprocess, "Popen", side_effect=subs) as start,
              patch.object(runner.subprocess, "run", side_effect=pubs) as publish,
              redirect_stdout(self.out), redirect_stderr(self.err)):
            sock.return_value.__enter__.return_value.getsockname.return_value = ("local", 12345)
            runner.main(self.args + ["--smoke"])
        return start.call_args_list + publish.call_args_list

    def test_smoke_including_expected_failures(self):
        self.invoke_smoke()
        self.assertEqual(len(self.out.getvalue().splitlines()), 7)
        self.assertEqual(self.err.getvalue(), "")
        with redirect_stderr(self.err):
            with self.assertRaises(SystemExit) as raised:
                runner.check_children(("sub", "", 0, 1))
            self.assertEqual(raised.exception.code, 1)

    def test_smoke_missing_suffix_includes_late_ticks(self):
        # A late last delivery extends the known missing suffix. A late
        # first delivery separated by on-time samples cannot extend it.
        late = dict(ctrl_late=1, ctrl_max_us=1000.001, ctrl_miss_gt_1ms_pct=50.05)
        self.invoke_smoke(**late, ctrl_longest_miss_run=1001)
        self.invoke_smoke(**late, ctrl_first_us=1000.001)
        for change in (dict(ctrl_missing=999), dict(ctrl_longest_miss_run=999),
                       dict(ctrl_longest_miss_run=1001), dict(ctrl_miss_gt_1ms_pct=0),
                       dict(ctrl_first_us=None), dict(ok=True),
                       dict(late, ctrl_first_us=1000.001, ctrl_longest_miss_run=1001)):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.invoke_smoke(**change)

    def test_all_children_ignore_transport_environment_only(self):
        keep = {"CYBER_PATH": "/cyber", "LD_LIBRARY_PATH": "/lib/ab",
                "CYBER_SECURITY_POLICY": "/policy", "CYBER_TRANSPORT": "keep"}
        parent = dict(keep, CYBER_TRANSPORT_ROUTES="/cloud/=iceoryx2",
                      CYBER_TRANSPORT_DEFAULT="local", CYBER_TRANSPORT_PLUGINS="other.so",
                      CYBER_TRANSPORT_FUTURE="other")
        with patch.dict(os.environ, parent, clear=True):
            calls = self.invoke_smoke()
            self.assertEqual(len(calls), 7)
            for call in calls:
                self.assertEqual(call.kwargs["env"], keep)
            self.assertEqual(dict(os.environ), parent)


if __name__ == "__main__":
    unittest.main()
