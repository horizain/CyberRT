#!/usr/bin/env python3
"""Audit one mixed_benchmark.py run offline.

python3 -B tests/reader_timing.py run.jsonl PREFIX --window 3

Read the two native reports and PREFIX.{tx,rx}.csv. For a timer-enabled run,
read PREFIX.timer.csv as well. timer_reference.wake_ns summarizes wake_ns
minus planned_ns across all timer rows. timer_reference.overlap counts ticks
with both a timer wake > 1 ms late and a missing or late control callback.
Timer lateness alone never fails the control budget. V2 anchors each stream
to the first control plan. Image runs include fill, processing and finish
statistics, with late finishes reported separately from control misses.
Durations and window timestamps are integer nanoseconds except fields ending in _us.
The exit status follows the native budget and all integrity checks. A valid
failed run still produces diagnostics. Keep the runner's exit status separately.
"""

import argparse
from array import array
from collections import Counter, deque
import csv
from itertools import repeat
import json
import math
import sys


PERIOD = 1_000_000
TX_TIMES = ("before_ns", "wake_ns", "loan_ns", "send_ns")
TX = ("run", "seq", "planned_ns", *TX_TIMES, "rc", "status", "pub_cpu")
STATUSES = ("sent", "skipped", "sleep_error", "loan_failed", "write_failed")
RX_STAGES = ("ingress", "copied", "enqueued", "dequeued", "parsed", "callback")
RX = ("run", "seq", *(key + "_ns" for key in RX_STAGES), "ingress_cpu", "callback_cpu")
TX_V2 = (*TX, "sleep_until_ns", "pub_tid")
RX_V2 = (*RX, "ingress_tid", "callback_tid")
TIMER = ("run", "seq", "planned_ns", "before_ns", "wake_ns", "rc", "cpu", "tid")
TIMER_KEYS = ("timer_cpu", "timer_path", "timer_rows", "timer_ok", "timer_missed")
PERC_KEYS = ("perc_bytes", "perc_phase_us", "perc_workload")
IMAGE_TX = ("perc_fill_samples", "perc_fill_p99_us", "perc_fill_max_us")
IMAGE_RX = ("perc_processing_samples", "perc_processing_p99_us", "perc_processing_max_us",
            "perc_finish_samples", "perc_finish_p99_us", "perc_finish_max_us",
            "perc_finish_late", "perc_payload_invalid", "perc_result")
PERC_DEADLINE_US = (1_000_000_000 // 30) / 1000
EPOCH_KEYS = ("ctrl_epoch_ns", "perc_epoch_ns", "cloud_epoch_ns")
RX_INTERVALS = ("loan_to_ingress", "copy", "enqueue", "queue", "parse", "dispatch")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def finite_number(token):
    number = float(token)
    check(math.isfinite(number), f"non-finite JSON number {token}")
    return number


def reports(path):
    by_role = {}
    with open(path, encoding="utf-8") as src:
        for line in src:
            obj = json.loads(line, object_pairs_hook=unique_object,
                             parse_constant=finite_number, parse_float=finite_number)
            check(isinstance(obj, dict) and obj.get("role") in ("pub", "sub"),
                  "expected a pub or sub JSON object")
            role = obj["role"]
            check(role not in by_role, f"duplicate {role} report")
            by_role[role] = obj
    check(len(by_role) == 2, "expected exactly one pub and one sub report")
    return by_role["pub"], by_role["sub"]


def count(report, key):
    value = report.get(key)
    check(type(value) is int and value >= 0, f"{report['role']}: invalid {key}={value!r}")
    return value


def match(report, key, expected):
    actual = report.get(key)
    check(key in report and type(actual) is type(expected) and actual == expected,
          f"{report['role']}: {key}={actual!r}, expected {expected!r}")


def validate_trace_info(tx, rx, n):
    # Files can be copied off the benchmark host. Match the two recorded paths
    # to each other, and use run + sequence to identify the local copies.
    if "sub_mode" in tx:
        match(tx, "sub_mode", rx["sub_mode"])
    path = tx.get("trace_path")
    prefix = path.removesuffix(".tx.csv") if isinstance(path, str) else ""
    check(prefix and prefix != path,
          "invalid pub trace_path")
    match(rx, "trace_path", prefix + ".rx.csv")
    for report in (tx, rx):
        match(report, "trace_ok", True)
        match(report, "trace_rows", n)
    if "trace_version" in tx or "trace_version" in rx:
        version = count(tx, "trace_version")
        check(version in (1, 2), "unsupported trace_version")
        match(rx, "trace_version", version)
    v2 = tx.get("trace_version") == 2
    for key in PERC_KEYS:
        if v2 and tx["mode"] == "solo":
            check(key not in tx and key not in rx, f"solo: unexpected {key}")
            continue
        if not v2 and key not in tx and key not in rx:
            continue
        if key == "perc_bytes":
            check(4096 <= count(tx, key) <= 4194304, "invalid perc_bytes")
        elif key == "perc_phase_us":
            check(count(tx, key) <= 33332, "invalid perc_phase_us")
        else:
            check(tx.get(key) in ("marker", "image"), "invalid perc_workload")
        match(rx, key, tx[key])
    check(not any(key.endswith("_epoch_ns") for key in rx), "unexpected sub epoch metadata")
    check(not any(key in rx for key in TIMER_KEYS), "unexpected sub timer metadata")
    if any(key in tx for key in TIMER_KEYS):
        check(count(tx, "timer_cpu") <= 1023, "invalid timer_cpu")
        match(tx, "timer_path", prefix + ".timer.csv")
        match(tx, "timer_rows", n)
        match(tx, "timer_ok", True)
        check(count(tx, "timer_missed") <= n, "invalid timer_missed")
    check(count(tx, "ctrl_spin_us") <= 300, "invalid ctrl_spin_us")
    check(rx.get("ctrl_delivery") in ("default", "dedicated"), "invalid ctrl_delivery")
    if "ctrl_delivery_requested" in rx:
        match(rx, "ctrl_delivery_requested", rx["ctrl_delivery"])
    for report, thread in ((tx, "pub"), (rx, "rx"), (rx, "worker")):
        p = "ctrl_" + thread
        cpu = report.get(p + "_cpu")
        check(type(cpu) is int and cpu >= -1, f"invalid {p}_cpu")
        fifo = count(report, p + "_fifo")
        check(fifo <= 99, f"invalid {p}_fifo")
        enabled = cpu != -1 or fifo != 0
        match(report, p + "_thread", "applied" if enabled else "default")
        if thread == "worker" and enabled:
            match(rx, "ctrl_delivery", "dedicated")
    if "ctrl_pub_errno" in tx:
        match(tx, "ctrl_pub_errno", 0)


def validate_epochs(tx, planned):
    """Anchor the reported stream starts to the first formal control tick."""
    if tx.get("trace_version") != 2 and not any(key.endswith("_epoch_ns") for key in tx):
        return
    match(tx, "ctrl_epoch_ns", planned)
    if tx["mode"] == "mixed":
        match(tx, "cloud_epoch_ns", planned)
        match(tx, "perc_epoch_ns", planned + count(tx, "perc_phase_us") * 1000)
    else:
        for key in ("perc_epoch_ns", "cloud_epoch_ns"):
            check(key not in tx, f"solo: unexpected {key}")


def validate_image_times(report, stage, samples):
    """ImageStats::ReportTimes emits null percentiles only for an empty series."""
    keys = (f"perc_{stage}_p99_us", f"perc_{stage}_max_us")
    for key in keys:
        if not samples:
            match(report, key, None)
        else:
            value = report.get(key)
            check(type(value) in (int, float) and 0 <= value <= (2**63 - 1) / 1000,
                  f"{report['role']}: invalid {key}={value!r}")
    p99, maximum = keys
    check(not samples or report[p99] <= report[maximum], f"{p99} exceeds {maximum}")


def validate_image(tx, rx, errors):
    # Fill precedes WriteLoaned, including writes which subsequently fail.
    filled = tx["perc_attempted"] - tx["perc_loan_failed"]
    match(tx, "perc_fill_samples", filled)
    validate_image_times(tx, "fill", filled)
    for key in ("perc_skipped", "perc_loan_failed", "perc_write_failed"):
        if tx[key]:
            errors.append(f"{key}={tx[key]}")

    # The ledger accepts a frame before pixel verification. Failed probes
    # also increment invalid, but never count towards received or processed.
    received = rx["perc_rx"]
    processed = count(rx, "perc_processing_samples")
    invalid = count(rx, "perc_payload_invalid")
    rejected = received - processed
    check(0 <= rejected <= invalid,
          f"perc_processing_samples={processed}, perc_rx={received}, "
          f"perc_payload_invalid={invalid}")
    if invalid:
        errors.append(f"perc_payload_invalid={invalid}")
    match(rx, "perc_finish_samples", processed)
    late = count(rx, "perc_finish_late")
    # Every late callback that survived verification also finished late.
    check(rx["perc_late"] - rejected <= late <= processed,
          f"inconsistent perc_finish_late={late}")
    result = count(rx, "perc_result")
    check(bool(result) == bool(processed) and result < 2**64,
          f"perc_result={result} for perc_processing_samples={processed}")

    validate_image_times(rx, "processing", processed)
    validate_image_times(rx, "finish", processed)
    if not processed:
        return
    # Native percentiles use nearest rank. Only ranks beyond the number
    # of on-time finishes may exceed the 30 Hz deadline.
    for stat, rank in (("p99", math.ceil(.99 * processed)), ("max", processed)):
        finish = f"perc_finish_{stat}_us"
        cost = f"perc_processing_{stat}_us"
        check(rx[finish] >= rx[cost], f"{finish} shorter than {cost}")
        check((rx[finish] > PERC_DEADLINE_US) == (rank > processed - late),
              f"{finish} contradicts perc_finish_late")


def validate_reports(tx, rx, errors):
    run = count(tx, "run")
    check(0 < run < 2**64, "invalid run")
    match(rx, "run", run)
    check(tx.get("mode") in ("solo", "mixed"), "invalid mode")
    match(rx, "mode", tx["mode"])
    check(tx.get("overrun") in ("skip", "catch-up"), "invalid overrun")
    match(rx, "sub_mode", "reader")
    for report in (tx, rx):
        if "error" in report:
            errors.append(f"{report['role']}: {report['error']}")
        for key in ("ready", "ok"):
            check(type(report.get(key)) is bool, f"{report['role']}: invalid {key}")
            if not report[key]:
                errors.append(f"{report['role']}: {key}=false")
    n = count(tx, "ctrl_expected")
    check(0 < n <= 3_600_000, "invalid control sample count")
    validate_trace_info(tx, rx, n)
    budget = count(rx, "max_ctrl_late")
    check(budget <= 3_600_000, "invalid max_ctrl_late")
    for stream, hz in (("ctrl", 1000), ("perc", 30), ("cloud", 20)):
        p = stream + "_"
        if stream != "ctrl" and tx["mode"] == "solo":
            for report in (tx, rx):
                for key in ("expected", "sent", "rx", "missing", "duplicates",
                            "invalid", "out_of_order", "late"):
                    if p + key in report:
                        match(report, p + key, 0)
            continue
        check(n * hz % 1000 == 0, f"inconsistent {stream} rate")
        planned = n * hz // 1000
        match(tx, p + "expected", planned)
        match(rx, p + "expected", planned)
        sent = count(tx, p + "sent")
        attempted = sent + count(tx, p + "loan_failed") + count(tx, p + "write_failed")
        match(tx, p + "attempted", attempted)
        match(tx, p + "skipped", planned - attempted)
        check(attempted <= planned, f"{stream}: too many attempts")
        received = count(rx, p + "rx")
        check(received <= sent, f"{stream}: received more than sent")
        match(rx, p + "missing", planned - received)
        if received != planned:
            errors.append(f"{stream}: planned={planned}, sent={sent}, received={received}")
        for key in ("duplicates", "invalid", "out_of_order"):
            if count(rx, p + key):
                errors.append(f"{p + key}={rx[p + key]}")
        late = count(rx, p + "late")
        longest = count(rx, p + "longest_miss_run")
        misses = planned - received + late
        check(late <= received and longest <= misses and bool(longest) == bool(misses),
              f"{stream}: inconsistent late or longest_miss_run")
        if stream == "ctrl" and late > budget:
            errors.append(f"ctrl_late={late} exceeds budget={budget}")
    if tx.get("trace_version") == 2:
        if tx.get("perc_workload") == "image":
            validate_image(tx, rx, errors)
        else:
            for key in (*IMAGE_TX, *IMAGE_RX):
                check(key not in tx and key not in rx, f"unexpected image metric {key}")
    return n


def rows(path, fields, run, n, *, version=None):
    """Auto-detect TX/RX for external readers. The audit pins the report version."""
    with open(path, newline="", encoding="utf-8") as src:
        reader = csv.reader(src, strict=True)
        header = tuple(next(reader, []))
        if fields in (TX, RX):
            # Keep accepting reordered columns in legacy files. V2 appends
            # two fields in a fixed order to the original native header.
            extended = TX_V2 if fields == TX else RX_V2
            valid = ((version in (None, 1) and sorted(header) == sorted(fields)) or
                     (version in (None, 2) and header == extended))
        else:
            valid = header == fields
        expected = f" for trace_version={version}" if version is not None else ""
        check(valid, f"{path}: invalid header{expected}")
        for seq in range(1, n + 1):
            values = next(reader, [])
            check(len(values) == len(header), f"{path}: missing or malformed row {seq}")
            row = {}
            for key, value in zip(header, values):
                if key == "status":
                    check(value in STATUSES, f"{path}: invalid status at {seq}")
                    row[key] = value
                else:
                    number = int(value)
                    limit = 2**64 if key == "run" else 2**63
                    if str(number) != value or not -1 <= number < limit:
                        raise ValueError(f"{path}: invalid {key} at {seq}")
                    row[key] = number
            check(row["run"] == run and row["seq"] == seq,
                  f"{path}: expected run={run}, seq={seq}, got {row['run']}, {row['seq']}")
            yield row
        check(next(reader, None) is None, f"{path}: extra row after {n}")


def validate_tick(tx, rx, policy):
    """The publish return is on a different path from the receive callback."""
    seq = tx["seq"]
    planned = tx["planned_ns"]
    before, wake, loan, send = (tx[key] for key in TX_TIMES)
    status = tx["status"]
    check(planned > 0 and before >= 0, f"seq {seq}: invalid plan or sleep entry")
    if status == "sleep_error":
        check(tx["rc"] > 0 and (wake == -1 or wake >= before),
              f"seq {seq}: invalid sleep error")
    else:
        check(tx["rc"] == 0 and wake >= max(planned, before),
              f"seq {seq}: invalid sleep rc or wake time")
        check((status == "skipped") == (policy == "skip" and wake >= planned + PERIOD),
              f"seq {seq}: status contradicts overrun policy")
    if status in ("sent", "write_failed"):
        check(wake <= loan <= send, f"seq {seq}: invalid loan or write time")
    elif status == "loan_failed":
        check(loan >= wake and send == -1, f"seq {seq}: invalid failed loan")
    else:
        check(loan == send == -1, f"seq {seq}: skipped tick has publish timestamps")

    stages = [rx[name + "_ns"] for name in RX_STAGES]
    if rx["callback_ns"] == -1:
        check(all(t == -1 for t in stages) and rx["ingress_cpu"] == rx["callback_cpu"] == -1,
              f"seq {seq}: inconsistent missing receive")
    else:
        check(status == "sent", f"seq {seq}: callback for unsent tick")
        times = [loan] + stages
        check(times == sorted(times), f"seq {seq}: receive timestamps out of order")


def validate_v2_tick(pub, sub, spin_ns, dedicated, tids):
    seq = pub["seq"]
    # The sender can enter sleep after its target, e.g. during catch-up.
    # wake_ns includes any final spin, so it still obeys validate_tick().
    target = pub["planned_ns"] - spin_ns
    check(target >= 0 and pub["sleep_until_ns"] == target,
          f"seq {seq}: invalid sleep_until_ns")
    tid = pub["pub_tid"]
    check(tid > 0 and tid == tids.setdefault("pub_tid", tid),
          f"seq {seq}: invalid or changing pub_tid")
    ingress, callback = sub["ingress_tid"], sub["callback_tid"]
    if sub["callback_ns"] == -1:
        check(ingress == callback == -1, f"seq {seq}: missing receive has thread IDs")
        return
    check(ingress > 0 and ingress == tids.setdefault("ingress_tid", ingress),
          f"seq {seq}: invalid or changing ingress_tid")
    check(callback > 0 and (not dedicated or callback == tids.setdefault("callback_tid", callback)),
          f"seq {seq}: invalid or changing callback_tid")


def timing(tx, rx):
    """Compute only measured intervals. Never subtract a missing endpoint."""
    planned = tx["planned_ns"]
    before, wake, loan, send = (tx[key] for key in TX_TIMES)
    callback = rx["callback_ns"]
    stages = [("before", before), ("wake", wake), ("loan", loan)]
    stages.extend((key, rx[key + "_ns"]) for key in RX_STAGES)
    first = next((key for key, t in stages if t > planned + PERIOD), None)
    intervals = {}
    if tx["rc"] == 0:
        intervals.update(wake=wake - planned, prior_overrun=max(0, before - planned),
                         wake_delay=wake - max(planned, before))
    if loan != -1:
        intervals["loan"] = loan - wake
    if callback != -1:
        intervals.update(scheduled=callback - planned, transport=callback - loan)
        # From loan completion through the reader. Write duration can overlap
        # every stage here, so it is never added to this chain.
        for name, (_, start), (_, end) in zip(RX_INTERVALS, stages[2:], stages[3:]):
            intervals[name] = end - start
    if send != -1 and loan != -1:
        intervals["write"] = send - loan
    return first, intervals


def summarize(values):
    ordered = sorted(values)
    size = len(ordered)
    # Match the native nearest-rank calculation (including floating-point ceil).
    result = {"count": size}
    for key, fraction in (("p50", .5), ("p99", .99), ("p999", .999), ("max", 1)):
        result[key] = ordered[math.ceil(fraction * size) - 1] if size else None
    return result


class TimerReference:
    """Independent same-phase timer, joined to control ticks by run and sequence."""

    def __init__(self, tx):
        self.cpu = tx["timer_cpu"]
        self.tid = None
        self.last_wake = 0
        self.wakes = array("q")
        self.missed = self.overlap = 0

    def observe(self, row, planned, ctrl_miss):
        seq = row["seq"]
        check(row["planned_ns"] == planned, f"seq {seq}: timer plan drift")
        check(row["rc"] == 0, f"seq {seq}: invalid timer rc")
        check(row["cpu"] == self.cpu, f"seq {seq}: unexpected timer CPU")
        if self.tid is None:
            self.tid = row["tid"]
        check(row["tid"] > 0 and row["tid"] == self.tid, f"seq {seq}: invalid timer tid")
        before, wake = row["before_ns"], row["wake_ns"]
        # A backlogged timer can expand one observation into multiple
        # consecutive rows with before == wake == the preceding wake.
        check(before >= self.last_wake and wake >= max(before, planned),
              f"seq {seq}: invalid timer sleep entry or wake time")
        self.last_wake = wake
        delay = wake - planned
        self.wakes.append(delay)
        if delay > PERIOD:
            self.missed += 1
            if ctrl_miss:
                self.overlap += 1

    def summary(self):
        return dict(cpu=self.cpu, tid=self.tid, rows=len(self.wakes), missed=self.missed,
                    overlap=self.overlap, wake_ns=summarize(self.wakes))


def validate_metrics(rx, segments, first, misses, n):
    def metric(key, expected):
        actual = rx.get(key)
        if expected is None:
            match(rx, key, None)
        else:
            check(type(actual) in (int, float) and actual == expected,
                  f"{key}={actual!r}, expected {expected!r}")

    metric("ctrl_first_us", first / 1000 if first is not None else None)
    metric("ctrl_miss_gt_1ms_pct", 100.0 * misses / n)
    for key in ("p50", "p99", "p999", "max", "wake_p99", "loan_p99", "transport_p99"):
        stage, _, stat = key.rpartition("_")
        ns = segments[stage or "scheduled"][stat]
        metric(f"ctrl_{key}_us", ns / 1000 if ns is not None else None)


def audit(jsonl, prefix, before=3, after=3, max_windows=20):
    errors = []
    tx, rx = reports(jsonl)
    n = validate_reports(tx, rx, errors)
    run = tx["run"]
    version = tx.get("trace_version", 1)
    tx_rows = rows(f"{prefix}.tx.csv", TX, run, n, version=version)
    rx_rows = rows(f"{prefix}.rx.csv", RX, run, n, version=version)
    spin_ns = tx["ctrl_spin_us"] * 1000
    dedicated = rx["ctrl_delivery"] == "dedicated"
    tids = {}
    # The recorded timer_path belongs to the benchmark host. Only open
    # the local copy selected by the caller, even for absolute JSON paths.
    reference = None
    timer_rows = repeat(None, n)
    if "timer_cpu" in tx:
        reference = TimerReference(tx)
        timer_rows = rows(f"{prefix}.timer.csv", TIMER, run, n)
    statuses, late_stages = Counter(), Counter()
    keys = ("scheduled", "wake", "prior_overrun", "wake_delay", "loan", "transport",
            "write", *RX_INTERVALS)
    samples = {key: array("q") for key in keys}
    previous = deque(maxlen=before)
    windows, active = [], deque()
    epoch = first = first_late = longest_start = None
    last_tx = last_ingress = last_callback = -1
    missing = late = consecutive = longest = 0
    for pub, sub, timer in zip(tx_rows, rx_rows, timer_rows, strict=True):
        seq = pub["seq"]
        validate_tick(pub, sub, tx["overrun"])
        if version == 2:
            validate_v2_tick(pub, sub, spin_ns, dedicated, tids)
        if tx["ctrl_pub_cpu"] != -1:
            check(pub["pub_cpu"] == tx["ctrl_pub_cpu"], f"seq {seq}: unexpected pub CPU")
        if seq == 1:
            epoch = pub["planned_ns"]
            validate_epochs(tx, epoch)
        check(pub["planned_ns"] == epoch + (seq - 1) * PERIOD, f"seq {seq}: plan drift")
        check(pub["before_ns"] >= last_tx, f"seq {seq}: overlapping sender ticks")
        last_tx = max(pub[key] for key in TX_TIMES)
        statuses[pub["status"]] += 1
        stage, intervals = timing(pub, sub)
        lost = sub["callback_ns"] == -1
        # FrameLedger percentiles include only deliveries. Window details
        # retain partial publisher intervals even when no callback arrived.
        for key, ns in intervals.items():
            if not lost or key == "write":
                samples[key].append(ns)
        if seq == 1:
            first = intervals.get("scheduled")
        overdue = not lost and intervals["scheduled"] > PERIOD
        if lost:
            missing += 1
        else:
            if rx["ctrl_rx_cpu"] != -1:
                check(sub["ingress_cpu"] == rx["ctrl_rx_cpu"], f"seq {seq}: unexpected rx CPU")
            if rx["ctrl_worker_cpu"] != -1:
                check(sub["callback_cpu"] == rx["ctrl_worker_cpu"],
                      f"seq {seq}: unexpected worker CPU")
            check(sub["ingress_ns"] >= last_ingress, f"seq {seq}: ingress out of order")
            last_ingress = sub["ingress_ns"]
            check(sub["callback_ns"] >= last_callback, f"seq {seq}: callback out of order")
            last_callback = sub["callback_ns"]
            if overdue:
                late += 1
                first_late = first_late or seq
                late_stages[stage] += 1
        miss = lost or overdue
        if reference is not None:
            reference.observe(timer, pub["planned_ns"], miss)
        consecutive = consecutive + 1 if miss else 0
        if consecutive > longest:
            longest = consecutive
            longest_start = seq - longest + 1

        # Bound retained context independently of run duration. Continue to
        # validate and count every row even when the window limit is reached.
        while active and seq > active[0]["seq"] + after:
            active.popleft()
        if active or len(windows) < max_windows:
            tick = dict(seq=seq, tx=pub, rx=sub, intervals_ns=intervals,
                        missing=lost, late=overdue, first_overdue_stage=stage)
            if timer is not None:
                tick["timer"] = timer
            if miss and len(windows) < max_windows:
                window = dict(seq=seq, rows=list(previous))
                windows.append(window)
                active.append(window)
            for window in active:
                window["rows"].append(tick)
            previous.append(tick)

    for key in ("sent", "loan_failed", "write_failed"):
        match(tx, "ctrl_" + key, statuses[key])
    match(tx, "ctrl_skipped", statuses["skipped"] + statuses["sleep_error"])
    if statuses["sleep_error"]:
        errors.append(f"sleep_error={statuses['sleep_error']}")
    match(rx, "ctrl_rx", n - missing)
    match(rx, "ctrl_missing", missing)
    match(rx, "ctrl_late", late)
    match(rx, "ctrl_longest_miss_run", longest)
    extra = {key: tx[key] for key in ("trace_version", *PERC_KEYS, *EPOCH_KEYS) if key in tx}
    if version == 2 and tx.get("perc_workload") == "image":
        extra.update({key: tx[key] for key in IMAGE_TX})
        extra.update({key: rx[key] for key in ("perc_expected", "perc_rx", *IMAGE_RX)})
    if reference is not None:
        match(tx, "timer_missed", reference.missed)
        extra["timer_reference"] = reference.summary()
    segments = {key: summarize(series) for key, series in samples.items()}
    validate_metrics(rx, segments, first, missing + late, n)
    return dict(ok=not errors, errors=errors, run=run, mode=tx["mode"],
                sub_mode=rx["sub_mode"], max_ctrl_late=rx["max_ctrl_late"],
                ctrl_expected=n, ctrl_rx=n - missing, ctrl_missing=missing,
                lost_after_send=statuses["sent"] - (n - missing),
                tx_status={key: statuses[key] for key in STATUSES},
                ctrl_late=late, ctrl_longest_miss_run=longest, deadline_ns=PERIOD,
                ctrl_on_time=n - missing - late, deadline_met=not (missing or late),
                longest_miss_start_seq=longest_start, first_late_seq=first_late,
                first_overdue_stage_counts=dict(late_stages), segments_ns=segments,
                windows=windows, windows_omitted=missing + late - len(windows), **extra)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run", nargs="?", help="run.jsonl from one runner invocation")
    parser.add_argument("prefix", nargs="?", help="trace prefix without .tx.csv or .rx.csv")
    parser.add_argument("--jsonl", "--run-jsonl", dest="jsonl")
    parser.add_argument("--trace-prefix", "--prefix", dest="trace_prefix")
    parser.add_argument("--window", type=int, default=3, help="ticks on each side (default 3)")
    parser.add_argument("--before", type=int, help="override preceding ticks")
    parser.add_argument("--after", type=int, help="override following ticks")
    parser.add_argument("--max-windows", type=int, default=20, help="default 20, 0 for summary only")
    args = parser.parse_args(argv)
    if bool(args.run) == bool(args.jsonl) or bool(args.prefix) == bool(args.trace_prefix):
        parser.error("supply exactly one JSONL and one trace prefix")
    before = args.window if args.before is None else args.before
    after = args.window if args.after is None else args.after
    if min(args.window, before, after, args.max_windows) < 0:
        parser.error("window sizes and limits must be nonnegative")
    try:
        result = audit(args.run or args.jsonl, args.prefix or args.trace_prefix,
                       before, after, args.max_windows)
    except (OSError, ValueError, csv.Error, OverflowError, RecursionError) as exc:
        result = dict(ok=False, errors=[str(exc)])
    print(json.dumps(result, allow_nan=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
