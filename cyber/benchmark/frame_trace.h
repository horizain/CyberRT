// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <ostream>
#include <string>
#include <vector>

#include "cyber/benchmark/frame_ledger.h"

namespace apollo::cyber::benchmark {

// Indexed by sequence - 1, including skipped or missing ticks. Timestamps are
// absolute CLOCK_MONOTONIC readings. Sequence zero is a readiness probe.
struct TxTrace {
  static constexpr char kHeader[] =
      "run,seq,planned_ns,before_ns,wake_ns,loan_ns,send_ns,rc,status,pub_cpu,"
      "sleep_until_ns,pub_tid";

  int64_t planned_ns = -1;
  int64_t before_ns = -1;
  int64_t wake_ns = -1;  // Frame::start_ns, after any final spin.
  int64_t loan_ns = -1;  // LoanRaw return, including a failed loan.
  int64_t send_ns = -1;  // WriteLoaned return, including a failed write.
  int rc = -1;           // Final clock_nanosleep result, after EINTR retries.
  int pub_cpu = -1;
  bool sent = false;
  int64_t sleep_until_ns = -1;
  int pub_tid = -1;

  const char* Status() const {
    if (rc > 0) return "sleep_error";
    if (loan_ns < 0) return "skipped";
    if (send_ns < 0) return "loan_failed";
    return sent ? "sent" : "write_failed";
  }

  void Write(std::ostream& out) const {
    out << planned_ns << ',' << before_ns << ',' << wake_ns << ',' << loan_ns
        << ',' << send_ns << ',' << rc << ',' << Status() << ',' << pub_cpu
        << ',' << sleep_until_ns << ',' << pub_tid;
  }
};

struct RxTrace {
  static constexpr char kHeader[] =
      "run,seq,ingress_ns,copied_ns,enqueued_ns,dequeued_ns,parsed_ns,"
      "callback_ns,ingress_cpu,callback_cpu,ingress_tid,callback_tid";

  int64_t ingress_ns = -1;
  int64_t copied_ns = -1;
  int64_t enqueued_ns = -1;
  int64_t dequeued_ns = -1;
  int64_t parsed_ns = -1;
  int64_t callback_ns = -1;
  int ingress_cpu = -1;
  int callback_cpu = -1;
  int ingress_tid = -1;
  int callback_tid = -1;

  void Write(std::ostream& out) const {
    // DeliveryTiming uses zero for stages not observed on the current path.
    // Normalize when writing so this work stays out of the Reader callback.
    const auto stamp = [](int64_t ns) -> int64_t { return ns > 0 ? ns : -1; };
    out << stamp(ingress_ns) << ',' << stamp(copied_ns) << ','
        << stamp(enqueued_ns) << ',' << stamp(dequeued_ns) << ','
        << stamp(parsed_ns) << ',' << stamp(callback_ns) << ',' << ingress_cpu
        << ',' << callback_cpu << ',' << ingress_tid << ',' << callback_tid;
  }
};

// Let the ledger alone validate the frame and decide which callback counts.
// A probe, duplicate, malformed or foreign frame must never overwrite a slot.
inline void ObserveTraced(FrameLedger* ledger, const void* data, size_t size,
                          const RxTrace& sample, std::vector<RxTrace>* rows) {
  const auto before = ledger->received();
  ledger->Observe(data, size, sample.callback_ns);
  if (ledger->received() != before) {
    Frame frame;
    std::memcpy(&frame, data, sizeof(frame));
    rows->at(frame.sequence - 1) = sample;
  }
}

template <class Row>
bool WriteTraceCsv(std::ostream& out, uint64_t run,
                   const std::vector<Row>& rows) {
  out << Row::kHeader << '\n';
  const auto id = run ? std::to_string(run) : "-1";
  for (size_t i = 0; i < rows.size() && out; ++i) {
    out << id << ',' << i + 1 << ',';
    rows[i].Write(out);
    out << '\n';
  }
  return out.good();
}

template <class Row>
bool SaveTraceCsv(const std::string& path, uint64_t run,
                  const std::vector<Row>& rows) {
  std::ofstream out(path);
  if (!out || !WriteTraceCsv(out, run, rows)) return false;
  out.close();
  return out.good();  // A buffered write can fail only at close.
}

}  // namespace apollo::cyber::benchmark
