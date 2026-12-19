// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace apollo::cyber::benchmark {

// Both processes use CLOCK_MONOTONIC on the same host. Sequence zero is
// reserved for readiness probes and never contributes to the sample set.
struct Frame {
  uint64_t run;
  uint64_t sequence;
  int64_t planned_ns;
  int64_t start_ns;
  int64_t after_loan_ns;
};

struct TxCounts {
  int planned = 0;
  int attempted = 0;
  int loan_failed = 0;
  int write_failed = 0;
  int skipped = 0;

  int sent() const { return attempted - loan_failed - write_failed; }
  bool ok() const { return skipped == 0 && sent() == planned; }
};

struct Summary {
  size_t received = 0;
  size_t missing = 0;
  size_t duplicates = 0;
  size_t out_of_order = 0;
  size_t invalid = 0;
  size_t late = 0;
  size_t longest_miss_run = 0;
  int64_t first_scheduled_ns = -1;
  std::vector<int64_t> scheduled, wake, loan, transport;

  bool ok(size_t max_late) const {
    return missing == 0 && invalid == 0 && duplicates == 0 &&
           out_of_order == 0 && late <= max_late;
  }
};

// Caller serializes callbacks. Preallocate the complete measurement window
// before the first probe. No allocation or sorting in the receive callback.
class FrameLedger {
 public:
  FrameLedger(size_t planned, size_t bytes)
      : samples_(planned), bytes_(bytes) {}

  void Observe(const void* data, size_t size, int64_t now_ns) {
    if (!data || size != bytes_ || size < sizeof(Frame)) {
      ++counts_.invalid;
      return;
    }
    Frame f;
    std::memcpy(&f, data, sizeof(f));
    if (!f.run || (run_ && f.run != run_) || f.sequence > samples_.size() ||
        f.planned_ns <= 0 || f.start_ns < f.planned_ns ||
        f.after_loan_ns < f.start_ns || now_ns < f.after_loan_ns) {
      ++counts_.invalid;
      return;
    }
    if (f.sequence == 0) {
      run_ = f.run;
      return;
    }
    if (!run_) {
      ++counts_.invalid;
      return;
    }
    auto& sample = samples_[f.sequence - 1];
    if (sample.scheduled >= 0) {
      ++counts_.duplicates;
      return;
    }
    if (f.sequence < highest_) ++counts_.out_of_order;
    highest_ = std::max(highest_, f.sequence);
    sample = {now_ns - f.planned_ns, f.start_ns - f.planned_ns,
              f.after_loan_ns - f.start_ns, now_ns - f.after_loan_ns};
    ++counts_.received;
  }

  uint64_t run() const { return run_; }
  size_t received() const { return counts_.received; }

  Summary Summarize(int64_t deadline_ns) const {
    auto result = counts_;
    if (!samples_.empty()) result.first_scheduled_ns = samples_[0].scheduled;
    size_t consecutive = 0;
    for (const auto& s : samples_) {
      if (s.scheduled < 0) {
        ++result.missing;
      } else {
        result.scheduled.push_back(s.scheduled);
        result.wake.push_back(s.wake);
        result.loan.push_back(s.loan);
        result.transport.push_back(s.transport);
        if (s.scheduled > deadline_ns) ++result.late;
      }
      if (s.scheduled < 0 || s.scheduled > deadline_ns) {
        result.longest_miss_run =
            std::max(result.longest_miss_run, ++consecutive);
      } else {
        consecutive = 0;
      }
    }
    for (auto* values :
         {&result.scheduled, &result.wake, &result.loan, &result.transport}) {
      std::sort(values->begin(), values->end());
    }
    return result;
  }

 private:
  struct Sample {
    int64_t scheduled = -1;
    int64_t wake = 0;
    int64_t loan = 0;
    int64_t transport = 0;
  };
  std::vector<Sample> samples_;
  const size_t bytes_;
  uint64_t run_ = 0;
  uint64_t highest_ = 0;
  Summary counts_;
};

}  // namespace apollo::cyber::benchmark
