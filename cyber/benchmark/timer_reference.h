// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#pragma once

#include <sched.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <limits>
#include <locale>
#include <string>
#include <vector>

namespace apollo::cyber::benchmark {
namespace timer_reference_detail {

inline constexpr int64_t kPeriodNs = 1'000'000;
inline constexpr int64_t kSecondNs = 1'000'000'000;

// This helper runs only on the independent reference thread. Do not let
// a launcher's inherited FIFO/RR/batch policy alter the reference.
inline int UseNormalSchedule() noexcept {
  int policy = ::sched_getscheduler(0);
  if (policy < 0) return errno;
  sched_param param{};
  if (policy != SCHED_OTHER) {
    if (::sched_setscheduler(0, SCHED_OTHER, &param) != 0) return errno;
    policy = ::sched_getscheduler(0);
    if (policy < 0) return errno;
  }
  if (::sched_getparam(0, &param) != 0) return errno;
  return policy == SCHED_OTHER && param.sched_priority == 0 ? 0 : EIO;
}

// Retry the same absolute target, even if the handler ran past it.
template <typename Sleep>
int SleepUntil(int64_t planned, Sleep sleep) noexcept {
  const timespec target{static_cast<time_t>(planned / kSecondNs),
                        static_cast<long>(planned % kSecondNs)};
  int rc;
  do {
    rc = sleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &target, nullptr);
  } while (rc == EINTR);
  return rc;
}

// The observation covers consecutive ticks starting at the given delay.
// Subtract one nanosecond so an exact one-period delay is still on time.
constexpr size_t MissedTicks(int64_t delay_ns, size_t ticks) noexcept {
  if (delay_ns <= kPeriodNs) return 0;
  return std::min<uint64_t>(ticks, (delay_ns - 1) / kPeriodNs);
}

}  // namespace timer_reference_detail

// The caller owns the thread, affinity and start barrier. Read the results
// after joining it. Only Save expands skipped intervals into individual rows.
class TimerReference {
 public:
  explicit TimerReference(size_t count) {
    if (count && count <= samples_.max_size() &&
        count - 1 <= static_cast<uint64_t>(kMaxNs / kPeriodNs)) {
      samples_.resize(count);
    }
  }

  void Run(int64_t epoch_ns) noexcept {
    ok_ = false;
    missed_ = 0;
    epoch_ns_ = 0;
    if (samples_.empty() || epoch_ns <= 0 ||
        samples_.size() - 1 >
            static_cast<uint64_t>((kMaxNs - epoch_ns) / kPeriodNs)) {
      return;
    }

    epoch_ns_ = epoch_ns;
    tid_ = static_cast<int>(::syscall(SYS_gettid));
    if (tid_ < 0) {
      samples_[0] = {.ticks = samples_.size(), .rc = errno};
      return;
    }

    for (size_t i = 0; i < samples_.size();) {
      const int64_t planned = Planned(i);
      auto& sample = samples_[i];
      sample = {};
      sample.rc = ReadClock(sample.before_ns);
      if (!sample.rc) {
        if (sample.before_ns >= planned) {
          // No sleep or spin for expired deadlines. Record the actual instant
          // we discovered the backlog, including a partially elapsed tick.
          sample.wake_ns = sample.before_ns;
          sample.ticks =
              std::min<uint64_t>(samples_.size() - i,
                                 1 + (sample.before_ns - planned) / kPeriodNs);
        } else {
          sample.rc =
              timer_reference_detail::SleepUntil(planned, ::clock_nanosleep);
          if (!sample.rc) sample.rc = ReadClock(sample.wake_ns);
        }
        sample.cpu = ::sched_getcpu();
        if (sample.cpu < 0 && !sample.rc) sample.rc = errno;
      }
      i += sample.ticks;
      if (sample.rc) {
        // Keep the failed observation and mark the unsampled suffix explicitly.
        if (i < samples_.size()) {
          samples_[i] = {.ticks = samples_.size() - i, .rc = ECANCELED};
        }
        return;
      }
      missed_ += timer_reference_detail::MissedTicks(sample.wake_ns - planned,
                                                     sample.ticks);
    }
    ok_ = true;
  }

  // rc == 0 covers both a completed sleep (before < planned) and an
  // expired tick (before == wake >= planned). Errors carry positive errno
  // values, with -1 for unavailable measurements.
  bool Save(const std::string& csv_path, uint64_t run) const {
    if (!epoch_ns_) return false;
    std::ofstream out(csv_path);
    if (!out) return false;
    out.imbue(std::locale::classic());
    out << "run,seq,planned_ns,before_ns,wake_ns,rc,cpu,tid\n";
    for (size_t i = 0; i < samples_.size() && out;) {
      const auto& sample = samples_[i];
      const size_t end = i + sample.ticks;
      for (; i < end && out; ++i) {
        out << run << ',' << i + 1 << ',' << Planned(i) << ','
            << sample.before_ns << ',' << sample.wake_ns << ',' << sample.rc
            << ',' << sample.cpu << ',' << tid_ << '\n';
      }
    }
    out.close();  // Also check buffered writes, e.g. ENOSPC on close.
    return out.good();
  }

  size_t missed() const noexcept { return missed_; }
  bool ok() const noexcept { return ok_; }

 private:
  static constexpr int64_t kPeriodNs = timer_reference_detail::kPeriodNs;
  static constexpr int64_t kMaxNs = std::numeric_limits<int64_t>::max();

  struct Sample {
    size_t ticks = 1;
    int64_t before_ns = -1;
    int64_t wake_ns = -1;
    int rc = 0;
    int cpu = -1;
  };

  static int ReadClock(int64_t& ns) noexcept {
    using timer_reference_detail::kSecondNs;
    timespec ts{};
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return errno;
    ns = static_cast<int64_t>(ts.tv_sec) * kSecondNs + ts.tv_nsec;
    return 0;
  }

  int64_t Planned(size_t index) const noexcept {
    return epoch_ns_ + static_cast<int64_t>(index) * kPeriodNs;
  }

  std::vector<Sample> samples_;
  int64_t epoch_ns_ = 0;
  size_t missed_ = 0;
  int tid_ = -1;
  bool ok_ = false;
};

}  // namespace apollo::cyber::benchmark
