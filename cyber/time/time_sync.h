// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <limits>

#include "cyber/time/time.h"

namespace apollo::cyber {

enum class TimeSyncState { kUnsynced, kSyncing, kLocked, kHoldover, kFault };
enum class TimeSyncMode { kSystem, kVirtual };

enum class TimeSyncSource : uint8_t { kNone, kLocal, kNtp, kPtp, kNtpFallback };

struct TimeSyncStatus {
  TimeSyncState state = TimeSyncState::kUnsynced;
  TimeSyncMode mode = TimeSyncMode::kSystem;
  // NTP time minus CLOCK_REALTIME. Applied only in virtual mode.
  int64_t offset_ns = 0;
  double frequency_ppm = 0;
  uint64_t uncertainty_ns = std::numeric_limits<uint64_t>::max();
  uint64_t sample_age_ns = 0;
  uint64_t source_age_ns = 0;
  bool local_reference = false;
  TimeSyncSource source = TimeSyncSource::kNone;

  const char* SourceName() const {
    switch (source) {
      case TimeSyncSource::kLocal:
        return "local";
      case TimeSyncSource::kNtp:
        return "ntp";
      case TimeSyncSource::kPtp:
        return "ptp";
      case TimeSyncSource::kNtpFallback:
        return "ntp_fallback";
      default:
        return "none";
    }
  }

  const char* StateName() const {
    switch (state) {
      case TimeSyncState::kLocked:
        return "locked";
      case TimeSyncState::kSyncing:
        return "syncing";
      case TimeSyncState::kHoldover:
        return "holdover";
      case TimeSyncState::kFault:
        return "fault";
      default:
        return "unsynced";
    }
  }
  const char* ModeName() const {
    if (state == TimeSyncState::kUnsynced) return "none";
    return mode == TimeSyncMode::kVirtual ? "virtual" : "system";
  }
};

// Read-only client for the host's cyber_timesync service. Never starts a
// process, changes the system clock, or overrides the simulation clock.
class TimeSync final {
 public:
  static TimeSyncStatus GetStatus();
  static bool IsSynced();
  static uint64_t GetUncertaintyNs();
  // On failure returns false and clears *out. status describes this same read.
  static bool TrySyncedNow(Time* out, TimeSyncStatus* status = nullptr);
};

}  // namespace apollo::cyber
