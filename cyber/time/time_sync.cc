// SPDX-License-Identifier: Apache-2.0
#include "cyber/time/time_sync.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cmath>
#include <cstdlib>
#include <locale>
#include <sstream>
#include <string>

namespace apollo::cyber {
namespace {
constexpr int64_t kSecond = 1000000000;
constexpr int64_t kHeartbeatLimit = 2 * kSecond;
constexpr int64_t kJumpLimit = 2000000;
constexpr int64_t kMaxOffset = 10LL * 366 * 86400 * kSecond;

struct Sample {
  TimeSyncStatus status;
  int64_t mono = 0;
  int64_t wall = 0;
  int64_t skew_ppb = 0;
  int64_t limit = 0;
  int64_t timeout = 0;
};

Sample ReadSample() {
  Sample sample;
  auto& st = sample.status;
  const char* dir = std::getenv("CYBER_TIMESYNC_DIR");
  const auto path =
      std::string(dir && *dir ? dir : "/run/cyber-timesync") + "/status";
  const int fd =
      open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return sample;

  // The publisher uses atomic rename. Never consume a partially written or
  // world-writable record, even if an unprivileged service uses /tmp.
  struct stat sb {};
  char buf[512];
  ssize_t count = -1;
  if (fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode) &&
      (sb.st_uid == 0 || sb.st_uid == geteuid()) && !(sb.st_mode & 0022) &&
      sb.st_size > 0 && sb.st_size < static_cast<off_t>(sizeof(buf))) {
    count = read(fd, buf, sizeof(buf));
  }
  close(fd);
  st.state = TimeSyncState::kFault;
  if (count <= 0 || count != sb.st_size) return sample;

  std::istringstream in(std::string(buf, count));
  in.imbue(std::locale::classic());
  std::string version, mode, state, extra;
  int64_t freq, error, age;
  if (!(in >> version >> mode >> state >> st.local_reference >> sample.mono >>
        sample.wall >> st.offset_ns >> freq >> sample.skew_ppb >> error >>
        sample.limit >> age >> sample.timeout) ||
      (version != "CTS1" && version != "CTS2") ||
      (mode != "system" && mode != "virtual") || sample.mono <= 0 ||
      sample.wall <= 0 || st.offset_ns < -kMaxOffset ||
      st.offset_ns > kMaxOffset || freq < -100000000 || freq > 100000000 ||
      sample.skew_ppb < 0 || sample.skew_ppb > 1000000000 || error < 0 ||
      error > kMaxOffset || age < 0 || age > kMaxOffset || sample.limit <= 0 ||
      sample.limit > kSecond || sample.timeout < kSecond ||
      sample.timeout > 86400 * kSecond) {
    return sample;
  }
  if (version == "CTS2") {
    std::string source;
    if (st.local_reference || !(in >> source)) return sample;
    if (source == "ptp") {
      st.source = TimeSyncSource::kPtp;
    } else if (source == "ntp_fallback") {
      st.source = TimeSyncSource::kNtpFallback;
    } else if (source != "none" || state == "locked") {
      return sample;
    }
  } else if (st.local_reference) {
    st.source = TimeSyncSource::kLocal;
  } else if (state == "locked" || state == "holdover") {
    st.source = TimeSyncSource::kNtp;
  }
  if (in >> extra) return sample;
  st.mode = mode == "virtual" ? TimeSyncMode::kVirtual : TimeSyncMode::kSystem;
  st.frequency_ppm = freq / 1000.0;
  st.uncertainty_ns = error;
  st.source_age_ns = age;
  if (state == "syncing") st.state = TimeSyncState::kSyncing;
  if (state == "locked") st.state = TimeSyncState::kLocked;
  if (state == "holdover") st.state = TimeSyncState::kHoldover;
  return sample;
}

TimeSyncStatus ReadTime(Time* result) {
  // Avoid per-message IPC. Each thread refreshes its immutable snapshot at
  // most once per 50 ms. Wall jumps and deadlines are checked on every read.
  thread_local Sample sample;
  thread_local uint64_t refresh_ns = 0;
  const auto start = Time::MonoTime().ToNanosecond();
  if (start >= refresh_ns) {
    sample = ReadSample();
    refresh_ns = start + 50000000;
  }
  *result = Time::MIN;
  auto st = sample.status;
  if (st.state == TimeSyncState::kUnsynced ||
      st.state == TimeSyncState::kFault) {
    st.uncertainty_ns = UINT64_MAX;
    return st;
  }
  const auto wall = static_cast<int64_t>(Time::Now().ToNanosecond());
  const auto mono = static_cast<int64_t>(Time::MonoTime().ToNanosecond());
  const auto elapsed = mono - sample.mono;
  const auto wall_elapsed = wall - sample.wall;
  if (elapsed < 0 || elapsed > kHeartbeatLimit || wall_elapsed < -kJumpLimit ||
      wall_elapsed > kHeartbeatLimit + kJumpLimit ||
      std::abs(wall_elapsed - elapsed) > kJumpLimit) {
    st.state = TimeSyncState::kFault;
    st.uncertainty_ns = UINT64_MAX;
    return st;
  }
  st.sample_age_ns = elapsed;
  if (!st.local_reference) st.source_age_ns += elapsed;
  if (st.mode == TimeSyncMode::kVirtual) {
    st.offset_ns -= std::llround(st.frequency_ppm * elapsed / 1e6);
  }
  st.uncertainty_ns += (sample.skew_ppb * elapsed + kSecond - 1) / kSecond;
  if (st.state == TimeSyncState::kLocked) {
    if (st.source_age_ns >= static_cast<uint64_t>(sample.timeout)) {
      st.state = TimeSyncState::kHoldover;
    } else if (st.uncertainty_ns > static_cast<uint64_t>(sample.limit)) {
      st.state = TimeSyncState::kSyncing;
    } else {
      const auto delta = st.mode == TimeSyncMode::kVirtual ? st.offset_ns : 0;
      if (wall <= 0 || delta <= -wall || delta > INT64_MAX - wall) {
        st.state = TimeSyncState::kFault;
      } else {
        *result = Time(static_cast<uint64_t>(wall + delta));
      }
    }
  }
  if (st.state != TimeSyncState::kLocked) st.uncertainty_ns = UINT64_MAX;
  return st;
}
}  // namespace

TimeSyncStatus TimeSync::GetStatus() {
  Time value;
  return ReadTime(&value);
}

bool TimeSync::IsSynced() {
  return GetStatus().state == TimeSyncState::kLocked;
}

uint64_t TimeSync::GetUncertaintyNs() { return GetStatus().uncertainty_ns; }

bool TimeSync::TrySyncedNow(Time* out, TimeSyncStatus* status) {
  if (!out) return false;
  const auto st = ReadTime(out);
  if (status) *status = st;
  return st.state == TimeSyncState::kLocked;
}

Time Time::SyncedNow() {
  Time value;
  TimeSync::TrySyncedNow(&value);
  return value;
}

}  // namespace apollo::cyber
