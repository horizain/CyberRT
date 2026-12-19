// SPDX-License-Identifier: Apache-2.0
#include "cyber/time/time_sync.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <locale>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>

namespace apollo::cyber {
namespace {
constexpr int64_t kSecond = 1000000000;
constexpr int64_t kHeartbeatLimit = 2 * kSecond;
constexpr int64_t kJumpLimit = 2000000;
constexpr int64_t kMaxOffset = 10LL * 366 * 86400 * kSecond;
constexpr uint64_t kProbeIntervalNs = 50000000ULL;

constexpr uint32_t kShmMagic = 0x4D535443u;  // "CTSM" little-endian
constexpr uint32_t kShmVersion = 1u;
constexpr size_t kShmSize = 128;

struct alignas(8) ShmRecord {
  uint32_t magic;
  uint32_t version;
  uint64_t seq;
  uint8_t mode;             // 0=system, 1=virtual
  uint8_t state;            // 0=unsynced, 1=syncing, 2=locked, 3=holdover, 4=fault
  uint8_t source;           // 0=none, 1=local, 2=ntp, 3=ptp, 4=ntp_fallback
  uint8_t local_reference;  // 0 or 1
  uint32_t flags;           // bit 0: CTS2 semantics
  int64_t mono_ns;
  int64_t wall_ns;
  int64_t offset_ns;
  int64_t freq_mppb;
  int64_t skew_ppb;
  int64_t error_ns;
  int64_t limit_ns;
  int64_t age_ns;
  int64_t timeout_ns;
  uint64_t writer_pid;
  uint64_t reserved[3];
};
static_assert(sizeof(ShmRecord) == kShmSize, "ShmRecord layout must be 128B");
static_assert(sizeof(ShmRecord) % sizeof(uint64_t) == 0,
              "ShmRecord must be 64-bit word aligned");
static_assert(std::atomic<uint64_t>::is_always_lock_free,
              "ShmRecord::seq must be lock-free");

struct Sample {
  TimeSyncStatus status;
  int64_t mono = 0;
  int64_t wall = 0;
  int64_t skew_ppb = 0;
  int64_t limit = 0;
  int64_t timeout = 0;
};

std::string_view ResolveDirView() {
  const char* dir = std::getenv("CYBER_TIMESYNC_DIR");
  return (dir && *dir) ? std::string_view(dir)
                       : std::string_view("/run/cyber-timesync");
}

bool ReadFromShm(const uint64_t* words, Sample* out) {
  constexpr size_t kWordCount = kShmSize / sizeof(uint64_t);
  uint64_t raw[kWordCount];
  for (int attempt = 0; attempt < 8; ++attempt) {
    if (attempt >= 4) {
      std::this_thread::yield();
    }
    const uint64_t s1 = __atomic_load_n(&words[1], __ATOMIC_ACQUIRE);
    if (s1 == 0 || (s1 & 1ULL) != 0) {
      continue;
    }
    for (size_t i = 0; i < kWordCount; ++i) {
      raw[i] = __atomic_load_n(&words[i], __ATOMIC_RELAXED);
    }
    std::atomic_thread_fence(std::memory_order_acquire);
    const uint64_t s2 = __atomic_load_n(&words[1], __ATOMIC_ACQUIRE);
    if (s1 != s2) {
      continue;
    }

    ShmRecord local{};
    std::memcpy(&local, raw, sizeof(local));

    Sample sample;
    auto& st = sample.status;
    if (local.magic != kShmMagic || local.version != kShmVersion) {
      st.state = TimeSyncState::kFault;
      *out = sample;
      return true;
    }
    if (local.state == 0) {
      st.state = TimeSyncState::kUnsynced;
      *out = sample;
      return true;
    }
    st.state = TimeSyncState::kFault;
    if (local.mode > 1 || local.state > 4 || local.source > 4 ||
        local.local_reference > 1 || local.mono_ns <= 0 || local.wall_ns <= 0 ||
        local.offset_ns < -kMaxOffset || local.offset_ns > kMaxOffset ||
        local.freq_mppb < -100000000 || local.freq_mppb > 100000000 ||
        local.skew_ppb < 0 || local.skew_ppb > 1000000000 ||
        local.error_ns < 0 || local.error_ns > kMaxOffset || local.age_ns < 0 ||
        local.age_ns > kMaxOffset || local.limit_ns <= 0 ||
        local.limit_ns > kSecond || local.timeout_ns < kSecond ||
        local.timeout_ns > 86400 * kSecond) {
      *out = sample;
      return true;
    }
    const bool cts2 = (local.flags & 1u) != 0;
    if (cts2) {
      if (local.local_reference != 0) {
        *out = sample;
        return true;
      }
      if (local.source == 3) {
        st.source = TimeSyncSource::kPtp;
      } else if (local.source == 4) {
        st.source = TimeSyncSource::kNtpFallback;
      } else if (local.source != 0 || local.state == 2) {
        *out = sample;
        return true;
      }
    } else if (local.local_reference != 0) {
      st.source = TimeSyncSource::kLocal;
    } else if (local.state == 2 || local.state == 3) {
      st.source = TimeSyncSource::kNtp;
    }
    st.local_reference = (local.local_reference != 0);
    st.mode =
        (local.mode == 1) ? TimeSyncMode::kVirtual : TimeSyncMode::kSystem;
    st.offset_ns = local.offset_ns;
    st.frequency_ppm = local.freq_mppb / 1000.0;
    st.uncertainty_ns = static_cast<uint64_t>(local.error_ns);
    st.source_age_ns = static_cast<uint64_t>(local.age_ns);
    switch (local.state) {
      case 1:
        st.state = TimeSyncState::kSyncing;
        break;
      case 2:
        st.state = TimeSyncState::kLocked;
        break;
      case 3:
        st.state = TimeSyncState::kHoldover;
        break;
      default:
        st.state = TimeSyncState::kFault;
        break;
    }
    sample.mono = local.mono_ns;
    sample.wall = local.wall_ns;
    sample.skew_ppb = local.skew_ppb;
    sample.limit = local.limit_ns;
    sample.timeout = local.timeout_ns;
    *out = sample;
    return true;
  }
  Sample fault;
  fault.status.state = TimeSyncState::kFault;
  *out = fault;
  return false;
}

enum class OpenShmResult { kMapped, kMissing, kFault };

struct ShmCache {
  std::string dir;
  const uint64_t* rec = nullptr;
  size_t map_len = 0;
  dev_t dev = 0;
  ino_t ino = 0;
  uint64_t last_probe_ns = 0;
  Sample text_sample;
  uint64_t text_refresh_ns = 0;
  bool shm_fault = false;

  ~ShmCache() { Unmap(); }

  void Unmap() {
    if (rec != nullptr && map_len > 0) {
      ::munmap(const_cast<uint64_t*>(rec), map_len);
    }
    rec = nullptr;
    map_len = 0;
    dev = 0;
    ino = 0;
  }

  void ResetForDir(std::string_view new_dir) {
    Unmap();
    dir.assign(new_dir.data(), new_dir.size());
    last_probe_ns = 0;
    text_sample = Sample{};
    text_refresh_ns = 0;
    shm_fault = false;
  }

  OpenShmResult ProbeShm() {
    const std::string shm_path = dir + "/status.shm";
    const int fd =
        open(shm_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
      const int err = errno;
      Unmap();
      if (err == ENOENT) {
        shm_fault = false;
        return OpenShmResult::kMissing;
      }
      shm_fault = true;
      return OpenShmResult::kFault;
    }
    struct stat sb {};
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) ||
        (sb.st_uid != 0 && sb.st_uid != geteuid()) || (sb.st_mode & 0022) ||
        sb.st_size != static_cast<off_t>(kShmSize)) {
      close(fd);
      Unmap();
      shm_fault = true;
      return OpenShmResult::kFault;
    }
    if (rec != nullptr && sb.st_dev == dev && sb.st_ino == ino &&
        static_cast<size_t>(sb.st_size) == map_len) {
      close(fd);
      shm_fault = false;
      return OpenShmResult::kMapped;
    }
    void* ptr = ::mmap(nullptr, static_cast<size_t>(sb.st_size), PROT_READ,
                       MAP_SHARED, fd, 0);
    close(fd);
    if (ptr == MAP_FAILED) {
      Unmap();
      shm_fault = true;
      return OpenShmResult::kFault;
    }
    Unmap();
    rec = static_cast<const uint64_t*>(ptr);
    map_len = static_cast<size_t>(sb.st_size);
    dev = sb.st_dev;
    ino = sb.st_ino;
    shm_fault = false;
    return OpenShmResult::kMapped;
  }
};

Sample ReadSample(const std::string& dir) {
  Sample sample;
  auto& st = sample.status;
  const auto path = dir + "/status";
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
  // Steady-state reads use the wait-free seqlock mmap (status.shm) with zero
  // syscalls and zero allocations. Cold open/re-open and legacy text status
  // fallback are rate-limited to once per 50 ms per thread.
  thread_local ShmCache cache;
  const std::string_view cur_dir = ResolveDirView();
  if (cache.dir != cur_dir) {
    cache.ResetForDir(cur_dir);
  }
  const uint64_t start = Time::MonoTime().ToNanosecond();

  Sample sample;
  bool have_sample = false;
  bool fast_shm_hit = false;

  if (cache.rec != nullptr) {
    Sample shm_sample;
    const bool consistent = ReadFromShm(cache.rec, &shm_sample);
    const int64_t mono_now = static_cast<int64_t>(start);
    const bool fresh = consistent &&
                       shm_sample.status.state != TimeSyncState::kUnsynced &&
                       shm_sample.mono > 0 && mono_now >= shm_sample.mono &&
                       (mono_now - shm_sample.mono) <= kHeartbeatLimit;
    if (fresh) {
      sample = shm_sample;
      have_sample = true;
      fast_shm_hit = true;
    } else if (start >= cache.last_probe_ns) {
      cache.last_probe_ns = start + kProbeIntervalNs;
      const OpenShmResult res = cache.ProbeShm();
      if (res == OpenShmResult::kMapped) {
        (void)ReadFromShm(cache.rec, &sample);
        have_sample = true;
      } else if (res == OpenShmResult::kFault) {
        sample.status.state = TimeSyncState::kFault;
        have_sample = true;
      }
    } else {
      sample = shm_sample;
      have_sample = true;
    }
  } else {
    if (start >= cache.last_probe_ns) {
      cache.last_probe_ns = start + kProbeIntervalNs;
      const OpenShmResult res = cache.ProbeShm();
      if (res == OpenShmResult::kMapped) {
        (void)ReadFromShm(cache.rec, &sample);
        have_sample = true;
      } else if (res == OpenShmResult::kFault) {
        sample.status.state = TimeSyncState::kFault;
        have_sample = true;
      }
    } else if (cache.shm_fault) {
      sample.status.state = TimeSyncState::kFault;
      have_sample = true;
    }
  }

  if (!have_sample) {
    if (start >= cache.text_refresh_ns) {
      cache.text_sample = ReadSample(cache.dir);
      cache.text_refresh_ns = start + kProbeIntervalNs;
    }
    sample = cache.text_sample;
  }

  *result = Time::MIN;
  auto st = sample.status;
  if (st.state == TimeSyncState::kUnsynced ||
      st.state == TimeSyncState::kFault) {
    st.uncertainty_ns = UINT64_MAX;
    return st;
  }
  const auto wall = static_cast<int64_t>(Time::Now().ToNanosecond());
  const auto mono =
      fast_shm_hit ? static_cast<int64_t>(start)
                   : static_cast<int64_t>(Time::MonoTime().ToNanosecond());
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
