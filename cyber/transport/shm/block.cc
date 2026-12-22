/******************************************************************************
 * Copyright 2018 The Apollo Authors. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *****************************************************************************/

#include "cyber/transport/shm/block.h"

#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "cyber/common/log.h"

namespace apollo {
namespace cyber {
namespace transport {

static_assert(sizeof(Block) <= 1024,
              "Block must fit within ShmConf::BLOCK_SIZE (1024 bytes)");

namespace {

static_assert(std::atomic<int32_t>::is_always_lock_free,
              "Cached PID atomic must be lock-free for async-signal-safe fork");

std::atomic<int32_t> g_cached_self_pid{0};

struct SelfPidAtForkRegistrar {
  SelfPidAtForkRegistrar() noexcept {
    ::pthread_atfork(nullptr, nullptr, []() {
      g_cached_self_pid.store(0, std::memory_order_relaxed);
    });
  }
} g_self_pid_atfork_registrar;

inline int32_t SelfPid() noexcept {
  int32_t pid = g_cached_self_pid.load(std::memory_order_relaxed);
  if (pid <= 0) {
    pid = static_cast<int32_t>(::getpid());
    g_cached_self_pid.store(pid, std::memory_order_relaxed);
  }
  return pid;
}

inline uint64_t PackLockState(int32_t lock_num, int32_t writer_pid) {
  return (static_cast<uint64_t>(static_cast<uint32_t>(writer_pid)) << 32) |
         static_cast<uint64_t>(static_cast<uint32_t>(lock_num));
}

inline int32_t UnpackLockNum(uint64_t packed) {
  return static_cast<int32_t>(static_cast<uint32_t>(packed & 0xFFFFFFFFULL));
}

inline int32_t UnpackWriterPid(uint64_t packed) {
  return static_cast<int32_t>(static_cast<uint32_t>(packed >> 32));
}

uint64_t NowMonotonicNs() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
         static_cast<uint64_t>(ts.tv_nsec);
}

// Parse field 20 (num_threads, token 18 after ')') and field 22 (starttime,
// token 20 after ')') from /proc/<pid>/stat after the last ')'.
void ParseStatFields(const char* after_rparen, long* num_threads,
                     bool* has_num_threads, uint64_t* start_time_ticks,
                     bool* has_start_time) {
  *has_num_threads = false;
  *has_start_time = false;
  const char* p = after_rparen;
  for (int token = 1; token <= 20; ++token) {
    while (*p == ' ' || *p == '\t') {
      ++p;
    }
    if (*p == '\0') {
      return;
    }
    if (token == 18) {
      char* end = nullptr;
      long val = std::strtol(p, &end, 10);
      if (end != p) {
        *num_threads = val;
        *has_num_threads = true;
      }
    } else if (token == 20) {
      char* end = nullptr;
      unsigned long long val = std::strtoull(p, &end, 10);
      if (end != p) {
        *start_time_ticks = static_cast<uint64_t>(val);
        *has_start_time = true;
      }
      return;
    }
    while (*p != '\0' && *p != ' ' && *p != '\t') {
      ++p;
    }
  }
}

uint64_t ReadProcessStartTimeTicks(int32_t pid) {
  if (pid <= 0) {
    return 0;
  }
  char path[64];
  std::snprintf(path, sizeof(path), "/proc/%d/stat", pid);
  FILE* fp = std::fopen(path, "r");
  if (fp == nullptr) {
    return 0;
  }
  char buf[512];
  size_t n = std::fread(buf, 1, sizeof(buf) - 1, fp);
  std::fclose(fp);
  if (n == 0) {
    return 0;
  }
  buf[n] = '\0';
  const char* rparen = std::strrchr(buf, ')');
  if (rparen == nullptr || rparen[1] != ' ') {
    return 0;
  }
  long num_threads = 0;
  bool has_threads = false;
  uint64_t start_ticks = 0;
  bool has_start = false;
  ParseStatFields(rparen + 1, &num_threads, &has_threads, &start_ticks,
                  &has_start);
  return has_start ? start_ticks : 0;
}

uint64_t CurrentProcessStartTimeTicks(int32_t self_pid) {
  static std::atomic<int32_t> cached_pid{0};
  static std::atomic<uint64_t> cached_ticks{0};
  if (cached_pid.load(std::memory_order_acquire) == self_pid) {
    return cached_ticks.load(std::memory_order_relaxed);
  }
  const uint64_t ticks = ReadProcessStartTimeTicks(self_pid);
  cached_ticks.store(ticks, std::memory_order_relaxed);
  cached_pid.store(self_pid, std::memory_order_release);
  return ticks;
}

bool IsProcessDeadOrZombie(int32_t pid, uint64_t expected_start_time_ticks = 0) {
  if (pid <= 0) {
    return false;
  }
  if (kill(static_cast<pid_t>(pid), 0) == -1) {
    if (errno == ESRCH) {
      return true;
    }
    // On EPERM (cross-user process), fall through to /proc/<pid>/stat instead
    // of blindly assuming the process is alive or dead.
  }
  // Check /proc/<pid>/stat for Zombie ('Z'), Dead ('X'/'x'), or PID reuse.
  char path[64];
  std::snprintf(path, sizeof(path), "/proc/%d/stat", pid);
  FILE* fp = std::fopen(path, "r");
  if (fp == nullptr) {
    return errno == ENOENT;
  }
  char buf[512];
  size_t n = std::fread(buf, 1, sizeof(buf) - 1, fp);
  std::fclose(fp);
  if (n == 0) {
    return false;
  }
  buf[n] = '\0';
  // Process comm may contain spaces/parentheses; state char follows last ')'.
  const char* rparen = std::strrchr(buf, ')');
  if (rparen != nullptr && rparen[1] == ' ' && rparen[2] != '\0') {
    const char state = rparen[2];
    if (state == 'X' || state == 'x') {
      return true;
    }
    long num_threads = 1;
    bool has_threads = false;
    uint64_t actual_start_ticks = 0;
    bool has_start = false;
    ParseStatFields(rparen + 1, &num_threads, &has_threads, &actual_start_ticks,
                    &has_start);
    if (state == 'Z') {
      // A multithreaded process whose main thread called pthread_exit() reports
      // 'Z' in /proc/<pid>/stat while worker threads remain alive (num_threads
      // > 1). Only treat 'Z' as dead when num_threads <= 1.
      return has_threads ? (num_threads <= 1) : true;
    }
    if (expected_start_time_ticks != 0 && has_start &&
        actual_start_ticks != expected_start_time_ticks) {
      // PID has been recycled by a newer process since the lock was acquired.
      return true;
    }
  }
  return false;
}

// Small per-thread LIFO hint cache for O(1) ReleaseReadLock() without linear
// scanning or dirtying other readers' cache lines via failed CAS.
struct ThreadReadSlotCache {
  static constexpr uint32_t kCapacity = 8;
  struct Entry {
    const Block* block = nullptr;
    uint32_t slot = 0;
  };
  Entry entries[kCapacity]{};
  uint32_t next_idx = 0;

  void Push(const Block* blk, uint32_t slot) noexcept {
    entries[next_idx & (kCapacity - 1)] = Entry{blk, slot};
    ++next_idx;
  }

  bool Pop(const Block* blk, uint32_t* slot_out) noexcept {
    for (uint32_t step = 1; step <= kCapacity; ++step) {
      Entry& e = entries[(next_idx - step) & (kCapacity - 1)];
      if (e.block == blk) {
        *slot_out = e.slot;
        e.block = nullptr;
        return true;
      }
    }
    return false;
  }
};

inline ThreadReadSlotCache& ReadSlotCache() noexcept {
  thread_local ThreadReadSlotCache cache;
  return cache;
}

}  // namespace

const int32_t Block::kRWLockFree = 0;
const int32_t Block::kWriteExclusive = -1;
const int32_t Block::kMaxTryLockTimes = 5;

Block::Block() : msg_size_(0), msg_info_size_(0), reader_pids_{}, reader_start_time_ticks_{} {}

Block::~Block() {}

bool Block::TryRecoverDeadWriter() {
  uint64_t cur = lock_state_.load(std::memory_order_acquire);
  if (UnpackLockNum(cur) != kWriteExclusive) {
    return false;
  }

  const int32_t owner_pid = UnpackWriterPid(cur);
  const int32_t self_pid = SelfPid();
  if (owner_pid <= 0 || owner_pid == self_pid) {
    return false;
  }

  const uint64_t expected_start =
      writer_start_time_ticks_.load(std::memory_order_acquire);
  if (!IsProcessDeadOrZombie(owner_pid, expected_start)) {
    return false;
  }

  // Claim exclusive ownership briefly to scrub half-written metadata and bump
  // generation so any stale notification referencing the crashed write is
  // rejected by readers.
  const uint64_t claim = PackLockState(kWriteExclusive, self_pid);
  if (!lock_state_.compare_exchange_strong(cur, claim,
                                           std::memory_order_acq_rel,
                                           std::memory_order_relaxed)) {
    return false;
  }

  generation_.fetch_add(1, std::memory_order_relaxed);
  msg_size_ = 0;
  msg_info_size_ = 0;
  writer_start_time_ticks_.store(0, std::memory_order_release);
  lock_time_ns_.store(0, std::memory_order_release);
  lock_state_.store(PackLockState(kRWLockFree, 0), std::memory_order_release);
  AWARN << "Recovered SHM block write lock from dead/zombie writer pid="
        << owner_pid;
  return true;
}

uint32_t Block::TryRecoverDeadReaders() {
  const int32_t self_pid = SelfPid();
  int32_t live_pids[kMaxTrackedReaders];
  uint32_t live_count = 0;
  uint32_t recovered = 0;

  for (uint32_t i = 0; i < kMaxTrackedReaders; ++i) {
    int32_t pid = reader_pids_[i].load(std::memory_order_acquire);
    const int32_t owner = std::abs(pid);
    if (owner == 0 || owner == self_pid) {
      continue;
    }
    // Only use reader_start_time_ticks_ for committed (positive) PID slots;
    // negative PIDs are in-flight reservations whose start_ticks may not be
    // published yet.
    const uint64_t expected_start =
        (pid > 0) ? reader_start_time_ticks_[i].load(std::memory_order_acquire)
                  : 0ULL;
    if (expected_start == 0) {
      bool already_live = false;
      for (uint32_t j = 0; j < live_count; ++j) {
        if (live_pids[j] == owner) {
          already_live = true;
          break;
        }
      }
      if (already_live) {
        continue;
      }
    }
    if (!IsProcessDeadOrZombie(owner, expected_start)) {
      if (expected_start == 0 && live_count < kMaxTrackedReaders) {
        live_pids[live_count++] = owner;
      }
      continue;
    }
    if (reader_pids_[i].compare_exchange_strong(pid, 0,
                                                std::memory_order_acq_rel,
                                                std::memory_order_relaxed)) {
      ++recovered;
      AWARN << "Recovered SHM block read lock from dead/zombie reader pid="
            << pid;
    }
  }
  return recovered;
}

bool Block::TryLockForWriteFast() { return TryLockForWrite(false); }

bool Block::TryLockForWrite(bool allow_recovery) {
  return TryLockForWriteImpl(allow_recovery, SelfPid());
}

bool Block::TryLockForWriteImpl(bool allow_recovery, int32_t self_pid) {
  // The first slot is normally occupied on a busy block. A relaxed hint
  // can only reject an attempt. Successful writers still perform the full
  // seq_cst check after claiming the exclusive lock.
  if (!allow_recovery && reader_pids_[0].load(std::memory_order_relaxed)) {
    return false;
  }
  uint64_t expected = PackLockState(kRWLockFree, 0);
  const uint64_t desired = PackLockState(kWriteExclusive, self_pid);

  // Dekker step 1 (writer): publish kWriteExclusive with seq_cst before
  // scanning reader_pids_[].
  if (!lock_state_.compare_exchange_strong(expected, desired,
                                           std::memory_order_seq_cst,
                                           std::memory_order_relaxed)) {
    if (allow_recovery && UnpackLockNum(expected) == kWriteExclusive &&
        TryRecoverDeadWriter()) {
      expected = PackLockState(kRWLockFree, 0);
      if (!lock_state_.compare_exchange_strong(expected, desired,
                                               std::memory_order_seq_cst,
                                               std::memory_order_relaxed)) {
        return false;
      }
    } else {
      return false;
    }
  }

  // Dekker step 2 (writer): verify no live reader holds any slot.
  for (uint32_t i = 0; i < kMaxTrackedReaders; ++i) {
    int32_t pid = reader_pids_[i].load(std::memory_order_seq_cst);
    if (pid == 0) {
      continue;
    }
    const int32_t owner = std::abs(pid);
    const uint64_t expected_start =
        (pid > 0) ? reader_start_time_ticks_[i].load(std::memory_order_acquire)
                  : 0ULL;
    if (!allow_recovery || owner == self_pid ||
        !IsProcessDeadOrZombie(owner, expected_start)) {
      lock_state_.store(PackLockState(kRWLockFree, 0),
                        std::memory_order_release);
      return false;
    }
    // Dead/zombie reader detected while we hold kWriteExclusive: reclaim slot.
    if (reader_pids_[i].compare_exchange_strong(pid, 0,
                                                std::memory_order_acq_rel,
                                                std::memory_order_relaxed)) {
      AWARN << "Recovered SHM block read lock from dead/zombie reader pid="
            << pid;
    } else if (pid != 0) {
      // Slot changed under us (e.g., reused by a live reader); abort cleanly.
      lock_state_.store(PackLockState(kRWLockFree, 0),
                        std::memory_order_release);
      return false;
    }
  }

  generation_.fetch_add(1, std::memory_order_relaxed);
  writer_start_time_ticks_.store(CurrentProcessStartTimeTicks(self_pid),
                                 std::memory_order_release);
  lock_time_ns_.store(NowMonotonicNs(), std::memory_order_release);
  return true;
}

bool Block::TryLockForReadFast() { return TryLockForRead(false); }

bool Block::TryLockForRead(bool allow_recovery) {
  // Fast reject if a writer currently holds the block.
  uint64_t cur = lock_state_.load(std::memory_order_acquire);
  if (UnpackLockNum(cur) == kWriteExclusive) {
    if (allow_recovery && TryRecoverDeadWriter()) {
      // Dirty block recovered from crashed writer: do NOT expose partial data
      // to readers; return false so future writers can reuse the block cleanly.
      return false;
    }
    return false;
  }

  const int32_t self_pid = SelfPid();

  // A negative PID reserves a slot while checking the writer. A concurrent
  // release from the same process may only take a committed (positive) slot.
  // Both states exclude writers and can be recovered if the owner dies.
  for (int pass = 0; pass < 2; ++pass) {
    // Prefer low slots so a single reader can release without scanning.
    for (uint32_t idx = 0; idx < kMaxTrackedReaders; ++idx) {
      if (reader_pids_[idx].load(std::memory_order_relaxed) != 0) continue;
      int32_t empty = 0;
      if (reader_pids_[idx].compare_exchange_strong(
              empty, -self_pid, std::memory_order_seq_cst,
              std::memory_order_relaxed)) {
        // Dekker step 2 (reader): check lock_state_ with seq_cst. If a writer
        // concurrently set kWriteExclusive, relinquish our slot and fail.
        if (UnpackLockNum(lock_state_.load(std::memory_order_seq_cst)) ==
            kWriteExclusive) {
          reader_pids_[idx].store(0, std::memory_order_release);
          return false;
        }
        reader_start_time_ticks_[idx].store(
            CurrentProcessStartTimeTicks(self_pid), std::memory_order_release);
        int32_t reserved = -self_pid;
        if (!reader_pids_[idx].compare_exchange_strong(
                reserved, self_pid, std::memory_order_seq_cst,
                std::memory_order_relaxed)) {
          return false;
        }
        ReadSlotCache().Push(this, idx);
        return true;
      }
    }
    // All 64 slots full: attempt dead-reader recovery once when permitted.
    if (allow_recovery && pass == 0 && TryRecoverDeadReaders() > 0) {
      continue;
    }
    break;
  }
  AWARN << "SHM block reached max concurrent readers (" << kMaxTrackedReaders
        << "); failing read lock closed.";
  return false;
}

void Block::ReleaseWriteLock() {
  const int32_t self_pid = SelfPid();
  uint64_t expected = PackLockState(kWriteExclusive, self_pid);
  if (lock_state_.load(std::memory_order_relaxed) == expected) {
    writer_start_time_ticks_.store(0, std::memory_order_release);
    lock_time_ns_.store(0, std::memory_order_release);
  }
  if (!lock_state_.compare_exchange_strong(expected,
                                           PackLockState(kRWLockFree, 0),
                                           std::memory_order_acq_rel,
                                           std::memory_order_relaxed)) {
    AWARN << "ReleaseWriteLock called by pid=" << self_pid
          << " without holding write lock (state_lock_num="
          << UnpackLockNum(expected)
          << ", owner_pid=" << UnpackWriterPid(expected) << ").";
  }
}

void Block::ReleaseReadLock() {
  const int32_t self_pid = SelfPid();
  uint32_t hint = 0;
  if (ReadSlotCache().Pop(this, &hint) && hint < kMaxTrackedReaders &&
      reader_pids_[hint].load(std::memory_order_relaxed) == self_pid) {
    int32_t expected = self_pid;
    if (reader_pids_[hint].compare_exchange_strong(expected, 0,
                                                   std::memory_order_acq_rel,
                                                   std::memory_order_relaxed)) {
      return;
    }
  }
  for (uint32_t i = 0; i < kMaxTrackedReaders; ++i) {
    // Relaxed pre-check avoids exclusive cache-line steals on other readers'
    // slots when multiple processes hold concurrent read leases.
    if (reader_pids_[i].load(std::memory_order_relaxed) != self_pid) {
      continue;
    }
    int32_t expected = self_pid;
    if (reader_pids_[i].compare_exchange_strong(expected, 0,
                                                std::memory_order_acq_rel,
                                                std::memory_order_relaxed)) {
      return;
    }
  }
}

void Block::SimulateDeadWriterLockForTest(int32_t dead_pid) {
  writer_start_time_ticks_.store(0, std::memory_order_release);
  lock_state_.store(PackLockState(kWriteExclusive, dead_pid),
                    std::memory_order_release);
  lock_time_ns_.store(NowMonotonicNs(), std::memory_order_release);
}

void Block::SimulateDeadReaderLockForTest(int32_t dead_pid) {
  if (UnpackLockNum(lock_state_.load(std::memory_order_acquire)) ==
      kWriteExclusive) {
    return;
  }
  for (uint32_t i = 0; i < kMaxTrackedReaders; ++i) {
    int32_t empty = 0;
    if (reader_pids_[i].compare_exchange_strong(empty, dead_pid,
                                                std::memory_order_acq_rel,
                                                std::memory_order_relaxed)) {
      reader_start_time_ticks_[i].store(0, std::memory_order_release);
      return;
    }
  }
}

void Block::SimulateReusedPidWriterLockForTest(
    int32_t pid, uint64_t stale_start_time_ticks) {
  writer_start_time_ticks_.store(stale_start_time_ticks,
                                 std::memory_order_release);
  lock_state_.store(PackLockState(kWriteExclusive, pid),
                    std::memory_order_release);
  lock_time_ns_.store(NowMonotonicNs(), std::memory_order_release);
}

void Block::SimulateReusedPidReaderLockForTest(
    int32_t pid, uint64_t stale_start_time_ticks) {
  if (UnpackLockNum(lock_state_.load(std::memory_order_acquire)) ==
      kWriteExclusive) {
    return;
  }
  for (uint32_t i = 0; i < kMaxTrackedReaders; ++i) {
    int32_t empty = 0;
    if (reader_pids_[i].compare_exchange_strong(empty, pid,
                                                std::memory_order_acq_rel,
                                                std::memory_order_relaxed)) {
      reader_start_time_ticks_[i].store(stale_start_time_ticks,
                                        std::memory_order_release);
      return;
    }
  }
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
