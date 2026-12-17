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

#include <signal.h>
#include <time.h>
#include <unistd.h>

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

// Parse field 20 (num_threads) from /proc/<pid>/stat after the last ')'.
// Field 3 (state) is token 1 after ')'; field 20 (num_threads) is token 18.
bool ParseNumThreadsFromStat(const char* after_rparen, long* num_threads) {
  const char* p = after_rparen;
  for (int token = 1; token <= 18; ++token) {
    while (*p == ' ' || *p == '\t') {
      ++p;
    }
    if (*p == '\0') {
      return false;
    }
    if (token == 18) {
      char* end = nullptr;
      long val = std::strtol(p, &end, 10);
      if (end == p) {
        return false;
      }
      *num_threads = val;
      return true;
    }
    while (*p != '\0' && *p != ' ' && *p != '\t') {
      ++p;
    }
  }
  return false;
}

bool IsProcessDeadOrZombie(int32_t pid) {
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
  // Check /proc/<pid>/stat for Zombie ('Z') or Dead ('X'/'x') state.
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
    if (state == 'Z') {
      // A multithreaded process whose main thread called pthread_exit() reports
      // 'Z' in /proc/<pid>/stat while worker threads remain alive (num_threads
      // > 1). Only treat 'Z' as dead when num_threads <= 1.
      long num_threads = 1;
      if (ParseNumThreadsFromStat(rparen + 1, &num_threads)) {
        return num_threads <= 1;
      }
      return true;
    }
  }
  return false;
}

}  // namespace

const int32_t Block::kRWLockFree = 0;
const int32_t Block::kWriteExclusive = -1;
const int32_t Block::kMaxTryLockTimes = 5;

Block::Block() : msg_size_(0), msg_info_size_(0), reader_pids_{} {}

Block::~Block() {}

bool Block::TryRecoverDeadWriter() {
  uint64_t cur = lock_state_.load(std::memory_order_acquire);
  if (UnpackLockNum(cur) != kWriteExclusive) {
    return false;
  }

  const int32_t owner_pid = UnpackWriterPid(cur);
  const int32_t self_pid = static_cast<int32_t>(getpid());
  if (owner_pid <= 0 || owner_pid == self_pid) {
    return false;
  }

  if (!IsProcessDeadOrZombie(owner_pid)) {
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
  lock_time_ns_.store(0, std::memory_order_release);
  lock_state_.store(PackLockState(kRWLockFree, 0), std::memory_order_release);
  AWARN << "Recovered SHM block write lock from dead/zombie writer pid="
        << owner_pid;
  return true;
}

uint32_t Block::TryRecoverDeadReaders() {
  const int32_t self_pid = static_cast<int32_t>(getpid());
  int32_t live_pids[kMaxTrackedReaders];
  uint32_t live_count = 0;
  uint32_t recovered = 0;

  for (uint32_t i = 0; i < kMaxTrackedReaders; ++i) {
    int32_t pid = reader_pids_[i].load(std::memory_order_acquire);
    const int32_t owner = std::abs(pid);
    if (owner == 0 || owner == self_pid) {
      continue;
    }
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
    if (!IsProcessDeadOrZombie(owner)) {
      if (live_count < kMaxTrackedReaders) {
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
  return TryLockForWriteImpl(allow_recovery, static_cast<int32_t>(getpid()));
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
    if (!allow_recovery || owner == self_pid || !IsProcessDeadOrZombie(owner)) {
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
  lock_time_ns_.store(NowMonotonicNs(), std::memory_order_release);
  return true;
}

bool Block::TryLockForRead() {
  // Fast reject if a writer currently holds the block.
  uint64_t cur = lock_state_.load(std::memory_order_acquire);
  if (UnpackLockNum(cur) == kWriteExclusive) {
    if (TryRecoverDeadWriter()) {
      // Dirty block recovered from crashed writer: do NOT expose partial data
      // to readers; return false so future writers can reuse the block cleanly.
      return false;
    }
    return false;
  }

  const int32_t self_pid = static_cast<int32_t>(getpid());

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
        reader_pids_[idx].store(self_pid, std::memory_order_seq_cst);
        return true;
      }
    }
    // All 64 slots full: attempt dead-reader recovery once before failing closed.
    if (pass == 0 && TryRecoverDeadReaders() > 0) {
      continue;
    }
    break;
  }
  AWARN << "SHM block reached max concurrent readers (" << kMaxTrackedReaders
        << "); failing read lock closed.";
  return false;
}

void Block::ReleaseWriteLock() {
  const int32_t self_pid = static_cast<int32_t>(getpid());
  uint64_t expected = PackLockState(kWriteExclusive, self_pid);
  if (lock_state_.load(std::memory_order_relaxed) == expected) {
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
  const int32_t self_pid = static_cast<int32_t>(getpid());
  for (uint32_t i = 0; i < kMaxTrackedReaders; ++i) {
    int32_t expected = self_pid;
    if (reader_pids_[i].compare_exchange_strong(expected, 0,
                                                std::memory_order_acq_rel,
                                                std::memory_order_relaxed)) {
      return;
    }
  }
}

void Block::SimulateDeadWriterLockForTest(int32_t dead_pid) {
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
      return;
    }
  }
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
