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
#include <cstring>

#include "cyber/common/log.h"

namespace apollo {
namespace cyber {
namespace transport {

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

bool IsProcessDeadOrZombie(int32_t pid) {
  if (pid <= 0) {
    return false;
  }
  if (kill(static_cast<pid_t>(pid), 0) == -1) {
    return errno == ESRCH;
  }
  // Check /proc/<pid>/stat for Zombie ('Z') or Dead ('X') state.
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
    if (state == 'Z' || state == 'X') {
      return true;
    }
  }
  return false;
}

}  // namespace

const int32_t Block::kRWLockFree = 0;
const int32_t Block::kWriteExclusive = -1;
const int32_t Block::kMaxTryLockTimes = 5;

Block::Block() : msg_size_(0), msg_info_size_(0) {}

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

  // Single atomic CAS from (owner_pid, kWriteExclusive) -> (0, kRWLockFree).
  // Zero out potentially half-written metadata before unlocking via a brief
  // ownership claim by self_pid, then release cleanly.
  const uint64_t claim = PackLockState(kWriteExclusive, self_pid);
  if (!lock_state_.compare_exchange_strong(cur, claim,
                                           std::memory_order_acq_rel,
                                           std::memory_order_relaxed)) {
    return false;
  }

  msg_size_ = 0;
  msg_info_size_ = 0;
  lock_time_ns_.store(0, std::memory_order_release);
  lock_state_.store(PackLockState(kRWLockFree, 0), std::memory_order_release);
  AWARN << "Recovered SHM block write lock from dead/zombie writer pid="
        << owner_pid;
  return true;
}

bool Block::TryLockForWrite() {
  const int32_t self_pid = static_cast<int32_t>(getpid());
  uint64_t expected = PackLockState(kRWLockFree, 0);
  const uint64_t desired = PackLockState(kWriteExclusive, self_pid);

  if (!lock_state_.compare_exchange_strong(expected, desired,
                                           std::memory_order_acq_rel,
                                           std::memory_order_relaxed)) {
    if (UnpackLockNum(expected) == kWriteExclusive && TryRecoverDeadWriter()) {
      expected = PackLockState(kRWLockFree, 0);
      if (!lock_state_.compare_exchange_strong(expected, desired,
                                               std::memory_order_acq_rel,
                                               std::memory_order_relaxed)) {
        return false;
      }
    } else {
      ADEBUG << "lock num: " << UnpackLockNum(expected);
      return false;
    }
  }
  lock_time_ns_.store(NowMonotonicNs(), std::memory_order_release);
  return true;
}

bool Block::TryLockForRead() {
  uint64_t cur = lock_state_.load(std::memory_order_acquire);
  int32_t lock_num = UnpackLockNum(cur);
  if (lock_num < kRWLockFree) {
    if (lock_num == kWriteExclusive && TryRecoverDeadWriter()) {
      // Dirty block recovered from crashed writer: do NOT expose partial data
      // to readers; return false so future writers can reuse the block cleanly.
      return false;
    }
    AINFO << "block is being written.";
    return false;
  }

  int32_t try_times = 0;
  while (true) {
    const uint64_t desired = PackLockState(lock_num + 1, 0);
    if (lock_state_.compare_exchange_weak(cur, desired,
                                          std::memory_order_acq_rel,
                                          std::memory_order_relaxed)) {
      return true;
    }
    ++try_times;
    if (try_times == kMaxTryLockTimes) {
      AINFO << "fail to add read lock num, curr num: " << UnpackLockNum(cur);
      return false;
    }
    lock_num = UnpackLockNum(cur);
    if (lock_num < kRWLockFree) {
      if (lock_num == kWriteExclusive) {
        TryRecoverDeadWriter();
      }
      AINFO << "block is being written.";
      return false;
    }
  }
}

void Block::ReleaseWriteLock() {
  lock_time_ns_.store(0, std::memory_order_release);
  const int32_t self_pid = static_cast<int32_t>(getpid());
  uint64_t expected = PackLockState(kWriteExclusive, self_pid);
  lock_state_.compare_exchange_strong(expected, PackLockState(kRWLockFree, 0),
                                      std::memory_order_acq_rel,
                                      std::memory_order_relaxed);
}

void Block::ReleaseReadLock() {
  uint64_t cur = lock_state_.load(std::memory_order_acquire);
  while (UnpackLockNum(cur) > kRWLockFree) {
    const uint64_t desired = PackLockState(UnpackLockNum(cur) - 1, 0);
    if (lock_state_.compare_exchange_weak(cur, desired,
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

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
