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

#include "cyber/common/log.h"

namespace apollo {
namespace cyber {
namespace transport {

namespace {

uint64_t NowMonotonicNs() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
         static_cast<uint64_t>(ts.tv_nsec);
}

bool IsProcessDead(int32_t pid) {
  if (pid <= 0) {
    return false;
  }
  if (kill(static_cast<pid_t>(pid), 0) == 0) {
    return false;
  }
  return errno == ESRCH;
}

}  // namespace

const int32_t Block::kRWLockFree = 0;
const int32_t Block::kWriteExclusive = -1;
const int32_t Block::kMaxTryLockTimes = 5;

Block::Block() : msg_size_(0), msg_info_size_(0) {}

Block::~Block() {}

bool Block::TryRecoverDeadWriter() {
  if (lock_num_.load(std::memory_order_acquire) != kWriteExclusive) {
    return false;
  }

  int32_t owner_pid = writer_pid_.load(std::memory_order_acquire);
  const int32_t self_pid = static_cast<int32_t>(getpid());
  if (owner_pid <= 0 || owner_pid == self_pid) {
    return false;
  }

  if (!IsProcessDead(owner_pid)) {
    return false;
  }

  // Atomically claim ownership of the dead writer's slot so only one recoverer
  // resets lock_num_.
  if (!writer_pid_.compare_exchange_strong(owner_pid, 0,
                                           std::memory_order_acq_rel,
                                           std::memory_order_relaxed)) {
    return false;
  }

  lock_time_ns_.store(0, std::memory_order_release);
  int32_t expected = kWriteExclusive;
  if (lock_num_.compare_exchange_strong(expected, kRWLockFree,
                                        std::memory_order_acq_rel,
                                        std::memory_order_relaxed)) {
    AWARN << "Recovered SHM block write lock from dead writer pid="
          << owner_pid;
    return true;
  }
  return false;
}

bool Block::TryLockForWrite() {
  int32_t rw_lock_free = kRWLockFree;
  if (!lock_num_.compare_exchange_weak(rw_lock_free, kWriteExclusive,
                                       std::memory_order_acq_rel,
                                       std::memory_order_relaxed)) {
    if (rw_lock_free == kWriteExclusive && TryRecoverDeadWriter()) {
      rw_lock_free = kRWLockFree;
      if (!lock_num_.compare_exchange_strong(rw_lock_free, kWriteExclusive,
                                             std::memory_order_acq_rel,
                                             std::memory_order_relaxed)) {
        return false;
      }
    } else {
      ADEBUG << "lock num: " << lock_num_.load(std::memory_order_relaxed);
      return false;
    }
  }
  writer_pid_.store(static_cast<int32_t>(getpid()), std::memory_order_release);
  lock_time_ns_.store(NowMonotonicNs(), std::memory_order_release);
  return true;
}

bool Block::TryLockForRead() {
  int32_t lock_num = lock_num_.load(std::memory_order_acquire);
  if (lock_num < kRWLockFree) {
    if (lock_num == kWriteExclusive && TryRecoverDeadWriter()) {
      lock_num = lock_num_.load(std::memory_order_acquire);
    }
    if (lock_num < kRWLockFree) {
      AINFO << "block is being written.";
      return false;
    }
  }

  int32_t try_times = 0;
  while (!lock_num_.compare_exchange_weak(lock_num, lock_num + 1,
                                          std::memory_order_acq_rel,
                                          std::memory_order_relaxed)) {
    ++try_times;
    if (try_times == kMaxTryLockTimes) {
      AINFO << "fail to add read lock num, curr num: " << lock_num;
      return false;
    }

    lock_num = lock_num_.load(std::memory_order_acquire);
    if (lock_num < kRWLockFree) {
      if (lock_num == kWriteExclusive && TryRecoverDeadWriter()) {
        lock_num = lock_num_.load(std::memory_order_acquire);
        if (lock_num >= kRWLockFree) {
          continue;
        }
      }
      AINFO << "block is being written.";
      return false;
    }
  }

  return true;
}

void Block::ReleaseWriteLock() {
  writer_pid_.store(0, std::memory_order_release);
  lock_time_ns_.store(0, std::memory_order_release);
  int32_t expected = kWriteExclusive;
  lock_num_.compare_exchange_strong(expected, kRWLockFree,
                                    std::memory_order_acq_rel,
                                    std::memory_order_relaxed);
}

void Block::ReleaseReadLock() {
  lock_num_.fetch_sub(1, std::memory_order_acq_rel);
}

void Block::SimulateDeadWriterLockForTest(int32_t dead_pid) {
  lock_num_.store(kWriteExclusive, std::memory_order_release);
  writer_pid_.store(dead_pid, std::memory_order_release);
  lock_time_ns_.store(NowMonotonicNs(), std::memory_order_release);
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
