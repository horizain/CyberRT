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

#ifndef CYBER_TRANSPORT_SHM_BLOCK_H_
#define CYBER_TRANSPORT_SHM_BLOCK_H_

#include <atomic>
#include <cstdint>
#include <type_traits>

namespace apollo {
namespace cyber {
namespace transport {

class Block {
  friend class Segment;

 public:
  static constexpr uint32_t kMaxTrackedReaders = 64;

  Block();
  ~Block();

  uint64_t msg_size() const { return msg_size_; }
  void set_msg_size(uint64_t msg_size) { msg_size_ = msg_size; }

  uint64_t msg_info_size() const { return msg_info_size_; }
  void set_msg_info_size(uint64_t msg_info_size) {
    msg_info_size_ = msg_info_size;
  }

  uint64_t generation() const {
    return generation_.load(std::memory_order_acquire);
  }
  void InitGeneration(uint64_t initial_gen) {
    generation_.store(initial_gen, std::memory_order_relaxed);
  }

  int32_t writer_pid() const {
    const uint64_t s = lock_state_.load(std::memory_order_acquire);
    return static_cast<int32_t>(s >> 32);
  }
  uint64_t lock_time_ns() const {
    return lock_time_ns_.load(std::memory_order_acquire);
  }

  bool TryRecoverDeadWriter();
  uint32_t TryRecoverDeadReaders();

  // Fast write lock attempt without /proc dead-process recovery I/O.
  bool TryLockForWriteFast();
  // Write lock attempt with optional dead-writer / dead-reader recovery.
  bool TryLockForWrite(bool allow_recovery = true);
  // Fast read lock attempt without /proc dead-process recovery I/O.
  bool TryLockForReadFast();
  bool TryLockForRead(bool allow_recovery = true);
  void ReleaseWriteLock();
  void ReleaseReadLock();
  void SimulateDeadWriterLockForTest(int32_t dead_pid);
  void SimulateDeadReaderLockForTest(int32_t dead_pid);
  void SimulateReusedPidWriterLockForTest(int32_t pid,
                                          uint64_t stale_start_time_ticks);
  void SimulateReusedPidReaderLockForTest(int32_t pid,
                                          uint64_t stale_start_time_ticks);

  static const int32_t kRWLockFree;
  static const int32_t kWriteExclusive;
  static const int32_t kMaxTryLockTimes;

 private:
  bool TryLockForWriteImpl(bool allow_recovery, int32_t self_pid);

  // Packed 64-bit atomic for exclusive write lock: [writer_pid:32 | write_flag:32].
  // 0 = no active writer; kWriteExclusive (-1) = write-locked by writer_pid.
  // Active readers are tracked exclusively via reader_pids_[kMaxTrackedReaders]
  // using a Dekker seq_cst protocol, eliminating any two-step crash window.
  std::atomic<uint64_t> lock_state_ = {0};
  std::atomic<uint64_t> lock_time_ns_ = {0};
  // Monotonic block write generation incremented on every write acquisition
  // (and dead-writer recovery) and seeded per segment epoch to prevent ABA.
  std::atomic<uint64_t> generation_ = {0};

  uint64_t msg_size_;
  uint64_t msg_info_size_;

  // Single source of truth for active reader locks (PID leases).
  std::atomic<int32_t> reader_pids_[kMaxTrackedReaders];
  // /proc/<pid>/stat field 22 (starttime in clock ticks) for PID-reuse
  // detection during SIGKILL crash recovery (0 = legacy/unset).
  std::atomic<uint64_t> writer_start_time_ticks_ = {0};
  std::atomic<uint64_t> reader_start_time_ticks_[kMaxTrackedReaders];
};

static_assert(std::is_standard_layout<Block>::value,
              "Block must be standard-layout (no vptr) for cross-process SHM");

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_BLOCK_H_
