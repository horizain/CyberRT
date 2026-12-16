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

#ifndef CYBER_TRANSPORT_SHM_SEGMENT_H_
#define CYBER_TRANSPORT_SHM_SEGMENT_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "cyber/transport/shm/block.h"
#include "cyber/transport/shm/shm_conf.h"
#include "cyber/transport/shm/state.h"

namespace apollo {
namespace cyber {
namespace transport {

class Segment;
using SegmentPtr = std::shared_ptr<Segment>;

// Reference-counted SHM mapping lifetime owner. Every in-flight WritableBlock /
// ReadableBlock / LoanedMessage / LoanedReadGuard retains a shared_ptr to the
// SegmentMapping that backs its pointers, so concurrent Remap()/Recreate() or
// Segment destruction never munmap/shmdt or unlink memory while a loan is still
// active.
struct SegmentMapping {
  void* base = nullptr;
  size_t size = 0;
  uint64_t mapping_epoch = 0;
  uint32_t block_num = 0;
  uint64_t ceiling_msg_size = 0;
  uint64_t block_buf_size = 0;
  uint64_t arena_block_buf_size = 0;
  State* state = nullptr;
  Block* blocks = nullptr;
  Block* arena_blocks = nullptr;
  std::vector<uint8_t*> block_buf_addrs;
  std::vector<uint8_t*> arena_block_buf_addrs;
  bool owns_refcount = false;
  std::function<void(void*, size_t)> unmap_fn;
  std::function<void()> remove_fn;

  ~SegmentMapping() {
    bool need_remove = false;
    bool was_superseded = false;
    if (owns_refcount && state != nullptr) {
      was_superseded = state->need_remap();
      need_remove = (state->DecreaseReferenceCounts() == 0);
    }
    if (base != nullptr && unmap_fn) {
      unmap_fn(base, size);
      base = nullptr;
    }
    // Only remove the underlying SHM name/key if this mapping was not already
    // superseded by Recreate() (which unlinked the old name before creating a
    // new segment under the same name).
    if (need_remove && !was_superseded && remove_fn) {
      remove_fn();
    }
  }

  SegmentMapping() = default;
  SegmentMapping(const SegmentMapping&) = delete;
  SegmentMapping& operator=(const SegmentMapping&) = delete;
};

struct WritableBlock {
  uint32_t index = 0;
  Block* block = nullptr;
  uint8_t* buf = nullptr;
  uint64_t capacity = 0;
  uint64_t generation = 0;
  uint64_t expected_generation = 0;
  uint64_t validated_msg_size = 0;
  std::shared_ptr<SegmentMapping> mapping;
};
using ReadableBlock = WritableBlock;

class Segment {
 public:
  static constexpr uint64_t kDefaultWriteAcquireTimeoutUs = 5000;

  explicit Segment(uint64_t channel_id);
  virtual ~Segment() {}

  bool AcquireBlockToWrite(std::size_t msg_size, WritableBlock* writable_block);
  bool TryAcquireBlockToWrite(std::size_t msg_size,
                              WritableBlock* writable_block,
                              uint64_t timeout_us = 0);
  void ReleaseWrittenBlock(const WritableBlock& writable_block);

  bool AcquireArenaBlockToWrite(std::size_t msg_size,
                                WritableBlock* writable_block);
  void ReleaseArenaWrittenBlock(const WritableBlock& writable_block);

  bool AcquireBlockToRead(ReadableBlock* readable_block);
  void ReleaseReadBlock(const ReadableBlock& readable_block);

  bool AcquireArenaBlockToRead(ReadableBlock* readable_block);
  void ReleaseArenaReadBlock(const ReadableBlock& readable_block);

  bool InitOnly(uint64_t message_size);
  // Safe lifetime-retaining accessor for concurrent callers.
  std::shared_ptr<SegmentMapping> GetMapping() const;
  // Legacy raw-pointer accessor; callers must ensure no concurrent Remap/Destroy.
  void* GetManagedShm();
  // Legacy index-based lock helpers (non-remapping callers / tests only).
  bool LockBlockForWriteByIndex(uint64_t block_index);
  bool ReleaseBlockForWriteByIndex(uint64_t block_index);
  bool LockBlockForReadByIndex(uint64_t block_index);
  bool ReleaseBlockForReadByIndex(uint64_t block_index);

  bool LockArenaBlockForWriteByIndex(uint64_t block_index);
  bool ReleaseArenaBlockForWriteByIndex(uint64_t block_index);
  bool LockArenaBlockForReadByIndex(uint64_t block_index);
  bool ReleaseArenaBlockForReadByIndex(uint64_t block_index);

  uint64_t stale_notification_drops() const {
    return stale_notification_drops_.load(std::memory_order_relaxed);
  }
  uint64_t block_num() const;
  uint64_t ceiling_msg_size() const;

 protected:
  virtual bool Destroy();
  virtual void Reset() = 0;
  virtual bool Remove() = 0;
  virtual bool OpenOnly() = 0;
  virtual bool OpenOrCreate() = 0;

  bool init_;
  ShmConf conf_;
  uint64_t channel_id_;

  State* state_;
  Block* blocks_;
  Block* arena_blocks_;
  void* managed_shm_;
  std::shared_ptr<SegmentMapping> mapping_;
  mutable std::mutex mapping_mtx_;
  std::mutex block_buf_lock_;
  std::mutex arena_block_buf_lock_;
  std::unordered_map<uint32_t, uint8_t*> block_buf_addrs_;
  std::unordered_map<uint32_t, uint8_t*> arena_block_buf_addrs_;
  std::atomic<uint64_t> stale_notification_drops_{0};
  std::atomic<uint64_t> mapping_epoch_counter_{0};

 private:
  enum class AcquireIndexStatus { kAcquired, kNeedRemap, kTimedOut };

  bool Remap();
  bool Recreate(const uint64_t& msg_size);
  AcquireIndexStatus TryGetNextWritableBlockIndex(
      const std::shared_ptr<SegmentMapping>& snap, uint32_t* out_index,
      uint64_t timeout_us);
  AcquireIndexStatus TryGetNextArenaWritableBlockIndex(
      const std::shared_ptr<SegmentMapping>& snap, uint32_t* out_index,
      uint64_t timeout_us);
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_SEGMENT_H_
