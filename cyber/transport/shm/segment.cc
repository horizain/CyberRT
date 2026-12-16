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

#include "cyber/transport/shm/segment.h"

#include <algorithm>
#include <chrono>
#include <thread>

#include "cyber/common/log.h"
#include "cyber/common/util.h"
#include "cyber/transport/shm/shm_conf.h"

namespace apollo {
namespace cyber {
namespace transport {

Segment::Segment(uint64_t channel_id)
    : init_(false),
      conf_(),
      channel_id_(channel_id),
      state_(nullptr),
      blocks_(nullptr),
      arena_blocks_(nullptr),
      managed_shm_(nullptr),
      mapping_(nullptr),
      block_buf_lock_(),
      arena_block_buf_lock_(),
      block_buf_addrs_(),
      arena_block_buf_addrs_() {}

uint64_t Segment::block_num() const {
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  return mapping_ ? mapping_->block_num : conf_.block_num();
}

uint64_t Segment::ceiling_msg_size() const {
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  return mapping_ ? mapping_->ceiling_msg_size : conf_.ceiling_msg_size();
}

std::shared_ptr<SegmentMapping> Segment::GetMapping() const {
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  return mapping_;
}

bool Segment::AcquireBlockToWrite(std::size_t msg_size,
                                  WritableBlock* writable_block) {
  return TryAcquireBlockToWrite(msg_size, writable_block,
                                kDefaultWriteAcquireTimeoutUs);
}

bool Segment::TryAcquireBlockToWrite(std::size_t msg_size,
                                     WritableBlock* writable_block,
                                     uint64_t timeout_us) {
  RETURN_VAL_IF_NULL(writable_block, false);

  // P0-2: Hard capacity gate before any Recreate/allocation to prevent OOB
  // writes when payloads exceed the maximum 32 MiB SHM tier.
  if (msg_size > ShmConf::MaxMessageSize()) {
    AERROR << "SHM payload size (" << msg_size
           << " bytes) exceeds maximum SHM block capacity ("
           << ShmConf::MaxMessageSize()
           << " bytes); reject or route via external memory.";
    return false;
  }

  for (int remap_retry = 0; remap_retry < 2; ++remap_retry) {
    std::shared_ptr<SegmentMapping> snap;
    {
      std::lock_guard<std::mutex> lk(mapping_mtx_);
      if (!init_ && !OpenOrCreate()) {
        AERROR << "create shm failed, can't write now.";
        return false;
      }

      bool result = true;
      if (state_ != nullptr && state_->need_remap()) {
        result = Remap();
      }

      if (result && msg_size > conf_.ceiling_msg_size()) {
        AINFO << "msg_size: " << msg_size
              << " larger than current shm_buffer_size: "
              << conf_.ceiling_msg_size() << " , need recreate.";
        result = Recreate(msg_size);
      }

      if (!result || !mapping_ || mapping_->blocks == nullptr) {
        AERROR << "segment update failed.";
        return false;
      }

      // P0-2: Post-Recreate/Remap verification against actual mapped capacity.
      if (msg_size > mapping_->ceiling_msg_size ||
          msg_size + ShmConf::MessageInfoSize() > mapping_->block_buf_size) {
        AERROR << "SHM payload size (" << msg_size
               << ") exceeds actual mapped block capacity ("
               << mapping_->ceiling_msg_size << ").";
        return false;
      }
      snap = mapping_;
    }

    uint32_t index = 0;
    const AcquireIndexStatus status =
        TryGetNextWritableBlockIndex(snap, &index, timeout_us);
    if (status == AcquireIndexStatus::kNeedRemap) {
      continue;
    }
    if (status != AcquireIndexStatus::kAcquired) {
      AWARN << "SHM block pool exhausted for channel_id=" << channel_id_
            << " (block_num=" << snap->block_num
            << ", timeout_us=" << timeout_us << ")";
      return false;
    }

    writable_block->index = index;
    writable_block->block = &snap->blocks[index];
    writable_block->buf = snap->block_buf_addrs[index];
    writable_block->capacity = snap->ceiling_msg_size;
    writable_block->generation = snap->blocks[index].generation();
    writable_block->expected_generation = 0;
    writable_block->validated_msg_size = 0;
    writable_block->mapping = std::move(snap);
    return true;
  }
  return false;
}

bool Segment::AcquireArenaBlockToWrite(std::size_t msg_size,
                                       WritableBlock* writable_block) {
  RETURN_VAL_IF_NULL(writable_block, false);
  if (msg_size > ShmConf::ARENA_MESSAGE_SIZE ||
      msg_size + ShmConf::MessageInfoSize() > ShmConf::ArenaBlockBufSize()) {
    AERROR << "SHM arena payload size (" << msg_size
           << ") exceeds ARENA_MESSAGE_SIZE (" << ShmConf::ARENA_MESSAGE_SIZE
           << ").";
    return false;
  }

  for (int remap_retry = 0; remap_retry < 2; ++remap_retry) {
    std::shared_ptr<SegmentMapping> snap;
    {
      std::lock_guard<std::mutex> lk(mapping_mtx_);
      if (!init_ && !OpenOrCreate()) {
        AERROR << "create shm failed, can't write now.";
        return false;
      }

      if (state_ != nullptr && state_->need_remap()) {
        if (!Remap()) {
          AERROR << "segment remap failed.";
          return false;
        }
      }
      if (!mapping_ || mapping_->arena_blocks == nullptr) {
        return false;
      }
      if (msg_size + ShmConf::MessageInfoSize() >
          mapping_->arena_block_buf_size) {
        AERROR << "SHM arena payload + info size exceeds mapped arena buffer ("
               << mapping_->arena_block_buf_size << ").";
        return false;
      }
      snap = mapping_;
    }

    uint32_t index = 0;
    const AcquireIndexStatus status = TryGetNextArenaWritableBlockIndex(
        snap, &index, kDefaultWriteAcquireTimeoutUs);
    if (status == AcquireIndexStatus::kNeedRemap) {
      continue;
    }
    if (status != AcquireIndexStatus::kAcquired) {
      AWARN << "SHM arena block pool exhausted for channel_id=" << channel_id_;
      return false;
    }

    writable_block->index = index;
    writable_block->block = &snap->arena_blocks[index];
    writable_block->buf = snap->arena_block_buf_addrs[index];
    writable_block->capacity = ShmConf::ARENA_MESSAGE_SIZE;
    writable_block->generation = snap->arena_blocks[index].generation();
    writable_block->expected_generation = 0;
    writable_block->validated_msg_size = 0;
    writable_block->mapping = std::move(snap);
    return true;
  }
  return false;
}

void Segment::ReleaseWrittenBlock(const WritableBlock& writable_block) {
  // P0-5: Unlock via writable_block.block (kept alive by writable_block.mapping)
  // so concurrent Remap()/Recreate() never unlocks the wrong block or goes OOB.
  if (writable_block.block != nullptr) {
    writable_block.block->ReleaseWriteLock();
    return;
  }
  AWARN << "ReleaseWrittenBlock called with null block pointer (index="
        << writable_block.index << "); falling back to active mapping.";
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  if (!mapping_ || mapping_->blocks == nullptr ||
      writable_block.index >= mapping_->block_num) {
    return;
  }
  mapping_->blocks[writable_block.index].ReleaseWriteLock();
}

void Segment::ReleaseArenaWrittenBlock(const WritableBlock& writable_block) {
  if (writable_block.block != nullptr) {
    writable_block.block->ReleaseWriteLock();
    return;
  }
  AWARN << "ReleaseArenaWrittenBlock called with null block pointer (index="
        << writable_block.index << "); falling back to active mapping.";
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  if (!mapping_ || mapping_->arena_blocks == nullptr ||
      writable_block.index >= ShmConf::ARENA_BLOCK_NUM) {
    return;
  }
  mapping_->arena_blocks[writable_block.index].ReleaseWriteLock();
}

bool Segment::AcquireBlockToRead(ReadableBlock* readable_block) {
  RETURN_VAL_IF_NULL(readable_block, false);

  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    if (!init_ && !OpenOnly()) {
      AERROR << "failed to open shared memory, can't read now.";
      return false;
    }

    bool result = true;
    if (state_ != nullptr && state_->need_remap()) {
      result = Remap();
    }

    if (!result || !mapping_ || mapping_->blocks == nullptr) {
      AERROR << "segment update failed.";
      return false;
    }
    snap = mapping_;
  }

  // P0-5: Validate block_index AFTER Remap() against the active mapping's
  // block_num (which can shrink e.g. from 512 to 8 on tier upgrade).
  const auto index = readable_block->index;
  if (index >= snap->block_num || index >= snap->block_buf_addrs.size()) {
    AWARN << "invalid block_index[" << index << "] for active block_num["
          << snap->block_num << "].";
    return false;
  }

  Block& blk = snap->blocks[index];
  if (!blk.TryLockForRead()) {
    return false;
  }

  // P0-3: Verify block generation AFTER acquiring read lock to reject stale
  // ABA notifications when the ring buffer wrapped around.
  const uint64_t actual_gen = blk.generation();
  if (readable_block->expected_generation != 0 &&
      actual_gen != readable_block->expected_generation) {
    blk.ReleaseReadLock();
    stale_notification_drops_.fetch_add(1, std::memory_order_relaxed);
    ADEBUG << "Dropped stale SHM notification on channel_id=" << channel_id_
           << " block=" << index
           << " expected_gen=" << readable_block->expected_generation
           << " actual_gen=" << actual_gen;
    return false;
  }

  readable_block->block = &blk;
  readable_block->buf = snap->block_buf_addrs[index];
  readable_block->capacity = snap->ceiling_msg_size;
  readable_block->generation = actual_gen;
  readable_block->validated_msg_size = 0;
  readable_block->mapping = std::move(snap);
  return true;
}

bool Segment::AcquireArenaBlockToRead(ReadableBlock* readable_block) {
  RETURN_VAL_IF_NULL(readable_block, false);

  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    if (!init_ && !OpenOnly()) {
      AERROR << "failed to open shared memory, can't read now.";
      return false;
    }

    bool result = true;
    if (state_ != nullptr && state_->need_remap()) {
      result = Remap();
    }

    if (!result || !mapping_ || mapping_->arena_blocks == nullptr) {
      AERROR << "segment update failed.";
      return false;
    }
    snap = mapping_;
  }

  const auto index = readable_block->index;
  if (index >= ShmConf::ARENA_BLOCK_NUM ||
      index >= snap->arena_block_buf_addrs.size()) {
    AERROR << "invalid arena block_index[" << index << "].";
    return false;
  }

  Block& blk = snap->arena_blocks[index];
  if (!blk.TryLockForRead()) {
    return false;
  }

  const uint64_t actual_gen = blk.generation();
  if (readable_block->expected_generation != 0 &&
      actual_gen != readable_block->expected_generation) {
    blk.ReleaseReadLock();
    stale_notification_drops_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }

  readable_block->block = &blk;
  readable_block->buf = snap->arena_block_buf_addrs[index];
  readable_block->capacity = ShmConf::ARENA_MESSAGE_SIZE;
  readable_block->generation = actual_gen;
  readable_block->validated_msg_size = 0;
  readable_block->mapping = std::move(snap);
  return true;
}

void Segment::ReleaseArenaReadBlock(const ReadableBlock& readable_block) {
  if (readable_block.block != nullptr) {
    readable_block.block->ReleaseReadLock();
    return;
  }
  AWARN << "ReleaseArenaReadBlock called with null block pointer (index="
        << readable_block.index << "); falling back to active mapping.";
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  if (!mapping_ || mapping_->arena_blocks == nullptr ||
      readable_block.index >= ShmConf::ARENA_BLOCK_NUM) {
    return;
  }
  mapping_->arena_blocks[readable_block.index].ReleaseReadLock();
}

void Segment::ReleaseReadBlock(const ReadableBlock& readable_block) {
  if (readable_block.block != nullptr) {
    readable_block.block->ReleaseReadLock();
    return;
  }
  AWARN << "ReleaseReadBlock called with null block pointer (index="
        << readable_block.index << "); falling back to active mapping.";
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  if (!mapping_ || mapping_->blocks == nullptr ||
      readable_block.index >= mapping_->block_num) {
    return;
  }
  mapping_->blocks[readable_block.index].ReleaseReadLock();
}

bool Segment::InitOnly(uint64_t message_size) {
  if (message_size > ShmConf::MaxMessageSize()) {
    AERROR << "InitOnly message_size (" << message_size
           << ") exceeds maximum SHM block capacity ("
           << ShmConf::MaxMessageSize() << ").";
    return false;
  }
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  if (init_) {
    return true;
  }
  conf_.Update(message_size);
  if (!OpenOrCreate()) {
    return false;
  }
  return true;
}

void* Segment::GetManagedShm() {
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  return managed_shm_;
}

bool Segment::LockBlockForWriteByIndex(uint64_t block_index) {
  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    snap = mapping_;
  }
  if (!snap || snap->blocks == nullptr || block_index >= snap->block_num) {
    return false;
  }
  return snap->blocks[block_index].TryLockForWrite();
}

bool Segment::ReleaseBlockForWriteByIndex(uint64_t block_index) {
  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    snap = mapping_;
  }
  if (!snap || snap->blocks == nullptr || block_index >= snap->block_num) {
    return false;
  }
  snap->blocks[block_index].ReleaseWriteLock();
  return true;
}

bool Segment::LockBlockForReadByIndex(uint64_t block_index) {
  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    snap = mapping_;
  }
  if (!snap || snap->blocks == nullptr || block_index >= snap->block_num) {
    return false;
  }
  return snap->blocks[block_index].TryLockForRead();
}

bool Segment::ReleaseBlockForReadByIndex(uint64_t block_index) {
  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    snap = mapping_;
  }
  if (!snap || snap->blocks == nullptr || block_index >= snap->block_num) {
    return false;
  }
  snap->blocks[block_index].ReleaseReadLock();
  return true;
}

bool Segment::LockArenaBlockForWriteByIndex(uint64_t block_index) {
  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    snap = mapping_;
  }
  if (!snap || snap->arena_blocks == nullptr ||
      block_index >= ShmConf::ARENA_BLOCK_NUM) {
    return false;
  }
  return snap->arena_blocks[block_index].TryLockForWrite();
}

bool Segment::ReleaseArenaBlockForWriteByIndex(uint64_t block_index) {
  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    snap = mapping_;
  }
  if (!snap || snap->arena_blocks == nullptr ||
      block_index >= ShmConf::ARENA_BLOCK_NUM) {
    return false;
  }
  snap->arena_blocks[block_index].ReleaseWriteLock();
  return true;
}

bool Segment::LockArenaBlockForReadByIndex(uint64_t block_index) {
  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    snap = mapping_;
  }
  if (!snap || snap->arena_blocks == nullptr ||
      block_index >= ShmConf::ARENA_BLOCK_NUM) {
    return false;
  }
  return snap->arena_blocks[block_index].TryLockForRead();
}

bool Segment::ReleaseArenaBlockForReadByIndex(uint64_t block_index) {
  std::shared_ptr<SegmentMapping> snap;
  {
    std::lock_guard<std::mutex> lk(mapping_mtx_);
    snap = mapping_;
  }
  if (!snap || snap->arena_blocks == nullptr ||
      block_index >= ShmConf::ARENA_BLOCK_NUM) {
    return false;
  }
  snap->arena_blocks[block_index].ReleaseReadLock();
  return true;
}

bool Segment::Destroy() {
  std::lock_guard<std::mutex> lk(mapping_mtx_);
  if (!init_ && !mapping_ && managed_shm_ == nullptr) {
    return true;
  }
  init_ = false;
  try {
    // SegmentMapping::~SegmentMapping() atomically decrements
    // State::reference_count_, unmaps base, and removes the SHM segment iff
    // the last reference (including any in-flight Loans) drops and the mapping
    // was not superseded by Recreate().
    Reset();
  } catch (...) {
    AERROR << "exception.";
    return false;
  }
  ADEBUG << "destroy.";
  return true;
}

bool Segment::Remap() {
  init_ = false;
  ADEBUG << "before reset.";
  Reset();
  ADEBUG << "after reset.";
  return OpenOnly();
}

bool Segment::Recreate(const uint64_t& msg_size) {
  if (msg_size > ShmConf::MaxMessageSize()) {
    return false;
  }
  init_ = false;
  if (state_ != nullptr) {
    state_->set_need_remap(true);
  }
  Reset();
  Remove();
  conf_.Update(msg_size);
  return OpenOrCreate();
}

Segment::AcquireIndexStatus Segment::TryGetNextWritableBlockIndex(
    const std::shared_ptr<SegmentMapping>& snap, uint32_t* out_index,
    uint64_t timeout_us) {
  if (!snap || snap->state == nullptr || snap->blocks == nullptr ||
      snap->block_num == 0 || out_index == nullptr) {
    return AcquireIndexStatus::kTimedOut;
  }
  const uint32_t block_num = snap->block_num;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::microseconds(timeout_us);

  uint64_t backoff_us = 50;
  uint32_t round = 0;
  while (true) {
    if (snap->state->need_remap()) {
      return AcquireIndexStatus::kNeedRemap;
    }

    // Claim starting index once per sweep and probe all block_num slots
    // deterministically so concurrent writers cannot cause slot skipping.
    const uint32_t start = snap->state->FetchAddSeq(1) % block_num;

    // Pass 1 (hot path): fast lock-only probe with zero /proc I/O.
    for (uint32_t attempt = 0; attempt < block_num; ++attempt) {
      const uint32_t try_idx = (start + attempt) % block_num;
      if (snap->blocks[try_idx].TryLockForWriteFast()) {
        *out_index = try_idx;
        return AcquireIndexStatus::kAcquired;
      }
      if (timeout_us > 0 && ((attempt & 63U) == 63U) &&
          std::chrono::steady_clock::now() >= deadline) {
        return AcquireIndexStatus::kTimedOut;
      }
    }

    // Pass 2 (recovery path): attempt dead-writer / dead-reader reclamation.
    for (uint32_t attempt = 0; attempt < block_num; ++attempt) {
      const uint32_t try_idx = (start + attempt) % block_num;
      if (snap->blocks[try_idx].TryLockForWrite(true)) {
        *out_index = try_idx;
        return AcquireIndexStatus::kAcquired;
      }
      if (timeout_us > 0 && ((attempt & 15U) == 15U) &&
          std::chrono::steady_clock::now() >= deadline) {
        return AcquireIndexStatus::kTimedOut;
      }
    }

    if (timeout_us == 0) {
      return AcquireIndexStatus::kTimedOut;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      return AcquireIndexStatus::kTimedOut;
    }

    ++round;
    const auto remaining_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(deadline - now)
            .count());
    if (round == 1 && remaining_us > 0) {
      std::this_thread::yield();
    } else if (remaining_us > 0) {
      const uint64_t sleep_us = std::min(backoff_us, remaining_us);
      std::this_thread::sleep_for(std::chrono::microseconds(sleep_us));
      backoff_us = std::min<uint64_t>(backoff_us * 2, 500);
    }
  }
}

Segment::AcquireIndexStatus Segment::TryGetNextArenaWritableBlockIndex(
    const std::shared_ptr<SegmentMapping>& snap, uint32_t* out_index,
    uint64_t timeout_us) {
  if (!snap || snap->state == nullptr || snap->arena_blocks == nullptr ||
      out_index == nullptr) {
    return AcquireIndexStatus::kTimedOut;
  }
  const uint32_t block_num = ShmConf::ARENA_BLOCK_NUM;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::microseconds(timeout_us);

  uint64_t backoff_us = 50;
  uint32_t round = 0;
  while (true) {
    if (snap->state->need_remap()) {
      return AcquireIndexStatus::kNeedRemap;
    }

    const uint32_t start = snap->state->FetchAddArenaSeq(1) % block_num;

    for (uint32_t attempt = 0; attempt < block_num; ++attempt) {
      const uint32_t try_idx = (start + attempt) % block_num;
      if (snap->arena_blocks[try_idx].TryLockForWriteFast()) {
        *out_index = try_idx;
        return AcquireIndexStatus::kAcquired;
      }
      if (timeout_us > 0 && ((attempt & 63U) == 63U) &&
          std::chrono::steady_clock::now() >= deadline) {
        return AcquireIndexStatus::kTimedOut;
      }
    }

    for (uint32_t attempt = 0; attempt < block_num; ++attempt) {
      const uint32_t try_idx = (start + attempt) % block_num;
      if (snap->arena_blocks[try_idx].TryLockForWrite(true)) {
        *out_index = try_idx;
        return AcquireIndexStatus::kAcquired;
      }
      if (timeout_us > 0 && ((attempt & 15U) == 15U) &&
          std::chrono::steady_clock::now() >= deadline) {
        return AcquireIndexStatus::kTimedOut;
      }
    }

    if (timeout_us == 0) {
      return AcquireIndexStatus::kTimedOut;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      return AcquireIndexStatus::kTimedOut;
    }

    ++round;
    const auto remaining_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(deadline - now)
            .count());
    if (round == 1 && remaining_us > 0) {
      std::this_thread::yield();
    } else if (remaining_us > 0) {
      const uint64_t sleep_us = std::min(backoff_us, remaining_us);
      std::this_thread::sleep_for(std::chrono::microseconds(sleep_us));
      backoff_us = std::min<uint64_t>(backoff_us * 2, 500);
    }
  }
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
