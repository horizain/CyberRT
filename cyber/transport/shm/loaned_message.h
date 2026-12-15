/******************************************************************************
 * Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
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

#ifndef CYBER_TRANSPORT_SHM_LOANED_MESSAGE_H_
#define CYBER_TRANSPORT_SHM_LOANED_MESSAGE_H_

#include <cstdint>
#include <memory>
#include <new>
#include <string>
#include <utility>

#include "cyber/message/payload_traits.h"
#include "cyber/transport/shm/futex_notifier.h"
#include "cyber/transport/shm/posix_segment.h"
#include "cyber/transport/shm/readable_info.h"
#include "cyber/transport/shm/segment.h"

namespace apollo {
namespace cyber {
namespace transport {

/**
 * @brief RAII writable loan directly backed by a shared-memory Segment block.
 *
 * Allows in-place zero-copy construction/mutation of a ZeroCopyPod payload T
 * directly inside shared memory, followed by zero-copy Publish(). If destroyed
 * without publishing, the SHM write lock is released cleanly.
 */
template <message::ZeroCopyPod T>
class LoanedMessage {
 public:
  LoanedMessage() = default;

  LoanedMessage(std::shared_ptr<Segment> segment, const WritableBlock& wb)
      : segment_(std::move(segment)), wb_(wb), valid_(wb.buf != nullptr) {}

  ~LoanedMessage() { Release(); }

  LoanedMessage(const LoanedMessage&) = delete;
  LoanedMessage& operator=(const LoanedMessage&) = delete;

  LoanedMessage(LoanedMessage&& other) noexcept
      : segment_(std::move(other.segment_)),
        wb_(other.wb_),
        valid_(other.valid_) {
    other.valid_ = false;
    other.wb_ = WritableBlock{};
  }

  LoanedMessage& operator=(LoanedMessage&& other) noexcept {
    if (this != &other) {
      Release();
      segment_ = std::move(other.segment_);
      wb_ = other.wb_;
      valid_ = other.valid_;
      other.valid_ = false;
      other.wb_ = WritableBlock{};
    }
    return *this;
  }

  bool Valid() const { return valid_ && wb_.buf != nullptr; }
  explicit operator bool() const { return Valid(); }

  T* get() { return valid_ ? reinterpret_cast<T*>(wb_.buf) : nullptr; }
  const T* get() const {
    return valid_ ? reinterpret_cast<const T*>(wb_.buf) : nullptr;
  }
  T& operator*() { return *get(); }
  const T& operator*() const { return *get(); }
  T* operator->() { return get(); }
  const T* operator->() const { return get(); }

  uint32_t block_index() const { return wb_.index; }
  void* raw_buffer() { return wb_.buf; }

  void Release() {
    if (valid_ && segment_) {
      segment_->ReleaseWrittenBlock(wb_);
    }
    valid_ = false;
    wb_ = WritableBlock{};
  }

  /**
   * @brief Commit payload size and release write lock, returning block index
   *        for downstream notification.
   */
  uint32_t CommitAndRelease(uint64_t msg_size = sizeof(T)) {
    if (!valid_ || !segment_) {
      return 0;
    }
    if (wb_.block != nullptr) {
      wb_.block->set_msg_size(msg_size);
      wb_.block->set_msg_info_size(0);
    }
    const uint32_t idx = wb_.index;
    segment_->ReleaseWrittenBlock(wb_);
    valid_ = false;
    wb_ = WritableBlock{};
    return idx;
  }

 private:
  std::shared_ptr<Segment> segment_;
  WritableBlock wb_{};
  bool valid_ = false;
};

/**
 * @brief RAII read-only view directly into a shared-memory Segment block.
 *        Zero memcpy on the receive path.
 */
template <message::ZeroCopyPod T>
class LoanedReadGuard {
 public:
  LoanedReadGuard() = default;

  LoanedReadGuard(std::shared_ptr<Segment> segment, const ReadableBlock& rb)
      : segment_(std::move(segment)), rb_(rb), valid_(rb.buf != nullptr) {}

  ~LoanedReadGuard() { Release(); }

  LoanedReadGuard(const LoanedReadGuard&) = delete;
  LoanedReadGuard& operator=(const LoanedReadGuard&) = delete;

  LoanedReadGuard(LoanedReadGuard&& other) noexcept
      : segment_(std::move(other.segment_)),
        rb_(other.rb_),
        valid_(other.valid_) {
    other.valid_ = false;
    other.rb_ = ReadableBlock{};
  }

  LoanedReadGuard& operator=(LoanedReadGuard&& other) noexcept {
    if (this != &other) {
      Release();
      segment_ = std::move(other.segment_);
      rb_ = other.rb_;
      valid_ = other.valid_;
      other.valid_ = false;
      other.rb_ = ReadableBlock{};
    }
    return *this;
  }

  bool Valid() const { return valid_ && rb_.buf != nullptr; }
  explicit operator bool() const { return Valid(); }

  const T* get() const {
    return valid_ ? reinterpret_cast<const T*>(rb_.buf) : nullptr;
  }
  const T& operator*() const { return *get(); }
  const T* operator->() const { return get(); }
  uint32_t block_index() const { return rb_.index; }
  uint64_t msg_size() const {
    return (valid_ && rb_.block != nullptr) ? rb_.block->msg_size() : 0;
  }

  void Release() {
    if (valid_ && segment_) {
      segment_->ReleaseReadBlock(rb_);
    }
    valid_ = false;
    rb_ = ReadableBlock{};
  }

 private:
  std::shared_ptr<Segment> segment_;
  ReadableBlock rb_{};
  bool valid_ = false;
};

/**
 * @brief Zero-copy SHM channel combining PosixSegment + FutexNotifier for
 *        LoanedMessage<T> publish/subscribe.
 */
template <message::ZeroCopyPod T>
class ShmLoanChannel {
 public:
  explicit ShmLoanChannel(uint64_t channel_id, uint64_t host_id = 1)
      : channel_id_(channel_id),
        host_id_(host_id),
        segment_(std::make_shared<PosixSegment>(channel_id)) {}

  bool Init(const std::string& notifier_shm_name = "") {
    if (!notifier_shm_name.empty()) {
      notifier_ = std::make_shared<FutexNotifier>(notifier_shm_name);
    } else {
      notifier_ = std::make_shared<FutexNotifier>("/cyber_futex_notifier_v11_v2");
    }
    return notifier_ != nullptr;
  }

  void Shutdown() {
    if (notifier_) {
      notifier_->Shutdown();
      notifier_.reset();
    }
    segment_.reset();
  }

  LoanedMessage<T> Loan() {
    if (!segment_) {
      return LoanedMessage<T>{};
    }
    WritableBlock wb{};
    if (!segment_->AcquireBlockToWrite(sizeof(T), &wb)) {
      return LoanedMessage<T>{};
    }
    return LoanedMessage<T>(segment_, wb);
  }

  bool Publish(LoanedMessage<T>&& loaned) {
    if (!loaned.Valid() || !notifier_) {
      return false;
    }
    const uint32_t block_idx = loaned.CommitAndRelease(sizeof(T));
    ReadableInfo info(host_id_, block_idx, channel_id_);
    return notifier_->Notify(info);
  }

  LoanedReadGuard<T> Take(int timeout_ms) {
    if (!notifier_ || !segment_) {
      return LoanedReadGuard<T>{};
    }
    ReadableInfo info;
    if (!notifier_->Listen(timeout_ms, &info)) {
      return LoanedReadGuard<T>{};
    }
    if (info.channel_id() != channel_id_) {
      return LoanedReadGuard<T>{};
    }
    ReadableBlock rb{};
    rb.index = info.block_index();
    if (!segment_->AcquireBlockToRead(&rb)) {
      return LoanedReadGuard<T>{};
    }
    return LoanedReadGuard<T>(segment_, rb);
  }

  uint64_t channel_id() const { return channel_id_; }

 private:
  uint64_t channel_id_;
  uint64_t host_id_;
  std::shared_ptr<Segment> segment_;
  std::shared_ptr<FutexNotifier> notifier_;
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_LOANED_MESSAGE_H_
