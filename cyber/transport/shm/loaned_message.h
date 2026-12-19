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

#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <utility>

#include "cyber/message/payload_traits.h"
#include "cyber/time/time.h"
#include "cyber/transport/shm/futex_notifier.h"
#include "cyber/transport/shm/posix_segment.h"
#include "cyber/transport/shm/readable_info.h"
#include "cyber/transport/shm/segment.h"
#include "cyber/transport/shm/shm_conf.h"

namespace apollo {
namespace cyber {
namespace transport {

inline constexpr uint64_t kMaxLoanedPayloadBytes = 32ULL * 1024ULL * 1024ULL;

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
  static_assert(sizeof(T) <= kMaxLoanedPayloadBytes,
                "LoanedMessage<T> payload exceeds maximum SHM block size");

  LoanedMessage() = default;

  LoanedMessage(std::shared_ptr<Segment> segment, const WritableBlock& wb)
      : segment_(std::move(segment)),
        wb_(wb),
        valid_(segment_ != nullptr && wb_.buf != nullptr &&
               sizeof(T) <= wb_.capacity &&
               (reinterpret_cast<std::uintptr_t>(wb_.buf) % alignof(T) == 0)) {
    if (!valid_ && segment_ != nullptr && wb_.buf != nullptr) {
      segment_->ReleaseWrittenBlock(wb_);
      wb_ = WritableBlock{};
    }
  }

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

  bool Valid() const { return valid_ && segment_ != nullptr && wb_.buf != nullptr; }
  explicit operator bool() const { return Valid(); }

  bool BelongsTo(const std::shared_ptr<Segment>& seg) const {
    return seg != nullptr && segment_.get() == seg.get();
  }

  T* get() { return Valid() ? reinterpret_cast<T*>(wb_.buf) : nullptr; }
  const T* get() const {
    return Valid() ? reinterpret_cast<const T*>(wb_.buf) : nullptr;
  }
  T& operator*() { return *get(); }
  const T& operator*() const { return *get(); }
  T* operator->() { return get(); }
  const T* operator->() const { return get(); }

  uint32_t block_index() const { return wb_.index; }
  uint64_t generation() const { return wb_.generation; }
  uint64_t capacity() const { return wb_.capacity; }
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
   *        for downstream notification (std::nullopt if invalid or oversized).
   */
  std::optional<uint32_t> CommitAndRelease(uint64_t msg_size = sizeof(T)) {
    if (!Valid()) {
      return std::nullopt;
    }
    if (msg_size > wb_.capacity) {
      if (wb_.block != nullptr) {
        wb_.block->set_msg_size(0);
        wb_.block->set_msg_info_size(0);
      }
      segment_->ReleaseWrittenBlock(wb_);
      valid_ = false;
      wb_ = WritableBlock{};
      return std::nullopt;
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
  static_assert(sizeof(T) <= kMaxLoanedPayloadBytes,
                "LoanedReadGuard<T> payload exceeds maximum SHM block size");

  LoanedReadGuard() = default;

  LoanedReadGuard(std::shared_ptr<Segment> segment, const ReadableBlock& rb)
      : segment_(std::move(segment)),
        rb_(rb),
        valid_(segment_ != nullptr && rb_.buf != nullptr &&
               rb_.block != nullptr && sizeof(T) <= rb_.capacity &&
               rb_.block->msg_size() >= sizeof(T) &&
               rb_.block->msg_size() <= rb_.capacity &&
               (reinterpret_cast<std::uintptr_t>(rb_.buf) % alignof(T) == 0)) {
    if (!valid_ && segment_ != nullptr && rb_.buf != nullptr) {
      segment_->ReleaseReadBlock(rb_);
      rb_ = ReadableBlock{};
    }
  }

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

  bool Valid() const { return valid_ && segment_ != nullptr && rb_.buf != nullptr; }
  explicit operator bool() const { return Valid(); }

  const T* get() const {
    return Valid() ? reinterpret_cast<const T*>(rb_.buf) : nullptr;
  }
  const T& operator*() const { return *get(); }
  const T* operator->() const { return get(); }
  uint32_t block_index() const { return rb_.index; }
  uint64_t msg_size() const {
    return (Valid() && rb_.block != nullptr) ? rb_.block->msg_size() : 0;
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
  static_assert(sizeof(T) <= kMaxLoanedPayloadBytes,
                "ShmLoanChannel<T> payload exceeds maximum SHM block size");

  explicit ShmLoanChannel(uint64_t channel_id, uint64_t host_id = 1)
      : channel_id_(channel_id),
        host_id_(host_id),
        segment_(std::make_shared<PosixSegment>(channel_id)) {}

  // For fixed-size latency-sensitive channels. Call instead of Init on both
  // endpoints, before any loans. Reserve backing and request page population
  // at startup. Pages are not pinned. No thread scheduling policy is changed.
  bool InitPrefaulted(size_t max_bytes,
                      const std::string& notifier_shm_name = "") {
    if (notifier_ || !segment_ || segment_->GetMapping()) return false;
    auto prepared =
        PosixSegment::CreatePrefaulted(channel_id_, sizeof(T), max_bytes);
    if (!prepared || !Init(notifier_shm_name)) return false;
    segment_ = std::move(prepared);
    return true;
  }

  bool Init(const std::string& notifier_shm_name = "") {
    if (!notifier_shm_name.empty()) {
      notifier_ = std::make_shared<FutexNotifier>(notifier_shm_name);
    } else {
      notifier_ = std::make_shared<FutexNotifier>(FutexNotifier::DefaultShmName());
    }
    if (!notifier_ || !notifier_->ok()) {
      notifier_.reset();
      return false;
    }
    return true;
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

  LoanedMessage<T> TryLoan(uint64_t timeout_us = 0) {
    if (!segment_) {
      return LoanedMessage<T>{};
    }
    WritableBlock wb{};
    if (!segment_->TryAcquireBlockToWrite(sizeof(T), &wb, timeout_us)) {
      return LoanedMessage<T>{};
    }
    return LoanedMessage<T>(segment_, wb);
  }

  uint64_t stale_notification_drops() const {
    return segment_ ? segment_->stale_notification_drops() : 0;
  }

  bool Publish(LoanedMessage<T>&& loaned) {
    if (!loaned.Valid() || !notifier_ || !loaned.BelongsTo(segment_)) {
      loaned.Release();
      return false;
    }
    const uint64_t gen = loaned.generation();
    auto block_idx = loaned.CommitAndRelease(sizeof(T));
    if (!block_idx.has_value()) {
      return false;
    }
    ReadableInfo info(host_id_, *block_idx, channel_id_, -1, gen);
    return notifier_->Notify(info);
  }

  LoanedReadGuard<T> Take(int timeout_ms) {
    return TakeWithSpin(timeout_ms, 0);
  }

  // Optional for sustained bursts on a dedicated SCHED_OTHER receiver.
  // Keep blocking Take() for real-time threads to avoid RT quota exhaustion.
  LoanedReadGuard<T> TakeWithSpin(int timeout_ms, uint32_t spin_us) {
    if (!notifier_ || !segment_) {
      return LoanedReadGuard<T>{};
    }
    constexpr uint32_t kMaxNonBlockingDrain = 256;
    uint32_t nonblocking_drains = 0;

    const uint64_t start_ns = Time::MonoTime().ToNanosecond();
    const uint64_t deadline_ns =
        timeout_ms > 0
            ? start_ns + static_cast<uint64_t>(timeout_ms) * 1000000ULL
            : start_ns;

    while (true) {
      int rem_ms = 0;
      if (timeout_ms > 0) {
        const uint64_t now_ns = Time::MonoTime().ToNanosecond();
        if (now_ns >= deadline_ns) {
          return LoanedReadGuard<T>{};
        }
        rem_ms = static_cast<int>((deadline_ns - now_ns + 999999ULL) / 1000000ULL);
        if (rem_ms <= 0) {
          rem_ms = 1;
        }
      }

      ReadableInfo info;
      if (!notifier_->ListenForChannel(channel_id_, rem_ms, spin_us, &info)) {
        return LoanedReadGuard<T>{};
      }
      // One poll budget per Take, including filtered/stale notifications.
      spin_us = 0;
      if (info.channel_id() != channel_id_) {
        if (timeout_ms <= 0 && ++nonblocking_drains >= kMaxNonBlockingDrain) {
          return LoanedReadGuard<T>{};
        }
        continue;
      }

      ReadableBlock rb{};
      rb.index = info.block_index();
      rb.expected_generation = info.block_generation();
      if (!segment_->AcquireBlockToRead(&rb)) {
        if (timeout_ms <= 0 && ++nonblocking_drains >= kMaxNonBlockingDrain) {
          return LoanedReadGuard<T>{};
        }
        continue;
      }

      LoanedReadGuard<T> guard(segment_, rb);
      if (guard.Valid()) {
        return guard;
      }
      if (timeout_ms <= 0) {
        return LoanedReadGuard<T>{};
      }
    }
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
