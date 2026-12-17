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

#ifndef CYBER_TRANSPORT_SHM_FUTEX_NOTIFIER_H_
#define CYBER_TRANSPORT_SHM_FUTEX_NOTIFIER_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

#include "cyber/common/macros.h"
#include "cyber/transport/shm/notifier_base.h"

namespace apollo {
namespace cyber {
namespace transport {

class FutexNotifier : public NotifierBase {
 public:
  static constexpr uint32_t kBufLength = 4096;
  static constexpr uint32_t kMagic = 0x43594654U;  // "CYFT"
  static constexpr uint32_t kVersion = 3;

  static_assert(std::atomic<uint32_t>::is_always_lock_free &&
                    sizeof(std::atomic<uint32_t>) == sizeof(uint32_t),
                "Futex word must be lock-free 32-bit atomic");

  // Lock-free seqlock POD slot: seq odd = writing, seq even (2*(idx_seq+1)) = published.
  struct Slot {
    std::atomic<uint64_t> seq{0};
    std::atomic<uint64_t> host_id{0};
    std::atomic<int32_t> block_index{-1};
    std::atomic<int32_t> arena_block_index{-1};
    std::atomic<uint64_t> channel_id{0};
    std::atomic<uint64_t> block_generation{0};
    std::atomic<uint64_t> arena_block_generation{0};
  };

  struct Indicator {
    std::atomic<uint32_t> magic{0};
    std::atomic<uint32_t> version{0};
    std::atomic<uint32_t> futex_word{0};
    uint32_t reserved{0};
    std::atomic<uint64_t> next_seq{0};
    Slot slots[kBufLength];
  };

  explicit FutexNotifier(const std::string& shm_name);
  ~FutexNotifier() override;

  void Shutdown() override;
  bool Notify(const ReadableInfo& info) override;
  bool Listen(int timeout_ms, ReadableInfo* info) override;
  // Optional short poll for burst traffic, included in the timeout. For a
  // nonblocking read there is no poll window. No change to the wire format.
  bool ListenWithSpin(int timeout_ms, uint32_t spin_us, ReadableInfo* info);

  static const char* Type() { return "futex"; }
  bool ok() const {
    return !is_shutdown_.load(std::memory_order_acquire) &&
           indicator_.load(std::memory_order_acquire) != nullptr;
  }

 private:
  bool Init();
  bool OpenOrCreate();
  bool OpenOnly();
  void Reset();

  std::string shm_name_;
  void* managed_shm_ = nullptr;
  size_t shm_size_ = 0;
  std::atomic<Indicator*> indicator_{nullptr};
  std::atomic<uint64_t> next_seq_{0};
  std::atomic<bool> is_shutdown_{false};
  std::atomic<uint32_t> active_ops_{0};

  DECLARE_SINGLETON(FutexNotifier)
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_FUTEX_NOTIFIER_H_
