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
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

#include "cyber/common/macros.h"
#include "cyber/transport/shm/notifier_base.h"

namespace apollo {
namespace cyber {
namespace transport {

class FutexNotifier : public NotifierBase {
 public:
  static constexpr uint32_t kBufLength = 4096;
  static constexpr uint32_t kChannelShards = 64;
  static constexpr uint32_t kMagic = 0x43594654U;  // "CYFT"
  static constexpr uint32_t kVersion = 4;

  static_assert((kChannelShards & (kChannelShards - 1)) == 0,
                "kChannelShards must be a power of two");
  static_assert(std::atomic<uint32_t>::is_always_lock_free &&
                    sizeof(std::atomic<uint32_t>) == sizeof(uint32_t),
                "Futex word must be lock-free 32-bit atomic");

  // Lock-free seqlock POD slot: seq odd = writing, seq even (2*(idx_seq+1)) = published.
  struct alignas(64) Slot {
    std::atomic<uint64_t> seq{0};
    std::atomic<uint64_t> host_id{0};
    std::atomic<int32_t> block_index{-1};
    std::atomic<int32_t> arena_block_index{-1};
    std::atomic<uint64_t> channel_id{0};
    std::atomic<uint64_t> block_generation{0};
    std::atomic<uint64_t> arena_block_generation{0};
  };

  struct alignas(64) ChannelShard {
    std::atomic<uint32_t> futex_word{0};
    std::atomic<uint32_t> waiters{0};
  };

  struct Indicator {
    std::atomic<uint32_t> magic{0};
    std::atomic<uint32_t> version{0};
    std::atomic<uint32_t> futex_word{0};
    std::atomic<uint32_t> global_waiters{0};
    std::atomic<uint64_t> next_seq{0};
    ChannelShard shards[kChannelShards];
    Slot slots[kBufLength];
  };

  static constexpr uint32_t ShardIndex(uint64_t channel_id) noexcept {
    // Mix high and low bits (Fibonacci hash) before masking to avoid
    // sequential channel_id clustering in the same shard.
    return static_cast<uint32_t>(
        ((channel_id * 11400714819323198485ULL) >> 58) &
        (kChannelShards - 1));
  }

  explicit FutexNotifier(const std::string& shm_name);
  ~FutexNotifier() override;

  void Shutdown() override;
  bool Notify(const ReadableInfo& info) override;
  bool Listen(int timeout_ms, ReadableInfo* info) override;
  // Optional short poll for burst traffic, included in the timeout. For a
  // nonblocking read there is no poll window.
  bool ListenWithSpin(int timeout_ms, uint32_t spin_us, ReadableInfo* info);
  // Channel-sharded listen: sleeps only on the channel's dedicated futex shard
  // to eliminate cross-channel thundering-herd wakeups.
  bool ListenForChannel(uint64_t channel_id, int timeout_ms, uint32_t spin_us,
                        ReadableInfo* info);

  static std::string DefaultShmName();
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
  std::shared_ptr<std::atomic<uint64_t>> GetChannelCursor(uint64_t channel_id);

  std::string shm_name_;
  void* managed_shm_ = nullptr;
  size_t shm_size_ = 0;
  uint64_t instance_id_ = 0;
  uint64_t init_seq_ = 0;
  std::atomic<Indicator*> indicator_{nullptr};
  std::atomic<uint64_t> next_seq_{0};
  std::mutex channel_cursors_mtx_;
  std::unordered_map<uint64_t, std::shared_ptr<std::atomic<uint64_t>>>
      channel_cursors_;
  std::atomic<bool> is_shutdown_{false};
  std::atomic<uint32_t> active_ops_{0};

  DECLARE_SINGLETON(FutexNotifier)
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_FUTEX_NOTIFIER_H_
