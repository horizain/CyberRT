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

#ifndef CYBER_TRANSPORT_SHM_STATE_H_
#define CYBER_TRANSPORT_SHM_STATE_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <type_traits>

namespace apollo {
namespace cyber {
namespace transport {

class State {
 public:
  static constexpr uint64_t kShmStateMagic = 0x4359425253484D32ULL;  // CYBRSHM2
  static constexpr uint32_t kShmLayoutVersion = 2;

  explicit State(const uint64_t& ceiling_msg_size);
  ~State();

  uint64_t magic() const { return magic_.load(std::memory_order_acquire); }
  uint32_t layout_version() const {
    return layout_version_.load(std::memory_order_acquire);
  }
  uint32_t state_size() const {
    return state_size_.load(std::memory_order_acquire);
  }
  uint32_t block_size() const {
    return block_size_.load(std::memory_order_acquire);
  }
  uint32_t arena_block_num() const {
    return arena_block_num_.load(std::memory_order_acquire);
  }

  bool ValidateLayout(std::string* reason = nullptr) const;
  static bool ValidateRawHeader(const void* data, size_t size,
                                std::string* reason = nullptr);

  // Atomically decrements reference_count_ (clamped at 0) and returns the
  // exact post-decrement count to eliminate TOCTOU races on segment removal.
  uint32_t DecreaseReferenceCounts() {
    uint32_t current_reference_count =
        reference_count_.load(std::memory_order_acquire);
    do {
      if (current_reference_count == 0) {
        return 0;
      }
    } while (!reference_count_.compare_exchange_strong(
        current_reference_count, current_reference_count - 1,
        std::memory_order_acq_rel, std::memory_order_acquire));
    return current_reference_count - 1;
  }

  void IncreaseReferenceCounts() {
    reference_count_.fetch_add(1, std::memory_order_acq_rel);
  }

  uint32_t FetchAddSeq(uint32_t diff) { return seq_.fetch_add(diff); }
  uint32_t seq() { return seq_.load(); }

  uint32_t FetchAddArenaSeq(uint32_t diff) {
    return arena_seq_.fetch_add(diff);
  }
  uint32_t arena_seq() { return arena_seq_.load(); }

  void set_need_remap(bool need) {
    need_remap_.store(need, std::memory_order_release);
  }
  bool need_remap() { return need_remap_.load(std::memory_order_acquire); }

  uint64_t ceiling_msg_size() {
    return ceiling_msg_size_.load(std::memory_order_acquire);
  }
  uint32_t reference_counts() {
    return reference_count_.load(std::memory_order_acquire);
  }

 private:
  // ABI / layout header placed at offset 0 for cross-process / rolling-upgrade
  // validation. magic_ is published last with release semantics so OpenOnly()
  // readers waiting on magic() observe all layout fields and ceiling_msg_size_.
  std::atomic<uint64_t> magic_ = {0};
  std::atomic<uint32_t> layout_version_ = {0};
  std::atomic<uint32_t> state_size_ = {0};
  std::atomic<uint32_t> block_size_ = {0};
  std::atomic<uint32_t> arena_block_num_ = {0};

  std::atomic<bool> need_remap_ = {false};
  std::atomic<uint32_t> seq_ = {0};
  std::atomic<uint32_t> arena_seq_ = {0};
  std::atomic<uint32_t> reference_count_ = {0};
  std::atomic<uint64_t> ceiling_msg_size_ = {0};
};

static_assert(std::is_standard_layout<State>::value,
              "State must be standard-layout (no vptr) for cross-process SHM");

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_STATE_H_
