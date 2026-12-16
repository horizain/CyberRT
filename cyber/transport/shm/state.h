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
#include <cstdint>
#include <mutex>
#include <string>

namespace apollo {
namespace cyber {
namespace transport {

class State {
 public:
  explicit State(const uint64_t& ceiling_msg_size);
  virtual ~State();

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
  std::atomic<bool> need_remap_ = {false};
  std::atomic<uint32_t> seq_ = {0};
  std::atomic<uint32_t> arena_seq_ = {0};
  std::atomic<uint32_t> reference_count_ = {0};
  std::atomic<uint64_t> ceiling_msg_size_;
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_STATE_H_
