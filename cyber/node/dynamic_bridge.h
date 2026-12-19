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

#ifndef CYBER_NODE_DYNAMIC_BRIDGE_H_
#define CYBER_NODE_DYNAMIC_BRIDGE_H_

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

#include "cyber/node/dynamic_channel.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/backend/zenoh_matching.h"

namespace apollo {
namespace cyber {

// Opt-in one-way bridge from a local zero-copy dynamic channel to a plain
// serialized protobuf Zenoh outbound channel. One DynamicBridge owns one exact
// channel. In kOnDemand mode the local subscription exists only while the
// Zenoh publisher reports matching subscribers; in kPrewarm mode it is
// attached in Start() and retained until Stop().
//
// Local callbacks only convert and enqueue into a bounded queue; a dedicated
// sender thread performs the blocking Zenoh publish without holding queue
// locks. Both threads are joined by Stop().
template <typename D>
class DynamicBridge {
 public:
  enum class LocalSubscription { kOnDemand, kPrewarm };

  static constexpr size_t kMaxQueuedMessages = 64;
  static constexpr size_t kMaxQueuedBytes = 64u * 1024u * 1024u;

  DynamicBridge() : counters_(std::make_shared<Counters>()) {}
  ~DynamicBridge() { Stop(); }

  DynamicBridge(const DynamicBridge&) = delete;
  DynamicBridge& operator=(const DynamicBridge&) = delete;
  DynamicBridge(DynamicBridge&&) = delete;
  DynamicBridge& operator=(DynamicBridge&&) = delete;

  bool Start(const transport::TransportBackendPtr& local,
             const transport::TransportBackendPtr& zenoh,
             const std::string& channel,
             LocalSubscription mode = LocalSubscription::kOnDemand) {
    if (!local || !zenoh) return false;
    if (local.get() == zenoh.get()) return false;
    if (!dynamic_channel_detail::IsCanonicalChannel(channel)) return false;
    if (!dynamic_channel_detail::IsUsableZeroCopyBackend(local)) return false;
    auto* matching =
        dynamic_cast<transport::IZenohMatchingBackend*>(zenoh.get());
    if (matching == nullptr) return false;

    std::lock_guard<std::mutex> api_lk(api_mtx_);
    if (running_) return false;
    counters_->active.store(false, std::memory_order_release);

    auto state = std::make_shared<SharedState>();
    state->local = local;
    state->zenoh = zenoh;
    state->matching = matching;
    state->channel = channel;
    state->counters = counters_;
    state->prewarm = mode == LocalSubscription::kPrewarm;
    if (auto* router = transport::HybridTransportRouter::Global()) {
      state->zenoh_pub_handle =
          router->CreatePublisherHandle(state->zenoh, state->channel);
    }

    if (state->prewarm && !SubscribeLocal(state)) {
      return false;
    }

    try {
      poll_thread_ = std::thread([this, state]() { PollLoop(state); });
    } catch (...) {
      {
        std::lock_guard<std::mutex> lk(state->q_mtx);
        DeactivateLocked(*state);
        state->stopping = true;
      }
      state->q_cv.notify_all();
      StopReader(state);
      return false;
    }
    try {
      send_thread_ = std::thread([this, state]() { SendLoop(state); });
    } catch (...) {
      {
        std::lock_guard<std::mutex> lk(state->q_mtx);
        DeactivateLocked(*state);
        state->stopping = true;
      }
      state->q_cv.notify_all();
      state->poll_cv.notify_all();
      if (poll_thread_.joinable()) poll_thread_.join();
      poll_thread_ = std::thread();
      StopReader(state);
      return false;
    }

    state_ = std::move(state);
    running_ = true;
    return true;
  }

  void Stop() {
    std::lock_guard<std::mutex> api_lk(api_mtx_);
    auto state = std::move(state_);
    if (state) {
      {
        std::lock_guard<std::mutex> lk(state->q_mtx);
        DeactivateLocked(*state);
        state->stopping = true;
      }
      state->q_cv.notify_all();
      state->poll_cv.notify_all();
    }
    if (poll_thread_.joinable()) poll_thread_.join();
    if (send_thread_.joinable()) send_thread_.join();
    poll_thread_ = std::thread();
    send_thread_ = std::thread();

    if (state) StopReader(state);
    running_ = false;
  }

  bool active() const noexcept {
    return counters_->active.load(std::memory_order_acquire);
  }
  uint64_t converted() const noexcept {
    return counters_->converted.load(std::memory_order_relaxed);
  }
  uint64_t sent() const noexcept {
    return counters_->sent.load(std::memory_order_acquire);
  }
  uint64_t errors() const noexcept {
    return counters_->errors.load(std::memory_order_relaxed);
  }
  uint64_t dropped() const noexcept {
    return counters_->dropped.load(std::memory_order_relaxed);
  }
  uint64_t cancelled() const noexcept {
    return counters_->cancelled.load(std::memory_order_relaxed);
  }
  uint64_t last_sent_seq() const noexcept {
    return counters_->last_sent_seq.load(std::memory_order_relaxed);
  }

 private:
  struct Counters {
    std::atomic<bool> active{false};
    std::atomic<uint64_t> converted{0};
    std::atomic<uint64_t> sent{0};
    std::atomic<uint64_t> errors{0};
    std::atomic<uint64_t> dropped{0};
    std::atomic<uint64_t> cancelled{0};
    std::atomic<uint64_t> last_sent_seq{0};
  };

  struct QueuedMessage {
    std::string payload;
    transport::MessageInfo info;
  };

  struct SharedState {
    transport::TransportBackendPtr local;
    transport::TransportBackendPtr zenoh;
    transport::PublisherHandlePtr zenoh_pub_handle;
    transport::IZenohMatchingBackend* matching = nullptr;
    std::string channel;
    std::shared_ptr<Counters> counters;
    bool prewarm = false;

    std::mutex q_mtx;
    std::condition_variable q_cv;
    std::condition_variable poll_cv;
    std::deque<QueuedMessage> queue;
    size_t queue_bytes = 0;
    bool stopping = false;
    bool accepting = false;
    uint64_t generation = 0;
    uint64_t next_reader_id = 1;

    // The poll thread owns reader; Start/Stop touch it only before/after join.
    std::unique_ptr<DynamicReader<D>> reader;
    // Monotonically increasing IDs make stale callbacks harmless; written only
    // under q_mtx.
    uint64_t reader_id = 0;
    std::chrono::steady_clock::time_point retry_after{};

    void ConvertAndEnqueue(const typename D::View& view,
                           const transport::MessageInfo& info,
                           uint64_t id) noexcept {
      if (!counters->active.load(std::memory_order_acquire)) return;
      try {
        uint64_t gen = 0;
        {
          std::lock_guard<std::mutex> lk(q_mtx);
          if (!accepting || stopping || id != reader_id) return;
          gen = generation;
        }
        typename D::Proto proto;
        if (!D::ToProto(view, &proto)) {
          counters->errors.fetch_add(1, std::memory_order_relaxed);
          return;
        }
        std::string wire;
        if (!proto.SerializeToString(&wire)) {
          counters->errors.fetch_add(1, std::memory_order_relaxed);
          return;
        }
        const size_t bytes = wire.size();
        std::lock_guard<std::mutex> lk(q_mtx);
        if (!accepting || stopping || id != reader_id || gen != generation) {
          return;
        }
        counters->converted.fetch_add(1, std::memory_order_relaxed);
        if (bytes > kMaxQueuedBytes) {
          counters->dropped.fetch_add(1, std::memory_order_relaxed);
          return;
        }
        while (!queue.empty() &&
               (queue.size() >= kMaxQueuedMessages ||
                queue_bytes + bytes > kMaxQueuedBytes)) {
          queue_bytes -= queue.front().payload.size();
          queue.pop_front();
          counters->dropped.fetch_add(1, std::memory_order_relaxed);
        }
        queue.push_back(QueuedMessage{std::move(wire), info});
        queue_bytes += bytes;
        q_cv.notify_one();
      } catch (...) {
        counters->errors.fetch_add(1, std::memory_order_relaxed);
      }
    }
  };

  static void DeactivateLocked(SharedState& state) noexcept {
    if (state.accepting) {
      state.accepting = false;
      ++state.generation;
      state.counters->active.store(false, std::memory_order_release);
    }
    const size_t pending = state.queue.size();
    state.queue.clear();
    state.queue_bytes = 0;
    if (pending != 0) {
      state.counters->cancelled.fetch_add(pending, std::memory_order_relaxed);
    }
  }

  static void StopReader(const std::shared_ptr<SharedState>& state) noexcept {
    if (!state->reader) return;
    try {
      state->reader->Stop();
    } catch (...) {
      state->counters->errors.fetch_add(1, std::memory_order_relaxed);
    }
    state->reader.reset();
  }

  void PollLoop(const std::shared_ptr<SharedState>& state) {
    std::unique_lock<std::mutex> lk(state->q_mtx);
    while (true) {
      state->poll_cv.wait_for(lk, std::chrono::milliseconds(5),
                              [&state]() { return state->stopping; });
      if (state->stopping) break;
      const uint64_t generation = state->generation;
      lk.unlock();
      PollOnce(state, generation);
      lk.lock();
    }
  }

  static bool QueryMatching(
      const std::shared_ptr<SharedState>& state) noexcept {
    bool matching = false;
    bool queried = false;
    try {
      queried = state->matching != nullptr &&
                state->matching->GetMatchingStatus(state->channel, &matching);
    } catch (...) {
      queried = false;
    }
    if (!queried) {
      matching = false;
      state->counters->errors.fetch_add(1, std::memory_order_relaxed);
    }
    return matching;
  }

  void PollOnce(const std::shared_ptr<SharedState>& state,
                uint64_t generation) noexcept {
    bool matching = QueryMatching(state);
    bool retry = false;

    if (matching && !state->reader) {
      if (!state->prewarm &&
          std::chrono::steady_clock::now() < state->retry_after) {
        return;
      }
      if (SubscribeLocal(state)) {
        state->retry_after = {};
        matching = QueryMatching(state);
      } else {
        matching = false;
        retry = !state->prewarm;
      }
    }

    if (!matching) {
      {
        std::lock_guard<std::mutex> lk(state->q_mtx);
        if (state->stopping) return;
        DeactivateLocked(*state);
      }
      if (!state->prewarm && state->reader) StopReader(state);
      if (retry) {
        state->retry_after = std::chrono::steady_clock::now() +
                             std::chrono::milliseconds(500);
        state->counters->errors.fetch_add(1, std::memory_order_relaxed);
      }
      return;
    }

    std::lock_guard<std::mutex> lk(state->q_mtx);
    if (!state->stopping && state->reader && generation == state->generation) {
      state->accepting = true;
      state->counters->active.store(true, std::memory_order_release);
    }
  }

  bool SubscribeLocal(const std::shared_ptr<SharedState>& state) noexcept {
    uint64_t id = 0;
    {
      std::lock_guard<std::mutex> lk(state->q_mtx);
      if (state->stopping) return false;
      id = state->next_reader_id++;
    }
    try {
      auto reader = std::make_unique<DynamicReader<D>>();
      std::weak_ptr<SharedState> weak = state;
      const bool started = reader->Start(
          state->local, state->channel,
          [weak, id](const typename D::View& view,
                     const transport::MessageInfo& info) {
            if (auto locked = weak.lock()) {
              locked->ConvertAndEnqueue(view, info, id);
            }
          });
      if (!started) return false;
      std::lock_guard<std::mutex> lk(state->q_mtx);
      if (state->stopping) return false;
      state->reader = std::move(reader);
      state->reader_id = id;
      return true;
    } catch (...) {
      return false;
    }
  }

  void SendLoop(const std::shared_ptr<SharedState>& state) noexcept {
    while (true) {
      QueuedMessage msg;
      uint64_t generation = 0;
      {
        std::unique_lock<std::mutex> lk(state->q_mtx);
        state->q_cv.wait(lk, [&state]() {
          return state->stopping || !state->queue.empty();
        });
        if (state->stopping) break;
        msg = std::move(state->queue.front());
        state->queue.pop_front();
        state->queue_bytes -= msg.payload.size();
        generation = state->generation;
      }
      bool matched = false;
      bool ok = false;
      try {
        if (state->counters->active.load(std::memory_order_acquire)) {
          matched = QueryMatching(state);
        }
        {
          std::lock_guard<std::mutex> lk(state->q_mtx);
          if (!state->accepting || state->stopping ||
              generation != state->generation) {
            matched = false;
          } else if (!matched) {
            DeactivateLocked(*state);
          }
        }
        if (matched) {
          auto* router = transport::HybridTransportRouter::Global();
          if (router != nullptr) {
            ok = router->PublishWithHandle(state->zenoh,
                                           state->zenoh_pub_handle,
                                           state->channel, msg.payload.data(),
                                           msg.payload.size(), msg.info);
          }
        }
      } catch (...) {
        ok = false;
      }
      if (ok) {
        state->counters->last_sent_seq.store(msg.info.seq_num(),
                                             std::memory_order_release);
        state->counters->sent.fetch_add(1, std::memory_order_release);
      } else if (!matched) {
        state->counters->cancelled.fetch_add(1, std::memory_order_relaxed);
      } else {
        state->counters->errors.fetch_add(1, std::memory_order_relaxed);
      }
    }
  }

  std::mutex api_mtx_;
  bool running_ = false;
  std::thread poll_thread_;
  std::thread send_thread_;
  std::shared_ptr<SharedState> state_;
  std::shared_ptr<Counters> counters_;
};

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_NODE_DYNAMIC_BRIDGE_H_
