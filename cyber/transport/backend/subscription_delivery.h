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

#ifndef CYBER_TRANSPORT_BACKEND_SUBSCRIPTION_DELIVERY_H_
#define CYBER_TRANSPORT_BACKEND_SUBSCRIPTION_DELIVERY_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <thread>

#include "cyber/transport/backend/thread_settings.h"
#include "cyber/transport/message/message_info.h"

namespace apollo {
namespace cyber {
namespace message {
struct RawMessage;
}  // namespace message

namespace transport {

// Dedicated delivery keeps the bounded FIFO, TTL and callback contract of
// kIsolated, with one worker owned exclusively by this subscription.
enum class DeliveryMode { kInline, kIsolated, kLatest, kAuto, kDedicated };

// Optional callback-local CLOCK_MONOTONIC stamps. Zero denotes a stage that
// wasn't observed (including queue stages on the inline path).
struct DeliveryTiming {
  int64_t ingress_ns = 0;
  int64_t copied_ns = 0;
  int64_t enqueued_ns = 0;
  int64_t dequeued_ns = 0;
  // Reader has decoded the object or adopted an already decoded RawMessage.
  // For the owned raw path, parsing itself finishes at copied_ns.
  int64_t parsed_ns = 0;
  int ingress_cpu = -1;
  int ingress_tid = -1;
};

struct DeliveryStats {
  // Producer-side hot counters (updated on Submit); isolated to their own
  // cache line to avoid false sharing with shared depth and consumer counters.
  alignas(64) std::atomic<uint64_t> received{0};
  std::atomic<uint64_t> overflow{0};
  std::atomic<uint64_t> invalid_time{0};
  std::atomic<uint64_t> oversize{0};
  // Successful parses that changed string storage, including frames later
  // evicted from the queue. Excludes message and shared_ptr control blocks.
  std::atomic<uint64_t> raw_payload_allocations{0};

  // Shared queue-depth counters (updated by both producer and consumer).
  alignas(64) std::atomic<uint64_t> pending{0};
  std::atomic<uint64_t> peak_pending{0};

  // Consumer-side hot counters (updated on worker / callback dispatch).
  alignas(64) std::atomic<uint64_t> delivered{0};
  std::atomic<uint64_t> expired{0};
  std::atomic<uint64_t> dag_expired{0};
  std::atomic<uint64_t> cancelled{0};
  std::atomic<uint64_t> exceptions{0};
  std::atomic<uint64_t> max_queue_ns{0};
  std::atomic<uint64_t> max_callback_ns{0};
  // Owned RawMessage buffers handed to a Reader without a second parse/copy.
  std::atomic<uint64_t> raw_handoffs{0};
  std::atomic<uint64_t> raw_handoff_bytes{0};
  // Only delivered handoffs that actually reused a cached allocation.
  std::atomic<uint64_t> raw_buffer_reuses{0};
};

struct DeliveryStatsSnapshot {
  uint64_t received = 0;
  uint64_t delivered = 0;
  uint64_t overflow = 0;
  uint64_t expired = 0;
  uint64_t dag_expired = 0;
  uint64_t invalid_time = 0;
  uint64_t oversize = 0;
  uint64_t cancelled = 0;
  uint64_t exceptions = 0;
};

struct DeliveryOptions {
  DeliveryMode mode = DeliveryMode::kInline;
  uint32_t capacity = 8;
  size_t max_bytes = 16u * 1024u * 1024u;
  uint32_t lifespan_ms = 0;
  uint32_t max_queue_age_ms = 0;
  bool auto_queue_age = true;
  uint32_t future_tolerance_ms = 0;
  int64_t source_clock_offset_ns = 0;
  std::shared_ptr<DeliveryStats> stats;
  // Only an explicitly dedicated worker can change thread policy. Never
  // change a shared pool thread or an inline caller's scheduling parameters.
  ThreadSettings worker_thread;
  bool trace_timing = false;

  static DeliveryOptions ReaderDefaults() noexcept {
    DeliveryOptions options;
    options.mode = DeliveryMode::kAuto;
    options.capacity = 64;
    return options;
  }

  bool Enabled() const noexcept {
    return mode != DeliveryMode::kInline || capacity != 8 ||
           max_bytes != 16u * 1024u * 1024u || lifespan_ms != 0 ||
           max_queue_age_ms != 0 || future_tolerance_ms != 0 ||
           source_clock_offset_ns != 0 || stats != nullptr ||
           worker_thread.Enabled() || trace_timing;
  }

  bool Valid() const noexcept {
    if (mode != DeliveryMode::kInline && mode != DeliveryMode::kIsolated &&
        mode != DeliveryMode::kLatest && mode != DeliveryMode::kAuto &&
        mode != DeliveryMode::kDedicated) {
      return false;
    }
    if (!worker_thread.Valid() ||
        (worker_thread.Enabled() && mode != DeliveryMode::kDedicated)) {
      return false;
    }
    if (capacity < 1 || capacity > 4096) {
      return false;
    }
    if (max_bytes < 1 || max_bytes > 256u * 1024u * 1024u) {
      return false;
    }
    if (mode == DeliveryMode::kInline && max_queue_age_ms != 0) {
      return false;
    }
    if (lifespan_ms == 0 &&
        (future_tolerance_ms != 0 || source_clock_offset_ns != 0)) {
      return false;
    }
    return true;
  }
};

class SubscriptionDelivery {
 public:
  using Callback =
      std::function<void(const void* data, size_t size, const MessageInfo&)>;

  // Reader<RawMessage> opts in by passing this callable. An async delivery
  // can materialize the final message before queueing it. Legacy transports
  // and inline dispatch still call the ordinary byte interface.
  struct OwnedRawCallback {
    std::function<void(const void*, size_t, const MessageInfo&,
                       std::shared_ptr<message::RawMessage>)> invoke;
    void operator()(const void* data, size_t size,
                    const MessageInfo& info) const;
  };

  static std::shared_ptr<SubscriptionDelivery> Create(
      const DeliveryOptions& options, Callback callback);

  SubscriptionDelivery(const SubscriptionDelivery&) = delete;
  SubscriptionDelivery& operator=(const SubscriptionDelivery&) = delete;
  ~SubscriptionDelivery();

  void Submit(const void* data, size_t size, const MessageInfo& info);
  void Stop();

  static int64_t CurrentIngressNs() noexcept;
  static DeliveryTiming CurrentTiming() noexcept;
  static void MarkParsed() noexcept;
  static size_t WorkerCount() noexcept;
  static DeliveryStatsSnapshot GlobalStatsSnapshot() noexcept;

 private:
  struct State;

  explicit SubscriptionDelivery(std::shared_ptr<State> state);

  std::shared_ptr<State> state_;
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_SUBSCRIPTION_DELIVERY_H_
