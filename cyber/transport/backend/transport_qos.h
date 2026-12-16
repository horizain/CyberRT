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

#ifndef CYBER_TRANSPORT_BACKEND_TRANSPORT_QOS_H_
#define CYBER_TRANSPORT_BACKEND_TRANSPORT_QOS_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace apollo {
namespace cyber {
namespace transport {

// Pure C++20 QoS contract shared across CyberRT core and dynamically loaded
// transport plugins (ABI v4). Intentionally has zero Protobuf or DDS headers.

enum class QosReliability : uint8_t {
  kSystemDefault = 0,
  kReliable = 1,
  kBestEffort = 2,
};

enum class QosDurability : uint8_t {
  kSystemDefault = 0,
  kTransientLocal = 1,
  kVolatile = 2,
};

enum class QosHistory : uint8_t {
  kSystemDefault = 0,
  kKeepLast = 1,
  kKeepAll = 2,
};

struct TransportQos {
  static constexpr uint32_t kMinDepth = 1;
  static constexpr uint32_t kMaxDepth = 1024;
  static constexpr size_t kMaxLatchBytesPerChannel = 16ULL * 1024ULL * 1024ULL;

  QosReliability reliability = QosReliability::kReliable;
  QosDurability durability = QosDurability::kVolatile;
  QosHistory history = QosHistory::kKeepLast;
  uint32_t depth = 1;
  uint32_t deadline_ms = 0;          // 0 = disabled
  uint32_t liveliness_lease_ms = 0;  // 0 = disabled

  uint32_t EffectiveDepth() const noexcept {
    if (history == QosHistory::kKeepAll) {
      return kMaxDepth;
    }
    return std::clamp(depth, kMinDepth, kMaxDepth);
  }

  bool IsTransientLocal() const noexcept {
    return durability == QosDurability::kTransientLocal;
  }

  bool IsBestEffort() const noexcept {
    return reliability == QosReliability::kBestEffort;
  }

  bool HasTimers() const noexcept {
    return deadline_ms > 0 || liveliness_lease_ms > 0;
  }
};

// Monotonically merges two QoS profiles for a shared channel so adding a
// VOLATILE / BEST_EFFORT endpoint never downgrades an existing TRANSIENT_LOCAL
// or RELIABLE contract. kSystemDefault values normalize to TransportQos
// defaults (kReliable / kVolatile / kKeepLast).
inline TransportQos MergeChannelQos(const TransportQos& a,
                                    const TransportQos& b) noexcept {
  TransportQos out;
  out.reliability = (!a.IsBestEffort() || !b.IsBestEffort())
                        ? QosReliability::kReliable
                        : QosReliability::kBestEffort;
  out.durability = (a.IsTransientLocal() || b.IsTransientLocal())
                       ? QosDurability::kTransientLocal
                       : QosDurability::kVolatile;
  out.history =
      (a.history == QosHistory::kKeepAll || b.history == QosHistory::kKeepAll)
          ? QosHistory::kKeepAll
          : QosHistory::kKeepLast;
  out.depth = std::max(a.EffectiveDepth(), b.EffectiveDepth());
  out.deadline_ms = (a.deadline_ms > 0 && b.deadline_ms > 0)
                        ? std::min(a.deadline_ms, b.deadline_ms)
                        : std::max(a.deadline_ms, b.deadline_ms);
  out.liveliness_lease_ms =
      (a.liveliness_lease_ms > 0 && b.liveliness_lease_ms > 0)
          ? std::min(a.liveliness_lease_ms, b.liveliness_lease_ms)
          : std::max(a.liveliness_lease_ms, b.liveliness_lease_ms);
  return out;
}

enum class QosEventType : uint8_t {
  kDeadlineMissed = 1,
  kLivelinessLost = 2,
  kLivelinessRestored = 3,
};

struct QosEvent {
  QosEventType type = QosEventType::kDeadlineMissed;
  std::string channel;
  uint64_t timestamp_ns = 0;
  uint64_t total_count = 0;
};

using QosEventCallback = std::function<void(const QosEvent&)>;

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_TRANSPORT_QOS_H_
