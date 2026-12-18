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

#ifndef CYBER_TRANSPORT_BACKEND_DELIVERY_TIME_H_
#define CYBER_TRANSPORT_BACKEND_DELIVERY_TIME_H_

#include <chrono>
#include <cstdint>

#include "cyber/transport/backend/subscription_delivery.h"

namespace apollo {
namespace cyber {
namespace transport {
namespace delivery_time {

enum class TtlStatus { kOk, kInvalid, kExpired };

inline uint64_t MsToNs(uint32_t ms) noexcept {
  return static_cast<uint64_t>(ms) * 1000000ULL;
}

inline int64_t WallNowNs() noexcept {
  const int64_t ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
  return ns < 0 ? 0 : ns;
}

inline int64_t SteadyNowNs() noexcept {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

inline TtlStatus CheckTtl(const DeliveryOptions& o, uint64_t send_time,
                          int64_t wall_now, uint64_t* age_out) noexcept {
  *age_out = 0;
  if (o.lifespan_ms == 0) {
    return TtlStatus::kOk;
  }
  if (send_time == 0 || send_time > static_cast<uint64_t>(INT64_MAX)) {
    return TtlStatus::kInvalid;
  }
  uint64_t adjusted_ns = 0;
  if (o.source_clock_offset_ns >= 0) {
    const uint64_t offset = static_cast<uint64_t>(o.source_clock_offset_ns);
    if (send_time > static_cast<uint64_t>(INT64_MAX) - offset) {
      return TtlStatus::kInvalid;
    }
    adjusted_ns = send_time + offset;
  } else {
    const uint64_t magnitude =
        static_cast<uint64_t>(-(o.source_clock_offset_ns + 1)) + 1ULL;
    if (send_time <= magnitude) {
      return TtlStatus::kInvalid;
    }
    adjusted_ns = send_time - magnitude;
  }
  const uint64_t wall = wall_now < 0 ? 0 : static_cast<uint64_t>(wall_now);
  if (wall < adjusted_ns) {
    if (adjusted_ns - wall > MsToNs(o.future_tolerance_ms)) {
      return TtlStatus::kInvalid;
    }
  } else {
    const uint64_t age = wall - adjusted_ns;
    if (age >= MsToNs(o.lifespan_ms)) {
      return TtlStatus::kExpired;
    }
    *age_out = age;
  }
  return TtlStatus::kOk;
}

}  // namespace delivery_time
}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_DELIVERY_TIME_H_
