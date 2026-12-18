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

#ifndef CYBER_DATA_DELIVERY_STAMP_H_
#define CYBER_DATA_DELIVERY_STAMP_H_

#include <atomic>
#include <cstdint>
#include <memory>
#include <utility>

#include "cyber/transport/backend/delivery_time.h"

namespace apollo {
namespace cyber {
namespace data {
namespace stamp_detail {

struct SampleStamp {
  uint64_t send_time_ns = 0;
  int64_t ingress_steady_ns = 0;
  int64_t stamp_steady_ns = 0;
  int64_t stamp_wall_ns = 0;
  transport::DeliveryOptions options;
};

struct SampleStampDeleter {
  std::shared_ptr<const void> owner;
  SampleStamp stamp;

  void operator()(const void*) noexcept { owner.reset(); }
};

inline bool HasOwnExpiry(const transport::DeliveryOptions& o) noexcept {
  return o.lifespan_ms > 0 || o.max_queue_age_ms > 0;
}

}  // namespace stamp_detail

template <class T>
std::shared_ptr<T> StampSample(const std::shared_ptr<T>& msg,
                               uint64_t send_time_ns,
                               int64_t ingress_steady_ns,
                               const transport::DeliveryOptions& options) {
  if (!msg) {
    return msg;
  }
  const auto* existing =
      std::get_deleter<stamp_detail::SampleStampDeleter>(msg);
  std::shared_ptr<const void> owner =
      existing != nullptr ? existing->owner : std::shared_ptr<const void>(msg);
  const int64_t now_steady = transport::delivery_time::SteadyNowNs();
  stamp_detail::SampleStamp stamp;
  stamp.send_time_ns = send_time_ns;
  stamp.ingress_steady_ns =
      ingress_steady_ns == 0 ? now_steady : ingress_steady_ns;
  stamp.stamp_steady_ns = now_steady;
  stamp.stamp_wall_ns = transport::delivery_time::WallNowNs();
  stamp.options = options;
  return std::shared_ptr<T>(
      msg.get(), stamp_detail::SampleStampDeleter{std::move(owner),
                                                  std::move(stamp)});
}

template <class T>
bool SampleExpired(const std::shared_ptr<T>& msg,
                   const transport::DeliveryOptions& fallback) {
  if (!msg) {
    return false;
  }
  const auto* holder =
      std::get_deleter<stamp_detail::SampleStampDeleter>(msg);
  const transport::DeliveryOptions* effective = &fallback;
  if (holder != nullptr &&
      stamp_detail::HasOwnExpiry(holder->stamp.options)) {
    effective = &holder->stamp.options;
  } else if (!stamp_detail::HasOwnExpiry(fallback)) {
    return false;
  }

  const bool need_queue_age = effective->max_queue_age_ms > 0;
  const bool need_life_floor = effective->lifespan_ms > 0 &&
                               holder != nullptr &&
                               holder->stamp.stamp_steady_ns > 0;
  int64_t steady_now = 0;
  if (need_queue_age || need_life_floor) {
    steady_now = transport::delivery_time::SteadyNowNs();
  }

  bool expired = false;
  if (need_queue_age) {
    const int64_t ingress_steady =
        holder != nullptr ? holder->stamp.ingress_steady_ns : steady_now;
    if (steady_now > ingress_steady) {
      const uint64_t age =
          static_cast<uint64_t>(steady_now) -
          static_cast<uint64_t>(ingress_steady);
      if (age >= transport::delivery_time::MsToNs(
                      effective->max_queue_age_ms)) {
        expired = true;
      }
    }
  }
  if (!expired && effective->lifespan_ms > 0) {
    int64_t wall_now = transport::delivery_time::WallNowNs();
    uint64_t send_time = 0;
    if (holder != nullptr) {
      const auto& stamp = holder->stamp;
      send_time = stamp.send_time_ns;
      if (need_life_floor && steady_now > stamp.stamp_steady_ns) {
        const uint64_t elapsed =
            static_cast<uint64_t>(steady_now) -
            static_cast<uint64_t>(stamp.stamp_steady_ns);
        const uint64_t base = stamp.stamp_wall_ns < 0
                                  ? 0
                                  : static_cast<uint64_t>(
                                        stamp.stamp_wall_ns);
        const uint64_t limit = static_cast<uint64_t>(INT64_MAX);
        const uint64_t floor =
            elapsed > limit - base ? limit : base + elapsed;
        if (floor > static_cast<uint64_t>(wall_now)) {
          wall_now = static_cast<int64_t>(floor);
        }
      }
    }
    uint64_t age = 0;
    if (transport::delivery_time::CheckTtl(*effective, send_time, wall_now,
                                           &age) !=
        transport::delivery_time::TtlStatus::kOk) {
      expired = true;
    }
  }
  if (expired && effective->stats) {
    effective->stats->dag_expired.fetch_add(1, std::memory_order_relaxed);
  }
  return expired;
}

}  // namespace data
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_DATA_DELIVERY_STAMP_H_
