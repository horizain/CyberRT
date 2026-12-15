/******************************************************************************
 * Copyright 2020 The Apollo Authors. All Rights Reserved.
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

#include "cyber/time/clock.h"

#include "cyber/common/global_data.h"
#include "cyber/common/log.h"
#include "cyber/common/util.h"

namespace apollo {
namespace cyber {

using GlobalData = ::apollo::cyber::common::GlobalData;

Clock::Clock() {
  const auto& cyber_config = GlobalData::Instance()->Config();
  const auto& clock_mode = cyber_config.run_mode_conf().clock_mode();
  mode_.store(static_cast<int32_t>(clock_mode), std::memory_order_release);
  mock_now_ns_.store(0, std::memory_order_release);
}

Time Clock::Now() {
  auto* clock = Instance();
  const auto current_mode =
      static_cast<ClockMode>(clock->mode_.load(std::memory_order_acquire));
  if (current_mode == ClockMode::MODE_CYBER) {
    return Time::Now();
  }
  if (current_mode == ClockMode::MODE_MOCK) {
    return Time(clock->mock_now_ns_.load(std::memory_order_acquire));
  }
  AFATAL << "Unsupported clock mode: "
         << apollo::cyber::common::ToInt(current_mode);
  return Time::Now();
}

Time Clock::MonoNow() {
  auto* clock = Instance();
  const auto current_mode =
      static_cast<ClockMode>(clock->mode_.load(std::memory_order_acquire));
  if (current_mode == ClockMode::MODE_CYBER) {
    return Time::MonoTime();
  }
  if (current_mode == ClockMode::MODE_MOCK) {
    return Time(clock->mock_now_ns_.load(std::memory_order_acquire));
  }
  return Time::MonoTime();
}

double Clock::NowInSeconds() { return Now().ToSecond(); }

void Clock::SetMode(ClockMode mode) {
  auto* clock = Instance();
  const auto cur =
      static_cast<ClockMode>(clock->mode_.load(std::memory_order_acquire));
  if (mode == cur) {
    return;
  }
  if (mode == ClockMode::MODE_CYBER) {
    // Switch mode FIRST so concurrent readers never observe MODE_MOCK with 0ns.
    clock->mode_.store(static_cast<int32_t>(mode), std::memory_order_release);
    clock->mock_now_ns_.store(0, std::memory_order_release);
  } else if (mode == ClockMode::MODE_MOCK) {
    clock->mock_now_ns_.store(0, std::memory_order_release);
    clock->mode_.store(static_cast<int32_t>(mode), std::memory_order_release);
  } else {
    AERROR << "Unknown ClockMode: " << mode;
  }
}

ClockMode Clock::mode() {
  auto* clock = Instance();
  return static_cast<ClockMode>(clock->mode_.load(std::memory_order_acquire));
}

void Clock::SetNow(const Time& now) {
  auto* clock = Instance();
  if (clock->mode_.load(std::memory_order_acquire) !=
      static_cast<int32_t>(ClockMode::MODE_MOCK)) {
    AERROR << "SetSimNow only works for ClockMode::MOCK";
    return;
  }
  clock->mock_now_ns_.store(now.ToNanosecond(), std::memory_order_release);
}

}  // namespace cyber
}  // namespace apollo
