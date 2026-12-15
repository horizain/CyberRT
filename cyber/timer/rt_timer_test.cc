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

#include <atomic>
#include <chrono>
#include <thread>

#include "gtest/gtest.h"

#include "cyber/time/clock.h"
#include "cyber/time/time.h"
#include "cyber/timer/rt_timer.h"

namespace apollo {
namespace cyber {

TEST(MonotonicTimeTest, MonoTimeAndSleepUntilMono) {
  const Time t0 = Time::MonoNow();
  const Time target = t0 + Duration(static_cast<int64_t>(5000000));  // +5 ms
  Time::SleepUntilMono(target);
  const Time t1 = Time::MonoNow();
  EXPECT_GE(t1.ToNanosecond(), target.ToNanosecond());
  EXPECT_LT((t1 - t0).ToNanosecond(), 100000000LL);  // < 100 ms
}

TEST(LockFreeClockTest, CyberAndMockModeSwitching) {
  Clock::SetMode(ClockMode::MODE_CYBER);
  EXPECT_EQ(Clock::mode(), ClockMode::MODE_CYBER);
  EXPECT_GT(Clock::Now().ToNanosecond(), 0U);
  EXPECT_GT(Clock::MonoNow().ToNanosecond(), 0U);

  Clock::SetMode(ClockMode::MODE_MOCK);
  EXPECT_EQ(Clock::mode(), ClockMode::MODE_MOCK);
  Clock::SetNow(Time(static_cast<uint64_t>(123456789)));
  EXPECT_EQ(Clock::Now().ToNanosecond(), 123456789ULL);
  EXPECT_EQ(Clock::MonoNow().ToNanosecond(), 123456789ULL);

  Clock::SetMode(ClockMode::MODE_CYBER);
}

TEST(RtTimerTest, PeriodicFiringAndInstantStop) {
  std::atomic<int> fired{0};
  RtTimer timer(
      5000, [&]() { fired.fetch_add(1, std::memory_order_release); }, false);
  ASSERT_TRUE(timer.Start());

  for (int i = 0; i < 100 && fired.load(std::memory_order_acquire) < 6; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  const auto stop_t0 = Time::MonoNow();
  timer.Stop();
  const auto stop_elapsed_ms = (Time::MonoNow() - stop_t0).ToSecond() * 1000.0;

  EXPECT_GE(fired.load(), 6);
  EXPECT_GE(timer.ticks(), 6U);
  EXPECT_LT(stop_elapsed_ms, 50.0);
}

}  // namespace cyber
}  // namespace apollo
