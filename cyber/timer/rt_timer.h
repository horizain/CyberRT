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

#ifndef CYBER_TIMER_RT_TIMER_H_
#define CYBER_TIMER_RT_TIMER_H_

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>

namespace apollo {
namespace cyber {

// High-precision CLOCK_MONOTONIC timerfd periodic/one-shot real-time timer.
class RtTimer {
 public:
  RtTimer(uint64_t period_us, std::function<void()> callback,
          bool oneshot = false);
  ~RtTimer();

  RtTimer(const RtTimer&) = delete;
  RtTimer& operator=(const RtTimer&) = delete;

  bool Start();
  void Stop();

  uint64_t ticks() const { return ticks_.load(std::memory_order_acquire); }
  uint64_t overruns() const {
    return overruns_.load(std::memory_order_acquire);
  }

 private:
  void RunLoop();
  void CloseFdsLocked();

  uint64_t period_us_ = 0;
  std::function<void()> callback_;
  bool oneshot_ = false;
  int timer_fd_ = -1;
  int stop_fd_ = -1;
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> ticks_{0};
  std::atomic<uint64_t> overruns_{0};
  std::mutex lifecycle_mtx_;
  std::thread worker_;
};

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TIMER_RT_TIMER_H_
