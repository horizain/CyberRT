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

#ifndef CYBER_SCHEDULER_POLICY_PROCESSOR_CONTEXT_H_
#define CYBER_SCHEDULER_POLICY_PROCESSOR_CONTEXT_H_

#include <algorithm>
#include <chrono>
#include <memory>
#include <vector>

#include "cyber/base/macros.h"
#include "cyber/croutine/croutine.h"

namespace apollo {
namespace cyber {
namespace scheduler {

using croutine::CRoutine;

class ProcessorContext {
 public:
  virtual void Shutdown();
  bool IsStopped() const { return stop_.load(std::memory_order_acquire); }
  virtual std::shared_ptr<CRoutine> NextRoutine() = 0;
  virtual void Wait() = 0;
  // A shared queue may need a new scan when a routine releases its stack
  // with a sleep deadline or an event that arrived while it was acquired.
  virtual void OnSleep() {}

 protected:
  // Each Processor owns its context. Only the run queues and group wakeups
  // are shared. Keep deadlines by value across removal and stack migration.
  using Clock = std::chrono::steady_clock;
  Clock::time_point next_wake_ = Clock::time_point::max();
  bool multiple_sleepers_ = false;
  void BeginScan() {
    next_wake_ = Clock::time_point::max();
    multiple_sleepers_ = false;
  }

  void TrackSleep(Clock::time_point deadline) {
    multiple_sleepers_ = next_wake_ != Clock::time_point::max();
    next_wake_ = std::min(next_wake_, deadline);
  }

  std::shared_ptr<CRoutine> PickReady(
      const std::vector<std::shared_ptr<CRoutine>>& queue, size_t& next) {
    if (next >= queue.size()) next = 0;
    size_t index = next;
    for (size_t left = queue.size(); left; --left) {
      const auto& cr = queue[index];
      if (++index == queue.size()) index = 0;
      // A competing scan may own the stack and then pick a long-running
      // peer. Every idle worker still needs this deadline. Only the owner
      // may promote an expired sleeper to READY.
      const auto waiting = cr->state();
      if (waiting == croutine::RoutineState::SLEEP) {
        const auto deadline = cr->wake_time();
        if (Clock::now() < deadline) {
          TrackSleep(deadline);
          continue;
        }
      }
      if ((waiting == croutine::RoutineState::DATA_WAIT ||
           waiting == croutine::RoutineState::IO_WAIT) &&
          !cr->HasPendingUpdate()) {
        continue;
      }
      if (!cr->Acquire()) continue;
      const auto state = cr->UpdateState();
      if (state == croutine::RoutineState::READY) {
        next = index;
        return cr;
      }
      if (state == croutine::RoutineState::SLEEP) {
        TrackSleep(cr->wake_time());
      }
      cr->Release();
    }
    return nullptr;
  }

  Clock::time_point WaitDeadline() const {
    // Keep the one-second idle check as an upper bound for long sleeps.
    return std::min(next_wake_, Clock::now() + std::chrono::seconds(1));
  }

  std::atomic<bool> stop_{false};
};

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_SCHEDULER_PROCESSOR_CONTEXT_H_
