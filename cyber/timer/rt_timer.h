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

#include <pthread.h>

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "cyber/base/rt_mutex.h"

namespace apollo {
namespace cyber {

// Optional real-time scheduling and CPU affinity configuration for timer
// worker threads. All settings degrade gracefully with AWARN when lacking
// CAP_SYS_NICE.
struct RtThreadConfig {
  // 0 = SCHED_OTHER (default), SCHED_FIFO, or SCHED_RR.
  int sched_policy = 0;
  // Valid for SCHED_FIFO / SCHED_RR (typically 1..99).
  int sched_priority = 0;
  // If true and using SCHED_FIFO/SCHED_RR, ORs SCHED_RESET_ON_FORK so forked
  // children revert to SCHED_OTHER.
  bool reset_on_fork = false;
  // Optional CPU core IDs to pin the worker thread to (empty = no pinning).
  std::vector<int> cpu_affinity;
  // Optional thread name (truncated to 15 chars on Linux).
  std::string thread_name;
};

// Applies thread name, CPU affinity, and scheduling policy/priority to the
// calling thread. Returns true if all requested settings succeeded.
bool ApplyRtThreadConfig(const RtThreadConfig& cfg);

namespace timer_internal {

// The owning timer's lifecycle mutex serializes Start/Stop and descriptor
// changes. A callback may itself request Stop while another thread joins it.
class Worker {
 public:
  bool running() const {
    return state_.load(std::memory_order_acquire) == State::kRunning;
  }
  bool PrepareStartLocked(std::unique_lock<base::RtMutex>& lock);
  bool StartLocked(std::function<void()> loop);
  // Returns true to the caller responsible for descriptor cleanup.
  bool StopLocked(std::unique_lock<base::RtMutex>& lock, int wake_fd);

 private:
  enum class State { kIdle, kRunning, kStopping };
  std::atomic<State> state_{State::kIdle};
  std::function<void()> loop_;
  pthread_t thread_{};
  bool joinable_ = false;
  bool joining_ = false;
  uint64_t completed_joins_ = 0;
  base::RtConditionVariable joined_;
};

}  // namespace timer_internal

// High-precision CLOCK_MONOTONIC timerfd periodic/one-shot real-time timer.
// Always uses monotonic wall time (unaffected by mock/sim Clock mode) and is
// RAII-scoped (not managed by cyber::Clear()).
class RtTimer {
 public:
  RtTimer(uint64_t period_us, std::function<void()> callback,
          bool oneshot = false);
  RtTimer(uint64_t period_us, std::function<void()> callback, bool oneshot,
          RtThreadConfig thread_cfg);
  ~RtTimer();

  RtTimer(const RtTimer&) = delete;
  RtTimer& operator=(const RtTimer&) = delete;

  // Updates thread config for the next Start() call.
  void SetThreadConfig(const RtThreadConfig& cfg);

  // Idempotent while running. Returns false while a previous worker is
  // stopping. External Stop waits for callbacks, callback Stop never joins.
  // A throwing callback ends this run. A subsequent Start can restart it.
  bool Start();
  void Stop();

  uint64_t ticks() const { return ticks_.load(std::memory_order_acquire); }
  uint64_t overruns() const {
    return overruns_.load(std::memory_order_acquire);
  }

 private:
  void RunLoop(int timer_fd, int stop_fd, const RtThreadConfig& thread_cfg);
  void CloseFdsLocked();

  uint64_t period_us_ = 0;
  std::function<void()> callback_;
  bool oneshot_ = false;
  RtThreadConfig thread_cfg_;
  int timer_fd_ = -1;
  int stop_fd_ = -1;
  std::atomic<uint64_t> ticks_{0};
  std::atomic<uint64_t> overruns_{0};
  base::RtMutex lifecycle_mtx_;
  timer_internal::Worker worker_;
};

// Multiplexed real-time timer group backed by a single epoll loop monitoring
// multiple CLOCK_MONOTONIC timerfds on one optionally RT-pinned worker thread.
// Always uses monotonic wall time (unaffected by mock/sim Clock mode) and is
// RAII-scoped (not managed by cyber::Clear()). Fired oneshot timers remain
// registered (inactive) until RemoveTimer() or destruction so GetStats() can
// still query their counts. Timers ready in one epoll batch run in order of
// increasing period (epoll order on ties). Callbacks are non-preemptive.
class RtTimerGroup {
 public:
  using TimerId = uint64_t;
  static constexpr TimerId kInvalidTimerId = 0;

  explicit RtTimerGroup(RtThreadConfig thread_cfg = {});
  ~RtTimerGroup();

  RtTimerGroup(const RtTimerGroup&) = delete;
  RtTimerGroup& operator=(const RtTimerGroup&) = delete;

  // Updates thread config for the next Start() call.
  void SetThreadConfig(const RtThreadConfig& cfg);

  // Registers a new timer (safe before or after Start()). Returns 0 on failure.
  TimerId AddTimer(uint64_t period_us, std::function<void()> callback,
                   bool oneshot = false);
  // Safe from external threads and callbacks. When called from an external
  // thread, waits for any already-claimed callback for `id` to finish before
  // returning (never deadlocks if called from within the callback itself).
  bool RemoveTimer(TimerId id);

  // Same restart and callback Stop contract as RtTimer. A throwing callback
  // suspends only its own periodic timer until the next Stop/Start cycle.
  bool Start();
  void Stop();

  bool GetStats(TimerId id, uint64_t* ticks, uint64_t* overruns) const;
  size_t Size() const;

 private:
  struct TimerEntry {
    TimerId id = 0;
    int fd = -1;
    uint64_t period_us = 0;
    bool oneshot = false;
    std::function<void()> callback;
    std::atomic<uint64_t> ticks{0};
    std::atomic<uint64_t> overruns{0};
  };

  bool EnsureInfraLocked();
  bool ArmTimerFd(int fd, uint64_t period_us, bool oneshot);
  void DisarmTimerFd(int fd);
  void RunLoop(int epfd, const RtThreadConfig& thread_cfg);
  void DisarmAllLocked();
  void CloseTimerLocked(TimerEntry& entry);
  void CloseAllLocked();

  RtThreadConfig thread_cfg_;
  int epoll_fd_ = -1;
  int wake_fd_ = -1;
  std::atomic<uint64_t> next_id_{1};
  mutable base::RtMutex mtx_;
  base::RtConditionVariable callback_done_cv_;
  std::atomic<TimerId> in_flight_id_{kInvalidTimerId};
  std::atomic<uint32_t> remove_waiters_{0};
  std::thread::id worker_tid_{};
  std::unordered_map<TimerId, std::shared_ptr<TimerEntry>> entries_;
  timer_internal::Worker worker_;
};

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TIMER_RT_TIMER_H_
