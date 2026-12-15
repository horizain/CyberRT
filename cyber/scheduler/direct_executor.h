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

#ifndef CYBER_SCHEDULER_DIRECT_EXECUTOR_H_
#define CYBER_SCHEDULER_DIRECT_EXECUTOR_H_

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace apollo {
namespace cyber {
namespace scheduler {

struct DirectExecutorConfig {
  size_t num_threads = 0;  // 0 => auto-detect hardware_concurrency clamped [1,4]
  size_t max_queue_size = 4096;
  std::string cpuset;        // e.g. "4-7" for RK3588 A76 big cores
  std::string affinity = "range";
  std::string sched_policy;  // "SCHED_FIFO", "SCHED_RR", "SCHED_OTHER", or ""
  int sched_priority = 0;
};

// Stackless real-time callback executor bypassing CRoutine stack switching.
class DirectExecutor {
 public:
  explicit DirectExecutor(const DirectExecutorConfig& cfg = {});
  ~DirectExecutor();

  DirectExecutor(const DirectExecutor&) = delete;
  DirectExecutor& operator=(const DirectExecutor&) = delete;

  bool Enqueue(std::function<void()> task);
  void Shutdown();

  size_t num_threads() const { return configured_threads_; }
  uint64_t executed_tasks() const {
    return executed_tasks_.load(std::memory_order_acquire);
  }
  uint64_t dropped_tasks() const {
    return dropped_tasks_.load(std::memory_order_acquire);
  }

 private:
  void WorkerLoop();

  DirectExecutorConfig cfg_;
  size_t configured_threads_ = 0;
  std::vector<std::thread> workers_;
  std::deque<std::function<void()>> queue_;
  std::mutex mtx_;
  std::mutex shutdown_mtx_;
  std::condition_variable cv_;
  std::atomic<bool> stop_{false};
  std::atomic<uint64_t> executed_tasks_{0};
  std::atomic<uint64_t> dropped_tasks_{0};
};

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_SCHEDULER_DIRECT_EXECUTOR_H_
