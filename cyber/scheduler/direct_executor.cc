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

#include "cyber/scheduler/direct_executor.h"

#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <utility>

#include "cyber/common/log.h"
#include "cyber/scheduler/common/pin_thread.h"

namespace apollo {
namespace cyber {
namespace scheduler {

DirectExecutor::DirectExecutor(const DirectExecutorConfig& cfg) : cfg_(cfg) {
  size_t n = cfg_.num_threads;
  if (n == 0) {
    unsigned hw = std::thread::hardware_concurrency();
    n = hw > 0 ? std::clamp<size_t>(hw, 1U, 4U) : 2U;
  }
  configured_threads_ = n;

  std::vector<int> cpus;
  if (!cfg_.cpuset.empty()) {
    ParseCpuset(cfg_.cpuset, &cpus);
  }

  workers_.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    workers_.emplace_back(&DirectExecutor::WorkerLoop, this);
    if (!cpus.empty()) {
      SetSchedAffinity(&workers_.back(), cpus, cfg_.affinity,
                       static_cast<int>(i));
    }
    if (!cfg_.sched_policy.empty() && cfg_.sched_policy != "SCHED_OTHER") {
      SetSchedPolicy(&workers_.back(), cfg_.sched_policy, cfg_.sched_priority);
    }
  }
}

DirectExecutor::~DirectExecutor() { Shutdown(); }

bool DirectExecutor::Enqueue(std::function<void()> task) {
  if (!task || stop_.load(std::memory_order_acquire)) {
    return false;
  }
  {
    std::lock_guard<std::mutex> lg(mtx_);
    if (stop_.load(std::memory_order_relaxed)) {
      return false;
    }
    if (cfg_.max_queue_size > 0 && queue_.size() >= cfg_.max_queue_size) {
      dropped_tasks_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    queue_.push_back(std::move(task));
  }
  cv_.notify_one();
  return true;
}

void DirectExecutor::Shutdown() {
  {
    // Hold mtx_ while publishing stop_ = true to prevent lost cv_.notify_all().
    std::lock_guard<std::mutex> lg(mtx_);
    stop_.store(true, std::memory_order_release);
  }
  cv_.notify_all();

  std::lock_guard<std::mutex> slg(shutdown_mtx_);
  const auto self_id = std::this_thread::get_id();
  for (auto& w : workers_) {
    if (w.joinable()) {
      if (w.get_id() == self_id) {
        w.detach();
      } else {
        w.join();
      }
    }
  }
  workers_.clear();
}

void DirectExecutor::WorkerLoop() {
  if (cfg_.sched_policy == "SCHED_OTHER" && cfg_.sched_priority != 0) {
    const pid_t tid = static_cast<pid_t>(syscall(SYS_gettid));
    if (setpriority(PRIO_PROCESS, static_cast<id_t>(tid),
                    cfg_.sched_priority) != 0) {
      AWARN << "DirectExecutor worker tid=" << tid << " setpriority("
            << cfg_.sched_priority << ") failed: " << strerror(errno);
    }
  }

  while (true) {
    std::function<void()> task;
    {
      std::unique_lock<std::mutex> ul(mtx_);
      cv_.wait(ul, [this]() {
        return stop_.load(std::memory_order_acquire) || !queue_.empty();
      });
      if (queue_.empty()) {
        if (stop_.load(std::memory_order_acquire)) {
          break;
        }
        continue;
      }
      task = std::move(queue_.front());
      queue_.pop_front();
    }
    if (task) {
      task();
      executed_tasks_.fetch_add(1, std::memory_order_release);
    }
  }
}

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo
