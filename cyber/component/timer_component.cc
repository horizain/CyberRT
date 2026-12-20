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

#include "cyber/component/timer_component.h"

#include <sched.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/statistics/statistics.h"
#include "cyber/timer/rt_timer.h"
#include "cyber/timer/timer.h"

namespace apollo {
namespace cyber {

namespace {

thread_local bool g_in_rt_timer_callback = false;

std::string ToLowerTrim(const char* raw) {
  if (!raw) return "";
  std::string s(raw);
  size_t b = 0;
  while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
  size_t e = s.size();
  while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
  std::string out = s.substr(b, e - b);
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

RtThreadConfig LoadRtTimerThreadConfigFromEnv() {
  RtThreadConfig cfg;
  cfg.thread_name = "cyber_rt_timer";
  cfg.reset_on_fork = true;

  const char* prio_env = std::getenv("CYBER_TIMER_RT_PRIORITY");
  if (prio_env != nullptr && *prio_env != '\0') {
    char* end = nullptr;
    const long val = std::strtol(prio_env, &end, 10);
    if (end != prio_env && *end == '\0' && val >= 1 && val <= 99) {
      cfg.sched_policy = SCHED_FIFO;
      cfg.sched_priority = static_cast<int>(val);
    } else {
      AWARN << "Ignoring invalid CYBER_TIMER_RT_PRIORITY='" << prio_env
            << "' (expected integer in [1, 99]).";
    }
  }

  const char* cpus_env = std::getenv("CYBER_TIMER_RT_CPUS");
  if (cpus_env != nullptr && *cpus_env != '\0') {
    std::stringstream ss(cpus_env);
    std::string token;
    while (std::getline(ss, token, ',')) {
      const std::string trimmed = ToLowerTrim(token.c_str());
      if (trimmed.empty()) continue;
      char* end = nullptr;
      const long cpu = std::strtol(trimmed.c_str(), &end, 10);
      if (end != trimmed.c_str() && *end == '\0' && cpu >= 0 && cpu < 4096) {
        cfg.cpu_affinity.push_back(static_cast<int>(cpu));
      } else {
        AWARN << "Ignoring invalid CPU ID '" << trimmed
              << "' in CYBER_TIMER_RT_CPUS.";
      }
    }
  }
  return cfg;
}

class SharedRtTimerBackend {
 public:
  static SharedRtTimerBackend& Instance() {
    static SharedRtTimerBackend* inst = new SharedRtTimerBackend();
    return *inst;
  }

  uint64_t AddTask(uint64_t period_us, std::function<void()> cb) {
    ReapRetiredIfExternal();
    std::lock_guard<std::mutex> lk(mtx_);
    if (!group_) {
      group_ = std::make_unique<RtTimerGroup>(LoadRtTimerThreadConfigFromEnv());
    }
    auto wrapped = [fn = std::move(cb)]() {
      struct CallbackScope {
        bool prev = false;
        CallbackScope() : prev(g_in_rt_timer_callback) {
          g_in_rt_timer_callback = true;
        }
        ~CallbackScope() { g_in_rt_timer_callback = prev; }
      } scope;
      fn();
    };
    const RtTimerGroup::TimerId tid =
        group_->AddTimer(period_us, std::move(wrapped), /*oneshot=*/false);
    if (tid == RtTimerGroup::kInvalidTimerId) {
      return 0;
    }
    if (!group_->Start()) {
      group_->RemoveTimer(tid);
      return 0;
    }
    const uint64_t handle = next_handle_++;
    handle_to_tid_[handle] = tid;
    return handle;
  }

  void RemoveTask(uint64_t handle) {
    if (handle == 0) return;
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = handle_to_tid_.find(handle);
    if (it == handle_to_tid_.end()) {
      return;
    }
    const RtTimerGroup::TimerId tid = it->second;
    handle_to_tid_.erase(it);
    if (!group_) {
      return;
    }
    uint64_t t = 0;
    uint64_t o = 0;
    if (group_->GetStats(tid, &t, &o)) {
      retired_ticks_ += t;
      retired_overruns_ += o;
    }
    group_->RemoveTimer(tid);
  }

  TimerComponentRtStats GetStats() const {
    std::lock_guard<std::mutex> lk(mtx_);
    TimerComponentRtStats stats;
    stats.active_tasks = handle_to_tid_.size();
    stats.ticks_total = retired_ticks_;
    stats.overruns_total = retired_overruns_;
    if (group_) {
      for (const auto& kv : handle_to_tid_) {
        uint64_t t = 0;
        uint64_t o = 0;
        if (group_->GetStats(kv.second, &t, &o)) {
          stats.ticks_total += t;
          stats.overruns_total += o;
        }
      }
    }
    return stats;
  }

  void Shutdown() {
    std::unique_ptr<RtTimerGroup> to_stop;
    std::vector<std::unique_ptr<RtTimerGroup>> to_reap;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (group_) {
        for (const auto& kv : handle_to_tid_) {
          uint64_t t = 0;
          uint64_t o = 0;
          if (group_->GetStats(kv.second, &t, &o)) {
            retired_ticks_ += t;
            retired_overruns_ += o;
          }
        }
        handle_to_tid_.clear();
        to_stop = std::move(group_);
      }
      if (!g_in_rt_timer_callback && !retired_groups_.empty()) {
        to_reap.swap(retired_groups_);
      }
    }
    if (to_stop) {
      to_stop->Stop();
      if (g_in_rt_timer_callback) {
        // Never destroy RtTimerGroup in-line on its own worker thread; defer
        // destruction until an external thread calls Shutdown() or AddTask().
        std::lock_guard<std::mutex> lk(mtx_);
        retired_groups_.push_back(std::move(to_stop));
      }
    }
    to_reap.clear();
  }

 private:
  void ReapRetiredIfExternal() {
    if (g_in_rt_timer_callback) return;
    std::vector<std::unique_ptr<RtTimerGroup>> to_reap;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!retired_groups_.empty()) {
        to_reap.swap(retired_groups_);
      }
    }
    to_reap.clear();
  }

  mutable std::mutex mtx_;
  std::unique_ptr<RtTimerGroup> group_;
  std::vector<std::unique_ptr<RtTimerGroup>> retired_groups_;
  std::unordered_map<uint64_t, RtTimerGroup::TimerId> handle_to_tid_;
  uint64_t next_handle_ = 1;
  uint64_t retired_ticks_ = 0;
  uint64_t retired_overruns_ = 0;
};

}  // namespace

TimerComponent::TimerComponent() {}

TimerComponent::~TimerComponent() { Clear(); }

bool TimerComponent::IsRtTimerBackendEnabled() {
  const std::string mode = ToLowerTrim(std::getenv("CYBER_TIMER_BACKEND"));
  return mode == "rt" || mode == "rt_timer" || mode == "timerfd";
}

TimerComponentRtStats TimerComponent::GetRtTimerStats() {
  return SharedRtTimerBackend::Instance().GetStats();
}

void TimerComponent::ShutdownRtTimerBackend() {
  SharedRtTimerBackend::Instance().Shutdown();
}

bool TimerComponent::Process() {
  if (is_shutdown_.load()) {
    return true;
  }
  return Proc();
}

bool TimerComponent::Initialize(const TimerComponentConfig& config) {
  if (!config.has_name() || !config.has_interval()) {
    AERROR << "Missing required field in config file.";
    return false;
  }
  node_.reset(new Node(config.name()));
  LoadConfigFiles(config);
  if (!Init()) {
    return false;
  }
  interval_ = config.interval();

  auto role_attr = std::make_shared<proto::RoleAttributes>();
  role_attr->set_node_name(config.name());
  role_attr->set_channel_name(statistics::TIMER_COMPONENT_CHAN_NAME);
  statistics::Statistics::Instance()->RegisterChanVar(*role_attr);

  std::shared_ptr<TimerComponent> self =
      std::dynamic_pointer_cast<TimerComponent>(shared_from_this());
  auto func = [self, role_attr]() {
    auto start_time = Time::MonoTime().ToNanosecond();
    self->Process();
    auto end_time = Time::MonoTime().ToNanosecond();
    // sampling proc latency in microsecond
    const uint64_t elapsed_ns =
        (end_time >= start_time) ? (end_time - start_time) : 0;
    statistics::Statistics::Instance()->SamplingProcLatency<uint64_t>(
        *role_attr, elapsed_ns / 1000);
  };

  if (IsRtTimerBackendEnabled()) {
    if (config.interval() == 0) {
      AERROR << "Invalid TimerComponent interval 0 for '" << config.name()
             << "' on RtTimerGroup backend.";
      return false;
    }
    const uint64_t period_us = static_cast<uint64_t>(config.interval()) * 1000ULL;
    const uint64_t handle =
        SharedRtTimerBackend::Instance().AddTask(period_us, std::move(func));
    if (handle == 0) {
      AERROR << "Failed to register TimerComponent '" << config.name()
             << "' on RtTimerGroup backend.";
      return false;
    }
    rt_timer_id_.store(handle, std::memory_order_release);
    AINFO << "TimerComponent '" << config.name()
          << "' started on RtTimerGroup backend (period_us=" << period_us
          << ").";
    return true;
  }

  timer_.reset(new Timer(config.interval(), func, false));
  timer_->Start();
  return true;
}

void TimerComponent::Clear() {
  is_shutdown_.store(true);
  const uint64_t handle = rt_timer_id_.exchange(0, std::memory_order_acq_rel);
  if (handle != 0) {
    SharedRtTimerBackend::Instance().RemoveTask(handle);
  }
  timer_.reset();
}

uint32_t TimerComponent::GetInterval() const { return interval_; }

}  // namespace cyber
}  // namespace apollo
