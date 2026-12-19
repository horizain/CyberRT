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

#include "cyber/timer/rt_timer.h"

#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <utility>
#include <vector>

#include "cyber/common/log.h"

namespace apollo {
namespace cyber {

namespace {
constexpr uint64_t kWakeEventTag = 0;

void FillTimerSpec(uint64_t period_us, bool oneshot, struct itimerspec* spec) {
  std::memset(spec, 0, sizeof(*spec));
  spec->it_value.tv_sec = static_cast<time_t>(period_us / 1000000ULL);
  spec->it_value.tv_nsec =
      static_cast<long>((period_us % 1000000ULL) * 1000ULL);
  if (!oneshot) {
    spec->it_interval = spec->it_value;
  }
}
}  // namespace

bool ApplyRtThreadConfig(const RtThreadConfig& cfg) {
  bool all_ok = true;
  const pthread_t self = pthread_self();

  if (!cfg.thread_name.empty()) {
    std::string truncated = cfg.thread_name.substr(0, 15);
    const int rc = pthread_setname_np(self, truncated.c_str());
    if (rc != 0) {
      AWARN << "pthread_setname_np(" << truncated
            << ") failed: " << std::strerror(rc);
      all_ok = false;
    }
  }

  if (!cfg.cpu_affinity.empty()) {
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    int valid_cpus = 0;
    for (int cpu : cfg.cpu_affinity) {
      if (cpu >= 0 && cpu < CPU_SETSIZE) {
        CPU_SET(cpu, &cpuset);
        ++valid_cpus;
      }
    }
    if (valid_cpus == 0) {
      AWARN << "ApplyRtThreadConfig: cpu_affinity contains no valid CPU IDs";
      all_ok = false;
    } else {
      const int rc = pthread_setaffinity_np(self, sizeof(cpuset), &cpuset);
      if (rc != 0) {
        AWARN << "pthread_setaffinity_np failed: " << std::strerror(rc);
        all_ok = false;
      }
    }
  }

  if (cfg.sched_policy == SCHED_FIFO || cfg.sched_policy == SCHED_RR) {
    const int min_prio = sched_get_priority_min(cfg.sched_policy);
    const int max_prio = sched_get_priority_max(cfg.sched_policy);
    struct sched_param sp {};
    if (min_prio >= 0 && max_prio >= min_prio) {
      sp.sched_priority = std::clamp(cfg.sched_priority, min_prio, max_prio);
      if (sp.sched_priority != cfg.sched_priority) {
        AWARN << "ApplyRtThreadConfig: clamped sched_priority "
              << cfg.sched_priority << " to [" << min_prio << ", " << max_prio
              << "] -> " << sp.sched_priority;
      }
    } else {
      sp.sched_priority = cfg.sched_priority;
    }
    int policy = cfg.sched_policy;
#if defined(SCHED_RESET_ON_FORK)
    if (cfg.reset_on_fork) {
      policy |= SCHED_RESET_ON_FORK;
    }
#endif
    const int rc = pthread_setschedparam(self, policy, &sp);
    if (rc != 0) {
      AWARN << "pthread_setschedparam(policy=" << cfg.sched_policy
            << ", prio=" << sp.sched_priority
            << ") failed: " << std::strerror(rc)
            << " (continuing with default scheduler)";
      all_ok = false;
    }
  } else if (cfg.sched_policy != SCHED_OTHER) {
    AWARN << "ApplyRtThreadConfig: unsupported sched_policy="
          << cfg.sched_policy;
    all_ok = false;
  }
  return all_ok;
}

RtTimer::RtTimer(uint64_t period_us, std::function<void()> callback,
                 bool oneshot)
    : period_us_(period_us),
      callback_(std::move(callback)),
      oneshot_(oneshot) {}

RtTimer::RtTimer(uint64_t period_us, std::function<void()> callback,
                 bool oneshot, RtThreadConfig thread_cfg)
    : period_us_(period_us),
      callback_(std::move(callback)),
      oneshot_(oneshot),
      thread_cfg_(std::move(thread_cfg)) {}

RtTimer::~RtTimer() { Stop(); }

void RtTimer::SetThreadConfig(const RtThreadConfig& cfg) {
  std::lock_guard<std::mutex> lg(lifecycle_mtx_);
  thread_cfg_ = cfg;
}

void RtTimer::CloseFdsLocked() {
  if (timer_fd_ >= 0) {
    close(timer_fd_);
    timer_fd_ = -1;
  }
  if (stop_fd_ >= 0) {
    close(stop_fd_);
    stop_fd_ = -1;
  }
}

bool RtTimer::Start() {
  if (period_us_ == 0 || !callback_) {
    AERROR << "RtTimer::Start rejected invalid arguments (period_us="
           << period_us_ << ", has_callback=" << static_cast<bool>(callback_)
           << ")";
    return false;
  }

  std::lock_guard<std::mutex> lg(lifecycle_mtx_);
  if (running_.load(std::memory_order_acquire)) {
    return true;
  }
  // Reap any completed oneshot worker before restarting.
  if (worker_.joinable()) {
    worker_.join();
  }
  CloseFdsLocked();

  timer_fd_ = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  if (timer_fd_ < 0) {
    AERROR << "timerfd_create failed: " << strerror(errno);
    return false;
  }

  stop_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (stop_fd_ < 0) {
    AERROR << "eventfd failed: " << strerror(errno);
    CloseFdsLocked();
    return false;
  }

  struct itimerspec spec {};
  FillTimerSpec(period_us_, oneshot_, &spec);
  if (timerfd_settime(timer_fd_, 0, &spec, nullptr) < 0) {
    AERROR << "timerfd_settime failed: " << strerror(errno);
    CloseFdsLocked();
    return false;
  }

  ++generation_;
  const int tfd = timer_fd_;
  const int sfd = stop_fd_;
  RtThreadConfig cfg_copy = thread_cfg_;
  running_.store(true, std::memory_order_release);
  worker_ =
      std::thread(&RtTimer::RunLoop, this, tfd, sfd, std::move(cfg_copy));
  return true;
}

void RtTimer::Stop() {
  std::thread to_join;
  uint64_t stopped_gen = 0;
  {
    std::lock_guard<std::mutex> lg(lifecycle_mtx_);
    running_.store(false, std::memory_order_release);
    if (stop_fd_ >= 0) {
      uint64_t val = 1;
      ssize_t unused = write(stop_fd_, &val, sizeof(val));
      (void)unused;
    }
    // If Stop() is called from inside callback_(), wake stop_fd_ without
    // attempting to self-join (destructor or external Stop() will join/close).
    if (worker_.get_id() == std::this_thread::get_id()) {
      return;
    }
    stopped_gen = generation_;
    to_join = std::move(worker_);
  }

  if (to_join.joinable()) {
    to_join.join();
  }

  std::lock_guard<std::mutex> lg(lifecycle_mtx_);
  if (generation_ == stopped_gen &&
      !running_.load(std::memory_order_acquire)) {
    CloseFdsLocked();
  }
}

void RtTimer::RunLoop(int timer_fd, int stop_fd, RtThreadConfig thread_cfg) {
  ApplyRtThreadConfig(thread_cfg);

  struct pollfd fds[2];
  fds[0].fd = timer_fd;
  fds[0].events = POLLIN;
  fds[1].fd = stop_fd;
  fds[1].events = POLLIN;

  while (running_.load(std::memory_order_acquire)) {
    const int rc = poll(fds, 2, -1);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if ((fds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) ||
        (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL))) {
      break;
    }
    if (fds[0].revents & POLLIN) {
      uint64_t expirations = 0;
      const ssize_t n = read(timer_fd, &expirations, sizeof(expirations));
      if (n == sizeof(expirations) && expirations > 0) {
        ticks_.fetch_add(1, std::memory_order_release);
        if (expirations > 1) {
          overruns_.fetch_add(expirations - 1, std::memory_order_relaxed);
        }
        callback_();
        if (oneshot_) {
          running_.store(false, std::memory_order_release);
          break;
        }
      }
    }
  }
}

// ============================================================================
// RtTimerGroup: single-thread epoll multiplexing for multiple timerfds
// ============================================================================

RtTimerGroup::RtTimerGroup(RtThreadConfig thread_cfg)
    : thread_cfg_(std::move(thread_cfg)) {}

RtTimerGroup::~RtTimerGroup() {
  Stop();
  std::lock_guard<std::mutex> lk(mtx_);
  CloseAllLocked();
}

void RtTimerGroup::SetThreadConfig(const RtThreadConfig& cfg) {
  std::lock_guard<std::mutex> lk(mtx_);
  thread_cfg_ = cfg;
}

bool RtTimerGroup::EnsureInfraLocked() {
  if (epoll_fd_ < 0) {
    epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd_ < 0) {
      AERROR << "RtTimerGroup epoll_create1 failed: " << std::strerror(errno);
      return false;
    }
  }
  if (wake_fd_ < 0) {
    wake_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wake_fd_ < 0) {
      AERROR << "RtTimerGroup eventfd failed: " << std::strerror(errno);
      return false;
    }
    struct epoll_event ev {};
    ev.events = EPOLLIN;
    ev.data.u64 = kWakeEventTag;
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, wake_fd_, &ev) < 0) {
      AERROR << "RtTimerGroup epoll_ctl(wake_fd) failed: "
             << std::strerror(errno);
      close(wake_fd_);
      wake_fd_ = -1;
      return false;
    }
  }
  return true;
}

bool RtTimerGroup::ArmTimerFd(int fd, uint64_t period_us, bool oneshot) {
  struct itimerspec spec {};
  FillTimerSpec(period_us, oneshot, &spec);
  if (timerfd_settime(fd, 0, &spec, nullptr) < 0) {
    AERROR << "RtTimerGroup timerfd_settime failed: " << std::strerror(errno);
    return false;
  }
  return true;
}

void RtTimerGroup::DisarmTimerFd(int fd) {
  if (fd < 0) {
    return;
  }
  struct itimerspec zero_spec {};
  (void)timerfd_settime(fd, 0, &zero_spec, nullptr);
}

void RtTimerGroup::WakeWorkerLocked() {
  if (wake_fd_ >= 0) {
    uint64_t val = 1;
    ssize_t unused = write(wake_fd_, &val, sizeof(val));
    (void)unused;
  }
}

void RtTimerGroup::DisarmAllLocked() {
  for (auto& kv : entries_) {
    if (kv.second && kv.second->fd >= 0) {
      DisarmTimerFd(kv.second->fd);
    }
  }
}

void RtTimerGroup::CloseAllLocked() {
  for (auto& kv : entries_) {
    if (kv.second) {
      kv.second->removed.store(true, std::memory_order_release);
      kv.second->active.store(false, std::memory_order_release);
      if (kv.second->fd >= 0) {
        if (epoll_fd_ >= 0) {
          epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, kv.second->fd, nullptr);
        }
        close(kv.second->fd);
        kv.second->fd = -1;
      }
    }
  }
  entries_.clear();
  if (wake_fd_ >= 0) {
    if (epoll_fd_ >= 0) {
      epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, wake_fd_, nullptr);
    }
    close(wake_fd_);
    wake_fd_ = -1;
  }
  if (epoll_fd_ >= 0) {
    close(epoll_fd_);
    epoll_fd_ = -1;
  }
}

RtTimerGroup::TimerId RtTimerGroup::AddTimer(uint64_t period_us,
                                             std::function<void()> callback,
                                             bool oneshot) {
  if (period_us == 0 || !callback) {
    AERROR << "RtTimerGroup::AddTimer rejected invalid arguments (period_us="
           << period_us << ", has_callback=" << static_cast<bool>(callback)
           << ")";
    return kInvalidTimerId;
  }
  std::lock_guard<std::mutex> lk(mtx_);
  if (!EnsureInfraLocked()) {
    return kInvalidTimerId;
  }
  int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  if (tfd < 0) {
    AERROR << "RtTimerGroup timerfd_create failed: " << std::strerror(errno);
    return kInvalidTimerId;
  }
  const TimerId id = next_id_.fetch_add(1, std::memory_order_relaxed);
  struct epoll_event ev {};
  ev.events = EPOLLIN;
  ev.data.u64 = id;
  if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, tfd, &ev) < 0) {
    AERROR << "RtTimerGroup epoll_ctl(ADD) failed: " << std::strerror(errno);
    close(tfd);
    return kInvalidTimerId;
  }
  // If already running, arm immediately; otherwise Start() arms all entries.
  if (running_.load(std::memory_order_acquire)) {
    if (!ArmTimerFd(tfd, period_us, oneshot)) {
      epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, tfd, nullptr);
      close(tfd);
      return kInvalidTimerId;
    }
  }
  auto entry = std::make_shared<TimerEntry>();
  entry->id = id;
  entry->fd = tfd;
  entry->period_us = period_us;
  entry->oneshot = oneshot;
  entry->callback = std::move(callback);
  entries_.emplace(id, std::move(entry));
  return id;
}

bool RtTimerGroup::RemoveTimer(TimerId id) {
  if (id == kInvalidTimerId) {
    return false;
  }
  std::shared_ptr<TimerEntry> removed;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = entries_.find(id);
    if (it == entries_.end()) {
      return false;
    }
    removed = std::move(it->second);
    entries_.erase(it);
    if (removed) {
      removed->removed.store(true, std::memory_order_release);
      removed->active.store(false, std::memory_order_release);
      if (removed->fd >= 0) {
        if (epoll_fd_ >= 0) {
          epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, removed->fd, nullptr);
        }
        close(removed->fd);
        removed->fd = -1;
      }
    }
  }
  return true;
}

bool RtTimerGroup::Start() {
  std::lock_guard<std::mutex> lk(mtx_);
  if (running_.load(std::memory_order_acquire)) {
    return true;
  }
  if (worker_.joinable()) {
    worker_.join();
  }
  if (!EnsureInfraLocked()) {
    return false;
  }
  // Drain any stale wake_fd_ notifications left over from a prior Stop().
  if (wake_fd_ >= 0) {
    uint64_t drain = 0;
    ssize_t unused = read(wake_fd_, &drain, sizeof(drain));
    (void)unused;
  }
  std::vector<int> armed_fds;
  armed_fds.reserve(entries_.size());
  for (auto& kv : entries_) {
    if (kv.second && kv.second->active.load(std::memory_order_acquire) &&
        kv.second->fd >= 0) {
      if (!ArmTimerFd(kv.second->fd, kv.second->period_us,
                      kv.second->oneshot)) {
        for (int fd : armed_fds) {
          DisarmTimerFd(fd);
        }
        return false;
      }
      armed_fds.push_back(kv.second->fd);
    }
  }
  ++generation_;
  const int epfd = epoll_fd_;
  RtThreadConfig cfg_copy = thread_cfg_;
  running_.store(true, std::memory_order_release);
  worker_ =
      std::thread(&RtTimerGroup::RunLoop, this, epfd, std::move(cfg_copy));
  return true;
}

void RtTimerGroup::Stop() {
  std::thread to_join;
  uint64_t stopped_gen = 0;
  // Allow safe self-stop from inside a timer callback.
  {
    std::lock_guard<std::mutex> lk(mtx_);
    running_.store(false, std::memory_order_release);
    WakeWorkerLocked();
    if (worker_.get_id() == std::this_thread::get_id()) {
      return;
    }
    stopped_gen = generation_;
    to_join = std::move(worker_);
  }

  if (to_join.joinable()) {
    to_join.join();
  }

  std::lock_guard<std::mutex> lk(mtx_);
  if (generation_ == stopped_gen &&
      !running_.load(std::memory_order_acquire)) {
    DisarmAllLocked();
  }
}

bool RtTimerGroup::GetStats(TimerId id, uint64_t* ticks,
                            uint64_t* overruns) const {
  std::lock_guard<std::mutex> lk(mtx_);
  auto it = entries_.find(id);
  if (it == entries_.end() || !it->second) {
    return false;
  }
  if (ticks != nullptr) {
    *ticks = it->second->ticks.load(std::memory_order_acquire);
  }
  if (overruns != nullptr) {
    *overruns = it->second->overruns.load(std::memory_order_acquire);
  }
  return true;
}

size_t RtTimerGroup::Size() const {
  std::lock_guard<std::mutex> lk(mtx_);
  return entries_.size();
}

void RtTimerGroup::RunLoop(int epfd, RtThreadConfig thread_cfg) {
  ApplyRtThreadConfig(thread_cfg);
  if (epfd < 0) {
    return;
  }

  constexpr int kMaxEvents = 32;
  struct epoll_event events[kMaxEvents];

  while (running_.load(std::memory_order_acquire)) {
    const int n = epoll_wait(epfd, events, kMaxEvents, -1);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (!running_.load(std::memory_order_acquire)) {
      break;
    }

    struct ReadyItem {
      std::shared_ptr<TimerEntry> entry;
      uint64_t expirations = 0;
    };
    std::vector<ReadyItem> ready;
    ready.reserve(static_cast<size_t>(n));

    {
      std::lock_guard<std::mutex> lk(mtx_);
      for (int i = 0; i < n; ++i) {
        const uint64_t tag = events[i].data.u64;
        if (tag == kWakeEventTag) {
          uint64_t drain = 0;
          if (wake_fd_ >= 0) {
            ssize_t unused = read(wake_fd_, &drain, sizeof(drain));
            (void)unused;
          }
          continue;
        }
        auto it = entries_.find(tag);
        if (it == entries_.end() || !it->second ||
            !it->second->active.load(std::memory_order_acquire) ||
            it->second->fd < 0) {
          continue;
        }
        uint64_t expirations = 0;
        const ssize_t r =
            read(it->second->fd, &expirations, sizeof(expirations));
        if (r == sizeof(expirations) && expirations > 0) {
          it->second->ticks.fetch_add(1, std::memory_order_release);
          if (expirations > 1) {
            it->second->overruns.fetch_add(expirations - 1,
                                           std::memory_order_relaxed);
          }
          ready.push_back(ReadyItem{it->second, expirations});
          if (it->second->oneshot) {
            it->second->active.store(false, std::memory_order_release);
            epoll_ctl(epfd, EPOLL_CTL_DEL, it->second->fd, nullptr);
            close(it->second->fd);
            it->second->fd = -1;
          }
        }
      }
    }

    for (auto& item : ready) {
      if (!running_.load(std::memory_order_acquire)) {
        break;
      }
      if (item.entry->removed.load(std::memory_order_acquire)) {
        continue;
      }
      // For oneshot timers, active was transitioned to false after disarming
      // above, so we invoke the callback once unless RemoveTimer() marked it
      // removed; for periodic timers, also skip if deactivated concurrently.
      if (!item.entry->oneshot &&
          !item.entry->active.load(std::memory_order_acquire)) {
        continue;
      }
      item.entry->callback();
    }
  }
}

}  // namespace cyber
}  // namespace apollo
