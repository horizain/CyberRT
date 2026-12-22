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
#include <exception>
#include <new>
#include <system_error>
#include <utility>

#include "cyber/common/log.h"

namespace apollo {
namespace cyber {

namespace {
constexpr uint64_t kWakeEventTag = 0;
thread_local timer_internal::Worker* current_worker = nullptr;

void FillTimerSpec(uint64_t period_us, bool oneshot, struct itimerspec* spec) {
  std::memset(spec, 0, sizeof(*spec));
  spec->it_value.tv_sec = static_cast<time_t>(period_us / 1000000ULL);
  spec->it_value.tv_nsec =
      static_cast<long>((period_us % 1000000ULL) * 1000ULL);
  if (!oneshot) {
    spec->it_interval = spec->it_value;
  }
}

bool InvokeTimerTask(const std::function<void()>& task, uint64_t id) {
  try {
    task();
    return true;
  } catch (const std::exception& e) {
    AERROR << "Timer task (id=" << id << ") failed: " << e.what();
  } catch (...) {
    // On Linux pthread_exit/cancellation use a foreign unwind, not a C++
    // exception. Let it complete so the worker can exit normally.
    if (!std::current_exception()) throw;
    AERROR << "Timer task (id=" << id << ") threw an unknown exception";
  }
  return false;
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

bool timer_internal::Worker::PrepareStartLocked(
    std::unique_lock<base::RtMutex>& lock) {
  if (joining_ || state_.load(std::memory_order_acquire) != State::kIdle) {
    return false;
  }
  // The loop is done, but thread-local destructors may still call Stop().
  // Reap with the mutex released, before changing any descriptors.
  return StopLocked(lock, -1);
}

bool timer_internal::Worker::StartLocked(std::function<void()> loop) {
  // pthread_exit can bypass C++ stack cleanup with mixed unwind runtimes.
  // Keep the callable off the stack and use a native start routine so no
  // std::thread trampoline allocation depends on that unwind either.
  loop_ = std::move(loop);
  state_.store(State::kRunning, std::memory_order_release);
  const auto run = [](void* arg) -> void* {
    auto* worker = static_cast<Worker*>(arg);
    current_worker = worker;
    // TLS destructors run before set_value_at_thread_exit becomes ready.
    struct OnExit {
      ~OnExit() {
        current_worker->loop_ = {};
        current_worker->state_.store(State::kIdle, std::memory_order_release);
      }
    };
    thread_local OnExit on_exit;
    InvokeTimerTask(worker->loop_, 0);
    return nullptr;
  };
  const int rc = pthread_create(&thread_, nullptr, run, this);
  if (rc != 0) {
    state_.store(State::kIdle, std::memory_order_release);
    loop_ = {};
    AERROR << "Cannot start timer worker: " << std::strerror(rc);
    return false;
  }
  joinable_ = true;
  return true;
}

bool timer_internal::Worker::StopLocked(std::unique_lock<base::RtMutex>& lock,
                                        int wake_fd) {
  if (joining_) {
    // A callback must never wait for its own join to finish.
    if (current_worker != this) {
      // A later worker may already be joining when we reacquire the lock.
      const auto completed = completed_joins_;
      joined_.wait(lock,
                   [this, completed] { return completed_joins_ != completed; });
    }
    return false;
  }
  if (!joinable_) return true;

  State expected = State::kRunning;
  if (state_.compare_exchange_strong(expected, State::kStopping,
                                     std::memory_order_acq_rel) &&
      wake_fd >= 0) {
    uint64_t value = 1;
    while (write(wake_fd, &value, sizeof(value)) < 0 && errno == EINTR) {
    }
  }
  if (current_worker == this) return false;
  joining_ = true;
  lock.unlock();
  const int rc = pthread_join(thread_, nullptr);
  lock.lock();
  joining_ = false;
  joinable_ = rc != 0;
  ++completed_joins_;
  joined_.notify_all();
  if (rc != 0)
    throw std::system_error(rc, std::generic_category(), "pthread_join");
  return true;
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
  std::lock_guard<base::RtMutex> lg(lifecycle_mtx_);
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

  std::unique_lock<base::RtMutex> lock(lifecycle_mtx_);
  if (worker_.running()) {
    return true;
  }
  if (!worker_.PrepareStartLocked(lock)) return false;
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

  const int tfd = timer_fd_;
  const int sfd = stop_fd_;
  try {
    if (worker_.StartLocked([this, tfd, sfd, cfg = thread_cfg_]() {
          RunLoop(tfd, sfd, cfg);
        })) {
      return true;
    }
  } catch (const std::bad_alloc&) {
    // Snapshotting the config or constructing the callable can fail before
    // StartLocked is entered.
  }
  CloseFdsLocked();
  return false;
}

void RtTimer::Stop() {
  std::unique_lock<base::RtMutex> lock(lifecycle_mtx_);
  if (worker_.StopLocked(lock, stop_fd_)) CloseFdsLocked();
}

void RtTimer::RunLoop(int timer_fd, int stop_fd,
                      const RtThreadConfig& thread_cfg) {
  ApplyRtThreadConfig(thread_cfg);

  struct pollfd fds[2];
  fds[0].fd = timer_fd;
  fds[0].events = POLLIN;
  fds[1].fd = stop_fd;
  fds[1].events = POLLIN;

  while (worker_.running()) {
    const int rc = poll(fds, 2, -1);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (!worker_.running() ||
        (fds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) ||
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
        if (oneshot_) break;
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
  // Destroy captured objects outside the lock, just like RemoveTimer.
  decltype(entries_) retired;
  std::lock_guard<base::RtMutex> lk(mtx_);
  CloseAllLocked();
  retired.swap(entries_);
}

void RtTimerGroup::SetThreadConfig(const RtThreadConfig& cfg) {
  std::lock_guard<base::RtMutex> lk(mtx_);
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

void RtTimerGroup::DisarmAllLocked() {
  for (auto& kv : entries_) {
    if (kv.second && kv.second->fd >= 0) {
      DisarmTimerFd(kv.second->fd);
    }
  }
}

void RtTimerGroup::CloseTimerLocked(TimerEntry& entry) {
  if (entry.fd < 0) return;
  epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, entry.fd, nullptr);
  close(entry.fd);
  entry.fd = -1;
}

void RtTimerGroup::CloseAllLocked() {
  for (auto& kv : entries_) {
    CloseTimerLocked(*kv.second);
  }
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
  std::lock_guard<base::RtMutex> lk(mtx_);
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
  // Allocate before moving the callback so a failed insertion cannot
  // destroy its captures under mtx_ or leave an untracked fd in epoll.
  if (!worker_.running() || ArmTimerFd(tfd, period_us, oneshot)) {
    try {
      auto entry = std::make_shared<TimerEntry>();
      entry->id = id;
      entry->fd = tfd;
      entry->period_us = period_us;
      entry->oneshot = oneshot;
      if (entries_.emplace(id, entry).second) {
        entry->callback = std::move(callback);
        return id;
      }
    } catch (const std::bad_alloc&) {
      // Roll back the registration below.
    }
  }
  epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, tfd, nullptr);
  close(tfd);
  return kInvalidTimerId;
}

bool RtTimerGroup::RemoveTimer(TimerId id) {
  if (id == kInvalidTimerId) {
    return false;
  }
  std::shared_ptr<TimerEntry> removed;
  {
    std::unique_lock<base::RtMutex> lk(mtx_);
    auto it = entries_.find(id);
    if (it == entries_.end()) {
      return false;
    }
    removed = std::move(it->second);
    entries_.erase(it);
    CloseTimerLocked(*removed);
    if (in_flight_id_.load(std::memory_order_acquire) == id &&
        std::this_thread::get_id() != worker_tid_) {
      remove_waiters_.fetch_add(1, std::memory_order_seq_cst);
      callback_done_cv_.wait(lk, [this, id]() {
        return in_flight_id_.load(std::memory_order_seq_cst) != id;
      });
      remove_waiters_.fetch_sub(1, std::memory_order_acq_rel);
    }
  }
  return true;
}

bool RtTimerGroup::Start() {
  std::unique_lock<base::RtMutex> lock(mtx_);
  if (worker_.running()) {
    return true;
  }
  if (!worker_.PrepareStartLocked(lock)) return false;
  if (!EnsureInfraLocked()) {
    return false;
  }
  // Drain any stale wake_fd_ notifications left over from a prior Stop().
  if (wake_fd_ >= 0) {
    uint64_t drain = 0;
    ssize_t unused = read(wake_fd_, &drain, sizeof(drain));
    (void)unused;
  }
  for (const auto& kv : entries_) {
    const auto& entry = *kv.second;
    if (entry.fd >= 0 &&
        !ArmTimerFd(entry.fd, entry.period_us, entry.oneshot)) {
      DisarmAllLocked();
      return false;
    }
  }
  const int epfd = epoll_fd_;
  try {
    if (worker_.StartLocked(
            [this, epfd, cfg = thread_cfg_]() { RunLoop(epfd, cfg); })) {
      return true;
    }
  } catch (const std::bad_alloc&) {
    // As in RtTimer::Start, roll back even if the config copy failed.
  }
  DisarmAllLocked();
  return false;
}

void RtTimerGroup::Stop() {
  std::unique_lock<base::RtMutex> lock(mtx_);
  if (worker_.StopLocked(lock, wake_fd_)) DisarmAllLocked();
}

bool RtTimerGroup::GetStats(TimerId id, uint64_t* ticks,
                            uint64_t* overruns) const {
  std::lock_guard<base::RtMutex> lk(mtx_);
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
  std::lock_guard<base::RtMutex> lk(mtx_);
  return entries_.size();
}

void RtTimerGroup::RunLoop(int epfd, const RtThreadConfig& thread_cfg) {
  ApplyRtThreadConfig(thread_cfg);
  if (epfd < 0) {
    return;
  }
  {
    std::lock_guard<base::RtMutex> lk(mtx_);
    worker_tid_ = std::this_thread::get_id();
  }
  struct WorkerExitGuard {
    RtTimerGroup* self;
    ~WorkerExitGuard() {
      std::lock_guard<base::RtMutex> lk(self->mtx_);
      self->worker_tid_ = std::thread::id{};
      self->in_flight_id_.store(kInvalidTimerId, std::memory_order_seq_cst);
      self->callback_done_cv_.notify_all();
    }
  } worker_exit_guard{this};

  constexpr int kMaxEvents = 32;
  struct epoll_event events[kMaxEvents];
  // Retain the in-flight callback even if it removes itself. As with the
  // worker, a forced exit must release it without relying on stack unwind.
  thread_local std::shared_ptr<TimerEntry> in_flight;
  auto& entry = in_flight;

  while (worker_.running()) {
    const int n = epoll_wait(epfd, events, kMaxEvents, -1);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (n > 1) {
      // A slow callback can otherwise delay the first tick of a fast timer
      // that is already ready in the same batch. Snapshot only the periods,
      // never consume timerfds or retain callbacks before dispatch.
      uint64_t periods[kMaxEvents];
      {
        std::lock_guard<base::RtMutex> lk(mtx_);
        if (!worker_.running()) return;
        for (int i = 0; i < n; ++i) {
          const TimerId id = events[i].data.u64;
          const auto it = entries_.find(id);
          periods[i] = it == entries_.end() ? 0 : it->second->period_us;
        }
      }
      // Stable, allocation-free insertion sort of at most 32 events. Keep
      // epoll order among equal periods and service wake events first.
      for (int i = 1; i < n; ++i) {
        const auto event = events[i];
        const auto period = periods[i];
        int j = i;
        while (j > 0 && period < periods[j - 1]) {
          periods[j] = periods[j - 1];
          events[j] = events[j - 1];
          --j;
        }
        periods[j] = period;
        events[j] = event;
      }
    }
    // Claim only the next callback. A callback may stop the group or
    // replace another ready timer. Leave undispatched oneshots restartable.
    for (int i = 0; i < n; ++i) {
      {
        std::lock_guard<base::RtMutex> lk(mtx_);
        if (!worker_.running()) return;
        const uint64_t tag = events[i].data.u64;
        if (tag == kWakeEventTag) {
          uint64_t drain = 0;
          const ssize_t unused = read(wake_fd_, &drain, sizeof(drain));
          (void)unused;
          continue;
        }
        auto it = entries_.find(tag);
        if (it == entries_.end() || it->second->fd < 0) continue;
        uint64_t expirations = 0;
        const ssize_t r =
            read(it->second->fd, &expirations, sizeof(expirations));
        if (r != sizeof(expirations) || expirations == 0) continue;

        entry = it->second;
        in_flight_id_.store(entry->id, std::memory_order_release);
        entry->ticks.fetch_add(1, std::memory_order_release);
        if (expirations > 1) {
          entry->overruns.fetch_add(expirations - 1, std::memory_order_relaxed);
        }
        if (entry->oneshot) CloseTimerLocked(*entry);
      }
      {
        struct InFlightGuard {
          RtTimerGroup* self;
          ~InFlightGuard() {
            // Dekker seq_cst pair with RemoveTimer's remove_waiters_++:
            // skips mutex lock and cond_broadcast completely on steady-state
            // 1 kHz ticks when no external thread is removing this timer.
            self->in_flight_id_.store(kInvalidTimerId,
                                      std::memory_order_seq_cst);
            if (self->remove_waiters_.load(std::memory_order_seq_cst) > 0) {
              std::lock_guard<base::RtMutex> lk(self->mtx_);
              self->callback_done_cv_.notify_all();
            }
          }
        } in_flight_guard{this};
        if (!InvokeTimerTask(entry->callback, entry->id) && !entry->oneshot) {
          std::lock_guard<base::RtMutex> lk(mtx_);
          // RemoveTimer may already have closed this fd and set it to -1.
          DisarmTimerFd(entry->fd);
        }
      }
      entry.reset();
    }
  }
}

}  // namespace cyber
}  // namespace apollo
