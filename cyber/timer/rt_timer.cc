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
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <utility>

#include "cyber/common/log.h"

namespace apollo {
namespace cyber {

RtTimer::RtTimer(uint64_t period_us, std::function<void()> callback,
                 bool oneshot)
    : period_us_(period_us),
      callback_(std::move(callback)),
      oneshot_(oneshot) {}

RtTimer::~RtTimer() { Stop(); }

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
  spec.it_value.tv_sec = static_cast<time_t>(period_us_ / 1000000ULL);
  spec.it_value.tv_nsec =
      static_cast<long>((period_us_ % 1000000ULL) * 1000ULL);
  if (!oneshot_) {
    spec.it_interval = spec.it_value;
  }

  if (timerfd_settime(timer_fd_, 0, &spec, nullptr) < 0) {
    AERROR << "timerfd_settime failed: " << strerror(errno);
    CloseFdsLocked();
    return false;
  }

  running_.store(true, std::memory_order_release);
  worker_ = std::thread(&RtTimer::RunLoop, this);
  return true;
}

void RtTimer::Stop() {
  running_.store(false, std::memory_order_release);

  // If Stop() is called from inside callback_(), signal stop_fd_ without
  // attempting to self-join (destructor or external Stop() will join/close).
  if (worker_.get_id() == std::this_thread::get_id()) {
    if (stop_fd_ >= 0) {
      uint64_t val = 1;
      ssize_t unused = write(stop_fd_, &val, sizeof(val));
      (void)unused;
    }
    return;
  }

  std::lock_guard<std::mutex> lg(lifecycle_mtx_);
  if (stop_fd_ >= 0) {
    uint64_t val = 1;
    ssize_t unused = write(stop_fd_, &val, sizeof(val));
    (void)unused;
  }
  if (worker_.joinable()) {
    worker_.join();
  }
  CloseFdsLocked();
}

void RtTimer::RunLoop() {
  struct pollfd fds[2];
  fds[0].fd = timer_fd_;
  fds[0].events = POLLIN;
  fds[1].fd = stop_fd_;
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
      const ssize_t n = read(timer_fd_, &expirations, sizeof(expirations));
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

}  // namespace cyber
}  // namespace apollo
