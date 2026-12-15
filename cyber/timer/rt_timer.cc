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

bool RtTimer::Start() {
  if (period_us_ == 0 || !callback_) {
    return false;
  }
  if (running_.exchange(true, std::memory_order_acq_rel)) {
    return true;
  }

  timer_fd_ = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  if (timer_fd_ < 0) {
    AERROR << "timerfd_create failed: " << strerror(errno);
    running_.store(false, std::memory_order_release);
    return false;
  }

  stop_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (stop_fd_ < 0) {
    AERROR << "eventfd failed: " << strerror(errno);
    close(timer_fd_);
    timer_fd_ = -1;
    running_.store(false, std::memory_order_release);
    return false;
  }

  struct itimerspec spec {};
  const uint64_t ns = period_us_ * 1000ULL;
  spec.it_value.tv_sec = static_cast<time_t>(ns / 1000000000ULL);
  spec.it_value.tv_nsec = static_cast<long>(ns % 1000000000ULL);
  if (!oneshot_) {
    spec.it_interval = spec.it_value;
  }

  if (timerfd_settime(timer_fd_, 0, &spec, nullptr) < 0) {
    AERROR << "timerfd_settime failed: " << strerror(errno);
    close(stop_fd_);
    close(timer_fd_);
    stop_fd_ = -1;
    timer_fd_ = -1;
    running_.store(false, std::memory_order_release);
    return false;
  }

  worker_ = std::thread(&RtTimer::RunLoop, this);
  return true;
}

void RtTimer::Stop() {
  if (!running_.exchange(false, std::memory_order_acq_rel)) {
    return;
  }
  if (stop_fd_ >= 0) {
    uint64_t val = 1;
    ssize_t unused = write(stop_fd_, &val, sizeof(val));
    (void)unused;
  }
  if (worker_.joinable()) {
    worker_.join();
  }
  if (timer_fd_ >= 0) {
    close(timer_fd_);
    timer_fd_ = -1;
  }
  if (stop_fd_ >= 0) {
    close(stop_fd_);
    stop_fd_ = -1;
  }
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
    if (fds[1].revents & POLLIN) {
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
          break;
        }
      }
    }
  }
}

}  // namespace cyber
}  // namespace apollo
