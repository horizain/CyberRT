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

#ifndef CYBER_BASE_RT_MUTEX_H_
#define CYBER_BASE_RT_MUTEX_H_

#include <pthread.h>
#include <time.h>

#include <cerrno>
#include <chrono>
#include <mutex>
#include <system_error>

namespace apollo {
namespace cyber {
namespace base {

// Priority-Inheritance (PTHREAD_PRIO_INHERIT) real-time mutex satisfying the
// C++ Lockable concept. Prevents unbounded priority inversion when a
// SCHED_FIFO/SCHED_RR worker shares a lock with SCHED_OTHER control threads.
// Falls back gracefully to a standard pthread mutex if the kernel/environment
// rejects PTHREAD_PRIO_INHERIT.
class RtMutex {
 public:
  RtMutex() {
    pthread_mutexattr_t attr;
    int rc = pthread_mutexattr_init(&attr);
    if (rc != 0) {
      throw std::system_error(rc, std::generic_category(),
                              "pthread_mutexattr_init");
    }
    (void)pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_NORMAL);
#if defined(__linux__) && defined(PTHREAD_PRIO_INHERIT)
    if (pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) == 0) {
      prio_inherit_enabled_ = true;
    }
#endif
    rc = pthread_mutex_init(&mtx_, &attr);
#if defined(__linux__) && defined(PTHREAD_PRIO_INHERIT)
    if (rc != 0 && prio_inherit_enabled_) {
      prio_inherit_enabled_ = false;
      (void)pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_NONE);
      rc = pthread_mutex_init(&mtx_, &attr);
    }
#endif
    (void)pthread_mutexattr_destroy(&attr);
    if (rc != 0) {
      throw std::system_error(rc, std::generic_category(),
                              "pthread_mutex_init");
    }
  }

  ~RtMutex() { (void)pthread_mutex_destroy(&mtx_); }

  RtMutex(const RtMutex&) = delete;
  RtMutex& operator=(const RtMutex&) = delete;

  void lock() {
    const int rc = pthread_mutex_lock(&mtx_);
    if (rc != 0) {
      throw std::system_error(rc, std::generic_category(),
                              "pthread_mutex_lock");
    }
  }

  bool try_lock() noexcept { return pthread_mutex_trylock(&mtx_) == 0; }

  void unlock() noexcept { (void)pthread_mutex_unlock(&mtx_); }

  pthread_mutex_t* native_handle() noexcept { return &mtx_; }
  bool prio_inherit_enabled() const noexcept { return prio_inherit_enabled_; }

 private:
  pthread_mutex_t mtx_{};
  bool prio_inherit_enabled_ = false;
};

// Monotonic-clock condition variable paired with RtMutex.
class RtConditionVariable {
 public:
  RtConditionVariable() {
    pthread_condattr_t attr;
    int rc = pthread_condattr_init(&attr);
    if (rc != 0) {
      throw std::system_error(rc, std::generic_category(),
                              "pthread_condattr_init");
    }
#if defined(__linux__) && defined(CLOCK_MONOTONIC)
    (void)pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
#endif
    rc = pthread_cond_init(&cv_, &attr);
    (void)pthread_condattr_destroy(&attr);
    if (rc != 0) {
      throw std::system_error(rc, std::generic_category(), "pthread_cond_init");
    }
  }

  ~RtConditionVariable() { (void)pthread_cond_destroy(&cv_); }

  RtConditionVariable(const RtConditionVariable&) = delete;
  RtConditionVariable& operator=(const RtConditionVariable&) = delete;

  void notify_one() noexcept { (void)pthread_cond_signal(&cv_); }
  void notify_all() noexcept { (void)pthread_cond_broadcast(&cv_); }

  void wait(std::unique_lock<RtMutex>& lock) {
    const int rc = pthread_cond_wait(&cv_, lock.mutex()->native_handle());
    if (rc != 0) {
      throw std::system_error(rc, std::generic_category(), "pthread_cond_wait");
    }
  }

  template <typename Predicate>
  void wait(std::unique_lock<RtMutex>& lock, Predicate pred) {
    while (!pred()) {
      wait(lock);
    }
  }

 private:
  pthread_cond_t cv_{};
};

}  // namespace base
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_BASE_RT_MUTEX_H_
