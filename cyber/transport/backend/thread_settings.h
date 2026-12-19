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

#ifndef CYBER_TRANSPORT_BACKEND_THREAD_SETTINGS_H_
#define CYBER_TRANSPORT_BACKEND_THREAD_SETTINGS_H_

#ifdef __linux__
#include <pthread.h>
#include <sched.h>
#endif

#include <cerrno>

namespace apollo {
namespace cyber {
namespace transport {

// Each option is independent. Disabled fields preserve the caller's inherited
// settings, including any existing affinity or real-time scheduling policy.
struct ThreadSettings {
  int cpu = -1;
  int fifo_priority = 0;

  bool Valid() const noexcept {
#ifdef __linux__
    if (cpu >= CPU_SETSIZE) return false;
#endif
    return cpu >= -1 && fifo_priority >= 0 && fifo_priority <= 99;
  }

  bool Enabled() const noexcept { return cpu != -1 || fifo_priority != 0; }

  // Returns zero or a positive errno. Snapshot before the first change and
  // unwind in reverse order. A failed restore takes precedence over the error
  // that prompted it, so a caller can fail closed if OS constraints changed.
  int ApplyToCurrent() const noexcept {
    if (!Valid()) return EINVAL;
    if (!Enabled()) return 0;
#ifndef __linux__
    return ENOTSUP;
#else
    const pthread_t self = pthread_self();
    cpu_set_t original_cpus{};
    int original_policy = 0;
    sched_param original_param{};
    if (cpu >= 0) {
      const int rc =
          pthread_getaffinity_np(self, sizeof(original_cpus), &original_cpus);
      if (rc != 0) return rc;
    }
    if (fifo_priority != 0) {
      const int rc =
          pthread_getschedparam(self, &original_policy, &original_param);
      if (rc != 0) return rc;
    }

    bool affinity_changed = false;
    bool policy_changed = false;
    const auto rollback = [&](int error) noexcept {
      if (policy_changed) {
        const int rc =
            pthread_setschedparam(self, original_policy, &original_param);
        if (rc != 0) error = rc;
      }
      if (affinity_changed) {
        const int rc =
            pthread_setaffinity_np(self, sizeof(original_cpus), &original_cpus);
        if (rc != 0) error = rc;
      }
      return error;
    };

    if (cpu >= 0) {
      cpu_set_t requested{};
      CPU_SET(cpu, &requested);
      int rc = pthread_setaffinity_np(self, sizeof(requested), &requested);
      if (rc != 0) return rc;
      affinity_changed = true;
      cpu_set_t actual{};
      rc = pthread_getaffinity_np(self, sizeof(actual), &actual);
      if (rc != 0) return rollback(rc);
      if (!CPU_EQUAL(&actual, &requested)) return rollback(EIO);
    }
    if (fifo_priority != 0) {
      sched_param requested{};
      requested.sched_priority = fifo_priority;
      const int rc = pthread_setschedparam(self, SCHED_FIFO, &requested);
      if (rc != 0) return rollback(rc);
      policy_changed = true;
      // Read from the kernel, independently of libc's cached policy/priority.
      const int policy = sched_getscheduler(0);
      if (policy == -1) return rollback(errno);
      sched_param actual{};
      if (sched_getparam(0, &actual) == -1) return rollback(errno);
      if (policy != SCHED_FIFO || actual.sched_priority != fifo_priority) {
        return rollback(EIO);
      }
    }
    return 0;
#endif
  }
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_THREAD_SETTINGS_H_
