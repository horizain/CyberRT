/******************************************************************************
 * Copyright 2019 The Apollo Authors. All Rights Reserved.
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

#include "cyber/scheduler/common/pin_thread.h"

#include <pthread.h>
#include <sched.h>
#include <sys/resource.h>

#include <cerrno>
#include <cstring>
#include <sstream>
#include <unordered_set>

namespace apollo {
namespace cyber {
namespace scheduler {

namespace {

std::string Trim(const std::string& s) {
  const auto first = s.find_first_not_of(" \t\r\n");
  if (first == std::string::npos) {
    return "";
  }
  const auto last = s.find_last_not_of(" \t\r\n");
  return s.substr(first, last - first + 1);
}

bool ParseIntStrict(const std::string& token, int* out) {
  std::string trimmed = Trim(token);
  if (trimmed.empty()) {
    return false;
  }
  char* end = nullptr;
  errno = 0;
  long val = std::strtol(trimmed.c_str(), &end, 10);
  if (errno != 0 || end == trimmed.c_str() || *end != '\0') {
    return false;
  }
  if (val < 0 || val >= CPU_SETSIZE) {
    return false;
  }
  *out = static_cast<int>(val);
  return true;
}

}  // namespace

bool ParseCpuset(const std::string& str, std::vector<int>* cpuset) {
  if (cpuset == nullptr) {
    return false;
  }
  if (Trim(str).empty()) {
    return true;
  }

  bool ok = true;
  std::vector<int> parsed;
  std::unordered_set<int> seen;
  auto push_unique = [&](int c) {
    if (seen.insert(c).second) {
      parsed.push_back(c);
    }
  };
  std::stringstream ss(str);
  std::string token;
  while (std::getline(ss, token, ',')) {
    std::string item = Trim(token);
    if (item.empty()) {
      continue;
    }
    const auto dash = item.find('-');
    if (dash == std::string::npos) {
      int cpu = -1;
      if (ParseIntStrict(item, &cpu)) {
        push_unique(cpu);
      } else {
        AERROR << "Invalid cpu token in cpuset: '" << item << "'";
        ok = false;
      }
    } else {
      const std::string left = item.substr(0, dash);
      const std::string right = item.substr(dash + 1);
      int start_cpu = -1;
      int end_cpu = -1;
      if (right.find('-') == std::string::npos &&
          ParseIntStrict(left, &start_cpu) &&
          ParseIntStrict(right, &end_cpu) && start_cpu <= end_cpu) {
        for (int c = start_cpu; c <= end_cpu; ++c) {
          push_unique(c);
        }
      } else {
        AERROR << "Invalid cpu range in cpuset: '" << item << "'";
        ok = false;
      }
    }
  }
  if (ok) {
    cpuset->insert(cpuset->end(), parsed.begin(), parsed.end());
  }
  return ok;
}

bool SetSchedAffinity(std::thread* thread, const std::vector<int>& cpus,
                      const std::string& affinity, int cpu_id) {
  if (thread == nullptr || !thread->joinable() || cpus.empty()) {
    return false;
  }

  cpu_set_t set;
  CPU_ZERO(&set);

  if (affinity == "range") {
    for (const auto cpu : cpus) {
      if (cpu >= 0 && cpu < CPU_SETSIZE) {
        CPU_SET(cpu, &set);
      }
    }
    const int rc =
        pthread_setaffinity_np(thread->native_handle(), sizeof(set), &set);
    if (rc != 0) {
      AWARN << "thread " << thread->get_id()
            << " set range affinity failed: " << strerror(rc);
      return false;
    }
    AINFO << "thread " << thread->get_id() << " set range affinity";
    return true;
  } else if (affinity == "1to1") {
    if (cpu_id < 0 || static_cast<size_t>(cpu_id) >= cpus.size()) {
      AWARN << "invalid 1to1 cpu_id=" << cpu_id
            << " for cpuset size=" << cpus.size();
      return false;
    }
    const int target_cpu = cpus[cpu_id];
    if (target_cpu < 0 || target_cpu >= CPU_SETSIZE) {
      AWARN << "invalid target cpu=" << target_cpu;
      return false;
    }
    CPU_SET(target_cpu, &set);
    const int rc =
        pthread_setaffinity_np(thread->native_handle(), sizeof(set), &set);
    if (rc != 0) {
      AWARN << "thread " << thread->get_id() << " set 1to1 affinity(cpu="
            << target_cpu << ") failed: " << strerror(rc);
      return false;
    }
    AINFO << "thread " << thread->get_id() << " set 1to1 affinity(cpu="
          << target_cpu << ")";
    return true;
  }

  return false;
}

bool SetSchedPolicy(std::thread* thread, std::string spolicy,
                    int sched_priority, pid_t tid) {
  if (thread == nullptr || !thread->joinable()) {
    return false;
  }

  struct sched_param sp {};
  sp.sched_priority = sched_priority;

  if (spolicy == "SCHED_FIFO" || spolicy == "SCHED_RR") {
    const int policy = (spolicy == "SCHED_FIFO") ? SCHED_FIFO : SCHED_RR;
    const int rc = pthread_setschedparam(thread->native_handle(), policy, &sp);
    if (rc != 0) {
      AWARN << "thread " << tid << " set sched_policy=" << spolicy
            << " prio=" << sched_priority << " failed: " << strerror(rc)
            << " (ensure CAP_SYS_NICE or rtprio limits)";
      return false;
    }
    AINFO << "thread " << tid << " set sched_policy: " << spolicy
          << " prio=" << sched_priority;
    return true;
  } else if (spolicy == "SCHED_OTHER") {
    struct sched_param sp_other {};
    sp_other.sched_priority = 0;
    const int rc =
        pthread_setschedparam(thread->native_handle(), SCHED_OTHER, &sp_other);
    if (rc != 0) {
      AWARN << "thread " << tid << " set SCHED_OTHER failed: " << strerror(rc);
      return false;
    }
    if (tid >= 0 && setpriority(PRIO_PROCESS, static_cast<id_t>(tid),
                                sched_priority) != 0) {
      AWARN << "thread " << tid << " setpriority(" << sched_priority
            << ") failed: " << strerror(errno);
      return false;
    }
    AINFO << "thread " << tid << " set sched_policy: " << spolicy;
    return true;
  }

  return false;
}

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo
