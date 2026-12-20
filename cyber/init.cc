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

#include "cyber/init.h"

#include <libgen.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <memory>
#include <string>

#include "gflags/gflags.h"

#include "cyber/proto/clock.pb.h"

#include "cyber/binary.h"
#include "cyber/common/file.h"
#include "cyber/common/global_data.h"
#include "cyber/data/data_dispatcher.h"
#include "cyber/logger/async_logger.h"
#include "cyber/node/node.h"
#include "cyber/scheduler/scheduler.h"
#include "cyber/service_discovery/topology_manager.h"
#include "cyber/statistics/statistics.h"
#include "cyber/component/timer_component.h"
#include "cyber/sysmo/runtime_governance.h"
#include "cyber/sysmo/sysmo.h"
#include "cyber/task/task.h"
#include "cyber/time/clock.h"
#include "cyber/timer/timing_wheel.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/transport.h"

namespace apollo {
namespace cyber {

namespace {

const std::string& kClockChannel = "/clock";
const std::string& kClockNode = "clock";

bool g_atexit_registered = false;
std::atomic<bool> g_memory_locked{false};
std::atomic<bool> g_memory_locked_by_init{false};
std::mutex g_mlock_mutex;
std::mutex g_mutex;
std::unique_ptr<Node> clock_node;

bool IsTruthyEnv(const char* name) {
  const char* v = std::getenv(name);
  if (v == nullptr || v[0] == '\0') {
    return false;
  }
  std::string lower(v);
  for (char& ch : lower) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return lower == "1" || lower == "true" || lower == "yes" || lower == "on";
}

#if defined(__linux__)
size_t GetSystemPageSize() {
  static const size_t page_size = []() {
    const long ps = ::sysconf(_SC_PAGESIZE);
    return ps > 0 ? static_cast<size_t>(ps) : 4096U;
  }();
  return page_size;
}

size_t QueryRemainingStackBytes() {
  pthread_attr_t attr;
  if (pthread_getattr_np(pthread_self(), &attr) != 0) {
    return 0;
  }
  void* stack_addr = nullptr;
  size_t stack_size = 0;
  const int rc = pthread_attr_getstack(&attr, &stack_addr, &stack_size);
  pthread_attr_destroy(&attr);
  if (rc != 0 || stack_addr == nullptr || stack_size == 0) {
    return 0;
  }
  const uintptr_t low = reinterpret_cast<uintptr_t>(stack_addr);
  const uintptr_t cur =
      reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  if (cur <= low || cur > low + stack_size) {
    return 0;
  }
  return static_cast<size_t>(cur - low);
}

__attribute__((noinline)) void PrefaultStackFrames(size_t bytes) {
  constexpr size_t kChunkBytes = 4096U;
  if (bytes == 0) {
    return;
  }
  volatile uint8_t buf[kChunkBytes];
  buf[0] = 0;
  buf[kChunkBytes - 1] = 0;
  asm volatile("" : : "r"(buf) : "memory");
  if (bytes > kChunkBytes) {
    PrefaultStackFrames(bytes - kChunkBytes);
  }
}

void PrefaultCurrentThreadStack(size_t requested_bytes) {
  constexpr size_t kMaxPrefaultBytes = 1024U * 1024U;
  constexpr size_t kStackSafetyMargin = 64U * 1024U;
  size_t limit = std::min(requested_bytes, kMaxPrefaultBytes);

  // Respect RLIMIT_MEMLOCK if finite so prefaulting cannot trigger SIGSEGV.
  struct rlimit rl {};
  if (::getrlimit(RLIMIT_MEMLOCK, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
    const size_t rlimit_cap = static_cast<size_t>(rl.rlim_cur / 4U);
    limit = std::min(limit, rlimit_cap);
  }

  // Respect the calling thread's actual remaining stack headroom.
  const size_t remaining = QueryRemainingStackBytes();
  if (remaining > 0) {
    if (remaining <= kStackSafetyMargin) {
      AWARN << "Skipping stack prefault: remaining stack (" << remaining
            << " B) <= safety margin";
      return;
    }
    limit = std::min(limit, remaining - kStackSafetyMargin);
  }

  const size_t page_size = GetSystemPageSize();
  if (limit < page_size) {
    return;
  }
  PrefaultStackFrames(limit);
}
#endif

logger::AsyncLogger* async_logger = nullptr;
google::base::Logger* prev_glog_logger = nullptr;
std::mutex g_async_logger_metrics_mtx;
const logger::AsyncLogger* g_metrics_async_logger = nullptr;
uint64_t g_retired_logger_drops = 0;
uint64_t g_retired_logger_flushes = 0;

void InitLogger(const char* binary_name) {
  const char* slash = strrchr(binary_name, '/');
  if (slash) {
    ::apollo::cyber::binary::SetName(slash + 1);
  } else {
    ::apollo::cyber::binary::SetName(binary_name);
  }

  // Init glog
  google::InitGoogleLogging(binary_name);
  google::SetLogDestination(google::ERROR, "");
  google::SetLogDestination(google::WARNING, "");
  google::SetLogDestination(google::FATAL, "");

  // Init async logger
  prev_glog_logger = google::base::GetLogger(FLAGS_minloglevel);
  async_logger = new ::apollo::cyber::logger::AsyncLogger(prev_glog_logger);
  {
    std::lock_guard<std::mutex> lk(g_async_logger_metrics_mtx);
    g_metrics_async_logger = async_logger;
  }
  google::base::SetLogger(FLAGS_minloglevel, async_logger);
  async_logger->Start();
}

void StopLogger() {
  if (async_logger == nullptr) {
    return;
  }
  async_logger->Stop();
  if (prev_glog_logger != nullptr) {
    google::base::SetLogger(FLAGS_minloglevel, prev_glog_logger);
    prev_glog_logger = nullptr;
  }
  {
    std::lock_guard<std::mutex> lk(g_async_logger_metrics_mtx);
    g_retired_logger_drops += async_logger->drop_count();
    g_retired_logger_flushes += async_logger->flush_count();
    g_metrics_async_logger = nullptr;
  }
  delete async_logger;
  async_logger = nullptr;
}

}  // namespace

bool LockProcessMemory(bool prefault_stack) {
#if defined(__linux__)
  std::lock_guard<std::mutex> lk(g_mlock_mutex);
  if (::mlockall(MCL_CURRENT | MCL_FUTURE) != 0) {
    AWARN << "mlockall(MCL_CURRENT | MCL_FUTURE) failed (errno=" << errno
          << ": " << std::strerror(errno)
          << "). Grant CAP_IPC_LOCK or raise RLIMIT_MEMLOCK for hard RT.";
    return false;
  }
  if (prefault_stack) {
    size_t stack_kb = 64;
    if (const char* env_kb = std::getenv("CYBER_RT_PREFAULT_STACK_KB");
        env_kb != nullptr && env_kb[0] != '\0') {
      if (std::isdigit(static_cast<unsigned char>(env_kb[0]))) {
        char* end = nullptr;
        errno = 0;
        unsigned long parsed = std::strtoul(env_kb, &end, 10);
        if (errno == 0 && end != env_kb && *end == '\0' && parsed > 0) {
          stack_kb =
              std::clamp<size_t>(static_cast<size_t>(parsed), 4U, 1024U);
          if (stack_kb != parsed) {
            AWARN << "CYBER_RT_PREFAULT_STACK_KB=" << parsed
                  << " clamped to " << stack_kb << " KB";
          }
        } else {
          AWARN << "Ignoring invalid CYBER_RT_PREFAULT_STACK_KB='" << env_kb
                << "'";
        }
      } else {
        AWARN << "Ignoring invalid CYBER_RT_PREFAULT_STACK_KB='" << env_kb
              << "'";
      }
    }
    PrefaultCurrentThreadStack(stack_kb * 1024U);
  }
  g_memory_locked.store(true, std::memory_order_release);
  AINFO << "Process memory locked via mlockall(MCL_CURRENT | MCL_FUTURE).";
  return true;
#else
  (void)prefault_stack;
  return false;
#endif
}

void OnShutdown(int sig) {
  (void)sig;
  if (GetState() != STATE_SHUTDOWN) {
    SetState(STATE_SHUTTING_DOWN);
  }
}

static void ClearImpl(bool process_exit);

void ExitHandle() { ClearImpl(true); }

bool Init(const char* binary_name, const std::string& dag_info) {
  const char* apollo_runtime_path = std::getenv("APOLLO_RUNTIME_PATH");
  if (apollo_runtime_path != nullptr) {
    if (std::filesystem::is_directory(
            std::filesystem::status(apollo_runtime_path))) {
      std::filesystem::current_path(apollo_runtime_path);
    }
  }

  std::lock_guard<std::mutex> lg(g_mutex);
  if (GetState() != STATE_UNINITIALIZED) {
    return false;
  }

  InitLogger(binary_name);
  auto thread = async_logger->LogThread();
  scheduler::Instance()->SetInnerThreadAttr("async_log", thread);
  SysMo::Instance();
  std::signal(SIGINT, OnShutdown);
  // Keep the registry alive through ExitHandle, even if a plugin is loaded
  // later, after registration of the exit hook.
  transport::HybridTransportRouter::Global();
  // Register exit handlers
  if (!g_atexit_registered) {
    if (std::atexit(ExitHandle) != 0) {
      AERROR << "Register exit handle failed";
      return false;
    }
    AINFO << "Register exit handle succ.";
    g_atexit_registered = true;
  }
  SetState(STATE_INITIALIZED);

  auto global_data = GlobalData::Instance();
  if (global_data->IsMockTimeMode()) {
    auto node_name = kClockNode + std::to_string(getpid());
    clock_node = std::unique_ptr<Node>(new Node(node_name));
    auto cb =
        [](const std::shared_ptr<const apollo::cyber::proto::Clock>& msg) {
          if (msg->has_clock()) {
            Clock::Instance()->SetNow(Time(msg->clock()));
          }
        };
    clock_node->CreateReader<apollo::cyber::proto::Clock>(kClockChannel, cb);
  }

  if (dag_info != "") {
    std::string dump_path;
    if (dag_info.length() > 200) {
      std::string truncated = dag_info.substr(0, 200);
      dump_path = common::GetEnv("APOLLO_ENV_WORKROOT", "/apollo") + "/dumps/" +
                  truncated;
    } else {
      dump_path = common::GetEnv("APOLLO_ENV_WORKROOT", "/apollo") + "/dumps/" +
                  dag_info;
    }
#ifdef CYBER_USE_BVAR
    google::SetCommandLineOption("bvar_dump_file", dump_path.c_str());
#endif
  } else {
    statistics::Statistics::Instance()->DisableChanVar();
  }
#ifdef CYBER_USE_BVAR
  google::SetCommandLineOption("bvar_dump_exclude", "*qps");
  google::SetCommandLineOption("bvar_dump", "true");
#endif

  // Start opt-in V11 governance subsystems (MetricsExporter, V11Watchdog,
  // HeartbeatEmitter, LifecycleNode) when enabled via CYBER_* env vars.
  const std::string gov_node_hint =
      !dag_info.empty() ? dag_info
                        : (binary_name != nullptr ? std::string(binary_name)
                                                  : std::string());
  sysmo::RuntimeGovernance::Instance()->StartFromEnv(gov_node_hint);

  // Lock memory after core runtime subsystems are initialized so tight
  // RLIMIT_MEMLOCK environments do not fail mid-Init().
  if (IsTruthyEnv("CYBER_RT_MLOCKALL")) {
    if (LockProcessMemory(/*prefault_stack=*/true)) {
      g_memory_locked_by_init.store(true, std::memory_order_release);
    }
  }

  return true;
}

void Clear() { ClearImpl(false); }

static void ClearImpl(bool process_exit) {
  std::lock_guard<std::mutex> lg(g_mutex);
  if (GetState() == STATE_SHUTDOWN || GetState() == STATE_UNINITIALIZED) {
    return;
  }
  sysmo::RuntimeGovernance::Instance()->Stop();
  TimerComponent::ShutdownRtTimerBackend();
  SysMo::CleanUp();
  TaskManager::CleanUp();
  TimingWheel::CleanUp();
  scheduler::CleanUp();
  service_discovery::TopologyManager::CleanUp();
  transport::Transport::CleanUp();
  // Native backends (notably Zenoh/Tokio) need a live calling thread's TLS.
  // Explicit Clear must finish plugin shutdown before static destruction.
  auto* registry = transport::TransportRegistry::Instance();
  if (process_exit) {
    registry->UnloadPluginsAtExit();
  } else {
    registry->UnloadAllPlugins();
  }
#if defined(__linux__)
  if (!process_exit) {
    std::lock_guard<std::mutex> lk(g_mlock_mutex);
    if (g_memory_locked_by_init.exchange(false, std::memory_order_acq_rel)) {
      g_memory_locked.store(false, std::memory_order_release);
      if (::munlockall() != 0) {
        AWARN << "munlockall() failed during Clear(): "
              << std::strerror(errno);
      }
    }
  }
#endif
  StopLogger();
  SetState(STATE_SHUTDOWN);
}

uint64_t GetAsyncLoggerDropCount() noexcept {
  std::lock_guard<std::mutex> lk(g_async_logger_metrics_mtx);
  return g_retired_logger_drops +
         (g_metrics_async_logger ? g_metrics_async_logger->drop_count() : 0ULL);
}

uint64_t GetAsyncLoggerFlushCount() noexcept {
  std::lock_guard<std::mutex> lk(g_async_logger_metrics_mtx);
  return g_retired_logger_flushes +
         (g_metrics_async_logger ? g_metrics_async_logger->flush_count()
                                 : 0ULL);
}

}  // namespace cyber
}  // namespace apollo
