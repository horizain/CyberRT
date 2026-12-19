// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#pragma once

#ifdef __linux__
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <atomic>
#include <cerrno>
#include <chrono>
#include <future>
#include <thread>

namespace apollo::cyber::transport::test {

// Detached worker teardown must include destruction of callback captures
// and TLS. On Linux wait for the kernel thread itself to disappear. Signal
// zero performs only an existence check and cannot interrupt the worker.
class WorkerExitProbe {
 public:
  void TrackCurrent() {
#ifdef __linux__
    tid_.store(static_cast<pid_t>(::syscall(SYS_gettid)));
#else
    exited_.set_value_at_thread_exit();
#endif
  }

  bool Wait(std::chrono::seconds timeout) {
#ifdef __linux__
    const auto end = std::chrono::steady_clock::now() + timeout;
    do {
      const auto tid = tid_.load();
      if (tid > 0 && ::syscall(SYS_tgkill, ::getpid(), tid, 0) == -1) {
        return errno == ESRCH;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (std::chrono::steady_clock::now() < end);
    return false;
#else
    return exited_.get_future().wait_for(timeout) == std::future_status::ready;
#endif
  }

 private:
#ifdef __linux__
  std::atomic<pid_t> tid_{0};
#else
  std::promise<void> exited_;
#endif
};

}  // namespace apollo::cyber::transport::test
