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

#ifndef CYBER_SCHEDULER_CORO_EXECUTOR_H_
#define CYBER_SCHEDULER_CORO_EXECUTOR_H_

#include <pthread.h>
#include <sched.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace apollo {
namespace cyber {
namespace scheduler {

class CoroExecutor;

struct CoroExecutorConfig {
  size_t num_threads = 0;  // 0 => hardware_concurrency clamped to [1, 4]
  size_t max_queue_size = 8192;
  std::string cpuset;        // Optional Linux CPU list, e.g. "0,2-3"
  std::string sched_policy;  // "SCHED_FIFO", "SCHED_RR", "SCHED_OTHER", or ""
  int sched_priority = 0;
};

namespace detail {

inline const CoroExecutor*& CurrentWorkerExecutor() noexcept {
  thread_local const CoroExecutor* current = nullptr;
  return current;
}

inline void ApplyThreadRtConfig(const CoroExecutorConfig& cfg) noexcept {
  try {
    if (!cfg.cpuset.empty()) {
      cpu_set_t mask;
      CPU_ZERO(&mask);
      bool any_cpu = false;
      std::stringstream ss(cfg.cpuset);
      std::string token;
      while (std::getline(ss, token, ',')) {
        if (token.empty()) continue;
        const auto dash = token.find('-');
        if (dash == std::string::npos) {
          size_t pos = 0;
          const int cpu = std::stoi(token, &pos);
          if (pos == token.size() && cpu >= 0 && cpu < CPU_SETSIZE) {
            CPU_SET(cpu, &mask);
            any_cpu = true;
          }
        } else {
          const std::string lo_str = token.substr(0, dash);
          const std::string hi_str = token.substr(dash + 1);
          size_t pos_lo = 0;
          size_t pos_hi = 0;
          const int lo_raw = std::stoi(lo_str, &pos_lo);
          const int hi_raw = std::stoi(hi_str, &pos_hi);
          if (pos_lo == lo_str.size() && pos_hi == hi_str.size() &&
              lo_raw <= hi_raw) {
            const int lo = std::max(lo_raw, 0);
            const int hi = std::min(hi_raw, CPU_SETSIZE - 1);
            for (int cpu = lo; cpu <= hi; ++cpu) {
              CPU_SET(cpu, &mask);
              any_cpu = true;
            }
          }
        }
      }
      if (any_cpu) {
        (void)::pthread_setaffinity_np(::pthread_self(), sizeof(mask), &mask);
      }
    }

    if (!cfg.sched_policy.empty()) {
      int policy = SCHED_OTHER;
      if (cfg.sched_policy == "SCHED_FIFO") {
        policy = SCHED_FIFO;
      } else if (cfg.sched_policy == "SCHED_RR") {
        policy = SCHED_RR;
      } else if (cfg.sched_policy == "SCHED_OTHER") {
        policy = SCHED_OTHER;
      } else {
        return;
      }
      struct sched_param param {};
      const int min_p = ::sched_get_priority_min(policy);
      const int max_p = ::sched_get_priority_max(policy);
      if (min_p >= 0 && max_p >= min_p) {
        param.sched_priority = std::clamp(cfg.sched_priority, min_p, max_p);
        (void)::pthread_setschedparam(::pthread_self(), policy, &param);
      }
    }
  } catch (...) {
  }
}

}  // namespace detail

// =============================================================================
// CoroTask<T>: Lazy C++20 stackless coroutine task with symmetric transfer
// (O(1) stack depth across arbitrarily deep co_await chains).
// =============================================================================
template <typename T = void>
class CoroTask {
 public:
  struct promise_type {
    std::variant<std::monostate, T, std::exception_ptr> result;
    std::coroutine_handle<> continuation = std::noop_coroutine();

    CoroTask get_return_object() noexcept {
      return CoroTask(
          std::coroutine_handle<promise_type>::from_promise(*this));
    }

    std::suspend_always initial_suspend() noexcept { return {}; }

    struct FinalAwaiter {
      bool await_ready() noexcept { return false; }
      std::coroutine_handle<> await_suspend(
          std::coroutine_handle<promise_type> h) noexcept {
        auto cont = h.promise().continuation;
        return cont ? cont : std::noop_coroutine();
      }
      void await_resume() noexcept {}
    };

    FinalAwaiter final_suspend() noexcept { return {}; }

    template <typename U = T>
    void return_value(U&& value) {
      result.template emplace<1>(std::forward<U>(value));
    }

    void unhandled_exception() noexcept {
      result.template emplace<2>(std::current_exception());
    }
  };

  using handle_type = std::coroutine_handle<promise_type>;

  CoroTask() noexcept = default;
  explicit CoroTask(handle_type h) noexcept : handle_(h) {}

  CoroTask(const CoroTask&) = delete;
  CoroTask& operator=(const CoroTask&) = delete;

  CoroTask(CoroTask&& other) noexcept : handle_(other.handle_) {
    other.handle_ = nullptr;
  }

  CoroTask& operator=(CoroTask&& other) noexcept {
    if (this != &other) {
      if (handle_) handle_.destroy();
      handle_ = other.handle_;
      other.handle_ = nullptr;
    }
    return *this;
  }

  ~CoroTask() {
    if (handle_) handle_.destroy();
  }

  bool valid() const noexcept { return static_cast<bool>(handle_); }

  // Owning awaiter: takes ownership of handle_ on operator co_await() && so
  // the task cannot be awaited twice and its frame is destroyed once awaited.
  struct Awaiter {
    handle_type coro;

    explicit Awaiter(handle_type h) noexcept : coro(h) {}
    Awaiter(const Awaiter&) = delete;
    Awaiter& operator=(const Awaiter&) = delete;
    ~Awaiter() {
      if (coro) coro.destroy();
    }

    bool await_ready() const noexcept { return !coro || coro.done(); }

    std::coroutine_handle<> await_suspend(
        std::coroutine_handle<> caller) noexcept {
      coro.promise().continuation = caller;
      return coro;
    }

    T await_resume() {
      if (!coro) {
        throw std::logic_error("Awaiting empty CoroTask");
      }
      auto& res = coro.promise().result;
      if (res.index() == 2) {
        std::rethrow_exception(std::get<2>(res));
      }
      if (res.index() == 0) {
        throw std::logic_error("CoroTask completed without a value");
      }
      return std::move(std::get<1>(res));
    }
  };

  Awaiter operator co_await() && noexcept {
    handle_type h = handle_;
    handle_ = nullptr;
    return Awaiter{h};
  }

 private:
  handle_type handle_ = nullptr;
};

template <>
class CoroTask<void> {
 public:
  struct promise_type {
    std::exception_ptr exception;
    std::coroutine_handle<> continuation = std::noop_coroutine();

    CoroTask get_return_object() noexcept {
      return CoroTask(
          std::coroutine_handle<promise_type>::from_promise(*this));
    }

    std::suspend_always initial_suspend() noexcept { return {}; }

    struct FinalAwaiter {
      bool await_ready() noexcept { return false; }
      std::coroutine_handle<> await_suspend(
          std::coroutine_handle<promise_type> h) noexcept {
        auto cont = h.promise().continuation;
        return cont ? cont : std::noop_coroutine();
      }
      void await_resume() noexcept {}
    };

    FinalAwaiter final_suspend() noexcept { return {}; }

    void return_void() noexcept {}

    void unhandled_exception() noexcept {
      exception = std::current_exception();
    }
  };

  using handle_type = std::coroutine_handle<promise_type>;

  CoroTask() noexcept = default;
  explicit CoroTask(handle_type h) noexcept : handle_(h) {}

  CoroTask(const CoroTask&) = delete;
  CoroTask& operator=(const CoroTask&) = delete;

  CoroTask(CoroTask&& other) noexcept : handle_(other.handle_) {
    other.handle_ = nullptr;
  }

  CoroTask& operator=(CoroTask&& other) noexcept {
    if (this != &other) {
      if (handle_) handle_.destroy();
      handle_ = other.handle_;
      other.handle_ = nullptr;
    }
    return *this;
  }

  ~CoroTask() {
    if (handle_) handle_.destroy();
  }

  bool valid() const noexcept { return static_cast<bool>(handle_); }

  struct Awaiter {
    handle_type coro;

    explicit Awaiter(handle_type h) noexcept : coro(h) {}
    Awaiter(const Awaiter&) = delete;
    Awaiter& operator=(const Awaiter&) = delete;
    ~Awaiter() {
      if (coro) coro.destroy();
    }

    bool await_ready() const noexcept { return !coro || coro.done(); }

    std::coroutine_handle<> await_suspend(
        std::coroutine_handle<> caller) noexcept {
      coro.promise().continuation = caller;
      return coro;
    }

    void await_resume() {
      if (!coro) {
        throw std::logic_error("Awaiting empty CoroTask<void>");
      }
      if (coro.promise().exception) {
        std::rethrow_exception(coro.promise().exception);
      }
    }
  };

  Awaiter operator co_await() && noexcept {
    handle_type h = handle_;
    handle_ = nullptr;
    return Awaiter{h};
  }

 private:
  handle_type handle_ = nullptr;
};

// =============================================================================
// CoroExecutor: Real-time stackless C++20 coroutine scheduler with dedicated
// non-blocking timer heap and deterministic shutdown draining.
//
// Teardown contract: close any AsyncChannel instances that have coroutines
// suspended on them BEFORE calling CoroExecutor::Shutdown().
// =============================================================================
class CoroExecutor {
 public:
  explicit CoroExecutor(const CoroExecutorConfig& cfg = {}) : cfg_(cfg) {
    size_t n = cfg_.num_threads;
    if (n == 0) {
      const unsigned hw = std::thread::hardware_concurrency();
      n = hw == 0 ? 2 : std::clamp<size_t>(hw, 1, 4);
    }
    if (cfg_.max_queue_size == 0) {
      cfg_.max_queue_size = 8192;
    }
    configured_threads_ = n;
    workers_.reserve(n);
    try {
      for (size_t i = 0; i < n; ++i) {
        workers_.emplace_back([this]() { WorkerLoop(); });
      }
      timer_thread_ = std::thread([this]() { TimerLoop(); });
    } catch (...) {
      Shutdown();
      throw;
    }
  }

  ~CoroExecutor() {
    if (detail::CurrentWorkerExecutor() != this) {
      Shutdown();
    }
  }

  CoroExecutor(const CoroExecutor&) = delete;
  CoroExecutor& operator=(const CoroExecutor&) = delete;

  // Bounded-queue schedule for external callers; returns false and increments
  // dropped_schedules() if the executor is closed or ready_queue_ is full.
  bool Schedule(std::coroutine_handle<> h) {
    if (!h) return false;
    {
      std::lock_guard<std::mutex> lk(queue_mtx_);
      if (closed_.load(std::memory_order_acquire) ||
          ready_queue_.size() >= cfg_.max_queue_size) {
        dropped_schedules_.fetch_add(1, std::memory_order_relaxed);
        return false;
      }
      ready_queue_.push_back(h);
    }
    queue_cv_.notify_one();
    return true;
  }

  // Unbounded internal wakeup path used by Spawn(), TimerLoop(), and
  // AsyncChannel so already-admitted coroutines are never dropped or forced
  // into unbounded inline recursion under transient backpressure.
  bool ScheduleForce(std::coroutine_handle<> h) {
    if (!h) return false;
    {
      std::lock_guard<std::mutex> lk(queue_mtx_);
      if (closed_.load(std::memory_order_acquire)) {
        return false;
      }
      ready_queue_.push_back(h);
    }
    queue_cv_.notify_one();
    return true;
  }

  struct YieldAwaitable {
    CoroExecutor* exec;
    bool await_ready() const noexcept { return false; }
    bool await_suspend(std::coroutine_handle<> h) {
      return exec != nullptr && exec->ScheduleForce(h);
    }
    void await_resume() const noexcept {}
  };

  // Cooperatively yields the current coroutine back to the worker pool.
  YieldAwaitable Yield() noexcept { return YieldAwaitable{this}; }

  struct SleepAwaitable {
    CoroExecutor* exec;
    std::chrono::nanoseconds duration;
    bool cancelled = false;

    SleepAwaitable(CoroExecutor* e, std::chrono::nanoseconds d) noexcept
        : exec(e), duration(d) {}
    SleepAwaitable(const SleepAwaitable&) = delete;
    SleepAwaitable& operator=(const SleepAwaitable&) = delete;

    bool await_ready() const noexcept { return duration.count() <= 0; }

    bool await_suspend(std::coroutine_handle<> h) {
      if (exec == nullptr) return false;
      return exec->ScheduleAfter(h, duration, &cancelled);
    }

    // Returns true if the full sleep elapsed, false if woken early by Shutdown.
    bool await_resume() const noexcept { return !cancelled; }
  };

  // Non-blocking coroutine sleep driven by the dedicated timer thread.
  SleepAwaitable SleepFor(std::chrono::nanoseconds dur) noexcept {
    return SleepAwaitable{this, dur};
  }

  // Spawns a root CoroTask<T> onto the executor and returns its std::future<T>.
  template <typename T>
  std::future<T> Spawn(CoroTask<T> task) {
    std::promise<T> prom;
    std::future<T> fut = prom.get_future();
    if (!task.valid()) {
      prom.set_exception(
          std::make_exception_ptr(std::invalid_argument("Empty CoroTask")));
      return fut;
    }

    auto runner = RunSpawned(this, std::move(task), std::move(prom));
    {
      std::lock_guard<std::mutex> lk(queue_mtx_);
      if (stopping_.load(std::memory_order_acquire)) {
        // Destroy runner before fulfilling its promise; instead return a clean
        // rejected future via a fresh promise.
        runner.handle.destroy();
        std::promise<T> err_prom;
        auto err_fut = err_prom.get_future();
        err_prom.set_exception(std::make_exception_ptr(
            std::runtime_error("CoroExecutor is stopping")));
        return err_fut;
      }
      ++in_flight_tasks_;
      ready_queue_.push_back(runner.handle);
    }
    queue_cv_.notify_one();
    return fut;
  }

  template <typename T>
  T SyncWait(CoroTask<T> task) {
    return Spawn(std::move(task)).get();
  }

  void Shutdown() {
    if (detail::CurrentWorkerExecutor() == this) {
      throw std::logic_error(
          "Cannot call CoroExecutor::Shutdown() from a worker thread");
    }
    std::lock_guard<std::mutex> shut_lk(shutdown_mtx_);
    if (stopping_.load(std::memory_order_acquire)) {
      return;
    }

    // Publish stopping_ under both queue_mtx_ and timer_mtx_ so neither
    // TimerLoop nor OnSpawnedTaskFinished can miss the transition.
    {
      std::lock_guard<std::mutex> qlk(queue_mtx_);
      std::lock_guard<std::mutex> tlk(timer_mtx_);
      stopping_.store(true, std::memory_order_release);
    }
    timer_cv_.notify_all();
    if (timer_thread_.joinable()) {
      timer_thread_.join();
    }

    {
      std::unique_lock<std::mutex> lk(queue_mtx_);
      drain_cv_.wait(lk, [&]() { return in_flight_tasks_ == 0; });
      closed_.store(true, std::memory_order_release);
    }
    queue_cv_.notify_all();

    for (auto& w : workers_) {
      if (w.joinable()) w.join();
    }
    workers_.clear();
  }

  bool IsStopping() const noexcept {
    return stopping_.load(std::memory_order_acquire);
  }
  size_t num_threads() const noexcept { return configured_threads_; }
  uint64_t executed_resumes() const noexcept {
    return executed_resumes_.load(std::memory_order_acquire);
  }
  uint64_t dropped_schedules() const noexcept {
    return dropped_schedules_.load(std::memory_order_acquire);
  }
  size_t active_tasks() const {
    std::lock_guard<std::mutex> lk(queue_mtx_);
    return in_flight_tasks_;
  }
  size_t pending_timers() const {
    std::lock_guard<std::mutex> lk(timer_mtx_);
    return timer_heap_.size();
  }

 private:
  template <typename T>
  struct SpawnRunner {
    struct promise_type {
      CoroExecutor* exec = nullptr;
      std::promise<T> prom;
      std::variant<std::monostate, T, std::exception_ptr> outcome;

      SpawnRunner get_return_object() noexcept {
        return SpawnRunner{
            std::coroutine_handle<promise_type>::from_promise(*this)};
      }
      std::suspend_always initial_suspend() noexcept { return {}; }
      struct FinalNotifier {
        bool await_ready() noexcept { return false; }
        void await_suspend(std::coroutine_handle<promise_type> h) noexcept {
          // Move all state to stack locals BEFORE destroying the coroutine
          // frame and decrementing in_flight_tasks_, and fulfill the promise
          // LAST so the caller cannot destroy CoroExecutor while we touch it.
          CoroExecutor* e = h.promise().exec;
          std::promise<T> local_prom = std::move(h.promise().prom);
          auto local_outcome = std::move(h.promise().outcome);
          h.destroy();
          if (e != nullptr) {
            e->OnSpawnedTaskFinished();
          }
          if (local_outcome.index() == 2) {
            local_prom.set_exception(std::get<2>(local_outcome));
          } else if (local_outcome.index() == 1) {
            local_prom.set_value(std::move(std::get<1>(local_outcome)));
          } else {
            local_prom.set_exception(std::make_exception_ptr(
                std::logic_error("SpawnRunner completed without outcome")));
          }
        }
        void await_resume() noexcept {}
      };
      FinalNotifier final_suspend() noexcept { return {}; }
      void return_value(T value) {
        outcome.template emplace<1>(std::move(value));
      }
      void unhandled_exception() noexcept {
        outcome.template emplace<2>(std::current_exception());
      }
    };

    std::coroutine_handle<promise_type> handle;
  };

  struct VoidSpawnRunner {
    struct promise_type {
      CoroExecutor* exec = nullptr;
      std::promise<void> prom;
      std::exception_ptr exception;

      VoidSpawnRunner get_return_object() noexcept {
        return VoidSpawnRunner{
            std::coroutine_handle<promise_type>::from_promise(*this)};
      }
      std::suspend_always initial_suspend() noexcept { return {}; }
      struct FinalNotifier {
        bool await_ready() noexcept { return false; }
        void await_suspend(std::coroutine_handle<promise_type> h) noexcept {
          CoroExecutor* e = h.promise().exec;
          std::promise<void> local_prom = std::move(h.promise().prom);
          std::exception_ptr local_exc = h.promise().exception;
          h.destroy();
          if (e != nullptr) {
            e->OnSpawnedTaskFinished();
          }
          if (local_exc) {
            local_prom.set_exception(local_exc);
          } else {
            local_prom.set_value();
          }
        }
        void await_resume() noexcept {}
      };
      FinalNotifier final_suspend() noexcept { return {}; }
      void return_void() noexcept {}
      void unhandled_exception() noexcept {
        exception = std::current_exception();
      }
    };

    std::coroutine_handle<promise_type> handle;
  };

  template <typename T>
  static SpawnRunner<T> RunSpawnedImpl(CoroTask<T> task) {
    co_return co_await std::move(task);
  }

  static VoidSpawnRunner RunSpawnedVoidImpl(CoroTask<void> task) {
    co_await std::move(task);
  }

  template <typename T>
  static auto RunSpawned(CoroExecutor* exec, CoroTask<T> task,
                         std::promise<T> prom) {
    if constexpr (std::is_void_v<T>) {
      auto runner = RunSpawnedVoidImpl(std::move(task));
      runner.handle.promise().exec = exec;
      runner.handle.promise().prom = std::move(prom);
      return runner;
    } else {
      auto runner = RunSpawnedImpl<T>(std::move(task));
      runner.handle.promise().exec = exec;
      runner.handle.promise().prom = std::move(prom);
      return runner;
    }
  }

  void OnSpawnedTaskFinished() noexcept {
    bool notify = false;
    {
      std::lock_guard<std::mutex> lk(queue_mtx_);
      if (in_flight_tasks_ > 0) {
        --in_flight_tasks_;
      }
      if (in_flight_tasks_ == 0 && stopping_.load(std::memory_order_acquire)) {
        notify = true;
      }
    }
    if (notify) {
      drain_cv_.notify_all();
    }
  }

  struct TimerEntry {
    std::chrono::steady_clock::time_point deadline;
    uint64_t seq = 0;
    std::coroutine_handle<> handle;
    bool* cancelled_flag = nullptr;

    bool operator>(const TimerEntry& other) const noexcept {
      if (deadline != other.deadline) return deadline > other.deadline;
      return seq > other.seq;
    }
  };

  bool ScheduleAfter(std::coroutine_handle<> h, std::chrono::nanoseconds dur,
                     bool* cancelled_flag) {
    if (!h) return false;
    {
      std::lock_guard<std::mutex> lk(timer_mtx_);
      if (stopping_.load(std::memory_order_acquire)) {
        if (cancelled_flag) *cancelled_flag = true;
        return false;
      }
      const auto now = std::chrono::steady_clock::now();
      const auto max_dur = std::chrono::steady_clock::time_point::max() - now;
      const auto clamped = dur > max_dur ? max_dur : dur;
      TimerEntry entry;
      entry.deadline = now + clamped;
      entry.seq = ++timer_seq_;
      entry.handle = h;
      entry.cancelled_flag = cancelled_flag;
      timer_heap_.push(entry);
    }
    timer_cv_.notify_one();
    return true;
  }

  void TimerLoop() {
    detail::ApplyThreadRtConfig(cfg_);
    while (true) {
      std::vector<TimerEntry> due;
      bool exit_after = false;
      {
        std::unique_lock<std::mutex> lk(timer_mtx_);
        if (stopping_.load(std::memory_order_acquire)) {
          while (!timer_heap_.empty()) {
            due.push_back(timer_heap_.top());
            timer_heap_.pop();
          }
          exit_after = true;
        } else if (timer_heap_.empty()) {
          timer_cv_.wait(lk, [&]() {
            return stopping_.load(std::memory_order_acquire) ||
                   !timer_heap_.empty();
          });
          continue;
        } else {
          const auto next_deadline = timer_heap_.top().deadline;
          const auto now = std::chrono::steady_clock::now();
          if (next_deadline > now) {
            timer_cv_.wait_until(lk, next_deadline, [&]() {
              return stopping_.load(std::memory_order_acquire) ||
                     timer_heap_.empty() ||
                     timer_heap_.top().deadline < next_deadline;
            });
            continue;
          }
          while (!timer_heap_.empty() && timer_heap_.top().deadline <= now) {
            due.push_back(timer_heap_.top());
            timer_heap_.pop();
          }
        }
      }

      for (auto& entry : due) {
        if (exit_after && entry.cancelled_flag) {
          *entry.cancelled_flag = true;
        }
        if (!ScheduleForce(entry.handle)) {
          entry.handle.resume();
        }
      }
      if (exit_after) break;
    }
  }

  void WorkerLoop() {
    detail::CurrentWorkerExecutor() = this;
    detail::ApplyThreadRtConfig(cfg_);
    while (true) {
      std::coroutine_handle<> h;
      {
        std::unique_lock<std::mutex> lk(queue_mtx_);
        queue_cv_.wait(lk, [&]() {
          return closed_.load(std::memory_order_acquire) ||
                 !ready_queue_.empty();
        });
        if (ready_queue_.empty()) {
          if (closed_.load(std::memory_order_acquire)) break;
          continue;
        }
        h = ready_queue_.front();
        ready_queue_.pop_front();
      }
      if (h) {
        executed_resumes_.fetch_add(1, std::memory_order_relaxed);
        h.resume();
      }
    }
    detail::CurrentWorkerExecutor() = nullptr;
  }

  CoroExecutorConfig cfg_;
  size_t configured_threads_ = 0;
  std::vector<std::thread> workers_;
  std::thread timer_thread_;

  mutable std::mutex queue_mtx_;
  std::condition_variable queue_cv_;
  std::condition_variable drain_cv_;
  std::deque<std::coroutine_handle<>> ready_queue_;
  size_t in_flight_tasks_ = 0;

  mutable std::mutex timer_mtx_;
  std::condition_variable timer_cv_;
  uint64_t timer_seq_ = 0;
  std::priority_queue<TimerEntry, std::vector<TimerEntry>,
                      std::greater<TimerEntry>>
      timer_heap_;

  std::mutex shutdown_mtx_;
  std::atomic<bool> stopping_{false};
  std::atomic<bool> closed_{false};
  std::atomic<uint64_t> executed_resumes_{0};
  std::atomic<uint64_t> dropped_schedules_{0};
};

// =============================================================================
// AsyncChannel<T>: Bounded, backpressure-aware MPMC async channel for C++20
// coroutines (suspends producers when full and consumers when empty without
// blocking worker OS threads).
// Note: capacity == 0 is clamped to 1. Call Close() before shutting down the
// associated CoroExecutor if coroutines may still be suspended on this channel.
// =============================================================================
template <typename T>
class AsyncChannel {
 public:
  AsyncChannel(CoroExecutor* executor, size_t capacity = 64)
      : executor_(executor), capacity_(capacity == 0 ? 1 : capacity) {}

  ~AsyncChannel() { Close(); }

  AsyncChannel(const AsyncChannel&) = delete;
  AsyncChannel& operator=(const AsyncChannel&) = delete;

  bool TryPush(T value) {
    std::coroutine_handle<> wake_receiver;
    CoroExecutor* exec = nullptr;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (closed_) return false;
      if (!waiting_receivers_.empty()) {
        auto& w = waiting_receivers_.front();
        w.slot->emplace(std::move(value));  // before pop for exception safety
        wake_receiver = w.handle;
        waiting_receivers_.pop_front();
        exec = executor_;
      } else if (buffer_.size() < capacity_) {
        buffer_.push_back(std::move(value));
      } else {
        return false;
      }
    }
    if (wake_receiver) {
      ResumeOnExecutor(exec, wake_receiver);
    }
    return true;
  }

  std::optional<T> TryPop() {
    std::optional<T> out;
    std::coroutine_handle<> wake_sender;
    CoroExecutor* exec = nullptr;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (buffer_.empty()) return std::nullopt;
      out.emplace(std::move(buffer_.front()));
      buffer_.pop_front();
      if (!waiting_senders_.empty()) {
        auto& w = waiting_senders_.front();
        buffer_.push_back(std::move(*w.value));
        *w.pushed = true;
        wake_sender = w.handle;
        waiting_senders_.pop_front();
        exec = executor_;
      }
    }
    if (wake_sender) {
      ResumeOnExecutor(exec, wake_sender);
    }
    return out;
  }

  struct PushAwaitable {
    AsyncChannel* ch;
    T value;
    bool pushed = false;

    PushAwaitable(AsyncChannel* c, T v)
        : ch(c), value(std::move(v)), pushed(false) {}
    PushAwaitable(const PushAwaitable&) = delete;
    PushAwaitable& operator=(const PushAwaitable&) = delete;

    bool await_ready() const noexcept { return false; }

    bool await_suspend(std::coroutine_handle<> h) {
      std::coroutine_handle<> wake_receiver;
      CoroExecutor* exec = nullptr;
      {
        std::lock_guard<std::mutex> lk(ch->mtx_);
        if (ch->closed_) {
          pushed = false;
          return false;
        }
        if (!ch->waiting_receivers_.empty()) {
          auto& w = ch->waiting_receivers_.front();
          w.slot->emplace(std::move(value));
          pushed = true;
          wake_receiver = w.handle;
          ch->waiting_receivers_.pop_front();
          exec = ch->executor_;
        } else if (ch->buffer_.size() < ch->capacity_) {
          ch->buffer_.push_back(std::move(value));
          pushed = true;
        } else {
          ch->waiting_senders_.push_back(SenderWaiter{h, &value, &pushed});
          return true;
        }
      }
      if (wake_receiver) {
        ResumeOnExecutor(exec, wake_receiver);
      }
      return false;
    }

    bool await_resume() const noexcept { return pushed; }
  };

  PushAwaitable PushAsync(T value) {
    return PushAwaitable{this, std::move(value)};
  }

  struct PopAwaitable {
    AsyncChannel* ch;
    std::optional<T> result;

    explicit PopAwaitable(AsyncChannel* c) noexcept : ch(c) {}
    PopAwaitable(const PopAwaitable&) = delete;
    PopAwaitable& operator=(const PopAwaitable&) = delete;

    bool await_ready() const noexcept { return false; }

    bool await_suspend(std::coroutine_handle<> h) {
      std::coroutine_handle<> wake_sender;
      CoroExecutor* exec = nullptr;
      {
        std::lock_guard<std::mutex> lk(ch->mtx_);
        if (!ch->buffer_.empty()) {
          result.emplace(std::move(ch->buffer_.front()));
          ch->buffer_.pop_front();
          if (!ch->waiting_senders_.empty()) {
            auto& w = ch->waiting_senders_.front();
            ch->buffer_.push_back(std::move(*w.value));
            *w.pushed = true;
            wake_sender = w.handle;
            ch->waiting_senders_.pop_front();
            exec = ch->executor_;
          }
        } else if (ch->closed_) {
          result.reset();
          return false;
        } else {
          ch->waiting_receivers_.push_back(ReceiverWaiter{h, &result});
          return true;
        }
      }
      if (wake_sender) {
        ResumeOnExecutor(exec, wake_sender);
      }
      return false;
    }

    std::optional<T> await_resume() { return std::move(result); }
  };

  PopAwaitable PopAsync() { return PopAwaitable{this}; }

  void Close() {
    std::vector<std::coroutine_handle<>> to_wake;
    CoroExecutor* exec = nullptr;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (closed_) return;
      closed_ = true;
      exec = executor_;
      to_wake.reserve(waiting_senders_.size() + waiting_receivers_.size());
      while (!waiting_senders_.empty()) {
        auto w = waiting_senders_.front();
        waiting_senders_.pop_front();
        *w.pushed = false;
        to_wake.push_back(w.handle);
      }
      while (!waiting_receivers_.empty()) {
        auto w = waiting_receivers_.front();
        waiting_receivers_.pop_front();
        w.slot->reset();
        to_wake.push_back(w.handle);
      }
    }
    for (auto h : to_wake) {
      ResumeOnExecutor(exec, h);
    }
  }

  bool IsClosed() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return closed_;
  }

 private:
  struct SenderWaiter {
    std::coroutine_handle<> handle;
    T* value;
    bool* pushed;
  };

  struct ReceiverWaiter {
    std::coroutine_handle<> handle;
    std::optional<T>* slot;
  };

  static void ResumeOnExecutor(CoroExecutor* exec, std::coroutine_handle<> h) {
    if (!h) return;
    if (exec != nullptr && exec->ScheduleForce(h)) {
      return;
    }
    h.resume();
  }

  CoroExecutor* executor_ = nullptr;
  size_t capacity_ = 64;
  mutable std::mutex mtx_;
  bool closed_ = false;
  std::deque<T> buffer_;
  std::deque<SenderWaiter> waiting_senders_;
  std::deque<ReceiverWaiter> waiting_receivers_;
};

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_SCHEDULER_CORO_EXECUTOR_H_
