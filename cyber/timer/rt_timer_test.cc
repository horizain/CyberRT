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

#include <pthread.h>
#include <sched.h>

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>

#include "gtest/gtest.h"

#include "cyber/init.h"
#include "cyber/time/clock.h"
#include "cyber/time/time.h"
#include "cyber/timer/rt_timer.h"

namespace apollo {
namespace cyber {

TEST(MonotonicTimeTest, MonoTimeAndSleepUntilMono) {
  const Time t0 = Time::MonoNow();
  const Time target = t0 + Duration(static_cast<int64_t>(5000000));  // +5 ms
  Time::SleepUntilMono(target);
  const Time t1 = Time::MonoNow();
  EXPECT_GE(t1.ToNanosecond(), target.ToNanosecond());
  EXPECT_LT((t1 - t0).ToNanosecond(), 100000000LL);  // < 100 ms
}

TEST(LockFreeClockTest, CyberAndMockModeSwitching) {
  Clock::SetMode(ClockMode::MODE_CYBER);
  EXPECT_EQ(Clock::mode(), ClockMode::MODE_CYBER);
  EXPECT_GT(Clock::Now().ToNanosecond(), 0U);
  EXPECT_GT(Clock::MonoNow().ToNanosecond(), 0U);

  Clock::SetMode(ClockMode::MODE_MOCK);
  EXPECT_EQ(Clock::mode(), ClockMode::MODE_MOCK);
  Clock::SetNow(Time(static_cast<uint64_t>(123456789)));
  EXPECT_EQ(Clock::Now().ToNanosecond(), 123456789ULL);
  EXPECT_EQ(Clock::MonoNow().ToNanosecond(), 123456789ULL);

  Clock::SetMode(ClockMode::MODE_CYBER);
}

TEST(RtTimerTest, PeriodicFiringAndInstantStop) {
  std::atomic<int> fired{0};
  RtTimer timer(
      5000, [&]() { fired.fetch_add(1, std::memory_order_release); }, false);
  ASSERT_TRUE(timer.Start());

  for (int i = 0; i < 100 && fired.load(std::memory_order_acquire) < 6; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  const auto stop_t0 = Time::MonoNow();
  timer.Stop();
  const auto stop_elapsed_ms = (Time::MonoNow() - stop_t0).ToSecond() * 1000.0;

  EXPECT_GE(fired.load(), 6);
  EXPECT_GE(timer.ticks(), 6U);
  EXPECT_LT(stop_elapsed_ms, 50.0);
}

TEST(RtTimerGroupTest, MultiplexMultipleTimersDynamicAddRemoveAndOneshot) {
  RtThreadConfig cfg;
  cfg.thread_name = "rt_timer_grp_long_name_truncated";
  const int cur_cpu = sched_getcpu();
  if (cur_cpu >= 0) {
    cfg.cpu_affinity = {cur_cpu};
  }

  RtTimerGroup group(cfg);
  std::atomic<int> fast_hits{0};
  std::atomic<int> slow_hits{0};
  std::atomic<int> oneshot_hits{0};

  const auto fast_id = group.AddTimer(
      4000, [&]() { fast_hits.fetch_add(1, std::memory_order_release); },
      false);
  const auto oneshot_id = group.AddTimer(
      6000, [&]() { oneshot_hits.fetch_add(1, std::memory_order_release); },
      true);
  ASSERT_NE(fast_id, RtTimerGroup::kInvalidTimerId);
  ASSERT_NE(oneshot_id, RtTimerGroup::kInvalidTimerId);
  EXPECT_EQ(group.Size(), 2U);

  ASSERT_TRUE(group.Start());

  // Dynamically add a third timer while running.
  const auto slow_id = group.AddTimer(
      10000, [&]() { slow_hits.fetch_add(1, std::memory_order_release); },
      false);
  ASSERT_NE(slow_id, RtTimerGroup::kInvalidTimerId);
  EXPECT_EQ(group.Size(), 3U);

  for (int i = 0; i < 100 &&
                  (fast_hits.load(std::memory_order_acquire) < 5 ||
                   slow_hits.load(std::memory_order_acquire) < 2 ||
                   oneshot_hits.load(std::memory_order_acquire) < 1);
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  EXPECT_GE(fast_hits.load(), 5);
  EXPECT_GE(slow_hits.load(), 2);
  EXPECT_EQ(oneshot_hits.load(), 1);

  uint64_t fast_ticks = 0;
  uint64_t fast_overruns = 0;
  ASSERT_TRUE(group.GetStats(fast_id, &fast_ticks, &fast_overruns));
  EXPECT_GE(fast_ticks, 5U);

  // Remove fast timer dynamically and verify it stops firing.
  ASSERT_TRUE(group.RemoveTimer(fast_id));
  const int after_remove = fast_hits.load(std::memory_order_acquire);
  std::this_thread::sleep_for(std::chrono::milliseconds(25));
  EXPECT_LE(fast_hits.load(std::memory_order_acquire), after_remove + 1);

  const auto stop_t0 = Time::MonoNow();
  group.Stop();
  const auto stop_elapsed_ms = (Time::MonoNow() - stop_t0).ToSecond() * 1000.0;
  EXPECT_LT(stop_elapsed_ms, 50.0);
}

TEST(RtTimerGroupTest, SelfRemoveInsideCallbackDoesNotDeadlock) {
  RtTimerGroup group;
  std::atomic<int> hits{0};
  RtTimerGroup::TimerId id = RtTimerGroup::kInvalidTimerId;
  id = group.AddTimer(
      4000,
      [&]() {
        if (hits.fetch_add(1, std::memory_order_acq_rel) == 1) {
          group.RemoveTimer(id);
        }
      },
      false);
  ASSERT_NE(id, RtTimerGroup::kInvalidTimerId);
  ASSERT_TRUE(group.Start());
  for (int i = 0; i < 100 && hits.load(std::memory_order_acquire) < 2; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_EQ(hits.load(std::memory_order_acquire), 2);
  group.Stop();
}

TEST(RtTimerTest, InvalidArgsOneshotSelfStopAndRestart) {
  RtTimer invalid_zero(0, []() {}, false);
  EXPECT_FALSE(invalid_zero.Start());

  RtTimer invalid_cb(1000, nullptr, false);
  EXPECT_FALSE(invalid_cb.Start());

  // Oneshot + restart
  std::atomic<int> oneshot_hits{0};
  RtTimer oneshot(
      3000, [&]() { oneshot_hits.fetch_add(1, std::memory_order_release); },
      true);
  ASSERT_TRUE(oneshot.Start());
  for (int i = 0; i < 100 && oneshot_hits.load(std::memory_order_acquire) < 1;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_EQ(oneshot_hits.load(std::memory_order_acquire), 1);
  oneshot.Stop();
  ASSERT_TRUE(oneshot.Start());
  for (int i = 0; i < 100 && oneshot_hits.load(std::memory_order_acquire) < 2;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_EQ(oneshot_hits.load(std::memory_order_acquire), 2);
  oneshot.Stop();

  // Self-stop inside callback
  std::atomic<int> self_stop_hits{0};
  RtTimer* self_ptr = nullptr;
  RtTimer self_stopper(
      3000,
      [&]() {
        if (self_stop_hits.fetch_add(1, std::memory_order_acq_rel) == 1) {
          self_ptr->Stop();
        }
      },
      false);
  self_ptr = &self_stopper;
  ASSERT_TRUE(self_stopper.Start());
  for (int i = 0; i < 100 && self_stop_hits.load(std::memory_order_acquire) < 2;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_EQ(self_stop_hits.load(std::memory_order_acquire), 2);
  self_stopper.Stop();
}

TEST(RtTimerGroupTest, InvalidArgsRestartAndSelfStop) {
  RtTimerGroup group;
  EXPECT_EQ(group.AddTimer(0, []() {}, false), RtTimerGroup::kInvalidTimerId);
  EXPECT_EQ(group.AddTimer(1000, nullptr, false),
            RtTimerGroup::kInvalidTimerId);
  EXPECT_FALSE(group.RemoveTimer(RtTimerGroup::kInvalidTimerId));
  EXPECT_FALSE(group.RemoveTimer(999999));
  uint64_t ticks = 0;
  uint64_t overruns = 0;
  EXPECT_FALSE(group.GetStats(999999, &ticks, &overruns));

  std::atomic<int> hits{0};
  const auto id = group.AddTimer(
      4000, [&]() { hits.fetch_add(1, std::memory_order_release); }, false);
  ASSERT_NE(id, RtTimerGroup::kInvalidTimerId);
  ASSERT_TRUE(group.Start());
  for (int i = 0; i < 100 && hits.load(std::memory_order_acquire) < 2; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_GE(hits.load(std::memory_order_acquire), 2);
  group.Stop();

  // Entries survive Stop() so Restart works cleanly.
  const int after_stop = hits.load(std::memory_order_acquire);
  RtThreadConfig cfg;
  cfg.thread_name = "rt_grp_restarted";
  group.SetThreadConfig(cfg);
  ASSERT_TRUE(group.Start());
  for (int i = 0;
       i < 100 && hits.load(std::memory_order_acquire) < after_stop + 2; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_GE(hits.load(std::memory_order_acquire), after_stop + 2);
  group.Stop();

  // Self-stop inside callback
  RtTimerGroup self_group;
  std::atomic<int> self_hits{0};
  self_group.AddTimer(
      4000,
      [&]() {
        if (self_hits.fetch_add(1, std::memory_order_acq_rel) == 1) {
          self_group.Stop();
        }
      },
      false);
  ASSERT_TRUE(self_group.Start());
  for (int i = 0; i < 100 && self_hits.load(std::memory_order_acquire) < 2;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_EQ(self_hits.load(std::memory_order_acquire), 2);
  self_group.Stop();
}

namespace {
using namespace std::chrono_literals;

void CheckRestartAfterExit(void (*exit_worker)()) {
  std::promise<void> exited, resumed;
  int hits = 0;
  RtTimer timer(1000, [&] {
    if (++hits == 1) {
      exited.set_value_at_thread_exit();
      exit_worker();
    }
    timer.Stop();
    resumed.set_value();
  });
  ASSERT_TRUE(timer.Start());
  ASSERT_EQ(exited.get_future().wait_for(2s), std::future_status::ready);
  ASSERT_TRUE(timer.Start());
  EXPECT_EQ(resumed.get_future().wait_for(1s), std::future_status::ready);
  timer.Stop();
  EXPECT_EQ(hits, 2);
}

template <class Timer>
void CheckConcurrentRestart(Timer& timer, std::promise<void>& release,
                            std::future<void>& entered, std::atomic<int>& hits) {
  ASSERT_TRUE(timer.Start());
  if (entered.wait_for(2s) != std::future_status::ready) {
    release.set_value();
    timer.Stop();
    FAIL() << "Missing initial callback";
  }
  auto first = std::async(std::launch::async, [&] { timer.Stop(); });
  // Before Stop takes the lock Start remains idempotent. Wait for the
  // observable rejection instead of guessing when the stopper ran.
  const auto until = std::chrono::steady_clock::now() + 500ms;
  bool rejected = false;
  do {
    if (!timer.Start()) {
      rejected = true;
      break;
    }
    std::this_thread::yield();
  } while (std::chrono::steady_clock::now() < until);
  EXPECT_TRUE(rejected);
  auto second = std::async(std::launch::async, [&] { timer.Stop(); });
  EXPECT_EQ(first.wait_for(5ms), std::future_status::timeout);
  EXPECT_EQ(second.wait_for(5ms), std::future_status::timeout);
  EXPECT_FALSE(timer.Start());
  EXPECT_EQ(hits.load(), 1);
  release.set_value();
  first.get();
  second.get();
  EXPECT_EQ(hits.load(), 1);
  ASSERT_TRUE(timer.Start());
  for (int i = 0; i < 500 && hits.load() < 2; ++i) {
    std::this_thread::sleep_for(1ms);
  }
  timer.Stop();
  EXPECT_GE(hits.load(), 2);
}
}  // namespace

TEST(RtTimerTest, StopJoinRejectsOverlapAndAllowsCallbackStop) {
  std::promise<void> entered, release;
  auto ready = entered.get_future();
  auto gate = release.get_future();
  std::atomic<int> hits{0};
  RtTimer timer(1000, [&] {
    if (++hits == 1) {
      entered.set_value();
      gate.wait();
      timer.Stop();
      EXPECT_FALSE(timer.Start());
    }
  });
  CheckConcurrentRestart(timer, release, ready, hits);
}

TEST(RtTimerGroupTest, StopJoinRejectsOverlapAndAllowsCallbackStop) {
  std::promise<void> entered, release;
  auto ready = entered.get_future();
  auto gate = release.get_future();
  std::atomic<int> hits{0};
  RtTimerGroup group;
  const auto id = group.AddTimer(1000, [&] {
    if (++hits == 1) {
      entered.set_value();
      gate.wait();
      group.Stop();
      EXPECT_FALSE(group.Start());
    }
  });
  ASSERT_NE(id, RtTimerGroup::kInvalidTimerId);
  CheckConcurrentRestart(group, release, ready, hits);
}

TEST(RtTimerTest, RestartInsideSelfStopIsRejectedWithoutSelfJoin) {
  std::promise<bool> single, multiple;
  RtTimer timer(1000, [&] {
    timer.Stop();
    single.set_value(timer.Start());
  });
  ASSERT_TRUE(timer.Start());
  auto timer_result = single.get_future();
  ASSERT_EQ(timer_result.wait_for(1s), std::future_status::ready);
  EXPECT_FALSE(timer_result.get());
  timer.Stop();

  RtTimerGroup group;
  group.AddTimer(1000, [&] {
    group.Stop();
    multiple.set_value(group.Start());
  });
  ASSERT_TRUE(group.Start());
  auto group_result = multiple.get_future();
  ASSERT_EQ(group_result.wait_for(1s), std::future_status::ready);
  EXPECT_FALSE(group_result.get());
  group.Stop();
}

TEST(RtTimerTest, StopWaiterDoesNotJoinTheNextWorker) {
  base::RtMutex mutex;
  timer_internal::Worker worker;
  std::promise<void> release;
  auto gate = release.get_future();
  std::unique_lock<base::RtMutex> lock(mutex);
  ASSERT_TRUE(worker.StartLocked([&] { gate.wait(); }));

  // Only the first join can unlock mutex. Its worker cannot exit until
  // the second stopper owns mutex and is about to wait for that join.
  auto waiter = std::async(std::launch::async, [&] {
    std::unique_lock<base::RtMutex> other(mutex);
    release.set_value();
    return worker.StopLocked(other, -1);
  });
  EXPECT_TRUE(worker.StopLocked(lock, -1));

  // Start and stop again before the waiter can reacquire mutex. The new
  // worker depends on that waiter, so waiting for both joins would deadlock.
  std::future_status status = std::future_status::timeout;
  EXPECT_TRUE(worker.StartLocked([&] { status = waiter.wait_for(1s); }));
  EXPECT_TRUE(worker.StopLocked(lock, -1));
  lock.unlock();
  EXPECT_FALSE(waiter.get());
  EXPECT_EQ(status, std::future_status::ready);
}

TEST(RtTimerGroupTest, ShorterPeriodRunsFirstInReadyBatch) {
  std::promise<void> done;
  int order = 0;
  RtTimerGroup group;
  auto record = [&](int value) {
    order = 10 * order + value;
    if (order >= 10) done.set_value();
  };
  const auto setup = group.AddTimer(
      1000,
      [&] {
        // Keep the worker occupied until both are pending. The longer
        // timer expires first so the kernel's ready list starts with it.
        group.AddTimer(4000, [&] { record(2); }, true);
        std::this_thread::sleep_for(8ms);
        group.AddTimer(1000, [&] { record(1); }, true);
        std::this_thread::sleep_for(4ms);
      },
      true);
  ASSERT_NE(setup, RtTimerGroup::kInvalidTimerId);
  ASSERT_TRUE(group.Start());
  ASSERT_EQ(done.get_future().wait_for(2s), std::future_status::ready);
  group.Stop();
  EXPECT_EQ(order, 12);
}

TEST(RtTimerGroupTest, StopPreservesUndispatchedOneshots) {
  std::promise<void> stopped, resumed;
  int hits = 0;
  RtTimerGroup::TimerId ids[2]{};
  RtTimerGroup group;
  auto fire = [&] {
    if (++hits == 1) {
      group.Stop();
      stopped.set_value();
    } else {
      resumed.set_value();
    }
  };
  const auto setup = group.AddTimer(
      1000,
      [&] {
        for (auto& id : ids) id = group.AddTimer(1000, fire, true);
        // Both timerfds are ready when this worker next calls epoll_wait.
        std::this_thread::sleep_for(10ms);
      },
      true);
  ASSERT_NE(setup, RtTimerGroup::kInvalidTimerId);
  ASSERT_TRUE(group.Start());
  ASSERT_EQ(stopped.get_future().wait_for(2s), std::future_status::ready);
  group.Stop();
  uint64_t ticks[2]{};
  ASSERT_TRUE(group.GetStats(ids[0], &ticks[0], nullptr));
  ASSERT_TRUE(group.GetStats(ids[1], &ticks[1], nullptr));
  EXPECT_EQ(ticks[0] + ticks[1], 1u);
  ASSERT_TRUE(group.Start());
  EXPECT_EQ(resumed.get_future().wait_for(1s), std::future_status::ready);
  group.Stop();
  EXPECT_EQ(hits, 2);
}

TEST(RtTimerTest, ThrowingCallbackExitsAndCanRestartWithoutStop) {
  CheckRestartAfterExit([] { throw std::runtime_error("timer callback"); });
}

TEST(RtTimerTest, PthreadExitAllowsRestartWithoutStop) {
  CheckRestartAfterExit([] { pthread_exit(nullptr); });
}

TEST(RtTimerGroupTest, PthreadExitReleasesRemovedCallbackBeforeRestart) {
  std::promise<void> exited, resumed;
  RtThreadConfig cfg;
  cfg.thread_name = "timer_group_forced_exit";
  RtTimerGroup group(cfg);
  auto token = std::make_shared<int>(1);
  std::weak_ptr<int> lifetime = token;
  RtTimerGroup::TimerId id = 0;
  id = group.AddTimer(1000, [&, token] {
    EXPECT_TRUE(group.RemoveTimer(id));
    exited.set_value_at_thread_exit();
    pthread_exit(nullptr);
  });
  ASSERT_NE(id, RtTimerGroup::kInvalidTimerId);
  token.reset();
  ASSERT_TRUE(group.Start());
  ASSERT_EQ(exited.get_future().wait_for(2s), std::future_status::ready);
  EXPECT_TRUE(lifetime.expired());
  ASSERT_NE(group.AddTimer(
                1000, [&] { resumed.set_value(); }, true),
            RtTimerGroup::kInvalidTimerId);
  ASSERT_TRUE(group.Start());
  EXPECT_EQ(resumed.get_future().wait_for(1s), std::future_status::ready);
  group.Stop();
}

TEST(RtTimerGroupTest, ThrowingCallbackSuspendsOnlyItsTimerUntilRestart) {
  std::promise<void> healthy, resumed;
  int attempts = 0;
  int after_failure = 0;
  RtTimerGroup group;
  const auto id = group.AddTimer(1000, [&] {
    if (++attempts == 1) throw 42;
    if (attempts == 2) resumed.set_value();
  });
  ASSERT_NE(id, RtTimerGroup::kInvalidTimerId);
  const auto sibling = group.AddTimer(1000, [&] {
    if (attempts > 0 && ++after_failure == 5) healthy.set_value();
  });
  ASSERT_NE(sibling, RtTimerGroup::kInvalidTimerId);
  ASSERT_TRUE(group.Start());
  ASSERT_EQ(healthy.get_future().wait_for(2s), std::future_status::ready);
  group.Stop();
  EXPECT_EQ(attempts, 1);
  ASSERT_TRUE(group.Start());
  EXPECT_EQ(resumed.get_future().wait_for(1s), std::future_status::ready);
  group.Stop();
}

TEST(RtTimerGroupTest, RemovedFailingTimerCannotDisarmItsReplacement) {
  std::promise<void> fired;
  RtTimerGroup group;
  RtTimerGroup::TimerId id = 0;
  id = group.AddTimer(1000, [&] {
    EXPECT_TRUE(group.RemoveTimer(id));
    // The replacement can immediately reuse the removed timer's fd.
    EXPECT_NE(group.AddTimer(
                  1000, [&] { fired.set_value(); }, true),
              RtTimerGroup::kInvalidTimerId);
    throw std::runtime_error("removed timer");
  });
  ASSERT_NE(id, RtTimerGroup::kInvalidTimerId);
  ASSERT_TRUE(group.Start());
  EXPECT_EQ(fired.get_future().wait_for(2s), std::future_status::ready);
  group.Stop();
  EXPECT_FALSE(group.GetStats(id, nullptr, nullptr));
  EXPECT_EQ(group.Size(), 1u);
}

TEST(RtTimerGroupTest, ReleasesCallbackCapturesOutsideGroupLock) {
  bool released = false;
  {
    RtTimerGroup group;
    std::shared_ptr<void> capture(nullptr, [&](void*) {
      EXPECT_EQ(group.Size(), 0u);
      released = true;
    });
    ASSERT_NE(group.AddTimer(1000, [capture] {}),
              RtTimerGroup::kInvalidTimerId);
  }
  EXPECT_TRUE(released);
}

TEST(RtTimerGroupTest, RemoveTimerWaitsForInFlightCallbackExternally) {
  std::promise<void> entered;
  std::atomic<bool> callback_finished{false};
  std::atomic<bool> once{false};
  RtTimerGroup group;

  const auto id = group.AddTimer(2000, [&]() {
    if (!once.exchange(true)) {
      entered.set_value();
      std::this_thread::sleep_for(60ms);
      callback_finished.store(true, std::memory_order_release);
    }
  });
  ASSERT_NE(id, RtTimerGroup::kInvalidTimerId);
  ASSERT_TRUE(group.Start());
  ASSERT_EQ(entered.get_future().wait_for(2s), std::future_status::ready);

  // External RemoveTimer must not return until the in-flight callback finishes.
  EXPECT_TRUE(group.RemoveTimer(id));
  EXPECT_TRUE(callback_finished.load(std::memory_order_acquire));
  group.Stop();
}

TEST(RtThreadConfigAndMlockTest, InvalidConfigsAndMlockSmoke) {
  RtThreadConfig bad_cpu;
  bad_cpu.cpu_affinity = {-1, 999999};
  EXPECT_FALSE(ApplyRtThreadConfig(bad_cpu));

  RtThreadConfig bad_policy;
  bad_policy.sched_policy = 9999;
  EXPECT_FALSE(ApplyRtThreadConfig(bad_policy));

  // LockProcessMemory must gracefully return true (with CAP_IPC_LOCK) or false
  // (without privilege) without crashing.
  const bool locked = LockProcessMemory(/*prefault_stack=*/true);
  (void)locked;
  SUCCEED();
}


TEST(RtTimerTest, RtMutexPriorityInheritanceAndMonotonicCondVar) {
  base::RtMutex mtx;
  base::RtConditionVariable cv;
#if defined(__linux__) && defined(PTHREAD_PRIO_INHERIT)
  EXPECT_TRUE(mtx.prio_inherit_enabled());
#endif
  bool ready = false;
  std::thread producer([&] {
    std::this_thread::sleep_for(2ms);
    {
      std::lock_guard<base::RtMutex> lk(mtx);
      ready = true;
    }
    cv.notify_one();
  });
  {
    std::unique_lock<base::RtMutex> lk(mtx);
    cv.wait(lk, [&] { return ready; });
  }
  EXPECT_TRUE(ready);
  producer.join();
}

TEST(RtTimerGroupTest, OneKhzLocklessExitAndConcurrentRemove) {
  RtTimerGroup group;
  std::atomic<uint64_t> count{0};
  std::promise<void> entered;
  auto entered_fut = entered.get_future();
  std::atomic<bool> hold_release{false};
  std::atomic<bool> signaled{false};

  const auto id = group.AddTimer(1000, [&] {
    const uint64_t c = count.fetch_add(1, std::memory_order_relaxed) + 1;
    if (c == 5 && !signaled.exchange(true)) {
      entered.set_value();
      while (!hold_release.load(std::memory_order_acquire)) {
        std::this_thread::yield();
      }
    }
  });
  ASSERT_NE(id, RtTimerGroup::kInvalidTimerId);
  ASSERT_TRUE(group.Start());
  ASSERT_EQ(entered_fut.wait_for(2s), std::future_status::ready);

  // External RemoveTimer must block until the in-flight callback exits via the
  // Dekker in_flight_id_ / remove_waiters_ handshake.
  std::atomic<bool> removed{false};
  std::thread remover([&] {
    EXPECT_TRUE(group.RemoveTimer(id));
    removed.store(true, std::memory_order_release);
  });
  std::this_thread::sleep_for(10ms);
  EXPECT_FALSE(removed.load(std::memory_order_acquire));
  hold_release.store(true, std::memory_order_release);
  remover.join();
  EXPECT_TRUE(removed.load(std::memory_order_acquire));
  group.Stop();
}

}  // namespace cyber
}  // namespace apollo
