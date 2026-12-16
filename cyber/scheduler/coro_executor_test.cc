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

#include "cyber/scheduler/coro_executor.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace apollo {
namespace cyber {
namespace scheduler {
namespace {

CoroTask<int> AddOne(int x) { co_return x + 1; }

CoroTask<int> ChainedSum(int depth) {
  int acc = 0;
  for (int i = 0; i < depth; ++i) {
    acc = co_await AddOne(acc);
  }
  co_return acc;
}

CoroTask<void> VoidThrower() {
  throw std::runtime_error("coro_boom");
  co_return;
}

CoroTask<int> IntThrower() {
  throw std::runtime_error("int_coro_boom");
  co_return 0;
}

CoroTask<int> AwaitEmptyIntTask() {
  CoroTask<int> empty;
  co_return co_await std::move(empty);
}

CoroTask<void> AwaitEmptyVoidTask() {
  CoroTask<void> empty;
  co_await std::move(empty);
}

CoroTask<void> SelfShutdownTask(CoroExecutor* exec) {
  exec->Shutdown();
  co_return;
}

CoroTask<bool> SleepForTask(CoroExecutor* exec, std::chrono::milliseconds dur) {
  co_return co_await exec->SleepFor(dur);
}

CoroTask<bool> CancelableSleepTask(CoroExecutor* exec) {
  co_return co_await exec->SleepFor(std::chrono::seconds(30));
}

CoroTask<void> ChannelConsumerTask(AsyncChannel<int>* ch,
                                   std::atomic<int>* consumed_count,
                                   std::atomic<int64_t>* consumed_sum) {
  while (auto v = co_await ch->PopAsync()) {
    consumed_count->fetch_add(1, std::memory_order_relaxed);
    consumed_sum->fetch_add(*v, std::memory_order_relaxed);
  }
  co_return;
}

CoroTask<void> ChannelProducerTask(AsyncChannel<int>* ch, int producer_id,
                                   int items_per_producer) {
  for (int i = 1; i <= items_per_producer; ++i) {
    const bool ok = co_await ch->PushAsync(producer_id * items_per_producer + i);
    EXPECT_TRUE(ok);
  }
  co_return;
}

CoroTask<bool> PushOneTask(AsyncChannel<int>* ch, int val) {
  co_return co_await ch->PushAsync(val);
}

CoroTask<std::optional<int>> PopOneTask(AsyncChannel<int>* ch) {
  co_return co_await ch->PopAsync();
}

CoroTask<std::unique_ptr<int>> MoveOnlyRoundtripTask(
    AsyncChannel<std::unique_ptr<int>>* ch, int val) {
  EXPECT_TRUE(co_await ch->PushAsync(std::make_unique<int>(val)));
  auto out = co_await ch->PopAsync();
  co_return out ? std::move(*out) : nullptr;
}

CoroTask<void> YieldLoopTask(CoroExecutor* exec, int yields,
                             std::atomic<int>* total_steps) {
  for (int y = 0; y < yields; ++y) {
    co_await exec->Yield();
    total_steps->fetch_add(1, std::memory_order_relaxed);
  }
  co_return;
}

TEST(CoroExecutorTest, BasicTaskCompositionNullGuardsAndSelfShutdown) {
  CoroExecutorConfig cfg;
  cfg.num_threads = 2;
  CoroExecutor exec(cfg);

  // 20,000 chained co_awaits would overflow a normal stack without symmetric
  // transfer; with O(1) symmetric transfer it completes cleanly.
  EXPECT_EQ(exec.SyncWait(ChainedSum(20000)), 20000);
  // active_tasks() must already be 0 as soon as SyncWait returns.
  EXPECT_EQ(exec.active_tasks(), 0u);

  // Exception propagation across both void and non-void CoroTask.
  EXPECT_THROW(exec.SyncWait(VoidThrower()), std::runtime_error);
  EXPECT_THROW(exec.SyncWait(IntThrower()), std::runtime_error);

  // Awaiting default-constructed empty CoroTask throws logic_error (no UB).
  EXPECT_THROW(exec.SyncWait(AwaitEmptyIntTask()), std::logic_error);
  EXPECT_THROW(exec.SyncWait(AwaitEmptyVoidTask()), std::logic_error);

  // Calling Shutdown() from inside a worker coroutine fails fast.
  EXPECT_THROW(exec.SyncWait(SelfShutdownTask(&exec)), std::logic_error);

  // Empty CoroTask fails fast via future exception without crashing.
  CoroTask<int> empty;
  EXPECT_THROW(exec.Spawn(std::move(empty)).get(), std::invalid_argument);

  exec.Shutdown();
  // Spawning after Shutdown fails cleanly via future exception.
  EXPECT_THROW(exec.Spawn(AddOne(1)).get(), std::runtime_error);
}

TEST(CoroExecutorTest, NonBlockingSleepOrderingAndZeroNegativeDurations) {
  // Single worker thread runs 32 concurrent 40ms sleeps + zero/negative sleep.
  CoroExecutorConfig cfg;
  cfg.num_threads = 1;
  CoroExecutor exec(cfg);

  // Zero and negative durations take the immediate fast path.
  EXPECT_TRUE(exec.SyncWait(SleepForTask(&exec, std::chrono::milliseconds(0))));
  EXPECT_TRUE(
      exec.SyncWait(SleepForTask(&exec, std::chrono::milliseconds(-10))));

  constexpr int kNumTasks = 32;
  const auto t0 = std::chrono::steady_clock::now();
  std::vector<std::future<bool>> futs;
  futs.reserve(kNumTasks);
  for (int i = 0; i < kNumTasks; ++i) {
    futs.push_back(
        exec.Spawn(SleepForTask(&exec, std::chrono::milliseconds(40))));
  }
  for (auto& f : futs) {
    EXPECT_TRUE(f.get());
  }
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0)
          .count();
  EXPECT_LT(elapsed_ms, 1000)
      << "32 concurrent 40ms sleeps should not serialize on 1 worker";

  // Out-of-order timer insertion: a 15ms timer scheduled AFTER a 30s timer
  // must wake promptly without waiting for the 30s deadline.
  auto long_fut = exec.Spawn(CancelableSleepTask(&exec));
  while (exec.pending_timers() < 1) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  const auto t_short = std::chrono::steady_clock::now();
  EXPECT_TRUE(
      exec.SyncWait(SleepForTask(&exec, std::chrono::milliseconds(15))));
  const auto short_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t_short)
          .count();
  EXPECT_LT(short_ms, 1000);

  exec.Shutdown();
  EXPECT_FALSE(long_fut.get());
}

TEST(CoroExecutorTest, ShutdownCancelsPendingSleepsDeterministically) {
  CoroExecutorConfig cfg;
  cfg.num_threads = 2;
  CoroExecutor exec(cfg);

  auto fut = exec.Spawn(CancelableSleepTask(&exec));
  // Deterministically wait until the timer is actually enqueued in timer_heap_.
  while (exec.pending_timers() < 1) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }

  const auto t0 = std::chrono::steady_clock::now();
  exec.Shutdown();
  const auto shut_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - t0)
          .count();
  EXPECT_LT(shut_ms, 2000);
  EXPECT_FALSE(fut.get());
}

TEST(CoroExecutorTest, AsyncChannelBackpressureTryApisMoveOnlyAndCloseSenders) {
  CoroExecutorConfig cfg;
  cfg.num_threads = 4;
  CoroExecutor exec(cfg);

  // 1. MPMC backpressure through capacity-4 channel.
  AsyncChannel<int> ch(&exec, 4);
  constexpr int kProducers = 4;
  constexpr int kItemsPerProducer = 500;
  constexpr int kTotalItems = kProducers * kItemsPerProducer;
  std::atomic<int> consumed_count{0};
  std::atomic<int64_t> consumed_sum{0};

  std::vector<std::future<void>> consumers;
  for (int c = 0; c < 2; ++c) {
    consumers.push_back(
        exec.Spawn(ChannelConsumerTask(&ch, &consumed_count, &consumed_sum)));
  }
  std::vector<std::future<void>> producers;
  for (int p = 0; p < kProducers; ++p) {
    producers.push_back(
        exec.Spawn(ChannelProducerTask(&ch, p, kItemsPerProducer)));
  }
  for (auto& pf : producers) pf.get();
  ch.Close();
  for (auto& cf : consumers) cf.get();

  EXPECT_EQ(consumed_count.load(), kTotalItems);
  const int64_t expected_sum =
      static_cast<int64_t>(kTotalItems) * (kTotalItems + 1) / 2;
  EXPECT_EQ(consumed_sum.load(), expected_sum);

  EXPECT_FALSE(ch.TryPush(42));
  EXPECT_FALSE(exec.SyncWait(PushOneTask(&ch, 99)));
  EXPECT_EQ(exec.SyncWait(PopOneTask(&ch)), std::nullopt);

  // 2. TryPush / TryPop + Close() waking suspended senders on a full channel.
  AsyncChannel<int> tiny(&exec, 1);
  EXPECT_EQ(tiny.TryPop(), std::nullopt);
  EXPECT_TRUE(tiny.TryPush(10));
  EXPECT_FALSE(tiny.TryPush(20));  // full

  // Spawn two senders that suspend on the full channel; TryPop wakes one,
  // Close() wakes the other with false.
  auto sender1 = exec.Spawn(PushOneTask(&tiny, 20));
  auto sender2 = exec.Spawn(PushOneTask(&tiny, 30));
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  auto popped = tiny.TryPop();
  ASSERT_TRUE(popped.has_value());
  EXPECT_EQ(*popped, 10);
  // Wait for whichever sender got promoted into buffer_, then close to wake the
  // remaining suspended sender with false.
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  tiny.Close();
  const bool r1 = sender1.get();
  const bool r2 = sender2.get();
  EXPECT_TRUE(r1 != r2);  // exactly one succeeded, one woken with false
  // Remaining buffered item can still be drained after Close().
  auto drained = tiny.TryPop();
  ASSERT_TRUE(drained.has_value());
  EXPECT_TRUE(*drained == 20 || *drained == 30);
  EXPECT_EQ(tiny.TryPop(), std::nullopt);

  // 3. Move-only payload (std::unique_ptr<int>) through AsyncChannel & CoroTask.
  AsyncChannel<std::unique_ptr<int>> ptr_ch(&exec, 2);
  auto out_ptr = exec.SyncWait(MoveOnlyRoundtripTask(&ptr_ch, 12345));
  ASSERT_NE(out_ptr, nullptr);
  EXPECT_EQ(*out_ptr, 12345);
}

TEST(CoroExecutorTest, HighThroughputYieldAndBoundedScheduleDropMetric) {
  CoroExecutorConfig cfg;
  cfg.num_threads = 4;
  cfg.cpuset = "0-3";
  CoroExecutor exec(cfg);

  constexpr int kTasks = 200;
  constexpr int kYieldsPerTask = 20;
  std::atomic<int> total_steps{0};

  std::vector<std::future<void>> futs;
  futs.reserve(kTasks);
  for (int i = 0; i < kTasks; ++i) {
    futs.push_back(
        exec.Spawn(YieldLoopTask(&exec, kYieldsPerTask, &total_steps)));
  }
  for (auto& f : futs) {
    f.get();
  }
  EXPECT_EQ(total_steps.load(), kTasks * kYieldsPerTask);
  EXPECT_GE(exec.executed_resumes(),
            static_cast<uint64_t>(kTasks * (kYieldsPerTask + 1)));
  EXPECT_EQ(exec.dropped_schedules(), 0u);

  // Verify Schedule() rejects null handles and drops after Shutdown().
  EXPECT_FALSE(exec.Schedule(std::coroutine_handle<>{}));
  exec.Shutdown();
  EXPECT_FALSE(exec.Schedule(std::noop_coroutine()));
  EXPECT_GE(exec.dropped_schedules(), 1u);
}

}  // namespace
}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo
