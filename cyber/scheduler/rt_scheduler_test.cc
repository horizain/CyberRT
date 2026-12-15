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

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "cyber/croutine/detail/routine_context.h"
#include "cyber/scheduler/common/pin_thread.h"
#include "cyber/scheduler/direct_executor.h"

namespace apollo {
namespace cyber {
namespace scheduler {

TEST(PinThreadTest, ParseCpusetValidAndInvalidWithoutExit) {
  std::vector<int> cpus;
  EXPECT_TRUE(ParseCpuset("0, 2-4, 7", &cpus));
  ASSERT_EQ(cpus.size(), 5U);
  EXPECT_EQ(cpus[0], 0);
  EXPECT_EQ(cpus[1], 2);
  EXPECT_EQ(cpus[2], 3);
  EXPECT_EQ(cpus[3], 4);
  EXPECT_EQ(cpus[4], 7);

  // Malformed input must NOT call exit(0); it returns false cleanly.
  std::vector<int> bad_cpus;
  EXPECT_FALSE(ParseCpuset("1-2-3,abc", &bad_cpus));
  EXPECT_TRUE(bad_cpus.empty());

  // Empty string is valid no-op.
  std::vector<int> empty_cpus;
  EXPECT_TRUE(ParseCpuset("   ", &empty_cpus));
  EXPECT_TRUE(empty_cpus.empty());
}

TEST(PinThreadTest, SetSchedAffinityChecksErrors) {
  std::atomic<bool> done{false};
  std::thread t([&]() {
    while (!done.load(std::memory_order_acquire)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  });

  EXPECT_TRUE(SetSchedAffinity(&t, {0}, "1to1", 0));
  EXPECT_FALSE(SetSchedAffinity(&t, {0}, "1to1", 5));

  done.store(true, std::memory_order_release);
  t.join();
}

TEST(RoutineContextTest, MmapStackAndGuardPage) {
  croutine::RoutineContext ctx;
  ASSERT_NE(ctx.stack, nullptr);
  ASSERT_NE(ctx.mmap_base, nullptr);
  EXPECT_EQ(ctx.stack_size, croutine::STACK_SIZE);
  EXPECT_TRUE(ctx.has_guard_page);
  EXPECT_GT(ctx.mmap_size, ctx.stack_size);

  croutine::RoutineContext small_ctx(128 * 1024);
  ASSERT_NE(small_ctx.stack, nullptr);
  EXPECT_EQ(small_ctx.stack_size, 128U * 1024U);
  EXPECT_TRUE(small_ctx.has_guard_page);
}

TEST(DirectExecutorTest, StacklessDispatchAndShutdown) {
  DirectExecutorConfig cfg;
  cfg.num_threads = 2;
  cfg.cpuset = "0";
  cfg.affinity = "range";
  DirectExecutor exec(cfg);

  constexpr int kTasks = 200;
  std::atomic<int> counter{0};
  for (int i = 0; i < kTasks; ++i) {
    ASSERT_TRUE(exec.Enqueue([&]() {
      counter.fetch_add(1, std::memory_order_relaxed);
    }));
  }

  for (int i = 0; i < 200 && counter.load() < kTasks; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  exec.Shutdown();
  EXPECT_EQ(counter.load(), kTasks);
  EXPECT_EQ(exec.executed_tasks(), static_cast<uint64_t>(kTasks));
  EXPECT_EQ(exec.dropped_tasks(), 0U);
}

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo
