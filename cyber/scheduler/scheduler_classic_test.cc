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

#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

#include "cyber/scheduler/policy/scheduler_classic.h"
#include "cyber/scheduler/policy/classic_context.h"
#include "cyber/scheduler/policy/choreography_context.h"
#include "cyber/scheduler/processor.h"

#include "gtest/gtest.h"

#include "cyber/base/for_each.h"
#include "cyber/common/global_data.h"
#include "cyber/cyber.h"
#include "cyber/scheduler/scheduler_factory.h"
#include "cyber/task/task.h"

namespace apollo {
namespace cyber {
namespace scheduler {

void func() {}

class SchedulerClassicTestAccess {
 public:
  static const InnerThread* FindInnerThreadConf(const Scheduler& sched,
                                                const std::string& name) {
    return sched.FindInnerThreadConf(name);
  }
};

bool RunScenario(const std::string& scenario) {
  GlobalData::Instance()->SetProcessGroup(scenario);
  if (!cyber::Init("scheduler_classic_scenario")) {
    return false;
  }
  auto* sched = dynamic_cast<SchedulerClassic*>(scheduler::Instance());
  bool ok = sched != nullptr;
  if (ok) {
    std::shared_ptr<CRoutine> cr = std::make_shared<CRoutine>(func);
    auto task_name = "scenario_" + scenario;
    cr->set_id(GlobalData::RegisterTaskName(task_name));
    cr->set_name(task_name);
    ok = sched->DispatchTask(cr) && sched->RemoveTask(task_name);
  }
  cyber::Clear();
  return ok;
}

TEST(SchedulerClassicTest, classic) {
  auto finished = std::make_shared<std::atomic<int>>(0);
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(8);

  // test single routine
  auto future = Async([finished]() {
    cyber::SleepFor(std::chrono::milliseconds(1));
    finished->fetch_add(1);
    AINFO << "Finish task: single";
  });
  ASSERT_EQ(future.wait_until(deadline), std::future_status::ready);
  future.get();
  EXPECT_EQ(finished->load(), 1);

  // test multiple routine
  std::vector<std::future<void>> res;
  res.reserve(20);
  FOR_EACH(i, 0, 20) {
    res.emplace_back(Async([finished]() {
      cyber::Yield();
      finished->fetch_add(1);
    }));
    AINFO << "Finish task: " << i;
  }
  for (auto& future : res) {
    ASSERT_EQ(future.wait_until(deadline), std::future_status::ready);
    future.get();
  }
  EXPECT_EQ(finished->load(), 21);
}

TEST(SchedulerClassicTest, sched_classic) {
  // example_sched_classic.conf was loaded by Init before the singleton existed.
  ASSERT_EQ(GlobalData::Instance()->ProcessGroup(), "example_sched_classic");
  auto sched1 = dynamic_cast<SchedulerClassic*>(scheduler::Instance());
  ASSERT_NE(sched1, nullptr);

  const InnerThread* shm_disp =
      SchedulerClassicTestAccess::FindInnerThreadConf(*sched1, "shm_disp");
  ASSERT_NE(shm_disp, nullptr);
  EXPECT_EQ(shm_disp->policy(), "SCHED_RR");
  EXPECT_EQ(shm_disp->prio(), 1);
  EXPECT_TRUE(shm_disp->cpuset().empty());
  EXPECT_EQ(SchedulerClassicTestAccess::FindInnerThreadConf(*sched1, "missing"),
            nullptr);

  std::shared_ptr<CRoutine> cr = std::make_shared<CRoutine>(func);
  auto task_id = GlobalData::RegisterTaskName("ABC");
  cr->set_id(task_id);
  cr->set_name("ABC");
  EXPECT_TRUE(sched1->DispatchTask(cr));
  // dispatch the same task
  EXPECT_FALSE(sched1->DispatchTask(cr));
  EXPECT_TRUE(sched1->RemoveTask("ABC"));

  std::shared_ptr<CRoutine> cr1 = std::make_shared<CRoutine>(func);
  cr1->set_id(GlobalData::RegisterTaskName("xxxxxx"));
  cr1->set_name("xxxxxx");
  EXPECT_TRUE(sched1->DispatchTask(cr1));

  std::mutex mtx;
  std::condition_variable cv;
  bool started = false;
  bool release = false;
  std::thread t([&]() {
    std::unique_lock<std::mutex> lock(mtx);
    started = true;
    cv.notify_one();
    cv.wait(lock, [&]() { return release; });
  });
  {
    std::unique_lock<std::mutex> lock(mtx);
    cv.wait(lock, [&]() { return started; });
  }
  sched1->SetInnerThreadAttr("shm_disp", &t);
  ASSERT_TRUE(t.joinable());
  {
    std::lock_guard<std::mutex> lock(mtx);
    release = true;
  }
  cv.notify_one();
  if (t.joinable()) {
    t.join();
  }
}

namespace {
using namespace std::chrono_literals;

template <typename Context>
void RemoveFrom(Context& ctx, const std::shared_ptr<CRoutine>& task) {
  if constexpr (std::is_same_v<Context, ClassicContext>) {
    EXPECT_TRUE(ctx.RemoveCRoutine(task));
  } else {
    EXPECT_TRUE(ctx.RemoveCRoutine(task->id()));
  }
}

template <typename Context>
void CheckSleepAndInsertion(std::shared_ptr<Context> ctx,
                            const std::string& group) {
  std::promise<void> parked, done;
  auto started = parked.get_future();
  auto finished = done.get_future();
  std::chrono::steady_clock::duration elapsed{};
  auto sleeper = std::make_shared<CRoutine>([&] {
    parked.set_value();
    cyber::SleepFor(2s);
  });
  auto short_task = std::make_shared<CRoutine>([&] {
    const auto begin = std::chrono::steady_clock::now();
    cyber::SleepFor(2ms);
    elapsed = std::chrono::steady_clock::now() - begin;
    done.set_value();
  });
  sleeper->set_priority(15);
  sleeper->set_id(1);
  sleeper->set_group_name(group);
  short_task->set_priority(2);
  short_task->set_id(2);
  short_task->set_group_name(group);
  ctx->Enqueue(sleeper);
  Processor worker;
  worker.BindContext(ctx);
  EXPECT_EQ(started.wait_for(500ms), std::future_status::ready);
  std::this_thread::sleep_for(10ms);
  // Insertion must wake a parked worker. Once the short task yields there
  // are no more external notifications to cover up a one-second idle wait.
  ctx->Enqueue(short_task);
  const auto status = finished.wait_for(500ms);
  worker.Stop();
  RemoveFrom(*ctx, sleeper);
  RemoveFrom(*ctx, short_task);
  ASSERT_EQ(status, std::future_status::ready);
  EXPECT_GE(elapsed, 2ms);
  EXPECT_LT(elapsed, 500ms);
}

template <typename Context>
void CheckRotation(Context& ctx, const std::string& group) {
  std::vector<std::shared_ptr<CRoutine>> tasks;
  for (int i = 0; i < 4; ++i) {
    auto task = std::make_shared<CRoutine>([] {
      for (int j = 0; j < 10; ++j) CRoutine::Yield(croutine::RoutineState::READY);
    });
    task->set_id(i + 1);
    task->set_group_name(group);
    task->set_priority(i == 0 ? 1 : 7);
    ctx.Enqueue(task);
    tasks.push_back(task);
  }
  // Each yielded peer runs once per turn. The lower priority stays pending.
  for (int i = 0; i < 9; ++i) {
    auto next = ctx.NextRoutine();
    ASSERT_TRUE(next);
    EXPECT_EQ(next->id(), 2 + i % 3);
    next->Resume();
    next->Release();
  }
  RemoveFrom(ctx, tasks[2]);
  for (int i = 0; i < 4; ++i) {
    auto next = ctx.NextRoutine();
    ASSERT_TRUE(next);
    EXPECT_EQ(next->id(), i % 2 == 0 ? 2 : 4);
    next->Release();
  }
  RemoveFrom(ctx, tasks[1]);
  RemoveFrom(ctx, tasks[3]);
  auto last = ctx.NextRoutine();
  ASSERT_TRUE(last);
  EXPECT_EQ(last->id(), 1);
  last->Release();
  RemoveFrom(ctx, tasks[0]);
  EXPECT_EQ(ctx.NextRoutine(), nullptr);
}
}  // namespace

TEST(SchedulerClassicTest, BothPoliciesWakeForEarliestSleepAndNewWork) {
  const std::string group = "classic_deadline";
  CheckSleepAndInsertion(std::make_shared<ClassicContext>(group), group);
  CheckSleepAndInsertion(std::make_shared<ChoreographyContext>(), "choreo");
}

TEST(SchedulerClassicTest, BothPoliciesRotateOnlyWithinPriority) {
  ClassicContext classic("classic_rotate");
  CheckRotation(classic, "classic_rotate");
  ChoreographyContext choreo;
  CheckRotation(choreo, "choreo");
}

TEST(SchedulerClassicTest, ClassicSharesRotationAcrossWorkersAndErasure) {
  const std::string group = "classic_shared_rotation";
  ClassicContext first(group), second(group);
  std::vector<std::shared_ptr<CRoutine>> tasks;
  for (int id = 1; id <= 4; ++id) {
    auto task = std::make_shared<CRoutine>(func);
    task->set_group_name(group);
    task->set_id(id);
    first.Enqueue(task);
    tasks.push_back(task);
  }
  auto take = [](ClassicContext& ctx, uint64_t expected) {
    auto cr = ctx.NextRoutine();
    ASSERT_TRUE(cr);
    EXPECT_EQ(cr->id(), expected);
    cr->Release();
  };
  take(first, 1);
  take(second, 2);
  RemoveFrom(first, tasks[0]);
  take(first, 3);
  take(second, 4);
  take(first, 2);
  for (size_t i = 1; i < tasks.size(); ++i) RemoveFrom(first, tasks[i]);
}

TEST(SchedulerClassicTest, ClassicCoalescesBurstsWithoutStealingWakeups) {
  const std::string group = "classic_scan_notify";
  ClassicContext first(group), second(group);
  ASSERT_FALSE(first.NextRoutine());
  ASSERT_FALSE(second.NextRoutine());
  for (int i = 0; i < 10000; ++i) ClassicContext::Notify(group);
  const auto start = std::chrono::steady_clock::now();
  first.Wait();
  EXPECT_EQ(ClassicContext::notify_grp_.at(group), 0);
  // A peer drained the burst between our scan and wait. We still have to
  // rescan, since several different routines may have become ready.
  second.Wait();
  EXPECT_LT(std::chrono::steady_clock::now() - start, 500ms);
}

TEST(SchedulerClassicTest, ClassicSleepHandoffWithOutstandingWork) {
  const std::string group = "classic_sleep_handoff";
  ClassicContext owner(group), busy(group), idle(group);
  auto sleeper = std::make_shared<CRoutine>([] { cyber::SleepFor(5ms); });
  sleeper->set_group_name(group);
  owner.Enqueue(sleeper);
  owner.Wait();  // Consume the initial enqueue before simulating the race.
  auto held = owner.NextRoutine();
  ASSERT_EQ(held, sleeper);
  // Both workers scan while the sleeper is still owned. One notification
  // is already owed to the worker taking the new high-priority task.
  EXPECT_FALSE(busy.NextRoutine());
  EXPECT_FALSE(idle.NextRoutine());
  auto work = std::make_shared<CRoutine>(func);
  work->set_group_name(group);
  work->set_id(1);
  work->set_priority(5);
  owner.Enqueue(work);
  EXPECT_EQ(held->Resume(), croutine::RoutineState::SLEEP);
  held->Release();
  owner.OnSleep();
  busy.Wait();
  auto long_task = busy.NextRoutine();
  ASSERT_EQ(long_task, work);
  const auto start = std::chrono::steady_clock::now();
  idle.Wait();
  auto ready = idle.NextRoutine();
  if (!ready) {
    idle.Wait();
    ready = idle.NextRoutine();
  }
  EXPECT_EQ(ready, sleeper);
  EXPECT_LT(std::chrono::steady_clock::now() - start, 500ms);
  if (ready) ready->Release();
  long_task->Release();
  RemoveFrom(owner, work);
  RemoveFrom(owner, sleeper);
}

TEST(SchedulerClassicTest, ClassicRechecksEventsReceivedBeforeYield) {
  using croutine::RoutineState;
  for (auto state : {RoutineState::DATA_WAIT, RoutineState::IO_WAIT}) {
    const std::string group = state == RoutineState::DATA_WAIT
                                  ? "classic_data_handoff"
                                  : "classic_io_handoff";
    auto owner = std::make_shared<ClassicContext>(group);
    ClassicContext idle(group);
    std::promise<void> armed, yield, busy, release;
    auto task = std::make_shared<CRoutine>([&] {
      CRoutine::GetCurrentRoutine()->set_state(state);
      armed.set_value();
      yield.get_future().wait_for(3s);
      CRoutine::Yield();
    });
    auto work = std::make_shared<CRoutine>([&] {
      busy.set_value();
      release.get_future().wait_for(3s);
    });
    task->set_group_name(group);
    work->set_group_name(group);
    work->set_id(1);
    work->set_priority(5);
    ASSERT_TRUE(work->Acquire());
    for (const auto& cr : {task, work}) {
      owner->Enqueue(cr);
      idle.Wait();
    }
    Processor worker;
    worker.BindContext(owner);
    EXPECT_EQ(armed.get_future().wait_for(500ms), std::future_status::ready);
    // Simulate a peer consuming the event while the task still owns its stack.
    task->SetUpdateFlag();
    ClassicContext::Notify(group);
    idle.Wait();
    EXPECT_FALSE(idle.NextRoutine());
    work->Release();
    yield.set_value();
    EXPECT_EQ(busy.get_future().wait_for(500ms), std::future_status::ready);
    const auto start = std::chrono::steady_clock::now();
    idle.Wait();
    EXPECT_LT(std::chrono::steady_clock::now() - start, 500ms);
    auto ready = idle.NextRoutine();
    EXPECT_EQ(ready, task);
    if (ready) ready->Release();
    release.set_value();
    worker.Stop();
    RemoveFrom(idle, task);
    RemoveFrom(idle, work);
  }
}

TEST(SchedulerClassicTest, ClassicTracksSleepDuringOverlappingScans) {
  const std::string group = "classic_overlap";
  ClassicContext owner(group), idle(group);
  auto task = std::make_shared<CRoutine>([] { cyber::SleepFor(30ms); });
  task->set_group_name(group);
  owner.Enqueue(task);
  owner.Wait();
  auto held = owner.NextRoutine();
  ASSERT_EQ(held, task);
  EXPECT_EQ(held->Resume(), croutine::RoutineState::SLEEP);
  // A peer inspecting the sleeper can still hold its stack when our scan
  // reaches it. Releasing a scan does not send another notification.
  EXPECT_FALSE(idle.NextRoutine());
  held->Release();
  const auto start = std::chrono::steady_clock::now();
  idle.Wait();
  EXPECT_LT(std::chrono::steady_clock::now() - start, 500ms);
  auto ready = idle.NextRoutine();
  EXPECT_EQ(ready, task);
  if (ready) ready->Release();
  RemoveFrom(owner, task);
}

TEST(SchedulerClassicTest, ChoreographyWaitIgnoresAlreadyScannedEnqueue) {
  ChoreographyContext ctx;
  auto task = std::make_shared<CRoutine>([] { cyber::SleepFor(30ms); });
  ctx.Enqueue(task);
  auto next = ctx.NextRoutine();
  ASSERT_EQ(next, task);
  EXPECT_EQ(next->Resume(), croutine::RoutineState::SLEEP);
  next->Release();
  ASSERT_FALSE(ctx.NextRoutine());
  ctx.Wait();
  next = ctx.NextRoutine();
  EXPECT_EQ(next, task);
  if (next) next->Release();
  RemoveFrom(ctx, task);
}

TEST(SchedulerClassicTest, classic_context_group_notify_shutdown) {
  const std::string group = "classic_context_group_notify_shutdown_grp";

  ClassicContext::Notify(group);
  ClassicContext ctx(group);
  auto count_it = ClassicContext::notify_grp_.find(group);
  ASSERT_NE(count_it, ClassicContext::notify_grp_.end());
  EXPECT_EQ(count_it->second, 1);

  ctx.Wait();
  EXPECT_EQ(ClassicContext::notify_grp_.at(group), 0);

  ClassicContext shutdown_ctx(group);
  shutdown_ctx.Shutdown();
  EXPECT_EQ(ClassicContext::notify_grp_.at(group), 0);

  ClassicContext::Notify(group);
  shutdown_ctx.Wait();
  EXPECT_EQ(ClassicContext::notify_grp_.at(group), 1);

  ClassicContext consumer(group);
  consumer.Wait();
  EXPECT_EQ(ClassicContext::notify_grp_.at(group), 0);
}

TEST(SchedulerClassicTest, classic_context_concurrent_group_paths) {
  constexpr int kThreads = 4;
  constexpr int kIters = 64;
  const std::string shared_group = "classic_context_stress_shared_grp";
  ClassicContext shared_ctx(shared_group);
  std::atomic<int> failures{0};
  std::vector<std::thread> threads;
  threads.reserve(kThreads);

  for (int t = 0; t < kThreads; ++t) {
    threads.emplace_back([t, &shared_group, &failures]() {
      for (int i = 0; i < kIters; ++i) {
        ClassicContext same_group_ctx(shared_group);
        ClassicContext::Notify(shared_group);

        const std::string group =
            "classic_context_stress_grp_" + std::to_string(t) + "_" +
            std::to_string(i);
        ClassicContext ctx(group);
        ClassicContext::Notify(group);
        ctx.Wait();

        auto cr = std::make_shared<CRoutine>(func);
        cr->set_id(static_cast<uint64_t>(t) * kIters + i + 1);
        cr->set_name("stress_cr_" + std::to_string(t) + "_" +
                     std::to_string(i));
        cr->set_group_name(group);
        cr->set_priority(static_cast<uint32_t>(i % MAX_PRIO));
        ClassicContext::Enqueue(cr);
        if (!ClassicContext::RemoveCRoutine(cr)) {
          failures.fetch_add(1);
        }
        same_group_ctx.Shutdown();
      }
    });
  }
  for (auto& thread : threads) {
    thread.join();
  }

  EXPECT_EQ(failures.load(), 0);
  const int total_notifications = kThreads * kIters;
  auto shared_count_it = ClassicContext::notify_grp_.find(shared_group);
  ASSERT_NE(shared_count_it, ClassicContext::notify_grp_.end());
  ASSERT_EQ(shared_count_it->second, total_notifications);
  for (int i = 0; i < total_notifications; ++i) {
    ASSERT_GT(ClassicContext::notify_grp_.at(shared_group), 0);
    shared_ctx.Wait();
  }
  EXPECT_EQ(ClassicContext::notify_grp_.at(shared_group), 0);

  for (int t = 0; t < kThreads; ++t) {
    for (int i = 0; i < kIters; ++i) {
      const std::string group =
          "classic_context_stress_grp_" + std::to_string(t) + "_" +
          std::to_string(i);
      auto grp_it = ClassicContext::cr_group_.find(group);
      ASSERT_NE(grp_it, ClassicContext::cr_group_.end());
      EXPECT_TRUE(
          grp_it->second.at(static_cast<uint32_t>(i % MAX_PRIO)).empty());
    }
  }
}

TEST(SchedulerClassicTest, config_variants_in_subprocess) {
  auto run_scenario = [](const char* scenario) {
    pid_t pid = fork();
    if (pid == 0) {
      execl("/proc/self/exe", "scheduler_classic_test",
            "--scheduler-scenario", scenario, static_cast<char*>(nullptr));
      _exit(127);
    }
    if (pid < 0) {
      return -1;
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) {
      return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  };

  EXPECT_EQ(0, run_scenario("not_exist_sched"));
  EXPECT_EQ(0, run_scenario("dreamview_sched"));
}

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo

int main(int argc, char** argv) {
  if (argc == 3 && std::string(argv[1]) == "--scheduler-scenario") {
    return apollo::cyber::scheduler::RunScenario(argv[2]) ? 0 : 1;
  }
  testing::InitGoogleTest(&argc, argv);
  apollo::cyber::common::GlobalData::Instance()->SetProcessGroup(
      "example_sched_classic");
  apollo::cyber::Init(argv[0]);
  auto res = RUN_ALL_TESTS();
  apollo::cyber::Clear();
  return res;
}
