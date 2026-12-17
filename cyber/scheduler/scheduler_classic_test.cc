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
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "cyber/scheduler/policy/scheduler_classic.h"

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
