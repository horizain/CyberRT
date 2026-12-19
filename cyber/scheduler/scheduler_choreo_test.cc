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

#include <chrono>
#include <future>
#include <memory>
#include <thread>

#include "gtest/gtest.h"

#include "cyber/common/global_data.h"
#include "cyber/cyber.h"
#include "cyber/scheduler/policy/choreography_context.h"
#include "cyber/scheduler/policy/classic_context.h"
#include "cyber/scheduler/policy/scheduler_choreography.h"
#include "cyber/scheduler/processor.h"
#include "cyber/scheduler/scheduler_factory.h"

namespace apollo {
namespace cyber {
namespace scheduler {

void func() {}

TEST(SchedulerChoreoTest, choreo) {
  auto processor = std::make_shared<Processor>();
  auto ctx = std::make_shared<ChoreographyContext>();
  processor->BindContext(ctx);

  std::shared_ptr<CRoutine> cr = std::make_shared<CRoutine>(func);
  auto task_id = GlobalData::RegisterTaskName("choreo");
  cr->set_id(task_id);
  EXPECT_TRUE(static_cast<ChoreographyContext*>(ctx.get())->Enqueue(cr));
  ctx->Shutdown();
}

TEST(SchedulerChoreoTest, DispatchPublishesFinalRouteAndRejectsDuplicates) {
  using namespace std::chrono_literals;
  using croutine::RoutineState;
  GlobalData::Instance()->SetProcessGroup("compute_sched_choreography");
  auto* sched = dynamic_cast<SchedulerChoreography*>(scheduler::Instance());
  ASSERT_NE(sched, nullptr);

  auto resumed = std::make_shared<std::promise<void>>();
  auto cr = std::make_shared<CRoutine>([resumed] {
    CRoutine::Yield(RoutineState::DATA_WAIT);
    resumed->set_value();
  });
  cr->set_name("sched_choreo_pool");
  cr->set_id(GlobalData::RegisterTaskName(cr->name()));
  cr->set_priority(MAX_PRIO);
  cr->set_group_name("unassigned");
  ASSERT_TRUE(sched->DispatchTask(cr));
  EXPECT_EQ(cr->priority(), MAX_PRIO - 1);
  EXPECT_EQ(cr->group_name(), DEFAULT_GROUP_NAME);

  // A configured name would overwrite both fields before the duplicate
  // check if the scheduler applied the route before accepting the id.
  auto pinned = std::make_shared<CRoutine>(func);
  pinned->set_name("velodyne_128_convert");
  pinned->set_id(cr->id());
  pinned->set_priority(3);
  EXPECT_FALSE(sched->DispatchTask(pinned));
  EXPECT_EQ(pinned->priority(), 3u);
  EXPECT_EQ(pinned->processor_id(), -1);
  pinned->set_id(GlobalData::RegisterTaskName(pinned->name()));
  ASSERT_TRUE(sched->DispatchTask(pinned));
  EXPECT_EQ(pinned->priority(), 11u);
  EXPECT_EQ(pinned->processor_id(), 0);

  const auto deadline = std::chrono::steady_clock::now() + 2s;
  while (cr->state() != RoutineState::DATA_WAIT &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::yield();
  }
  EXPECT_EQ(cr->state(), RoutineState::DATA_WAIT);
  EXPECT_TRUE(sched->NotifyTask(cr->id()));
  EXPECT_EQ(resumed->get_future().wait_for(2s), std::future_status::ready);
  EXPECT_TRUE(sched->RemoveTask(cr->name()));
  EXPECT_FALSE(sched->NotifyTask(cr->id()));
  EXPECT_TRUE(sched->RemoveTask(pinned->name()));
  scheduler::CleanUp();
}

}  // namespace scheduler
}  // namespace cyber
}  // namespace apollo
