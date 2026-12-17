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
#include "cyber/croutine/croutine.h"

#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "cyber/common/global_data.h"
#include "cyber/cyber.h"
#include "cyber/init.h"

namespace apollo {
namespace cyber {
namespace croutine {

void function() { CRoutine::Yield(RoutineState::IO_WAIT); }

TEST(Croutine, croutinetest) {
  apollo::cyber::Init("croutine_test");
  std::shared_ptr<CRoutine> cr = std::make_shared<CRoutine>(function);
  auto id = GlobalData::RegisterTaskName("croutine");
  cr->set_id(id);
  cr->set_name("croutine");
  cr->set_processor_id(0);
  cr->set_priority(1);
  cr->set_state(RoutineState::DATA_WAIT);
  EXPECT_EQ(cr->state(), RoutineState::DATA_WAIT);
  cr->Wake();
  EXPECT_EQ(cr->state(), RoutineState::READY);
  cr->UpdateState();
  EXPECT_EQ(cr->state(), RoutineState::READY);
  EXPECT_EQ(*(cr->GetMainStack()), nullptr);
  cr->Resume();
  EXPECT_NE(*(cr->GetMainStack()), nullptr);
  EXPECT_EQ(cr->state(), RoutineState::IO_WAIT);
  cr->Stop();
  EXPECT_EQ(cr->Resume(), RoutineState::FINISHED);
}

TEST(Croutine, CrossThreadResumeRefreshesTls) {
  if (!apollo::cyber::OK()) {
    ASSERT_TRUE(apollo::cyber::Init("croutine_test"));
  }

  constexpr int kRounds = 8;
  std::vector<CRoutine*> observed_routines;
  std::vector<char**> observed_main_stacks;
  observed_routines.reserve(kRounds);
  observed_main_stacks.reserve(kRounds);

  auto cr = std::make_shared<CRoutine>([&]() {
    for (int i = 0; i < kRounds; ++i) {
      observed_routines.push_back(CRoutine::GetCurrentRoutine());
      observed_main_stacks.push_back(CRoutine::GetMainStack());
      CRoutine::Yield(RoutineState::READY);
    }
  });

  std::mutex mtx;
  std::condition_variable cv;
  int turn = 0;  // 0..kRounds-1 for worker turns; kRounds finishes the routine.
  bool finished = false;
  std::vector<char**> worker_main_stacks(kRounds, nullptr);
  RoutineState final_state = RoutineState::READY;

  auto run_worker = [&](int worker_id) {
    char** const my_main_stack = CRoutine::GetMainStack();
    while (true) {
      std::unique_lock<std::mutex> lk(mtx);
      cv.wait(lk, [&] {
        return finished || (turn < kRounds && (turn % 2) == worker_id) ||
               (turn == kRounds && worker_id == 0);
      });
      if (finished) {
        return;
      }
      const int cur = turn;
      lk.unlock();

      if (cur < kRounds) {
        worker_main_stacks[cur] = my_main_stack;
        EXPECT_EQ(cr->Resume(), RoutineState::READY);
        {
          std::lock_guard<std::mutex> glk(mtx);
          ++turn;
        }
        cv.notify_all();
      } else {
        final_state = cr->Resume();
        {
          std::lock_guard<std::mutex> glk(mtx);
          finished = true;
        }
        cv.notify_all();
        return;
      }
    }
  };

  std::thread t0(run_worker, 0);
  std::thread t1(run_worker, 1);
  t0.join();
  t1.join();

  EXPECT_EQ(final_state, RoutineState::FINISHED);
  ASSERT_EQ(observed_routines.size(), static_cast<size_t>(kRounds));
  ASSERT_EQ(observed_main_stacks.size(), static_cast<size_t>(kRounds));
  // Two simultaneously live worker threads must have distinct TLS addresses.
  EXPECT_NE(worker_main_stacks[0], worker_main_stacks[1]);
  for (int i = 0; i < kRounds; ++i) {
    EXPECT_EQ(observed_routines[i], cr.get()) << "round " << i;
    EXPECT_EQ(observed_main_stacks[i], worker_main_stacks[i]) << "round " << i;
  }
}

}  // namespace croutine
}  // namespace cyber
}  // namespace apollo
