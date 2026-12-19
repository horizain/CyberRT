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

#include <array>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "cyber/common/global_data.h"
#include "cyber/croutine/routine_factory.h"
#include "cyber/cyber.h"
#include "cyber/data/data_dispatcher.h"
#include "cyber/init.h"

namespace apollo {
namespace cyber {
namespace croutine {

void function() { CRoutine::Yield(RoutineState::IO_WAIT); }

namespace {
struct RoutineFactoryTestMessage {
  int value = 0;
};

template <typename... Inputs>
void VerifyRoutineFactoryReleases(const char* prefix, bool drain) {
  constexpr size_t kCount = sizeof...(Inputs);
  static_assert(kCount >= 1 && kCount <= 4);
  using Msg = RoutineFactoryTestMessage;
  std::array<uint64_t, kCount> channels{};
  std::array<std::weak_ptr<Msg>, kCount> weaks{};
  for (size_t i = 0; i < kCount; ++i) {
    channels[i] = std::hash<std::string>{}(
        std::string(prefix) + (drain ? "_w" : "_i") + std::to_string(i));
  }
  int calls = 0, sum = 0;
  RoutineState first = RoutineState::FINISHED;
  RoutineState second = RoutineState::FINISHED;
  {
    std::shared_ptr<data::DataVisitor<Inputs...>> dv;
    if constexpr (kCount == 1) {
      dv = std::make_shared<data::DataVisitor<Inputs...>>(channels[0], 1);
    } else {
      std::vector<data::VisitorConfig> configs;
      for (auto ch : channels) {
        configs.emplace_back(ch, 1);
      }
      dv = std::make_shared<data::DataVisitor<Inputs...>>(configs);
    }
    std::array<std::shared_ptr<Msg>, kCount> msgs;
    for (size_t i = 0; i < kCount; ++i) {
      msgs[i] = std::make_shared<Msg>();
      msgs[i]->value = static_cast<int>(i + 1);
      weaks[i] = msgs[i];
    }
    auto dispatcher = data::DataDispatcher<Msg>::Instance();
    for (size_t i = 1; i < kCount; ++i) {
      EXPECT_TRUE(dispatcher->HasBuffers(channels[i]));
      // Secondary channels have no notifier; Dispatch still fills the buffer.
      dispatcher->Dispatch(channels[i], msgs[i]);
    }
    EXPECT_TRUE(dispatcher->Dispatch(channels[0], msgs[0]));
    auto factory = CreateRoutineFactory<Inputs...>(
        [&](const auto&... fetched) {
          ++calls;
          sum += (0 + ... + (fetched ? fetched->value : 0));
        },
        dv);
    auto cr = std::make_shared<CRoutine>(factory.create_routine());
    std::thread worker([&]() {
      first = cr->Resume();
      if (drain) {
        second = cr->Resume();
      }
    });
    worker.join();
  }
  EXPECT_EQ(first, RoutineState::READY);
  EXPECT_EQ(calls, 1);
  EXPECT_EQ(sum, static_cast<int>(kCount * (kCount + 1) / 2));
  if (drain) {
    EXPECT_EQ(second, RoutineState::DATA_WAIT);
  }
  for (const auto& weak : weaks) {
    EXPECT_TRUE(weak.expired());
  }
}
}  // namespace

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

TEST(Croutine, RoutineFactoryReleasesInputsBeforeYield) {
  if (!apollo::cyber::OK()) {
    ASSERT_TRUE(apollo::cyber::Init("croutine_test"));
  }
  using Msg = RoutineFactoryTestMessage;
  VerifyRoutineFactoryReleases<Msg>("/cr_factory_1", false);
  VerifyRoutineFactoryReleases<Msg>("/cr_factory_1", true);
  VerifyRoutineFactoryReleases<Msg, Msg>("/cr_factory_2", false);
  VerifyRoutineFactoryReleases<Msg, Msg>("/cr_factory_2", true);
  VerifyRoutineFactoryReleases<Msg, Msg, Msg>("/cr_factory_3", false);
  VerifyRoutineFactoryReleases<Msg, Msg, Msg>("/cr_factory_3", true);
  VerifyRoutineFactoryReleases<Msg, Msg, Msg, Msg>("/cr_factory_4", false);
  VerifyRoutineFactoryReleases<Msg, Msg, Msg, Msg>("/cr_factory_4", true);
}

TEST(Croutine, StackPrefaultEnvToggleAndGuardPagePreserved) {
  const char* prev = std::getenv("CYBER_CROUTINE_PREFAULT_STACK");
  const bool had_prev = (prev != nullptr);
  const std::string prev_val = had_prev ? prev : "";
  const char* prev_mlock = std::getenv("CYBER_RT_MLOCKALL");
  const bool had_mlock = (prev_mlock != nullptr);
  const std::string prev_mlock_val = had_mlock ? prev_mlock : "";
  const char* prev_sz = std::getenv("CYBER_CROUTINE_STACK_SIZE_KB");
  const bool had_sz = (prev_sz != nullptr);
  const std::string prev_sz_val = had_sz ? prev_sz : "";

  ::unsetenv("CYBER_CROUTINE_PREFAULT_STACK");
  ::unsetenv("CYBER_RT_MLOCKALL");
  {
    RoutineContext ctx(64 * 1024);
    EXPECT_NE(ctx.stack, nullptr);
    EXPECT_TRUE(ctx.has_guard_page);
    EXPECT_FALSE(ctx.is_prefaulted);

    // Enabling prefault later should prefault an already-allocated pooled slot.
    ::setenv("CYBER_CROUTINE_PREFAULT_STACK", "1", 1);
    EXPECT_TRUE(ctx.EnsureAllocated());
    EXPECT_TRUE(ctx.is_prefaulted);
  }

  // CYBER_RT_MLOCKALL=1 also enables stack prefaulting.
  ::unsetenv("CYBER_CROUTINE_PREFAULT_STACK");
  ::setenv("CYBER_RT_MLOCKALL", "true", 1);
  EXPECT_TRUE(ResolveStackPrefaultEnabled());
  {
    RoutineContext ctx(64 * 1024);
    EXPECT_NE(ctx.stack, nullptr);
    EXPECT_TRUE(ctx.has_guard_page);
    EXPECT_TRUE(ctx.is_prefaulted);
  }

  // Negative / leading-space stack size env must be ignored (not clamped to max).
  ::setenv("CYBER_CROUTINE_STACK_SIZE_KB", " -1", 1);
  EXPECT_EQ(ResolveDefaultStackSize(), STACK_SIZE);
  ::setenv("CYBER_CROUTINE_STACK_SIZE_KB", "128", 1);
  EXPECT_EQ(ResolveDefaultStackSize(), 128U * 1024U);

  if (had_prev) {
    ::setenv("CYBER_CROUTINE_PREFAULT_STACK", prev_val.c_str(), 1);
  } else {
    ::unsetenv("CYBER_CROUTINE_PREFAULT_STACK");
  }
  if (had_mlock) {
    ::setenv("CYBER_RT_MLOCKALL", prev_mlock_val.c_str(), 1);
  } else {
    ::unsetenv("CYBER_RT_MLOCKALL");
  }
  if (had_sz) {
    ::setenv("CYBER_CROUTINE_STACK_SIZE_KB", prev_sz_val.c_str(), 1);
  } else {
    ::unsetenv("CYBER_CROUTINE_STACK_SIZE_KB");
  }
}

}  // namespace croutine
}  // namespace cyber
}  // namespace apollo
