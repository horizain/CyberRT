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

#include "cyber/transport/backend/thread_settings.h"

#include <cerrno>
#include <climits>
#include <thread>

#include "gtest/gtest.h"

namespace apollo {
namespace cyber {
namespace transport {
namespace {

TEST(ThreadSettingsTest, DefaultsAndBounds) {
  const ThreadSettings defaults;
  EXPECT_EQ(defaults.cpu, -1);
  EXPECT_EQ(defaults.fifo_priority, 0);
  EXPECT_TRUE(defaults.Valid());
  EXPECT_FALSE(defaults.Enabled());
  EXPECT_EQ(defaults.ApplyToCurrent(), 0);

  for (ThreadSettings settings :
       {ThreadSettings{0, 0}, ThreadSettings{-1, 1}, ThreadSettings{1, 99}}) {
    EXPECT_TRUE(settings.Valid());
    EXPECT_TRUE(settings.Enabled());
  }
  for (ThreadSettings settings :
       {ThreadSettings{-2, 0}, ThreadSettings{0, -1}, ThreadSettings{0, 100},
        ThreadSettings{INT_MIN, INT_MAX}}) {
    EXPECT_FALSE(settings.Valid());
    EXPECT_EQ(settings.ApplyToCurrent(), EINVAL);
  }
#ifdef __linux__
  EXPECT_TRUE((ThreadSettings{CPU_SETSIZE - 1, 0}.Valid()));
  EXPECT_FALSE((ThreadSettings{CPU_SETSIZE, 0}.Valid()));
  EXPECT_EQ((ThreadSettings{INT_MAX, 1}.ApplyToCurrent()), EINVAL);
#else
  EXPECT_EQ((ThreadSettings{0, 0}.ApplyToCurrent()), ENOTSUP);
  EXPECT_EQ((ThreadSettings{-1, 1}.ApplyToCurrent()), ENOTSUP);
#endif
}

#ifdef __linux__
struct State {
  cpu_set_t cpus{};
  int policy = 0;
  sched_param param{};
};

State ReadCurrent() {
  State state;
  EXPECT_EQ(
      pthread_getaffinity_np(pthread_self(), sizeof(state.cpus), &state.cpus),
      0);
  state.policy = sched_getscheduler(0);
  EXPECT_NE(state.policy, -1);
  EXPECT_EQ(sched_getparam(0, &state.param), 0);
  return state;
}

void ExpectCurrent(const State& expected) {
  const State actual = ReadCurrent();
  EXPECT_TRUE(CPU_EQUAL(&actual.cpus, &expected.cpus));
  EXPECT_EQ(actual.policy, expected.policy);
  EXPECT_EQ(actual.param.sched_priority, expected.param.sched_priority);
}

TEST(ThreadSettingsTest, PinsOnlyTheCallingThreadAndPreservesItsPolicy) {
  const State parent = ReadCurrent();
  std::thread([] {
    State expected = ReadCurrent();
    const int cpu = sched_getcpu();
    ASSERT_GE(cpu, 0);
    ASSERT_LT(cpu, CPU_SETSIZE);
    ASSERT_EQ((ThreadSettings{cpu, 0}.ApplyToCurrent()), 0);
    CPU_ZERO(&expected.cpus);
    CPU_SET(cpu, &expected.cpus);
    ExpectCurrent(expected);
    EXPECT_EQ(sched_getcpu(), cpu);
    EXPECT_EQ(ThreadSettings{}.ApplyToCurrent(), 0);
    ExpectCurrent(expected);
  }).join();
  ExpectCurrent(parent);
}

TEST(ThreadSettingsTest, InvalidPriorityDoesNotPinTheThread) {
  std::thread([] {
    const State before = ReadCurrent();
    const int cpu = sched_getcpu();
    ASSERT_GE(cpu, 0);
    EXPECT_EQ((ThreadSettings{cpu, 100}.ApplyToCurrent()), EINVAL);
    ExpectCurrent(before);
  }).join();
}

TEST(ThreadSettingsTest, FifoReadbackOrPermissionFailureRollsBackAffinity) {
  // Use a separate, short-lived thread as the permission oracle. On hosts
  // without CAP_SYS_NICE or sufficient RLIMIT_RTPRIO, also exercise rollback
  // after a successful affinity change. Never raise the test runner's policy.
  int fifo_error = 0;
  std::thread([&] {
    sched_param param{};
    param.sched_priority = 1;
    fifo_error = pthread_setschedparam(pthread_self(), SCHED_FIFO, &param);
  }).join();

  for (bool pin : {false, true}) {
    std::thread([=] {
      State expected = ReadCurrent();
      const int cpu = sched_getcpu();
      ASSERT_GE(cpu, 0);
      ASSERT_LT(cpu, CPU_SETSIZE);
      const ThreadSettings settings{pin ? cpu : -1, 1};
      ASSERT_EQ(settings.ApplyToCurrent(), fifo_error);
      if (fifo_error == 0) {
        expected.policy = SCHED_FIFO;
        expected.param.sched_priority = 1;
        if (pin) {
          CPU_ZERO(&expected.cpus);
          CPU_SET(cpu, &expected.cpus);
        }
      }
      ExpectCurrent(expected);
      EXPECT_EQ(ThreadSettings{}.ApplyToCurrent(), 0);
      ExpectCurrent(expected);
    }).join();
  }
}
#endif  // __linux__

}  // namespace
}  // namespace transport
}  // namespace cyber
}  // namespace apollo
