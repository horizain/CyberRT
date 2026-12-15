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

#include <type_traits>

#include "gtest/gtest.h"

#include "cyber/proto/role_attributes.pb.h"
#include "cyber/transport/shm/protobuf_arena_manager.h"

namespace apollo {
namespace cyber {
namespace transport {

TEST(ArenaSafetyTest, ArenaSegmentStateIsSafeForSharedMemory) {
  EXPECT_EQ(sizeof(ArenaSegmentState), 128U);
  // Ensure no non-trivially-destructible member (like std::mutex) remains.
  EXPECT_TRUE(std::is_trivially_destructible<ArenaSegmentState>::value);
}

TEST(ArenaSafetyTest, TypedDeleterDestroyNoUndefinedBehavior) {
  auto* mgr = ProtobufArenaManager::Instance();
  ASSERT_NE(mgr, nullptr);
  EXPECT_TRUE(mgr->Enable());
  const uint64_t ch = 123456789ULL;
  EXPECT_TRUE(mgr->RegisterQueue<proto::RoleAttributes>(ch, 16));
  EXPECT_NE(mgr->GetAvailableBuffer(ch), nullptr);
  EXPECT_TRUE(mgr->Destroy());
  EXPECT_EQ(mgr->GetAvailableBuffer(ch), nullptr);
}

TEST(ArenaSafetyTest, ArenaDisabledByDefaultForUnconfiguredChannel) {
  auto* mgr = ProtobufArenaManager::Instance();
  ASSERT_NE(mgr, nullptr);
  EXPECT_FALSE(mgr->EnableSegment(99887766ULL));
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
