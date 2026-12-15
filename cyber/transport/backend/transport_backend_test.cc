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
#include <cstring>
#include <string>

#include "gtest/gtest.h"

#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace transport {

TEST(TransportBackendTest, LocalBackendPubSubAndRegistry) {
  auto* reg = TransportRegistry::Instance();
  ASSERT_NE(reg, nullptr);

  auto local = reg->GetBackend("local");
  ASSERT_NE(local, nullptr);
  EXPECT_EQ(local->Name(), "local");

  std::string received;
  uint64_t received_seq = 0;
  ASSERT_TRUE(local->Subscribe(
      "/v11/test", [&](const void* data, size_t size, const MessageInfo& info) {
        received.assign(static_cast<const char*>(data), size);
        received_seq = info.seq_num();
      }));

  const std::string payload = "hello_v11_transport";
  MessageInfo info;
  info.set_seq_num(42);
  ASSERT_TRUE(local->Publish("/v11/test", payload.data(), payload.size(), info));
  EXPECT_EQ(received, payload);
  EXPECT_EQ(received_seq, 42U);

  local->Unsubscribe("/v11/test");
  received.clear();
  ASSERT_TRUE(local->Publish("/v11/test", payload.data(), payload.size(), info));
  EXPECT_TRUE(received.empty());
}

TEST(TransportBackendTest, LoadNonExistentPluginFailsCleanly) {
  auto* reg = TransportRegistry::Instance();
  EXPECT_FALSE(reg->LoadPlugin("/nonexistent/libfake_transport.so"));
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
