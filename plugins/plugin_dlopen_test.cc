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

#include "cyber/transport/backend/transport_backend.h"
#include "gtest/gtest.h"

namespace apollo {
namespace cyber {
namespace transport {

#ifdef CYBER_ZENOH_PLUGIN_PATH
TEST(TransportPluginDlopenTest, LoadAndRouteZenohPlugin) {
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name));
  EXPECT_EQ(name, "zenoh");

  auto backend = reg->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init("mode=peer"));

  std::string received;
  ASSERT_TRUE(backend->Subscribe(
      "/v11/zenoh/ping",
      [&](const void* data, size_t size, const MessageInfo&) {
        received.assign(static_cast<const char*>(data), size);
      }));

  const std::string payload = "hello_zenoh_v11";
  MessageInfo info;
  ASSERT_TRUE(
      backend->Publish("/v11/zenoh/ping", payload.data(), payload.size(), info));
  EXPECT_EQ(received, payload);

  backend->Shutdown();
  backend.reset();
  reg->UnloadAllPlugins();
}
#endif

#ifdef CYBER_ICEORYX2_PLUGIN_PATH
TEST(TransportPluginDlopenTest, LoadAndRouteIceoryx2Plugin) {
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &name));
  EXPECT_EQ(name, "iceoryx2");

  auto backend = reg->GetBackend("iceoryx2");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init("shm_pool=64MB"));

  std::atomic<size_t> rx_bytes{0};
  ASSERT_TRUE(backend->Subscribe(
      "/v11/iox2/lidar",
      [&](const void*, size_t size, const MessageInfo&) {
        rx_bytes.store(size, std::memory_order_release);
      }));

  char buf[256];
  std::memset(buf, 0x5A, sizeof(buf));
  MessageInfo info;
  ASSERT_TRUE(backend->Publish("/v11/iox2/lidar", buf, sizeof(buf), info));
  EXPECT_EQ(rx_bytes.load(std::memory_order_acquire), sizeof(buf));

  backend->Shutdown();
  backend.reset();
  reg->UnloadAllPlugins();
}
#endif


#ifdef CYBER_ZENOH_PLUGIN_PATH
TEST(TransportPluginDlopenTest, UnloadKeepsLocalAndDefersDlclose) {
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name));
  // Duplicate load must fail cleanly.
  EXPECT_FALSE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name));

  // Keep an external shared_ptr alive across UnloadAllPlugins()!
  auto held = reg->GetBackend("zenoh");
  ASSERT_NE(held, nullptr);
  ASSERT_TRUE(held->Init());

  reg->UnloadAllPlugins();
  // Built-in "local" backend must still be intact.
  EXPECT_NE(reg->GetBackend("local"), nullptr);
  // External shared_ptr must still be safe to destroy (dlclose deferred).
  EXPECT_EQ(held->Name(), "zenoh");
  held.reset();
}
#endif

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
