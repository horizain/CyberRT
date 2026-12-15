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

#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "cyber/transport/backend/transport_backend.h"
#include "gtest/gtest.h"

namespace apollo {
namespace cyber {
namespace transport {

class TransportPluginDlopenTest : public ::testing::Test {
 protected:
  void TearDown() override { TransportRegistry::Instance()->UnloadAllPlugins(); }
};

#ifdef CYBER_ZENOH_PLUGIN_PATH
TEST_F(TransportPluginDlopenTest, LoadAndRouteZenohPlugin) {
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name));
  EXPECT_EQ(name, "zenoh");

  auto backend = reg->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init("mode=peer;multicast=0;shm=1"));

  std::mutex mtx;
  std::condition_variable cv;
  size_t rx_size = 0;
  uint64_t rx_seq = 0;
  uint64_t rx_send_time = 0;
  uint8_t rx_first = 0;
  uint8_t rx_last = 0;
  ASSERT_TRUE(backend->Subscribe(
      "/v11/zenoh/ping",
      [&](const void* data, size_t size, const MessageInfo& info) {
        std::lock_guard<std::mutex> lk(mtx);
        rx_size = size;
        rx_seq = info.seq_num();
        rx_send_time = info.send_time();
        if (size > 0 && data != nullptr) {
          const auto* bytes = static_cast<const uint8_t*>(data);
          rx_first = bytes[0];
          rx_last = bytes[size - 1];
        }
        cv.notify_one();
      }));

  // 8 KB payload exercises the SHM path (>= 4096 B) when zenohc is linked.
  std::vector<uint8_t> payload(8192, 0xA5);
  payload.front() = 0x11;
  payload.back() = 0xEE;
  MessageInfo info;
  info.set_seq_num(42);
  info.set_send_time(123456789ULL);
  ASSERT_TRUE(
      backend->Publish("/v11/zenoh/ping", payload.data(), payload.size(), info));

  {
    std::unique_lock<std::mutex> lk(mtx);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1000),
                            [&]() { return rx_size > 0; }));
  }
  EXPECT_EQ(rx_size, payload.size());
  EXPECT_EQ(rx_seq, 42u);
  EXPECT_EQ(rx_send_time, 123456789ULL);
  EXPECT_EQ(rx_first, 0x11);
  EXPECT_EQ(rx_last, 0xEE);

  backend->Shutdown();
}

TEST_F(TransportPluginDlopenTest, UnloadKeepsLocalAndDefersDlclose) {
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name));
  EXPECT_FALSE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name));

  auto held = reg->GetBackend("zenoh");
  ASSERT_NE(held, nullptr);
  ASSERT_TRUE(held->Init("mode=peer;multicast=0"));

  reg->UnloadAllPlugins();
  EXPECT_NE(reg->GetBackend("local"), nullptr);
  EXPECT_EQ(held->Name(), "zenoh");
  held->Shutdown();
  held.reset();
}
#endif

#ifdef CYBER_ICEORYX2_PLUGIN_PATH
TEST_F(TransportPluginDlopenTest, LoadAndRouteIceoryx2Plugin) {
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &name));
  EXPECT_EQ(name, "iceoryx2");

  auto backend = reg->GetBackend("iceoryx2");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init("shm_hint=4096;buffer_size=8"));

  std::mutex mtx;
  std::condition_variable cv;
  size_t rx_bytes = 0;
  uint64_t rx_seq = 0;
  uint8_t rx_last = 0;
  ASSERT_TRUE(backend->Subscribe(
      "/v11/iox2/lidar",
      [&](const void* data, size_t size, const MessageInfo& info) {
        std::lock_guard<std::mutex> lk(mtx);
        rx_bytes = size;
        rx_seq = info.seq_num();
        if (size > 0 && data != nullptr) {
          rx_last = static_cast<const uint8_t*>(data)[size - 1];
        }
        cv.notify_one();
      }));

  // 1 KB -> 4 MB dynamic slice growth test.
  std::vector<uint8_t> small_buf(1024, 0x5A);
  MessageInfo info1;
  info1.set_seq_num(77);
  ASSERT_TRUE(backend->Publish("/v11/iox2/lidar", small_buf.data(),
                               small_buf.size(), info1));
  {
    std::unique_lock<std::mutex> lk(mtx);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1000),
                            [&]() { return rx_seq == 77u; }));
  }
  EXPECT_EQ(rx_bytes, small_buf.size());

  std::vector<uint8_t> big_buf(4 * 1024 * 1024, 0x3C);
  big_buf.back() = 0x99;
  MessageInfo info2;
  info2.set_seq_num(78);
  ASSERT_TRUE(backend->Publish("/v11/iox2/lidar", big_buf.data(),
                               big_buf.size(), info2));
  {
    std::unique_lock<std::mutex> lk(mtx);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                            [&]() { return rx_seq == 78u; }));
  }
  EXPECT_EQ(rx_bytes, big_buf.size());
  EXPECT_EQ(rx_last, 0x99);

  backend->Shutdown();
}

TEST_F(TransportPluginDlopenTest, Iceoryx2ReentrantUnsubscribeDoesNotDeadlock) {
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &name));
  auto backend = reg->GetBackend("iceoryx2");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init("shm_hint=1024;buffer_size=4"));

  std::atomic<bool> done{false};
  ASSERT_TRUE(backend->Subscribe(
      "/v11/iox2/reentrant",
      [&](const void*, size_t, const MessageInfo&) {
        // Calling Unsubscribe() from inside the callback thread must not deadlock.
        backend->Unsubscribe("/v11/iox2/reentrant");
        done.store(true, std::memory_order_release);
      }));

  const char msg[] = "reentrant";
  MessageInfo info;
  ASSERT_TRUE(backend->Publish("/v11/iox2/reentrant", msg, sizeof(msg), info));

  for (int i = 0; i < 100 && !done.load(std::memory_order_acquire); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_TRUE(done.load(std::memory_order_acquire));
  backend->Shutdown();
}
#endif

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
