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
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "cyber/init.h"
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
TEST_F(TransportPluginDlopenTest, ZenohExplicitAndAutomaticExit) {
  // Re-exec instead of forking a process with an already running SDK.
  ::testing::FLAGS_gtest_death_test_style = "threadsafe";
  for (bool explicit_clear : {false, true}) {
    ASSERT_EXIT(
        {
          if (!apollo::cyber::Init("zenoh_exit_test")) _exit(1);
          auto* reg = TransportRegistry::Instance();
          if (!reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH)) _exit(2);
          auto backend = reg->GetBackend("zenoh");
          if (!backend || !backend->Init("mode=peer;multicast=0;shm=0")) {
            _exit(3);
          }
          backend.reset();
          if (explicit_clear) {
            apollo::cyber::Clear();
            if (reg->GetBackend("zenoh")) _exit(4);
          }
          // Run TLS destructors and atexit handlers, unlike _exit().
          std::exit(0);
        },
        ::testing::ExitedWithCode(0), "");
  }
}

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


#ifdef CYBER_ZENOH_PLUGIN_PATH
TEST_F(TransportPluginDlopenTest, ZenohZeroCopyLoanAndLifecycleSafety) {
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name));
  auto backend = reg->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init("mode=peer;multicast=0;shm=1;shm_pool_mb=32;shm_threshold=4096"));
  const bool has_zc = backend->SupportsZeroCopyLoan();

  // Small payload below threshold falls back to heap (is_zero_copy == false).
  auto small_buf = backend->Loan("/v11/zenoh/loan", 256);
  ASSERT_TRUE(small_buf.valid());
  EXPECT_FALSE(small_buf.is_zero_copy());

  // Large payload >= threshold uses Zenoh SHM (is_zero_copy == true).
  std::atomic<size_t> rx_len{0};
  std::atomic<uint8_t> rx_last{0};
  ASSERT_TRUE(backend->Subscribe(
      "/v11/zenoh/loan",
      [&](const void* data, size_t size, const MessageInfo&) {
        if (data && size > 0) {
          rx_last.store(static_cast<const uint8_t*>(data)[size - 1],
                        std::memory_order_release);
        }
        rx_len.store(size, std::memory_order_release);
      }));

  auto shm_buf = backend->Loan("/v11/zenoh/loan", 16384);
  ASSERT_TRUE(shm_buf.valid());
  EXPECT_EQ(shm_buf.is_zero_copy(), has_zc);
  ASSERT_NE(shm_buf.data(), nullptr);
  std::memset(shm_buf.data(), 0x5A, shm_buf.size());
  shm_buf.data()[shm_buf.size() - 1] = 0xC3;

  // Channel mismatch must safely fail without crashing.
  EXPECT_FALSE(backend->PublishLoaned("/v11/zenoh/other", std::move(shm_buf),
                                      MessageInfo{}));
  EXPECT_FALSE(shm_buf.valid());

  // Valid zero-copy publish.
  auto shm_buf2 = backend->Loan("/v11/zenoh/loan", 16384);
  ASSERT_TRUE(shm_buf2.valid());
  EXPECT_EQ(shm_buf2.is_zero_copy(), has_zc);
  std::memset(shm_buf2.data(), 0x5A, shm_buf2.size());
  shm_buf2.data()[shm_buf2.size() - 1] = 0xE7;
  ASSERT_TRUE(backend->PublishLoaned("/v11/zenoh/loan", std::move(shm_buf2),
                                     MessageInfo{}));
  for (int i = 0; i < 100 && rx_len.load(std::memory_order_acquire) == 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_EQ(rx_len.load(std::memory_order_acquire), 16384u);
  EXPECT_EQ(rx_last.load(std::memory_order_acquire), 0xE7u);

  // Holding an unpublished LoanedBuffer across Shutdown() must not crash or UAF.
  auto dangling = backend->Loan("/v11/zenoh/loan", 8192);
  ASSERT_TRUE(dangling.valid());
  backend->Shutdown();
  EXPECT_FALSE(backend->PublishLoaned("/v11/zenoh/loan", std::move(dangling),
                                      MessageInfo{}));
}
#endif

#ifdef CYBER_ICEORYX2_PLUGIN_PATH
TEST_F(TransportPluginDlopenTest, Iceoryx2ZeroCopyLoan4MBAndShutdownSafety) {
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &name));
  auto backend = reg->GetBackend("iceoryx2");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init("shm_hint=4096;buffer_size=4;wait_ms=2;spin_us=50"));
  const bool has_zc = backend->SupportsZeroCopyLoan();

  std::atomic<size_t> rx_len{0};
  std::atomic<uint8_t> rx_last{0};
  ASSERT_TRUE(backend->Subscribe(
      "/v11/iox2/loan4m",
      [&](const void* data, size_t size, const MessageInfo&) {
        if (data && size > 0) {
          rx_last.store(static_cast<const uint8_t*>(data)[size - 1],
                        std::memory_order_release);
        }
        rx_len.store(size, std::memory_order_release);
      }));

  // Repeated abandoned loans must return slots without exhausting pool.
  for (int i = 0; i < 12; ++i) {
    auto abandoned = backend->Loan("/v11/iox2/loan4m", 4096);
    ASSERT_TRUE(abandoned.valid());
    EXPECT_EQ(abandoned.is_zero_copy(), has_zc);
  }

  constexpr size_t kFourMB = 4ULL * 1024ULL * 1024ULL;
  auto buf = backend->Loan("/v11/iox2/loan4m", kFourMB);
  ASSERT_TRUE(buf.valid());
  EXPECT_EQ(buf.is_zero_copy(), has_zc);
  ASSERT_NE(buf.data(), nullptr);
  buf.data()[0] = 0x11;
  buf.data()[kFourMB - 1] = 0x9B;

  MessageInfo info;
  info.set_seq_num(77);
  ASSERT_TRUE(backend->PublishLoaned("/v11/iox2/loan4m", std::move(buf), info));
  EXPECT_FALSE(buf.valid());

  for (int i = 0; i < 100 && rx_len.load(std::memory_order_acquire) == 0; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_EQ(rx_len.load(std::memory_order_acquire), kFourMB);
  EXPECT_EQ(rx_last.load(std::memory_order_acquire), 0x9Bu);

  // Holding a loaned buffer across Shutdown() must safely drop without UAF.
  auto dangling = backend->Loan("/v11/iox2/loan4m", 4096);
  ASSERT_TRUE(dangling.valid());
  backend->Shutdown();
  EXPECT_FALSE(backend->PublishLoaned("/v11/iox2/loan4m", std::move(dangling),
                                      MessageInfo{}));
}
#endif


#if defined(CYBER_ZENOH_PLUGIN_PATH) && defined(CYBER_ICEORYX2_PLUGIN_PATH)
TEST_F(TransportPluginDlopenTest, LoanedBufferOutlivesPluginUnloadAndRejectsResizeCrossEpoch) {
  auto* reg = TransportRegistry::Instance();
  std::string zname, iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &zname));
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  auto z = reg->GetBackend("zenoh");
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(z, nullptr);
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(z->Init("mode=peer;multicast=0;shm=1;shm_pool_mb=8;shm_threshold=4096"));
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=4;wait_ms=2;spin_us=50"));

  // Cross-backend PublishLoaned must be rejected even after resize().
  auto z_buf = z->Loan("/v11/cross/ch", 8192);
  ASSERT_TRUE(z_buf.valid());
  ASSERT_TRUE(z_buf.resize(4096));
  EXPECT_FALSE(iox->PublishLoaned("/v11/cross/ch", std::move(z_buf), MessageInfo{}));
  EXPECT_FALSE(z_buf.valid());

  // Cross-epoch (Shutdown -> Init) must reject stale resized LoanedBuffer
  // on native zero-copy SHM backends (heap-fallback shim has no SHM epoch).
  auto stale_iox = iox->Loan("/v11/cross/ch", 4096);
  ASSERT_TRUE(stale_iox.valid());
  ASSERT_TRUE(stale_iox.resize(1024));
  iox->Shutdown();
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=4;wait_ms=2"));
  if (iox->SupportsZeroCopyLoan()) {
    EXPECT_FALSE(
        iox->PublishLoaned("/v11/cross/ch", std::move(stale_iox), MessageInfo{}));
  } else {
    stale_iox.reset();
  }

  // Zenoh abandoned-loan GC reclamation loop (12 x 2MB on 8MB pool).
  if (z->SupportsZeroCopyLoan()) {
    for (int i = 0; i < 12; ++i) {
      auto tmp = z->Loan("/v11/cross/ch", 2ULL * 1024ULL * 1024ULL);
      ASSERT_TRUE(tmp.valid());
      EXPECT_TRUE(tmp.is_zero_copy());
    }
  }

  // Outliving LoanedBuffer across UnloadAllPlugins() + backend.reset() must not UAF.
  auto z_outlive = z->Loan("/v11/cross/ch", 8192);
  auto i_outlive = iox->Loan("/v11/cross/ch", 4096);
  ASSERT_TRUE(z_outlive.valid());
  ASSERT_TRUE(i_outlive.valid());
  z->Shutdown();
  iox->Shutdown();
  z.reset();
  iox.reset();
  reg->UnloadAllPlugins();
  z_outlive.reset();
  i_outlive.reset();
}
#endif


#if defined(CYBER_ZENOH_PLUGIN_PATH) && defined(CYBER_ICEORYX2_PLUGIN_PATH)
TEST_F(TransportPluginDlopenTest, HybridRouterSplitsCtrlAndCloudChannels) {
  auto* reg = TransportRegistry::Instance();
  std::string zname, iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &zname));
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  auto z = reg->GetBackend("zenoh");
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_TRUE(z->Init("mode=peer;multicast=0;shm=0"));
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=4;wait_ms=2;spin_us=50"));

  HybridTransportRouter router("local", reg);
  router.AddRoute("/ctrl/", "iceoryx2");
  router.AddRoute("/cloud/", "zenoh");

  EXPECT_EQ(router.ResolveBackendName("/ctrl/joint_cmd"), "iceoryx2");
  EXPECT_EQ(router.ResolveBackendName("/cloud/telemetry"), "zenoh");
  EXPECT_EQ(router.ResolveBackendName("/debug/status"), "local");

  std::atomic<size_t> ctrl_rx{0};
  std::atomic<size_t> cloud_rx{0};
  ASSERT_TRUE(router.Subscribe(
      "/ctrl/joint_cmd",
      [&](const void*, size_t sz, const MessageInfo&) { ctrl_rx.store(sz); }));
  ASSERT_TRUE(router.Subscribe(
      "/cloud/telemetry",
      [&](const void*, size_t sz, const MessageInfo&) { cloud_rx.store(sz); }));

  // Zero-copy loan via HybridTransportRouter on /ctrl/ -> iceoryx2
  auto loan = router.Loan("/ctrl/joint_cmd", 1024);
  ASSERT_TRUE(loan.valid());
  EXPECT_EQ(loan.is_zero_copy(), iox->SupportsZeroCopyLoan());
  std::memset(loan.data(), 0x42, loan.size());
  ASSERT_TRUE(router.PublishLoaned("/ctrl/joint_cmd", std::move(loan), MessageInfo{}));

  // Standard publish on /cloud/ -> zenoh
  const char tele[] = "battery=98%";
  ASSERT_TRUE(router.Publish("/cloud/telemetry", tele, sizeof(tele), MessageInfo{}));

  for (int i = 0; i < 100 && (ctrl_rx.load() == 0 || cloud_rx.load() == 0); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_EQ(ctrl_rx.load(), 1024u);
  EXPECT_EQ(cloud_rx.load(), sizeof(tele));

  router.Unsubscribe("/ctrl/joint_cmd");
  router.Unsubscribe("/cloud/telemetry");
  z->Shutdown();
  iox->Shutdown();
}

TEST_F(TransportPluginDlopenTest, CrossPluginBackendIdsUniqueAndSameTopicIsolated) {
  auto* reg = TransportRegistry::Instance();
  std::string zname, iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &zname, true));
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname, true));

  auto z = reg->GetBackend(zname);
  auto iox = reg->GetBackend(iname);
  ASSERT_NE(z, nullptr);
  ASSERT_NE(iox, nullptr);

  struct LocalDummyBackend : public ITransportBackend {
    std::string Name() const override { return "local_dummy"; }
    bool Init(const std::string&) override { return true; }
    void Shutdown() override {}
    bool Publish(const std::string&, const void*, size_t,
                 const MessageInfo&) override { return true; }
    bool Subscribe(const std::string&, RawMessageCallback) override {
      return true;
    }
    void Unsubscribe(const std::string&) override {}
  };
  LocalDummyBackend local;

  EXPECT_NE(local.backend_id(), 0u);
  EXPECT_NE(z->backend_id(), 0u);
  EXPECT_NE(iox->backend_id(), 0u);
  EXPECT_NE(local.backend_id(), z->backend_id());
  EXPECT_NE(local.backend_id(), iox->backend_id());
  EXPECT_NE(z->backend_id(), iox->backend_id());

  const uint64_t first_z_id = z->backend_id();
  auto builtin_local = reg->GetBackend("local");
  ASSERT_NE(builtin_local, nullptr);
  EXPECT_NE(builtin_local->backend_id(), z->backend_id());
  EXPECT_NE(builtin_local->backend_id(), iox->backend_id());
  EXPECT_NE(builtin_local->backend_id(), local.backend_id());
  ASSERT_TRUE(z->Init("mode=peer;multicast=0;shm=0"));
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=4;wait_ms=2;spin_us=50"));

  HybridTransportRouter router("", reg);
  std::mutex rx_mtx;
  std::vector<std::string> z_msgs;
  std::vector<std::string> iox_msgs;

  const std::string shared_topic = "/p0/same_topic_isolation";
  auto z_sub = router.SubscribeScoped(
      shared_topic,
      [&](const void* data, size_t sz, const MessageInfo&) {
        std::lock_guard<std::mutex> lk(rx_mtx);
        z_msgs.emplace_back(static_cast<const char*>(data), sz);
      },
      TransportQos{}, nullptr, z);
  auto iox_sub = router.SubscribeScoped(
      shared_topic,
      [&](const void* data, size_t sz, const MessageInfo&) {
        std::lock_guard<std::mutex> lk(rx_mtx);
        iox_msgs.emplace_back(static_cast<const char*>(data), sz);
      },
      TransportQos{}, nullptr, iox);
  ASSERT_NE(z_sub, 0u);
  ASSERT_NE(iox_sub, 0u);

  const std::string payload_a = "A_from_zenoh";
  const std::string payload_b = "B_from_iceoryx2";
  ASSERT_TRUE(z->Publish(shared_topic, payload_a.data(), payload_a.size(),
                         MessageInfo{}));
  ASSERT_TRUE(iox->Publish(shared_topic, payload_b.data(), payload_b.size(),
                           MessageInfo{}));

  for (int i = 0; i < 200; ++i) {
    {
      std::lock_guard<std::mutex> lk(rx_mtx);
      if (!z_msgs.empty() && !iox_msgs.empty()) break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  {
    std::lock_guard<std::mutex> lk(rx_mtx);
    ASSERT_EQ(z_msgs.size(), 1u);
    ASSERT_EQ(iox_msgs.size(), 1u);
    EXPECT_EQ(z_msgs[0], payload_a);
    EXPECT_EQ(iox_msgs[0], payload_b);
  }

  router.UnsubscribeScoped(z_sub);
  router.UnsubscribeScoped(iox_sub);
  // Stale LoanedBuffer from z must be rejected by reloaded z2 (lifecycle identity).
  auto stale_loan = z->Loan(shared_topic, 16);
  ASSERT_TRUE(stale_loan.valid());
  z->Shutdown();
  iox->Shutdown();

  ASSERT_TRUE(reg->UnregisterBackend(zname));
  std::string zname2;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &zname2, false));
  auto z2 = reg->GetBackend(zname2);
  ASSERT_NE(z2, nullptr);
  ASSERT_TRUE(z2->Init("mode=peer;multicast=0;shm=0"));
  EXPECT_GT(z2->backend_id(), first_z_id);
  EXPECT_NE(z2->backend_id(), iox->backend_id());
  EXPECT_NE(z2->backend_id(), builtin_local->backend_id());
  MessageInfo stale_info;
  EXPECT_FALSE(z2->PublishLoaned(shared_topic, std::move(stale_loan), stale_info));
  z2->Shutdown();
  ASSERT_TRUE(reg->UnregisterBackend(zname2));
  ASSERT_TRUE(reg->UnregisterBackend(iname));
}

#endif

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
