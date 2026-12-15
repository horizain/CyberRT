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

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <thread>

#include "cyber/message/raw_message.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/proto/unit_test.pb.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

proto::RoleAttributes MakeAttr(const std::string& node_name,
                               const std::string& channel_name) {
  proto::RoleAttributes attr;
  attr.set_node_name(node_name);
  attr.set_channel_name(channel_name);
  attr.set_channel_id(common::GlobalData::RegisterChannel(channel_name));
  attr.mutable_qos_profile()->set_depth(8);
  return attr;
}

class NodeHybridRoutingTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("");
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
    ::unsetenv("CYBER_TRANSPORT_PLUGINS");
    ::unsetenv("CYBER_TRANSPORT_ROUTES");
    ::unsetenv("CYBER_TRANSPORT_DEFAULT");
  }

  void TearDown() override {
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("");
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
    ::unsetenv("CYBER_TRANSPORT_PLUGINS");
    ::unsetenv("CYBER_TRANSPORT_ROUTES");
    ::unsetenv("CYBER_TRANSPORT_DEFAULT");
  }
};

#if defined(CYBER_ZENOH_PLUGIN_PATH) && defined(CYBER_ICEORYX2_PLUGIN_PATH)

TEST_F(NodeHybridRoutingTest, DeclarativeEnvRoutingEndToEnd) {
  const std::string plugins_spec =
      std::string(CYBER_ICEORYX2_PLUGIN_PATH) +
      "::shm_hint=65536;buffer_size=8;wait_ms=2;spin_us=50|" +
      std::string(CYBER_ZENOH_PLUGIN_PATH) + "::mode=peer;multicast=0;shm=0";
  ASSERT_EQ(::setenv("CYBER_TRANSPORT_PLUGINS", plugins_spec.c_str(), 1), 0);
  ASSERT_EQ(::setenv("CYBER_TRANSPORT_ROUTES",
                     "/ctrl/=iceoryx2, /cloud/=zenoh, /intra/=local", 1),
            0);

  auto* router = transport::HybridTransportRouter::Global();
  ASSERT_TRUE(router->LoadFromEnv());

  std::atomic<int> ctrl_rx{0};
  std::atomic<int> cloud_rx{0};
  std::atomic<int> intra_rx{0};
  std::string last_ctrl_content;

  auto ctrl_reader = std::make_shared<Reader<proto::Chatter>>(
      MakeAttr("ctrl_node", "/ctrl/joint_cmd"),
      [&](const std::shared_ptr<proto::Chatter>& msg) {
        last_ctrl_content = msg->content();
        ctrl_rx.fetch_add(1, std::memory_order_release);
      });
  auto cloud_reader = std::make_shared<Reader<proto::Chatter>>(
      MakeAttr("cloud_node", "/cloud/telemetry"),
      [&](const std::shared_ptr<proto::Chatter>&) {
        cloud_rx.fetch_add(1, std::memory_order_release);
      });
  auto intra_reader = std::make_shared<Reader<proto::Chatter>>(
      MakeAttr("intra_node", "/intra/diag"),
      [&](const std::shared_ptr<proto::Chatter>&) {
        intra_rx.fetch_add(1, std::memory_order_release);
      });

  ASSERT_TRUE(ctrl_reader->Init());
  ASSERT_TRUE(cloud_reader->Init());
  ASSERT_TRUE(intra_reader->Init());
  EXPECT_EQ(ctrl_reader->ActiveBackendName(), "iceoryx2");
  EXPECT_EQ(cloud_reader->ActiveBackendName(), "zenoh");
  EXPECT_EQ(intra_reader->ActiveBackendName(), "local");

  auto ctrl_writer = std::make_shared<Writer<proto::Chatter>>(
      MakeAttr("ctrl_pub", "/ctrl/joint_cmd"));
  auto cloud_writer = std::make_shared<Writer<proto::Chatter>>(
      MakeAttr("cloud_pub", "/cloud/telemetry"));
  auto intra_writer = std::make_shared<Writer<proto::Chatter>>(
      MakeAttr("intra_pub", "/intra/diag"));

  ASSERT_TRUE(ctrl_writer->Init());
  ASSERT_TRUE(cloud_writer->Init());
  ASSERT_TRUE(intra_writer->Init());
  EXPECT_EQ(ctrl_writer->ActiveBackendName(), "iceoryx2");
  EXPECT_EQ(cloud_writer->ActiveBackendName(), "zenoh");
  EXPECT_EQ(intra_writer->ActiveBackendName(), "local");

  proto::Chatter m1;
  m1.set_seq(1);
  m1.set_content("torque=42.5");
  ASSERT_TRUE(ctrl_writer->Write(m1));

  proto::Chatter m2;
  m2.set_seq(2);
  m2.set_content("battery=98%");
  ASSERT_TRUE(cloud_writer->Write(m2));

  proto::Chatter m3;
  m3.set_seq(3);
  m3.set_content("ok");
  ASSERT_TRUE(intra_writer->Write(m3));

  for (int i = 0;
       i < 100 && (ctrl_rx.load() == 0 || cloud_rx.load() == 0 ||
                   intra_rx.load() == 0);
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_EQ(ctrl_rx.load(), 1);
  EXPECT_EQ(last_ctrl_content, "torque=42.5");
  EXPECT_EQ(cloud_rx.load(), 1);
  EXPECT_EQ(intra_rx.load(), 1);

  ctrl_writer->Shutdown();
  cloud_writer->Shutdown();
  intra_writer->Shutdown();
  ctrl_reader->Shutdown();
  cloud_reader->Shutdown();
  intra_reader->Shutdown();
}

TEST_F(NodeHybridRoutingTest, WriterLoanRawAndWriteLoanedToRawMessageReader) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=65536;buffer_size=8;wait_ms=2;spin_us=50"));

  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/perception/", "iceoryx2");

  std::atomic<size_t> rx_bytes{0};
  std::atomic<uint8_t> rx_first{0};
  std::atomic<uint8_t> rx_last{0};

  auto reader = std::make_shared<Reader<message::RawMessage>>(
      MakeAttr("lidar_sub", "/perception/lidar_raw"),
      [&](const std::shared_ptr<message::RawMessage>& msg) {
        if (!msg->message.empty()) {
          rx_first.store(static_cast<uint8_t>(msg->message.front()),
                         std::memory_order_relaxed);
          rx_last.store(static_cast<uint8_t>(msg->message.back()),
                        std::memory_order_relaxed);
          rx_bytes.store(msg->message.size(), std::memory_order_release);
        }
      });
  ASSERT_TRUE(reader->Init());

  auto writer = std::make_shared<Writer<message::RawMessage>>(
      MakeAttr("lidar_pub", "/perception/lidar_raw"));
  ASSERT_TRUE(writer->Init());
  EXPECT_EQ(writer->ActiveBackendName(), "iceoryx2");

  constexpr size_t kPayload = 65536;
  auto buf = writer->LoanRaw(kPayload);
  ASSERT_TRUE(buf.valid());
  EXPECT_EQ(buf.is_zero_copy(), writer->SupportsZeroCopyLoan());
  ASSERT_NE(buf.data(), nullptr);
  std::memset(buf.data(), 0x5A, kPayload);
  buf.data()[0] = 0xDE;
  buf.data()[kPayload - 1] = 0xAD;

  ASSERT_TRUE(writer->WriteLoaned(std::move(buf)));
  EXPECT_FALSE(buf.valid());

  for (int i = 0; i < 100 && rx_bytes.load(std::memory_order_acquire) == 0;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_EQ(rx_bytes.load(std::memory_order_acquire), kPayload);
  EXPECT_EQ(rx_first.load(std::memory_order_relaxed), 0xDEu);
  EXPECT_EQ(rx_last.load(std::memory_order_relaxed), 0xADu);

  // Blocker::Observe() must also work on plugin-routed readers.
  reader->Observe();
  auto latest = reader->GetLatestObserved();
  ASSERT_NE(latest, nullptr);
  EXPECT_EQ(latest->message.size(), kPayload);

  writer->Shutdown();
  reader->Shutdown();
}

TEST_F(NodeHybridRoutingTest, MultiReaderFanOutAndIndependentShutdown) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=8;wait_ms=2;spin_us=50"));

  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/ctrl/", "iceoryx2");

  std::atomic<int> r1_count{0};
  std::atomic<int> r2_count{0};

  auto reader1 = std::make_shared<Reader<proto::Chatter>>(
      MakeAttr("sub1", "/ctrl/fanout"),
      [&](const std::shared_ptr<proto::Chatter>&) {
        r1_count.fetch_add(1, std::memory_order_release);
      });
  auto reader2 = std::make_shared<Reader<proto::Chatter>>(
      MakeAttr("sub2", "/ctrl/fanout"),
      [&](const std::shared_ptr<proto::Chatter>&) {
        r2_count.fetch_add(1, std::memory_order_release);
      });
  ASSERT_TRUE(reader1->Init());
  ASSERT_TRUE(reader2->Init());

  auto writer = std::make_shared<Writer<proto::Chatter>>(
      MakeAttr("pub", "/ctrl/fanout"));
  ASSERT_TRUE(writer->Init());

  proto::Chatter msg;
  msg.set_seq(1);
  msg.set_content("first");
  ASSERT_TRUE(writer->Write(msg));

  for (int i = 0;
       i < 100 && (r1_count.load() < 1 || r2_count.load() < 1); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_EQ(r1_count.load(), 1);
  EXPECT_EQ(r2_count.load(), 1);

  // Shutting down reader1 must NOT unsubscribe reader2.
  reader1->Shutdown();
  msg.set_seq(2);
  msg.set_content("second");
  ASSERT_TRUE(writer->Write(msg));

  for (int i = 0; i < 100 && r2_count.load() < 2; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_EQ(r1_count.load(), 1);
  EXPECT_EQ(r2_count.load(), 2);

  writer->Shutdown();
  reader2->Shutdown();
}

TEST_F(NodeHybridRoutingTest, ReentrantShutdownInCallbackDoesNotDeadlock) {
  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/local_reentrant/", "local");

  std::shared_ptr<Reader<proto::Chatter>> reader;
  std::atomic<int> called{0};
  reader = std::make_shared<Reader<proto::Chatter>>(
      MakeAttr("reentrant_sub", "/local_reentrant/ch"),
      [&](const std::shared_ptr<proto::Chatter>&) {
        called.fetch_add(1, std::memory_order_release);
        reader->Shutdown();
      });
  ASSERT_TRUE(reader->Init());

  auto writer = std::make_shared<Writer<proto::Chatter>>(
      MakeAttr("reentrant_pub", "/local_reentrant/ch"));
  ASSERT_TRUE(writer->Init());

  proto::Chatter msg;
  msg.set_content("ping");
  ASSERT_TRUE(writer->Write(msg));
  ASSERT_TRUE(writer->Write(msg));

  EXPECT_EQ(called.load(), 1);
  writer->Shutdown();
}


TEST_F(NodeHybridRoutingTest, ConcurrentMultiThreadPublishAndReentrantShutdown) {
  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/mt_reentrant/", "local");

  for (int iter = 0; iter < 15; ++iter) {
    const std::string ch = "/mt_reentrant/ch_" + std::to_string(iter);
    std::atomic<bool> stop_pubs{false};
    std::atomic<int> cb_hits{0};
    std::shared_ptr<Reader<proto::Chatter>> reader;
    reader = std::make_shared<Reader<proto::Chatter>>(
        MakeAttr("mt_sub", ch),
        [&](const std::shared_ptr<proto::Chatter>&) {
          const int n = cb_hits.fetch_add(1, std::memory_order_relaxed);
          if (n == 2) {
            reader->Shutdown();
          }
          (void)reader->GetDelaySec();
        });
    ASSERT_TRUE(reader->Init());

    auto writer = std::make_shared<Writer<proto::Chatter>>(
        MakeAttr("mt_pub", ch));
    ASSERT_TRUE(writer->Init());

    auto pub_fn = [&]() {
      auto msg = std::make_shared<proto::Chatter>();
      msg->set_content("race");
      for (int k = 0; k < 40 && !stop_pubs.load(std::memory_order_relaxed);
           ++k) {
        writer->Write(msg);
      }
    };
    std::thread t1(pub_fn);
    std::thread t2(pub_fn);
    std::thread t3([&]() {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
      reader->Shutdown();
      writer->Shutdown();
    });
    t1.join();
    t2.join();
    t3.join();
    stop_pubs.store(true);
    reader->Shutdown();
    writer->Shutdown();
  }
}

TEST_F(NodeHybridRoutingTest, LoadFromEnvIsIdempotent) {
  const std::string plugins_spec =
      std::string(CYBER_ICEORYX2_PLUGIN_PATH) +
      "::shm_hint=4096;buffer_size=4;wait_ms=2;spin_us=50";
  ASSERT_EQ(::setenv("CYBER_TRANSPORT_PLUGINS", plugins_spec.c_str(), 1), 0);
  ASSERT_EQ(::setenv("CYBER_TRANSPORT_ROUTES", "/idemp/=iceoryx2", 1), 0);

  auto* router = transport::HybridTransportRouter::Global();
  EXPECT_TRUE(router->LoadFromEnv());
  // Calling LoadFromEnv() a second time must remain idempotent and return true.
  EXPECT_TRUE(router->LoadFromEnv());
  EXPECT_EQ(router->ResolveBackendName("/idemp/test"), "iceoryx2");
}

class FlakySubscribeBackend : public transport::ITransportBackend {
 public:
  std::string Name() const override { return "flaky_mock"; }
  bool Init(const std::string&) override { return true; }
  void Shutdown() override {}
  bool Publish(const std::string&, const void*, size_t,
               const transport::MessageInfo&) override {
    return true;
  }
  bool Subscribe(const std::string&, transport::RawMessageCallback) override {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    const int n = attempts.fetch_add(1, std::memory_order_relaxed);
    return n >= 1;  // First attempt fails, subsequent attempts succeed.
  }
  void Unsubscribe(const std::string&) override {
    unsub_calls.fetch_add(1, std::memory_order_relaxed);
  }
  std::atomic<int> attempts{0};
  std::atomic<int> unsub_calls{0};
};

TEST_F(NodeHybridRoutingTest, SubscribeScopedConcurrentRollbackAndRecovery) {
  auto mock = std::make_shared<FlakySubscribeBackend>();
  auto* reg = transport::TransportRegistry::Instance();
  ASSERT_TRUE(reg->RegisterBackend(mock));

  transport::HybridTransportRouter router("flaky_mock", reg);
  std::atomic<transport::HybridTransportRouter::SubscriptionId> id1{0};
  std::atomic<transport::HybridTransportRouter::SubscriptionId> id2{0};

  auto noop = [](const void*, size_t, const transport::MessageInfo&) {};
  std::thread t1([&]() { id1.store(router.SubscribeScoped("/flaky/ch", noop)); });
  std::thread t2([&]() { id2.store(router.SubscribeScoped("/flaky/ch", noop)); });
  t1.join();
  t2.join();

  // First attempt failed and cleaned up; the waiting thread retries and succeeds.
  EXPECT_TRUE((id1.load() == 0 && id2.load() != 0) ||
              (id1.load() != 0 && id2.load() == 0));
  if (id1.load() != 0) router.UnsubscribeScoped(id1.load());
  if (id2.load() != 0) router.UnsubscribeScoped(id2.load());
  EXPECT_EQ(mock->unsub_calls.load(), 1);

  reg->UnregisterBackend("flaky_mock");
}

#endif

}  // namespace
}  // namespace cyber
}  // namespace apollo
