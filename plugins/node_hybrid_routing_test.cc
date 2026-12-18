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

#include <condition_variable>
#include <mutex>
#include <utility>
#include <vector>

#include "cyber/component/component.h"
#include "cyber/cyber.h"
#include "cyber/data/data_visitor.h"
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

TEST(VisitorNotificationTest, RetiresOldVisitorsAndSnapshotsRegistrations) {
  const auto key = common::Hash("/test/visitor/reload");
  auto* notifier = data::DataNotifier::Instance();
  int retired = 0, active = 0, added = 0;
  for (int i = 0; i < 32; ++i) {
    data::DataVisitor<int> old(key, 4);
    old.RegisterNotifyCallback([&] { ++retired; });
  }
  EXPECT_FALSE(notifier->Notify(key));
  {
    data::DataVisitor<int> live(key, 4);
    std::unique_ptr<data::DataVisitor<int>> extra;
    live.RegisterNotifyCallback([&, count = 0]() mutable {
      active = ++count;
      if (count == 1) {
        extra = std::make_unique<data::DataVisitor<int>>(key, 4);
        extra->RegisterNotifyCallback([&] { ++added; });
      } else {
        live.RegisterNotifyCallback({});
      }
    });
    EXPECT_TRUE(notifier->Notify(key));
    EXPECT_EQ(added, 0);
    EXPECT_TRUE(notifier->Notify(key));
    EXPECT_TRUE(notifier->Notify(key));
    EXPECT_EQ(active, 2);
    EXPECT_EQ(added, 2);
  }
  EXPECT_FALSE(notifier->Notify(key));
  EXPECT_EQ(retired, 0);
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

  struct CompletionState {
    std::atomic<int> called{0};
    std::mutex mtx;
    std::condition_variable cv;
    bool done = false;
  };
  auto state = std::make_shared<CompletionState>();
  auto weak_reader =
      std::make_shared<std::weak_ptr<Reader<proto::Chatter>>>();
  auto reader = std::make_shared<Reader<proto::Chatter>>(
      MakeAttr("reentrant_sub", "/local_reentrant/ch"),
      [state, weak_reader](const std::shared_ptr<proto::Chatter>&) {
        state->called.fetch_add(1, std::memory_order_release);
        if (auto r = weak_reader->lock()) {
          r->Shutdown();
        }
        {
          std::lock_guard<std::mutex> lk(state->mtx);
          state->done = true;
        }
        state->cv.notify_all();
      });
  *weak_reader = reader;
  ASSERT_TRUE(reader->Init());

  auto writer = std::make_shared<Writer<proto::Chatter>>(
      MakeAttr("reentrant_pub", "/local_reentrant/ch"));
  ASSERT_TRUE(writer->Init());

  proto::Chatter msg;
  msg.set_content("ping");
  ASSERT_TRUE(writer->Write(msg));
  ASSERT_TRUE(writer->Write(msg));

  {
    std::unique_lock<std::mutex> lk(state->mtx);
    state->cv.wait_for(lk, std::chrono::seconds(2),
                       [&]() { return state->done; });
    EXPECT_TRUE(state->done);
  }
  EXPECT_EQ(state->called.load(std::memory_order_acquire), 1);
  writer->Shutdown();
  reader->Shutdown();
}


TEST_F(NodeHybridRoutingTest, ConcurrentMultiThreadPublishAndReentrantShutdown) {
  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/mt_reentrant/", "local");

  for (int iter = 0; iter < 15; ++iter) {
    const std::string ch = "/mt_reentrant/ch_" + std::to_string(iter);
    std::atomic<bool> stop_pubs{false};
    auto state = std::make_shared<std::atomic<int>>(0);
    auto weak_reader =
        std::make_shared<std::weak_ptr<Reader<proto::Chatter>>>();
    auto reader = std::make_shared<Reader<proto::Chatter>>(
        MakeAttr("mt_sub", ch),
        [state, weak_reader](const std::shared_ptr<proto::Chatter>&) {
          const int n = state->fetch_add(1, std::memory_order_relaxed);
          if (auto r = weak_reader->lock()) {
            if (n == 2) {
              r->Shutdown();
            }
            (void)r->GetDelaySec();
          }
        });
    *weak_reader = reader;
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


class SingleInputPluginComponent : public Component<proto::UnitTest> {
 public:
  bool Init() override { return true; }
  bool Proc(const std::shared_ptr<proto::UnitTest>& msg) override {
    if (!msg) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    received_.push_back(msg->case_name());
    cv_.notify_all();
    return true;
  }
  bool WaitForCount(size_t target, int timeout_ms) {
    std::unique_lock<std::mutex> lk(mtx_);
    return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                        [&]() { return received_.size() >= target; });
  }
  std::vector<std::string> Received() {
    std::lock_guard<std::mutex> lk(mtx_);
    return received_;
  }
 private:
  std::mutex mtx_;
  std::condition_variable cv_;
  std::vector<std::string> received_;
};

class DualInputPluginComponent
    : public Component<proto::UnitTest, proto::UnitTest> {
 public:
  bool Init() override { return true; }
  bool Proc(const std::shared_ptr<proto::UnitTest>& m0,
            const std::shared_ptr<proto::UnitTest>& m1) override {
    if (!m0 || !m1) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    pairs_.emplace_back(m0->case_name(), m1->case_name());
    cv_.notify_all();
    return true;
  }
  bool WaitForCount(size_t target, int timeout_ms) {
    std::unique_lock<std::mutex> lk(mtx_);
    return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                        [&]() { return pairs_.size() >= target; });
  }
  size_t Count() {
    std::lock_guard<std::mutex> lk(mtx_);
    return pairs_.size();
  }
 private:
  std::mutex mtx_;
  std::condition_variable cv_;
  std::vector<std::pair<std::string, std::string>> pairs_;
};

TEST_F(NodeHybridRoutingTest, ComponentDagDrivenByPluginTransportAndDeduplicated) {
  if (!apollo::cyber::OK()) {
    ASSERT_TRUE(apollo::cyber::Init("node_hybrid_routing_dag_test"));
  }
  auto* reg = transport::TransportRegistry::Instance();
  std::string zname, iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &zname, true));
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname, true));
  auto z = reg->GetBackend(zname);
  auto iox = reg->GetBackend(iname);
  ASSERT_NE(z, nullptr);
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(z->Init("mode=peer;multicast=0;shm=0"));
  ASSERT_TRUE(iox->Init("shm_hint=65536;buffer_size=8;wait_ms=2;spin_us=50"));

  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/p0_dag_z/", zname);
  router->AddRoute("/p0_dag_iox/", iname);

  const std::string ch_primary = "/p0_dag_z/primary";
  const std::string ch_aux = "/p0_dag_iox/aux";

  auto make_single_cfg = [&](const std::string& name, const std::string& ch) {
    proto::ComponentConfig cfg;
    cfg.set_name(name);
    auto* r = cfg.add_readers();
    r->set_channel(ch);
    r->set_pending_queue_size(16);
    return cfg;
  };

  auto comp_a = std::make_shared<SingleInputPluginComponent>();
  auto comp_b = std::make_shared<SingleInputPluginComponent>();
  auto comp_fusion = std::make_shared<DualInputPluginComponent>();
  struct CompGuard {
    std::shared_ptr<SingleInputPluginComponent> a;
    std::shared_ptr<SingleInputPluginComponent> b;
    std::shared_ptr<DualInputPluginComponent> f;
    ~CompGuard() {
      if (f) f->Shutdown();
      if (b) b->Shutdown();
      if (a) a->Shutdown();
    }
  } comp_guard{comp_a, comp_b, comp_fusion};

  ASSERT_TRUE(comp_a->Initialize(make_single_cfg("p0_comp_a", ch_primary)));
  ASSERT_TRUE(comp_b->Initialize(make_single_cfg("p0_comp_b", ch_primary)));

  // Mix a regular Node::CreateReader on the same channel to verify
  // regular callbacks and Component DAG coexist without duplicate dispatch.
  std::atomic<int> regular_reader_hits{0};
  auto sub_node = CreateNode("p0_dag_regular_reader");
  auto regular_reader = sub_node->CreateReader<proto::UnitTest>(
      ch_primary,
      [&regular_reader_hits](const std::shared_ptr<proto::UnitTest>&) {
        regular_reader_hits.fetch_add(1, std::memory_order_relaxed);
      });
  ASSERT_NE(regular_reader, nullptr);

  proto::ComponentConfig dual_cfg;
  dual_cfg.set_name("p0_comp_fusion");
  auto* r0 = dual_cfg.add_readers();
  r0->set_channel(ch_primary);
  r0->set_pending_queue_size(16);
  auto* r1 = dual_cfg.add_readers();
  r1->set_channel(ch_aux);
  r1->set_pending_queue_size(16);
  ASSERT_TRUE(comp_fusion->Initialize(dual_cfg));

  auto pub_node = CreateNode("p0_dag_publisher");
  auto w_primary = pub_node->CreateWriter<proto::UnitTest>(ch_primary);
  auto w_aux = pub_node->CreateWriter<proto::UnitTest>(ch_aux);
  ASSERT_NE(w_primary, nullptr);
  ASSERT_NE(w_aux, nullptr);

  std::this_thread::sleep_for(std::chrono::milliseconds(50));

  constexpr int kMsgs = 5;
  for (int i = 0; i < kMsgs; ++i) {
    auto m_aux = std::make_shared<proto::UnitTest>();
    m_aux->set_case_name("aux_" + std::to_string(i));
    ASSERT_TRUE(w_aux->Write(m_aux));

    auto m_pri = std::make_shared<proto::UnitTest>();
    m_pri->set_case_name("pri_" + std::to_string(i));
    ASSERT_TRUE(w_primary->Write(m_pri));
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }

  EXPECT_TRUE(comp_a->WaitForCount(kMsgs, 3000));
  EXPECT_TRUE(comp_b->WaitForCount(kMsgs, 3000));
  EXPECT_TRUE(comp_fusion->WaitForCount(1, 3000));

  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  const auto got_a = comp_a->Received();
  const auto got_b = comp_b->Received();
  ASSERT_EQ(got_a.size(), static_cast<size_t>(kMsgs));
  ASSERT_EQ(got_b.size(), static_cast<size_t>(kMsgs));
  for (int i = 0; i < kMsgs; ++i) {
    EXPECT_EQ(got_a[i], "pri_" + std::to_string(i));
    EXPECT_EQ(got_b[i], "pri_" + std::to_string(i));
  }
  EXPECT_GE(comp_fusion->Count(), 1u);
  EXPECT_LE(comp_fusion->Count(), static_cast<size_t>(kMsgs));
  EXPECT_EQ(regular_reader_hits.load(), kMsgs);

  // Partial shutdown: shutting down comp_b must leave comp_a receiving.
  comp_b->Shutdown();
  comp_guard.b.reset();
  auto m_extra = std::make_shared<proto::UnitTest>();
  m_extra->set_case_name("pri_extra");
  ASSERT_TRUE(w_primary->Write(m_extra));
  EXPECT_TRUE(comp_a->WaitForCount(kMsgs + 1, 3000));
  EXPECT_EQ(comp_a->Received().back(), "pri_extra");
}

class FailingInitPluginComponent : public Component<proto::UnitTest> {
 public:
  bool Init() override { return false; }
  bool Proc(const std::shared_ptr<proto::UnitTest>&) override { return true; }
};

class NonOwningPluginComponent
    : public Component<NullType, NullType, NullType, NullType> {
 public:
  bool Init() override { return true; }
};

TEST_F(NodeHybridRoutingTest,
       PreparedReadersWithSameNameAndChannelGetUniqueDispatchIds) {
  const std::string suffix = std::to_string(::getpid());
  const std::string channel = "/local_prepared/same_" + suffix;
  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/local_prepared/", "local");

  const proto::RoleAttributes attr = MakeAttr("prepared_same_node", channel);
  auto reader_a = std::make_shared<Reader<proto::UnitTest>>(attr);
  auto reader_b = std::make_shared<Reader<proto::UnitTest>>(attr);
  ASSERT_TRUE(reader_a->PrepareComponentInput());
  ASSERT_TRUE(reader_b->PrepareComponentInput());
  EXPECT_NE(reader_a->DispatchId(), reader_b->DispatchId());
  EXPECT_NE(reader_a->DispatchId(), reader_a->ChannelId());
  EXPECT_NE(reader_b->DispatchId(), reader_b->ChannelId());

  data::DataVisitor<proto::UnitTest> visitor_a(reader_a->DispatchId(), 8);
  data::DataVisitor<proto::UnitTest> visitor_b(reader_b->DispatchId(), 8);
  std::atomic<int> notified_a{0};
  std::atomic<int> notified_b{0};
  visitor_a.RegisterNotifyCallback(
      [&]() { notified_a.fetch_add(1, std::memory_order_release); });
  visitor_b.RegisterNotifyCallback(
      [&]() { notified_b.fetch_add(1, std::memory_order_release); });

  ASSERT_TRUE(reader_a->Init());
  ASSERT_TRUE(reader_b->Init());
  auto writer = std::make_shared<Writer<proto::UnitTest>>(
      MakeAttr("prepared_pub", channel));
  ASSERT_TRUE(writer->Init());
  EXPECT_EQ(writer->ActiveBackendName(), "local");

  proto::UnitTest msg;
  msg.set_case_name("once");
  ASSERT_TRUE(writer->Write(msg));
  for (int i = 0;
       i < 100 && (notified_a.load() < 1 || notified_b.load() < 1); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_EQ(notified_a.load(std::memory_order_acquire), 1);
  EXPECT_EQ(notified_b.load(std::memory_order_acquire), 1);

  writer->Shutdown();
  reader_a->Shutdown();
  reader_b->Shutdown();
}

TEST_F(NodeHybridRoutingTest,
       PreparedReaderDispatchKeysAreReusedAcrossReloads) {
  const std::string suffix = std::to_string(::getpid());
  const std::string channel = "/local_prepared/reuse_" + suffix;
  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/local_prepared/", "local");
  const proto::RoleAttributes attr = MakeAttr("prepared_reuse_node", channel);

  auto prepare = [&]() {
    auto reader = std::make_shared<Reader<proto::UnitTest>>(attr);
    EXPECT_TRUE(reader->PrepareComponentInput());
    return reader;
  };

  auto first = prepare();
  const uint64_t reuse_key = first->DispatchId();
  EXPECT_NE(reuse_key, 0u);
  first.reset();
  auto second = prepare();
  EXPECT_EQ(second->DispatchId(), reuse_key);

  auto live = prepare();
  EXPECT_NE(live->DispatchId(), second->DispatchId());
  const uint64_t live_key = live->DispatchId();
  auto third = prepare();
  EXPECT_NE(third->DispatchId(), second->DispatchId());
  EXPECT_NE(third->DispatchId(), live_key);
  second.reset();
  auto reused = prepare();
  EXPECT_EQ(reused->DispatchId(), reuse_key);
  third.reset();
  reused.reset();
  live.reset();

  auto lingering_reader = prepare();
  const uint64_t lingering_key = lingering_reader->DispatchId();
  auto visitor = std::make_unique<data::DataVisitor<proto::UnitTest>>(
      lingering_key, 8);
  lingering_reader.reset();
  auto replacement = prepare();
  EXPECT_NE(replacement->DispatchId(), lingering_key);
  visitor.reset();
  auto after_visitor = prepare();
  EXPECT_EQ(after_visitor->DispatchId(), lingering_key);
}

TEST_F(NodeHybridRoutingTest,
       FailedAndNonOwnerComponentShutdownPreserveUnrelatedTask) {
  if (!apollo::cyber::OK()) {
    ASSERT_TRUE(apollo::cyber::Init("node_hybrid_routing_component_owner"));
  }
  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/local_owner/", "local");

  auto* sched = scheduler::Instance();
  const std::string suffix = std::to_string(::getpid());
  const std::string failed_name = "node_hybrid_failed_" + suffix;
  const std::string nonowner_name = "node_hybrid_nonowner_" + suffix;
  const std::string task_fail_name = "node_hybrid_task_fail_" + suffix;

  ASSERT_TRUE(sched->CreateTask([]() {}, failed_name));
  ASSERT_TRUE(sched->CreateTask([]() {}, nonowner_name));
  ASSERT_TRUE(sched->CreateTask([]() {}, task_fail_name));

  auto failed = std::make_shared<FailingInitPluginComponent>();
  proto::ComponentConfig failed_cfg;
  failed_cfg.set_name(failed_name);
  auto* failed_reader = failed_cfg.add_readers();
  failed_reader->set_channel("/local_owner/failed_" + suffix);
  failed_reader->set_pending_queue_size(8);
  EXPECT_FALSE(failed->Initialize(failed_cfg));
  failed->Shutdown();
  EXPECT_FALSE(sched->CreateTask([]() {}, failed_name));

  auto nonowner = std::make_shared<NonOwningPluginComponent>();
  proto::ComponentConfig nonowner_cfg;
  nonowner_cfg.set_name(nonowner_name);
  EXPECT_TRUE(nonowner->Initialize(nonowner_cfg));
  nonowner->Shutdown();
  EXPECT_FALSE(sched->CreateTask([]() {}, nonowner_name));

  auto task_failed = std::make_shared<SingleInputPluginComponent>();
  proto::ComponentConfig task_failed_cfg;
  task_failed_cfg.set_name(task_fail_name);
  auto* task_failed_reader = task_failed_cfg.add_readers();
  task_failed_reader->set_channel("/local_owner/task_failed_" + suffix);
  task_failed_reader->set_pending_queue_size(8);
  EXPECT_FALSE(task_failed->Initialize(task_failed_cfg));
  task_failed->Shutdown();
  EXPECT_FALSE(sched->CreateTask([]() {}, task_fail_name));

  auto no_node = std::make_shared<FailingInitPluginComponent>();
  no_node->Shutdown();

  EXPECT_TRUE(sched->RemoveTask(failed_name));
  EXPECT_TRUE(sched->RemoveTask(nonowner_name));
  EXPECT_TRUE(sched->RemoveTask(task_fail_name));
}

TEST_F(NodeHybridRoutingTest, ComponentReplayIsPrivateAcrossRouteChanges) {
  if (!apollo::cyber::OK()) {
    ASSERT_TRUE(apollo::cyber::Init("node_hybrid_routing_replay_test"));
  }
  auto* reg = transport::TransportRegistry::Instance();
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH));
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH));
  auto z = reg->GetBackend("zenoh");
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_TRUE(z && iox);
  ASSERT_TRUE(z->Init("mode=peer;multicast=0;shm=0"));
  ASSERT_TRUE(iox->Init("shm_hint=65536;buffer_size=8;wait_ms=2;spin_us=50"));
  auto* router = transport::HybridTransportRouter::Global();
  const std::string ch = "/p0_dag/replay_" + std::to_string(getpid());
  transport::TransportQos qos;
  qos.durability = transport::QosDurability::kTransientLocal;
  auto send = [&](const transport::TransportBackendPtr& backend,
                  const std::string& value) {
    proto::UnitTest msg;
    msg.set_case_name(value);
    const std::string bytes = msg.SerializeAsString();
    return router->PublishOnBackend(backend, ch, bytes.data(), bytes.size(),
                                    transport::MessageInfo{});
  };

  struct Inputs {
    std::vector<std::shared_ptr<SingleInputPluginComponent>> components;
    ~Inputs() {
      for (auto& c : components) c->Shutdown();
    }
  } inputs;
  for (const auto& backend : {z, iox}) {
    router->AddRoute(ch, backend->Name());
    ASSERT_TRUE(router->ConfigurePublisher(ch, qos, backend));
    ASSERT_TRUE(send(backend, backend->Name()));
    auto c = std::make_shared<SingleInputPluginComponent>();
    proto::ComponentConfig cfg;
    cfg.set_name("replay_" + backend->Name());
    auto* reader = cfg.add_readers();
    reader->set_channel(ch);
    reader->set_pending_queue_size(8);
    reader->mutable_qos_profile()->set_durability(
        proto::DURABILITY_TRANSIENT_LOCAL);
    inputs.components.push_back(c);
    ASSERT_TRUE(c->Initialize(cfg));
    ASSERT_TRUE(c->WaitForCount(1, 2000));
  }
  ASSERT_TRUE(send(iox, "B"));
  ASSERT_TRUE(inputs.components[1]->WaitForCount(2, 2000));
  ASSERT_TRUE(send(z, "C"));
  ASSERT_TRUE(inputs.components[0]->WaitForCount(2, 2000));
  EXPECT_EQ(inputs.components[0]->Received(),
            (std::vector<std::string>{"zenoh", "C"}));
  EXPECT_EQ(inputs.components[1]->Received(),
            (std::vector<std::string>{"iceoryx2", "B"}));
  router->ReleasePublisher(ch, iox);
  router->ReleasePublisher(ch, z);
}

#endif

}  // namespace
}  // namespace cyber
}  // namespace apollo
