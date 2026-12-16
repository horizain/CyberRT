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
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "cyber/cyber.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/node.h"
#include "cyber/proto/qos_profile.pb.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/backend/transport_qos.h"
#include "cyber/transport/backend/transport_qos_proto.h"

namespace apollo {
namespace cyber {
namespace transport {
namespace {

class ScopedPluginUnload {
 public:
  ~ScopedPluginUnload() {
    auto* reg = TransportRegistry::Instance();
    if (reg) {
      reg->UnloadAllPlugins();
    }
  }
};

// Mock ABI v3 backend that intentionally does NOT support v4 virtuals
// (and records a violation if SupportsQos is ever invoked on it).
class MockV3Backend final : public ITransportBackend {
 public:
  std::string Name() const override { return "mock_v3"; }
  bool Init(const std::string& = "") override { return true; }
  void Shutdown() override {}

  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) override {
    RawMessageCallback cb;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = subs_.find(channel);
      if (it != subs_.end()) cb = it->second;
    }
    if (cb) {
      cb(data, size, info);
    }
    return true;
  }

  bool Subscribe(const std::string& channel, RawMessageCallback cb) override {
    std::lock_guard<std::mutex> lk(mu_);
    subs_[channel] = std::move(cb);
    return true;
  }

  void Unsubscribe(const std::string& channel) override {
    std::lock_guard<std::mutex> lk(mu_);
    subs_.erase(channel);
  }

  // If the router ever calls this on a v3-registered backend, record a violation.
  bool SupportsQos() const override {
    v4_called_.store(true);
    return true;
  }

  bool WasV4MethodCalled() const { return v4_called_.load(); }

 private:
  mutable std::atomic<bool> v4_called_{false};
  std::mutex mu_;
  std::unordered_map<std::string, RawMessageCallback> subs_;
};

TEST(CyberV11QosTest, ProtoToTransportQosConversion) {
  proto::QosProfile p;
  p.set_reliability(proto::RELIABILITY_BEST_EFFORT);
  p.set_durability(proto::DURABILITY_TRANSIENT_LOCAL);
  p.set_history(proto::HISTORY_KEEP_ALL);
  p.set_depth(16);
  p.set_deadline_ms(100);
  p.set_liveliness_lease_ms(250);

  TransportQos qos = TransportQosFromProto(p);
  EXPECT_EQ(qos.reliability, QosReliability::kBestEffort);
  EXPECT_EQ(qos.durability, QosDurability::kTransientLocal);
  EXPECT_EQ(qos.history, QosHistory::kKeepAll);
  EXPECT_EQ(qos.depth, 16u);
  EXPECT_EQ(qos.EffectiveDepth(), TransportQos::kMaxDepth);
  EXPECT_EQ(qos.deadline_ms, 100u);
  EXPECT_EQ(qos.liveliness_lease_ms, 250u);
  EXPECT_TRUE(qos.IsTransientLocal());
  EXPECT_TRUE(qos.IsBestEffort());
  EXPECT_TRUE(qos.HasTimers());

  TransportQos clamp_low;
  clamp_low.depth = 0;
  EXPECT_EQ(clamp_low.EffectiveDepth(), TransportQos::kMinDepth);

  TransportQos clamp_high;
  clamp_high.depth = 999999;
  EXPECT_EQ(clamp_high.EffectiveDepth(), TransportQos::kMaxDepth);
}

TEST(CyberV11QosTest, RetiredV4BackendDoesNotAcquireV5Replay) {
  auto* reg = TransportRegistry::Instance();
  auto mock = std::make_shared<MockV3Backend>();
  ASSERT_TRUE(reg->RegisterBackendWithAbi(mock, 4));
  ASSERT_TRUE(reg->UnregisterBackend(mock->Name()));
  EXPECT_TRUE(reg->IsV4Capable(mock.get()));
  EXPECT_FALSE(reg->IsV5Capable(mock.get()));
  EXPECT_FALSE(reg->RegisterBackendWithAbi(mock, 5));
  ASSERT_TRUE(reg->RegisterBackendWithAbi(mock, 4));
  EXPECT_TRUE(reg->UnregisterBackend(mock->Name()));
}

TEST(CyberV11QosTest, AbiV3BackwardCompatAndRouterLatchCache) {
  auto* reg = TransportRegistry::Instance();
  auto mock = std::make_shared<MockV3Backend>();
  ASSERT_TRUE(reg->RegisterBackendWithAbi(mock, 3));

  EXPECT_EQ(reg->GetBackendAbiVersion("mock_v3"), 3u);
  EXPECT_FALSE(reg->IsV4Capable(mock.get()));

  auto* router = HybridTransportRouter::Global();
  const std::string ch = "/v11/qos/mock_v3_latch";

  TransportQos pub_qos;
  pub_qos.durability = QosDurability::kTransientLocal;
  pub_qos.depth = 3;
  EXPECT_TRUE(router->ConfigurePublisher(ch, pub_qos, mock));

  // Publish 5 messages before any subscriber joins.
  for (int i = 1; i <= 5; ++i) {
    std::string payload = "msg_" + std::to_string(i);
    MessageInfo info;
    info.set_seq_num(static_cast<uint64_t>(i));
    EXPECT_TRUE(router->PublishOnBackend(mock, ch, payload.data(),
                                         payload.size(), info));
  }

  // Late joiner with TRANSIENT_LOCAL should receive last 3 messages (msg_3..5).
  std::vector<std::string> received;
  std::mutex mu;
  TransportQos sub_qos;
  sub_qos.durability = QosDurability::kTransientLocal;
  sub_qos.depth = 3;
  uint64_t sid = router->SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        std::lock_guard<std::mutex> lk(mu);
        received.emplace_back(static_cast<const char*>(data), size);
      },
      sub_qos, nullptr, mock);
  EXPECT_GT(sid, 0u);

  {
    std::lock_guard<std::mutex> lk(mu);
    ASSERT_EQ(received.size(), 3u);
    EXPECT_EQ(received[0], "msg_3");
    EXPECT_EQ(received[1], "msg_4");
    EXPECT_EQ(received[2], "msg_5");
  }

  // VOLATILE late joiner should NOT receive latched messages.
  std::vector<std::string> volatile_rx;
  TransportQos vol_qos;
  vol_qos.durability = QosDurability::kVolatile;
  uint64_t vid = router->SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        volatile_rx.emplace_back(static_cast<const char*>(data), size);
      },
      vol_qos, nullptr, mock);
  EXPECT_GT(vid, 0u);
  EXPECT_TRUE(volatile_rx.empty());

  // Critical ABI safety guarantee: router must never invoke v4 virtuals on a v3
  // backend.
  EXPECT_FALSE(mock->WasV4MethodCalled());

  router->UnsubscribeScoped(sid);
  router->UnsubscribeScoped(vid);
  ASSERT_TRUE(reg->UnregisterBackend("mock_v3"));
  EXPECT_FALSE(reg->IsV4Capable(mock.get()));
  EXPECT_FALSE(reg->IsV5Capable(mock.get()));
  router->ReleasePublisher(ch, mock);
  EXPECT_FALSE(mock->WasV4MethodCalled());
}

TEST(CyberV11QosTest, DeadlineAndLivelinessCallbacks) {
  auto* router = HybridTransportRouter::Global();
  auto local_backend = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local_backend, nullptr);
  const std::string ch = "/v11/qos/deadline_liveliness";

  std::mutex mu;
  std::condition_variable cv;
  int deadline_missed = 0;
  int liveliness_lost = 0;
  int liveliness_restored = 0;

  TransportQos sub_qos;
  sub_qos.deadline_ms = 60;
  sub_qos.liveliness_lease_ms = 120;

  uint64_t sid = router->SubscribeScoped(
      ch, [](const void*, size_t, const MessageInfo&) {}, sub_qos,
      [&](const QosEvent& ev) {
        std::lock_guard<std::mutex> lk(mu);
        EXPECT_EQ(ev.channel, ch);
        if (ev.type == QosEventType::kDeadlineMissed) {
          ++deadline_missed;
        } else if (ev.type == QosEventType::kLivelinessLost) {
          ++liveliness_lost;
        } else if (ev.type == QosEventType::kLivelinessRestored) {
          ++liveliness_restored;
        }
        cv.notify_all();
      },
      local_backend);
  EXPECT_GT(sid, 0u);

  // Wait for both deadline missed and liveliness lost to fire.
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1500), [&] {
      return deadline_missed >= 1 && liveliness_lost >= 1;
    }));
  }

  // Publish a message -> liveliness should be restored!
  const std::string ping = "alive";
  MessageInfo info;
  info.set_seq_num(1);
  router->PublishOnBackend(local_backend, ch, ping.data(), ping.size(), info);

  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1000),
                            [&] { return liveliness_restored >= 1; }));
  }

  router->UnsubscribeScoped(sid);
}

TEST(CyberV11QosTest, ZenohPluginQosTransientLocalAndBestEffort) {
#ifdef CYBER_ZENOH_PLUGIN_PATH
  ScopedPluginUnload unload_guard;
  auto* reg = TransportRegistry::Instance();
  std::string loaded_name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded_name, true));
  EXPECT_EQ(reg->GetBackendAbiVersion("zenoh"), kTransportPluginAbiVersion);

  auto backend = reg->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init());
  EXPECT_TRUE(reg->IsV4Capable(backend.get()));
  EXPECT_TRUE(backend->SupportsQos());

  auto* router = HybridTransportRouter::Global();
  const std::string ch = "/v11/qos/zenoh_latch";

  TransportQos pub_qos;
  pub_qos.durability = QosDurability::kTransientLocal;
  pub_qos.reliability = QosReliability::kReliable;
  pub_qos.depth = 2;
  EXPECT_TRUE(router->ConfigurePublisher(ch, pub_qos, backend));

  for (int i = 1; i <= 4; ++i) {
    std::string payload = "zmsg_" + std::to_string(i);
    MessageInfo info;
    info.set_seq_num(static_cast<uint64_t>(i));
    EXPECT_TRUE(router->PublishOnBackend(backend, ch, payload.data(),
                                         payload.size(), info));
  }

  // Late joiner should get zmsg_3 and zmsg_4.
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> rx;
  TransportQos sub_qos;
  sub_qos.durability = QosDurability::kTransientLocal;
  sub_qos.depth = 2;

  uint64_t sid = router->SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        std::lock_guard<std::mutex> lk(mu);
        rx.emplace_back(static_cast<const char*>(data), size);
        cv.notify_all();
      },
      sub_qos, nullptr, backend);
  EXPECT_GT(sid, 0u);

  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                            [&] { return rx.size() >= 2u; }));
    EXPECT_EQ(rx[0], "zmsg_3");
    EXPECT_EQ(rx[1], "zmsg_4");
  }

  // BEST_EFFORT channel test.
  const std::string be_ch = "/v11/qos/zenoh_best_effort";
  TransportQos be_qos;
  be_qos.reliability = QosReliability::kBestEffort;
  be_qos.durability = QosDurability::kVolatile;
  EXPECT_TRUE(router->ConfigurePublisher(be_ch, be_qos, backend));

  int be_count = 0;
  uint64_t be_sid = router->SubscribeScoped(
      be_ch,
      [&](const void*, size_t, const MessageInfo&) {
        std::lock_guard<std::mutex> lk(mu);
        ++be_count;
        cv.notify_all();
      },
      be_qos, nullptr, backend);
  EXPECT_GT(be_sid, 0u);

  const std::string be_msg = "fast_frame";
  MessageInfo info;
  info.set_seq_num(1);
  EXPECT_TRUE(router->PublishOnBackend(backend, be_ch, be_msg.data(),
                                       be_msg.size(), info));
  {
    std::unique_lock<std::mutex> lk(mu);
    EXPECT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                            [&] { return be_count >= 1; }));
  }

  router->UnsubscribeScoped(be_sid);
  router->ReleasePublisher(be_ch, backend);
  router->UnsubscribeScoped(sid);
  router->ReleasePublisher(ch, backend);
  backend.reset();
#else
  GTEST_SKIP() << "CYBER_ZENOH_PLUGIN_PATH not defined";
#endif
}

TEST(CyberV11QosTest, Iceoryx2PluginQosTransientLocal) {
#ifdef CYBER_ICEORYX2_PLUGIN_PATH
  ScopedPluginUnload unload_guard;
  auto* reg = TransportRegistry::Instance();
  std::string loaded_name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &loaded_name, true));
  EXPECT_EQ(reg->GetBackendAbiVersion("iceoryx2"), kTransportPluginAbiVersion);

  auto backend = reg->GetBackend("iceoryx2");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init());
  EXPECT_TRUE(reg->IsV4Capable(backend.get()));
  EXPECT_TRUE(backend->SupportsQos());

  auto* router = HybridTransportRouter::Global();
  const std::string ch =
      "/v11/qos/iox2_latch_" + std::to_string(static_cast<int>(getpid()));

  TransportQos pub_qos;
  pub_qos.durability = QosDurability::kTransientLocal;
  pub_qos.depth = 2;
  EXPECT_TRUE(router->ConfigurePublisher(ch, pub_qos, backend));

  for (int i = 1; i <= 3; ++i) {
    std::string payload = "iox_" + std::to_string(i);
    MessageInfo info;
    info.set_seq_num(static_cast<uint64_t>(i));
    EXPECT_TRUE(router->PublishOnBackend(backend, ch, payload.data(),
                                         payload.size(), info));
  }

  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> rx;
  TransportQos sub_qos;
  sub_qos.durability = QosDurability::kTransientLocal;
  sub_qos.depth = 2;

  uint64_t sid = router->SubscribeScoped(
      ch,
      [&](const void* data, size_t size, const MessageInfo&) {
        std::lock_guard<std::mutex> lk(mu);
        rx.emplace_back(static_cast<const char*>(data), size);
        cv.notify_all();
      },
      sub_qos, nullptr, backend);
  EXPECT_GT(sid, 0u);

  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                            [&] { return rx.size() >= 2u; }));
    EXPECT_EQ(rx[0], "iox_2");
    EXPECT_EQ(rx[1], "iox_3");
  }

  router->UnsubscribeScoped(sid);
  router->ReleasePublisher(ch, backend);
  backend.reset();
#else
  GTEST_SKIP() << "CYBER_ICEORYX2_PLUGIN_PATH not defined";
#endif
}

TEST(CyberV11QosTest, WriterReaderEndToEndQosAndDeadline) {
#ifdef CYBER_ZENOH_PLUGIN_PATH
  ScopedPluginUnload unload_guard;
  auto* reg = TransportRegistry::Instance();
  std::string loaded_name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded_name, true));
  auto zbackend = reg->GetBackend("zenoh");
  ASSERT_NE(zbackend, nullptr);
  ASSERT_TRUE(zbackend->Init());

  auto* router = HybridTransportRouter::Global();
  const std::string ch = "/v11/qos/writer_reader_e2e";
  router->AddRoute(ch, "zenoh");

  auto node = CreateNode("qos_e2e_node");
  ASSERT_NE(node, nullptr);

  proto::RoleAttributes writer_attr;
  writer_attr.set_channel_name(ch);
  writer_attr.mutable_qos_profile()->set_durability(
      proto::DURABILITY_TRANSIENT_LOCAL);
  writer_attr.mutable_qos_profile()->set_depth(2);

  auto writer = node->CreateWriter<message::RawMessage>(writer_attr);
  ASSERT_NE(writer, nullptr);

  EXPECT_TRUE(writer->Write(std::make_shared<message::RawMessage>("alpha")));
  EXPECT_TRUE(writer->Write(std::make_shared<message::RawMessage>("beta")));
  EXPECT_TRUE(writer->Write(std::make_shared<message::RawMessage>("gamma")));

  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::string> rx;
  int deadline_events = 0;

  ReaderConfig reader_cfg;
  reader_cfg.channel_name = ch;
  reader_cfg.qos_profile.set_durability(proto::DURABILITY_TRANSIENT_LOCAL);
  reader_cfg.qos_profile.set_depth(2);
  reader_cfg.qos_profile.set_deadline_ms(80);

  auto reader = node->CreateReader<message::RawMessage>(
      reader_cfg, [&](const std::shared_ptr<message::RawMessage>& msg) {
        std::lock_guard<std::mutex> lk(mu);
        rx.push_back(msg->message);
        cv.notify_all();
      });
  ASSERT_NE(reader, nullptr);

  reader->SetQosEventCallback([&](const QosEvent& ev) {
    if (ev.type == QosEventType::kDeadlineMissed) {
      std::lock_guard<std::mutex> lk(mu);
      ++deadline_events;
      cv.notify_all();
    }
  });

  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1500),
                            [&] { return rx.size() >= 2u; }));
    EXPECT_EQ(rx[0], "beta");
    EXPECT_EQ(rx[1], "gamma");
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1500),
                            [&] { return deadline_events >= 1; }));
  }

  reader->Shutdown();
  writer->Shutdown();
  reader.reset();
  writer.reset();
  node.reset();
  router->RemoveRoute(ch);
  zbackend.reset();
#else
  GTEST_SKIP() << "CYBER_ZENOH_PLUGIN_PATH not defined";
#endif
}

TEST(CyberV11QosTest, VolatileReleasePreservesTransientLocalAndSecondSubReplays) {
  auto* router = HybridTransportRouter::Global();
  auto local_backend = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local_backend, nullptr);
  const std::string ch = "/v11/qos/coexisting_writers";

  TransportQos tl_qos;
  tl_qos.durability = QosDurability::kTransientLocal;
  tl_qos.depth = 2;
  TransportQos vol_qos;
  vol_qos.durability = QosDurability::kVolatile;

  EXPECT_TRUE(router->ConfigurePublisher(ch, tl_qos, local_backend));
  EXPECT_TRUE(router->ConfigurePublisher(ch, vol_qos, local_backend));

  // Releasing the VOLATILE writer must NOT destroy the TRANSIENT_LOCAL cache.
  router->ReleasePublisher(ch, local_backend);

  MessageInfo info;
  info.set_seq_num(1);
  EXPECT_TRUE(router->PublishOnBackend(local_backend, ch, "k1", 2, info));
  info.set_seq_num(2);
  EXPECT_TRUE(router->PublishOnBackend(local_backend, ch, "k2", 2, info));

  std::vector<std::string> sub1_rx;
  uint64_t s1 = router->SubscribeScoped(
      ch,
      [&](const void* d, size_t n, const MessageInfo&) {
        sub1_rx.emplace_back(static_cast<const char*>(d), n);
      },
      tl_qos, nullptr, local_backend);
  ASSERT_EQ(sub1_rx.size(), 2u);
  EXPECT_EQ(sub1_rx[0], "k1");
  EXPECT_EQ(sub1_rx[1], "k2");

  // 2nd late-joining TRANSIENT_LOCAL subscriber on the active channel.
  std::vector<std::string> sub2_rx;
  uint64_t s2 = router->SubscribeScoped(
      ch,
      [&](const void* d, size_t n, const MessageInfo&) {
        sub2_rx.emplace_back(static_cast<const char*>(d), n);
      },
      tl_qos, nullptr, local_backend);
  ASSERT_EQ(sub2_rx.size(), 2u);
  EXPECT_EQ(sub2_rx[0], "k1");
  EXPECT_EQ(sub2_rx[1], "k2");

  router->UnsubscribeScoped(s1);
  router->UnsubscribeScoped(s2);
  router->ReleasePublisher(ch, local_backend);
}

TEST(CyberV11QosTest, ReentrantUnsubscribeInsideQosEventCallback) {
  auto* router = HybridTransportRouter::Global();
  auto local_backend = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local_backend, nullptr);
  const std::string ch = "/v11/qos/reentrant_unsub";

  std::mutex mu;
  std::condition_variable cv;
  bool unsubscribed = false;
  std::atomic<uint64_t> sid_holder{0};

  TransportQos sub_qos;
  sub_qos.deadline_ms = 50;

  uint64_t sid = router->SubscribeScoped(
      ch, [](const void*, size_t, const MessageInfo&) {}, sub_qos,
      [&](const QosEvent& ev) {
        if (ev.type == QosEventType::kDeadlineMissed) {
          uint64_t id = sid_holder.exchange(0);
          if (id != 0) {
            router->UnsubscribeScoped(id);
            std::lock_guard<std::mutex> lk(mu);
            unsubscribed = true;
            cv.notify_all();
          }
        }
      },
      local_backend);
  ASSERT_GT(sid, 0u);
  sid_holder.store(sid);

  std::unique_lock<std::mutex> lk(mu);
  ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1500),
                          [&] { return unsubscribed; }));
}


TEST(CyberV11QosTest, MergeChannelQosNeverDowngradesContract) {
  TransportQos rel_tl;
  rel_tl.reliability = QosReliability::kReliable;
  rel_tl.durability = QosDurability::kTransientLocal;
  rel_tl.depth = 4;
  rel_tl.deadline_ms = 50;
  rel_tl.liveliness_lease_ms = 200;

  TransportQos be_vol;
  be_vol.reliability = QosReliability::kBestEffort;
  be_vol.durability = QosDurability::kVolatile;
  be_vol.depth = 1;
  be_vol.deadline_ms = 0;
  be_vol.liveliness_lease_ms = 80;

  const TransportQos m1 = MergeChannelQos(rel_tl, be_vol);
  EXPECT_EQ(m1.reliability, QosReliability::kReliable);
  EXPECT_EQ(m1.durability, QosDurability::kTransientLocal);
  EXPECT_EQ(m1.EffectiveDepth(), 4u);
  EXPECT_EQ(m1.deadline_ms, 50u);
  EXPECT_EQ(m1.liveliness_lease_ms, 80u);

  const TransportQos m2 = MergeChannelQos(be_vol, rel_tl);
  EXPECT_EQ(m2.reliability, QosReliability::kReliable);
  EXPECT_EQ(m2.durability, QosDurability::kTransientLocal);
  EXPECT_EQ(m2.EffectiveDepth(), 4u);
  EXPECT_EQ(m2.deadline_ms, 50u);
  EXPECT_EQ(m2.liveliness_lease_ms, 80u);

  TransportQos be_only = MergeChannelQos(be_vol, be_vol);
  EXPECT_EQ(be_only.reliability, QosReliability::kBestEffort);
  EXPECT_EQ(be_only.durability, QosDurability::kVolatile);

  TransportQos sys_def;
  sys_def.reliability = QosReliability::kSystemDefault;
  sys_def.durability = QosDurability::kSystemDefault;
  sys_def.history = QosHistory::kSystemDefault;
  sys_def.depth = 0;
  const TransportQos m_sys = MergeChannelQos(sys_def, be_vol);
  EXPECT_EQ(m_sys.reliability, QosReliability::kReliable);
  EXPECT_EQ(m_sys.EffectiveDepth(), TransportQos::kMinDepth);

  TransportQos keep_all;
  keep_all.history = QosHistory::kKeepAll;
  keep_all.depth = 2;
  const TransportQos m_ka = MergeChannelQos(be_vol, keep_all);
  EXPECT_EQ(m_ka.history, QosHistory::kKeepAll);
  EXPECT_EQ(m_ka.EffectiveDepth(), TransportQos::kMaxDepth);
}

namespace {

struct ScopedRouterPub {
  HybridTransportRouter* router = nullptr;
  std::string channel;
  TransportBackendPtr backend;
  bool active = false;
  ~ScopedRouterPub() {
    if (active && router) {
      router->ReleasePublisher(channel, backend);
    }
  }
};

struct ScopedRouterSub {
  HybridTransportRouter* router = nullptr;
  uint64_t id = 0;
  ~ScopedRouterSub() {
    if (id > 0 && router) {
      router->UnsubscribeScoped(id);
    }
  }
};

struct StallState {
  std::mutex mu;
  std::condition_variable cv;
  bool entered_cb = false;
  bool release_cb = false;
  std::vector<std::string> rx;
  ~StallState() {
    std::lock_guard<std::mutex> lk(mu);
    release_cb = true;
    cv.notify_all();
  }
};

void VerifyOrderIndependentLatchOnBackend(const TransportBackendPtr& backend,
                                          const std::string& tag) {
  auto* router = HybridTransportRouter::Global();
  const std::string pid_s = std::to_string(static_cast<int>(getpid()));

  // Scenario A & B: Publisher publishes 4 messages first, VOLATILE sub joins 1st,
  // TRANSIENT_LOCAL(depth=4) sub joins 2nd, live msg 5 arrives, then shallow
  // TRANSIENT_LOCAL(depth=1) joins 3rd and deep TRANSIENT_LOCAL(depth=4) joins
  // 4th.
  {
    const std::string ch = "/v11/qos/p1_8_order_a_" + tag + "_" + pid_s;
    TransportQos pub_qos;
    pub_qos.durability = QosDurability::kTransientLocal;
    pub_qos.reliability = QosReliability::kReliable;
    pub_qos.depth = 4;
    ASSERT_TRUE(router->ConfigurePublisher(ch, pub_qos, backend));

    for (int i = 1; i <= 4; ++i) {
      std::string payload = tag + "_m" + std::to_string(i);
      MessageInfo info;
      info.set_seq_num(static_cast<uint64_t>(i));
      ASSERT_TRUE(router->PublishOnBackend(backend, ch, payload.data(),
                                           payload.size(), info));
    }

    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::string> vol_rx;
    std::vector<std::string> tl_rx;

    // 1st subscriber: VOLATILE -> must NOT receive historical m1..m4.
    TransportQos vol_qos;
    vol_qos.durability = QosDurability::kVolatile;
    vol_qos.depth = 1;
    uint64_t s_vol = router->SubscribeScoped(
        ch,
        [&](const void* d, size_t n, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          vol_rx.emplace_back(static_cast<const char*>(d), n);
          cv.notify_all();
        },
        vol_qos, nullptr, backend);
    ASSERT_GT(s_vol, 0u);

    // Give async subscriber worker a brief moment to verify no history leaked.
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    {
      std::lock_guard<std::mutex> lk(mu);
      EXPECT_TRUE(vol_rx.empty()) << "VOLATILE sub leaked history on " << tag;
    }

    // 2nd subscriber: TRANSIENT_LOCAL(depth=4) -> must receive m1..m4.
    TransportQos tl4_qos;
    tl4_qos.durability = QosDurability::kTransientLocal;
    tl4_qos.depth = 4;
    uint64_t s_tl = router->SubscribeScoped(
        ch,
        [&](const void* d, size_t n, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          tl_rx.emplace_back(static_cast<const char*>(d), n);
          cv.notify_all();
        },
        tl4_qos, nullptr, backend);
    ASSERT_GT(s_tl, 0u);

    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                              [&] { return tl_rx.size() >= 4u; }))
          << "TRANSIENT_LOCAL sub after VOLATILE missed latch on " << tag;
      ASSERT_EQ(tl_rx.size(), 4u);
      EXPECT_EQ(tl_rx[0], tag + "_m1");
      EXPECT_EQ(tl_rx[1], tag + "_m2");
      EXPECT_EQ(tl_rx[2], tag + "_m3");
      EXPECT_EQ(tl_rx[3], tag + "_m4");
      EXPECT_TRUE(vol_rx.empty()) << "VOLATILE sub received replay on " << tag;
    }

    // Live message 5 -> both VOLATILE and TRANSIENT_LOCAL receive m5.
    {
      std::string p5 = tag + "_m5";
      MessageInfo info;
      info.set_seq_num(5);
      ASSERT_TRUE(
          router->PublishOnBackend(backend, ch, p5.data(), p5.size(), info));
    }
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000), [&] {
        return vol_rx.size() >= 1u && tl_rx.size() >= 5u;
      }));
      EXPECT_EQ(vol_rx.size(), 1u);
      EXPECT_EQ(vol_rx[0], tag + "_m5");
      EXPECT_EQ(tl_rx.size(), 5u);
      EXPECT_EQ(tl_rx[4], tag + "_m5");
    }

    // 3rd subscriber: shallow TRANSIENT_LOCAL(depth=1) -> gets [m5].
    std::vector<std::string> shallow_rx;
    TransportQos tl1_qos;
    tl1_qos.durability = QosDurability::kTransientLocal;
    tl1_qos.depth = 1;
    uint64_t s_shallow = router->SubscribeScoped(
        ch,
        [&](const void* d, size_t n, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          shallow_rx.emplace_back(static_cast<const char*>(d), n);
          cv.notify_all();
        },
        tl1_qos, nullptr, backend);
    ASSERT_GT(s_shallow, 0u);
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                              [&] { return shallow_rx.size() >= 1u; }));
      ASSERT_EQ(shallow_rx.size(), 1u);
      EXPECT_EQ(shallow_rx[0], tag + "_m5");
    }

    // 4th subscriber: deep TRANSIENT_LOCAL(depth=4) -> gets [m2, m3, m4, m5].
    std::vector<std::string> deep_rx;
    uint64_t s_deep = router->SubscribeScoped(
        ch,
        [&](const void* d, size_t n, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          deep_rx.emplace_back(static_cast<const char*>(d), n);
          cv.notify_all();
        },
        tl4_qos, nullptr, backend);
    ASSERT_GT(s_deep, 0u);
    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                              [&] { return deep_rx.size() >= 4u; }));
      ASSERT_EQ(deep_rx.size(), 4u);
      EXPECT_EQ(deep_rx[0], tag + "_m2");
      EXPECT_EQ(deep_rx[1], tag + "_m3");
      EXPECT_EQ(deep_rx[2], tag + "_m4");
      EXPECT_EQ(deep_rx[3], tag + "_m5");
    }

    router->UnsubscribeScoped(s_deep);
    router->UnsubscribeScoped(s_shallow);
    router->UnsubscribeScoped(s_tl);
    router->UnsubscribeScoped(s_vol);
    router->ReleasePublisher(ch, backend);
  }

  // Scenario C: VOLATILE subscriber subscribes BEFORE any publisher exists,
  // then TRANSIENT_LOCAL publisher configures & publishes k1..k3, then late
  // TRANSIENT_LOCAL subscriber joins and must receive k1..k3.
  {
    const std::string ch = "/v11/qos/p1_8_order_c_" + tag + "_" + pid_s;
    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::string> vol_rx;
    std::vector<std::string> late_tl_rx;

    TransportQos vol_qos;
    vol_qos.durability = QosDurability::kVolatile;
    uint64_t s_vol = router->SubscribeScoped(
        ch,
        [&](const void* d, size_t n, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          vol_rx.emplace_back(static_cast<const char*>(d), n);
          cv.notify_all();
        },
        vol_qos, nullptr, backend);
    ASSERT_GT(s_vol, 0u);

    TransportQos pub_qos;
    pub_qos.durability = QosDurability::kTransientLocal;
    pub_qos.depth = 3;
    ASSERT_TRUE(router->ConfigurePublisher(ch, pub_qos, backend));

    for (int i = 1; i <= 3; ++i) {
      std::string p = tag + "_k" + std::to_string(i);
      MessageInfo info;
      info.set_seq_num(static_cast<uint64_t>(i));
      ASSERT_TRUE(
          router->PublishOnBackend(backend, ch, p.data(), p.size(), info));
    }

    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                              [&] { return vol_rx.size() >= 3u; }));
    }

    TransportQos tl3_qos;
    tl3_qos.durability = QosDurability::kTransientLocal;
    tl3_qos.depth = 3;
    uint64_t s_tl = router->SubscribeScoped(
        ch,
        [&](const void* d, size_t n, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          late_tl_rx.emplace_back(static_cast<const char*>(d), n);
          cv.notify_all();
        },
        tl3_qos, nullptr, backend);
    ASSERT_GT(s_tl, 0u);

    {
      std::unique_lock<std::mutex> lk(mu);
      ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                              [&] { return late_tl_rx.size() >= 3u; }));
      ASSERT_EQ(late_tl_rx.size(), 3u);
      EXPECT_EQ(late_tl_rx[0], tag + "_k1");
      EXPECT_EQ(late_tl_rx[1], tag + "_k2");
      EXPECT_EQ(late_tl_rx[2], tag + "_k3");
    }

    router->UnsubscribeScoped(s_tl);
    router->UnsubscribeScoped(s_vol);
    router->ReleasePublisher(ch, backend);
  }
}

}  // namespace

TEST(CyberV11QosTest, P1_8_OrderIndependentLatchLocal) {
  auto local_backend = TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local_backend, nullptr);
  VerifyOrderIndependentLatchOnBackend(local_backend, "local");
}

TEST(CyberV11QosTest, P1_8_OrderIndependentLatchZenoh) {
#ifdef CYBER_ZENOH_PLUGIN_PATH
  ScopedPluginUnload unload_guard;
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name, true));
  auto zb = reg->GetBackend("zenoh");
  ASSERT_NE(zb, nullptr);
  ASSERT_TRUE(zb->Init());
  VerifyOrderIndependentLatchOnBackend(zb, "zenoh");
  zb.reset();
#else
  GTEST_SKIP() << "CYBER_ZENOH_PLUGIN_PATH not defined";
#endif
}

TEST(CyberV11QosTest, P1_8_OrderIndependentLatchIceoryx2) {
#ifdef CYBER_ICEORYX2_PLUGIN_PATH
  ScopedPluginUnload unload_guard;
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &name, true));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init());
  VerifyOrderIndependentLatchOnBackend(iox, "iox2");
  iox.reset();
#else
  GTEST_SKIP() << "CYBER_ICEORYX2_PLUGIN_PATH not defined";
#endif
}

TEST(CyberV11QosTest, P1_9_Iceoryx2ReliableVsBestEffortSemantics) {
#if defined(CYBER_ICEORYX2_PLUGIN_PATH) && defined(CYBER_TEST_NATIVE_ICEORYX2)
  ScopedPluginUnload unload_guard;
  auto* reg = TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &name, true));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init("buffer_size=4;reliable_timeout_ms=80"));

  auto* router = HybridTransportRouter::Global();
  const std::string pid_s = std::to_string(static_cast<int>(getpid()));

  // Subtest A: BEST_EFFORT permits safe overflow -> all 12 publishes succeed
  // immediately even while the subscriber callback is stalled.
  {
    const std::string ch = "/v11/qos/p1_9_be_" + pid_s;
    TransportQos be_qos;
    be_qos.reliability = QosReliability::kBestEffort;
    be_qos.durability = QosDurability::kVolatile;
    be_qos.depth = 4;
    ASSERT_TRUE(router->ConfigurePublisher(ch, be_qos, iox));
    ScopedRouterPub pub_guard{router, ch, iox, true};

    auto st = std::make_shared<StallState>();
    ScopedRouterSub sub_guard{router, 0};
    sub_guard.id = router->SubscribeScoped(
        ch,
        [st](const void* d, size_t n, const MessageInfo&) {
          std::unique_lock<std::mutex> lk(st->mu);
          st->rx.emplace_back(static_cast<const char*>(d), n);
          if (!st->entered_cb) {
            st->entered_cb = true;
            st->cv.notify_all();
            st->cv.wait_for(lk, std::chrono::milliseconds(3000),
                            [&] { return st->release_cb; });
          }
          st->cv.notify_all();
        },
        be_qos, nullptr, iox);
    ASSERT_GT(sub_guard.id, 0u);

    // Send 1st frame to park the subscriber worker inside the callback.
    {
      MessageInfo info;
      info.set_seq_num(1);
      ASSERT_TRUE(router->PublishOnBackend(iox, ch, "be_1", 4, info));
      std::unique_lock<std::mutex> lk(st->mu);
      ASSERT_TRUE(st->cv.wait_for(lk, std::chrono::milliseconds(2000),
                                  [&] { return st->entered_cb; }));
    }

    // Burst 11 more frames exceeding buffer_size=4: BEST_EFFORT must never
    // fail or block on overflow.
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 2; i <= 12; ++i) {
      std::string p = "be_" + std::to_string(i);
      MessageInfo info;
      info.set_seq_num(static_cast<uint64_t>(i));
      EXPECT_TRUE(router->PublishOnBackend(iox, ch, p.data(), p.size(), info));
    }
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0)
            .count();
    EXPECT_LT(elapsed_ms, 500);

    {
      std::lock_guard<std::mutex> lk(st->mu);
      st->release_cb = true;
    }
    st->cv.notify_all();
    {
      std::unique_lock<std::mutex> lk(st->mu);
      ASSERT_TRUE(st->cv.wait_for(lk, std::chrono::milliseconds(2000), [&] {
        return !st->rx.empty() && st->rx.back() == "be_12";
      }));
      // Safe overflow dropped intermediate unread frames (buffer_size=4).
      EXPECT_LT(st->rx.size(), 12u);
    }
  }

  // Subtest B: RELIABLE + TRANSIENT_LOCAL disables safe overflow -> never
  // silently overwrites unread samples; returns false boundedly when buffer is
  // full, rejected sample is NOT latched, and accepted samples match 1:1.
  {
    const std::string ch = "/v11/qos/p1_9_rel_" + pid_s;
    TransportQos rel_qos;
    rel_qos.reliability = QosReliability::kReliable;
    rel_qos.durability = QosDurability::kTransientLocal;
    rel_qos.depth = 4;
    ASSERT_TRUE(router->ConfigurePublisher(ch, rel_qos, iox));
    ScopedRouterPub pub_guard{router, ch, iox, true};

    auto st = std::make_shared<StallState>();
    ScopedRouterSub sub_guard{router, 0};
    sub_guard.id = router->SubscribeScoped(
        ch,
        [st](const void* d, size_t n, const MessageInfo&) {
          std::unique_lock<std::mutex> lk(st->mu);
          st->rx.emplace_back(static_cast<const char*>(d), n);
          if (!st->entered_cb) {
            st->entered_cb = true;
            st->cv.notify_all();
            st->cv.wait_for(lk, std::chrono::milliseconds(3000),
                            [&] { return st->release_cb; });
          }
          st->cv.notify_all();
        },
        rel_qos, nullptr, iox);
    ASSERT_GT(sub_guard.id, 0u);

    // Park subscriber worker on 1st sample.
    std::vector<std::string> accepted;
    {
      MessageInfo info;
      info.set_seq_num(1);
      ASSERT_TRUE(router->PublishOnBackend(iox, ch, "rel_1", 5, info));
      accepted.push_back("rel_1");
      std::unique_lock<std::mutex> lk(st->mu);
      ASSERT_TRUE(st->cv.wait_for(lk, std::chrono::milliseconds(2000),
                                  [&] { return st->entered_cb; }));
    }

    // Publish until backpressure rejects a sample (bounded by ~80ms timeout).
    bool saw_backpressure_failure = false;
    for (int i = 2; i <= 12; ++i) {
      std::string p = "rel_" + std::to_string(i);
      MessageInfo info;
      info.set_seq_num(static_cast<uint64_t>(i));
      const auto t0 = std::chrono::steady_clock::now();
      const bool ok =
          router->PublishOnBackend(iox, ch, p.data(), p.size(), info);
      const auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0)
                             .count();
      if (ok) {
        accepted.push_back(p);
      } else {
        saw_backpressure_failure = true;
        EXPECT_GE(dt_ms, 50);
        EXPECT_LT(dt_ms, 2000);
        break;
      }
    }
    EXPECT_TRUE(saw_backpressure_failure)
        << "RELIABLE publisher must reject rather than silently overwrite";

    {
      std::lock_guard<std::mutex> lk(st->mu);
      st->release_cb = true;
    }
    st->cv.notify_all();

    {
      std::unique_lock<std::mutex> lk(st->mu);
      ASSERT_TRUE(st->cv.wait_for(lk, std::chrono::milliseconds(2000), [&] {
        return st->rx.size() >= accepted.size();
      }));
      EXPECT_EQ(st->rx, accepted);
    }

    // Verify rejected sample was NOT recorded into latch cache.
    std::vector<std::string> late_rx;
    std::mutex lmu;
    std::condition_variable lcv;
    ScopedRouterSub late_guard{router, 0};
    late_guard.id = router->SubscribeScoped(
        ch,
        [&](const void* d, size_t n, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(lmu);
          late_rx.emplace_back(static_cast<const char*>(d), n);
          lcv.notify_all();
        },
        rel_qos, nullptr, iox);
    ASSERT_GT(late_guard.id, 0u);
    {
      std::unique_lock<std::mutex> lk(lmu);
      const size_t expected_latch = std::min<size_t>(accepted.size(), 4u);
      ASSERT_TRUE(lcv.wait_for(lk, std::chrono::milliseconds(2000),
                               [&] { return late_rx.size() >= expected_latch; }));
      EXPECT_EQ(late_rx.size(), expected_latch);
      EXPECT_EQ(late_rx.back(), accepted.back());
    }
  }

  iox.reset();
#else
  GTEST_SKIP() << "Native iceoryx2 plugin not enabled";
#endif
}


TEST(CyberV11QosTest, P1_8_PublishLoanedLatchOrderIndependent) {
  auto* router = HybridTransportRouter::Global();
  std::vector<std::pair<std::string, TransportBackendPtr>> backends;
  if (auto local = TransportRegistry::Instance()->GetBackend("local")) {
    backends.emplace_back("local", std::move(local));
  }
#ifdef CYBER_ZENOH_PLUGIN_PATH
  ScopedPluginUnload unload_guard;
  {
    std::string name;
    if (TransportRegistry::Instance()->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH,
                                                  &name, true)) {
      if (auto zb = TransportRegistry::Instance()->GetBackend("zenoh")) {
        if (zb->Init()) backends.emplace_back("zenoh", std::move(zb));
      }
    }
  }
#endif
#ifdef CYBER_ICEORYX2_PLUGIN_PATH
  {
    std::string name;
    if (TransportRegistry::Instance()->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH,
                                                  &name, true)) {
      if (auto iox = TransportRegistry::Instance()->GetBackend("iceoryx2")) {
        if (iox->Init()) backends.emplace_back("iceoryx2", std::move(iox));
      }
    }
  }
#endif

  const std::string pid_s = std::to_string(static_cast<int>(getpid()));
  for (const auto& [tag, backend] : backends) {
    const std::string ch = "/v11/qos/p1_8_loaned_" + tag + "_" + pid_s;
    TransportQos pub_qos;
    pub_qos.durability = QosDurability::kTransientLocal;
    pub_qos.depth = 2;
    ASSERT_TRUE(router->ConfigurePublisher(ch, pub_qos, backend));
    ScopedRouterPub pub_guard{router, ch, backend, true};

    for (int i = 1; i <= 3; ++i) {
      std::string msg = tag + "_loan_" + std::to_string(i);
      LoanedBuffer buf = backend->Loan(ch, msg.size());
      ASSERT_TRUE(buf.valid());
      std::memcpy(buf.data(), msg.data(), msg.size());
      MessageInfo info;
      info.set_seq_num(static_cast<uint64_t>(i));
      ASSERT_TRUE(router->PublishLoanedOnBackend(backend, ch, std::move(buf),
                                                 info));
    }

    // VOLATILE first, then TRANSIENT_LOCAL second.
    std::vector<std::string> vol_rx;
    std::vector<std::string> tl_rx;
    std::mutex mu;
    std::condition_variable cv;
    TransportQos vol_qos;
    vol_qos.durability = QosDurability::kVolatile;
    ScopedRouterSub s_vol{router, 0};
    s_vol.id = router->SubscribeScoped(
        ch,
        [&](const void* d, size_t n, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          vol_rx.emplace_back(static_cast<const char*>(d), n);
          cv.notify_all();
        },
        vol_qos, nullptr, backend);
    ASSERT_GT(s_vol.id, 0u);

    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    {
      std::lock_guard<std::mutex> lk(mu);
      EXPECT_TRUE(vol_rx.empty()) << tag;
    }

    ScopedRouterSub s_tl{router, 0};
    s_tl.id = router->SubscribeScoped(
        ch,
        [&](const void* d, size_t n, const MessageInfo&) {
          std::lock_guard<std::mutex> lk(mu);
          tl_rx.emplace_back(static_cast<const char*>(d), n);
          cv.notify_all();
        },
        pub_qos, nullptr, backend);
    ASSERT_GT(s_tl.id, 0u);

    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000),
                            [&] { return tl_rx.size() >= 2u; }));
    ASSERT_EQ(tl_rx.size(), 2u);
    EXPECT_EQ(tl_rx[0], tag + "_loan_2");
    EXPECT_EQ(tl_rx[1], tag + "_loan_3");
  }
  backends.clear();
}

#ifdef CYBER_TEST_NATIVE_ZENOH
std::string g_self_exe;

uint16_t PickFreeTcpPort() {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 0;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  uint16_t port = 0;
  if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
    socklen_t len = sizeof(addr);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
      port = ntohs(addr.sin_port);
    }
  }
  close(fd);
  return port;
}

TEST(CyberV11QosTest, NativeZenohCrossProcessTransientLocalReplay) {
  ASSERT_FALSE(g_self_exe.empty());
  const uint16_t port = PickFreeTcpPort();
  ASSERT_GT(port, 0u);
  const std::string ch =
      "/v11/qos/xproc_zenoh_" + std::to_string(static_cast<int>(getpid()));
  const std::string port_str = std::to_string(port);

  int ready_pipe[2] = {-1, -1};
  int done_pipe[2] = {-1, -1};
  ASSERT_EQ(pipe(ready_pipe), 0);
  ASSERT_EQ(pipe(done_pipe), 0);

  pid_t pid = fork();
  ASSERT_GE(pid, 0);
  if (pid == 0) {
    close(ready_pipe[0]);
    close(done_pipe[1]);
    std::string rfd = std::to_string(ready_pipe[1]);
    std::string dfd = std::to_string(done_pipe[0]);
    char* args[] = {
        const_cast<char*>(g_self_exe.c_str()),
        const_cast<char*>("--xproc-latch-pub"),
        const_cast<char*>(ch.c_str()),
        const_cast<char*>(port_str.c_str()),
        const_cast<char*>(rfd.c_str()),
        const_cast<char*>(dfd.c_str()),
        nullptr,
    };
    execv(g_self_exe.c_str(), args);
    _exit(127);
  }

  close(ready_pipe[1]);
  close(done_pipe[0]);
  char ready = 0;
  ASSERT_EQ(read(ready_pipe[0], &ready, 1), 1);
  close(ready_pipe[0]);
  ASSERT_EQ(ready, 'R');

  {
    ScopedPluginUnload guard;
    auto* reg = TransportRegistry::Instance();
    std::string name;
    ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name, true));
    auto zb = reg->GetBackend("zenoh");
    ASSERT_NE(zb, nullptr);
    ASSERT_TRUE(zb->Init("connect=tcp/127.0.0.1:" + port_str));

    std::mutex mu;
    std::condition_variable cv;
    std::vector<std::string> rx;
    TransportQos sq;
    sq.durability = QosDurability::kTransientLocal;
    sq.depth = 2;

    for (int attempt = 0; attempt < 10; ++attempt) {
      {
        std::lock_guard<std::mutex> lk(mu);
        rx.clear();
      }
      ASSERT_TRUE(zb->SubscribeWithQos(
          ch, sq,
          [&](const void* d, size_t n, const MessageInfo&) {
            std::lock_guard<std::mutex> lk(mu);
            rx.emplace_back(static_cast<const char*>(d), n);
            cv.notify_all();
          }));
      {
        std::unique_lock<std::mutex> lk(mu);
        if (cv.wait_for(lk, std::chrono::milliseconds(300),
                        [&] { return rx.size() >= 2u; })) {
          break;
        }
      }
      zb->Unsubscribe(ch);
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    {
      std::lock_guard<std::mutex> lk(mu);
      ASSERT_EQ(rx.size(), 2u);
      EXPECT_EQ(rx[0], "xp_2");
      EXPECT_EQ(rx[1], "xp_3");
    }
    zb->Unsubscribe(ch);
    zb.reset();
  }

  char done = 'D';
  (void)write(done_pipe[1], &done, 1);
  close(done_pipe[1]);
  int status = 0;
  ASSERT_EQ(waitpid(pid, &status, 0), pid);
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
#endif

}  // namespace
}  // namespace transport
}  // namespace cyber
}  // namespace apollo

int main(int argc, char** argv) {
#ifdef CYBER_TEST_NATIVE_ZENOH
  if (argc == 6 && std::string(argv[1]) == "--xproc-latch-pub") {
    const std::string ch = argv[2];
    const std::string port_str = argv[3];
    const int ready_fd = std::stoi(argv[4]);
    const int done_fd = std::stoi(argv[5]);
    int rc = 1;
    {
      auto* reg = apollo::cyber::transport::TransportRegistry::Instance();
      std::string name;
      if (reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name, true)) {
        auto zb = reg->GetBackend("zenoh");
        if (zb && zb->Init("listen=tcp/127.0.0.1:" + port_str)) {
          apollo::cyber::transport::TransportQos pq;
          pq.durability = apollo::cyber::transport::QosDurability::kTransientLocal;
          pq.depth = 2;
          if (zb->ConfigurePublisher(ch, pq)) {
            for (int i = 1; i <= 3; ++i) {
              std::string p = "xp_" + std::to_string(i);
              apollo::cyber::transport::MessageInfo info;
              info.set_seq_num(static_cast<uint64_t>(i));
              zb->Publish(ch, p.data(), p.size(), info);
            }
            char sig = 'R';
            (void)write(ready_fd, &sig, 1);
            char done = 0;
            (void)read(done_fd, &done, 1);
            zb->ReleasePublisher(ch);
            rc = 0;
          }
        }
        zb.reset();
      }
      reg->UnloadAllPlugins();
    }
    close(ready_fd);
    close(done_fd);
    return rc;
  }
  apollo::cyber::transport::g_self_exe = argv[0];
#endif
  testing::InitGoogleTest(&argc, argv);
  apollo::cyber::Init(argv[0]);
  int rc = RUN_ALL_TESTS();
  return rc;
}
