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
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "cyber/blocker/blocker_manager.h"
#include "cyber/blocker/intra_reader.h"
#include "cyber/common/global_data.h"
#include "cyber/component/component.h"
#include "cyber/cyber.h"
#include "cyber/data/data_dispatcher.h"
#include "cyber/data/data_visitor.h"
#include "cyber/data/delivery_stamp.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/node.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/proto/component_conf.pb.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

using message::RawMessage;
using transport::DeliveryMode;
using transport::DeliveryOptions;
using transport::DeliveryStats;
using transport::HybridTransportRouter;
using transport::MessageInfo;
using transport::SubscriptionDelivery;
using transport::TransportBackendPtr;
using transport::TransportQos;
using data::DataDispatcher;
using data::DataVisitor;
using data::VisitorConfig;

uint64_t NowUnixNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

int64_t SteadyNowNs() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

DeliveryOptions QueueAgeOptions(uint32_t age_ms,
                                const std::shared_ptr<DeliveryStats>& stats =
                                    nullptr) {
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kAuto;
  opts.auto_queue_age = false;
  opts.max_queue_age_ms = age_ms;
  opts.stats = stats;
  return opts;
}

std::shared_ptr<RawMessage> StampedRaw(const std::string& text,
                                       int64_t ingress_steady_ns,
                                       const DeliveryOptions& options) {
  auto msg = std::make_shared<RawMessage>(text);
  return data::StampSample(msg, NowUnixNs(), ingress_steady_ns, options);
}

std::string UniqueName(const char* tag) {
  static std::atomic<uint64_t> counter{0};
  return std::string(tag) + "_" + std::to_string(::getpid()) + "_" +
         std::to_string(counter.fetch_add(1, std::memory_order_relaxed));
}

std::string UniqueChannel(const char* tag) {
  return "/reader_delivery/" + UniqueName(tag);
}

int CurrentThreadCount() {
  std::ifstream status("/proc/self/status");
  std::string line;
  while (std::getline(status, line)) {
    if (line.rfind("Threads:", 0) == 0) {
      return std::atoi(line.c_str() + 8);
    }
  }
  return -1;
}

template <typename Predicate>
bool WaitUntil(Predicate&& predicate, int timeout_ms = 3000) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!predicate()) {
    if (std::chrono::steady_clock::now() >= deadline) {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return true;
}

proto::RoleAttributes MakeAttr(const std::string& node_name,
                               const std::string& channel_name) {
  proto::RoleAttributes attr;
  attr.set_node_name(node_name);
  attr.set_channel_name(channel_name);
  attr.set_channel_id(common::GlobalData::RegisterChannel(channel_name));
  attr.mutable_qos_profile()->set_depth(8);
  return attr;
}

ReaderConfig MakeReaderConfig(const std::string& channel,
                              uint32_t queue = 8,
                              uint32_t depth = 8) {
  ReaderConfig config;
  config.channel_name = channel;
  config.pending_queue_size = queue;
  config.qos_profile.set_depth(depth);
  return config;
}

class BlockGate {
 public:
  void MarkEntered() {
    std::lock_guard<std::mutex> lk(mtx_);
    entered_ = true;
    cv_.notify_all();
  }

  bool WaitEntered(int timeout_ms = 2000) {
    std::unique_lock<std::mutex> lk(mtx_);
    return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                        [&] { return entered_; });
  }

  bool WaitReleased(int timeout_ms = 5000) {
    std::unique_lock<std::mutex> lk(mtx_);
    return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                        [&] { return released_; });
  }

  void Release() {
    std::lock_guard<std::mutex> lk(mtx_);
    released_ = true;
    cv_.notify_all();
  }

 private:
  std::mutex mtx_;
  std::condition_variable cv_;
  bool entered_ = false;
  bool released_ = false;
};

struct GateReleaser {
  BlockGate* gate;
  ~GateReleaser() { gate->Release(); }
};

class ReaderDeliveryTest : public ::testing::Test {
 protected:
  void SetUp() override {
    ::unsetenv("CYBER_TRANSPORT_PLUGINS");
    ::unsetenv("CYBER_TRANSPORT_ROUTES");
    ::unsetenv("CYBER_TRANSPORT_DEFAULT");
    if (!apollo::cyber::OK()) {
      ASSERT_TRUE(apollo::cyber::Init("reader_delivery_test"));
    }
    auto* router = HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("local");
    router->EnsureEnvLoaded();
    ASSERT_NE(transport::TransportRegistry::Instance()->GetBackend("local"),
              nullptr);
  }

  void TearDown() override {
    auto* router = HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("local");
  }
};

TEST_F(ReaderDeliveryTest, DeliveryOptionsValidationAndConfigCopy) {
  ReaderConfig config =
      MakeReaderConfig(UniqueChannel("config_copy"), 4, 4);
  config.delivery.mode = DeliveryMode::kIsolated;
  config.delivery.capacity = 3;
  config.delivery.lifespan_ms = 500;
  config.delivery.stats = std::make_shared<DeliveryStats>();
  ReaderConfig copy(config);
  EXPECT_TRUE(copy.delivery.mode == DeliveryMode::kIsolated);
  EXPECT_EQ(copy.delivery.capacity, 3u);
  EXPECT_EQ(copy.delivery.lifespan_ms, 500u);
  EXPECT_EQ(copy.delivery.stats, config.delivery.stats);
}

TEST_F(ReaderDeliveryTest, InvalidOptionsRejectedByReaderNodeAndDelivery) {
  DeliveryOptions invalid;
  invalid.mode = DeliveryMode::kIsolated;
  invalid.capacity = 0;
  EXPECT_FALSE(invalid.Valid());

  std::atomic<int> calls{0};
  auto direct = std::make_shared<Reader<RawMessage>>(
      MakeAttr(UniqueName("invalid_reader"), UniqueChannel("invalid_direct")),
      [&](const std::shared_ptr<RawMessage>&) {
        calls.fetch_add(1, std::memory_order_relaxed);
      });
  EXPECT_FALSE(direct->SetDeliveryOptions(invalid));

  auto node = CreateNode(UniqueName("invalid_node"));
  ASSERT_NE(node, nullptr);
  ReaderConfig config =
      MakeReaderConfig(UniqueChannel("invalid_node_ch"), 8);
  config.delivery = invalid;
  auto node_reader = node->CreateReader<RawMessage>(
      config, [&](const std::shared_ptr<RawMessage>&) {
        calls.fetch_add(1, std::memory_order_relaxed);
      });
  EXPECT_EQ(node_reader, nullptr);

  auto delivery = SubscriptionDelivery::Create(
      invalid, [](const void*, size_t, const MessageInfo&) {});
  EXPECT_EQ(delivery, nullptr);
  EXPECT_EQ(calls.load(), 0);
}

TEST_F(ReaderDeliveryTest,
       DirectIntraReaderRejectsUnsupportedDeliveryBeforeSubscribe) {
  const auto channel = UniqueChannel("intra_policy");
  const auto attr = MakeAttr(UniqueName("intra"), channel);
  auto manager = blocker::BlockerManager::Instance();
  int calls = 0;
  blocker::IntraReader<RawMessage> direct(
      attr, [&](const std::shared_ptr<RawMessage>&) { ++calls; });
  // Exercise the inherited setter and virtual Init through the same public
  // interface a caller can use without going through NodeChannelImpl.
  Reader<RawMessage>& reader = direct;
  auto dedicated = DeliveryOptions::ReaderDefaults();
  dedicated.mode = DeliveryMode::kDedicated;
  auto pinned = dedicated;
  pinned.worker_thread.cpu = 0;
  auto traced = DeliveryOptions::ReaderDefaults();
  traced.trace_timing = true;
  auto traced_inline = DeliveryOptions{};
  traced_inline.trace_timing = true;
  for (const auto& policy : {dedicated, pinned, traced, traced_inline}) {
    SCOPED_TRACE(static_cast<int>(policy.mode));
    ASSERT_TRUE(reader.SetDeliveryOptions(policy));
    EXPECT_FALSE(reader.Init());
    EXPECT_FALSE(reader.Init());
    EXPECT_FALSE(reader.IsInit());
    EXPECT_EQ(manager->GetBlocker<RawMessage>(channel), nullptr);
  }

  for (const auto& policy :
       {DeliveryOptions::ReaderDefaults(), DeliveryOptions{}}) {
    ASSERT_TRUE(reader.SetDeliveryOptions(policy));
    ASSERT_TRUE(reader.Init());
    ASSERT_TRUE(reader.Init());
    EXPECT_FALSE(reader.SetDeliveryOptions(dedicated));
    const int before = calls;
    ASSERT_TRUE(manager->Publish<RawMessage>(channel, RawMessage("ok")));
    EXPECT_EQ(calls, before + 1);
    reader.Shutdown();
    ASSERT_TRUE(manager->Publish<RawMessage>(channel, RawMessage("stopped")));
    EXPECT_EQ(calls, before + 1);
  }
}

TEST_F(ReaderDeliveryTest, FailedIntraSubscriptionDoesNotOwnAnotherReaderSlot) {
  const auto channel = UniqueChannel("intra_duplicate");
  const auto attr = MakeAttr(UniqueName("same_node"), channel);
  int calls = 0;
  blocker::IntraReader<RawMessage> first(
      attr, [&](const std::shared_ptr<RawMessage>&) { ++calls; });
  blocker::IntraReader<RawMessage> second(attr, nullptr);
  ASSERT_TRUE(first.Init());
  EXPECT_FALSE(second.Init());
  EXPECT_FALSE(second.IsInit());
  EXPECT_FALSE(second.Init());
  second.Shutdown();
  ASSERT_TRUE(blocker::BlockerManager::Instance()->Publish<RawMessage>(
      channel, RawMessage("first")));
  EXPECT_EQ(calls, 1);
  first.Shutdown();
  ASSERT_TRUE(second.Init());
}

TEST_F(ReaderDeliveryTest, NonPluginPathRejectsDeliveryOptIn) {
  auto* router = HybridTransportRouter::Global();
  router->ClearRoutes();
  router->SetDefaultBackend("");

  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.stats = std::make_shared<DeliveryStats>();
  const std::string channel = UniqueChannel("nonplugin");
  auto reader = std::make_shared<Reader<RawMessage>>(
      MakeAttr(UniqueName("nonplugin_direct"), channel),
      [](const std::shared_ptr<RawMessage>&) {});
  ASSERT_TRUE(reader->SetDeliveryOptions(opts));
  EXPECT_FALSE(reader->Init());

  auto node = CreateNode(UniqueName("nonplugin_node"));
  ASSERT_NE(node, nullptr);
  ReaderConfig config = MakeReaderConfig(channel, 8);
  config.delivery = opts;
  auto node_reader = node->CreateReader<RawMessage>(
      config, [](const std::shared_ptr<RawMessage>&) {});
  EXPECT_EQ(node_reader, nullptr);
}

TEST_F(ReaderDeliveryTest, OptOutKeepsSynchronousLegacyCallbacks) {
  const std::string channel = UniqueChannel("legacy_sync");
  auto node = CreateNode(UniqueName("legacy_sub"));
  auto pub_node = CreateNode(UniqueName("legacy_pub"));
  ASSERT_NE(node, nullptr);
  ASSERT_NE(pub_node, nullptr);

  std::mutex cb_mtx;
  std::string payload;
  std::thread::id cb_tid;
  std::atomic<int> calls{0};
  ReaderConfig config = MakeReaderConfig(channel, 8);
  config.delivery = DeliveryOptions{};
  EXPECT_EQ(config.delivery.mode, DeliveryMode::kInline);
  EXPECT_EQ(config.delivery.capacity, 8u);
  EXPECT_FALSE(config.delivery.Enabled());
  auto reader = node->CreateReader<RawMessage>(
      config, [&](const std::shared_ptr<RawMessage>& msg) {
        std::lock_guard<std::mutex> lk(cb_mtx);
        payload = msg->message;
        cb_tid = std::this_thread::get_id();
        calls.fetch_add(1, std::memory_order_release);
      });
  ASSERT_NE(reader, nullptr);
  auto writer = pub_node->CreateWriter<RawMessage>(channel);
  ASSERT_NE(writer, nullptr);
  EXPECT_EQ(writer->ActiveBackendName(), "local");

  const std::thread::id caller_tid = std::this_thread::get_id();
  ASSERT_TRUE(writer->Write(RawMessage("legacy")));
  EXPECT_EQ(calls.load(std::memory_order_acquire), 1);
  {
    std::lock_guard<std::mutex> lk(cb_mtx);
    EXPECT_EQ(payload, "legacy");
    EXPECT_EQ(cb_tid, caller_tid);
  }

  writer->Shutdown();
  reader->Shutdown();

  const std::string explicit_channel = UniqueChannel("legacy_sync_explicit");
  ReaderConfig explicit_cfg = MakeReaderConfig(explicit_channel, 8);
  explicit_cfg.delivery = DeliveryOptions{};
  explicit_cfg.delivery.mode = DeliveryMode::kInline;
  EXPECT_FALSE(explicit_cfg.delivery.Enabled());
  auto explicit_reader = node->CreateReader<RawMessage>(
      explicit_cfg, [&](const std::shared_ptr<RawMessage>& msg) {
        std::lock_guard<std::mutex> lk(cb_mtx);
        payload = msg->message;
        cb_tid = std::this_thread::get_id();
        calls.fetch_add(1, std::memory_order_release);
      });
  ASSERT_NE(explicit_reader, nullptr);
  auto explicit_writer = pub_node->CreateWriter<RawMessage>(explicit_channel);
  ASSERT_NE(explicit_writer, nullptr);
  ASSERT_TRUE(explicit_writer->Write(RawMessage("explicit")));
  EXPECT_EQ(calls.load(std::memory_order_acquire), 2);
  {
    std::lock_guard<std::mutex> lk(cb_mtx);
    EXPECT_EQ(payload, "explicit");
    EXPECT_EQ(cb_tid, caller_tid);
  }
  explicit_writer->Shutdown();
  explicit_reader->Shutdown();
}

TEST_F(ReaderDeliveryTest, IsolatedSlowReaderDoesNotBlockFastReader) {
  const std::string channel = UniqueChannel("isolated_slow_fast");
  auto slow_node = CreateNode(UniqueName("slow_node"));
  auto fast_node = CreateNode(UniqueName("fast_node"));
  auto pub_node = CreateNode(UniqueName("slow_fast_pub"));

  BlockGate gate;
  auto slow_stats = std::make_shared<DeliveryStats>();
  auto fast_stats = std::make_shared<DeliveryStats>();
  std::mutex slow_mtx;
  std::mutex fast_mtx;
  std::vector<std::string> slow_msgs;
  std::vector<std::string> fast_msgs;
  std::thread::id slow_cb_tid;
  std::thread::id fast_cb_tid;
  std::atomic<int> slow_calls{0};
  std::atomic<int> fast_calls{0};
  std::atomic<int> slow_done{0};
  std::atomic<int> fast_done{0};

  ReaderConfig slow_cfg = MakeReaderConfig(channel, 4);
  slow_cfg.delivery.mode = DeliveryMode::kIsolated;
  slow_cfg.delivery.stats = slow_stats;
  ReaderConfig fast_cfg = MakeReaderConfig(channel, 4);
  fast_cfg.delivery.mode = DeliveryMode::kIsolated;
  fast_cfg.delivery.stats = fast_stats;

  auto slow_reader =
      slow_node
          ? slow_node->CreateReader<RawMessage>(
                slow_cfg, [&](const std::shared_ptr<RawMessage>& msg) {
                  const int n =
                      slow_calls.fetch_add(1, std::memory_order_acq_rel);
                  {
                    std::lock_guard<std::mutex> lk(slow_mtx);
                    slow_msgs.push_back(msg->message);
                    if (n == 0) {
                      slow_cb_tid = std::this_thread::get_id();
                    }
                  }
                  if (n == 0) {
                    gate.MarkEntered();
                    gate.WaitReleased();
                  }
                  slow_done.fetch_add(1, std::memory_order_release);
                })
          : nullptr;
  auto fast_reader =
      fast_node
          ? fast_node->CreateReader<RawMessage>(
                fast_cfg, [&](const std::shared_ptr<RawMessage>& msg) {
                  fast_calls.fetch_add(1, std::memory_order_acq_rel);
                  {
                    std::lock_guard<std::mutex> lk(fast_mtx);
                    fast_msgs.push_back(msg->message);
                    fast_cb_tid = std::this_thread::get_id();
                  }
                  fast_done.fetch_add(1, std::memory_order_release);
                })
          : nullptr;
  auto writer = pub_node ? pub_node->CreateWriter<RawMessage>(channel)
                         : nullptr;
  GateReleaser releaser{&gate};

  ASSERT_NE(slow_node, nullptr);
  ASSERT_NE(fast_node, nullptr);
  ASSERT_NE(pub_node, nullptr);
  ASSERT_NE(slow_reader, nullptr);
  ASSERT_NE(fast_reader, nullptr);
  ASSERT_NE(writer, nullptr);

  const std::thread::id pub_tid = std::this_thread::get_id();
  ASSERT_TRUE(writer->Write(RawMessage("first")));
  ASSERT_TRUE(gate.WaitEntered(2000));

  ASSERT_TRUE(writer->Write(RawMessage("second")));
  EXPECT_TRUE(WaitUntil([&] {
    return fast_calls.load(std::memory_order_acquire) == 2 &&
           fast_done.load(std::memory_order_acquire) == 2;
  }));
  EXPECT_EQ(slow_calls.load(std::memory_order_acquire), 1);
  EXPECT_EQ(slow_done.load(std::memory_order_acquire), 0);

  gate.Release();
  ASSERT_TRUE(WaitUntil([&] {
    return slow_done.load(std::memory_order_acquire) == 2 &&
           slow_stats->delivered.load(std::memory_order_acquire) == 2 &&
           slow_stats->pending.load(std::memory_order_acquire) == 0 &&
           fast_stats->delivered.load(std::memory_order_acquire) == 2 &&
           fast_stats->pending.load(std::memory_order_acquire) == 0;
  }));

  EXPECT_EQ(slow_stats->received.load(), 2u);
  EXPECT_EQ(slow_stats->delivered.load(), 2u);
  EXPECT_EQ(slow_stats->pending.load(), 0u);
  EXPECT_EQ(fast_stats->received.load(), 2u);
  EXPECT_EQ(fast_stats->delivered.load(), 2u);
  EXPECT_EQ(fast_stats->pending.load(), 0u);
  {
    std::lock_guard<std::mutex> lk(slow_mtx);
    EXPECT_EQ(slow_msgs, (std::vector<std::string>{"first", "second"}));
    EXPECT_NE(slow_cb_tid, pub_tid);
  }
  {
    std::lock_guard<std::mutex> lk(fast_mtx);
    EXPECT_EQ(fast_msgs, (std::vector<std::string>{"first", "second"}));
    EXPECT_NE(fast_cb_tid, pub_tid);
  }

  writer->Shutdown();
  slow_reader->Shutdown();
  fast_reader->Shutdown();
}

TEST_F(ReaderDeliveryTest, ReaderDeliveryLifecycleShutdownReinitDestroy) {
  const std::string channel = UniqueChannel("lifecycle");
  const std::string direct_channel = UniqueChannel("direct_lifecycle");
  auto node = CreateNode(UniqueName("lifecycle_sub"));
  auto pub_node = CreateNode(UniqueName("lifecycle_pub"));
  ASSERT_NE(node, nullptr);
  ASSERT_NE(pub_node, nullptr);

  auto stats = std::make_shared<DeliveryStats>();
  std::mutex mtx;
  std::vector<std::string> received;
  auto config = MakeReaderConfig(channel, 8);
  config.delivery.mode = DeliveryMode::kIsolated;
  config.delivery.stats = stats;
  auto reader = node->CreateReader<RawMessage>(
      config, [&](const std::shared_ptr<RawMessage>& msg) {
        std::lock_guard<std::mutex> lk(mtx);
        received.push_back(msg->message);
      });
  ASSERT_NE(reader, nullptr);
  auto writer = pub_node->CreateWriter<RawMessage>(channel);
  ASSERT_NE(writer, nullptr);

  ASSERT_TRUE(writer->Write(RawMessage("one")));
  ASSERT_TRUE(WaitUntil([&] {
    return stats->received.load() == 1 &&
           stats->delivered.load() == 1 &&
           stats->pending.load() == 0;
  }));

  reader->Shutdown();
  ASSERT_TRUE(writer->Write(RawMessage("two")));
  EXPECT_EQ(stats->received.load(), 1u);
  EXPECT_EQ(stats->delivered.load(), 1u);

  ASSERT_TRUE(reader->Init());
  ASSERT_TRUE(writer->Write(RawMessage("three")));
  ASSERT_TRUE(WaitUntil([&] {
    return stats->received.load() == 2 &&
           stats->delivered.load() == 2 &&
           stats->pending.load() == 0;
  }));

  EXPECT_TRUE(node->DeleteReader(config));
  reader.reset();
  ASSERT_TRUE(writer->Write(RawMessage("four")));
  EXPECT_EQ(stats->received.load(), 2u);
  EXPECT_EQ(stats->delivered.load(), 2u);
  {
    std::lock_guard<std::mutex> lk(mtx);
    EXPECT_EQ(received, (std::vector<std::string>{"one", "three"}));
  }

  auto direct = std::make_shared<Reader<RawMessage>>(
      MakeAttr(UniqueName("direct_reader"), direct_channel),
      [](const std::shared_ptr<RawMessage>&) {});
  DeliveryOptions direct_opts;
  direct_opts.mode = DeliveryMode::kIsolated;
  direct_opts.stats = std::make_shared<DeliveryStats>();
  EXPECT_TRUE(direct->SetDeliveryOptions(direct_opts));
  ASSERT_TRUE(direct->Init());
  EXPECT_FALSE(direct->SetDeliveryOptions(direct_opts));
  direct->Shutdown();

  writer->Shutdown();
}

TEST_F(ReaderDeliveryTest, WriterTimestampAndReaderStatsWithLifespan) {
  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  auto* router = HybridTransportRouter::Global();
  const std::string channel = UniqueChannel("writer_stamp");

  auto scoped_stats = std::make_shared<DeliveryStats>();
  DeliveryOptions scoped_opts;
  scoped_opts.mode = DeliveryMode::kIsolated;
  scoped_opts.lifespan_ms = 5000;
  scoped_opts.stats = scoped_stats;

  std::mutex scoped_mtx;
  std::vector<MessageInfo> infos;
  std::atomic<int> scoped_calls{0};
  auto sub_id = router->SubscribeScoped(
      channel,
      [&](const void*, size_t, const MessageInfo& info) {
        {
          std::lock_guard<std::mutex> lk(scoped_mtx);
          infos.push_back(info);
        }
        scoped_calls.fetch_add(1, std::memory_order_release);
      },
      TransportQos{}, nullptr, local, scoped_opts);
  struct SubGuard {
    HybridTransportRouter* router;
    HybridTransportRouter::SubscriptionId id;
    ~SubGuard() {
      if (id != 0) {
        router->UnsubscribeScoped(id);
      }
    }
  } sub_guard{router, sub_id};
  ASSERT_NE(sub_id, 0u);

  auto reader_stats = std::make_shared<DeliveryStats>();
  std::mutex reader_mtx;
  std::vector<std::string> reader_payloads;
  std::atomic<int> reader_calls{0};
  auto node = CreateNode(UniqueName("stamp_reader_node"));
  auto pub_node = CreateNode(UniqueName("stamp_writer_node"));
  ReaderConfig config = MakeReaderConfig(channel, 8);
  config.delivery.mode = DeliveryMode::kIsolated;
  config.delivery.lifespan_ms = 5000;
  config.delivery.stats = reader_stats;
  auto reader =
      node ? node->CreateReader<RawMessage>(
                 config, [&](const std::shared_ptr<RawMessage>& msg) {
                   {
                     std::lock_guard<std::mutex> lk(reader_mtx);
                     reader_payloads.push_back(msg->message);
                   }
                   reader_calls.fetch_add(1, std::memory_order_release);
                 })
           : nullptr;
  auto writer = pub_node ? pub_node->CreateWriter<RawMessage>(channel)
                         : nullptr;
  ASSERT_NE(node, nullptr);
  ASSERT_NE(pub_node, nullptr);
  ASSERT_NE(reader, nullptr);
  ASSERT_NE(writer, nullptr);

  const uint64_t t_before = NowUnixNs();
  ASSERT_TRUE(writer->Write(RawMessage("write")));
  auto loaned = writer->LoanRaw(5);
  ASSERT_TRUE(loaned.valid());
  ASSERT_GE(loaned.capacity(), 5u);
  std::memcpy(loaned.data(), "loan0", 5);
  ASSERT_TRUE(loaned.resize(5));
  ASSERT_TRUE(writer->WriteLoaned(std::move(loaned)));
  const uint64_t t_after = NowUnixNs();

  ASSERT_TRUE(WaitUntil([&] {
    return scoped_calls.load(std::memory_order_acquire) == 2 &&
           reader_calls.load(std::memory_order_acquire) == 2 &&
           scoped_stats->delivered.load(std::memory_order_acquire) == 2 &&
           scoped_stats->pending.load(std::memory_order_acquire) == 0 &&
           reader_stats->delivered.load(std::memory_order_acquire) == 2 &&
           reader_stats->pending.load(std::memory_order_acquire) == 0;
  }));

  EXPECT_EQ(scoped_stats->received.load(), 2u);
  EXPECT_EQ(scoped_stats->delivered.load(), 2u);
  EXPECT_EQ(scoped_stats->expired.load(), 0u);
  EXPECT_EQ(reader_stats->received.load(), 2u);
  EXPECT_EQ(reader_stats->delivered.load(), 2u);
  EXPECT_EQ(reader_stats->expired.load(), 0u);
  EXPECT_EQ(reader_stats->invalid_time.load(), 0u);

  constexpr uint64_t kToleranceNs = 500ULL * 1000ULL * 1000ULL;
  {
    std::lock_guard<std::mutex> lk(scoped_mtx);
    ASSERT_EQ(infos.size(), 2u);
    for (const auto& info : infos) {
      EXPECT_GT(info.send_time(), 1000000000000000000ULL);
      EXPECT_GE(info.send_time(), t_before > kToleranceNs
                                      ? t_before - kToleranceNs
                                      : 0ULL);
      EXPECT_LE(info.send_time(), t_after + kToleranceNs);
    }
  }
  {
    std::lock_guard<std::mutex> lk(reader_mtx);
    EXPECT_EQ(reader_payloads, (std::vector<std::string>{"write", "loan0"}));
  }

  router->UnsubscribeScoped(sub_id);
  sub_guard.id = 0;
  writer->Shutdown();
  reader->Shutdown();
}

TEST_F(ReaderDeliveryTest,
       DedicatedDefaultQueueAgeRespectsHistoryAndDurability) {
  struct Case {
    proto::QosDurabilityPolicy durability;
    proto::QosHistoryPolicy history;
    bool expires;
  };
  constexpr Case cases[] = {
      {proto::DURABILITY_VOLATILE, proto::HISTORY_KEEP_LAST, true},
      {proto::DURABILITY_VOLATILE, proto::HISTORY_KEEP_ALL, false},
      {proto::DURABILITY_TRANSIENT_LOCAL, proto::HISTORY_KEEP_LAST, false},
      {proto::DURABILITY_TRANSIENT_LOCAL, proto::HISTORY_KEEP_ALL, false},
  };
  auto* router = HybridTransportRouter::Global();
  for (const auto& test : cases) {
    SCOPED_TRACE(::testing::Message() << "durability=" << test.durability
                                      << " history=" << test.history);
    const auto channel = UniqueChannel("dedicated_age");
    auto config = MakeReaderConfig(channel);
    config.qos_profile.set_durability(test.durability);
    config.qos_profile.set_history(test.history);
    config.delivery.mode = DeliveryMode::kDedicated;
    ASSERT_TRUE(config.delivery.auto_queue_age);
    ASSERT_EQ(config.delivery.max_queue_age_ms, 0u);
    auto stats = std::make_shared<DeliveryStats>();
    config.delivery.stats = stats;

    BlockGate gate;
    bool released = false;
    std::vector<std::string> seen;
    auto node = CreateNode(UniqueName("dedicated_age_sub"));
    ASSERT_NE(node, nullptr);
    auto reader = node->CreateReader<RawMessage>(
        config, [&](const std::shared_ptr<RawMessage>& msg) {
          seen.push_back(msg->message);
          if (msg->message == "hold") {
            gate.MarkEntered();
            released = gate.WaitReleased();
          }
        });
    ASSERT_NE(reader, nullptr);
    GateReleaser unblock{&gate};
    ASSERT_TRUE(router->Publish(channel, "hold", 4, MessageInfo{}));
    ASSERT_TRUE(gate.WaitEntered());
    ASSERT_TRUE(router->Publish(channel, "queued", 6, MessageInfo{}));
    ASSERT_EQ(stats->pending.load(), 1u);
    // Age the second sample in the actual dedicated queue, without a source
    // timestamp or lifespan. Wait for accounting even on the drop path.
    std::this_thread::sleep_for(std::chrono::milliseconds(125));
    gate.Release();
    ASSERT_TRUE(WaitUntil(
        [&] { return stats->delivered.load() + stats->expired.load() == 2u; }));
    reader->Shutdown();
    EXPECT_TRUE(released);
    EXPECT_GE(stats->max_queue_ns.load(), 100'000'000ULL);
    EXPECT_EQ(stats->received.load(), 2u);
    EXPECT_EQ(stats->expired.load(), test.expires ? 1u : 0u);
    EXPECT_EQ(stats->delivered.load(), test.expires ? 1u : 2u);
    EXPECT_EQ(stats->pending.load(), 0u);
    EXPECT_EQ(stats->overflow.load(), 0u);
    EXPECT_EQ(stats->cancelled.load(), 0u);
    EXPECT_EQ(stats->invalid_time.load(), 0u);
    ASSERT_EQ(seen.size(), test.expires ? 1u : 2u);
    EXPECT_EQ(seen.front(), "hold");
    if (!test.expires) EXPECT_EQ(seen.back(), "queued");
    reader->Observe();
    auto latest = reader->GetLatestObserved();
    ASSERT_NE(latest, nullptr);
    EXPECT_EQ(latest->message, test.expires ? "hold" : "queued");
  }
}

TEST_F(ReaderDeliveryTest, ExpiredRouterMessageDroppedBeforeReaderCallback) {
  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  auto* router = HybridTransportRouter::Global();
  const std::string channel = UniqueChannel("expired_ingress");

  auto stats = std::make_shared<DeliveryStats>();
  std::mutex mtx;
  std::vector<std::string> received;
  std::atomic<int> calls{0};
  auto node = CreateNode(UniqueName("expired_reader_node"));
  ReaderConfig config = MakeReaderConfig(channel, 8);
  config.delivery.mode = DeliveryMode::kIsolated;
  config.delivery.lifespan_ms = 50;
  config.delivery.stats = stats;
  auto reader =
      node ? node->CreateReader<RawMessage>(
                 config, [&](const std::shared_ptr<RawMessage>& msg) {
                   {
                     std::lock_guard<std::mutex> lk(mtx);
                     received.push_back(msg->message);
                   }
                   calls.fetch_add(1, std::memory_order_release);
                 })
           : nullptr;
  ASSERT_NE(node, nullptr);
  ASSERT_NE(reader, nullptr);

  MessageInfo old_info;
  old_info.set_seq_num(1);
  old_info.set_send_time(NowUnixNs() - 200ULL * 1000ULL * 1000ULL);
  const std::string stale = "stale";
  ASSERT_TRUE(router->PublishOnBackend(local, channel, stale.data(),
                                       stale.size(), old_info));

  MessageInfo fresh_info;
  fresh_info.set_seq_num(2);
  fresh_info.set_send_time(NowUnixNs());
  const std::string fresh = "fresh";
  ASSERT_TRUE(router->PublishOnBackend(local, channel, fresh.data(),
                                       fresh.size(), fresh_info));

  ASSERT_TRUE(WaitUntil([&] {
    return calls.load(std::memory_order_acquire) == 1 &&
           stats->received.load(std::memory_order_acquire) == 2 &&
           stats->delivered.load(std::memory_order_acquire) == 1 &&
           stats->expired.load(std::memory_order_acquire) == 1 &&
           stats->pending.load(std::memory_order_acquire) == 0;
  }));
  {
    std::lock_guard<std::mutex> lk(mtx);
    ASSERT_EQ(received.size(), 1u);
    EXPECT_EQ(received[0], "fresh");
  }
  EXPECT_EQ(calls.load(), 1);
  EXPECT_EQ(stats->expired.load(), 1u);
  EXPECT_EQ(stats->delivered.load(), 1u);
  EXPECT_EQ(stats->invalid_time.load(), 0u);

  reader->Shutdown();
}

TEST_F(ReaderDeliveryTest, TransientLocalReplayRejectsExpiredSamples) {
  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  auto* router = HybridTransportRouter::Global();
  const std::string channel = UniqueChannel("transient_local");

  TransportQos qos;
  qos.durability = transport::QosDurability::kTransientLocal;
  qos.depth = 4;
  ASSERT_TRUE(router->ConfigurePublisher(channel, qos, local));
  struct PublisherGuard {
    HybridTransportRouter* router;
    const std::string* channel;
    TransportBackendPtr backend;
    ~PublisherGuard() { router->ReleasePublisher(*channel, backend); }
  } pub_guard{router, &channel, local};

  MessageInfo old_info;
  old_info.set_seq_num(1);
  old_info.set_send_time(NowUnixNs() - 500ULL * 1000ULL * 1000ULL);
  const std::string stale = "stale_latch";
  ASSERT_TRUE(router->PublishOnBackend(local, channel, stale.data(),
                                       stale.size(), old_info));

  auto stats = std::make_shared<DeliveryStats>();
  std::mutex mtx;
  std::vector<std::string> received;
  std::atomic<int> calls{0};
  auto node = CreateNode(UniqueName("tl_reader_node"));
  ReaderConfig config = MakeReaderConfig(channel, 8, 4);
  config.qos_profile.set_durability(proto::DURABILITY_TRANSIENT_LOCAL);
  config.delivery.mode = DeliveryMode::kIsolated;
  config.delivery.lifespan_ms = 50;
  config.delivery.stats = stats;
  auto reader =
      node ? node->CreateReader<RawMessage>(
                 config, [&](const std::shared_ptr<RawMessage>& msg) {
                   {
                     std::lock_guard<std::mutex> lk(mtx);
                     received.push_back(msg->message);
                   }
                   calls.fetch_add(1, std::memory_order_release);
                 })
           : nullptr;
  ASSERT_NE(node, nullptr);
  ASSERT_NE(reader, nullptr);

  ASSERT_TRUE(WaitUntil([&] {
    return stats->expired.load(std::memory_order_acquire) >= 1;
  }));

  MessageInfo fresh_info;
  fresh_info.set_seq_num(2);
  fresh_info.set_send_time(NowUnixNs());
  const std::string fresh = "fresh_live";
  ASSERT_TRUE(router->PublishOnBackend(local, channel, fresh.data(),
                                       fresh.size(), fresh_info));

  ASSERT_TRUE(WaitUntil([&] {
    return calls.load(std::memory_order_acquire) == 1 &&
           stats->delivered.load(std::memory_order_acquire) == 1 &&
           stats->pending.load(std::memory_order_acquire) == 0;
  }));
  {
    std::lock_guard<std::mutex> lk(mtx);
    ASSERT_EQ(received.size(), 1u);
    EXPECT_EQ(received[0], "fresh_live");
  }
  EXPECT_EQ(calls.load(), 1);
  EXPECT_GE(stats->expired.load(), 1u);
  EXPECT_EQ(stats->delivered.load(), 1u);

  reader->Shutdown();
}

TEST_F(ReaderDeliveryTest, IsolatedSelfShutdownWaitsForQosCallback) {
  struct State {
    std::mutex mtx;
    std::condition_variable cv;
    bool qos_entered = false;
    bool release_qos = false;
    bool qos_exited = false;
    bool msg_entered = false;
    bool shutdown_started = false;
    bool shutdown_done = false;
    bool callback_exited = false;
    std::shared_ptr<Reader<RawMessage>> reader;
  };
  auto state = std::make_shared<State>();
  struct ReleaseGuard {
    std::shared_ptr<State> st;
    ~ReleaseGuard() {
      std::lock_guard<std::mutex> lk(st->mtx);
      st->release_qos = true;
      st->cv.notify_all();
    }
  } release_guard{state};

  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);
  const std::string channel = UniqueChannel("self_shutdown_qos");
  auto attr = MakeAttr(UniqueName("self_shutdown_reader"), channel);
  attr.mutable_qos_profile()->set_deadline_ms(30);

  auto reader = std::make_shared<Reader<RawMessage>>(
      attr, [state](const std::shared_ptr<RawMessage>&) {
        struct ExitGuard {
          std::shared_ptr<State> st;
          ~ExitGuard() {
            std::lock_guard<std::mutex> lk(st->mtx);
            st->callback_exited = true;
            st->cv.notify_all();
          }
        } exit_guard{state};
        std::shared_ptr<Reader<RawMessage>> target;
        {
          std::lock_guard<std::mutex> lk(state->mtx);
          state->msg_entered = true;
          state->shutdown_started = true;
          target = state->reader;
          state->cv.notify_all();
        }
        if (target) {
          target->Shutdown();
        }
        {
          std::lock_guard<std::mutex> lk(state->mtx);
          state->shutdown_done = true;
          state->cv.notify_all();
        }
      });
  state->reader = reader;

  reader->SetQosEventCallback([state](const transport::QosEvent& ev) {
    if (ev.type != transport::QosEventType::kDeadlineMissed) {
      return;
    }
    std::unique_lock<std::mutex> lk(state->mtx);
    state->qos_entered = true;
    state->cv.notify_all();
    if (!state->cv.wait_for(lk, std::chrono::seconds(5),
                            [&] { return state->release_qos; })) {
      return;
    }
    state->qos_exited = true;
    state->cv.notify_all();
  });
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kIsolated;
  opts.stats = std::make_shared<DeliveryStats>();
  ASSERT_TRUE(reader->SetDeliveryOptions(opts));
  ASSERT_TRUE(reader->Init());

  bool qos_started = false;
  {
    std::unique_lock<std::mutex> lk(state->mtx);
    qos_started = state->cv.wait_for(lk, std::chrono::seconds(2),
                                     [&] { return state->qos_entered; });
  }
  EXPECT_TRUE(qos_started);
  bool shutdown_observed = false;
  bool started = false;
  if (qos_started) {
    MessageInfo info;
    EXPECT_TRUE(HybridTransportRouter::Global()->PublishOnBackend(
        local, channel, "trigger", 7, info));
    {
      std::unique_lock<std::mutex> lk(state->mtx);
      started = state->cv.wait_for(
          lk, std::chrono::seconds(2),
          [&] { return state->msg_entered && state->shutdown_started; });
    }
    EXPECT_TRUE(started);
    if (started) {
      EXPECT_TRUE(WaitUntil(
          [&] { return reader->ActiveBackendName() != "local"; }, 2000));
      {
        std::unique_lock<std::mutex> lk(state->mtx);
        EXPECT_FALSE(state->cv.wait_for(
            lk, std::chrono::milliseconds(100),
            [&] { return state->shutdown_done; }));
        state->release_qos = true;
        state->cv.notify_all();
      }
      {
        std::unique_lock<std::mutex> lk(state->mtx);
        shutdown_observed = state->cv.wait_for(
            lk, std::chrono::seconds(2),
            [&] { return state->shutdown_done; });
      }
      EXPECT_TRUE(shutdown_observed);
      if (shutdown_observed) {
        std::unique_lock<std::mutex> lk(state->mtx);
        EXPECT_TRUE(state->cv.wait_for(
            lk, std::chrono::seconds(2),
            [&] { return state->callback_exited; }));
        EXPECT_TRUE(state->cv.wait_for(
            lk, std::chrono::seconds(2),
            [&] { return state->qos_exited; }));
      }
    } else {
      std::lock_guard<std::mutex> lk(state->mtx);
      state->release_qos = true;
      state->cv.notify_all();
    }
  }
  if (shutdown_observed || !started) {
    std::shared_ptr<Reader<RawMessage>> cleanup;
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      cleanup = std::move(state->reader);
    }
    if (cleanup) {
      cleanup->Shutdown();
    }
  }
  reader.reset();
}

TEST_F(ReaderDeliveryTest, DefaultReadersIsolateSlowDefaultCallback) {
  const std::string channel = UniqueChannel("default_isolated");
  auto slow_node = CreateNode(UniqueName("default_slow_node"));
  auto fast_node = CreateNode(UniqueName("default_fast_node"));
  auto pub_node = CreateNode(UniqueName("default_pub_node"));
  ASSERT_NE(slow_node, nullptr);
  ASSERT_NE(fast_node, nullptr);
  ASSERT_NE(pub_node, nullptr);

  BlockGate gate;
  std::mutex slow_mtx;
  std::mutex fast_mtx;
  std::mutex direct_mtx;
  std::vector<std::string> slow_msgs;
  std::vector<std::string> fast_msgs;
  std::vector<std::string> direct_msgs;
  std::thread::id slow_tid;
  std::thread::id fast_tid;
  std::thread::id direct_tid;
  std::atomic<int> slow_calls{0};
  std::atomic<int> slow_done{0};
  std::atomic<int> fast_calls{0};
  std::atomic<int> direct_calls{0};
  auto fast_stats = std::make_shared<DeliveryStats>();

  auto slow_reader = slow_node->CreateReader<RawMessage>(
      channel, [&](const std::shared_ptr<RawMessage>& msg) {
        const int n = slow_calls.fetch_add(1, std::memory_order_acq_rel);
        {
          std::lock_guard<std::mutex> lk(slow_mtx);
          slow_msgs.push_back(msg->message);
          if (n == 0) {
            slow_tid = std::this_thread::get_id();
          }
        }
        if (n == 0) {
          gate.MarkEntered();
          gate.WaitReleased(5000);
        }
        slow_done.fetch_add(1, std::memory_order_release);
      });

  ReaderConfig fast_cfg = MakeReaderConfig(channel, 8);
  fast_cfg.delivery.stats = fast_stats;
  auto fast_reader = fast_node->CreateReader<RawMessage>(
      fast_cfg, [&](const std::shared_ptr<RawMessage>& msg) {
        fast_calls.fetch_add(1, std::memory_order_acq_rel);
        std::lock_guard<std::mutex> lk(fast_mtx);
        fast_msgs.push_back(msg->message);
        fast_tid = std::this_thread::get_id();
      });

  auto direct_reader = std::make_shared<Reader<RawMessage>>(
      MakeAttr(UniqueName("default_direct"), channel),
      [&](const std::shared_ptr<RawMessage>& msg) {
        direct_calls.fetch_add(1, std::memory_order_acq_rel);
        std::lock_guard<std::mutex> lk(direct_mtx);
        direct_msgs.push_back(msg->message);
        direct_tid = std::this_thread::get_id();
      });
  auto writer = pub_node->CreateWriter<RawMessage>(channel);
  GateReleaser releaser{&gate};

  ASSERT_NE(slow_reader, nullptr);
  ASSERT_NE(fast_reader, nullptr);
  ASSERT_NE(direct_reader, nullptr);
  ASSERT_NE(writer, nullptr);
  ASSERT_TRUE(direct_reader->Init());

  const std::thread::id pub_tid = std::this_thread::get_id();
  ASSERT_TRUE(writer->Write(RawMessage("one")));
  ASSERT_TRUE(gate.WaitEntered(2000));
  ASSERT_TRUE(writer->Write(RawMessage("two")));
  EXPECT_TRUE(WaitUntil([&] {
    return fast_calls.load(std::memory_order_acquire) == 2 &&
           direct_calls.load(std::memory_order_acquire) == 2 &&
           fast_stats->received.load(std::memory_order_acquire) == 2 &&
           fast_stats->delivered.load(std::memory_order_acquire) == 2 &&
           fast_stats->pending.load(std::memory_order_acquire) == 0;
  }));
  EXPECT_EQ(slow_calls.load(std::memory_order_acquire), 1);
  EXPECT_EQ(slow_done.load(std::memory_order_acquire), 0);

  gate.Release();
  ASSERT_TRUE(WaitUntil([&] {
    return slow_done.load(std::memory_order_acquire) >= 1;
  }));
  EXPECT_EQ(fast_stats->pending.load(), 0u);
  {
    std::lock_guard<std::mutex> lk(slow_mtx);
    ASSERT_FALSE(slow_msgs.empty());
    EXPECT_EQ(slow_msgs.front(), "one");
    EXPECT_NE(slow_tid, pub_tid);
  }
  {
    std::lock_guard<std::mutex> lk(fast_mtx);
    EXPECT_EQ(fast_msgs, (std::vector<std::string>{"one", "two"}));
    EXPECT_NE(fast_tid, pub_tid);
  }
  {
    std::lock_guard<std::mutex> lk(direct_mtx);
    EXPECT_EQ(direct_msgs, (std::vector<std::string>{"one", "two"}));
    EXPECT_NE(direct_tid, pub_tid);
  }
  writer->Shutdown();
  slow_reader->Shutdown();
  fast_reader->Shutdown();
  direct_reader->Shutdown();
}

TEST_F(ReaderDeliveryTest, ComponentPrimaryDefaultQueueAgeDropsStale) {
  const std::string channel = UniqueChannel("component_primary");
  auto node = CreateNode(UniqueName("component_primary_node"));
  auto pub_node = CreateNode(UniqueName("component_primary_pub"));
  ASSERT_NE(node, nullptr);
  ASSERT_NE(pub_node, nullptr);

  auto stats = std::make_shared<DeliveryStats>();
  ReaderConfig config = MakeReaderConfig(channel, 8);
  config.component_input = true;
  config.delivery.stats = stats;
  auto reader = node->CreateReader<RawMessage>(config);
  ASSERT_NE(reader, nullptr);
  ASSERT_TRUE(reader->Init());
  VisitorConfig conf(reader->DispatchId(), 8);
  DataVisitor<RawMessage> visitor(conf);
  auto writer = pub_node->CreateWriter<RawMessage>(channel);
  ASSERT_NE(writer, nullptr);

  ASSERT_TRUE(writer->Write(RawMessage("stale_primary")));
  ASSERT_TRUE(WaitUntil([&] {
    return stats->received.load(std::memory_order_acquire) >= 1 &&
           stats->delivered.load(std::memory_order_acquire) >= 1;
  }));
  std::this_thread::sleep_for(std::chrono::milliseconds(180));

  std::shared_ptr<RawMessage> out;
  EXPECT_FALSE(visitor.TryFetch(out));
  EXPECT_EQ(out, nullptr);
  EXPECT_GE(stats->dag_expired.load(std::memory_order_acquire), 1u);

  ASSERT_TRUE(writer->Write(RawMessage("fresh_primary")));
  ASSERT_TRUE(WaitUntil([&] {
    return stats->received.load(std::memory_order_acquire) >= 2 &&
           stats->delivered.load(std::memory_order_acquire) >= 2;
  }));
  ASSERT_TRUE(WaitUntil([&] { return visitor.TryFetch(out); }));
  ASSERT_NE(out, nullptr);
  EXPECT_EQ(out->message, "fresh_primary");
  writer->Shutdown();
  reader->Shutdown();
}

TEST_F(ReaderDeliveryTest, ExplicitSourceLifetimeExpiresInSecondaryQueue) {
  const std::string primary_channel = UniqueChannel("lifetime_primary");
  const std::string secondary_channel = UniqueChannel("lifetime_secondary");
  auto node = CreateNode(UniqueName("lifetime_sub"));
  auto pub_node = CreateNode(UniqueName("lifetime_pub"));
  ASSERT_NE(node, nullptr);
  ASSERT_NE(pub_node, nullptr);

  auto primary_stats = std::make_shared<DeliveryStats>();
  auto secondary_stats = std::make_shared<DeliveryStats>();
  ReaderConfig primary_cfg = MakeReaderConfig(primary_channel, 8);
  primary_cfg.component_input = true;
  primary_cfg.delivery.stats = primary_stats;
  ReaderConfig secondary_cfg = MakeReaderConfig(secondary_channel, 8);
  secondary_cfg.component_input = true;
  secondary_cfg.delivery.auto_queue_age = false;
  secondary_cfg.delivery.max_queue_age_ms = 0;
  secondary_cfg.delivery.lifespan_ms = 300;
  secondary_cfg.delivery.stats = secondary_stats;

  auto primary = node->CreateReader<RawMessage>(primary_cfg);
  auto secondary = node->CreateReader<RawMessage>(secondary_cfg);
  ASSERT_NE(primary, nullptr);
  ASSERT_NE(secondary, nullptr);
  ASSERT_TRUE(primary->Init());
  ASSERT_TRUE(secondary->Init());
  std::vector<VisitorConfig> configs;
  configs.emplace_back(primary->DispatchId(), 8, primary_cfg.delivery);
  configs.emplace_back(secondary->DispatchId(), 8, secondary_cfg.delivery);
  DataVisitor<RawMessage, RawMessage> visitor(configs);
  auto primary_writer = pub_node->CreateWriter<RawMessage>(primary_channel);
  auto secondary_writer = pub_node->CreateWriter<RawMessage>(secondary_channel);
  ASSERT_NE(primary_writer, nullptr);
  ASSERT_NE(secondary_writer, nullptr);

  ASSERT_TRUE(secondary_writer->Write(RawMessage("stale_secondary")));
  ASSERT_TRUE(WaitUntil([&] {
    return secondary_stats->received.load(std::memory_order_acquire) >= 1 &&
           secondary_stats->delivered.load(std::memory_order_acquire) >= 1;
  }));
  std::this_thread::sleep_for(std::chrono::milliseconds(450));
  ASSERT_TRUE(primary_writer->Write(RawMessage("fresh_primary_0")));
  ASSERT_TRUE(WaitUntil([&] {
    return primary_stats->received.load(std::memory_order_acquire) >= 1 &&
           primary_stats->delivered.load(std::memory_order_acquire) >= 1;
  }));

  std::shared_ptr<RawMessage> m0;
  std::shared_ptr<RawMessage> m1;
  EXPECT_FALSE(visitor.TryFetch(m0, m1));
  EXPECT_GE(secondary_stats->dag_expired.load(std::memory_order_acquire), 1u);

  ASSERT_TRUE(secondary_writer->Write(RawMessage("fresh_secondary")));
  ASSERT_TRUE(WaitUntil([&] {
    return secondary_stats->received.load(std::memory_order_acquire) >= 2 &&
           secondary_stats->delivered.load(std::memory_order_acquire) >= 2;
  }));
  ASSERT_TRUE(primary_writer->Write(RawMessage("fresh_primary")));
  ASSERT_TRUE(WaitUntil([&] {
    return primary_stats->received.load(std::memory_order_acquire) >= 2 &&
           primary_stats->delivered.load(std::memory_order_acquire) >= 2;
  }));
  ASSERT_TRUE(WaitUntil([&] { return visitor.TryFetch(m0, m1); }));
  ASSERT_NE(m0, nullptr);
  ASSERT_NE(m1, nullptr);
  EXPECT_EQ(m0->message, "fresh_primary");
  EXPECT_EQ(m1->message, "fresh_secondary");
  primary_writer->Shutdown();
  secondary_writer->Shutdown();
  primary->Shutdown();
  secondary->Shutdown();
}

TEST_F(ReaderDeliveryTest, DataVisitorTwoInputsDropsStaleSecondary) {
  const uint64_t p =
      common::GlobalData::RegisterChannel(UniqueChannel("dv2_p"));
  const uint64_t s =
      common::GlobalData::RegisterChannel(UniqueChannel("dv2_s"));
  auto stats = std::make_shared<DeliveryStats>();
  const DeliveryOptions fresh_opts = QueueAgeOptions(60000);
  const DeliveryOptions stale_opts = QueueAgeOptions(100, stats);
  DataVisitor<RawMessage, RawMessage> visitor(
      {VisitorConfig(p, 8, fresh_opts), VisitorConfig(s, 8, fresh_opts)});
  auto* dispatcher = DataDispatcher<RawMessage>::Instance();
  const int64_t now = SteadyNowNs();
  auto msg_p = StampedRaw("p0", now, fresh_opts);
  auto msg_s_stale = StampedRaw("stale_s", now - 1000000000, stale_opts);
  (void)dispatcher->Dispatch(s, msg_s_stale);
  ASSERT_TRUE(dispatcher->Dispatch(p, msg_p));

  std::shared_ptr<RawMessage> m0;
  std::shared_ptr<RawMessage> m1;
  EXPECT_FALSE(visitor.TryFetch(m0, m1));
  EXPECT_GE(stats->dag_expired.load(std::memory_order_acquire), 1u);

  auto msg_s_fresh = StampedRaw("fresh_s", SteadyNowNs(), fresh_opts);
  auto msg_p2 = StampedRaw("p1", SteadyNowNs(), fresh_opts);
  (void)dispatcher->Dispatch(s, msg_s_fresh);
  ASSERT_TRUE(dispatcher->Dispatch(p, msg_p2));
  ASSERT_TRUE(visitor.TryFetch(m0, m1));
  ASSERT_NE(m0, nullptr);
  ASSERT_NE(m1, nullptr);
  EXPECT_EQ(m0->message, "p1");
  EXPECT_EQ(m1->message, "fresh_s");
}

TEST_F(ReaderDeliveryTest, DataVisitorThreeInputsDropsStaleSecondary) {
  const uint64_t p =
      common::GlobalData::RegisterChannel(UniqueChannel("dv3_p"));
  const uint64_t s1 =
      common::GlobalData::RegisterChannel(UniqueChannel("dv3_s1"));
  const uint64_t s2 =
      common::GlobalData::RegisterChannel(UniqueChannel("dv3_s2"));
  auto stats = std::make_shared<DeliveryStats>();
  const DeliveryOptions fresh_opts = QueueAgeOptions(60000);
  const DeliveryOptions stale_opts = QueueAgeOptions(100, stats);
  DataVisitor<RawMessage, RawMessage, RawMessage> visitor(
      {VisitorConfig(p, 8, fresh_opts), VisitorConfig(s1, 8, fresh_opts),
       VisitorConfig(s2, 8, fresh_opts)});
  auto* dispatcher = DataDispatcher<RawMessage>::Instance();
  const int64_t now = SteadyNowNs();
  auto msg_s1 = StampedRaw("s1", now, fresh_opts);
  auto msg_s2_stale = StampedRaw("stale_s2", now - 1000000000, stale_opts);
  auto msg_p = StampedRaw("p0", now, fresh_opts);
  (void)dispatcher->Dispatch(s1, msg_s1);
  (void)dispatcher->Dispatch(s2, msg_s2_stale);
  ASSERT_TRUE(dispatcher->Dispatch(p, msg_p));

  std::shared_ptr<RawMessage> m0;
  std::shared_ptr<RawMessage> m1;
  std::shared_ptr<RawMessage> m2;
  EXPECT_FALSE(visitor.TryFetch(m0, m1, m2));
  EXPECT_GE(stats->dag_expired.load(std::memory_order_acquire), 1u);

  auto msg_s2_fresh = StampedRaw("fresh_s2", SteadyNowNs(), fresh_opts);
  auto msg_p2 = StampedRaw("p1", SteadyNowNs(), fresh_opts);
  (void)dispatcher->Dispatch(s2, msg_s2_fresh);
  ASSERT_TRUE(dispatcher->Dispatch(p, msg_p2));
  ASSERT_TRUE(visitor.TryFetch(m0, m1, m2));
  ASSERT_NE(m0, nullptr);
  ASSERT_NE(m1, nullptr);
  ASSERT_NE(m2, nullptr);
  EXPECT_EQ(m0->message, "p1");
  EXPECT_EQ(m1->message, "s1");
  EXPECT_EQ(m2->message, "fresh_s2");
}

TEST_F(ReaderDeliveryTest, DataVisitorFourInputsDropsStaleSecondary) {
  const uint64_t p =
      common::GlobalData::RegisterChannel(UniqueChannel("dv4_p"));
  const uint64_t s1 =
      common::GlobalData::RegisterChannel(UniqueChannel("dv4_s1"));
  const uint64_t s2 =
      common::GlobalData::RegisterChannel(UniqueChannel("dv4_s2"));
  const uint64_t s3 =
      common::GlobalData::RegisterChannel(UniqueChannel("dv4_s3"));
  auto stats = std::make_shared<DeliveryStats>();
  const DeliveryOptions fresh_opts = QueueAgeOptions(60000);
  const DeliveryOptions stale_opts = QueueAgeOptions(100, stats);
  DataVisitor<RawMessage, RawMessage, RawMessage, RawMessage> visitor(
      {VisitorConfig(p, 8, fresh_opts), VisitorConfig(s1, 8, fresh_opts),
       VisitorConfig(s2, 8, fresh_opts), VisitorConfig(s3, 8, fresh_opts)});
  auto* dispatcher = DataDispatcher<RawMessage>::Instance();
  const int64_t now = SteadyNowNs();
  auto msg_s1 = StampedRaw("s1", now, fresh_opts);
  auto msg_s2 = StampedRaw("s2", now, fresh_opts);
  auto msg_s3_stale = StampedRaw("stale_s3", now - 1000000000, stale_opts);
  auto msg_p = StampedRaw("p0", now, fresh_opts);
  (void)dispatcher->Dispatch(s1, msg_s1);
  (void)dispatcher->Dispatch(s2, msg_s2);
  (void)dispatcher->Dispatch(s3, msg_s3_stale);
  ASSERT_TRUE(dispatcher->Dispatch(p, msg_p));

  std::shared_ptr<RawMessage> m0;
  std::shared_ptr<RawMessage> m1;
  std::shared_ptr<RawMessage> m2;
  std::shared_ptr<RawMessage> m3;
  EXPECT_FALSE(visitor.TryFetch(m0, m1, m2, m3));
  EXPECT_GE(stats->dag_expired.load(std::memory_order_acquire), 1u);

  auto msg_s3_fresh = StampedRaw("fresh_s3", SteadyNowNs(), fresh_opts);
  auto msg_p2 = StampedRaw("p1", SteadyNowNs(), fresh_opts);
  (void)dispatcher->Dispatch(s3, msg_s3_fresh);
  ASSERT_TRUE(dispatcher->Dispatch(p, msg_p2));
  ASSERT_TRUE(visitor.TryFetch(m0, m1, m2, m3));
  ASSERT_NE(m0, nullptr);
  ASSERT_NE(m1, nullptr);
  ASSERT_NE(m2, nullptr);
  ASSERT_NE(m3, nullptr);
  EXPECT_EQ(m0->message, "p1");
  EXPECT_EQ(m1->message, "s1");
  EXPECT_EQ(m2->message, "s2");
  EXPECT_EQ(m3->message, "fresh_s3");
}

TEST(ComponentReaderDeliveryTest, DefaultPrimarySecondaryAndExplicitZero) {
  proto::ReaderOption option;
  option.set_channel("/component_reader_delivery/default");
  auto primary = MakeComponentReaderDelivery(option, true, true);
  EXPECT_EQ(primary.mode, DeliveryMode::kAuto);
  EXPECT_FALSE(primary.auto_queue_age);
  EXPECT_EQ(primary.max_queue_age_ms, 100u);
  EXPECT_EQ(primary.lifespan_ms, 0u);
  auto secondary = MakeComponentReaderDelivery(option, false, true);
  EXPECT_EQ(secondary.mode, DeliveryMode::kAuto);
  EXPECT_FALSE(secondary.auto_queue_age);
  EXPECT_EQ(secondary.max_queue_age_ms, 0u);

  option.set_max_queue_age_ms(0);
  auto explicit_zero = MakeComponentReaderDelivery(option, true, true);
  EXPECT_TRUE(option.has_max_queue_age_ms());
  EXPECT_EQ(explicit_zero.max_queue_age_ms, 0u);
  EXPECT_FALSE(explicit_zero.auto_queue_age);
}

TEST(ComponentReaderDeliveryTest, DurableKeepAllAndSourceTtlFields) {
  proto::ReaderOption durable;
  durable.mutable_qos_profile()->set_durability(
      proto::QosDurabilityPolicy::DURABILITY_TRANSIENT_LOCAL);
  auto durable_primary = MakeComponentReaderDelivery(durable, true, true);
  EXPECT_EQ(durable_primary.max_queue_age_ms, 0u);
  EXPECT_EQ(durable_primary.mode, DeliveryMode::kAuto);

  proto::ReaderOption keep_all;
  keep_all.mutable_qos_profile()->set_history(
      proto::QosHistoryPolicy::HISTORY_KEEP_ALL);
  auto keep_all_primary = MakeComponentReaderDelivery(keep_all, true, true);
  EXPECT_EQ(keep_all_primary.max_queue_age_ms, 0u);

  proto::ReaderOption source_ttl;
  source_ttl.set_max_queue_age_ms(0);
  source_ttl.set_lifespan_ms(250);
  source_ttl.set_source_clock_offset_ns(-1000);
  source_ttl.set_future_tolerance_ms(5);
  auto ttl_delivery = MakeComponentReaderDelivery(source_ttl, true, true);
  EXPECT_EQ(ttl_delivery.mode, DeliveryMode::kAuto);
  EXPECT_FALSE(ttl_delivery.auto_queue_age);
  EXPECT_EQ(ttl_delivery.max_queue_age_ms, 0u);
  EXPECT_EQ(ttl_delivery.lifespan_ms, 250u);
  EXPECT_EQ(ttl_delivery.source_clock_offset_ns, -1000);
  EXPECT_EQ(ttl_delivery.future_tolerance_ms, 5u);
  EXPECT_TRUE(ttl_delivery.Valid());

  auto non_reality = MakeComponentReaderDelivery(source_ttl, true, false);
  EXPECT_FALSE(non_reality.Enabled());
}

TEST_F(ReaderDeliveryTest, DefaultDirectReadersScaleAndUseBoundedPool) {
  const std::string channel = UniqueChannel("scale_readers");
  auto pub_node = CreateNode(UniqueName("scale_pub"));
  ASSERT_NE(pub_node, nullptr);

  auto received = std::make_shared<std::atomic<int>>(0);
  std::vector<std::shared_ptr<std::atomic<int>>> per_reader;
  per_reader.reserve(256);
  struct ScaleGuard {
    std::vector<std::shared_ptr<Reader<RawMessage>>> readers;
    std::shared_ptr<Writer<RawMessage>> writer;
    ~ScaleGuard() {
      if (writer) {
        writer->Shutdown();
      }
      for (auto& reader : readers) {
        if (reader) {
          reader->Shutdown();
        }
      }
    }
  } guard;
  guard.writer = pub_node->CreateWriter<RawMessage>(channel);
  ASSERT_NE(guard.writer, nullptr);
  ASSERT_EQ(guard.writer->ActiveBackendName(), "local");

  const int before = CurrentThreadCount();
  ASSERT_GT(before, 0);
  constexpr size_t kReaders = 256;
  for (size_t i = 0; i < kReaders; ++i) {
    auto count = std::make_shared<std::atomic<int>>(0);
    per_reader.push_back(count);
    auto reader = std::make_shared<Reader<RawMessage>>(
        MakeAttr(UniqueName("scale_reader"), channel),
        [count, received](const std::shared_ptr<RawMessage>&) {
          count->fetch_add(1, std::memory_order_acq_rel);
          received->fetch_add(1, std::memory_order_acq_rel);
        });
    ASSERT_NE(reader, nullptr);
    ASSERT_TRUE(reader->Init());
    guard.readers.push_back(reader);
  }
  ASSERT_TRUE(guard.writer->Write(RawMessage("scale")));
  ASSERT_TRUE(WaitUntil(
      [&] {
        for (const auto& count : per_reader) {
          if (count->load(std::memory_order_acquire) < 1) {
            return false;
          }
        }
        return true;
      },
      10000));
  const int after = CurrentThreadCount();
  const size_t workers = SubscriptionDelivery::WorkerCount();
  const int received_count = received->load(std::memory_order_acquire);
  std::printf("[readers] readers=%zu before=%d after=%d workers=%zu "
              "received=%d\n",
              kReaders, before, after, workers, received_count);
  std::fflush(stdout);
  EXPECT_EQ(static_cast<size_t>(received_count), kReaders);
  for (const auto& count : per_reader) {
    EXPECT_EQ(count->load(std::memory_order_acquire), 1);
  }
  ASSERT_GT(after, 0);
  const int growth = after - before;
  EXPECT_GE(workers, 1u);
  EXPECT_LE(workers, 8u);
  EXPECT_LE(growth, 8 + 2);
  EXPECT_LE(growth, static_cast<int>(workers) + 2);
}

TEST_F(ReaderDeliveryTest, DefaultReaderQueueAcceptsBurstWithoutOverflow) {
  const std::string channel = UniqueChannel("default_burst");
  auto pub_node = CreateNode(UniqueName("burst_pub"));
  ASSERT_NE(pub_node, nullptr);
  auto stats = std::make_shared<DeliveryStats>();
  auto opts = DeliveryOptions::ReaderDefaults();
  opts.stats = stats;
  std::mutex mtx;
  std::vector<std::string> received;
  std::atomic<int> calls{0};
  std::atomic<bool> gate_ok{false};
  BlockGate gate;
  auto reader = std::make_shared<Reader<RawMessage>>(
      MakeAttr(UniqueName("burst_reader"), channel),
      [&](const std::shared_ptr<RawMessage>& msg) {
        const int n = calls.fetch_add(1, std::memory_order_acq_rel);
        {
          std::lock_guard<std::mutex> lk(mtx);
          received.push_back(msg->message);
        }
        if (n == 0) {
          gate.MarkEntered();
          gate_ok.store(gate.WaitReleased(2000), std::memory_order_release);
        }
      });
  GateReleaser releaser{&gate};
  ASSERT_NE(reader, nullptr);
  ASSERT_TRUE(reader->SetDeliveryOptions(opts));
  ASSERT_TRUE(reader->Init());
  auto writer = pub_node->CreateWriter<RawMessage>(channel);
  ASSERT_NE(writer, nullptr);

  ASSERT_TRUE(writer->Write(RawMessage("m0")));
  ASSERT_TRUE(gate.WaitEntered(2000));
  for (int i = 1; i <= 20; ++i) {
    ASSERT_TRUE(writer->Write(RawMessage("m" + std::to_string(i))));
  }
  gate.Release();
  ASSERT_TRUE(WaitUntil([&] {
    return calls.load(std::memory_order_acquire) == 21 &&
           stats->received.load(std::memory_order_acquire) == 21 &&
           stats->delivered.load(std::memory_order_acquire) == 21 &&
           stats->pending.load(std::memory_order_acquire) == 0;
  }, 5000));
  EXPECT_TRUE(gate_ok.load(std::memory_order_acquire));
  EXPECT_EQ(stats->overflow.load(), 0u);
  EXPECT_EQ(stats->expired.load(), 0u);
  {
    std::lock_guard<std::mutex> lk(mtx);
    ASSERT_EQ(received.size(), 21u);
    for (int i = 0; i < 21; ++i) {
      EXPECT_EQ(received[static_cast<size_t>(i)], "m" + std::to_string(i));
    }
  }
  writer->Shutdown();
  reader->Shutdown();
}

TEST_F(ReaderDeliveryTest, AutoRawHandoffPreservesBlockerAndRetainedMessages) {
  const auto channel = UniqueChannel("raw_history");
  auto* router = HybridTransportRouter::Global();
  auto config = MakeReaderConfig(channel, 1, 1);
  ASSERT_EQ(config.delivery.mode, DeliveryMode::kAuto);
  EXPECT_FALSE(config.delivery.trace_timing);
  config.delivery.auto_queue_age = false;
  auto stats = std::make_shared<DeliveryStats>();
  config.delivery.stats = stats;
  std::mutex mutex;
  std::shared_ptr<RawMessage> callback_msg;
  auto node = CreateNode(UniqueName("raw_history_sub"));
  ASSERT_NE(node, nullptr);
  auto reader = node->CreateReader<RawMessage>(
      config, [&](const std::shared_ptr<RawMessage>& msg) {
        std::lock_guard<std::mutex> lock(mutex);
        callback_msg = msg;
      });
  ASSERT_NE(reader, nullptr);
  ASSERT_EQ(reader->ActiveBackendName(), "local");

  // A callback-free kAuto subscriber on the same channel falls back to inline.
  Reader<RawMessage> observer(MakeAttr(UniqueName("raw_observer"), channel));
  auto observe_opts = config.delivery;
  observe_opts.stats = std::make_shared<DeliveryStats>();
  ASSERT_TRUE(observer.SetDeliveryOptions(observe_opts));
  ASSERT_TRUE(observer.Init());

  std::shared_ptr<RawMessage> retained;
  const std::string binary("\0A\xff\0", 4);
  uint64_t bytes = 0;
  constexpr size_t kFrames = 16;
  // Depth one evicts each old sample. Only the first stays pinned by us.
  for (size_t i = 0; i < kFrames; ++i) {
    SCOPED_TRACE(i);
    const auto fill = static_cast<char>('a' + i);
    const std::string payload =
        binary + std::string(i % 2 ? 37 : 8192, fill) + binary;
    bytes += payload.size();
    ASSERT_TRUE(router->Publish(channel, payload.data(), payload.size(),
                                MessageInfo{}));
    ASSERT_TRUE(WaitUntil([&] {
      return stats->delivered.load() == i + 1 &&
             observe_opts.stats->delivered.load() == i + 1;
    }));
    if (i == 1) {
      // The first callback still owns its sample. A second parse/copy by
      // Reader would already have released the original delivery buffer.
      EXPECT_EQ(stats->raw_buffer_reuses.load(), 0u);
    }
    reader->Observe();
    auto observed = reader->GetLatestObserved();
    ASSERT_NE(observed, nullptr);
    EXPECT_EQ(reader->GetOldestObserved(), observed);
    {
      std::lock_guard<std::mutex> lock(mutex);
      ASSERT_EQ(callback_msg, observed);
      EXPECT_FALSE(callback_msg.owner_before(observed));
      EXPECT_FALSE(observed.owner_before(callback_msg));
      if (i == 0) {
        retained = callback_msg;
      }
      callback_msg.reset();
    }
    ASSERT_EQ(observed->message, payload);
    EXPECT_EQ(observed->timestamp, 0u);
    observed->message[1] = 'Z';
    observed->timestamp = i + 1;
    observer.Observe();
    auto other = observer.GetLatestObserved();
    ASSERT_NE(other, nullptr);
    EXPECT_NE(other, observed);
    EXPECT_EQ(other->message, payload);
    EXPECT_EQ(other->timestamp, 0u);
  }
  observer.Shutdown();
  EXPECT_EQ(observe_opts.stats->raw_handoffs.load(), 0u);
  EXPECT_EQ(observe_opts.stats->raw_handoff_bytes.load(), 0u);
  reader->Shutdown();
  reader.reset();
  node.reset();
  EXPECT_EQ(stats->raw_handoffs.load(), kFrames);
  EXPECT_EQ(stats->raw_handoff_bytes.load(), bytes);
  EXPECT_GT(stats->raw_buffer_reuses.load(), 0u);
  ASSERT_NE(retained, nullptr);
  EXPECT_EQ(retained->message,
            std::string("\0Z\xff\0", 4) + std::string(8192, 'a') + binary);
  EXPECT_EQ(retained->timestamp, 1u);
  retained->message.append(binary);
  EXPECT_EQ(retained->message.size(), 8192 + 3 * binary.size());
}

struct RawReceipt {
  std::shared_ptr<RawMessage> msg;
  int64_t entered_ns = SteadyNowNs();
  transport::DeliveryTiming timing = SubscriptionDelivery::CurrentTiming();
  int64_t ingress_ns = SubscriptionDelivery::CurrentIngressNs();
  std::thread::id worker = std::this_thread::get_id();
};

void ExpectUntraced(const transport::DeliveryTiming& timing) {
  EXPECT_EQ(timing.ingress_ns, 0);
  EXPECT_EQ(timing.copied_ns, 0);
  EXPECT_EQ(timing.enqueued_ns, 0);
  EXPECT_EQ(timing.dequeued_ns, 0);
  EXPECT_EQ(timing.parsed_ns, 0);
}

TEST_F(ReaderDeliveryTest, DedicatedRawHandoffsIsolateWorkersBuffersAndTiming) {
  const auto channel = UniqueChannel("raw_dedicated");
  auto* router = HybridTransportRouter::Global();
  DeliveryOptions opts;
  opts.mode = DeliveryMode::kDedicated;
  opts.trace_timing = true;
  auto slow_stats = std::make_shared<DeliveryStats>();
  opts.stats = slow_stats;
  BlockGate gate;
  bool released = false;
  std::vector<RawReceipt> slow, fast;
  Reader<RawMessage> slow_reader(MakeAttr(UniqueName("raw_slow"), channel),
                                 [&](const std::shared_ptr<RawMessage>& msg) {
                                   slow.push_back({msg});
                                   if (slow.size() == 1) {
                                     gate.MarkEntered();
                                     released = gate.WaitReleased();
                                   }
                                 });
  ASSERT_TRUE(slow_reader.SetDeliveryOptions(opts));
  ASSERT_TRUE(slow_reader.Init());
  opts.trace_timing = false;
  auto fast_stats = std::make_shared<DeliveryStats>();
  opts.stats = fast_stats;
  Reader<RawMessage> fast_reader(
      MakeAttr(UniqueName("raw_fast"), channel),
      [&](const std::shared_ptr<RawMessage>& msg) { fast.push_back({msg}); });
  ASSERT_TRUE(fast_reader.SetDeliveryOptions(opts));
  ASSERT_TRUE(fast_reader.Init());
  GateReleaser releaser{&gate};

  const std::string first("one\0", 4);
  const std::string second = std::string(4096, 'x') + std::string("\0y\0", 3);
  std::string source = second;
  ASSERT_TRUE(
      router->Publish(channel, first.data(), first.size(), MessageInfo{}));
  ASSERT_TRUE(gate.WaitEntered());
  const int64_t before = SteadyNowNs();
  ASSERT_TRUE(
      router->Publish(channel, source.data(), source.size(), MessageInfo{}));
  const int64_t submitted = SteadyNowNs();
  ASSERT_TRUE(WaitUntil([&] { return fast_stats->delivered.load() == 2; }));
  // The second slow callback cannot run until after the source is overwritten.
  std::memset(source.data(), 0x55, source.size());
  EXPECT_EQ(slow_stats->pending.load(), 1u);
  EXPECT_EQ(slow_stats->raw_handoffs.load(), 1u);
  EXPECT_EQ(slow_stats->raw_handoff_bytes.load(), first.size());
  const int64_t release = SteadyNowNs();
  gate.Release();
  ASSERT_TRUE(WaitUntil([&] { return slow_stats->delivered.load() == 2; }));
  slow_reader.Shutdown();
  fast_reader.Shutdown();

  ASSERT_TRUE(released);
  ASSERT_EQ(slow.size(), 2u);
  ASSERT_EQ(fast.size(), 2u);
  EXPECT_NE(slow[0].worker, fast[0].worker);
  for (const auto* receipts : {&slow, &fast}) {
    EXPECT_NE(receipts->front().worker, std::this_thread::get_id());
    EXPECT_EQ(receipts->front().worker, receipts->back().worker);
    ASSERT_NE(receipts->front().msg, nullptr);
    ASSERT_NE(receipts->back().msg, nullptr);
    EXPECT_EQ(receipts->front().msg->message, first);
    EXPECT_EQ(receipts->back().msg->message, second);
  }
  for (const auto& stats : {slow_stats, fast_stats}) {
    EXPECT_EQ(stats->raw_handoffs.load(), 2u);
    EXPECT_EQ(stats->raw_handoff_bytes.load(), first.size() + second.size());
  }
  EXPECT_NE(slow[1].msg, fast[1].msg);
  slow[1].msg->message.assign("changed");
  EXPECT_EQ(fast[1].msg->message, second);
  EXPECT_EQ(slow[0].msg->message, first);

  const auto& timing = slow[1].timing;
  EXPECT_EQ(timing.ingress_ns, slow[1].ingress_ns);
  EXPECT_LE(before, timing.ingress_ns);
  EXPECT_LE(timing.ingress_ns, timing.copied_ns);
  EXPECT_LE(timing.copied_ns, timing.enqueued_ns);
  EXPECT_LE(timing.enqueued_ns, submitted);
  EXPECT_LE(release, timing.dequeued_ns);
  EXPECT_LE(timing.dequeued_ns, timing.parsed_ns);
  EXPECT_LE(timing.parsed_ns, slow[1].entered_ns);
  ExpectUntraced(fast[0].timing);
  ExpectUntraced(fast[1].timing);
}

TEST_F(ReaderDeliveryTest, InvalidRawFramesNeverReachBlockerOrCountAsHandoffs) {
  auto* router = HybridTransportRouter::Global();
  for (const auto mode : {DeliveryMode::kAuto, DeliveryMode::kInline}) {
    SCOPED_TRACE(static_cast<int>(mode));
    const auto channel = UniqueChannel("raw_invalid");
    DeliveryOptions opts;
    opts.mode = mode;
    opts.auto_queue_age = false;
    opts.max_bytes = 4;
    auto stats = std::make_shared<DeliveryStats>();
    opts.stats = stats;
    std::vector<RawReceipt> receipts;
    Reader<RawMessage> reader(MakeAttr(UniqueName("raw_invalid_sub"), channel),
                              [&](const std::shared_ptr<RawMessage>& msg) {
                                receipts.push_back({msg});
                              });
    ASSERT_TRUE(reader.SetDeliveryOptions(opts));
    ASSERT_TRUE(reader.Init());
    ASSERT_TRUE(router->Publish(channel, nullptr, 1, MessageInfo{}));
    ASSERT_TRUE(router->Publish(channel, nullptr, 0, MessageInfo{}));
    ASSERT_TRUE(router->Publish(channel, "", 0, MessageInfo{}));
    if (mode == DeliveryMode::kAuto) {
      ASSERT_TRUE(router->Publish(channel, "large", 5, MessageInfo{}));
    }
    // A valid FIFO sentinel makes rejected frames observable without a sleep.
    const std::string valid("\0a\0b", 4);
    std::string source = valid;
    ASSERT_TRUE(
        router->Publish(channel, source.data(), source.size(), MessageInfo{}));
    ASSERT_TRUE(WaitUntil([&] {
      reader.Observe();
      auto latest = reader.GetLatestObserved();
      return latest && latest->message == valid;
    }));
    reader.Shutdown();
    std::memset(source.data(), 0, source.size());
    reader.Observe();
    ASSERT_EQ(receipts.size(), 1u);
    ASSERT_NE(receipts.front().msg, nullptr);
    EXPECT_EQ(receipts.front().msg->message, valid);
    EXPECT_EQ(reader.GetLatestObserved(), receipts.front().msg);
    EXPECT_EQ(reader.GetOldestObserved(), receipts.front().msg);
    // Both zero-length frames reach the Reader parser, which rejects them.
    // Only the nonzero size with a null address is cancelled at ingress.
    EXPECT_EQ(stats->received.load(), mode == DeliveryMode::kAuto ? 5u : 4u);
    EXPECT_EQ(stats->cancelled.load(), 1u);
    EXPECT_EQ(stats->delivered.load(), 3u);
    EXPECT_EQ(stats->pending.load(), 0u);
    EXPECT_EQ(stats->exceptions.load(), 0u);
    if (mode == DeliveryMode::kInline) {
      EXPECT_EQ(receipts.front().worker, std::this_thread::get_id());
      EXPECT_EQ(stats->raw_handoffs.load(), 0u);
      EXPECT_EQ(stats->raw_handoff_bytes.load(), 0u);
    } else {
      EXPECT_EQ(stats->oversize.load(), 1u);
      EXPECT_EQ(stats->raw_handoffs.load(), 1u);
      EXPECT_EQ(stats->raw_handoff_bytes.load(), valid.size());
    }
  }
}

// A distinct serialized type must still run its parser. Bound the parse stamp
// with events inside ParseFromArray and Enqueue, even on a coarse clock.
struct ParseProbe : RawMessage {
  bool ParseFromArray(const void* data, int size) {
    const bool ok = RawMessage::ParseFromArray(data, size);
    parser_done_ns = SteadyNowNs();
    return ok;
  }
  int64_t parser_done_ns = 0;
  int64_t blocker_entry_ns = 0;
};

class ParseProbeReader final : public Reader<ParseProbe> {
 public:
  using Reader<ParseProbe>::Reader;
  void Enqueue(const std::shared_ptr<ParseProbe>& msg) override {
    msg->blocker_entry_ns = SteadyNowNs();
    Reader<ParseProbe>::Enqueue(msg);
  }
};

TEST_F(ReaderDeliveryTest, TraceMarksSuccessfulParseBeforeBlockerPublication) {
  auto* router = HybridTransportRouter::Global();
  for (const auto mode : {DeliveryMode::kAuto, DeliveryMode::kInline}) {
    SCOPED_TRACE(static_cast<int>(mode));
    const auto channel = UniqueChannel("trace_parse");
    DeliveryOptions opts;
    opts.mode = mode;
    opts.auto_queue_age = false;
    opts.trace_timing = true;
    // On the inline path trace_timing alone must enable instrumentation.
    if (mode == DeliveryMode::kAuto) {
      opts.stats = std::make_shared<DeliveryStats>();
    }
    std::shared_ptr<ParseProbe> received;
    transport::DeliveryTiming timing;
    ParseProbeReader reader(MakeAttr(UniqueName("trace_parse_sub"), channel),
                            [&](const std::shared_ptr<ParseProbe>& msg) {
                              timing = SubscriptionDelivery::CurrentTiming();
                              received = msg;
                            });
    ASSERT_TRUE(reader.SetDeliveryOptions(opts));
    ASSERT_TRUE(reader.Init());
    const auto before = SteadyNowNs();
    ASSERT_TRUE(router->Publish(channel, "a\0b", 3, MessageInfo{}));
    if (opts.stats) {
      ASSERT_TRUE(WaitUntil([&] { return opts.stats->delivered.load() == 1; }));
      EXPECT_EQ(opts.stats->raw_handoffs.load(), 0u);
      EXPECT_EQ(opts.stats->raw_handoff_bytes.load(), 0u);
    }
    reader.Shutdown();
    ASSERT_NE(received, nullptr);
    EXPECT_EQ(received->message, std::string("a\0b", 3));
    EXPECT_LE(before, timing.ingress_ns);
    EXPECT_LE(timing.ingress_ns, received->parser_done_ns);
    EXPECT_LE(received->parser_done_ns, timing.parsed_ns);
    EXPECT_LE(timing.parsed_ns, received->blocker_entry_ns);
    if (mode == DeliveryMode::kInline) {
      EXPECT_EQ(timing.copied_ns, 0);
      EXPECT_EQ(timing.enqueued_ns, 0);
      EXPECT_EQ(timing.dequeued_ns, 0);
    } else {
      EXPECT_LE(timing.ingress_ns, timing.copied_ns);
      EXPECT_LE(timing.copied_ns, timing.enqueued_ns);
      EXPECT_LE(timing.enqueued_ns, timing.dequeued_ns);
      EXPECT_LE(timing.dequeued_ns, received->parser_done_ns);
    }
    ExpectUntraced(SubscriptionDelivery::CurrentTiming());
  }
}

}  // namespace
}  // namespace cyber
}  // namespace apollo
