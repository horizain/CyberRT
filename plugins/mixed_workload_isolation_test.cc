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

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "cyber/message/raw_message.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

using SteadyClock = std::chrono::steady_clock;

int64_t NowNs() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             SteadyClock::now().time_since_epoch())
      .count();
}

proto::RoleAttributes MakeAttr(const std::string& node_name,
                               const std::string& channel_name) {
  proto::RoleAttributes attr;
  attr.set_node_name(node_name);
  attr.set_channel_name(channel_name);
  attr.set_channel_id(common::GlobalData::RegisterChannel(channel_name));
  attr.mutable_qos_profile()->set_depth(64);
  return attr;
}

proto::RoleAttributes MakeReliableFifoAttr(const std::string& node_name,
                                           const std::string& channel_name) {
  auto attr = MakeAttr(node_name, channel_name);
  auto* qos = attr.mutable_qos_profile();
  qos->set_history(proto::QosHistoryPolicy::HISTORY_KEEP_LAST);
  qos->set_reliability(proto::QosReliabilityPolicy::RELIABILITY_RELIABLE);
  qos->set_durability(proto::QosDurabilityPolicy::DURABILITY_VOLATILE);
  return attr;
}

transport::DeliveryOptions IsolatedDeliveryOptions(
    uint32_t capacity, size_t max_bytes,
    const std::shared_ptr<transport::DeliveryStats>& stats) {
  transport::DeliveryOptions options;
  options.mode = transport::DeliveryMode::kIsolated;
  options.capacity = capacity;
  options.max_bytes = max_bytes;
  options.lifespan_ms = 0;
  options.max_queue_age_ms = 0;
  options.auto_queue_age = false;
  options.stats = stats;
  return options;
}

std::string DescribeDeliveryStats(
    const std::shared_ptr<transport::DeliveryStats>& stats) {
  std::ostringstream os;
  os << "received=" << stats->received.load(std::memory_order_relaxed)
     << " delivered=" << stats->delivered.load(std::memory_order_relaxed)
     << " overflow=" << stats->overflow.load(std::memory_order_relaxed)
     << " expired=" << stats->expired.load(std::memory_order_relaxed)
     << " dag_expired=" << stats->dag_expired.load(std::memory_order_relaxed)
     << " invalid_time=" << stats->invalid_time.load(std::memory_order_relaxed)
     << " oversize=" << stats->oversize.load(std::memory_order_relaxed)
     << " cancelled=" << stats->cancelled.load(std::memory_order_relaxed)
     << " exceptions=" << stats->exceptions.load(std::memory_order_relaxed)
     << " pending=" << stats->pending.load(std::memory_order_relaxed)
     << " peak_pending=" << stats->peak_pending.load(std::memory_order_relaxed)
     << " max_queue_ns=" << stats->max_queue_ns.load(std::memory_order_relaxed)
     << " max_callback_ns="
     << stats->max_callback_ns.load(std::memory_order_relaxed);
  return os.str();
}

void ExpectCleanDelivery(
    const char* label, uint64_t expected,
    const std::shared_ptr<transport::DeliveryStats>& stats) {
  const std::string summary = DescribeDeliveryStats(stats);
  std::cout << label << " delivery stats: " << summary << '\n';
  EXPECT_EQ(stats->received.load(std::memory_order_relaxed), expected)
      << label << ": " << summary;
  EXPECT_EQ(stats->delivered.load(std::memory_order_relaxed), expected)
      << label << ": " << summary;
  EXPECT_EQ(stats->overflow.load(std::memory_order_relaxed), 0u)
      << label << ": " << summary;
  EXPECT_EQ(stats->expired.load(std::memory_order_relaxed), 0u)
      << label << ": " << summary;
  EXPECT_EQ(stats->dag_expired.load(std::memory_order_relaxed), 0u)
      << label << ": " << summary;
  EXPECT_EQ(stats->invalid_time.load(std::memory_order_relaxed), 0u)
      << label << ": " << summary;
  EXPECT_EQ(stats->oversize.load(std::memory_order_relaxed), 0u)
      << label << ": " << summary;
  EXPECT_EQ(stats->cancelled.load(std::memory_order_relaxed), 0u)
      << label << ": " << summary;
  EXPECT_EQ(stats->exceptions.load(std::memory_order_relaxed), 0u)
      << label << ": " << summary;
  EXPECT_EQ(stats->pending.load(std::memory_order_relaxed), 0u)
      << label << ": " << summary;
}

class MixedWorkloadIsolationTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("");
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }

  void TearDown() override {
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("");
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }
};

#if defined(CYBER_ZENOH_PLUGIN_PATH) && defined(CYBER_ICEORYX2_PLUGIN_PATH)

TEST_F(MixedWorkloadIsolationTest, ThreeStreamHybridIsolation) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string iname, zname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &zname));
  auto iox = reg->GetBackend("iceoryx2");
  auto zen = reg->GetBackend("zenoh");
  ASSERT_NE(iox, nullptr);
  ASSERT_NE(zen, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=4194304;buffer_size=64;wait_ms=2;spin_us=50"));
  ASSERT_TRUE(zen->Init("mode=peer;multicast=0;shm=0"));

  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/ctrl/", "iceoryx2");
  router->AddRoute("/perception/", "iceoryx2");
  router->AddRoute("/cloud/", "zenoh");

  constexpr int kCtrlCount = 200;
  constexpr int kPercCount = 15;
  constexpr int kCloudCount = 10;
  constexpr size_t kCtrlFrameBytes = 1024;
  constexpr size_t kPercFrameBytes = 4ULL * 1024ULL * 1024ULL;
  constexpr size_t kCloudFrameBytes = 65536;
  constexpr size_t kHeaderBudgetPerMessage = 4096;

  auto ctrl_stats = std::make_shared<transport::DeliveryStats>();
  auto perc_stats = std::make_shared<transport::DeliveryStats>();
  auto cloud_stats = std::make_shared<transport::DeliveryStats>();

  std::mutex lat_mtx;
  std::vector<double> ctrl_lat_us;
  ctrl_lat_us.reserve(256);
  std::atomic<int> ctrl_rx{0};
  std::atomic<int> perc_rx{0};
  std::atomic<int> cloud_rx{0};

  auto ctrl_reader = std::make_shared<Reader<message::RawMessage>>(
      MakeReliableFifoAttr("iso_ctrl_sub", "/ctrl/cmd_iso"),
      [&](const std::shared_ptr<message::RawMessage>& msg) {
        if (msg->message.size() >= sizeof(int64_t)) {
          int64_t ts_ns = 0;
          std::memcpy(&ts_ns, msg->message.data(), sizeof(int64_t));
          const double us = static_cast<double>(NowNs() - ts_ns) / 1000.0;
          std::lock_guard<std::mutex> lk(lat_mtx);
          ctrl_lat_us.push_back(us);
        }
        ctrl_rx.fetch_add(1, std::memory_order_release);
      });
  auto perc_reader = std::make_shared<Reader<message::RawMessage>>(
      MakeReliableFifoAttr("iso_perc_sub", "/perception/frame_iso"),
      [&](const std::shared_ptr<message::RawMessage>& msg) {
        if (msg->message.size() == kPercFrameBytes) {
          perc_rx.fetch_add(1, std::memory_order_release);
        }
      });
  auto cloud_reader = std::make_shared<Reader<message::RawMessage>>(
      MakeReliableFifoAttr("iso_cloud_sub", "/cloud/telem_iso"),
      [&](const std::shared_ptr<message::RawMessage>& msg) {
        if (msg->message.size() == kCloudFrameBytes) {
          cloud_rx.fetch_add(1, std::memory_order_release);
        }
      });

  ASSERT_TRUE(ctrl_reader->SetDeliveryOptions(IsolatedDeliveryOptions(
      kCtrlCount,
      kCtrlCount * (kCtrlFrameBytes + kHeaderBudgetPerMessage), ctrl_stats)));
  ASSERT_TRUE(perc_reader->SetDeliveryOptions(IsolatedDeliveryOptions(
      kPercCount,
      kPercCount * (kPercFrameBytes + kHeaderBudgetPerMessage), perc_stats)));
  ASSERT_TRUE(cloud_reader->SetDeliveryOptions(IsolatedDeliveryOptions(
      kCloudCount,
      kCloudCount * (kCloudFrameBytes + kHeaderBudgetPerMessage), cloud_stats)));

  ASSERT_TRUE(ctrl_reader->Init());
  ASSERT_TRUE(perc_reader->Init());
  ASSERT_TRUE(cloud_reader->Init());

  auto ctrl_writer = std::make_shared<Writer<message::RawMessage>>(
      MakeReliableFifoAttr("iso_ctrl_pub", "/ctrl/cmd_iso"));
  auto perc_writer = std::make_shared<Writer<message::RawMessage>>(
      MakeReliableFifoAttr("iso_perc_pub", "/perception/frame_iso"));
  auto cloud_writer = std::make_shared<Writer<message::RawMessage>>(
      MakeReliableFifoAttr("iso_cloud_pub", "/cloud/telem_iso"));

  ASSERT_TRUE(ctrl_writer->Init());
  ASSERT_TRUE(perc_writer->Init());
  ASSERT_TRUE(cloud_writer->Init());

  std::atomic<int> ctrl_tx_ok{0};
  std::atomic<int> perc_tx_ok{0};
  std::atomic<int> cloud_tx_ok{0};

  std::thread t_ctrl([&]() {
    for (int i = 0; i < kCtrlCount; ++i) {
      auto buf = ctrl_writer->LoanRaw(kCtrlFrameBytes);
      if (buf.valid()) {
        int64_t ts = NowNs();
        std::memcpy(buf.data(), &ts, sizeof(int64_t));
        if (ctrl_writer->WriteLoaned(std::move(buf))) {
          ctrl_tx_ok.fetch_add(1, std::memory_order_relaxed);
        }
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  });

  std::thread t_perc([&]() {
    for (int i = 0; i < kPercCount; ++i) {
      auto buf = perc_writer->LoanRaw(kPercFrameBytes);
      if (buf.valid()) {
        buf.data()[0] = static_cast<uint8_t>(i);
        buf.data()[kPercFrameBytes - 1] = 0xAA;
        if (perc_writer->WriteLoaned(std::move(buf))) {
          perc_tx_ok.fetch_add(1, std::memory_order_relaxed);
        }
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }
  });

  std::thread t_cloud([&]() {
    auto msg = std::make_shared<message::RawMessage>(
        std::string(kCloudFrameBytes, 'Z'));
    for (int i = 0; i < kCloudCount; ++i) {
      if (cloud_writer->Write(msg)) {
        cloud_tx_ok.fetch_add(1, std::memory_order_relaxed);
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
  });

  t_ctrl.join();
  t_perc.join();
  t_cloud.join();

  auto delivery_complete = [&]() {
    return ctrl_rx.load(std::memory_order_acquire) >= kCtrlCount &&
           perc_rx.load(std::memory_order_acquire) >= kPercCount &&
           cloud_rx.load(std::memory_order_acquire) >= kCloudCount &&
           ctrl_stats->delivered.load(std::memory_order_acquire) >=
               static_cast<uint64_t>(kCtrlCount) &&
           perc_stats->delivered.load(std::memory_order_acquire) >=
               static_cast<uint64_t>(kPercCount) &&
           cloud_stats->delivered.load(std::memory_order_acquire) >=
               static_cast<uint64_t>(kCloudCount);
  };
  for (int i = 0; i < 300 && !delivery_complete(); ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  ExpectCleanDelivery("ctrl", static_cast<uint64_t>(kCtrlCount), ctrl_stats);
  ExpectCleanDelivery("perception", static_cast<uint64_t>(kPercCount),
                      perc_stats);
  ExpectCleanDelivery("cloud", static_cast<uint64_t>(kCloudCount), cloud_stats);

  EXPECT_EQ(ctrl_tx_ok.load(), kCtrlCount);
  EXPECT_EQ(perc_tx_ok.load(), kPercCount);
  EXPECT_EQ(cloud_tx_ok.load(), kCloudCount);
  EXPECT_EQ(ctrl_rx.load(), kCtrlCount);
  EXPECT_EQ(perc_rx.load(), kPercCount);
  EXPECT_EQ(cloud_rx.load(), kCloudCount);

  {
    std::lock_guard<std::mutex> lk(lat_mtx);
    EXPECT_EQ(static_cast<int>(ctrl_lat_us.size()), kCtrlCount);
    for (double us : ctrl_lat_us) {
      EXPECT_GE(us, 0.0);
    }
  }

  ctrl_writer->Shutdown();
  perc_writer->Shutdown();
  cloud_writer->Shutdown();
  ctrl_reader->Shutdown();
  perc_reader->Shutdown();
  cloud_reader->Shutdown();
}

TEST_F(MixedWorkloadIsolationTest, OneToFourFanOutDelivery) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=64;wait_ms=2;spin_us=50"));

  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/fanout/", "iceoryx2");

  constexpr int kNumSubs = 4;
  constexpr int kNumMsgs = 60;
  std::vector<std::atomic<int>> counts(kNumSubs);
  std::vector<std::shared_ptr<Reader<message::RawMessage>>> readers;
  for (int s = 0; s < kNumSubs; ++s) {
    counts[s].store(0);
    auto r = std::make_shared<Reader<message::RawMessage>>(
        MakeAttr("fan_sub_" + std::to_string(s), "/fanout/stream"),
        [&counts, s](const std::shared_ptr<message::RawMessage>& msg) {
          if (msg->message.size() == 1024) {
            counts[s].fetch_add(1, std::memory_order_release);
          }
        });
    ASSERT_TRUE(r->Init());
    readers.push_back(std::move(r));
  }

  auto writer = std::make_shared<Writer<message::RawMessage>>(
      MakeAttr("fan_pub", "/fanout/stream"));
  EXPECT_FALSE(writer->PrepareLoan(1024));
  ASSERT_TRUE(writer->Init());
  EXPECT_FALSE(writer->PrepareLoan(0));
  // Returning an unpublished sample must neither leak the pool nor send a
  // warm-up frame to the four readers (exact counts checked below).
  for (int i = 0; i < 70; ++i) {
    ASSERT_EQ(writer->PrepareLoan(1024), writer->SupportsZeroCopyLoan());
  }

  for (int i = 0; i < kNumMsgs; ++i) {
    auto buf = writer->LoanRaw(1024);
    ASSERT_TRUE(buf.valid());
    std::memset(buf.data(), static_cast<int>(i & 0xFF), 1024);
    ASSERT_TRUE(writer->WriteLoaned(std::move(buf)));
    std::this_thread::sleep_for(std::chrono::microseconds(200));
  }

  for (int wait = 0; wait < 300; ++wait) {
    bool all_done = true;
    for (int s = 0; s < kNumSubs; ++s) {
      if (counts[s].load(std::memory_order_acquire) < kNumMsgs) {
        all_done = false;
        break;
      }
    }
    if (all_done) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  for (int s = 0; s < kNumSubs; ++s) {
    EXPECT_EQ(counts[s].load(), kNumMsgs) << "Subscriber " << s;
  }

  writer->Shutdown();
  for (auto& r : readers) {
    r->Shutdown();
  }
}

TEST_F(MixedWorkloadIsolationTest, SlowConsumerBackpressureDrainsCleanly) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=8;wait_ms=2;spin_us=50"));

  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/bp/", "iceoryx2");

  std::atomic<int> fast_rx{0};
  std::atomic<int> slow_rx{0};
  std::atomic<bool> slow_entered{false};
  std::atomic<bool> stop_pub{false};

  auto fast_reader = std::make_shared<Reader<message::RawMessage>>(
      MakeAttr("bp_fast", "/bp/ch"),
      [&](const std::shared_ptr<message::RawMessage>&) {
        fast_rx.fetch_add(1, std::memory_order_release);
      });
  auto slow_reader = std::make_shared<Reader<message::RawMessage>>(
      MakeAttr("bp_slow", "/bp/ch"),
      [&](const std::shared_ptr<message::RawMessage>&) {
        slow_entered.store(true, std::memory_order_release);
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        slow_rx.fetch_add(1, std::memory_order_release);
      });

  ASSERT_TRUE(fast_reader->Init());
  ASSERT_TRUE(slow_reader->Init());

  auto writer = std::make_shared<Writer<message::RawMessage>>(
      MakeAttr("bp_pub", "/bp/ch"));
  ASSERT_TRUE(writer->Init());

  std::thread pub_thread([&]() {
    for (int i = 0; i < 60 && !stop_pub.load(std::memory_order_acquire); ++i) {
      auto buf = writer->LoanRaw(1024);
      if (buf.valid()) {
        writer->WriteLoaned(std::move(buf));
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  });

  for (int wait = 0;
       wait < 200 && !slow_entered.load(std::memory_order_acquire); ++wait) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_TRUE(slow_entered.load(std::memory_order_acquire));

  // Shut down slow consumer while its callback is actively in flight and
  // publisher is still streaming.
  slow_reader->Shutdown();
  stop_pub.store(true, std::memory_order_release);
  pub_thread.join();

  fast_reader->Shutdown();
  writer->Shutdown();

  EXPECT_GT(fast_rx.load(), 0);
  EXPECT_GT(slow_rx.load(), 0);
}

#endif

}  // namespace
}  // namespace cyber
}  // namespace apollo
