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
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#include "cyber/message/pod_decoder.h"
#include "cyber/message/pod_numeric.h"
#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"
#include "cyber/tools/cyber_monitor/monitor_engine.h"
#include "cyber/tools/pod_trend.h"
#include "cyber/transport/backend/monitor_preview.h"

namespace apollo {
namespace cyber {
namespace tools {
struct TrendTestPod {
  uint64_t stamp;
  int32_t seq;
  float value;
  double precise;
};
struct TrendLargePod {
  uint64_t stamp;
  int32_t head;
  uint8_t pad[256];
  float tail;
};
}  // namespace tools
}  // namespace cyber
}  // namespace apollo
CYBER_DEFINE_POD_MESSAGE(apollo::cyber::tools::TrendTestPod, 1)
CYBER_DEFINE_POD_MESSAGE(apollo::cyber::tools::TrendLargePod, 1)

namespace apollo {
namespace cyber {
namespace tools {
namespace {

template <typename T>
std::string MakeWire(const T& msg, bool legacy = false) {
  std::string wire(message::PodWireAllocSize<T>(), '\0');
  EXPECT_TRUE((message::WritePodInBuffer<T>(
      reinterpret_cast<uint8_t*>(wire.data()), wire.size(), msg)));
  if (legacy) {
    message::PodWireHeader hdr{};
    std::memcpy(&hdr, wire.data(), sizeof(hdr));
    hdr.reserved = 0;
    std::memcpy(wire.data(), &hdr, sizeof(hdr));
  }
  return wire;
}

template <typename Fn>
std::string MutateHeader(const std::string& wire, Fn fn) {
  std::string out = wire;
  message::PodWireHeader hdr{};
  std::memcpy(&hdr, out.data(), sizeof(hdr));
  fn(&hdr);
  std::memcpy(out.data(), &hdr, sizeof(hdr));
  return out;
}

void SleepSampleGap() {
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
}

MonitorConfig TrendConfig() {
  MonitorConfig cfg;
  cfg.sample_interval_ms = 10;
  return cfg;
}

class PodMonitorTrendTest : public ::testing::Test {
 protected:
  void SetUp() override {
    reg_ = message::PodSchemaRegistry::Instance();
    ASSERT_TRUE(reg_->Register(message::GetStaticPodSchema<TrendTestPod>(),
                               /*persist_local=*/false));
  }
  void TearDown() override { reg_->ClearForTest(); }
  message::PodSchemaRegistry* reg_ = nullptr;
};

TEST_F(PodMonitorTrendTest, InitialSampleAndOrderedHistory) {
  V11MonitorEngine engine(TrendConfig());
  TrendTestPod p1{100, 1, 1.5f, 2.5};
  const uint64_t before = detail::NowMonoNs();
  engine.InjectMessageForTest("/trend/basic", MakeWire(p1));
  const uint64_t after = detail::NowMonoNs();
  SleepSampleGap();

  std::string err = "stale";
  ASSERT_TRUE(engine.StartPodTrend("/trend/basic", "value", &err)) << err;
  EXPECT_TRUE(err.empty());

  std::vector<PodTrendPoint> pts;
  std::string status = "stale";
  ASSERT_TRUE(engine.GetPodTrend("/trend/basic", &pts, &status));
  EXPECT_TRUE(status.empty()) << status;
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NEAR(pts[0].value, 1.5L, 1e-6L);
  EXPECT_GE(pts[0].time_ns, before);
  EXPECT_LE(pts[0].time_ns, after);
  const uint64_t initial_time = pts[0].time_ns;

  // Refreshing the same captured frame must not append again.
  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/trend/basic", &snap));
  ASSERT_TRUE(engine.GetPodTrend("/trend/basic", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_EQ(pts[0].time_ns, initial_time);

  SleepSampleGap();
  TrendTestPod p2{200, 2, 3.25f, 4.5};
  engine.InjectMessageForTest("/trend/basic", MakeWire(p2));
  ASSERT_TRUE(engine.GetPodTrend("/trend/basic", &pts, &status));
  ASSERT_EQ(pts.size(), 2u);
  EXPECT_LT(pts[0].time_ns, pts[1].time_ns);
  EXPECT_NEAR(pts[0].value, 1.5L, 1e-6L);
  EXPECT_NEAR(pts[1].value, 3.25L, 1e-6L);
  EXPECT_TRUE(status.empty()) << status;

  engine.StopPodTrend("/trend/basic");
  pts.push_back(PodTrendPoint{1, 1.0L});
  EXPECT_FALSE(engine.GetPodTrend("/trend/basic", &pts, &status));
  EXPECT_TRUE(pts.empty());
  EXPECT_FALSE(status.empty());
}

TEST_F(PodMonitorTrendTest, ResolveErrorsAndMissingChannel) {
  V11MonitorEngine engine(TrendConfig());
  engine.InjectMessageForTest(
      "/trend/err", MakeWire(TrendTestPod{1, 1, 2.0f, 3.0}));
  std::string err;
  EXPECT_FALSE(engine.StartPodTrend("/trend/err", "no_such_field", &err));
  EXPECT_FALSE(err.empty());
  err.clear();
  EXPECT_FALSE(engine.StartPodTrend("/trend/missing", "value", &err));
  EXPECT_FALSE(err.empty());

  engine.InjectMessageForTest("/trend/notpod", "not a pod payload");
  err.clear();
  EXPECT_FALSE(engine.StartPodTrend("/trend/notpod", "value", &err));
  EXPECT_FALSE(err.empty());

  std::vector<PodTrendPoint> pts;
  std::string status;
  EXPECT_FALSE(engine.GetPodTrend("/trend/err", &pts, &status));
  EXPECT_FALSE(status.empty());
}

TEST_F(PodMonitorTrendTest, LegacySingleSchemaCompatibilityMarked) {
  V11MonitorEngine engine(TrendConfig());
  engine.InjectMessageForTest(
      "/trend/legacy", MakeWire(TrendTestPod{10, 1, 7.5f, 1.0}, true));
  std::string err;
  ASSERT_TRUE(engine.StartPodTrend("/trend/legacy", "value", &err)) << err;

  std::vector<PodTrendPoint> pts;
  std::string status;
  ASSERT_TRUE(engine.GetPodTrend("/trend/legacy", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NEAR(pts[0].value, 7.5L, 1e-6L);
  EXPECT_NE(status.find("LEGACY"), std::string::npos) << status;
  EXPECT_NE(status.find("legacy"), std::string::npos) << status;
  EXPECT_NE(status.find("reserved=0"), std::string::npos) << status;

  SleepSampleGap();
  engine.InjectMessageForTest(
      "/trend/legacy", MakeWire(TrendTestPod{20, 2, 8.25f, 1.0}, true));
  ASSERT_TRUE(engine.GetPodTrend("/trend/legacy", &pts, &status));
  ASSERT_EQ(pts.size(), 2u);
  EXPECT_NEAR(pts[1].value, 8.25L, 1e-6L);
  EXPECT_NE(status.find("reserved=0"), std::string::npos) << status;
}

TEST_F(PodMonitorTrendTest, LayoutVersionTypeSizeChangeInvalidates) {
  auto expect_invalid = [](const std::string& channel, auto mutate,
                           const char* needle) {
    V11MonitorEngine engine(TrendConfig());
    const std::string base =
        MakeWire(TrendTestPod{1, 1, 1.0f, 1.0});
    engine.InjectMessageForTest(channel, base);
    std::string err;
    ASSERT_TRUE(engine.StartPodTrend(channel, "value", &err)) << err;
    SleepSampleGap();
    engine.InjectMessageForTest(channel, MutateHeader(base, mutate));
    std::vector<PodTrendPoint> pts{PodTrendPoint{1, 1.0L}};
    std::string status;
    EXPECT_FALSE(engine.GetPodTrend(channel, &pts, &status));
    EXPECT_TRUE(pts.empty());
    EXPECT_NE(status.find(needle), std::string::npos) << status;
    engine.StopPodTrend(channel);
  };

  expect_invalid(
      "/trend/bad_layout",
      [](message::PodWireHeader* h) {
        h->reserved = h->reserved + 1;
        if (h->reserved == 0) h->reserved = 2;
      },
      "layout");
  expect_invalid(
      "/trend/bad_version",
      [](message::PodWireHeader* h) { h->version += 1; }, "version");
  expect_invalid(
      "/trend/bad_type",
      [](message::PodWireHeader* h) { h->type_hash ^= 0x55ULL; },
      "type_hash");
  expect_invalid(
      "/trend/bad_size",
      [](message::PodWireHeader* h) { h->payload_size -= 1; },
      "payload_size");
}

TEST_F(PodMonitorTrendTest, SampledEnvelopeTruncatedAndNonFinite) {
  MonitorConfig cfg = TrendConfig();
  cfg.zenoh_preview = true;
  V11MonitorEngine engine(cfg);

  const std::string w1 = MakeWire(TrendTestPod{1, 1, 1.25f, 2.0});
  engine.InjectPreviewEnvelopeForTest(
      "/trend/env",
      transport::monitor_preview::Encode(w1.size(), 1, w1.size(), w1));
  std::string err;
  ASSERT_TRUE(engine.StartPodTrend("/trend/env", "value", &err)) << err;
  std::vector<PodTrendPoint> pts;
  std::string status;
  ASSERT_TRUE(engine.GetPodTrend("/trend/env", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NEAR(pts[0].value, 1.25L, 1e-6L);
  EXPECT_TRUE(status.empty()) << status;

  SleepSampleGap();
  const std::string w2 = MakeWire(TrendTestPod{2, 2, 2.5f, 3.0});
  engine.InjectPreviewEnvelopeForTest(
      "/trend/env",
      transport::monitor_preview::Encode(w2.size(), 1, w2.size(), w2));
  ASSERT_TRUE(engine.GetPodTrend("/trend/env", &pts, &status));
  ASSERT_EQ(pts.size(), 2u);
  EXPECT_NEAR(pts[1].value, 2.5L, 1e-6L);
  EXPECT_LT(pts[0].time_ns, pts[1].time_ns);

  // Truncated sampled envelope: header captured, payload incomplete.
  const std::string w3 = MakeWire(TrendTestPod{3, 3, 3.75f, 4.0});
  const std::string prefix =
      w3.substr(0, sizeof(message::PodWireHeader) + 4);
  engine.InjectPreviewEnvelopeForTest(
      "/trend/trunc",
      transport::monitor_preview::Encode(w3.size(), 1, w3.size(), prefix));
  ASSERT_TRUE(engine.StartPodTrend("/trend/trunc", "value", &err)) << err;
  ASSERT_TRUE(engine.GetPodTrend("/trend/trunc", &pts, &status));
  EXPECT_TRUE(pts.empty());
  EXPECT_NE(status.find("truncat"), std::string::npos) << status;

  SleepSampleGap();
  engine.InjectMessageForTest("/trend/trunc", w3);
  ASSERT_TRUE(engine.GetPodTrend("/trend/trunc", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NEAR(pts[0].value, 3.75L, 1e-6L);
  EXPECT_NE(status.find("truncat"), std::string::npos) << status;

  // NaN value is skipped and reported as stateful status.
  const std::string wgood = MakeWire(TrendTestPod{4, 4, 4.5f, 5.0});
  const std::string wnan =
      MakeWire(TrendTestPod{5, 5, std::numeric_limits<float>::quiet_NaN(), 6.0});
  engine.InjectMessageForTest("/trend/nan", wgood);
  ASSERT_TRUE(engine.StartPodTrend("/trend/nan", "value", &err)) << err;
  SleepSampleGap();
  engine.InjectMessageForTest("/trend/nan", wnan);
  ASSERT_TRUE(engine.GetPodTrend("/trend/nan", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NEAR(pts[0].value, 4.5L, 1e-6L);
  EXPECT_NE(status.find("NaN"), std::string::npos) << status;

  SleepSampleGap();
  engine.InjectMessageForTest("/trend/nan", "not a pod payload");
  ASSERT_TRUE(engine.GetPodTrend("/trend/nan", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NE(status.find("invalid"), std::string::npos) << status;
}

TEST_F(PodMonitorTrendTest, LegacyVerifiedTransitionInvalidates) {
  V11MonitorEngine engine(TrendConfig());
  const std::string verified = MakeWire(TrendTestPod{1, 1, 1.0f, 1.0});
  const std::string legacy = MakeWire(TrendTestPod{2, 2, 2.0f, 2.0}, true);

  engine.InjectMessageForTest("/trend/v2l", verified);
  ASSERT_TRUE(engine.StartPodTrend("/trend/v2l", "value"));
  std::vector<PodTrendPoint> pts;
  std::string status;
  ASSERT_TRUE(engine.GetPodTrend("/trend/v2l", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  SleepSampleGap();
  engine.InjectMessageForTest("/trend/v2l", legacy);
  EXPECT_FALSE(engine.GetPodTrend("/trend/v2l", &pts, &status));
  EXPECT_TRUE(pts.empty());
  EXPECT_NE(status.find("legacy"), std::string::npos) << status;

  engine.InjectMessageForTest("/trend/l2v", legacy);
  ASSERT_TRUE(engine.StartPodTrend("/trend/l2v", "value"));
  ASSERT_TRUE(engine.GetPodTrend("/trend/l2v", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NE(status.find("LEGACY"), std::string::npos) << status;
  SleepSampleGap();
  engine.InjectMessageForTest("/trend/l2v", verified);
  EXPECT_FALSE(engine.GetPodTrend("/trend/l2v", &pts, &status));
  EXPECT_TRUE(pts.empty());
  EXPECT_NE(status.find("legacy"), std::string::npos) << status;
}

TEST_F(PodMonitorTrendTest, LargePayload256BytePreviewHeadTail) {
  ASSERT_TRUE(reg_->Register(message::GetStaticPodSchema<TrendLargePod>(),
                             /*persist_local=*/false));
  TrendLargePod p1{};
  p1.stamp = 1;
  p1.head = 11;
  p1.tail = 1.5f;
  TrendLargePod p2 = p1;
  p2.stamp = 2;
  p2.head = 22;
  p2.tail = 2.5f;
  TrendLargePod p3 = p1;
  p3.stamp = 3;
  p3.head = 33;
  p3.tail = 3.5f;
  const std::string full = MakeWire(p1);
  ASSERT_GT(full.size(), 256u);

  MonitorConfig cfg = TrendConfig();
  cfg.zenoh_preview = true;
  V11MonitorEngine engine(cfg);
  auto inject_preview = [&](const std::string& channel, const auto& msg) {
    const std::string wire = MakeWire(msg);
    const std::string pfx = wire.substr(0, 256);
    engine.InjectPreviewEnvelopeForTest(
        channel,
        transport::monitor_preview::Encode(wire.size(), 1, wire.size(), pfx));
  };

  inject_preview("/trend/large_head", p1);
  std::string err;
  ASSERT_TRUE(engine.StartPodTrend("/trend/large_head", "head", &err)) << err;
  std::vector<PodTrendPoint> pts;
  std::string status = "stale";
  ASSERT_TRUE(engine.GetPodTrend("/trend/large_head", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NEAR(pts[0].value, 11.0L, 1e-6L);
  EXPECT_EQ(status.find("truncat"), std::string::npos) << status;
  SleepSampleGap();
  inject_preview("/trend/large_head", p2);
  ASSERT_TRUE(engine.GetPodTrend("/trend/large_head", &pts, &status));
  ASSERT_EQ(pts.size(), 2u);
  EXPECT_NEAR(pts[1].value, 22.0L, 1e-6L);
  EXPECT_EQ(status.find("truncat"), std::string::npos) << status;
  SleepSampleGap();
  inject_preview("/trend/large_head", p3);
  ASSERT_TRUE(engine.GetPodTrend("/trend/large_head", &pts, &status));
  ASSERT_EQ(pts.size(), 3u);
  EXPECT_NEAR(pts[2].value, 33.0L, 1e-6L);
  EXPECT_EQ(status.find("truncat"), std::string::npos) << status;

  inject_preview("/trend/large_tail", p1);
  err.clear();
  ASSERT_TRUE(engine.StartPodTrend("/trend/large_tail", "tail", &err)) << err;
  ASSERT_TRUE(engine.GetPodTrend("/trend/large_tail", &pts, &status));
  EXPECT_TRUE(pts.empty());
  EXPECT_NE(status.find("truncat"), std::string::npos) << status;
  SleepSampleGap();
  inject_preview("/trend/large_tail", p2);
  ASSERT_TRUE(engine.GetPodTrend("/trend/large_tail", &pts, &status));
  EXPECT_TRUE(pts.empty());
  EXPECT_NE(status.find("truncat"), std::string::npos) << status;

  // Raw path capped at 256 preview bytes behaves the same way.
  MonitorConfig raw_cfg = TrendConfig();
  raw_cfg.max_preview_bytes = 256;
  V11MonitorEngine raw(raw_cfg);
  raw.InjectMessageForTest("/trend/raw_large_head", MakeWire(p1));
  ASSERT_TRUE(raw.StartPodTrend("/trend/raw_large_head", "head", &err)) << err;
  ASSERT_TRUE(raw.GetPodTrend("/trend/raw_large_head", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NEAR(pts[0].value, 11.0L, 1e-6L);
  EXPECT_EQ(status.find("truncat"), std::string::npos) << status;
  SleepSampleGap();
  raw.InjectMessageForTest("/trend/raw_large_head", MakeWire(p2));
  ASSERT_TRUE(raw.GetPodTrend("/trend/raw_large_head", &pts, &status));
  ASSERT_EQ(pts.size(), 2u);
  EXPECT_NEAR(pts[1].value, 22.0L, 1e-6L);
  raw.InjectMessageForTest("/trend/raw_large_tail", MakeWire(p1));
  ASSERT_TRUE(raw.StartPodTrend("/trend/raw_large_tail", "tail", &err)) << err;
  ASSERT_TRUE(raw.GetPodTrend("/trend/raw_large_tail", &pts, &status));
  EXPECT_TRUE(pts.empty());
  EXPECT_NE(status.find("truncat"), std::string::npos) << status;
}

TEST_F(PodMonitorTrendTest, PauseClearDetachShutdown) {
  V11MonitorEngine engine(TrendConfig());
  engine.InjectMessageForTest(
      "/trend/life", MakeWire(TrendTestPod{1, 1, 1.0f, 1.0}));
  std::string err;
  ASSERT_TRUE(engine.StartPodTrend("/trend/life", "precise", &err)) << err;
  std::vector<PodTrendPoint> pts;
  std::string status;
  ASSERT_TRUE(engine.GetPodTrend("/trend/life", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);

  engine.SetPaused("/trend/life", true);
  ASSERT_TRUE(engine.GetPodTrend("/trend/life", &pts, &status));
  EXPECT_EQ(pts.size(), 1u);
  EXPECT_NE(status.find("paused"), std::string::npos) << status;
  SleepSampleGap();
  engine.InjectMessageForTest(
      "/trend/life", MakeWire(TrendTestPod{2, 2, 2.0f, 2.0}));
  ASSERT_TRUE(engine.GetPodTrend("/trend/life", &pts, &status));
  EXPECT_EQ(pts.size(), 1u);

  engine.SetPaused("/trend/life", false);
  SleepSampleGap();
  engine.InjectMessageForTest(
      "/trend/life", MakeWire(TrendTestPod{3, 3, 3.0f, 3.0}));
  ASSERT_TRUE(engine.GetPodTrend("/trend/life", &pts, &status));
  ASSERT_EQ(pts.size(), 2u);
  EXPECT_NEAR(pts[1].value, 3.0L, 1e-6L);

  engine.ClearStats();
  ASSERT_TRUE(engine.GetPodTrend("/trend/life", &pts, &status));
  EXPECT_TRUE(pts.empty());
  engine.InjectMessageForTest(
      "/trend/life", MakeWire(TrendTestPod{4, 4, 4.0f, 4.0}));
  ASSERT_TRUE(engine.GetPodTrend("/trend/life", &pts, &status));
  ASSERT_EQ(pts.size(), 1u);
  EXPECT_NEAR(pts[0].value, 4.0L, 1e-6L);

  engine.DetachChannel("/trend/life", /*force_unpin=*/false);
  EXPECT_FALSE(engine.GetPodTrend("/trend/life", &pts, &status));
  EXPECT_TRUE(pts.empty());
  EXPECT_FALSE(status.empty());

  engine.InjectMessageForTest(
      "/trend/shut", MakeWire(TrendTestPod{5, 5, 5.0f, 5.0}));
  ASSERT_TRUE(engine.StartPodTrend("/trend/shut", "value", &err)) << err;
  engine.Shutdown();
  EXPECT_FALSE(engine.GetPodTrend("/trend/shut", &pts, &status));
  EXPECT_FALSE(status.empty());
  std::string shut_err;
  EXPECT_FALSE(engine.StartPodTrend("/trend/shut", "value", &shut_err));
  EXPECT_FALSE(shut_err.empty());
}

TEST_F(PodMonitorTrendTest, ConcurrentReadPollingAndInjection) {
  V11MonitorEngine engine(TrendConfig());
  engine.InjectMessageForTest(
      "/trend/conc", MakeWire(TrendTestPod{1, 1, 1.0f, 1.0}));
  std::string err;
  ASSERT_TRUE(engine.StartPodTrend("/trend/conc", "value", &err)) << err;

  std::atomic<bool> stop{false};
  std::thread poller([&] {
    while (!stop.load(std::memory_order_acquire)) {
      std::vector<PodTrendPoint> pts;
      std::string status;
      (void)engine.GetPodTrend("/trend/conc", &pts, &status);
    }
  });
  for (int i = 0; i < 12; ++i) {
    SleepSampleGap();
    engine.InjectMessageForTest(
        "/trend/conc",
        MakeWire(TrendTestPod{static_cast<uint64_t>(i + 2), i + 2,
                              static_cast<float>(i + 2), 1.0}));
    if (i == 5) engine.ClearStats();
  }
  stop.store(true, std::memory_order_release);
  poller.join();

  std::vector<PodTrendPoint> pts;
  std::string status;
  ASSERT_TRUE(engine.GetPodTrend("/trend/conc", &pts, &status));
  EXPECT_LE(pts.size(), 4096u);
  for (size_t i = 1; i < pts.size(); ++i) {
    EXPECT_LT(pts[i - 1].time_ns, pts[i].time_ns);
  }
  engine.StopPodTrend("/trend/conc");
}

}  // namespace
}  // namespace tools
}  // namespace cyber
}  // namespace apollo
