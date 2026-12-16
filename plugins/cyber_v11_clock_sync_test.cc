/******************************************************************************
 * Copyright 2026 The Apollo Authors. All Rights Reserved.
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
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include "cyber/record/mcap_writer.h"
#include "cyber/time/clock.h"
#include "cyber/time/v11_clock_sync.h"
#include "cyber/tools/cyber_recorder/v11_mcap_engine.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

struct ScopedZenohPlugin {
  transport::TransportBackendPtr backend;

  ScopedZenohPlugin() {
    auto* reg = transport::TransportRegistry::Instance();
    std::string loaded;
    bool already = false;
    EXPECT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded,
                                /*allow_existing=*/true, &already));
    backend = reg->GetBackend("zenoh");
    EXPECT_NE(backend, nullptr);
    if (backend && !already) {
      EXPECT_TRUE(backend->Init("mode=peer;multicast_scouting=false"));
    }
    transport::HybridTransportRouter::Global()->SetDefaultBackend("zenoh");
  }

  ~ScopedZenohPlugin() {
    backend.reset();
    transport::HybridTransportRouter::Global()->SetDefaultBackend("local");
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }
};

std::string UniqueChannel(const std::string& prefix) {
  static std::atomic<uint64_t> counter{0};
  return "/test/v11_clock_sync/" + prefix + "_" + std::to_string(getpid()) +
         "_" + std::to_string(counter.fetch_add(1, std::memory_order_relaxed));
}

template <typename Pred>
bool WaitUntil(Pred&& pred, uint64_t timeout_ms = 2000) {
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return pred();
}

TEST(V11ClockSyncTest, WireCodecRoundTripAndCrcRejection) {
  ClockFrame in;
  in.sim_time_ns = 1700000000123456789ULL;
  in.wall_publish_ns = 1700000000987654321ULL;
  in.seq = 42;
  in.rate_x1000 = 2500;
  in.source_id = 0xDEADBEEFu;
  in.flags = kClockFlagSimTime | kClockFlagSeekReset;

  std::array<uint8_t, kClockFrameBytes> wire{};
  EncodeClockFrame(in, &wire);

  ClockFrame out;
  ASSERT_TRUE(DecodeClockFrame(wire.data(), wire.size(), &out));
  EXPECT_EQ(out.sim_time_ns, in.sim_time_ns);
  EXPECT_EQ(out.wall_publish_ns, in.wall_publish_ns);
  EXPECT_EQ(out.seq, in.seq);
  EXPECT_EQ(out.rate_x1000, in.rate_x1000);
  EXPECT_EQ(out.source_id, in.source_id);
  EXPECT_EQ(out.flags, in.flags);

  // Wrong size rejected.
  EXPECT_FALSE(DecodeClockFrame(wire.data(), wire.size() - 1, &out));
  EXPECT_FALSE(DecodeClockFrame(nullptr, wire.size(), &out));

  // Bad magic rejected.
  auto bad_magic = wire;
  bad_magic[0] = 'X';
  EXPECT_FALSE(DecodeClockFrame(bad_magic.data(), bad_magic.size(), &out));

  // Bad version rejected.
  auto bad_ver = wire;
  bad_ver[4] = 99;
  EXPECT_FALSE(DecodeClockFrame(bad_ver.data(), bad_ver.size(), &out));

  // Bit-flip in payload rejected by CRC32.
  auto bad_crc = wire;
  bad_crc[12] ^= 0x01u;
  EXPECT_FALSE(DecodeClockFrame(bad_crc.data(), bad_crc.size(), &out));
}

TEST(V11ClockSyncTest, PubSubDrivesGlobalClockAndRestoresMode) {
  ScopedZenohPlugin env;
  ASSERT_NE(env.backend, nullptr);

  Clock::SetMode(ClockMode::MODE_CYBER);
  ASSERT_EQ(Clock::mode(), ClockMode::MODE_CYBER);

  const std::string ch = UniqueChannel("basic");

  std::atomic<uint64_t> cb_count{0};

  ClockSubscriber sub;
  ClockSubscriberConfig scfg;
  scfg.channel = ch;
  scfg.drive_global_clock = true;
  scfg.restore_clock_mode_on_stop = true;
  scfg.backend = env.backend;
  std::string err;
  ASSERT_TRUE(sub.Start(
      scfg, [&](const ClockFrame& /*f*/) { cb_count.fetch_add(1); }, &err))
      << err;
  EXPECT_EQ(Clock::mode(), ClockMode::MODE_MOCK);

  ClockPublisher pub;
  ClockPublisherConfig pcfg;
  pcfg.channel = ch;
  pcfg.source_name = "master_a";
  pcfg.rate_scale = 1.0;
  pcfg.backend = env.backend;
  ASSERT_TRUE(pub.Init(pcfg, &err)) << err;

  const uint64_t t1 = 1700000100000000000ULL;
  const uint64_t t2 = 1700000100050000000ULL;
  ASSERT_TRUE(pub.Publish(t1, /*seek_reset=*/true));
  ASSERT_TRUE(sub.WaitForFirstTick(1500));
  ASSERT_TRUE(WaitUntil([&]() { return Clock::Now().ToNanosecond() == t1; }));

  ASSERT_TRUE(pub.Publish(t2));
  ASSERT_TRUE(WaitUntil([&]() { return Clock::Now().ToNanosecond() == t2; }));

  const ClockSyncStats st = sub.GetStats();
  EXPECT_EQ(st.received_frames, 2ULL);
  EXPECT_EQ(st.seek_resets, 1ULL);
  EXPECT_EQ(st.out_of_order_dropped, 0ULL);
  EXPECT_EQ(st.last_sim_time_ns, t2);
  EXPECT_EQ(st.active_source_id, pub.source_id());
  EXPECT_FALSE(st.stale);
  EXPECT_GE(cb_count.load(), 2ULL);

  // Stop restores MODE_CYBER.
  sub.Stop();
  EXPECT_EQ(Clock::mode(), ClockMode::MODE_CYBER);
}

TEST(V11ClockSyncTest, MonotonicityGuardSeekResetAndStrictSource) {
  ScopedZenohPlugin env;
  ASSERT_NE(env.backend, nullptr);

  const std::string ch = UniqueChannel("guard");

  ClockSubscriber sub;
  ClockSubscriberConfig scfg;
  scfg.channel = ch;
  scfg.drive_global_clock = false;
  scfg.enforce_monotonic = true;
  scfg.strict_single_source = true;
  scfg.stale_timeout_ms = 80;
  scfg.backend = env.backend;
  ASSERT_TRUE(sub.Start(scfg));

  ClockPublisher pub_a;
  ClockPublisherConfig pcfg_a;
  pcfg_a.channel = ch;
  pcfg_a.source_name = "primary_master";
  pcfg_a.backend = env.backend;
  ASSERT_TRUE(pub_a.Init(pcfg_a));

  ClockPublisher pub_b;
  ClockPublisherConfig pcfg_b;
  pcfg_b.channel = ch;
  pcfg_b.source_name = "rogue_master";
  pcfg_b.backend = env.backend;
  ASSERT_TRUE(pub_b.Init(pcfg_b));

  // Valid first frame.
  ASSERT_TRUE(pub_a.Publish(2000000000ULL));
  ASSERT_TRUE(sub.WaitForFirstTick(1500));

  // Backward frame without seek_reset -> dropped.
  ASSERT_TRUE(pub_a.Publish(1500000000ULL, /*seek_reset=*/false));
  ASSERT_TRUE(WaitUntil(
      [&]() { return sub.GetStats().out_of_order_dropped >= 1ULL; }));
  EXPECT_EQ(sub.GetStats().last_sim_time_ns, 2000000000ULL);

  // Backward frame WITH seek_reset -> accepted.
  ASSERT_TRUE(pub_a.Publish(1000000000ULL, /*seek_reset=*/true));
  ASSERT_TRUE(
      WaitUntil([&]() { return sub.GetStats().last_sim_time_ns == 1000000000ULL; }));
  EXPECT_EQ(sub.GetStats().seek_resets, 1ULL);

  // Competing source rejected under strict_single_source.
  ASSERT_TRUE(pub_b.Publish(3000000000ULL));
  ASSERT_TRUE(
      WaitUntil([&]() { return sub.GetStats().source_rejected >= 1ULL; }));
  EXPECT_EQ(sub.GetStats().last_sim_time_ns, 1000000000ULL);

  // Corrupted wire payload increments invalid_frames.
  const uint8_t garbage[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  transport::MessageInfo minfo;
  ASSERT_TRUE(env.backend->Publish(ch, garbage, sizeof(garbage), minfo));
  ASSERT_TRUE(
      WaitUntil([&]() { return sub.GetStats().invalid_frames >= 1ULL; }));

  // Wait past stale_timeout_ms and verify staleness & Prometheus export.
  std::this_thread::sleep_for(std::chrono::milliseconds(110));
  const ClockSyncStats st = sub.GetStats();
  EXPECT_TRUE(st.stale);

  const std::string prom = sub.ExportPrometheus();
  EXPECT_NE(prom.find("cyber_v11_clock_sync_received_frames 2"),
            std::string::npos);
  EXPECT_NE(prom.find("cyber_v11_clock_sync_invalid_frames 1"),
            std::string::npos);
  EXPECT_NE(prom.find("cyber_v11_clock_sync_out_of_order_dropped 1"),
            std::string::npos);
  EXPECT_NE(prom.find("cyber_v11_clock_sync_stale 1"), std::string::npos);

  sub.Stop();
}

TEST(V11ClockSyncTest, PeriodicMasterPauseResumeSeekAndDriftTelemetry) {
  ScopedZenohPlugin env;
  ASSERT_NE(env.backend, nullptr);

  const std::string ch = UniqueChannel("periodic");

  ClockSubscriber sub;
  ClockSubscriberConfig scfg;
  scfg.channel = ch;
  scfg.drive_global_clock = false;
  scfg.backend = env.backend;
  ASSERT_TRUE(sub.Start(scfg));

  ClockPublisher pub;
  ClockPublisherConfig pcfg;
  pcfg.channel = ch;
  pcfg.source_name = "periodic_sim";
  pcfg.rate_scale = 2.0;
  pcfg.backend = env.backend;
  ASSERT_TRUE(pub.Init(pcfg));

  const uint64_t t0 = 5000000000ULL;
  ASSERT_TRUE(pub.StartPeriodic(50.0, t0, 2.0));
  ASSERT_TRUE(sub.WaitForFirstTick(1500));

  ASSERT_TRUE(WaitUntil([&]() { return sub.GetStats().received_frames >= 5; }));
  const uint64_t t_running = sub.GetStats().last_sim_time_ns;
  EXPECT_GT(t_running, t0);
  EXPECT_NEAR(sub.GetStats().last_rate, 2.0, 0.01);

  pub.Pause();
  ASSERT_TRUE(WaitUntil([&]() { return sub.GetStats().paused; }));
  const uint64_t t_paused_1 = sub.GetStats().last_sim_time_ns;
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  EXPECT_EQ(sub.GetStats().last_sim_time_ns, t_paused_1);

  pub.Seek(9000000000ULL);
  pub.Resume();
  ASSERT_TRUE(WaitUntil([&]() {
    auto s = sub.GetStats();
    return !s.paused && s.last_sim_time_ns >= 9000000000ULL;
  }));

  pub.StopPeriodic();
  sub.Stop();
}

TEST(V11ClockSyncTest, McapPlayerPublishesInterpolatedAndExactClock) {
  ScopedZenohPlugin env;
  ASSERT_NE(env.backend, nullptr);

  const std::string data_ch = UniqueChannel("mcap_data");
  const std::string clk_ch = UniqueChannel("mcap_clock");
  const std::string mcap_path =
      "/tmp/cyber_v11_clock_sync_test_" + std::to_string(getpid()) + ".mcap";
  std::error_code ec;
  std::filesystem::remove(mcap_path, ec);

  const uint64_t t0 = 1700000500000000000ULL;
  const uint64_t t1 = t0 + 60000000ULL;   // +60 ms
  const uint64_t t2 = t0 + 120000000ULL;  // +120 ms
  {
    record::McapWriter writer;
    record::McapWriterOptions wopts;
    wopts.compression = record::McapCompression::kNone;
    ASSERT_TRUE(writer.Open(mcap_path, wopts));
    const uint16_t schema_id = writer.AddSchema("test.Msg", "raw", "");
    const uint16_t ch_id = writer.AddChannel(data_ch, "raw", schema_id);
    ASSERT_NE(ch_id, 0);
    const std::string p0 = "msg0";
    const std::string p1 = "msg1";
    const std::string p2 = "msg2";
    ASSERT_TRUE(writer.WriteMessage(ch_id, 1, t0, t0, p0.data(), p0.size()));
    ASSERT_TRUE(writer.WriteMessage(ch_id, 2, t1, t1, p1.data(), p1.size()));
    ASSERT_TRUE(writer.WriteMessage(ch_id, 3, t2, t2, p2.data(), p2.size()));
    ASSERT_TRUE(writer.Close());
  }

  Clock::SetMode(ClockMode::MODE_CYBER);

  ClockSubscriber sub;
  ClockSubscriberConfig scfg;
  scfg.channel = clk_ch;
  scfg.drive_global_clock = true;
  scfg.restore_clock_mode_on_stop = true;
  scfg.backend = env.backend;
  ASSERT_TRUE(sub.Start(scfg));

  auto data_rx = std::make_shared<std::atomic<uint64_t>>(0);
  const auto data_sid =
      transport::HybridTransportRouter::Global()->SubscribeScoped(
          data_ch,
          [data_rx](const void* /*d*/, std::size_t /*s*/,
                    const transport::MessageInfo&) {
            data_rx->fetch_add(1, std::memory_order_release);
          },
          env.backend);
  ASSERT_NE(data_sid, 0ULL);
  struct ScopedDataUnsub {
    transport::HybridTransportRouter::SubscriptionId id;
    ~ScopedDataUnsub() {
      transport::HybridTransportRouter::Global()->UnsubscribeScoped(id);
    }
  } data_sub_guard{data_sid};

  record::V11McapPlayOptions popts;
  popts.file_paths = {mcap_path};
  popts.play_rate = 1.0;
  popts.publish_clock = true;
  popts.clock_hz = 100.0;
  popts.clock_channel = clk_ch;
  popts.pinned_backend = "zenoh";

  record::V11McapPlayer player;
  std::string err;
  ASSERT_TRUE(player.Play(popts, /*beacon_backend=*/nullptr, &err)) << err;

  EXPECT_EQ(player.played_messages(), 3ULL);
  EXPECT_GE(player.clock_ticks_published(), 4ULL);

  ASSERT_TRUE(WaitUntil([&]() { return data_rx->load() >= 3ULL; }));
  ASSERT_TRUE(
      WaitUntil([&]() { return Clock::Now().ToNanosecond() == t2; }, 1500));

  const ClockSyncStats st = sub.GetStats();
  EXPECT_GE(st.received_frames, 4ULL);
  EXPECT_EQ(st.last_sim_time_ns, t2);
  EXPECT_EQ(st.out_of_order_dropped, 0ULL);

  sub.Stop();
  EXPECT_EQ(Clock::mode(), ClockMode::MODE_CYBER);
  std::filesystem::remove(mcap_path, ec);
}

}  // namespace
}  // namespace cyber
}  // namespace apollo
