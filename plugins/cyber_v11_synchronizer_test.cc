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
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "cyber/data/message_synchronizer.h"

namespace apollo {
namespace cyber {
namespace data {
namespace {

struct LidarFrame {
  uint64_t timestamp_ns = 0;
  uint32_t seq = 0;
};

class CameraFrame {
 public:
  CameraFrame(uint64_t ts_ns, uint32_t seq) : ts_ns_(ts_ns), seq_(seq) {}
  uint64_t timestamp_ns() const { return ts_ns_; }
  uint32_t seq() const { return seq_; }

 private:
  uint64_t ts_ns_ = 0;
  uint32_t seq_ = 0;
};

struct FakeHeader {
  double ts_sec = 0.0;
  double timestamp_sec() const { return ts_sec; }
};

struct ImuFrame {
  FakeHeader hdr;
  uint32_t seq = 0;
  const FakeHeader& header() const { return hdr; }
};

struct SignedFrame {
  int64_t ts_ns = 0;
  uint32_t seq = 0;
  int64_t timestamp_ns() const { return ts_ns; }
};

TEST(V11MessageSynchronizerTest, ExactTimeThreeStreamAlignmentAndDuplicates) {
  SynchronizerConfig cfg;
  cfg.queue_size = 16;
  cfg.max_interval_ns = 999999ULL;  // Normalized to 0 for ExactTime.
  ExactTimeSynchronizer<LidarFrame, CameraFrame, ImuFrame> sync(cfg);
  EXPECT_EQ(sync.config().max_interval_ns, 0ULL);

  struct Match {
    uint32_t lidar_seq;
    uint32_t cam_seq;
    uint32_t imu_seq;
  };
  std::vector<Match> matches;
  sync.RegisterCallback([&](const std::shared_ptr<const LidarFrame>& l,
                            const std::shared_ptr<const CameraFrame>& c,
                            const std::shared_ptr<const ImuFrame>& i) {
    matches.push_back({l->seq, c->seq(), i->seq});
  });

  // Unmatched earlier frames on streams 0 and 1.
  EXPECT_TRUE(sync.Add<0>(std::make_shared<LidarFrame>(LidarFrame{1000000000ULL, 1})));
  EXPECT_TRUE(sync.Add<1>(std::make_shared<CameraFrame>(1000000000ULL, 1)));
  EXPECT_TRUE(matches.empty());

  // Exact match across all 3 streams at 0.29 s (290000000 ns) - tests rounding.
  EXPECT_TRUE(sync.Add<0>(std::make_shared<LidarFrame>(LidarFrame{1290000000ULL, 2})));
  EXPECT_TRUE(sync.Add<1>(std::make_shared<CameraFrame>(1290000000ULL, 2)));
  EXPECT_TRUE(sync.Add<2>(std::make_shared<ImuFrame>(ImuFrame{{1.29}, 2})));

  // Duplicate identical timestamps on all 3 streams -> paired 1-to-1 in FIFO.
  EXPECT_TRUE(sync.Add<0>(std::make_shared<LidarFrame>(LidarFrame{2000000000ULL, 3})));
  EXPECT_TRUE(sync.Add<0>(std::make_shared<LidarFrame>(LidarFrame{2000000000ULL, 4})));
  EXPECT_TRUE(sync.Add<1>(std::make_shared<CameraFrame>(2000000000ULL, 3)));
  EXPECT_TRUE(sync.Add<1>(std::make_shared<CameraFrame>(2000000000ULL, 4)));
  EXPECT_TRUE(sync.Add<2>(std::make_shared<ImuFrame>(ImuFrame{{2.0}, 3})));
  EXPECT_TRUE(sync.Add<2>(std::make_shared<ImuFrame>(ImuFrame{{2.0}, 4})));

  ASSERT_EQ(matches.size(), 3u);
  EXPECT_EQ(matches[0].lidar_seq, 2u);
  EXPECT_EQ(matches[1].lidar_seq, 3u);
  EXPECT_EQ(matches[1].cam_seq, 3u);
  EXPECT_EQ(matches[1].imu_seq, 3u);
  EXPECT_EQ(matches[2].lidar_seq, 4u);
  EXPECT_EQ(matches[2].cam_seq, 4u);
  EXPECT_EQ(matches[2].imu_seq, 4u);

  const auto st = sync.GetStats();
  EXPECT_EQ(st.matched_tuples, 3ULL);
  EXPECT_EQ(st.last_skew_ns, 0ULL);
  EXPECT_EQ(st.max_skew_ns, 0ULL);
  EXPECT_EQ(st.stale_pruned_per_stream[0], 1ULL);
  EXPECT_EQ(st.stale_pruned_per_stream[1], 1ULL);
}

TEST(V11MessageSynchronizerTest, ApproximateTimeMultiRateAndPhaseOffset) {
  SynchronizerConfig cfg;
  cfg.queue_size = 64;
  cfg.max_interval_ns = 15000000ULL;  // 15 ms slop
  ApproximateTimeSynchronizer<LidarFrame, CameraFrame, ImuFrame> sync(cfg);

  struct MatchTs {
    uint64_t l_ts;
    uint64_t c_ts;
    uint64_t i_ts;
  };
  std::vector<MatchTs> matches;
  sync.RegisterCallback([&](const std::shared_ptr<const LidarFrame>& l,
                            const std::shared_ptr<const CameraFrame>& c,
                            const std::shared_ptr<const ImuFrame>& i) {
    matches.push_back({l->timestamp_ns, c->timestamp_ns(),
                       sync_detail::DoubleSecondsToNsSat(i->header().timestamp_sec())});
  });

  // Simulate 5 LiDAR frames @ 10 Hz (100ms..500ms),
  // Camera @ 30 Hz (offset +3ms), IMU @ 100 Hz (auto-extracted via header).
  for (uint64_t t_ms = 50; t_ms <= 520; t_ms += 10) {
    EXPECT_TRUE(sync.Add<2>(std::make_shared<ImuFrame>(
        ImuFrame{{static_cast<double>(t_ms) / 1000.0}, static_cast<uint32_t>(t_ms)})));
    if (t_ms % 30 == 10) {
      EXPECT_TRUE(sync.Add<1>(std::make_shared<CameraFrame>(
          (t_ms + 3) * 1000000ULL, static_cast<uint32_t>(t_ms))));
    }
    if (t_ms % 100 == 0) {
      EXPECT_TRUE(sync.Add<0>(std::make_shared<LidarFrame>(
          LidarFrame{t_ms * 1000000ULL, static_cast<uint32_t>(t_ms)})));
    }
  }

  ASSERT_EQ(matches.size(), 5u);
  for (const auto& m : matches) {
    const uint64_t lo = std::min({m.l_ts, m.c_ts, m.i_ts});
    const uint64_t hi = std::max({m.l_ts, m.c_ts, m.i_ts});
    EXPECT_LE(hi - lo, cfg.max_interval_ns);
  }

  const auto st = sync.GetStats();
  EXPECT_EQ(st.matched_tuples, 5ULL);
  EXPECT_LE(st.max_skew_ns, cfg.max_interval_ns);
  EXPECT_GE(st.avg_skew_ns, 0.0);

  const std::string prom = st.ExportPrometheus("sensor_fusion");
  EXPECT_NE(prom.find("sensor_fusion_matched_tuples 5"), std::string::npos);
  EXPECT_NE(prom.find("sensor_fusion_stream_received{stream=\"0\"} 5"),
            std::string::npos);

  // Verify no phase-lock when stream 1 has [51ms, 101ms] and stream 0 has 100ms
  // with 50ms slop -> must pick (100ms, 101ms) with 1ms skew, NOT (100ms, 51ms).
  SynchronizerConfig phase_cfg;
  phase_cfg.max_interval_ns = 50000000ULL;
  ApproximateTimeSynchronizer<LidarFrame, LidarFrame> phase_sync(phase_cfg);
  std::vector<std::pair<uint64_t, uint64_t>> phase_matches;
  phase_sync.RegisterCallback([&](const std::shared_ptr<const LidarFrame>& a,
                                  const std::shared_ptr<const LidarFrame>& b) {
    phase_matches.push_back({a->timestamp_ns, b->timestamp_ns});
  });
  EXPECT_TRUE(phase_sync.Add<1>(
      std::make_shared<LidarFrame>(LidarFrame{51000000ULL, 1})));
  EXPECT_TRUE(phase_sync.Add<1>(
      std::make_shared<LidarFrame>(LidarFrame{101000000ULL, 2})));
  EXPECT_TRUE(phase_sync.Add<0>(
      std::make_shared<LidarFrame>(LidarFrame{100000000ULL, 1})));
  ASSERT_EQ(phase_matches.size(), 1u);
  EXPECT_EQ(phase_matches[0].first, 100000000ULL);
  EXPECT_EQ(phase_matches[0].second, 101000000ULL);
  EXPECT_EQ(phase_sync.GetStats().last_skew_ns, 1000000ULL);
}

TEST(V11MessageSynchronizerTest, BoundedQueueOverflowOutOfOrderAndThrottle) {
  SynchronizerConfig cfg;
  cfg.queue_size = 3;
  cfg.max_interval_ns = 10000000ULL;         // 10 ms
  cfg.min_output_interval_ns = 50000000ULL;  // 50 ms throttle
  cfg.enforce_monotonic_per_stream = true;

  ApproximateTimeSynchronizer<LidarFrame, LidarFrame> sync(cfg);
  std::atomic<uint64_t> emitted{0};
  sync.RegisterCallback([&](const std::shared_ptr<const LidarFrame>&,
                            const std::shared_ptr<const LidarFrame>&) {
    emitted.fetch_add(1);
  });

  // Push 5 messages to stream 0 without stream 1 -> 2 overflow drops.
  for (uint64_t i = 1; i <= 5; ++i) {
    EXPECT_TRUE(sync.Add<0>(
        std::make_shared<LidarFrame>(LidarFrame{i * 10000000ULL,
                                                static_cast<uint32_t>(i)})));
  }
  EXPECT_EQ(sync.QueueDepths()[0], 3u);
  EXPECT_EQ(sync.GetStats().overflow_drops_per_stream[0], 2ULL);

  // Backward timestamp on stream 0 -> rejected.
  EXPECT_FALSE(sync.Add<0>(
      std::make_shared<LidarFrame>(LidarFrame{20000000ULL, 99})));
  EXPECT_EQ(sync.GetStats().out_of_order_drops_per_stream[0], 1ULL);

  // Null message -> rejected (both 1-arg and 2-arg).
  EXPECT_FALSE(sync.Add<0>(nullptr));
  EXPECT_FALSE(sync.Add<0>(nullptr, 60000000ULL));

  // Match at 50ms -> emitted (1).
  EXPECT_TRUE(sync.Add<1>(
      std::make_shared<LidarFrame>(LidarFrame{50000000ULL, 5})));
  EXPECT_EQ(emitted.load(), 1ULL);

  // Match at 70ms (20ms after 50ms < 50ms min_output_interval_ns) -> throttled!
  EXPECT_TRUE(sync.Add<0>(
      std::make_shared<LidarFrame>(LidarFrame{70000000ULL, 6})));
  EXPECT_TRUE(sync.Add<1>(
      std::make_shared<LidarFrame>(LidarFrame{70000000ULL, 6})));
  EXPECT_EQ(emitted.load(), 1ULL);
  EXPECT_EQ(sync.GetStats().throttled_tuples, 1ULL);

  // Match at 110ms (60ms after 50ms >= 50ms) -> emitted (2).
  EXPECT_TRUE(sync.Add<0>(
      std::make_shared<LidarFrame>(LidarFrame{110000000ULL, 7})));
  EXPECT_TRUE(sync.Add<1>(
      std::make_shared<LidarFrame>(LidarFrame{110000000ULL, 7})));
  EXPECT_EQ(emitted.load(), 2ULL);
}

TEST(V11MessageSynchronizerTest, NonMonotonicThrottleAndNumericEdgeCases) {
  // Verify DoubleSecondsToNsSat handles NaN, +/-Inf, negative, overflow, rounding.
  EXPECT_EQ(sync_detail::DoubleSecondsToNsSat(std::numeric_limits<double>::quiet_NaN()),
            0ULL);
  EXPECT_EQ(sync_detail::DoubleSecondsToNsSat(-5.0), 0ULL);
  EXPECT_EQ(sync_detail::DoubleSecondsToNsSat(-std::numeric_limits<double>::infinity()),
            0ULL);
  EXPECT_EQ(sync_detail::DoubleSecondsToNsSat(std::numeric_limits<double>::infinity()),
            std::numeric_limits<uint64_t>::max());
  EXPECT_EQ(sync_detail::DoubleSecondsToNsSat(1e30),
            std::numeric_limits<uint64_t>::max());
  EXPECT_EQ(sync_detail::DoubleSecondsToNsSat(0.029), 29000000ULL);
  EXPECT_EQ(sync_detail::DoubleSecondsToNsSat(0.29), 290000000ULL);

  // Signed negative timestamp_ns() must clamp to 0ULL rather than wrapping to UINT64_MAX.
  SynchronizerConfig cfg;
  cfg.queue_size = 0;  // Normalized to 1.
  cfg.enforce_monotonic_per_stream = false;
  cfg.min_output_interval_ns = 50000000ULL;
  ApproximateTimeSynchronizer<SignedFrame, LidarFrame> sync(cfg);
  EXPECT_EQ(sync.config().queue_size, 1u);

  uint64_t emitted = 0;
  sync.RegisterCallback([&](const std::shared_ptr<const SignedFrame>&,
                            const std::shared_ptr<const LidarFrame>&) {
    ++emitted;
  });

  // Negative signed timestamp clamps to 0ULL, so stream does not brick.
  EXPECT_TRUE(sync.Add<0>(std::make_shared<SignedFrame>(SignedFrame{-100, 1})));
  EXPECT_TRUE(sync.Add<1>(std::make_shared<LidarFrame>(LidarFrame{0ULL, 1})));
  EXPECT_EQ(emitted, 1u);

  // Emit at 100ms.
  EXPECT_TRUE(sync.Add<0>(std::make_shared<SignedFrame>(SignedFrame{100000000, 2})));
  EXPECT_TRUE(sync.Add<1>(std::make_shared<LidarFrame>(LidarFrame{100000000ULL, 2})));
  EXPECT_EQ(emitted, 2u);

  // Late out-of-order match at 90ms (|90-100|=10ms < 50ms) must be throttled
  // AND must not pull last_emit_pivot_ns_ backward to 90ms.
  EXPECT_TRUE(sync.Add<0>(std::make_shared<SignedFrame>(SignedFrame{90000000, 3})));
  EXPECT_TRUE(sync.Add<1>(std::make_shared<LidarFrame>(LidarFrame{90000000ULL, 3})));
  EXPECT_EQ(emitted, 2u);

  // Match at 140ms (40ms after 100ms < 50ms) must STILL be throttled.
  EXPECT_TRUE(sync.Add<0>(std::make_shared<SignedFrame>(SignedFrame{140000000, 4})));
  EXPECT_TRUE(sync.Add<1>(std::make_shared<LidarFrame>(LidarFrame{140000000ULL, 4})));
  EXPECT_EQ(emitted, 2u);
  EXPECT_EQ(sync.GetStats().throttled_tuples, 2ULL);
}

TEST(V11MessageSynchronizerTest, CustomExtractorResetAndReentrantCallback) {
  struct CustomBlob {
    uint64_t custom_tick = 0;
  };
  SynchronizerConfig cfg;
  cfg.max_interval_ns = 5;
  ApproximateTimeSynchronizer<CustomBlob, CustomBlob> sync(cfg);
  sync.SetTimestampExtractor<0>([&](const CustomBlob& b) {
    // Re-entrant GetStats() inside extractor must not deadlock.
    (void)sync.GetStats();
    return b.custom_tick;
  });
  sync.SetTimestampExtractor<1>([&](const CustomBlob& b) {
    (void)sync.QueueDepths();
    return b.custom_tick;
  });

  uint64_t cb_calls = 0;
  sync.RegisterCallback([&](const std::shared_ptr<const CustomBlob>& a,
                            const std::shared_ptr<const CustomBlob>& b) {
    ++cb_calls;
    auto st = sync.GetStats();
    EXPECT_GE(st.matched_tuples, 1ULL);
    EXPECT_LE((a->custom_tick > b->custom_tick ? a->custom_tick - b->custom_tick
                                               : b->custom_tick - a->custom_tick),
              5ULL);
  });

  EXPECT_TRUE(sync.Add<0>(std::make_shared<CustomBlob>(CustomBlob{100})));
  EXPECT_TRUE(sync.Add<1>(std::make_shared<CustomBlob>(CustomBlob{103})));
  EXPECT_EQ(cb_calls, 1ULL);

  // Reset extractor to default (nullptr) and clear callback (nullptr).
  sync.SetTimestampExtractor<0>(nullptr);
  sync.RegisterCallback(nullptr);
  sync.Reset();
  EXPECT_EQ(sync.GetStats().matched_tuples, 0ULL);
  EXPECT_EQ(sync.QueueDepths()[0], 0u);
  EXPECT_EQ(sync.QueueDepths()[1], 0u);
}

TEST(V11MessageSynchronizerTest, MultiThreadedConcurrentProducers) {
  SynchronizerConfig cfg;
  cfg.queue_size = 256;
  cfg.max_interval_ns = 5000000ULL;  // 5 ms
  ApproximateTimeSynchronizer<LidarFrame, CameraFrame, LidarFrame> sync(cfg);

  uint64_t match_count = 0;
  uint64_t max_observed_skew = 0;
  // Callback serialization guarantees no external mutex needed here.
  sync.RegisterCallback([&](const std::shared_ptr<const LidarFrame>& a,
                            const std::shared_ptr<const CameraFrame>& b,
                            const std::shared_ptr<const LidarFrame>& c) {
    const uint64_t lo =
        std::min({a->timestamp_ns, b->timestamp_ns(), c->timestamp_ns});
    const uint64_t hi =
        std::max({a->timestamp_ns, b->timestamp_ns(), c->timestamp_ns});
    ++match_count;
    max_observed_skew = std::max(max_observed_skew, hi - lo);
  });

  constexpr uint64_t kFrames = 200;
  std::thread t0([&]() {
    for (uint64_t i = 1; i <= kFrames; ++i) {
      sync.Add<0>(std::make_shared<LidarFrame>(
          LidarFrame{i * 20000000ULL, static_cast<uint32_t>(i)}));
    }
  });
  std::thread t1([&]() {
    for (uint64_t i = 1; i <= kFrames; ++i) {
      sync.Add<1>(std::make_shared<CameraFrame>(i * 20000000ULL + 1000000ULL,
                                                static_cast<uint32_t>(i)));
    }
  });
  std::thread t2([&]() {
    for (uint64_t i = 1; i <= kFrames; ++i) {
      sync.Add<2>(std::make_shared<LidarFrame>(
          LidarFrame{i * 20000000ULL + 2000000ULL, static_cast<uint32_t>(i)}));
    }
  });
  t0.join();
  t1.join();
  t2.join();

  EXPECT_EQ(match_count, kFrames);
  EXPECT_LE(max_observed_skew, cfg.max_interval_ns);
  EXPECT_EQ(sync.GetStats().matched_tuples, match_count);
}

}  // namespace
}  // namespace data
}  // namespace cyber
}  // namespace apollo
