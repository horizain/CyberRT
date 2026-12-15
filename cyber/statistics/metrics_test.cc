/******************************************************************************
 * Copyright 2026 CyberRT V11 Authors. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *****************************************************************************/

#include "cyber/statistics/metrics.h"

#include <thread>
#include <vector>

#include "gtest/gtest.h"

namespace apollo {
namespace cyber {
namespace statistics {

TEST(BuiltinMetricsTest, HdrPercentilesAndBounds) {
  BuiltinLatencyRecorder rec("test", "shm");
  for (int i = 1; i <= 1000; ++i) {
    rec << i;
  }
  EXPECT_EQ(rec.count(), 1000u);
  EXPECT_EQ(rec.min_latency(), 1u);
  EXPECT_EQ(rec.max_latency(), 1000u);
  EXPECT_NEAR(rec.avg_latency(), 500.5, 1e-6);

  const uint64_t p50 = rec.latency_percentile(0.50);
  const uint64_t p99 = rec.latency_percentile(0.99);
  EXPECT_GE(p50, 450u);
  EXPECT_LE(p50, 560u);
  EXPECT_GE(p99, 950u);
  EXPECT_LE(p99, 1100u);

  rec.reset();
  EXPECT_EQ(rec.count(), 0u);
  EXPECT_EQ(rec.latency_percentile(0.99), 0u);
}

TEST(BuiltinMetricsTest, ConcurrentLockFreeRecording) {
  BuiltinLatencyRecorder rec("mt", "latency");
  AtomicAdder<int64_t> adder("mt_adder");
  constexpr int kThreads = 4;
  constexpr int kSamplesPerThread = 5000;

  std::vector<std::thread> workers;
  workers.reserve(kThreads);
  for (int t = 0; t < kThreads; ++t) {
    workers.emplace_back([&rec, &adder, t]() {
      for (int i = 0; i < kSamplesPerThread; ++i) {
        rec << (10 + (i % 200) + t);
        adder << 1;
      }
    });
  }
  for (auto& w : workers) {
    w.join();
  }

  EXPECT_EQ(rec.count(), static_cast<uint64_t>(kThreads * kSamplesPerThread));
  EXPECT_EQ(adder.get_value(), kThreads * kSamplesPerThread);
  EXPECT_LE(rec.latency_percentile(0.99), rec.max_latency() + 32u);
}

}  // namespace statistics
}  // namespace cyber
}  // namespace apollo
