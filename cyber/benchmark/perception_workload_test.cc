// Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
#include "cyber/benchmark/perception_workload.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <numeric>
#include <utility>
#include <vector>

#include "gtest/gtest.h"

namespace apollo::cyber::benchmark {
namespace {

constexpr size_t kHeader = 40;
constexpr size_t kMin = 4096;
constexpr size_t kMax = 4 * 1024 * 1024;
constexpr size_t kOneTile = kHeader + 4096 + 1;

TEST(PerceptionWorkloadTest, UnalignedFullWriteAndBrightnessAtBoundaries) {
  for (size_t n : {kMin, kOneTile - 1, kOneTile, kOneTile + 1, kMax}) {
    SCOPED_TRACE(n);
    const PerceptionWorkload tx(n);
    PerceptionWorkload rx(n);
    std::vector<uint8_t> storage(n + 2, 0xa5);
    auto* frame = storage.data() + 1;
    constexpr auto seq = std::numeric_limits<uint64_t>::max();
    tx.Fill(frame, seq);
    EXPECT_TRUE(std::all_of(storage.data(), frame + kHeader,
                            [](uint8_t b) { return b == 0xa5; }));
    EXPECT_EQ(frame[n - 1], 0x55);
    EXPECT_EQ(frame[n], 0xa5);

    // Different initial contents expose unwritten bytes, even in the tail.
    std::vector<uint8_t> other(n, 0x5a);
    tx.Fill(other.data(), seq);
    EXPECT_TRUE(std::equal(frame + kHeader, frame + n, other.data() + kHeader));
    ASSERT_TRUE(rx.CheckAndProcess(frame, n, seq));
    EXPECT_EQ(rx.result(),
              std::accumulate(frame + kHeader, frame + n - 1, uint64_t{0}));
    frame[n - 2] ^= 0x80;
    EXPECT_FALSE(rx.CheckAndProcess(frame, n, seq));
  }
}

TEST(PerceptionWorkloadTest, EveryPayloadByteIncludingMarkerIsChecked) {
  const PerceptionWorkload tx(kMin);
  PerceptionWorkload rx(kMin);
  std::vector<uint8_t> frame(kMin);
  tx.Fill(frame.data(), 0);
  for (size_t i = kHeader; i < frame.size(); ++i) {
    frame[i] ^= 1;
    ASSERT_FALSE(rx.CheckAndProcess(frame.data(), frame.size(), 0)) << i;
    frame[i] ^= 1;
  }
  EXPECT_EQ(rx.result(), 0u);
  // The header belongs to the caller.
  std::fill_n(frame.data(), kHeader, 0xff);
  EXPECT_TRUE(rx.CheckAndProcess(frame.data(), frame.size(), 0));
  EXPECT_GT(rx.result(), 0u);
}

TEST(PerceptionWorkloadTest, ChecksAllSequenceBitsAndReusesFrame) {
  constexpr size_t n = 3 * kMin + 17;
  const PerceptionWorkload tx(n);
  PerceptionWorkload rx(n);
  std::vector<uint8_t> frame(n);
  tx.Fill(frame.data(), 1);
  ASSERT_TRUE(rx.CheckAndProcess(frame.data(), n, 1));
  const auto first = frame;
  const auto brightness = rx.result();
  for (int bit = 0; bit < 64; ++bit) {
    const uint64_t wrong = 1 ^ (uint64_t{1} << bit);
    EXPECT_FALSE(rx.CheckAndProcess(frame.data(), n, wrong)) << bit;
  }
  EXPECT_EQ(rx.result(), brightness);

  tx.Fill(frame.data(), 2);
  for (size_t i = kHeader; i < n - 1; ++i) {
    ASSERT_NE(frame[i], first[i]) << i;
  }
  EXPECT_FALSE(rx.CheckAndProcess(frame.data(), n, 1));
  ASSERT_TRUE(rx.CheckAndProcess(frame.data(), n, 2));
  EXPECT_EQ(rx.result(), brightness + (n - kHeader - 1));

  // Swapping distinct pixels across tiles preserves the sum.
  const size_t second_tile = kHeader + 4096;
  ASSERT_NE(frame[second_tile - 1], frame[second_tile]);
  std::swap(frame[second_tile - 1], frame[second_tile]);
  EXPECT_FALSE(rx.CheckAndProcess(frame.data(), n, 2));
  EXPECT_EQ(rx.result(), brightness + (n - kHeader - 1));
  tx.Fill(frame.data(), 1);
  ASSERT_TRUE(rx.CheckAndProcess(frame.data(), n, 1));
  EXPECT_EQ(rx.result(), brightness);
}

TEST(PerceptionWorkloadTest, RejectsNullWrongLengthAndUnsupportedSizes) {
  PerceptionWorkload workload(kMin);
  std::vector<uint8_t> frame(kMin + 1);
  workload.Fill(nullptr, 1);
  workload.Fill(frame.data(), 1);
  EXPECT_FALSE(workload.CheckAndProcess(nullptr, kMin, 1));
  EXPECT_FALSE(workload.CheckAndProcess(frame.data(), 0, 1));
  EXPECT_FALSE(workload.CheckAndProcess(frame.data(), kMin - 1, 1));
  EXPECT_FALSE(workload.CheckAndProcess(frame.data(), kMin + 1, 1));
  EXPECT_TRUE(workload.CheckAndProcess(frame.data(), kMin, 1));

  for (size_t n : {size_t{0}, kHeader, kMin - 1, kMax + 1}) {
    SCOPED_TRACE(n);
    PerceptionWorkload invalid(n);
    std::vector<uint8_t> untouched(n + 1, 0x33);
    invalid.Fill(untouched.data(), 1);
    EXPECT_FALSE(invalid.CheckAndProcess(untouched.data(), n, 1));
    EXPECT_TRUE(std::all_of(untouched.begin(), untouched.end(),
                            [](uint8_t b) { return b == 0x33; }));
  }
}

TEST(PerceptionWorkloadTest, BadProbeCannotArmAndBadFrameHasNoResult) {
  PerceptionWorkload workload(kMin);
  FrameLedger ledger(2, kMin);
  std::vector<uint8_t> data(kMin);
  using State = PerceptionWorkload::Observation;
  auto observe = [&](uint64_t seq, bool corrupt) {
    Frame input{7, seq, 10, 20, 30}, output{};
    std::memcpy(data.data(), &input, sizeof(input));
    workload.Fill(data.data(), seq);
    if (corrupt) data.back() ^= 1;
    return workload.Observe(ledger, data.data(), data.size(), 40, output);
  };
  EXPECT_EQ(observe(0, true), State::kInvalidPayload);
  EXPECT_EQ(ledger.run(), 0u);
  EXPECT_EQ(observe(0, false), State::kIgnored);
  EXPECT_EQ(ledger.run(), 7u);
  EXPECT_EQ(observe(1, false), State::kProcessed);
  EXPECT_EQ(observe(2, true), State::kInvalidPayload);
  EXPECT_EQ(ledger.received(), 2u);
  EXPECT_EQ(observe(2, false), State::kIgnored);
  EXPECT_EQ(ledger.Summarize(100).duplicates, 1u);
}

}  // namespace
}  // namespace apollo::cyber::benchmark
