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

#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "cyber/tools/pod_trend.h"

namespace apollo {
namespace cyber {
namespace tools {
namespace {

std::string Join(const std::vector<std::string>& lines) {
  std::string out;
  for (const auto& line : lines) {
    out += line;
    out += '\n';
  }
  return out;
}

void ExpectBounds(const std::vector<std::string>& lines, int width, int height) {
  if (width <= 0 || height <= 0) {
    EXPECT_TRUE(lines.empty());
    return;
  }
  EXPECT_LE(static_cast<int>(lines.size()), height);
  for (const auto& line : lines) {
    EXPECT_LE(static_cast<int>(line.size()), width);
    for (unsigned char c : line) {
      EXPECT_GE(c, 0x20u);
      EXPECT_LE(c, 0x7Eu);
    }
  }
}

TEST(PodTrendRenderTest, BasicStatsTimeAxisAndYAxis) {
  const uint64_t base = 1700000000000000000ULL;
  std::vector<PodTrendPoint> points = {
      {base, 1.5L},
      {base + 1000000000ULL, 4.25L},
      {base + 2500000000ULL, -2.0L},
  };
  const auto lines = RenderPodTrend(points, 80, 12);
  ExpectBounds(lines, 80, 12);
  ASSERT_GE(lines.size(), 3u);
  const std::string text = Join(lines);
  EXPECT_NE(text.find("N=3"), std::string::npos);
  EXPECT_NE(text.find("last=-2"), std::string::npos);
  EXPECT_NE(text.find("min=-2"), std::string::npos);
  EXPECT_NE(text.find("max=4.25"), std::string::npos);
  EXPECT_NE(text.find("2.5s"), std::string::npos);
  EXPECT_NE(text.find("0s"), std::string::npos);
}

TEST(PodTrendRenderTest, ConstantAndSinglePoint) {
  std::vector<PodTrendPoint> constant;
  for (int i = 0; i < 64; ++i) {
    constant.push_back({static_cast<uint64_t>(i) * 100000000ULL, 42.0L});
  }
  const auto flat = RenderPodTrend(constant, 70, 10);
  ExpectBounds(flat, 70, 10);
  const std::string flat_text = Join(flat);
  EXPECT_NE(flat_text.find("42"), std::string::npos);
  EXPECT_NE(flat_text.find("#"), std::string::npos);
  EXPECT_NE(flat_text.find("N=64"), std::string::npos);
  EXPECT_NE(flat_text.find("last=42"), std::string::npos);

  const std::vector<PodTrendPoint> single = {{1000ULL, 7.5L}};
  const auto one = RenderPodTrend(single, 60, 8);
  ExpectBounds(one, 60, 8);
  const std::string one_text = Join(one);
  EXPECT_NE(one_text.find("N=1"), std::string::npos);
  EXPECT_NE(one_text.find("last=7.5"), std::string::npos);
  EXPECT_NE(one_text.find("min=7.5"), std::string::npos);
  EXPECT_NE(one_text.find("max=7.5"), std::string::npos);
}

TEST(PodTrendRenderTest, CompressedPlotPreservesSpikes) {
  std::vector<PodTrendPoint> points;
  points.reserve(4096);
  const uint64_t base = 1000000000ULL;
  for (int i = 0; i < 4096; ++i) {
    long double value = 0.0L;
    if (i == 1234) value = 1000.0L;
    if (i == 3000) value = -500.0L;
    points.push_back({base + static_cast<uint64_t>(i) * 100000000ULL, value});
  }
  const auto lines = RenderPodTrend(points, 60, 14);
  ExpectBounds(lines, 60, 14);
  const std::string text = Join(lines);
  EXPECT_NE(text.find("N=4096"), std::string::npos);
  EXPECT_NE(text.find("max=1000"), std::string::npos);
  EXPECT_NE(text.find("min=-500"), std::string::npos);
  EXPECT_NE(text.find("|"), std::string::npos);
  // Spike reaching the top of the plot must appear on the top plot row.
  ASSERT_GE(lines.size(), 3u);
  EXPECT_NE(lines[1].find('|'), std::string::npos);
}

TEST(PodTrendRenderTest, ExtremeValuesAndLongDurations) {
  const uint64_t max_u64 = std::numeric_limits<uint64_t>::max();
  std::vector<PodTrendPoint> points = {
      {max_u64 - 3600000000000ULL, 1e30L},
      {max_u64 - 1800000000000ULL, -1e30L},
      {max_u64 - 1ULL, 1e-30L},
      {max_u64, 0.0L},
  };
  for (int width : {16, 24, 40, 100}) {
    for (int height : {3, 5, 12, 30}) {
      const auto lines = RenderPodTrend(points, width, height);
      ExpectBounds(lines, width, height);
      EXPECT_FALSE(lines.empty());
      const std::string text = Join(lines);
      EXPECT_NE(text.find("N=4"), std::string::npos);
      EXPECT_NE(text.find("s"), std::string::npos);
    }
  }
}

TEST(PodTrendRenderTest, DurationsFromMillisecondsToHours) {
  const std::vector<uint64_t> spans = {1000000ULL, 1000000000ULL,
                                       60000000000ULL, 3600000000000ULL};
  for (uint64_t span : spans) {
    std::vector<PodTrendPoint> points;
    for (int i = 0; i <= 100; ++i) {
      const uint64_t t = 5000000000ULL +
                         (span * static_cast<uint64_t>(i)) / 100ULL;
      const long double v =
          static_cast<long double>(std::sin(static_cast<double>(i) * 0.1));
      points.push_back({t, v});
    }
    const auto lines = RenderPodTrend(points, 50, 10);
    ExpectBounds(lines, 50, 10);
    ASSERT_GE(lines.size(), 3u);
    EXPECT_NE(Join(lines).find("N=101"), std::string::npos);
    EXPECT_NE(lines.back().find('s'), std::string::npos);
  }
}

TEST(PodTrendRenderTest, NarrowTinyAndDegenerateDimensions) {
  std::vector<PodTrendPoint> points = {
      {0ULL, -123456.0L},
      {500000000ULL, 987654.0L},
      {1000000000ULL, 0.5L},
  };
  for (int width : {1, 2, 4, 5, 8, 10, 12, 16, 23}) {
    for (int height : {1, 2, 3, 4, 7}) {
      const auto lines = RenderPodTrend(points, width, height);
      ExpectBounds(lines, width, height);
      EXPECT_FALSE(lines.empty());
    }
  }
  EXPECT_TRUE(RenderPodTrend(points, 0, 10).empty());
  EXPECT_TRUE(RenderPodTrend(points, 40, 0).empty());
  EXPECT_TRUE(RenderPodTrend(points, -5, 10).empty());
  EXPECT_TRUE(RenderPodTrend(points, 40, -1).empty());
}

TEST(PodTrendRenderTest, FixedWindowPartialCoverageLeavesGapsBlank) {
  const uint64_t win_start = 1000000000ULL;
  const uint64_t win_end = win_start + 10000000000ULL;  // 10s window
  std::vector<PodTrendPoint> points = {
      {win_start + 4000000000ULL, 1.0L},
      {win_start + 6000000000ULL, 2.0L},
  };
  const auto lines = RenderPodTrend(points, 64, 8, win_start, win_end);
  ExpectBounds(lines, 64, 8);
  ASSERT_GE(lines.size(), 4u);
  const std::string text = Join(lines);
  EXPECT_NE(text.find("N=2"), std::string::npos);
  EXPECT_NE(text.find("last=2"), std::string::npos);
  EXPECT_NE(text.find("min=1"), std::string::npos);
  EXPECT_NE(text.find("max=2"), std::string::npos);
  EXPECT_NE(text.find("-10s"), std::string::npos);
  EXPECT_NE(text.find("0s"), std::string::npos);
  EXPECT_NE(text.find('.'), std::string::npos);
  // Plot rows must keep the uncovered left and right spans blank.
  for (size_t i = 1; i + 1 < lines.size(); ++i) {
    const size_t bar = lines[i].find('|');
    ASSERT_NE(bar, std::string::npos);
    const std::string canvas = lines[i].substr(bar + 1);
    EXPECT_FALSE(canvas.empty());
    if (canvas.empty()) continue;
    EXPECT_EQ(canvas.front(), ' ');
    EXPECT_EQ(canvas.back(), ' ');
  }
}

TEST(PodTrendRenderTest, FixedWindowIgnoresOutsideSamplesAndHistoryEnd) {
  const uint64_t base = 5000000000ULL;
  std::vector<PodTrendPoint> points;
  for (int i = 0; i <= 20; ++i) {
    long double v = static_cast<long double>(i);
    if (i == 0) v = 999.0L;
    if (i == 20) v = -999.0L;
    points.push_back({base + static_cast<uint64_t>(i) * 1000000000ULL, v});
  }
  // Frozen history window [5s, 15s] relative to base, right edge is -10s..0s.
  const auto lines =
      RenderPodTrend(points, 64, 10, base + 5000000000ULL, base + 15000000000ULL);
  ExpectBounds(lines, 64, 10);
  const std::string text = Join(lines);
  EXPECT_NE(text.find("N=11"), std::string::npos);
  EXPECT_NE(text.find("min=5"), std::string::npos);
  EXPECT_NE(text.find("max=15"), std::string::npos);
  EXPECT_NE(text.find("last=15"), std::string::npos);
  EXPECT_EQ(text.find("999"), std::string::npos);
  EXPECT_NE(text.find("-10s"), std::string::npos);

  const auto none = RenderPodTrend(points, 50, 6, base + 30000000000ULL,
                                   base + 40000000000ULL);
  ExpectBounds(none, 50, 6);
  EXPECT_NE(Join(none).find("No samples in window"), std::string::npos);
}

TEST(PodTrendRenderTest, HugeIntegersDifferByOneStayDistinct) {
  const uint64_t vbase = 1700000000000000000ULL;
  const uint64_t tbase = 1000000000ULL;
  const std::vector<PodTrendPoint> points = {
      {tbase, static_cast<long double>(vbase)},
      {tbase + 1000000000ULL, static_cast<long double>(vbase + 1)},
      {tbase + 2000000000ULL, static_cast<long double>(vbase + 2)},
  };
  const std::string min_s = std::to_string(vbase);
  const std::string mid_s = std::to_string(vbase + 1);
  const std::string max_s = std::to_string(vbase + 2);
  const auto lines = RenderPodTrend(points, 80, 8);
  ExpectBounds(lines, 80, 8);
  const std::string text = Join(lines);
  EXPECT_NE(text.find("min=" + min_s), std::string::npos);
  EXPECT_NE(text.find("last=" + max_s), std::string::npos);
  EXPECT_NE(text.find("max=" + max_s), std::string::npos);
  EXPECT_EQ(text.find("1.7e+18"), std::string::npos);
  ASSERT_GE(lines.size(), 4u);
  EXPECT_NE(lines[1].find(max_s), std::string::npos);
  EXPECT_NE(lines[lines.size() - 2].find(min_s), std::string::npos);
  EXPECT_NE(lines[1].substr(0, lines[1].find('|')),
            lines[lines.size() - 2].substr(0, lines[lines.size() - 2].find('|')));
  (void)mid_s;

  // Narrow gutter falls back to offset labels relative to the minimum.
  const auto narrow = RenderPodTrend(points, 24, 8);
  ExpectBounds(narrow, 24, 8);
  ASSERT_GE(narrow.size(), 4u);
  const std::string top_lbl =
      narrow[1].substr(0, narrow[1].find('|'));
  const std::string bot_lbl =
      narrow[narrow.size() - 2].substr(0,
                                       narrow[narrow.size() - 2].find('|'));
  EXPECT_NE(top_lbl, bot_lbl);
  EXPECT_NE(Join(narrow).find("+2"), std::string::npos);
}

TEST(PodTrendRenderTest, EmptyAndNonFiniteSamples) {
  const auto empty = RenderPodTrend({}, 30, 5);
  ExpectBounds(empty, 30, 5);
  ASSERT_FALSE(empty.empty());
  EXPECT_NE(Join(empty).find("No trend data"), std::string::npos);

  const long double nan = std::numeric_limits<long double>::quiet_NaN();
  const long double inf = std::numeric_limits<long double>::infinity();
  const std::vector<PodTrendPoint> bad = {{0ULL, nan}, {1ULL, inf}};
  const auto none = RenderPodTrend(bad, 30, 5);
  ExpectBounds(none, 30, 5);
  ASSERT_FALSE(none.empty());
  EXPECT_NE(Join(none).find("No finite samples"), std::string::npos);

  const std::vector<PodTrendPoint> mixed = {
      {0ULL, nan}, {1000ULL, 2.0L}, {2000ULL, inf}, {3000ULL, 4.0L}};
  const auto lines = RenderPodTrend(mixed, 40, 7);
  ExpectBounds(lines, 40, 7);
  const std::string text = Join(lines);
  EXPECT_NE(text.find("N=2"), std::string::npos);
  EXPECT_NE(text.find("last=4"), std::string::npos);
  EXPECT_NE(text.find("min=2"), std::string::npos);
  EXPECT_NE(text.find("max=4"), std::string::npos);
}

}  // namespace
}  // namespace tools
}  // namespace cyber
}  // namespace apollo
