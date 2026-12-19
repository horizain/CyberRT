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

#ifndef CYBER_TOOLS_POD_TREND_H_
#define CYBER_TOOLS_POD_TREND_H_

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <limits>
#include <locale>
#include <sstream>
#include <string>
#include <vector>

namespace apollo {
namespace cyber {
namespace tools {

struct PodTrendPoint {
  uint64_t time_ns;
  long double value;
};

namespace pod_trend_detail {

inline std::string ClipAscii(const std::string& s, int width) {
  if (width <= 0) return "";
  std::string out;
  out.reserve(std::min<size_t>(s.size(), static_cast<size_t>(width)));
  for (unsigned char c : s) {
    if (static_cast<int>(out.size()) >= width) break;
    out.push_back((c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '?');
  }
  return out;
}

inline std::string FormatValue(long double v) {
  if (std::isnan(v)) return "nan";
  if (std::isinf(v)) return v > 0 ? "+inf" : "-inf";
  if (v == 0) return "0";
  if (std::trunc(v) == v) {
    if (v > 0 && v < 18446744073709551616.0L) {
      return std::to_string(static_cast<uint64_t>(v));
    }
    if (v >= -9223372036854775808.0L && v < 9223372036854775808.0L) {
      return std::to_string(static_cast<int64_t>(v));
    }
  }
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  const long double av = std::fabs(v);
  if (av >= 1e15L || av < 1e-4L) {
    oss << std::scientific << std::setprecision(9) << v;
  } else {
    oss << std::defaultfloat << std::setprecision(12) << v;
  }
  return oss.str();
}

inline std::string FormatDelta(long double d) {
  if (d == 0) return "0";
  return (d > 0 ? "+" : "") + FormatValue(d);
}

inline std::string FormatSeconds(uint64_t dt_ns) {
  if (dt_ns == 0) return "0s";
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << std::defaultfloat << std::setprecision(4)
      << (static_cast<long double>(dt_ns) / 1e9L) << "s";
  return oss.str();
}

inline std::string PadLeft(const std::string& s, int width) {
  if (width <= 0) return "";
  std::string safe = ClipAscii(s, width);
  if (static_cast<int>(safe.size()) < width) {
    safe.insert(0, static_cast<size_t>(width - safe.size()), ' ');
  }
  return safe;
}

}  // namespace pod_trend_detail

// Renders a compact ASCII trend plot (<= height lines, <= width columns).
// Points are expected in ascending timestamp order. Compressed columns retain
// both minimum and maximum samples so narrow views never drop spikes.
inline std::vector<std::string> RenderPodTrendImpl(
    const std::vector<PodTrendPoint>& points, int width, int height,
    bool fixed_window, uint64_t win_start, uint64_t win_end) {
  using namespace pod_trend_detail;  // NOLINT
  std::vector<std::string> lines;
  if (width <= 0 || height <= 0) return lines;

  // Bound allocations regardless of caller-provided terminal dimensions.
  width = std::min(width, 4096);
  height = std::min(height, 512);

  if (fixed_window && win_end < win_start) std::swap(win_start, win_end);
  size_t n = 0;
  long double vmin = 0.0L;
  long double vmax = 0.0L;
  long double vlast = 0.0L;
  uint64_t t0 = 0;
  uint64_t t1 = 0;
  bool any_finite = false;
  for (const auto& p : points) {
    if (!std::isfinite(p.value)) continue;
    any_finite = true;
    if (fixed_window && (p.time_ns < win_start || p.time_ns > win_end)) {
      continue;
    }
    if (n == 0) {
      vmin = p.value;
      vmax = p.value;
      t0 = p.time_ns;
    } else {
      vmin = std::min(vmin, p.value);
      vmax = std::max(vmax, p.value);
    }
    vlast = p.value;
    t1 = p.time_ns;
    ++n;
  }
  if (n == 0) {
    std::string msg;
    if (points.empty()) {
      msg = "No trend data";
    } else if (fixed_window && any_finite) {
      msg = "No samples in window (N=0)";
    } else {
      msg = "No finite samples (N=" + std::to_string(points.size()) + ")";
    }
    lines.push_back(ClipAscii(msg, width));
    return lines;
  }
  if (!fixed_window) {
    if (t1 < t0) t1 = t0;
    win_start = t0;
    win_end = t1;
  }
  const uint64_t tspan = win_end - win_start;

  std::string stats = "N=" + std::to_string(n) + " last=" + FormatValue(vlast) +
                      " min=" + FormatValue(vmin) + " max=" +
                      FormatValue(vmax);
  lines.push_back(ClipAscii(stats, width));
  if (height == 1) return lines;

  std::string axis;
  {
    std::string left;
    std::string right;
    if (fixed_window) {
      left = (tspan == 0) ? "0s" : ("-" + FormatSeconds(tspan));
      if (width >= 20) left = "t(s) " + left;
      right = "0s";
    } else {
      left = width >= 20 ? "t(s) 0s" : "0s";
      right = FormatSeconds(tspan);
    }
    if (static_cast<int>(left.size() + right.size() + 1) <= width) {
      axis = left +
             std::string(static_cast<size_t>(width - left.size() - right.size()),
                         ' ') +
             right;
    } else if (static_cast<int>(right.size()) <= width) {
      axis = std::string(static_cast<size_t>(width - right.size()), ' ') + right;
    } else {
      axis = right;
    }
  }
  if (height == 2) {
    lines.push_back(ClipAscii(axis, width));
    return lines;
  }

  const int plot_h = height - 2;
  const bool has_range = vmax > vmin;
  const long double vspan = vmax - vmin;
  std::string label_top = FormatValue(vmax);
  std::string label_bot = FormatValue(vmin);
  std::string label_mid =
      has_range ? FormatValue(vmin + vspan * 0.5L) : label_top;
  int label_w = static_cast<int>(
      std::max({label_top.size(), label_bot.size(), label_mid.size()}));
  int gutter_w = 0;
  if (width >= 12) {
    const int max_gutter = width - 4;
    if (label_w + 2 <= max_gutter) {
      gutter_w = label_w + 2;
    } else {
      // Offset axis labels relative to the minimum so close huge integers stay
      // distinguishable in narrow gutters.
      label_top = FormatDelta(vspan);
      label_mid = FormatDelta(vspan * 0.5L);
      label_bot = FormatDelta(0.0L);
      label_w = static_cast<int>(
          std::max({label_top.size(), label_bot.size(), label_mid.size()}));
      if (label_w + 2 <= max_gutter) {
        gutter_w = label_w + 2;
      } else {
        label_w = std::max(1, max_gutter - 2);
        gutter_w = label_w + 2;
      }
    }
  } else {
    label_w = 0;
  }
  const int plot_w = std::max(1, width - gutter_w);

  auto y_to_row = [&](long double v) {
    if (plot_h <= 1) return 0;
    if (!has_range || vspan <= 0 || !std::isfinite(vspan)) {
      return plot_h / 2;
    }
    long double t = (v - vmin) / vspan;
    t = std::clamp(t, 0.0L, 1.0L);
    const long double row = (1.0L - t) * static_cast<long double>(plot_h - 1);
    return static_cast<int>(std::llround(row));
  };

  std::vector<long double> col_min(static_cast<size_t>(plot_w),
                                   std::numeric_limits<long double>::infinity());
  std::vector<long double> col_max(static_cast<size_t>(plot_w),
                                   -std::numeric_limits<long double>::infinity());
  std::vector<long double> col_first(static_cast<size_t>(plot_w), 0.0L);
  std::vector<long double> col_last(static_cast<size_t>(plot_w), 0.0L);
  std::vector<char> has_col(static_cast<size_t>(plot_w), 0);

  for (const auto& p : points) {
    if (!std::isfinite(p.value)) continue;
    if (fixed_window && (p.time_ns < win_start || p.time_ns > win_end)) {
      continue;
    }
    int x = plot_w - 1;
    if (tspan > 0) {
      const uint64_t dt = p.time_ns >= win_start ? p.time_ns - win_start : 0;
      long double rel = static_cast<long double>(dt) /
                        static_cast<long double>(tspan);
      rel = std::clamp(rel, 0.0L, 1.0L);
      x = static_cast<int>(std::llround(rel * (plot_w - 1)));
    }
    x = std::clamp(x, 0, plot_w - 1);
    const size_t cx = static_cast<size_t>(x);
    if (!has_col[cx]) {
      has_col[cx] = 1;
      col_min[cx] = p.value;
      col_max[cx] = p.value;
      col_first[cx] = p.value;
      col_last[cx] = p.value;
    } else {
      col_min[cx] = std::min(col_min[cx], p.value);
      col_max[cx] = std::max(col_max[cx], p.value);
      col_last[cx] = p.value;
    }
  }

  std::vector<std::string> canvas(static_cast<size_t>(plot_h),
                                  std::string(static_cast<size_t>(plot_w), ' '));
  auto put = [&](int row, int col, char c) {
    if (row < 0 || row >= plot_h || col < 0 || col >= plot_w) return;
    canvas[static_cast<size_t>(row)][static_cast<size_t>(col)] = c;
  };

  int prev_col = -1;
  for (int c = 0; c < plot_w; ++c) {
    if (!has_col[static_cast<size_t>(c)]) continue;
    const int r_min = y_to_row(col_min[static_cast<size_t>(c)]);
    const int r_max = y_to_row(col_max[static_cast<size_t>(c)]);
    if (r_min == r_max) {
      put(r_min, c, '#');
    } else {
      const int top = std::min(r_min, r_max);
      const int bot = std::max(r_min, r_max);
      for (int r = top; r <= bot; ++r) put(r, c, '|');
    }
    if (!fixed_window && prev_col >= 0 && c - prev_col > 1) {
      const int r0 = y_to_row(col_last[static_cast<size_t>(prev_col)]);
      const int r1 = y_to_row(col_first[static_cast<size_t>(c)]);
      const int gap = c - prev_col;
      for (int k = prev_col + 1; k < c; ++k) {
        const long double frac =
            static_cast<long double>(k - prev_col) / static_cast<long double>(gap);
        const int r = static_cast<int>(
            std::llround(static_cast<long double>(r0) +
                         (static_cast<long double>(r1 - r0) * frac)));
        put(r, k, '.');
      }
    }
    prev_col = c;
  }

  for (int r = 0; r < plot_h; ++r) {
    std::string line;
    if (gutter_w > 0) {
      std::string lbl;
      if (!has_range) {
        if (r == plot_h / 2 || plot_h == 1) lbl = label_top;
      } else if (r == 0) {
        lbl = label_top;
      } else if (r == plot_h - 1) {
        lbl = label_bot;
      } else if (r == plot_h / 2) {
        lbl = label_mid;
      }
      line += PadLeft(lbl, label_w) + " |";
    }
    line += canvas[static_cast<size_t>(r)];
    lines.push_back(ClipAscii(line, width));
  }

  lines.push_back(ClipAscii(axis, width));
  if (static_cast<int>(lines.size()) > height) lines.resize(height);
  return lines;
}

// Auto window: time axis spans the sampled points.
inline std::vector<std::string> RenderPodTrend(
    const std::vector<PodTrendPoint>& points, int width, int height) {
  return RenderPodTrendImpl(points, width, height, false, 0, 0);
}

// Fixed window [window_start_ns, window_end_ns]: samples outside the window
// are ignored, unsampled spans stay blank, and the time axis is relative to
// the window's right edge (e.g. -10s .. 0s).
inline std::vector<std::string> RenderPodTrend(
    const std::vector<PodTrendPoint>& points, int width, int height,
    uint64_t window_start_ns, uint64_t window_end_ns) {
  return RenderPodTrendImpl(points, width, height, true, window_start_ns,
                            window_end_ns);
}

}  // namespace tools
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TOOLS_POD_TREND_H_
