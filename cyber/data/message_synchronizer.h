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

#ifndef CYBER_DATA_MESSAGE_SYNCHRONIZER_H_
#define CYBER_DATA_MESSAGE_SYNCHRONIZER_H_

#include <algorithm>
#include <array>
#include <cmath>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <limits>
#include <locale>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace apollo {
namespace cyber {
namespace data {

namespace sync_detail {

inline uint64_t DoubleSecondsToNsSat(double sec) noexcept {
  if (std::isnan(sec) || sec <= 0.0) return 0ULL;
  if (std::isinf(sec)) return std::numeric_limits<uint64_t>::max();
  const double ns = std::round(sec * 1e9);
  constexpr double kTwoPow64 = 18446744073709551616.0;  // 0x1p64
  if (!std::isfinite(ns) || ns >= kTwoPow64) {
    return std::numeric_limits<uint64_t>::max();
  }
  return static_cast<uint64_t>(ns);
}

template <typename T>
concept TimestampScalar =
    (std::integral<std::remove_cvref_t<T>> &&
     !std::same_as<std::remove_cvref_t<T>, bool>) ||
    std::floating_point<std::remove_cvref_t<T>>;

template <TimestampScalar T>
inline uint64_t ScalarNsToUint64Sat(T val) noexcept {
  using V = std::remove_cvref_t<T>;
  if constexpr (std::floating_point<V>) {
    const double d = static_cast<double>(val);
    if (std::isnan(d) || d <= 0.0) return 0ULL;
    if (std::isinf(d)) return std::numeric_limits<uint64_t>::max();
    const double r = std::round(d);
    constexpr double kTwoPow64 = 18446744073709551616.0;  // 0x1p64
    if (!std::isfinite(r) || r >= kTwoPow64) {
      return std::numeric_limits<uint64_t>::max();
    }
    return static_cast<uint64_t>(r);
  } else if constexpr (std::is_signed_v<V>) {
    return val <= 0 ? 0ULL : static_cast<uint64_t>(val);
  } else {
    return static_cast<uint64_t>(val);
  }
}

template <typename M>
concept HasTimestampNsMethod = requires(const M& m) {
  { m.timestamp_ns() } -> TimestampScalar;
};

template <typename M>
concept HasTimestampNsField = requires(const M& m) {
  { m.timestamp_ns } -> TimestampScalar;
};

template <typename M>
concept HasApolloHeaderTimestampSec = requires(const M& m) {
  { m.header().timestamp_sec() } -> TimestampScalar;
};

template <typename M>
uint64_t DefaultExtractTimestampNs(const M& msg) {
  if constexpr (HasTimestampNsMethod<M>) {
    return ScalarNsToUint64Sat(msg.timestamp_ns());
  } else if constexpr (HasTimestampNsField<M>) {
    return ScalarNsToUint64Sat(msg.timestamp_ns);
  } else if constexpr (HasApolloHeaderTimestampSec<M>) {
    return DoubleSecondsToNsSat(static_cast<double>(msg.header().timestamp_sec()));
  } else {
    return 0ULL;
  }
}

inline std::string SanitizeMetricPrefix(const std::string& raw) {
  if (raw.empty()) return "cyber_v11_sync";
  std::string out;
  out.reserve(raw.size() + 1);
  for (std::size_t i = 0; i < raw.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(raw[i]);
    const bool is_alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    const bool is_digit = (c >= '0' && c <= '9');
    if (i == 0 && !(is_alpha || c == '_')) {
      out.push_back('_');
      if (is_digit) out.push_back(static_cast<char>(c));
    } else if (is_alpha || is_digit || c == '_') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('_');
    }
  }
  return out;
}

template <typename M>
struct StampedEntry {
  uint64_t ts_ns = 0;
  std::shared_ptr<const M> msg;
};

}  // namespace sync_detail

struct SynchronizerConfig {
  std::size_t queue_size = 32;
  uint64_t max_interval_ns = 50000000ULL;  // 50 ms default slop (Approximate)
  uint64_t min_output_interval_ns = 0;     // Optional rate-limit throttle
  bool enforce_monotonic_per_stream = true;
};

template <std::size_t N>
struct SynchronizerStats {
  uint64_t matched_tuples = 0;
  uint64_t throttled_tuples = 0;
  std::array<uint64_t, N> received_per_stream{};
  std::array<uint64_t, N> overflow_drops_per_stream{};
  std::array<uint64_t, N> out_of_order_drops_per_stream{};
  std::array<uint64_t, N> stale_pruned_per_stream{};
  uint64_t last_skew_ns = 0;
  uint64_t max_skew_ns = 0;
  double avg_skew_ns = 0.0;

  std::string ExportPrometheus(const std::string& metric_prefix =
                                   "cyber_v11_sync") const {
    const std::string pfx = sync_detail::SanitizeMetricPrefix(metric_prefix);
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "# TYPE " << pfx << "_matched_tuples counter\n"
        << pfx << "_matched_tuples " << matched_tuples << "\n"
        << "# TYPE " << pfx << "_throttled_tuples counter\n"
        << pfx << "_throttled_tuples " << throttled_tuples << "\n"
        << "# TYPE " << pfx << "_last_skew_ns gauge\n"
        << pfx << "_last_skew_ns " << last_skew_ns << "\n"
        << "# TYPE " << pfx << "_max_skew_ns gauge\n"
        << pfx << "_max_skew_ns " << max_skew_ns << "\n"
        << "# TYPE " << pfx << "_avg_skew_ns gauge\n"
        << pfx << "_avg_skew_ns "
        << (std::isfinite(avg_skew_ns) ? avg_skew_ns : 0.0) << "\n";
    oss << "# TYPE " << pfx << "_stream_received counter\n";
    for (std::size_t i = 0; i < N; ++i) {
      oss << pfx << "_stream_received{stream=\"" << i << "\"} "
          << received_per_stream[i] << "\n";
    }
    oss << "# TYPE " << pfx << "_stream_overflow_drops counter\n";
    for (std::size_t i = 0; i < N; ++i) {
      oss << pfx << "_stream_overflow_drops{stream=\"" << i << "\"} "
          << overflow_drops_per_stream[i] << "\n";
    }
    oss << "# TYPE " << pfx << "_stream_out_of_order_drops counter\n";
    for (std::size_t i = 0; i < N; ++i) {
      oss << pfx << "_stream_out_of_order_drops{stream=\"" << i << "\"} "
          << out_of_order_drops_per_stream[i] << "\n";
    }
    oss << "# TYPE " << pfx << "_stream_stale_pruned counter\n";
    for (std::size_t i = 0; i < N; ++i) {
      oss << pfx << "_stream_stale_pruned{stream=\"" << i << "\"} "
          << stale_pruned_per_stream[i] << "\n";
    }
    return oss.str();
  }
};

namespace sync_detail {

template <bool kExact, typename... Ms>
class MessageSynchronizerBase {
 public:
  static constexpr std::size_t kNumStreams = sizeof...(Ms);
  static_assert(kNumStreams >= 2,
                "MessageSynchronizer requires at least 2 message streams");
  static_assert(((!std::is_reference_v<Ms> && !std::is_void_v<Ms>) && ...),
                "Stream message types must be non-void, non-reference types");

  using Callback = std::function<void(const std::shared_ptr<const Ms>&...)>;
  using MatchedTuple = std::tuple<std::shared_ptr<const Ms>...>;
  using Stats = SynchronizerStats<kNumStreams>;

  explicit MessageSynchronizerBase(
      SynchronizerConfig cfg = SynchronizerConfig{})
      : cfg_(NormalizeConfig(cfg)) {
    InitDefaultExtractors(std::make_index_sequence<kNumStreams>{});
  }

  MessageSynchronizerBase(const MessageSynchronizerBase&) = delete;
  MessageSynchronizerBase& operator=(const MessageSynchronizerBase&) = delete;

  void RegisterCallback(Callback cb) {
    Callback old_cb;
    {
      std::lock_guard<std::recursive_mutex> cb_lk(cb_mtx_);
      std::lock_guard<std::mutex> lk(mtx_);
      old_cb = std::move(callback_);
      callback_ = std::move(cb);
    }
    // Destroy old_cb outside both locks.
  }

  template <std::size_t I>
  void SetTimestampExtractor(
      std::function<uint64_t(const std::tuple_element_t<I, std::tuple<Ms...>>&)>
          extractor) {
    static_assert(I < kNumStreams, "Stream index out of range");
    using M = std::tuple_element_t<I, std::tuple<Ms...>>;
    std::function<uint64_t(const M&)> old_ext;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      old_ext = std::move(std::get<I>(extractors_));
      if (extractor) {
        std::get<I>(extractors_) = std::move(extractor);
      } else {
        std::get<I>(extractors_) = [](const M& m) {
          return DefaultExtractTimestampNs(m);
        };
      }
    }
    // Destroy old_ext outside mtx_.
  }

  // Push message using stream I's configured timestamp extractor.
  template <std::size_t I>
  bool Add(std::shared_ptr<const std::tuple_element_t<I, std::tuple<Ms...>>> msg) {
    static_assert(I < kNumStreams, "Stream index out of range");
    if (!msg) return false;
    using M = std::tuple_element_t<I, std::tuple<Ms...>>;
    std::function<uint64_t(const M&)> ext_copy;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      ext_copy = std::get<I>(extractors_);
    }
    const uint64_t ts_ns = ext_copy(*msg);
    return Add<I>(std::move(msg), ts_ns);
  }

  // Push message with explicit nanosecond timestamp.
  template <std::size_t I>
  bool Add(
      std::shared_ptr<const std::tuple_element_t<I, std::tuple<Ms...>>> msg,
      uint64_t timestamp_ns) {
    static_assert(I < kNumStreams, "Stream index out of range");
    if (!msg) return false;

    using M = std::tuple_element_t<I, std::tuple<Ms...>>;
    std::vector<MatchedTuple> ready;
    std::vector<std::shared_ptr<const M>> evicted;
    bool has_cb = false;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (cfg_.enforce_monotonic_per_stream && have_last_ts_[I] &&
          timestamp_ns < last_ts_[I]) {
        ++stats_.received_per_stream[I];
        ++stats_.out_of_order_drops_per_stream[I];
        return false;
      }

      auto& q = std::get<I>(queues_);
      if (q.size() >= cfg_.queue_size && timestamp_ns < q.front().ts_ns) {
        // Out-of-order arrival older than every buffered frame when queue is
        // already full: would be immediately evicted as oldest.
        ++stats_.received_per_stream[I];
        ++stats_.overflow_drops_per_stream[I];
        return false;
      }

      StampedEntry<M> entry{timestamp_ns, std::move(msg)};

      // Maintain timestamp-sorted order even when enforce_monotonic is false.
      if (q.empty() || q.back().ts_ns <= timestamp_ns) {
        q.push_back(std::move(entry));
      } else {
        auto it = std::upper_bound(
            q.begin(), q.end(), timestamp_ns,
            [](uint64_t val, const StampedEntry<M>& e) {
              return val < e.ts_ns;
            });
        q.insert(it, std::move(entry));
      }

      // Mutate monotonic tracking & received count only after insertion succeeds.
      ++stats_.received_per_stream[I];
      have_last_ts_[I] = true;
      last_ts_[I] = std::max(last_ts_[I], timestamp_ns);

      while (q.size() > cfg_.queue_size) {
        evicted.push_back(std::move(q.front().msg));
        q.pop_front();
        ++stats_.overflow_drops_per_stream[I];
      }

      MatchLocked(&ready);
      has_cb = static_cast<bool>(callback_);
    }

    // Destroy evicted messages outside mtx_.
    evicted.clear();

    if (!ready.empty() && has_cb) {
      std::lock_guard<std::recursive_mutex> cb_lk(cb_mtx_);
      Callback cb_copy;
      {
        std::lock_guard<std::mutex> lk(mtx_);
        cb_copy = callback_;
      }
      if (cb_copy) {
        for (const auto& tup : ready) {
          std::apply(cb_copy, tup);
        }
      }
    }
    return true;
  }

  void Reset() {
    std::tuple<std::deque<StampedEntry<Ms>>...> drained;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      drained.swap(queues_);
      have_last_ts_.fill(false);
      last_ts_.fill(0);
      have_last_emit_ = false;
      last_emit_pivot_ns_ = 0;
      skew_sum_ns_ = 0.0;
      stats_ = Stats{};
    }
    // Destroy drained entries outside mtx_.
  }

  Stats GetStats() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return stats_;
  }

  std::array<std::size_t, kNumStreams> QueueDepths() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return QueueDepthsLocked(std::make_index_sequence<kNumStreams>{});
  }

  const SynchronizerConfig& config() const noexcept { return cfg_; }

 protected:
  ~MessageSynchronizerBase() = default;

 private:
  static SynchronizerConfig NormalizeConfig(SynchronizerConfig cfg) {
    if (cfg.queue_size == 0) cfg.queue_size = 1;
    if constexpr (kExact) cfg.max_interval_ns = 0ULL;
    return cfg;
  }

  template <std::size_t... Is>
  void InitDefaultExtractors(std::index_sequence<Is...>) {
    ((std::get<Is>(extractors_) =
          [](const std::tuple_element_t<Is, std::tuple<Ms...>>& m) {
            return DefaultExtractTimestampNs(m);
          }),
     ...);
  }

  template <std::size_t... Is>
  std::array<std::size_t, kNumStreams> QueueDepthsLocked(
      std::index_sequence<Is...>) const {
    return {std::get<Is>(queues_).size()...};
  }

  template <std::size_t... Is>
  bool AllNonEmptyLocked(std::index_sequence<Is...>) const {
    return (!std::get<Is>(queues_).empty() && ...);
  }

  template <std::size_t... Is>
  std::array<uint64_t, kNumStreams> FrontTimestampsLocked(
      std::index_sequence<Is...>) const {
    return {std::get<Is>(queues_).front().ts_ns...};
  }

  template <std::size_t I>
  void PopFrontStreamLocked() {
    auto& q = std::get<I>(queues_);
    if (!q.empty()) {
      q.pop_front();
      ++stats_.stale_pruned_per_stream[I];
    }
  }

  template <std::size_t... Is>
  void PopFrontByIndexLocked(std::size_t idx, std::index_sequence<Is...>) {
    ((idx == Is ? (PopFrontStreamLocked<Is>(), void()) : void()), ...);
  }

  struct CandidatePoint {
    uint64_t ts_ns = 0;
    std::size_t stream = 0;
    std::size_t q_idx = 0;
  };

  template <std::size_t I>
  void AppendCandidatesAroundPivotLocked(
      uint64_t pivot_ns, std::vector<CandidatePoint>* out) const {
    const auto& q = std::get<I>(queues_);
    using M = std::tuple_element_t<I, std::tuple<Ms...>>;
    // q is non-empty and sorted; q.front().ts_ns <= pivot_ns always holds.
    auto it = std::upper_bound(
        q.begin(), q.end(), pivot_ns,
        [](uint64_t val, const StampedEntry<M>& e) { return val < e.ts_ns; });
    std::size_t lo =
        (it == q.begin())
            ? 0
            : static_cast<std::size_t>(std::distance(q.begin(), it) - 1);
    const std::size_t hi_next = lo + 1;
    // Preserve FIFO order when duplicate timestamps exist at lo.
    while (lo > 0 && q[lo - 1].ts_ns == q[lo].ts_ns) {
      --lo;
    }
    out->push_back(CandidatePoint{q[lo].ts_ns, I, lo});
    if (hi_next < q.size()) {
      out->push_back(CandidatePoint{q[hi_next].ts_ns, I, hi_next});
    }
  }

  template <std::size_t... Is>
  std::array<std::size_t, kNumStreams> SelectOptimalApproxIndicesLocked(
      uint64_t pivot_ns, std::index_sequence<Is...>) const {
    std::vector<CandidatePoint> pts;
    pts.reserve(2 * kNumStreams);
    (AppendCandidatesAroundPivotLocked<Is>(pivot_ns, &pts), ...);

    std::sort(pts.begin(), pts.end(),
              [](const CandidatePoint& a, const CandidatePoint& b) {
                if (a.ts_ns != b.ts_ns) return a.ts_ns < b.ts_ns;
                if (a.stream != b.stream) return a.stream < b.stream;
                return a.q_idx < b.q_idx;
              });

    // Two-pointer sliding window over sorted candidates to find the
    // minimal-span tuple covering all N streams.
    std::array<std::size_t, kNumStreams> counts{};
    std::array<std::size_t, kNumStreams> cur_idx{};
    std::array<std::size_t, kNumStreams> best_idx{};
    std::size_t covered = 0;
    uint64_t best_span = std::numeric_limits<uint64_t>::max();
    bool found = false;

    std::size_t l = 0;
    for (std::size_t r = 0; r < pts.size(); ++r) {
      const auto& rp = pts[r];
      if (counts[rp.stream] == 0) ++covered;
      ++counts[rp.stream];
      cur_idx[rp.stream] = rp.q_idx;

      while (covered == kNumStreams) {
        const uint64_t span = pts[r].ts_ns - pts[l].ts_ns;
        if (!found || span < best_span) {
          found = true;
          best_span = span;
          best_idx = cur_idx;
        }
        const auto& lp = pts[l];
        --counts[lp.stream];
        if (counts[lp.stream] == 0) --covered;
        ++l;
      }
    }
    return best_idx;
  }

  template <std::size_t... Is>
  std::array<uint64_t, kNumStreams> SelectedTimestampsLocked(
      const std::array<std::size_t, kNumStreams>& indices,
      std::index_sequence<Is...>) const {
    return {std::get<Is>(queues_)[indices[Is]].ts_ns...};
  }

  template <std::size_t I>
  auto ConsumeUpToLocked(std::size_t idx) {
    auto& q = std::get<I>(queues_);
    auto msg = std::move(q[idx].msg);
    if (idx > 0) {
      stats_.stale_pruned_per_stream[I] += idx;
    }
    q.erase(q.begin(), q.begin() + static_cast<std::ptrdiff_t>(idx + 1));
    return msg;
  }

  template <std::size_t... Is>
  MatchedTuple BuildAndConsumeTupleLocked(
      const std::array<std::size_t, kNumStreams>& indices,
      std::index_sequence<Is...>) {
    return MatchedTuple(ConsumeUpToLocked<Is>(indices[Is])...);
  }

  void MatchLocked(std::vector<MatchedTuple>* ready) {
    constexpr auto seq = std::make_index_sequence<kNumStreams>{};
    const uint64_t slop_ns = kExact ? 0ULL : cfg_.max_interval_ns;

    while (AllNonEmptyLocked(seq)) {
      const auto fronts = FrontTimestampsLocked(seq);
      uint64_t min_front = fronts[0];
      uint64_t max_front = fronts[0];
      std::size_t min_stream = 0;
      for (std::size_t i = 1; i < kNumStreams; ++i) {
        if (fronts[i] < min_front) {
          min_front = fronts[i];
          min_stream = i;
        }
        if (fronts[i] > max_front) {
          max_front = fronts[i];
        }
      }

      if (max_front - min_front > slop_ns) {
        // Earliest front cannot participate in any valid tuple with span <=
        // slop_ns because all other streams already have earliest ts >=
        // max_front.
        PopFrontByIndexLocked(min_stream, seq);
        continue;
      }

      std::array<std::size_t, kNumStreams> indices{};
      if constexpr (!kExact) {
        indices = SelectOptimalApproxIndicesLocked(max_front, seq);
      }

      const auto chosen_ts = SelectedTimestampsLocked(indices, seq);
      uint64_t chosen_min = chosen_ts[0];
      uint64_t chosen_max = chosen_ts[0];
      for (std::size_t i = 1; i < kNumStreams; ++i) {
        chosen_min = std::min(chosen_min, chosen_ts[i]);
        chosen_max = std::max(chosen_max, chosen_ts[i]);
      }
      const uint64_t skew_ns = chosen_max - chosen_min;

      MatchedTuple tup = BuildAndConsumeTupleLocked(indices, seq);

      if (cfg_.min_output_interval_ns > 0 && have_last_emit_) {
        const uint64_t delta = (chosen_max >= last_emit_pivot_ns_)
                                   ? (chosen_max - last_emit_pivot_ns_)
                                   : (last_emit_pivot_ns_ - chosen_max);
        if (delta < cfg_.min_output_interval_ns) {
          ++stats_.throttled_tuples;
          continue;
        }
      }

      ready->push_back(std::move(tup));

      have_last_emit_ = true;
      last_emit_pivot_ns_ = std::max(last_emit_pivot_ns_, chosen_max);
      ++stats_.matched_tuples;
      stats_.last_skew_ns = skew_ns;
      stats_.max_skew_ns = std::max(stats_.max_skew_ns, skew_ns);
      skew_sum_ns_ += static_cast<double>(skew_ns);
      stats_.avg_skew_ns =
          skew_sum_ns_ / static_cast<double>(stats_.matched_tuples);
    }
  }

  const SynchronizerConfig cfg_;
  mutable std::recursive_mutex cb_mtx_;
  mutable std::mutex mtx_;
  std::tuple<std::deque<StampedEntry<Ms>>...> queues_;
  std::tuple<std::function<uint64_t(const Ms&)>...> extractors_;
  std::array<bool, kNumStreams> have_last_ts_{};
  std::array<uint64_t, kNumStreams> last_ts_{};
  bool have_last_emit_ = false;
  uint64_t last_emit_pivot_ns_ = 0;
  double skew_sum_ns_ = 0.0;
  Stats stats_;
  Callback callback_;
};

}  // namespace sync_detail

/**
 * @brief Deterministic exact-timestamp multi-sensor synchronizer (C++20).
 *
 * Emits synchronized tuples only when all N streams contain messages with an
 * identical nanosecond timestamp.
 */
template <typename... Ms>
class ExactTimeSynchronizer
    : public sync_detail::MessageSynchronizerBase<true, Ms...> {
 public:
  using Base = sync_detail::MessageSynchronizerBase<true, Ms...>;
  explicit ExactTimeSynchronizer(SynchronizerConfig cfg = SynchronizerConfig{})
      : Base(cfg) {}
};

/**
 * @brief Deterministic approximate-timestamp multi-sensor synchronizer (C++20).
 *
 * Aligns N >= 2 sensor streams within |max_interval_ns| slop, selecting the
 * minimal-skew tuple around each pivot from already-buffered frames.
 */
template <typename... Ms>
class ApproximateTimeSynchronizer
    : public sync_detail::MessageSynchronizerBase<false, Ms...> {
 public:
  using Base = sync_detail::MessageSynchronizerBase<false, Ms...>;
  explicit ApproximateTimeSynchronizer(
      SynchronizerConfig cfg = SynchronizerConfig{})
      : Base(cfg) {}
};

}  // namespace data
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_DATA_MESSAGE_SYNCHRONIZER_H_
