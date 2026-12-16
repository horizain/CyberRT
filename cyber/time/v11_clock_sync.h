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

#ifndef CYBER_TIME_V11_CLOCK_SYNC_H_
#define CYBER_TIME_V11_CLOCK_SYNC_H_

#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

#include "cyber/time/clock.h"
#include "cyber/time/time.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/message/message_info.h"

namespace apollo {
namespace cyber {

// Wire protocol constants for zero-DDS distributed simulation clock frames.
constexpr char kClockFrameMagic[4] = {'Z', 'C', 'K', '1'};
constexpr uint8_t kClockFrameVersion = 1;
constexpr std::size_t kClockFrameBytes = 48;

constexpr uint8_t kClockFlagPaused = 1u << 0;
constexpr uint8_t kClockFlagSeekReset = 1u << 1;
constexpr uint8_t kClockFlagSimTime = 1u << 2;

constexpr double kMinClockPublishHz = 0.01;
constexpr double kMaxClockPublishHz = 10000.0;
constexpr double kMinClockRateScale = 0.001;
constexpr double kMaxClockRateScale = 1e6;

struct ClockFrame {
  uint64_t sim_time_ns = 0;
  uint64_t wall_publish_ns = 0;
  uint64_t seq = 0;
  uint64_t rate_x1000 = 1000;
  uint32_t source_id = 0;
  uint8_t flags = kClockFlagSimTime;
};

namespace clock_sync_detail {

inline uint64_t NowSystemNs() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto ns =
      std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
  return ns > 0 ? static_cast<uint64_t>(ns) : 0ULL;
}

inline uint64_t NowMonoNs() {
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  const auto ns =
      std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
  return ns > 0 ? static_cast<uint64_t>(ns) : 0ULL;
}

inline uint64_t SaturatingAddU64(uint64_t a, uint64_t b) noexcept {
  if (std::numeric_limits<uint64_t>::max() - a < b) {
    return std::numeric_limits<uint64_t>::max();
  }
  return a + b;
}

// Saturating conversion from double to uint64_t avoiding C++20 [conv.fpint] UB.
inline uint64_t DoubleToUint64Sat(double v) noexcept {
  if (!std::isfinite(v) || v <= 0.0) return 0ULL;
  constexpr double kTwoPow64 = 18446744073709551616.0;  // 0x1p64
  if (v >= kTwoPow64) return std::numeric_limits<uint64_t>::max();
  return static_cast<uint64_t>(v);
}

inline uint64_t HzToPeriodNs(double hz) noexcept {
  if (!std::isfinite(hz) || hz < kMinClockPublishHz) {
    return 100000000000ULL;  // 100 s cap
  }
  const double clamped_hz =
      std::min(std::max(hz, kMinClockPublishHz), kMaxClockPublishHz);
  const double period_d = std::round(1e9 / clamped_hz);
  return std::max<uint64_t>(100000ULL, DoubleToUint64Sat(period_d));
}

inline uint32_t ComputeCrc32(const uint8_t* data, std::size_t len) {
  uint32_t crc = 0xFFFFFFFFu;
  for (std::size_t i = 0; i < len; ++i) {
    crc ^= static_cast<uint32_t>(data[i]);
    for (int bit = 0; bit < 8; ++bit) {
      const uint32_t mask = -(crc & 1u);
      crc = (crc >> 1) ^ (0xEDB88320u & mask);
    }
  }
  return ~crc;
}

inline uint32_t Fnv1a32(const std::string& s) {
  uint32_t h = 2166136261u;
  for (unsigned char c : s) {
    h ^= static_cast<uint32_t>(c);
    h *= 16777619u;
  }
  return h == 0 ? 1u : h;
}

inline void PutLe32(uint8_t* dst, uint32_t v) {
  dst[0] = static_cast<uint8_t>(v & 0xFFu);
  dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void PutLe64(uint8_t* dst, uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
  }
}

inline uint32_t GetLe32(const uint8_t* src) {
  return static_cast<uint32_t>(src[0]) |
         (static_cast<uint32_t>(src[1]) << 8) |
         (static_cast<uint32_t>(src[2]) << 16) |
         (static_cast<uint32_t>(src[3]) << 24);
}

inline uint64_t GetLe64(const uint8_t* src) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= (static_cast<uint64_t>(src[i]) << (i * 8));
  }
  return v;
}

inline uint64_t RateToMilli(double rate) noexcept {
  if (!std::isfinite(rate) || rate <= 0.0) return 0ULL;
  const double clamped = std::min(rate, kMaxClockRateScale);
  const uint64_t milli = DoubleToUint64Sat(std::round(clamped * 1000.0));
  return milli == 0ULL ? 1ULL : milli;
}

// Process-wide refcounted guard for switching Clock::Instance() to MODE_MOCK
// and restoring the original ClockMode only when the last driving subscriber
// stops.
struct GlobalMockClockLease {
  static void Acquire() {
    auto& state = State();
    std::lock_guard<std::mutex> lk(state.mtx);
    if (state.refcount == 0) {
      state.saved_mode = Clock::mode();
      Clock::SetMode(ClockMode::MODE_MOCK);
    }
    ++state.refcount;
  }

  static void Release(bool restore_if_last) {
    auto& state = State();
    std::lock_guard<std::mutex> lk(state.mtx);
    if (state.refcount == 0) return;
    --state.refcount;
    if (state.refcount == 0 && restore_if_last) {
      Clock::SetMode(state.saved_mode);
    }
  }

  struct LeaseState {
    std::mutex mtx;
    uint32_t refcount = 0;
    ClockMode saved_mode = ClockMode::MODE_CYBER;
  };

  static LeaseState& State() {
    static LeaseState s;
    return s;
  }
};

}  // namespace clock_sync_detail

inline void EncodeClockFrame(const ClockFrame& frame,
                             std::array<uint8_t, kClockFrameBytes>* out) {
  if (out == nullptr) return;
  auto& buf = *out;
  buf.fill(0);
  std::memcpy(buf.data(), kClockFrameMagic, 4);
  buf[4] = kClockFrameVersion;
  buf[5] = frame.flags;
  buf[6] = 0;
  buf[7] = 0;
  clock_sync_detail::PutLe64(buf.data() + 8, frame.sim_time_ns);
  clock_sync_detail::PutLe64(buf.data() + 16, frame.wall_publish_ns);
  clock_sync_detail::PutLe64(buf.data() + 24, frame.seq);
  clock_sync_detail::PutLe64(buf.data() + 32, frame.rate_x1000);
  clock_sync_detail::PutLe32(buf.data() + 40, frame.source_id);
  const uint32_t crc = clock_sync_detail::ComputeCrc32(buf.data(), 44);
  clock_sync_detail::PutLe32(buf.data() + 44, crc);
}

inline bool DecodeClockFrame(const void* data, std::size_t size,
                             ClockFrame* out) {
  if (data == nullptr || out == nullptr || size != kClockFrameBytes) {
    return false;
  }
  const auto* buf = static_cast<const uint8_t*>(data);
  if (std::memcmp(buf, kClockFrameMagic, 4) != 0) return false;
  if (buf[4] != kClockFrameVersion) return false;

  const uint32_t expected_crc = clock_sync_detail::GetLe32(buf + 44);
  const uint32_t actual_crc = clock_sync_detail::ComputeCrc32(buf, 44);
  if (expected_crc != actual_crc) return false;

  ClockFrame f;
  f.flags = buf[5];
  f.sim_time_ns = clock_sync_detail::GetLe64(buf + 8);
  f.wall_publish_ns = clock_sync_detail::GetLe64(buf + 16);
  f.seq = clock_sync_detail::GetLe64(buf + 24);
  f.rate_x1000 = clock_sync_detail::GetLe64(buf + 32);
  f.source_id = clock_sync_detail::GetLe32(buf + 40);
  *out = f;
  return true;
}

struct ClockPublisherConfig {
  std::string channel = "/clock";
  std::string source_name;
  double rate_scale = 1.0;
  bool use_sim_flag = true;
  transport::TransportBackendPtr backend;
};

/**
 * @brief Zero-DDS distributed simulation clock master.
 *
 * Publishes CRC32-protected ZCK1 clock frames over a TransportBackend or the
 * global HybridTransportRouter. Supports both explicit event-driven ticks
 * (e.g. from V11McapPlayer) and autonomous periodic ticking with pause/seek.
 */
class ClockPublisher {
 public:
  ClockPublisher() = default;
  ~ClockPublisher() { StopPeriodic(); }

  ClockPublisher(const ClockPublisher&) = delete;
  ClockPublisher& operator=(const ClockPublisher&) = delete;

  bool Init(const ClockPublisherConfig& cfg, std::string* error = nullptr) {
    if (cfg.channel.empty()) {
      if (error) *error = "ClockPublisher channel must not be empty";
      return false;
    }
    if (!std::isfinite(cfg.rate_scale) ||
        cfg.rate_scale < kMinClockRateScale ||
        cfg.rate_scale > kMaxClockRateScale) {
      if (error) {
        *error = "ClockPublisher rate_scale must be in [0.001, 1e6]";
      }
      return false;
    }
    std::lock_guard<std::mutex> life_lk(lifecycle_mtx_);
    StopPeriodicLocked();
    std::lock_guard<std::mutex> lk(mtx_);
    cfg_ = cfg;
    if (cfg_.source_name.empty()) {
      static std::atomic<uint64_t> instance_seq{0};
      cfg_.source_name =
          "cyber_clock_pub_" + std::to_string(getpid()) + "_" +
          std::to_string(instance_seq.fetch_add(1, std::memory_order_relaxed));
    }
    source_id_ = clock_sync_detail::Fnv1a32(cfg_.source_name);
    seq_.store(0, std::memory_order_relaxed);
    published_count_.store(0, std::memory_order_relaxed);
    last_sim_time_ns_.store(0, std::memory_order_relaxed);
    rate_scale_.store(cfg_.rate_scale, std::memory_order_relaxed);
    initialized_.store(true, std::memory_order_release);
    return true;
  }

  bool Publish(uint64_t sim_time_ns, bool seek_reset = false,
               bool paused = false, double override_rate = -1.0) {
    if (!initialized_.load(std::memory_order_acquire)) return false;

    std::string channel;
    transport::TransportBackendPtr backend;
    uint32_t source_id = 0;
    bool use_sim_flag = true;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      channel = cfg_.channel;
      backend = cfg_.backend;
      source_id = source_id_;
      use_sim_flag = cfg_.use_sim_flag;
    }

    double effective_rate = rate_scale_.load(std::memory_order_acquire);
    if (override_rate >= 0.0) {
      if (!std::isfinite(override_rate) || override_rate > kMaxClockRateScale) {
        return false;
      }
      effective_rate = override_rate;
    }

    ClockFrame frame;
    frame.sim_time_ns = sim_time_ns;
    frame.wall_publish_ns = clock_sync_detail::NowSystemNs();
    frame.seq = seq_.fetch_add(1, std::memory_order_relaxed) + 1;
    frame.rate_x1000 =
        paused ? 0ULL : clock_sync_detail::RateToMilli(effective_rate);
    frame.source_id = source_id;
    frame.flags = 0;
    if (use_sim_flag) frame.flags |= kClockFlagSimTime;
    if (paused) frame.flags |= kClockFlagPaused;
    if (seek_reset) frame.flags |= kClockFlagSeekReset;

    std::array<uint8_t, kClockFrameBytes> wire{};
    EncodeClockFrame(frame, &wire);

    transport::MessageInfo info;
    info.set_seq_num(frame.seq);
    bool ok = false;
    if (backend) {
      ok = backend->Publish(channel, wire.data(), wire.size(), info);
    } else {
      ok = transport::HybridTransportRouter::Global()->Publish(
          channel, wire.data(), wire.size(), info);
    }
    if (ok) {
      last_sim_time_ns_.store(sim_time_ns, std::memory_order_release);
      published_count_.fetch_add(1, std::memory_order_release);
    }
    return ok;
  }

  bool StartPeriodic(double hz, uint64_t initial_sim_ns,
                     double rate_scale = -1.0, std::string* error = nullptr) {
    if (!initialized_.load(std::memory_order_acquire)) {
      if (error) *error = "ClockPublisher not initialized";
      return false;
    }
    if (!std::isfinite(hz) || hz < kMinClockPublishHz ||
        hz > kMaxClockPublishHz) {
      if (error) {
        *error = "ClockPublisher periodic hz must be in [0.01, 10000]";
      }
      return false;
    }
    if (rate_scale != -1.0) {
      if (!std::isfinite(rate_scale) || rate_scale < kMinClockRateScale ||
          rate_scale > kMaxClockRateScale) {
        if (error) {
          *error = "ClockPublisher rate_scale must be in [0.001, 1e6]";
        }
        return false;
      }
      rate_scale_.store(rate_scale, std::memory_order_release);
    }

    std::lock_guard<std::mutex> life_lk(lifecycle_mtx_);
    StopPeriodicLocked();
    {
      std::lock_guard<std::mutex> lk(periodic_mtx_);
      periodic_stop_ = false;
      periodic_paused_ = false;
      periodic_dirty_ = false;
      periodic_anchor_sim_ns_ = initial_sim_ns;
      periodic_sim_ns_ = initial_sim_ns;
      periodic_anchor_mono_ns_ = clock_sync_detail::NowMonoNs();
      periodic_pending_seek_ = true;
    }

    const uint64_t period_ns = clock_sync_detail::HzToPeriodNs(hz);

    periodic_thread_ = std::thread([this, period_ns]() {
      while (true) {
        uint64_t emit_sim_ns = 0;
        bool emit_seek = false;
        bool emit_paused = false;
        double emit_rate = 1.0;
        {
          std::lock_guard<std::mutex> lk(periodic_mtx_);
          if (periodic_stop_) break;
          periodic_dirty_ = false;
          const uint64_t now_mono = clock_sync_detail::NowMonoNs();
          emit_paused = periodic_paused_;
          emit_rate = rate_scale_.load(std::memory_order_acquire);
          if (!periodic_paused_) {
            emit_sim_ns = ComputeSimNsLocked(now_mono, emit_rate);
            periodic_sim_ns_ = emit_sim_ns;
          } else {
            emit_sim_ns = periodic_sim_ns_;
          }
          emit_seek = periodic_pending_seek_;
          periodic_pending_seek_ = false;
        }

        (void)Publish(emit_sim_ns, emit_seek, emit_paused, emit_rate);

        std::unique_lock<std::mutex> lk(periodic_mtx_);
        periodic_cv_.wait_for(
            lk, std::chrono::nanoseconds(period_ns),
            [this]() { return periodic_stop_ || periodic_dirty_; });
        if (periodic_stop_) break;
      }
    });
    return true;
  }

  void StopPeriodic() {
    std::lock_guard<std::mutex> life_lk(lifecycle_mtx_);
    StopPeriodicLocked();
  }

  void Pause() {
    {
      std::lock_guard<std::mutex> lk(periodic_mtx_);
      if (!periodic_paused_) {
        ReanchorLocked(clock_sync_detail::NowMonoNs());
        periodic_paused_ = true;
        periodic_dirty_ = true;
      }
    }
    periodic_cv_.notify_all();
  }

  void Resume() {
    {
      std::lock_guard<std::mutex> lk(periodic_mtx_);
      if (periodic_paused_) {
        periodic_paused_ = false;
        periodic_anchor_sim_ns_ = periodic_sim_ns_;
        periodic_anchor_mono_ns_ = clock_sync_detail::NowMonoNs();
        periodic_dirty_ = true;
      }
    }
    periodic_cv_.notify_all();
  }

  void Seek(uint64_t sim_time_ns) {
    {
      std::lock_guard<std::mutex> lk(periodic_mtx_);
      periodic_anchor_sim_ns_ = sim_time_ns;
      periodic_sim_ns_ = sim_time_ns;
      periodic_anchor_mono_ns_ = clock_sync_detail::NowMonoNs();
      periodic_pending_seek_ = true;
      periodic_dirty_ = true;
    }
    periodic_cv_.notify_all();
  }

  void SetRate(double rate_scale) {
    if (!std::isfinite(rate_scale) || rate_scale < kMinClockRateScale ||
        rate_scale > kMaxClockRateScale) {
      return;
    }
    {
      std::lock_guard<std::mutex> lk(periodic_mtx_);
      if (!periodic_paused_) {
        ReanchorLocked(clock_sync_detail::NowMonoNs());
      }
      rate_scale_.store(rate_scale, std::memory_order_release);
      periodic_dirty_ = true;
    }
    periodic_cv_.notify_all();
  }

  uint64_t published_count() const {
    return published_count_.load(std::memory_order_acquire);
  }
  uint64_t last_sim_time_ns() const {
    return last_sim_time_ns_.load(std::memory_order_acquire);
  }
  uint32_t source_id() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return source_id_;
  }

 private:
  void StopPeriodicLocked() {
    {
      std::lock_guard<std::mutex> lk(periodic_mtx_);
      periodic_stop_ = true;
    }
    periodic_cv_.notify_all();
    if (periodic_thread_.joinable() &&
        periodic_thread_.get_id() != std::this_thread::get_id()) {
      periodic_thread_.join();
    }
  }

  uint64_t ComputeSimNsLocked(uint64_t now_mono, double rate) const {
    if (now_mono <= periodic_anchor_mono_ns_) {
      return periodic_anchor_sim_ns_;
    }
    const uint64_t delta_wall = now_mono - periodic_anchor_mono_ns_;
    const uint64_t delta_sim = clock_sync_detail::DoubleToUint64Sat(
        static_cast<double>(delta_wall) * rate);
    return clock_sync_detail::SaturatingAddU64(periodic_anchor_sim_ns_,
                                               delta_sim);
  }

  void ReanchorLocked(uint64_t now_mono) {
    const double rate = rate_scale_.load(std::memory_order_acquire);
    periodic_sim_ns_ = ComputeSimNsLocked(now_mono, rate);
    periodic_anchor_sim_ns_ = periodic_sim_ns_;
    periodic_anchor_mono_ns_ = now_mono;
  }

  std::mutex lifecycle_mtx_;
  mutable std::mutex mtx_;
  ClockPublisherConfig cfg_;
  uint32_t source_id_ = 0;
  std::atomic<bool> initialized_{false};
  std::atomic<uint64_t> seq_{0};
  std::atomic<uint64_t> published_count_{0};
  std::atomic<uint64_t> last_sim_time_ns_{0};
  std::atomic<double> rate_scale_{1.0};

  std::mutex periodic_mtx_;
  std::condition_variable periodic_cv_;
  bool periodic_stop_ = true;
  bool periodic_paused_ = false;
  bool periodic_dirty_ = false;
  bool periodic_pending_seek_ = false;
  uint64_t periodic_anchor_sim_ns_ = 0;
  uint64_t periodic_sim_ns_ = 0;
  uint64_t periodic_anchor_mono_ns_ = 0;
  std::thread periodic_thread_;
};

struct ClockSubscriberConfig {
  std::string channel = "/clock";
  bool drive_global_clock = true;
  bool restore_clock_mode_on_stop = true;
  bool enforce_monotonic = true;
  bool strict_single_source = false;
  uint32_t expected_source_id = 0;
  uint64_t stale_timeout_ms = 2000;
  double skew_ema_alpha = 0.2;
  transport::TransportBackendPtr backend;
};

struct ClockSyncStats {
  uint64_t received_frames = 0;
  uint64_t invalid_frames = 0;
  uint64_t out_of_order_dropped = 0;
  uint64_t seek_resets = 0;
  uint64_t source_switches = 0;
  uint64_t source_rejected = 0;
  uint64_t last_sim_time_ns = 0;
  uint64_t last_seq = 0;
  uint64_t last_rx_mono_ns = 0;
  uint32_t active_source_id = 0;
  double last_rate = 0.0;
  bool paused = false;
  bool stale = true;
  int64_t last_wall_skew_ns = 0;
  double ema_wall_skew_ns = 0.0;
  double drift_ppm = 0.0;
};

/**
 * @brief Zero-DDS distributed simulation clock subscriber.
 *
 * Subscribes via HybridTransportRouter::SubscribeScoped (multi-subscriber
 * safe) with shared_ptr state lifetime (zero callback UAF), enforces
 * monotonicity with seek/reset support, drives apollo::cyber::Clock in
 * MODE_MOCK with process-wide refcounted mode restoration, and computes wall
 * skew, drift (ppm), and staleness telemetry.
 */
class ClockSubscriber {
 public:
  ClockSubscriber() : state_(std::make_shared<SharedState>()) {}
  ~ClockSubscriber() { Stop(); }

  ClockSubscriber(const ClockSubscriber&) = delete;
  ClockSubscriber& operator=(const ClockSubscriber&) = delete;

  bool Start(const ClockSubscriberConfig& cfg,
             std::function<void(const ClockFrame&)> on_frame = nullptr,
             std::string* error = nullptr) {
    if (cfg.channel.empty()) {
      if (error) *error = "ClockSubscriber channel must not be empty";
      return false;
    }
    if (!std::isfinite(cfg.skew_ema_alpha) || cfg.skew_ema_alpha <= 0.0 ||
        cfg.skew_ema_alpha > 1.0) {
      if (error) *error = "ClockSubscriber skew_ema_alpha must be in (0, 1]";
      return false;
    }

    std::lock_guard<std::mutex> life_lk(life_mtx_);
    StopLocked();

    auto st = std::make_shared<SharedState>();
    st->cfg = cfg;
    st->on_frame = std::move(on_frame);
    st->running = true;
    if (cfg.drive_global_clock) {
      clock_sync_detail::GlobalMockClockLease::Acquire();
      st->holds_clock_lease = true;
    }

    {
      std::lock_guard<std::mutex> ptr_lk(state_ptr_mtx_);
      state_ = st;
    }

    auto cb = [st](const void* data, std::size_t size,
                   const transport::MessageInfo& /*info*/) {
      HandleWireFrame(st, data, size);
    };

    const transport::HybridTransportRouter::SubscriptionId sid =
        transport::HybridTransportRouter::Global()->SubscribeScoped(
            cfg.channel, std::move(cb), cfg.backend);
    if (sid == 0) {
      StopLocked();
      if (error) {
        *error = "ClockSubscriber failed to subscribe to channel: " +
                 cfg.channel;
      }
      return false;
    }

    sub_id_ = sid;
    return true;
  }

  void Stop() {
    std::lock_guard<std::mutex> life_lk(life_mtx_);
    StopLocked();
  }

  bool WaitForFirstTick(uint64_t timeout_ms) const {
    auto st = CurrentState();
    const int64_t clamped_ms = static_cast<int64_t>(std::min<uint64_t>(
        timeout_ms,
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));
    std::unique_lock<std::mutex> lk(st->mtx);
    return st->cv.wait_for(lk, std::chrono::milliseconds(clamped_ms),
                           [&st]() { return st->have_first_frame || !st->running; }) &&
           st->have_first_frame;
  }

  ClockSyncStats GetStats() const {
    auto st = CurrentState();
    std::lock_guard<std::mutex> lk(st->mtx);
    ClockSyncStats out = st->stats;
    if (!st->have_first_frame) {
      out.stale = true;
    } else if (st->cfg.stale_timeout_ms == 0) {
      out.stale = false;
    } else {
      const uint64_t now_mono = clock_sync_detail::NowMonoNs();
      const uint64_t age_ns =
          (now_mono >= out.last_rx_mono_ns) ? (now_mono - out.last_rx_mono_ns)
                                            : 0ULL;
      out.stale = (age_ns / 1000000ULL) > st->cfg.stale_timeout_ms;
    }
    return out;
  }

  std::string ExportPrometheus() const {
    const ClockSyncStats s = GetStats();
    std::ostringstream oss;
    oss << "# HELP cyber_v11_clock_sync_received_frames Total valid ZCK1 clock frames applied.\n"
        << "# TYPE cyber_v11_clock_sync_received_frames counter\n"
        << "cyber_v11_clock_sync_received_frames " << s.received_frames << "\n"
        << "# HELP cyber_v11_clock_sync_invalid_frames Total malformed or CRC-failed clock frames.\n"
        << "# TYPE cyber_v11_clock_sync_invalid_frames counter\n"
        << "cyber_v11_clock_sync_invalid_frames " << s.invalid_frames << "\n"
        << "# HELP cyber_v11_clock_sync_out_of_order_dropped Total backward clock frames dropped.\n"
        << "# TYPE cyber_v11_clock_sync_out_of_order_dropped counter\n"
        << "cyber_v11_clock_sync_out_of_order_dropped " << s.out_of_order_dropped << "\n"
        << "# HELP cyber_v11_clock_sync_seek_resets Total clock seek/loop reset events.\n"
        << "# TYPE cyber_v11_clock_sync_seek_resets counter\n"
        << "cyber_v11_clock_sync_seek_resets " << s.seek_resets << "\n"
        << "# HELP cyber_v11_clock_sync_wall_skew_ns EMA wall-clock skew in nanoseconds.\n"
        << "# TYPE cyber_v11_clock_sync_wall_skew_ns gauge\n"
        << "cyber_v11_clock_sync_wall_skew_ns " << s.ema_wall_skew_ns << "\n"
        << "# HELP cyber_v11_clock_sync_drift_ppm Measured simulation clock drift in ppm.\n"
        << "# TYPE cyber_v11_clock_sync_drift_ppm gauge\n"
        << "cyber_v11_clock_sync_drift_ppm " << s.drift_ppm << "\n"
        << "# HELP cyber_v11_clock_sync_stale 1 if clock is stale, 0 if fresh.\n"
        << "# TYPE cyber_v11_clock_sync_stale gauge\n"
        << "cyber_v11_clock_sync_stale " << (s.stale ? 1 : 0) << "\n";
    return oss.str();
  }

 private:
  struct SharedState {
    mutable std::mutex mtx;
    mutable std::condition_variable cv;
    ClockSubscriberConfig cfg;
    std::function<void(const ClockFrame&)> on_frame;
    ClockSyncStats stats;
    bool running = false;
    bool holds_clock_lease = false;
    bool have_first_frame = false;
    bool have_wall_skew = false;
    bool have_drift_anchor = false;
    uint64_t drift_anchor_sim_ns = 0;
    uint64_t drift_anchor_mono_ns = 0;
    uint64_t drift_anchor_rate_x1000 = 0;
  };

  std::shared_ptr<SharedState> CurrentState() const {
    std::lock_guard<std::mutex> lk(state_ptr_mtx_);
    return state_;
  }

  void StopLocked() {
    auto st = CurrentState();
    bool release_lease = false;
    bool restore_mode = false;
    {
      std::lock_guard<std::mutex> lk(st->mtx);
      st->running = false;
      st->on_frame = nullptr;
      if (st->holds_clock_lease) {
        release_lease = true;
        restore_mode = st->cfg.restore_clock_mode_on_stop;
        st->holds_clock_lease = false;
      }
    }
    const transport::HybridTransportRouter::SubscriptionId sid = sub_id_;
    sub_id_ = 0;
    // Unsubscribe outside st->mtx so in-flight callbacks never deadlock.
    if (sid != 0) {
      transport::HybridTransportRouter::Global()->UnsubscribeScoped(sid);
    }
    if (release_lease) {
      clock_sync_detail::GlobalMockClockLease::Release(restore_mode);
    }
    st->cv.notify_all();
  }

  static void HandleWireFrame(const std::shared_ptr<SharedState>& st,
                              const void* data, std::size_t size) {
    ClockFrame frame;
    if (!DecodeClockFrame(data, size, &frame)) {
      std::lock_guard<std::mutex> lk(st->mtx);
      if (!st->running) return;
      ++st->stats.invalid_frames;
      return;
    }

    const uint64_t now_mono = clock_sync_detail::NowMonoNs();
    const uint64_t now_wall = clock_sync_detail::NowSystemNs();

    std::function<void(const ClockFrame&)> user_cb;
    bool notify_first = false;
    {
      std::lock_guard<std::mutex> lk(st->mtx);
      if (!st->running) return;

      // 1. Source policy validation (non-mutating).
      if (st->cfg.expected_source_id != 0 &&
          frame.source_id != st->cfg.expected_source_id) {
        ++st->stats.source_rejected;
        return;
      }
      const bool source_changed =
          st->have_first_frame &&
          (frame.source_id != st->stats.active_source_id);
      if (source_changed && st->cfg.strict_single_source) {
        ++st->stats.source_rejected;
        return;
      }

      const bool is_seek = (frame.flags & kClockFlagSeekReset) != 0;
      const bool is_paused = (frame.flags & kClockFlagPaused) != 0;

      // 2. Monotonicity check BEFORE mutating source-switch or drift state.
      if (st->have_first_frame && st->cfg.enforce_monotonic && !is_seek &&
          frame.sim_time_ns < st->stats.last_sim_time_ns) {
        ++st->stats.out_of_order_dropped;
        return;
      }

      // 3. Commit accepted source switch / seek resets.
      if (source_changed) {
        ++st->stats.source_switches;
        st->have_drift_anchor = false;
        st->have_wall_skew = false;
      }
      if (is_seek) {
        ++st->stats.seek_resets;
        st->have_drift_anchor = false;
      }

      // 4. Signed wall skew: local_wall_ns - publisher_wall_ns.
      if (frame.wall_publish_ns > 0) {
        const int64_t skew_ns =
            (now_wall >= frame.wall_publish_ns)
                ? static_cast<int64_t>(std::min<uint64_t>(
                      now_wall - frame.wall_publish_ns,
                      static_cast<uint64_t>(
                          std::numeric_limits<int64_t>::max())))
                : -static_cast<int64_t>(std::min<uint64_t>(
                      frame.wall_publish_ns - now_wall,
                      static_cast<uint64_t>(
                          std::numeric_limits<int64_t>::max())));
        st->stats.last_wall_skew_ns = skew_ns;
        if (!st->have_wall_skew) {
          st->stats.ema_wall_skew_ns = static_cast<double>(skew_ns);
          st->have_wall_skew = true;
        } else {
          st->stats.ema_wall_skew_ns =
              st->cfg.skew_ema_alpha * static_cast<double>(skew_ns) +
              (1.0 - st->cfg.skew_ema_alpha) * st->stats.ema_wall_skew_ns;
        }
      }

      // 5. Drift telemetry (re-anchor on rate change, pause, seek, or source
      // switch).
      const double rate = static_cast<double>(frame.rate_x1000) / 1000.0;
      if (!is_paused && rate > 0.0) {
        if (!st->have_drift_anchor ||
            frame.rate_x1000 != st->drift_anchor_rate_x1000) {
          st->have_drift_anchor = true;
          st->drift_anchor_sim_ns = frame.sim_time_ns;
          st->drift_anchor_mono_ns = now_mono;
          st->drift_anchor_rate_x1000 = frame.rate_x1000;
        } else if (now_mono > st->drift_anchor_mono_ns &&
                   (now_mono - st->drift_anchor_mono_ns) > 5000000ULL &&
                   frame.sim_time_ns >= st->drift_anchor_sim_ns) {
          const double wall_dt =
              static_cast<double>(now_mono - st->drift_anchor_mono_ns);
          const double expected_sim_dt = wall_dt * rate;
          const double actual_sim_dt =
              static_cast<double>(frame.sim_time_ns - st->drift_anchor_sim_ns);
          if (expected_sim_dt > 0.0) {
            st->stats.drift_ppm =
                ((actual_sim_dt - expected_sim_dt) / expected_sim_dt) * 1e6;
          }
        }
      } else {
        st->have_drift_anchor = false;
      }

      if (st->cfg.drive_global_clock) {
        Clock::SetNow(Time(frame.sim_time_ns));
      }

      ++st->stats.received_frames;
      st->stats.last_sim_time_ns = frame.sim_time_ns;
      st->stats.last_seq = frame.seq;
      st->stats.last_rx_mono_ns = now_mono;
      st->stats.active_source_id = frame.source_id;
      st->stats.last_rate = rate;
      st->stats.paused = is_paused;
      st->stats.stale = false;
      if (!st->have_first_frame) {
        st->have_first_frame = true;
        notify_first = true;
      }
      user_cb = st->on_frame;
    }

    if (notify_first) {
      st->cv.notify_all();
    }
    if (user_cb) {
      user_cb(frame);
    }
  }

  std::mutex life_mtx_;
  mutable std::mutex state_ptr_mtx_;
  std::shared_ptr<SharedState> state_;
  transport::HybridTransportRouter::SubscriptionId sub_id_ = 0;
};

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TIME_V11_CLOCK_SYNC_H_
