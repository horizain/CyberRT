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

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <unistd.h>

#include "cyber/cyber.h"
#include "cyber/croutine/routine_factory.h"
#include "cyber/data/data_visitor.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/node.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/scheduler/scheduler.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

using Clock = std::chrono::steady_clock;
using RawMessage = message::RawMessage;

constexpr uint64_t kMagic = 0x314C5645444C5030ULL;
constexpr size_t kHeaderSize = 48;
constexpr size_t kProbeSize = 256;
constexpr size_t kMediumSize = 64u * 1024u;
constexpr size_t kBulkSize = 512u * 1024u;
constexpr uint32_t kProbePeriodMs = 20;
constexpr uint32_t kMediumPeriodMs = 500;
constexpr uint32_t kBulkPeriodMs = 2000;
constexpr uint32_t kClientDrainMs = 2000;
constexpr uint32_t kPeerDrainMs = 3000;
constexpr uint32_t kHandshakeTimeoutMs = 12000;
constexpr uint32_t kSlowCapacity = 64;
constexpr uint32_t kFastCapacity = 64;
constexpr size_t kOffsetKind = 8;
constexpr size_t kOffsetPhase = 9;
constexpr size_t kOffsetTotalSize = 12;
constexpr size_t kOffsetSeq = 16;
constexpr size_t kOffsetSendNs = 24;
constexpr size_t kOffsetSeed = 32;
constexpr size_t kOffsetChecksum = 40;

constexpr char kProbeCh[] = "/p0/probe";
constexpr char kEchoCh[] = "/p0/echo";
constexpr char kMediumCh[] = "/p0/medium";
constexpr char kBulkCh[] = "/p0/bulk";

enum PacketKind : uint8_t {
  kKindProbe = 1,
  kKindMedium = 2,
  kKindBulk = 3,
};

enum PacketPhase : uint8_t {
  kPhaseHandshake = 0,
  kPhaseWarmup = 1,
  kPhaseMeasure = 2,
};

struct PacketHeader {
  uint64_t seq = 0;
  uint64_t send_ns = 0;
  uint32_t seed = 0;
  uint32_t total_size = 0;
  uint8_t kind = 0;
  uint8_t phase = 0;
};

inline void PutU32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v >> 16);
  p[3] = static_cast<uint8_t>(v >> 24);
}

inline void PutU64(uint8_t* p, uint64_t v) {
  PutU32(p, static_cast<uint32_t>(v));
  PutU32(p + 4, static_cast<uint32_t>(v >> 32));
}

inline uint32_t GetU32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t GetU64(const uint8_t* p) {
  return static_cast<uint64_t>(GetU32(p)) |
         (static_cast<uint64_t>(GetU32(p + 4)) << 32);
}

inline uint64_t NowSteadyNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          Clock::now().time_since_epoch())
          .count());
}

uint64_t PacketChecksum(const uint8_t* p, size_t size) {
  uint64_t h = 1469598103934665603ULL;
  for (size_t i = 0; i < size; ++i) {
    if (i >= kOffsetChecksum && i < kOffsetChecksum + 8) continue;
    h ^= p[i];
    h *= 1099511628211ULL;
  }
  return h;
}

std::string MakePacket(size_t size, uint8_t kind, uint8_t phase, uint64_t seq,
                       uint64_t send_ns, uint32_t seed) {
  std::string out(size, '\0');
  auto* p = reinterpret_cast<uint8_t*>(out.data());
  PutU64(p, kMagic);
  p[kOffsetKind] = kind;
  p[kOffsetPhase] = phase;
  PutU32(p + kOffsetTotalSize, static_cast<uint32_t>(size));
  PutU64(p + kOffsetSeq, seq);
  PutU64(p + kOffsetSendNs, send_ns);
  PutU32(p + kOffsetSeed, seed);
  for (size_t i = kHeaderSize; i < size; ++i) {
    p[i] = static_cast<uint8_t>((seed + i * 131u + (seq * 17u)) & 0xffu);
  }
  PutU64(p + kOffsetChecksum, PacketChecksum(p, size));
  return out;
}

bool ValidatePacket(const void* data, size_t size, uint8_t expected_kind,
                    size_t expected_size, PacketHeader* out) {
  if (data == nullptr || size != expected_size || size < kHeaderSize) {
    return false;
  }
  const auto* p = static_cast<const uint8_t*>(data);
  if (GetU64(p) != kMagic || p[kOffsetKind] != expected_kind ||
      p[kOffsetPhase] > kPhaseMeasure ||
      GetU32(p + kOffsetTotalSize) != size ||
      GetU64(p + kOffsetChecksum) != PacketChecksum(p, size)) {
    return false;
  }
  if (out != nullptr) {
    out->seq = GetU64(p + kOffsetSeq);
    out->send_ns = GetU64(p + kOffsetSendNs);
    out->seed = GetU32(p + kOffsetSeed);
    out->total_size = GetU32(p + kOffsetTotalSize);
    out->kind = p[kOffsetKind];
    out->phase = p[kOffsetPhase];
  }
  return true;
}

uint32_t ExpectedProbeSeed(uint8_t phase, uint64_t seq) {
  if (phase == kPhaseHandshake) return 0x5a5a0000u;
  const uint32_t base =
      phase == kPhaseMeasure ? 0x90000000u : 0x80000000u;
  return base ^ (static_cast<uint32_t>(seq) * 2654435761u) ^
         (static_cast<uint32_t>(phase) << 16);
}

bool ValidateProbeHeader(const PacketHeader& hdr) {
  if (hdr.phase == kPhaseHandshake) {
    return hdr.seq == 0 && hdr.seed == ExpectedProbeSeed(hdr.phase, 0);
  }
  return hdr.seq > 0 && hdr.seed == ExpectedProbeSeed(hdr.phase, hdr.seq);
}

void UpdateMax(uint64_t* slot, uint64_t value) {
  if (value > *slot) *slot = value;
}

void UpdateMax(std::atomic<uint64_t>* slot, uint64_t value) {
  uint64_t cur = slot->load(std::memory_order_relaxed);
  while (value > cur &&
         !slot->compare_exchange_weak(cur, value, std::memory_order_relaxed)) {
  }
}

struct Config {
  bool peer = false;
  std::string plugin_path;
  std::string kv_config;
  int seconds = 0;
  transport::DeliveryMode mode = transport::DeliveryMode::kInline;
  std::string mode_name;
  uint32_t slow_ms = 0;
  uint32_t lifespan_ms = 0;
  int64_t receiver_minus_sender_ns = 0;
  uint32_t queue_ms = 0;
  uint32_t dag_stall_ms = 0;
};

bool ParseSigned(const char* s, int64_t* out) {
  if (s == nullptr || *s == '\0') return false;
  errno = 0;
  char* end = nullptr;
  const long long v = std::strtoll(s, &end, 10);
  if (errno == ERANGE || end == s || *end != '\0') return false;
  *out = static_cast<int64_t>(v);
  return true;
}

bool ParseRange(const char* s, int64_t lo, int64_t hi, int64_t* out) {
  if (!ParseSigned(s, out)) return false;
  return *out >= lo && *out <= hi;
}

void PrintUsage(const char* prog) {
  std::fprintf(
      stderr,
      "Usage: %s peer|client plugin_path kv_config seconds "
      "inline|isolated|latest|auto|dedicated slow_ms [lifespan_ms=0] "
      "[receiver_minus_sender_ns=0] [queue_ms=0] [dag_stall_ms=0]\n"
      "  auto: Reader defaults on both peer subscriptions (slow probe "
      "callback and fast component_input DataVisitor); no explicit mode/"
      "capacity/queue options. Nonzero lifespan_ms/queue_ms override TTL/"
      "queue age while keeping mode=auto.\n"
      "  dedicated: a dedicated fast component input and the isolated slow "
      "callback baseline. Both retain their explicit queue depths.\n"
      "  DAG expiry trigger: e.g. `peer ... 10 auto 60 0 0 0 500` and "
      "`client ... 10 auto 60 0 0 0 500` makes the first measured fast "
      "scheduled callback (phase=measure, seq=1) sleep once for dag_stall_ms "
      "before echo so later packets queued in the visitor expire.\n",
      prog);
}

bool ParseArgs(int argc, char** argv, Config* cfg) {
  if (argc < 7 || argc > 11) {
    PrintUsage(argv[0]);
    return false;
  }
  const std::string role = argv[1];
  if (role != "peer" && role != "client") {
    std::fprintf(stderr, "ERROR: role must be 'peer' or 'client'\n");
    return false;
  }
  cfg->peer = (role == "peer");
  cfg->plugin_path = argv[2];
  cfg->kv_config = argv[3];
  int64_t v = 0;
  if (!ParseRange(argv[4], 1, 86400, &v)) {
    std::fprintf(stderr, "ERROR: seconds must be in [1, 86400]\n");
    return false;
  }
  cfg->seconds = static_cast<int>(v);
  cfg->mode_name = argv[5];
  if (cfg->mode_name == "inline") {
    cfg->mode = transport::DeliveryMode::kInline;
  } else if (cfg->mode_name == "isolated") {
    cfg->mode = transport::DeliveryMode::kIsolated;
  } else if (cfg->mode_name == "latest") {
    cfg->mode = transport::DeliveryMode::kLatest;
  } else if (cfg->mode_name == "dedicated") {
    cfg->mode = transport::DeliveryMode::kDedicated;
  } else if (cfg->mode_name == "auto") {
    cfg->mode = transport::DeliveryMode::kAuto;
  } else {
    std::fprintf(stderr,
                 "ERROR: mode must be inline|isolated|latest|auto|dedicated\n");
    return false;
  }
  if (!ParseRange(argv[6], 0, 3600000, &v)) {
    std::fprintf(stderr, "ERROR: slow_ms must be in [0, 3600000]\n");
    return false;
  }
  cfg->slow_ms = static_cast<uint32_t>(v);
  if (argc >= 8) {
    if (!ParseRange(argv[7], 0, 3600000, &v)) {
      std::fprintf(stderr, "ERROR: lifespan_ms must be in [0, 3600000]\n");
      return false;
    }
    cfg->lifespan_ms = static_cast<uint32_t>(v);
  }
  if (argc >= 9) {
    if (!ParseSigned(argv[8], &cfg->receiver_minus_sender_ns)) {
      std::fprintf(stderr, "ERROR: invalid receiver_minus_sender_ns\n");
      return false;
    }
  }
  if (argc >= 10) {
    if (!ParseRange(argv[9], 0, 3600000, &v)) {
      std::fprintf(stderr, "ERROR: queue_ms must be in [0, 3600000]\n");
      return false;
    }
    cfg->queue_ms = static_cast<uint32_t>(v);
  }
  if (argc >= 11) {
    if (!ParseRange(argv[10], 0, 3600000, &v)) {
      std::fprintf(stderr, "ERROR: dag_stall_ms must be in [0, 3600000]\n");
      return false;
    }
    cfg->dag_stall_ms = static_cast<uint32_t>(v);
  }
  if (cfg->lifespan_ms == 0 && cfg->receiver_minus_sender_ns != 0) {
    std::fprintf(stderr,
                 "ERROR: receiver_minus_sender_ns requires lifespan_ms > 0\n");
    return false;
  }
  return true;
}

std::string PidSuffix() {
  return std::to_string(static_cast<long long>(::getpid()));
}

Clock::duration WarmupDuration(int seconds) {
  return std::chrono::milliseconds(200 * std::clamp(seconds, 1, 10));
}

// The last wake-up may already be past the end of the interval. Counting
// skipped ticks only inside the publish loop would lose that entire tail.
// An attempted write failure is a separate metric and is never a skip.
constexpr uint64_t Planned(int seconds, uint32_t period_ms) {
  return (static_cast<uint64_t>(seconds) * 1000 + period_ms - 1) / period_ms;
}

constexpr uint64_t Missed(uint64_t planned, uint64_t attempted) {
  return planned > attempted ? planned - attempted : 0;
}

static_assert(Planned(3, kBulkPeriodMs) == 2);
static_assert(Missed(Planned(1, kProbePeriodMs), 49) == 1);
static_assert(Missed(Planned(1, kProbePeriodMs), 0) == 50);
static_assert(Missed(Planned(1, kProbePeriodMs), 50) == 0);

// auto baseline: peer and client run with mode=auto and lifespan_ms=queue_ms=0,
// e.g. `peer ... 10 auto 60 0 0 0 0` and `client ... 10 auto 60 0 0 0 0`.
// Both peer probe subscriptions (slow callback reader and fast component_input
// DataVisitor) use Reader defaults with only stats attached; capacity and
// pending_queue_size stay at their defaults. Nonzero lifespan_ms/queue_ms
// args are allowed to exercise TTL/queue age on top of the auto policy.
// DAG expiry trigger: trailing dag_stall_ms > 0 (e.g. `auto 60 0 0 0 500`)
// sleeps once in the first measured fast scheduled callback (phase=measure,
// seq=1) before echo; later packets queued in the visitor expire in the DAG
// and show up as dag_expired / fast_missed_periods / client missing.
transport::DeliveryOptions BuildPeerDeliveryOptions(
    const Config& cfg, transport::DeliveryMode mode, uint32_t capacity,
    const std::shared_ptr<transport::DeliveryStats>& stats) {
  if (mode == transport::DeliveryMode::kAuto) {
    auto opts = transport::DeliveryOptions::ReaderDefaults();
    opts.stats = stats;
    if (cfg.lifespan_ms > 0) {
      opts.lifespan_ms = cfg.lifespan_ms;
      opts.future_tolerance_ms = 5;
      opts.source_clock_offset_ns = cfg.receiver_minus_sender_ns;
    }
    if (cfg.queue_ms > 0) opts.max_queue_age_ms = cfg.queue_ms;
    return opts;
  }
  transport::DeliveryOptions opts;
  opts.mode = mode;
  opts.capacity = capacity;
  opts.lifespan_ms = cfg.lifespan_ms;
  opts.max_queue_age_ms = cfg.queue_ms;
  opts.future_tolerance_ms = cfg.lifespan_ms > 0 ? 5 : 0;
  opts.source_clock_offset_ns = cfg.receiver_minus_sender_ns;
  opts.stats = stats;
  return opts;
}

bool WriteRaw(const std::shared_ptr<Writer<RawMessage>>& writer,
              std::string&& payload, uint64_t* elapsed_ns) {
  RawMessage msg;
  msg.message = std::move(payload);
  const auto t0 = Clock::now();
  const bool ok = writer->Write(msg);
  const auto t1 = Clock::now();
  const int64_t ns =
      std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
  *elapsed_ns = ns > 0 ? static_cast<uint64_t>(ns) : 0;
  return ok;
}

struct SleepGate {
  std::atomic<bool> stop{false};
};

void SleepSlow(uint32_t ms, const SleepGate* gate) {
  if (ms == 0) return;
  const auto deadline =
      Clock::now() + std::chrono::duration_cast<Clock::duration>(
                         std::chrono::milliseconds(ms));
  constexpr auto kSlice = std::chrono::milliseconds(10);
  while (!gate->stop.load(std::memory_order_acquire)) {
    const auto now = Clock::now();
    if (now >= deadline) return;
    const auto remain = deadline - now;
    std::this_thread::sleep_for(
        remain < Clock::duration(kSlice) ? remain : Clock::duration(kSlice));
  }
}

struct StatsSnapshot {
  uint64_t received = 0;
  uint64_t delivered = 0;
  uint64_t overflow = 0;
  uint64_t expired = 0;
  uint64_t dag_expired = 0;
  uint64_t invalid_time = 0;
  uint64_t oversize = 0;
  uint64_t cancelled = 0;
  uint64_t exceptions = 0;
  uint64_t pending = 0;
  uint64_t peak_pending = 0;
  uint64_t max_queue_ns = 0;
  uint64_t max_callback_ns = 0;
};

StatsSnapshot TakeStats(const std::shared_ptr<transport::DeliveryStats>& s) {
  StatsSnapshot out;
  if (!s) return out;
  out.received = s->received.load(std::memory_order_relaxed);
  out.delivered = s->delivered.load(std::memory_order_relaxed);
  out.overflow = s->overflow.load(std::memory_order_relaxed);
  out.expired = s->expired.load(std::memory_order_relaxed);
  out.dag_expired = s->dag_expired.load(std::memory_order_relaxed);
  out.invalid_time = s->invalid_time.load(std::memory_order_relaxed);
  out.oversize = s->oversize.load(std::memory_order_relaxed);
  out.cancelled = s->cancelled.load(std::memory_order_relaxed);
  out.exceptions = s->exceptions.load(std::memory_order_relaxed);
  out.pending = s->pending.load(std::memory_order_relaxed);
  out.peak_pending = s->peak_pending.load(std::memory_order_relaxed);
  out.max_queue_ns = s->max_queue_ns.load(std::memory_order_relaxed);
  out.max_callback_ns = s->max_callback_ns.load(std::memory_order_relaxed);
  return out;
}

void PrintStats(const char* reader, const StatsSnapshot& s) {
  std::printf(
      "STATS reader=%s received=%llu delivered=%llu overflow=%llu "
      "expired=%llu dag_expired=%llu invalid_time=%llu oversize=%llu "
      "cancelled=%llu exceptions=%llu pending=%llu peak_pending=%llu "
      "max_queue_ns=%llu max_callback_ns=%llu\n",
      reader, static_cast<unsigned long long>(s.received),
      static_cast<unsigned long long>(s.delivered),
      static_cast<unsigned long long>(s.overflow),
      static_cast<unsigned long long>(s.expired),
      static_cast<unsigned long long>(s.dag_expired),
      static_cast<unsigned long long>(s.invalid_time),
      static_cast<unsigned long long>(s.oversize),
      static_cast<unsigned long long>(s.cancelled),
      static_cast<unsigned long long>(s.exceptions),
      static_cast<unsigned long long>(s.pending),
      static_cast<unsigned long long>(s.peak_pending),
      static_cast<unsigned long long>(s.max_queue_ns),
      static_cast<unsigned long long>(s.max_callback_ns));
}

struct LoadTxStats {
  std::atomic<uint64_t> attempted{0};
  std::atomic<uint64_t> sent{0};
  std::atomic<uint64_t> fail{0};
  std::atomic<uint64_t> max_write_ns{0};
};

void RunLoadPublisher(const std::shared_ptr<Writer<RawMessage>>& writer,
                      uint8_t kind, size_t size, uint32_t period_ms,
                      uint32_t seed, Clock::time_point start,
                      Clock::time_point end, LoadTxStats* stats) {
  const auto period = std::chrono::milliseconds(period_ms);
  auto next = start;
  uint64_t seq = 1;
  while (next < end) {
    std::this_thread::sleep_until(next);
    auto now = Clock::now();
    if (now >= end) break;
    if (now >= next + period) {
      const auto skipped =
          static_cast<uint64_t>((now - next) / period);
      if (skipped > 0) {
        next += period * static_cast<Clock::duration::rep>(skipped);
        if (next >= end) break;
      }
    }
    std::string payload =
        MakePacket(size, kind, kPhaseMeasure, seq, NowSteadyNs(), seed);
    uint64_t write_ns = 0;
    const bool ok = WriteRaw(writer, std::move(payload), &write_ns);
    UpdateMax(&stats->max_write_ns, write_ns);
    stats->attempted.fetch_add(1, std::memory_order_relaxed);
    if (ok) {
      stats->sent.fetch_add(1, std::memory_order_relaxed);
    } else {
      stats->fail.fetch_add(1, std::memory_order_relaxed);
    }
    ++seq;
    next += period;
  }
}

struct RxTracker {
  struct Snapshot {
    uint64_t received = 0;
    uint64_t gaps = 0;
    uint64_t duplicates = 0;
    uint64_t bad = 0;
    uint64_t bytes = 0;
  };

  void OnPacket(uint8_t kind, size_t expected_size, const std::string& data) {
    PacketHeader hdr;
    const uint32_t expected_seed =
        kind == kKindMedium ? 0x11110000u : 0x22220000u;
    if (!ValidatePacket(data.data(), data.size(), kind, expected_size, &hdr) ||
        hdr.phase != kPhaseMeasure || hdr.seq == 0 ||
        hdr.seed != expected_seed) {
      std::lock_guard<std::mutex> lk(mtx_);
      ++bad_;
      return;
    }
    std::lock_guard<std::mutex> lk(mtx_);
    if (!seqs_.insert(hdr.seq).second) {
      ++duplicates_;
      return;
    }
    ++received_;
    bytes_ += data.size();
    if (hdr.seq > max_seq_) max_seq_ = hdr.seq;
  }

  Snapshot Get() const {
    std::lock_guard<std::mutex> lk(mtx_);
    Snapshot out;
    out.received = received_;
    out.gaps = max_seq_ > received_ ? max_seq_ - received_ : 0;
    out.duplicates = duplicates_;
    out.bad = bad_;
    out.bytes = bytes_;
    return out;
  }

 private:
  mutable std::mutex mtx_;
  std::unordered_set<uint64_t> seqs_;
  uint64_t received_ = 0;
  uint64_t max_seq_ = 0;
  uint64_t duplicates_ = 0;
  uint64_t bad_ = 0;
  uint64_t bytes_ = 0;
};

struct PeerState {
  std::mutex mtx;
  std::condition_variable cv;
  bool started = false;
  Clock::time_point start;

  std::atomic<uint64_t> fast_received{0};
  std::atomic<uint64_t> fast_invalid{0};
  std::atomic<uint64_t> fast_duplicates{0};
  std::atomic<uint64_t> fast_missed_periods{0};
  std::atomic<uint64_t> callback_gap_periods{0};
  std::atomic<uint64_t> echo_ok{0};
  std::atomic<uint64_t> echo_fail{0};
  std::atomic<uint64_t> slow_received{0};

  std::mutex fast_mtx;
  uint64_t last_warmup_seq = 0;
  uint64_t last_measure_seq = 0;
  uint64_t last_fast_cb_ns = 0;

  void TrackFastSeq(const PacketHeader& hdr) {
    if (hdr.phase == kPhaseHandshake) return;
    std::lock_guard<std::mutex> lk(fast_mtx);
    uint64_t& last =
        hdr.phase == kPhaseWarmup ? last_warmup_seq : last_measure_seq;
    if (hdr.seq <= last) {
      fast_duplicates.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    if (hdr.seq > last + 1) {
      fast_missed_periods.fetch_add(hdr.seq - last - 1,
                                    std::memory_order_relaxed);
    }
    last = hdr.seq;
  }

  void TrackFastScheduler(const PacketHeader& hdr) {
    const uint64_t now = NowSteadyNs();
    std::lock_guard<std::mutex> lk(fast_mtx);
    if (hdr.phase == kPhaseHandshake) {
      last_fast_cb_ns = 0;
      return;
    }
    if (last_fast_cb_ns != 0 && now > last_fast_cb_ns) {
      constexpr uint64_t kPeriodNs =
          static_cast<uint64_t>(kProbePeriodMs) * 1000000ULL;
      const uint64_t elapsed = now - last_fast_cb_ns;
      if (elapsed > kPeriodNs + kPeriodNs / 2) {
        const uint64_t missed =
            (elapsed + kPeriodNs / 2) / kPeriodNs - 1;
        callback_gap_periods.fetch_add(missed,
                                           std::memory_order_relaxed);
      }
    }
    last_fast_cb_ns = now;
  }

  void MarkStarted() {
    std::lock_guard<std::mutex> lk(mtx);
    if (started) return;
    started = true;
    start = Clock::now();
    cv.notify_all();
  }

  bool WaitStarted(Clock::duration timeout, Clock::time_point* out) {
    std::unique_lock<std::mutex> lk(mtx);
    if (!cv.wait_for(lk, timeout, [&] { return started; })) return false;
    if (out != nullptr) *out = start;
    return true;
  }
};

int RunPeer(const Config& cfg) {
  auto* sched = scheduler::Instance();
  auto gate = std::make_shared<SleepGate>();
  auto state = std::make_shared<PeerState>();
  auto stall_done = std::make_shared<std::atomic<bool>>(false);
  auto slow_stats = std::make_shared<transport::DeliveryStats>();
  auto fast_stats = std::make_shared<transport::DeliveryStats>();
  auto medium_rx = std::make_shared<RxTracker>();
  auto bulk_rx = std::make_shared<RxTracker>();

  const std::string suffix = PidSuffix();
  auto slow_node = CreateNode("delivery_peer_slow_" + suffix);
  auto fast_node = CreateNode("delivery_peer_fast_" + suffix);
  if (!slow_node || !fast_node) {
    std::fprintf(stderr, "ERROR: failed to create peer nodes\n");
    return 1;
  }

  // Keep the slow Reader identical to the isolated baseline. Only the fast
  // component's transport-to-visitor delivery gets a dedicated worker.
  const bool dedicated = cfg.mode == transport::DeliveryMode::kDedicated;
  const auto slow_mode =
      dedicated ? transport::DeliveryMode::kIsolated : cfg.mode;
  const auto slow_delivery = BuildPeerDeliveryOptions(
      cfg, slow_mode, kSlowCapacity, slow_stats);
  if (!slow_delivery.Valid()) {
    std::fprintf(stderr,
                 "ERROR: invalid slow delivery options for mode=%s queue_ms=%u\n",
                 cfg.mode_name.c_str(), cfg.queue_ms);
    return 1;
  }
  const transport::DeliveryMode fast_mode =
      (dedicated || cfg.mode == transport::DeliveryMode::kAuto)
          ? cfg.mode
          : transport::DeliveryMode::kIsolated;
  const auto fast_delivery = BuildPeerDeliveryOptions(
      cfg, fast_mode, kFastCapacity, fast_stats);
  if (!fast_delivery.Valid()) {
    std::fprintf(stderr, "ERROR: invalid fast delivery options\n");
    return 1;
  }

  ReaderConfig slow_cfg;
  slow_cfg.channel_name = kProbeCh;
  if (cfg.mode != transport::DeliveryMode::kAuto) {
    slow_cfg.pending_queue_size = kSlowCapacity;
  }
  slow_cfg.delivery = slow_delivery;
  std::shared_ptr<Reader<RawMessage>> slow_reader =
      slow_node->CreateReader<RawMessage>(
          slow_cfg, [state, gate, slow_ms = cfg.slow_ms](
                        const std::shared_ptr<RawMessage>& msg) {
            if (!msg) return;
            state->slow_received.fetch_add(1, std::memory_order_relaxed);
            PacketHeader hdr;
            const bool valid = ValidatePacket(msg->message.data(),
                                              msg->message.size(), kKindProbe,
                                              kProbeSize, &hdr);
            if (valid && hdr.phase == kPhaseHandshake) return;
            SleepSlow(slow_ms, gate.get());
          });
  if (!slow_reader) {
    std::fprintf(stderr, "ERROR: failed to create slow probe reader\n");
    return 1;
  }

  std::shared_ptr<Writer<RawMessage>> echo_writer;
  std::shared_ptr<Reader<RawMessage>> fast_reader;
  std::shared_ptr<data::DataVisitor<RawMessage>> fast_visitor;
  std::string fast_task_name;
  bool fast_task_created = false;

  auto shutdown = [&]() {
    gate->stop.store(true, std::memory_order_release);
    if (fast_reader) fast_reader->Shutdown();
    if (fast_task_created) {
      sched->RemoveTask(fast_task_name);
      fast_task_created = false;
    }
    fast_visitor.reset();
    if (echo_writer) echo_writer->Shutdown();
    if (slow_reader) slow_reader->Shutdown();
  };

  ReaderConfig fast_cfg;
  fast_cfg.channel_name = kProbeCh;
  // Non-auto modes keep the explicit fast queue depth baseline. For auto,
  // dag_stall_ms > 0 is a fault-injection case that needs a deeper visitor
  // (kFastCapacity) so stalled later samples queue and expire instead of a
  // default pending queue of 1 overwriting everything. Without a stall auto
  // keeps the normal default pending queue.
  if (cfg.mode != transport::DeliveryMode::kAuto || cfg.dag_stall_ms > 0) {
    fast_cfg.pending_queue_size = kFastCapacity;
  }
  fast_cfg.component_input = true;
  fast_cfg.delivery = fast_delivery;
  fast_reader = fast_node->CreateReader<RawMessage>(fast_cfg);
  if (!fast_reader) {
    std::fprintf(stderr, "ERROR: failed to prepare fast component reader\n");
    shutdown();
    return 1;
  }
  echo_writer = fast_node->CreateWriter<RawMessage>(kEchoCh);
  if (!echo_writer) {
    std::fprintf(stderr, "ERROR: failed to create echo writer on %s\n",
                 kEchoCh);
    shutdown();
    return 1;
  }
  if (cfg.mode == transport::DeliveryMode::kAuto) {
    fast_visitor = std::make_shared<data::DataVisitor<RawMessage>>(
        fast_reader->DispatchId(), fast_reader->PendingQueueSize(),
        fast_delivery);
  } else {
    fast_visitor = std::make_shared<data::DataVisitor<RawMessage>>(
        fast_reader->DispatchId(), fast_reader->PendingQueueSize());
  }
  croutine::RoutineFactory factory =
      croutine::CreateRoutineFactory<RawMessage>(
          [state, echo_writer, stall_done, dag_stall_ms = cfg.dag_stall_ms](
              const std::shared_ptr<RawMessage>& msg) {
            if (!msg) return;
            state->fast_received.fetch_add(1, std::memory_order_relaxed);
            PacketHeader hdr;
            if (!ValidatePacket(msg->message.data(), msg->message.size(),
                                kKindProbe, kProbeSize, &hdr) ||
                !ValidateProbeHeader(hdr)) {
              state->fast_invalid.fetch_add(1, std::memory_order_relaxed);
              return;
            }
            if (hdr.phase == kPhaseHandshake) state->MarkStarted();
            state->TrackFastSeq(hdr);
            state->TrackFastScheduler(hdr);
            if (dag_stall_ms > 0 && hdr.phase == kPhaseMeasure &&
                !stall_done->exchange(true, std::memory_order_acq_rel)) {
              std::this_thread::sleep_for(
                  std::chrono::milliseconds(dag_stall_ms));
            }
            uint64_t write_ns = 0;
            const bool ok = WriteRaw(echo_writer, std::string(msg->message),
                                     &write_ns);
            if (ok) {
              state->echo_ok.fetch_add(1, std::memory_order_relaxed);
            } else {
              state->echo_fail.fetch_add(1, std::memory_order_relaxed);
            }
          },
          fast_visitor);
  fast_task_name = "delivery_stress_fast_" + suffix;
  if (!sched->CreateTask(factory, fast_task_name)) {
    std::fprintf(stderr, "ERROR: failed to create fast scheduler task\n");
    shutdown();
    return 1;
  }
  fast_task_created = true;
  if (!fast_reader->Init()) {
    std::fprintf(stderr, "ERROR: failed to initialize fast component reader\n");
    shutdown();
    return 1;
  }

  ReaderConfig medium_cfg;
  medium_cfg.channel_name = kMediumCh;
  medium_cfg.pending_queue_size = 8;
  auto medium_reader = slow_node->CreateReader<RawMessage>(
      medium_cfg, [medium_rx](const std::shared_ptr<RawMessage>& msg) {
        if (msg) medium_rx->OnPacket(kKindMedium, kMediumSize, msg->message);
      });
  ReaderConfig bulk_cfg;
  bulk_cfg.channel_name = kBulkCh;
  bulk_cfg.pending_queue_size = 8;
  auto bulk_reader = slow_node->CreateReader<RawMessage>(
      bulk_cfg, [bulk_rx](const std::shared_ptr<RawMessage>& msg) {
        if (msg) bulk_rx->OnPacket(kKindBulk, kBulkSize, msg->message);
      });
  if (!medium_reader || !bulk_reader) {
    std::fprintf(stderr, "ERROR: failed to create peer load readers\n");
    if (medium_reader) medium_reader->Shutdown();
    if (bulk_reader) bulk_reader->Shutdown();
    shutdown();
    return 1;
  }

  Clock::time_point start;
  if (!state->WaitStarted(
          std::chrono::milliseconds(kHandshakeTimeoutMs), &start)) {
    std::fprintf(stderr,
                 "ERROR: peer readiness timeout: no handshake probe on %s "
                 "within %u ms\n",
                 kProbeCh, kHandshakeTimeoutMs);
    medium_reader->Shutdown();
    bulk_reader->Shutdown();
    shutdown();
    return 1;
  }

  const auto warmup = WarmupDuration(cfg.seconds);
  const auto end = start + warmup + std::chrono::seconds(cfg.seconds) +
                   std::chrono::milliseconds(kPeerDrainMs);
  if (Clock::now() < end) std::this_thread::sleep_until(end);

  medium_reader->Shutdown();
  bulk_reader->Shutdown();
  shutdown();

  const auto medium_snap = medium_rx->Get();
  const auto bulk_snap = bulk_rx->Get();
  const auto slow_snap = TakeStats(slow_stats);
  const auto fast_snap = TakeStats(fast_stats);
  const uint64_t fast_received =
      state->fast_received.load(std::memory_order_relaxed);
  const uint64_t fast_invalid =
      state->fast_invalid.load(std::memory_order_relaxed);
  const uint64_t fast_duplicates =
      state->fast_duplicates.load(std::memory_order_relaxed);
  const uint64_t fast_missed_periods =
      state->fast_missed_periods.load(std::memory_order_relaxed);
  const uint64_t callback_gap_periods =
      state->callback_gap_periods.load(std::memory_order_relaxed);
  const uint64_t echo_ok = state->echo_ok.load(std::memory_order_relaxed);
  const uint64_t echo_fail = state->echo_fail.load(std::memory_order_relaxed);
  const uint64_t slow_received =
      state->slow_received.load(std::memory_order_relaxed);

  std::vector<std::string> fails;
  auto check = [&fails](bool bad, const char* name) {
    if (bad) fails.emplace_back(name);
  };
  check(fast_invalid > 0, "fast_probe_invalid");
  check(fast_duplicates > 0, "fast_probe_duplicates");
  check(fast_missed_periods > 0, "fast_missed_periods");
  check(echo_fail > 0, "echo_write_fail");
  check(echo_ok == 0, "echo_zero");
  check(medium_snap.bad > 0, "medium_bad");
  check(medium_snap.duplicates > 0, "medium_duplicates");
  check(medium_snap.gaps > 0, "medium_gaps");
  const uint64_t expected_medium =
      Planned(cfg.seconds, kMediumPeriodMs);
  check(medium_snap.received != expected_medium, "medium_missing");
  check(bulk_snap.bad > 0, "bulk_bad");
  check(bulk_snap.duplicates > 0, "bulk_duplicates");
  check(bulk_snap.gaps > 0, "bulk_gaps");
  const uint64_t expected_bulk =
      Planned(cfg.seconds, kBulkPeriodMs);
  check(bulk_snap.received != expected_bulk, "bulk_missing");

  std::printf(
      "ROLE=peer status=%s mode=%s seconds=%d slow_ms=%u lifespan_ms=%u "
      "offset_ns=%lld queue_ms=%u dag_stall_ms=%u warmup_ms=%.0f workers=%llu\n",
      fails.empty() ? "ok" : "FAIL", cfg.mode_name.c_str(), cfg.seconds,
      cfg.slow_ms, cfg.lifespan_ms,
      static_cast<long long>(cfg.receiver_minus_sender_ns), cfg.queue_ms,
      cfg.dag_stall_ms,
      std::chrono::duration<double, std::milli>(warmup).count(),
      static_cast<unsigned long long>(
          transport::SubscriptionDelivery::WorkerCount()));
  PrintStats("fast", fast_snap);
  PrintStats("slow", slow_snap);
  std::printf(
      "PROBE role=peer fast_received=%llu fast_invalid=%llu echo_ok=%llu "
      "echo_fail=%llu slow_received=%llu fast_duplicates=%llu "
      "missed_periods=%llu callback_gap_periods=%llu\n",
      static_cast<unsigned long long>(fast_received),
      static_cast<unsigned long long>(fast_invalid),
      static_cast<unsigned long long>(echo_ok),
      static_cast<unsigned long long>(echo_fail),
      static_cast<unsigned long long>(slow_received),
      static_cast<unsigned long long>(fast_duplicates),
      static_cast<unsigned long long>(fast_missed_periods),
      static_cast<unsigned long long>(callback_gap_periods));
  std::printf(
      "LOAD role=peer channel=%s size=%zu received=%llu gaps=%llu "
      "duplicates=%llu bad=%llu bytes=%llu\n",
      kMediumCh, kMediumSize, static_cast<unsigned long long>(medium_snap.received),
      static_cast<unsigned long long>(medium_snap.gaps),
      static_cast<unsigned long long>(medium_snap.duplicates),
      static_cast<unsigned long long>(medium_snap.bad),
      static_cast<unsigned long long>(medium_snap.bytes));
  std::printf(
      "LOAD role=peer channel=%s size=%zu received=%llu gaps=%llu "
      "duplicates=%llu bad=%llu bytes=%llu\n",
      kBulkCh, kBulkSize, static_cast<unsigned long long>(bulk_snap.received),
      static_cast<unsigned long long>(bulk_snap.gaps),
      static_cast<unsigned long long>(bulk_snap.duplicates),
      static_cast<unsigned long long>(bulk_snap.bad),
      static_cast<unsigned long long>(bulk_snap.bytes));
  if (!fails.empty()) {
    std::printf("FAILURES role=peer");
    for (const auto& f : fails) std::printf(" %s", f.c_str());
    std::printf("\n");
  }
  return fails.empty() ? 0 : 1;
}

struct ExpectedProbe {
  uint64_t send_ns = 0;
  uint32_t seed = 0;
  uint64_t checksum = 0;
};

struct ClientState {
  std::mutex mtx;
  std::condition_variable cv;
  bool handshake = false;
  uint64_t warmup_received = 0;
  uint64_t received = 0;
  uint64_t duplicates = 0;
  uint64_t bad = 0;
  uint64_t mismatched = 0;
  std::unordered_set<uint64_t> seen;
  std::unordered_map<uint64_t, ExpectedProbe> pending;
  std::vector<uint64_t> rtts;
};

void OnClientEcho(ClientState* st, const void* data, size_t size) {
  const uint64_t now = NowSteadyNs();
  PacketHeader hdr;
  if (!ValidatePacket(data, size, kKindProbe, kProbeSize, &hdr) ||
      !ValidateProbeHeader(hdr)) {
    std::lock_guard<std::mutex> lk(st->mtx);
    ++st->bad;
    return;
  }
  if (hdr.phase == kPhaseHandshake) {
    std::lock_guard<std::mutex> lk(st->mtx);
    if (hdr.seq != 0 ||
        hdr.seed != ExpectedProbeSeed(kPhaseHandshake, 0)) {
      ++st->bad;
      return;
    }
    if (!st->handshake) {
      st->handshake = true;
      st->cv.notify_all();
    }
    return;
  }
  if (hdr.phase == kPhaseWarmup) {
    std::lock_guard<std::mutex> lk(st->mtx);
    ++st->warmup_received;
    return;
  }
  std::lock_guard<std::mutex> lk(st->mtx);
  if (hdr.seq == 0) {
    ++st->bad;
    return;
  }
  if (st->seen.find(hdr.seq) != st->seen.end()) {
    ++st->duplicates;
    return;
  }
  const auto it = st->pending.find(hdr.seq);
  const uint64_t checksum =
      GetU64(static_cast<const uint8_t*>(data) + kOffsetChecksum);
  if (it == st->pending.end() || it->second.send_ns != hdr.send_ns ||
      it->second.seed != hdr.seed || it->second.checksum != checksum) {
    ++st->mismatched;
    return;
  }
  st->pending.erase(it);
  st->seen.insert(hdr.seq);
  ++st->received;
  const uint64_t rtt = now >= hdr.send_ns ? now - hdr.send_ns : 0;
  st->rtts.push_back(rtt);
}

uint64_t PercentileNs(std::vector<uint64_t> v, int p) {
  if (v.empty()) return 0;
  std::sort(v.begin(), v.end());
  size_t idx =
      (v.size() * static_cast<size_t>(p) + 99) / 100;  // nearest-rank.
  if (idx > 0) --idx;
  if (idx >= v.size()) idx = v.size() - 1;
  return v[idx];
}

int RunClient(const Config& cfg) {
  auto state = std::make_shared<ClientState>();
  auto medium_tx = std::make_shared<LoadTxStats>();
  auto bulk_tx = std::make_shared<LoadTxStats>();

  auto client_node = CreateNode("delivery_client_" + PidSuffix());
  if (!client_node) {
    std::fprintf(stderr, "ERROR: failed to create client node\n");
    return 1;
  }

  ReaderConfig echo_cfg;
  echo_cfg.channel_name = kEchoCh;
  echo_cfg.pending_queue_size = 256;
  auto echo_reader = client_node->CreateReader<RawMessage>(
      echo_cfg,
      [state](const std::shared_ptr<RawMessage>& msg) {
        if (msg) OnClientEcho(state.get(), msg->message.data(),
                              msg->message.size());
      });
  if (!echo_reader) {
    std::fprintf(stderr, "ERROR: failed to create client echo reader\n");
    return 1;
  }
  auto probe_writer = client_node->CreateWriter<RawMessage>(kProbeCh);
  auto medium_writer = client_node->CreateWriter<RawMessage>(kMediumCh);
  auto bulk_writer = client_node->CreateWriter<RawMessage>(kBulkCh);
  if (!probe_writer || !medium_writer || !bulk_writer) {
    std::fprintf(stderr, "ERROR: failed to create client writers\n");
    if (echo_reader) echo_reader->Shutdown();
    return 1;
  }

  uint64_t probe_write_max_ns = 0;
  uint64_t hs_attempts = 0;
  const auto hs_deadline =
      Clock::now() + std::chrono::milliseconds(kHandshakeTimeoutMs);
  auto send_handshake = [&]() -> bool {
    std::string payload =
        MakePacket(kProbeSize, kKindProbe, kPhaseHandshake, 0, NowSteadyNs(),
                   0x5a5a0000u);
    uint64_t ns = 0;
    const bool ok = WriteRaw(probe_writer, std::move(payload), &ns);
    UpdateMax(&probe_write_max_ns, ns);
    ++hs_attempts;
    return ok;
  };
  while (true) {
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      if (state->handshake) break;
    }
    const auto now = Clock::now();
    if (now >= hs_deadline) break;
    (void)send_handshake();
    const auto wait_for = std::min(
        Clock::duration(std::chrono::milliseconds(100)), hs_deadline - now);
    std::unique_lock<std::mutex> lk(state->mtx);
    if (state->cv.wait_for(lk, wait_for, [&] { return state->handshake; })) {
      break;
    }
  }
  {
    std::lock_guard<std::mutex> lk(state->mtx);
    if (!state->handshake) {
      std::fprintf(stderr,
                   "ERROR: readiness handshake timed out after %u ms on "
                   "%s/%s (attempts=%llu)\n",
                   kHandshakeTimeoutMs, kProbeCh, kEchoCh,
                   static_cast<unsigned long long>(hs_attempts));
      echo_reader->Shutdown();
      probe_writer->Shutdown();
      medium_writer->Shutdown();
      bulk_writer->Shutdown();
      return 1;
    }
  }

  const auto t0 = Clock::now();
  const auto warmup = WarmupDuration(cfg.seconds);
  const auto meas_start = t0 + warmup;
  const auto meas_end = meas_start + std::chrono::seconds(cfg.seconds);

  std::thread medium_thread(
      RunLoadPublisher, medium_writer, kKindMedium, kMediumSize,
      kMediumPeriodMs, 0x11110000u, meas_start, meas_end, medium_tx.get());
  std::thread bulk_thread(RunLoadPublisher, bulk_writer, kKindBulk, kBulkSize,
                          kBulkPeriodMs, 0x22220000u, meas_start, meas_end,
                          bulk_tx.get());

  const auto period = std::chrono::milliseconds(kProbePeriodMs);
  auto next = t0;
  uint64_t warmup_seq = 0;
  uint64_t measure_seq = 0;
  uint64_t measure_attempts = 0;
  uint64_t measure_sent = 0;
  uint64_t measure_fail = 0;

  while (true) {
    if (next >= meas_end) break;
    const auto before = Clock::now();
    if (before < next) std::this_thread::sleep_until(next);
    auto now = Clock::now();
    if (now >= meas_end) break;
    if (now >= next + period) {
      const auto skipped =
          static_cast<uint64_t>((now - next) / period);
      if (skipped > 0) {
        next += period * static_cast<Clock::duration::rep>(skipped);
        if (next >= meas_end) break;
        now = Clock::now();
      }
    }
    const bool measure = next >= meas_start;
    const uint8_t phase = measure ? kPhaseMeasure : kPhaseWarmup;
    const uint64_t seq = measure ? ++measure_seq : ++warmup_seq;
    const uint32_t seed =
        static_cast<uint32_t>((measure ? 0x90000000u : 0x80000000u) ^
                              (seq * 2654435761u) ^ (phase << 16));
    const uint64_t send_ns = NowSteadyNs();
    std::string payload =
        MakePacket(kProbeSize, kKindProbe, phase, seq, send_ns, seed);
    const uint64_t packet_checksum =
        GetU64(reinterpret_cast<const uint8_t*>(payload.data()) +
               kOffsetChecksum);
    if (measure) {
      std::lock_guard<std::mutex> lk(state->mtx);
      state->pending[seq] = ExpectedProbe{send_ns, seed, packet_checksum};
    }
    uint64_t write_ns = 0;
    const bool ok = WriteRaw(probe_writer, std::move(payload), &write_ns);
    UpdateMax(&probe_write_max_ns, write_ns);
    if (measure) {
      if (!ok) {
        std::lock_guard<std::mutex> lk(state->mtx);
        const auto it = state->pending.find(seq);
        if (it != state->pending.end() && it->second.send_ns == send_ns) {
          state->pending.erase(it);
        }
      }
      ++measure_attempts;
      if (ok) {
        ++measure_sent;
      } else {
        ++measure_fail;
      }
    }
    next += period;
  }
  medium_thread.join();
  bulk_thread.join();

  const auto drain_end = meas_end + std::chrono::milliseconds(kClientDrainMs);
  if (Clock::now() < drain_end) std::this_thread::sleep_until(drain_end);

  echo_reader->Shutdown();
  probe_writer->Shutdown();
  medium_writer->Shutdown();
  bulk_writer->Shutdown();

  uint64_t warmup_received = 0;
  uint64_t received = 0;
  uint64_t duplicates = 0;
  uint64_t bad = 0;
  uint64_t mismatched = 0;
  std::vector<uint64_t> rtts;
  {
    std::lock_guard<std::mutex> lk(state->mtx);
    warmup_received = state->warmup_received;
    received = state->received;
    duplicates = state->duplicates;
    bad = state->bad;
    mismatched = state->mismatched;
    rtts = state->rtts;
  }
  const uint64_t missing = measure_sent > received ? measure_sent - received : 0;
  const uint64_t rtt_p50 = PercentileNs(rtts, 50);
  const uint64_t rtt_p95 = PercentileNs(rtts, 95);
  const uint64_t rtt_p99 = PercentileNs(rtts, 99);
  const uint64_t rtt_max =
      rtts.empty() ? 0 : *std::max_element(rtts.begin(), rtts.end());
  const auto expected = Planned(cfg.seconds, kProbePeriodMs);
  const auto missed_periods = Missed(expected, measure_attempts);
  const auto medium_attempts = medium_tx->attempted.load(std::memory_order_relaxed);
  const auto bulk_attempts = bulk_tx->attempted.load(std::memory_order_relaxed);
  const auto medium_sent = medium_tx->sent.load(std::memory_order_relaxed);
  const auto medium_fail = medium_tx->fail.load(std::memory_order_relaxed);
  const auto medium_missed =
      Missed(Planned(cfg.seconds, kMediumPeriodMs), medium_attempts);
  const auto bulk_sent = bulk_tx->sent.load(std::memory_order_relaxed);
  const auto bulk_fail = bulk_tx->fail.load(std::memory_order_relaxed);
  const auto bulk_missed =
      Missed(Planned(cfg.seconds, kBulkPeriodMs), bulk_attempts);

  std::vector<std::string> fails;
  auto check = [&fails](bool is_bad, const char* name) {
    if (is_bad) fails.emplace_back(name);
  };
  check(measure_attempts > expected ||
            medium_attempts > Planned(cfg.seconds, kMediumPeriodMs) ||
            bulk_attempts > Planned(cfg.seconds, kBulkPeriodMs),
        "extra_attempts");
  check(measure_attempts == 0, "probe_not_sent");
  check(measure_fail > 0, "probe_write_fail");
  check(received == 0, "probe_zero_replies");
  check(bad > 0, "probe_bad");
  check(duplicates > 0, "probe_duplicates");
  check(mismatched > 0, "probe_mismatched");
  check(missing > 0, "probe_missing");
  check(missed_periods > 0, "probe_missed_periods");
  check(medium_fail > 0, "medium_write_fail");
  check(medium_sent == 0, "medium_missing");
  check(medium_missed > 0, "medium_scheduler_missed");
  check(bulk_fail > 0, "bulk_write_fail");
  check(bulk_sent == 0, "bulk_missing");
  check(bulk_missed > 0, "bulk_scheduler_missed");

  std::printf(
      "ROLE=client status=%s mode=%s seconds=%d slow_ms=%u lifespan_ms=%u "
      "offset_ns=%lld queue_ms=%u dag_stall_ms=%u warmup_ms=%.0f workers=%llu\n",
      fails.empty() ? "ok" : "FAIL", cfg.mode_name.c_str(), cfg.seconds,
      cfg.slow_ms, cfg.lifespan_ms,
      static_cast<long long>(cfg.receiver_minus_sender_ns), cfg.queue_ms,
      cfg.dag_stall_ms,
      std::chrono::duration<double, std::milli>(warmup).count(),
      static_cast<unsigned long long>(
          transport::SubscriptionDelivery::WorkerCount()));
  std::printf(
      "PROBE sent=%llu attempts=%llu fail=%llu received=%llu missing=%llu "
      "duplicates=%llu bad=%llu mismatched=%llu missed_periods=%llu "
      "write_max_ns=%llu hs_attempts=%llu warmup_received=%llu expected=%llu\n",
      static_cast<unsigned long long>(measure_sent),
      static_cast<unsigned long long>(measure_attempts),
      static_cast<unsigned long long>(measure_fail),
      static_cast<unsigned long long>(received),
      static_cast<unsigned long long>(missing),
      static_cast<unsigned long long>(duplicates),
      static_cast<unsigned long long>(bad),
      static_cast<unsigned long long>(mismatched),
      static_cast<unsigned long long>(missed_periods),
      static_cast<unsigned long long>(probe_write_max_ns),
      static_cast<unsigned long long>(hs_attempts),
      static_cast<unsigned long long>(warmup_received),
      static_cast<unsigned long long>(expected));
  std::printf(
      "RTT samples=%zu p50_ns=%llu p95_ns=%llu p99_ns=%llu max_ns=%llu\n",
      rtts.size(), static_cast<unsigned long long>(rtt_p50),
      static_cast<unsigned long long>(rtt_p95),
      static_cast<unsigned long long>(rtt_p99),
      static_cast<unsigned long long>(rtt_max));
  std::printf(
      "LOAD role=client channel=%s size=%zu attempted=%llu sent=%llu fail=%llu "
      "missed_periods=%llu write_max_ns=%llu\n",
      kMediumCh, kMediumSize,
      static_cast<unsigned long long>(medium_attempts),
      static_cast<unsigned long long>(medium_sent),
      static_cast<unsigned long long>(medium_fail),
      static_cast<unsigned long long>(medium_missed),
      static_cast<unsigned long long>(
          medium_tx->max_write_ns.load(std::memory_order_relaxed)));
  std::printf(
      "LOAD role=client channel=%s size=%zu attempted=%llu sent=%llu fail=%llu "
      "missed_periods=%llu write_max_ns=%llu\n",
      kBulkCh, kBulkSize,
      static_cast<unsigned long long>(bulk_attempts),
      static_cast<unsigned long long>(bulk_sent),
      static_cast<unsigned long long>(bulk_fail),
      static_cast<unsigned long long>(bulk_missed),
      static_cast<unsigned long long>(
          bulk_tx->max_write_ns.load(std::memory_order_relaxed)));
  if (!fails.empty()) {
    std::printf("FAILURES role=client");
    for (const auto& f : fails) std::printf(" %s", f.c_str());
    std::printf("\n");
  }
  return fails.empty() ? 0 : 1;
}

}  // namespace

}  // namespace cyber
}  // namespace apollo

int main(int argc, char** argv) {
  apollo::cyber::Config cfg;
  if (!apollo::cyber::ParseArgs(argc, argv, &cfg)) {
    return 2;
  }
  if (!apollo::cyber::Init(argv[0])) {
    std::fprintf(stderr, "ERROR: Cyber Init failed\n");
    return 1;
  }
  auto* registry = apollo::cyber::transport::TransportRegistry::Instance();
  std::string loaded_name;
  if (!registry->LoadPlugin(cfg.plugin_path, &loaded_name)) {
    std::fprintf(stderr, "ERROR: failed to load plugin '%s'\n",
                 cfg.plugin_path.c_str());
    apollo::cyber::Clear();
    return 1;
  }
  auto backend = registry->GetBackend(loaded_name);
  if (!backend) {
    std::fprintf(stderr, "ERROR: plugin '%s' registered no backend\n",
                 loaded_name.c_str());
    apollo::cyber::Clear();
    return 1;
  }
  if (!backend->Init(cfg.kv_config)) {
    std::fprintf(stderr, "ERROR: backend Init failed for '%s'\n",
                 loaded_name.c_str());
    apollo::cyber::Clear();
    return 1;
  }
  auto* router = apollo::cyber::transport::HybridTransportRouter::Global();
  router->EnsureEnvLoaded();
  router->SetDefaultBackend(loaded_name);
  const int rc = cfg.peer ? apollo::cyber::RunPeer(cfg)
                          : apollo::cyber::RunClient(cfg);
  apollo::cyber::Clear();
  return rc;
}
