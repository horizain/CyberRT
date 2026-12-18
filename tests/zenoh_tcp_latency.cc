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
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

using Clock = std::chrono::steady_clock;

constexpr uint32_t kMagic = 0x3152444Cu;  // "LDR1" little-endian.
constexpr size_t kHeaderSize = 32;
constexpr size_t kProbeSize = 256;
constexpr size_t kMediumSize = 65536;
constexpr size_t kBulkSize = 524288;
constexpr size_t kEchoQueueCap = 4096;
constexpr int kProbePeriodMs = 20;  // 50 Hz.
constexpr int kWarmupTimeoutMs = 15000;
constexpr int kPeerHandshakeTimeoutMs = 20000;
constexpr int kDrainMs = 2000;
constexpr int kPeerDrainMs = 3000;
constexpr int kSettleMs = 400;
constexpr uint64_t kLateThresholdNs = 1000000000ULL;
constexpr size_t kMaxOutstandingProbes = 1000000;

constexpr const char* kProbeCh = "/rt/probe";
constexpr const char* kEchoCh = "/rt/echo";
constexpr const char* kPeerMediumCh = "/rt/peer/medium";
constexpr const char* kPeerBulkCh = "/rt/peer/bulk";
constexpr const char* kClientMediumCh = "/rt/client/medium";
constexpr const char* kClientBulkCh = "/rt/client/bulk";

enum PacketKind : uint8_t {
  kKindProbe = 1,
  kKindEcho = 2,
  kKindLoad = 3,
};

enum PayloadType : uint8_t {
  kTypeProbe = 0,
  kTypeMedium = 0,
  kTypeBulk = 1,
};

struct PacketHeader {
  uint64_t seq = 0;
  uint64_t stamp = 0;
  uint32_t seed = 0;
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

inline uint64_t NowNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          Clock::now().time_since_epoch())
          .count());
}

inline double NsToMs(uint64_t ns) {
  return static_cast<double>(ns) / 1e6;
}

std::string MakePacket(size_t size, uint8_t kind, uint8_t type, uint64_t seq,
                       uint64_t stamp, uint32_t seed) {
  std::string out(size, '\0');
  auto* p = reinterpret_cast<uint8_t*>(out.data());
  PutU32(p, kMagic);
  p[4] = kind;
  p[5] = type;
  p[6] = 0;
  p[7] = 0;
  PutU64(p + 8, seq);
  PutU64(p + 16, stamp);
  PutU32(p + 24, static_cast<uint32_t>(size));
  PutU32(p + 28, seed);
  for (size_t i = kHeaderSize; i < size; ++i) {
    p[i] = static_cast<uint8_t>((seed + i * 131u) & 0xffu);
  }
  return out;
}

bool ValidatePacket(const void* data, size_t size, uint8_t expected_kind,
                    uint8_t expected_type, size_t expected_size,
                    PacketHeader* out) {
  if (data == nullptr || size != expected_size || size < kHeaderSize) {
    return false;
  }
  const auto* p = static_cast<const uint8_t*>(data);
  if (GetU32(p) != kMagic || p[4] != expected_kind ||
      p[5] != expected_type || GetU32(p + 24) != size) {
    return false;
  }
  const uint32_t seed = GetU32(p + 28);
  for (size_t i = kHeaderSize; i < size; ++i) {
    if (p[i] != static_cast<uint8_t>((seed + i * 131u) & 0xffu)) {
      return false;
    }
  }
  if (out != nullptr) {
    out->seq = GetU64(p + 8);
    out->stamp = GetU64(p + 16);
    out->seed = seed;
  }
  return true;
}

void UpdateMax(std::atomic<uint64_t>* slot, uint64_t value) {
  uint64_t cur = slot->load(std::memory_order_relaxed);
  while (value > cur &&
         !slot->compare_exchange_weak(cur, value, std::memory_order_relaxed)) {
  }
}

struct TxStats {
  std::atomic<uint64_t> sent{0};
  std::atomic<uint64_t> fail{0};
  std::atomic<uint64_t> max_pub_ns{0};
};

struct StopGate {
  std::mutex mtx;
  std::condition_variable cv;
  std::atomic<bool> stopped{false};

  void Stop() {
    {
      std::lock_guard<std::mutex> lk(mtx);
      stopped.store(true, std::memory_order_release);
    }
    cv.notify_all();
  }

  bool Stopped() const { return stopped.load(std::memory_order_acquire); }
};

struct RxTracker {
  struct Snapshot {
    uint64_t received = 0;
    uint64_t gaps = 0;
    uint64_t duplicates = 0;
    uint64_t corruption = 0;
  };

  void OnValid(uint64_t seq) {
    if (seq == 0) {
      OnCorrupt();
      return;
    }
    std::lock_guard<std::mutex> lk(mtx_);
    if (!seqs_.insert(seq).second) {
      ++duplicates_;
      return;
    }
    ++received_;
    if (seq > max_seq_) max_seq_ = seq;
  }

  void OnCorrupt() {
    std::lock_guard<std::mutex> lk(mtx_);
    ++corruption_;
  }

  Snapshot Get() {
    std::lock_guard<std::mutex> lk(mtx_);
    Snapshot s;
    s.received = received_;
    s.gaps = max_seq_ > received_ ? max_seq_ - received_ : 0;
    s.duplicates = duplicates_;
    s.corruption = corruption_;
    return s;
  }

  std::mutex mtx_;
  std::unordered_set<uint64_t> seqs_;
  uint64_t max_seq_ = 0;
  uint64_t received_ = 0;
  uint64_t duplicates_ = 0;
  uint64_t corruption_ = 0;
};

void RunLoadPublisher(transport::ITransportBackend* backend,
                      const std::string& channel, size_t size, uint8_t type,
                      int period_ms, Clock::time_point start,
                      Clock::time_point deadline, StopGate* gate,
                      TxStats* stats, uint32_t seed_base) {
  if (period_ms <= 0) return;
  const auto period = std::chrono::milliseconds(period_ms);
  auto next = start;
  uint64_t seq = 1;
  while (true) {
    {
      std::unique_lock<std::mutex> lk(gate->mtx);
      if (gate->stopped.load()) return;
      if (next >= deadline) return;
      gate->cv.wait_until(lk, next, [&]() { return gate->stopped.load(); });
      if (gate->stopped.load()) return;
    }
    if (Clock::now() >= deadline) return;
    const uint32_t seed =
        seed_base ^ static_cast<uint32_t>(seq * 2654435761u);
    const std::string payload =
        MakePacket(size, kKindLoad, type, seq, 0, seed);
    transport::MessageInfo info;
    info.set_seq_num(seq);
    const auto t0 = Clock::now();
    const bool ok = backend->Publish(channel, payload.data(), payload.size(),
                                     info);
    const auto t1 = Clock::now();
    UpdateMax(&stats->max_pub_ns,
              static_cast<uint64_t>(
                  std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0)
                      .count()));
    if (ok) {
      stats->sent.fetch_add(1, std::memory_order_relaxed);
    } else {
      stats->fail.fetch_add(1, std::memory_order_relaxed);
    }
    ++seq;
    next += period;
    const auto now = Clock::now();
    while (next <= now) next += period;
  }
}

struct ClientState {
  std::mutex mtx;
  std::condition_variable cv;
  bool handshake = false;
  struct Pending {
    uint64_t stamp = 0;
    uint64_t send_ns = 0;
  };
  std::unordered_map<uint64_t, Pending> pending;
  std::unordered_set<uint64_t> seen;
  std::vector<uint64_t> rtts;
  uint64_t received = 0;
  uint64_t duplicates = 0;
  uint64_t corruption = 0;
  uint64_t late = 0;
  uint64_t invalid = 0;
};

void OnClientEcho(ClientState* st, const void* data, size_t size) {
  const uint64_t now = NowNs();
  PacketHeader hdr;
  if (!ValidatePacket(data, size, kKindEcho, kTypeProbe, kProbeSize, &hdr)) {
    std::lock_guard<std::mutex> lk(st->mtx);
    ++st->corruption;
    return;
  }
  if (hdr.seq == 0) {
    std::lock_guard<std::mutex> lk(st->mtx);
    if (!st->handshake) {
      st->handshake = true;
      st->cv.notify_all();
    }
    return;
  }
  std::lock_guard<std::mutex> lk(st->mtx);
  if (st->seen.count(hdr.seq) != 0) {
    ++st->duplicates;
    return;
  }
  auto it = st->pending.find(hdr.seq);
  if (it == st->pending.end()) {
    ++st->invalid;
    return;
  }
  if (it->second.stamp != hdr.stamp) {
    ++st->invalid;
    return;
  }
  const uint64_t rtt =
      now > it->second.send_ns ? now - it->second.send_ns : 0;
  st->pending.erase(it);
  st->seen.insert(hdr.seq);
  ++st->received;
  st->rtts.push_back(rtt);
  if (rtt > kLateThresholdNs) ++st->late;
}

struct PeerState {
  std::mutex hs_mtx;
  std::condition_variable hs_cv;
  bool handshake = false;

  std::mutex q_mtx;
  std::condition_variable q_cv;
  struct EchoItem {
    uint64_t seq = 0;
    uint64_t stamp = 0;
    uint32_t seed = 0;
  };
  std::deque<EchoItem> queue;
  bool echo_stop = false;
  uint64_t drops = 0;
  std::atomic<uint64_t> probes_received{0};
  std::atomic<uint64_t> probes_invalid{0};
};

void OnPeerProbe(PeerState* st, const void* data, size_t size) {
  PacketHeader hdr;
  if (!ValidatePacket(data, size, kKindProbe, kTypeProbe, kProbeSize, &hdr)) {
    st->probes_invalid.fetch_add(1, std::memory_order_relaxed);
    return;
  }
  const bool measure = hdr.seq != 0;
  if (measure) {
    st->probes_received.fetch_add(1, std::memory_order_relaxed);
  }
  {
    std::lock_guard<std::mutex> lk(st->hs_mtx);
    if (!st->handshake) {
      st->handshake = true;
      st->hs_cv.notify_all();
    }
  }
  {
    std::lock_guard<std::mutex> lk(st->q_mtx);
    if (st->queue.size() >= kEchoQueueCap) {
      if (measure) ++st->drops;
      return;
    }
    st->queue.push_back(PeerState::EchoItem{hdr.seq, hdr.stamp, hdr.seed});
  }
  st->q_cv.notify_one();
}

void RunEchoWorker(transport::ITransportBackend* backend, PeerState* st,
                   TxStats* stats) {
  while (true) {
    PeerState::EchoItem item;
    {
      std::unique_lock<std::mutex> lk(st->q_mtx);
      st->q_cv.wait(lk, [&]() { return st->echo_stop || !st->queue.empty(); });
      if (st->queue.empty()) {
        if (st->echo_stop) return;
        continue;
      }
      item = st->queue.front();
      st->queue.pop_front();
    }
    const std::string payload = MakePacket(kProbeSize, kKindEcho, kTypeProbe,
                                           item.seq, item.stamp, item.seed);
    transport::MessageInfo info;
    info.set_seq_num(item.seq);
    const auto t0 = Clock::now();
    const bool ok = backend->Publish(kEchoCh, payload.data(), payload.size(),
                                     info);
    const auto t1 = Clock::now();
    if (item.seq == 0) continue;
    UpdateMax(&stats->max_pub_ns,
              static_cast<uint64_t>(
                  std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0)
                      .count()));
    if (ok) {
      stats->sent.fetch_add(1, std::memory_order_relaxed);
    } else {
      stats->fail.fetch_add(1, std::memory_order_relaxed);
    }
  }
}

bool SubscribeLoadRx(transport::ITransportBackend* backend,
                     const std::string& channel, size_t expected_size,
                     uint8_t type, std::shared_ptr<RxTracker> tracker) {
  const bool ok = backend->Subscribe(
      channel,
      [tracker, expected_size, type](const void* data, size_t size,
                                     const transport::MessageInfo&) {
        PacketHeader hdr;
        if (!ValidatePacket(data, size, kKindLoad, type, expected_size, &hdr)) {
          tracker->OnCorrupt();
          return;
        }
        tracker->OnValid(hdr.seq);
      });
  if (!ok) {
    std::fprintf(stderr, "ERROR: subscribe failed on %s\n", channel.c_str());
  }
  return ok;
}

double PercentileMs(std::vector<uint64_t> v, int p) {
  if (v.empty()) return 0.0;
  std::sort(v.begin(), v.end());
  size_t idx = (v.size() * static_cast<size_t>(p) + 99) / 100;
  if (idx > 0) --idx;
  if (idx >= v.size()) idx = v.size() - 1;
  return NsToMs(v[idx]);
}

struct Config {
  std::string role;
  std::string plugin_path;
  std::string kv_config;
  int seconds = 0;
  int bulk_period_ms = 1000;
  int medium_period_ms = 500;
};

bool ParseInt(const char* s, int min_v, int max_v, int* out) {
  if (s == nullptr || *s == '\0') return false;
  char* end = nullptr;
  const long v = std::strtol(s, &end, 10);
  if (end == s || *end != '\0' || v < min_v || v > max_v) return false;
  *out = static_cast<int>(v);
  return true;
}

bool ParseArgs(int argc, char** argv, Config* cfg) {
  if (argc < 5 || argc > 7) {
    std::fprintf(stderr,
                 "Usage: %s peer|client plugin_path kv_config seconds "
                 "[bulk_period_ms] [medium_period_ms]\n",
                 argv[0]);
    return false;
  }
  cfg->role = argv[1];
  if (cfg->role != "peer" && cfg->role != "client") {
    std::fprintf(stderr, "ERROR: role must be 'peer' or 'client'\n");
    return false;
  }
  cfg->plugin_path = argv[2];
  cfg->kv_config = argv[3];
  if (!ParseInt(argv[4], 1, 3600, &cfg->seconds)) {
    std::fprintf(stderr, "ERROR: seconds must be an integer in [1, 3600]\n");
    return false;
  }
  if (argc >= 6 && !ParseInt(argv[5], 0, 600000, &cfg->bulk_period_ms)) {
    std::fprintf(stderr, "ERROR: invalid bulk_period_ms\n");
    return false;
  }
  if (argc >= 7 && !ParseInt(argv[6], 0, 600000, &cfg->medium_period_ms)) {
    std::fprintf(stderr, "ERROR: invalid medium_period_ms\n");
    return false;
  }
  return true;
}

struct LoadedBackend {
  std::shared_ptr<transport::ITransportBackend> backend;
  bool initialized = false;
  ~LoadedBackend() {
    if (backend) {
      if (initialized) backend->Shutdown();
      backend.reset();
    }
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }
};

bool LoadBackend(const Config& cfg, LoadedBackend* lb) {
  auto* registry = transport::TransportRegistry::Instance();
  std::string loaded_name;
  if (!registry->LoadPlugin(cfg.plugin_path, &loaded_name)) {
    std::fprintf(stderr, "ERROR: failed to load plugin '%s'\n",
                 cfg.plugin_path.c_str());
    return false;
  }
  lb->backend = registry->GetBackend(loaded_name);
  if (!lb->backend) {
    std::fprintf(stderr, "ERROR: plugin '%s' registered no backend\n",
                 loaded_name.c_str());
    return false;
  }
  if (!lb->backend->Init(cfg.kv_config)) {
    std::fprintf(stderr, "ERROR: backend Init failed\n");
    return false;
  }
  lb->initialized = true;
  return true;
}

void PrintPublishLine(const char* label, size_t size, const TxStats& tx) {
  std::printf("PUBLISH role=%s size=%zu sent=%llu fail=%llu max_ms=%.3f\n",
              label, size,
              static_cast<unsigned long long>(
                  tx.sent.load(std::memory_order_relaxed)),
              static_cast<unsigned long long>(
                  tx.fail.load(std::memory_order_relaxed)),
              NsToMs(tx.max_pub_ns.load(std::memory_order_relaxed)));
}

struct Checks {
  std::vector<std::string> fails;
  void Add(bool bad, const char* name) {
    if (bad) fails.push_back(name);
  }
  void Print(const char* role) const {
    if (fails.empty()) return;
    std::printf("FAILURES role=%s", role);
    for (const auto& f : fails) std::printf(" %s", f.c_str());
    std::printf("\n");
  }
};

void PrintLoadRxLine(const char* dir, size_t size,
                     const RxTracker::Snapshot& s) {
  std::printf("LOAD dir=%s size=%zu received=%llu gaps=%llu duplicates=%llu "
              "corruption=%llu\n",
              dir, size, static_cast<unsigned long long>(s.received),
              static_cast<unsigned long long>(s.gaps),
              static_cast<unsigned long long>(s.duplicates),
              static_cast<unsigned long long>(s.corruption));
}

void PrintLoadTxLine(const char* dir, size_t size, const TxStats& tx) {
  std::printf("LOAD tx=%s size=%zu sent=%llu fail=%llu\n", dir, size,
              static_cast<unsigned long long>(
                  tx.sent.load(std::memory_order_relaxed)),
              static_cast<unsigned long long>(
                  tx.fail.load(std::memory_order_relaxed)));
}

int RunClient(const Config& cfg, LoadedBackend* lb) {
  auto* backend = lb->backend.get();
  auto state = std::make_shared<ClientState>();
  auto rx_peer_medium = std::make_shared<RxTracker>();
  auto rx_peer_bulk = std::make_shared<RxTracker>();
  StopGate stop;
  TxStats probe_tx, medium_tx, bulk_tx;

  if (!backend->Subscribe(
          kEchoCh,
          [state](const void* data, size_t size,
                  const transport::MessageInfo&) {
            OnClientEcho(state.get(), data, size);
          })) {
    std::fprintf(stderr, "ERROR: subscribe failed on %s\n", kEchoCh);
    return 1;
  }
  if (!SubscribeLoadRx(backend, kPeerMediumCh, kMediumSize, kTypeMedium,
                       rx_peer_medium) ||
      !SubscribeLoadRx(backend, kPeerBulkCh, kBulkSize, kTypeBulk,
                       rx_peer_bulk)) {
    return 1;
  }

  // Warmup discovery: retry seq=0 probes until an echo proves both directions.
  const auto warmup_deadline =
      Clock::now() + std::chrono::milliseconds(kWarmupTimeoutMs);
  bool handshaken = false;
  while (Clock::now() < warmup_deadline) {
    const uint64_t stamp = NowNs();
    const std::string probe =
        MakePacket(kProbeSize, kKindProbe, kTypeProbe, 0, stamp, 0x5au);
    transport::MessageInfo info;
    info.set_seq_num(0);
    (void)backend->Publish(kProbeCh, probe.data(), probe.size(), info);
    std::unique_lock<std::mutex> lk(state->mtx);
    if (state->cv.wait_for(lk, std::chrono::milliseconds(200),
                           [&]() { return state->handshake; })) {
      handshaken = true;
      break;
    }
    lk.unlock();
  }
  if (!handshaken) {
    std::fprintf(stderr,
                 "ERROR: warmup handshake timed out after %d ms on %s/%s\n",
                 kWarmupTimeoutMs, kProbeCh, kEchoCh);
    return 1;
  }

  std::this_thread::sleep_for(std::chrono::milliseconds(kSettleMs));
  const auto active_start = Clock::now();
  const auto active_end = active_start + std::chrono::seconds(cfg.seconds);
  std::thread medium_thread(RunLoadPublisher, backend, kClientMediumCh,
                            kMediumSize, kTypeMedium, cfg.medium_period_ms,
                            active_start, active_end, &stop, &medium_tx,
                            0x11110000u);
  std::thread bulk_thread(RunLoadPublisher, backend, kClientBulkCh, kBulkSize,
                          kTypeBulk, cfg.bulk_period_ms, active_start,
                          active_end, &stop, &bulk_tx, 0x22220000u);

  const auto period = std::chrono::milliseconds(kProbePeriodMs);
  auto next = active_start;
  uint64_t seq = 1;
  while (true) {
    std::this_thread::sleep_until(next);
    const auto now = Clock::now();
    if (now >= active_end) break;
    const uint64_t send_ns = NowNs();
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      if (state->pending.size() >= kMaxOutstandingProbes) {
        ++state->invalid;
      } else {
        state->pending.emplace(seq, ClientState::Pending{send_ns, send_ns});
      }
    }
    const std::string probe = MakePacket(
        kProbeSize, kKindProbe, kTypeProbe, seq, send_ns,
        static_cast<uint32_t>(0x9000u ^ (seq * 2654435761u)));
    transport::MessageInfo info;
    info.set_seq_num(seq);
    const auto t0 = Clock::now();
    const bool ok =
        backend->Publish(kProbeCh, probe.data(), probe.size(), info);
    const auto t1 = Clock::now();
    UpdateMax(&probe_tx.max_pub_ns,
              static_cast<uint64_t>(
                  std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0)
                      .count()));
    if (ok) {
      probe_tx.sent.fetch_add(1, std::memory_order_relaxed);
    } else {
      probe_tx.fail.fetch_add(1, std::memory_order_relaxed);
      std::lock_guard<std::mutex> lk(state->mtx);
      state->pending.erase(seq);
    }
    ++seq;
    next += period;
    const auto after = Clock::now();
    while (next <= after) next += period;
  }
  medium_thread.join();
  bulk_thread.join();

  const auto drain_end = active_end + std::chrono::milliseconds(kDrainMs);
  if (Clock::now() < drain_end) {
    std::this_thread::sleep_until(drain_end);
  }

  (void)backend->Unsubscribe(kEchoCh);
  (void)backend->Unsubscribe(kPeerMediumCh);
  (void)backend->Unsubscribe(kPeerBulkCh);
  backend->Shutdown();
  lb->backend.reset();
  transport::TransportRegistry::Instance()->UnloadAllPlugins();

  const uint64_t sent = probe_tx.sent.load(std::memory_order_relaxed);
  const uint64_t probe_fail = probe_tx.fail.load(std::memory_order_relaxed);
  uint64_t received = 0, duplicates = 0, corruption = 0, late = 0, invalid = 0;
  std::vector<uint64_t> rtts;
  {
    std::lock_guard<std::mutex> lk(state->mtx);
    received = state->received;
    duplicates = state->duplicates;
    corruption = state->corruption;
    late = state->late;
    invalid = state->invalid;
    rtts = state->rtts;
  }
  const uint64_t missing = sent > received ? sent - received : 0;
  const auto m_rx = rx_peer_medium->Get();
  const auto b_rx = rx_peer_bulk->Get();

  Checks checks;
  checks.Add(sent == 0, "probe_not_sent");
  checks.Add(received == 0, "probe_zero_replies");
  checks.Add(missing > 0, "probe_missing");
  checks.Add(duplicates > 0, "probe_duplicates");
  checks.Add(corruption > 0, "probe_corruption");
  checks.Add(invalid > 0, "probe_invalid");
  checks.Add(probe_fail > 0, "probe_publish_fail");
  checks.Add(medium_tx.fail.load() > 0, "client_medium_publish_fail");
  checks.Add(bulk_tx.fail.load() > 0, "client_bulk_publish_fail");
  checks.Add(m_rx.gaps > 0, "peer_medium_gaps");
  checks.Add(m_rx.duplicates > 0, "peer_medium_duplicates");
  checks.Add(m_rx.corruption > 0, "peer_medium_corruption");
  checks.Add(b_rx.gaps > 0, "peer_bulk_gaps");
  checks.Add(b_rx.duplicates > 0, "peer_bulk_duplicates");
  checks.Add(b_rx.corruption > 0, "peer_bulk_corruption");
  if (cfg.medium_period_ms > 0) {
    checks.Add(m_rx.received == 0, "peer_medium_zero_reception");
  }
  if (cfg.bulk_period_ms > 0) {
    checks.Add(b_rx.received == 0, "peer_bulk_zero_reception");
  }

  std::printf("ROLE=client status=%s seconds=%d bulk_period_ms=%d "
              "medium_period_ms=%d\n",
              checks.fails.empty() ? "ok" : "FAIL", cfg.seconds,
              cfg.bulk_period_ms, cfg.medium_period_ms);
  std::printf("PROBE sent=%llu fail=%llu received=%llu missing=%llu "
              "duplicates=%llu corruption=%llu late=%llu invalid=%llu\n",
              static_cast<unsigned long long>(sent),
              static_cast<unsigned long long>(probe_fail),
              static_cast<unsigned long long>(received),
              static_cast<unsigned long long>(missing),
              static_cast<unsigned long long>(duplicates),
              static_cast<unsigned long long>(corruption),
              static_cast<unsigned long long>(late),
              static_cast<unsigned long long>(invalid));
  std::printf("RTT matched=%llu p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f "
              "max_ms=%.3f late_threshold_ms=%.0f\n",
              static_cast<unsigned long long>(rtts.size()),
              PercentileMs(rtts, 50), PercentileMs(rtts, 95),
              PercentileMs(rtts, 99),
              rtts.empty()
                  ? 0.0
                  : NsToMs(*std::max_element(rtts.begin(), rtts.end())),
              NsToMs(kLateThresholdNs));
  PrintLoadRxLine("peer_to_client", kMediumSize, m_rx);
  PrintLoadRxLine("peer_to_client", kBulkSize, b_rx);
  PrintLoadTxLine("client_to_peer", kMediumSize, medium_tx);
  PrintLoadTxLine("client_to_peer", kBulkSize, bulk_tx);
  PrintPublishLine("client", kProbeSize, probe_tx);
  PrintPublishLine("client", kMediumSize, medium_tx);
  PrintPublishLine("client", kBulkSize, bulk_tx);
  checks.Print("client");
  return checks.fails.empty() ? 0 : 1;
}

int RunPeer(const Config& cfg, LoadedBackend* lb) {
  auto* backend = lb->backend.get();
  auto state = std::make_shared<PeerState>();
  auto rx_client_medium = std::make_shared<RxTracker>();
  auto rx_client_bulk = std::make_shared<RxTracker>();
  StopGate stop;
  TxStats echo_tx, medium_tx, bulk_tx;

  if (!backend->Subscribe(
          kProbeCh,
          [state](const void* data, size_t size,
                  const transport::MessageInfo&) {
            OnPeerProbe(state.get(), data, size);
          })) {
    std::fprintf(stderr, "ERROR: subscribe failed on %s\n", kProbeCh);
    return 1;
  }
  if (!SubscribeLoadRx(backend, kClientMediumCh, kMediumSize, kTypeMedium,
                       rx_client_medium) ||
      !SubscribeLoadRx(backend, kClientBulkCh, kBulkSize, kTypeBulk,
                       rx_client_bulk)) {
    return 1;
  }

  std::thread echo_thread(RunEchoWorker, backend, state.get(), &echo_tx);

  {
    std::unique_lock<std::mutex> lk(state->hs_mtx);
    const bool ok = state->hs_cv.wait_for(
        lk, std::chrono::milliseconds(kPeerHandshakeTimeoutMs),
        [&]() { return state->handshake; });
    if (!ok) {
      lk.unlock();
      {
        std::lock_guard<std::mutex> qlk(state->q_mtx);
        state->echo_stop = true;
      }
      state->q_cv.notify_all();
      echo_thread.join();
      std::fprintf(stderr,
                   "ERROR: peer timed out after %d ms waiting for first probe "
                   "on %s\n",
                   kPeerHandshakeTimeoutMs, kProbeCh);
      return 1;
    }
  }

  std::this_thread::sleep_for(std::chrono::milliseconds(kSettleMs));
  const auto active_start = Clock::now();
  const auto active_end = active_start + std::chrono::seconds(cfg.seconds);
  std::thread medium_thread(RunLoadPublisher, backend, kPeerMediumCh,
                            kMediumSize, kTypeMedium, cfg.medium_period_ms,
                            active_start, active_end, &stop, &medium_tx,
                            0x33330000u);
  std::thread bulk_thread(RunLoadPublisher, backend, kPeerBulkCh, kBulkSize,
                          kTypeBulk, cfg.bulk_period_ms, active_start,
                          active_end, &stop, &bulk_tx, 0x44440000u);

  if (Clock::now() < active_end) {
    std::this_thread::sleep_until(active_end);
  }
  stop.Stop();
  medium_thread.join();
  bulk_thread.join();

  // Keep echoing and receiving through the extra peer drain window.
  const auto drain_end =
      active_end + std::chrono::milliseconds(kPeerDrainMs);
  if (Clock::now() < drain_end) {
    std::this_thread::sleep_until(drain_end);
  }
  {
    std::lock_guard<std::mutex> qlk(state->q_mtx);
    state->echo_stop = true;
    for (const auto& item : state->queue) {
      if (item.seq != 0) ++state->drops;
    }
    state->queue.clear();
  }
  state->q_cv.notify_all();
  echo_thread.join();

  (void)backend->Unsubscribe(kProbeCh);
  (void)backend->Unsubscribe(kClientMediumCh);
  (void)backend->Unsubscribe(kClientBulkCh);
  backend->Shutdown();
  lb->backend.reset();
  transport::TransportRegistry::Instance()->UnloadAllPlugins();

  uint64_t drops = 0;
  {
    std::lock_guard<std::mutex> qlk(state->q_mtx);
    drops = state->drops;
  }
  const auto m_rx = rx_client_medium->Get();
  const auto b_rx = rx_client_bulk->Get();
  const auto probes_received =
      state->probes_received.load(std::memory_order_relaxed);
  const auto probes_invalid =
      state->probes_invalid.load(std::memory_order_relaxed);
  const auto echo_sent = echo_tx.sent.load(std::memory_order_relaxed);
  const auto echo_fail = echo_tx.fail.load(std::memory_order_relaxed);

  Checks checks;
  checks.Add(probes_received == 0, "probe_zero_received");
  checks.Add(probes_invalid > 0, "probe_invalid");
  checks.Add(drops > 0, "peer_echo_drops");
  checks.Add(echo_fail > 0, "echo_publish_fail");
  checks.Add(echo_sent == 0, "echo_zero_sent");
  checks.Add(echo_sent != probes_received, "echo_count_mismatch");
  checks.Add(medium_tx.fail.load() > 0, "peer_medium_publish_fail");
  checks.Add(bulk_tx.fail.load() > 0, "peer_bulk_publish_fail");
  checks.Add(m_rx.gaps > 0, "client_medium_gaps");
  checks.Add(m_rx.duplicates > 0, "client_medium_duplicates");
  checks.Add(m_rx.corruption > 0, "client_medium_corruption");
  checks.Add(b_rx.gaps > 0, "client_bulk_gaps");
  checks.Add(b_rx.duplicates > 0, "client_bulk_duplicates");
  checks.Add(b_rx.corruption > 0, "client_bulk_corruption");
  if (cfg.medium_period_ms > 0) {
    checks.Add(m_rx.received == 0, "client_medium_zero_reception");
  }
  if (cfg.bulk_period_ms > 0) {
    checks.Add(b_rx.received == 0, "client_bulk_zero_reception");
  }

  std::printf("ROLE=peer status=%s seconds=%d bulk_period_ms=%d "
              "medium_period_ms=%d\n",
              checks.fails.empty() ? "ok" : "FAIL", cfg.seconds,
              cfg.bulk_period_ms, cfg.medium_period_ms);
  std::printf("PROBE received=%llu invalid=%llu peer_echo_drops=%llu\n",
              static_cast<unsigned long long>(probes_received),
              static_cast<unsigned long long>(probes_invalid),
              static_cast<unsigned long long>(drops));
  std::printf("ECHO echoed=%llu publish_fail=%llu drops=%llu\n",
              static_cast<unsigned long long>(echo_sent),
              static_cast<unsigned long long>(echo_fail),
              static_cast<unsigned long long>(drops));
  PrintLoadRxLine("client_to_peer", kMediumSize, m_rx);
  PrintLoadRxLine("client_to_peer", kBulkSize, b_rx);
  PrintLoadTxLine("peer_to_client", kMediumSize, medium_tx);
  PrintLoadTxLine("peer_to_client", kBulkSize, bulk_tx);
  PrintPublishLine("peer", kProbeSize, echo_tx);
  PrintPublishLine("peer", kMediumSize, medium_tx);
  PrintPublishLine("peer", kBulkSize, bulk_tx);
  checks.Print("peer");
  return checks.fails.empty() ? 0 : 1;
}

}  // namespace
}  // namespace cyber
}  // namespace apollo

int main(int argc, char** argv) {
  apollo::cyber::Config cfg;
  if (!apollo::cyber::ParseArgs(argc, argv, &cfg)) {
    return 2;
  }
  apollo::cyber::LoadedBackend lb;
  if (!apollo::cyber::LoadBackend(cfg, &lb)) {
    return 1;
  }
  return cfg.role == "peer" ? apollo::cyber::RunPeer(cfg, &lb)
                            : apollo::cyber::RunClient(cfg, &lb);
}
