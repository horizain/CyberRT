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

#ifndef CYBER_SYSMO_WATCHDOG_H_
#define CYBER_SYSMO_WATCHDOG_H_

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <functional>
#include <locale>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace sysmo {

enum class NodeHealthState : uint8_t {
  kHealthy = 0,
  kSuspect = 1,
  kDegraded = 2,
  kDead = 3,
};

inline const char* NodeHealthStateName(NodeHealthState s) noexcept {
  switch (s) {
    case NodeHealthState::kHealthy:
      return "HEALTHY";
    case NodeHealthState::kSuspect:
      return "SUSPECT";
    case NodeHealthState::kDegraded:
      return "DEGRADED";
    case NodeHealthState::kDead:
      return "DEAD";
    default:
      return "UNKNOWN";
  }
}

namespace watchdog_detail {

constexpr const char kWireMagic[4] = {'Z', 'H', 'B', '1'};
constexpr uint8_t kWireVersion = 1;
constexpr size_t kMaxNodeNameBytes = 1024;
constexpr const char* kHeartbeatChannel = "/cyber/health/heartbeat";

inline void AppendU32Le(std::string* out, uint32_t v) {
  uint8_t b[4] = {
      static_cast<uint8_t>(v & 0xFFu),
      static_cast<uint8_t>((v >> 8) & 0xFFu),
      static_cast<uint8_t>((v >> 16) & 0xFFu),
      static_cast<uint8_t>((v >> 24) & 0xFFu),
  };
  out->append(reinterpret_cast<const char*>(b), 4);
}

inline void AppendU64Le(std::string* out, uint64_t v) {
  uint8_t b[8];
  for (int i = 0; i < 8; ++i) {
    b[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
  }
  out->append(reinterpret_cast<const char*>(b), 8);
}

inline bool ReadU32Le(const uint8_t* p, size_t len, size_t* off,
                      uint32_t* out) {
  if (*off > len || len - *off < 4) return false;
  *out = static_cast<uint32_t>(p[*off]) |
         (static_cast<uint32_t>(p[*off + 1]) << 8) |
         (static_cast<uint32_t>(p[*off + 2]) << 16) |
         (static_cast<uint32_t>(p[*off + 3]) << 24);
  *off += 4;
  return true;
}

inline bool ReadU64Le(const uint8_t* p, size_t len, size_t* off,
                      uint64_t* out) {
  if (*off > len || len - *off < 8) return false;
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= (static_cast<uint64_t>(p[*off + i]) << (i * 8));
  }
  *off += 8;
  *out = v;
  return true;
}

inline uint64_t NowMonoMs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

// Prometheus text exposition format allows only \\, \", and \n in label values.
inline std::string EscapePrometheusLabel(const std::string& in) {
  std::string out;
  out.reserve(in.size());
  for (unsigned char c : in) {
    if (c == '\\' || c == '"') {
      out.push_back('\\');
      out.push_back(static_cast<char>(c));
    } else if (c == '\n') {
      out += "\\n";
    } else if (c >= 0x20 && c < 0x7F) {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

// RFC 8259 compliant JSON string escaping.
inline std::string EscapeJsonString(const std::string& in) {
  std::string out;
  out.reserve(in.size());
  for (unsigned char c : in) {
    switch (c) {
      case '\\':
        out += "\\\\";
        break;
      case '"':
        out += "\\\"";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20 || c >= 0x7F) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

}  // namespace watchdog_detail

struct HeartbeatFrame {
  std::string node_name;
  uint8_t lifecycle_state = 0;
  uint8_t flags = 0;
  uint64_t seq = 0;
  uint64_t uptime_ms = 0;
  uint32_t cpu_permille = 0;
  uint32_t rss_kb = 0;

  std::string Encode() const {
    const std::string effective_name =
        node_name.empty() ? std::string("unnamed")
                          : node_name.substr(0, watchdog_detail::kMaxNodeNameBytes);
    std::string out;
    out.reserve(36 + effective_name.size());
    out.append(watchdog_detail::kWireMagic, 4);
    out.push_back(static_cast<char>(watchdog_detail::kWireVersion));
    out.push_back(static_cast<char>(lifecycle_state));
    out.push_back(static_cast<char>(flags));
    out.push_back(static_cast<char>(0));
    watchdog_detail::AppendU64Le(&out, seq);
    watchdog_detail::AppendU64Le(&out, uptime_ms);
    watchdog_detail::AppendU32Le(&out, cpu_permille);
    watchdog_detail::AppendU32Le(&out, rss_kb);
    watchdog_detail::AppendU32Le(&out,
                                 static_cast<uint32_t>(effective_name.size()));
    out.append(effective_name);
    return out;
  }

  static bool Decode(const void* data, size_t len, HeartbeatFrame* out) {
    if (!data || !out || len < 36) return false;
    const auto* p = static_cast<const uint8_t*>(data);
    if (std::memcmp(p, watchdog_detail::kWireMagic, 4) != 0) return false;
    if (p[4] != watchdog_detail::kWireVersion) return false;
    HeartbeatFrame f;
    f.lifecycle_state = p[5];
    f.flags = p[6];
    size_t off = 8;
    if (!watchdog_detail::ReadU64Le(p, len, &off, &f.seq)) return false;
    if (!watchdog_detail::ReadU64Le(p, len, &off, &f.uptime_ms)) return false;
    if (!watchdog_detail::ReadU32Le(p, len, &off, &f.cpu_permille)) {
      return false;
    }
    if (!watchdog_detail::ReadU32Le(p, len, &off, &f.rss_kb)) return false;
    uint32_t nlen = 0;
    if (!watchdog_detail::ReadU32Le(p, len, &off, &nlen)) return false;
    if (nlen == 0 || nlen > watchdog_detail::kMaxNodeNameBytes ||
        nlen != len - off) {
      return false;
    }
    f.node_name.assign(reinterpret_cast<const char*>(p + off), nlen);
    *out = std::move(f);
    return true;
  }
};

// Periodically publishes zero-DDS ZHB1 heartbeats on /cyber/health/heartbeat.
class HeartbeatEmitter {
 public:
  using StateProvider = std::function<uint8_t()>;

  HeartbeatEmitter(std::string node_name, uint32_t interval_ms = 100,
                   transport::TransportBackendPtr backend = nullptr,
                   StateProvider state_provider = nullptr)
      : node_name_(std::move(node_name)),
        interval_ms_(std::max<uint32_t>(10, interval_ms)),
        backend_(std::move(backend)),
        state_provider_(std::move(state_provider)) {}

  ~HeartbeatEmitter() { Stop(); }

  HeartbeatEmitter(const HeartbeatEmitter&) = delete;
  HeartbeatEmitter& operator=(const HeartbeatEmitter&) = delete;

  bool Start() {
    std::lock_guard<std::mutex> lk(mtx_);
    if (running_) return true;
    if (node_name_.empty() ||
        node_name_.size() > watchdog_detail::kMaxNodeNameBytes) {
      return false;
    }
    if (!backend_) {
      auto* reg = transport::TransportRegistry::Instance();
      if (reg) {
        backend_ = reg->GetBackend("zenoh");
        if (!backend_) backend_ = reg->GetBackend("local");
      }
    }
    if (!backend_) return false;
    stop_ = false;
    running_ = true;
    start_ms_ = watchdog_detail::NowMonoMs();
    worker_ = std::thread([this]() { Loop(); });
    return true;
  }

  void Stop() {
    std::thread to_join;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (!running_) return;
      stop_ = true;
      running_ = false;
      if (worker_.joinable() &&
          worker_.get_id() != std::this_thread::get_id()) {
        to_join = std::move(worker_);
      }
    }
    cv_.notify_all();
    if (to_join.joinable()) {
      to_join.join();
    }
  }

  void EmitOnce() {
    auto* router = transport::HybridTransportRouter::Global();
    router->EnsureEnvLoaded();
    if (!router->Authorize(transport::security::ResourceType::kTopic,
                           transport::security::AccessAction::kPublish,
                           watchdog_detail::kHeartbeatChannel)) {
      return;
    }
    transport::TransportBackendPtr b;
    uint64_t start_ms = 0;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      b = backend_;
      start_ms = start_ms_;
    }
    if (!b) return;
    HeartbeatFrame frame;
    frame.node_name = node_name_;
    frame.lifecycle_state = state_provider_ ? state_provider_() : 0;
    frame.seq = seq_.fetch_add(1, std::memory_order_relaxed) + 1;
    const uint64_t now = watchdog_detail::NowMonoMs();
    frame.uptime_ms = (start_ms > 0 && now >= start_ms) ? (now - start_ms) : 0;
    const std::string encoded = frame.Encode();
    transport::MessageInfo info;
    info.set_seq_num(frame.seq);
    (void)b->Publish(watchdog_detail::kHeartbeatChannel, encoded.data(),
                     encoded.size(), info);
  }

 private:
  void Loop() {
    while (true) {
      EmitOnce();
      std::unique_lock<std::mutex> lk(mtx_);
      if (cv_.wait_for(lk, std::chrono::milliseconds(interval_ms_),
                       [this]() { return stop_; })) {
        break;
      }
    }
  }

  std::string node_name_;
  uint32_t interval_ms_;
  transport::TransportBackendPtr backend_;
  StateProvider state_provider_;
  std::atomic<uint64_t> seq_{0};
  uint64_t start_ms_ = 0;

  std::mutex mtx_;
  std::condition_variable cv_;
  bool running_ = false;
  bool stop_ = false;
  std::thread worker_;
};

struct WatchdogPolicy {
  uint32_t suspect_ms = 300;
  uint32_t degrade_ms = 600;
  uint32_t dead_ms = 1200;
  uint32_t max_restarts_in_window = 3;
  uint32_t restart_window_ms = 60000;
  uint32_t initial_backoff_ms = 200;
  uint32_t max_backoff_ms = 10000;
};

struct NodeHealthSnapshot {
  std::string node_name;
  NodeHealthState state = NodeHealthState::kHealthy;
  uint8_t lifecycle_state = 0;
  uint64_t last_seq = 0;
  uint64_t heartbeats_total = 0;
  uint64_t restarts_total = 0;
  uint64_t age_ms = 0;
  bool restart_budget_exhausted = false;
};

struct WatchdogEvent {
  std::string node_name;
  NodeHealthState prev_state = NodeHealthState::kHealthy;
  NodeHealthState new_state = NodeHealthState::kHealthy;
  uint64_t age_ms = 0;
  uint64_t restarts_total = 0;
};

// Zero-DDS industrial health watchdog: lease tracking, escalation, restart
// budget with exponential backoff, and Prometheus/JSON export.
class V11Watchdog {
 public:
  using EventCallback = std::function<void(const WatchdogEvent&)>;

  explicit V11Watchdog(transport::TransportBackendPtr backend = nullptr,
                       uint32_t tick_ms = 25,
                       bool auto_register_discovered = true)
      : backend_(std::move(backend)),
        tick_ms_(std::max<uint32_t>(5, tick_ms)),
        auto_register_discovered_(auto_register_discovered),
        cb_gate_(std::make_shared<CallbackGate>()) {}

  ~V11Watchdog() {
    Stop();
    JoinRetiredWorkers();
  }

  V11Watchdog(const V11Watchdog&) = delete;
  V11Watchdog& operator=(const V11Watchdog&) = delete;

  void SetDefaultPolicy(const WatchdogPolicy& policy) {
    std::lock_guard<std::mutex> lk(mtx_);
    default_policy_ = NormalizePolicy(policy);
  }

  void RegisterNode(const std::string& node_name,
                    const WatchdogPolicy& policy) {
    if (node_name.empty()) return;
    std::lock_guard<std::mutex> lk(mtx_);
    auto& entry = nodes_[node_name];
    entry.node_name = node_name;
    entry.policy = NormalizePolicy(policy);
    if (entry.last_hb_mono_ms == 0) {
      entry.last_hb_mono_ms = watchdog_detail::NowMonoMs();
    }
  }

  void UnregisterNode(const std::string& node_name) {
    std::lock_guard<std::mutex> lk(mtx_);
    nodes_.erase(node_name);
  }

  void SetOnDegrade(EventCallback cb) {
    std::lock_guard<std::mutex> lk(mtx_);
    on_degrade_ = std::move(cb);
  }
  void SetOnDead(EventCallback cb) {
    std::lock_guard<std::mutex> lk(mtx_);
    on_dead_ = std::move(cb);
  }
  void SetOnRestart(EventCallback cb) {
    std::lock_guard<std::mutex> lk(mtx_);
    on_restart_ = std::move(cb);
  }
  void SetOnRecover(EventCallback cb) {
    std::lock_guard<std::mutex> lk(mtx_);
    on_recover_ = std::move(cb);
  }

  bool Start() {
    // Reject reentrant Start() from inside a callback on worker_.
    if (cb_gate_->IsCurrentThreadActive()) return false;

    std::lock_guard<std::mutex> llk(lifecycle_mtx_);
    JoinRetiredWorkers();

    transport::TransportBackendPtr b;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (running_) return true;
      if (!backend_) {
        auto* reg = transport::TransportRegistry::Instance();
        if (reg) {
          backend_ = reg->GetBackend("zenoh");
          if (!backend_) backend_ = reg->GetBackend("local");
        }
      }
      if (!backend_) return false;
      b = backend_;
      stop_ = false;
      running_ = true;
    }

    cb_gate_->SetAlive(true);
    auto gate = cb_gate_;
    auto* router = transport::HybridTransportRouter::Global();
    const auto sid = router->SubscribeScoped(
        watchdog_detail::kHeartbeatChannel,
        [this, gate](const void* data, size_t size,
                     const transport::MessageInfo&) {
          if (!gate->TryEnter()) return;
          struct GateGuard {
            std::shared_ptr<CallbackGate> g;
            ~GateGuard() { g->Exit(); }
          } guard{gate};
          OnHeartbeatBytes(data, size);
        },
        b);

    if (sid == 0) {
      cb_gate_->SetAlive(false);
      std::lock_guard<std::mutex> lk(mtx_);
      running_ = false;
      return false;
    }

    {
      std::unique_lock<std::mutex> lk(mtx_);
      if (stop_) {
        running_ = false;
        lk.unlock();
        router->UnsubscribeScoped(sid);
        return false;
      }
      sub_id_ = sid;
      worker_ = std::thread([this]() { WatchdogLoop(); });
    }
    return true;
  }

  void Stop() {
    const bool reentrant = cb_gate_->IsCurrentThreadActive();
    std::unique_lock<std::mutex> llk(lifecycle_mtx_, std::defer_lock);
    if (!reentrant) {
      llk.lock();
    }

    transport::HybridTransportRouter::SubscriptionId sid = 0;
    std::thread to_join;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      stop_ = true;
      running_ = false;
      sid = sub_id_;
      sub_id_ = 0;
      if (worker_.joinable()) {
        if (worker_.get_id() != std::this_thread::get_id()) {
          to_join = std::move(worker_);
        } else {
          std::lock_guard<std::mutex> rlk(retired_mtx_);
          retired_workers_.push_back(std::move(worker_));
        }
      }
    }
    cb_gate_->SetAlive(false);
    cv_.notify_all();

    if (sid != 0) {
      transport::HybridTransportRouter::Global()->UnsubscribeScoped(sid);
    }
    if (to_join.joinable()) {
      to_join.join();
    }
    if (!reentrant) {
      JoinRetiredWorkers();
    }
    cb_gate_->WaitDrained();
  }

  std::vector<NodeHealthSnapshot> GetSnapshots() const {
    const uint64_t now = watchdog_detail::NowMonoMs();
    std::lock_guard<std::mutex> lk(mtx_);
    std::vector<NodeHealthSnapshot> out;
    out.reserve(nodes_.size());
    for (const auto& kv : nodes_) {
      const auto& e = kv.second;
      NodeHealthSnapshot snap;
      snap.node_name = e.node_name;
      snap.state = e.state;
      snap.lifecycle_state = e.lifecycle_state;
      snap.last_seq = e.last_seq;
      snap.heartbeats_total = e.heartbeats_total;
      snap.restarts_total = e.restarts_total;
      snap.age_ms = (now >= e.last_hb_mono_ms) ? (now - e.last_hb_mono_ms) : 0;
      snap.restart_budget_exhausted = e.restart_budget_exhausted;
      out.push_back(std::move(snap));
    }
    std::sort(out.begin(), out.end(),
              [](const NodeHealthSnapshot& a, const NodeHealthSnapshot& b) {
                return a.node_name < b.node_name;
              });
    return out;
  }

  std::string ExportPrometheus() const {
    const auto snaps = GetSnapshots();
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "# HELP cyber_watchdog_node_health Node health state "
           "(0=HEALTHY,1=SUSPECT,2=DEGRADED,3=DEAD)\n";
    oss << "# TYPE cyber_watchdog_node_health gauge\n";
    for (const auto& s : snaps) {
      oss << "cyber_watchdog_node_health{node=\""
          << watchdog_detail::EscapePrometheusLabel(s.node_name) << "\"} "
          << static_cast<int>(s.state) << "\n";
    }
    oss << "# HELP cyber_watchdog_heartbeats_total Total heartbeats received\n";
    oss << "# TYPE cyber_watchdog_heartbeats_total counter\n";
    for (const auto& s : snaps) {
      oss << "cyber_watchdog_heartbeats_total{node=\""
          << watchdog_detail::EscapePrometheusLabel(s.node_name) << "\"} "
          << s.heartbeats_total << "\n";
    }
    oss << "# HELP cyber_watchdog_restarts_total Total restart triggers\n";
    oss << "# TYPE cyber_watchdog_restarts_total counter\n";
    for (const auto& s : snaps) {
      oss << "cyber_watchdog_restarts_total{node=\""
          << watchdog_detail::EscapePrometheusLabel(s.node_name) << "\"} "
          << s.restarts_total << "\n";
    }
    oss << "# HELP cyber_watchdog_last_heartbeat_age_ms Milliseconds since "
           "last heartbeat\n";
    oss << "# TYPE cyber_watchdog_last_heartbeat_age_ms gauge\n";
    for (const auto& s : snaps) {
      oss << "cyber_watchdog_last_heartbeat_age_ms{node=\""
          << watchdog_detail::EscapePrometheusLabel(s.node_name) << "\"} "
          << s.age_ms << "\n";
    }
    return oss.str();
  }

  std::string ExportJson() const {
    const auto snaps = GetSnapshots();
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"nodes\":[";
    for (size_t i = 0; i < snaps.size(); ++i) {
      if (i > 0) oss << ",";
      const auto& s = snaps[i];
      oss << "{\"node\":\"" << watchdog_detail::EscapeJsonString(s.node_name)
          << "\",\"state\":\"" << NodeHealthStateName(s.state)
          << "\",\"lifecycle_state\":" << static_cast<int>(s.lifecycle_state)
          << ",\"heartbeats_total\":" << s.heartbeats_total
          << ",\"restarts_total\":" << s.restarts_total
          << ",\"age_ms\":" << s.age_ms << ",\"restart_budget_exhausted\":"
          << (s.restart_budget_exhausted ? "true" : "false") << "}";
    }
    oss << "]}";
    return oss.str();
  }

 private:
  struct CallbackGate {
    std::mutex mtx;
    std::condition_variable cv;
    bool alive = false;
    int active_callbacks = 0;
    std::unordered_map<std::thread::id, int> active_threads;

    void SetAlive(bool v) {
      std::lock_guard<std::mutex> lk(mtx);
      alive = v;
    }

    bool TryEnter() {
      const auto tid = std::this_thread::get_id();
      std::lock_guard<std::mutex> lk(mtx);
      if (!alive) return false;
      ++active_callbacks;
      ++active_threads[tid];
      return true;
    }

    void Exit() {
      const auto tid = std::this_thread::get_id();
      std::lock_guard<std::mutex> lk(mtx);
      --active_callbacks;
      auto it = active_threads.find(tid);
      if (it != active_threads.end() && --it->second <= 0) {
        active_threads.erase(it);
      }
      cv.notify_all();
    }

    bool IsCurrentThreadActive() {
      const auto tid = std::this_thread::get_id();
      std::lock_guard<std::mutex> lk(mtx);
      auto it = active_threads.find(tid);
      return it != active_threads.end() && it->second > 0;
    }

    void WaitDrained() {
      const auto tid = std::this_thread::get_id();
      std::unique_lock<std::mutex> lk(mtx);
      cv.wait(lk, [this, tid]() {
        int own = 0;
        auto it = active_threads.find(tid);
        if (it != active_threads.end()) own = it->second;
        return active_callbacks <= own;
      });
    }
  };

  struct NodeRecord {
    std::string node_name;
    WatchdogPolicy policy;
    NodeHealthState state = NodeHealthState::kHealthy;
    uint8_t lifecycle_state = 0;
    uint64_t last_seq = 0;
    uint64_t last_uptime_ms = 0;
    uint64_t heartbeats_total = 0;
    uint64_t last_hb_mono_ms = 0;
    uint64_t restarts_total = 0;
    uint64_t next_restart_allowed_ms = 0;
    uint32_t consecutive_restarts = 0;
    bool restart_budget_exhausted = false;
    std::deque<uint64_t> restart_timestamps_ms;
  };

  struct PendingDispatch {
    EventCallback cb;
    WatchdogEvent ev;
  };

  static WatchdogPolicy NormalizePolicy(WatchdogPolicy p) {
    if (p.suspect_ms == 0) p.suspect_ms = 100;
    if (p.degrade_ms < p.suspect_ms) p.degrade_ms = p.suspect_ms;
    if (p.dead_ms < p.degrade_ms) p.dead_ms = p.degrade_ms;
    if (p.initial_backoff_ms == 0) p.initial_backoff_ms = 50;
    if (p.max_backoff_ms < p.initial_backoff_ms) {
      p.max_backoff_ms = p.initial_backoff_ms;
    }
    if (p.max_restarts_in_window > 0 && p.restart_window_ms == 0) {
      p.restart_window_ms = 1000;
    }
    return p;
  }

  void JoinRetiredWorkers() {
    std::vector<std::thread> to_join;
    {
      std::lock_guard<std::mutex> rlk(retired_mtx_);
      const auto self_tid = std::this_thread::get_id();
      for (auto it = retired_workers_.begin(); it != retired_workers_.end();) {
        if (it->joinable() && it->get_id() != self_tid) {
          to_join.push_back(std::move(*it));
          it = retired_workers_.erase(it);
        } else {
          ++it;
        }
      }
    }
    for (auto& t : to_join) {
      if (t.joinable()) t.join();
    }
  }

  void DispatchEvents(std::vector<PendingDispatch>&& list) {
    if (list.empty()) return;
    if (!cb_gate_->TryEnter()) return;
    struct Guard {
      std::shared_ptr<CallbackGate> g;
      ~Guard() { g->Exit(); }
    } guard{cb_gate_};

    for (const auto& item : list) {
      if (item.cb) {
        item.cb(item.ev);
      }
    }
  }

  void OnHeartbeatBytes(const void* data, size_t size) {
    HeartbeatFrame frame;
    if (!HeartbeatFrame::Decode(data, size, &frame)) return;
    const uint64_t now = watchdog_detail::NowMonoMs();

    std::vector<PendingDispatch> dispatches;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      if (stop_) return;
      auto it = nodes_.find(frame.node_name);
      if (it == nodes_.end()) {
        if (!auto_register_discovered_) return;
        auto& rec = nodes_[frame.node_name];
        rec.node_name = frame.node_name;
        rec.policy = default_policy_;
        it = nodes_.find(frame.node_name);
      }
      auto& rec = it->second;
      // Reject duplicate/replayed frames from the same boot epoch.
      if (rec.heartbeats_total > 0 && frame.seq <= rec.last_seq &&
          frame.uptime_ms >= rec.last_uptime_ms) {
        return;
      }
      const NodeHealthState prev = rec.state;
      rec.lifecycle_state = frame.lifecycle_state;
      rec.last_seq = frame.seq;
      rec.last_uptime_ms = frame.uptime_ms;
      ++rec.heartbeats_total;
      rec.last_hb_mono_ms = now;
      rec.state = NodeHealthState::kHealthy;
      rec.consecutive_restarts = 0;
      rec.next_restart_allowed_ms = 0;
      rec.restart_budget_exhausted = false;

      if ((prev == NodeHealthState::kDegraded ||
           prev == NodeHealthState::kDead) &&
          on_recover_) {
        WatchdogEvent ev;
        ev.node_name = rec.node_name;
        ev.prev_state = prev;
        ev.new_state = NodeHealthState::kHealthy;
        ev.age_ms = 0;
        ev.restarts_total = rec.restarts_total;
        dispatches.push_back(PendingDispatch{on_recover_, std::move(ev)});
      }
    }
    DispatchEvents(std::move(dispatches));
  }

  void WatchdogLoop() {
    while (true) {
      const uint64_t now = watchdog_detail::NowMonoMs();
      std::vector<PendingDispatch> dispatches;
      {
        std::lock_guard<std::mutex> lk(mtx_);
        if (stop_) break;
        for (auto& kv : nodes_) {
          auto& rec = kv.second;
          const uint64_t age =
              (now >= rec.last_hb_mono_ms) ? (now - rec.last_hb_mono_ms) : 0;
          const NodeHealthState prev = rec.state;

          if (age >= rec.policy.dead_ms) {
            rec.state = NodeHealthState::kDead;
            if (prev != NodeHealthState::kDead && on_dead_) {
              WatchdogEvent ev{rec.node_name, prev, NodeHealthState::kDead, age,
                               rec.restarts_total};
              dispatches.push_back(PendingDispatch{on_dead_, std::move(ev)});
            }
            if (rec.policy.max_restarts_in_window == 0) {
              rec.restart_budget_exhausted = false;
            } else {
              while (!rec.restart_timestamps_ms.empty() &&
                     now >= rec.restart_timestamps_ms.front() &&
                     (now - rec.restart_timestamps_ms.front()) >=
                         rec.policy.restart_window_ms) {
                rec.restart_timestamps_ms.pop_front();
              }
              if (rec.restart_timestamps_ms.size() <
                  rec.policy.max_restarts_in_window) {
                if (now >= rec.next_restart_allowed_ms) {
                  rec.restart_timestamps_ms.push_back(now);
                  ++rec.restarts_total;
                  const uint32_t shift =
                      std::min<uint32_t>(rec.consecutive_restarts, 10u);
                  const uint64_t backoff = std::min<uint64_t>(
                      static_cast<uint64_t>(rec.policy.initial_backoff_ms)
                          << shift,
                      rec.policy.max_backoff_ms);
                  ++rec.consecutive_restarts;
                  rec.next_restart_allowed_ms = now + backoff;
                  rec.restart_budget_exhausted =
                      (rec.restart_timestamps_ms.size() >=
                       rec.policy.max_restarts_in_window);
                  if (on_restart_) {
                    WatchdogEvent ev{rec.node_name, prev,
                                     NodeHealthState::kDead, age,
                                     rec.restarts_total};
                    dispatches.push_back(
                        PendingDispatch{on_restart_, std::move(ev)});
                  }
                } else {
                  rec.restart_budget_exhausted = false;
                }
              } else {
                rec.restart_budget_exhausted = true;
              }
            }
          } else if (age >= rec.policy.degrade_ms) {
            rec.state = NodeHealthState::kDegraded;
            if (prev != NodeHealthState::kDegraded && on_degrade_) {
              WatchdogEvent ev{rec.node_name, prev, NodeHealthState::kDegraded,
                               age, rec.restarts_total};
              dispatches.push_back(PendingDispatch{on_degrade_, std::move(ev)});
            }
          } else if (age >= rec.policy.suspect_ms) {
            rec.state = NodeHealthState::kSuspect;
          }
        }
      }

      DispatchEvents(std::move(dispatches));

      std::unique_lock<std::mutex> lk(mtx_);
      if (cv_.wait_for(lk, std::chrono::milliseconds(tick_ms_),
                       [this]() { return stop_; })) {
        break;
      }
    }
  }

  transport::TransportBackendPtr backend_;
  uint32_t tick_ms_;
  bool auto_register_discovered_;
  WatchdogPolicy default_policy_;
  std::shared_ptr<CallbackGate> cb_gate_;

  std::mutex lifecycle_mtx_;
  mutable std::mutex mtx_;
  std::condition_variable cv_;
  bool running_ = false;
  bool stop_ = false;
  transport::HybridTransportRouter::SubscriptionId sub_id_ = 0;
  std::thread worker_;
  std::mutex retired_mtx_;
  std::vector<std::thread> retired_workers_;
  std::unordered_map<std::string, NodeRecord> nodes_;

  EventCallback on_degrade_;
  EventCallback on_dead_;
  EventCallback on_restart_;
  EventCallback on_recover_;
};

}  // namespace sysmo
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_SYSMO_WATCHDOG_H_
