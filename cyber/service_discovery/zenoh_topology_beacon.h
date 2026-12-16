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

#ifndef CYBER_SERVICE_DISCOVERY_ZENOH_TOPOLOGY_BEACON_H_
#define CYBER_SERVICE_DISCOVERY_ZENOH_TOPOLOGY_BEACON_H_

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace service_discovery {

inline constexpr const char* kZenohTopologyAnnounceChannel =
    "/cyber/topology/announce";
inline constexpr const char* kZenohTopologyDiscoverChannel =
    "/cyber/topology/discover";
inline constexpr const char* kZenohTopologyNodeServicePrefix =
    "/cyber/topology/node/";

struct TopologyNodeSnapshot {
  std::string node_name;
  std::string host_name;
  int32_t pid = 0;
  uint64_t timestamp_ns = 0;
  std::vector<std::string> writers;
  std::vector<std::string> readers;
  std::vector<std::string> services;
  std::vector<std::string> clients;
  // Maps channel or service name -> active transport backend name
  // (e.g. "iceoryx2", "zenoh", "local").
  std::unordered_map<std::string, std::string> channel_backends;
};

namespace detail {

inline constexpr uint8_t kTopologyWireMagic[4] = {'Z', 'T', 'P', '1'};
inline constexpr uint32_t kMaxTopologyEntries = 4096;
inline constexpr uint32_t kMaxTopologyStringLen = 1024;
inline constexpr size_t kMaxTopologyWireBytes = 1u << 20;  // 1 MiB

inline const void*& ActiveBeaconCallbackState() {
  thread_local const void* state_ptr = nullptr;
  return state_ptr;
}

inline void AppendU32LE(std::string* out, uint32_t v) {
  uint8_t b[4] = {
      static_cast<uint8_t>(v & 0xFFu),
      static_cast<uint8_t>((v >> 8) & 0xFFu),
      static_cast<uint8_t>((v >> 16) & 0xFFu),
      static_cast<uint8_t>((v >> 24) & 0xFFu),
  };
  out->append(reinterpret_cast<const char*>(b), 4);
}

inline void AppendU64LE(std::string* out, uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    out->push_back(static_cast<char>((v >> (i * 8)) & 0xFFu));
  }
}

inline bool ReadU32LE(const uint8_t* data, size_t size, size_t* off,
                      uint32_t* out) {
  if (*off > size || size - *off < 4) return false;
  const uint8_t* p = data + *off;
  *out = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
  *off += 4;
  return true;
}

inline bool ReadU64LE(const uint8_t* data, size_t size, size_t* off,
                      uint64_t* out) {
  if (*off > size || size - *off < 8) return false;
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= static_cast<uint64_t>(data[*off + i]) << (i * 8);
  }
  *off += 8;
  *out = v;
  return true;
}

inline bool AppendStr(std::string* out, const std::string& s) {
  if (s.size() > kMaxTopologyStringLen) return false;
  if (out->size() + 4 + s.size() > kMaxTopologyWireBytes) return false;
  AppendU32LE(out, static_cast<uint32_t>(s.size()));
  out->append(s);
  return true;
}

inline bool ReadStr(const uint8_t* data, size_t size, size_t* off,
                    std::string* out) {
  uint32_t len = 0;
  if (!ReadU32LE(data, size, off, &len) || len > kMaxTopologyStringLen ||
      *off > size || size - *off < len) {
    return false;
  }
  out->assign(reinterpret_cast<const char*>(data + *off), len);
  *off += len;
  return true;
}

inline bool AppendStrVec(std::string* out,
                         const std::vector<std::string>& vec) {
  if (vec.size() > kMaxTopologyEntries) return false;
  if (out->size() + 4 > kMaxTopologyWireBytes) return false;
  AppendU32LE(out, static_cast<uint32_t>(vec.size()));
  for (const auto& s : vec) {
    if (s.empty() || !AppendStr(out, s)) return false;
  }
  return true;
}

inline bool ReadStrVec(const uint8_t* data, size_t size, size_t* off,
                       std::vector<std::string>* out) {
  uint32_t count = 0;
  if (!ReadU32LE(data, size, off, &count) || count > kMaxTopologyEntries ||
      count > (size - *off) / 4) {
    return false;
  }
  out->clear();
  out->reserve(count);
  for (uint32_t i = 0; i < count; ++i) {
    std::string s;
    if (!ReadStr(data, size, off, &s) || s.empty()) return false;
    out->push_back(std::move(s));
  }
  return true;
}

// Injective encoding for Zenoh key segments: preserves [A-Za-z0-9.-] and
// escapes all other bytes (including '_') as "_XX" uppercase hex.
inline std::string SanitizeTopologyNodeKey(const std::string& node_name) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(node_name.size());
  for (unsigned char c : node_name) {
    const bool safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') || c == '.' || c == '-';
    if (safe) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('_');
      out.push_back(kHex[(c >> 4) & 0x0Fu]);
      out.push_back(kHex[c & 0x0Fu]);
    }
  }
  return out;
}

inline uint64_t NowSystemNs() {
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                      std::chrono::system_clock::now().time_since_epoch())
                      .count();
  return ns > 0 ? static_cast<uint64_t>(ns) : 0u;
}

}  // namespace detail

inline bool SerializeTopologySnapshot(const TopologyNodeSnapshot& snap,
                                      std::string* out) {
  if (out == nullptr || snap.node_name.empty() || snap.pid < 0) return false;
  std::string buf;
  buf.reserve(256);
  buf.append(reinterpret_cast<const char*>(detail::kTopologyWireMagic), 4);
  if (!detail::AppendStr(&buf, snap.node_name)) return false;
  if (!detail::AppendStr(&buf, snap.host_name)) return false;
  if (buf.size() + 12 > detail::kMaxTopologyWireBytes) return false;
  detail::AppendU32LE(&buf, static_cast<uint32_t>(snap.pid));
  detail::AppendU64LE(&buf, snap.timestamp_ns);
  if (!detail::AppendStrVec(&buf, snap.writers)) return false;
  if (!detail::AppendStrVec(&buf, snap.readers)) return false;
  if (!detail::AppendStrVec(&buf, snap.services)) return false;
  if (!detail::AppendStrVec(&buf, snap.clients)) return false;

  if (snap.channel_backends.size() > detail::kMaxTopologyEntries) return false;
  if (buf.size() + 4 > detail::kMaxTopologyWireBytes) return false;
  detail::AppendU32LE(&buf, static_cast<uint32_t>(snap.channel_backends.size()));
  for (const auto& kv : snap.channel_backends) {
    if (kv.first.empty()) return false;
    if (!detail::AppendStr(&buf, kv.first)) return false;
    if (!detail::AppendStr(&buf, kv.second)) return false;
  }
  if (buf.size() > detail::kMaxTopologyWireBytes) return false;
  *out = std::move(buf);
  return true;
}

inline bool DeserializeTopologySnapshot(const void* data, size_t size,
                                        TopologyNodeSnapshot* out) {
  if (data == nullptr || out == nullptr || size < 4 ||
      size > detail::kMaxTopologyWireBytes) {
    return false;
  }
  const auto* bytes = static_cast<const uint8_t*>(data);
  if (std::memcmp(bytes, detail::kTopologyWireMagic, 4) != 0) {
    return false;
  }
  size_t off = 4;
  TopologyNodeSnapshot tmp;
  if (!detail::ReadStr(bytes, size, &off, &tmp.node_name) ||
      tmp.node_name.empty()) {
    return false;
  }
  if (!detail::ReadStr(bytes, size, &off, &tmp.host_name)) return false;
  uint32_t pid_u32 = 0;
  if (!detail::ReadU32LE(bytes, size, &off, &pid_u32)) return false;
  const int32_t pid_i32 = static_cast<int32_t>(pid_u32);
  if (pid_i32 < 0) return false;
  tmp.pid = pid_i32;
  if (!detail::ReadU64LE(bytes, size, &off, &tmp.timestamp_ns)) return false;
  if (!detail::ReadStrVec(bytes, size, &off, &tmp.writers)) return false;
  if (!detail::ReadStrVec(bytes, size, &off, &tmp.readers)) return false;
  if (!detail::ReadStrVec(bytes, size, &off, &tmp.services)) return false;
  if (!detail::ReadStrVec(bytes, size, &off, &tmp.clients)) return false;

  uint32_t map_count = 0;
  if (!detail::ReadU32LE(bytes, size, &off, &map_count) ||
      map_count > detail::kMaxTopologyEntries ||
      map_count > (size - off) / 8) {
    return false;
  }
  tmp.channel_backends.reserve(map_count);
  for (uint32_t i = 0; i < map_count; ++i) {
    std::string k;
    std::string v;
    if (!detail::ReadStr(bytes, size, &off, &k) || k.empty() ||
        !detail::ReadStr(bytes, size, &off, &v)) {
      return false;
    }
    if (!tmp.channel_backends.emplace(std::move(k), std::move(v)).second) {
      return false;  // Reject duplicate keys on wire.
    }
  }
  if (off != size) return false;
  *out = std::move(tmp);
  return true;
}

// Zero-DDS topology discovery & live inspection beacon running directly over
// a V11 ITransportBackend (e.g. Zenoh Pub/Sub + Queryable RPC).
class ZenohTopologyBeacon {
 public:
  using PeerUpdateCallback = std::function<void(const TopologyNodeSnapshot&)>;

  ZenohTopologyBeacon() = default;
  ~ZenohTopologyBeacon() { Stop(); }

  ZenohTopologyBeacon(const ZenohTopologyBeacon&) = delete;
  ZenohTopologyBeacon& operator=(const ZenohTopologyBeacon&) = delete;

  bool Start(transport::TransportBackendPtr backend,
             TopologyNodeSnapshot initial_snapshot,
             PeerUpdateCallback on_peer_update = nullptr) {
    if (!backend || initial_snapshot.node_name.empty()) {
      return false;
    }
    if (initial_snapshot.timestamp_ns == 0) {
      initial_snapshot.timestamp_ns = detail::NowSystemNs();
    }
    std::string initial_wire;
    if (!SerializeTopologySnapshot(initial_snapshot, &initial_wire)) {
      return false;
    }

    Stop();

    uint64_t my_gen = 0;
    {
      std::lock_guard<std::mutex> lk(ctrl_mtx_);
      my_gen = ++generation_;
    }

    auto state = std::make_shared<State>();
    state->alive.store(false, std::memory_order_relaxed);
    state->backend = backend;
    state->local_snapshot = std::move(initial_snapshot);
    state->on_peer_update = std::move(on_peer_update);
    state->service_name = std::string(kZenohTopologyNodeServicePrefix) +
                          detail::SanitizeTopologyNodeKey(
                              state->local_snapshot.node_name);
    state->peers[state->local_snapshot.node_name] = state->local_snapshot;

    auto* router = transport::HybridTransportRouter::Global();
    const auto announce_sub = router->SubscribeScoped(
        kZenohTopologyAnnounceChannel,
        [state](const void* data, size_t size, const transport::MessageInfo&) {
          if (!state->alive.load(std::memory_order_acquire)) return;
          TopologyNodeSnapshot snap;
          if (!DeserializeTopologySnapshot(data, size, &snap)) return;
          PeerUpdateCallback cb;
          {
            std::lock_guard<std::mutex> lk(state->mtx);
            if (!state->alive.load(std::memory_order_acquire)) return;
            if (snap.node_name == state->local_snapshot.node_name) {
              return;  // Never let remote traffic overwrite local snapshot.
            }
            auto it = state->peers.find(snap.node_name);
            if (it != state->peers.end()) {
              if (snap.timestamp_ns < it->second.timestamp_ns) {
                return;  // Reject stale out-of-order announcement.
              }
              it->second = snap;
            } else {
              if (state->peers.size() >= detail::kMaxTopologyEntries) {
                return;
              }
              state->peers.emplace(snap.node_name, snap);
            }
            cb = state->on_peer_update;
            if (cb) {
              ++state->active_callbacks;
            }
          }
          if (cb) {
            const void* prev_active = detail::ActiveBeaconCallbackState();
            detail::ActiveBeaconCallbackState() = state.get();
            struct CallbackExitGuard {
              std::shared_ptr<State> s;
              const void* prev;
              ~CallbackExitGuard() {
                detail::ActiveBeaconCallbackState() = prev;
                std::lock_guard<std::mutex> lk(s->mtx);
                if (s->active_callbacks > 0) {
                  --s->active_callbacks;
                }
                if (s->active_callbacks == 0) {
                  s->cb_done_cv.notify_all();
                }
              }
            } guard{state, prev_active};
            try {
              cb(snap);
            } catch (...) {
            }
          }
        },
        backend);

    if (announce_sub == 0) {
      return false;
    }

    // Coalescing discover handler: never calls Publish() synchronously on the
    // Zenoh callback thread to avoid Tokio reentrancy / mutual deadlock.
    const auto discover_sub = router->SubscribeScoped(
        kZenohTopologyDiscoverChannel,
        [state](const void*, size_t, const transport::MessageInfo&) {
          if (!state->alive.load(std::memory_order_acquire)) return;
          {
            std::lock_guard<std::mutex> lk(state->refresh_mtx);
            if (!state->alive.load(std::memory_order_acquire)) return;
            state->refresh_pending = true;
          }
          state->refresh_cv.notify_one();
        },
        backend);

    if (discover_sub == 0) {
      router->UnsubscribeScoped(announce_sub);
      return false;
    }

    bool rpc_registered = false;
    if (backend->SupportsRpc()) {
      rpc_registered = backend->RegisterService(
          state->service_name,
          [state](const void*, size_t, std::string* out_resp) -> bool {
            if (!out_resp || !state->alive.load(std::memory_order_acquire)) {
              return false;
            }
            std::lock_guard<std::mutex> lk(state->mtx);
            if (!state->alive.load(std::memory_order_acquire)) return false;
            return SerializeTopologySnapshot(state->local_snapshot, out_resp);
          });
      if (!rpc_registered) {
        router->UnsubscribeScoped(discover_sub);
        router->UnsubscribeScoped(announce_sub);
        return false;
      }
    }

    {
      std::lock_guard<std::mutex> lk(ctrl_mtx_);
      if (generation_ != my_gen) {
        // Concurrent Start() or Stop() superseded this call; roll back cleanly.
        if (rpc_registered) {
          backend->UnregisterService(state->service_name);
        }
        router->UnsubscribeScoped(discover_sub);
        router->UnsubscribeScoped(announce_sub);
        return false;
      }
      state->alive.store(true, std::memory_order_release);
      state->refresh_thread = std::thread([state]() { RefreshLoop(state); });
      state_ = state;
      announce_sub_id_ = announce_sub;
      discover_sub_id_ = discover_sub;
      rpc_registered_ = rpc_registered;
    }

    (void)AnnounceNow();
    return true;
  }

  void Stop() {
    std::shared_ptr<State> state;
    transport::HybridTransportRouter::SubscriptionId announce_id = 0;
    transport::HybridTransportRouter::SubscriptionId discover_id = 0;
    bool rpc_reg = false;
    {
      std::lock_guard<std::mutex> lk(ctrl_mtx_);
      ++generation_;
      state = std::move(state_);
      announce_id = announce_sub_id_;
      discover_id = discover_sub_id_;
      rpc_reg = rpc_registered_;
      announce_sub_id_ = 0;
      discover_sub_id_ = 0;
      rpc_registered_ = false;
    }
    if (!state) return;

    state->alive.store(false, std::memory_order_release);
    {
      std::lock_guard<std::mutex> lk(state->refresh_mtx);
      state->refresh_pending = false;
    }
    state->refresh_cv.notify_all();

    if (rpc_reg && state->backend) {
      state->backend->UnregisterService(state->service_name);
    }
    auto* router = transport::HybridTransportRouter::Global();
    if (discover_id != 0) {
      router->UnsubscribeScoped(discover_id);
    }
    if (announce_id != 0) {
      router->UnsubscribeScoped(announce_id);
    }

    if (state->refresh_thread.joinable() &&
        state->refresh_thread.get_id() != std::this_thread::get_id()) {
      state->refresh_thread.join();
    }

    // Drain any in-flight on_peer_update callbacks unless Stop() was invoked
    // reentrantly from inside this beacon's own callback.
    if (detail::ActiveBeaconCallbackState() != state.get()) {
      std::unique_lock<std::mutex> lk(state->mtx);
      state->cb_done_cv.wait(lk,
                             [&]() { return state->active_callbacks == 0; });
      state->on_peer_update = nullptr;
    } else {
      std::lock_guard<std::mutex> lk(state->mtx);
      state->on_peer_update = nullptr;
    }
  }

  bool UpdateSnapshot(TopologyNodeSnapshot snapshot) {
    std::shared_ptr<State> state;
    {
      std::lock_guard<std::mutex> lk(ctrl_mtx_);
      state = state_;
    }
    if (!state || !state->alive.load(std::memory_order_acquire)) return false;
    if (snapshot.timestamp_ns == 0) {
      snapshot.timestamp_ns = detail::NowSystemNs();
    }
    std::string wire;
    transport::TransportBackendPtr be;
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      if (!state->alive.load(std::memory_order_acquire)) return false;
      if (snapshot.node_name.empty()) {
        snapshot.node_name = state->local_snapshot.node_name;
      } else if (snapshot.node_name != state->local_snapshot.node_name) {
        return false;  // Cannot rename a running beacon's node identity.
      }
      if (snapshot.timestamp_ns < state->local_snapshot.timestamp_ns) {
        snapshot.timestamp_ns = state->local_snapshot.timestamp_ns;
      }
      if (!SerializeTopologySnapshot(snapshot, &wire)) {
        return false;
      }
      state->local_snapshot = snapshot;
      state->peers[snapshot.node_name] = std::move(snapshot);
      be = state->backend;
    }
    if (!be) return false;
    transport::MessageInfo info;
    return be->Publish(kZenohTopologyAnnounceChannel, wire.data(), wire.size(),
                       info);
  }

  bool AnnounceNow() const {
    std::shared_ptr<State> state;
    {
      std::lock_guard<std::mutex> lk(ctrl_mtx_);
      state = state_;
    }
    if (!state || !state->alive.load(std::memory_order_acquire)) return false;
    std::string wire;
    transport::TransportBackendPtr be;
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      if (!state->alive.load(std::memory_order_acquire)) return false;
      be = state->backend;
      if (!SerializeTopologySnapshot(state->local_snapshot, &wire)) {
        return false;
      }
    }
    if (!be) return false;
    transport::MessageInfo info;
    return be->Publish(kZenohTopologyAnnounceChannel, wire.data(), wire.size(),
                       info);
  }

  bool RequestRefresh() const {
    std::shared_ptr<State> state;
    {
      std::lock_guard<std::mutex> lk(ctrl_mtx_);
      state = state_;
    }
    if (!state || !state->backend ||
        !state->alive.load(std::memory_order_acquire)) {
      return false;
    }
    const uint8_t ping = 1;
    transport::MessageInfo info;
    return state->backend->Publish(kZenohTopologyDiscoverChannel, &ping, 1,
                                   info);
  }

  bool QueryNode(const std::string& node_name, uint64_t timeout_ms,
                 TopologyNodeSnapshot* out) {
    if (node_name.empty() || out == nullptr) return false;
    std::shared_ptr<State> state;
    {
      std::lock_guard<std::mutex> lk(ctrl_mtx_);
      state = state_;
    }
    if (!state || !state->alive.load(std::memory_order_acquire) ||
        !state->backend || !state->backend->SupportsRpc()) {
      return false;
    }
    const std::string svc = std::string(kZenohTopologyNodeServicePrefix) +
                            detail::SanitizeTopologyNodeKey(node_name);
    std::string resp_bytes;
    if (!state->backend->CallService(svc, nullptr, 0,
                                     timeout_ms == 0 ? 1 : timeout_ms,
                                     &resp_bytes)) {
      return false;
    }
    TopologyNodeSnapshot snap;
    if (!DeserializeTopologySnapshot(resp_bytes.data(), resp_bytes.size(),
                                     &snap) ||
        snap.node_name != node_name) {
      return false;
    }
    {
      std::lock_guard<std::mutex> lk(state->mtx);
      if (state->alive.load(std::memory_order_acquire) &&
          snap.node_name != state->local_snapshot.node_name) {
        auto it = state->peers.find(snap.node_name);
        if (it != state->peers.end()) {
          if (snap.timestamp_ns >= it->second.timestamp_ns) {
            it->second = snap;
          }
        } else if (state->peers.size() < detail::kMaxTopologyEntries) {
          state->peers.emplace(snap.node_name, snap);
        }
      }
    }
    *out = std::move(snap);
    return true;
  }

  std::vector<TopologyNodeSnapshot> ListNodes() const {
    std::shared_ptr<State> state;
    {
      std::lock_guard<std::mutex> lk(ctrl_mtx_);
      state = state_;
    }
    std::vector<TopologyNodeSnapshot> res;
    if (!state) return res;
    std::lock_guard<std::mutex> lk(state->mtx);
    res.reserve(state->peers.size());
    for (const auto& kv : state->peers) {
      res.push_back(kv.second);
    }
    return res;
  }

  bool GetNode(const std::string& node_name, TopologyNodeSnapshot* out) const {
    if (out == nullptr) return false;
    std::shared_ptr<State> state;
    {
      std::lock_guard<std::mutex> lk(ctrl_mtx_);
      state = state_;
    }
    if (!state) return false;
    std::lock_guard<std::mutex> lk(state->mtx);
    auto it = state->peers.find(node_name);
    if (it == state->peers.end()) return false;
    *out = it->second;
    return true;
  }

 private:
  struct State {
    std::atomic<bool> alive{false};
    std::mutex mtx;
    std::condition_variable cb_done_cv;
    size_t active_callbacks = 0;
    transport::TransportBackendPtr backend;
    std::string service_name;
    TopologyNodeSnapshot local_snapshot;
    std::unordered_map<std::string, TopologyNodeSnapshot> peers;
    PeerUpdateCallback on_peer_update;

    std::mutex refresh_mtx;
    std::condition_variable refresh_cv;
    bool refresh_pending = false;
    std::thread refresh_thread;
  };

  static void RefreshLoop(const std::shared_ptr<State>& state) {
    while (true) {
      {
        std::unique_lock<std::mutex> lk(state->refresh_mtx);
        state->refresh_cv.wait(lk, [&]() {
          return !state->alive.load(std::memory_order_acquire) ||
                 state->refresh_pending;
        });
        if (!state->alive.load(std::memory_order_acquire)) {
          return;
        }
        state->refresh_pending = false;
      }

      std::string wire;
      transport::TransportBackendPtr be;
      {
        std::lock_guard<std::mutex> lk(state->mtx);
        if (!state->alive.load(std::memory_order_acquire)) return;
        be = state->backend;
        if (!SerializeTopologySnapshot(state->local_snapshot, &wire)) {
          continue;
        }
      }
      if (be) {
        transport::MessageInfo info;
        (void)be->Publish(kZenohTopologyAnnounceChannel, wire.data(),
                          wire.size(), info);
      }
    }
  }

  mutable std::mutex ctrl_mtx_;
  uint64_t generation_ = 0;
  std::shared_ptr<State> state_;
  transport::HybridTransportRouter::SubscriptionId announce_sub_id_ = 0;
  transport::HybridTransportRouter::SubscriptionId discover_sub_id_ = 0;
  bool rpc_registered_ = false;
};

}  // namespace service_discovery
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_SERVICE_DISCOVERY_ZENOH_TOPOLOGY_BEACON_H_
