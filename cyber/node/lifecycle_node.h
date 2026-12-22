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

#ifndef CYBER_NODE_LIFECYCLE_NODE_H_
#define CYBER_NODE_LIFECYCLE_NODE_H_

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/node/node.h"
#include "cyber/node/writer.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {

std::unique_ptr<Node> CreateNode(const std::string& node_name,
                                 const std::string& name_space);

// Deterministic Managed Lifecycle states (ROS 2 / AUTOSAR-inspired, zero DDS).
enum class LifecycleState : uint8_t {
  kUnconfigured = 1,
  kInactive = 2,
  kActive = 3,
  kFinalized = 4,
  kErrorProcessing = 5,
};

enum class LifecycleTransition : uint8_t {
  kConfigure = 1,
  kActivate = 2,
  kDeactivate = 3,
  kCleanup = 4,
  kShutdown = 5,
};

enum class CallbackReturn : uint8_t {
  kSuccess = 0,
  kFailure = 1,
  kError = 2,
};

inline bool IsValidLifecycleState(uint8_t v) noexcept {
  return v >= static_cast<uint8_t>(LifecycleState::kUnconfigured) &&
         v <= static_cast<uint8_t>(LifecycleState::kErrorProcessing);
}

inline bool IsValidLifecycleTransition(uint8_t v) noexcept {
  return v >= static_cast<uint8_t>(LifecycleTransition::kConfigure) &&
         v <= static_cast<uint8_t>(LifecycleTransition::kShutdown);
}

inline const char* LifecycleStateName(LifecycleState s) noexcept {
  switch (s) {
    case LifecycleState::kUnconfigured:
      return "UNCONFIGURED";
    case LifecycleState::kInactive:
      return "INACTIVE";
    case LifecycleState::kActive:
      return "ACTIVE";
    case LifecycleState::kFinalized:
      return "FINALIZED";
    case LifecycleState::kErrorProcessing:
      return "ERROR_PROCESSING";
    default:
      return "UNKNOWN";
  }
}

inline const char* LifecycleTransitionName(LifecycleTransition t) noexcept {
  switch (t) {
    case LifecycleTransition::kConfigure:
      return "CONFIGURE";
    case LifecycleTransition::kActivate:
      return "ACTIVATE";
    case LifecycleTransition::kDeactivate:
      return "DEACTIVATE";
    case LifecycleTransition::kCleanup:
      return "CLEANUP";
    case LifecycleTransition::kShutdown:
      return "SHUTDOWN";
    default:
      return "UNKNOWN";
  }
}

namespace lifecycle_detail {

constexpr const char kWireMagic[4] = {'Z', 'L', 'C', '1'};
constexpr uint8_t kWireVersion = 1;
constexpr size_t kMaxNodeNameBytes = 4096;
constexpr const char* kEventsChannel = "/cyber/lifecycle/events";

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

inline uint64_t NowSysNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

inline std::string SanitizeNodeKey(const std::string& name) {
  std::string out;
  out.reserve(name.size());
  for (char c : name) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_' || c == '-') {
      out.push_back(c);
    } else {
      out.push_back('_');
    }
  }
  if (out.empty()) out = "unnamed";
  return out;
}

inline std::string GetStateServiceName(const std::string& node_name) {
  return "/cyber/lifecycle/node/" + SanitizeNodeKey(node_name) + "/get_state";
}

inline std::string ChangeStateServiceName(const std::string& node_name) {
  return "/cyber/lifecycle/node/" + SanitizeNodeKey(node_name) +
         "/change_state";
}

}  // namespace lifecycle_detail

struct LifecycleTransitionEvent {
  std::string node_name;
  LifecycleState prev_state = LifecycleState::kUnconfigured;
  LifecycleState new_state = LifecycleState::kUnconfigured;
  LifecycleTransition transition = LifecycleTransition::kConfigure;
  bool ok = false;
  uint64_t timestamp_ns = 0;

  std::string Encode() const {
    const size_t clamped_len =
        std::min(node_name.size(), lifecycle_detail::kMaxNodeNameBytes);
    std::string out;
    out.reserve(21 + clamped_len);
    out.append(lifecycle_detail::kWireMagic, 4);
    out.push_back(static_cast<char>(lifecycle_detail::kWireVersion));
    out.push_back(static_cast<char>(static_cast<uint8_t>(prev_state)));
    out.push_back(static_cast<char>(static_cast<uint8_t>(new_state)));
    out.push_back(static_cast<char>(static_cast<uint8_t>(transition)));
    out.push_back(static_cast<char>(ok ? 1 : 0));
    lifecycle_detail::AppendU64Le(&out, timestamp_ns);
    lifecycle_detail::AppendU32Le(&out, static_cast<uint32_t>(clamped_len));
    out.append(node_name.data(), clamped_len);
    return out;
  }

  static bool Decode(const void* data, size_t len,
                     LifecycleTransitionEvent* out) {
    if (!data || !out || len < 21) return false;
    const auto* p = static_cast<const uint8_t*>(data);
    if (std::memcmp(p, lifecycle_detail::kWireMagic, 4) != 0) return false;
    if (p[4] != lifecycle_detail::kWireVersion) return false;
    if (!IsValidLifecycleState(p[5]) || !IsValidLifecycleState(p[6]) ||
        !IsValidLifecycleTransition(p[7])) {
      return false;
    }
    LifecycleTransitionEvent ev;
    ev.prev_state = static_cast<LifecycleState>(p[5]);
    ev.new_state = static_cast<LifecycleState>(p[6]);
    ev.transition = static_cast<LifecycleTransition>(p[7]);
    ev.ok = (p[8] != 0);
    size_t off = 9;
    if (!lifecycle_detail::ReadU64Le(p, len, &off, &ev.timestamp_ns)) {
      return false;
    }
    uint32_t nlen = 0;
    if (!lifecycle_detail::ReadU32Le(p, len, &off, &nlen)) return false;
    if (nlen > lifecycle_detail::kMaxNodeNameBytes || nlen != len - off) {
      return false;
    }
    ev.node_name.assign(reinterpret_cast<const char*>(p + off), nlen);
    *out = std::move(ev);
    return true;
  }
};

// Synchronized publish gate shared between LifecycleNode and all its
// LifecycleWriter<M> instances. Deactivate()/Shutdown() flip `active` off and
// wait for all in-flight publishes to drain before running teardown hooks.
struct LifecycleGate {
  std::atomic<bool> active{false};
  std::mutex mtx;
  std::condition_variable cv;
  int in_flight = 0;

  bool TryEnter() {
    std::lock_guard<std::mutex> lk(mtx);
    if (!active.load(std::memory_order_acquire)) return false;
    ++in_flight;
    return true;
  }

  void Exit() {
    std::lock_guard<std::mutex> lk(mtx);
    if (--in_flight == 0) {
      cv.notify_all();
    }
  }

  void DeactivateAndDrain() {
    std::unique_lock<std::mutex> lk(mtx);
    active.store(false, std::memory_order_release);
    cv.wait(lk, [this]() { return in_flight == 0; });
  }

  void Activate() {
    std::lock_guard<std::mutex> lk(mtx);
    active.store(true, std::memory_order_release);
  }
};

// Gated writer: drops all publishes and rejects zero-copy loans whenever its
// owning LifecycleNode is not in LifecycleState::kActive.
template <typename MessageT>
class LifecycleWriter {
 public:
  LifecycleWriter(std::shared_ptr<Writer<MessageT>> inner,
                  std::shared_ptr<LifecycleGate> gate)
      : inner_(std::move(inner)), gate_(std::move(gate)) {}

  bool IsActivated() const noexcept {
    return gate_ && gate_->active.load(std::memory_order_acquire);
  }

  bool Write(const MessageT& msg) {
    if (!inner_ || !gate_ || !gate_->TryEnter()) return false;
    struct Guard {
      LifecycleGate* g;
      ~Guard() { g->Exit(); }
    } guard{gate_.get()};
    return inner_->Write(msg);
  }

  bool Write(const std::shared_ptr<MessageT>& msg_ptr) {
    if (!inner_ || !gate_ || !gate_->TryEnter()) return false;
    struct Guard {
      LifecycleGate* g;
      ~Guard() { g->Exit(); }
    } guard{gate_.get()};
    return inner_->Write(msg_ptr);
  }

  transport::LoanedBuffer LoanRaw(size_t size) {
    if (!IsActivated() || !inner_) return transport::LoanedBuffer{};
    return inner_->LoanRaw(size);
  }

  bool WriteLoaned(transport::LoanedBuffer&& buffer) {
    if (!inner_ || !gate_ || !gate_->TryEnter()) {
      buffer.reset();
      return false;
    }
    struct Guard {
      LifecycleGate* g;
      ~Guard() { g->Exit(); }
    } guard{gate_.get()};
    return inner_->WriteLoaned(std::move(buffer));
  }

  template <typename T = MessageT,
            typename std::enable_if<message::IsPodMessageV<T>, int>::type = 0>
  message::LoanedPod<T> LoanPod() {
    if (!IsActivated() || !inner_) return message::LoanedPod<T>{};
    return inner_->LoanPod();
  }

  template <typename T = MessageT,
            typename std::enable_if<message::IsPodMessageV<T>, int>::type = 0>
  bool WriteLoaned(message::LoanedPod<T>&& loaned) {
    if (!inner_ || !gate_ || !gate_->TryEnter()) {
      loaned.reset();
      return false;
    }
    struct Guard {
      LifecycleGate* g;
      ~Guard() { g->Exit(); }
    } guard{gate_.get()};
    return inner_->WriteLoaned(std::move(loaned));
  }

  void Shutdown() {
    if (inner_) inner_->Shutdown();
  }

  std::shared_ptr<Writer<MessageT>> underlying() const { return inner_; }

 private:
  std::shared_ptr<Writer<MessageT>> inner_;
  std::shared_ptr<LifecycleGate> gate_;
};

class LifecycleNode {
 public:
  using HookFn = std::function<CallbackReturn()>;
  using StateHookFn = std::function<CallbackReturn(LifecycleState)>;

  // Note for derived classes overriding virtual On* hooks: pass
  // `auto_start_control_plane = false`, call `StartControlPlane()` at the end
  // of the derived constructor, and call `StopControlPlane()` at the top of the
  // derived destructor so RPC callbacks never race with derived vtable/members.
  explicit LifecycleNode(
      const std::string& node_name,
      transport::TransportBackendPtr control_backend = nullptr,
      bool auto_start_control_plane = true)
      : node_name_(node_name),
        node_(CreateNode(node_name, "")),
        gate_(std::make_shared<LifecycleGate>()),
        rpc_gate_(std::make_shared<RpcControlBlock>()),
        control_backend_(std::move(control_backend)) {
    if (auto_start_control_plane) {
      StartControlPlane();
    }
  }

  LifecycleNode(std::shared_ptr<Node> existing_node,
                transport::TransportBackendPtr control_backend = nullptr,
                bool auto_start_control_plane = true)
      : node_name_(existing_node ? existing_node->Name() : "unnamed"),
        node_(std::move(existing_node)),
        gate_(std::make_shared<LifecycleGate>()),
        rpc_gate_(std::make_shared<RpcControlBlock>()),
        control_backend_(std::move(control_backend)) {
    if (auto_start_control_plane) {
      StartControlPlane();
    }
  }

  virtual ~LifecycleNode() { StopControlPlane(); }

  LifecycleNode(const LifecycleNode&) = delete;
  LifecycleNode& operator=(const LifecycleNode&) = delete;

  const std::string& Name() const noexcept { return node_name_; }
  std::shared_ptr<Node> node() const { return node_; }

  LifecycleState CurrentState() const noexcept {
    return state_.load(std::memory_order_acquire);
  }

  bool IsActive() const noexcept {
    return gate_->active.load(std::memory_order_acquire);
  }

  void SetOnConfigure(HookFn fn) {
    std::lock_guard<std::mutex> lk(hook_mtx_);
    on_configure_cb_ = std::move(fn);
  }
  void SetOnActivate(HookFn fn) {
    std::lock_guard<std::mutex> lk(hook_mtx_);
    on_activate_cb_ = std::move(fn);
  }
  void SetOnDeactivate(HookFn fn) {
    std::lock_guard<std::mutex> lk(hook_mtx_);
    on_deactivate_cb_ = std::move(fn);
  }
  void SetOnCleanup(HookFn fn) {
    std::lock_guard<std::mutex> lk(hook_mtx_);
    on_cleanup_cb_ = std::move(fn);
  }
  void SetOnShutdown(StateHookFn fn) {
    std::lock_guard<std::mutex> lk(hook_mtx_);
    on_shutdown_cb_ = std::move(fn);
  }
  void SetOnError(StateHookFn fn) {
    std::lock_guard<std::mutex> lk(hook_mtx_);
    on_error_cb_ = std::move(fn);
  }

  template <typename MessageT>
  std::shared_ptr<LifecycleWriter<MessageT>> CreateLifecycleWriter(
      const std::string& channel_name) {
    if (!node_) return nullptr;
    auto inner = node_->CreateWriter<MessageT>(channel_name);
    if (!inner) return nullptr;
    return std::make_shared<LifecycleWriter<MessageT>>(std::move(inner), gate_);
  }

  template <typename MessageT>
  std::shared_ptr<LifecycleWriter<MessageT>> CreateLifecycleWriter(
      const proto::RoleAttributes& role_attr) {
    if (!node_) return nullptr;
    auto inner = node_->CreateWriter<MessageT>(role_attr);
    if (!inner) return nullptr;
    return std::make_shared<LifecycleWriter<MessageT>>(std::move(inner), gate_);
  }

  bool Configure() { return TriggerTransition(LifecycleTransition::kConfigure); }
  bool Activate() { return TriggerTransition(LifecycleTransition::kActivate); }
  bool Deactivate() {
    return TriggerTransition(LifecycleTransition::kDeactivate);
  }
  bool Cleanup() { return TriggerTransition(LifecycleTransition::kCleanup); }
  bool Shutdown() { return TriggerTransition(LifecycleTransition::kShutdown); }

  bool TriggerTransition(LifecycleTransition t,
                         LifecycleState* out_prev = nullptr,
                         LifecycleState* out_next = nullptr) {
    const auto tid = std::this_thread::get_id();
    LifecycleState prev = LifecycleState::kUnconfigured;
    LifecycleState target = LifecycleState::kUnconfigured;
    {
      std::unique_lock<std::mutex> lk(transition_mtx_);
      // Reject same-thread reentrant transitions from inside a user hook.
      if (transition_in_progress_ && transition_owner_ == tid) {
        prev = state_.load(std::memory_order_acquire);
        if (out_prev) *out_prev = prev;
        if (out_next) *out_next = prev;
        return false;
      }
      transition_cv_.wait(lk, [this]() { return !transition_in_progress_; });

      prev = state_.load(std::memory_order_acquire);
      if (out_prev) *out_prev = prev;

      if (prev == LifecycleState::kFinalized ||
          !IsValidLifecycleTransition(static_cast<uint8_t>(t))) {
        if (out_next) *out_next = prev;
        return false;
      }

      bool legal = false;
      switch (t) {
        case LifecycleTransition::kConfigure:
          legal = (prev == LifecycleState::kUnconfigured);
          target = LifecycleState::kInactive;
          break;
        case LifecycleTransition::kActivate:
          legal = (prev == LifecycleState::kInactive);
          target = LifecycleState::kActive;
          break;
        case LifecycleTransition::kDeactivate:
          legal = (prev == LifecycleState::kActive);
          target = LifecycleState::kInactive;
          break;
        case LifecycleTransition::kCleanup:
          legal = (prev == LifecycleState::kInactive);
          target = LifecycleState::kUnconfigured;
          break;
        case LifecycleTransition::kShutdown:
          legal = (prev != LifecycleState::kFinalized);
          target = LifecycleState::kFinalized;
          break;
        default:
          legal = false;
          break;
      }

      if (!legal) {
        if (out_next) *out_next = prev;
        return false;
      }

      transition_in_progress_ = true;
      transition_owner_ = tid;
    }

    struct TransitionGuard {
      LifecycleNode* self;
      ~TransitionGuard() {
        {
          std::lock_guard<std::mutex> lk(self->transition_mtx_);
          self->transition_in_progress_ = false;
          self->transition_owner_ = std::thread::id{};
        }
        self->transition_cv_.notify_all();
      }
    } guard{this};

    // Gate writers off and drain in-flight publishes before Deactivate/Shutdown.
    if (t == LifecycleTransition::kDeactivate ||
        t == LifecycleTransition::kShutdown) {
      gate_->DeactivateAndDrain();
    }

    CallbackReturn rc = CallbackReturn::kSuccess;
    try {
      switch (t) {
        case LifecycleTransition::kConfigure:
          rc = InvokeHook(on_configure_cb_, &LifecycleNode::OnConfigure);
          break;
        case LifecycleTransition::kActivate:
          rc = InvokeHook(on_activate_cb_, &LifecycleNode::OnActivate);
          break;
        case LifecycleTransition::kDeactivate:
          rc = InvokeHook(on_deactivate_cb_, &LifecycleNode::OnDeactivate);
          break;
        case LifecycleTransition::kCleanup:
          rc = InvokeHook(on_cleanup_cb_, &LifecycleNode::OnCleanup);
          break;
        case LifecycleTransition::kShutdown:
          rc = InvokeStateHook(on_shutdown_cb_, &LifecycleNode::OnShutdown,
                               prev);
          break;
      }
    } catch (...) {
      rc = CallbackReturn::kError;
    }

    LifecycleState final_state = prev;
    bool ok = false;
    if (rc == CallbackReturn::kSuccess) {
      final_state = target;
      ok = true;
    } else if (rc == CallbackReturn::kFailure) {
      final_state = (t == LifecycleTransition::kShutdown)
                        ? LifecycleState::kFinalized
                        : prev;
      ok = false;
    } else {
      state_.store(LifecycleState::kErrorProcessing, std::memory_order_release);
      gate_->DeactivateAndDrain();
      CallbackReturn err_rc = CallbackReturn::kFailure;
      try {
        err_rc = InvokeStateHook(on_error_cb_, &LifecycleNode::OnError, prev);
      } catch (...) {
        err_rc = CallbackReturn::kFailure;
      }
      final_state = (err_rc == CallbackReturn::kSuccess &&
                     t != LifecycleTransition::kShutdown)
                        ? LifecycleState::kUnconfigured
                        : LifecycleState::kFinalized;
      ok = false;
    }

    state_.store(final_state, std::memory_order_release);
    if (final_state == LifecycleState::kActive) {
      gate_->Activate();
    } else {
      gate_->DeactivateAndDrain();
    }
    if (out_next) *out_next = final_state;

    LifecycleTransitionEvent ev;
    ev.node_name = node_name_;
    ev.prev_state = prev;
    ev.new_state = final_state;
    ev.transition = t;
    ev.ok = ok;
    ev.timestamp_ns = lifecycle_detail::NowSysNs();
    EnqueueEvent(std::move(ev));
    return ok;
  }

  void StartControlPlane() {
    std::lock_guard<std::mutex> slk(stop_mtx_);
    if (control_running_.load(std::memory_order_acquire)) return;

    auto backend = control_backend_;
    if (!backend) {
      auto* reg = transport::TransportRegistry::Instance();
      if (reg) {
        backend = reg->GetBackend("zenoh");
        if (!backend) {
          backend = reg->GetBackend("local");
        }
      }
    }
    if (!backend) return;

    rpc_backend_ = backend;
    {
      std::lock_guard<std::mutex> glk(rpc_gate_->mtx);
      rpc_gate_->accepting = true;
    }
    {
      std::lock_guard<std::mutex> elk(event_mtx_);
      event_stop_ = false;
    }
    {
      std::lock_guard<std::mutex> rlk(rpc_exec_mtx_);
      rpc_exec_stop_ = false;
    }
    control_running_.store(true, std::memory_order_release);

    event_worker_ = std::thread([this]() { EventWorkerLoop(); });
    rpc_exec_worker_ = std::thread([this]() { RpcExecLoop(); });

    if (backend->SupportsRpc()) {
      auto* router = transport::HybridTransportRouter::Global();
      router->EnsureEnvLoaded();
      const std::string get_svc =
          lifecycle_detail::GetStateServiceName(node_name_);
      const std::string chg_svc =
          lifecycle_detail::ChangeStateServiceName(node_name_);
      auto gate = rpc_gate_;
      if (router->Authorize(transport::security::ResourceType::kRpc,
                            transport::security::AccessAction::kServe,
                            get_svc)) {
        registered_get_state_ = backend->RegisterService(
            get_svc,
          [this, gate](const void*, size_t, std::string* out_resp) {
            if (!out_resp || !gate->TryEnter()) return false;
            struct RpcGuard {
              std::shared_ptr<RpcControlBlock> g;
              ~RpcGuard() { g->Exit(); }
            } guard{gate};
            const LifecycleState st = CurrentState();
            out_resp->clear();
            out_resp->reserve(16);
            out_resp->append(lifecycle_detail::kWireMagic, 4);
            out_resp->push_back(
                static_cast<char>(lifecycle_detail::kWireVersion));
            out_resp->push_back(static_cast<char>(static_cast<uint8_t>(st)));
            out_resp->push_back(static_cast<char>(1));
            out_resp->push_back(static_cast<char>(0));
            lifecycle_detail::AppendU64Le(out_resp,
                                          lifecycle_detail::NowSysNs());
            return true;
          });
      } else {
        AWARN << "ACL denied lifecycle GetState RPC serve for '" << get_svc << "'";
      }

      if (router->Authorize(transport::security::ResourceType::kRpc,
                            transport::security::AccessAction::kServe,
                            chg_svc)) {
        registered_change_state_ = backend->RegisterService(
            chg_svc,
          [this, gate](const void* req_data, size_t req_len,
                       std::string* out_resp) {
            if (!out_resp || !req_data || req_len != 8) return false;
            const auto* p = static_cast<const uint8_t*>(req_data);
            if (std::memcmp(p, lifecycle_detail::kWireMagic, 4) != 0 ||
                p[4] != lifecycle_detail::kWireVersion ||
                !IsValidLifecycleTransition(p[5])) {
              return false;
            }
            if (!gate->TryEnter()) return false;
            struct RpcGuard {
              std::shared_ptr<RpcControlBlock> g;
              ~RpcGuard() { g->Exit(); }
            } guard{gate};

            // Offload TriggerTransition off the Zenoh/Tokio callback thread so
            // hooks can safely issue outbound RPCs without reentrancy blocks.
            auto task = std::make_shared<RpcTransitionTask>();
            task->transition = static_cast<LifecycleTransition>(p[5]);
            auto fut = task->promise.get_future();
            {
              std::lock_guard<std::mutex> rlk(rpc_exec_mtx_);
              if (rpc_exec_stop_) return false;
              rpc_exec_queue_.push_back(task);
            }
            rpc_exec_cv_.notify_one();

            if (fut.wait_for(std::chrono::seconds(5)) !=
                std::future_status::ready) {
              return false;
            }
            const RpcTransitionResult res = fut.get();
            out_resp->clear();
            out_resp->reserve(16);
            out_resp->append(lifecycle_detail::kWireMagic, 4);
            out_resp->push_back(
                static_cast<char>(lifecycle_detail::kWireVersion));
            out_resp->push_back(
                static_cast<char>(static_cast<uint8_t>(res.prev)));
            out_resp->push_back(
                static_cast<char>(static_cast<uint8_t>(res.next)));
            out_resp->push_back(static_cast<char>(res.ok ? 1 : 0));
            lifecycle_detail::AppendU64Le(out_resp,
                                          lifecycle_detail::NowSysNs());
            return true;
          });
      } else {
        AWARN << "ACL denied lifecycle ChangeState RPC serve for '" << chg_svc << "'";
      }
    }
  }

  void StopControlPlane() {
    std::lock_guard<std::mutex> slk(stop_mtx_);
    if (!control_running_.exchange(false, std::memory_order_acq_rel)) {
      return;
    }
    gate_->DeactivateAndDrain();

    // Stop accepting new RPC calls, unregister owned services, and drain
    // in-flight RPCs before tearing down workers or returning to ~Derived().
    rpc_gate_->StopAccepting();
    if (rpc_backend_) {
      if (registered_get_state_) {
        rpc_backend_->UnregisterService(
            lifecycle_detail::GetStateServiceName(node_name_));
        registered_get_state_ = false;
      }
      if (registered_change_state_) {
        rpc_backend_->UnregisterService(
            lifecycle_detail::ChangeStateServiceName(node_name_));
        registered_change_state_ = false;
      }
    }

    {
      std::lock_guard<std::mutex> rlk(rpc_exec_mtx_);
      rpc_exec_stop_ = true;
    }
    rpc_exec_cv_.notify_all();
    if (rpc_exec_worker_.joinable() &&
        rpc_exec_worker_.get_id() != std::this_thread::get_id()) {
      rpc_exec_worker_.join();
    }

    rpc_gate_->WaitDrained();

    {
      std::lock_guard<std::mutex> lk(event_mtx_);
      event_stop_ = true;
    }
    event_cv_.notify_all();
    if (event_worker_.joinable() &&
        event_worker_.get_id() != std::this_thread::get_id()) {
      event_worker_.join();
    }
    rpc_backend_.reset();
  }

 protected:
  virtual CallbackReturn OnConfigure() { return CallbackReturn::kSuccess; }
  virtual CallbackReturn OnActivate() { return CallbackReturn::kSuccess; }
  virtual CallbackReturn OnDeactivate() { return CallbackReturn::kSuccess; }
  virtual CallbackReturn OnCleanup() { return CallbackReturn::kSuccess; }
  virtual CallbackReturn OnShutdown(LifecycleState /*prev*/) {
    return CallbackReturn::kSuccess;
  }
  virtual CallbackReturn OnError(LifecycleState /*prev*/) {
    return CallbackReturn::kSuccess;
  }

 private:
  static constexpr size_t kMaxEventQueue = 64;

  struct RpcControlBlock {
    std::mutex mtx;
    std::condition_variable cv;
    bool accepting = false;
    int in_flight = 0;
    std::unordered_map<std::thread::id, int> active_threads;

    bool TryEnter() {
      const auto tid = std::this_thread::get_id();
      std::lock_guard<std::mutex> lk(mtx);
      if (!accepting) return false;
      ++in_flight;
      ++active_threads[tid];
      return true;
    }

    void Exit() {
      const auto tid = std::this_thread::get_id();
      std::lock_guard<std::mutex> lk(mtx);
      --in_flight;
      auto it = active_threads.find(tid);
      if (it != active_threads.end() && --it->second <= 0) {
        active_threads.erase(it);
      }
      cv.notify_all();
    }

    void StopAccepting() {
      std::lock_guard<std::mutex> lk(mtx);
      accepting = false;
    }

    void WaitDrained() {
      const auto tid = std::this_thread::get_id();
      std::unique_lock<std::mutex> lk(mtx);
      cv.wait(lk, [this, tid]() {
        int own = 0;
        auto it = active_threads.find(tid);
        if (it != active_threads.end()) own = it->second;
        return in_flight <= own;
      });
    }
  };

  struct RpcTransitionResult {
    LifecycleState prev = LifecycleState::kUnconfigured;
    LifecycleState next = LifecycleState::kUnconfigured;
    bool ok = false;
  };

  struct RpcTransitionTask {
    LifecycleTransition transition = LifecycleTransition::kConfigure;
    std::promise<RpcTransitionResult> promise;
  };

  CallbackReturn InvokeHook(const HookFn& cb_slot,
                            CallbackReturn (LifecycleNode::*vfn)()) {
    HookFn fn;
    {
      std::lock_guard<std::mutex> lk(hook_mtx_);
      fn = cb_slot;
    }
    if (fn) return fn();
    return (this->*vfn)();
  }

  CallbackReturn InvokeStateHook(
      const StateHookFn& cb_slot,
      CallbackReturn (LifecycleNode::*vfn)(LifecycleState),
      LifecycleState prev) {
    StateHookFn fn;
    {
      std::lock_guard<std::mutex> lk(hook_mtx_);
      fn = cb_slot;
    }
    if (fn) return fn(prev);
    return (this->*vfn)(prev);
  }

  void RpcExecLoop() {
    while (true) {
      std::shared_ptr<RpcTransitionTask> task;
      {
        std::unique_lock<std::mutex> lk(rpc_exec_mtx_);
        rpc_exec_cv_.wait(lk, [this]() {
          return rpc_exec_stop_ || !rpc_exec_queue_.empty();
        });
        if (rpc_exec_queue_.empty()) {
          if (rpc_exec_stop_) break;
          continue;
        }
        task = std::move(rpc_exec_queue_.front());
        rpc_exec_queue_.pop_front();
      }
      if (task) {
        RpcTransitionResult res;
        res.ok = TriggerTransition(task->transition, &res.prev, &res.next);
        task->promise.set_value(res);
      }
    }
  }

  void EnqueueEvent(LifecycleTransitionEvent&& ev) {
    if (!control_running_.load(std::memory_order_acquire)) return;
    {
      std::lock_guard<std::mutex> lk(event_mtx_);
      if (event_stop_) return;
      if (event_queue_.size() >= kMaxEventQueue) {
        event_queue_.pop_front();
      }
      event_queue_.push_back(std::move(ev));
    }
    event_cv_.notify_one();
  }

  void EventWorkerLoop() {
    uint64_t seq = 1;
    while (true) {
      LifecycleTransitionEvent ev;
      {
        std::unique_lock<std::mutex> lk(event_mtx_);
        event_cv_.wait(lk, [this]() {
          return event_stop_ || !event_queue_.empty();
        });
        if (event_queue_.empty()) {
          if (event_stop_) break;
          continue;
        }
        ev = std::move(event_queue_.front());
        event_queue_.pop_front();
      }
      auto b = rpc_backend_;
      if (b) {
        try {
          const std::string encoded = ev.Encode();
          transport::MessageInfo info;
          info.set_seq_num(seq++);
          info.set_send_time(ev.timestamp_ns);
          (void)b->Publish(lifecycle_detail::kEventsChannel, encoded.data(),
                           encoded.size(), info);
        } catch (...) {
        }
      }
    }
  }

  std::string node_name_;
  std::shared_ptr<Node> node_;
  std::shared_ptr<LifecycleGate> gate_;
  std::shared_ptr<RpcControlBlock> rpc_gate_;
  transport::TransportBackendPtr control_backend_;
  transport::TransportBackendPtr rpc_backend_;
  bool registered_get_state_ = false;
  bool registered_change_state_ = false;

  std::atomic<LifecycleState> state_{LifecycleState::kUnconfigured};
  std::mutex transition_mtx_;
  std::condition_variable transition_cv_;
  bool transition_in_progress_ = false;
  std::thread::id transition_owner_;

  std::mutex hook_mtx_;
  HookFn on_configure_cb_;
  HookFn on_activate_cb_;
  HookFn on_deactivate_cb_;
  HookFn on_cleanup_cb_;
  StateHookFn on_shutdown_cb_;
  StateHookFn on_error_cb_;

  std::mutex stop_mtx_;
  std::atomic<bool> control_running_{false};

  std::mutex rpc_exec_mtx_;
  std::condition_variable rpc_exec_cv_;
  bool rpc_exec_stop_ = false;
  std::deque<std::shared_ptr<RpcTransitionTask>> rpc_exec_queue_;
  std::thread rpc_exec_worker_;

  std::mutex event_mtx_;
  std::condition_variable event_cv_;
  bool event_stop_ = false;
  std::deque<LifecycleTransitionEvent> event_queue_;
  std::thread event_worker_;
};

// Zero-DDS RPC client to query or drive any remote LifecycleNode.
class LifecycleClient {
 public:
  explicit LifecycleClient(transport::TransportBackendPtr backend = nullptr)
      : backend_(std::move(backend)) {
    if (!backend_) {
      auto* reg = transport::TransportRegistry::Instance();
      if (reg) {
        backend_ = reg->GetBackend("zenoh");
        if (!backend_) {
          backend_ = reg->GetBackend("local");
        }
      }
    }
  }

  bool GetState(const std::string& node_name, LifecycleState* out_state,
                uint32_t timeout_ms = 500) const {
    if (!backend_ || !backend_->SupportsRpc() || !out_state) return false;
    const std::string svc = lifecycle_detail::GetStateServiceName(node_name);
    auto* router = transport::HybridTransportRouter::Global();
    router->EnsureEnvLoaded();
    if (!router->Authorize(transport::security::ResourceType::kRpc,
                           transport::security::AccessAction::kCall, svc)) {
      AWARN << "ACL denied lifecycle GetState RPC call for '" << svc << "'";
      return false;
    }
    std::string resp;
    if (!backend_->CallService(svc,
                               nullptr, 0, timeout_ms, &resp)) {
      return false;
    }
    if (resp.size() != 16) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(resp.data());
    if (std::memcmp(p, lifecycle_detail::kWireMagic, 4) != 0 ||
        p[4] != lifecycle_detail::kWireVersion ||
        !IsValidLifecycleState(p[5]) || p[6] == 0) {
      return false;
    }
    *out_state = static_cast<LifecycleState>(p[5]);
    return true;
  }

  bool ChangeState(const std::string& node_name, LifecycleTransition transition,
                   LifecycleState* out_new_state = nullptr,
                   uint32_t timeout_ms = 1000) const {
    if (!backend_ || !backend_->SupportsRpc() ||
        !IsValidLifecycleTransition(static_cast<uint8_t>(transition))) {
      return false;
    }
    const std::string svc = lifecycle_detail::ChangeStateServiceName(node_name);
    auto* router = transport::HybridTransportRouter::Global();
    router->EnsureEnvLoaded();
    if (!router->Authorize(transport::security::ResourceType::kRpc,
                           transport::security::AccessAction::kCall, svc)) {
      AWARN << "ACL denied lifecycle ChangeState RPC call for '" << svc << "'";
      return false;
    }
    std::string req;
    req.reserve(8);
    req.append(lifecycle_detail::kWireMagic, 4);
    req.push_back(static_cast<char>(lifecycle_detail::kWireVersion));
    req.push_back(static_cast<char>(static_cast<uint8_t>(transition)));
    req.push_back(static_cast<char>(0));
    req.push_back(static_cast<char>(0));

    std::string resp;
    if (!backend_->CallService(
            lifecycle_detail::ChangeStateServiceName(node_name), req.data(),
            req.size(), timeout_ms, &resp)) {
      return false;
    }
    if (resp.size() != 16) return false;
    const auto* p = reinterpret_cast<const uint8_t*>(resp.data());
    if (std::memcmp(p, lifecycle_detail::kWireMagic, 4) != 0 ||
        p[4] != lifecycle_detail::kWireVersion ||
        !IsValidLifecycleState(p[5]) || !IsValidLifecycleState(p[6])) {
      return false;
    }
    if (out_new_state) {
      *out_new_state = static_cast<LifecycleState>(p[6]);
    }
    return p[7] != 0;
  }

 private:
  transport::TransportBackendPtr backend_;
};

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_NODE_LIFECYCLE_NODE_H_
