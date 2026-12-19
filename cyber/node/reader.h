/******************************************************************************
 * Copyright 2018 The Apollo Authors. All Rights Reserved.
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

#ifndef CYBER_NODE_READER_H_
#define CYBER_NODE_READER_H_

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <limits>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/proto/topology_change.pb.h"

#include "cyber/blocker/blocker.h"
#include "cyber/common/global_data.h"
#include "cyber/croutine/routine_factory.h"
#include "cyber/data/data_visitor.h"
#include "cyber/data/delivery_stamp.h"
#include "cyber/message/message_traits.h"
#include "cyber/message/pod_traits.h"
#include "cyber/node/reader_base.h"
#include "cyber/scheduler/scheduler_factory.h"
#include "cyber/service_discovery/topology_manager.h"
#include "cyber/statistics/statistics.h"
#include "cyber/time/time.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/backend/transport_qos_proto.h"
#include "cyber/transport/common/identity.h"
#include "cyber/transport/transport.h"

namespace apollo {
namespace cyber {

template <typename M0>
using CallbackFunc = std::function<void(const std::shared_ptr<M0>&)>;

template <typename M0>
using PodViewCallback = std::function<void(const M0&)>;

struct PodViewTag {};
inline constexpr PodViewTag kPodView{};

using proto::RoleType;

const uint32_t DEFAULT_PENDING_QUEUE_SIZE = 1;

namespace detail {

inline int64_t SteadyNowNs() noexcept {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

// Bounds insert-only DataDispatcher/DataNotifier channel maps by reusing a
// small per-MessageT pool of stable keys once readers and visitors release them.
template <typename MessageT>
class ComponentDispatchSlotPool {
 public:
  struct Lease {
    uint64_t key = 0;
    std::shared_ptr<int> marker;
  };

  static ComponentDispatchSlotPool* Instance() {
    static ComponentDispatchSlotPool instance;
    return &instance;
  }

  Lease Acquire() {
    std::lock_guard<std::mutex> lk(mtx_);
    for (auto& slot : slots_) {
      if (!slot.owner.expired() ||
          data::DataDispatcher<MessageT>::Instance()->HasBuffers(slot.key)) {
        continue;
      }
      auto marker = std::make_shared<int>(0);
      slot.owner = marker;
      return Lease{slot.key, std::move(marker)};
    }
    auto marker = std::make_shared<int>(0);
    const uint64_t key = common::GlobalData::GenerateComponentDispatchId();
    slots_.push_back(Slot{key, marker});
    return Lease{key, std::move(marker)};
  }

 private:
  struct Slot {
    uint64_t key = 0;
    std::weak_ptr<int> owner;
  };

  std::mutex mtx_;
  std::vector<Slot> slots_;
};

// Lock-free, allocation-free callback in-flight gate with reentrancy tracking.
// Hot path (alive == true): zero mutex locks, zero heap allocations.
// Shutdown path (Close + Drain): Dekker seq_cst fence + cv_mtx wait without
// lost wakeups or self-deadlock on reentrant Shutdown().
class LockFreeCallbackGate {
 public:
  struct ScopedEntry {
    std::shared_ptr<LockFreeCallbackGate> gate;
    bool active = false;
    explicit ScopedEntry(std::shared_ptr<LockFreeCallbackGate> g)
        : gate(std::move(g)), active(gate && gate->TryEnter()) {}
    ScopedEntry(const ScopedEntry&) = delete;
    ScopedEntry& operator=(const ScopedEntry&) = delete;
    ~ScopedEntry() {
      if (active && gate) {
        gate->Leave();
      }
    }
    explicit operator bool() const { return active; }
  };

  bool TryEnter() {
    in_flight_.fetch_add(1, std::memory_order_seq_cst);
    if (!alive_.load(std::memory_order_seq_cst)) {
      in_flight_.fetch_sub(1, std::memory_order_seq_cst);
      {
        std::lock_guard<std::mutex> lk(cv_mtx_);
      }
      cv_.notify_all();
      return false;
    }
    AdjustThreadDepth(this, +1);
    return true;
  }

  void Leave() {
    AdjustThreadDepth(this, -1);
    in_flight_.fetch_sub(1, std::memory_order_seq_cst);
    if (!alive_.load(std::memory_order_seq_cst)) {
      {
        std::lock_guard<std::mutex> lk(cv_mtx_);
      }
      cv_.notify_all();
    }
  }

  void Close() { alive_.store(false, std::memory_order_seq_cst); }

  void Drain() {
    Close();
    const int self_cnt = CurrentThreadDepth(this);
    std::unique_lock<std::mutex> lk(cv_mtx_);
    cv_.wait(lk, [&]() {
      return in_flight_.load(std::memory_order_seq_cst) <= self_cnt;
    });
  }

 private:
  struct TlsDepthTracker {
    static constexpr size_t kInlineSlots = 8;
    struct Slot {
      const void* key = nullptr;
      int depth = 0;
    };
    Slot slots[kInlineSlots]{};
    std::unordered_map<const void*, int> overflow;

    void Adjust(const void* key, int delta) {
      for (auto& s : slots) {
        if (s.key == key) {
          s.depth += delta;
          if (s.depth <= 0) {
            s.key = nullptr;
            s.depth = 0;
          }
          return;
        }
      }
      if (delta > 0) {
        for (auto& s : slots) {
          if (s.key == nullptr) {
            s.key = key;
            s.depth = delta;
            return;
          }
        }
        overflow[key] += delta;
      } else {
        auto it = overflow.find(key);
        if (it != overflow.end()) {
          it->second += delta;
          if (it->second <= 0) {
            overflow.erase(it);
          }
        }
      }
    }

    int Depth(const void* key) const {
      for (const auto& s : slots) {
        if (s.key == key) {
          return s.depth;
        }
      }
      auto it = overflow.find(key);
      return (it == overflow.end()) ? 0 : it->second;
    }
  };

  static TlsDepthTracker& Tracker() {
    thread_local TlsDepthTracker tracker;
    return tracker;
  }

  static void AdjustThreadDepth(const void* key, int delta) {
    Tracker().Adjust(key, delta);
  }

  static int CurrentThreadDepth(const void* key) {
    return Tracker().Depth(key);
  }

  std::atomic<bool> alive_{true};
  std::atomic<int64_t> in_flight_{0};
  std::mutex cv_mtx_;
  std::condition_variable cv_;
};

// Per-(backend_id, channel_name) ref-counted bridge from V11 plugin transport
// into DataDispatcher<MessageT>, so Component<...> DAGs (which wait on
// DataVisitor in MODE_REALITY) are driven cleanly with exactly one dispatch
// per incoming message even when multiple Readers/Components share a channel.
template <typename MessageT>
class PluginDataDispatchRegistry {
 public:
  static PluginDataDispatchRegistry* Instance() {
    static PluginDataDispatchRegistry instance;
    return &instance;
  }

  std::string Acquire(uint64_t channel_id, const std::string& channel_name,
                      const transport::TransportBackendPtr& backend,
                      const transport::TransportQos& qos) {
    if (!backend || channel_name.empty()) {
      return {};
    }
    const std::string key =
        std::to_string(backend->backend_id()) + ":" + channel_name;

    std::shared_ptr<DispatchState> state;
    {
      std::unique_lock<std::mutex> lk(mtx_);
      cv_.wait(lk, [&]() {
        auto it = entries_.find(key);
        return it == entries_.end() || !it->second->subscribing;
      });
      auto it = entries_.find(key);
      if (it != entries_.end()) {
        ++it->second->ref_count;
        return key;
      }
      auto entry = std::make_shared<Entry>();
      entry->channel_id = channel_id;
      entry->ref_count = 1;
      entry->subscribing = true;
      entry->state = std::make_shared<DispatchState>();
      state = entry->state;
      entries_.emplace(key, std::move(entry));
    }

    auto sub_id = transport::HybridTransportRouter::Global()->SubscribeScoped(
        channel_name,
        [channel_id, state](const void* data, size_t size,
                            const transport::MessageInfo&) {
          LockFreeCallbackGate::ScopedEntry guard(state->gate);
          if (!guard) {
            return;
          }

          auto* dispatcher = data::DataDispatcher<MessageT>::Instance();
          if (!dispatcher->HasBuffers(channel_id)) {
            return;
          }

          if constexpr (message::IsPodMessageV<MessageT>) {
            message::DispatchPodView<MessageT>(
                data, size, [dispatcher, channel_id](const MessageT& view, bool) {
                  auto msg = std::make_shared<MessageT>(view);
                  dispatcher->Dispatch(channel_id, msg);
                });
          } else {
            if (size > static_cast<size_t>(std::numeric_limits<int>::max())) {
              return;
            }
            auto msg = std::make_shared<MessageT>();
            if (!message::ParseFromArray(data, static_cast<int>(size),
                                         msg.get())) {
              return;
            }
            dispatcher->Dispatch(channel_id, msg);
          }
        },
        qos, nullptr, backend);

    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = entries_.find(key);
      if (it != entries_.end()) {
        it->second->subscribing = false;
        if (sub_id == 0) {
          entries_.erase(it);
          cv_.notify_all();
          return {};
        }
        it->second->sub_id = sub_id;
      }
      cv_.notify_all();
    }
    return key;
  }

  void Release(const std::string& key) {
    if (key.empty()) {
      return;
    }
    transport::HybridTransportRouter::SubscriptionId sub_id = 0;
    std::shared_ptr<DispatchState> state;
    {
      std::unique_lock<std::mutex> lk(mtx_);
      cv_.wait(lk, [&]() {
        auto it = entries_.find(key);
        return it == entries_.end() || !it->second->subscribing;
      });
      auto it = entries_.find(key);
      if (it == entries_.end()) {
        return;
      }
      if (it->second->ref_count > 1) {
        --it->second->ref_count;
        return;
      }
      sub_id = it->second->sub_id;
      state = std::move(it->second->state);
      entries_.erase(it);
      cv_.notify_all();
    }
    if (state && state->gate) {
      state->gate->Close();
    }
    if (sub_id != 0) {
      transport::HybridTransportRouter::Global()->UnsubscribeScoped(sub_id);
    }
    if (state && state->gate) {
      state->gate->Drain();
    }
  }

 private:
  struct DispatchState {
    std::shared_ptr<LockFreeCallbackGate> gate =
        std::make_shared<LockFreeCallbackGate>();
  };

  struct Entry {
    uint64_t channel_id = 0;
    size_t ref_count = 0;
    transport::HybridTransportRouter::SubscriptionId sub_id = 0;
    bool subscribing = false;
    std::shared_ptr<DispatchState> state;
  };

  std::mutex mtx_;
  std::condition_variable cv_;
  std::unordered_map<std::string, std::shared_ptr<Entry>> entries_;
};

}  // namespace detail

template <typename MessageT>
class Reader : public ReaderBase {
 public:
  using BlockerPtr = std::unique_ptr<blocker::Blocker<MessageT>>;
  using ReceiverPtr = std::shared_ptr<transport::Receiver<MessageT>>;
  using ChangeConnection =
      typename service_discovery::Manager::ChangeConnection;
  using Iterator =
      typename std::list<std::shared_ptr<MessageT>>::const_iterator;

  explicit Reader(const proto::RoleAttributes& role_attr,
                  const CallbackFunc<MessageT>& reader_func = nullptr,
                  uint32_t pending_queue_size = DEFAULT_PENDING_QUEUE_SIZE);

  // Zero-deserialize direct-view constructor for POD messages: invokes
  // pod_view_func directly on the incoming SHM payload without heap allocation
  // or Protobuf parsing. Note: Observe()/GetLatestObserved()/Empty() are not
  // populated in direct-view plugin mode; HasReceived() and GetDelaySec() are.
  Reader(const proto::RoleAttributes& role_attr, PodViewTag,
         PodViewCallback<MessageT> pod_view_func,
         uint32_t pending_queue_size = DEFAULT_PENDING_QUEUE_SIZE)
    requires message::IsPodMessageV<MessageT>;
  virtual ~Reader();

  bool Init() override;
  bool PrepareComponentInput();
  void Shutdown() override;
  void Observe() override;
  void ClearData() override;
  bool HasReceived() const override;
  bool Empty() const override;
  double GetDelaySec() const override;
  uint32_t PendingQueueSize() const override;

  virtual void Enqueue(const std::shared_ptr<MessageT>& msg);
  virtual void SetHistoryDepth(const uint32_t& depth);
  virtual uint32_t GetHistoryDepth() const;
  virtual std::shared_ptr<MessageT> GetLatestObserved() const;
  virtual std::shared_ptr<MessageT> GetOldestObserved() const;
  virtual Iterator Begin() const { return blocker_->ObservedBegin(); }
  virtual Iterator End() const { return blocker_->ObservedEnd(); }

  bool HasWriter() override;
  void GetWriters(std::vector<proto::RoleAttributes>* writers) override;
  std::string ActiveBackendName() const;

  // Register a QoS event callback (DeadlineMissed / LivelinessLost / Restored)
  // before or after Init() when using V11 plugin/router transport.
  void SetQosEventCallback(transport::QosEventCallback cb) {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    qos_event_cb_ = cb;
    if (plugin_sub_state_) {
      std::lock_guard<std::mutex> slk(plugin_sub_state_->qos_cb_mtx);
      plugin_sub_state_->qos_event_cb = std::move(cb);
    }
  }

  // Configure opt-in sample delivery policy before Init()/PrepareComponentInput.
  bool SetDeliveryOptions(const transport::DeliveryOptions& options);

 protected:
  // Match NodeChannelImpl even when IntraReader is constructed directly.
  // Check and claim initialization under the same lock as SetDeliveryOptions.
  bool CheckIntraReaderDelivery(bool* already_initialized) {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    if (delivery_options_.Enabled() &&
        (delivery_options_.mode != transport::DeliveryMode::kAuto ||
         delivery_options_.trace_timing)) {
      return false;
    }
    *already_initialized = init_.exchange(true);
    return true;
  }

  mutable std::mutex recv_time_mtx_;
  double latest_recv_time_sec_ = -1.0;
  double second_to_lastest_recv_time_sec_ = -1.0;
  uint32_t pending_queue_size_;

 private:
  struct PluginSubState {
    std::shared_ptr<detail::LockFreeCallbackGate> gate =
        std::make_shared<detail::LockFreeCallbackGate>();
    std::mutex qos_cb_mtx;
    transport::QosEventCallback qos_event_cb;
  };

  void DrainPluginState(const std::shared_ptr<PluginSubState>& state);
  void JoinTheTopology();
  void LeaveTheTopology();
  void OnChannelChange(const proto::ChangeMsg& change_msg);

  CallbackFunc<MessageT> reader_func_;
  PodViewCallback<MessageT> pod_view_func_;
  std::atomic<bool> pod_view_received_{false};
  ReceiverPtr receiver_ = nullptr;
  std::string croutine_name_;

  BlockerPtr blocker_ = nullptr;

  mutable std::mutex plugin_mtx_;
  transport::TransportBackendPtr prepared_backend_;
  transport::TransportBackendPtr plugin_backend_ = nullptr;
  transport::HybridTransportRouter::SubscriptionId plugin_sub_id_ = 0;
  std::string plugin_dispatch_key_;
  std::shared_ptr<PluginSubState> plugin_sub_state_;
  transport::QosEventCallback qos_event_cb_;
  transport::DeliveryOptions delivery_options_ =
      transport::DeliveryOptions::ReaderDefaults();
  bool component_input_ = false;

  ChangeConnection change_conn_;
  service_discovery::ChannelManagerPtr channel_manager_ = nullptr;
};

template <typename MessageT>
Reader<MessageT>::Reader(const proto::RoleAttributes& role_attr,
                         const CallbackFunc<MessageT>& reader_func,
                         uint32_t pending_queue_size)
    : ReaderBase(role_attr),
      pending_queue_size_(pending_queue_size),
      reader_func_(reader_func) {
  blocker_.reset(new blocker::Blocker<MessageT>(blocker::BlockerAttr(
      role_attr.qos_profile().depth(), role_attr.channel_name())));
}

template <typename MessageT>
Reader<MessageT>::Reader(const proto::RoleAttributes& role_attr, PodViewTag,
                         PodViewCallback<MessageT> pod_view_func,
                         uint32_t pending_queue_size)
  requires message::IsPodMessageV<MessageT>
    : ReaderBase(role_attr),
      pending_queue_size_(pending_queue_size),
      reader_func_(nullptr),
      pod_view_func_(std::move(pod_view_func)) {
  blocker_.reset(new blocker::Blocker<MessageT>(blocker::BlockerAttr(
      role_attr.qos_profile().depth(), role_attr.channel_name())));
}

template <typename MessageT>
Reader<MessageT>::~Reader() {
  Shutdown();
}

template <typename MessageT>
bool Reader<MessageT>::SetDeliveryOptions(
    const transport::DeliveryOptions& options) {
  if (!options.Valid()) {
    AERROR << "Invalid delivery options for reader on channel '"
           << role_attr_.channel_name() << "'";
    return false;
  }
  std::lock_guard<std::mutex> lk(plugin_mtx_);
  if (init_.load(std::memory_order_acquire)) {
    return false;
  }
  delivery_options_ = options;
  return true;
}

template <typename MessageT>
void Reader<MessageT>::Enqueue(const std::shared_ptr<MessageT>& msg) {
  {
    std::lock_guard<std::mutex> lk(recv_time_mtx_);
    second_to_lastest_recv_time_sec_ = latest_recv_time_sec_;
    latest_recv_time_sec_ = Time::Now().ToSecond();
  }
  blocker_->Publish(msg);
}

template <typename MessageT>
void Reader<MessageT>::Observe() {
  blocker_->Observe();
}

template <typename MessageT>
void Reader<MessageT>::DrainPluginState(
    const std::shared_ptr<PluginSubState>& state) {
  if (!state || !state->gate) {
    return;
  }
  state->gate->Drain();
}

template <typename MessageT>
bool Reader<MessageT>::PrepareComponentInput() {
  component_input_ = true;
  if constexpr (message::HasSerializer<MessageT>::value ||
                message::IsPodMessageV<MessageT>) {
    auto* router = transport::HybridTransportRouter::Global();
    router->EnsureEnvLoaded();
    prepared_backend_ = router->ResolveBackend(role_attr_.channel_name());
    if (prepared_backend_) {
      // Pin the route even if another component changes it before Init().
      // One scoped callback feeds only this visitor, including latch replay.
      auto lease =
          detail::ComponentDispatchSlotPool<MessageT>::Instance()->Acquire();
      component_dispatch_id_ = lease.key;
      reader_func_ = [id = lease.key, marker = std::move(lease.marker)](
                         const std::shared_ptr<MessageT>& msg) {
        (void)marker;
        data::DataDispatcher<MessageT>::Instance()->Dispatch(id, msg);
      };
      return true;
    }
  }
  return Init();
}

template <typename MessageT>
bool Reader<MessageT>::Init() {
  if (init_.exchange(true)) {
    return true;
  }

  transport::DeliveryOptions requested;
  {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    requested = delivery_options_;
  }
  if (requested.Enabled() && !requested.Valid()) {
    AERROR << "Invalid delivery options for reader on channel '"
           << role_attr_.channel_name() << "'";
    init_.store(false, std::memory_order_release);
    return false;
  }
  const bool pure_observe =
      reader_func_ == nullptr && pod_view_func_ == nullptr;
  transport::DeliveryOptions effective = requested;
  if (effective.mode == transport::DeliveryMode::kAuto ||
      effective.mode == transport::DeliveryMode::kDedicated) {
    if (effective.auto_queue_age && effective.max_queue_age_ms == 0 &&
        role_attr_.qos_profile().durability() !=
            proto::DURABILITY_TRANSIENT_LOCAL &&
        role_attr_.qos_profile().history() != proto::HISTORY_KEEP_ALL) {
      effective.max_queue_age_ms = 100;
    }
    effective.auto_queue_age = false;
  }
  if (effective.Enabled() && !effective.Valid()) {
    AERROR << "Invalid delivery options for reader on channel '"
           << role_attr_.channel_name() << "'";
    init_.store(false, std::memory_order_release);
    return false;
  }
  transport::DeliveryOptions raw_delivery = effective;
  if (effective.mode == transport::DeliveryMode::kAuto &&
      (component_input_ || pure_observe)) {
    raw_delivery.mode = transport::DeliveryMode::kInline;
    raw_delivery.max_queue_age_ms = 0;
  }
  const bool delivery_enabled = raw_delivery.Enabled();
  if (delivery_enabled && !raw_delivery.Valid()) {
    AERROR << "Invalid delivery options for reader on channel '"
           << role_attr_.channel_name() << "'";
    init_.store(false, std::memory_order_release);
    return false;
  }
  const bool unsupported_explicit_delivery =
      effective.Enabled() &&
      (effective.mode != transport::DeliveryMode::kAuto ||
       effective.trace_timing);

  transport::HybridTransportRouter::Global()->EnsureEnvLoaded();
  auto routed_backend = std::move(prepared_backend_);
  if (!routed_backend) {
    routed_backend = transport::HybridTransportRouter::Global()->ResolveBackend(
        role_attr_.channel_name());
  }
  if (routed_backend != nullptr) {
    if constexpr (!message::HasSerializer<MessageT>::value &&
                  !message::IsPodMessageV<MessageT>) {
      if (unsupported_explicit_delivery) {
        AERROR << "Channel '" << role_attr_.channel_name()
               << "' enabled delivery policy but MessageT has no serializer; "
                  "refusing to fall back to CyberRT default transport";
        init_.store(false, std::memory_order_release);
        return false;
      }
      AWARN << "Channel '" << role_attr_.channel_name()
            << "' routed to plugin backend '" << routed_backend->Name()
            << "' but MessageT has no serializer; falling back to CyberRT "
               "default transport";
    } else {
      auto state = std::make_shared<PluginSubState>();
      this->role_attr_.set_id(transport::Identity().HashValue());
      {
        std::lock_guard<std::mutex> lk(plugin_mtx_);
        if (!init_.load(std::memory_order_acquire)) {
          return false;
        }
        plugin_backend_ = routed_backend;
        plugin_sub_state_ = state;
      }

      const auto qos =
          transport::TransportQosFromProto(role_attr_.qos_profile());
      {
        std::lock_guard<std::mutex> lk(plugin_mtx_);
        std::lock_guard<std::mutex> qlk(state->qos_cb_mtx);
        state->qos_event_cb = qos_event_cb_;
      }
      transport::QosEventCallback qos_cb_copy;
      if (qos.HasTimers()) {
        qos_cb_copy = [state](const transport::QosEvent& ev) {
          detail::LockFreeCallbackGate::ScopedEntry guard(state->gate);
          if (!guard) {
            return;
          }
          transport::QosEventCallback cb;
          {
            std::lock_guard<std::mutex> qlk(state->qos_cb_mtx);
            cb = state->qos_event_cb;
          }
          if (cb) {
            cb(ev);
          }
        };
      }
      const bool component_path = component_input_ || component_dispatch_id_;
      auto receive = [this, state, effective, delivery_enabled, component_path](
                         const void* data, size_t size,
                         const transport::MessageInfo& info,
                         std::shared_ptr<MessageT> owned) {
        int64_t ingress_steady_ns = 0;
        if (delivery_enabled) {
          ingress_steady_ns =
              transport::SubscriptionDelivery::CurrentIngressNs();
        }
        if (ingress_steady_ns == 0) {
          ingress_steady_ns = detail::SteadyNowNs();
        }
        const uint64_t send_time_ns = info.send_time();
        detail::LockFreeCallbackGate::ScopedEntry guard(state->gate);
        if (!guard) {
          return;
        }

        if constexpr (message::IsPodMessageV<MessageT>) {
          const bool dispatched = message::DispatchPodView<MessageT>(
              data, size,
              [this, ingress_steady_ns, send_time_ns, effective,
               component_path](const MessageT& view, bool) {
                if (effective.trace_timing) {
                  transport::SubscriptionDelivery::MarkParsed();
                }
                if (this->pod_view_func_ != nullptr) {
                  {
                    std::lock_guard<std::mutex> lk(this->recv_time_mtx_);
                    this->second_to_lastest_recv_time_sec_ =
                        this->latest_recv_time_sec_;
                    this->latest_recv_time_sec_ = Time::Now().ToSecond();
                  }
                  this->pod_view_received_.store(true,
                                                 std::memory_order_release);
                  this->pod_view_func_(view);
                } else {
                  auto msg = std::make_shared<MessageT>(view);
                  this->Enqueue(msg);
                  if (this->reader_func_ != nullptr) {
                    if (component_path) {
                      this->reader_func_(data::StampSample(
                          msg, send_time_ns, ingress_steady_ns, effective));
                    } else {
                      this->reader_func_(msg);
                    }
                  }
                }
              });
          if (!dispatched) {
            AWARN_EVERY(100)
                << "Dropped invalid/mismatched POD frame on channel '"
                << this->role_attr_.channel_name() << "' (size=" << size
                << ")";
          }
        } else {
          if (size > static_cast<size_t>(std::numeric_limits<int>::max())) {
            return;
          }
          auto msg = std::move(owned);
          if (!msg) {
            msg = std::make_shared<MessageT>();
            if (!message::ParseFromArray(data, static_cast<int>(size),
                                         msg.get())) {
              return;
            }
          }
          if (effective.trace_timing) {
            transport::SubscriptionDelivery::MarkParsed();
          }
          this->Enqueue(msg);
          if (this->reader_func_ != nullptr) {
            if (component_path) {
              this->reader_func_(data::StampSample(
                  msg, send_time_ns, ingress_steady_ns, effective));
            } else {
              this->reader_func_(msg);
            }
          }
        }
      };
      transport::SubscriptionDelivery::Callback callback;
      if constexpr (std::is_same_v<MessageT, message::RawMessage>) {
        callback = transport::SubscriptionDelivery::OwnedRawCallback{
            std::move(receive)};
      } else {
        callback = [receive = std::move(receive)](
                       const void* data, size_t size,
                       const transport::MessageInfo& info) {
          receive(data, size, info, nullptr);
        };
      }
      auto* router = transport::HybridTransportRouter::Global();
      transport::HybridTransportRouter::SubscriptionId sub_id = 0;
      if (delivery_enabled) {
        sub_id = router->SubscribeScoped(
            role_attr_.channel_name(), std::move(callback), qos,
            std::move(qos_cb_copy), routed_backend, raw_delivery);
      } else {
        sub_id = router->SubscribeScoped(
            role_attr_.channel_name(), std::move(callback), qos,
            std::move(qos_cb_copy), routed_backend);
      }

      if (sub_id == 0) {
        {
          std::lock_guard<std::mutex> lk(plugin_mtx_);
          plugin_backend_.reset();
          plugin_sub_state_.reset();
        }
        init_.store(false, std::memory_order_release);
        return false;
      }

      std::string dispatch_key;
      if (pod_view_func_ == nullptr && !component_dispatch_id_) {
        dispatch_key =
            detail::PluginDataDispatchRegistry<MessageT>::Instance()->Acquire(
                role_attr_.channel_id(), role_attr_.channel_name(),
                routed_backend, qos);
        if (dispatch_key.empty()) {
          if (state->gate) {
            state->gate->Close();
          }
          transport::HybridTransportRouter::Global()->UnsubscribeScoped(sub_id);
          DrainPluginState(state);
          {
            std::lock_guard<std::mutex> lk(plugin_mtx_);
            plugin_backend_.reset();
            plugin_sub_state_.reset();
            plugin_sub_id_ = 0;
          }
          init_.store(false, std::memory_order_release);
          return false;
        }
      }

      bool shutdown_raced = false;
      {
        std::lock_guard<std::mutex> lk(plugin_mtx_);
        if (!init_.load(std::memory_order_acquire)) {
          shutdown_raced = true;
          plugin_backend_.reset();
          plugin_sub_state_.reset();
          plugin_sub_id_ = 0;
          plugin_dispatch_key_.clear();
        } else {
          plugin_sub_id_ = sub_id;
          plugin_dispatch_key_ = dispatch_key;
        }
      }
      if (shutdown_raced) {
        if (state->gate) {
          state->gate->Close();
        }
        transport::HybridTransportRouter::Global()->UnsubscribeScoped(sub_id);
        DrainPluginState(state);
        detail::PluginDataDispatchRegistry<MessageT>::Instance()->Release(
            dispatch_key);
        return false;
      }
      return true;
    }
  }

  if (unsupported_explicit_delivery) {
    AERROR << "Delivery policy enabled on channel '"
           << role_attr_.channel_name()
           << "' but no routed plugin/local transport backend is available";
    init_.store(false, std::memory_order_release);
    return false;
  }

  auto statistics_center = statistics::Statistics::Instance();
  if (!statistics_center->RegisterChanVar(role_attr_)) {
    AWARN << "Failed to register reader var!";
  }
  std::function<void(const std::shared_ptr<MessageT>&)> func;
  if (reader_func_ != nullptr) {
    func = [this](const std::shared_ptr<MessageT>& msg) {
      uint64_t process_start_time;
      uint64_t proc_done_time;
      uint64_t proc_start_time;

      this->Enqueue(msg);
      this->reader_func_(msg);
      proc_done_time = Time::Now().ToMicrosecond();
      {
        std::lock_guard<std::mutex> lk(recv_time_mtx_);
        proc_start_time =
            static_cast<uint64_t>(latest_recv_time_sec_ * 1000000UL);
      }

      statistics::Statistics::Instance()->SamplingProcLatency<uint64_t>(
          this->role_attr_, (proc_done_time - proc_start_time));
      if (statistics::Statistics::Instance()->GetProcStatus(
              this->role_attr_, &process_start_time)) {
        auto cyber_latency = proc_start_time - process_start_time;
        if (process_start_time > 0 && cyber_latency > 0) {
          statistics::Statistics::Instance()->SamplingCyberLatency(
              this->role_attr_, cyber_latency);
        }
      }
    };
  } else if (pod_view_func_ != nullptr) {
    func = [this](const std::shared_ptr<MessageT>& msg) {
      if (msg == nullptr) {
        return;
      }
      this->pod_view_received_.store(true, std::memory_order_release);
      this->Enqueue(msg);
      this->pod_view_func_(*msg);
    };
  } else {
    func = [this](const std::shared_ptr<MessageT>& msg) { this->Enqueue(msg); };
  }
  auto sched = scheduler::Instance();
  croutine_name_ = role_attr_.node_name() + "_" + role_attr_.channel_name();
  const transport::DeliveryOptions& visitor_policy =
      component_input_ ? effective : raw_delivery;
  auto dv = std::make_shared<data::DataVisitor<MessageT>>(
      role_attr_.channel_id(), pending_queue_size_, visitor_policy);
  croutine::RoutineFactory factory =
      croutine::CreateRoutineFactory<MessageT>(std::move(func), dv);
  if (!sched->CreateTask(factory, croutine_name_)) {
    AERROR << "Create Task Failed!";
    init_.store(false);
    return false;
  }

  receiver_ = ReceiverManager<MessageT>::Instance()->GetReceiver(role_attr_);
  this->role_attr_.set_id(receiver_->id().HashValue());
  channel_manager_ =
      service_discovery::TopologyManager::Instance()->channel_manager();
  JoinTheTopology();

  return true;
}

template <typename MessageT>
void Reader<MessageT>::Shutdown() {
  if (!init_.exchange(false)) {
    return;
  }

  transport::TransportBackendPtr plugin_backend;
  transport::HybridTransportRouter::SubscriptionId sub_id = 0;
  std::string dispatch_key;
  std::shared_ptr<PluginSubState> state;
  {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    plugin_backend = std::move(plugin_backend_);
    sub_id = plugin_sub_id_;
    plugin_sub_id_ = 0;
    dispatch_key = std::move(plugin_dispatch_key_);
    plugin_dispatch_key_.clear();
    state = std::move(plugin_sub_state_);
  }
  if (plugin_backend != nullptr || state != nullptr || !dispatch_key.empty()) {
    if (state != nullptr && state->gate) {
      state->gate->Close();
    }
    if (sub_id != 0) {
      transport::HybridTransportRouter::Global()->UnsubscribeScoped(sub_id);
    }
    DrainPluginState(state);
    if (!dispatch_key.empty()) {
      detail::PluginDataDispatchRegistry<MessageT>::Instance()->Release(
          dispatch_key);
    }
    return;
  }

  LeaveTheTopology();
  receiver_ = nullptr;
  channel_manager_ = nullptr;

  if (!croutine_name_.empty()) {
    scheduler::Instance()->RemoveTask(croutine_name_);
  }
}

template <typename MessageT>
void Reader<MessageT>::JoinTheTopology() {
  change_conn_ = channel_manager_->AddChangeListener(std::bind(
      &Reader<MessageT>::OnChannelChange, this, std::placeholders::_1));

  const std::string& channel_name = this->role_attr_.channel_name();
  std::vector<proto::RoleAttributes> writers;
  channel_manager_->GetWritersOfChannel(channel_name, &writers);
  for (auto& writer : writers) {
    receiver_->Enable(writer);
  }
  channel_manager_->Join(this->role_attr_, proto::RoleType::ROLE_READER,
                         message::HasSerializer<MessageT>::value);
}

template <typename MessageT>
void Reader<MessageT>::LeaveTheTopology() {
  if (!channel_manager_) {
    return;
  }
  channel_manager_->RemoveChangeListener(change_conn_);
  channel_manager_->Leave(this->role_attr_, proto::RoleType::ROLE_READER);
}

template <typename MessageT>
void Reader<MessageT>::OnChannelChange(const proto::ChangeMsg& change_msg) {
  if (change_msg.role_type() != proto::RoleType::ROLE_WRITER) {
    return;
  }

  auto& writer_attr = change_msg.role_attr();
  if (writer_attr.channel_name() != this->role_attr_.channel_name()) {
    return;
  }

  auto operate_type = change_msg.operate_type();
  if (operate_type == proto::OperateType::OPT_JOIN) {
    receiver_->Enable(writer_attr);
  } else {
    receiver_->Disable(writer_attr);
  }
}

template <typename MessageT>
bool Reader<MessageT>::HasReceived() const {
  return pod_view_received_.load(std::memory_order_acquire) ||
         !blocker_->IsPublishedEmpty();
}

template <typename MessageT>
bool Reader<MessageT>::Empty() const {
  return blocker_->IsObservedEmpty();
}

template <typename MessageT>
double Reader<MessageT>::GetDelaySec() const {
  double latest = -1.0;
  double second_latest = -1.0;
  {
    std::lock_guard<std::mutex> lk(recv_time_mtx_);
    latest = latest_recv_time_sec_;
    second_latest = second_to_lastest_recv_time_sec_;
  }
  if (latest < 0) {
    return -1.0;
  }
  if (second_latest < 0) {
    return Time::Now().ToSecond() - latest;
  }
  return std::max((Time::Now().ToSecond() - latest), (latest - second_latest));
}

template <typename MessageT>
uint32_t Reader<MessageT>::PendingQueueSize() const {
  return pending_queue_size_;
}

template <typename MessageT>
std::shared_ptr<MessageT> Reader<MessageT>::GetLatestObserved() const {
  return blocker_->GetLatestObservedPtr();
}

template <typename MessageT>
std::shared_ptr<MessageT> Reader<MessageT>::GetOldestObserved() const {
  return blocker_->GetOldestObservedPtr();
}

template <typename MessageT>
void Reader<MessageT>::ClearData() {
  pod_view_received_.store(false, std::memory_order_release);
  blocker_->ClearPublished();
  blocker_->ClearObserved();
}

template <typename MessageT>
void Reader<MessageT>::SetHistoryDepth(const uint32_t& depth) {
  blocker_->set_capacity(depth);
}

template <typename MessageT>
uint32_t Reader<MessageT>::GetHistoryDepth() const {
  return static_cast<uint32_t>(blocker_->capacity());
}

template <typename MessageT>
bool Reader<MessageT>::HasWriter() {
  if (!init_.load() || channel_manager_ == nullptr) {
    return false;
  }

  return channel_manager_->HasWriter(role_attr_.channel_name());
}

template <typename MessageT>
void Reader<MessageT>::GetWriters(std::vector<proto::RoleAttributes>* writers) {
  if (writers == nullptr) {
    return;
  }

  if (!init_.load() || channel_manager_ == nullptr) {
    return;
  }

  channel_manager_->GetWritersOfChannel(role_attr_.channel_name(), writers);
}

template <typename MessageT>
std::string Reader<MessageT>::ActiveBackendName() const {
  transport::TransportBackendPtr backend;
  {
    std::lock_guard<std::mutex> lk(plugin_mtx_);
    backend = plugin_backend_;
  }
  return backend != nullptr ? backend->Name() : "cyber_default";
}

}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_NODE_READER_H_
