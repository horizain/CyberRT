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

#ifndef CYBER_TRANSPORT_BACKEND_TRANSPORT_BACKEND_H_
#define CYBER_TRANSPORT_BACKEND_TRANSPORT_BACKEND_H_

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <deque>
#include <thread>

#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/transport_qos.h"
#include "cyber/transport/security/security_policy.h"
#include "cyber/transport/message/message_info.h"

#if defined(_WIN32)
#define CYBER_TRANSPORT_EXPORT __declspec(dllexport)
#elif defined(__GNUC__) || defined(__clang__)
#define CYBER_TRANSPORT_EXPORT __attribute__((visibility("default")))
#else
#define CYBER_TRANSPORT_EXPORT
#endif

// Process-wide unique backend instance ID allocator exported from libcyber.so
// so hidden-visibility plugin .so libraries never collide on backend_id_.
extern "C" CYBER_TRANSPORT_EXPORT uint64_t
cyber_allocate_transport_backend_id() noexcept;

namespace apollo {
namespace cyber {
namespace transport {

using RawMessageCallback =
    std::function<void(const void* data, size_t size, const MessageInfo& info)>;

// Synchronous RPC handler invoked by RPC-capable transport backends (e.g.
// Zenoh Queryable). Returns true and populates *out_resp_bytes on success;
// returning false signals an error reply to the caller.
using RpcRequestHandler =
    std::function<bool(const void* req_data, size_t req_size,
                       std::string* out_resp_bytes)>;

class ITransportBackend;

// Move-only RAII buffer returned by ITransportBackend::Loan().
// When backed by shared memory (iceoryx2 / Zenoh SHM), writing directly into
// data() and passing the buffer to PublishLoaned() eliminates publish-side
// memcpy. Dropping an unpublished LoanedBuffer automatically releases its
// underlying SHM slot or heap allocation.
class LoanedBuffer {
 public:
  class Passkey {
   private:
    Passkey() = default;
    friend class ITransportBackend;
  };

  LoanedBuffer() = default;
  LoanedBuffer(Passkey, uint8_t* data, size_t size, size_t capacity,
               bool is_zero_copy, std::shared_ptr<void> owner,
               uint64_t backend_id, std::string channel_key)
      : data_(data),
        size_(size),
        capacity_(capacity),
        is_zero_copy_(is_zero_copy),
        owner_(std::move(owner)),
        backend_id_(backend_id),
        channel_key_(std::move(channel_key)) {}

  LoanedBuffer(const LoanedBuffer&) = delete;
  LoanedBuffer& operator=(const LoanedBuffer&) = delete;

  LoanedBuffer(LoanedBuffer&& other) noexcept
      : data_(other.data_),
        size_(other.size_),
        capacity_(other.capacity_),
        is_zero_copy_(other.is_zero_copy_),
        owner_(std::move(other.owner_)),
        backend_id_(other.backend_id_),
        channel_key_(std::move(other.channel_key_)) {
    other.data_ = nullptr;
    other.size_ = 0;
    other.capacity_ = 0;
    other.is_zero_copy_ = false;
    other.backend_id_ = 0;
    other.channel_key_.clear();
  }

  LoanedBuffer& operator=(LoanedBuffer&& other) noexcept {
    if (this != &other) {
      data_ = other.data_;
      size_ = other.size_;
      capacity_ = other.capacity_;
      is_zero_copy_ = other.is_zero_copy_;
      owner_ = std::move(other.owner_);
      backend_id_ = other.backend_id_;
      channel_key_ = std::move(other.channel_key_);
      other.data_ = nullptr;
      other.size_ = 0;
      other.capacity_ = 0;
      other.is_zero_copy_ = false;
      other.backend_id_ = 0;
      other.channel_key_.clear();
    }
    return *this;
  }

  ~LoanedBuffer() = default;

  uint8_t* data() const noexcept { return data_; }
  size_t size() const noexcept { return size_; }
  size_t capacity() const noexcept { return capacity_; }
  bool is_zero_copy() const noexcept { return is_zero_copy_; }
  bool valid() const noexcept { return owner_ != nullptr; }
  explicit operator bool() const noexcept { return valid(); }

  uint64_t backend_id() const noexcept { return backend_id_; }
  const std::string& channel_key() const noexcept { return channel_key_; }

  bool resize(size_t new_size) noexcept {
    if (!valid() || new_size > capacity_) {
      return false;
    }
    size_ = new_size;
    return true;
  }

  void reset() noexcept {
    owner_.reset();
    data_ = nullptr;
    size_ = 0;
    capacity_ = 0;
    is_zero_copy_ = false;
    backend_id_ = 0;
    channel_key_.clear();
  }

  // Transfers ownership of the backend-private loan handle out of this buffer.
  std::shared_ptr<void> take_owner(Passkey) noexcept {
    data_ = nullptr;
    size_ = 0;
    capacity_ = 0;
    is_zero_copy_ = false;
    backend_id_ = 0;
    channel_key_.clear();
    return std::move(owner_);
  }

 private:
  uint8_t* data_ = nullptr;
  size_t size_ = 0;
  size_t capacity_ = 0;
  bool is_zero_copy_ = false;
  std::shared_ptr<void> owner_;
  uint64_t backend_id_ = 0;
  std::string channel_key_;
};

// Bound per-channel publisher handle (ABI v6 optional extension).
// Pre-normalizes channel keys and binds backend-native publisher objects once
// at Writer/Bridge init so hot-path Publish/Loan/PublishLoaned avoid global
// backend mutexes, string normalization, and hash map lookups.
class IPublisherHandle {
 public:
  virtual ~IPublisherHandle() = default;
  virtual uint64_t backend_id() const noexcept = 0;
  virtual const std::string& channel() const noexcept = 0;
  virtual bool SupportsZeroCopyLoan() const noexcept = 0;
  virtual LoanedBuffer Loan(size_t size) = 0;
  virtual bool Publish(const void* data, size_t size,
                       const MessageInfo& info) = 0;
  virtual bool PublishLoaned(LoanedBuffer&& buffer,
                             const MessageInfo& info) = 0;
};

using PublisherHandlePtr = std::shared_ptr<IPublisherHandle>;

// Pluggable V11 transport backend interface (pure C++20, zero DDS dependency).
class ITransportBackend {
 public:
  ITransportBackend() : backend_id_(::cyber_allocate_transport_backend_id()) {}
  virtual ~ITransportBackend() = default;
  ITransportBackend(const ITransportBackend&) = delete;
  ITransportBackend& operator=(const ITransportBackend&) = delete;
  ITransportBackend(ITransportBackend&&) = delete;
  ITransportBackend& operator=(ITransportBackend&&) = delete;

  uint64_t backend_id() const noexcept { return backend_id_; }

  virtual std::string Name() const = 0;
  virtual bool Init(const std::string& config = "") = 0;
  virtual void Shutdown() = 0;

  virtual bool Publish(const std::string& channel, const void* data,
                       size_t size, const MessageInfo& info) = 0;
  virtual bool Subscribe(const std::string& channel,
                         RawMessageCallback callback) = 0;
  virtual void Unsubscribe(const std::string& channel) = 0;

  // Optional zero-copy publish loan API (ABI v2). Defined inline so hidden-
  // visibility plugins that do not override these methods never hit missing
  // host symbols under dlopen(RTLD_NOW | RTLD_LOCAL).
  virtual bool SupportsZeroCopyLoan() const { return false; }

  virtual LoanedBuffer Loan(const std::string& channel, size_t size) {
    if (channel.empty()) {
      return LoanedBuffer{};
    }
    auto buf = std::make_shared<std::vector<uint8_t>>(size);
    uint8_t* ptr = buf->empty() ? nullptr : buf->data();
    return MakeLoanedBuffer(ptr, size, size, /*is_zero_copy=*/false,
                            std::move(buf), channel);
  }

  virtual bool PublishLoaned(const std::string& channel, LoanedBuffer&& buffer,
                             const MessageInfo& info) {
    if (!buffer.valid()) {
      return false;
    }
    if (channel.empty() || buffer.backend_id() != backend_id_ ||
        buffer.channel_key() != channel) {
      buffer.reset();
      return false;
    }
    const bool ok = Publish(channel, buffer.data(), buffer.size(), info);
    buffer.reset();
    return ok;
  }

  // Optional zero-DDS Request/Response RPC API (ABI v3, e.g. Zenoh Queryable).
  virtual bool SupportsRpc() const { return false; }

  virtual bool RegisterService(const std::string& service_name,
                               RpcRequestHandler handler) {
    (void)service_name;
    (void)handler;
    return false;
  }

  virtual void UnregisterService(const std::string& service_name) {
    (void)service_name;
  }

  virtual bool CallService(const std::string& service_name,
                           const void* req_data, size_t req_size,
                           uint64_t timeout_ms, std::string* out_resp_bytes) {
    (void)service_name;
    (void)req_data;
    (void)req_size;
    (void)timeout_ms;
    (void)out_resp_bytes;
    return false;
  }

  // Optional QoS contract API (ABI v4). Defined inline so hidden-visibility
  // plugins that do not override these methods never hit missing host symbols.
  virtual bool SupportsQos() const { return false; }

  virtual bool ConfigurePublisher(const std::string& channel,
                                  const TransportQos& qos) {
    (void)channel;
    (void)qos;
    return false;
  }

  virtual void ReleasePublisher(const std::string& channel) { (void)channel; }

  virtual bool SubscribeWithQos(const std::string& channel,
                                const TransportQos& qos,
                                RawMessageCallback callback,
                                QosEventCallback event_cb = nullptr) {
    (void)qos;
    (void)event_cb;
    return Subscribe(channel, std::move(callback));
  }

  // Replays latched TRANSIENT_LOCAL history for `channel` directly to
  // `callback` (up to `qos.EffectiveDepth()`) without registering a duplicate
  // live subscription. Returns true if the backend handled the replay (even if
  // 0 samples are currently latched), or false if unsupported / no latch source
  // is available so the caller may fall back to router-side replay.
  virtual bool ReplayLatch(const std::string& channel, const TransportQos& qos,
                           RawMessageCallback callback) {
    (void)channel;
    (void)qos;
    (void)callback;
    return false;
  }

  // Optional bound publisher handle API (ABI v6). Defined inline so hidden-
  // visibility plugins (v3-v5) and test fakes that do not override it never
  // hit missing symbols and seamlessly fall back to channel-keyed Publish().
  virtual PublisherHandlePtr CreatePublisherHandle(const std::string& channel) {
    (void)channel;
    return nullptr;
  }

 protected:
  LoanedBuffer MakeLoanedBuffer(uint8_t* data, size_t size, size_t capacity,
                                bool is_zero_copy, std::shared_ptr<void> owner,
                                std::string channel_key) const {
    return LoanedBuffer(LoanedBuffer::Passkey{}, data, size, capacity,
                        is_zero_copy, std::move(owner), backend_id_,
                        std::move(channel_key));
  }

  static std::shared_ptr<void> TakeLoanOwner(LoanedBuffer& buffer) noexcept {
    return buffer.take_owner(LoanedBuffer::Passkey{});
  }

 private:
  const uint64_t backend_id_;
};

using TransportBackendPtr = std::shared_ptr<ITransportBackend>;

struct TransportRegistryTestAccess;

inline constexpr uint32_t kMinTransportPluginAbiVersion = 3;
inline constexpr uint32_t kTransportPluginAbiVersion = 6;

using PluginAbiVersionFn = uint32_t (*)();
using CreateBackendFn = ITransportBackend* (*)();
using DestroyBackendFn = void (*)(ITransportBackend*);

class LocalTransportBackend : public ITransportBackend {
 public:
  std::string Name() const override { return "local"; }
  bool Init(const std::string& config = "") override;
  void Shutdown() override;

  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) override;
  bool Subscribe(const std::string& channel,
                 RawMessageCallback callback) override;
  void Unsubscribe(const std::string& channel) override;

 private:
  std::mutex mtx_;
  bool initialized_ = false;
  std::unordered_map<std::string, std::vector<RawMessageCallback>> subscribers_;
};

class TransportRegistry {
 public:
  static TransportRegistry* Instance();

  bool RegisterBackend(TransportBackendPtr backend);
  bool UnregisterBackend(const std::string& name);
  TransportBackendPtr GetBackend(const std::string& name) const;
  uint32_t GetBackendAbiVersion(const std::string& name) const;
  bool IsV4Capable(const ITransportBackend* backend) const;
  bool IsV5Capable(const ITransportBackend* backend) const;
  bool IsV6Capable(const ITransportBackend* backend) const;
  // Registers an explicit ABI version for testing backward compatibility.
  bool RegisterBackendWithAbi(TransportBackendPtr backend,
                              uint32_t abi_version);
  std::vector<std::string> ListBackends() const;

  // Dynamically load a transport plugin .so exporting
  // `cyber_transport_plugin_abi_version`, `cyber_create_transport_backend`,
  // and optional `cyber_destroy_transport_backend`.
  // When `allow_existing` is true and a backend with the same name is already
  // registered, returns true (setting `*already_loaded = true` if non-null).
  bool LoadPlugin(const std::string& so_path, std::string* loaded_name = nullptr,
                  bool allow_existing = false, bool* already_loaded = nullptr);
  void UnloadAllPlugins();
  void UnloadPluginsAtExit();

 private:
  struct Entry {
    TransportBackendPtr backend;
    bool is_plugin = false;
    uint32_t abi_version = kTransportPluginAbiVersion;
  };

  // Scoped subscriptions and publishers can outlive registry membership.
  // Retain the ABI of older objects without keeping their plugin alive.
  struct RetiredAbi {
    std::weak_ptr<ITransportBackend> owner;
    uint32_t version;
  };
  void RetireBackendLocked(const Entry& entry);
  uint32_t BackendAbi(const ITransportBackend* backend) const;
  static void* PluginCleanupThreadMain(void* arg) noexcept;
  void AbandonBackendsAtExit() noexcept;
  friend struct TransportRegistryTestAccess;
  std::unordered_map<uint64_t, RetiredAbi> retired_abi_;

  TransportRegistry();
  ~TransportRegistry();

  mutable std::mutex mtx_;
  std::unordered_map<std::string, Entry> backends_;
  std::unordered_map<uint64_t, uint32_t> backend_abi_by_id_;
};

class HybridTransportRouter {
 public:
  using SubscriptionId = uint64_t;

  static HybridTransportRouter* Global();

  explicit HybridTransportRouter(
      std::string default_backend = "local",
      TransportRegistry* registry = TransportRegistry::Instance());
  ~HybridTransportRouter();

  void SetDefaultBackend(const std::string& backend_name);
  void AddRoute(const std::string& channel_prefix,
                const std::string& backend_name);
  void RemoveRoute(const std::string& channel_prefix);
  void ClearRoutes();

  // Security & ACL enforcement (Topic / RPC / Parameter).
  void SetSecurityPolicy(std::shared_ptr<security::SecurityPolicy> policy);
  std::shared_ptr<security::SecurityPolicy> GetSecurityPolicy() const;
  void SetSecurityRole(const std::string& role);
  std::string GetSecurityRole() const;
  bool Authorize(security::ResourceType resource, security::AccessAction action,
                 const std::string& target,
                 const std::string& role_override = "") const;

  size_t LoadRoutesFromString(const std::string& routes_spec);
  bool LoadFromEnv();
  void EnsureEnvLoaded();

  std::string ResolveBackendName(const std::string& channel) const;
  TransportBackendPtr ResolveBackend(const std::string& channel) const;

  LoanedBuffer Loan(const std::string& channel, size_t size) const;
  bool PublishLoaned(const std::string& channel, LoanedBuffer&& buffer,
                     const MessageInfo& info) const;
  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) const;
  bool PublishOnBackend(const TransportBackendPtr& backend,
                        const std::string& channel, const void* data,
                        size_t size, const MessageInfo& info) const;
  bool PublishLoanedOnBackend(const TransportBackendPtr& backend,
                              const std::string& channel,
                              LoanedBuffer&& buffer,
                              const MessageInfo& info) const;
  PublisherHandlePtr CreatePublisherHandle(const TransportBackendPtr& backend,
                                           const std::string& channel) const;
  bool PublishWithHandle(const TransportBackendPtr& backend,
                         const PublisherHandlePtr& handle,
                         const std::string& channel, const void* data,
                         size_t size, const MessageInfo& info) const;
  bool PublishLoanedWithHandle(const TransportBackendPtr& backend,
                               const PublisherHandlePtr& handle,
                               const std::string& channel,
                               LoanedBuffer&& buffer,
                               const MessageInfo& info) const;
  bool Subscribe(const std::string& channel, RawMessageCallback callback) const;
  void Unsubscribe(const std::string& channel) const;

  // Multi-subscriber safe subscription API used by upper-layer Reader<M>.
  // If `pinned_backend` is non-null, subscribes on that exact backend (avoiding
  // TOCTOU with concurrent route updates); otherwise resolves via route table.
  // Returns 0 on failure.
  // Configure publisher QoS (Reliability, Durability/TRANSIENT_LOCAL latch,
  // History depth). Refcounted per (backend, channel).
  bool ConfigurePublisher(const std::string& channel, const TransportQos& qos,
                          TransportBackendPtr pinned_backend = nullptr);
  void ReleasePublisher(const std::string& channel,
                        TransportBackendPtr pinned_backend = nullptr);

  SubscriptionId SubscribeScoped(const std::string& channel,
                                 RawMessageCallback callback,
                                 TransportBackendPtr pinned_backend = nullptr);
  SubscriptionId SubscribeScoped(const std::string& channel,
                                 RawMessageCallback callback,
                                 const TransportQos& qos,
                                 QosEventCallback event_cb = nullptr,
                                 TransportBackendPtr pinned_backend = nullptr);
  SubscriptionId SubscribeScoped(const std::string& channel,
                                 RawMessageCallback callback,
                                 const TransportQos& qos,
                                 QosEventCallback event_cb,
                                 TransportBackendPtr pinned_backend,
                                 const DeliveryOptions& delivery);
  void UnsubscribeScoped(SubscriptionId id);

 private:
  struct ScopedChannelEntry;
  struct LatchCache;
  struct MonitoredSub;

  struct ScopedSubHandle {
    std::string key;
    TransportBackendPtr backend;
    std::string channel;
  };

  bool LoadFromEnvLocked();
  bool BackendSupportsNativeQos(const ITransportBackend* backend) const;
  bool BackendSupportsReplayLatch(const ITransportBackend* backend) const;
  void RecordLatchSample(const ITransportBackend* backend,
                         const std::string& channel, const void* data,
                         size_t size, const MessageInfo& info) const;
  void ReplayLatchSamples(const ITransportBackend* backend,
                          const std::string& channel, uint32_t max_depth,
                          const RawMessageCallback& callback) const;
  void RegisterMonitoredSub(std::shared_ptr<MonitoredSub> mon);
  void UnregisterMonitoredSub(SubscriptionId id);
  void EnsureQosWatchdogStartedLocked();
  void QosWatchdogLoop();

  TransportRegistry* registry_ = nullptr;
  mutable std::mutex mtx_;
  std::string default_backend_;
  std::unordered_map<std::string, std::string> routes_;
  std::shared_ptr<security::SecurityPolicy> security_policy_;
  std::atomic<bool> has_security_policy_{false};
  std::string security_role_;

  std::atomic<bool> env_loaded_{false};
  std::mutex env_mtx_;

  std::mutex sub_mtx_;
  std::condition_variable sub_cv_;
  std::atomic<uint64_t> next_sub_id_{1};
  std::unordered_map<std::string, std::shared_ptr<ScopedChannelEntry>>
      scoped_channels_;
  std::unordered_map<SubscriptionId, ScopedSubHandle> scoped_handles_;

  // Router-level TRANSIENT_LOCAL latch cache (used for local/v3/non-QoS backends).
  mutable std::mutex latch_mtx_;
  mutable std::unordered_map<std::string, std::shared_ptr<LatchCache>>
      latch_caches_;
  std::atomic<uint32_t> active_latch_count_{0};
  std::unordered_map<std::string, uint32_t> pub_refs_;

  // Lazy-started QoS deadline & liveliness watchdog.
  std::mutex qos_mtx_;
  std::condition_variable qos_cv_;
  bool qos_stop_ = false;
  uint64_t qos_generation_ = 0;
  bool qos_thread_started_ = false;
  std::thread qos_thread_;
  std::unordered_map<SubscriptionId, std::shared_ptr<MonitoredSub>>
      monitored_subs_;
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_TRANSPORT_BACKEND_H_
