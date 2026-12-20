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

#include "cyber/transport/backend/transport_backend.h"

#include <dlfcn.h>
#include <pthread.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <new>
#include <utility>

#include "cyber/common/log.h"
#include "cyber/transport/backend/rx_thread.h"

extern "C" CYBER_TRANSPORT_EXPORT uint64_t
cyber_allocate_transport_backend_id() noexcept {
  static std::atomic<uint64_t> counter{1};
  return counter.fetch_add(1, std::memory_order_relaxed);
}

namespace apollo {
namespace cyber {
namespace transport {


namespace {

std::string TrimCopy(const std::string& s) {
  size_t start = 0;
  while (start < s.size() &&
         std::isspace(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  size_t end = s.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(s[end - 1]))) {
    --end;
  }
  return s.substr(start, end - start);
}

std::vector<std::string> SplitChar(const std::string& s, char delim) {
  std::vector<std::string> out;
  size_t pos = 0;
  while (pos <= s.size()) {
    const size_t next = s.find(delim, pos);
    if (next == std::string::npos) {
      out.push_back(s.substr(pos));
      break;
    }
    out.push_back(s.substr(pos, next - pos));
    pos = next + 1;
  }
  return out;
}

}  // namespace

namespace {

uint64_t NowMonoNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

uint64_t NowSysNs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

std::string MakeChannelKey(const ITransportBackend* backend,
                           const std::string& channel) {
  return std::to_string(backend->backend_id()) + ":" + channel;
}

}  // namespace

struct HybridTransportRouter::LatchCache {
  struct Sample {
    std::string payload;
    MessageInfo info;
  };
  uint32_t max_depth = 1;
  size_t total_bytes = 0;
  std::deque<Sample> samples;
};

struct HybridTransportRouter::MonitoredSub {
  SubscriptionId id = 0;
  std::string channel;
  uint64_t deadline_ns = 0;
  uint64_t liveliness_lease_ns = 0;
  QosEventCallback event_cb;
  std::atomic<bool> alive{true};
  std::atomic<uint64_t> last_msg_mono_ns{0};
  std::atomic<uint64_t> last_deadline_anchor_ns{0};
  std::atomic<uint64_t> deadline_missed_count{0};
  std::atomic<bool> liveliness_alive{true};
  std::atomic<uint64_t> liveliness_lost_count{0};
  std::atomic<uint64_t> liveliness_restored_count{0};
};

struct HybridTransportRouter::ScopedChannelEntry {
  enum class State { kSubscribing, kActive, kUnsubscribing, kFailed };

  struct SubSlot {
    SubscriptionId id = 0;
    RawMessageCallback cb;
    std::shared_ptr<MonitoredSub> monitor;
    std::shared_ptr<std::atomic<bool>> alive;
    std::shared_ptr<SubscriptionDelivery> delivery;
    uint32_t tl_depth = 0;
  };

  TransportBackendPtr backend;
  std::string channel;
  State state = State::kSubscribing;
  struct RecentSample {
    std::string payload;
    MessageInfo info;
  };
  std::mutex cb_mtx;
  std::vector<SubSlot> callbacks;
  std::deque<RecentSample> recent_samples;
  size_t recent_bytes = 0;
  uint32_t recent_max_depth = 0;
};

namespace {
using RxThreadQuery = bool (*)(ITransportBackend*, const char*, int, int);
using RxConfigMatch = bool (*)(ITransportBackend*, const char*);

// dlsym(handle, ...) also searches dependencies. A capability exported by
// a dependency belongs to a different backend type, even at the same ABI.
void* OptionalPluginSymbol(void* handle, CreateBackendFn factory,
                           const char* name) {
  void* sym = ::dlsym(handle, name);
  Dl_info plugin{}, def{};
  if (!sym || !::dladdr(reinterpret_cast<void*>(factory), &plugin) ||
      !::dladdr(sym, &def) || plugin.dli_fbase != def.dli_fbase) {
    return nullptr;
  }
  return sym;
}

// Keep the optional function and dlopen lease with this exact instance.
// A later reload of a plugin with the same name cannot lend it capabilities.
struct PluginOwner {
  DestroyBackendFn destroy;
  std::shared_ptr<void> handle;
  ITransportBackend* instance;
  RxThreadQuery query;
  RxConfigMatch matches;
  void operator()(ITransportBackend* backend) {
    if (destroy) {
      destroy(backend);
    } else {
      delete backend;
    }
    handle.reset();
  }
};

bool RequestsRxThread(const std::string& config) {
  for (const auto& field : SplitChar(config, ';')) {
    if (TrimCopy(field).starts_with("rx_thread")) return true;
  }
  return false;
}
}  // namespace

bool InitTransportBackend(const TransportBackendPtr& backend,
                          const std::string& config) {
  if (!backend || config.find('\0') != std::string::npos) return false;
  if (RequestsRxThread(config)) {
    const auto* owner = std::get_deleter<PluginOwner>(backend);
    if (!owner || owner->instance != backend.get() || !owner->query ||
        !owner->matches) {
      AERROR << "Backend " << backend->Name() << " does not support rx_thread";
      return false;
    }
  }
  return backend->Init(config);
}

bool RxThreadApplied(const TransportBackendPtr& backend,
                     const std::string& channel, ThreadSettings expected) {
  const auto* owner = std::get_deleter<PluginOwner>(backend);
  return backend && expected.Enabled() && expected.Valid() &&
         channel.find('\0') == std::string::npos && owner &&
         owner->instance == backend.get() && owner->query &&
         owner->query(backend.get(), channel.c_str(), expected.cpu,
                      expected.fifo_priority);
}

bool LocalTransportBackend::Init(const std::string& /*config*/) {
  std::lock_guard<std::mutex> lk(mtx_);
  initialized_ = true;
  return true;
}

void LocalTransportBackend::Shutdown() {
  std::lock_guard<std::mutex> lk(mtx_);
  initialized_ = false;
  subscribers_.clear();
}

bool LocalTransportBackend::Publish(const std::string& channel,
                                    const void* data, size_t size,
                                    const MessageInfo& info) {
  std::vector<RawMessageCallback> callbacks;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!initialized_) {
      return false;
    }
    auto it = subscribers_.find(channel);
    if (it == subscribers_.end()) {
      return true;
    }
    callbacks = it->second;
  }
  for (const auto& cb : callbacks) {
    if (cb) {
      cb(data, size, info);
    }
  }
  return true;
}

bool LocalTransportBackend::Subscribe(const std::string& channel,
                                      RawMessageCallback callback) {
  if (channel.empty() || !callback) {
    return false;
  }
  std::lock_guard<std::mutex> lk(mtx_);
  if (!initialized_) {
    return false;
  }
  subscribers_[channel].push_back(std::move(callback));
  return true;
}

void LocalTransportBackend::Unsubscribe(const std::string& channel) {
  std::lock_guard<std::mutex> lk(mtx_);
  subscribers_.erase(channel);
}

TransportRegistry* TransportRegistry::Instance() {
  static TransportRegistry instance;
  return &instance;
}

TransportRegistry::TransportRegistry() {
  auto local = std::make_shared<LocalTransportBackend>();
  local->Init();
  const std::string local_name = local->Name();
  const uint64_t bid = local->backend_id();
  backends_[local_name] = Entry{std::move(local), false, kTransportPluginAbiVersion};
  backend_abi_by_id_[bid] = kTransportPluginAbiVersion;
}

TransportRegistry::~TransportRegistry() { UnloadPluginsAtExit(); }

void TransportRegistry::AbandonBackendsAtExit() noexcept {
  using BackendMap = std::unordered_map<std::string, Entry>;
  // Intentionally leak moved backends: on catastrophic exit failure plugin
  // destructors (e.g. Zenoh/Tokio) must not run on dead main-thread TLS.
  static std::atomic<bool> static_slot_used{false};
  alignas(BackendMap) static unsigned char
      abandoned_storage[sizeof(BackendMap)];
  try {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!backends_.empty()) {
      auto* leaked = new (std::nothrow) BackendMap(std::move(backends_));
      if (leaked == nullptr &&
          !static_slot_used.exchange(true, std::memory_order_acq_rel)) {
        new (abandoned_storage) BackendMap(std::move(backends_));
      }
      backends_.clear();
    }
    backend_abi_by_id_.clear();
    retired_abi_.clear();
  } catch (...) {
    // Best-effort under severe OOM at process exit.
  }
}

void* TransportRegistry::PluginCleanupThreadMain(void* arg) noexcept {
  auto* registry = static_cast<TransportRegistry*>(arg);
  auto abandon_if_plugins_left = [registry]() noexcept {
    try {
      bool plugins_left = false;
      {
        std::lock_guard<std::mutex> lk(registry->mtx_);
        plugins_left =
            std::any_of(registry->backends_.begin(), registry->backends_.end(),
                        [](const auto& item) { return item.second.is_plugin; });
      }
      if (plugins_left) {
        registry->AbandonBackendsAtExit();
      }
    } catch (...) {
      // Best-effort under severe OOM at process exit.
    }
  };
  try {
    registry->UnloadAllPlugins();
  } catch (const std::exception& e) {
    abandon_if_plugins_left();
    // Avoid glog here: StopLogger() may already have deleted async_logger.
    std::fprintf(stderr,
                 "[CyberRT] Transport plugin cleanup failed at exit: %s\n",
                 e.what());
  } catch (...) {
    abandon_if_plugins_left();
    std::fprintf(stderr,
                 "[CyberRT] Transport plugin cleanup failed at exit\n");
  }
  return nullptr;
}

void TransportRegistry::UnloadPluginsAtExit() {
  {
    std::lock_guard<std::mutex> lk(mtx_);
    if (std::none_of(backends_.begin(), backends_.end(),
                     [](const auto& item) { return item.second.is_plugin; })) {
      return;
    }
  }
  // glibc destroys the main thread's TLS before atexit/static destructors.
  // A fresh thread still has working TLS for Zenoh cancellation and close.
  // If spawning fails at exit, skip plugin teardown instead of crashing via
  // std::terminate() or touching dead main-thread TLS.
  pthread_t cleanup_thread;
  const int create_err =
      ::pthread_create(&cleanup_thread, nullptr,
                       &TransportRegistry::PluginCleanupThreadMain, this);
  if (create_err != 0) {
    std::fprintf(stderr,
                 "[CyberRT] Failed to create plugin cleanup thread at exit "
                 "(error %d); abandoning plugins\n",
                 create_err);
    AbandonBackendsAtExit();
    return;
  }
  ::pthread_join(cleanup_thread, nullptr);
}

bool TransportRegistry::RegisterBackend(TransportBackendPtr backend) {
  return RegisterBackendWithAbi(std::move(backend), kTransportPluginAbiVersion);
}

bool TransportRegistry::RegisterBackendWithAbi(TransportBackendPtr backend,
                                               uint32_t abi_version) {
  if (!backend || abi_version < kMinTransportPluginAbiVersion ||
      abi_version > kTransportPluginAbiVersion) {
    return false;
  }
  const std::string name = backend->Name();
  if (name.empty()) {
    return false;
  }
  const uint64_t bid = backend->backend_id();
  if (bid == 0) {
    AERROR << "Transport backend '" << name
           << "' has invalid backend_id == 0; refusing registration";
    return false;
  }
  std::lock_guard<std::mutex> lk(mtx_);
  if (backends_.count(name) > 0) {
    return false;
  }
  auto retired = retired_abi_.find(bid);
  if (retired != retired_abi_.end() && !retired->second.owner.expired() &&
      (retired->second.version != abi_version ||
       retired->second.owner.lock().get() != backend.get())) {
    return false;
  }
  if (backend_abi_by_id_.count(bid) > 0) {
    AERROR << "Transport backend '" << name << "' collided on backend_id="
           << bid << "; refusing registration";
    return false;
  }
  retired_abi_.erase(bid);
  backends_[name] = Entry{std::move(backend), false, abi_version};
  backend_abi_by_id_[bid] = abi_version;
  return true;
}

void TransportRegistry::RetireBackendLocked(const Entry& entry) {
  const auto id = entry.backend->backend_id();
  backend_abi_by_id_.erase(id);
  if (entry.abi_version < kTransportPluginAbiVersion) {
    std::erase_if(retired_abi_, [](const auto& item) {
      return item.second.owner.expired();
    });
    retired_abi_[id] = {entry.backend, entry.abi_version};
  }
}

bool TransportRegistry::UnregisterBackend(const std::string& name) {
  TransportBackendPtr removed;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = backends_.find(name);
    if (it == backends_.end()) {
      return false;
    }
    if (it->second.backend) {
      RetireBackendLocked(it->second);
    }
    removed = std::move(it->second.backend);
    backends_.erase(it);
  }
  if (removed) {
    removed->Shutdown();
  }
  return true;
}

TransportBackendPtr TransportRegistry::GetBackend(
    const std::string& name) const {
  std::lock_guard<std::mutex> lk(mtx_);
  auto it = backends_.find(name);
  if (it == backends_.end()) {
    return nullptr;
  }
  return it->second.backend;
}

uint32_t TransportRegistry::GetBackendAbiVersion(
    const std::string& name) const {
  std::lock_guard<std::mutex> lk(mtx_);
  auto it = backends_.find(name);
  if (it == backends_.end()) {
    return 0;
  }
  return it->second.abi_version;
}

uint32_t TransportRegistry::BackendAbi(const ITransportBackend* backend) const {
  if (!backend) return 0;
  std::lock_guard<std::mutex> lk(mtx_);
  const auto id = backend->backend_id();
  auto it = backend_abi_by_id_.find(id);
  if (it != backend_abi_by_id_.end()) return it->second;
  auto retired = retired_abi_.find(id);
  if (retired != retired_abi_.end()) return retired->second.version;
  // Never-registered C++ backends are built against the current header.
  return kTransportPluginAbiVersion;
}

bool TransportRegistry::IsV4Capable(const ITransportBackend* backend) const {
  return BackendAbi(backend) >= 4;
}

bool TransportRegistry::IsV5Capable(const ITransportBackend* backend) const {
  return BackendAbi(backend) >= 5;
}

bool TransportRegistry::IsV6Capable(const ITransportBackend* backend) const {
  return BackendAbi(backend) >= 6;
}

std::vector<std::string> TransportRegistry::ListBackends() const {
  std::lock_guard<std::mutex> lk(mtx_);
  std::vector<std::string> names;
  names.reserve(backends_.size());
  for (const auto& kv : backends_) {
    names.push_back(kv.first);
  }
  return names;
}

bool TransportRegistry::LoadPlugin(const std::string& so_path,
                                   std::string* loaded_name,
                                   bool allow_existing,
                                   bool* already_loaded) {
  if (already_loaded != nullptr) {
    *already_loaded = false;
  }
  if (so_path.empty()) {
    return false;
  }
  void* raw_handle =
      ::dlopen(so_path.c_str(), RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
  if (!raw_handle) {
    AERROR << "Failed to dlopen transport plugin " << so_path << ": "
           << ::dlerror();
    return false;
  }

  std::shared_ptr<void> lib_handle(raw_handle, [](void* h) {
    if (h != nullptr) {
      ::dlclose(h);
    }
  });

  auto abi_fn = reinterpret_cast<PluginAbiVersionFn>(
      ::dlsym(raw_handle, "cyber_transport_plugin_abi_version"));
  if (!abi_fn) {
    AERROR << "Transport plugin " << so_path
           << " missing required symbol cyber_transport_plugin_abi_version";
    return false;
  }
  const uint32_t plugin_abi = abi_fn();
  if (plugin_abi < kMinTransportPluginAbiVersion ||
      plugin_abi > kTransportPluginAbiVersion) {
    AERROR << "Transport plugin " << so_path << " ABI version unsupported: got "
           << plugin_abi << ", supported [" << kMinTransportPluginAbiVersion
           << ", " << kTransportPluginAbiVersion << "]";
    return false;
  }

  auto create_fn = reinterpret_cast<CreateBackendFn>(
      ::dlsym(raw_handle, "cyber_create_transport_backend"));
  if (!create_fn) {
    AERROR << "Transport plugin " << so_path
           << " missing symbol cyber_create_transport_backend";
    return false;
  }
  auto destroy_fn = reinterpret_cast<DestroyBackendFn>(
      ::dlsym(raw_handle, "cyber_destroy_transport_backend"));

  ITransportBackend* raw = create_fn();
  if (!raw) {
    AERROR << "Transport plugin " << so_path << " factory returned nullptr";
    return false;
  }

  auto query = reinterpret_cast<RxThreadQuery>(OptionalPluginSymbol(
      raw_handle, create_fn, "cyber_transport_rx_thread_applied_v1"));
  auto matches = reinterpret_cast<RxConfigMatch>(OptionalPluginSymbol(
      raw_handle, create_fn, "cyber_transport_rx_config_matches_v1"));
  TransportBackendPtr backend(
      raw, PluginOwner{destroy_fn, std::move(lib_handle), raw, query, matches});

  const std::string name = backend->Name();
  if (name.empty()) {
    AERROR << "Transport plugin " << so_path << " returned empty backend name";
    return false;
  }

  {
    std::lock_guard<std::mutex> lk(mtx_);
    if (backends_.count(name) > 0) {
      if (allow_existing) {
        if (loaded_name != nullptr) {
          *loaded_name = name;
        }
        if (already_loaded != nullptr) {
          *already_loaded = true;
        }
        return true;
      }
      AERROR << "Transport backend '" << name
             << "' already registered; refusing duplicate plugin " << so_path;
      return false;
    }
    const uint64_t bid = backend->backend_id();
    if (bid == 0 || backend_abi_by_id_.count(bid) > 0 ||
        (retired_abi_.contains(bid) && !retired_abi_.at(bid).owner.expired())) {
      AERROR << "Transport plugin '" << name << "' from " << so_path
             << " has invalid or colliding backend_id=" << bid
             << " (rebuild plugin against current transport_backend.h)";
      return false;
    }
    retired_abi_.erase(bid);
    backends_[name] = Entry{backend, true, plugin_abi};
    backend_abi_by_id_[bid] = plugin_abi;
  }

  if (loaded_name != nullptr) {
    *loaded_name = name;
  }
  AINFO << "Loaded transport backend plugin '" << name << "' from " << so_path;
  return true;
}

void TransportRegistry::UnloadAllPlugins() {
  std::vector<TransportBackendPtr> to_shutdown;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    for (auto it = backends_.begin(); it != backends_.end();) {
      if (it->second.is_plugin) {
        if (it->second.backend) {
          RetireBackendLocked(it->second);
        }
        to_shutdown.push_back(std::move(it->second.backend));
        it = backends_.erase(it);
      } else {
        ++it;
      }
    }
  }
  std::exception_ptr first_error;
  for (auto& backend : to_shutdown) {
    if (!backend) {
      continue;
    }
    try {
      backend->Shutdown();
    } catch (...) {
      if (!first_error) {
        first_error = std::current_exception();
      }
    }
  }
  to_shutdown.clear();
  if (first_error) {
    std::rethrow_exception(first_error);
  }
}

HybridTransportRouter* HybridTransportRouter::Global() {
  static HybridTransportRouter instance(/*default_backend=*/"",
                                        TransportRegistry::Instance());
  return &instance;
}

HybridTransportRouter::HybridTransportRouter(std::string default_backend,
                                             TransportRegistry* registry)
    : registry_(registry ? registry : TransportRegistry::Instance()),
      default_backend_(std::move(default_backend)) {}

HybridTransportRouter::~HybridTransportRouter() {
  std::unordered_map<SubscriptionId, std::shared_ptr<MonitoredSub>> monitored;
  {
    std::lock_guard<std::mutex> lk(qos_mtx_);
    qos_stop_ = true;
    for (auto& kv : monitored_subs_) {
      if (kv.second) {
        kv.second->alive.store(false, std::memory_order_release);
      }
    }
    monitored.swap(monitored_subs_);
  }
  qos_cv_.notify_all();
  if (qos_thread_.joinable()) {
    qos_thread_.join();
  }
  monitored.clear();
  {
    std::lock_guard<std::mutex> lk(latch_mtx_);
    latch_caches_.clear();
  }

  std::vector<std::pair<TransportBackendPtr, std::string>> to_unsub;
  std::vector<ScopedChannelEntry::SubSlot> removed_slots;
  std::vector<std::shared_ptr<SubscriptionDelivery>> deliveries;
  std::unordered_map<std::string, std::shared_ptr<ScopedChannelEntry>> entries;
  std::unordered_map<SubscriptionId, ScopedSubHandle> handles;
  {
    std::lock_guard<std::mutex> lk(sub_mtx_);
    entries.swap(scoped_channels_);
    handles.swap(scoped_handles_);
    for (auto& kv : entries) {
      auto& entry = kv.second;
      if (!entry) {
        continue;
      }
      if (entry->backend &&
          entry->state == ScopedChannelEntry::State::kActive) {
        to_unsub.emplace_back(entry->backend, entry->channel);
      }
      std::lock_guard<std::mutex> cb_lk(entry->cb_mtx);
      for (auto& slot : entry->callbacks) {
        if (slot.alive) {
          slot.alive->store(false, std::memory_order_release);
        }
        if (slot.delivery) {
          deliveries.push_back(slot.delivery);
        }
        removed_slots.push_back(std::move(slot));
      }
      entry->callbacks.clear();
      entry->recent_samples.clear();
      entry->recent_bytes = 0;
    }
  }
  for (auto& item : to_unsub) {
    item.first->Unsubscribe(item.second);
  }
  for (auto& delivery : deliveries) {
    delivery->Stop();
  }
}

void HybridTransportRouter::SetDefaultBackend(const std::string& backend_name) {
  std::lock_guard<std::mutex> lk(mtx_);
  default_backend_ = backend_name;
}

void HybridTransportRouter::AddRoute(const std::string& channel_prefix,
                                     const std::string& backend_name) {
  if (channel_prefix.empty() || backend_name.empty()) {
    return;
  }
  std::lock_guard<std::mutex> lk(mtx_);
  routes_[channel_prefix] = backend_name;
}

void HybridTransportRouter::RemoveRoute(const std::string& channel_prefix) {
  std::lock_guard<std::mutex> lk(mtx_);
  routes_.erase(channel_prefix);
}

void HybridTransportRouter::ClearRoutes() {
  std::lock_guard<std::mutex> lk(mtx_);
  routes_.clear();
}

void HybridTransportRouter::SetSecurityPolicy(
    std::shared_ptr<security::SecurityPolicy> policy) {
  std::lock_guard<std::mutex> lk(mtx_);
  security_policy_ = std::move(policy);
  has_security_policy_.store(security_policy_ != nullptr,
                             std::memory_order_release);
}

std::shared_ptr<security::SecurityPolicy>
HybridTransportRouter::GetSecurityPolicy() const {
  std::lock_guard<std::mutex> lk(mtx_);
  return security_policy_;
}

void HybridTransportRouter::SetSecurityRole(const std::string& role) {
  std::lock_guard<std::mutex> lk(mtx_);
  security_role_ = role;
}

std::string HybridTransportRouter::GetSecurityRole() const {
  std::lock_guard<std::mutex> lk(mtx_);
  return security_role_;
}

bool HybridTransportRouter::Authorize(security::ResourceType resource,
                                      security::AccessAction action,
                                      const std::string& target,
                                      const std::string& role_override) const {
  if (!has_security_policy_.load(std::memory_order_acquire)) {
    return true;
  }
  std::shared_ptr<security::SecurityPolicy> policy;
  std::string role;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    policy = security_policy_;
    role = role_override.empty() ? security_role_ : role_override;
  }
  if (!policy) {
    return true;
  }
  return policy->Authorize(role, resource, action, target);
}

size_t HybridTransportRouter::LoadRoutesFromString(
    const std::string& routes_spec) {
  size_t applied = 0;
  for (const auto& token : SplitChar(routes_spec, ',')) {
    const std::string item = TrimCopy(token);
    if (item.empty()) {
      continue;
    }
    const size_t eq = item.find('=');
    if (eq == std::string::npos) {
      AWARN << "Ignoring malformed transport route entry: '" << item << "'";
      continue;
    }
    const std::string prefix = TrimCopy(item.substr(0, eq));
    const std::string backend = TrimCopy(item.substr(eq + 1));
    if (prefix.empty() || backend.empty()) {
      AWARN << "Ignoring malformed transport route entry: '" << item << "'";
      continue;
    }
    AddRoute(prefix, backend);
    ++applied;
  }
  return applied;
}

bool HybridTransportRouter::LoadFromEnvLocked() {
  bool all_ok = true;

  if (const char* plugins_env = std::getenv("CYBER_TRANSPORT_PLUGINS");
      plugins_env != nullptr && plugins_env[0] != '\0') {
    for (const auto& raw_entry : SplitChar(plugins_env, '|')) {
      const std::string entry = TrimCopy(raw_entry);
      if (entry.empty()) {
        continue;
      }
      std::string so_path = entry;
      std::string init_cfg;
      const size_t sep = entry.find("::");
      if (sep != std::string::npos) {
        so_path = TrimCopy(entry.substr(0, sep));
        init_cfg = TrimCopy(entry.substr(sep + 2));
      }
      if (so_path.empty()) {
        AWARN << "Ignoring empty plugin path in CYBER_TRANSPORT_PLUGINS: '"
              << entry << "'";
        all_ok = false;
        continue;
      }
      std::string loaded_name;
      bool already_loaded = false;
      if (registry_ &&
          registry_->LoadPlugin(so_path, &loaded_name,
                                /*allow_existing=*/true, &already_loaded)) {
        auto backend = registry_->GetBackend(loaded_name);
        bool ok = false;
        if (!already_loaded) {
          ok = InitTransportBackend(backend, init_cfg);
        } else if (backend) {
          // An RX callback may reload configuration while Shutdown is
          // joining that thread. Never call Init on an existing backend.
          const auto* owner = std::get_deleter<PluginOwner>(backend);
          if (owner && owner->instance == backend.get() && owner->matches) {
            ok = owner->matches(backend.get(), init_cfg.c_str());
          } else {
            ok = !RequestsRxThread(init_cfg);
          }
        }
        if (!ok) {
          AERROR << "Cannot apply configuration for transport plugin '"
                 << loaded_name << "'";
          if (!already_loaded) registry_->UnregisterBackend(loaded_name);
          all_ok = false;
        }
      } else {
        all_ok = false;
      }
    }
  }

  if (const char* routes_env = std::getenv("CYBER_TRANSPORT_ROUTES");
      routes_env != nullptr && routes_env[0] != '\0') {
    LoadRoutesFromString(routes_env);
  }

  if (const char* default_env = std::getenv("CYBER_TRANSPORT_DEFAULT");
      default_env != nullptr && default_env[0] != '\0') {
    const std::string def = TrimCopy(default_env);
    SetDefaultBackend(def);
    if (!def.empty() && registry_ && !registry_->GetBackend(def)) {
      AWARN << "CYBER_TRANSPORT_DEFAULT='" << def
            << "' is not currently registered";
    }
  }

  const char* sec_pol_env = std::getenv("CYBER_SECURITY_POLICY");
  const char* sec_enf_env = std::getenv("CYBER_SECURITY_ENFORCE");
  const char* sec_role_env = std::getenv("CYBER_SECURITY_ROLE");
  if ((sec_pol_env && sec_pol_env[0] != '\0') ||
      (sec_enf_env && sec_enf_env[0] != '\0') ||
      (sec_role_env && sec_role_env[0] != '\0')) {
    auto pol = (this == Global())
                   ? security::SecurityPolicy::Global()
                   : std::make_shared<security::SecurityPolicy>();
    std::string sec_err;
    const bool sec_ok = pol->LoadFromEnv(&sec_err);
    if (!sec_ok) {
      AERROR << "Failed to load CYBER_SECURITY_POLICY (entering fail-closed): "
             << sec_err;
      pol->EnterFailClosedState();
      all_ok = false;
    }
    std::lock_guard<std::mutex> lk(mtx_);
    if (!security_policy_ || !sec_ok) {
      security_policy_ = pol;
      has_security_policy_.store(security_policy_ != nullptr,
                                 std::memory_order_release);
    }
    if (sec_role_env && sec_role_env[0] != '\0' && security_role_.empty()) {
      security_role_ = TrimCopy(sec_role_env);
    }
  }

  env_loaded_.store(true, std::memory_order_release);
  return all_ok;
}

bool HybridTransportRouter::LoadFromEnv() {
  std::lock_guard<std::mutex> lk(env_mtx_);
  return LoadFromEnvLocked();
}

void HybridTransportRouter::EnsureEnvLoaded() {
  if (env_loaded_.load(std::memory_order_acquire)) {
    return;
  }
  std::lock_guard<std::mutex> lk(env_mtx_);
  if (env_loaded_.load(std::memory_order_relaxed)) {
    return;
  }
  LoadFromEnvLocked();
}

std::string HybridTransportRouter::ResolveBackendName(
    const std::string& channel) const {
  std::lock_guard<std::mutex> lk(mtx_);
  std::string best = default_backend_;
  size_t best_len = 0;
  for (const auto& kv : routes_) {
    const std::string& prefix = kv.first;
    if (channel.size() >= prefix.size() &&
        channel.compare(0, prefix.size(), prefix) == 0 &&
        prefix.size() > best_len) {
      best_len = prefix.size();
      best = kv.second;
    }
  }
  return best;
}

TransportBackendPtr HybridTransportRouter::ResolveBackend(
    const std::string& channel) const {
  const std::string name = ResolveBackendName(channel);
  if (name.empty()) {
    return nullptr;
  }
  return registry_ ? registry_->GetBackend(name) : nullptr;
}

LoanedBuffer HybridTransportRouter::Loan(const std::string& channel,
                                         size_t size) const {
  if (!Authorize(security::ResourceType::kTopic,
                 security::AccessAction::kPublish, channel)) {
    return LoanedBuffer{};
  }
  auto b = ResolveBackend(channel);
  return b ? b->Loan(channel, size) : LoanedBuffer{};
}

bool HybridTransportRouter::BackendSupportsNativeQos(
    const ITransportBackend* backend) const {
  if (!backend) return false;
  if (registry_ && !registry_->IsV4Capable(backend)) return false;
  return backend->SupportsQos();
}

bool HybridTransportRouter::BackendSupportsReplayLatch(
    const ITransportBackend* backend) const {
  if (!BackendSupportsNativeQos(backend)) return false;
  if (registry_ && !registry_->IsV5Capable(backend)) return false;
  return true;
}

void HybridTransportRouter::RecordLatchSample(const ITransportBackend* backend,
                                              const std::string& channel,
                                              const void* data, size_t size,
                                              const MessageInfo& info) const {
  if (!backend || channel.empty() ||
      active_latch_count_.load(std::memory_order_acquire) == 0) {
    return;
  }
  const std::string key = MakeChannelKey(backend, channel);
  std::lock_guard<std::mutex> lk(latch_mtx_);
  auto it = latch_caches_.find(key);
  if (it == latch_caches_.end() || !it->second) return;
  auto& cache = *it->second;
  if (size > TransportQos::kMaxLatchBytesPerChannel) {
    return;  // Single sample exceeds per-channel latch budget.
  }
  LatchCache::Sample sample;
  if (data != nullptr && size > 0) {
    sample.payload.assign(static_cast<const char*>(data), size);
  }
  sample.info = info;
  cache.total_bytes += sample.payload.size();
  cache.samples.push_back(std::move(sample));
  while (cache.samples.size() > cache.max_depth ||
         (cache.samples.size() > 1 &&
          cache.total_bytes > TransportQos::kMaxLatchBytesPerChannel)) {
    cache.total_bytes -= cache.samples.front().payload.size();
    cache.samples.pop_front();
  }
}

void HybridTransportRouter::ReplayLatchSamples(
    const ITransportBackend* backend, const std::string& channel,
    uint32_t max_depth, const RawMessageCallback& callback) const {
  if (!backend || channel.empty() || !callback) return;
  const std::string key = MakeChannelKey(backend, channel);
  std::vector<LatchCache::Sample> snapshot;
  {
    std::lock_guard<std::mutex> lk(latch_mtx_);
    auto it = latch_caches_.find(key);
    if (it == latch_caches_.end() || !it->second ||
        it->second->samples.empty()) {
      return;
    }
    const auto& samples = it->second->samples;
    const size_t start =
        (samples.size() > max_depth) ? (samples.size() - max_depth) : 0;
    snapshot.reserve(samples.size() - start);
    for (size_t i = start; i < samples.size(); ++i) {
      snapshot.push_back(samples[i]);
    }
  }
  for (const auto& s : snapshot) {
    callback(s.payload.data(), s.payload.size(), s.info);
  }
}

bool HybridTransportRouter::ConfigurePublisher(
    const std::string& channel, const TransportQos& qos,
    TransportBackendPtr pinned_backend) {
  if (channel.empty()) return false;
  if (!Authorize(security::ResourceType::kTopic,
                 security::AccessAction::kPublish, channel)) {
    return false;
  }
  auto b = pinned_backend ? std::move(pinned_backend) : ResolveBackend(channel);
  if (!b) return false;

  if (BackendSupportsNativeQos(b.get())) {
    return b->ConfigurePublisher(channel, qos);
  }

  const std::string key = MakeChannelKey(b.get(), channel);
  std::lock_guard<std::mutex> lk(latch_mtx_);
  ++pub_refs_[key];
  if (qos.IsTransientLocal()) {
    auto& entry = latch_caches_[key];
    if (!entry) {
      entry = std::make_shared<LatchCache>();
      entry->max_depth = qos.EffectiveDepth();
      active_latch_count_.store(static_cast<uint32_t>(latch_caches_.size()),
                                std::memory_order_release);
    } else {
      entry->max_depth = std::max(entry->max_depth, qos.EffectiveDepth());
    }
  }
  return true;
}

void HybridTransportRouter::ReleasePublisher(
    const std::string& channel, TransportBackendPtr pinned_backend) {
  if (channel.empty()) return;
  auto b = pinned_backend ? std::move(pinned_backend) : ResolveBackend(channel);
  if (!b) return;

  if (BackendSupportsNativeQos(b.get())) {
    b->ReleasePublisher(channel);
    return;
  }

  const std::string key = MakeChannelKey(b.get(), channel);
  std::lock_guard<std::mutex> lk(latch_mtx_);
  auto pit = pub_refs_.find(key);
  if (pit == pub_refs_.end()) {
    return;
  }
  if (pit->second > 1) {
    --pit->second;
    return;
  }
  pub_refs_.erase(pit);
  if (latch_caches_.erase(key) > 0) {
    active_latch_count_.store(static_cast<uint32_t>(latch_caches_.size()),
                              std::memory_order_release);
  }
}

PublisherHandlePtr HybridTransportRouter::CreatePublisherHandle(
    const TransportBackendPtr& backend, const std::string& channel) const {
  if (!backend || channel.empty()) {
    return nullptr;
  }
  if (!Authorize(security::ResourceType::kTopic,
                 security::AccessAction::kPublish, channel)) {
    return nullptr;
  }
  if (registry_ && !registry_->IsV6Capable(backend.get())) {
    return nullptr;
  }
  return backend->CreatePublisherHandle(channel);
}

bool HybridTransportRouter::PublishLoanedOnBackend(
    const TransportBackendPtr& b, const std::string& channel,
    LoanedBuffer&& buffer, const MessageInfo& info) const {
  if (!b || !Authorize(security::ResourceType::kTopic,
                       security::AccessAction::kPublish, channel)) {
    buffer.reset();
    return false;
  }
  std::string latch_copy;
  bool need_latch = false;
  if (buffer.valid() &&
      active_latch_count_.load(std::memory_order_acquire) > 0 &&
      !BackendSupportsNativeQos(b.get())) {
    const std::string key = MakeChannelKey(b.get(), channel);
    std::lock_guard<std::mutex> lk(latch_mtx_);
    if (latch_caches_.count(key) > 0 &&
        buffer.size() <= TransportQos::kMaxLatchBytesPerChannel) {
      need_latch = true;
      if (buffer.data() != nullptr && buffer.size() > 0) {
        latch_copy.assign(reinterpret_cast<const char*>(buffer.data()),
                          buffer.size());
      }
    }
  }
  const bool ok = b->PublishLoaned(channel, std::move(buffer), info);
  if (ok && need_latch) {
    RecordLatchSample(b.get(), channel, latch_copy.data(), latch_copy.size(),
                      info);
  }
  return ok;
}

bool HybridTransportRouter::PublishLoanedWithHandle(
    const TransportBackendPtr& b, const PublisherHandlePtr& handle,
    const std::string& channel, LoanedBuffer&& buffer,
    const MessageInfo& info) const {
  if (!handle || !b || handle->backend_id() != b->backend_id()) {
    return PublishLoanedOnBackend(b, channel, std::move(buffer), info);
  }
  if (handle->channel() != channel ||
      !Authorize(security::ResourceType::kTopic,
                 security::AccessAction::kPublish, handle->channel())) {
    buffer.reset();
    return false;
  }
  std::string latch_copy;
  bool need_latch = false;
  if (buffer.valid() &&
      active_latch_count_.load(std::memory_order_acquire) > 0 &&
      !BackendSupportsNativeQos(b.get())) {
    const std::string key = MakeChannelKey(b.get(), channel);
    std::lock_guard<std::mutex> lk(latch_mtx_);
    if (latch_caches_.count(key) > 0 &&
        buffer.size() <= TransportQos::kMaxLatchBytesPerChannel) {
      need_latch = true;
      if (buffer.data() != nullptr && buffer.size() > 0) {
        latch_copy.assign(reinterpret_cast<const char*>(buffer.data()),
                          buffer.size());
      }
    }
  }
  const bool ok = handle->PublishLoaned(std::move(buffer), info);
  if (ok && need_latch) {
    RecordLatchSample(b.get(), channel, latch_copy.data(), latch_copy.size(),
                      info);
  }
  return ok;
}

bool HybridTransportRouter::PublishLoaned(const std::string& channel,
                                          LoanedBuffer&& buffer,
                                          const MessageInfo& info) const {
  return PublishLoanedOnBackend(ResolveBackend(channel), channel,
                                std::move(buffer), info);
}

bool HybridTransportRouter::PublishOnBackend(const TransportBackendPtr& b,
                                             const std::string& channel,
                                             const void* data, size_t size,
                                             const MessageInfo& info) const {
  if (!b) return false;
  if (!Authorize(security::ResourceType::kTopic,
                 security::AccessAction::kPublish, channel)) {
    return false;
  }
  const bool ok = b->Publish(channel, data, size, info);
  if (ok && active_latch_count_.load(std::memory_order_acquire) > 0 &&
      !BackendSupportsNativeQos(b.get())) {
    RecordLatchSample(b.get(), channel, data, size, info);
  }
  return ok;
}

bool HybridTransportRouter::PublishWithHandle(
    const TransportBackendPtr& b, const PublisherHandlePtr& handle,
    const std::string& channel, const void* data, size_t size,
    const MessageInfo& info) const {
  if (!handle || !b || handle->backend_id() != b->backend_id()) {
    return PublishOnBackend(b, channel, data, size, info);
  }
  if (handle->channel() != channel ||
      !Authorize(security::ResourceType::kTopic,
                 security::AccessAction::kPublish, handle->channel())) {
    return false;
  }
  const bool ok = handle->Publish(data, size, info);
  if (ok && active_latch_count_.load(std::memory_order_acquire) > 0 &&
      !BackendSupportsNativeQos(b.get())) {
    RecordLatchSample(b.get(), channel, data, size, info);
  }
  return ok;
}

bool HybridTransportRouter::Publish(const std::string& channel,
                                    const void* data, size_t size,
                                    const MessageInfo& info) const {
  return PublishOnBackend(ResolveBackend(channel), channel, data, size, info);
}

bool HybridTransportRouter::Subscribe(const std::string& channel,
                                      RawMessageCallback callback) const {
  if (!Authorize(security::ResourceType::kTopic,
                 security::AccessAction::kSubscribe, channel)) {
    return false;
  }
  auto b = ResolveBackend(channel);
  return b ? b->Subscribe(channel, std::move(callback)) : false;
}

void HybridTransportRouter::Unsubscribe(const std::string& channel) const {
  auto b = ResolveBackend(channel);
  if (b) {
    b->Unsubscribe(channel);
  }
}

void HybridTransportRouter::EnsureQosWatchdogStartedLocked() {
  if (qos_thread_started_ || qos_stop_) return;
  qos_thread_started_ = true;
  qos_thread_ = std::thread([this]() { QosWatchdogLoop(); });
}

void HybridTransportRouter::RegisterMonitoredSub(
    std::shared_ptr<MonitoredSub> mon) {
  if (!mon) return;
  {
    std::lock_guard<std::mutex> lk(qos_mtx_);
    if (qos_stop_) return;
    monitored_subs_[mon->id] = std::move(mon);
    ++qos_generation_;
    EnsureQosWatchdogStartedLocked();
  }
  qos_cv_.notify_one();
}

void HybridTransportRouter::UnregisterMonitoredSub(SubscriptionId id) {
  std::lock_guard<std::mutex> lk(qos_mtx_);
  auto it = monitored_subs_.find(id);
  if (it != monitored_subs_.end()) {
    if (it->second) {
      it->second->alive.store(false, std::memory_order_release);
    }
    monitored_subs_.erase(it);
  }
}

void HybridTransportRouter::QosWatchdogLoop() {
  while (true) {
    std::vector<std::shared_ptr<MonitoredSub>> snapshot;
    uint64_t sleep_ms = 25;
    uint64_t seen_gen = 0;
    {
      std::unique_lock<std::mutex> lk(qos_mtx_);
      if (qos_stop_) break;
      if (monitored_subs_.empty()) {
        qos_cv_.wait(lk, [this]() {
          return qos_stop_ || !monitored_subs_.empty();
        });
        if (qos_stop_) break;
      }
      seen_gen = qos_generation_;
      snapshot.reserve(monitored_subs_.size());
      for (const auto& kv : monitored_subs_) {
        if (kv.second && kv.second->alive.load(std::memory_order_acquire)) {
          snapshot.push_back(kv.second);
          if (kv.second->deadline_ns > 0) {
            const uint64_t half_ms =
                std::max<uint64_t>(5, kv.second->deadline_ns / 2000000ULL);
            sleep_ms = std::min(sleep_ms, half_ms);
          }
          if (kv.second->liveliness_lease_ns > 0) {
            const uint64_t half_ms = std::max<uint64_t>(
                5, kv.second->liveliness_lease_ns / 2000000ULL);
            sleep_ms = std::min(sleep_ms, half_ms);
          }
        }
      }
    }

    const uint64_t now_mono = NowMonoNs();
    for (const auto& mon : snapshot) {
      if (!mon->alive.load(std::memory_order_acquire) || !mon->event_cb) {
        continue;
      }
      if (mon->deadline_ns > 0) {
        uint64_t anchor =
            mon->last_deadline_anchor_ns.load(std::memory_order_acquire);
        if (now_mono >= anchor && (now_mono - anchor) >= mon->deadline_ns) {
          if (mon->last_deadline_anchor_ns.compare_exchange_strong(
                  anchor, now_mono, std::memory_order_acq_rel)) {
            const uint64_t cnt =
                mon->deadline_missed_count.fetch_add(
                    1, std::memory_order_relaxed) +
                1;
            QosEvent ev;
            ev.type = QosEventType::kDeadlineMissed;
            ev.channel = mon->channel;
            ev.timestamp_ns = NowSysNs();
            ev.total_count = cnt;
            if (mon->alive.load(std::memory_order_acquire)) {
              mon->event_cb(ev);
            }
          }
        }
      }
      if (mon->liveliness_lease_ns > 0) {
        const uint64_t last_msg =
            mon->last_msg_mono_ns.load(std::memory_order_acquire);
        if (now_mono >= last_msg &&
            (now_mono - last_msg) >= mon->liveliness_lease_ns) {
          bool expected = true;
          if (mon->liveliness_alive.compare_exchange_strong(
                  expected, false, std::memory_order_acq_rel)) {
            const uint64_t cnt =
                mon->liveliness_lost_count.fetch_add(
                    1, std::memory_order_relaxed) +
                1;
            QosEvent ev;
            ev.type = QosEventType::kLivelinessLost;
            ev.channel = mon->channel;
            ev.timestamp_ns = NowSysNs();
            ev.total_count = cnt;
            if (mon->alive.load(std::memory_order_acquire)) {
              mon->event_cb(ev);
            }
          }
        }
      }
    }

    std::unique_lock<std::mutex> lk(qos_mtx_);
    qos_cv_.wait_for(lk, std::chrono::milliseconds(sleep_ms),
                     [this, seen_gen]() {
                       return qos_stop_ || qos_generation_ != seen_gen;
                     });
    if (qos_stop_) break;
  }
}

HybridTransportRouter::SubscriptionId HybridTransportRouter::SubscribeScoped(
    const std::string& channel, RawMessageCallback callback,
    TransportBackendPtr pinned_backend) {
  return SubscribeScoped(channel, std::move(callback), TransportQos{}, nullptr,
                         std::move(pinned_backend));
}

HybridTransportRouter::SubscriptionId HybridTransportRouter::SubscribeScoped(
    const std::string& channel, RawMessageCallback callback,
    const TransportQos& qos, QosEventCallback event_cb,
    TransportBackendPtr pinned_backend) {
  return SubscribeScoped(channel, std::move(callback), qos,
                         std::move(event_cb), std::move(pinned_backend),
                         DeliveryOptions{});
}

HybridTransportRouter::SubscriptionId HybridTransportRouter::SubscribeScoped(
    const std::string& channel, RawMessageCallback callback,
    const TransportQos& qos, QosEventCallback event_cb,
    TransportBackendPtr pinned_backend, const DeliveryOptions& delivery) {
  if (channel.empty() || !callback || !delivery.Valid()) {
    return 0;
  }
  if (!Authorize(security::ResourceType::kTopic,
                 security::AccessAction::kSubscribe, channel)) {
    return 0;
  }
  auto backend = pinned_backend ? std::move(pinned_backend)
                                : ResolveBackend(channel);
  if (!backend) {
    return 0;
  }

  std::shared_ptr<SubscriptionDelivery> delivery_handle;
  RawMessageCallback slot_cb;
  if (delivery.Enabled()) {
    delivery_handle =
        SubscriptionDelivery::Create(delivery, std::move(callback));
    if (!delivery_handle) {
      return 0;
    }
    slot_cb = [delivery_handle](const void* data, size_t size,
                                const MessageInfo& info) {
      delivery_handle->Submit(data, size, info);
    };
  } else {
    slot_cb = std::move(callback);
  }

  const std::string key = MakeChannelKey(backend.get(), channel);
  const SubscriptionId sub_id =
      next_sub_id_.fetch_add(1, std::memory_order_relaxed);
  const bool native_qos = BackendSupportsNativeQos(backend.get());

  std::shared_ptr<MonitoredSub> monitor;
  if (qos.HasTimers() && event_cb) {
    monitor = std::make_shared<MonitoredSub>();
    monitor->id = sub_id;
    monitor->channel = channel;
    monitor->deadline_ns = static_cast<uint64_t>(qos.deadline_ms) * 1000000ULL;
    monitor->liveliness_lease_ns =
        static_cast<uint64_t>(qos.liveliness_lease_ms) * 1000000ULL;
    monitor->event_cb = std::move(event_cb);
    const uint64_t now_mono = NowMonoNs();
    monitor->last_msg_mono_ns.store(now_mono, std::memory_order_release);
    monitor->last_deadline_anchor_ns.store(now_mono, std::memory_order_release);
  }

  auto slot_alive = std::make_shared<std::atomic<bool>>(true);
  const uint32_t tl_depth = qos.IsTransientLocal() ? qos.EffectiveDepth() : 0;
  RawMessageCallback replay_cb_copy;
  if (qos.IsTransientLocal()) {
    RawMessageCallback inner_cb = slot_cb;
    replay_cb_copy = [slot_alive, monitor, inner_cb = std::move(inner_cb)](
                         const void* data, size_t size,
                         const MessageInfo& info) {
      if (!slot_alive->load(std::memory_order_acquire)) {
        return;
      }
      if (monitor && monitor->alive.load(std::memory_order_acquire)) {
        const uint64_t now_mono = NowMonoNs();
        monitor->last_msg_mono_ns.store(now_mono, std::memory_order_release);
        monitor->last_deadline_anchor_ns.store(now_mono,
                                               std::memory_order_release);
      }
      if (inner_cb) {
        inner_cb(data, size, info);
      }
    };
  }
  const bool native_replay = BackendSupportsReplayLatch(backend.get());
  std::shared_ptr<ScopedChannelEntry> entry;
  bool need_backend_subscribe = false;
  {
    std::unique_lock<std::mutex> lk(sub_mtx_);
    for (;;) {
      auto it = scoped_channels_.find(key);
      if (it == scoped_channels_.end()) {
        entry = std::make_shared<ScopedChannelEntry>();
        entry->backend = backend;
        entry->channel = channel;
        entry->state = ScopedChannelEntry::State::kSubscribing;
        {
          std::lock_guard<std::mutex> cb_lk(entry->cb_mtx);
          if (tl_depth > 0) {
            entry->recent_max_depth =
                std::max(entry->recent_max_depth, tl_depth);
          }
          entry->callbacks.push_back(ScopedChannelEntry::SubSlot{
              sub_id, std::move(slot_cb), monitor, slot_alive, delivery_handle,
              tl_depth});
        }
        scoped_channels_[key] = entry;
        scoped_handles_[sub_id] = ScopedSubHandle{key, backend, channel};
        need_backend_subscribe = true;
        break;
      }
      auto existing = it->second;
      if (existing->state == ScopedChannelEntry::State::kActive) {
        {
          std::lock_guard<std::mutex> cb_lk(existing->cb_mtx);
          if (tl_depth > 0) {
            existing->recent_max_depth =
                std::max(existing->recent_max_depth, tl_depth);
          }
          existing->callbacks.push_back(ScopedChannelEntry::SubSlot{
              sub_id, std::move(slot_cb), monitor, slot_alive, delivery_handle,
              tl_depth});
        }
        scoped_handles_[sub_id] = ScopedSubHandle{key, backend, channel};
        lk.unlock();
        if (qos.IsTransientLocal()) {
          if (!native_qos) {
            ReplayLatchSamples(backend.get(), channel, qos.EffectiveDepth(),
                               replay_cb_copy);
          } else if (replay_cb_copy) {
            const bool handled =
                native_replay &&
                backend->ReplayLatch(channel, qos, replay_cb_copy);
            if (!handled && slot_alive->load(std::memory_order_acquire)) {
              std::vector<ScopedChannelEntry::RecentSample> entry_replay;
              {
                std::lock_guard<std::mutex> cb_lk(existing->cb_mtx);
                if (!existing->recent_samples.empty()) {
                  const uint32_t lim = qos.EffectiveDepth();
                  const size_t start = existing->recent_samples.size() > lim
                                           ? existing->recent_samples.size() - lim
                                           : 0;
                  entry_replay.assign(
                      existing->recent_samples.begin() +
                          static_cast<std::ptrdiff_t>(start),
                      existing->recent_samples.end());
                }
              }
              for (const auto& sample : entry_replay) {
                if (!slot_alive->load(std::memory_order_acquire)) {
                  break;
                }
                replay_cb_copy(sample.payload.data(), sample.payload.size(),
                               sample.info);
              }
            }
          }
        }
        if (monitor && slot_alive->load(std::memory_order_acquire)) {
          const uint64_t now_mono = NowMonoNs();
          monitor->last_msg_mono_ns.store(now_mono, std::memory_order_release);
          monitor->last_deadline_anchor_ns.store(now_mono,
                                                 std::memory_order_release);
          RegisterMonitoredSub(monitor);
        }
        return sub_id;
      }
      sub_cv_.wait(lk);
    }
  }

  if (need_backend_subscribe) {
    auto dispatch_cb = [entry](const void* data, size_t size,
                               const MessageInfo& info) {
      std::vector<ScopedChannelEntry::SubSlot> snapshot;
      {
        std::lock_guard<std::mutex> cb_lk(entry->cb_mtx);
        snapshot = entry->callbacks;
        if (entry->recent_max_depth > 0 &&
            size <= TransportQos::kMaxLatchBytesPerChannel) {
          ScopedChannelEntry::RecentSample rs;
          if (data != nullptr && size > 0) {
            rs.payload.assign(reinterpret_cast<const char*>(data), size);
          }
          rs.info = info;
          entry->recent_bytes += rs.payload.size();
          entry->recent_samples.push_back(std::move(rs));
          while (entry->recent_samples.size() > entry->recent_max_depth ||
                 (entry->recent_bytes > TransportQos::kMaxLatchBytesPerChannel &&
                  entry->recent_samples.size() > 1)) {
            entry->recent_bytes -= entry->recent_samples.front().payload.size();
            entry->recent_samples.pop_front();
          }
        }
      }
      const uint64_t now_mono = NowMonoNs();
      for (const auto& slot : snapshot) {
        if (slot.alive && !slot.alive->load(std::memory_order_acquire)) {
          continue;
        }
        if (slot.monitor && slot.monitor->alive.load(std::memory_order_acquire)) {
          slot.monitor->last_msg_mono_ns.store(now_mono,
                                               std::memory_order_release);
          slot.monitor->last_deadline_anchor_ns.store(
              now_mono, std::memory_order_release);
          if (slot.monitor->liveliness_lease_ns > 0) {
            bool expected_dead = false;
            if (slot.monitor->liveliness_alive.compare_exchange_strong(
                    expected_dead, true, std::memory_order_acq_rel)) {
              const uint64_t cnt =
                  slot.monitor->liveliness_restored_count.fetch_add(
                      1, std::memory_order_relaxed) +
                  1;
              if (slot.monitor->event_cb &&
                  slot.monitor->alive.load(std::memory_order_acquire)) {
                QosEvent ev;
                ev.type = QosEventType::kLivelinessRestored;
                ev.channel = slot.monitor->channel;
                ev.timestamp_ns = NowSysNs();
                ev.total_count = cnt;
                slot.monitor->event_cb(ev);
              }
            }
          }
        }
        if (slot.cb) {
          slot.cb(data, size, info);
        }
      }
    };

    const bool ok =
        native_qos
            ? backend->SubscribeWithQos(channel, qos, std::move(dispatch_cb),
                                        nullptr)
            : backend->Subscribe(channel, std::move(dispatch_cb));
    std::vector<ScopedChannelEntry::SubSlot> removed_slots;
    {
      std::lock_guard<std::mutex> lk(sub_mtx_);
      if (ok) {
        entry->state = ScopedChannelEntry::State::kActive;
      } else {
        entry->state = ScopedChannelEntry::State::kFailed;
        scoped_handles_.erase(sub_id);
        auto it = scoped_channels_.find(key);
        if (it != scoped_channels_.end() && it->second == entry) {
          scoped_channels_.erase(it);
        }
        std::lock_guard<std::mutex> cb_lk(entry->cb_mtx);
        for (auto& slot : entry->callbacks) {
          if (slot.alive) {
            slot.alive->store(false, std::memory_order_release);
          }
          removed_slots.push_back(std::move(slot));
        }
        entry->callbacks.clear();
        entry->recent_samples.clear();
        entry->recent_bytes = 0;
      }
    }
    sub_cv_.notify_all();
    if (!ok) {
      for (auto& slot : removed_slots) {
        if (slot.delivery) {
          slot.delivery->Stop();
        }
      }
      return 0;
    }
    if (qos.IsTransientLocal() && !native_qos) {
      ReplayLatchSamples(backend.get(), channel, qos.EffectiveDepth(),
                         replay_cb_copy);
    }
    if (monitor && slot_alive->load(std::memory_order_acquire)) {
      const uint64_t now_mono = NowMonoNs();
      monitor->last_msg_mono_ns.store(now_mono, std::memory_order_release);
      monitor->last_deadline_anchor_ns.store(now_mono,
                                             std::memory_order_release);
      RegisterMonitoredSub(monitor);
    }
  }

  return sub_id;
}

void HybridTransportRouter::UnsubscribeScoped(SubscriptionId id) {
  if (id == 0) {
    return;
  }
  UnregisterMonitoredSub(id);

  TransportBackendPtr backend_to_unsub;
  std::string channel_to_unsub;
  std::string key_to_erase;
  std::shared_ptr<ScopedChannelEntry> unsub_entry;
  std::vector<ScopedChannelEntry::SubSlot> removed_slots;
  {
    std::unique_lock<std::mutex> lk(sub_mtx_);
    for (;;) {
      auto hit = scoped_handles_.find(id);
      if (hit == scoped_handles_.end()) {
        return;
      }
      const std::string key = hit->second.key;
      auto cit = scoped_channels_.find(key);
      if (cit == scoped_channels_.end() || !cit->second) {
        scoped_handles_.erase(hit);
        return;
      }
      auto entry = cit->second;
      if (entry->state == ScopedChannelEntry::State::kSubscribing) {
        sub_cv_.wait(lk);
        continue;
      }
      bool empty_now = false;
      {
        std::lock_guard<std::mutex> cb_lk(entry->cb_mtx);
        auto& cbs = entry->callbacks;
        for (auto sit = cbs.begin(); sit != cbs.end();) {
          if (sit->id == id) {
            if (sit->alive) {
              sit->alive->store(false, std::memory_order_release);
            }
            removed_slots.push_back(std::move(*sit));
            sit = cbs.erase(sit);
          } else {
            ++sit;
          }
        }
        uint32_t new_max_depth = 0;
        for (const auto& slot : cbs) {
          new_max_depth = std::max(new_max_depth, slot.tl_depth);
        }
        entry->recent_max_depth = new_max_depth;
        if (new_max_depth == 0) {
          entry->recent_samples.clear();
          entry->recent_bytes = 0;
        } else {
          while (entry->recent_samples.size() > new_max_depth) {
            entry->recent_bytes -= entry->recent_samples.front().payload.size();
            entry->recent_samples.pop_front();
          }
        }
        empty_now = cbs.empty();
      }
      scoped_handles_.erase(hit);
      if (empty_now && entry->state == ScopedChannelEntry::State::kActive) {
        entry->state = ScopedChannelEntry::State::kUnsubscribing;
        backend_to_unsub = entry->backend;
        channel_to_unsub = entry->channel;
        key_to_erase = key;
        unsub_entry = entry;
      }
      break;
    }
  }
  if (backend_to_unsub) {
    backend_to_unsub->Unsubscribe(channel_to_unsub);
    {
      std::lock_guard<std::mutex> lk(sub_mtx_);
      auto cit = scoped_channels_.find(key_to_erase);
      if (cit != scoped_channels_.end() && cit->second == unsub_entry) {
        scoped_channels_.erase(cit);
      }
    }
    sub_cv_.notify_all();
  }
  for (auto& slot : removed_slots) {
    if (slot.delivery) {
      slot.delivery->Stop();
    }
  }
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
