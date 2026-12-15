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

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <utility>

#include "cyber/common/log.h"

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

struct HybridTransportRouter::ScopedChannelEntry {
  enum class State { kSubscribing, kActive, kUnsubscribing, kFailed };

  TransportBackendPtr backend;
  std::string channel;
  State state = State::kSubscribing;
  std::mutex cb_mtx;
  std::vector<std::pair<SubscriptionId, RawMessageCallback>> callbacks;
};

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
  backends_[local_name] = Entry{std::move(local), false};
}

TransportRegistry::~TransportRegistry() { UnloadAllPlugins(); }

bool TransportRegistry::RegisterBackend(TransportBackendPtr backend) {
  if (!backend) {
    return false;
  }
  const std::string name = backend->Name();
  if (name.empty()) {
    return false;
  }
  std::lock_guard<std::mutex> lk(mtx_);
  if (backends_.count(name) > 0) {
    return false;
  }
  backends_[name] = Entry{std::move(backend), false};
  return true;
}

bool TransportRegistry::UnregisterBackend(const std::string& name) {
  TransportBackendPtr removed;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = backends_.find(name);
    if (it == backends_.end()) {
      return false;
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
  if (plugin_abi != kTransportPluginAbiVersion) {
    AERROR << "Transport plugin " << so_path << " ABI version mismatch: got "
           << plugin_abi << ", expected " << kTransportPluginAbiVersion;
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

  TransportBackendPtr backend(
      raw, [destroy_fn, lib_handle = std::move(lib_handle)](
               ITransportBackend* p) mutable {
        if (p != nullptr) {
          if (destroy_fn) {
            destroy_fn(p);
          } else {
            delete p;
          }
        }
        lib_handle.reset();
      });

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
    backends_[name] = Entry{backend, true};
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
        to_shutdown.push_back(std::move(it->second.backend));
        it = backends_.erase(it);
      } else {
        ++it;
      }
    }
  }
  for (auto& backend : to_shutdown) {
    if (backend) {
      backend->Shutdown();
    }
  }
  to_shutdown.clear();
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
  std::vector<std::pair<TransportBackendPtr, std::string>> to_unsub;
  {
    std::lock_guard<std::mutex> lk(sub_mtx_);
    for (auto& kv : scoped_channels_) {
      if (kv.second && kv.second->backend &&
          kv.second->state == ScopedChannelEntry::State::kActive) {
        to_unsub.emplace_back(kv.second->backend, kv.second->channel);
      }
    }
    scoped_channels_.clear();
    scoped_handles_.clear();
  }
  for (auto& item : to_unsub) {
    item.first->Unsubscribe(item.second);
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
        if (!already_loaded) {
          auto backend = registry_->GetBackend(loaded_name);
          if (backend && !backend->Init(init_cfg)) {
            AERROR << "Failed to initialize transport plugin '" << loaded_name
                   << "' with config '" << init_cfg << "'; unregistering";
            registry_->UnregisterBackend(loaded_name);
            all_ok = false;
          }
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
  auto b = ResolveBackend(channel);
  return b ? b->Loan(channel, size) : LoanedBuffer{};
}

bool HybridTransportRouter::PublishLoaned(const std::string& channel,
                                          LoanedBuffer&& buffer,
                                          const MessageInfo& info) const {
  auto b = ResolveBackend(channel);
  if (!b) {
    buffer.reset();
    return false;
  }
  return b->PublishLoaned(channel, std::move(buffer), info);
}

bool HybridTransportRouter::Publish(const std::string& channel,
                                    const void* data, size_t size,
                                    const MessageInfo& info) const {
  auto b = ResolveBackend(channel);
  return b ? b->Publish(channel, data, size, info) : false;
}

bool HybridTransportRouter::Subscribe(const std::string& channel,
                                      RawMessageCallback callback) const {
  auto b = ResolveBackend(channel);
  return b ? b->Subscribe(channel, std::move(callback)) : false;
}

void HybridTransportRouter::Unsubscribe(const std::string& channel) const {
  auto b = ResolveBackend(channel);
  if (b) {
    b->Unsubscribe(channel);
  }
}

HybridTransportRouter::SubscriptionId HybridTransportRouter::SubscribeScoped(
    const std::string& channel, RawMessageCallback callback,
    TransportBackendPtr pinned_backend) {
  if (channel.empty() || !callback) {
    return 0;
  }
  auto backend = pinned_backend ? std::move(pinned_backend)
                                : ResolveBackend(channel);
  if (!backend) {
    return 0;
  }

  const std::string key =
      std::to_string(backend->backend_id()) + ":" + channel;
  const SubscriptionId sub_id =
      next_sub_id_.fetch_add(1, std::memory_order_relaxed);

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
          entry->callbacks.emplace_back(sub_id, std::move(callback));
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
          existing->callbacks.emplace_back(sub_id, std::move(callback));
        }
        scoped_handles_[sub_id] = ScopedSubHandle{key, backend, channel};
        return sub_id;
      }
      // Wait for in-flight Subscribe or Unsubscribe on this key to settle.
      sub_cv_.wait(lk);
    }
  }

  if (need_backend_subscribe) {
    auto dispatch_cb = [entry](const void* data, size_t size,
                               const MessageInfo& info) {
      std::vector<RawMessageCallback> snapshot;
      {
        std::lock_guard<std::mutex> cb_lk(entry->cb_mtx);
        snapshot.reserve(entry->callbacks.size());
        for (const auto& pair : entry->callbacks) {
          snapshot.push_back(pair.second);
        }
      }
      for (const auto& cb : snapshot) {
        if (cb) {
          cb(data, size, info);
        }
      }
    };

    const bool ok = backend->Subscribe(channel, std::move(dispatch_cb));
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
      }
    }
    sub_cv_.notify_all();
    if (!ok) {
      return 0;
    }
  }

  return sub_id;
}

void HybridTransportRouter::UnsubscribeScoped(SubscriptionId id) {
  if (id == 0) {
    return;
  }
  TransportBackendPtr backend_to_unsub;
  std::string channel_to_unsub;
  std::string key_to_erase;
  std::shared_ptr<ScopedChannelEntry> unsub_entry;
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
        entry->callbacks.erase(
            std::remove_if(entry->callbacks.begin(), entry->callbacks.end(),
                           [id](const auto& p) { return p.first == id; }),
            entry->callbacks.end());
        empty_now = entry->callbacks.empty();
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
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
