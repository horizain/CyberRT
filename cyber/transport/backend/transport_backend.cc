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

#include <utility>

#include "cyber/common/log.h"

namespace apollo {
namespace cyber {
namespace transport {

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
                                   std::string* loaded_name) {
  if (so_path.empty()) {
    return false;
  }
  void* raw_handle = ::dlopen(so_path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!raw_handle) {
    AERROR << "Failed to dlopen transport plugin " << so_path << ": "
           << ::dlerror();
    return false;
  }

  // Tie dlclose() lifetime to shared_ptr so the .so is never unmapped while
  // any external caller still holds a TransportBackendPtr from this plugin.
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

  // Deleter destroys the backend instance FIRST, then lib_handle goes out of
  // scope and invokes dlclose() only after the last shared_ptr is gone.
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
  // Shutdown and drop references outside mtx_ to avoid deadlock and ensure
  // dlclose() happens safely when the last shared_ptr reference dies.
  for (auto& backend : to_shutdown) {
    if (backend) {
      backend->Shutdown();
    }
  }
  to_shutdown.clear();
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
