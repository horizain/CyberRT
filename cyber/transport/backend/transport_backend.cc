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
  std::lock_guard<std::mutex> lg(mtx_);
  initialized_ = true;
  return true;
}

void LocalTransportBackend::Shutdown() {
  std::lock_guard<std::mutex> lg(mtx_);
  subscribers_.clear();
  initialized_ = false;
}

bool LocalTransportBackend::Publish(const std::string& channel,
                                    const void* data, size_t size,
                                    const MessageInfo& info) {
  std::vector<RawMessageCallback> callbacks;
  {
    std::lock_guard<std::mutex> lg(mtx_);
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
  if (!callback) {
    return false;
  }
  std::lock_guard<std::mutex> lg(mtx_);
  if (!initialized_) {
    initialized_ = true;
  }
  subscribers_[channel].push_back(std::move(callback));
  return true;
}

void LocalTransportBackend::Unsubscribe(const std::string& channel) {
  std::lock_guard<std::mutex> lg(mtx_);
  subscribers_.erase(channel);
}

TransportRegistry* TransportRegistry::Instance() {
  static TransportRegistry instance;
  return &instance;
}

TransportRegistry::TransportRegistry() {
  auto local = std::make_shared<LocalTransportBackend>();
  local->Init();
  backends_[local->Name()] = std::move(local);
}

TransportRegistry::~TransportRegistry() { UnloadAllPlugins(); }

bool TransportRegistry::RegisterBackend(TransportBackendPtr backend) {
  if (!backend || backend->Name().empty()) {
    return false;
  }
  std::lock_guard<std::mutex> lg(mtx_);
  backends_[backend->Name()] = std::move(backend);
  return true;
}

bool TransportRegistry::UnregisterBackend(const std::string& name) {
  std::lock_guard<std::mutex> lg(mtx_);
  auto it = backends_.find(name);
  if (it == backends_.end()) {
    return false;
  }
  if (it->second) {
    it->second->Shutdown();
  }
  backends_.erase(it);
  return true;
}

TransportBackendPtr TransportRegistry::GetBackend(
    const std::string& name) const {
  std::lock_guard<std::mutex> lg(mtx_);
  auto it = backends_.find(name);
  return it == backends_.end() ? nullptr : it->second;
}

std::vector<std::string> TransportRegistry::ListBackends() const {
  std::lock_guard<std::mutex> lg(mtx_);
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
  void* handle = dlopen(so_path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (handle == nullptr) {
    AERROR << "TransportRegistry dlopen(" << so_path << ") failed: " << dlerror();
    return false;
  }

  auto create_fn = reinterpret_cast<CreateBackendFn>(
      dlsym(handle, "cyber_create_transport_backend"));
  if (create_fn == nullptr) {
    AERROR << "TransportRegistry missing cyber_create_transport_backend in "
           << so_path << ": " << dlerror();
    dlclose(handle);
    return false;
  }

  auto destroy_fn = reinterpret_cast<DestroyBackendFn>(
      dlsym(handle, "cyber_destroy_transport_backend"));

  ITransportBackend* raw = create_fn();
  if (raw == nullptr || raw->Name().empty()) {
    AERROR << "TransportRegistry plugin returned null or unnamed backend: "
           << so_path;
    if (raw != nullptr) {
      if (destroy_fn != nullptr) {
        destroy_fn(raw);
      } else {
        delete raw;
      }
    }
    dlclose(handle);
    return false;
  }

  TransportBackendPtr backend(raw, [destroy_fn](ITransportBackend* ptr) {
    if (ptr == nullptr) {
      return;
    }
    if (destroy_fn != nullptr) {
      destroy_fn(ptr);
    } else {
      delete ptr;
    }
  });

  const std::string name = backend->Name();
  {
    std::lock_guard<std::mutex> lg(mtx_);
    backends_[name] = std::move(backend);
    plugin_handles_.push_back(handle);
  }
  if (loaded_name != nullptr) {
    *loaded_name = name;
  }
  AINFO << "Loaded transport backend plugin '" << name << "' from " << so_path;
  return true;
}

void TransportRegistry::UnloadAllPlugins() {
  std::lock_guard<std::mutex> lg(mtx_);
  for (auto& kv : backends_) {
    if (kv.second) {
      kv.second->Shutdown();
    }
  }
  backends_.clear();
  for (void* h : plugin_handles_) {
    if (h != nullptr) {
      dlclose(h);
    }
  }
  plugin_handles_.clear();
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
