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

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "cyber/transport/message/message_info.h"

namespace apollo {
namespace cyber {
namespace transport {

using RawMessageCallback =
    std::function<void(const void* data, size_t size, const MessageInfo& info)>;

// Pluggable V11 transport backend interface (pure C++20, zero DDS dependency).
class ITransportBackend {
 public:
  virtual ~ITransportBackend() = default;

  virtual std::string Name() const = 0;
  virtual bool Init(const std::string& config = "") = 0;
  virtual void Shutdown() = 0;

  virtual bool Publish(const std::string& channel, const void* data,
                       size_t size, const MessageInfo& info) = 0;
  virtual bool Subscribe(const std::string& channel,
                         RawMessageCallback callback) = 0;
  virtual void Unsubscribe(const std::string& channel) = 0;
};

using TransportBackendPtr = std::shared_ptr<ITransportBackend>;

inline constexpr uint32_t kTransportPluginAbiVersion = 1;

// C-ABI factory symbols exported by optional dynamic transport plugins (.so):
//   extern "C" uint32_t cyber_transport_plugin_abi_version();
//   extern "C" apollo::cyber::transport::ITransportBackend*
//   cyber_create_transport_backend();
//   extern "C" void cyber_destroy_transport_backend(
//       apollo::cyber::transport::ITransportBackend*);
using PluginAbiVersionFn = uint32_t (*)();
using CreateBackendFn = ITransportBackend* (*)();
using DestroyBackendFn = void (*)(ITransportBackend*);

// Built-in zero-dependency local in-process backend (always available, even
// when CYBER_ENABLE_DDS=OFF).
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

// Thread-safe registry for built-in and dynamically loaded transport backends.
class TransportRegistry {
 public:
  static TransportRegistry* Instance();

  bool RegisterBackend(TransportBackendPtr backend);
  bool UnregisterBackend(const std::string& name);
  TransportBackendPtr GetBackend(const std::string& name) const;
  std::vector<std::string> ListBackends() const;

  // Dynamically load a transport plugin .so exporting
  // `cyber_transport_plugin_abi_version`, `cyber_create_transport_backend`,
  // and optional `cyber_destroy_transport_backend`.
  bool LoadPlugin(const std::string& so_path, std::string* loaded_name = nullptr);
  // Unload all plugin-backed backends while keeping built-in/native backends
  // (such as "local") intact. Actual dlclose() is deferred until the last
  // shared_ptr reference to each plugin backend is destroyed.
  void UnloadAllPlugins();

 private:
  struct Entry {
    TransportBackendPtr backend;
    bool is_plugin = false;
  };

  TransportRegistry();
  ~TransportRegistry();

  mutable std::mutex mtx_;
  std::unordered_map<std::string, Entry> backends_;
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_BACKEND_TRANSPORT_BACKEND_H_
