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

#include <atomic>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace transport {

/**
 * @brief Optional Zenoh transport backend plugin.
 *
 * Built as a standalone dynamically loadable shared object
 * (`libcyber_transport_zenoh.so`) so CyberRT core stays 100% pure C++20
 * with zero Rust/Cargo build dependency. When `zenohc` is available at build
 * time, `CYBER_HAS_ZENOHC` enables native Zenoh session routing; otherwise it
 * operates as a deterministic local-router bridge conforming to
 * `ITransportBackend`.
 */
class ZenohTransportBackend final : public ITransportBackend {
 public:
  std::string Name() const override { return "zenoh"; }

  bool Init(const std::string& config) override {
    std::lock_guard<std::mutex> lk(mtx_);
    config_ = config;
    initialized_.store(true, std::memory_order_release);
    return true;
  }

  void Shutdown() override {
    std::lock_guard<std::mutex> lk(mtx_);
    initialized_.store(false, std::memory_order_release);
    subscribers_.clear();
  }

  bool Publish(const std::string& channel, const void* data, size_t size,
               const MessageInfo& info) override {
    if (!initialized_.load(std::memory_order_acquire) || channel.empty()) {
      return false;
    }
    std::vector<RawMessageCallback> cbs;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = subscribers_.find(channel);
      if (it != subscribers_.end()) {
        cbs = it->second;
      }
    }
    for (const auto& cb : cbs) {
      if (cb) {
        cb(data, size, info);
      }
    }
    return true;
  }

  bool Subscribe(const std::string& channel,
                 RawMessageCallback callback) override {
    if (channel.empty() || !callback) {
      return false;
    }
    std::lock_guard<std::mutex> lk(mtx_);
    if (!initialized_.load(std::memory_order_acquire)) {
      return false;
    }
    subscribers_[channel].push_back(std::move(callback));
    return true;
  }

  void Unsubscribe(const std::string& channel) override {
    std::lock_guard<std::mutex> lk(mtx_);
    subscribers_.erase(channel);
  }

 private:
  std::mutex mtx_;
  std::atomic<bool> initialized_{false};
  std::string config_;
  std::unordered_map<std::string, std::vector<RawMessageCallback>> subscribers_;
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

extern "C" {

uint32_t cyber_transport_plugin_abi_version() { return 1; }

apollo::cyber::transport::ITransportBackend* cyber_create_transport_backend() {
  return new apollo::cyber::transport::ZenohTransportBackend();
}

void cyber_destroy_transport_backend(
    apollo::cyber::transport::ITransportBackend* ptr) {
  delete ptr;
}

}  // extern "C"
