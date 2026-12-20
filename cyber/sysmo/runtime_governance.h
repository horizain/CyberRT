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

#ifndef CYBER_SYSMO_RUNTIME_GOVERNANCE_H_
#define CYBER_SYSMO_RUNTIME_GOVERNANCE_H_

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

#include "cyber/node/lifecycle_node.h"
#include "cyber/statistics/metrics_exporter.h"
#include "cyber/sysmo/watchdog.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace sysmo {

// Process-level configuration for the CyberRT V11 runtime governance stack
// (V11MetricsExporter, V11Watchdog, HeartbeatEmitter, and LifecycleNode).
// All subsystems are opt-in and incur zero runtime overhead when disabled.
struct RuntimeGovernanceConfig {
  bool enable_metrics = false;
  std::string metrics_bind = "127.0.0.1";
  uint16_t metrics_port = 0;  // 0 = OS-assigned ephemeral port

  bool enable_watchdog = false;
  uint32_t watchdog_tick_ms = 25;

  bool enable_heartbeat = false;
  uint32_t heartbeat_interval_ms = 100;

  bool enable_lifecycle = false;
  bool lifecycle_auto_activate = true;

  // Logical process/node name used by HeartbeatEmitter and LifecycleNode.
  std::string node_name;

  // Optional transport backend override (primarily for tests). When null,
  // subsystems auto-select "zenoh" if loaded, falling back to "local".
  transport::TransportBackendPtr transport_backend;

  bool AnyEnabled() const noexcept {
    return enable_metrics || enable_watchdog || enable_heartbeat ||
           enable_lifecycle;
  }
};

// Coordinates the V11 observability, health watchdog, heartbeat, and lifecycle
// subsystems across cyber::Init(), mainboard, and cyber::Clear().
class RuntimeGovernance {
 public:
  static RuntimeGovernance* Instance();

  // Parses opt-in CYBER_* governance environment variables and starts enabled
  // subsystems. Returns true when disabled (no-op) or all enabled subsystems
  // started successfully.
  bool StartFromEnv(const std::string& default_node_name);

  // Starts enabled governance subsystems with explicit configuration.
  // Safe to call after Stop(); returns false if already active.
  bool Start(const RuntimeGovernanceConfig& config,
             std::string* error = nullptr);

  // Signals that process modules/components finished initialization. If a
  // process LifecycleNode is enabled with lifecycle_auto_activate, transitions
  // it through Configure() -> Activate().
  bool NotifyRuntimeReady();

  // Signals impending module teardown (e.g., before mainboard
  // controller.Clear()). Deactivates the process LifecycleNode if active.
  void NotifyRuntimeStopping();

  // Cleanly stops all governance subsystems in dependency order:
  // MetricsExporter -> HeartbeatEmitter -> V11Watchdog -> LifecycleNode.
  void Stop();

  bool IsActive() const noexcept {
    return active_.load(std::memory_order_acquire);
  }
  uint16_t MetricsPort() const;
  std::string NodeName() const;

  // Non-owning read-only accessors valid while IsActive() is true.
  std::shared_ptr<statistics::V11MetricsExporter> exporter() const;
  std::shared_ptr<V11Watchdog> watchdog() const;
  std::shared_ptr<LifecycleNode> lifecycle_node() const;

  // Parses RuntimeGovernanceConfig from current process environment variables.
  static RuntimeGovernanceConfig LoadConfigFromEnv(
      const std::string& default_node_name);

 private:
  RuntimeGovernance() = default;
  ~RuntimeGovernance() { Stop(); }

  RuntimeGovernance(const RuntimeGovernance&) = delete;
  RuntimeGovernance& operator=(const RuntimeGovernance&) = delete;

  static std::string RenderCoreRuntimeMetrics(
      const std::string& lifecycle_node_name,
      const std::shared_ptr<LifecycleNode>& lifecycle_node);

  mutable std::mutex mtx_;
  std::atomic<bool> active_{false};
  bool lifecycle_auto_activate_ = false;
  std::string node_name_;

  std::shared_ptr<LifecycleNode> lifecycle_;
  std::shared_ptr<V11Watchdog> watchdog_;
  std::unique_ptr<HeartbeatEmitter> heartbeat_;
  std::shared_ptr<statistics::V11MetricsExporter> exporter_;
};

}  // namespace sysmo
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_SYSMO_RUNTIME_GOVERNANCE_H_
