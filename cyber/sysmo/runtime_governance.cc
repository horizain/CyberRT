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

#include "cyber/sysmo/runtime_governance.h"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "cyber/common/log.h"
#include "cyber/component/timer_component.h"
#include "cyber/init.h"
#include "cyber/service_discovery/topology_manager.h"
#include "cyber/state.h"
#include "cyber/time/time.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace sysmo {

namespace {

std::string TrimLower(const char* raw) {
  if (!raw) return "";
  std::string s(raw);
  size_t b = 0;
  while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
  size_t e = s.size();
  while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
  std::string out = s.substr(b, e - b);
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

bool IsEnvTruthy(const char* name, bool default_val = false) {
  const char* raw = std::getenv(name);
  if (!raw || *raw == '\0') return default_val;
  const std::string v = TrimLower(raw);
  if (v == "1" || v == "true" || v == "yes" || v == "on") return true;
  if (v == "0" || v == "false" || v == "no" || v == "off") return false;
  return default_val;
}

bool ParseUint32Env(const char* name, uint32_t min_val, uint32_t max_val,
                    uint32_t* out) {
  const char* raw = std::getenv(name);
  if (!raw || *raw == '\0') return false;
  const std::string s = TrimLower(raw);
  if (s.empty() || !std::isdigit(static_cast<unsigned char>(s[0]))) {
    AWARN << "Ignoring invalid " << name << "='" << raw << "' (expected ["
          << min_val << ", " << max_val << "]).";
    return false;
  }
  errno = 0;
  char* end = nullptr;
  const unsigned long val = std::strtoul(s.c_str(), &end, 10);
  if (errno != 0 || end == s.c_str() || *end != '\0' || val < min_val ||
      val > max_val) {
    AWARN << "Ignoring invalid " << name << "='" << raw << "' (expected ["
          << min_val << ", " << max_val << "]).";
    return false;
  }
  *out = static_cast<uint32_t>(val);
  return true;
}

std::string DefaultProcessNodeName(const std::string& hint) {
  if (!hint.empty()) {
    const size_t slash = hint.find_last_of('/');
    const std::string base =
        (slash == std::string::npos) ? hint : hint.substr(slash + 1);
    if (!base.empty()) {
      return base;
    }
  }
  return "cyber_proc_" + std::to_string(static_cast<long>(::getpid()));
}

std::vector<service_discovery::TopologyNodeSnapshot> CollectTopologySnapshot() {
  std::vector<service_discovery::TopologyNodeSnapshot> result;
  if (GetState() != STATE_INITIALIZED) {
    return result;
  }
  auto* topo = service_discovery::TopologyManager::Instance();
  if (!topo || !topo->node_manager()) {
    return result;
  }
  const uint64_t now_ns = Time::Now().ToNanosecond();
  auto* chan_mgr = topo->channel_manager().get();
  auto* svc_mgr = topo->service_manager().get();
  auto* router = transport::HybridTransportRouter::Global();

  std::unordered_map<std::string, std::vector<std::string>> servers_by_node;
  std::unordered_map<std::string, std::vector<std::string>> clients_by_node;
  if (svc_mgr) {
    service_discovery::ServiceManager::RoleAttrVec servers;
    svc_mgr->GetServers(&servers);
    std::unordered_set<std::string> unique_services;
    for (const auto& s : servers) {
      if (!s.service_name().empty()) {
        servers_by_node[s.node_name()].push_back(s.service_name());
        unique_services.insert(s.service_name());
      }
    }
    for (const auto& svc_name : unique_services) {
      service_discovery::ServiceManager::RoleAttrVec clients;
      svc_mgr->GetClients(svc_name, &clients);
      for (const auto& c : clients) {
        clients_by_node[c.node_name()].push_back(svc_name);
      }
    }
  }

  auto dedup_sort = [](std::vector<std::string>* vec) {
    std::sort(vec->begin(), vec->end());
    vec->erase(std::unique(vec->begin(), vec->end()), vec->end());
  };

  std::unordered_map<std::string, std::string> backend_cache;

  service_discovery::NodeManager::RoleAttrVec nodes;
  topo->node_manager()->GetNodes(&nodes);
  result.reserve(nodes.size());
  for (const auto& attr : nodes) {
    service_discovery::TopologyNodeSnapshot snap;
    snap.node_name = attr.node_name();
    snap.host_name = attr.host_name();
    snap.pid = attr.process_id();
    snap.timestamp_ns = now_ns;

    if (chan_mgr) {
      service_discovery::ChannelManager::RoleAttrVec writers;
      chan_mgr->GetWritersOfNode(attr.node_name(), &writers);
      snap.writers.reserve(writers.size());
      for (const auto& w : writers) {
        if (!w.channel_name().empty()) {
          snap.writers.push_back(w.channel_name());
        }
      }
      dedup_sort(&snap.writers);

      service_discovery::ChannelManager::RoleAttrVec readers;
      chan_mgr->GetReadersOfNode(attr.node_name(), &readers);
      snap.readers.reserve(readers.size());
      for (const auto& r : readers) {
        if (!r.channel_name().empty()) {
          snap.readers.push_back(r.channel_name());
        }
      }
      dedup_sort(&snap.readers);
    }

    auto sit = servers_by_node.find(attr.node_name());
    if (sit != servers_by_node.end()) {
      snap.services = sit->second;
      dedup_sort(&snap.services);
    }
    auto cit = clients_by_node.find(attr.node_name());
    if (cit != clients_by_node.end()) {
      snap.clients = cit->second;
      dedup_sort(&snap.clients);
    }

    if (router) {
      auto record_backend = [&](const std::string& name) {
        if (snap.channel_backends.find(name) != snap.channel_backends.end()) {
          return;
        }
        auto bit = backend_cache.find(name);
        if (bit == backend_cache.end()) {
          bit = backend_cache.emplace(name, router->ResolveBackendName(name))
                    .first;
        }
        if (!bit->second.empty()) {
          snap.channel_backends.emplace(name, bit->second);
        }
      };
      for (const auto& ch : snap.writers) record_backend(ch);
      for (const auto& ch : snap.readers) record_backend(ch);
    }

    result.push_back(std::move(snap));
  }
  return result;
}

}  // namespace

RuntimeGovernance* RuntimeGovernance::Instance() {
  static RuntimeGovernance* inst = new RuntimeGovernance();
  return inst;
}

RuntimeGovernanceConfig RuntimeGovernance::LoadConfigFromEnv(
    const std::string& default_node_name) {
  RuntimeGovernanceConfig cfg;

  uint32_t metrics_port = 0;
  if (ParseUint32Env("CYBER_METRICS_PORT", 0, 65535, &metrics_port)) {
    cfg.enable_metrics = true;
    cfg.metrics_port = static_cast<uint16_t>(metrics_port);
  }
  const char* bind_env = std::getenv("CYBER_METRICS_BIND");
  if (bind_env != nullptr && *bind_env != '\0') {
    cfg.metrics_bind = bind_env;
  }

  cfg.enable_watchdog = IsEnvTruthy("CYBER_WATCHDOG_ENABLE", false);
  uint32_t tick_ms = cfg.watchdog_tick_ms;
  if (ParseUint32Env("CYBER_WATCHDOG_TICK_MS", 5, 5000, &tick_ms)) {
    cfg.watchdog_tick_ms = tick_ms;
  }

  const char* hb_node_env = std::getenv("CYBER_HEARTBEAT_NODE");
  const bool has_explicit_hb_node =
      (hb_node_env != nullptr && *hb_node_env != '\0');
  cfg.enable_heartbeat =
      IsEnvTruthy("CYBER_HEARTBEAT_ENABLE", has_explicit_hb_node);
  uint32_t hb_ms = cfg.heartbeat_interval_ms;
  if (ParseUint32Env("CYBER_HEARTBEAT_INTERVAL_MS", 10, 60000, &hb_ms)) {
    cfg.heartbeat_interval_ms = hb_ms;
  }

  cfg.enable_lifecycle = IsEnvTruthy("CYBER_LIFECYCLE_ENABLE", false);
  cfg.lifecycle_auto_activate =
      IsEnvTruthy("CYBER_LIFECYCLE_AUTO_ACTIVATE", true);

  if (has_explicit_hb_node) {
    cfg.node_name = hb_node_env;
  } else {
    cfg.node_name = DefaultProcessNodeName(default_node_name);
  }
  return cfg;
}

bool RuntimeGovernance::StartFromEnv(const std::string& default_node_name) {
  const RuntimeGovernanceConfig cfg = LoadConfigFromEnv(default_node_name);
  if (!cfg.AnyEnabled()) {
    return true;
  }
  std::string err;
  const bool ok = Start(cfg, &err);
  if (!ok) {
    AWARN << "RuntimeGovernance failed to start from env: " << err;
  }
  return ok;
}

bool RuntimeGovernance::Start(const RuntimeGovernanceConfig& config,
                              std::string* error) {
  if (!config.AnyEnabled()) {
    return true;
  }

  std::unique_lock<std::mutex> lk(mtx_);
  if (active_.load(std::memory_order_acquire)) {
    if (error) *error = "RuntimeGovernance is already active";
    return false;
  }

  const std::string effective_node =
      config.node_name.empty() ? DefaultProcessNodeName("") : config.node_name;

  std::shared_ptr<LifecycleNode> lc;
  std::shared_ptr<V11Watchdog> wd;
  std::unique_ptr<HeartbeatEmitter> hb;
  std::shared_ptr<statistics::V11MetricsExporter> exp;

  auto cleanup_on_fail = [&]() {
    if (exp) {
      exp->DetachWatchdog();
      exp->SetSecurityPolicyProvider(nullptr);
      exp->UnregisterPrometheusProvider("cyber_v11_runtime_core");
      exp->SetTopologyProvider(nullptr);
      exp->Stop();
    }
    if (hb) hb->Stop();
    if (wd) wd->Stop();
    if (lc) {
      if (lc->CurrentState() == LifecycleState::kActive) {
        lc->Deactivate();
      }
      if (lc->CurrentState() != LifecycleState::kFinalized) {
        lc->Shutdown();
      }
      lc->StopControlPlane();
    }
  };

  if (config.enable_lifecycle) {
    lc = std::make_shared<LifecycleNode>(effective_node,
                                         config.transport_backend,
                                         /*auto_start_control_plane=*/true);
  }

  if (config.enable_watchdog) {
    wd = std::make_shared<V11Watchdog>(config.transport_backend,
                                       config.watchdog_tick_ms,
                                       /*auto_register_discovered=*/true);
    if (!wd->Start()) {
      cleanup_on_fail();
      if (error) *error = "V11Watchdog failed to start";
      return false;
    }
  }

  if (config.enable_heartbeat) {
    HeartbeatEmitter::StateProvider state_provider;
    if (lc) {
      std::weak_ptr<LifecycleNode> weak_lc = lc;
      state_provider = [weak_lc]() -> uint8_t {
        if (auto locked = weak_lc.lock()) {
          return static_cast<uint8_t>(locked->CurrentState());
        }
        return static_cast<uint8_t>(LifecycleState::kFinalized);
      };
    }
    hb = std::make_unique<HeartbeatEmitter>(
        effective_node, config.heartbeat_interval_ms, config.transport_backend,
        std::move(state_provider));
    if (!hb->Start()) {
      cleanup_on_fail();
      if (error) *error = "HeartbeatEmitter failed to start";
      return false;
    }
  }

  if (config.enable_metrics) {
    exp = std::make_shared<statistics::V11MetricsExporter>();
    if (wd) {
      exp->AttachWatchdog(wd.get());
    }
    exp->SetSecurityPolicyProvider([]() {
      return transport::HybridTransportRouter::Global()->GetSecurityPolicy();
    });
    exp->SetTopologyProvider(CollectTopologySnapshot);
    std::weak_ptr<LifecycleNode> weak_lc = lc;
    exp->RegisterPrometheusProvider(
        "cyber_v11_runtime_core", [effective_node, weak_lc]() {
          return RenderCoreRuntimeMetrics(effective_node, weak_lc.lock());
        });

    statistics::MetricsExporterConfig mcfg;
    mcfg.bind_address =
        config.metrics_bind.empty() ? "127.0.0.1" : config.metrics_bind;
    mcfg.port = config.metrics_port;
    std::string exp_err;
    if (!exp->Start(mcfg, &exp_err)) {
      cleanup_on_fail();
      if (error) *error = "V11MetricsExporter failed to start: " + exp_err;
      return false;
    }
  }

  node_name_ = effective_node;
  lifecycle_auto_activate_ = config.lifecycle_auto_activate;
  lifecycle_ = std::move(lc);
  watchdog_ = std::move(wd);
  heartbeat_ = std::move(hb);
  exporter_ = std::move(exp);
  active_.store(true, std::memory_order_release);

  AINFO << "V11 RuntimeGovernance started (node=" << node_name_
        << ", metrics_port="
        << (exporter_ ? std::to_string(exporter_->bound_port()) : "off")
        << ", watchdog=" << (watchdog_ ? "on" : "off")
        << ", heartbeat=" << (heartbeat_ ? "on" : "off")
        << ", lifecycle=" << (lifecycle_ ? "on" : "off") << ").";
  return true;
}

bool RuntimeGovernance::NotifyRuntimeReady() {
  std::shared_ptr<LifecycleNode> lc;
  bool auto_activate = false;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!active_.load(std::memory_order_acquire) || !lifecycle_) {
      return true;
    }
    lc = lifecycle_;
    auto_activate = lifecycle_auto_activate_;
  }
  if (!auto_activate) {
    return true;
  }
  if (lc->CurrentState() == LifecycleState::kUnconfigured) {
    if (!lc->Configure()) {
      return false;
    }
  }
  if (lc->CurrentState() == LifecycleState::kInactive) {
    return lc->Activate();
  }
  return lc->CurrentState() == LifecycleState::kActive;
}

void RuntimeGovernance::NotifyRuntimeStopping() {
  std::shared_ptr<LifecycleNode> lc;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    lc = lifecycle_;
  }
  if (lc && lc->CurrentState() == LifecycleState::kActive) {
    lc->Deactivate();
  }
}

void RuntimeGovernance::Stop() {
  std::shared_ptr<statistics::V11MetricsExporter> exp;
  std::unique_ptr<HeartbeatEmitter> hb;
  std::shared_ptr<V11Watchdog> wd;
  std::shared_ptr<LifecycleNode> lc;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!active_.exchange(false, std::memory_order_acq_rel) && !exporter_ &&
        !heartbeat_ && !watchdog_ && !lifecycle_) {
      return;
    }
    exp = std::move(exporter_);
    hb = std::move(heartbeat_);
    wd = std::move(watchdog_);
    lc = std::move(lifecycle_);
    node_name_.clear();
    lifecycle_auto_activate_ = false;
  }

  // Tear down strictly in reverse dependency order without holding mtx_.
  if (exp) {
    exp->DetachWatchdog();
    exp->SetSecurityPolicyProvider(nullptr);
    exp->UnregisterPrometheusProvider("cyber_v11_runtime_core");
    exp->SetTopologyProvider(nullptr);
    exp->Stop();
  }
  if (hb) {
    hb->Stop();
  }
  if (wd) {
    wd->Stop();
  }
  if (lc) {
    if (lc->CurrentState() == LifecycleState::kActive) {
      lc->Deactivate();
    }
    if (lc->CurrentState() != LifecycleState::kFinalized) {
      lc->Shutdown();
    }
    lc->StopControlPlane();
  }
}

uint16_t RuntimeGovernance::MetricsPort() const {
  std::lock_guard<std::mutex> lk(mtx_);
  return exporter_ ? exporter_->bound_port() : 0;
}

std::string RuntimeGovernance::NodeName() const {
  std::lock_guard<std::mutex> lk(mtx_);
  return node_name_;
}

std::shared_ptr<statistics::V11MetricsExporter> RuntimeGovernance::exporter()
    const {
  std::lock_guard<std::mutex> lk(mtx_);
  return exporter_;
}

std::shared_ptr<V11Watchdog> RuntimeGovernance::watchdog() const {
  std::lock_guard<std::mutex> lk(mtx_);
  return watchdog_;
}

std::shared_ptr<LifecycleNode> RuntimeGovernance::lifecycle_node() const {
  std::lock_guard<std::mutex> lk(mtx_);
  return lifecycle_;
}

std::string RuntimeGovernance::RenderCoreRuntimeMetrics(
    const std::string& lifecycle_node_name,
    const std::shared_ptr<LifecycleNode>& lifecycle_node) {
  const auto delivery = transport::SubscriptionDelivery::GlobalStatsSnapshot();
  const uint64_t log_drops = GetAsyncLoggerDropCount();
  const uint64_t log_flushes = GetAsyncLoggerFlushCount();
  const auto rt_timer = TimerComponent::GetRtTimerStats();

  std::ostringstream oss;
  oss << "# HELP cyber_delivery_received_total Total messages received by SubscriptionDelivery.\n"
      << "# TYPE cyber_delivery_received_total counter\n"
      << "cyber_delivery_received_total " << delivery.received << "\n"
      << "# HELP cyber_delivery_delivered_total Total messages delivered to subscriber callbacks.\n"
      << "# TYPE cyber_delivery_delivered_total counter\n"
      << "cyber_delivery_delivered_total " << delivery.delivered << "\n"
      << "# HELP cyber_delivery_dropped_total Total messages dropped by SubscriptionDelivery by reason.\n"
      << "# TYPE cyber_delivery_dropped_total counter\n"
      << "cyber_delivery_dropped_total{reason=\"overflow\"} " << delivery.overflow << "\n"
      << "cyber_delivery_dropped_total{reason=\"expired\"} " << delivery.expired << "\n"
      << "cyber_delivery_dropped_total{reason=\"dag_expired\"} " << delivery.dag_expired << "\n"
      << "cyber_delivery_dropped_total{reason=\"invalid_time\"} " << delivery.invalid_time << "\n"
      << "cyber_delivery_dropped_total{reason=\"oversize\"} " << delivery.oversize << "\n"
      << "cyber_delivery_dropped_total{reason=\"cancelled\"} " << delivery.cancelled << "\n"
      << "# HELP cyber_delivery_exceptions_total Total exceptions caught in subscriber callbacks.\n"
      << "# TYPE cyber_delivery_exceptions_total counter\n"
      << "cyber_delivery_exceptions_total " << delivery.exceptions << "\n"
      << "# HELP cyber_async_logger_dropped_total Total log records dropped due to full AsyncLogger ring.\n"
      << "# TYPE cyber_async_logger_dropped_total counter\n"
      << "cyber_async_logger_dropped_total " << log_drops << "\n"
      << "# HELP cyber_async_logger_flushes_total Total non-empty AsyncLogger batch flushes.\n"
      << "# TYPE cyber_async_logger_flushes_total counter\n"
      << "cyber_async_logger_flushes_total " << log_flushes << "\n"
      << "# HELP cyber_rt_timer_tasks_active Active TimerComponent tasks running on RtTimerGroup.\n"
      << "# TYPE cyber_rt_timer_tasks_active gauge\n"
      << "cyber_rt_timer_tasks_active " << rt_timer.active_tasks << "\n"
      << "# HELP cyber_rt_timer_ticks_total Total ticks fired by RtTimerGroup-backed TimerComponents.\n"
      << "# TYPE cyber_rt_timer_ticks_total counter\n"
      << "cyber_rt_timer_ticks_total " << rt_timer.ticks_total << "\n"
      << "# HELP cyber_rt_timer_overruns_total Total timer overruns observed on RtTimerGroup-backed TimerComponents.\n"
      << "# TYPE cyber_rt_timer_overruns_total counter\n"
      << "cyber_rt_timer_overruns_total " << rt_timer.overruns_total << "\n";

  if (lifecycle_node) {
    const std::string escaped =
        watchdog_detail::EscapePrometheusLabel(lifecycle_node_name);
    oss << "# HELP cyber_v11_lifecycle_state Current LifecycleNode state enum value.\n"
        << "# TYPE cyber_v11_lifecycle_state gauge\n"
        << "cyber_v11_lifecycle_state{node=\"" << escaped << "\",state=\""
        << LifecycleStateName(lifecycle_node->CurrentState()) << "\"} "
        << static_cast<int>(lifecycle_node->CurrentState()) << "\n";
  }
  return oss.str();
}

}  // namespace sysmo
}  // namespace cyber
}  // namespace apollo
