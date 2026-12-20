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

#ifndef CYBER_STATISTICS_METRICS_EXPORTER_H_
#define CYBER_STATISTICS_METRICS_EXPORTER_H_

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iomanip>
#include <locale>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/statistics/metrics.h"
#include "cyber/sysmo/watchdog.h"
#include "cyber/time/time_sync.h"
#include "cyber/time/clock_sync.h"
#include "cyber/transport/security/security_policy.h"

namespace apollo {
namespace cyber {
namespace statistics {

namespace exporter_detail {

struct ScopedFd {
  int fd = -1;
  explicit ScopedFd(int f = -1) : fd(f) {}
  ~ScopedFd() {
    if (fd >= 0) ::close(fd);
  }
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;
  ScopedFd(ScopedFd&& other) noexcept : fd(other.fd) { other.fd = -1; }
  ScopedFd& operator=(ScopedFd&& other) noexcept {
    if (this != &other) {
      if (fd >= 0) ::close(fd);
      fd = other.fd;
      other.fd = -1;
    }
    return *this;
  }
  int release() {
    const int old = fd;
    fd = -1;
    return old;
  }
};

inline std::string EscapeJsonString(const std::string& in) {
  std::string out;
  out.reserve(in.size() + 8);
  for (unsigned char c : in) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20u) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

inline std::string SanitizePrometheusName(const std::string& raw) {
  if (raw.empty()) return "";
  std::string out;
  out.reserve(raw.size() + 1);
  for (std::size_t i = 0; i < raw.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(raw[i]);
    const bool is_alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    const bool is_digit = (c >= '0' && c <= '9');
    const bool ok_first = is_alpha || c == '_' || c == ':';
    const bool ok_rest = ok_first || is_digit;
    if (i == 0 && !ok_first) {
      out.push_back('_');
      if (is_digit) out.push_back(static_cast<char>(c));
    } else if (ok_rest) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('_');
    }
  }
  return out;
}

inline std::string SanitizePrometheusHelp(const std::string& raw) {
  std::string out;
  out.reserve(raw.size());
  for (char c : raw) {
    if (c == '\r') {
      continue;
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\\') {
      out += "\\\\";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

inline std::string FormatPrometheusDouble(double v) {
  if (std::isnan(v)) return "NaN";
  if (std::isinf(v)) return v > 0 ? "+Inf" : "-Inf";
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << std::setprecision(12) << v;
  return oss.str();
}

inline std::string ToLowerAscii(const std::string& s) {
  std::string out = s;
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

inline std::string TrimOws(const std::string& s) {
  std::size_t b = 0;
  while (b < s.size() && (s[b] == ' ' || s[b] == '\t')) ++b;
  std::size_t e = s.size();
  while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t')) --e;
  return s.substr(b, e - b);
}

inline uint64_t NowMonoMs() {
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  const auto ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
  return ms > 0 ? static_cast<uint64_t>(ms) : 0ULL;
}

inline bool IsReservedBuiltinMetric(const std::string& name) {
  return name == "cyber_v11_exporter_requests_total" ||
         name == "cyber_v11_exporter_errors_total" ||
         name == "cyber_v11_exporter_uptime_seconds" ||
         name == "cyber_v11_time_sync_locked" ||
         name == "cyber_v11_time_sync_offset_ns" ||
         name == "cyber_v11_time_sync_uncertainty_ns";
}

}  // namespace exporter_detail

struct MetricsExporterConfig {
  std::string bind_address = "127.0.0.1";
  uint16_t port = 9090;  // 0 = OS-assigned ephemeral port
  uint32_t read_timeout_ms = 1000;
  uint32_t write_timeout_ms = 1000;
  std::size_t max_request_bytes = 8192;
  int listen_backlog = 32;
};

/**
 * @brief Zero-dependency POSIX HTTP/1.1 observability exporter for CyberRT V11.
 *
 * Serves:
 *   - GET /metrics  : Prometheus text exposition format (0.0.4) aggregating
 *                     AtomicAdder/AtomicStatus, BuiltinLatencyRecorder,
 *                     V11Watchdog, SecurityPolicy, ClockSubscriber, and custom
 *                     providers.
 *   - GET /healthz  : JSON health report (HTTP 200 healthy, HTTP 503 if any
 *                     monitored node is DEGRADED or DEAD).
 *   - GET /topology : Deterministic JSON snapshot of active zero-DDS topology
 *                     nodes.
 */
class V11MetricsExporter {
 public:
  using TopologyProvider =
      std::function<std::vector<service_discovery::TopologyNodeSnapshot>()>;
  using PrometheusProvider = std::function<std::string()>;

  V11MetricsExporter() = default;
  ~V11MetricsExporter() { Stop(); }

  V11MetricsExporter(const V11MetricsExporter&) = delete;
  V11MetricsExporter& operator=(const V11MetricsExporter&) = delete;

  // --- Metric & Subsystem Registration ---

  void RegisterCounter(const std::string& name, const std::string& help,
                       std::function<double()> getter) {
    if (name.empty() || !getter) return;
    const std::string sanitized = exporter_detail::SanitizePrometheusName(name);
    if (sanitized.empty() ||
        exporter_detail::IsReservedBuiltinMetric(sanitized)) {
      return;
    }
    std::lock_guard<std::mutex> lk(reg_mtx_);
    metrics_[sanitized] = MetricEntry{
        sanitized, exporter_detail::SanitizePrometheusHelp(help), "counter",
        std::move(getter)};
  }

  void RegisterGauge(const std::string& name, const std::string& help,
                     std::function<double()> getter) {
    if (name.empty() || !getter) return;
    const std::string sanitized = exporter_detail::SanitizePrometheusName(name);
    if (sanitized.empty() ||
        exporter_detail::IsReservedBuiltinMetric(sanitized)) {
      return;
    }
    std::lock_guard<std::mutex> lk(reg_mtx_);
    metrics_[sanitized] = MetricEntry{
        sanitized, exporter_detail::SanitizePrometheusHelp(help), "gauge",
        std::move(getter)};
  }

  template <typename T>
  void RegisterAdder(const AtomicAdder<T>* adder,
                     const std::string& help = "") {
    if (adder == nullptr || adder->name().empty()) return;
    RegisterCounter(adder->name(), help,
                    [adder]() { return static_cast<double>(adder->get_value()); });
  }

  template <typename T>
  void RegisterStatus(const AtomicStatus<T>* status,
                      const std::string& help = "") {
    if (status == nullptr || status->name().empty()) return;
    RegisterGauge(status->name(), help,
                  [status]() { return static_cast<double>(status->get_value()); });
  }

  void RegisterLatencyRecorder(const std::string& metric_prefix,
                               const BuiltinLatencyRecorder* recorder) {
    if (recorder == nullptr) return;
    const std::string& raw =
        metric_prefix.empty() ? recorder->name() : metric_prefix;
    if (raw.empty()) return;
    const std::string key = exporter_detail::SanitizePrometheusName(raw);
    if (key.empty()) return;
    std::lock_guard<std::mutex> lk(subsys_mtx_);
    latency_recorders_[key] = recorder;
  }

  void UnregisterLatencyRecorder(const std::string& metric_prefix) {
    if (metric_prefix.empty()) return;
    const std::string key =
        exporter_detail::SanitizePrometheusName(metric_prefix);
    std::lock_guard<std::mutex> lk(subsys_mtx_);
    latency_recorders_.erase(key);
  }

  void UnregisterLatencyRecorder(const BuiltinLatencyRecorder* recorder) {
    if (recorder == nullptr) return;
    std::lock_guard<std::mutex> lk(subsys_mtx_);
    for (auto it = latency_recorders_.begin(); it != latency_recorders_.end();) {
      if (it->second == recorder) {
        it = latency_recorders_.erase(it);
      } else {
        ++it;
      }
    }
  }

  void UnregisterMetric(const std::string& name) {
    if (name.empty()) return;
    const std::string key = exporter_detail::SanitizePrometheusName(name);
    std::lock_guard<std::mutex> lk(reg_mtx_);
    metrics_.erase(key);
  }

  void RegisterPrometheusProvider(const std::string& id,
                                  PrometheusProvider provider) {
    if (id.empty() || !provider) return;
    std::lock_guard<std::mutex> lk(reg_mtx_);
    prom_providers_[id] = std::move(provider);
  }

  void UnregisterPrometheusProvider(const std::string& id) {
    if (id.empty()) return;
    std::lock_guard<std::mutex> lk(reg_mtx_);
    prom_providers_.erase(id);
  }

  void AttachWatchdog(const sysmo::V11Watchdog* watchdog) {
    std::lock_guard<std::mutex> lk(subsys_mtx_);
    watchdog_ = watchdog;
  }

  void DetachWatchdog() {
    std::lock_guard<std::mutex> lk(subsys_mtx_);
    watchdog_ = nullptr;
  }

  void AttachSecurityPolicy(
      std::shared_ptr<transport::security::SecurityPolicy> policy) {
    std::lock_guard<std::mutex> lk(reg_mtx_);
    security_policy_ = std::move(policy);
  }

  void DetachSecurityPolicy() {
    std::lock_guard<std::mutex> lk(reg_mtx_);
    security_policy_.reset();
  }

  using SecurityPolicyProvider =
      std::function<std::shared_ptr<transport::security::SecurityPolicy>()>;

  void SetSecurityPolicyProvider(SecurityPolicyProvider provider) {
    std::lock_guard<std::mutex> lk(reg_mtx_);
    security_policy_provider_ = std::move(provider);
  }

  void AttachClockSubscriber(const ClockSubscriber* clock_sub) {
    std::lock_guard<std::mutex> lk(subsys_mtx_);
    clock_sub_ = clock_sub;
  }

  void DetachClockSubscriber() {
    std::lock_guard<std::mutex> lk(subsys_mtx_);
    clock_sub_ = nullptr;
  }

  void SetTopologyProvider(TopologyProvider provider) {
    std::lock_guard<std::mutex> lk(reg_mtx_);
    topology_provider_ = std::move(provider);
  }

  // --- Server Lifecycle ---

  bool Start(const MetricsExporterConfig& cfg = MetricsExporterConfig{},
             std::string* error = nullptr) {
    std::lock_guard<std::mutex> lk(life_mtx_);
    if (running_.load(std::memory_order_acquire) || server_thread_.joinable()) {
      if (error) *error = "V11MetricsExporter already running";
      return false;
    }
    if (cfg.max_request_bytes < 64 || cfg.max_request_bytes > (1u << 20)) {
      if (error) *error = "max_request_bytes must be in [64, 1048576]";
      return false;
    }
    if (cfg.read_timeout_ms == 0 || cfg.read_timeout_ms > 60000 ||
        cfg.write_timeout_ms == 0 || cfg.write_timeout_ms > 60000) {
      if (error) {
        *error = "read_timeout_ms and write_timeout_ms must be in [1, 60000]";
      }
      return false;
    }

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg.port);
    if (cfg.bind_address.empty() || cfg.bind_address == "0.0.0.0") {
      addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (::inet_pton(AF_INET, cfg.bind_address.c_str(),
                           &addr.sin_addr) != 1) {
      if (error) {
        *error = "Invalid IPv4 bind_address: " + cfg.bind_address;
      }
      return false;
    }

    int wake_fds[2] = {-1, -1};
    if (::pipe2(wake_fds, O_NONBLOCK | O_CLOEXEC) != 0) {
      if (error) *error = "Failed to create wakeup pipe";
      return false;
    }
    exporter_detail::ScopedFd wake_r(wake_fds[0]);
    exporter_detail::ScopedFd wake_w(wake_fds[1]);

    exporter_detail::ScopedFd lfd(
        ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (lfd.fd < 0) {
      if (error) *error = "Failed to create TCP listen socket";
      return false;
    }

    int reuse = 1;
    (void)::setsockopt(lfd.fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    if (::bind(lfd.fd, reinterpret_cast<struct sockaddr*>(&addr),
               sizeof(addr)) != 0) {
      const int e = errno;
      if (error) {
        *error = "Failed to bind " + cfg.bind_address + ":" +
                 std::to_string(cfg.port) + " (errno=" + std::to_string(e) +
                 ")";
      }
      return false;
    }

    const int backlog = std::max(1, cfg.listen_backlog);
    if (::listen(lfd.fd, backlog) != 0) {
      const int e = errno;
      if (error) {
        *error = "Failed to listen on socket (errno=" + std::to_string(e) + ")";
      }
      return false;
    }

    struct sockaddr_in bound_addr {};
    socklen_t bound_len = sizeof(bound_addr);
    if (::getsockname(lfd.fd, reinterpret_cast<struct sockaddr*>(&bound_addr),
                      &bound_len) != 0) {
      if (error) *error = "getsockname failed";
      return false;
    }

    cfg_ = cfg;
    listen_fd_ = lfd.release();
    wake_rfd_ = wake_r.release();
    wake_wfd_ = wake_w.release();
    bound_port_.store(ntohs(bound_addr.sin_port), std::memory_order_release);
    start_mono_ms_.store(exporter_detail::NowMonoMs(),
                         std::memory_order_release);
    stop_requested_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);

    try {
      server_thread_ = std::thread([this]() { ServeLoop(); });
    } catch (const std::exception& ex) {
      ::close(listen_fd_);
      listen_fd_ = -1;
      ::close(wake_rfd_);
      wake_rfd_ = -1;
      ::close(wake_wfd_);
      wake_wfd_ = -1;
      bound_port_.store(0, std::memory_order_release);
      running_.store(false, std::memory_order_release);
      if (error) {
        *error = std::string("Failed to start server thread: ") + ex.what();
      }
      return false;
    }
    return true;
  }

  void Stop() {
    std::lock_guard<std::mutex> lk(life_mtx_);
    stop_requested_.store(true, std::memory_order_release);
    if (wake_wfd_ >= 0) {
      const uint8_t b = 1;
      (void)::write(wake_wfd_, &b, 1);
    }
    // If called reentrantly from a callback running on server_thread_, signal
    // stop and return without closing FDs or clearing running_ so an external
    // Stop() or destructor completes join + cleanup safely.
    if (server_thread_.joinable() &&
        server_thread_.get_id() == std::this_thread::get_id()) {
      return;
    }
    if (server_thread_.joinable()) {
      server_thread_.join();
    }
    if (listen_fd_ >= 0) {
      ::close(listen_fd_);
      listen_fd_ = -1;
    }
    if (wake_rfd_ >= 0) {
      ::close(wake_rfd_);
      wake_rfd_ = -1;
    }
    if (wake_wfd_ >= 0) {
      ::close(wake_wfd_);
      wake_wfd_ = -1;
    }
    bound_port_.store(0, std::memory_order_release);
    running_.store(false, std::memory_order_release);
  }

  bool IsRunning() const { return running_.load(std::memory_order_acquire); }
  uint16_t bound_port() const {
    return bound_port_.load(std::memory_order_acquire);
  }
  uint64_t requests_total() const {
    return requests_total_.load(std::memory_order_acquire);
  }
  uint64_t errors_total() const {
    return errors_total_.load(std::memory_order_acquire);
  }

  // --- Direct Renderers (also used by HTTP handlers) ---

  std::string RenderMetrics() const {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());

    // Load errors_total_ BEFORE requests_total_ (both acquire; writers use
    // release) so requests_total >= errors_total always holds.
    const uint64_t errs = errors_total_.load(std::memory_order_acquire);
    const uint64_t reqs = requests_total_.load(std::memory_order_acquire);
    const uint64_t start_ms = start_mono_ms_.load(std::memory_order_acquire);
    const uint64_t now_ms = exporter_detail::NowMonoMs();
    const double uptime_s =
        (start_ms > 0 && now_ms >= start_ms)
            ? static_cast<double>(now_ms - start_ms) / 1000.0
            : 0.0;

    std::unordered_set<std::string> emitted_names = {
        "cyber_v11_exporter_requests_total",
        "cyber_v11_exporter_errors_total",
        "cyber_v11_exporter_uptime_seconds",
        "cyber_v11_time_sync_locked",
        "cyber_v11_time_sync_offset_ns",
        "cyber_v11_time_sync_uncertainty_ns",
    };

    oss << "# HELP cyber_v11_exporter_requests_total Total HTTP requests handled by V11MetricsExporter.\n"
        << "# TYPE cyber_v11_exporter_requests_total counter\n"
        << "cyber_v11_exporter_requests_total " << reqs << "\n"
        << "# HELP cyber_v11_exporter_errors_total Total HTTP 4xx/5xx responses returned.\n"
        << "# TYPE cyber_v11_exporter_errors_total counter\n"
        << "cyber_v11_exporter_errors_total " << errs << "\n"
        << "# HELP cyber_v11_exporter_uptime_seconds Uptime of V11MetricsExporter in seconds.\n"
        << "# TYPE cyber_v11_exporter_uptime_seconds gauge\n"
        << "cyber_v11_exporter_uptime_seconds "
        << exporter_detail::FormatPrometheusDouble(uptime_s) << "\n";

    const auto sync = TimeSync::GetStatus();
    const bool locked = sync.state == TimeSyncState::kLocked;
    oss << "# TYPE cyber_v11_time_sync_locked gauge\n"
        << "cyber_v11_time_sync_locked{mode=\"" << sync.ModeName()
        << "\",state=\"" << sync.StateName() << "\",source=\""
        << sync.SourceName() << "\"} " << (locked ? 1 : 0) << "\n";
    if (locked) {
      oss << "# TYPE cyber_v11_time_sync_offset_ns gauge\n"
          << "cyber_v11_time_sync_offset_ns " << sync.offset_ns << "\n"
          << "# TYPE cyber_v11_time_sync_uncertainty_ns gauge\n"
          << "cyber_v11_time_sync_uncertainty_ns " << sync.uncertainty_ns << "\n";
    }

    // Snapshot copyable callbacks & shared_ptrs under reg_mtx_, then release
    // reg_mtx_ BEFORE invoking any callback to prevent self-deadlock / ABBA.
    std::vector<MetricEntry> metric_snap;
    std::vector<PrometheusProvider> provider_snap;
    std::shared_ptr<transport::security::SecurityPolicy> sec_snap;
    SecurityPolicyProvider sec_provider_snap;
    {
      std::lock_guard<std::mutex> lk(reg_mtx_);
      metric_snap.reserve(metrics_.size());
      for (const auto& kv : metrics_) metric_snap.push_back(kv.second);
      provider_snap.reserve(prom_providers_.size());
      for (const auto& kv : prom_providers_) provider_snap.push_back(kv.second);
      sec_snap = security_policy_;
      sec_provider_snap = security_policy_provider_;
    }
    if (!sec_snap && sec_provider_snap) {
      sec_snap = sec_provider_snap();
    }

    for (const auto& m : metric_snap) {
      if (!emitted_names.insert(m.name).second) continue;
      if (!m.help.empty()) {
        oss << "# HELP " << m.name << " " << m.help << "\n";
      }
      oss << "# TYPE " << m.name << " " << m.type << "\n";
      oss << m.name << " "
          << exporter_detail::FormatPrometheusDouble(m.getter()) << "\n";
    }

    // Raw-pointer subsystems guarded by dedicated subsys_mtx_ (never shared
    // with user callbacks in reg_mtx_).
    {
      std::lock_guard<std::mutex> lk(subsys_mtx_);
      for (const auto& kv : latency_recorders_) {
        const std::string& pfx = kv.first;
        const BuiltinLatencyRecorder* rec = kv.second;
        if (rec == nullptr) continue;
        auto emit_lat = [&](const std::string& suffix, const char* type,
                            const std::string& val_str) {
          const std::string full = pfx + suffix;
          if (!emitted_names.insert(full).second) return;
          oss << "# TYPE " << full << " " << type << "\n"
              << full << " " << val_str << "\n";
        };
        emit_lat("_count", "counter", std::to_string(rec->count()));
        emit_lat("_min_us", "gauge", std::to_string(rec->min_latency()));
        emit_lat("_max_us", "gauge", std::to_string(rec->max_latency()));
        emit_lat("_avg_us", "gauge",
                 exporter_detail::FormatPrometheusDouble(rec->avg_latency()));
        emit_lat("_p50_us", "gauge",
                 std::to_string(rec->latency_percentile(0.50)));
        emit_lat("_p95_us", "gauge",
                 std::to_string(rec->latency_percentile(0.95)));
        emit_lat("_p99_us", "gauge",
                 std::to_string(rec->latency_percentile(0.99)));
        emit_lat("_p999_us", "gauge",
                 std::to_string(rec->latency_percentile(0.999)));
      }
      if (watchdog_ != nullptr) {
        AppendBlock(&oss, watchdog_->ExportPrometheus());
      }
      if (clock_sub_ != nullptr) {
        AppendBlock(&oss, clock_sub_->ExportPrometheus());
      }
    }

    if (sec_snap != nullptr) {
      AppendBlock(&oss, sec_snap->ExportPrometheus());
    }
    for (const auto& provider : provider_snap) {
      if (provider) {
        AppendBlock(&oss, provider());
      }
    }

    return oss.str();
  }

  std::string RenderHealthz(int* out_http_status = nullptr) const {
    std::vector<sysmo::NodeHealthSnapshot> snaps;
    {
      std::lock_guard<std::mutex> lk(subsys_mtx_);
      if (watchdog_ != nullptr) {
        snaps = watchdog_->GetSnapshots();
      }
    }
    std::sort(snaps.begin(), snaps.end(),
              [](const sysmo::NodeHealthSnapshot& a,
                 const sysmo::NodeHealthSnapshot& b) {
                return a.node_name < b.node_name;
              });

    std::size_t healthy_cnt = 0;
    std::size_t suspect_cnt = 0;
    std::size_t degraded_cnt = 0;
    std::size_t dead_cnt = 0;
    for (const auto& s : snaps) {
      switch (s.state) {
        case sysmo::NodeHealthState::kHealthy:
          ++healthy_cnt;
          break;
        case sysmo::NodeHealthState::kSuspect:
          ++suspect_cnt;
          break;
        case sysmo::NodeHealthState::kDegraded:
          ++degraded_cnt;
          break;
        case sysmo::NodeHealthState::kDead:
          ++dead_cnt;
          break;
      }
    }

    const bool is_healthy = (degraded_cnt == 0 && dead_cnt == 0);
    if (out_http_status != nullptr) {
      *out_http_status = is_healthy ? 200 : 503;
    }

    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"status\":\"" << (is_healthy ? "ok" : "unhealthy")
        << "\",\"healthy\":" << (is_healthy ? "true" : "false")
        << ",\"nodes_total\":" << snaps.size()
        << ",\"healthy_count\":" << healthy_cnt
        << ",\"suspect_count\":" << suspect_cnt
        << ",\"degraded_count\":" << degraded_cnt
        << ",\"dead_count\":" << dead_cnt << ",\"nodes\":[";
    for (std::size_t i = 0; i < snaps.size(); ++i) {
      if (i > 0) oss << ",";
      const auto& s = snaps[i];
      oss << "{\"node_name\":\""
          << exporter_detail::EscapeJsonString(s.node_name)
          << "\",\"state\":\"" << sysmo::NodeHealthStateName(s.state)
          << "\",\"age_ms\":" << s.age_ms
          << ",\"heartbeats_total\":" << s.heartbeats_total
          << ",\"restarts_total\":" << s.restarts_total
          << ",\"restart_budget_exhausted\":"
          << (s.restart_budget_exhausted ? "true" : "false") << "}";
    }
    oss << "]}\n";
    return oss.str();
  }

  std::string RenderTopology() const {
    TopologyProvider provider;
    {
      std::lock_guard<std::mutex> lk(reg_mtx_);
      provider = topology_provider_;
    }
    std::vector<service_discovery::TopologyNodeSnapshot> nodes;
    if (provider) {
      nodes = provider();
    }
    std::sort(nodes.begin(), nodes.end(),
              [](const service_discovery::TopologyNodeSnapshot& a,
                 const service_discovery::TopologyNodeSnapshot& b) {
                if (a.node_name != b.node_name) {
                  return a.node_name < b.node_name;
                }
                if (a.host_name != b.host_name) {
                  return a.host_name < b.host_name;
                }
                return a.pid < b.pid;
              });

    auto emit_sorted_str_vec = [](std::ostringstream& os,
                                  std::vector<std::string> v) {
      std::sort(v.begin(), v.end());
      os << "[";
      for (std::size_t i = 0; i < v.size(); ++i) {
        if (i > 0) os << ",";
        os << "\"" << exporter_detail::EscapeJsonString(v[i]) << "\"";
      }
      os << "]";
    };

    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << "{\"node_count\":" << nodes.size() << ",\"nodes\":[";
    for (std::size_t i = 0; i < nodes.size(); ++i) {
      if (i > 0) oss << ",";
      const auto& n = nodes[i];
      oss << "{\"node_name\":\""
          << exporter_detail::EscapeJsonString(n.node_name)
          << "\",\"host_name\":\""
          << exporter_detail::EscapeJsonString(n.host_name)
          << "\",\"pid\":" << n.pid
          << ",\"timestamp_ns\":" << n.timestamp_ns << ",\"writers\":";
      emit_sorted_str_vec(oss, n.writers);
      oss << ",\"readers\":";
      emit_sorted_str_vec(oss, n.readers);
      oss << ",\"services\":";
      emit_sorted_str_vec(oss, n.services);
      oss << ",\"clients\":";
      emit_sorted_str_vec(oss, n.clients);
      oss << ",\"channel_backends\":{";
      std::map<std::string, std::string> sorted_backends(
          n.channel_backends.begin(), n.channel_backends.end());
      bool first = true;
      for (const auto& kv : sorted_backends) {
        if (!first) oss << ",";
        first = false;
        oss << "\"" << exporter_detail::EscapeJsonString(kv.first) << "\":\""
            << exporter_detail::EscapeJsonString(kv.second) << "\"";
      }
      oss << "}}";
    }
    oss << "]}\n";
    return oss.str();
  }

 private:
  struct MetricEntry {
    std::string name;
    std::string help;
    std::string type;
    std::function<double()> getter;
  };

  enum class ReadStatus {
    kOk,
    kTooLarge,
    kTimedOut,
    kTruncatedOrError,
  };

  static void AppendBlock(std::ostringstream* oss, const std::string& block) {
    if (block.empty()) return;
    (*oss) << block;
    if (block.back() != '\n') (*oss) << "\n";
  }

  struct ClientConn {
    enum class State { kReading, kWriting, kDraining };
    exporter_detail::ScopedFd fd_guard;
    State state = State::kReading;
    std::string req;
    std::string resp;
    std::size_t sent = 0;
    std::size_t drained = 0;
    bool drain_after_write = false;
    uint64_t deadline_ms = 0;
  };

  static constexpr std::size_t kMaxConcurrentClients = 16;

  void TransitionToWrite(ClientConn* c, std::string wire,
                         bool drain_after_write = false) {
    c->resp = std::move(wire);
    c->sent = 0;
    c->drain_after_write = drain_after_write;
    c->state = ClientConn::State::kWriting;
    c->deadline_ms = exporter_detail::NowMonoMs() + cfg_.write_timeout_ms;
  }

  // Returns true if the client should remain open, false if it should be closed.
  bool TryFlushWrite(ClientConn* c) {
    while (c->sent < c->resp.size()) {
      const ssize_t n = ::send(c->fd_guard.fd, c->resp.data() + c->sent,
                               c->resp.size() - c->sent, MSG_NOSIGNAL);
      if (n > 0) {
        c->sent += static_cast<std::size_t>(n);
        continue;
      }
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return true;
      }
      return false;
    }
    if (c->drain_after_write) {
      (void)::shutdown(c->fd_guard.fd, SHUT_WR);
      c->state = ClientConn::State::kDraining;
      c->deadline_ms = exporter_detail::NowMonoMs() + 50;
      return true;
    }
    return false;
  }

  void ServeLoop() {
    std::vector<ClientConn> clients;
    clients.reserve(kMaxConcurrentClients);
    std::vector<pollfd> pfds;
    pfds.reserve(2 + kMaxConcurrentClients);

    while (!stop_requested_.load(std::memory_order_acquire)) {
      pfds.clear();
      // Index 0 is always wake_rfd_.
      pfds.push_back(pollfd{wake_rfd_, POLLIN, 0});
      const bool watch_listen = (clients.size() < kMaxConcurrentClients);
      const std::size_t listen_idx = watch_listen ? pfds.size() : SIZE_MAX;
      if (watch_listen) {
        pfds.push_back(pollfd{listen_fd_, POLLIN, 0});
      }
      const std::size_t client_base = pfds.size();
      const uint64_t now_before = exporter_detail::NowMonoMs();
      int timeout_ms = 250;
      for (const auto& c : clients) {
        short ev = (c.state == ClientConn::State::kWriting) ? POLLOUT : POLLIN;
        pfds.push_back(pollfd{c.fd_guard.fd, ev, 0});
        if (now_before >= c.deadline_ms) {
          timeout_ms = 0;
        } else {
          const int rem = static_cast<int>(
              std::min<uint64_t>(c.deadline_ms - now_before, 250ULL));
          if (rem < timeout_ms) timeout_ms = rem;
        }
      }

      const int rc = ::poll(pfds.data(), pfds.size(), timeout_ms);
      if (rc < 0) {
        if (errno == EINTR) continue;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        continue;
      }

      if (pfds[0].revents & (POLLERR | POLLNVAL)) {
        break;
      }
      if (pfds[0].revents & POLLIN) {
        uint8_t drain[32];
        while (::read(wake_rfd_, drain, sizeof(drain)) > 0) {
        }
        if (stop_requested_.load(std::memory_order_acquire)) break;
      }

      if (watch_listen &&
          (pfds[listen_idx].revents & (POLLERR | POLLHUP | POLLNVAL))) {
        break;
      }

      // Advance existing client connections first so completed ones free slots.
      const uint64_t now_ms = exporter_detail::NowMonoMs();
      std::size_t idx = 0;
      while (idx < clients.size()) {
        auto& c = clients[idx];
        const short revents = pfds[client_base + idx].revents;
        bool keep = true;

        if (c.state == ClientConn::State::kReading) {
          if (revents & (POLLERR | POLLNVAL)) {
            errors_total_.fetch_add(1, std::memory_order_release);
            keep = false;
          } else if (revents & (POLLIN | POLLHUP)) {
            char buf[1024];
            bool done_reading = false;
            bool got_any_bytes = false;
            while (!done_reading) {
              const ssize_t n = ::recv(c.fd_guard.fd, buf, sizeof(buf), 0);
              if (n > 0) {
                got_any_bytes = true;
                if (c.req.size() + static_cast<std::size_t>(n) >
                    cfg_.max_request_bytes) {
                  TransitionToWrite(
                      &c,
                      BuildHttpWireResponse(413,
                                            "application/json; charset=utf-8",
                                            "{\"error\":\"request_too_large\"}\n",
                                            false),
                      /*drain_after_write=*/true);
                  keep = TryFlushWrite(&c);
                  done_reading = true;
                } else {
                  c.req.append(buf, static_cast<std::size_t>(n));
                  if (c.req.find("\r\n\r\n") != std::string::npos) {
                    TransitionToWrite(&c, BuildResponseForRequest(c.req));
                    keep = TryFlushWrite(&c);
                    done_reading = true;
                  }
                }
              } else if (n == 0) {
                if (!c.req.empty()) {
                  TransitionToWrite(
                      &c, BuildHttpWireResponse(
                              400, "application/json; charset=utf-8",
                              "{\"error\":\"truncated_request\"}\n", false));
                  keep = TryFlushWrite(&c);
                } else {
                  errors_total_.fetch_add(1, std::memory_order_release);
                  keep = false;
                }
                done_reading = true;
              } else {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                  if ((revents & POLLHUP) && !got_any_bytes) {
                    if (!c.req.empty()) {
                      TransitionToWrite(
                          &c, BuildHttpWireResponse(
                                  400, "application/json; charset=utf-8",
                                  "{\"error\":\"truncated_request\"}\n",
                                  false));
                      keep = TryFlushWrite(&c);
                    } else {
                      errors_total_.fetch_add(1, std::memory_order_release);
                      keep = false;
                    }
                  }
                  done_reading = true;
                } else {
                  errors_total_.fetch_add(1, std::memory_order_release);
                  keep = false;
                  done_reading = true;
                }
              }
            }
          }
          if (keep && c.state == ClientConn::State::kReading &&
              now_ms >= c.deadline_ms) {
            TransitionToWrite(
                &c, BuildHttpWireResponse(408,
                                          "application/json; charset=utf-8",
                                          "{\"error\":\"request_timeout\"}\n",
                                          false));
            keep = TryFlushWrite(&c);
          }
        } else if (c.state == ClientConn::State::kWriting) {
          if (revents & (POLLERR | POLLHUP | POLLNVAL)) {
            keep = false;
          } else if (revents & POLLOUT) {
            keep = TryFlushWrite(&c);
          }
          if (keep && c.state == ClientConn::State::kWriting &&
              now_ms >= c.deadline_ms) {
            keep = false;
          }
        } else {
          // kDraining
          if (revents & (POLLERR | POLLHUP | POLLNVAL)) {
            keep = false;
          } else if (revents & POLLIN) {
            char drain_buf[512];
            while (c.drained < 16384) {
              const ssize_t n =
                  ::recv(c.fd_guard.fd, drain_buf, sizeof(drain_buf), 0);
              if (n > 0) {
                c.drained += static_cast<std::size_t>(n);
              } else if (n == 0) {
                keep = false;
                break;
              } else {
                if (errno == EINTR) continue;
                if (errno != EAGAIN && errno != EWOULDBLOCK) keep = false;
                break;
              }
            }
            if (c.drained >= 16384) keep = false;
          }
          if (keep && now_ms >= c.deadline_ms) {
            keep = false;
          }
        }

        if (!keep) {
          if (idx + 1 < clients.size()) {
            clients[idx] = std::move(clients.back());
            pfds[client_base + idx] = pfds[client_base + clients.size() - 1];
          }
          clients.pop_back();
        } else {
          ++idx;
        }
      }

      // Accept new connections up to kMaxConcurrentClients.
      if (watch_listen && (pfds[listen_idx].revents & POLLIN)) {
        while (!stop_requested_.load(std::memory_order_acquire) &&
               clients.size() < kMaxConcurrentClients) {
          struct sockaddr_in client_addr {};
          socklen_t client_len = sizeof(client_addr);
          const int cfd = ::accept4(
              listen_fd_, reinterpret_cast<struct sockaddr*>(&client_addr),
              &client_len, SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR || errno == ECONNABORTED || errno == EPROTO) {
              continue;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            break;
          }
          requests_total_.fetch_add(1, std::memory_order_release);
          ClientConn conn;
          conn.fd_guard.fd = cfd;
          conn.state = ClientConn::State::kReading;
          conn.deadline_ms = exporter_detail::NowMonoMs() + cfg_.read_timeout_ms;
          clients.push_back(std::move(conn));
        }
      }
    }
  }

  static const char* ReasonPhrase(int code) {
    switch (code) {
      case 200:
        return "OK";
      case 400:
        return "Bad Request";
      case 404:
        return "Not Found";
      case 405:
        return "Method Not Allowed";
      case 408:
        return "Request Timeout";
      case 413:
        return "Payload Too Large";
      case 500:
        return "Internal Server Error";
      case 503:
        return "Service Unavailable";
      case 505:
        return "HTTP Version Not Supported";
      default:
        return "Internal Server Error";
    }
  }

  std::string BuildHttpWireResponse(int status, const std::string& content_type,
                                    const std::string& body, bool head_only,
                                    const std::string& extra_headers = "") {
    if (status >= 400) {
      errors_total_.fetch_add(1, std::memory_order_release);
    }
    std::ostringstream hdr;
    hdr.imbue(std::locale::classic());
    hdr << "HTTP/1.1 " << status << " " << ReasonPhrase(status) << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << "Connection: close\r\n";
    if (!extra_headers.empty()) {
      hdr << extra_headers;
    }
    hdr << "\r\n";
    std::string wire = hdr.str();
    if (!head_only) {
      wire += body;
    }
    return wire;
  }

  static bool ParseStrictRequestLine(const std::string& line,
                                     std::string* method, std::string* target,
                                     std::string* version) {
    if (line.empty()) return false;
    for (unsigned char c : line) {
      if (c < 0x20u || c == 0x7Fu) return false;
    }
    const std::size_t sp1 = line.find(' ');
    if (sp1 == std::string::npos || sp1 == 0) return false;
    const std::size_t sp2 = line.find(' ', sp1 + 1);
    if (sp2 == std::string::npos || sp2 == sp1 + 1) return false;
    // Reject extra spaces / trailing garbage.
    if (line.find(' ', sp2 + 1) != std::string::npos) return false;
    if (sp2 + 1 >= line.size()) return false;
    *method = line.substr(0, sp1);
    *target = line.substr(sp1 + 1, sp2 - sp1 - 1);
    *version = line.substr(sp2 + 1);
    return true;
  }

  std::string BuildResponseForRequest(const std::string& raw_req) {
    const std::size_t hdr_end = raw_req.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
      return BuildHttpWireResponse(400, "application/json; charset=utf-8",
                                   "{\"error\":\"bad_request\"}\n", false);
    }
    const std::string header_block = raw_req.substr(0, hdr_end);
    if (header_block.find('\0') != std::string::npos) {
      return BuildHttpWireResponse(400, "application/json; charset=utf-8",
                                   "{\"error\":\"bad_request\"}\n", false);
    }

    const std::size_t first_crlf = header_block.find("\r\n");
    const std::string req_line =
        (first_crlf == std::string::npos)
            ? header_block
            : header_block.substr(0, first_crlf);

    std::string method;
    std::string target;
    std::string version;
    if (!ParseStrictRequestLine(req_line, &method, &target, &version)) {
      return BuildHttpWireResponse(400, "application/json; charset=utf-8",
                                   "{\"error\":\"bad_request\"}\n", false);
    }

    // Validate HTTP version strictly (HTTP/1.1 or HTTP/1.0).
    if (version != "HTTP/1.1" && version != "HTTP/1.0") {
      if (version.size() == 8 && version.rfind("HTTP/", 0) == 0 &&
          version[5] >= '0' && version[5] <= '9' && version[6] == '.' &&
          version[7] >= '0' && version[7] <= '9') {
        return BuildHttpWireResponse(
            505, "application/json; charset=utf-8",
            "{\"error\":\"http_version_not_supported\"}\n", false);
      }
      return BuildHttpWireResponse(400, "application/json; charset=utf-8",
                                   "{\"error\":\"bad_request\"}\n", false);
    }

    // Parse headers line-by-line: check Host for HTTP/1.1, reject smuggling
    // headers (Transfer-Encoding / non-zero Content-Length on GET/HEAD).
    bool has_host = false;
    bool has_smuggle_hdr = false;
    bool malformed_hdr = false;
    if (first_crlf != std::string::npos) {
      std::size_t pos = first_crlf + 2;
      while (pos <= header_block.size()) {
        const std::size_t next = header_block.find("\r\n", pos);
        const std::string line =
            (next == std::string::npos)
                ? header_block.substr(pos)
                : header_block.substr(pos, next - pos);
        if (line.find('\r') != std::string::npos ||
            line.find('\n') != std::string::npos) {
          malformed_hdr = true;
          break;
        }
        if (!line.empty()) {
          const std::size_t colon = line.find(':');
          if (colon == std::string::npos || colon == 0) {
            malformed_hdr = true;
            break;
          }
          const std::string hname =
              exporter_detail::ToLowerAscii(line.substr(0, colon));
          const std::string hval =
              exporter_detail::TrimOws(line.substr(colon + 1));
          if (hname == "host" && !hval.empty()) {
            has_host = true;
          } else if (hname == "transfer-encoding") {
            has_smuggle_hdr = true;
          } else if (hname == "content-length" && hval != "0") {
            has_smuggle_hdr = true;
          }
        }
        if (next == std::string::npos) break;
        pos = next + 2;
      }
    }
    if (malformed_hdr || has_smuggle_hdr ||
        (version == "HTTP/1.1" && !has_host)) {
      return BuildHttpWireResponse(400, "application/json; charset=utf-8",
                                   "{\"error\":\"bad_request\"}\n", false);
    }

    const bool is_head = (method == "HEAD");
    if (method != "GET" && !is_head) {
      return BuildHttpWireResponse(405, "application/json; charset=utf-8",
                                   "{\"error\":\"method_not_allowed\"}\n",
                                   false, "Allow: GET, HEAD\r\n");
    }

    const std::size_t qpos = target.find('?');
    const std::string path =
        (qpos != std::string::npos) ? target.substr(0, qpos) : target;

    try {
      if (path == "/metrics") {
        const std::string body = RenderMetrics();
        return BuildHttpWireResponse(
            200, "text/plain; version=0.0.4; charset=utf-8", body, is_head);
      }
      if (path == "/healthz") {
        int status = 200;
        const std::string body = RenderHealthz(&status);
        return BuildHttpWireResponse(status, "application/json; charset=utf-8",
                                     body, is_head);
      }
      if (path == "/topology") {
        const std::string body = RenderTopology();
        return BuildHttpWireResponse(200, "application/json; charset=utf-8",
                                     body, is_head);
      }
      return BuildHttpWireResponse(404, "application/json; charset=utf-8",
                                   "{\"error\":\"not_found\"}\n", is_head);
    } catch (...) {
      return BuildHttpWireResponse(500, "application/json; charset=utf-8",
                                   "{\"error\":\"internal_error\"}\n", is_head);
    }
  }

  std::mutex life_mtx_;
  MetricsExporterConfig cfg_;
  int listen_fd_ = -1;
  int wake_rfd_ = -1;
  int wake_wfd_ = -1;
  std::atomic<uint16_t> bound_port_{0};
  std::atomic<uint64_t> start_mono_ms_{0};
  std::atomic<bool> stop_requested_{false};
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> requests_total_{0};
  std::atomic<uint64_t> errors_total_{0};
  std::thread server_thread_;

  mutable std::mutex reg_mtx_;
  std::map<std::string, MetricEntry> metrics_;
  std::map<std::string, PrometheusProvider> prom_providers_;
  std::shared_ptr<transport::security::SecurityPolicy> security_policy_;
  SecurityPolicyProvider security_policy_provider_;
  TopologyProvider topology_provider_;

  mutable std::mutex subsys_mtx_;
  std::map<std::string, const BuiltinLatencyRecorder*> latency_recorders_;
  const sysmo::V11Watchdog* watchdog_ = nullptr;
  const ClockSubscriber* clock_sub_ = nullptr;
};

}  // namespace statistics
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_STATISTICS_METRICS_EXPORTER_H_
