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

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iomanip>
#include <filesystem>
#include <iostream>
#include <map>
#include <limits>
#include <locale>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "glog/logging.h"

#include "cyber/cyber.h"
#include "cyber/node/lifecycle_node.h"
#include "cyber/node/node.h"
#include "cyber/sysmo/watchdog.h"
#include "cyber/transport/security/security_policy.h"
#include "cyber/parameter/parameter.h"
#include "cyber/parameter/parameter_client.h"
#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/shm/futex_notifier.h"
#include "cyber/transport/shm/state.h"

namespace {

using apollo::cyber::Parameter;
using apollo::cyber::ParameterClient;
using apollo::cyber::proto::ParamType;
using apollo::cyber::service_discovery::TopologyNodeSnapshot;
using apollo::cyber::service_discovery::ZenohTopologyBeacon;
using apollo::cyber::transport::HybridTransportRouter;
using apollo::cyber::transport::TransportBackendPtr;
using apollo::cyber::transport::TransportRegistry;

constexpr int kExitOk = 0;
constexpr int kExitRuntimeError = 1;
constexpr int kExitUsageError = 2;

constexpr uint64_t kDefaultTimeoutMs = 2000;
constexpr uint64_t kMaxTimeoutMs = 600000;
constexpr size_t kMaxWatchQueueDepth = 4096;

volatile std::sig_atomic_t g_stop_requested = 0;

void HandleStopSignal(int sig) {
  g_stop_requested = 1;
  apollo::cyber::OnShutdown(sig);
}

bool StopRequested() {
  return g_stop_requested != 0 || !apollo::cyber::OK();
}

void InstallSignalHandlers() {
  struct sigaction ign {};
  ign.sa_handler = SIG_IGN;
  sigemptyset(&ign.sa_mask);
  sigaction(SIGPIPE, &ign, nullptr);

  struct sigaction sa {};
  sa.sa_handler = HandleStopSignal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;  // No SA_RESTART so blocking syscalls wake promptly.
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
}

enum class ParamValueType {
  kAuto,
  kInt,
  kDouble,
  kBool,
  kString,
};

struct CliOptions {
  bool show_help = false;
  bool json_output = false;
  std::string plugin_path;
  std::string zenoh_config;
  std::string security_policy;
  std::string security_role;
  uint64_t timeout_ms = kDefaultTimeoutMs;
  bool timeout_explicit = false;
  ParamValueType param_type = ParamValueType::kAuto;
  bool type_explicit = false;
  uint64_t watch_count = 0;
  bool count_explicit = false;
  uint64_t stale_ms = 0;
  bool stale_explicit = false;
  std::string gov_endpoint;
  bool endpoint_explicit = false;
  std::string metrics_filter;
  bool filter_explicit = false;
  std::vector<std::string> positional;
};

void PrintUsage(std::ostream& os) {
  os << "CyberRT V11 Zero-DDS Diagnostic & Parameter Control CLI\n\n"
     << "Usage:\n"
     << "  cyber_v11_ctl [--json] shm check  (read-only notifier preflight)\n"
     << "  cyber_v11_ctl [options] node list\n"
     << "  cyber_v11_ctl [options] node info <node_name>\n"
     << "  cyber_v11_ctl [options] param list <node_name>\n"
     << "  cyber_v11_ctl [options] param get <node_name> <param_name>\n"
     << "  cyber_v11_ctl [options] param set <node_name> <param_name> <value>"
        " [--type auto|int|double|bool|string]\n"
     << "  cyber_v11_ctl [options] param watch <node_name> [--count N]\n"
     << "  cyber_v11_ctl [options] lifecycle get <node_name>\n"
     << "  cyber_v11_ctl [options] lifecycle set <node_name> "
        "<configure|activate|deactivate|cleanup|shutdown>\n"
     << "  cyber_v11_ctl [options] health watch [node_name] [--count N] [--stale-ms MS]\n"
     << "  cyber_v11_ctl [options] security check <role> <resource> <action> "
        "<target>\n"
     << "  cyber_v11_ctl [options] gov healthz [--endpoint <host:port>]\n"
     << "  cyber_v11_ctl [options] gov metrics [--endpoint <host:port>] "
        "[--filter <prefix>]\n"
     << "  cyber_v11_ctl [options] gov topology [--endpoint <host:port>]\n\n"
     << "Options:\n"
     << "  --plugin <path>         Path to libcyber_transport_zenoh.so "
        "(env: CYBER_ZENOH_PLUGIN_PATH)\n"
     << "  --zenoh-config <cfg>    Zenoh backend config "
        "(env: CYBER_ZENOH_CONFIG, default: mode=peer;multicast=1;shm=0)\n"
     << "  --security-policy <p>   ACL policy file path or 'inline:<spec>' "
        "(env: CYBER_SECURITY_POLICY)\n"
     << "  --role <role>           ACL caller role "
        "(env: CYBER_SECURITY_ROLE)\n"
     << "  --timeout-ms <ms>       Operation timeout in ms "
        "(1..600000; 0..600000 for param/health watch where 0 = unlimited; default "
        "2000)\n"
     << "  --type <type>           Value type for 'param set': "
        "auto|int|double|bool|string (default: auto)\n"
     << "  --count <N>             Stop 'param watch' / 'health watch' after N updates "
        "(0 = unlimited)\n"
     << "  --stale-ms <ms>         For 'health watch': mark silent seen nodes STALE after "
        "<ms> and DEAD after 2*<ms> (0 = disabled)\n"
     << "  --endpoint <host:port>  Governance HTTP endpoint for 'gov' commands "
        "(default: $CYBER_METRICS_BIND:$CYBER_METRICS_PORT or 127.0.0.1:9090)\n"
     << "  --filter <prefix>       Metric name prefix filter for 'gov metrics'\n"
     << "  --json                  Emit machine-readable JSON (NDJSON for "
        "param/health watch)\n"
     << "  -h, --help              Show this help message\n";
}

bool ParseUint64Strict(const std::string& s, uint64_t* out) {
  if (s.empty() || s[0] == '-' || s[0] == '+' ||
      std::isspace(static_cast<unsigned char>(s[0]))) {
    return false;
  }
  errno = 0;
  char* end = nullptr;
  const unsigned long long val = std::strtoull(s.c_str(), &end, 10);
  if (errno != 0 || end != s.c_str() + s.size()) {
    return false;
  }
  *out = static_cast<uint64_t>(val);
  return true;
}

bool IsDecimalIntegerToken(const std::string& s) {
  if (s.empty()) return false;
  size_t i = 0;
  if (s[0] == '+' || s[0] == '-') {
    if (s.size() == 1) return false;
    i = 1;
  }
  for (; i < s.size(); ++i) {
    if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
  }
  return true;
}

bool ParseInt64Strict(const std::string& s, int64_t* out) {
  if (!IsDecimalIntegerToken(s)) return false;
  errno = 0;
  char* end = nullptr;
  const long long val = std::strtoll(s.c_str(), &end, 10);
  if (errno != 0 || end != s.c_str() + s.size()) {
    return false;
  }
  *out = static_cast<int64_t>(val);
  return true;
}

bool ParseDoubleStrict(const std::string& s, double* out) {
  if (s.empty() || std::isspace(static_cast<unsigned char>(s[0]))) {
    return false;
  }
  // Reject C99 hexadecimal floating-point literals (e.g., 0x1p4, 0xdeadbeef).
  size_t start = (s[0] == '+' || s[0] == '-') ? 1 : 0;
  if (s.size() - start >= 2 && s[start] == '0' &&
      (s[start + 1] == 'x' || s[start + 1] == 'X')) {
    return false;
  }
  errno = 0;
  char* end = nullptr;
  const double val = std::strtod(s.c_str(), &end);
  if (errno != 0 || end != s.c_str() + s.size() || !std::isfinite(val)) {
    return false;
  }
  *out = val;
  return true;
}

std::string ToLowerAscii(const std::string& s) {
  std::string out = s;
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

bool ParseBoolStrict(const std::string& s, bool allow_numeric, bool* out) {
  const std::string lower = ToLowerAscii(s);
  if (lower == "true" || (allow_numeric && lower == "1")) {
    *out = true;
    return true;
  }
  if (lower == "false" || (allow_numeric && lower == "0")) {
    *out = false;
    return true;
  }
  return false;
}

bool ParseArgs(int argc, char** argv, CliOptions* opts, std::string* err) {
  bool end_of_flags = false;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (!end_of_flags && arg == "--") {
      end_of_flags = true;
      continue;
    }
    if (!end_of_flags && (arg == "-h" || arg == "--help")) {
      opts->show_help = true;
      return true;
    }
    if (!end_of_flags && arg == "--json") {
      opts->json_output = true;
      continue;
    }
    auto require_value = [&](const std::string& flag, std::string* dst) -> bool {
      if (i + 1 >= argc) {
        *err = "Missing value for option " + flag;
        return false;
      }
      *dst = argv[++i];
      return true;
    };
    if (!end_of_flags && arg == "--plugin") {
      if (!require_value(arg, &opts->plugin_path)) return false;
      continue;
    }
    if (!end_of_flags && arg == "--zenoh-config") {
      if (!require_value(arg, &opts->zenoh_config)) return false;
      continue;
    }
    if (!end_of_flags && arg == "--security-policy") {
      if (!require_value(arg, &opts->security_policy)) return false;
      continue;
    }
    if (!end_of_flags && arg == "--role") {
      if (!require_value(arg, &opts->security_role)) return false;
      continue;
    }
    if (!end_of_flags && arg == "--timeout-ms") {
      std::string raw;
      if (!require_value(arg, &raw)) return false;
      uint64_t val = 0;
      if (!ParseUint64Strict(raw, &val) || val > kMaxTimeoutMs) {
        *err = "Invalid --timeout-ms value (expected 0..600000): " + raw;
        return false;
      }
      opts->timeout_ms = val;
      opts->timeout_explicit = true;
      continue;
    }
    if (!end_of_flags && arg == "--count") {
      std::string raw;
      if (!require_value(arg, &raw)) return false;
      uint64_t val = 0;
      if (!ParseUint64Strict(raw, &val)) {
        *err = "Invalid --count value (expected non-negative integer): " + raw;
        return false;
      }
      opts->watch_count = val;
      opts->count_explicit = true;
      continue;
    }
    if (!end_of_flags && arg == "--stale-ms") {
      std::string raw;
      if (!require_value(arg, &raw)) return false;
      uint64_t val = 0;
      if (!ParseUint64Strict(raw, &val) || val > kMaxTimeoutMs) {
        *err = "Invalid --stale-ms value (expected 0..600000): " + raw;
        return false;
      }
      opts->stale_ms = val;
      opts->stale_explicit = true;
      continue;
    }
    if (!end_of_flags && arg == "--endpoint") {
      if (!require_value(arg, &opts->gov_endpoint)) return false;
      opts->endpoint_explicit = true;
      continue;
    }
    if (!end_of_flags && arg == "--filter") {
      if (!require_value(arg, &opts->metrics_filter)) return false;
      opts->filter_explicit = true;
      continue;
    }
    if (!end_of_flags && arg == "--type") {
      std::string raw;
      if (!require_value(arg, &raw)) return false;
      const std::string lower = ToLowerAscii(raw);
      if (lower == "auto") {
        opts->param_type = ParamValueType::kAuto;
      } else if (lower == "int") {
        opts->param_type = ParamValueType::kInt;
      } else if (lower == "double") {
        opts->param_type = ParamValueType::kDouble;
      } else if (lower == "bool") {
        opts->param_type = ParamValueType::kBool;
      } else if (lower == "string") {
        opts->param_type = ParamValueType::kString;
      } else {
        *err = "Invalid --type value (expected auto|int|double|bool|string): " +
               raw;
        return false;
      }
      opts->type_explicit = true;
      continue;
    }
    if (!end_of_flags && arg.size() > 1 && arg[0] == '-') {
      // Allow negative numeric literals (e.g., -42, -.5) as the <value>
      // argument of `param set`; arbitrary dash-prefixed strings require `--`.
      const bool looks_like_negative_number =
          std::isdigit(static_cast<unsigned char>(arg[1])) || arg[1] == '.';
      const bool is_param_set_value = opts->positional.size() == 4 &&
                                      opts->positional[0] == "param" &&
                                      opts->positional[1] == "set";
      if (!(is_param_set_value && looks_like_negative_number)) {
        *err = "Unknown option: " + arg;
        return false;
      }
    }
    opts->positional.push_back(arg);
  }
  return true;
}

std::string SanitizeTextField(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7f) {
      out.push_back('?');
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

// RFC 8259 compliant JSON string encoder with strict UTF-8 validation.
// Invalid UTF-8 byte sequences are replaced with U+FFFD (\ufffd).
std::string JsonEscape(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  const auto* data = reinterpret_cast<const uint8_t*>(s.data());
  const size_t n = s.size();
  size_t i = 0;
  while (i < n) {
    const uint8_t c = data[i];
    if (c < 0x80) {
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
          if (c < 0x20) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x",
                          static_cast<unsigned>(c));
            out += buf;
          } else {
            out.push_back(static_cast<char>(c));
          }
          break;
      }
      ++i;
      continue;
    }

    // Validate multi-byte UTF-8 sequence.
    if ((c & 0xE0) == 0xC0) {
      if (i + 1 < n && (data[i + 1] & 0xC0) == 0x80) {
        const uint32_t cp = ((c & 0x1Fu) << 6) | (data[i + 1] & 0x3Fu);
        if (cp >= 0x80) {
          out.append(reinterpret_cast<const char*>(data + i), 2);
          i += 2;
          continue;
        }
      }
    } else if ((c & 0xF0) == 0xE0) {
      if (i + 2 < n && (data[i + 1] & 0xC0) == 0x80 &&
          (data[i + 2] & 0xC0) == 0x80) {
        const uint32_t cp = ((c & 0x0Fu) << 12) |
                            ((data[i + 1] & 0x3Fu) << 6) |
                            (data[i + 2] & 0x3Fu);
        if (cp >= 0x800 && !(cp >= 0xD800 && cp <= 0xDFFF)) {
          out.append(reinterpret_cast<const char*>(data + i), 3);
          i += 3;
          continue;
        }
      }
    } else if ((c & 0xF8) == 0xF0) {
      if (i + 3 < n && (data[i + 1] & 0xC0) == 0x80 &&
          (data[i + 2] & 0xC0) == 0x80 && (data[i + 3] & 0xC0) == 0x80) {
        const uint32_t cp = ((c & 0x07u) << 18) |
                            ((data[i + 1] & 0x3Fu) << 12) |
                            ((data[i + 2] & 0x3Fu) << 6) |
                            (data[i + 3] & 0x3Fu);
        if (cp >= 0x10000 && cp <= 0x10FFFF) {
          out.append(reinterpret_cast<const char*>(data + i), 4);
          i += 4;
          continue;
        }
      }
    }
    out += "\\ufffd";
    ++i;
  }
  out.push_back('"');
  return out;
}

// Do not initialize CyberRT here. Creating a missing notifier would change
// the result of the check and hide the deployment's actual starting state.
int CheckShm(bool json) {
  using Notifier = apollo::cyber::transport::FutexNotifier;
  const auto version = Notifier::ConfiguredVersion();
  const auto name = Notifier::DefaultShmName();
  if (!Notifier::ValidConfiguration(name, version)) {
    std::cerr << "Invalid CYBER_FUTEX_NOTIFIER_VERSION or reserved SHM name\n";
    return kExitUsageError;
  }
  std::string status = "absent";
  const int fd = shm_open(name.c_str(), O_RDONLY | O_CLOEXEC, 0);
  if (fd >= 0) {
    struct stat st {};
    uint32_t header[2]{};
    const bool matches =
        fstat(fd, &st) == 0 &&
        st.st_size == static_cast<off_t>(Notifier::ShmSize(version)) &&
        pread(fd, header, sizeof(header), 0) == sizeof(header) &&
        header[0] == Notifier::kMagic && header[1] == version;
    close(fd);
    status = matches ? "compatible" : "incompatible";
  } else if (errno != ENOENT) {
    status = "unreadable";
  }

  // Separate custom namespaces may legitimately run different protocols.
  std::string conflict;
  if (name == Notifier::VersionedShmName(version)) {
    const auto other = Notifier::VersionedShmName(
        version == Notifier::kVersion ? Notifier::kLegacyVersion
                                      : Notifier::kVersion);
    const int sibling = shm_open(other.c_str(), O_RDONLY | O_CLOEXEC, 0);
    if (sibling >= 0 || errno != ENOENT) conflict = other;
    if (sibling >= 0) close(sibling);
  }
  // Read-only preflight scan of existing POSIX SHM data segments (/dev/shm/cyber_shm_*).
  using ShmState = apollo::cyber::transport::State;
  size_t data_segments_checked = 0;
  std::vector<std::string> incompatible_data_segments;
  std::error_code ec;
  const std::filesystem::path shm_dir("/dev/shm");
  if (std::filesystem::exists(shm_dir, ec) && !ec) {
    for (const auto& entry : std::filesystem::directory_iterator(shm_dir, ec)) {
      if (ec) break;
      const std::string fname = entry.path().filename().string();
      if (fname.rfind("cyber_shm_", 0) != 0) continue;
      ++data_segments_checked;
      const int dfd = open(entry.path().c_str(), O_RDONLY | O_CLOEXEC);
      if (dfd < 0) {
        if (errno != ENOENT) {
          incompatible_data_segments.push_back("/" + fname + " (unreadable)");
        }
        continue;
      }
      struct stat dst {};
      alignas(ShmState) char raw_state[sizeof(ShmState)]{};
      std::string reason;
      const bool valid =
          fstat(dfd, &dst) == 0 &&
          dst.st_size >= static_cast<off_t>(sizeof(ShmState)) &&
          pread(dfd, raw_state, sizeof(raw_state), 0) ==
              static_cast<ssize_t>(sizeof(raw_state)) &&
          ShmState::ValidateRawHeader(raw_state, sizeof(raw_state), &reason);
      close(dfd);
      if (!valid) {
        incompatible_data_segments.push_back(
            "/" + fname + (reason.empty() ? " (invalid)" : " (" + reason + ")"));
      }
    }
  }
  std::sort(incompatible_data_segments.begin(), incompatible_data_segments.end());

  const bool ok = conflict.empty() &&
                  incompatible_data_segments.empty() &&
                  (status == "absent" || status == "compatible");
  if (json) {
    std::cout << "{\"name\":" << JsonEscape(name) << ",\"version\":" << version
              << ",\"status\":" << JsonEscape(status)
              << ",\"other_protocol\":" << JsonEscape(conflict)
              << ",\"data_segments_checked\":" << data_segments_checked
              << ",\"incompatible_data_segments\":[";
    for (size_t i = 0; i < incompatible_data_segments.size(); ++i) {
      if (i > 0) std::cout << ",";
      std::cout << JsonEscape(incompatible_data_segments[i]);
    }
    std::cout << "],\"ok\":" << (ok ? "true" : "false") << "}\n";
  } else {
    std::cout << name << " v" << version << " " << status
              << " (data_segments_checked=" << data_segments_checked
              << ", incompatible=" << incompatible_data_segments.size() << ")\n";
    for (const auto& bad : incompatible_data_segments) {
      std::cerr << "Incompatible SHM data segment: " << bad << "\n";
    }
  }
  if (!conflict.empty()) {
    std::cerr << "Another protocol object may be active or stale: " << conflict
              << ". Check all endpoints before starting. For v3 migration set "
                 "CYBER_FUTEX_NOTIFIER_VERSION=3 on upgraded processes.\n";
  }
  return ok ? kExitOk : kExitRuntimeError;
}

std::string FormatDoubleJson(double v) {
  if (!std::isfinite(v)) return "null";
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << std::setprecision(17) << v;
  return oss.str();
}

std::string FormatStringArrayJson(const std::vector<std::string>& items) {
  std::vector<std::string> sorted = items;
  std::sort(sorted.begin(), sorted.end());
  std::string out = "[";
  for (size_t i = 0; i < sorted.size(); ++i) {
    if (i > 0) out += ',';
    out += JsonEscape(sorted[i]);
  }
  out += ']';
  return out;
}

std::string FormatTopologyNodeJson(const TopologyNodeSnapshot& snap) {
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << "{\"node_name\":" << JsonEscape(snap.node_name)
      << ",\"host_name\":" << JsonEscape(snap.host_name)
      << ",\"pid\":" << snap.pid
      << ",\"timestamp_ns\":" << snap.timestamp_ns
      << ",\"writers\":" << FormatStringArrayJson(snap.writers)
      << ",\"readers\":" << FormatStringArrayJson(snap.readers)
      << ",\"services\":" << FormatStringArrayJson(snap.services)
      << ",\"clients\":" << FormatStringArrayJson(snap.clients)
      << ",\"channel_backends\":{";
  std::vector<std::pair<std::string, std::string>> backends(
      snap.channel_backends.begin(), snap.channel_backends.end());
  std::sort(backends.begin(), backends.end());
  for (size_t i = 0; i < backends.size(); ++i) {
    if (i > 0) oss << ',';
    oss << JsonEscape(backends[i].first) << ':'
        << JsonEscape(backends[i].second);
  }
  oss << "}}";
  return oss.str();
}

std::string ParamTypeLabel(const Parameter& p) {
  switch (p.Type()) {
    case ParamType::BOOL:
      return "BOOL";
    case ParamType::INT:
      return "INT";
    case ParamType::DOUBLE:
      return "DOUBLE";
    case ParamType::STRING:
      return "STRING";
    case ParamType::PROTOBUF:
      return p.TypeName().empty() ? "PROTOBUF" : p.TypeName();
    default:
      return "NOT_SET";
  }
}

std::string FormatParamValueText(const Parameter& p) {
  switch (p.Type()) {
    case ParamType::BOOL:
      return p.AsBool() ? "true" : "false";
    case ParamType::INT:
      return std::to_string(p.AsInt64());
    case ParamType::DOUBLE: {
      std::ostringstream oss;
      oss.imbue(std::locale::classic());
      oss << std::setprecision(15) << p.AsDouble();
      return oss.str();
    }
    case ParamType::STRING:
      return p.AsString();
    case ParamType::PROTOBUF:
      return "<protobuf:" + p.TypeName() + " (" +
             std::to_string(p.AsString().size()) + " bytes)>";
    default:
      return "<not_set>";
  }
}

std::string FormatParamValueJson(const Parameter& p) {
  switch (p.Type()) {
    case ParamType::BOOL:
      return p.AsBool() ? "true" : "false";
    case ParamType::INT:
      return std::to_string(p.AsInt64());
    case ParamType::DOUBLE:
      return FormatDoubleJson(p.AsDouble());
    case ParamType::STRING:
      return JsonEscape(p.AsString());
    case ParamType::PROTOBUF:
      return JsonEscape("<protobuf:" + p.TypeName() + ">");
    default:
      return "null";
  }
}

std::string FormatParamObjectJson(const Parameter& p,
                                  const std::string& node_name = "") {
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << '{';
  if (!node_name.empty()) {
    oss << "\"node\":" << JsonEscape(node_name) << ',';
  }
  oss << "\"name\":" << JsonEscape(p.Name())
      << ",\"type\":" << JsonEscape(ParamTypeLabel(p))
      << ",\"value\":" << FormatParamValueJson(p) << '}';
  return oss.str();
}

void PrintTopologyNodeText(const TopologyNodeSnapshot& snap) {
  std::cout << "Node: " << snap.node_name << "\n"
            << "  Host:      " << snap.host_name << "\n"
            << "  PID:       " << snap.pid << "\n"
            << "  Timestamp: " << snap.timestamp_ns << "\n";
  auto print_vec = [](const char* label, std::vector<std::string> items) {
    std::sort(items.begin(), items.end());
    std::cout << "  " << label << " (" << items.size() << "):";
    if (items.empty()) {
      std::cout << " (none)\n";
      return;
    }
    std::cout << "\n";
    for (const auto& item : items) {
      std::cout << "    - " << item << "\n";
    }
  };
  print_vec("Writers", snap.writers);
  print_vec("Readers", snap.readers);
  print_vec("Services", snap.services);
  print_vec("Clients", snap.clients);

  std::vector<std::pair<std::string, std::string>> backends(
      snap.channel_backends.begin(), snap.channel_backends.end());
  std::sort(backends.begin(), backends.end());
  std::cout << "  Backends (" << backends.size() << "):";
  if (backends.empty()) {
    std::cout << " (none)\n";
  } else {
    std::cout << "\n";
    for (const auto& kv : backends) {
      std::cout << "    - " << kv.first << " => " << kv.second << "\n";
    }
  }
}

bool BuildParameterFromCli(const std::string& name, const std::string& raw_val,
                           ParamValueType type, Parameter* out,
                           std::string* err) {
  switch (type) {
    case ParamValueType::kBool: {
      bool b = false;
      if (!ParseBoolStrict(raw_val, /*allow_numeric=*/true, &b)) {
        *err = "Invalid bool value: " + raw_val;
        return false;
      }
      *out = Parameter(name, b);
      return true;
    }
    case ParamValueType::kInt: {
      int64_t v = 0;
      if (!ParseInt64Strict(raw_val, &v)) {
        *err = "Invalid int64 value: " + raw_val;
        return false;
      }
      *out = Parameter(name, v);
      return true;
    }
    case ParamValueType::kDouble: {
      double d = 0.0;
      if (!ParseDoubleStrict(raw_val, &d)) {
        *err = "Invalid finite double value: " + raw_val;
        return false;
      }
      *out = Parameter(name, d);
      return true;
    }
    case ParamValueType::kString:
      *out = Parameter(name, raw_val);
      return true;
    case ParamValueType::kAuto: {
      bool b = false;
      if (ParseBoolStrict(raw_val, /*allow_numeric=*/false, &b)) {
        *out = Parameter(name, b);
        return true;
      }
      if (IsDecimalIntegerToken(raw_val)) {
        int64_t iv = 0;
        if (ParseInt64Strict(raw_val, &iv)) {
          *out = Parameter(name, iv);
          return true;
        }
        // Integer overflowing int64_t stays STRING to avoid silent double loss.
        *out = Parameter(name, raw_val);
        return true;
      }
      double dv = 0.0;
      if (ParseDoubleStrict(raw_val, &dv)) {
        *out = Parameter(name, dv);
        return true;
      }
      *out = Parameter(name, raw_val);
      return true;
    }
  }
  return false;
}

class RuntimeSession {
 public:
  RuntimeSession() = default;
  ~RuntimeSession() { Shutdown(); }

  RuntimeSession(const RuntimeSession&) = delete;
  RuntimeSession& operator=(const RuntimeSession&) = delete;

  bool Init(const CliOptions& opts, std::string* err) {
    // Keep stdout strictly clean for CLI / --json output.
    FLAGS_minloglevel = google::GLOG_FATAL;
    FLAGS_logtostderr = true;
    FLAGS_alsologtostderr = false;

    if (!apollo::cyber::Init("cyber_v11_ctl")) {
      *err = "Failed to initialize CyberRT runtime";
      return false;
    }
    cyber_inited_ = true;
    InstallSignalHandlers();

    std::string plugin_path = opts.plugin_path;
    if (plugin_path.empty()) {
      const char* env_plugin = std::getenv("CYBER_ZENOH_PLUGIN_PATH");
      if (env_plugin != nullptr && env_plugin[0] != '\0') {
        plugin_path = env_plugin;
      } else {
        std::error_code ec;
        const auto exe_path =
            std::filesystem::read_symlink("/proc/self/exe", ec);
        if (!ec && !exe_path.empty()) {
          const auto bin_dir = exe_path.parent_path();
          const std::vector<std::filesystem::path> candidates = {
              bin_dir / "libcyber_transport_zenoh.so",
              bin_dir / "plugins" / "transport_zenoh" /
                  "libcyber_transport_zenoh.so",
              bin_dir.parent_path() / "lib" / "cyber" / "plugins" /
                  "libcyber_transport_zenoh.so",
              bin_dir.parent_path() / "lib64" / "cyber" / "plugins" /
                  "libcyber_transport_zenoh.so",
              bin_dir.parent_path() / "lib" / "libcyber_transport_zenoh.so",
              bin_dir.parent_path() / "lib64" / "libcyber_transport_zenoh.so",
              bin_dir.parent_path() / "plugins" /
                  "libcyber_transport_zenoh.so",
          };
          for (const auto& c : candidates) {
            std::error_code fec;
            if (std::filesystem::is_regular_file(c, fec) && !fec) {
              plugin_path = c.string();
              break;
            }
          }
        }
        if (plugin_path.empty()) {
          plugin_path = "libcyber_transport_zenoh.so";
        }
      }
    }

    std::string cfg = opts.zenoh_config;
    if (cfg.empty()) {
      const char* env_cfg = std::getenv("CYBER_ZENOH_CONFIG");
      if (env_cfg != nullptr && env_cfg[0] != '\0') {
        cfg = env_cfg;
      } else {
        cfg = "mode=peer;multicast=1;shm=0";
      }
    }

    auto* router = HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("local");
    auto* registry = TransportRegistry::Instance();
    registry->UnloadAllPlugins();

    std::string loaded_name;
    if (!registry->LoadPlugin(plugin_path, &loaded_name)) {
      *err = "Failed to load Zenoh transport plugin: " + plugin_path;
      return false;
    }
    backend_ = registry->GetBackend(loaded_name);
    if (!backend_) {
      *err = "Loaded plugin did not register backend: " + loaded_name;
      return false;
    }
    if (!backend_->Init(cfg)) {
      *err = "Failed to initialize Zenoh backend with config: " + cfg;
      backend_.reset();
      return false;
    }
    router->SetDefaultBackend(loaded_name);

    const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                            std::chrono::steady_clock::now().time_since_epoch())
                            .count();
    inspector_name_ = "cyber_v11_ctl_" + std::to_string(getpid()) + "_" +
                      std::to_string(static_cast<uint64_t>(now_ns) & 0xFFFFFu);
    return true;
  }

  void Shutdown() {
    // Tear down CyberRT runtime (tasks, timers, scheduler, transport) BEFORE
    // unloading the active transport backend plugin to avoid shutdown races.
    backend_.reset();
    if (cyber_inited_) {
      apollo::cyber::Clear();
      cyber_inited_ = false;
    }
    auto* router = HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("local");
    TransportRegistry::Instance()->UnloadAllPlugins();
  }

  TransportBackendPtr backend() const { return backend_; }
  const std::string& inspector_name() const { return inspector_name_; }

 private:
  bool cyber_inited_ = false;
  TransportBackendPtr backend_;
  std::string inspector_name_;
};

TopologyNodeSnapshot MakeInspectorSnapshot(const std::string& name) {
  TopologyNodeSnapshot snap;
  snap.node_name = name;
  char host_buf[256] = {};
  if (gethostname(host_buf, sizeof(host_buf) - 1) == 0) {
    snap.host_name = host_buf;
  }
  snap.pid = static_cast<int32_t>(getpid());
  return snap;
}

void SleepClamped(std::chrono::steady_clock::time_point deadline,
                  std::chrono::milliseconds step) {
  const auto now = std::chrono::steady_clock::now();
  if (now >= deadline) return;
  const auto rem =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
  if (rem.count() <= 0) return;
  std::this_thread::sleep_for(std::min(step, rem));
}

int CmdNodeList(const RuntimeSession& session, const CliOptions& opts) {
  const uint64_t timeout_ms = opts.timeout_ms;
  ZenohTopologyBeacon beacon;
  if (!beacon.Start(session.backend(),
                    MakeInspectorSnapshot(session.inspector_name()))) {
    std::cerr << "Error: failed to start ZenohTopologyBeacon\n";
    return kExitRuntimeError;
  }

  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  const auto poll_step = std::chrono::milliseconds(
      std::max<uint64_t>(50, std::min<uint64_t>(200, timeout_ms / 3)));

  while (!StopRequested()) {
    (void)beacon.RequestRefresh();
    if (std::chrono::steady_clock::now() >= deadline) break;
    SleepClamped(deadline, poll_step);
  }

  auto nodes = beacon.ListNodes();
  beacon.Stop();

  if (StopRequested()) {
    std::cerr << "Error: interrupted\n";
    return kExitRuntimeError;
  }

  nodes.erase(std::remove_if(nodes.begin(), nodes.end(),
                             [&](const TopologyNodeSnapshot& n) {
                               return n.node_name == session.inspector_name();
                             }),
              nodes.end());
  std::sort(nodes.begin(), nodes.end(),
            [](const TopologyNodeSnapshot& a, const TopologyNodeSnapshot& b) {
              return a.node_name < b.node_name;
            });

  if (opts.json_output) {
    std::cout << "{\"nodes\":[";
    for (size_t i = 0; i < nodes.size(); ++i) {
      if (i > 0) std::cout << ',';
      std::cout << FormatTopologyNodeJson(nodes[i]);
    }
    std::cout << "]}\n";
    return kExitOk;
  }

  if (nodes.empty()) {
    std::cout << "(no nodes discovered)\n";
    return kExitOk;
  }

  std::cout << std::left << std::setw(28) << "NODE" << std::setw(18) << "HOST"
            << std::setw(8) << "PID" << std::setw(9) << "WRITERS"
            << std::setw(9) << "READERS" << std::setw(10) << "SERVICES"
            << "CLIENTS\n";
  for (const auto& n : nodes) {
    std::cout << std::left << std::setw(28) << n.node_name << std::setw(18)
              << n.host_name << std::setw(8) << n.pid << std::setw(9)
              << n.writers.size() << std::setw(9) << n.readers.size()
              << std::setw(10) << n.services.size() << n.clients.size() << "\n";
  }
  return kExitOk;
}

int CmdNodeInfo(const RuntimeSession& session, const CliOptions& opts,
                const std::string& target_node) {
  const uint64_t timeout_ms = opts.timeout_ms;
  ZenohTopologyBeacon beacon;
  if (!beacon.Start(session.backend(),
                    MakeInspectorSnapshot(session.inspector_name()))) {
    std::cerr << "Error: failed to start ZenohTopologyBeacon\n";
    return kExitRuntimeError;
  }

  TopologyNodeSnapshot snap;
  bool found = false;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

  while (!StopRequested()) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) break;
    const auto remaining_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count();
    const uint64_t attempt_ms = static_cast<uint64_t>(
        std::max<int64_t>(1, std::min<int64_t>(remaining_ms, 500)));
    if (beacon.QueryNode(target_node, attempt_ms, &snap)) {
      found = true;
      break;
    }
    SleepClamped(deadline, std::chrono::milliseconds(50));
  }
  beacon.Stop();

  if (!found) {
    std::cerr << "Error: node '" << target_node << "' not found within "
              << timeout_ms << " ms\n";
    return kExitRuntimeError;
  }

  if (opts.json_output) {
    std::cout << FormatTopologyNodeJson(snap) << "\n";
  } else {
    PrintTopologyNodeText(snap);
  }
  return kExitOk;
}

template <typename RpcFn>
bool RetryIdempotentUntilDeadline(
    std::chrono::steady_clock::time_point deadline, RpcFn&& fn) {
  while (!StopRequested()) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) break;
    const auto remaining_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count();
    const uint64_t attempt_ms = static_cast<uint64_t>(
        std::max<int64_t>(1, std::min<int64_t>(remaining_ms, 500)));
    if (fn(attempt_ms)) {
      return true;
    }
    SleepClamped(deadline, std::chrono::milliseconds(50));
  }
  return false;
}

int CmdParamList(const RuntimeSession& session, const CliOptions& opts,
                 const std::string& target_node) {
  std::shared_ptr<apollo::cyber::Node> node =
      apollo::cyber::CreateNode(session.inspector_name());
  if (!node) {
    std::cerr << "Error: failed to create inspector node\n";
    return kExitRuntimeError;
  }
  ParameterClient client(node, target_node);
  if (!client.IsReady()) {
    std::cerr << "Error: ParameterClient is not ready for node '" << target_node
              << "'\n";
    return kExitRuntimeError;
  }

  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(opts.timeout_ms);
  std::vector<Parameter> params;
  const bool ok =
      RetryIdempotentUntilDeadline(deadline, [&](uint64_t attempt_ms) {
        params.clear();
        return client.ListParametersMs(&params, attempt_ms);
      });
  if (!ok) {
    std::cerr << "Error: failed to list parameters on node '" << target_node
              << "' within " << opts.timeout_ms << " ms\n";
    return kExitRuntimeError;
  }

  std::vector<const Parameter*> sorted;
  sorted.reserve(params.size());
  for (const auto& p : params) sorted.push_back(&p);
  std::sort(sorted.begin(), sorted.end(),
            [](const Parameter* a, const Parameter* b) {
              return a->Name() < b->Name();
            });

  if (opts.json_output) {
    std::cout << "{\"node\":" << JsonEscape(target_node) << ",\"parameters\":[";
    for (size_t i = 0; i < sorted.size(); ++i) {
      if (i > 0) std::cout << ',';
      std::cout << FormatParamObjectJson(*sorted[i]);
    }
    std::cout << "]}\n";
    return kExitOk;
  }

  if (sorted.empty()) {
    std::cout << "(no parameters)\n";
    return kExitOk;
  }
  for (const Parameter* p : sorted) {
    std::cout << p->Name() << " (" << ParamTypeLabel(*p)
              << ") = " << FormatParamValueText(*p) << "\n";
  }
  return kExitOk;
}

int CmdParamGet(const RuntimeSession& session, const CliOptions& opts,
                const std::string& target_node, const std::string& param_name) {
  std::shared_ptr<apollo::cyber::Node> node =
      apollo::cyber::CreateNode(session.inspector_name());
  if (!node) {
    std::cerr << "Error: failed to create inspector node\n";
    return kExitRuntimeError;
  }
  ParameterClient client(node, target_node);
  if (!client.IsReady()) {
    std::cerr << "Error: ParameterClient is not ready for node '" << target_node
              << "'\n";
    return kExitRuntimeError;
  }

  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(opts.timeout_ms);

  // Wait for peer queryable route propagation via idempotent ListParametersMs
  // so a missing parameter fails fast with "not found" instead of retrying.
  std::vector<Parameter> probe_params;
  const bool reachable =
      RetryIdempotentUntilDeadline(deadline, [&](uint64_t attempt_ms) {
        probe_params.clear();
        return client.ListParametersMs(&probe_params, attempt_ms);
      });
  if (!reachable) {
    std::cerr << "Error: node '" << target_node << "' unreachable within "
              << opts.timeout_ms << " ms\n";
    return kExitRuntimeError;
  }

  const auto now = std::chrono::steady_clock::now();
  const auto rem_ms = std::max<int64_t>(
      1, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
             .count());
  Parameter param;
  if (!client.GetParameterMs(param_name, &param,
                             static_cast<uint64_t>(rem_ms))) {
    std::cerr << "Error: parameter '" << param_name << "' not found on node '"
              << target_node << "'\n";
    return kExitRuntimeError;
  }

  if (opts.json_output) {
    std::cout << FormatParamObjectJson(param, target_node) << "\n";
  } else {
    std::cout << param.Name() << " (" << ParamTypeLabel(param)
              << ") = " << FormatParamValueText(param) << "\n";
  }
  return kExitOk;
}

int CmdParamSet(const RuntimeSession& session, const CliOptions& opts,
                const std::string& target_node, const std::string& param_name,
                const Parameter& param) {
  std::shared_ptr<apollo::cyber::Node> node =
      apollo::cyber::CreateNode(session.inspector_name());
  if (!node) {
    std::cerr << "Error: failed to create inspector node\n";
    return kExitRuntimeError;
  }
  ParameterClient client(node, target_node);
  if (!client.IsReady()) {
    std::cerr << "Error: ParameterClient is not ready for node '" << target_node
              << "'\n";
    return kExitRuntimeError;
  }

  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(opts.timeout_ms);

  // Establish Zenoh peer/queryable route using read-only ListParametersMs
  // before issuing a single non-retried mutating SetParameterMs RPC.
  std::vector<Parameter> probe_params;
  const bool reachable =
      RetryIdempotentUntilDeadline(deadline, [&](uint64_t attempt_ms) {
        probe_params.clear();
        return client.ListParametersMs(&probe_params, attempt_ms);
      });
  if (!reachable) {
    std::cerr << "Error: node '" << target_node << "' unreachable within "
              << opts.timeout_ms << " ms\n";
    return kExitRuntimeError;
  }

  const auto now = std::chrono::steady_clock::now();
  const auto rem_ms = std::max<int64_t>(
      1, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
             .count());
  if (!client.SetParameterMs(param, static_cast<uint64_t>(rem_ms))) {
    std::cerr << "Error: failed to set parameter '" << param_name
              << "' on node '" << target_node << "'\n";
    return kExitRuntimeError;
  }

  if (opts.json_output) {
    std::cout << "{\"ok\":true,\"node\":" << JsonEscape(target_node)
              << ",\"name\":" << JsonEscape(param.Name())
              << ",\"type\":" << JsonEscape(ParamTypeLabel(param))
              << ",\"value\":" << FormatParamValueJson(param) << "}\n";
  } else {
    std::cout << "OK " << target_node << "/" << param.Name() << " = "
              << FormatParamValueText(param) << " (" << ParamTypeLabel(param)
              << ")\n";
  }
  return kExitOk;
}

int CmdParamWatch(const RuntimeSession& session, const CliOptions& opts,
                  const std::string& target_node) {
  std::shared_ptr<apollo::cyber::Node> node =
      apollo::cyber::CreateNode(session.inspector_name());
  if (!node) {
    std::cerr << "Error: failed to create inspector node\n";
    return kExitRuntimeError;
  }
  ParameterClient client(node, target_node);
  if (!client.IsReady()) {
    std::cerr << "Error: ParameterClient is not ready for node '" << target_node
              << "'\n";
    return kExitRuntimeError;
  }

  struct WatchState {
    std::mutex mtx;
    std::condition_variable cv;
    std::deque<apollo::cyber::proto::Param> queue;
    std::atomic<uint64_t> dropped{0};
  };
  auto state = std::make_shared<WatchState>();

  const bool watch_ok =
      client.WatchParameters([state](const Parameter& p) {
        {
          std::lock_guard<std::mutex> lk(state->mtx);
          if (state->queue.size() >= kMaxWatchQueueDepth) {
            state->queue.pop_front();
            state->dropped.fetch_add(1, std::memory_order_relaxed);
          }
          state->queue.push_back(p.ToProtoParam());
        }
        state->cv.notify_one();
      });
  if (!watch_ok) {
    std::cerr << "Error: failed to watch parameters on node '" << target_node
              << "'\n";
    return kExitRuntimeError;
  }

  struct WatchGuard {
    ParameterClient* c;
    ~WatchGuard() {
      if (c) c->StopWatching();
    }
  } watch_guard{&client};

  const bool has_timeout = opts.timeout_explicit && opts.timeout_ms > 0;
  const auto deadline =
      has_timeout
          ? (std::chrono::steady_clock::now() +
             std::chrono::milliseconds(opts.timeout_ms))
          : std::chrono::steady_clock::time_point::max();

  uint64_t received = 0;
  bool stdout_broken = false;
  while (!StopRequested()) {
    if (opts.watch_count > 0 && received >= opts.watch_count) {
      break;
    }
    const auto now = std::chrono::steady_clock::now();
    if (has_timeout && now >= deadline) {
      break;
    }

    Parameter item;
    bool got = false;
    {
      std::unique_lock<std::mutex> lk(state->mtx);
      if (state->queue.empty()) {
        const auto next_wake =
            has_timeout ? std::min(deadline, now + std::chrono::milliseconds(50))
                        : (now + std::chrono::milliseconds(50));
        state->cv.wait_until(lk, next_wake,
                             [&]() { return !state->queue.empty(); });
      }
      if (!state->queue.empty()) {
        item.FromProtoParam(state->queue.front());
        state->queue.pop_front();
        got = true;
      }
    }

    if (got) {
      ++received;
      if (opts.json_output) {
        std::cout << FormatParamObjectJson(item, target_node) << "\n"
                  << std::flush;
      } else {
        std::cout << target_node << "/" << item.Name() << " ("
                  << ParamTypeLabel(item)
                  << ") = " << FormatParamValueText(item) << "\n"
                  << std::flush;
      }
      if (!std::cout.good()) {
        stdout_broken = true;
        break;
      }
    }
  }

  if (watch_guard.c) {
    watch_guard.c->StopWatching();
    watch_guard.c = nullptr;
  }
  const uint64_t dropped_count = state->dropped.load(std::memory_order_relaxed);
  if (dropped_count > 0) {
    std::cerr << "Warning: dropped " << dropped_count
              << " parameter update(s) due to queue overflow\n";
  }
  if (stdout_broken) {
    return kExitRuntimeError;
  }
  if (opts.watch_count > 0 && received < opts.watch_count) {
    std::cerr << "Error: received " << received << " of " << opts.watch_count
              << " expected parameter update(s)\n";
    return kExitRuntimeError;
  }
  return kExitOk;
}


bool ParseLifecycleTransitionCli(const std::string& raw,
                               apollo::cyber::LifecycleTransition* out) {
  const std::string low = ToLowerAscii(raw);
  if (low == "configure") {
    *out = apollo::cyber::LifecycleTransition::kConfigure;
    return true;
  }
  if (low == "activate") {
    *out = apollo::cyber::LifecycleTransition::kActivate;
    return true;
  }
  if (low == "deactivate") {
    *out = apollo::cyber::LifecycleTransition::kDeactivate;
    return true;
  }
  if (low == "cleanup") {
    *out = apollo::cyber::LifecycleTransition::kCleanup;
    return true;
  }
  if (low == "shutdown") {
    *out = apollo::cyber::LifecycleTransition::kShutdown;
    return true;
  }
  return false;
}

bool ParseSecurityResourceCli(
    const std::string& raw,
    apollo::cyber::transport::security::ResourceType* out) {
  using apollo::cyber::transport::security::ResourceType;
  const std::string low = ToLowerAscii(raw);
  if (low == "topic") {
    *out = ResourceType::kTopic;
    return true;
  }
  if (low == "rpc" || low == "service") {
    *out = ResourceType::kRpc;
    return true;
  }
  if (low == "param" || low == "parameter") {
    *out = ResourceType::kParam;
    return true;
  }
  if (low == "*" || low == "any") {
    *out = ResourceType::kAny;
    return true;
  }
  return false;
}

bool ParseSecurityActionCli(
    const std::string& raw,
    apollo::cyber::transport::security::AccessAction* out) {
  using apollo::cyber::transport::security::AccessAction;
  const std::string low = ToLowerAscii(raw);
  if (low == "pub" || low == "publish") {
    *out = AccessAction::kPublish;
    return true;
  }
  if (low == "sub" || low == "subscribe") {
    *out = AccessAction::kSubscribe;
    return true;
  }
  if (low == "call") {
    *out = AccessAction::kCall;
    return true;
  }
  if (low == "serve") {
    *out = AccessAction::kServe;
    return true;
  }
  if (low == "read" || low == "get") {
    *out = AccessAction::kRead;
    return true;
  }
  if (low == "write" || low == "set") {
    *out = AccessAction::kWrite;
    return true;
  }
  if (low == "*" || low == "any") {
    *out = AccessAction::kAny;
    return true;
  }
  return false;
}

int CmdSecurityCheck(
    const CliOptions& opts, const std::string& role,
    const std::string& resource_str,
    apollo::cyber::transport::security::ResourceType resource,
    const std::string& action_str,
    apollo::cyber::transport::security::AccessAction action,
    const std::string& target) {
  auto pol = HybridTransportRouter::Global()->GetSecurityPolicy();
  if (!pol) {
    std::cerr << "Error: 'security check' requires --security-policy or "
                 "CYBER_SECURITY_POLICY\n";
    return kExitUsageError;
  }
  if (!role.empty() && !opts.security_role.empty() &&
      role != opts.security_role) {
    std::cerr << "Error: conflicting positional role '" << role
              << "' and --role '" << opts.security_role << "'\n";
    return kExitUsageError;
  }
  std::string query_role = role;
  if (query_role.empty() && !opts.security_role.empty()) {
    query_role = opts.security_role;
  }
  if (query_role.empty()) {
    if (const char* env_role = std::getenv("CYBER_SECURITY_ROLE");
        env_role && env_role[0] != '\0') {
      query_role = env_role;
    }
  }
  const std::string eff_role =
      query_role.empty() ? pol->DefaultRole() : query_role;
  const bool enforced = pol->IsEnforced();
  const bool allowed = pol->Authorize(query_role, resource, action, target);

  if (opts.json_output) {
    std::cout << "{\"allowed\":" << (allowed ? "true" : "false")
              << ",\"enforced\":" << (enforced ? "true" : "false")
              << ",\"role\":" << JsonEscape(eff_role)
              << ",\"resource\":" << JsonEscape(resource_str)
              << ",\"action\":" << JsonEscape(action_str)
              << ",\"target\":" << JsonEscape(target) << "}\n";
  } else {
    std::cout << (allowed ? "ALLOW" : "DENY")
              << " role=" << SanitizeTextField(eff_role)
              << " resource=" << SanitizeTextField(resource_str)
              << " action=" << SanitizeTextField(action_str)
              << " target=" << SanitizeTextField(target)
              << " enforced=" << (enforced ? "true" : "false") << "\n";
  }
  if (!std::cout.good()) return kExitRuntimeError;
  return allowed ? kExitOk : kExitRuntimeError;
}

int CmdLifecycleGet(const RuntimeSession& session, const CliOptions& opts,
                    const std::string& target_node) {
  apollo::cyber::LifecycleClient client(session.backend());
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(opts.timeout_ms);
  apollo::cyber::LifecycleState state =
      apollo::cyber::LifecycleState::kUnconfigured;
  const bool ok = RetryIdempotentUntilDeadline(deadline, [&](uint64_t ms) {
    return client.GetState(target_node, &state,
                           static_cast<uint32_t>(std::max<uint64_t>(1, ms)));
  });
  if (!ok) {
    std::cerr << "Error: lifecycle state unreachable for node '" << target_node
              << "' within " << opts.timeout_ms << " ms\n";
    return kExitRuntimeError;
  }

  const char* state_name = apollo::cyber::LifecycleStateName(state);
  if (opts.json_output) {
    std::cout << "{\"node\":" << JsonEscape(target_node)
              << ",\"state\":" << JsonEscape(state_name)
              << ",\"state_id\":" << static_cast<int>(state) << "}\n";
  } else {
    std::cout << target_node << ": " << state_name << " ("
              << static_cast<int>(state) << ")\n";
  }
  return kExitOk;
}

int CmdLifecycleSet(const RuntimeSession& session, const CliOptions& opts,
                    const std::string& target_node,
                    apollo::cyber::LifecycleTransition transition) {
  apollo::cyber::LifecycleClient client(session.backend());
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(opts.timeout_ms);

  // Establish Zenoh peer/queryable route using read-only GetState before
  // issuing a single non-retried mutating ChangeState RPC.
  apollo::cyber::LifecycleState probe_state =
      apollo::cyber::LifecycleState::kUnconfigured;
  const bool reachable = RetryIdempotentUntilDeadline(deadline, [&](uint64_t ms) {
    return client.GetState(target_node, &probe_state,
                           static_cast<uint32_t>(std::max<uint64_t>(1, ms)));
  });
  if (!reachable) {
    std::cerr << "Error: lifecycle node '" << target_node
              << "' unreachable within " << opts.timeout_ms << " ms\n";
    return kExitRuntimeError;
  }

  const auto now = std::chrono::steady_clock::now();
  const int64_t rem_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
          .count();
  if (rem_ms <= 0) {
    std::cerr << "Error: lifecycle timeout exhausted before transition for node '"
              << target_node << "'\n";
    return kExitRuntimeError;
  }
  const uint32_t rpc_ms = static_cast<uint32_t>(
      std::min<int64_t>(std::max<int64_t>(50, rem_ms),
                        static_cast<int64_t>(kMaxTimeoutMs)));
  apollo::cyber::LifecycleState new_state = probe_state;
  const bool ok =
      client.ChangeState(target_node, transition, &new_state, rpc_ms);
  const char* trans_name = apollo::cyber::LifecycleTransitionName(transition);
  const char* new_name = apollo::cyber::LifecycleStateName(new_state);
  if (!ok) {
    std::cerr << "Error: lifecycle transition " << trans_name
              << " failed or rejected for node '" << target_node
              << "' (state: " << new_name << ")\n";
    return kExitRuntimeError;
  }

  if (opts.json_output) {
    std::cout << "{\"ok\":true,\"node\":" << JsonEscape(target_node)
              << ",\"transition\":" << JsonEscape(trans_name)
              << ",\"state\":" << JsonEscape(new_name)
              << ",\"state_id\":" << static_cast<int>(new_state) << "}\n";
  } else {
    std::cout << "OK " << target_node << " [" << trans_name << "] -> "
              << new_name << "\n";
  }
  return kExitOk;
}

int CmdHealthWatch(const RuntimeSession& session, const CliOptions& opts,
                   const std::string& filter_node) {
  struct HealthItem {
    std::string node_name;
    std::string health_state;
    uint8_t lifecycle_state = 0;
    uint64_t seq = 0;
    uint64_t uptime_ms = 0;
    std::chrono::steady_clock::time_point received_at;
  };
  struct WatchState {
    std::mutex mtx;
    std::condition_variable cv;
    std::deque<HealthItem> queue;
    std::atomic<uint64_t> dropped{0};
  };
  auto state = std::make_shared<WatchState>();

  auto* router = HybridTransportRouter::Global();
  const auto sid = router->SubscribeScoped(
      apollo::cyber::sysmo::watchdog_detail::kHeartbeatChannel,
      [state, filter_node](const void* data, size_t size,
                           const apollo::cyber::transport::MessageInfo&) {
        apollo::cyber::sysmo::HeartbeatFrame frame;
        if (!apollo::cyber::sysmo::HeartbeatFrame::Decode(data, size, &frame)) {
          return;
        }
        if (!filter_node.empty() && frame.node_name != filter_node) {
          return;
        }
        HealthItem item;
        item.node_name = std::move(frame.node_name);
        item.health_state = "HEALTHY";
        item.lifecycle_state = frame.lifecycle_state;
        item.seq = frame.seq;
        item.uptime_ms = frame.uptime_ms;
        item.received_at = std::chrono::steady_clock::now();
        {
          std::lock_guard<std::mutex> lk(state->mtx);
          if (state->queue.size() >= kMaxWatchQueueDepth) {
            state->queue.pop_front();
            state->dropped.fetch_add(1, std::memory_order_relaxed);
          }
          state->queue.push_back(std::move(item));
        }
        state->cv.notify_one();
      },
      session.backend());
  if (sid == 0) {
    std::cerr << "Error: failed to subscribe to health heartbeat channel\n";
    return kExitRuntimeError;
  }

  struct SubGuard {
    HybridTransportRouter* r;
    HybridTransportRouter::SubscriptionId id;
    ~SubGuard() {
      if (r && id != 0) r->UnsubscribeScoped(id);
    }
  } sub_guard{router, sid};

  const bool has_timeout = opts.timeout_explicit && opts.timeout_ms > 0;
  const auto deadline =
      has_timeout
          ? (std::chrono::steady_clock::now() +
             std::chrono::milliseconds(opts.timeout_ms))
          : std::chrono::steady_clock::time_point::max();

  struct TrackedNode {
    std::chrono::steady_clock::time_point last_seen;
    uint8_t last_lifecycle_state = 0;
    uint64_t last_seq = 0;
    uint64_t last_uptime_ms = 0;
    std::string health_state = "HEALTHY";
  };
  std::map<std::string, TrackedNode> tracked;

  auto emit_item = [&](const HealthItem& item) -> bool {
    const char* lc_name =
        apollo::cyber::IsValidLifecycleState(item.lifecycle_state)
            ? apollo::cyber::LifecycleStateName(
                  static_cast<apollo::cyber::LifecycleState>(
                      item.lifecycle_state))
            : "NONE";
    if (opts.json_output) {
      std::cout << "{\"node\":" << JsonEscape(item.node_name)
                << ",\"health\":" << JsonEscape(item.health_state)
                << ",\"lifecycle_state\":" << JsonEscape(lc_name)
                << ",\"seq\":" << item.seq
                << ",\"uptime_ms\":" << item.uptime_ms << "}\n"
                << std::flush;
    } else {
      std::cout << SanitizeTextField(item.node_name)
                << " health=" << item.health_state
                << " lifecycle=" << lc_name << " seq=" << item.seq
                << " uptime_ms=" << item.uptime_ms << "\n"
                << std::flush;
    }
    return std::cout.good();
  };

  constexpr size_t kMaxTrackedNodes = 4096;
  const uint64_t wake_ms =
      opts.stale_ms > 0
          ? std::min<uint64_t>(50, std::max<uint64_t>(1, opts.stale_ms / 2))
          : 50;
  auto last_sweep = std::chrono::steady_clock::now();

  uint64_t received = 0;
  bool stdout_broken = false;
  while (!StopRequested()) {
    if (opts.watch_count > 0 && received >= opts.watch_count) {
      break;
    }
    const auto now = std::chrono::steady_clock::now();
    if (has_timeout && now >= deadline) {
      break;
    }

    HealthItem item;
    bool got = false;
    {
      std::unique_lock<std::mutex> lk(state->mtx);
      if (state->queue.empty()) {
        const auto next_wake =
            has_timeout
                ? std::min(deadline, now + std::chrono::milliseconds(wake_ms))
                : (now + std::chrono::milliseconds(wake_ms));
        state->cv.wait_until(lk, next_wake,
                             [&]() { return !state->queue.empty(); });
      }
      if (!state->queue.empty()) {
        item = std::move(state->queue.front());
        state->queue.pop_front();
        got = true;
      }
    }

    if (got) {
      if (opts.stale_ms > 0) {
        auto it = tracked.find(item.node_name);
        if (it != tracked.end() || tracked.size() < kMaxTrackedNodes) {
          auto& rec = (it != tracked.end()) ? it->second
                                            : tracked[item.node_name];
          rec.last_seen = item.received_at;
          rec.last_lifecycle_state = item.lifecycle_state;
          rec.last_seq = item.seq;
          rec.last_uptime_ms = item.uptime_ms;
          rec.health_state = "HEALTHY";
        }
      }
      ++received;
      if (!emit_item(item)) {
        stdout_broken = true;
        break;
      }
    }

    if (opts.stale_ms > 0 && !stdout_broken) {
      const auto check_now = std::chrono::steady_clock::now();
      const auto since_sweep_ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(
              check_now - last_sweep)
              .count();
      if (!got || since_sweep_ms >= static_cast<int64_t>(wake_ms)) {
        last_sweep = check_now;
        for (auto it = tracked.begin(); it != tracked.end();) {
          if (opts.watch_count > 0 && received >= opts.watch_count) {
            break;
          }
          const auto raw_elapsed =
              std::chrono::duration_cast<std::chrono::milliseconds>(
                  check_now - it->second.last_seen)
                  .count();
          const uint64_t elapsed_ms =
              raw_elapsed > 0 ? static_cast<uint64_t>(raw_elapsed) : 0;
          std::string next_state = it->second.health_state;
          if (elapsed_ms >= opts.stale_ms * 2) {
            next_state = "DEAD";
          } else if (elapsed_ms >= opts.stale_ms) {
            next_state = "STALE";
          }
          if (next_state != it->second.health_state) {
            it->second.health_state = next_state;
            HealthItem alert;
            alert.node_name = it->first;
            alert.health_state = next_state;
            alert.lifecycle_state = it->second.last_lifecycle_state;
            alert.seq = it->second.last_seq;
            alert.uptime_ms = it->second.last_uptime_ms;
            ++received;
            if (!emit_item(alert)) {
              stdout_broken = true;
              break;
            }
            if (next_state == "DEAD") {
              it = tracked.erase(it);
              continue;
            }
          }
          ++it;
        }
      }
    }
  }

  if (sub_guard.id != 0) {
    router->UnsubscribeScoped(sub_guard.id);
    sub_guard.id = 0;
  }
  const uint64_t dropped_count = state->dropped.load(std::memory_order_relaxed);
  if (dropped_count > 0) {
    std::cerr << "Warning: dropped " << dropped_count
              << " health heartbeat(s) due to queue overflow\n";
  }
  if (stdout_broken) {
    return kExitRuntimeError;
  }
  if (opts.watch_count > 0 && received < opts.watch_count) {
    std::cerr << "Error: received " << received << " of " << opts.watch_count
              << " expected health event(s)\n";
    return kExitRuntimeError;
  }
  return kExitOk;
}


struct GovEndpoint {
  std::string host;
  uint16_t port = 9090;
  std::string display;
};

void HandleGovStopSignal(int /*sig*/) { g_stop_requested = 1; }

void InstallGovSignalHandlers() {
  struct sigaction sa {};
  sa.sa_handler = HandleGovStopSignal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
}

std::string SanitizeMultilineText(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c == '\r') {
      continue;
    } else if (c == '\n' || c == '\t') {
      out.push_back(static_cast<char>(c));
    } else if (c < 0x20 || c == 0x7f) {
      out.push_back('?');
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

bool ValidateJsonPayloadBytes(const std::string& body, std::string* err) {
  for (unsigned char c : body) {
    if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
      *err = "HTTP JSON response contains unexpected control characters";
      return false;
    }
  }
  return true;
}

bool ResolveGovEndpoint(const CliOptions& opts, GovEndpoint* out,
                        std::string* err) {
  std::string raw = opts.gov_endpoint;
  const char* source_label = "--endpoint";
  if (!opts.endpoint_explicit) {
    source_label = "CYBER_METRICS_BIND/CYBER_METRICS_PORT";
    const char* env_bind = std::getenv("CYBER_METRICS_BIND");
    const char* env_port = std::getenv("CYBER_METRICS_PORT");
    std::string host =
        (env_bind && env_bind[0] != '\0') ? std::string(env_bind) : "127.0.0.1";
    std::string port_str =
        (env_port && env_port[0] != '\0') ? std::string(env_port) : "9090";
    if (host.find(':') != std::string::npos && host.front() != '[') {
      raw = "[" + host + "]:" + port_str;
    } else {
      raw = host + ":" + port_str;
    }
  }

  const std::string lower_prefix = ToLowerAscii(raw.substr(0, 8));
  if (lower_prefix == "https://") {
    *err = std::string("Unsupported scheme in ") + source_label +
           " (only plain HTTP is supported): " + raw;
    return false;
  }
  if (ToLowerAscii(raw.substr(0, 7)) == "http://") {
    raw = raw.substr(7);
  }
  while (!raw.empty() && raw.back() == '/') {
    raw.pop_back();
  }
  if (raw.find('/') != std::string::npos) {
    *err = std::string("Unexpected path in ") + source_label +
           " (expected host:port): " + raw;
    return false;
  }

  std::string host;
  std::string port_str;
  if (!raw.empty() && raw.front() == '[') {
    const size_t close = raw.find(']');
    if (close == std::string::npos || close + 2 > raw.size() ||
        raw[close + 1] != ':') {
      *err = std::string("Invalid IPv6 ") + source_label +
             " (expected [host]:port): " + raw;
      return false;
    }
    host = raw.substr(1, close - 1);
    port_str = raw.substr(close + 2);
  } else {
    const size_t colon = raw.rfind(':');
    if (colon == std::string::npos) {
      *err = std::string("Missing port in ") + source_label +
             " (expected host:port): " + raw;
      return false;
    }
    host = raw.substr(0, colon);
    port_str = raw.substr(colon + 1);
    if (host.find(':') != std::string::npos) {
      *err = std::string("IPv6 host must be bracketed in ") + source_label +
             " (expected [host]:port): " + raw;
      return false;
    }
  }

  if (host.empty()) {
    *err = std::string("Empty host in ") + source_label;
    return false;
  }
  for (unsigned char c : host) {
    if (c <= 0x20 || c >= 0x7f || c == '@' || c == '?' || c == '#' ||
        c == '\\') {
      *err = std::string("Invalid character in ") + source_label + " host";
      return false;
    }
  }
  uint64_t port_u64 = 0;
  if (!ParseUint64Strict(port_str, &port_u64) || port_u64 < 1 ||
      port_u64 > 65535) {
    *err = std::string("Invalid port in ") + source_label +
           " (expected 1..65535): " + port_str;
    return false;
  }

  out->host = host;
  out->port = static_cast<uint16_t>(port_u64);
  if (host.find(':') != std::string::npos) {
    out->display = "[" + host + "]:" + std::to_string(out->port);
  } else {
    out->display = host + ":" + std::to_string(out->port);
  }
  return true;
}

bool HttpGetGovernance(const GovEndpoint& ep, const std::string& path,
                       uint64_t timeout_ms, int* out_status,
                       std::string* out_body, std::string* err) {
  constexpr size_t kMaxHttpResponseBytes = 4u * 1024u * 1024u;
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms);

  auto remaining_ms = [&]() -> int {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return 0;
    const auto ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count();
    return ms > 0 ? static_cast<int>(std::min<int64_t>(ms, 600000)) : 1;
  };

  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  const std::string port_str = std::to_string(ep.port);
  const int gai_rc =
      ::getaddrinfo(ep.host.c_str(), port_str.c_str(), &hints, &res);
  if (gai_rc != 0 || res == nullptr) {
    *err = "Failed to resolve " + ep.display + ": " + ::gai_strerror(gai_rc);
    return false;
  }

  int fd = -1;
  int last_errno = 0;
  for (addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
    if (g_stop_requested != 0) {
      ::freeaddrinfo(res);
      *err = "Interrupted";
      return false;
    }
    const int rem = remaining_ms();
    if (rem <= 0) {
      last_errno = ETIMEDOUT;
      break;
    }
    int s = ::socket(rp->ai_family,
                     rp->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                     rp->ai_protocol);
    if (s < 0) {
      last_errno = errno;
      continue;
    }
    int rc = ::connect(s, rp->ai_addr, rp->ai_addrlen);
    if (rc == 0) {
      fd = s;
      break;
    }
    if (errno == EINPROGRESS) {
      pollfd pfd{};
      pfd.fd = s;
      pfd.events = POLLOUT;
      int prc = 0;
      do {
        const int r = remaining_ms();
        if (r <= 0) {
          prc = 0;
          break;
        }
        prc = ::poll(&pfd, 1, r);
      } while (prc < 0 && errno == EINTR && (g_stop_requested == 0));

      if (g_stop_requested != 0) {
        ::close(s);
        ::freeaddrinfo(res);
        *err = "Interrupted";
        return false;
      }
      if (prc > 0 && !(pfd.revents & POLLNVAL)) {
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (::getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 &&
            so_err == 0) {
          fd = s;
          break;
        }
        last_errno = so_err != 0 ? so_err : errno;
      } else if (prc == 0) {
        last_errno = ETIMEDOUT;
      } else {
        last_errno = (pfd.revents & POLLNVAL) ? EBADF : errno;
      }
    } else {
      last_errno = errno;
    }
    ::close(s);
  }
  ::freeaddrinfo(res);

  if (fd < 0) {
    *err = "Failed to connect to " + ep.display + ": " +
           std::strerror(last_errno != 0 ? last_errno : ECONNREFUSED);
    return false;
  }

  struct FdGuard {
    int fd;
    ~FdGuard() {
      if (fd >= 0) ::close(fd);
    }
  } guard{fd};

  const std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + ep.display +
                          "\r\nUser-Agent: cyber_v11_ctl/11\r\n"
                          "Connection: close\r\n\r\n";
  size_t sent = 0;
  while (sent < req.size()) {
    if (g_stop_requested != 0) {
      *err = "Interrupted";
      return false;
    }
    const int rem = remaining_ms();
    if (rem <= 0) {
      *err = "Timed out sending request to " + ep.display;
      return false;
    }
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    const int prc = ::poll(&pfd, 1, rem);
    if (prc < 0) {
      if (errno == EINTR) continue;
      *err = "Poll error sending request: " + std::string(std::strerror(errno));
      return false;
    }
    if (prc == 0) {
      *err = "Timed out sending request to " + ep.display;
      return false;
    }
    if (pfd.revents & POLLNVAL) {
      *err = "Invalid socket while sending request to " + ep.display;
      return false;
    }
    const ssize_t n =
        ::send(fd, req.data() + sent, req.size() - sent, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      *err = "Send failed: " + std::string(std::strerror(errno));
      return false;
    }
    if (n == 0) {
      *err = "Connection closed while sending request to " + ep.display;
      return false;
    }
    sent += static_cast<size_t>(n);
  }

  std::string raw_resp;
  char buf[4096];
  for (;;) {
    if (g_stop_requested != 0) {
      *err = "Interrupted";
      return false;
    }
    const int rem = remaining_ms();
    if (rem <= 0) {
      *err = "Timed out reading response from " + ep.display;
      return false;
    }
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    const int prc = ::poll(&pfd, 1, rem);
    if (prc < 0) {
      if (errno == EINTR) continue;
      *err = "Poll error reading response: " + std::string(std::strerror(errno));
      return false;
    }
    if (prc == 0) {
      *err = "Timed out reading response from " + ep.display;
      return false;
    }
    if (pfd.revents & POLLNVAL) {
      *err = "Invalid socket while reading response from " + ep.display;
      return false;
    }
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      *err = "Receive failed: " + std::string(std::strerror(errno));
      return false;
    }
    if (n == 0) break;
    if (raw_resp.size() + static_cast<size_t>(n) > kMaxHttpResponseBytes) {
      *err = "HTTP response exceeded 4 MiB limit from " + ep.display;
      return false;
    }
    raw_resp.append(buf, static_cast<size_t>(n));
  }

  const size_t header_end = raw_resp.find("\r\n\r\n");
  if (header_end == std::string::npos) {
    *err = "Malformed HTTP response from " + ep.display;
    return false;
  }
  const size_t line_end = raw_resp.find("\r\n");
  const std::string status_line = raw_resp.substr(0, line_end);
  const bool valid_proto = (status_line.rfind("HTTP/1.1 ", 0) == 0 ||
                            status_line.rfind("HTTP/1.0 ", 0) == 0);
  if (!valid_proto) {
    *err = "Malformed HTTP status line from " + ep.display;
    return false;
  }
  size_t code_start = 9;
  while (code_start < status_line.size() && status_line[code_start] == ' ') {
    ++code_start;
  }
  size_t code_end = code_start;
  while (code_end < status_line.size() &&
         std::isdigit(static_cast<unsigned char>(status_line[code_end]))) {
    ++code_end;
  }
  uint64_t status_u64 = 0;
  if (code_end - code_start != 3 ||
      (code_end < status_line.size() && status_line[code_end] != ' ') ||
      !ParseUint64Strict(status_line.substr(code_start, 3), &status_u64) ||
      status_u64 < 100 || status_u64 > 599) {
    *err = "Invalid HTTP status code from " + ep.display;
    return false;
  }

  // Validate Content-Length and reject unsupported Transfer-Encoding: chunked.
  bool has_content_length = false;
  uint64_t expected_length = 0;
  size_t hpos = line_end + 2;
  while (hpos < header_end) {
    size_t next_eol = raw_resp.find("\r\n", hpos);
    if (next_eol == std::string::npos || next_eol > header_end) {
      next_eol = header_end;
    }
    const std::string hline = raw_resp.substr(hpos, next_eol - hpos);
    hpos = next_eol + 2;
    const size_t colon = hline.find(':');
    if (colon == std::string::npos) continue;
    const std::string hname = ToLowerAscii(hline.substr(0, colon));
    size_t vstart = colon + 1;
    while (vstart < hline.size() &&
           (hline[vstart] == ' ' || hline[vstart] == '\t')) {
      ++vstart;
    }
    size_t vend = hline.size();
    while (vend > vstart &&
           (hline[vend - 1] == ' ' || hline[vend - 1] == '\t')) {
      --vend;
    }
    const std::string hval = hline.substr(vstart, vend - vstart);
    if (hname == "transfer-encoding" &&
        ToLowerAscii(hval).find("chunked") != std::string::npos) {
      *err = "Unsupported Transfer-Encoding: chunked from " + ep.display;
      return false;
    }
    if (hname == "content-length") {
      uint64_t parsed_len = 0;
      if (!ParseUint64Strict(hval, &parsed_len)) {
        *err = "Malformed Content-Length header from " + ep.display;
        return false;
      }
      has_content_length = true;
      expected_length = parsed_len;
    }
  }

  std::string body = raw_resp.substr(header_end + 4);
  if (has_content_length && body.size() < expected_length) {
    *err = "Truncated HTTP response from " + ep.display + " (got " +
           std::to_string(body.size()) + " of " +
           std::to_string(expected_length) + " bytes)";
    return false;
  }

  *out_status = static_cast<int>(status_u64);
  *out_body = std::move(body);
  return true;
}

struct ParsedMetricSample {
  std::string name;
  std::string labels;
  std::string value;
};

bool ParsePrometheusSampleLine(const std::string& line,
                               ParsedMetricSample* out) {
  if (line.empty() || line[0] == '#') return false;
  size_t name_end = 0;
  while (name_end < line.size() && line[name_end] != '{' &&
         !std::isspace(static_cast<unsigned char>(line[name_end]))) {
    ++name_end;
  }
  if (name_end == 0) return false;
  std::string name = line.substr(0, name_end);
  std::string labels;
  size_t pos = name_end;
  if (pos < line.size() && line[pos] == '{') {
    bool in_quotes = false;
    bool escaped = false;
    size_t close = std::string::npos;
    for (size_t i = pos + 1; i < line.size(); ++i) {
      const char c = line[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (in_quotes) {
        if (c == '\\') {
          escaped = true;
        } else if (c == '"') {
          in_quotes = false;
        }
      } else {
        if (c == '"') {
          in_quotes = true;
        } else if (c == '}') {
          close = i;
          break;
        }
      }
    }
    if (close == std::string::npos) return false;
    labels = line.substr(pos + 1, close - pos - 1);
    pos = close + 1;
  }
  while (pos < line.size() &&
         std::isspace(static_cast<unsigned char>(line[pos]))) {
    ++pos;
  }
  if (pos >= line.size()) return false;
  size_t val_end = pos;
  while (val_end < line.size() &&
         !std::isspace(static_cast<unsigned char>(line[val_end]))) {
    ++val_end;
  }
  out->name = std::move(name);
  out->labels = std::move(labels);
  out->value = line.substr(pos, val_end - pos);
  return true;
}

std::string FilterPrometheusText(const std::string& body,
                                 const std::string& prefix) {
  if (prefix.empty()) return body;
  std::istringstream iss(body);
  std::ostringstream oss;
  std::string line;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    if (line.rfind("# HELP", 0) == 0 || line.rfind("# TYPE", 0) == 0) {
      size_t pos = 6;
      while (pos < line.size() &&
             std::isspace(static_cast<unsigned char>(line[pos]))) {
        ++pos;
      }
      size_t end = pos;
      while (end < line.size() &&
             !std::isspace(static_cast<unsigned char>(line[end]))) {
        ++end;
      }
      const std::string metric_name = line.substr(pos, end - pos);
      if (!metric_name.empty() && metric_name.rfind(prefix, 0) == 0) {
        oss << line << "\n";
      }
      continue;
    }
    if (line[0] == '#') continue;
    ParsedMetricSample sample;
    if (ParsePrometheusSampleLine(line, &sample) &&
        sample.name.rfind(prefix, 0) == 0) {
      oss << line << "\n";
    }
  }
  return oss.str();
}

int CmdGovHealthz(const CliOptions& opts) {
  GovEndpoint ep;
  std::string err;
  if (!ResolveGovEndpoint(opts, &ep, &err)) {
    std::cerr << "Error: " << err << "\n";
    return kExitUsageError;
  }
  int status = 0;
  std::string body;
  if (!HttpGetGovernance(ep, "/healthz", opts.timeout_ms, &status, &body,
                         &err)) {
    std::cerr << "Error: " << err << "\n";
    return kExitRuntimeError;
  }
  if (opts.json_output) {
    if (!ValidateJsonPayloadBytes(body, &err)) {
      std::cerr << "Error: " << err << "\n";
      return kExitRuntimeError;
    }
    std::cout << body;
    if (body.empty() || body.back() != '\n') std::cout << "\n";
  } else {
    const std::string safe_body = SanitizeMultilineText(body);
    std::cout << "endpoint=" << ep.display << " http_status=" << status
              << " probe=" << (status == 200 ? "HEALTHY" : "UNHEALTHY") << "\n"
              << safe_body;
    if (safe_body.empty() || safe_body.back() != '\n') std::cout << "\n";
  }
  return (status == 200) ? kExitOk : kExitRuntimeError;
}

int CmdGovMetrics(const CliOptions& opts) {
  GovEndpoint ep;
  std::string err;
  if (!ResolveGovEndpoint(opts, &ep, &err)) {
    std::cerr << "Error: " << err << "\n";
    return kExitUsageError;
  }
  int status = 0;
  std::string body;
  if (!HttpGetGovernance(ep, "/metrics", opts.timeout_ms, &status, &body,
                         &err)) {
    std::cerr << "Error: " << err << "\n";
    return kExitRuntimeError;
  }
  if (status != 200) {
    std::cerr << "Error: GET " << ep.display << "/metrics returned HTTP "
              << status << "\n";
    return kExitRuntimeError;
  }
  if (opts.json_output) {
    std::istringstream iss(body);
    std::string line;
    std::cout << "{\"endpoint\":" << JsonEscape(ep.display)
              << ",\"http_status\":" << status
              << ",\"filter\":" << JsonEscape(opts.metrics_filter)
              << ",\"metrics\":[";
    bool first = true;
    while (std::getline(iss, line)) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      ParsedMetricSample sample;
      if (!ParsePrometheusSampleLine(line, &sample)) continue;
      if (!opts.metrics_filter.empty() &&
          sample.name.rfind(opts.metrics_filter, 0) != 0) {
        continue;
      }
      if (!first) std::cout << ",";
      first = false;
      std::cout << "{\"name\":" << JsonEscape(sample.name)
                << ",\"labels\":" << JsonEscape(sample.labels)
                << ",\"value\":" << JsonEscape(sample.value) << "}";
    }
    std::cout << "]}\n";
  } else {
    const std::string filtered =
        SanitizeMultilineText(FilterPrometheusText(body, opts.metrics_filter));
    std::cout << filtered;
    if (!filtered.empty() && filtered.back() != '\n') std::cout << "\n";
  }
  return kExitOk;
}

int CmdGovTopology(const CliOptions& opts) {
  GovEndpoint ep;
  std::string err;
  if (!ResolveGovEndpoint(opts, &ep, &err)) {
    std::cerr << "Error: " << err << "\n";
    return kExitUsageError;
  }
  int status = 0;
  std::string body;
  if (!HttpGetGovernance(ep, "/topology", opts.timeout_ms, &status, &body,
                         &err)) {
    std::cerr << "Error: " << err << "\n";
    return kExitRuntimeError;
  }
  if (status != 200) {
    std::cerr << "Error: GET " << ep.display << "/topology returned HTTP "
              << status << "\n";
    return kExitRuntimeError;
  }
  if (opts.json_output) {
    if (!ValidateJsonPayloadBytes(body, &err)) {
      std::cerr << "Error: " << err << "\n";
      return kExitRuntimeError;
    }
    std::cout << body;
    if (body.empty() || body.back() != '\n') std::cout << "\n";
  } else {
    const std::string safe_body = SanitizeMultilineText(body);
    std::cout << "endpoint=" << ep.display << " http_status=" << status << "\n"
              << safe_body;
    if (safe_body.empty() || safe_body.back() != '\n') std::cout << "\n";
  }
  return kExitOk;
}

}  // namespace

int main(int argc, char** argv) {
  {
    struct sigaction ign {};
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    sigaction(SIGPIPE, &ign, nullptr);
  }
  CliOptions opts;
  std::string parse_err;
  if (!ParseArgs(argc, argv, &opts, &parse_err)) {
    std::cerr << "Error: " << parse_err << "\n";
    PrintUsage(std::cerr);
    return kExitUsageError;
  }
  if (opts.show_help) {
    PrintUsage(std::cout);
    return kExitOk;
  }
  if (opts.positional.size() < 2) {
    std::cerr << "Error: missing command and subcommand\n";
    PrintUsage(std::cerr);
    return kExitUsageError;
  }

  const std::string& cmd = opts.positional[0];
  const std::string& sub = opts.positional[1];
  const bool is_param_set = (cmd == "param" && sub == "set");
  const bool is_param_watch = (cmd == "param" && sub == "watch");
  const bool is_lifecycle_get = (cmd == "lifecycle" && sub == "get");
  const bool is_lifecycle_set = (cmd == "lifecycle" && sub == "set");
  const bool is_health_watch = (cmd == "health" && sub == "watch");
  const bool is_security_check = (cmd == "security" && sub == "check");
  const bool is_gov_healthz = (cmd == "gov" && sub == "healthz");
  const bool is_gov_metrics = (cmd == "gov" && sub == "metrics");
  const bool is_gov_topology = (cmd == "gov" && sub == "topology");
  const bool is_gov_cmd = is_gov_healthz || is_gov_metrics || is_gov_topology;
  const bool is_watch_cmd = is_param_watch || is_health_watch;

  if (opts.type_explicit && !is_param_set) {
    std::cerr << "Error: --type is only valid for 'param set'\n";
    return kExitUsageError;
  }
  if (opts.count_explicit && !is_watch_cmd) {
    std::cerr
        << "Error: --count is only valid for 'param watch' and 'health watch'\n";
    return kExitUsageError;
  }
  if (opts.stale_explicit && !is_health_watch) {
    std::cerr << "Error: --stale-ms is only valid for 'health watch'\n";
    return kExitUsageError;
  }
  if (opts.endpoint_explicit && !is_gov_cmd) {
    std::cerr << "Error: --endpoint is only valid for 'gov' commands\n";
    return kExitUsageError;
  }
  if (opts.filter_explicit && !is_gov_metrics) {
    std::cerr << "Error: --filter is only valid for 'gov metrics'\n";
    return kExitUsageError;
  }
  if (opts.timeout_explicit && opts.timeout_ms == 0 && !is_watch_cmd) {
    std::cerr << "Error: --timeout-ms must be >= 1 for '" << cmd << " " << sub
              << "'\n";
    return kExitUsageError;
  }

  if (cmd == "shm" && sub == "check") {
    if (opts.positional.size() != 2) return kExitUsageError;
    return CheckShm(opts.json_output);
  }
  if (is_gov_cmd) {
    if (opts.positional.size() != 2) {
      std::cerr << "Error: 'gov " << sub
                << "' does not accept positional arguments\n";
      return kExitUsageError;
    }
    InstallGovSignalHandlers();
    if (is_gov_healthz) return CmdGovHealthz(opts);
    if (is_gov_metrics) return CmdGovMetrics(opts);
    return CmdGovTopology(opts);
  }

  // Validate command structure & typed arguments BEFORE spinning up runtime.
  Parameter parsed_param;
  apollo::cyber::LifecycleTransition parsed_transition =
      apollo::cyber::LifecycleTransition::kConfigure;
  apollo::cyber::transport::security::ResourceType parsed_sec_res =
      apollo::cyber::transport::security::ResourceType::kTopic;
  apollo::cyber::transport::security::AccessAction parsed_sec_act =
      apollo::cyber::transport::security::AccessAction::kPublish;

  if (cmd == "node" && sub == "list") {
    if (opts.positional.size() != 2) {
      std::cerr << "Error: 'node list' does not accept positional arguments\n";
      return kExitUsageError;
    }
  } else if (cmd == "node" && sub == "info") {
    if (opts.positional.size() != 3 || opts.positional[2].empty()) {
      std::cerr << "Error: usage: cyber_v11_ctl node info <node_name>\n";
      return kExitUsageError;
    }
  } else if (cmd == "param" && sub == "list") {
    if (opts.positional.size() != 3 || opts.positional[2].empty()) {
      std::cerr << "Error: usage: cyber_v11_ctl param list <node_name>\n";
      return kExitUsageError;
    }
  } else if (cmd == "param" && sub == "get") {
    if (opts.positional.size() != 4 || opts.positional[2].empty() ||
        opts.positional[3].empty()) {
      std::cerr
          << "Error: usage: cyber_v11_ctl param get <node_name> <param_name>\n";
      return kExitUsageError;
    }
  } else if (is_param_set) {
    if (opts.positional.size() != 5 || opts.positional[2].empty() ||
        opts.positional[3].empty()) {
      std::cerr << "Error: usage: cyber_v11_ctl param set <node_name> "
                   "<param_name> <value>\n";
      return kExitUsageError;
    }
    std::string val_err;
    if (!BuildParameterFromCli(opts.positional[3], opts.positional[4],
                               opts.param_type, &parsed_param, &val_err)) {
      std::cerr << "Error: " << val_err << "\n";
      return kExitUsageError;
    }
  } else if (is_param_watch) {
    if (opts.positional.size() != 3 || opts.positional[2].empty()) {
      std::cerr << "Error: usage: cyber_v11_ctl param watch <node_name>\n";
      return kExitUsageError;
    }
  } else if (is_lifecycle_get) {
    if (opts.positional.size() != 3 || opts.positional[2].empty()) {
      std::cerr << "Error: usage: cyber_v11_ctl lifecycle get <node_name>\n";
      return kExitUsageError;
    }
  } else if (is_lifecycle_set) {
    if (opts.positional.size() != 4 || opts.positional[2].empty() ||
        opts.positional[3].empty()) {
      std::cerr << "Error: usage: cyber_v11_ctl lifecycle set <node_name> "
                   "<configure|activate|deactivate|cleanup|shutdown>\n";
      return kExitUsageError;
    }
    if (!ParseLifecycleTransitionCli(opts.positional[3], &parsed_transition)) {
      std::cerr << "Error: invalid lifecycle transition '" << opts.positional[3]
                << "' (expected configure|activate|deactivate|cleanup|shutdown)\n";
      return kExitUsageError;
    }
  } else if (is_health_watch) {
    if (opts.positional.size() > 3 ||
        (opts.positional.size() == 3 && opts.positional[2].empty())) {
      std::cerr << "Error: usage: cyber_v11_ctl health watch [node_name]\n";
      return kExitUsageError;
    }
  } else if (is_security_check) {
    if (opts.positional.size() != 6 || opts.positional[3].empty() ||
        opts.positional[4].empty() || opts.positional[5].empty()) {
      std::cerr << "Error: usage: cyber_v11_ctl security check <role> "
                   "<resource> <action> <target>\n";
      return kExitUsageError;
    }
    if (!ParseSecurityResourceCli(opts.positional[3], &parsed_sec_res)) {
      std::cerr << "Error: invalid resource '" << opts.positional[3]
                << "' (expected topic|rpc|param|*)\n";
      return kExitUsageError;
    }
    if (!ParseSecurityActionCli(opts.positional[4], &parsed_sec_act)) {
      std::cerr << "Error: invalid action '" << opts.positional[4]
                << "' (expected pub|sub|call|serve|read|write|*)\n";
      return kExitUsageError;
    }
  } else {
    std::cerr << "Error: unknown command '" << cmd << " " << sub << "'\n";
    PrintUsage(std::cerr);
    return kExitUsageError;
  }

  {
    auto* router = HybridTransportRouter::Global();
    if (!opts.security_policy.empty()) {
      auto pol = std::make_shared<
          apollo::cyber::transport::security::SecurityPolicy>();
      std::string sec_err;
      bool enforce_explicit = false;
      constexpr const char* kInline = "inline:";
      const bool ok =
          (opts.security_policy.rfind(kInline, 0) == 0)
              ? pol->LoadFromString(opts.security_policy.substr(7), &sec_err,
                                    &enforce_explicit)
              : pol->LoadFromFile(opts.security_policy, &sec_err,
                                  &enforce_explicit);
      if (!ok) {
        std::cerr << "Error: failed to load --security-policy: " << sec_err
                  << "\n";
        return kExitRuntimeError;
      }
      if (!enforce_explicit) {
        pol->SetEnforce(true);
      }
      router->SetSecurityPolicy(pol);
    } else if (const char* env_pol = std::getenv("CYBER_SECURITY_POLICY");
               (env_pol && env_pol[0] != '\0') ||
               (std::getenv("CYBER_SECURITY_ENFORCE") &&
                std::getenv("CYBER_SECURITY_ENFORCE")[0] != '\0')) {
      auto pol = apollo::cyber::transport::security::SecurityPolicy::Global();
      std::string sec_err;
      if (!pol->LoadFromEnv(&sec_err)) {
        std::cerr << "Error: failed to load CYBER_SECURITY_POLICY: " << sec_err
                  << "\n";
        return kExitRuntimeError;
      }
      router->SetSecurityPolicy(pol);
    }
    if (!opts.security_role.empty()) {
      router->SetSecurityRole(opts.security_role);
    }
  }

  if (is_security_check) {
    return CmdSecurityCheck(opts, opts.positional[2], opts.positional[3],
                            parsed_sec_res, opts.positional[4], parsed_sec_act,
                            opts.positional[5]);
  }

  RuntimeSession session;
  std::string init_err;
  if (!session.Init(opts, &init_err)) {
    std::cerr << "Error: " << init_err << "\n";
    return kExitRuntimeError;
  }

  if (cmd == "node" && sub == "list") {
    return CmdNodeList(session, opts);
  }
  if (cmd == "node" && sub == "info") {
    return CmdNodeInfo(session, opts, opts.positional[2]);
  }
  if (cmd == "param" && sub == "list") {
    return CmdParamList(session, opts, opts.positional[2]);
  }
  if (cmd == "param" && sub == "get") {
    return CmdParamGet(session, opts, opts.positional[2], opts.positional[3]);
  }
  if (is_param_set) {
    return CmdParamSet(session, opts, opts.positional[2], opts.positional[3],
                       parsed_param);
  }
  if (is_param_watch) {
    return CmdParamWatch(session, opts, opts.positional[2]);
  }
  if (is_lifecycle_get) {
    return CmdLifecycleGet(session, opts, opts.positional[2]);
  }
  if (is_lifecycle_set) {
    return CmdLifecycleSet(session, opts, opts.positional[2],
                           parsed_transition);
  }
  if (is_health_watch) {
    const std::string filter =
        opts.positional.size() == 3 ? opts.positional[2] : "";
    return CmdHealthWatch(session, opts, filter);
  }
  return kExitUsageError;
}
