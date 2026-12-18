/******************************************************************************
 * Copyright 2018 The Apollo Authors. All Rights Reserved.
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

#include <signal.h>

#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "glog/logging.h"

#include "cyber/init.h"
#ifdef CYBER_ENABLE_DDS
#include "cyber/service_discovery/topology_manager.h"
#endif
#include "cyber/tools/cyber_monitor/v11_monitor_engine.h"
#include "cyber/tools/cyber_monitor/v11_monitor_tui.h"
#include "cyber/transport/backend/transport_backend.h"

namespace {

using apollo::cyber::tools::MonitorConfig;
using apollo::cyber::tools::TuiOptions;
using apollo::cyber::tools::V11MonitorEngine;
using apollo::cyber::tools::V11MonitorTui;
using apollo::cyber::transport::HybridTransportRouter;
using apollo::cyber::transport::TransportBackendPtr;
using apollo::cyber::transport::TransportRegistry;

volatile std::sig_atomic_t g_stop_requested = 0;

void HandleStopSignal(int sig) {
  g_stop_requested = 1;
  apollo::cyber::OnShutdown(sig);
}

void InstallSignalHandlers() {
  struct sigaction ign {};
  ign.sa_handler = SIG_IGN;
  sigemptyset(&ign.sa_mask);
  sigaction(SIGPIPE, &ign, nullptr);

  struct sigaction stop_sa {};
  stop_sa.sa_handler = HandleStopSignal;
  sigemptyset(&stop_sa.sa_mask);
  stop_sa.sa_flags = 0;
  sigaction(SIGINT, &stop_sa, nullptr);
  sigaction(SIGTERM, &stop_sa, nullptr);
}

struct MonitorCliOptions {
  bool show_help = false;
  std::string initial_channel;
  std::string plugin_path;
  std::string zenoh_config;
  int refresh_ms = 200;
  bool enable_zenoh = true;
  bool enable_dds = true;
  MonitorConfig engine_cfg;
};

void PrintUsage(const char* argv0, std::ostream& os) {
  os << "CyberRT V11 Zero-DDS Lazy-Subscribing Interactive Monitor\n\n"
     << "Usage:\n"
     << "  " << argv0 << " [options]\n\n"
     << "Options:\n"
     << "  -c, --channel <name>        Auto-inspect a specific channel on start\n"
     << "  --plugin <path>             Path to libcyber_transport_zenoh.so "
        "(env: CYBER_ZENOH_PLUGIN_PATH)\n"
     << "  --zenoh-config <cfg>        Zenoh backend config "
        "(env: CYBER_ZENOH_CONFIG, default: mode=peer;multicast=1;shm=0)\n"
     << "  --refresh-ms <ms>           TUI redraw interval in ms (50..2000, "
        "default: 200)\n"
     << "  --sample-ms <ms>            Min payload copy interval per channel "
        "(10..5000, default: 100)\n"
     << "  --max-subs <N>              Max concurrent pinned subscriptions "
        "(1..64, default: 8)\n"
     << "  --max-preview-bytes <N>     Max payload bytes copied per sample "
        "(256..1048576, default: 65536)\n"
     << "  --zenoh-preview             Read sampled Zenoh preview keys for "
        "Zenoh channels\n"
     << "                              (default: off; needs publisher "
        "monitor_preview=1)\n"
     << "  --no-zenoh                  Disable V11 Zenoh topology beacon\n"
     << "  --no-dds                    Disable legacy DDS TopologyManager\n"
     << "  -h, --help                  Show this help message\n";
}

bool ParseUint64Strict(const std::string& s, uint64_t* out) {
  if (s.empty() || s[0] == '-' || s[0] == '+' ||
      std::isspace(static_cast<unsigned char>(s[0]))) {
    return false;
  }
  errno = 0;
  char* end = nullptr;
  const unsigned long long val = std::strtoull(s.c_str(), &end, 10);
  if (errno != 0 || end != s.c_str() + s.size()) return false;
  *out = static_cast<uint64_t>(val);
  return true;
}

bool ParseArgs(int argc, char** argv, MonitorCliOptions* opts,
               std::string* err) {
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      opts->show_help = true;
      return true;
    }
    if (arg == "--no-zenoh") {
      opts->enable_zenoh = false;
      continue;
    }
    if (arg == "--no-dds") {
      opts->enable_dds = false;
      continue;
    }
    if (arg == "--zenoh-preview") {
      opts->engine_cfg.zenoh_preview = true;
      continue;
    }
    auto require_non_empty = [&](const std::string& flag,
                                 std::string* dst) -> bool {
      if (i + 1 >= argc) {
        *err = "Missing value for option " + flag;
        return false;
      }
      *dst = argv[++i];
      if (dst->empty()) {
        *err = "Empty value for option " + flag;
        return false;
      }
      return true;
    };
    if (arg == "-c" || arg == "--channel") {
      if (!require_non_empty(arg, &opts->initial_channel)) return false;
      continue;
    }
    if (arg == "--plugin") {
      if (!require_non_empty(arg, &opts->plugin_path)) return false;
      continue;
    }
    if (arg == "--zenoh-config") {
      if (!require_non_empty(arg, &opts->zenoh_config)) return false;
      continue;
    }
    if (arg == "--refresh-ms") {
      std::string raw;
      uint64_t v = 0;
      if (!require_non_empty(arg, &raw)) return false;
      if (!ParseUint64Strict(raw, &v) || v < 50 || v > 2000) {
        *err = "Invalid --refresh-ms (expected 50..2000): " + raw;
        return false;
      }
      opts->refresh_ms = static_cast<int>(v);
      continue;
    }
    if (arg == "--sample-ms") {
      std::string raw;
      uint64_t v = 0;
      if (!require_non_empty(arg, &raw)) return false;
      if (!ParseUint64Strict(raw, &v) || v < 10 || v > 5000) {
        *err = "Invalid --sample-ms (expected 10..5000): " + raw;
        return false;
      }
      opts->engine_cfg.sample_interval_ms = v;
      continue;
    }
    if (arg == "--max-subs") {
      std::string raw;
      uint64_t v = 0;
      if (!require_non_empty(arg, &raw)) return false;
      if (!ParseUint64Strict(raw, &v) || v < 1 || v > 64) {
        *err = "Invalid --max-subs (expected 1..64): " + raw;
        return false;
      }
      opts->engine_cfg.max_active_subs = static_cast<size_t>(v);
      continue;
    }
    if (arg == "--max-preview-bytes") {
      std::string raw;
      uint64_t v = 0;
      if (!require_non_empty(arg, &raw)) return false;
      if (!ParseUint64Strict(raw, &v) || v < 256 || v > (1u << 20)) {
        *err = "Invalid --max-preview-bytes (expected 256..1048576): " + raw;
        return false;
      }
      opts->engine_cfg.max_preview_bytes = static_cast<size_t>(v);
      continue;
    }
    *err = "Unknown option: " + arg;
    return false;
  }
  return true;
}

void CleanupRuntime(TransportBackendPtr* zenoh_backend) {
  if (zenoh_backend != nullptr) {
    zenoh_backend->reset();
  }
  apollo::cyber::Clear();
  auto* router = HybridTransportRouter::Global();
  router->ClearRoutes();
  router->SetDefaultBackend("local");
  TransportRegistry::Instance()->UnloadAllPlugins();
}

}  // namespace

int main(int argc, char* argv[]) {
  MonitorCliOptions opts;
  std::string parse_err;
  if (!ParseArgs(argc, argv, &opts, &parse_err)) {
    std::cerr << "Error: " << parse_err << "\n";
    PrintUsage(argv[0], std::cerr);
    return 2;
  }
  if (opts.show_help) {
    PrintUsage(argv[0], std::cout);
    return 0;
  }

  // Silence glog on terminal so ncurses display stays completely clean.
  FLAGS_minloglevel = google::GLOG_FATAL;
  FLAGS_alsologtostderr = false;
  FLAGS_colorlogtostderr = false;
  FLAGS_logtostderr = true;

  if (!apollo::cyber::Init(argv[0])) {
    std::cerr << "Error: failed to initialize CyberRT runtime\n";
    return 1;
  }
  InstallSignalHandlers();

  bool zenoh_active = false;
  bool dds_active = false;
  TransportBackendPtr zenoh_backend;
  const bool explicit_plugin = !opts.plugin_path.empty();

  if (opts.enable_zenoh) {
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
    std::string zenoh_cfg = opts.zenoh_config;
    if (zenoh_cfg.empty()) {
      const char* env_cfg = std::getenv("CYBER_ZENOH_CONFIG");
      if (env_cfg != nullptr && env_cfg[0] != '\0') {
        zenoh_cfg = env_cfg;
      } else {
        zenoh_cfg = "mode=peer;multicast=1;shm=0";
      }
    }

    auto* registry = TransportRegistry::Instance();
    std::string loaded_name;
    if (!registry->LoadPlugin(plugin_path, &loaded_name)) {
      if (explicit_plugin) {
        std::cerr << "Error: failed to load Zenoh plugin: " << plugin_path
                  << "\n";
        CleanupRuntime(&zenoh_backend);
        return 1;
      }
    } else {
      auto be = registry->GetBackend(loaded_name);
      if (!be || !be->Init(zenoh_cfg)) {
        if (explicit_plugin) {
          std::cerr << "Error: failed to initialize Zenoh plugin ("
                    << plugin_path << ") with config: " << zenoh_cfg << "\n";
          CleanupRuntime(&zenoh_backend);
          return 1;
        }
      } else {
        HybridTransportRouter::Global()->SetDefaultBackend(loaded_name);
        zenoh_backend = std::move(be);
        zenoh_active = true;
      }
    }
  }

  int rc = 0;
  {
    auto engine = std::make_shared<V11MonitorEngine>(opts.engine_cfg);
    if (zenoh_active) {
      if (!engine->AttachZenohBeacon(zenoh_backend)) {
        if (explicit_plugin) {
          std::cerr << "Error: failed to attach Zenoh topology beacon\n";
          engine->Shutdown();
          CleanupRuntime(&zenoh_backend);
          return 1;
        }
        zenoh_active = false;
      }
    }

#ifdef CYBER_ENABLE_DDS
    apollo::cyber::service_discovery::ChannelManagerPtr channel_manager;
    apollo::cyber::service_discovery::Manager::ChangeConnection dds_conn;
    if (opts.enable_dds) {
      auto* topo = apollo::cyber::service_discovery::TopologyManager::Instance();
      if (topo != nullptr) {
        channel_manager = topo->channel_manager();
      }
      if (channel_manager != nullptr) {
        dds_active = true;
        std::weak_ptr<V11MonitorEngine> weak_engine = engine;
        dds_conn = channel_manager->AddChangeListener(
            [weak_engine](const apollo::cyber::proto::ChangeMsg& change_msg) {
              if (auto eng = weak_engine.lock()) {
                eng->OnLegacyTopologyChange(change_msg);
              }
            });
        std::vector<apollo::cyber::proto::RoleAttributes> role_vec;
        channel_manager->GetWriters(&role_vec);
        for (const auto& role : role_vec) {
          engine->IngestLegacyRole(role, /*is_writer=*/true, /*is_join=*/true);
        }
        role_vec.clear();
        channel_manager->GetReaders(&role_vec);
        for (const auto& role : role_vec) {
          engine->IngestLegacyRole(role, /*is_writer=*/false, /*is_join=*/true);
        }
      }
    }
#endif

    TuiOptions tui_opts;
    tui_opts.refresh_ms = opts.refresh_ms;
    tui_opts.initial_channel = opts.initial_channel;
    if (zenoh_active && dds_active) {
      tui_opts.discovery_mode_label = "Zenoh+DDS";
    } else if (zenoh_active) {
      tui_opts.discovery_mode_label = "Zenoh (Zero-DDS)";
    } else if (dds_active) {
      tui_opts.discovery_mode_label = "Legacy DDS";
    } else {
      tui_opts.discovery_mode_label = "Offline";
    }

    V11MonitorTui tui(engine.get(), std::move(tui_opts));
    rc = tui.Run(&g_stop_requested);

#ifdef CYBER_ENABLE_DDS
    if (channel_manager != nullptr) {
      channel_manager->RemoveChangeListener(dds_conn);
    }
#endif
    engine->Shutdown();
  }

  // Tear down CyberRT runtime BEFORE unloading transport plugins.
  CleanupRuntime(&zenoh_backend);
  return rc;
}
