/******************************************************************************
 * Copyright 2018 The Apollo Authors. All Rights Reserved.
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

#include <getopt.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "cyber/common/environment.h"
#include "cyber/common/file.h"
#include "cyber/common/time_conversion.h"
#include "cyber/init.h"
#include "cyber/record/mcap_reader.h"
#include "cyber/record/mcap_writer.h"
#include "cyber/record/pod_inspector.h"
#include "cyber/tools/cyber_recorder/info.h"
#include "cyber/tools/cyber_recorder/player/player.h"
#include "cyber/tools/cyber_recorder/recorder.h"
#include "cyber/tools/cyber_recorder/recoverer.h"
#include "cyber/tools/cyber_recorder/spliter.h"
#include "cyber/tools/cyber_recorder/mcap_engine.h"
#include "cyber/transport/backend/transport_backend.h"

#include "gflags/gflags.h"
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
#include "gperftools/heap-profiler.h"
#endif
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
#include "gperftools/malloc_extension.h"
#endif
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
#include "gperftools/profiler.h"
#endif

using apollo::cyber::common::GetFileName;
using apollo::cyber::common::StringToUnixSeconds;
using apollo::cyber::common::UnixSecondsToString;
using apollo::cyber::record::HeaderBuilder;
using apollo::cyber::record::Info;
using apollo::cyber::record::Player;
using apollo::cyber::record::PlayParam;
using apollo::cyber::record::Recorder;
using apollo::cyber::record::Recoverer;
using apollo::cyber::record::Spliter;

const char INFO_OPTIONS[] = "h";
const char RECORD_OPTIONS[] = "o:ac:k:i:m:z:hCH";
const char PLAY_OPTIONS[] = "f:ac:k:lr:b:e:s:d:p:h";
const char SPLIT_OPTIONS[] = "f:o:c:k:b:e:h";
const char RECOVER_OPTIONS[] = "f:o:h";

namespace {

constexpr int kOptFormat = 1001;
constexpr int kOptMcap = 1002;
constexpr int kOptZeroDds = 1003;
constexpr int kOptPlugin = 1004;
constexpr int kOptZenohConfig = 1005;
constexpr int kOptBackend = 1006;
constexpr int kOptClock = 1007;
constexpr int kOptClockHz = 1008;
constexpr int kOptClockChannel = 1009;

// Strictly async-signal-safe stop flag (no pointer dereference or C++ calls).
volatile sig_atomic_t g_v11_stop_flag = 0;

void V11SignalHandler(int /*sig*/) { g_v11_stop_flag = 1; }

struct ScopedV11Signals {
  ScopedV11Signals() {
    g_v11_stop_flag = 0;
    struct sigaction sa {};
    sa.sa_handler = V11SignalHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, &old_int_);
    sigaction(SIGTERM, &sa, &old_term_);
  }
  ~ScopedV11Signals() {
    sigaction(SIGINT, &old_int_, nullptr);
    sigaction(SIGTERM, &old_term_, nullptr);
  }
  struct sigaction old_int_ {};
  struct sigaction old_term_ {};
};

struct ScopedPluginUnload {
  apollo::cyber::transport::TransportBackendPtr* held = nullptr;
  ~ScopedPluginUnload() {
    if (held != nullptr) held->reset();
    apollo::cyber::transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }
};

std::string ResolveRelativePath(const std::string& p) {
  if (p.empty() || apollo::cyber::common::PathIsAbsolute(p)) return p;
  std::error_code ec;
  auto cwd = std::filesystem::current_path(ec);
  if (ec || cwd.empty()) return p;
  return (cwd / p).string();
}

bool EndsWithCaseInsensitive(const std::string& str, const std::string& suffix) {
  if (str.size() < suffix.size()) return false;
  const std::size_t off = str.size() - suffix.size();
  for (std::size_t i = 0; i < suffix.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(str[off + i])) !=
        std::tolower(static_cast<unsigned char>(suffix[i]))) {
      return false;
    }
  }
  return true;
}

bool ParseStrictDouble(const char* s, double* out) {
  if (s == nullptr || *s == '\0') return false;
  try {
    std::size_t pos = 0;
    std::string str(s);
    double v = std::stod(str, &pos);
    if (pos != str.size() || !std::isfinite(v)) return false;
    *out = v;
    return true;
  } catch (...) {
    return false;
  }
}

bool ParseStrictNonNegInt(const char* s, int64_t* out) {
  if (s == nullptr || *s == '\0') return false;
  try {
    std::size_t pos = 0;
    std::string str(s);
    int64_t v = std::stoll(str, &pos);
    if (pos != str.size() || v < 0) return false;
    *out = v;
    return true;
  } catch (...) {
    return false;
  }
}

bool ParseMcapCodec(const std::string& codec,
                    apollo::cyber::record::McapCompression* out) {
  if (codec == "none") {
    *out = apollo::cyber::record::McapCompression::kNone;
    return true;
  }
  if (codec == "lz4") {
    *out = apollo::cyber::record::McapCompression::kLz4;
    return true;
  }
  if (codec == "zstd") {
    *out = apollo::cyber::record::McapCompression::kZstd;
    return true;
  }
  return false;
}

apollo::cyber::transport::TransportBackendPtr InitZeroDdsTransport(
    const std::string& plugin_path, const std::string& zenoh_config,
    const std::string& binary_path, std::string* error) {
  auto* reg = apollo::cyber::transport::TransportRegistry::Instance();
  std::string resolved_plugin = plugin_path;
  if (resolved_plugin.empty()) {
    const char* env_p = std::getenv("CYBER_ZENOH_PLUGIN_PATH");
    if (env_p != nullptr && *env_p != '\0') {
      resolved_plugin = env_p;
    }
  }
  if (resolved_plugin.empty()) {
    std::error_code ec;
    std::filesystem::path exe_path =
        std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec || exe_path.empty()) {
      ec.clear();
      if (!binary_path.empty() &&
          binary_path.find('/') != std::string::npos) {
        exe_path = std::filesystem::weakly_canonical(binary_path, ec);
      }
    }
    if (!ec && !exe_path.empty() && exe_path.is_absolute()) {
      const std::filesystem::path bin_dir = exe_path.parent_path();
      const std::vector<std::filesystem::path> candidates = {
          bin_dir / "libcyber_transport_zenoh.so",
          bin_dir.parent_path() / "lib" / "cyber" / "plugins" /
              "libcyber_transport_zenoh.so",
          bin_dir.parent_path() / "lib64" / "cyber" / "plugins" /
              "libcyber_transport_zenoh.so",
          bin_dir.parent_path() / "lib" / "libcyber_transport_zenoh.so",
          bin_dir.parent_path() / "lib64" / "libcyber_transport_zenoh.so",
          bin_dir.parent_path() / "plugins" / "libcyber_transport_zenoh.so",
          bin_dir.parent_path() / "plugins" / "transport_zenoh" /
              "libcyber_transport_zenoh.so",
          "/usr/local/lib/cyber/plugins/libcyber_transport_zenoh.so",
          "/usr/local/lib/libcyber_transport_zenoh.so",
      };
      for (const auto& c : candidates) {
        std::error_code fec;
        if (std::filesystem::is_regular_file(c, fec) && !fec) {
          resolved_plugin = c.string();
          break;
        }
      }
    }
  }

  std::string cfg = zenoh_config;
  if (cfg.empty()) {
    const char* env_cfg = std::getenv("CYBER_ZENOH_CONFIG");
    if (env_cfg != nullptr && *env_cfg != '\0') {
      cfg = env_cfg;
    }
  }

  bool already_loaded = false;
  bool loaded_now = false;
  std::string loaded_name;
  if (!resolved_plugin.empty()) {
    if (!reg->LoadPlugin(resolved_plugin, &loaded_name,
                         /*allow_existing=*/true, &already_loaded)) {
      if (error) {
        *error = "Failed to load transport plugin: " + resolved_plugin;
      }
      return nullptr;
    }
    loaded_now = !already_loaded;
  } else if (!reg->GetBackend("zenoh")) {
    if (reg->LoadPlugin("libcyber_transport_zenoh.so", &loaded_name,
                        /*allow_existing=*/true, &already_loaded)) {
      loaded_now = !already_loaded;
    }
  }

  auto zenoh = reg->GetBackend("zenoh");
  if (!zenoh) {
    if (loaded_now) reg->UnloadAllPlugins();
    if (error) {
      *error =
          "No zero-DDS transport plugin loaded. Pass --plugin "
          "<libcyber_transport_zenoh.so> or set CYBER_ZENOH_PLUGIN_PATH.";
    }
    return nullptr;
  }
  if (loaded_now) {
    if (!zenoh->Init(cfg)) {
      zenoh.reset();
      reg->UnloadAllPlugins();
      if (error) {
        *error = "Failed to initialize Zenoh transport backend";
      }
      return nullptr;
    }
    apollo::cyber::transport::HybridTransportRouter::Global()
        ->SetDefaultBackend("zenoh");
  }
  return zenoh;
}

}  // namespace

void DisplayUsage(const std::string& binary);
void DisplayUsage(const std::string& binary, const std::string& command);
void DisplayUsage(const std::string& binary, const std::string& command,
                  const std::string& options);

void DisplayUsage(const std::string& binary) {
  std::cout << "usage: " << binary << " <command> [<args>]\n"
            << "The " << binary << " commands are:\n"
            << "\tinfo\tShow information of an exist record (.record or .mcap).\n"
            << "\tplay\tPlay an exist record (.record or zero-DDS .mcap).\n"
            << "\trecord\tRecord topics (.record or zero-DDS .mcap).\n"
            << "\tsplit\tSplit an exist record.\n"
            << "\trecover\tRecover an exist record.\n"
            << "\tdecode\tDecode POD messages from an MCAP or legacy .record file.\n"
            << "\tconvert\tConvert an exist record to MCAP v0 (-f in.record -o out.mcap [-z zstd|lz4|none]).\n"
            << std::endl;
}

void DisplayUsage(const std::string& binary, const std::string& command) {
  if (command == "info") {
    std::cout << "usage: cyber_recorder info file" << std::endl;
    std::cout << "usage: " << binary << " " << command << " [options]"
              << std::endl;
    DisplayUsage(binary, command, INFO_OPTIONS);
    return;
  }

  std::cout << "usage: " << binary << " " << command << " [options]"
            << std::endl;
  if (command == "record") {
    DisplayUsage(binary, command, RECORD_OPTIONS);
    std::cout << "\t--format <record|mcap>\t\toutput format (auto-detected from .mcap)\n"
              << "\t--mcap, --zero-dds\t\trecord directly to MCAP v0 over V11 zero-DDS transport\n"
              << "\t--plugin <path>\t\t\ttransport plugin .so path for zero-DDS mode\n"
              << "\t--zenoh-config <kv>\t\tZenoh backend config string\n"
              << "\t--backend <name>\t\tpin HybridTransportRouter backend\n";
  } else if (command == "play") {
    DisplayUsage(binary, command, PLAY_OPTIONS);
    std::cout << "\t--zero-dds, --mcap\t\tforce V11 zero-DDS MCAP playback\n"
              << "\t--plugin <path>\t\t\ttransport plugin .so path for zero-DDS mode\n"
              << "\t--zenoh-config <kv>\t\tZenoh backend config string\n"
              << "\t--backend <name>\t\tpin HybridTransportRouter backend\n"
              << "\t--clock\t\t\t\tpublish simulated /clock ticks (ZCK1) during zero-DDS MCAP playback\n"
              << "\t--clock-hz <hz>\t\t\tsimulated clock publish frequency (default: 100.0)\n"
              << "\t--clock-channel <topic>\t\tsimulated clock topic (default: /clock)\n";
  } else if (command == "split") {
    DisplayUsage(binary, command, SPLIT_OPTIONS);
  } else if (command == "recover") {
    DisplayUsage(binary, command, RECOVER_OPTIONS);
  } else if (command == "convert") {
    std::cout << "usage: " << binary
              << " convert -f <input.record> [-o <output.mcap>] [-z zstd|lz4|none] [--to-mcap]"
              << std::endl;
  } else if (command == "decode") {
    std::cout << "usage: " << binary
              << " decode -f <in.mcap|in.record> [-c TOPIC] [--field PATH]"
                 " [--schema FILE.json] [--format text|csv|plot]"
                 " [--limit N] [--begin-ns N] [--end-ns N]"
              << std::endl;
    std::cout << "\t-f, --file <file>\t\tinput MCAP or legacy .record file\n"
              << "\t-c, --channel <topic>\t\tdecode only the specified channel\n"
              << "\t--field <path>\t\t\tnumeric scalar field path (required for csv/plot)\n"
              << "\t--schema <file>\t\texplicit POD schema JSON (raw MCAP / legacy .record)\n"
              << "\t--format <text|csv|plot>\toutput format (default: text)\n"
              << "\t--limit <N>\t\t\tstop after N decoded messages\n"
              << "\t--begin-ns <N>\t\t\tinclude log_time >= N\n"
              << "\t--end-ns <N>\t\t\tinclude log_time <= N\n"
              << "\t-h, --help\t\t\tshow help message\n";
  } else {
    std::cout << "Unknown command: " << command << std::endl;
    DisplayUsage(binary);
  }
}

void DisplayUsage(const std::string& binary, const std::string& command,
                  const std::string& options) {
  for (char option : options) {
    switch (option) {
      case 'f':
        std::cout << "\t-f, --file <file>\t\t\tinput record file" << std::endl;
        break;
      case 'o':
        std::cout << "\t-o, --output <file>\t\t\toutput record file"
                  << std::endl;
        break;
      case 'a':
        std::cout << "\t-a, --all\t\t\t\t" << command << " all" << std::endl;
        break;
      case 'c':
        std::cout << "\t-c, --white-channel <name>\t\tonly " << command
                  << " the specified channel" << std::endl;
        break;
      case 'k':
        std::cout << "\t-k, --black-channel <name>\t\tnot " << command
                  << " the specified channel" << std::endl;
        break;
      case 'l':
        std::cout << "\t-l, --loop\t\t\t\tloop " << command << std::endl;
        break;
      case 'r':
        std::cout << "\t-r, --rate <1.0>\t\t\tmultiply the " << command
                  << " rate by FACTOR" << std::endl;
        break;
      case 'b':
        std::cout << "\t-b, --begin 2018-07-01-00:00:00\t" << command
                  << " the record begin at" << std::endl;
        break;
      case 'e':
        std::cout << "\t-e, --end 2018-07-01-00:01:00\t\t" << command
                  << " the record end at" << std::endl;
        break;
      case 's':
        std::cout << "\t-s, --start <seconds>\t\t\t" << command
                  << " started at n seconds" << std::endl;
        break;
      case 'd':
        std::cout << "\t-d, --delay <seconds>\t\t\t" << command
                  << " delayed n seconds" << std::endl;
        break;
      case 'p':
        std::cout << "\t-p, --preload <seconds>\t\t\t" << command
                  << " after trying to preload n second(s)" << std::endl;
        break;
      case 'i':
        std::cout << "\t-i, --segment-interval <seconds>\t" << command
                  << " segmented every n second(s)" << std::endl;
        break;
      case 'm':
        std::cout << "\t-m, --segment-size <MB>\t\t\t" << command
                  << " segmented every n megabyte(s)" << std::endl;
        break;
      case 'z':
        std::cout << "\t-z, --compression <zstd|lz4|none>\tMCAP chunk compression codec"
                  << std::endl;
        break;
      case 'h':
        std::cout << "\t-h, --help\t\t\t\tshow help message" << std::endl;
        break;
      case 'H':
        std::cout << "\t-H, --heap-profule\t\t\t\tprofile heap info"
                  << std::endl;
        break;
      case 'C':
        std::cout << "\t-C, --cpu-profule\t\t\t\tprofile cpu info" << std::endl;
        break;
      case ':':
        break;
      default:
        std::cout << "unknown option: -" << option;
        break;
    }
  }
}

namespace {

bool ParseDecodeU64(const std::string& s, uint64_t* out) {
  if (s.empty() || out == nullptr) return false;
  uint64_t v = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return false;
    const uint64_t d = static_cast<uint64_t>(c - '0');
    if (v > (std::numeric_limits<uint64_t>::max() - d) / 10) return false;
    v = v * 10 + d;
  }
  *out = v;
  return true;
}

void PrintDecodeUsage(const std::string& binary) {
  DisplayUsage(binary, "decode");
}

int RunDecodeCommand(int argc, char** argv, const std::string& binary) {
  apollo::cyber::record::PodDecodeOptions opts;
  bool seen_file = false;
  bool seen_channel = false;
  bool seen_field = false;
  bool seen_schema = false;
  bool seen_format = false;
  bool seen_limit = false;
  bool seen_begin = false;
  bool seen_end = false;

  auto option_error = [&](const std::string& msg) {
    std::cerr << "decode: " << msg << std::endl;
    return 2;
  };

  for (int i = 2; i < argc; ++i) {
    std::string arg(argv[i]);
    std::string name = arg;
    std::string inline_value;
    bool has_inline = false;
    if (arg.rfind("--", 0) == 0) {
      const size_t eq = arg.find('=');
      if (eq != std::string::npos) {
        name = arg.substr(0, eq);
        inline_value = arg.substr(eq + 1);
        has_inline = true;
      }
    }
    if ((name == "-h" || name == "--help") && !has_inline) {
      PrintDecodeUsage(binary);
      return 0;
    }
    auto take_value = [&](const std::string& opt, std::string* out) -> bool {
      if (has_inline) {
        *out = inline_value;
        return true;
      }
      if (i + 1 >= argc) {
        std::cerr << "Missing value for option: " << opt << std::endl;
        return false;
      }
      *out = argv[++i];
      return true;
    };

    if (name == "-f" || name == "--file") {
      if (seen_file) return option_error("duplicate -f/--file option");
      std::string value;
      if (!take_value(name, &value)) return 2;
      if (value.empty()) return option_error("empty input file path");
      opts.input_file = value;
      seen_file = true;
    } else if (name == "-c" || name == "--channel" ||
               name == "--white-channel") {
      if (seen_channel) return option_error("duplicate -c/--channel option");
      std::string value;
      if (!take_value(name, &value)) return 2;
      if (value.empty()) return option_error("empty channel name");
      opts.channel = value;
      seen_channel = true;
    } else if (name == "--field") {
      if (seen_field) return option_error("duplicate --field option");
      std::string value;
      if (!take_value(name, &value)) return 2;
      if (value.empty()) return option_error("empty --field path");
      opts.field = value;
      seen_field = true;
    } else if (name == "--schema") {
      if (seen_schema) return option_error("duplicate --schema option");
      std::string value;
      if (!take_value(name, &value)) return 2;
      if (value.empty()) return option_error("empty --schema file path");
      opts.schema_file = value;
      seen_schema = true;
    } else if (name == "--format") {
      if (seen_format) return option_error("duplicate --format option");
      std::string value;
      if (!take_value(name, &value)) return 2;
      if (value == "text") {
        opts.format = apollo::cyber::record::PodDecodeFormat::kText;
      } else if (value == "csv") {
        opts.format = apollo::cyber::record::PodDecodeFormat::kCsv;
      } else if (value == "plot") {
        opts.format = apollo::cyber::record::PodDecodeFormat::kPlot;
      } else {
        return option_error("unsupported --format value: " + value);
      }
      seen_format = true;
    } else if (name == "--limit") {
      if (seen_limit) return option_error("duplicate --limit option");
      std::string value;
      if (!take_value(name, &value)) return 2;
      uint64_t parsed = 0;
      if (!ParseDecodeU64(value, &parsed)) {
        return option_error("invalid --limit value: " + value);
      }
      opts.has_limit = true;
      opts.limit = parsed;
      seen_limit = true;
    } else if (name == "--begin-ns") {
      if (seen_begin) return option_error("duplicate --begin-ns option");
      std::string value;
      if (!take_value(name, &value)) return 2;
      uint64_t parsed = 0;
      if (!ParseDecodeU64(value, &parsed)) {
        return option_error("invalid --begin-ns value: " + value);
      }
      opts.has_begin_ns = true;
      opts.begin_ns = parsed;
      seen_begin = true;
    } else if (name == "--end-ns") {
      if (seen_end) return option_error("duplicate --end-ns option");
      std::string value;
      if (!take_value(name, &value)) return 2;
      uint64_t parsed = 0;
      if (!ParseDecodeU64(value, &parsed)) {
        return option_error("invalid --end-ns value: " + value);
      }
      opts.has_end_ns = true;
      opts.end_ns = parsed;
      seen_end = true;
    } else {
      return option_error("unknown option: " + arg);
    }
  }

  if (opts.input_file.empty()) {
    return option_error("must specify input file (-f)");
  }
  if ((opts.format == apollo::cyber::record::PodDecodeFormat::kCsv ||
       opts.format == apollo::cyber::record::PodDecodeFormat::kPlot) &&
      opts.field.empty()) {
    return option_error("--format csv/plot requires --field <PATH>");
  }
  if (opts.format == apollo::cyber::record::PodDecodeFormat::kPlot &&
      opts.channel.empty()) {
    return option_error("--format plot requires a single channel (-c TOPIC)");
  }
  if (opts.has_begin_ns && opts.has_end_ns &&
      opts.begin_ns > opts.end_ns) {
    return option_error("--begin-ns must be <= --end-ns");
  }
  opts.out = &std::cout;
  opts.err = &std::cerr;
  const auto result = apollo::cyber::record::InspectPodFile(opts);
  if (result.fatal) return 1;
  if (result.decoded == 0) {
    if (result.failed == 0) {
      std::cerr << "decode: no decoded data" << std::endl;
    }
    return 1;
  }
  if (result.failed > 0) return 1;
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  std::string binary = GetFileName(std::string(argv[0]));
  if (argc < 2) {
    DisplayUsage(binary);
    return -1;
  }
  const std::string command(argv[1]);
  if (command == "-h" || command == "--help") {
    DisplayUsage(binary);
    return 0;
  }
  if (command == "decode") {
    return RunDecodeCommand(argc, argv, binary);
  }
  if (command == "convert") {
    std::string input_file;
    std::string output_file;
    std::string codec = "zstd";
    for (int i = 2; i < argc; ++i) {
      std::string arg = argv[i];
      if (arg == "-f" || arg == "--file") {
        if (i + 1 >= argc) {
          std::cout << "Missing value for option: " << arg << std::endl;
          return -1;
        }
        input_file = argv[++i];
      } else if (arg == "-o" || arg == "--output") {
        if (i + 1 >= argc) {
          std::cout << "Missing value for option: " << arg << std::endl;
          return -1;
        }
        output_file = argv[++i];
      } else if (arg == "-z" || arg == "--compression") {
        if (i + 1 >= argc) {
          std::cout << "Missing value for option: " << arg << std::endl;
          return -1;
        }
        codec = argv[++i];
      } else if (arg == "--to-mcap") {
        // Explicit MCAP target flag accepted for CLI compatibility.
      } else if (arg == "-h" || arg == "--help") {
        std::cout << "usage: " << binary
                  << " convert -f <input.record> [-o <output.mcap>] [-z zstd|lz4|none] [--to-mcap]"
                  << std::endl;
        return 0;
      } else {
        std::cout << "Unknown convert option: " << arg << std::endl;
        return -1;
      }
    }
    if (input_file.empty()) {
      std::cout << "Must specify input record file (-f)." << std::endl;
      return -1;
    }
    if (output_file.empty()) {
      output_file = input_file + ".mcap";
    }
    std::error_code ec;
    if (std::filesystem::exists(input_file, ec) &&
        std::filesystem::exists(output_file, ec) &&
        std::filesystem::equivalent(input_file, output_file, ec)) {
      std::cout << "Refusing to overwrite input record file with output MCAP."
                << std::endl;
      return -1;
    }
    apollo::cyber::record::McapWriterOptions opts;
    if (!ParseMcapCodec(codec, &opts.compression)) {
      std::cout << "Unsupported MCAP compression codec: " << codec << std::endl;
      return -1;
    }
    std::string err;
    if (!apollo::cyber::record::ConvertRecordToMcap(input_file, output_file,
                                                    opts, &err)) {
      std::cout << "Convert to MCAP failed: " << err << std::endl;
      return -1;
    }
    std::cout << "Converted " << input_file << " -> " << output_file
              << " (codec=" << codec << ")" << std::endl;
    return 0;
  }

  int long_index = 0;
  const std::string short_opts = "f:c:k:o:alr:b:e:s:d:p:i:m:z:hCH";
  static const struct option long_opts[] = {
      {"files", required_argument, nullptr, 'f'},
      {"file", required_argument, nullptr, 'f'},
      {"white-channel", required_argument, nullptr, 'c'},
      {"black-channel", required_argument, nullptr, 'k'},
      {"output", required_argument, nullptr, 'o'},
      {"all", no_argument, nullptr, 'a'},
      {"loop", no_argument, nullptr, 'l'},
      {"rate", required_argument, nullptr, 'r'},
      {"begin", required_argument, nullptr, 'b'},
      {"end", required_argument, nullptr, 'e'},
      {"start", required_argument, nullptr, 's'},
      {"delay", required_argument, nullptr, 'd'},
      {"preload", required_argument, nullptr, 'p'},
      {"segment-interval", required_argument, nullptr, 'i'},
      {"segment-size", required_argument, nullptr, 'm'},
      {"compression", required_argument, nullptr, 'z'},
      {"format", required_argument, nullptr, kOptFormat},
      {"mcap", no_argument, nullptr, kOptMcap},
      {"zero-dds", no_argument, nullptr, kOptZeroDds},
      {"plugin", required_argument, nullptr, kOptPlugin},
      {"zenoh-config", required_argument, nullptr, kOptZenohConfig},
      {"backend", required_argument, nullptr, kOptBackend},
      {"clock", no_argument, nullptr, kOptClock},
      {"clock-hz", required_argument, nullptr, kOptClockHz},
      {"clock-channel", required_argument, nullptr, kOptClockChannel},
      {"help", no_argument, nullptr, 'h'},
      {"cpu-profile", no_argument, nullptr, 'C'},
      {"heap-profule", no_argument, nullptr, 'H'},
      {nullptr, 0, nullptr, 0}};

  std::vector<std::string> opt_file_vec;
  std::vector<std::string> opt_output_vec;
  std::vector<std::string> opt_white_channels;
  std::vector<std::string> opt_black_channels;
  static bool enable_cpu_profile = false;
  static bool enable_heap_profile = false;
  bool opt_all = false;
  bool opt_loop = false;
  float opt_rate = 1.0f;
  uint64_t opt_begin = 0;
  uint64_t opt_end = std::numeric_limits<uint64_t>::max();
  double opt_start = 0.0;
  uint64_t opt_delay = 0;
  uint32_t opt_preload = 3;
  std::string opt_compression = "zstd";
  std::string opt_format;
  bool opt_mcap = false;
  bool opt_zero_dds = false;
  std::string opt_plugin;
  std::string opt_zenoh_config;
  std::string opt_backend;
  bool opt_clock = false;
  bool opt_clock_hz_set = false;
  bool opt_clock_channel_set = false;
  double opt_clock_hz = 100.0;
  std::string opt_clock_channel = "/clock";
  auto opt_header = HeaderBuilder::GetHeader();

  // Skip argv[1] (subcommand) when running getopt_long.
  optind = 2;
  do {
    int opt =
        getopt_long(argc, argv, short_opts.c_str(), long_opts, &long_index);
    if (opt == -1) {
      break;
    }
    switch (opt) {
      case 'C':
        enable_cpu_profile = true;
        break;
      case 'H':
        enable_heap_profile = true;
        break;
      case 'f':
        opt_file_vec.emplace_back(ResolveRelativePath(std::string(optarg)));
        for (int i = optind; i < argc; i++) {
          if (*argv[i] != '-') {
            opt_file_vec.emplace_back(ResolveRelativePath(std::string(argv[i])));
            optind = i + 1;
          } else {
            break;
          }
        }
        break;
      case 'c':
        opt_white_channels.emplace_back(std::string(optarg));
        for (int i = optind; i < argc; i++) {
          if (*argv[i] != '-') {
            opt_white_channels.emplace_back(std::string(argv[i]));
            optind = i + 1;
          } else {
            break;
          }
        }
        break;
      case 'k':
        opt_black_channels.emplace_back(std::string(optarg));
        for (int i = optind; i < argc; i++) {
          if (*argv[i] != '-') {
            opt_black_channels.emplace_back(std::string(argv[i]));
            optind = i + 1;
          } else {
            break;
          }
        }
        break;
      case 'o':
        opt_output_vec.push_back(ResolveRelativePath(std::string(optarg)));
        break;
      case 'a':
        opt_all = true;
        break;
      case 'l':
        opt_loop = true;
        break;
      case 'r': {
        double v = 0.0;
        if (!ParseStrictDouble(optarg, &v) || v <= 0.0 || v > 1e6) {
          std::cout << "Invalid argument: -r/--rate " << std::string(optarg)
                    << std::endl;
          return -1;
        }
        opt_rate = static_cast<float>(v);
        break;
      }
      case 'b':
        opt_begin =
            StringToUnixSeconds(std::string(optarg)) * 1000 * 1000 * 1000ULL;
        break;
      case 'e':
        opt_end =
            StringToUnixSeconds(std::string(optarg)) * 1000 * 1000 * 1000ULL;
        break;
      case 's': {
        double v = 0.0;
        if (!ParseStrictDouble(optarg, &v) || v < 0.0 || v > 1e9) {
          std::cout << "Invalid argument: -s/--start " << std::string(optarg)
                    << std::endl;
          return -1;
        }
        opt_start = v;
        break;
      }
      case 'd': {
        int64_t v = 0;
        if (!ParseStrictNonNegInt(optarg, &v) || v > 1000000000LL) {
          std::cout << "Invalid argument: -d/--delay " << std::string(optarg)
                    << std::endl;
          return -1;
        }
        opt_delay = static_cast<uint64_t>(v);
        break;
      }
      case 'p': {
        int64_t v = 0;
        if (!ParseStrictNonNegInt(optarg, &v) ||
            v > std::numeric_limits<uint32_t>::max()) {
          std::cout << "Invalid argument: -p/--preload " << std::string(optarg)
                    << std::endl;
          return -1;
        }
        opt_preload = static_cast<uint32_t>(v);
        break;
      }
      case 'i': {
        int64_t interval_s = 0;
        if (!ParseStrictNonNegInt(optarg, &interval_s)) {
          std::cout << "Invalid argument: -i/--segment-interval "
                    << std::string(optarg) << std::endl;
          return -1;
        }
        opt_header.set_segment_interval(static_cast<uint64_t>(interval_s) *
                                        1000000000ULL);
        break;
      }
      case 'm': {
        int64_t size_mb = 0;
        if (!ParseStrictNonNegInt(optarg, &size_mb)) {
          std::cout << "Invalid argument: -m/--segment-size "
                    << std::string(optarg) << std::endl;
          return -1;
        }
        opt_header.set_segment_raw_size(static_cast<uint64_t>(size_mb) * 1024 *
                                        1024ULL);
        break;
      }
      case 'z':
        opt_compression = std::string(optarg);
        break;
      case kOptFormat:
        opt_format = std::string(optarg);
        if (opt_format != "record" && opt_format != "mcap") {
          std::cout << "Unsupported --format value: " << opt_format
                    << " (expected 'record' or 'mcap')" << std::endl;
          return -1;
        }
        break;
      case kOptMcap:
        opt_mcap = true;
        break;
      case kOptZeroDds:
        opt_zero_dds = true;
        break;
      case kOptPlugin:
        opt_plugin = std::string(optarg);
        break;
      case kOptZenohConfig:
        opt_zenoh_config = std::string(optarg);
        break;
      case kOptBackend:
        opt_backend = std::string(optarg);
        break;
      case kOptClock:
        opt_clock = true;
        break;
      case kOptClockHz: {
        double v = 0.0;
        if (!ParseStrictDouble(optarg, &v) ||
            v < apollo::cyber::kMinClockPublishHz ||
            v > apollo::cyber::kMaxClockPublishHz) {
          std::cout << "Invalid argument: --clock-hz " << std::string(optarg)
                    << " (expected finite value in [0.01, 10000])" << std::endl;
          return -1;
        }
        opt_clock_hz = v;
        opt_clock_hz_set = true;
        break;
      }
      case kOptClockChannel:
        opt_clock_channel = std::string(optarg);
        if (opt_clock_channel.empty()) {
          std::cout << "Invalid argument: --clock-channel must not be empty"
                    << std::endl;
          return -1;
        }
        opt_clock_channel_set = true;
        break;
      case 'h':
        DisplayUsage(binary, command);
        return 0;
      case '?':
      default:
        DisplayUsage(binary, command);
        return -1;
    }
  } while (true);

  if (opt_format == "record" && (opt_mcap || opt_zero_dds)) {
    std::cout << "Conflicting options: --format record cannot be combined with "
                 "--mcap or --zero-dds."
              << std::endl;
    return -1;
  }
  const bool any_clock_opt = opt_clock || opt_clock_hz_set || opt_clock_channel_set;
  if (any_clock_opt && command != "play") {
    std::cout << "--clock, --clock-hz, and --clock-channel are only supported "
                 "with the 'play' command."
              << std::endl;
    return -1;
  }
  if ((opt_clock_hz_set || opt_clock_channel_set) && !opt_clock) {
    std::cout << "--clock-hz and --clock-channel require --clock." << std::endl;
    return -1;
  }

  // cyber_recorder info
  if (command == "info") {
    std::string file_path;
    if (optind < argc) {
      file_path = ResolveRelativePath(std::string(argv[optind]));
    }
    if (file_path.empty() || optind + 1 < argc) {
      std::cout << "usage: cyber_recorder info file" << std::endl;
      return -1;
    }
    std::error_code ec;
    if (!std::filesystem::exists(file_path, ec)) {
      std::cerr << "File does not exist: " << file_path << std::endl;
      return -1;
    }
    // Zero-DDS O(1) MCAP info path: no cyber::Init() / FastDDS required.
    if (apollo::cyber::record::IsMcapFile(file_path) ||
        EndsWithCaseInsensitive(file_path, ".mcap")) {
      apollo::cyber::record::McapStreamReader probe;
      std::string err;
      if (!probe.Open(file_path, apollo::cyber::record::McapReadOptions{},
                      &err)) {
        std::cerr << "open mcap file error: " << err << " (file: " << file_path
                  << ")" << std::endl;
        return -1;
      }
      probe.Close();
      Info info;
      return info.Display(file_path) ? 0 : -1;
    }
    ::apollo::cyber::Init(argv[0]);
    Info info;
    bool info_result = info.Display(file_path);
    return info_result ? 0 : -1;
  } else if (command == "recover") {
    if (opt_file_vec.empty()) {
      std::cout << "MUST specify file option (-f)." << std::endl;
      return -1;
    }
    if (opt_file_vec.size() > 1 || opt_output_vec.size() > 1) {
      std::cout << "TOO many input/output file option (-f/-o)." << std::endl;
      return -1;
    }
    if (opt_output_vec.empty()) {
      std::string default_output_file = opt_file_vec[0] + ".recover";
      opt_output_vec.push_back(default_output_file);
    }
    ::apollo::cyber::Init(argv[0]);
    Recoverer recoverer(opt_file_vec[0], opt_output_vec[0]);
    bool recover_result = recoverer.Proc();
    return recover_result ? 0 : -1;
  }

  if (command == "play") {
    if (opt_file_vec.empty()) {
      std::cout << "MUST specify file option (-f)." << std::endl;
      return -1;
    }
    std::error_code ec;
    std::size_t mcap_count = 0;
    for (const auto& f : opt_file_vec) {
      if (!std::filesystem::exists(f, ec)) {
        std::cerr << "File does not exist: " << f << std::endl;
        return -1;
      }
      if (apollo::cyber::record::IsMcapFile(f) ||
          EndsWithCaseInsensitive(f, ".mcap")) {
        ++mcap_count;
      }
    }
    if (mcap_count > 0 && mcap_count < opt_file_vec.size()) {
      std::cout << "Cannot mix legacy .record and .mcap files in a single play "
                   "command."
                << std::endl;
      return -1;
    }
    const bool use_v11_mcap_play =
        (opt_format != "record") &&
        ((mcap_count == opt_file_vec.size()) || opt_mcap || opt_zero_dds ||
         opt_format == "mcap");
    if (any_clock_opt && !use_v11_mcap_play) {
      std::cout << "--clock is only supported in V11 zero-DDS MCAP playback "
                   "mode (.mcap or --zero-dds)."
                << std::endl;
      return -1;
    }
    if (use_v11_mcap_play) {
      std::string err;
      auto zenoh =
          InitZeroDdsTransport(opt_plugin, opt_zenoh_config, argv[0], &err);
      if (!zenoh) {
        std::cerr << err << std::endl;
        return -1;
      }
      ScopedPluginUnload plugin_guard{&zenoh};
      ScopedV11Signals sig_guard;

      apollo::cyber::record::V11McapPlayOptions popts;
      popts.file_paths = opt_file_vec;
      if (!opt_all) {
        popts.white_channels = opt_white_channels;
      }
      popts.black_channels = opt_black_channels;
      popts.play_rate = static_cast<double>(opt_rate);
      popts.loop = opt_loop;
      popts.begin_time_ns = opt_begin;
      popts.end_time_ns = opt_end;
      popts.start_offset_s = opt_start;
      popts.delay_s = static_cast<double>(opt_delay);
      popts.pinned_backend = opt_backend;
      popts.publish_clock = opt_clock;
      popts.clock_hz = opt_clock_hz;
      popts.clock_channel = opt_clock_channel;

      apollo::cyber::record::V11McapPlayer player;
      const bool ok = player.Play(popts, zenoh, &err, &g_v11_stop_flag);
      if (!ok) {
        std::cerr << "V11 MCAP play failed: " << err << std::endl;
        return -1;
      }
      std::cout << "V11 MCAP playback finished: " << player.played_messages()
                << " messages published." << std::endl;
      return 0;
    }

    ::apollo::cyber::Init(argv[0], "cyber_recorder");
    PlayParam play_param;
    play_param.is_play_all_channels = opt_all || opt_white_channels.empty();
    play_param.is_loop_playback = opt_loop;
    play_param.play_rate = opt_rate;
    play_param.begin_time_ns = opt_begin;
    play_param.end_time_ns = opt_end;
    play_param.start_time_s = opt_start;
    play_param.delay_time_s = opt_delay;
    play_param.preload_time_s = opt_preload;
    play_param.files_to_play.insert(opt_file_vec.begin(), opt_file_vec.end());
    play_param.black_channels.insert(opt_black_channels.begin(),
                                     opt_black_channels.end());
    play_param.channels_to_play.insert(opt_white_channels.begin(),
                                       opt_white_channels.end());
    Player player(play_param);
    const bool play_result = player.Init() && player.Start();
    return play_result ? 0 : -1;
  } else if (command == "record") {
    if (opt_white_channels.empty() && !opt_all) {
      std::cout
          << "MUST specify channels option (-c) or all channels option (-a)."
          << std::endl;
      return -1;
    }
    if (opt_output_vec.size() > 1) {
      std::cout << "TOO many output file option (-o)." << std::endl;
      return -1;
    }
    const bool use_v11_mcap_record =
        (opt_format != "record") &&
        (opt_mcap || opt_zero_dds || opt_format == "mcap" ||
         (!opt_output_vec.empty() &&
          EndsWithCaseInsensitive(opt_output_vec[0], ".mcap")));
    if (use_v11_mcap_record) {
      if (opt_output_vec.empty()) {
        opt_output_vec.push_back(ResolveRelativePath(
            UnixSecondsToString(time(nullptr), "%Y%m%d%H%M%S") + ".mcap"));
      }
      apollo::cyber::record::V11McapRecordOptions ropts;
      ropts.output_path = opt_output_vec[0];
      if (!ParseMcapCodec(opt_compression, &ropts.compression)) {
        std::cout << "Unsupported MCAP compression codec: " << opt_compression
                  << std::endl;
        return -1;
      }
      ropts.record_all = opt_all;
      ropts.white_channels = opt_white_channels;
      ropts.black_channels = opt_black_channels;
      ropts.pinned_backend = opt_backend;

      std::string err;
      auto zenoh =
          InitZeroDdsTransport(opt_plugin, opt_zenoh_config, argv[0], &err);
      if (!zenoh) {
        std::cerr << err << std::endl;
        return -1;
      }
      ScopedPluginUnload plugin_guard{&zenoh};
      ScopedV11Signals sig_guard;

      apollo::cyber::record::V11McapRecorder recorder;
      if (!recorder.Start(ropts, zenoh, &err)) {
        std::cerr << "V11 MCAP record start failed: " << err << std::endl;
        return -1;
      }
      std::cout << "Recording zero-DDS MCAP to " << ropts.output_path
                << " (codec=" << opt_compression << "). Press Ctrl+C to stop."
                << std::endl;
      while (g_v11_stop_flag == 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
      const bool ok = recorder.Stop(&err);
      if (!ok) {
        std::cerr << "V11 MCAP record stop failed: " << err << std::endl;
        return -1;
      }
      std::cout << "V11 MCAP recording finished: "
                << recorder.recorded_messages() << " recorded, "
                << recorder.dropped_messages() << " dropped." << std::endl;
      return 0;
    }

    if (opt_output_vec.empty()) {
      opt_output_vec.push_back(ResolveRelativePath(
          UnixSecondsToString(time(nullptr), "%Y%m%d%H%M%S") + ".record"));
    }
    ::apollo::cyber::Init(argv[0]);
    auto recorder = std::make_shared<Recorder>(opt_output_vec[0], opt_all,
                                               opt_white_channels,
                                               opt_black_channels, opt_header);
    std::signal(SIGTERM, [](int sig) {
      apollo::cyber::OnShutdown(sig);
      if (enable_cpu_profile) {
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
        ProfilerStop();
#endif
      }
      if (enable_heap_profile) {
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
        HeapProfilerDump("Befor shutdown");
#endif
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
        HeapProfilerStop();
#endif
      }
    });

    std::signal(SIGINT, [](int sig) {
      apollo::cyber::OnShutdown(sig);
      if (enable_cpu_profile) {
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
        ProfilerStop();
#endif
      }
      if (enable_heap_profile) {
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
        HeapProfilerDump("Befor shutdown");
#endif
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
        HeapProfilerStop();
#endif
      }
    });

    auto base_name = std::string(argv[0]) + std::string(".prof");
    if (enable_cpu_profile) {
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
      ProfilerStart(base_name.c_str());
#endif
    }
    if (enable_heap_profile) {
#if defined(CYBER_ENABLE_GPERFTOOLS) && __has_include("gperftools/profiler.h")
      HeapProfilerStart(base_name.c_str());
#endif
    }
    bool record_result = recorder->Start();
    if (record_result) {
      while (!::apollo::cyber::IsShutdown()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
      record_result = recorder->Stop();
    }
    return record_result ? 0 : -1;
  } else if (command == "split") {
    if (opt_file_vec.empty()) {
      std::cout << "Must specify file option (-f)." << std::endl;
      return -1;
    }
    if (opt_file_vec.size() > 1 || opt_output_vec.size() > 1) {
      std::cout << "Too many input/output file option (-f/-o)." << std::endl;
      return -1;
    }
    if (opt_output_vec.empty()) {
      std::string default_output_file = opt_file_vec[0] + ".split";
      opt_output_vec.push_back(default_output_file);
    }
    ::apollo::cyber::Init(argv[0]);
    Spliter spliter(opt_file_vec[0], opt_output_vec[0], opt_white_channels,
                    opt_black_channels, opt_begin, opt_end);
    bool split_result = spliter.Proc();
    return split_result ? 0 : -1;
  }

  // unknown command
  DisplayUsage(binary, command);
  return -1;
}
