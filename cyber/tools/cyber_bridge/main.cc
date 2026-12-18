// Copyright 2026 The CyberRT V11 Authors. All rights reserved.
// Licensed under the Apache License, Version 2.0; see LICENSE.
#include <chrono>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

#include CYBER_BRIDGE_HEADER
#include "cyber/node/dynamic_bridge.h"
#include "cyber/node/dynamic_channel.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/backend/zenoh_matching.h"

namespace {
namespace transport = apollo::cyber::transport;
namespace dynamic = apollo::cyber::dynamic_channel_detail;
namespace sec = transport::security;
using DynamicType = CYBER_BRIDGE_TYPE;
using Bridge = apollo::cyber::DynamicBridge<DynamicType>;
using Backend = transport::TransportBackendPtr;
constexpr char kIoxInitConfig[] = "wait_ms=1";
constexpr auto kStopPollInterval = std::chrono::milliseconds(50);
volatile std::sig_atomic_t g_stop_requested = 0;
void HandleStopSignal(int) { g_stop_requested = 1; }
bool InstallSignalHandlers() {
  struct sigaction action {};
  action.sa_handler = HandleStopSignal;
  sigemptyset(&action.sa_mask);
  return ::sigaction(SIGINT, &action, nullptr) == 0 &&
         ::sigaction(SIGTERM, &action, nullptr) == 0;
}
struct Options {
  std::string iox, zenoh, config;
  std::vector<std::string> channels;
  bool lazy_local = false;
};
struct ParseResult { bool ok = false, help = false; std::string error; Options options; };
struct ChannelSnapshot {
  std::string channel;
  bool active;
  uint64_t converted, sent, errors, dropped, cancelled;
};
void PrintUsage(std::ostream& out) {
  out << "Usage: cyber_bridge --iox <plugin.so> --zenoh <plugin.so> "
         "[--config <spec>] [--lazy-local] --channel <exact-channel> "
         "[--channel ...]\n"
      << "One-way outbound bridge for " << DynamicType::kTypeName << ".\n"
      << "  --iox, --zenoh  Transport plugin paths\n"
      << "  --config        Zenoh backend configuration\n"
      << "  --channel       Exact channel, repeatable\n"
      << "  --lazy-local    Subscribe locally only while a remote matches\n"
      << "  -h, --help      Show this help\n";
}
bool HasWildcard(std::string_view value) {
  return value.find_first_of("*?$#") != std::string_view::npos;
}
int Fail(const std::string& message) {
  std::cerr << "cyber_bridge: " << message << '\n';
  return 1;
}
ParseResult ParseOptions(int argc, char** argv) {
  ParseResult r;
  bool seen_i = false, seen_z = false, seen_c = false;
  for (int i = 1; i < argc; ++i) {
    std::string_view arg(argv[i]);
    if (arg == "-h" || arg == "--help") {
      r.help = true;
      continue;
    }
    std::string_view name = arg, inline_value;
    bool has_inline = false;
    if (arg.size() > 2 && arg.starts_with("--")) {
      if (size_t eq = arg.find('='); eq != std::string_view::npos) {
        name = arg.substr(0, eq);
        inline_value = arg.substr(eq + 1);
        has_inline = true;
      }
    }
    std::string value;
    auto take = [&](bool* seen) -> bool {
      if (seen != nullptr && *seen) {
        r.error = "duplicate option " + std::string(name);
        return false;
      }
      if (has_inline) value = inline_value;
      else if (++i < argc) value = argv[i];
      else {
        r.error = "missing value for " + std::string(name);
        return false;
      }
      if (seen != nullptr) *seen = true;
      return true;
    };
    std::string* target = nullptr;
    bool* seen = nullptr;
    if (name == "--lazy-local") {
      if (has_inline) {
        r.error = "--lazy-local takes no value";
        return r;
      }
      if (r.options.lazy_local) {
        r.error = "duplicate option --lazy-local";
        return r;
      }
      r.options.lazy_local = true;
      continue;
    }
    if (name == "--iox") { target = &r.options.iox; seen = &seen_i; }
    else if (name == "--zenoh") { target = &r.options.zenoh; seen = &seen_z; }
    else if (name == "--config") { target = &r.options.config; seen = &seen_c; }
    else if (name != "--channel") {
      r.error = "unknown option: " + std::string(arg);
      return r;
    }
    if (!take(seen)) return r;
    if (target != nullptr) *target = std::move(value);
    else r.options.channels.push_back(std::move(value));
  }
  if (r.help) { r.ok = true; return r; }
  if (r.options.iox.empty()) { r.error = "--iox is required"; return r; }
  if (r.options.zenoh.empty()) { r.error = "--zenoh is required"; return r; }
  if (r.options.channels.empty()) {
    r.error = "at least one explicit --channel is required";
    return r;
  }
  std::unordered_set<std::string> unique;
  for (const std::string& channel : r.options.channels) {
    if (channel.empty()) { r.error = "channel must not be empty"; return r; }
    if (HasWildcard(channel)) {
      r.error = "wildcard channel is not allowed: " + channel;
      return r;
    }
    if (!dynamic::IsCanonicalChannel(channel)) {
      r.error = "invalid exact channel: " + channel;
      return r;
    }
    if (!unique.insert(channel).second) {
      r.error = "duplicate channel: " + channel;
      return r;
    }
  }
  r.ok = true;
  return r;
}
class BackendGuard {
 public:
  explicit BackendGuard(Backend backend) : backend_(std::move(backend)) {}
  BackendGuard(const BackendGuard&) = delete;
  BackendGuard& operator=(const BackendGuard&) = delete;
  ~BackendGuard() {
    if (!backend_) return;
    try { backend_->Shutdown(); } catch (...) {}
  }
 private:
  Backend backend_;
};
bool LoadPlugin(transport::TransportRegistry* registry, const std::string& path,
                const std::string& expected, Backend* out, std::string* error) {
  std::string name;
  bool loaded = false;
  try { loaded = registry->LoadPlugin(path, &name); } catch (...) {}
  if (!loaded) { *error = "failed to load " + expected + " plugin"; return false; }
  if (name != expected) {
    *error = "plugin backend name mismatch: expected " + expected + ", got " + name;
    return false;
  }
  Backend backend = registry->GetBackend(name);
  if (!backend) { *error = "loaded plugin is not registered: " + expected; return false; }
  *out = std::move(backend);
  return true;
}
bool InitBackend(const Backend& backend, const std::string& config) {
  try { return backend->Init(config); } catch (...) { return false; }
}
int RunBridge(const Options& options) {
  auto* registry = transport::TransportRegistry::Instance();
  if (registry == nullptr) return Fail("transport registry unavailable");
  std::string error;
  Backend local, zenoh;
  if (!LoadPlugin(registry, options.iox, "iceoryx2", &local, &error)) return Fail(error);
  BackendGuard local_guard(local);
  if (!LoadPlugin(registry, options.zenoh, "zenoh", &zenoh, &error)) return Fail(error);
  BackendGuard zenoh_guard(zenoh);
  if (!InitBackend(local, kIoxInitConfig)) return Fail("iceoryx2 backend initialization failed");
  if (!InitBackend(zenoh, options.config)) return Fail("zenoh backend initialization failed");
  auto* router = transport::HybridTransportRouter::Global();
  if (router == nullptr) return Fail("transport router unavailable");
  try { router->EnsureEnvLoaded(); }
  catch (...) { return Fail("failed to load transport environment"); }
  if (!local->SupportsZeroCopyLoan()) return Fail("iceoryx2 backend lacks native zero-copy loans");
  if (dynamic_cast<transport::IZenohMatchingBackend*>(zenoh.get()) == nullptr)
    return Fail("zenoh backend lacks native matching support");
  for (const std::string& channel : options.channels) {
    const bool pub = router->Authorize(sec::ResourceType::kTopic, sec::AccessAction::kPublish, channel);
    const bool sub = router->Authorize(sec::ResourceType::kTopic, sec::AccessAction::kSubscribe, channel);
    if (!pub || !sub) return Fail("channel not authorized: " + channel);
  }
  std::vector<std::unique_ptr<Bridge>> bridges;
  bridges.reserve(options.channels.size());
  const auto local_subscription = options.lazy_local
                                      ? Bridge::LocalSubscription::kOnDemand
                                      : Bridge::LocalSubscription::kPrewarm;
  for (size_t i = 0; i < options.channels.size(); ++i) {
    auto bridge = std::make_unique<Bridge>();
    bool started = false;
    try {
      started = bridge->Start(local, zenoh, options.channels[i],
                              local_subscription);
    } catch (...) { started = false; }
    if (!started) return Fail("failed to start bridge for channel " + options.channels[i]);
    bridges.push_back(std::move(bridge));
  }
  std::cout << "cyber_bridge: started type=" << DynamicType::kTypeName
            << " channels=" << bridges.size() << std::endl;
  while (!g_stop_requested) std::this_thread::sleep_for(kStopPollInterval);
  std::vector<ChannelSnapshot> snapshots;
  snapshots.reserve(bridges.size());
  for (size_t i = 0; i < bridges.size(); ++i)
    snapshots.push_back({options.channels[i], bridges[i]->active(), 0, 0, 0, 0, 0});
  bool cleanup_failed = false;
  for (auto& bridge : bridges)
    try { bridge->Stop(); } catch (...) { cleanup_failed = true; }
  uint64_t total_converted = 0, total_sent = 0, total_errors = 0;
  uint64_t total_dropped = 0, total_cancelled = 0;
  for (size_t i = 0; i < bridges.size(); ++i) {
    ChannelSnapshot& s = snapshots[i];
    s.converted = bridges[i]->converted();
    s.sent = bridges[i]->sent();
    s.errors = bridges[i]->errors();
    s.dropped = bridges[i]->dropped();
    s.cancelled = bridges[i]->cancelled();
    total_converted += s.converted;
    total_sent += s.sent;
    total_errors += s.errors;
    total_dropped += s.dropped;
    total_cancelled += s.cancelled;
    std::cout << "cyber_bridge: channel=" << s.channel
              << " active=" << (s.active ? 1 : 0)
              << " converted=" << s.converted << " sent=" << s.sent
              << " errors=" << s.errors << " dropped=" << s.dropped
              << " cancelled=" << s.cancelled << '\n';
  }
  std::cout << "cyber_bridge: total converted=" << total_converted
            << " sent=" << total_sent << " errors=" << total_errors
            << " dropped=" << total_dropped
            << " cancelled=" << total_cancelled << std::endl;
  return cleanup_failed || total_errors != 0 ? 1 : 0;
}
}  // namespace
int main(int argc, char** argv) {
  const ParseResult parsed = ParseOptions(argc, argv);
  if (parsed.help) { PrintUsage(std::cout); return 0; }
  if (!parsed.ok) { std::cerr << "cyber_bridge: " << parsed.error << '\n'; PrintUsage(std::cerr); return 2; }
  if (!InstallSignalHandlers()) return Fail("failed to install signal handlers");
  return RunBridge(parsed.options);
}
