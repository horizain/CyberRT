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

// Standalone downstream consumer smoke test verifying that an external CMake
// project using find_package(CyberRT REQUIRED) + CyberRT::cyber can include,
// compile (C++20), link, and execute core V11 headers and installed plugins
// without internal build paths.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <future>
#include <iostream>
#include <memory>
#include <string>

#include "cyber/cyber.h"
#include "cyber/data/message_synchronizer.h"
#include "cyber/message/external_memory_handle.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/lifecycle_node.h"
#include "cyber/node/reader.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/record/mcap_reader.h"
#include "cyber/record/mcap_writer.h"
#include "cyber/scheduler/coro_executor.h"
#include "cyber/statistics/metrics_exporter.h"
#include "cyber/sysmo/runtime_governance.h"
#include "cyber/sysmo/watchdog.h"
#include "cyber/time/clock_sync.h"
#include "cyber/timer/rt_timer.h"
#include "cyber/transport/backend/rx_thread.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/backend/transport_qos.h"
#include "cyber/transport/security/security_policy.h"

namespace {

struct DownstreamSample {
  uint64_t timestamp_ns = 0;
  uint32_t value = 0;
};

apollo::cyber::scheduler::CoroTask<int> ComputeCoroValue() { co_return 42; }

}  // namespace

int main() {
  using namespace apollo::cyber;

  // 1. Verify C++20 CoroExecutor & ApproximateTimeSynchronizer.
  {
    auto task = ComputeCoroValue();
    (void)task;
  }
  data::SynchronizerConfig scfg;
  scfg.max_interval_ns = 5000000ULL;
  data::ApproximateTimeSynchronizer<DownstreamSample, DownstreamSample> sync(
      scfg);
  std::atomic<int> matched{0};
  sync.RegisterCallback(
      [&matched](const std::shared_ptr<const DownstreamSample>& a,
                 const std::shared_ptr<const DownstreamSample>& b) {
        if (a && b && a->value == b->value) {
          matched.fetch_add(1, std::memory_order_relaxed);
        }
      });
  sync.Add<0>(
      std::make_shared<DownstreamSample>(DownstreamSample{1000000ULL, 7}));
  sync.Add<1>(
      std::make_shared<DownstreamSample>(DownstreamSample{1500000ULL, 7}));
  if (matched.load() != 1) {
    std::cerr << "Synchronizer mismatch: " << matched.load() << "\n";
    return 1;
  }

  // 2. Verify SecurityPolicy ACL + TransportQos + ExternalMemoryHandle + Proto.
  transport::security::SecurityPolicy policy;
  std::string err;
  if (!policy.LoadFromString(
          "enforce = true\n"
          "default_role = consumer\n"
          "allow consumer topic pub /smoke/out\n",
          &err)) {
    std::cerr << "SecurityPolicy load failed: " << err << "\n";
    return 2;
  }
  if (!policy.Authorize("consumer", transport::security::ResourceType::kTopic,
                        transport::security::AccessAction::kPublish,
                        "/smoke/out") ||
      policy.Authorize("consumer", transport::security::ResourceType::kTopic,
                       transport::security::AccessAction::kPublish,
                       "/smoke/denied")) {
    std::cerr << "SecurityPolicy check failed\n";
    return 3;
  }
  transport::TransportQos qos;
  qos.depth = 8;
  const auto ext_kind = message::ExternalMemoryKind::kDmaBufFd;
  (void)ext_kind;
  proto::RoleAttributes attr;
  attr.set_node_name("downstream_smoke_node");
  if (attr.node_name() != "downstream_smoke_node") {
    std::cerr << "Protobuf RoleAttributes check failed\n";
    return 4;
  }

  // 3. Verify LifecycleNode + V11Watchdog + ClockSync + HybridTransportRouter.
  auto* reg = transport::TransportRegistry::Instance();
  auto backend = reg->GetBackend("local");
  if (!backend) {
    std::cerr << "Local backend unavailable\n";
    return 5;
  }
  transport::HybridTransportRouter::Global()->SetDefaultBackend("local");

  // Exercise the public Reader template against the installed shared object.
  // The local backend has no configurable native receiving thread.
  {
    auto options = transport::DeliveryOptions::ReaderDefaults();
    options.mode = transport::DeliveryMode::kDedicated;
    options.auto_queue_age = false;
    options.trace_timing = true;
    options.stats = std::make_shared<transport::DeliveryStats>();
    attr.set_channel_name("/smoke/reader");
    attr.mutable_qos_profile()->set_depth(1);
    std::promise<bool> received;
    auto ready = received.get_future();
    Reader<message::RawMessage> input(
        attr, [&](const std::shared_ptr<message::RawMessage>& sample) {
          const auto timing = transport::SubscriptionDelivery::CurrentTiming();
          received.set_value(sample && sample->message == "ping" &&
                             timing.ingress_ns > 0 &&
                             timing.parsed_ns >= timing.ingress_ns);
        });
    auto* router = transport::HybridTransportRouter::Global();
    const bool ok = input.SetDeliveryOptions(options) && input.Init() &&
                    router->Publish(attr.channel_name(), "ping", 4, {}) &&
                    ready.wait_for(std::chrono::seconds(5)) ==
                        std::future_status::ready &&
                    ready.get();
    input.Shutdown();
    if (!ok || options.stats->raw_handoffs != 1 ||
        options.stats->raw_handoff_bytes != 4 ||
        transport::RxThreadApplied(backend, attr.channel_name(), {0, 0})) {
      std::cerr << "Installed dedicated Reader failed\n";
      return 11;
    }
  }

  LifecycleNode lc("downstream_smoke_node", backend, /*auto_start=*/false);
  if (!lc.Configure() || !lc.Activate() ||
      lc.CurrentState() != LifecycleState::kActive) {
    std::cerr << "LifecycleNode transition failed\n";
    return 6;
  }
  sysmo::V11Watchdog watchdog(backend, /*tick_ms=*/25);
  if (!watchdog.Start()) {
    std::cerr << "V11Watchdog start failed\n";
    return 7;
  }
  watchdog.Stop();
  lc.Deactivate();
  lc.Cleanup();

  ClockSubscriberConfig ccfg;
  ccfg.drive_global_clock = false;
  ccfg.channel = "/downstream/clock";
  ccfg.backend = backend;
  ClockSubscriber clk_sub;
  if (!clk_sub.Start(ccfg)) {
    std::cerr << "ClockSubscriber start failed\n";
    return 8;
  }
  ClockPublisherConfig pcfg;
  pcfg.channel = "/downstream/clock";
  pcfg.backend = backend;
  ClockPublisher clk_pub;
  if (!clk_pub.Init(pcfg) || !clk_pub.Publish(123456789ULL) ||
      clk_sub.GetStats().last_sim_time_ns != 123456789ULL) {
    std::cerr << "ClockSync roundtrip failed\n";
    return 9;
  }
  clk_sub.Stop();

  // 4. Verify V11MetricsExporter, RuntimeGovernance, RtTimerGroup & MCAP.
  statistics::V11MetricsExporter exporter;
  exporter.AttachClockSubscriber(&clk_sub);
  const auto gov_cfg =
      sysmo::RuntimeGovernance::LoadConfigFromEnv("downstream_consumer");
  if (gov_cfg.node_name.empty()) {
    std::cerr << "RuntimeGovernance::LoadConfigFromEnv returned empty name\n";
    return 11;
  }
  RtTimerGroup timer_group;
  if (!timer_group.Start()) {
    std::cerr << "RtTimerGroup::Start failed\n";
    return 12;
  }
  timer_group.Stop();
  record::McapWriter writer;
  (void)writer;
  record::McapReader reader;
  (void)reader;

  // 5. Load installed transport plugins from CyberRT_PLUGIN_DIR if present.
  namespace fs = std::filesystem;
  const fs::path plugin_dir(CYBERRT_PLUGIN_DIR);
  for (const char* so_name :
       {"libcyber_transport_zenoh.so", "libcyber_transport_iceoryx2.so"}) {
    const fs::path so_path = plugin_dir / so_name;
    if (fs::exists(so_path)) {
      std::string loaded;
      if (!reg->LoadPlugin(so_path.string(), &loaded) ||
          !reg->GetBackend(loaded)) {
        std::cerr << "Failed to load installed plugin: " << so_path << "\n";
        reg->UnloadAllPlugins();
        return 10;
      }
    }
  }
  reg->UnloadAllPlugins();

  std::cout << "CyberRT V11 downstream consumer smoke test PASSED\n";
  return 0;
}
