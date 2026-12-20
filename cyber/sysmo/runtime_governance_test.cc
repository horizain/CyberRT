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

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "gtest/gtest.h"

#include "cyber/component/timer_component.h"
#include "cyber/cyber.h"
#include "cyber/init.h"
#include "cyber/message/raw_message.h"
#include "cyber/transport/backend/subscription_delivery.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/security/security_policy.h"

namespace apollo {
namespace cyber {
namespace sysmo {
namespace {

class ScopedEnvVar {
 public:
  ScopedEnvVar(std::string key, const char* value) : key_(std::move(key)) {
    const char* prev = std::getenv(key_.c_str());
    if (prev != nullptr) {
      had_prev_ = true;
      prev_val_ = prev;
    }
    if (value != nullptr) {
      ::setenv(key_.c_str(), value, 1);
    } else {
      ::unsetenv(key_.c_str());
    }
  }

  ~ScopedEnvVar() {
    if (had_prev_) {
      ::setenv(key_.c_str(), prev_val_.c_str(), 1);
    } else {
      ::unsetenv(key_.c_str());
    }
  }

 private:
  std::string key_;
  bool had_prev_ = false;
  std::string prev_val_;
};

std::string HttpGet(uint16_t port, const std::string& path,
                    int* out_status = nullptr) {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return "";
  struct timeval tv {};
  tv.tv_sec = 2;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return "";
  }

  const std::string req = "GET " + path +
                          " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: "
                          "close\r\n\r\n";
  size_t sent = 0;
  while (sent < req.size()) {
    const ssize_t n =
        ::send(fd, req.data() + sent, req.size() - sent, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      ::close(fd);
      return "";
    }
    sent += static_cast<size_t>(n);
  }

  std::string resp;
  char buf[2048];
  for (;;) {
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    resp.append(buf, static_cast<size_t>(n));
  }
  ::close(fd);

  if (out_status) {
    *out_status = 0;
    const size_t sp1 = resp.find(' ');
    if (sp1 != std::string::npos) {
      *out_status = std::atoi(resp.c_str() + sp1 + 1);
    }
  }
  const size_t body_pos = resp.find("\r\n\r\n");
  return (body_pos == std::string::npos) ? "" : resp.substr(body_pos + 4);
}

class TestRtTimerComponent : public TimerComponent {
 public:
  bool Init() override { return true; }
  bool Proc() override {
    count_.fetch_add(1, std::memory_order_relaxed);
    return true;
  }
  int count() const { return count_.load(std::memory_order_relaxed); }

 private:
  std::atomic<int> count_{0};
};

TEST(RuntimeGovernanceTest, EnvParsingDefaultsAndOverrides) {
  ScopedEnvVar e1("CYBER_METRICS_PORT", nullptr);
  ScopedEnvVar e2("CYBER_METRICS_BIND", nullptr);
  ScopedEnvVar e3("CYBER_WATCHDOG_ENABLE", nullptr);
  ScopedEnvVar e4("CYBER_WATCHDOG_TICK_MS", nullptr);
  ScopedEnvVar e5("CYBER_HEARTBEAT_ENABLE", nullptr);
  ScopedEnvVar e6("CYBER_HEARTBEAT_NODE", nullptr);
  ScopedEnvVar e7("CYBER_HEARTBEAT_INTERVAL_MS", nullptr);
  ScopedEnvVar e8("CYBER_LIFECYCLE_ENABLE", nullptr);
  ScopedEnvVar e9("CYBER_LIFECYCLE_AUTO_ACTIVATE", nullptr);

  const auto def_cfg = RuntimeGovernance::LoadConfigFromEnv("/bin/demo_node");
  EXPECT_FALSE(def_cfg.AnyEnabled());
  EXPECT_EQ(def_cfg.node_name, "demo_node");

  ScopedEnvVar o1("CYBER_METRICS_PORT", "19090");
  ScopedEnvVar o2("CYBER_METRICS_BIND", "127.0.0.1");
  ScopedEnvVar o3("CYBER_WATCHDOG_ENABLE", "true");
  ScopedEnvVar o4("CYBER_WATCHDOG_TICK_MS", "50");
  ScopedEnvVar o5("CYBER_HEARTBEAT_NODE", "planner_proc");
  ScopedEnvVar o6("CYBER_HEARTBEAT_INTERVAL_MS", "40");
  ScopedEnvVar o7("CYBER_LIFECYCLE_ENABLE", "1");
  ScopedEnvVar o8("CYBER_LIFECYCLE_AUTO_ACTIVATE", "0");

  const auto cfg = RuntimeGovernance::LoadConfigFromEnv("fallback");
  EXPECT_TRUE(cfg.AnyEnabled());
  EXPECT_TRUE(cfg.enable_metrics);
  EXPECT_EQ(cfg.metrics_port, 19090);
  EXPECT_EQ(cfg.metrics_bind, "127.0.0.1");
  EXPECT_TRUE(cfg.enable_watchdog);
  EXPECT_EQ(cfg.watchdog_tick_ms, 50u);
  EXPECT_TRUE(cfg.enable_heartbeat);
  EXPECT_EQ(cfg.heartbeat_interval_ms, 40u);
  EXPECT_TRUE(cfg.enable_lifecycle);
  EXPECT_FALSE(cfg.lifecycle_auto_activate);
  EXPECT_EQ(cfg.node_name, "planner_proc");
}

TEST(RuntimeGovernanceTest, FullGovernanceStackEndToEnd) {
  auto* gov = RuntimeGovernance::Instance();
  gov->Stop();

  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);

  RuntimeGovernanceConfig cfg;
  cfg.enable_metrics = true;
  cfg.metrics_bind = "127.0.0.1";
  cfg.metrics_port = 0;  // ephemeral
  cfg.enable_watchdog = true;
  cfg.watchdog_tick_ms = 15;
  cfg.enable_heartbeat = true;
  cfg.heartbeat_interval_ms = 20;
  cfg.enable_lifecycle = true;
  cfg.lifecycle_auto_activate = true;
  cfg.node_name = "v11_gov_test_node";
  cfg.transport_backend = local;

  std::string err;
  ASSERT_TRUE(gov->Start(cfg, &err)) << err;
  ASSERT_TRUE(gov->IsActive());
  const uint16_t port = gov->MetricsPort();
  ASSERT_GT(port, 0);

  ASSERT_NE(gov->lifecycle_node(), nullptr);
  EXPECT_EQ(gov->lifecycle_node()->CurrentState(),
            LifecycleState::kUnconfigured);
  ASSERT_TRUE(gov->NotifyRuntimeReady());
  EXPECT_EQ(gov->lifecycle_node()->CurrentState(), LifecycleState::kActive);

  // Trigger real SubscriptionDelivery received/delivered/overflow telemetry.
  const auto before_snap =
      transport::SubscriptionDelivery::GlobalStatsSnapshot();
  {
    std::mutex block_mtx;
    std::condition_variable block_cv;
    bool release = false;
    std::atomic<int> entered{0};

    transport::DeliveryOptions dopt;
    dopt.mode = transport::DeliveryMode::kIsolated;
    dopt.capacity = 1;
    auto delivery = transport::SubscriptionDelivery::Create(
        dopt, [&](const void*, size_t, const transport::MessageInfo&) {
          entered.fetch_add(1, std::memory_order_relaxed);
          std::unique_lock<std::mutex> lk(block_mtx);
          block_cv.wait_for(lk, std::chrono::seconds(2),
                            [&]() { return release; });
        });
    ASSERT_NE(delivery, nullptr);

    transport::MessageInfo info;
    const char payload[] = "ping";
    delivery->Submit(payload, sizeof(payload), info);
    // Wait until worker picks up the first message and blocks in callback.
    for (int i = 0; i < 200 && entered.load() == 0; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_GT(entered.load(), 0);
    // Queue capacity is 1; submitting 4 more forces overflow drops.
    for (int i = 0; i < 4; ++i) {
      delivery->Submit(payload, sizeof(payload), info);
    }
    {
      std::lock_guard<std::mutex> lk(block_mtx);
      release = true;
    }
    block_cv.notify_all();
    delivery->Stop();
  }

  const auto after_snap =
      transport::SubscriptionDelivery::GlobalStatsSnapshot();
  EXPECT_GE(after_snap.received, before_snap.received + 5);
  EXPECT_GE(after_snap.delivered, before_snap.delivered + 1);
  EXPECT_GE(after_snap.overflow, before_snap.overflow + 1);

  // Wait for watchdog to observe at least one heartbeat from v11_gov_test_node.
  std::string healthz_body;
  int healthz_status = 0;
  for (int i = 0; i < 200; ++i) {
    healthz_body = HttpGet(port, "/healthz", &healthz_status);
    if (healthz_status == 200 &&
        healthz_body.find("v11_gov_test_node") != std::string::npos) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  EXPECT_EQ(healthz_status, 200);
  EXPECT_NE(healthz_body.find("v11_gov_test_node"), std::string::npos)
      << healthz_body;
  EXPECT_NE(healthz_body.find("HEALTHY"), std::string::npos) << healthz_body;

  int metrics_status = 0;
  const std::string metrics_body = HttpGet(port, "/metrics", &metrics_status);
  EXPECT_EQ(metrics_status, 200);
  EXPECT_NE(metrics_body.find("cyber_delivery_received_total "),
            std::string::npos);
  EXPECT_NE(
      metrics_body.find("cyber_delivery_dropped_total{reason=\"overflow\"} "),
      std::string::npos);
  EXPECT_NE(metrics_body.find("cyber_async_logger_dropped_total "),
            std::string::npos);
  EXPECT_NE(metrics_body.find("cyber_rt_timer_ticks_total "),
            std::string::npos);
  EXPECT_NE(metrics_body.find(
                "cyber_v11_lifecycle_state{node=\"v11_gov_test_node\","
                "state=\"ACTIVE\"} 3"),
            std::string::npos)
      << metrics_body;

  int topo_status = 0;
  const std::string topo_body = HttpGet(port, "/topology", &topo_status);
  EXPECT_EQ(topo_status, 200);
  EXPECT_NE(topo_body.find("nodes"), std::string::npos) << topo_body;

  gov->NotifyRuntimeStopping();
  EXPECT_EQ(gov->lifecycle_node()->CurrentState(), LifecycleState::kInactive);

  gov->Stop();
  EXPECT_FALSE(gov->IsActive());
  EXPECT_EQ(gov->MetricsPort(), 0);
  // Idempotent stop.
  gov->Stop();
}

TEST(RuntimeGovernanceTest, TimerComponentRtTimerGroupBackend) {
  ScopedEnvVar env("CYBER_TIMER_BACKEND", "rt");
  ASSERT_TRUE(TimerComponent::IsRtTimerBackendEnabled());

  const auto stats_before = TimerComponent::GetRtTimerStats();
  auto comp = std::make_shared<TestRtTimerComponent>();
  TimerComponentConfig cfg;
  cfg.set_name("rt_timer_comp_test");
  cfg.set_interval(10);  // 10 ms
  ASSERT_TRUE(comp->Initialize(cfg));

  const auto stats_active = TimerComponent::GetRtTimerStats();
  EXPECT_GE(stats_active.active_tasks, 1u);

  for (int i = 0; i < 100 && comp->count() < 5; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_GE(comp->count(), 5);

  const auto stats_fired = TimerComponent::GetRtTimerStats();
  EXPECT_GE(stats_fired.ticks_total, stats_before.ticks_total + 5);

  comp->Clear();
  const auto stats_cleared = TimerComponent::GetRtTimerStats();
  EXPECT_EQ(stats_cleared.active_tasks, 0u);
  EXPECT_GE(stats_cleared.ticks_total, stats_fired.ticks_total);

  TimerComponent::ShutdownRtTimerBackend();
}

TEST(RuntimeGovernanceTest, TopologyFieldsAndSecurityPolicyAttached) {
  auto* gov = RuntimeGovernance::Instance();
  gov->Stop();

  auto* router = transport::HybridTransportRouter::Global();
  const auto prev_policy = router->GetSecurityPolicy();
  const std::string prev_role = router->GetSecurityRole();
  struct PolicyGuard {
    transport::HybridTransportRouter* r;
    std::shared_ptr<transport::security::SecurityPolicy> p;
    std::string role;
    ~PolicyGuard() {
      r->SetSecurityPolicy(p);
      r->SetSecurityRole(role);
    }
  } guard{router, prev_policy, prev_role};

  auto policy = std::make_shared<transport::security::SecurityPolicy>();
  std::string perr;
  ASSERT_TRUE(policy->LoadFromString(
      "enforce = true\n"
      "default_role = gov_tester\n"
      "allow gov_tester topic * /gov/**\n"
      "deny gov_tester topic pub /gov/forbidden\n",
      &perr))
      << perr;
  // Start with no security policy, then install one dynamically after Start().
  router->SetSecurityPolicy(nullptr);

  auto node = CreateNode("gov_topo_probe_node");
  ASSERT_NE(node, nullptr);
  auto writer = node->CreateWriter<message::RawMessage>("/gov/test/out");
  ASSERT_NE(writer, nullptr);
  auto reader = node->CreateReader<message::RawMessage>(
      "/gov/test/in", [](const std::shared_ptr<message::RawMessage>&) {});
  ASSERT_NE(reader, nullptr);

  RuntimeGovernanceConfig cfg;
  cfg.enable_metrics = true;
  cfg.metrics_bind = "127.0.0.1";
  cfg.metrics_port = 0;
  cfg.node_name = "gov_topo_probe_node";

  std::string err;
  ASSERT_TRUE(gov->Start(cfg, &err)) << err;
  const uint16_t port = gov->MetricsPort();
  ASSERT_GT(port, 0);

  router->SetSecurityPolicy(policy);
  router->SetSecurityRole("gov_tester");

  // Trigger a denial so ACL metrics are non-zero.
  EXPECT_FALSE(router->Authorize(transport::security::ResourceType::kTopic,
                                 transport::security::AccessAction::kPublish,
                                 "/gov/forbidden"));

  int topo_status = 0;
  const std::string topo_body = HttpGet(port, "/topology", &topo_status);
  EXPECT_EQ(topo_status, 200);
  EXPECT_NE(topo_body.find("gov_topo_probe_node"), std::string::npos)
      << topo_body;
  EXPECT_NE(topo_body.find("\"timestamp_ns\":"), std::string::npos)
      << topo_body;
  EXPECT_EQ(topo_body.find("\"timestamp_ns\":0"), std::string::npos)
      << topo_body;
  EXPECT_NE(topo_body.find("/gov/test/out"), std::string::npos) << topo_body;
  EXPECT_NE(topo_body.find("/gov/test/in"), std::string::npos) << topo_body;
  EXPECT_NE(topo_body.find("\"channel_backends\":{"), std::string::npos)
      << topo_body;

  int metrics_status = 0;
  const std::string metrics_body = HttpGet(port, "/metrics", &metrics_status);
  EXPECT_EQ(metrics_status, 200);
  EXPECT_NE(metrics_body.find("cyber_security_acl_denied_total 1"),
            std::string::npos)
      << metrics_body;

  gov->Stop();
}

}  // namespace
}  // namespace sysmo
}  // namespace cyber
}  // namespace apollo

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  apollo::cyber::Init(argv[0]);
  const int rc = RUN_ALL_TESTS();
  apollo::cyber::Clear();
  return rc;
}
