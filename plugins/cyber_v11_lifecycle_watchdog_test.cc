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

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "cyber/cyber.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/lifecycle_node.h"
#include "cyber/sysmo/v11_watchdog.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

class ScopedPluginUnload {
 public:
  ~ScopedPluginUnload() {
    auto* reg = transport::TransportRegistry::Instance();
    if (reg) reg->UnloadAllPlugins();
  }
};

class ScopedRoute {
 public:
  ScopedRoute(transport::HybridTransportRouter* router, std::string channel,
              const std::string& backend_name)
      : router_(router), channel_(std::move(channel)) {
    if (router_) router_->AddRoute(channel_, backend_name);
  }
  ~ScopedRoute() {
    if (router_) router_->RemoveRoute(channel_);
  }

 private:
  transport::HybridTransportRouter* router_;
  std::string channel_;
};

class ScopedSubscription {
 public:
  ScopedSubscription(transport::HybridTransportRouter* router, uint64_t sid)
      : router_(router), sid_(sid) {}
  ~ScopedSubscription() {
    if (router_ && sid_ > 0) router_->UnsubscribeScoped(sid_);
  }
  uint64_t id() const { return sid_; }

 private:
  transport::HybridTransportRouter* router_;
  uint64_t sid_;
};

TEST(CyberV11LifecycleWatchdogTest, LifecycleStateMachineAndErrorHandling) {
  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);

  LifecycleNode lc("lc_fsm_node", local);
  EXPECT_EQ(lc.CurrentState(), LifecycleState::kUnconfigured);
  EXPECT_FALSE(lc.IsActive());

  // Illegal transitions from Unconfigured
  EXPECT_FALSE(lc.Activate());
  EXPECT_FALSE(lc.Deactivate());
  EXPECT_FALSE(lc.Cleanup());
  EXPECT_EQ(lc.CurrentState(), LifecycleState::kUnconfigured);

  // Failure in OnConfigure rolls back to Unconfigured
  lc.SetOnConfigure([]() { return CallbackReturn::kFailure; });
  EXPECT_FALSE(lc.Configure());
  EXPECT_EQ(lc.CurrentState(), LifecycleState::kUnconfigured);

  // Success path: Unconfigured -> Inactive -> Active -> Inactive -> Unconfigured
  lc.SetOnConfigure([]() { return CallbackReturn::kSuccess; });
  EXPECT_TRUE(lc.Configure());
  EXPECT_EQ(lc.CurrentState(), LifecycleState::kInactive);
  EXPECT_FALSE(lc.IsActive());

  EXPECT_TRUE(lc.Activate());
  EXPECT_EQ(lc.CurrentState(), LifecycleState::kActive);
  EXPECT_TRUE(lc.IsActive());

  EXPECT_TRUE(lc.Deactivate());
  EXPECT_EQ(lc.CurrentState(), LifecycleState::kInactive);
  EXPECT_FALSE(lc.IsActive());

  // Error in OnActivate -> OnError recovers to Unconfigured
  bool on_error_called = false;
  lc.SetOnActivate([]() -> CallbackReturn {
    throw std::runtime_error("sensor fault");
  });
  lc.SetOnError([&](LifecycleState prev) {
    on_error_called = true;
    EXPECT_EQ(prev, LifecycleState::kInactive);
    return CallbackReturn::kSuccess;
  });
  EXPECT_FALSE(lc.Activate());
  EXPECT_TRUE(on_error_called);
  EXPECT_EQ(lc.CurrentState(), LifecycleState::kUnconfigured);
  EXPECT_FALSE(lc.IsActive());

  // Unrecoverable error -> Finalized
  lc.SetOnConfigure([]() { return CallbackReturn::kError; });
  lc.SetOnError([](LifecycleState) { return CallbackReturn::kFailure; });
  EXPECT_FALSE(lc.Configure());
  EXPECT_EQ(lc.CurrentState(), LifecycleState::kFinalized);
  EXPECT_FALSE(lc.Shutdown());
}

TEST(CyberV11LifecycleWatchdogTest, ReentrantTriggerTransitionInsideHookRejected) {
  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);

  LifecycleNode lc("lc_reentrant_hook_node", local,
                   /*auto_start_control_plane=*/false);
  bool reentrant_result = true;
  lc.SetOnConfigure([&]() {
    // Calling TriggerTransition from the same thread inside a hook must be
    // rejected cleanly instead of deadlocking.
    reentrant_result = lc.Activate();
    return CallbackReturn::kSuccess;
  });

  EXPECT_TRUE(lc.Configure());
  EXPECT_FALSE(reentrant_result);
  EXPECT_EQ(lc.CurrentState(), LifecycleState::kInactive);
}

TEST(CyberV11LifecycleWatchdogTest, LifecycleWriterGatingAndZenohRpcControl) {
#ifdef CYBER_ZENOH_PLUGIN_PATH
  ScopedPluginUnload unload_guard;
  auto* reg = transport::TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name, true));
  auto zbackend = reg->GetBackend("zenoh");
  ASSERT_NE(zbackend, nullptr);
  ASSERT_TRUE(zbackend->Init());

  auto* router = transport::HybridTransportRouter::Global();
  const std::string data_ch = "/v11/lifecycle/gated_cmd";
  ScopedRoute route_guard(router, data_ch, "zenoh");

  // Subscribe to lifecycle events stream
  std::mutex ev_mu;
  std::condition_variable ev_cv;
  std::vector<LifecycleTransitionEvent> events;
  ScopedSubscription ev_sub(
      router,
      router->SubscribeScoped(
          lifecycle_detail::kEventsChannel,
          [&](const void* d, size_t n, const transport::MessageInfo&) {
            LifecycleTransitionEvent ev;
            if (LifecycleTransitionEvent::Decode(d, n, &ev)) {
              std::lock_guard<std::mutex> lk(ev_mu);
              events.push_back(std::move(ev));
              ev_cv.notify_all();
            }
          },
          zbackend));
  ASSERT_GT(ev_sub.id(), 0u);

  // Subscribe to data channel to count frames actually emitted
  std::mutex data_mu;
  std::condition_variable data_cv;
  std::vector<std::string> rx_cmds;
  ScopedSubscription data_sub(
      router,
      router->SubscribeScoped(
          data_ch,
          [&](const void* d, size_t n, const transport::MessageInfo&) {
            std::lock_guard<std::mutex> lk(data_mu);
            rx_cmds.emplace_back(static_cast<const char*>(d), n);
            data_cv.notify_all();
          },
          zbackend));
  ASSERT_GT(data_sub.id(), 0u);

  LifecycleNode lc("planner_lc", zbackend);
  auto writer = lc.CreateLifecycleWriter<message::RawMessage>(data_ch);
  ASSERT_NE(writer, nullptr);

  // Gated OFF in Unconfigured
  EXPECT_FALSE(writer->Write(std::make_shared<message::RawMessage>("drop_1")));
  EXPECT_FALSE(writer->LoanRaw(16).valid());

  // Drive remotely via zero-DDS LifecycleClient RPC
  LifecycleClient client(zbackend);
  LifecycleState st = LifecycleState::kFinalized;
  ASSERT_TRUE(client.GetState("planner_lc", &st));
  EXPECT_EQ(st, LifecycleState::kUnconfigured);

  ASSERT_TRUE(client.ChangeState("planner_lc", LifecycleTransition::kConfigure,
                                 &st));
  EXPECT_EQ(st, LifecycleState::kInactive);
  EXPECT_FALSE(writer->Write(std::make_shared<message::RawMessage>("drop_2")));

  ASSERT_TRUE(
      client.ChangeState("planner_lc", LifecycleTransition::kActivate, &st));
  EXPECT_EQ(st, LifecycleState::kActive);

  // Now writer MUST emit!
  EXPECT_TRUE(writer->Write(std::make_shared<message::RawMessage>("cmd_ok")));
  {
    std::unique_lock<std::mutex> lk(data_mu);
    ASSERT_TRUE(data_cv.wait_for(lk, std::chrono::milliseconds(1500),
                                 [&] { return rx_cmds.size() >= 1u; }));
    EXPECT_EQ(rx_cmds.size(), 1u);
    EXPECT_EQ(rx_cmds[0], "cmd_ok");
  }

  // Deactivate via RPC -> writer immediately gated OFF again
  ASSERT_TRUE(
      client.ChangeState("planner_lc", LifecycleTransition::kDeactivate, &st));
  EXPECT_EQ(st, LifecycleState::kInactive);
  EXPECT_FALSE(writer->Write(std::make_shared<message::RawMessage>("drop_3")));

  // Verify async transition events arrived
  {
    std::unique_lock<std::mutex> lk(ev_mu);
    ASSERT_TRUE(ev_cv.wait_for(lk, std::chrono::milliseconds(1500),
                               [&] { return events.size() >= 3u; }));
    EXPECT_EQ(events[0].node_name, "planner_lc");
    EXPECT_EQ(events[0].new_state, LifecycleState::kInactive);
    EXPECT_EQ(events[1].new_state, LifecycleState::kActive);
    EXPECT_EQ(events[2].new_state, LifecycleState::kInactive);
  }

  writer->Shutdown();
  lc.StopControlPlane();
#else
  GTEST_SKIP() << "CYBER_ZENOH_PLUGIN_PATH not defined";
#endif
}

TEST(CyberV11LifecycleWatchdogTest, WatchdogEscalationBackoffRecoverAndExport) {
  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);

  // Wire format safety: malformed/truncated ZHB1 frames must be rejected
  sysmo::HeartbeatFrame decoded;
  EXPECT_FALSE(sysmo::HeartbeatFrame::Decode("BAD!", 4, &decoded));
  EXPECT_FALSE(
      sysmo::HeartbeatFrame::Decode("ZHB1\x01\x00\x00\x00", 8, &decoded));

  sysmo::V11Watchdog wd(local, /*tick_ms=*/15, /*auto_register=*/false);
  sysmo::WatchdogPolicy pol;
  pol.suspect_ms = 50;
  pol.degrade_ms = 100;
  pol.dead_ms = 260;
  pol.max_restarts_in_window = 2;
  pol.restart_window_ms = 10000;
  pol.initial_backoff_ms = 40;
  pol.max_backoff_ms = 120;
  wd.RegisterNode("perception_node", pol);

  std::mutex mu;
  std::condition_variable cv;
  int degraded_cnt = 0;
  int dead_cnt = 0;
  int restart_cnt = 0;
  int recover_cnt = 0;

  wd.SetOnDegrade([&](const sysmo::WatchdogEvent& ev) {
    std::lock_guard<std::mutex> lk(mu);
    EXPECT_EQ(ev.node_name, "perception_node");
    ++degraded_cnt;
    cv.notify_all();
  });
  wd.SetOnDead([&](const sysmo::WatchdogEvent& ev) {
    std::lock_guard<std::mutex> lk(mu);
    EXPECT_EQ(ev.node_name, "perception_node");
    ++dead_cnt;
    cv.notify_all();
  });
  wd.SetOnRestart([&](const sysmo::WatchdogEvent& ev) {
    std::lock_guard<std::mutex> lk(mu);
    EXPECT_EQ(ev.node_name, "perception_node");
    ++restart_cnt;
    cv.notify_all();
  });
  wd.SetOnRecover([&](const sysmo::WatchdogEvent& ev) {
    std::lock_guard<std::mutex> lk(mu);
    EXPECT_EQ(ev.node_name, "perception_node");
    ++recover_cnt;
    cv.notify_all();
  });

  ASSERT_TRUE(wd.Start());

  // Emit heartbeats until watchdog observes at least one heartbeat
  sysmo::HeartbeatEmitter emitter(
      "perception_node", /*interval_ms=*/20, local,
      []() { return static_cast<uint8_t>(LifecycleState::kActive); });
  ASSERT_TRUE(emitter.Start());

  bool saw_hb = false;
  for (int i = 0; i < 50; ++i) {
    auto snaps = wd.GetSnapshots();
    if (!snaps.empty() && snaps[0].heartbeats_total > 0u) {
      saw_hb = true;
      EXPECT_EQ(snaps[0].state, sysmo::NodeHealthState::kHealthy);
      EXPECT_EQ(snaps[0].lifecycle_state,
                static_cast<uint8_t>(LifecycleState::kActive));
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_TRUE(saw_hb);

  // Stop emitter -> must escalate to Degraded -> Dead -> 2 restarts (budget=2)
  emitter.Stop();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(2000), [&] {
      return degraded_cnt >= 1 && dead_cnt >= 1 && restart_cnt >= 2;
    }));
  }
  // Wait briefly to confirm restart budget cap (must NOT exceed 2)
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  {
    std::lock_guard<std::mutex> lk(mu);
    EXPECT_EQ(restart_cnt, 2);
  }

  // Verify Prometheus & JSON export
  const std::string prom = wd.ExportPrometheus();
  EXPECT_NE(prom.find("cyber_watchdog_node_health{node=\"perception_node\"} 3"),
            std::string::npos);
  EXPECT_NE(
      prom.find("cyber_watchdog_restarts_total{node=\"perception_node\"} 2"),
      std::string::npos);

  const std::string js = wd.ExportJson();
  EXPECT_NE(js.find("\"node\":\"perception_node\""), std::string::npos);
  EXPECT_NE(js.find("\"state\":\"DEAD\""), std::string::npos);
  EXPECT_NE(js.find("\"restart_budget_exhausted\":true"), std::string::npos);

  // Resume heartbeat -> must trigger OnRecover and reset to HEALTHY
  emitter.EmitOnce();
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1000),
                            [&] { return recover_cnt >= 1; }));
  }
  auto snaps = wd.GetSnapshots();
  ASSERT_EQ(snaps.size(), 1u);
  EXPECT_EQ(snaps[0].state, sysmo::NodeHealthState::kHealthy);

  wd.Stop();
}

TEST(CyberV11LifecycleWatchdogTest, ReentrantStopThenRestartWatchdog) {
  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);

  sysmo::V11Watchdog wd(local, /*tick_ms=*/10, /*auto_register=*/false);
  sysmo::WatchdogPolicy pol;
  pol.suspect_ms = 20;
  pol.degrade_ms = 40;
  pol.dead_ms = 120;
  wd.RegisterNode("reentrant_node", pol);

  std::mutex mu;
  std::condition_variable cv;
  int degrade_hits = 0;
  wd.SetOnDegrade([&](const sysmo::WatchdogEvent&) {
    wd.Stop();
    std::lock_guard<std::mutex> lk(mu);
    ++degrade_hits;
    cv.notify_all();
  });

  ASSERT_TRUE(wd.Start());
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1000),
                            [&] { return degrade_hits >= 1; }));
  }

  // Re-starting after a self-triggered Stop() must NOT std::terminate().
  wd.SetOnDegrade(nullptr);
  ASSERT_TRUE(wd.Start());
  wd.Stop();
}

TEST(CyberV11LifecycleWatchdogTest,
     StaleHeartbeatReplayZeroBudgetAndEscaping) {
  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);

  sysmo::V11Watchdog wd(local, /*tick_ms=*/15, /*auto_register=*/false);
  const std::string special_name = "node\"a\\b\n\t\x01";
  sysmo::WatchdogPolicy pol;
  pol.suspect_ms = 30;
  pol.degrade_ms = 60;
  pol.dead_ms = 120;
  pol.max_restarts_in_window = 0;  // Zero restart budget
  wd.RegisterNode(special_name, pol);

  std::atomic<int> restart_cnt{0};
  std::mutex mu;
  std::condition_variable cv;
  bool went_dead = false;
  wd.SetOnRestart([&](const sysmo::WatchdogEvent&) { ++restart_cnt; });
  wd.SetOnDead([&](const sysmo::WatchdogEvent&) {
    std::lock_guard<std::mutex> lk(mu);
    went_dead = true;
    cv.notify_all();
  });

  ASSERT_TRUE(wd.Start());

  // Send seq=10, uptime=5000
  sysmo::HeartbeatFrame f1;
  f1.node_name = special_name;
  f1.seq = 10;
  f1.uptime_ms = 5000;
  f1.lifecycle_state = static_cast<uint8_t>(LifecycleState::kActive);
  auto bytes1 = f1.Encode();
  local->Publish(sysmo::watchdog_detail::kHeartbeatChannel, bytes1.data(),
                 bytes1.size(), transport::MessageInfo{});

  // Wait for first heartbeat to register
  bool got_first = false;
  for (int i = 0; i < 40; ++i) {
    auto s = wd.GetSnapshots();
    if (!s.empty() && s[0].heartbeats_total == 1u) {
      got_first = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  ASSERT_TRUE(got_first);

  // Replay older seq=9 with same/higher uptime=5000 -> must be ignored
  sysmo::HeartbeatFrame stale = f1;
  stale.seq = 9;
  stale.uptime_ms = 5000;
  auto bytes_stale = stale.Encode();
  local->Publish(sysmo::watchdog_detail::kHeartbeatChannel, bytes_stale.data(),
                 bytes_stale.size(), transport::MessageInfo{});
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  {
    auto s = wd.GetSnapshots();
    ASSERT_EQ(s.size(), 1u);
    EXPECT_EQ(s[0].heartbeats_total, 1u);
  }

  // Wait for node to go DEAD with zero restart budget -> 0 restarts, exhausted
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::milliseconds(1000),
                            [&] { return went_dead; }));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(60));
  EXPECT_EQ(restart_cnt.load(), 0);

  // Prometheus & JSON escaping checks
  const std::string prom = wd.ExportPrometheus();
  EXPECT_NE(prom.find("node=\"node\\\"a\\\\b\\n\""), std::string::npos);

  const std::string js = wd.ExportJson();
  EXPECT_NE(js.find("\"node\":\"node\\\"a\\\\b\\n\\t\\u0001\""),
            std::string::npos);
  EXPECT_NE(js.find("\"restart_budget_exhausted\":false"), std::string::npos);

  wd.Stop();
}

}  // namespace
}  // namespace cyber
}  // namespace apollo

int main(int argc, char** argv) {
  testing::InitGoogleTest(&argc, argv);
  apollo::cyber::Init(argv[0]);
  return RUN_ALL_TESTS();
}
