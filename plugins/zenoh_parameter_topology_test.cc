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
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "cyber/cyber.h"
#include "cyber/node/node.h"
#include "cyber/parameter/parameter.h"
#include "cyber/parameter/parameter_client.h"
#include "cyber/parameter/parameter_server.h"
#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

struct ScopeGuard {
  std::function<void()> fn;
  ~ScopeGuard() {
    if (fn) fn();
  }
};

class ScopedFd {
 public:
  ScopedFd() = default;
  explicit ScopedFd(int fd) : fd_(fd) {}
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;
  ~ScopedFd() { Reset(); }

  int get() const { return fd_; }
  void Reset(int fd = -1) {
    if (fd_ >= 0) close(fd_);
    fd_ = fd;
  }

 private:
  int fd_ = -1;
};

bool WriteAll(int fd, const void* buf, size_t len) {
  const auto* p = static_cast<const uint8_t*>(buf);
  size_t off = 0;
  while (off < len) {
    const ssize_t n = write(fd, p + off, len - off);
    if (n > 0) {
      off += static_cast<size_t>(n);
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      return false;
    }
  }
  return true;
}

bool ReadExact(int fd, void* buf, size_t len) {
  auto* p = static_cast<uint8_t*>(buf);
  size_t off = 0;
  while (off < len) {
    const ssize_t n = read(fd, p + off, len - off);
    if (n > 0) {
      off += static_cast<size_t>(n);
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      return false;
    }
  }
  return true;
}

bool PollReadable(int fd, int timeout_ms) {
  struct pollfd pfd {};
  pfd.fd = fd;
  pfd.events = POLLIN | POLLHUP;
  int rc = -1;
  do {
    rc = poll(&pfd, 1, timeout_ms);
  } while (rc < 0 && errno == EINTR);
  return rc > 0 && (pfd.revents & (POLLIN | POLLHUP)) != 0;
}

class ScopedChild {
 public:
  ScopedChild() = default;
  ~ScopedChild() { KillAndReap(); }

  void Set(pid_t pid) {
    KillAndReap();
    pid_ = pid;
  }

  bool ReapWithTimeout(int* status, int timeout_ms = 5000) {
    if (pid_ <= 0) return false;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
      const pid_t rc = waitpid(pid_, status, WNOHANG);
      if (rc == pid_) {
        pid_ = -1;
        return true;
      }
      if (rc < 0 && errno != EINTR) return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
  }

  void KillAndReap() {
    if (pid_ > 0) {
      kill(pid_, SIGKILL);
      while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {
      }
      pid_ = -1;
    }
  }

 private:
  pid_t pid_ = -1;
};

uint16_t PickEphemeralLoopbackPort() {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 0;
  ScopedFd sock_guard(fd);
  int opt = 1;
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    return 0;
  }
  socklen_t len = sizeof(addr);
  if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&addr), &len) != 0) {
    return 0;
  }
  return ntohs(addr.sin_port);
}

void EnsureCyberInit() {
  static bool inited = false;
  if (!inited && !OK()) {
    Init("zenoh_param_topology_test");
    inited = true;
  }
}

void ResetZenohRouter() {
  auto* router = transport::HybridTransportRouter::Global();
  router->ClearRoutes();
  router->SetDefaultBackend("local");
  transport::TransportRegistry::Instance()->UnloadAllPlugins();
}

bool LoadZenohAsDefault(const std::string& cfg) {
  ResetZenohRouter();
  auto* registry = transport::TransportRegistry::Instance();
  std::string loaded_name;
  if (!registry->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded_name)) {
    return false;
  }
  auto backend = registry->GetBackend(loaded_name);
  if (!backend || !backend->Init(cfg)) {
    return false;
  }
  transport::HybridTransportRouter::Global()->SetDefaultBackend(loaded_name);
  return true;
}

// =============================================================================
// 1. Cross-process Zero-DDS ParameterServer/Client + Watch + TopologyBeacon
//    (Runs first while single-threaded before fork())
// =============================================================================
TEST(ZenohParameterTopologyTest, CrossProcessZenohParameterAndTopology) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP()
      << "Native zenoh-c not linked; skipping cross-process parameter/topology.";
#else
  signal(SIGPIPE, SIG_IGN);
  const std::string srv_node_name =
      "param_srv_" + std::to_string(getpid());
  const std::string cli_node_name =
      "param_cli_" + std::to_string(getpid());

  std::string endpoint;
  ScopedFd stop_w;
  ScopedChild child;
  bool child_ready = false;

  for (int port_try = 0; port_try < 3 && !child_ready; ++port_try) {
    const uint16_t port = PickEphemeralLoopbackPort();
    ASSERT_GT(port, 0u);
    endpoint = "tcp/127.0.0.1:" + std::to_string(port);

    int ready_pipe[2] = {-1, -1};
    int stop_pipe[2] = {-1, -1};
    ASSERT_EQ(pipe(ready_pipe), 0);
    ScopedFd ready_r(ready_pipe[0]);
    ScopedFd ready_w(ready_pipe[1]);
    ASSERT_EQ(pipe(stop_pipe), 0);
    ScopedFd stop_r(stop_pipe[0]);
    stop_w.Reset(stop_pipe[1]);

    const pid_t pid = fork();
    ASSERT_GE(pid, 0);

    if (pid == 0) {
      ready_r.Reset();
      stop_w.Reset();

      Init("zenoh_param_srv");
      const std::string cfg = "mode=peer;multicast=0;shm=0;listen=" + endpoint;
      if (!LoadZenohAsDefault(cfg)) _exit(10);

      std::shared_ptr<Node> node = CreateNode(srv_node_name);
      if (!node) _exit(11);
      auto param_srv = std::make_unique<ParameterServer>(node);
      if (!param_srv->IsReady() || param_srv->ActiveBackendName() != "zenoh") {
        _exit(12);
      }
      param_srv->SetParameter(Parameter("kp", 1.5));

      auto backend =
          transport::TransportRegistry::Instance()->GetBackend("zenoh");
      service_discovery::TopologyNodeSnapshot snap;
      snap.node_name = srv_node_name;
      snap.host_name = "robot-edge";
      snap.pid = static_cast<int32_t>(getpid());
      snap.writers = {"/perception/lidar", "/control/cmd"};
      snap.services = {srv_node_name + "/get_parameter"};
      snap.channel_backends["/perception/lidar"] = "iceoryx2";
      snap.channel_backends["/telemetry/health"] = "zenoh";

      service_discovery::ZenohTopologyBeacon beacon;
      if (!beacon.Start(backend, snap)) _exit(13);

      const uint8_t ready = 1;
      if (!WriteAll(ready_w.get(), &ready, 1)) _exit(14);
      ready_w.Reset();

      uint8_t stop_byte = 0;
      (void)ReadExact(stop_r.get(), &stop_byte, 1);

      beacon.Stop();
      param_srv.reset();
      node.reset();
      ResetZenohRouter();
      _exit(0);
    }

    child.Set(pid);
    ready_w.Reset();
    stop_r.Reset();

    ASSERT_TRUE(PollReadable(ready_r.get(), 10000));
    uint8_t ready_byte = 0;
    if (ReadExact(ready_r.get(), &ready_byte, 1) && ready_byte == 1u) {
      child_ready = true;
    } else {
      int st = 0;
      if (child.ReapWithTimeout(&st, 3000) && WIFEXITED(st) &&
          WEXITSTATUS(st) == 10) {
        continue;
      }
      FAIL() << "Child exited unexpectedly, status=" << st;
    }
  }
  ASSERT_TRUE(child_ready);
  EnsureCyberInit();

  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  const std::string cfg = "mode=peer;multicast=0;shm=0;connect=" + endpoint;
  ASSERT_TRUE(LoadZenohAsDefault(cfg));

  std::shared_ptr<Node> node = CreateNode(cli_node_name);
  ASSERT_NE(node, nullptr);
  auto param_cli = std::make_unique<ParameterClient>(node, srv_node_name);
  ASSERT_TRUE(param_cli->IsReady());
  EXPECT_EQ(param_cli->ActiveBackendName(), "zenoh");

  // Subscribe to live parameter hot-reload push events.
  std::mutex ev_mtx;
  std::condition_variable ev_cv;
  std::unordered_map<std::string, Parameter> pushed_params;
  ASSERT_TRUE(param_cli->WatchParameters([&](const Parameter& p) {
    {
      std::lock_guard<std::mutex> lk(ev_mtx);
      pushed_params[p.Name()] = p;
    }
    ev_cv.notify_all();
  }));

  // Warmup GetParameter until Zenoh TCP session & queryable converge.
  Parameter kp_param;
  bool got_kp = false;
  for (int i = 0; i < 40; ++i) {
    if (param_cli->GetParameterMs("kp", &kp_param, 300)) {
      got_kp = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(got_kp);
  EXPECT_DOUBLE_EQ(kp_param.AsDouble(), 1.5);

  // Deterministic probe loop until parameter_events Pub/Sub interest converges.
  bool watch_converged = false;
  for (int probe = 1; probe <= 30 && !watch_converged; ++probe) {
    (void)param_cli->SetParameterMs(
        Parameter("__watch_probe", static_cast<int64_t>(probe)), 500);
    std::unique_lock<std::mutex> lk(ev_mtx);
    watch_converged = ev_cv.wait_for(lk, std::chrono::milliseconds(100), [&]() {
      return pushed_params.count("__watch_probe") > 0;
    });
  }
  ASSERT_TRUE(watch_converged);

  ASSERT_TRUE(param_cli->SetParameterMs(Parameter("kd", 0.25), 2000));
  ASSERT_TRUE(param_cli->SetParameterMs(Parameter("mode", "fast"), 2000));

  std::vector<Parameter> all_params;
  ASSERT_TRUE(param_cli->ListParametersMs(&all_params, 2000));
  EXPECT_EQ(all_params.size(), 4u);  // kp, __watch_probe, kd, mode

  // Verify live push events received over Zenoh Pub/Sub without polling.
  {
    std::unique_lock<std::mutex> lk(ev_mtx);
    ASSERT_TRUE(ev_cv.wait_for(lk, std::chrono::seconds(3), [&]() {
      return pushed_params.count("kd") > 0 && pushed_params.count("mode") > 0;
    }));
    EXPECT_DOUBLE_EQ(pushed_params["kd"].AsDouble(), 0.25);
    EXPECT_EQ(pushed_params["mode"].AsString(), "fast");
  }

  // Verify cross-process ZenohTopologyBeacon discovery (Refresh + QueryNode).
  auto backend = transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);
  service_discovery::TopologyNodeSnapshot cli_snap;
  cli_snap.node_name = cli_node_name;
  cli_snap.host_name = "robot-edge";
  cli_snap.pid = static_cast<int32_t>(getpid());

  std::mutex topo_mtx;
  std::condition_variable topo_cv;
  bool discovered_remote = false;
  service_discovery::ZenohTopologyBeacon monitor_beacon;
  ASSERT_TRUE(monitor_beacon.Start(
      backend, cli_snap,
      [&](const service_discovery::TopologyNodeSnapshot& s) {
        if (s.node_name == srv_node_name) {
          {
            std::lock_guard<std::mutex> lk(topo_mtx);
            discovered_remote = true;
          }
          topo_cv.notify_all();
        }
      }));

  // Retry RequestRefresh until cross-process discover/announce converges.
  for (int i = 0; i < 30; ++i) {
    (void)monitor_beacon.RequestRefresh();
    std::unique_lock<std::mutex> lk(topo_mtx);
    if (topo_cv.wait_for(lk, std::chrono::milliseconds(100),
                         [&]() { return discovered_remote; })) {
      break;
    }
  }
  ASSERT_TRUE(discovered_remote);

  service_discovery::TopologyNodeSnapshot remote_snap;
  bool queried_ok = false;
  for (int i = 0; i < 20; ++i) {
    if (monitor_beacon.QueryNode(srv_node_name, 500, &remote_snap)) {
      queried_ok = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(queried_ok);
  EXPECT_EQ(remote_snap.node_name, srv_node_name);
  EXPECT_EQ(remote_snap.host_name, "robot-edge");
  EXPECT_EQ(remote_snap.channel_backends["/perception/lidar"], "iceoryx2");
  EXPECT_EQ(remote_snap.channel_backends["/telemetry/health"], "zenoh");

  monitor_beacon.Stop();
  param_cli.reset();
  node.reset();
  ResetZenohRouter();

  const uint8_t stop = 1;
  (void)WriteAll(stop_w.get(), &stop, 1);
  stop_w.Reset();

  int status = 0;
  ASSERT_TRUE(child.ReapWithTimeout(&status, 5000));
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
#endif
}

// =============================================================================
// 2. In-process ParameterServer/Client + Watch Lifecycle + Null/Timeout Guards
// =============================================================================
TEST(ZenohParameterTopologyTest, InProcessParameterServerClientWatchAndGuards) {
  EnsureCyberInit();
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault("mode=peer;multicast=0;shm=0"));

  std::shared_ptr<Node> srv_node = CreateNode("inproc_param_srv");
  std::shared_ptr<Node> cli_node = CreateNode("inproc_param_cli");
  ASSERT_NE(srv_node, nullptr);
  ASSERT_NE(cli_node, nullptr);

  auto srv = std::make_unique<ParameterServer>(srv_node);
  ASSERT_TRUE(srv->IsReady());
  EXPECT_EQ(srv->ActiveBackendName(), "zenoh");

  std::atomic<int> local_cb_hits{0};
  srv->SetOnParameterChanged([&](const Parameter& p) {
    if (p.Name() == "max_vel") {
      local_cb_hits.fetch_add(1, std::memory_order_relaxed);
    }
  });

  auto cli = std::make_unique<ParameterClient>(cli_node, "inproc_param_srv");
  ASSERT_TRUE(cli->IsReady());
  EXPECT_EQ(cli->ActiveBackendName(), "zenoh");
  cli->SetDefaultTimeoutMs(1500);
  EXPECT_EQ(cli->DefaultTimeoutMs(), 1500u);

  std::mutex watch_mtx;
  std::condition_variable watch_cv;
  double watched_val = 0.0;
  int watched_hits = 0;
  ASSERT_TRUE(cli->WatchParameters([&](const Parameter& p) {
    if (p.Name() == "max_vel") {
      {
        std::lock_guard<std::mutex> lk(watch_mtx);
        watched_val = p.AsDouble();
        ++watched_hits;
      }
      watch_cv.notify_all();
    }
  }));

  // Null pointer guards.
  EXPECT_FALSE(cli->GetParameter("max_vel", nullptr));
  EXPECT_FALSE(cli->ListParameters(nullptr));

  // Missing parameter returns false cleanly.
  Parameter missing;
  EXPECT_FALSE(cli->GetParameterMs("nonexistent", &missing, 500));

  // Remote SetParameter triggers both server callback and client watch event.
  ASSERT_TRUE(cli->SetParameter(Parameter("max_vel", 3.25)));
  EXPECT_EQ(local_cb_hits.load(), 1);

  Parameter fetched;
  ASSERT_TRUE(cli->GetParameter("max_vel", &fetched));
  EXPECT_DOUBLE_EQ(fetched.AsDouble(), 3.25);

  {
    std::unique_lock<std::mutex> lk(watch_mtx);
    ASSERT_TRUE(watch_cv.wait_for(lk, std::chrono::seconds(2),
                                  [&]() { return watched_hits >= 1; }));
    EXPECT_DOUBLE_EQ(watched_val, 3.25);
  }

  // Repeated StopWatching -> WatchParameters must clean up Node reader and
  // re-subscribe cleanly without failing or leaking.
  cli->StopWatching();
  ASSERT_TRUE(cli->WatchParameters([&](const Parameter& p) {
    if (p.Name() == "max_vel") {
      {
        std::lock_guard<std::mutex> lk(watch_mtx);
        watched_val = p.AsDouble();
        ++watched_hits;
      }
      watch_cv.notify_all();
    }
  }));
  ASSERT_TRUE(cli->SetParameter(Parameter("max_vel", 4.75)));
  {
    std::unique_lock<std::mutex> lk(watch_mtx);
    ASSERT_TRUE(watch_cv.wait_for(lk, std::chrono::seconds(2),
                                  [&]() { return watched_hits >= 2; }));
    EXPECT_DOUBLE_EQ(watched_val, 4.75);
  }

  std::vector<Parameter> listed;
  ASSERT_TRUE(cli->ListParameters(&listed));
  ASSERT_EQ(listed.size(), 1u);
  EXPECT_EQ(listed[0].Name(), "max_vel");

  cli->StopWatching();
  cli.reset();
  srv.reset();
}

// =============================================================================
// 3. In-process ZenohTopologyBeacon Announce/Refresh/Query, Reentrant Stop &
//    Hardened Wire Codec
// =============================================================================
TEST(ZenohParameterTopologyTest, InProcessTopologyBeaconAnnounceQueryAndCodec) {
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault("mode=peer;multicast=0;shm=0"));

  auto backend = transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);

  service_discovery::TopologyNodeSnapshot snap_a;
  snap_a.node_name = "planner_node";
  snap_a.host_name = "orin-01";
  snap_a.pid = 1001;
  snap_a.writers = {"/planning/trajectory"};
  snap_a.readers = {"/perception/obstacles"};
  snap_a.services = {"/planner/replan"};
  snap_a.channel_backends["/planning/trajectory"] = "iceoryx2";
  snap_a.channel_backends["/planner/replan"] = "zenoh";

  service_discovery::TopologyNodeSnapshot snap_b;
  snap_b.node_name = "monitor_cli";
  snap_b.host_name = "laptop-01";
  snap_b.pid = 2002;

  service_discovery::ZenohTopologyBeacon beacon_a;
  ASSERT_TRUE(beacon_a.Start(backend, snap_a));

  std::mutex peer_mtx;
  std::condition_variable peer_cv;
  bool discovered_planner = false;

  service_discovery::ZenohTopologyBeacon beacon_b;
  ASSERT_TRUE(beacon_b.Start(
      backend, snap_b, [&](const service_discovery::TopologyNodeSnapshot& s) {
        if (s.node_name == "planner_node") {
          {
            std::lock_guard<std::mutex> lk(peer_mtx);
            discovered_planner = true;
          }
          peer_cv.notify_all();
        }
      }));

  // Trigger discovery refresh and verify live announcement arrives.
  ASSERT_TRUE(beacon_b.RequestRefresh());
  {
    std::unique_lock<std::mutex> lk(peer_mtx);
    ASSERT_TRUE(peer_cv.wait_for(lk, std::chrono::seconds(2),
                                 [&]() { return discovered_planner; }));
  }

  service_discovery::TopologyNodeSnapshot got;
  ASSERT_TRUE(beacon_b.GetNode("planner_node", &got));
  EXPECT_EQ(got.pid, 1001);
  EXPECT_EQ(got.channel_backends["/planning/trajectory"], "iceoryx2");

  // Update snapshot with mismatched node_name must be rejected.
  service_discovery::TopologyNodeSnapshot bad_rename = snap_a;
  bad_rename.node_name = "other_node";
  EXPECT_FALSE(beacon_a.UpdateSnapshot(bad_rename));

  // Update snapshot and verify direct RPC QueryNode reflects updated writers.
  snap_a.writers.push_back("/planning/debug");
  ASSERT_TRUE(beacon_a.UpdateSnapshot(snap_a));
  service_discovery::TopologyNodeSnapshot queried;
  ASSERT_TRUE(beacon_b.QueryNode("planner_node", 1000, &queried));
  ASSERT_EQ(queried.writers.size(), 2u);
  EXPECT_EQ(queried.writers[1], "/planning/debug");

  // Reentrant Stop() inside on_peer_update must not deadlock.
  std::mutex reent_mtx;
  std::condition_variable reent_cv;
  bool reent_stopped = false;
  service_discovery::ZenohTopologyBeacon beacon_c;
  service_discovery::TopologyNodeSnapshot snap_c;
  snap_c.node_name = "reentrant_watcher";
  snap_c.pid = 3003;
  ASSERT_TRUE(beacon_c.Start(
      backend, snap_c, [&](const service_discovery::TopologyNodeSnapshot& s) {
        if (s.node_name == "planner_node") {
          beacon_c.Stop();
          {
            std::lock_guard<std::mutex> lk(reent_mtx);
            reent_stopped = true;
          }
          reent_cv.notify_all();
        }
      }));
  ASSERT_TRUE(beacon_a.AnnounceNow());
  {
    std::unique_lock<std::mutex> lk(reent_mtx);
    ASSERT_TRUE(reent_cv.wait_for(lk, std::chrono::seconds(2),
                                  [&]() { return reent_stopped; }));
  }

  // Injective key sanitization must never collide on '/' vs '_'.
  EXPECT_NE(service_discovery::detail::SanitizeTopologyNodeKey("a/b"),
            service_discovery::detail::SanitizeTopologyNodeKey("a_b"));
  EXPECT_NE(service_discovery::detail::SanitizeTopologyNodeKey("a_2Fb"),
            service_discovery::detail::SanitizeTopologyNodeKey("a/b"));

  // Codec fuzz, truncation, DoS count, negative pid & duplicate-key rejection.
  service_discovery::TopologyNodeSnapshot bad;
  EXPECT_FALSE(
      service_discovery::DeserializeTopologySnapshot("BAD!", 4, &bad));
  EXPECT_FALSE(
      service_discovery::DeserializeTopologySnapshot("ZTP1", 4, &bad));
  EXPECT_FALSE(
      service_discovery::DeserializeTopologySnapshot(nullptr, 10, &bad));

  // Negative PID rejected on serialize.
  service_discovery::TopologyNodeSnapshot neg_pid = snap_a;
  neg_pid.pid = -5;
  std::string wire;
  EXPECT_FALSE(service_discovery::SerializeTopologySnapshot(neg_pid, &wire));

  // Truncated DoS count payload rejected before allocation.
  std::string dos_wire;
  dos_wire.append("ZTP1", 4);
  service_discovery::detail::AppendStr(&dos_wire, "n");
  service_discovery::detail::AppendStr(&dos_wire, "h");
  service_discovery::detail::AppendU32LE(&dos_wire, 1);
  service_discovery::detail::AppendU64LE(&dos_wire, 1);
  service_discovery::detail::AppendU32LE(&dos_wire, 4000);  // claims 4000 strs
  EXPECT_FALSE(service_discovery::DeserializeTopologySnapshot(
      dos_wire.data(), dos_wire.size(), &bad));

  // Duplicate map key rejected.
  std::string dup_wire;
  dup_wire.append("ZTP1", 4);
  service_discovery::detail::AppendStr(&dup_wire, "n");
  service_discovery::detail::AppendStr(&dup_wire, "h");
  service_discovery::detail::AppendU32LE(&dup_wire, 1);
  service_discovery::detail::AppendU64LE(&dup_wire, 1);
  service_discovery::detail::AppendU32LE(&dup_wire, 0);  // writers
  service_discovery::detail::AppendU32LE(&dup_wire, 0);  // readers
  service_discovery::detail::AppendU32LE(&dup_wire, 0);  // services
  service_discovery::detail::AppendU32LE(&dup_wire, 0);  // clients
  service_discovery::detail::AppendU32LE(&dup_wire, 2);  // map_count = 2
  service_discovery::detail::AppendStr(&dup_wire, "/ch");
  service_discovery::detail::AppendStr(&dup_wire, "zenoh");
  service_discovery::detail::AppendStr(&dup_wire, "/ch");
  service_discovery::detail::AppendStr(&dup_wire, "iceoryx2");
  EXPECT_FALSE(service_discovery::DeserializeTopologySnapshot(
      dup_wire.data(), dup_wire.size(), &bad));

  beacon_b.Stop();
  beacon_a.Stop();
}

}  // namespace
}  // namespace cyber
}  // namespace apollo
