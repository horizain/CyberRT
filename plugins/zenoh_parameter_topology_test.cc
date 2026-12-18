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
#include <dlfcn.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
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
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "cyber/cyber.h"
#include "cyber/node/node.h"
#include "cyber/parameter/parameter.h"
#include "cyber/parameter/parameter_client.h"
#include "cyber/parameter/parameter_server.h"
#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/transport/backend/monitor_preview.h"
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

std::vector<uint16_t> PickDistinctEphemeralLoopbackPorts(size_t count) {
  std::vector<int> fds;
  std::vector<uint16_t> ports;
  auto cleanup = [&]() {
    for (int fd : fds) close(fd);
  };
  for (size_t i = 0; i < count; ++i) {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      cleanup();
      return {};
    }
    fds.push_back(fd);
    int opt = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) !=
        0) {
      cleanup();
      return {};
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&addr), &len) !=
        0) {
      cleanup();
      return {};
    }
    ports.push_back(ntohs(addr.sin_port));
  }
  cleanup();
  return ports;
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

template <typename T>
class EventLog {
 public:
  void Push(T value) {
    {
      std::lock_guard<std::mutex> lk(mtx_);
      items_.push_back(std::move(value));
    }
    cv_.notify_all();
  }

  size_t Size() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return items_.size();
  }

  T Back() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return items_.back();
  }

  template <typename Pred>
  bool WaitFor(int timeout_ms, Pred pred) {
    std::unique_lock<std::mutex> lk(mtx_);
    return cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                        [&]() { return pred(items_); });
  }

 private:
  mutable std::mutex mtx_;
  std::condition_variable cv_;
  std::vector<T> items_;
};

struct DecodedPreview {
  uint64_t original_size = 0;
  uint64_t messages = 0;
  uint64_t total_bytes = 0;
  std::string prefix;
};

std::string MakePayload(size_t size, uint8_t seed) {
  std::string out(size, '\0');
  for (size_t i = 0; i < size; ++i) {
    out[i] = static_cast<char>((seed + i * 31u) & 0xffu);
  }
  return out;
}

bool SubscribePreviews(transport::ITransportBackend* backend,
                       const std::string& channel,
                       EventLog<DecodedPreview>* previews,
                       std::atomic<int>* invalid) {
  const std::string key = transport::monitor_preview::Key(channel);
  return backend->Subscribe(
      key, [previews, invalid](const void* data, size_t size,
                               const transport::MessageInfo&) {
        if (size > 0 && data == nullptr) {
          invalid->fetch_add(1, std::memory_order_relaxed);
          return;
        }
        const std::string_view wire =
            size > 0 ? std::string_view(static_cast<const char*>(data), size)
                     : std::string_view();
        DecodedPreview decoded;
        std::string_view prefix;
        if (!transport::monitor_preview::Decode(
                wire, &decoded.original_size, &decoded.messages,
                &decoded.total_bytes, &prefix)) {
          invalid->fetch_add(1, std::memory_order_relaxed);
          return;
        }
        decoded.prefix.assign(prefix.data(), prefix.size());
        previews->Push(std::move(decoded));
      });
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

// =============================================================================
// 4. Native Zenoh preview opt-in: disabled by default, whole payload delivery
// =============================================================================
TEST(ZenohParameterTopologyTest, NativePreviewDisabledDeliversPayloadWhole) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping preview regression.";
#else
  EventLog<std::string> payloads;
  EventLog<DecodedPreview> previews;
  std::atomic<int> invalid{0};
  EnsureCyberInit();
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault("mode=peer;multicast=0;shm=0"));
  auto backend = transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);

  const std::string channel = "/zenoh/preview/disabled";
  ASSERT_TRUE(backend->Subscribe(
      channel, [&](const void* data, size_t size, const transport::MessageInfo&) {
        payloads.Push(std::string(static_cast<const char*>(data), size));
      }));
  ASSERT_TRUE(SubscribePreviews(backend.get(), channel, &previews, &invalid));

  const std::string payload = MakePayload(700, 0x21);
  transport::MessageInfo info;
  info.set_seq_num(7);
  info.set_send_time(99);
  ASSERT_TRUE(backend->Publish(channel, payload.data(), payload.size(), info));

  ASSERT_TRUE(payloads.WaitFor(3000, [](const auto& v) { return !v.empty(); }));
  EXPECT_EQ(payloads.Back(), payload);
  EXPECT_EQ(invalid.load(), 0);
  EXPECT_FALSE(previews.WaitFor(200, [](const auto& v) { return !v.empty(); }));
#endif
}

// =============================================================================
// 5. Native Zenoh preview: sampling, truncation, deltas and no-sub reset
// =============================================================================
TEST(ZenohParameterTopologyTest, NativePreviewSamplingPrefixDeltasAndReset) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping preview regression.";
#else
  EventLog<std::string> payloads;
  EventLog<DecodedPreview> previews;
  std::atomic<int> invalid{0};
  EnsureCyberInit();
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault(
      "mode=peer;multicast=0;shm=0;monitor_preview=1;preview_ms=300;"
      "preview_bytes=16"));
  auto backend = transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);

  const std::string channel = "/zenoh/preview/sampled";
  ASSERT_TRUE(backend->Subscribe(
      channel, [&](const void* data, size_t size, const transport::MessageInfo&) {
        payloads.Push(std::string(static_cast<const char*>(data), size));
      }));
  ASSERT_TRUE(SubscribePreviews(backend.get(), channel, &previews, &invalid));

  const std::string payload = MakePayload(128, 0x40);
  transport::MessageInfo info;
  info.set_seq_num(1);
  ASSERT_TRUE(backend->Publish(channel, payload.data(), payload.size(), info));
  ASSERT_TRUE(payloads.WaitFor(3000, [](const auto& v) { return v.size() >= 1; }));
  ASSERT_TRUE(previews.WaitFor(3000, [](const auto& v) { return v.size() >= 1; }));
  const DecodedPreview first = previews.Back();
  EXPECT_EQ(first.original_size, 128u);
  EXPECT_EQ(first.messages, 1u);
  EXPECT_EQ(first.total_bytes, 128u);
  EXPECT_EQ(first.prefix, payload.substr(0, 16));

  for (int i = 0; i < 3; ++i) {
    info.set_seq_num(2 + i);
    ASSERT_TRUE(backend->Publish(channel, payload.data(), payload.size(), info));
  }
  ASSERT_TRUE(payloads.WaitFor(3000, [](const auto& v) { return v.size() >= 4; }));
  EXPECT_FALSE(previews.WaitFor(150, [](const auto& v) { return v.size() >= 2; }));
  // Message-driven sampling emits no preview until a publish after preview_ms.
  EXPECT_FALSE(previews.WaitFor(250, [](const auto& v) { return v.size() >= 2; }));
  info.set_seq_num(6);
  ASSERT_TRUE(backend->Publish(channel, payload.data(), payload.size(), info));
  ASSERT_TRUE(payloads.WaitFor(3000, [](const auto& v) { return v.size() >= 5; }));
  ASSERT_TRUE(previews.WaitFor(3000, [](const auto& v) { return v.size() >= 2; }));
  const DecodedPreview second = previews.Back();
  EXPECT_EQ(second.original_size, 128u);
  EXPECT_EQ(second.messages, 4u);
  EXPECT_EQ(second.total_bytes, 512u);
  EXPECT_EQ(second.prefix, payload.substr(0, 16));

  // Removing the preview reader resets deltas; later publishes are not folded.
  backend->Unsubscribe(transport::monitor_preview::Key(channel));
  for (int i = 0; i < 2; ++i) {
    info.set_seq_num(10 + i);
    ASSERT_TRUE(backend->Publish(channel, payload.data(), payload.size(), info));
  }
  ASSERT_TRUE(payloads.WaitFor(3000, [](const auto& v) { return v.size() >= 7; }));
  const size_t before_resubscribe = previews.Size();
  ASSERT_TRUE(SubscribePreviews(backend.get(), channel, &previews, &invalid));
  EXPECT_FALSE(previews.WaitFor(350, [before_resubscribe](const auto& v) {
    return v.size() > before_resubscribe;
  }));
  info.set_seq_num(20);
  ASSERT_TRUE(backend->Publish(channel, payload.data(), payload.size(), info));
  ASSERT_TRUE(payloads.WaitFor(3000, [](const auto& v) { return v.size() >= 8; }));
  ASSERT_TRUE(previews.WaitFor(3000, [before_resubscribe](const auto& v) {
    return v.size() > before_resubscribe;
  }));
  const DecodedPreview third = previews.Back();
  EXPECT_EQ(third.original_size, 128u);
  EXPECT_EQ(third.messages, 1u);
  EXPECT_EQ(third.total_bytes, 128u);
  EXPECT_EQ(third.prefix, payload.substr(0, 16));
  EXPECT_EQ(invalid.load(), 0);
#endif
}

// =============================================================================
// 6. Native Zenoh KV bounds, malformed KV safety and rapid re-init recovery
// =============================================================================
TEST(ZenohParameterTopologyTest, NativeKvValidationAndRapidReinitRecovery) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping KV regression.";
#else
  EventLog<std::string> payloads;
  EventLog<DecodedPreview> previews;
  std::atomic<int> invalid{0};
  EnsureCyberInit();
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault(
      "mode=peer;multicast=0;shm=0;monitor_preview=1;preview_ms=10;"
      "preview_bytes=1;block_timeout_ms=1;reconnect_ms=100;"
      "bulk_threshold=1"));
  auto backend = transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);

  backend->Shutdown();
  ASSERT_TRUE(backend->Init(
      "mode=peer;multicast=0;shm=0;monitor_preview=1;preview_ms=5000;"
      "preview_bytes=4096;block_timeout_ms=60000;reconnect_ms=60000;"
      "bulk_threshold=1073741824"));
  backend->Shutdown();

  const std::vector<std::string> invalid_cfgs = {
      "mode=peer;multicast=0;shm=0;monitor_preview=maybe",
      "mode=peer;multicast=0;shm=0;monitor_preview=1;preview_ms=abc",
      "mode=peer;multicast=0;shm=0;monitor_preview=1;preview_ms=9",
      "mode=peer;multicast=0;shm=0;monitor_preview=1;preview_ms=5001",
      "mode=peer;multicast=0;shm=0;monitor_preview=1;preview_bytes=0",
      "mode=peer;multicast=0;shm=0;monitor_preview=1;preview_bytes=4097",
      "mode=peer;multicast=0;shm=0;block_timeout_ms=0",
      "mode=peer;multicast=0;shm=0;block_timeout_ms=60001",
      "mode=peer;multicast=0;shm=0;reconnect_ms=99",
      "mode=peer;multicast=0;shm=0;reconnect_ms=60001",
      "mode=peer;multicast=0;shm=0;bulk_threshold=0",
      "mode=peer;multicast=0;shm=0;bulk_threshold=1073741825",
  };
  for (const auto& cfg : invalid_cfgs) {
    ASSERT_FALSE(backend->Init(cfg)) << "accepted invalid config: " << cfg;
    ASSERT_TRUE(backend->Init("mode=peer;multicast=0;shm=0"))
        << "failed recovery after: " << cfg;
    backend->Shutdown();
  }

  const std::string reinit_cfg =
      "mode=peer;multicast=0;shm=0;monitor_preview=1;preview_ms=10;"
      "preview_bytes=8";
  for (int i = 0; i < 5; ++i) {
    ASSERT_TRUE(backend->Init(reinit_cfg));
    backend->Shutdown();
  }
  ASSERT_TRUE(backend->Init(reinit_cfg));

  const std::string channel = "/zenoh/reinit/recover";
  ASSERT_TRUE(backend->Subscribe(
      channel, [&](const void* data, size_t size, const transport::MessageInfo&) {
        payloads.Push(std::string(static_cast<const char*>(data), size));
      }));
  ASSERT_TRUE(SubscribePreviews(backend.get(), channel, &previews, &invalid));
  const std::string payload = MakePayload(100, 0x33);
  transport::MessageInfo info;
  info.set_seq_num(5);
  ASSERT_TRUE(backend->Publish(channel, payload.data(), payload.size(), info));
  ASSERT_TRUE(payloads.WaitFor(3000, [](const auto& v) { return !v.empty(); }));
  EXPECT_EQ(payloads.Back(), payload);
  ASSERT_TRUE(previews.WaitFor(3000, [](const auto& v) { return !v.empty(); }));
  const DecodedPreview preview = previews.Back();
  EXPECT_EQ(preview.original_size, 100u);
  EXPECT_EQ(preview.messages, 1u);
  EXPECT_EQ(preview.total_bytes, 100u);
  EXPECT_EQ(preview.prefix, payload.substr(0, 8));
  EXPECT_EQ(invalid.load(), 0);
#endif
}

// =============================================================================
// 6b. Native Zenoh split TCP config validation / shim rejection contract
// =============================================================================
TEST(ZenohParameterTopologyTest, NativeZenohSplitConfigValidation) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping split validation.";
#else
  EnsureCyberInit();
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  const std::vector<uint16_t> ports =
      PickDistinctEphemeralLoopbackPorts(3);
  ASSERT_EQ(ports.size(), 3u);
  const uint16_t p0 = ports[0];
  const uint16_t p1 = ports[1];
  const uint16_t p2 = ports[2];
  const std::string ep0 = "tcp/127.0.0.1:" + std::to_string(p0);
  const std::string ep1 = "tcp/127.0.0.1:" + std::to_string(p1);
  const std::string ep2 = "tcp/127.0.0.1:" + std::to_string(p2);
  const std::string base = "mode=peer;multicast=0;shm=0";

  ASSERT_TRUE(LoadZenohAsDefault(base));
  auto backend = transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);
  backend->Shutdown();

  const std::string preview_reserved =
      transport::monitor_preview::Key("/zenoh/split/reserved");
  const std::vector<std::string> invalid_cfgs = {
      // Split requires explicit primary endpoint.
      "mode=peer;multicast=0;shm=0;bulk_listen=" + ep1,
      "mode=peer;multicast=0;shm=0;control_listen=" + ep1,
      // Malformed / empty / unsupported endpoints.
      "listen=" + ep0 + ";bulk_listen=",
      "listen=" + ep0 + ";bulk_listen=tcp/127.0.0.1",
      "listen=" + ep0 + ";bulk_listen=udp/127.0.0.1:7447",
      "listen=" + ep0 + ";control_listen=tcp/",
      // Repeated endpoints and multiple endpoints per enabled session.
      "listen=" + ep0 + ";bulk_listen=" + ep0,
      "listen=" + ep0 + ";bulk_listen=" + ep1 + ";control_listen=" + ep1,
      "listen=" + ep0 + ";bulk_listen=" + ep1 + ";bulk_listen=" + ep2,
      // Mixed listen/connect or wrong mode / listening client.
      "listen=" + ep0 + ";bulk_connect=" + ep1,
      "connect=" + ep0 + ";bulk_listen=" + ep1,
      "mode=router;listen=" + ep0 + ";bulk_listen=" + ep1,
      "mode=bogus;listen=" + ep0 + ";bulk_listen=" + ep1,
      "mode=client;listen=" + ep0 + ";bulk_listen=" + ep1,
      "mode=client;connect=" + ep0 + ";bulk_listen=" + ep1,
      // Explicit multicast=1 rejected for split sessions.
      "listen=" + ep0 + ";bulk_listen=" + ep1 + ";multicast=1",
      // Pins without corresponding lane, conflicting/empty/wildcard/reserved.
      "listen=" + ep0 + ";bulk_channel=/zenoh/split/x",
      "listen=" + ep0 + ";control_channel=/zenoh/split/x",
      "listen=" + ep0 + ";bulk_listen=" + ep1 +
          ";control_listen=" + ep2 +
          ";bulk_channel=/zenoh/split/x;control_channel=/zenoh/split/x",
      "listen=" + ep0 + ";bulk_listen=" + ep1 + ";bulk_channel=",
      "listen=" + ep0 + ";bulk_listen=" + ep1 + ";bulk_channel=/*",
      "listen=" + ep0 + ";bulk_listen=" + ep1 + ";bulk_channel=/zenoh/*",
      "listen=" + ep0 + ";bulk_listen=" + ep1 +
          ";bulk_channel=" + preview_reserved,
      "listen=" + ep0 + ";control_listen=" + ep1 +
          ";control_channel=" + preview_reserved,
      // Mixed tls/tcp endpoints rejected even without tls=1.
      "listen=" + ep0 + ";bulk_listen=tls/127.0.0.1:" +
          std::to_string(p1) + ";multicast=0;shm=0",
      "listen=tls/127.0.0.1:" + std::to_string(p0) + ";bulk_listen=" + ep1 +
          ";multicast=0;shm=0",
      // No plaintext downgrade when TLS is requested.
      "listen=tls/127.0.0.1:" + std::to_string(p0) + ";bulk_listen=" + ep1 +
          ";tls=1",
      "listen=" + ep0 + ";bulk_listen=tls/127.0.0.1:" +
          std::to_string(p1) + ";tls=1",
  };
  for (const auto& cfg : invalid_cfgs) {
    ASSERT_FALSE(backend->Init(cfg)) << "accepted invalid split config: " << cfg;
    ASSERT_TRUE(backend->Init(base)) << "failed recovery after: " << cfg;
    backend->Shutdown();
  }

  // Valid split config with default mode=peer and auto multicast/gossip disable.
  ASSERT_TRUE(backend->Init(
      "listen=" + ep0 + ";bulk_listen=" + ep1 + ";control_listen=" + ep2 +
      ";bulk_channel=/zenoh/split/bulk;control_channel=/zenoh/split/control"
      ";shm=0"));
  backend->Shutdown();
  // Legacy non-split config remains accepted unchanged.
  ASSERT_TRUE(backend->Init(base));
  backend->Shutdown();
  // Raw JSON5 legacy config with a comment mentioning a split key initializes.
  const std::string json5_cfg =
      "// control_channel=/not/a/split/config\n"
      "{ mode: \"peer\", listen: { endpoints: [\"" + ep0 +
      "\"] }, scouting: { multicast: { enabled: false } },"
      " transport: { shared_memory: { enabled: false } } }";
  ASSERT_TRUE(backend->Init(json5_cfg)) << "rejected legacy JSON5 comment";
  backend->Shutdown();

  // Occupied secondary listen port fails Init cleanly.
  {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(fd, 0);
    ScopedFd occupied(fd);
    int opt = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(p1);
    ASSERT_EQ(bind(fd, reinterpret_cast<struct sockaddr*>(&addr),
                   sizeof(addr)), 0);
    ASSERT_EQ(listen(fd, 1), 0);
    ASSERT_FALSE(backend->Init("listen=" + ep0 + ";bulk_listen=" + ep1 +
                               ";shm=0;multicast=0"));
    ASSERT_TRUE(backend->Init(base));
    backend->Shutdown();
  }
#endif
}

// =============================================================================
// 6c. Native Zenoh split traffic isolation, sticky routing and preview lane
// =============================================================================
class NativeZenohPluginBackend {
 public:
  NativeZenohPluginBackend() {
    handle_ = dlopen(CYBER_ZENOH_PLUGIN_PATH, RTLD_NOW | RTLD_LOCAL);
    if (!handle_) return;
    using CreateFn = transport::ITransportBackend* (*)();
    using DestroyFn = void (*)(transport::ITransportBackend*);
    auto create = reinterpret_cast<CreateFn>(
        dlsym(handle_, "cyber_create_transport_backend"));
    destroy_ = reinterpret_cast<DestroyFn>(
        dlsym(handle_, "cyber_destroy_transport_backend"));
    if (create == nullptr || destroy_ == nullptr) return;
    backend_.reset(create());
  }
  ~NativeZenohPluginBackend() {
    backend_.reset();
    if (handle_ != nullptr) dlclose(handle_);
  }
  NativeZenohPluginBackend(const NativeZenohPluginBackend&) = delete;
  NativeZenohPluginBackend& operator=(const NativeZenohPluginBackend&) = delete;

  transport::ITransportBackend* get() const { return backend_.get(); }

 private:
  struct Deleter {
    void (*fn)(transport::ITransportBackend*) = nullptr;
    void operator()(transport::ITransportBackend* p) const {
      if (p != nullptr && fn != nullptr) fn(p);
    }
  };
  void* handle_ = nullptr;
  void (*destroy_)(transport::ITransportBackend*) = nullptr;
  std::unique_ptr<transport::ITransportBackend, Deleter> backend_{nullptr,
                                                                  Deleter{}};
};

struct SplitProbe {
  EventLog<std::string> auto_msgs;
  EventLog<std::string> thresh_msgs;
  EventLog<std::string> bulk_msgs;
  EventLog<std::string> ctrl_msgs;
  EventLog<std::string> loan_msgs;
  EventLog<DecodedPreview> previews;
  std::atomic<int> invalid_preview{0};
};

TEST(ZenohParameterTopologyTest, NativeZenohSplitTrafficIsolation) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping split isolation.";
#else
  EnsureCyberInit();
  const std::vector<uint16_t> ports =
      PickDistinctEphemeralLoopbackPorts(3);
  ASSERT_EQ(ports.size(), 3u);
  const uint16_t p0 = ports[0];
  const uint16_t p1 = ports[1];
  const uint16_t p2 = ports[2];
  const std::string ep0 = "tcp/127.0.0.1:" + std::to_string(p0);
  const std::string ep1 = "tcp/127.0.0.1:" + std::to_string(p1);
  const std::string ep2 = "tcp/127.0.0.1:" + std::to_string(p2);

  const std::string kAuto = "/zenoh/split/auto";
  const std::string kThresh = "/zenoh/split/threshold";
  const std::string kBulk = "/zenoh/split/forced_bulk";
  const std::string kCtrl = "/zenoh/split/forced_control";
  const std::string kLoan = "/zenoh/split/loan_bulk";
  const std::string kPeerSub = "/zenoh/split/peer_sub";

  auto probes = std::make_shared<std::array<std::shared_ptr<SplitProbe>, 3>>();
  for (auto& p : *probes) p = std::make_shared<SplitProbe>();
  auto peer_sub_msgs = std::make_shared<EventLog<std::string>>();

  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault(
      "mode=peer;listen=" + ep0 + ";bulk_listen=" + ep1 +
      ";control_listen=" + ep2 +
      ";bulk_channel=" + kBulk + ";bulk_channel=" + kLoan +
      ";control_channel=" + kCtrl +
      ";multicast=0;shm=0;monitor_preview=1;preview_ms=10;preview_bytes=8"));
  auto peer = transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(peer, nullptr);

  const std::array<std::string, 3> eps = {ep0, ep1, ep2};
  std::vector<std::unique_ptr<NativeZenohPluginBackend>> clients;
  for (size_t i = 0; i < 3; ++i) {
    auto c = std::make_unique<NativeZenohPluginBackend>();
    ASSERT_NE(c->get(), nullptr) << "client " << i;
    ASSERT_TRUE(c->get()->Init("mode=client;connect=" + eps[i] +
                               ";multicast=0;shm=0;reconnect_ms=100;"
                               "block_timeout_ms=200"));
    auto probe = (*probes)[i];
    auto sub = [&](const std::string& ch, EventLog<std::string>* log) {
      ASSERT_TRUE(c->get()->Subscribe(
          ch, [log](const void* data, size_t size,
                    const transport::MessageInfo&) {
            log->Push(std::string(static_cast<const char*>(data), size));
          }));
    };
    sub(kAuto, &probe->auto_msgs);
    sub(kThresh, &probe->thresh_msgs);
    sub(kBulk, &probe->bulk_msgs);
    sub(kCtrl, &probe->ctrl_msgs);
    sub(kLoan, &probe->loan_msgs);
    ASSERT_TRUE(SubscribePreviews(c->get(), kBulk, &probe->previews,
                                  &probe->invalid_preview));
    clients.push_back(std::move(c));
  }

  transport::MessageInfo info;
  int marker = 0;
  auto publish_until = [&](const std::string& ch, const std::string& payload,
                           EventLog<std::string>* expected) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
      (void)peer->Publish(ch, payload.data(), payload.size(), info);
      if (expected->WaitFor(150, [&](const auto& v) {
            return std::find(v.begin(), v.end(), payload) != v.end();
          })) {
        return true;
      }
    }
    return false;
  };
  auto expect_absent = [&](EventLog<std::string>* log,
                           const std::string& payload) {
    EXPECT_FALSE(log->WaitFor(150, [&](const auto& v) {
      return std::find(v.begin(), v.end(), payload) != v.end();
    })) << "unexpected delivery on wrong lane";
  };
  auto expect_preview_absent = [&](EventLog<DecodedPreview>* log,
                                   const std::string& prefix) {
    EXPECT_FALSE(log->WaitFor(150, [&](const auto& v) {
      return std::any_of(v.begin(), v.end(), [&](const DecodedPreview& d) {
        return d.prefix == prefix;
      });
    })) << "unexpected preview on wrong lane";
  };

  // Small ordinary publish -> primary only.
  const std::string small = MakePayload(128, ++marker);
  ASSERT_TRUE(publish_until(kAuto, small, &(*probes)[0]->auto_msgs));
  expect_absent(&(*probes)[1]->auto_msgs, small);
  expect_absent(&(*probes)[2]->auto_msgs, small);

  // Sticky per normalized key: crossing threshold keeps primary.
  const std::string large = MakePayload(70000, ++marker);
  ASSERT_TRUE(publish_until(kAuto, large, &(*probes)[0]->auto_msgs));
  expect_absent(&(*probes)[1]->auto_msgs, large);
  expect_absent(&(*probes)[2]->auto_msgs, large);

  // New key first payload exactly at default threshold -> bulk, then sticky.
  const std::string boundary = MakePayload(65536, ++marker);
  ASSERT_TRUE(publish_until(kThresh, boundary, &(*probes)[1]->thresh_msgs));
  expect_absent(&(*probes)[0]->thresh_msgs, boundary);
  expect_absent(&(*probes)[2]->thresh_msgs, boundary);
  const std::string thresh_small = MakePayload(64, ++marker);
  ASSERT_TRUE(
      publish_until(kThresh, thresh_small, &(*probes)[1]->thresh_msgs));
  expect_absent(&(*probes)[0]->thresh_msgs, thresh_small);
  expect_absent(&(*probes)[2]->thresh_msgs, thresh_small);

  // Explicit pin forces bulk even for small payload; preview stays primary.
  const std::string bulk_payload = MakePayload(96, ++marker);
  ASSERT_TRUE(publish_until(kBulk, bulk_payload, &(*probes)[1]->bulk_msgs));
  expect_absent(&(*probes)[0]->bulk_msgs, bulk_payload);
  expect_absent(&(*probes)[2]->bulk_msgs, bulk_payload);
  {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    bool got = false;
    while (std::chrono::steady_clock::now() < deadline && !got) {
      (void)peer->Publish(kBulk, bulk_payload.data(), bulk_payload.size(),
                          info);
      got = (*probes)[0]->previews.WaitFor(100, [&](const auto& v) {
        return !v.empty() && v.back().prefix == bulk_payload.substr(0, 8);
      });
      if (!got) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    ASSERT_TRUE(got) << "preview not delivered on primary";
    expect_preview_absent(&(*probes)[1]->previews,
                          bulk_payload.substr(0, 8));
    expect_preview_absent(&(*probes)[2]->previews,
                          bulk_payload.substr(0, 8));
  }

  // Explicit control pin forces control lane.
  const std::string ctrl_payload = MakePayload(80, ++marker);
  ASSERT_TRUE(publish_until(kCtrl, ctrl_payload, &(*probes)[2]->ctrl_msgs));
  expect_absent(&(*probes)[0]->ctrl_msgs, ctrl_payload);
  expect_absent(&(*probes)[1]->ctrl_msgs, ctrl_payload);

  // Direct reserved preview key publish stays on primary.
  {
    const std::string direct_prefix = "direct-8";
    const std::string wire = transport::monitor_preview::Encode(
        16, 1, 16, direct_prefix);
    const std::string key = transport::monitor_preview::Key(kBulk);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    bool got = false;
    while (std::chrono::steady_clock::now() < deadline && !got) {
      (void)peer->Publish(key, wire.data(), wire.size(), info);
      got = (*probes)[0]->previews.WaitFor(100, [&](const auto& v) {
        return std::any_of(v.begin(), v.end(), [&](const DecodedPreview& d) {
          return d.prefix == direct_prefix;
        });
      });
    }
    ASSERT_TRUE(got) << "direct reserved preview key not delivered on primary";
    expect_preview_absent(&(*probes)[1]->previews, direct_prefix);
    expect_preview_absent(&(*probes)[2]->previews, direct_prefix);
  }

  // PublishLoaned on a dedicated pinned key stays on bulk with intact bytes.
  {
    const std::string expected = MakePayload(192, ++marker);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    bool got = false;
    while (std::chrono::steady_clock::now() < deadline && !got) {
      auto loaned = peer->Loan(kLoan, expected.size());
      ASSERT_TRUE(loaned.valid());
      ASSERT_EQ(loaned.size(), expected.size());
      std::memcpy(loaned.data(), expected.data(), expected.size());
      (void)peer->PublishLoaned(kLoan, std::move(loaned), info);
      got = (*probes)[1]->loan_msgs.WaitFor(150, [&](const auto& v) {
        return std::find(v.begin(), v.end(), expected) != v.end();
      });
    }
    ASSERT_TRUE(got) << "loaned payload not delivered on bulk";
    expect_absent(&(*probes)[0]->loan_msgs, expected);
    expect_absent(&(*probes)[2]->loan_msgs, expected);
  }

  // Peer as subscriber: ordinary subscription listens on all active sessions.
  ASSERT_TRUE(peer->Subscribe(
      kPeerSub, [peer_sub_msgs](const void* data, size_t size,
                                const transport::MessageInfo&) {
        peer_sub_msgs->Push(std::string(static_cast<const char*>(data), size));
      }));
  for (size_t i = 0; i < 3; ++i) {
    const std::string payload = "peer-sub-" + std::to_string(i);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    bool got = false;
    while (std::chrono::steady_clock::now() < deadline && !got) {
      (void)clients[i]->get()->Publish(kPeerSub, payload.data(),
                                       payload.size(), info);
      got = peer_sub_msgs->WaitFor(150, [&](const auto& v) {
        return std::find(v.begin(), v.end(), payload) != v.end();
      });
    }
    ASSERT_TRUE(got) << "peer ordinary subscriber missed lane " << i;
  }

  // Unsubscribe stops delivery; re-subscribe restores it.
  peer->Unsubscribe(kPeerSub);
  {
    const std::string payload = "after-unsub";
    (void)clients[0]->get()->Publish(kPeerSub, payload.data(), payload.size(),
                                     info);
    EXPECT_FALSE(peer_sub_msgs->WaitFor(250, [&](const auto& v) {
      return std::find(v.begin(), v.end(), payload) != v.end();
    }));
  }
  ASSERT_TRUE(peer->Subscribe(
      kPeerSub, [peer_sub_msgs](const void* data, size_t size,
                                const transport::MessageInfo&) {
        peer_sub_msgs->Push(std::string(static_cast<const char*>(data), size));
      }));
  {
    const std::string payload = "after-resub";
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    bool got = false;
    while (std::chrono::steady_clock::now() < deadline && !got) {
      (void)clients[2]->get()->Publish(kPeerSub, payload.data(),
                                       payload.size(), info);
      got = peer_sub_msgs->WaitFor(150, [&](const auto& v) {
        return std::find(v.begin(), v.end(), payload) != v.end();
      });
    }
    ASSERT_TRUE(got);
  }
  clients.clear();
  peer->Shutdown();
#endif
}

// =============================================================================
// 7. Native Zenoh client reconnect after listener shutdown/re-init
// =============================================================================
TEST(ZenohParameterTopologyTest, NativeZenohClientReconnectRecovery) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping reconnect regression.";
#else
  EventLog<std::string> received;
  EnsureCyberInit();
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  const uint16_t port = PickEphemeralLoopbackPort();
  ASSERT_GT(port, 0u);
  const std::string endpoint = "tcp/127.0.0.1:" + std::to_string(port);
  ASSERT_TRUE(LoadZenohAsDefault(
      "mode=peer;multicast=0;shm=0;listen=" + endpoint));
  auto server =
      transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(server, nullptr);

  void* handle = dlopen(CYBER_ZENOH_PLUGIN_PATH, RTLD_NOW | RTLD_LOCAL);
  ASSERT_NE(handle, nullptr) << dlerror();
  ScopeGuard plugin_guard{[handle]() {
    if (handle != nullptr) dlclose(handle);
  }};
  using CreateBackendFn = transport::ITransportBackend* (*)();
  using DestroyBackendFn = void (*)(transport::ITransportBackend*);
  auto create = reinterpret_cast<CreateBackendFn>(
      dlsym(handle, "cyber_create_transport_backend"));
  auto destroy = reinterpret_cast<DestroyBackendFn>(
      dlsym(handle, "cyber_destroy_transport_backend"));
  ASSERT_NE(create, nullptr);
  ASSERT_NE(destroy, nullptr);
  struct BackendDeleter {
    DestroyBackendFn fn = nullptr;
    void operator()(transport::ITransportBackend* p) const {
      if (p != nullptr && fn != nullptr) fn(p);
    }
  };
  std::unique_ptr<transport::ITransportBackend, BackendDeleter> client(
      create(), BackendDeleter{destroy});
  ASSERT_NE(client.get(), nullptr);
  ASSERT_TRUE(client->Init("mode=client;multicast=0;shm=0;connect=" +
                           endpoint +
                           ";reconnect_ms=100;block_timeout_ms=200"));

  const std::string channel = "/zenoh/reconnect/flow";
  ASSERT_TRUE(client->Subscribe(
      channel, [&](const void* data, size_t size, const transport::MessageInfo&) {
        received.Push(std::string(static_cast<const char*>(data), size));
      }));

  transport::MessageInfo info;
  int attempts = 0;
  auto publish_until_marker = [&](const std::string& prefix) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
      const std::string marker = prefix + std::to_string(attempts++);
      (void)server->Publish(channel, marker.data(), marker.size(), info);
      if (received.WaitFor(50, [&](const auto& v) {
            return std::find(v.begin(), v.end(), marker) != v.end();
          })) {
        return true;
      }
    }
    return false;
  };

  ASSERT_TRUE(publish_until_marker("before-"));
  server->Shutdown();
  bool server_reinit = false;
  for (int i = 0; i < 40 && !server_reinit; ++i) {
    server_reinit = server->Init("mode=peer;multicast=0;shm=0;listen=" +
                                 endpoint);
    if (!server_reinit) {
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
  }
  ASSERT_TRUE(server_reinit);
  ASSERT_TRUE(publish_until_marker("after-"));
  client->Shutdown();
#endif
}

// =============================================================================
// 8. Native Zenoh SHM loaned payload integration + preview prefix
// =============================================================================
TEST(ZenohParameterTopologyTest, NativeShmLoanedPayloadPreviewAndIntegrity) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping SHM loan regression.";
#else
  EventLog<std::string> payloads;
  EventLog<DecodedPreview> previews;
  std::atomic<int> invalid{0};
  EnsureCyberInit();
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault(
      "mode=peer;multicast=0;shm=1;shm_pool_mb=32;shm_threshold=4096;"
      "monitor_preview=1;preview_ms=10;preview_bytes=64;"
      "bulk_threshold=65536"));
  auto backend = transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);

  const std::string channel = "/zenoh/loan/bulk";
  ASSERT_TRUE(backend->Subscribe(
      channel, [&](const void* data, size_t size, const transport::MessageInfo&) {
        payloads.Push(std::string(static_cast<const char*>(data), size));
      }));
  ASSERT_TRUE(SubscribePreviews(backend.get(), channel, &previews, &invalid));

  constexpr size_t kSize = 131072;
  const std::string expected = MakePayload(kSize, 0x77);
  auto buffer = backend->Loan(channel, kSize);
  ASSERT_TRUE(buffer.valid());
  ASSERT_EQ(buffer.size(), kSize);
  ASSERT_GE(buffer.capacity(), kSize);
  if (backend->SupportsZeroCopyLoan()) {
    EXPECT_TRUE(buffer.is_zero_copy());
  }
  std::memcpy(buffer.data(), expected.data(), expected.size());

  transport::MessageInfo info;
  info.set_seq_num(77);
  info.set_send_time(1234);
  ASSERT_TRUE(backend->PublishLoaned(channel, std::move(buffer), info));
  ASSERT_TRUE(payloads.WaitFor(3000, [](const auto& v) { return !v.empty(); }));
  EXPECT_EQ(payloads.Back(), expected);
  ASSERT_TRUE(previews.WaitFor(3000, [](const auto& v) { return !v.empty(); }));
  const DecodedPreview preview = previews.Back();
  EXPECT_EQ(preview.original_size, kSize);
  EXPECT_EQ(preview.messages, 1u);
  EXPECT_EQ(preview.total_bytes, kSize);
  EXPECT_EQ(preview.prefix, expected.substr(0, 64));
  EXPECT_EQ(invalid.load(), 0);
#endif
}

}  // namespace
}  // namespace cyber
}  // namespace apollo
