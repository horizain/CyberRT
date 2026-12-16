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
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "cyber/cyber.h"
#include "cyber/data/message_synchronizer.h"
#include "cyber/node/lifecycle_node.h"
#include "cyber/statistics/v11_metrics_exporter.h"
#include "cyber/sysmo/v11_watchdog.h"
#include "cyber/time/v11_clock_sync.h"
#include "cyber/tools/cyber_recorder/v11_mcap_engine.h"
#include "cyber/transport/backend/transport_backend.h"
#include "cyber/transport/security/security_policy.h"

namespace apollo {
namespace cyber {
namespace {

struct SensorPacket {
  uint64_t timestamp_ns = 0;
  uint32_t seq = 0;
  uint32_t sensor_id = 0;
};

struct ScopedFd {
  int fd = -1;
  ScopedFd() = default;
  explicit ScopedFd(int f) : fd(f) {}
  ~ScopedFd() { Reset(); }
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;
  void Reset(int new_fd = -1) {
    if (fd >= 0) {
      ::close(fd);
    }
    fd = new_fd;
  }
  int Release() {
    const int old = fd;
    fd = -1;
    return old;
  }
};

struct ScopedTempFile {
  std::string path;
  explicit ScopedTempFile(std::string p) : path(std::move(p)) {
    std::remove(path.c_str());
  }
  ~ScopedTempFile() {
    if (!path.empty()) {
      std::remove(path.c_str());
    }
  }
};

struct ScopedSubscription {
  transport::HybridTransportRouter* router = nullptr;
  transport::HybridTransportRouter::SubscriptionId id = 0;
  ScopedSubscription() = default;
  ScopedSubscription(transport::HybridTransportRouter* r,
                     transport::HybridTransportRouter::SubscriptionId sub_id)
      : router(r), id(sub_id) {}
  ~ScopedSubscription() { Reset(); }
  ScopedSubscription(const ScopedSubscription&) = delete;
  ScopedSubscription& operator=(const ScopedSubscription&) = delete;
  void Reset() {
    if (router != nullptr && id != 0) {
      router->UnsubscribeScoped(id);
      id = 0;
    }
  }
};

bool WriteByteRetryEintr(int fd, uint8_t b) {
  while (true) {
    const ssize_t n = ::write(fd, &b, 1);
    if (n == 1) return true;
    if (n < 0 && errno == EINTR) continue;
    return false;
  }
}

bool ReadByteRetryEintr(int fd, uint8_t* out) {
  while (true) {
    const ssize_t n = ::read(fd, out, 1);
    if (n == 1) return true;
    if (n < 0 && errno == EINTR) continue;
    return false;
  }
}

int PollReadRetryEintr(int fd, int timeout_ms) {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms);
  while (true) {
    const auto now = std::chrono::steady_clock::now();
    const int rem = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count());
    if (rem <= 0) return 0;
    struct pollfd pfd {
      fd, POLLIN, 0
    };
    const int rc = ::poll(&pfd, 1, rem);
    if (rc < 0 && errno == EINTR) continue;
    return rc;
  }
}

pid_t WaitPidRetryEintr(pid_t pid, int* status, int options) {
  while (true) {
    const pid_t r = ::waitpid(pid, status, options);
    if (r < 0 && errno == EINTR) continue;
    return r;
  }
}

struct HttpResponse {
  int status = 0;
  std::string raw;
  std::string body;
};

HttpResponse HttpGet(uint16_t port, const std::string& path) {
  HttpResponse out;
  ScopedFd sock(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
  if (sock.fd < 0) return out;

  struct timeval tv {};
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  (void)::setsockopt(sock.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  (void)::setsockopt(sock.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::connect(sock.fd, reinterpret_cast<struct sockaddr*>(&addr),
                sizeof(addr)) != 0) {
    if (errno == EINTR || errno == EINPROGRESS) {
      struct pollfd pfd {
        sock.fd, POLLOUT, 0
      };
      int prc = 0;
      do {
        prc = ::poll(&pfd, 1, 2000);
      } while (prc < 0 && errno == EINTR);
      int so_err = 0;
      socklen_t len = sizeof(so_err);
      if (prc <= 0 ||
          ::getsockopt(sock.fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0 ||
          so_err != 0) {
        return out;
      }
    } else {
      return out;
    }
  }

  const std::string req = "GET " + path +
                          " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: "
                          "close\r\n\r\n";
  size_t off = 0;
  while (off < req.size()) {
    const ssize_t n =
        ::send(sock.fd, req.data() + off, req.size() - off, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return out;
    off += static_cast<size_t>(n);
  }

  char buf[4096];
  while (true) {
    const ssize_t n = ::recv(sock.fd, buf, sizeof(buf), 0);
    if (n > 0) {
      out.raw.append(buf, static_cast<size_t>(n));
    } else if (n == 0) {
      break;
    } else if (errno == EINTR) {
      continue;
    } else {
      return HttpResponse{};
    }
  }

  const size_t sep = out.raw.find("\r\n\r\n");
  if (sep != std::string::npos) {
    out.body = out.raw.substr(sep + 4);
  }
  const size_t sp1 = out.raw.find(' ');
  if (sp1 != std::string::npos && sp1 + 4 <= out.raw.size()) {
    out.status = std::atoi(out.raw.substr(sp1 + 1, 3).c_str());
  }
  return out;
}

class SecurityRouterResetGuard {
 public:
  SecurityRouterResetGuard() {
    auto* router = transport::HybridTransportRouter::Global();
    router->SetSecurityPolicy(nullptr);
    router->SetSecurityRole("");
    router->ClearRoutes();
    router->SetDefaultBackend("local");
  }
  ~SecurityRouterResetGuard() {
    auto* router = transport::HybridTransportRouter::Global();
    router->SetSecurityPolicy(nullptr);
    router->SetSecurityRole("");
    router->ClearRoutes();
    router->SetDefaultBackend("local");
  }
};

#ifdef CYBER_TEST_NATIVE_ZENOH
uint16_t PickEphemeralLoopbackPort() {
  ScopedFd sock(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
  if (sock.fd < 0) return 0;
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(sock.fd, reinterpret_cast<struct sockaddr*>(&addr),
             sizeof(addr)) != 0) {
    return 0;
  }
  socklen_t len = sizeof(addr);
  if (::getsockname(sock.fd, reinterpret_cast<struct sockaddr*>(&addr), &len) !=
      0) {
    return 0;
  }
  return ntohs(addr.sin_port);
}
#endif

// Placed FIRST so ::fork() runs before any multi-threaded test spawns
// background threads or loads Tokio/Zenoh in the parent process.
TEST(V11E2ESystemTest, CrossProcessZenohLifecycleAndWatchdog) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping cross-process E2E test.";
#else
  ::signal(SIGPIPE, SIG_IGN);

  struct PluginGuard {
    ~PluginGuard() {
      auto* router = transport::HybridTransportRouter::Global();
      router->ClearRoutes();
      router->SetDefaultBackend("local");
      transport::TransportRegistry::Instance()->UnloadAllPlugins();
    }
  } plugin_guard;

  struct ChildGuard {
    pid_t pid = -1;
    ScopedFd stop_fd;
    int exit_status = -1;
    bool reaped = false;
    void StopAndReap() {
      if (stop_fd.fd >= 0) {
        (void)WriteByteRetryEintr(stop_fd.fd, 1);
        stop_fd.Reset();
      }
      if (pid > 0 && !reaped) {
        const auto dl =
            std::chrono::steady_clock::now() + std::chrono::seconds(4);
        while (std::chrono::steady_clock::now() < dl) {
          const pid_t r = WaitPidRetryEintr(pid, &exit_status, WNOHANG);
          if (r == pid || (r < 0 && errno == ECHILD)) {
            reaped = true;
            return;
          }
          std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        ::kill(pid, SIGKILL);
        (void)WaitPidRetryEintr(pid, &exit_status, 0);
        reaped = true;
      }
    }
    ~ChildGuard() { StopAndReap(); }
  } child_guard;

  const std::string remote_node =
      "e2e_remote_" + std::to_string(::getpid());
  std::string endpoint;
  bool child_ready = false;

  // Retry up to 3 times to tolerate transient ephemeral port TOCTOU races.
  for (int attempt = 0; attempt < 3 && !child_ready; ++attempt) {
    child_guard.StopAndReap();
    child_guard.pid = -1;
    child_guard.reaped = false;
    child_guard.exit_status = -1;

    const uint16_t port = PickEphemeralLoopbackPort();
    ASSERT_NE(port, 0u);
    endpoint = "tcp/127.0.0.1:" + std::to_string(port);

    int rp[2] = {-1, -1};
    int sp[2] = {-1, -1};
    ASSERT_EQ(::pipe2(rp, O_CLOEXEC), 0);
    ScopedFd ready_r(rp[0]);
    ScopedFd ready_w(rp[1]);
    ASSERT_EQ(::pipe2(sp, O_CLOEXEC), 0);
    ScopedFd stop_r(sp[0]);
    ScopedFd stop_w(sp[1]);

    const pid_t pid = ::fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
      ready_r.Reset();
      stop_w.Reset();
      ::signal(SIGPIPE, SIG_IGN);

      auto* reg = transport::TransportRegistry::Instance();
      std::string loaded;
      if (!reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded)) _exit(10);
      auto b = reg->GetBackend(loaded);
      if (!b || !b->Init("mode=peer;multicast=0;shm=0;listen=" + endpoint)) {
        _exit(11);
      }
      transport::HybridTransportRouter::Global()->SetDefaultBackend(loaded);

      {
        LifecycleNode lc(remote_node, b, /*auto_start=*/true);
        sysmo::HeartbeatEmitter hb(remote_node, 30, b, [&lc]() {
          return static_cast<uint8_t>(lc.CurrentState());
        });
        if (!hb.Start()) _exit(12);

        std::atomic<bool> pub_stop{false};
        std::thread sensor_pub([&]() {
          uint32_t seq = 0;
          while (!pub_stop.load(std::memory_order_relaxed)) {
            if (lc.CurrentState() == LifecycleState::kActive) {
              SensorPacket pkt{static_cast<uint64_t>(++seq) * 10000000ULL, seq,
                               99};
              transport::MessageInfo info;
              (void)b->Publish("/e2e/remote_sensor", &pkt, sizeof(pkt), info);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
          }
        });

        (void)WriteByteRetryEintr(ready_w.fd, 1);
        ready_w.Reset();

        uint8_t stop_b = 0;
        (void)ReadByteRetryEintr(stop_r.fd, &stop_b);
        stop_r.Reset();

        pub_stop.store(true, std::memory_order_relaxed);
        if (sensor_pub.joinable()) sensor_pub.join();
        hb.Stop();
        lc.StopControlPlane();
      }
      b.reset();
      reg->UnloadAllPlugins();
      _exit(0);
    }

    ready_w.Reset();
    stop_r.Reset();
    child_guard.pid = pid;
    child_guard.stop_fd.Reset(stop_w.Release());

    uint8_t ready = 0;
    if (PollReadRetryEintr(ready_r.fd, 8000) > 0 &&
        ReadByteRetryEintr(ready_r.fd, &ready) && ready == 1u) {
      child_ready = true;
    }
  }
  ASSERT_TRUE(child_ready) << "Child Zenoh node failed to become ready";

  auto* reg = transport::TransportRegistry::Instance();
  auto* router = transport::HybridTransportRouter::Global();
  std::string loaded;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded));
  auto backend = reg->GetBackend(loaded);
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(
      backend->Init("mode=peer;multicast=0;shm=0;connect=" + endpoint));
  router->SetDefaultBackend(loaded);

  // Subscribe to cross-process sensor stream before activating remote node.
  std::atomic<uint32_t> remote_sensor_rx{0};
  ScopedSubscription remote_sub(
      router,
      router->SubscribeScoped(
          "/e2e/remote_sensor",
          [&remote_sensor_rx](const void* data, size_t size,
                              const transport::MessageInfo&) {
            if (size == sizeof(SensorPacket)) {
              SensorPacket pkt;
              std::memcpy(&pkt, data, sizeof(pkt));
              if (pkt.sensor_id == 99u && pkt.seq >= 1u) {
                remote_sensor_rx.fetch_add(1, std::memory_order_relaxed);
              }
            }
          },
          backend));
  ASSERT_NE(remote_sub.id, 0ULL);

  // Drive remote LifecycleNode across Zenoh and verify Watchdog + sensor pub/sub.
  LifecycleClient client(backend);
  LifecycleState st = LifecycleState::kUnconfigured;
  bool got_state = false;
  const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(6);
  while (std::chrono::steady_clock::now() < dl) {
    if (client.GetState(remote_node, &st, 500)) {
      got_state = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(got_state);
  EXPECT_EQ(st, LifecycleState::kUnconfigured);

  ASSERT_TRUE(client.ChangeState(remote_node, LifecycleTransition::kConfigure,
                                 &st, 3000));
  EXPECT_EQ(st, LifecycleState::kInactive);
  ASSERT_TRUE(client.ChangeState(remote_node, LifecycleTransition::kActivate,
                                 &st, 3000));
  EXPECT_EQ(st, LifecycleState::kActive);

  sysmo::V11Watchdog watchdog(backend, /*tick_ms=*/20);
  ASSERT_TRUE(watchdog.Start());
  bool seen_active_hb = false;
  const auto hb_dl = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (std::chrono::steady_clock::now() < hb_dl) {
    if (!seen_active_hb) {
      for (const auto& snap : watchdog.GetSnapshots()) {
        if (snap.node_name == remote_node &&
            snap.lifecycle_state ==
                static_cast<uint8_t>(LifecycleState::kActive)) {
          seen_active_hb = true;
          break;
        }
      }
    }
    if (seen_active_hb && remote_sensor_rx.load(std::memory_order_relaxed) >= 2) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
  }
  EXPECT_TRUE(seen_active_hb);
  EXPECT_GE(remote_sensor_rx.load(), 2u);

  watchdog.Stop();
  remote_sub.Reset();
  child_guard.StopAndReap();
  EXPECT_TRUE(WIFEXITED(child_guard.exit_status) &&
              WEXITSTATUS(child_guard.exit_status) == 0);
#endif
}

TEST(V11E2ESystemTest, FullStackClockSyncFusionAclAndObservability) {
  SecurityRouterResetGuard router_guard;
  auto* router = transport::HybridTransportRouter::Global();
  auto backend = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(backend, nullptr);

  // 1. Configure ACL: allow sensor, clock, health, lifecycle; deny secret.
  auto policy = std::make_shared<transport::security::SecurityPolicy>();
  std::string err;
  ASSERT_TRUE(policy->LoadFromString(
      "enforce = true\n"
      "default_role = fusion_node\n"
      "allow fusion_node topic * /e2e/**\n"
      "allow fusion_node topic * /clock\n"
      "allow fusion_node topic * /cyber/**\n"
      "allow fusion_node rpc * /cyber/**\n"
      "deny fusion_node topic pub /e2e/secret\n",
      &err))
      << err;
  router->SetSecurityPolicy(policy);
  router->SetSecurityRole("fusion_node");

  // 2. Start ClockSubscriber (without mutating global MockClock) + ClockPublisher.
  ClockSubscriberConfig clk_sub_cfg;
  clk_sub_cfg.drive_global_clock = false;
  clk_sub_cfg.channel = "/clock";
  clk_sub_cfg.backend = backend;
  ClockSubscriber clk_sub;
  ASSERT_TRUE(clk_sub.Start(clk_sub_cfg));

  ClockPublisherConfig clk_pub_cfg;
  clk_pub_cfg.channel = "/clock";
  clk_pub_cfg.backend = backend;
  ClockPublisher clk_pub;
  ASSERT_TRUE(clk_pub.Init(clk_pub_cfg));
  ASSERT_TRUE(clk_pub.Publish(1000000000ULL));
  ASSERT_TRUE(clk_pub.Publish(1100000000ULL));
  const auto clk_stats = clk_sub.GetStats();
  EXPECT_EQ(clk_stats.last_sim_time_ns, 1100000000ULL);
  EXPECT_EQ(clk_stats.received_frames, 2ULL);

  // 3. LifecycleNode + HeartbeatEmitter + V11Watchdog.
  LifecycleNode lc_node("e2e_fusion_node", backend, /*auto_start=*/true);
  ASSERT_TRUE(lc_node.Configure());
  ASSERT_TRUE(lc_node.Activate());
  EXPECT_EQ(lc_node.CurrentState(), LifecycleState::kActive);

  sysmo::V11Watchdog watchdog(backend, /*tick_ms=*/20);
  sysmo::WatchdogPolicy wpol;
  wpol.suspect_ms = 500;
  wpol.degrade_ms = 1000;
  wpol.dead_ms = 2000;
  watchdog.RegisterNode("e2e_fusion_node", wpol);
  ASSERT_TRUE(watchdog.Start());

  sysmo::HeartbeatEmitter hb("e2e_fusion_node", /*interval_ms=*/30, backend,
                             [&lc_node]() {
                               return static_cast<uint8_t>(
                                   lc_node.CurrentState());
                             });
  ASSERT_TRUE(hb.Start());

  // Wait until Watchdog has received at least one real heartbeat.
  bool got_hb = false;
  const auto hb_dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (std::chrono::steady_clock::now() < hb_dl) {
    for (const auto& s : watchdog.GetSnapshots()) {
      if (s.node_name == "e2e_fusion_node" && s.heartbeats_total >= 1) {
        got_hb = true;
        break;
      }
    }
    if (got_hb) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  ASSERT_TRUE(got_hb);

  // 4. Multi-sensor ApproximateTimeSynchronizer fed via HybridTransportRouter.
  data::SynchronizerConfig sync_cfg;
  sync_cfg.queue_size = 32;
  sync_cfg.max_interval_ns = 10000000ULL;  // 10 ms
  data::ApproximateTimeSynchronizer<SensorPacket, SensorPacket> sync(sync_cfg);
  std::atomic<uint64_t> fused_count{0};
  sync.RegisterCallback([&](const std::shared_ptr<const SensorPacket>& lidar,
                            const std::shared_ptr<const SensorPacket>& imu) {
    const uint64_t diff = (lidar->timestamp_ns >= imu->timestamp_ns)
                              ? (lidar->timestamp_ns - imu->timestamp_ns)
                              : (imu->timestamp_ns - lidar->timestamp_ns);
    EXPECT_LE(diff, sync_cfg.max_interval_ns);
    fused_count.fetch_add(1, std::memory_order_relaxed);
  });

  // ScopedSubscription guards declared AFTER sync so callbacks unsubscribe
  // before sync is destroyed even on early ASSERT_* failure.
  ScopedSubscription lidar_sub(
      router,
      router->SubscribeScoped(
          "/e2e/lidar",
          [&sync](const void* data, size_t size, const transport::MessageInfo&) {
            if (size == sizeof(SensorPacket)) {
              auto pkt = std::make_shared<SensorPacket>();
              std::memcpy(pkt.get(), data, sizeof(SensorPacket));
              sync.Add<0>(std::move(pkt));
            }
          },
          backend));
  ScopedSubscription imu_sub(
      router,
      router->SubscribeScoped(
          "/e2e/imu",
          [&sync](const void* data, size_t size, const transport::MessageInfo&) {
            if (size == sizeof(SensorPacket)) {
              auto pkt = std::make_shared<SensorPacket>();
              std::memcpy(pkt.get(), data, sizeof(SensorPacket));
              sync.Add<1>(std::move(pkt));
            }
          },
          backend));
  std::atomic<int> secret_rx{0};
  ScopedSubscription secret_sub(
      router,
      router->SubscribeScoped(
          "/e2e/secret",
          [&secret_rx](const void*, size_t, const transport::MessageInfo&) {
            secret_rx.fetch_add(1, std::memory_order_relaxed);
          },
          backend));
  ASSERT_NE(lidar_sub.id, 0ULL);
  ASSERT_NE(imu_sub.id, 0ULL);
  ASSERT_NE(secret_sub.id, 0ULL);

  // Publish 5 aligned sensor pairs + 1 unauthorized secret publish (denied by ACL).
  for (uint32_t i = 1; i <= 5; ++i) {
    SensorPacket l{static_cast<uint64_t>(i) * 100000000ULL, i, 1};
    SensorPacket im{static_cast<uint64_t>(i) * 100000000ULL + 2000000ULL, i, 2};
    transport::MessageInfo info;
    EXPECT_TRUE(router->Publish("/e2e/lidar", &l, sizeof(l), info));
    EXPECT_TRUE(router->Publish("/e2e/imu", &im, sizeof(im), info));
  }
  {
    const char secret[] = "classified";
    transport::MessageInfo info;
    EXPECT_FALSE(router->Publish("/e2e/secret", secret, sizeof(secret), info));
  }
  EXPECT_EQ(fused_count.load(), 5ULL);
  EXPECT_EQ(secret_rx.load(), 0);
  EXPECT_EQ(policy->Counters().denied_total.load(), 1ULL);

  // 5. Start V11MetricsExporter and scrape /metrics, /healthz, /topology.
  statistics::V11MetricsExporter exporter;
  exporter.AttachWatchdog(&watchdog);
  exporter.AttachSecurityPolicy(policy);
  exporter.AttachClockSubscriber(&clk_sub);
  exporter.RegisterPrometheusProvider("e2e_sync", [&sync]() {
    return sync.GetStats().ExportPrometheus("e2e_fusion");
  });
  exporter.SetTopologyProvider([]() {
    service_discovery::TopologyNodeSnapshot snap;
    snap.node_name = "e2e_fusion_node";
    snap.writers = {"/e2e/lidar", "/e2e/imu"};
    return std::vector<service_discovery::TopologyNodeSnapshot>{snap};
  });

  statistics::MetricsExporterConfig exp_cfg;
  exp_cfg.bind_address = "127.0.0.1";
  exp_cfg.port = 0;
  ASSERT_TRUE(exporter.Start(exp_cfg));
  const uint16_t port = exporter.bound_port();
  ASSERT_NE(port, 0u);

  const auto metrics_resp = HttpGet(port, "/metrics");
  EXPECT_EQ(metrics_resp.status, 200);
  EXPECT_NE(metrics_resp.body.find("e2e_fusion_matched_tuples 5"),
            std::string::npos)
      << metrics_resp.body;
  EXPECT_NE(metrics_resp.body.find("cyber_v11_clock_sync_received_frames 2"),
            std::string::npos)
      << metrics_resp.body;
  EXPECT_NE(metrics_resp.body.find("cyber_security_acl_denied_total 1"),
            std::string::npos)
      << metrics_resp.body;
  EXPECT_NE(
      metrics_resp.body.find(
          "cyber_watchdog_node_health{node=\"e2e_fusion_node\"} 0"),
      std::string::npos)
      << metrics_resp.body;
  EXPECT_NE(
      metrics_resp.body.find(
          "cyber_watchdog_heartbeats_total{node=\"e2e_fusion_node\"} "),
      std::string::npos)
      << metrics_resp.body;

  const auto health_resp = HttpGet(port, "/healthz");
  EXPECT_EQ(health_resp.status, 200) << health_resp.body;
  EXPECT_NE(health_resp.body.find("e2e_fusion_node"), std::string::npos);

  const auto topo_resp = HttpGet(port, "/topology");
  EXPECT_EQ(topo_resp.status, 200) << topo_resp.body;
  EXPECT_NE(topo_resp.body.find("e2e_fusion_node"), std::string::npos);

  exporter.Stop();
  secret_sub.Reset();
  imu_sub.Reset();
  lidar_sub.Reset();
  hb.Stop();
  watchdog.Stop();
  lc_node.Deactivate();
  lc_node.Cleanup();
  lc_node.StopControlPlane();
  clk_sub.Stop();
}

TEST(V11E2ESystemTest, FaultInjectionWatchdogDegradeDeadAndRecovery) {
  SecurityRouterResetGuard router_guard;
  auto backend = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(backend, nullptr);

  // Declare atomic counters BEFORE watchdog so ~V11Watchdog() joins its thread
  // before counters unwind even on early ASSERT_* failure.
  std::atomic<int> degrade_cnt{0};
  std::atomic<int> dead_cnt{0};
  std::atomic<int> restart_cnt{0};
  std::atomic<int> recover_cnt{0};

  sysmo::V11Watchdog watchdog(backend, /*tick_ms=*/20);
  sysmo::WatchdogPolicy wpol;
  wpol.suspect_ms = 120;
  wpol.degrade_ms = 300;
  wpol.dead_ms = 750;
  wpol.max_restarts_in_window = 2;
  wpol.initial_backoff_ms = 80;
  watchdog.RegisterNode("faulty_node", wpol);

  watchdog.SetOnDegrade([&](const sysmo::WatchdogEvent&) { ++degrade_cnt; });
  watchdog.SetOnDead([&](const sysmo::WatchdogEvent&) { ++dead_cnt; });
  watchdog.SetOnRestart([&](const sysmo::WatchdogEvent&) { ++restart_cnt; });
  watchdog.SetOnRecover([&](const sysmo::WatchdogEvent&) { ++recover_cnt; });
  ASSERT_TRUE(watchdog.Start());

  statistics::V11MetricsExporter exporter;
  exporter.AttachWatchdog(&watchdog);
  statistics::MetricsExporterConfig exp_cfg;
  exp_cfg.bind_address = "127.0.0.1";
  exp_cfg.port = 0;
  ASSERT_TRUE(exporter.Start(exp_cfg));
  const uint16_t port = exporter.bound_port();
  ASSERT_NE(port, 0u);

  sysmo::HeartbeatEmitter hb("faulty_node", /*interval_ms=*/25, backend);
  ASSERT_TRUE(hb.Start());

  // Poll until at least one heartbeat arrives and /healthz reports 200.
  bool healthy = false;
  const auto init_dl =
      std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (std::chrono::steady_clock::now() < init_dl) {
    for (const auto& s : watchdog.GetSnapshots()) {
      if (s.node_name == "faulty_node" && s.heartbeats_total >= 1 &&
          HttpGet(port, "/healthz").status == 200) {
        healthy = true;
        break;
      }
    }
    if (healthy) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  ASSERT_TRUE(healthy);

  // Inject hang/crash fault by stopping HeartbeatEmitter.
  hb.Stop();
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(4000);
  while ((dead_cnt.load() == 0 || restart_cnt.load() == 0) &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  EXPECT_GE(degrade_cnt.load(), 1);
  EXPECT_GE(dead_cnt.load(), 1);
  EXPECT_GE(restart_cnt.load(), 1);
  EXPECT_EQ(HttpGet(port, "/healthz").status, 503);

  // Recover node by restarting HeartbeatEmitter.
  ASSERT_TRUE(hb.Start());
  const auto rec_deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
  while (recover_cnt.load() == 0 &&
         std::chrono::steady_clock::now() < rec_deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  EXPECT_GE(recover_cnt.load(), 1);
  EXPECT_EQ(HttpGet(port, "/healthz").status, 200);

  exporter.Stop();
  hb.Stop();
  watchdog.Stop();
}

TEST(V11E2ESystemTest, McapRecordReplayClockAndFusionClosedLoop) {
  SecurityRouterResetGuard router_guard;
  auto* router = transport::HybridTransportRouter::Global();
  auto backend = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(backend, nullptr);

  ScopedTempFile mcap_file("/tmp/cyber_v11_e2e_" + std::to_string(::getpid()) +
                           ".mcap");

  // 1. Record 4 sensor pairs (8 messages) on /e2e/rec_a and /e2e/rec_b.
  record::V11McapRecordOptions rec_opts;
  rec_opts.output_path = mcap_file.path;
  rec_opts.white_channels = {"/e2e/rec_a", "/e2e/rec_b"};
  rec_opts.record_all = false;
  rec_opts.pinned_backend = "local";
  record::V11McapRecorder recorder;
  ASSERT_TRUE(recorder.Start(rec_opts));

  for (uint32_t i = 1; i <= 4; ++i) {
    SensorPacket pa{static_cast<uint64_t>(i) * 50000000ULL, i, 1};
    SensorPacket pb{static_cast<uint64_t>(i) * 50000000ULL + 1000000ULL, i, 2};
    transport::MessageInfo info;
    EXPECT_TRUE(router->Publish("/e2e/rec_a", &pa, sizeof(pa), info));
    EXPECT_TRUE(router->Publish("/e2e/rec_b", &pb, sizeof(pb), info));
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_TRUE(recorder.Stop());
  EXPECT_EQ(recorder.recorded_messages(), 8ULL);
  EXPECT_EQ(recorder.dropped_messages(), 0ULL);

  // 2. Replay with --clock enabled into ClockSubscriber + Synchronizer.
  ClockSubscriberConfig clk_cfg;
  clk_cfg.drive_global_clock = false;
  clk_cfg.channel = "/e2e/replay_clock";
  clk_cfg.backend = backend;
  ClockSubscriber clk_sub;
  ASSERT_TRUE(clk_sub.Start(clk_cfg));

  data::SynchronizerConfig scfg;
  scfg.max_interval_ns = 10000000ULL;
  data::ApproximateTimeSynchronizer<SensorPacket, SensorPacket> sync(scfg);
  std::atomic<uint64_t> replayed_matches{0};
  sync.RegisterCallback([&](const std::shared_ptr<const SensorPacket>& a,
                            const std::shared_ptr<const SensorPacket>& b) {
    EXPECT_EQ(a->sensor_id, 1u);
    EXPECT_EQ(b->sensor_id, 2u);
    EXPECT_EQ(a->seq, b->seq);
    const uint64_t diff = (a->timestamp_ns >= b->timestamp_ns)
                              ? (a->timestamp_ns - b->timestamp_ns)
                              : (b->timestamp_ns - a->timestamp_ns);
    EXPECT_LE(diff, scfg.max_interval_ns);
    replayed_matches.fetch_add(1, std::memory_order_relaxed);
  });

  ScopedSubscription sa(
      router,
      router->SubscribeScoped(
          "/e2e/rec_a",
          [&sync](const void* d, size_t n, const transport::MessageInfo&) {
            if (n == sizeof(SensorPacket)) {
              auto p = std::make_shared<SensorPacket>();
              std::memcpy(p.get(), d, sizeof(SensorPacket));
              sync.Add<0>(std::move(p));
            }
          },
          backend));
  ScopedSubscription sb(
      router,
      router->SubscribeScoped(
          "/e2e/rec_b",
          [&sync](const void* d, size_t n, const transport::MessageInfo&) {
            if (n == sizeof(SensorPacket)) {
              auto p = std::make_shared<SensorPacket>();
              std::memcpy(p.get(), d, sizeof(SensorPacket));
              sync.Add<1>(std::move(p));
            }
          },
          backend));
  ASSERT_NE(sa.id, 0ULL);
  ASSERT_NE(sb.id, 0ULL);

  record::V11McapPlayOptions play_opts;
  play_opts.file_paths = {mcap_file.path};
  play_opts.play_rate = 5.0;
  play_opts.pinned_backend = "local";
  play_opts.publish_clock = true;
  play_opts.clock_channel = "/e2e/replay_clock";
  play_opts.clock_hz = 50.0;
  record::V11McapPlayer player;
  ASSERT_TRUE(player.Play(play_opts));

  EXPECT_EQ(replayed_matches.load(), 4ULL);
  const auto cstats = clk_sub.GetStats();
  EXPECT_GE(cstats.received_frames, 1ULL);
  EXPECT_EQ(cstats.invalid_frames, 0ULL);
  EXPECT_GT(cstats.last_sim_time_ns, 0ULL);

  sb.Reset();
  sa.Reset();
  clk_sub.Stop();
}

}  // namespace
}  // namespace cyber
}  // namespace apollo
