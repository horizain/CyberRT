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

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "cyber/cyber.h"
#include "cyber/node/lifecycle_node.h"
#include "cyber/node/node.h"
#include "cyber/sysmo/runtime_governance.h"
#include "cyber/sysmo/watchdog.h"
#include "cyber/parameter/parameter.h"
#include "cyber/parameter/parameter_server.h"
#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

class ScopedFd {
 public:
  ScopedFd() = default;
  explicit ScopedFd(int fd) : fd_(fd) {}
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;
  ScopedFd(ScopedFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
  ScopedFd& operator=(ScopedFd&& other) noexcept {
    if (this != &other) {
      Reset();
      fd_ = other.fd_;
      other.fd_ = -1;
    }
    return *this;
  }
  ~ScopedFd() { Reset(); }

  int get() const { return fd_; }
  void Reset(int fd = -1) {
    if (fd_ >= 0) close(fd_);
    fd_ = fd;
  }

 private:
  int fd_ = -1;
};

#ifdef CYBER_TEST_NATIVE_ZENOH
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
#endif

class ScopedChild {
 public:
  ScopedChild() = default;
  ScopedChild(const ScopedChild&) = delete;
  ScopedChild& operator=(const ScopedChild&) = delete;
  ScopedChild(ScopedChild&& other) noexcept : pid_(other.pid_) {
    other.pid_ = -1;
  }
  ScopedChild& operator=(ScopedChild&& other) noexcept {
    if (this != &other) {
      KillAndReap();
      pid_ = other.pid_;
      other.pid_ = -1;
    }
    return *this;
  }
  ~ScopedChild() { KillAndReap(); }

  void Set(pid_t pid) {
    KillAndReap();
    pid_ = pid;
  }

  pid_t pid() const { return pid_; }

  bool TryReap(int* status) {
    if (pid_ <= 0) return false;
    const pid_t rc = waitpid(pid_, status, WNOHANG);
    if (rc == pid_) {
      pid_ = -1;
      return true;
    }
    return false;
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
      int st = 0;
      while (waitpid(pid_, &st, 0) < 0 && errno == EINTR) {
      }
      pid_ = -1;
    }
  }

 private:
  pid_t pid_ = -1;
};

struct CommandResult {
  int exit_code = -1;
  int term_signal = 0;
  bool timed_out = false;
  std::string out;
  std::string err;
};

struct SpawnedCtl {
  ScopedChild child;
  ScopedFd out_r;
  ScopedFd err_r;
  bool out_eof = false;
  bool err_eof = false;
  CommandResult result;

  bool Spawn(const std::vector<std::string>& args) {
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (pipe2(out_pipe, O_CLOEXEC) != 0) return false;
    out_r.Reset(out_pipe[0]);
    ScopedFd out_w(out_pipe[1]);
    if (pipe2(err_pipe, O_CLOEXEC) != 0) return false;
    err_r.Reset(err_pipe[0]);
    ScopedFd err_w(err_pipe[1]);

    std::vector<std::string> full_args;
    full_args.reserve(args.size() + 1);
    full_args.push_back(CYBER_V11_CTL_BIN);
    full_args.insert(full_args.end(), args.begin(), args.end());

    std::vector<char*> argv;
    argv.reserve(full_args.size() + 1);
    for (auto& s : full_args) {
      argv.push_back(s.data());
    }
    argv.push_back(nullptr);

    const pid_t pid = fork();
    if (pid < 0) return false;

    if (pid == 0) {
      // dup2 clears FD_CLOEXEC on STDOUT_FILENO/STDERR_FILENO.
      dup2(out_w.get(), STDOUT_FILENO);
      dup2(err_w.get(), STDERR_FILENO);
      execv(CYBER_V11_CTL_BIN, argv.data());
      _exit(127);
    }

    child.Set(pid);
    return true;
  }

  // Drains stdout/stderr for up to `wait_ms`. Returns true once both pipes
  // have reached EOF.
  bool Pump(int wait_ms) {
    if (out_eof && err_eof) return true;
    struct pollfd pfds[2] {};
    nfds_t nfds = 0;
    int out_idx = -1;
    int err_idx = -1;
    if (!out_eof) {
      out_idx = static_cast<int>(nfds);
      pfds[nfds].fd = out_r.get();
      pfds[nfds].events = POLLIN | POLLHUP;
      ++nfds;
    }
    if (!err_eof) {
      err_idx = static_cast<int>(nfds);
      pfds[nfds].fd = err_r.get();
      pfds[nfds].events = POLLIN | POLLHUP;
      ++nfds;
    }
    const int rc = poll(pfds, nfds, wait_ms);
    if (rc < 0) {
      if (errno != EINTR) {
        out_eof = true;
        err_eof = true;
      }
      return out_eof && err_eof;
    }
    if (rc == 0) return false;

    char buf[4096];
    auto drain = [&](int idx, ScopedFd& fd, std::string& dst, bool& eof) {
      if (idx < 0) return;
      const short rev = pfds[idx].revents;
      if (rev & POLLNVAL) {
        eof = true;
        return;
      }
      if (rev & (POLLIN | POLLHUP | POLLERR)) {
        const ssize_t n = read(fd.get(), buf, sizeof(buf));
        if (n > 0) {
          dst.append(buf, static_cast<size_t>(n));
        } else if (n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN)) {
          eof = true;
        }
      }
    };
    drain(out_idx, out_r, result.out, out_eof);
    drain(err_idx, err_r, result.err, err_eof);
    return out_eof && err_eof;
  }

  CommandResult Finish(int timeout_ms = 10000) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!out_eof || !err_eof) {
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline) {
        result.timed_out = true;
        child.KillAndReap();
        return result;
      }
      const int rem_ms = static_cast<int>(
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
              .count());
      Pump(std::max(1, std::min(rem_ms, 50)));
    }
    int status = 0;
    if (child.ReapWithTimeout(&status, 3000)) {
      if (WIFEXITED(status)) {
        result.exit_code = WEXITSTATUS(status);
      } else if (WIFSIGNALED(status)) {
        result.term_signal = WTERMSIG(status);
        result.exit_code = 128 + result.term_signal;
      }
    } else {
      result.timed_out = true;
      child.KillAndReap();
    }
    return result;
  }
};

CommandResult RunCtl(const std::vector<std::string>& args,
                     int timeout_ms = 10000) {
  SpawnedCtl proc;
  if (!proc.Spawn(args)) return {};
  return proc.Finish(timeout_ms);
}

// =============================================================================
// 1. CLI Argument Validation & Error Exit Codes (runs on all builds)
// =============================================================================
TEST(CyberV11CtlTest, HelpAndArgumentValidation) {
  {
    const auto res = RunCtl({"--help"});
    EXPECT_EQ(res.exit_code, 0);
    EXPECT_NE(res.out.find("Usage:"), std::string::npos);
    EXPECT_NE(res.out.find("node list"), std::string::npos);
    EXPECT_NE(res.out.find("param watch"), std::string::npos);
  }
  {
    const auto res = RunCtl({});
    EXPECT_EQ(res.exit_code, 2);
    EXPECT_NE(res.err.find("missing command"), std::string::npos);
  }
  {
    const auto res = RunCtl({"bogus", "cmd"});
    EXPECT_EQ(res.exit_code, 2);
    EXPECT_NE(res.err.find("unknown command"), std::string::npos);
  }
  {
    const auto res = RunCtl({"param", "set", "node_a", "kp", "not_a_number",
                             "--type", "int"});
    EXPECT_EQ(res.exit_code, 2);
    EXPECT_NE(res.err.find("Invalid int64"), std::string::npos);
  }
  {
    const auto res =
        RunCtl({"param", "set", "node_a", "flag", "maybe", "--type", "bool"});
    EXPECT_EQ(res.exit_code, 2);
    EXPECT_NE(res.err.find("Invalid bool"), std::string::npos);
  }
  {
    const auto res =
        RunCtl({"param", "set", "node_a", "val", "nan", "--type", "double"});
    EXPECT_EQ(res.exit_code, 2);
    EXPECT_NE(res.err.find("Invalid finite double"), std::string::npos);
  }
  {
    const auto res =
        RunCtl({"param", "set", "node_a", "val", "inf", "--type", "double"});
    EXPECT_EQ(res.exit_code, 2);
  }
  {
    // Unknown option at param set <value> position must NOT be silently
    // swallowed as a string value unless preceded by `--`.
    const auto res = RunCtl({"param", "set", "node_a", "p", "--typo"});
    EXPECT_EQ(res.exit_code, 2);
    EXPECT_NE(res.err.find("Unknown option"), std::string::npos);
  }
  {
    // Command-specific flags rejected on unrelated commands.
    EXPECT_EQ(RunCtl({"node", "list", "--type", "int"}).exit_code, 2);
    EXPECT_EQ(RunCtl({"param", "set", "node_a", "p", "1", "--count", "2"})
                  .exit_code,
              2);
    EXPECT_EQ(RunCtl({"node", "list", "--timeout-ms", "0"}).exit_code, 2);
    EXPECT_EQ(RunCtl({"node", "list", "--timeout-ms", "999999999"}).exit_code,
              2);
  }
  {
    const auto res =
        RunCtl({"node", "list", "--plugin", "/nonexistent/libzenoh.so"});
    EXPECT_EQ(res.exit_code, 1);
    EXPECT_NE(res.err.find("Failed to load Zenoh transport plugin"),
              std::string::npos);
  }
}

// =============================================================================
// 2. Cross-Process End-to-End CLI Inspection & Parameter Control (Native Zenoh)
// =============================================================================
TEST(CyberV11CtlTest, CrossProcessNodeAndParameterCli) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping live CLI E2E test.";
#else
  signal(SIGPIPE, SIG_IGN);
  const std::string srv_node_a = "ctl_srv_a_" + std::to_string(getpid());
  const std::string srv_node_b = "ctl_srv_b_" + std::to_string(getpid());

  std::string endpoint;
  ScopedFd stop_w;
  ScopedChild server_child;
  bool server_ready = false;

  for (int port_try = 0; port_try < 3 && !server_ready; ++port_try) {
    const uint16_t port = PickEphemeralLoopbackPort();
    ASSERT_GT(port, 0u);
    endpoint = "tcp/127.0.0.1:" + std::to_string(port);

    int ready_pipe[2] = {-1, -1};
    int stop_pipe[2] = {-1, -1};
    ASSERT_EQ(pipe2(ready_pipe, O_CLOEXEC), 0);
    ScopedFd ready_r(ready_pipe[0]);
    ScopedFd ready_w(ready_pipe[1]);
    ASSERT_EQ(pipe2(stop_pipe, O_CLOEXEC), 0);
    ScopedFd stop_r(stop_pipe[0]);
    stop_w.Reset(stop_pipe[1]);

    const pid_t pid = fork();
    ASSERT_GE(pid, 0);

    if (pid == 0) {
      ready_r.Reset();
      stop_w.Reset();

      Init("cyber_v11_ctl_test_srv");
      auto* router = transport::HybridTransportRouter::Global();
      router->ClearRoutes();
      router->SetDefaultBackend("local");
      auto* registry = transport::TransportRegistry::Instance();
      registry->UnloadAllPlugins();

      std::string loaded;
      if (!registry->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded)) _exit(10);
      auto backend = registry->GetBackend(loaded);
      const std::string cfg = "mode=peer;multicast=0;shm=0;listen=" + endpoint;
      if (!backend || !backend->Init(cfg)) _exit(11);
      router->SetDefaultBackend(loaded);

      std::shared_ptr<Node> node = CreateNode(srv_node_a);
      if (!node) _exit(12);
      auto param_srv = std::make_unique<ParameterServer>(node);
      if (!param_srv->IsReady() || param_srv->ActiveBackendName() != "zenoh") {
        _exit(13);
      }
      param_srv->SetParameter(Parameter("kp", 1.5));
      param_srv->SetParameter(Parameter("max_speed", static_cast<int64_t>(12)));
      param_srv->SetParameter(Parameter("enabled", true));
      param_srv->SetParameter(Parameter("mode", std::string("auto")));

      service_discovery::TopologyNodeSnapshot snap_a;
      snap_a.node_name = srv_node_a;
      snap_a.host_name = "v11-edge-host";
      snap_a.pid = static_cast<int32_t>(getpid());
      snap_a.writers = {"/lidar/points", "/control/cmd"};
      snap_a.readers = {"/odom"};
      snap_a.services = {srv_node_a + "/get_parameter"};
      snap_a.channel_backends["/lidar/points"] = "iceoryx2";
      snap_a.channel_backends["/odom"] = "zenoh";

      service_discovery::TopologyNodeSnapshot snap_b;
      snap_b.node_name = srv_node_b;
      snap_b.host_name = "v11-edge-host";
      snap_b.pid = static_cast<int32_t>(getpid());
      snap_b.readers = {"/control/cmd"};

      LifecycleNode lc_node(node, backend, false);
      lc_node.StartControlPlane();

      sysmo::HeartbeatEmitter hb_emitter(
          srv_node_a, /*interval_ms=*/40, backend,
          [&lc_node]() { return static_cast<uint8_t>(lc_node.CurrentState()); });
      if (!hb_emitter.Start()) _exit(18);

      service_discovery::ZenohTopologyBeacon beacon_a;
      service_discovery::ZenohTopologyBeacon beacon_b;
      if (!beacon_a.Start(backend, snap_a)) _exit(14);
      if (!beacon_b.Start(backend, snap_b)) _exit(15);

      const uint8_t ok = 1;
      if (!WriteAll(ready_w.get(), &ok, 1)) _exit(16);
      ready_w.Reset();

      uint8_t stop_byte = 0;
      (void)ReadExact(stop_r.get(), &stop_byte, 1);

      hb_emitter.Stop();
      lc_node.StopControlPlane();
      beacon_b.Stop();
      beacon_a.Stop();
      param_srv.reset();
      node.reset();
      router->ClearRoutes();
      router->SetDefaultBackend("local");
      registry->UnloadAllPlugins();
      _exit(0);
    }

    server_child.Set(pid);
    ready_w.Reset();
    stop_r.Reset();

    uint8_t ready = 0;
    if (PollReadable(ready_r.get(), 8000) &&
        ReadExact(ready_r.get(), &ready, 1) && ready == 1) {
      server_ready = true;
    } else {
      stop_w.Reset();
      int st = 0;
      if (server_child.ReapWithTimeout(&st, 500) && WIFEXITED(st)) {
        ADD_FAILURE() << "Server child exited early with code "
                      << WEXITSTATUS(st);
      } else {
        server_child.KillAndReap();
      }
    }
  }
  ASSERT_TRUE(server_ready) << "Server process failed to become ready";

  const std::string cli_cfg =
      "mode=peer;multicast=0;shm=0;connect=" + endpoint;
  const std::vector<std::string> base_opts = {
      "--plugin", CYBER_ZENOH_PLUGIN_PATH, "--zenoh-config", cli_cfg};

  auto with_base = [&](std::vector<std::string> extra) {
    std::vector<std::string> out = base_opts;
    out.insert(out.end(), extra.begin(), extra.end());
    return out;
  };

  // 1. node list (empty isolated cluster + multi-node sorted JSON & text)
  {
    const auto empty_res = RunCtl({"--plugin", CYBER_ZENOH_PLUGIN_PATH,
                                   "--zenoh-config",
                                   "mode=peer;multicast=0;shm=0", "node",
                                   "list", "--timeout-ms", "200", "--json"});
    EXPECT_EQ(empty_res.exit_code, 0) << empty_res.err;
    EXPECT_EQ(empty_res.out, "{\"nodes\":[]}\n");
  }
  {
    const auto res =
        RunCtl(with_base({"node", "list", "--timeout-ms", "800", "--json"}));
    EXPECT_EQ(res.exit_code, 0) << res.err;
    const auto pos_a = res.out.find("\"node_name\":\"" + srv_node_a + "\"");
    const auto pos_b = res.out.find("\"node_name\":\"" + srv_node_b + "\"");
    EXPECT_NE(pos_a, std::string::npos) << res.out;
    EXPECT_NE(pos_b, std::string::npos) << res.out;
    EXPECT_LT(pos_a, pos_b) << "Nodes should be sorted by node_name";
    EXPECT_NE(res.out.find("\"/lidar/points\":\"iceoryx2\""), std::string::npos)
        << res.out;
    EXPECT_EQ(res.out.find("cyber_v11_ctl_"), std::string::npos)
        << "Inspector self-node should be filtered out: " << res.out;
  }
  {
    const auto text_res =
        RunCtl(with_base({"node", "list", "--timeout-ms", "600"}));
    EXPECT_EQ(text_res.exit_code, 0) << text_res.err;
    EXPECT_NE(text_res.out.find("NODE"), std::string::npos) << text_res.out;
    EXPECT_NE(text_res.out.find(srv_node_a), std::string::npos) << text_res.out;
  }

  // 2. node info (JSON + text + missing node error)
  {
    const auto res = RunCtl(with_base(
        {"node", "info", srv_node_a, "--timeout-ms", "2000", "--json"}));
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"node_name\":\"" + srv_node_a + "\""),
              std::string::npos)
        << res.out;
    EXPECT_NE(res.out.find("\"/control/cmd\""), std::string::npos) << res.out;
  }
  {
    const auto text_res =
        RunCtl(with_base({"node", "info", srv_node_a, "--timeout-ms", "2000"}));
    EXPECT_EQ(text_res.exit_code, 0) << text_res.err;
    EXPECT_NE(text_res.out.find("Node: " + srv_node_a), std::string::npos)
        << text_res.out;
    EXPECT_NE(text_res.out.find("/lidar/points => iceoryx2"), std::string::npos)
        << text_res.out;
  }
  {
    const auto res = RunCtl(with_base(
        {"node", "info", "nonexistent_node_xyz", "--timeout-ms", "250"}));
    EXPECT_EQ(res.exit_code, 1);
  }

  // 3. param list (JSON + text) & param get missing param
  {
    const auto res = RunCtl(with_base(
        {"param", "list", srv_node_a, "--timeout-ms", "2000", "--json"}));
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(
        res.out.find("\"name\":\"enabled\",\"type\":\"BOOL\",\"value\":true"),
        std::string::npos)
        << res.out;
    EXPECT_NE(res.out.find("\"name\":\"kp\",\"type\":\"DOUBLE\",\"value\":1.5"),
              std::string::npos)
        << res.out;
    EXPECT_NE(
        res.out.find("\"name\":\"max_speed\",\"type\":\"INT\",\"value\":12"),
        std::string::npos)
        << res.out;
    EXPECT_NE(
        res.out.find(
            "\"name\":\"mode\",\"type\":\"STRING\",\"value\":\"auto\""),
        std::string::npos)
        << res.out;
  }
  {
    const auto text_res =
        RunCtl(with_base({"param", "list", srv_node_a, "--timeout-ms", "2000"}));
    EXPECT_EQ(text_res.exit_code, 0) << text_res.err;
    EXPECT_NE(text_res.out.find("kp (DOUBLE) = 1.5"), std::string::npos)
        << text_res.out;
  }
  {
    const auto miss_res = RunCtl(
        with_base({"param", "get", srv_node_a, "does_not_exist", "--timeout-ms",
                   "2000"}));
    EXPECT_EQ(miss_res.exit_code, 1);
    EXPECT_NE(miss_res.err.find("not found"), std::string::npos) << miss_res.err;
  }

  // 4. param set / get: double, negative int, bool, --type auto (hex/large int
  //    stay string), `--` end-of-flags, and JSON escaping
  {
    const auto res = RunCtl(with_base(
        {"param", "set", srv_node_a, "kp", "2.75", "--type", "double",
         "--json"}));
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"ok\":true"), std::string::npos) << res.out;

    const auto get_res =
        RunCtl(with_base({"param", "get", srv_node_a, "kp", "--json"}));
    EXPECT_EQ(get_res.exit_code, 0) << get_res.err;
    EXPECT_NE(get_res.out.find("\"value\":2.75"), std::string::npos)
        << get_res.out;
  }
  {
    const auto res = RunCtl(with_base(
        {"param", "set", srv_node_a, "offset", "-42", "--type", "int",
         "--json"}));
    EXPECT_EQ(res.exit_code, 0) << res.err;
    const auto get_res =
        RunCtl(with_base({"param", "get", srv_node_a, "offset", "--json"}));
    EXPECT_EQ(get_res.exit_code, 0) << get_res.err;
    EXPECT_NE(get_res.out.find("\"type\":\"INT\",\"value\":-42"),
              std::string::npos)
        << get_res.out;
  }
  {
    // --type bool accepts "0" -> false
    const auto res = RunCtl(with_base(
        {"param", "set", srv_node_a, "enabled", "0", "--type", "bool"}));
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("OK " + srv_node_a + "/enabled = false (BOOL)"),
              std::string::npos)
        << res.out;
  }
  {
    // --type auto: "0xdeadbeef" must stay STRING (not hex float DOUBLE)
    const auto res = RunCtl(with_base(
        {"param", "set", srv_node_a, "hex_id", "0xdeadbeef", "--json"}));
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"type\":\"STRING\",\"value\":\"0xdeadbeef\""),
              std::string::npos)
        << res.out;
  }
  {
    // `--` end-of-flags allows setting a dash-prefixed string value
    const auto res = RunCtl(with_base({"param", "set", srv_node_a, "flag_str",
                                       "--type", "string", "--json", "--",
                                       "--json"}));
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"type\":\"STRING\",\"value\":\"--json\""),
              std::string::npos)
        << res.out;
  }
  {
    // JSON escaping for quotes, backslash, newline, tab
    const std::string special = "a\"b\\c\nd\te";
    const auto res = RunCtl(with_base({"param", "set", srv_node_a, "escaped",
                                       special, "--type", "string", "--json"}));
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"value\":\"a\\\"b\\\\c\\nd\\te\""),
              std::string::npos)
        << res.out;
  }

  // 5. param watch: timeout failure when --count not met, --count 0 timeout ok,
  //    and live push reception (single-threaded SpawnCtl + retry param set)
  {
    const auto miss_watch = RunCtl(with_base(
        {"param", "watch", srv_node_a, "--count", "2", "--timeout-ms", "250",
         "--json"}));
    EXPECT_EQ(miss_watch.exit_code, 1);
    EXPECT_NE(miss_watch.err.find("received 0 of 2"), std::string::npos)
        << miss_watch.err;
  }
  {
    const auto quiet_watch = RunCtl(with_base(
        {"param", "watch", srv_node_a, "--count", "0", "--timeout-ms", "200",
         "--json"}));
    EXPECT_EQ(quiet_watch.exit_code, 0) << quiet_watch.err;
  }
  {
    SpawnedCtl watch_proc;
    ASSERT_TRUE(watch_proc.Spawn(
        with_base({"param", "watch", srv_node_a, "--count", "1",
                   "--timeout-ms", "6000", "--json"})));

    const auto retry_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(4500);
    bool watch_done = false;
    int attempt = 0;
    while (!watch_done && std::chrono::steady_clock::now() < retry_deadline) {
      watch_done = watch_proc.Pump(250);
      if (watch_done) break;
      ++attempt;
      const auto set_res = RunCtl(with_base({"param", "set", srv_node_a, "mode",
                                             "manual_" + std::to_string(attempt),
                                             "--type", "string"}));
      EXPECT_EQ(set_res.exit_code, 0) << set_res.err;
      watch_done = watch_proc.Pump(150);
    }

    const auto watch_res = watch_proc.Finish(3000);
    EXPECT_EQ(watch_res.exit_code, 0) << watch_res.err;
    EXPECT_NE(watch_res.out.find("\"name\":\"mode\""), std::string::npos)
        << watch_res.out;
    EXPECT_NE(watch_res.out.find("\"value\":\"manual_"), std::string::npos)
        << watch_res.out;
  }

  // 6. lifecycle get / set (configure -> activate) & invalid transition
  {
    const auto get_res = RunCtl(with_base(
        {"lifecycle", "get", srv_node_a, "--timeout-ms", "2000", "--json"}));
    EXPECT_EQ(get_res.exit_code, 0) << get_res.err;
    EXPECT_NE(get_res.out.find("\"state\":\"UNCONFIGURED\""), std::string::npos)
        << get_res.out;

    const auto cfg_res = RunCtl(with_base(
        {"lifecycle", "set", srv_node_a, "configure", "--timeout-ms", "2000",
         "--json"}));
    EXPECT_EQ(cfg_res.exit_code, 0) << cfg_res.err;
    EXPECT_NE(cfg_res.out.find("\"state\":\"INACTIVE\""), std::string::npos)
        << cfg_res.out;

    const auto act_res = RunCtl(with_base(
        {"lifecycle", "set", srv_node_a, "activate", "--timeout-ms", "2000"}));
    ASSERT_EQ(act_res.exit_code, 0) << act_res.err;
    EXPECT_NE(act_res.out.find("-> ACTIVE"), std::string::npos) << act_res.out;

    const auto bad_res = RunCtl(with_base(
        {"lifecycle", "set", srv_node_a, "configure", "--timeout-ms", "2000"}));
    EXPECT_EQ(bad_res.exit_code, 1);
  }

  // 7. health watch: live heartbeat stream (filtered by node, --count 2)
  {
    const auto hw_res = RunCtl(with_base(
        {"health", "watch", srv_node_a, "--count", "2", "--timeout-ms", "5000",
         "--json"}));
    EXPECT_EQ(hw_res.exit_code, 0) << hw_res.err;
    EXPECT_NE(hw_res.out.find("\"node\":\"" + srv_node_a + "\""),
              std::string::npos)
        << hw_res.out;
    EXPECT_NE(hw_res.out.find("\"health\":\"HEALTHY\""), std::string::npos)
        << hw_res.out;
    EXPECT_NE(hw_res.out.find("\"lifecycle_state\":\"ACTIVE\""),
              std::string::npos)
        << hw_res.out;
  }
  {
    // Unreachable lifecycle node -> exit 1.
    EXPECT_EQ(RunCtl(with_base({"lifecycle", "get", "nonexistent_lc_node",
                                "--timeout-ms", "200"}))
                  .exit_code,
              1);
    // health watch timeout failure when --count not met -> exit 1.
    EXPECT_EQ(RunCtl(with_base({"health", "watch", "nonexistent_hw_node",
                                "--count", "1", "--timeout-ms", "200"}))
                  .exit_code,
              1);
    // health watch --count 0 quiet timeout -> exit 0.
    EXPECT_EQ(RunCtl(with_base({"health", "watch", "nonexistent_hw_node",
                                "--count", "0", "--timeout-ms", "150"}))
                  .exit_code,
              0);
  }

  // Verify health watch --stale-ms emits HEALTHY -> STALE -> DEAD when node stops.
  SpawnedCtl stale_watcher;
  ASSERT_TRUE(stale_watcher.Spawn(with_base(
      {"health", "watch", srv_node_a, "--stale-ms", "250", "--count", "0",
       "--timeout-ms", "2000", "--json"})));
  bool saw_healthy = false;
  const auto hw_wait_dl =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
  while (std::chrono::steady_clock::now() < hw_wait_dl) {
    stale_watcher.Pump(20);
    if (stale_watcher.result.out.find("\"health\":\"HEALTHY\"") !=
        std::string::npos) {
      saw_healthy = true;
      break;
    }
  }
  EXPECT_TRUE(saw_healthy) << stale_watcher.result.out
                           << " err=" << stale_watcher.result.err;

  // Cleanly stop server child so heartbeat stops and triggers STALE -> DEAD.
  const uint8_t stop = 1;
  (void)WriteAll(stop_w.get(), &stop, 1);
  stop_w.Reset();
  // Bound delivery independently of Zenoh session teardown. After the peer
  // disappears the reconnect task can still be unwinding when the CLI exits.
  const auto dead_deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
  const std::string dead_event = "\"health\":\"DEAD\"";
  while (stale_watcher.result.out.find(dead_event) == std::string::npos &&
         std::chrono::steady_clock::now() < dead_deadline) {
    if (stale_watcher.Pump(20)) break;
  }
  EXPECT_NE(stale_watcher.result.out.find(dead_event), std::string::npos)
      << stale_watcher.result.out;
  int status = 0;
  ASSERT_TRUE(server_child.ReapWithTimeout(&status, 5000));
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);

  const auto stale_res = stale_watcher.Finish(5000);
  EXPECT_FALSE(stale_res.timed_out) << "health watch teardown timed out";
  EXPECT_EQ(stale_res.exit_code, 0) << stale_res.err;
  const auto pos_h = stale_res.out.find("\"health\":\"HEALTHY\"");
  const auto pos_s = stale_res.out.find("\"health\":\"STALE\"");
  const auto pos_d = stale_res.out.find("\"health\":\"DEAD\"");
  EXPECT_NE(pos_h, std::string::npos) << stale_res.out;
  EXPECT_NE(pos_s, std::string::npos) << stale_res.out;
  EXPECT_NE(pos_d, std::string::npos) << stale_res.out;
  if (pos_h != std::string::npos && pos_s != std::string::npos &&
      pos_d != std::string::npos) {
    EXPECT_LT(pos_h, pos_s);
    EXPECT_LT(pos_s, pos_d);
  }
#endif
}

TEST(CyberV11CtlTest, SecurityCheckOfflineAndNewCommandUsageErrors) {
  const std::string policy =
      "inline:enforce = true\n"
      "allow perception topic pub /sensor/**\n"
      "deny perception topic pub /sensor/secret\n"
      "allow planner rpc call /plan/*\n";

  // Allowed rule -> exit 0.
  {
    const auto res = RunCtl({"security", "check", "perception", "topic", "pub",
                             "/sensor/lidar", "--security-policy", policy,
                             "--json"});
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"allowed\":true"), std::string::npos) << res.out;
    EXPECT_NE(res.out.find("\"enforced\":true"), std::string::npos) << res.out;
  }

  // Explicit deny / default deny -> exit 1.
  {
    const auto res = RunCtl({"security", "check", "perception", "topic", "pub",
                             "//sensor/secret/", "--security-policy", policy});
    EXPECT_EQ(res.exit_code, 1);
    EXPECT_NE(res.out.find("DENY"), std::string::npos) << res.out;
  }

  // RPC & param rules.
  {
    const auto res = RunCtl({"security", "check", "planner", "rpc", "call",
                             "/plan/path", "--security-policy", policy});
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("ALLOW"), std::string::npos) << res.out;
  }

  // Empty positional role + --role fallback.
  {
    const auto res = RunCtl({"security", "check", "", "topic", "pub",
                             "/sensor/cam", "--role", "perception",
                             "--security-policy", policy, "--json"});
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"role\":\"perception\""), std::string::npos)
        << res.out;
  }

  // Conflicting positional role & --role -> exit 2.
  EXPECT_EQ(RunCtl({"security", "check", "perception", "topic", "pub",
                    "/sensor/cam", "--role", "other",
                    "--security-policy", policy})
                .exit_code,
            2);

  // Missing policy -> fail-closed usage error (exit 2) rather than silent ALLOW.
  EXPECT_EQ(RunCtl({"security", "check", "perception", "topic", "pub",
                    "/sensor/cam"})
                .exit_code,
            2);

  // Explicit enforce = false -> exit 0 with enforced:false.
  {
    const auto res = RunCtl({"security", "check", "perception", "topic", "pub",
                             "/sensor/secret", "--security-policy",
                             "inline:enforce = false\ndeny * * * **\n",
                             "--json"});
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"allowed\":true"), std::string::npos) << res.out;
    EXPECT_NE(res.out.find("\"enforced\":false"), std::string::npos)
        << res.out;
  }

  // Usage errors for new subcommands -> exit 2.
  EXPECT_EQ(RunCtl({"lifecycle", "get"}).exit_code, 2);
  EXPECT_EQ(RunCtl({"lifecycle", "set", "n1", "bogus"}).exit_code, 2);
  EXPECT_EQ(RunCtl({"health", "watch", "n1", "extra"}).exit_code, 2);
  EXPECT_EQ(RunCtl({"node", "list", "--stale-ms", "500"}).exit_code, 2);
  EXPECT_EQ(RunCtl({"health", "watch", "--stale-ms", "bogus"}).exit_code, 2);
  EXPECT_EQ(RunCtl({"security", "check", "r", "badres", "pub", "/t"}).exit_code,
            2);
  EXPECT_EQ(
      RunCtl({"security", "check", "r", "topic", "badact", "/t"}).exit_code, 2);
}


TEST(CyberV11CtlTest, GovHttpEndpointsEndToEnd) {
  auto* gov = sysmo::RuntimeGovernance::Instance();
  gov->Stop();
  struct GovGuard {
    sysmo::RuntimeGovernance* g;
    ~GovGuard() { g->Stop(); }
  } gov_guard{gov};

  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);

  sysmo::RuntimeGovernanceConfig cfg;
  cfg.enable_metrics = true;
  cfg.metrics_bind = "127.0.0.1";
  cfg.metrics_port = 0;
  cfg.enable_watchdog = true;
  cfg.watchdog_tick_ms = 15;
  cfg.enable_heartbeat = true;
  cfg.heartbeat_interval_ms = 20;
  cfg.enable_lifecycle = true;
  cfg.lifecycle_auto_activate = true;
  cfg.node_name = "v11_ctl_gov_node";
  cfg.transport_backend = local;

  std::string err;
  ASSERT_TRUE(gov->Start(cfg, &err)) << err;
  ASSERT_TRUE(gov->NotifyRuntimeReady());
  const uint16_t port = gov->MetricsPort();
  ASSERT_GT(port, 0);
  const std::string ep = "127.0.0.1:" + std::to_string(port);

  // Wait until watchdog has observed the live heartbeat from v11_ctl_gov_node.
  CommandResult health_res;
  for (int i = 0; i < 100; ++i) {
    health_res = RunCtl({"gov", "healthz", "--endpoint", ep, "--json"});
    if (health_res.exit_code == 0 &&
        health_res.out.find("v11_ctl_gov_node") != std::string::npos) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  EXPECT_EQ(health_res.exit_code, 0) << health_res.err;
  EXPECT_NE(health_res.out.find("v11_ctl_gov_node"), std::string::npos)
      << health_res.out;
  EXPECT_NE(health_res.out.find("HEALTHY"), std::string::npos)
      << health_res.out;

  // Filtered Prometheus text output.
  {
    const auto res = RunCtl({"gov", "metrics", "--endpoint", ep, "--filter",
                             "cyber_v11_lifecycle_"});
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find(
                  "cyber_v11_lifecycle_state{node=\"v11_ctl_gov_node\","
                  "state=\"ACTIVE\"} 3"),
              std::string::npos)
        << res.out;
    EXPECT_EQ(res.out.find("cyber_delivery_received_total"), std::string::npos)
        << res.out;
  }

  // Filtered JSON metrics output.
  {
    const auto res = RunCtl({"gov", "metrics", "--endpoint", ep, "--filter",
                             "cyber_delivery_", "--json"});
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"http_status\":200"), std::string::npos)
        << res.out;
    EXPECT_NE(res.out.find("\"name\":\"cyber_delivery_received_total\""),
              std::string::npos)
        << res.out;
    EXPECT_EQ(res.out.find("cyber_v11_lifecycle_state"), std::string::npos)
        << res.out;
  }

  // Topology endpoint.
  {
    const auto res = RunCtl({"gov", "topology", "--endpoint", ep, "--json"});
    EXPECT_EQ(res.exit_code, 0) << res.err;
    EXPECT_NE(res.out.find("\"nodes\""), std::string::npos) << res.out;
  }

  // Register a silent watched node so watchdog escalates to DEAD -> HTTP 503 -> exit 1.
  sysmo::WatchdogPolicy dead_pol;
  dead_pol.degrade_ms = 20;
  dead_pol.dead_ms = 40;
  gov->watchdog()->RegisterNode("silent_dead_node", dead_pol);

  CommandResult degraded_res;
  for (int i = 0; i < 100; ++i) {
    degraded_res = RunCtl({"gov", "healthz", "--endpoint", ep});
    if (degraded_res.exit_code == 1 &&
        degraded_res.out.find("http_status=503") != std::string::npos) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  EXPECT_EQ(degraded_res.exit_code, 1) << degraded_res.out << degraded_res.err;
  EXPECT_NE(degraded_res.out.find("probe=UNHEALTHY"), std::string::npos)
      << degraded_res.out;
  EXPECT_NE(degraded_res.out.find("silent_dead_node"), std::string::npos)
      << degraded_res.out;

  gov->Stop();

  // Unreachable endpoint -> runtime error (exit 1).
  {
    const auto res = RunCtl(
        {"gov", "healthz", "--endpoint", ep, "--timeout-ms", "500"});
    EXPECT_EQ(res.exit_code, 1) << res.out << res.err;
  }

  // Strict usage validation -> exit 2.
  EXPECT_EQ(RunCtl({"node", "list", "--endpoint", ep}).exit_code, 2);
  EXPECT_EQ(RunCtl({"gov", "healthz", "--filter", "cyber_"}).exit_code, 2);
  EXPECT_EQ(RunCtl({"gov", "healthz", "extra"}).exit_code, 2);
  EXPECT_EQ(RunCtl({"gov", "healthz", "--endpoint", "https://127.0.0.1:9090"})
                .exit_code,
            2);
  EXPECT_EQ(RunCtl({"gov", "healthz", "--endpoint", "127.0.0.1:0"}).exit_code,
            2);
  EXPECT_EQ(
      RunCtl({"gov", "healthz", "--endpoint", "127.0.0.1:99999"}).exit_code, 2);
  EXPECT_EQ(RunCtl({"gov", "healthz", "--endpoint", "no_port"}).exit_code, 2);
}

}  // namespace
}  // namespace cyber
}  // namespace apollo
