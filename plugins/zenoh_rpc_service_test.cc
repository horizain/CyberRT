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

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "cyber/message/pod_traits.h"
#include "cyber/proto/unit_test.pb.h"
#include "cyber/service/client.h"
#include "cyber/service/service.h"
#include "cyber/transport/backend/transport_backend.h"

struct TestRpcPodReq {
  uint64_t seq;
  double a;
  double b;
  uint32_t op;
  uint32_t reserved;
};

struct TestRpcPodResp {
  uint64_t seq;
  double result;
  uint32_t status;
  uint32_t reserved;
};

CYBER_DEFINE_POD_MESSAGE(TestRpcPodReq, 1)
CYBER_DEFINE_POD_MESSAGE(TestRpcPodResp, 1)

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
    if (fd_ >= 0) {
      close(fd_);
    }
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

pid_t WaitPidNoIntr(pid_t pid, int* status) {
  pid_t rc = -1;
  do {
    rc = waitpid(pid, status, 0);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

class ScopedChild {
 public:
  ScopedChild() = default;
  explicit ScopedChild(pid_t pid) : pid_(pid) {}
  ScopedChild(const ScopedChild&) = delete;
  ScopedChild& operator=(const ScopedChild&) = delete;
  ~ScopedChild() { KillAndReap(); }

  void Set(pid_t pid) { pid_ = pid; }
  pid_t pid() const { return pid_; }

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
      if (rc < 0 && errno != EINTR) {
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
  }

  void KillAndReap() {
    if (pid_ > 0) {
      kill(pid_, SIGKILL);
      (void)WaitPidNoIntr(pid_, nullptr);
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
  auto* router = transport::HybridTransportRouter::Global();
  router->SetDefaultBackend(loaded_name);
  return true;
}

// =============================================================================
// 1. Cross-process Zenoh TCP Protobuf RPC (must run first before any threads)
// =============================================================================
TEST(ZenohRpcServiceTest, CrossProcessZenohTcpProtobufRpc) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping cross-process TCP RPC.";
#else
  signal(SIGPIPE, SIG_IGN);
  const std::string svc_name =
      "/rpc/cross_proc_echo_" + std::to_string(getpid());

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

      const std::string cfg = "mode=peer;multicast=0;shm=0;listen=" + endpoint;
      if (!LoadZenohAsDefault(cfg)) _exit(10);

      auto service =
          std::make_shared<Service<proto::Chatter, proto::Chatter>>(
              "rpc_server_node", svc_name,
              [](const std::shared_ptr<proto::Chatter>& req,
                 std::shared_ptr<proto::Chatter>& resp) {
                resp->set_timestamp(req->timestamp());
                resp->set_seq(req->seq() * 10 + 1);
                resp->set_content("reply:" + req->content());
              });
      if (!service->Init()) _exit(12);
      if (service->ActiveBackendName() != "zenoh") _exit(13);

      const uint8_t ready = 1;
      if (!WriteAll(ready_w.get(), &ready, 1)) _exit(14);
      ready_w.Reset();

      // Wait for parent to signal shutdown (or EOF on stop_pipe).
      uint8_t stop_byte = 0;
      (void)ReadExact(stop_r.get(), &stop_byte, 1);

      service->destroy();
      service.reset();
      ResetZenohRouter();
      _exit(0);
    }

    child.Set(pid);
    ready_w.Reset();
    stop_r.Reset();

    ASSERT_TRUE(PollReadable(ready_r.get(), 10000))
        << "Timed out waiting for Zenoh RPC server child";
    uint8_t ready_byte = 0;
    if (ReadExact(ready_r.get(), &ready_byte, 1) && ready_byte == 1u) {
      child_ready = true;
    } else {
      int st = 0;
      if (child.ReapWithTimeout(&st, 3000) && WIFEXITED(st) &&
          WEXITSTATUS(st) == 10) {
        // Ephemeral port contention; retry with a fresh port.
        continue;
      }
      FAIL() << "Zenoh RPC server child failed unexpectedly, status=" << st;
    }
  }
  ASSERT_TRUE(child_ready) << "Failed to bind ephemeral Zenoh TCP port";

  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  const std::string cfg = "mode=peer;multicast=0;shm=0;connect=" + endpoint;
  ASSERT_TRUE(LoadZenohAsDefault(cfg));

  auto client = std::make_shared<Client<proto::Chatter, proto::Chatter>>(
      "rpc_client_node", svc_name);
  ASSERT_TRUE(client->Init());
  EXPECT_EQ(client->ActiveBackendName(), "zenoh");

  // Warmup: allow Zenoh TCP session & queryable table to converge.
  bool warmed_up = false;
  for (int attempt = 0; attempt < 30; ++attempt) {
    auto req = std::make_shared<proto::Chatter>();
    req->set_seq(0);
    req->set_content("warmup");
    auto resp = client->SendRequestMs(req, 300);
    if (resp && resp->seq() == 1 && resp->content() == "reply:warmup") {
      warmed_up = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(warmed_up) << "Cross-process Zenoh TCP RPC warmup failed";

  constexpr int kRounds = 20;
  std::vector<double> rtt_us;
  rtt_us.reserve(kRounds);
  for (int i = 1; i <= kRounds; ++i) {
    auto req = std::make_shared<proto::Chatter>();
    req->set_timestamp(static_cast<uint64_t>(i * 1000));
    req->set_seq(static_cast<uint64_t>(i));
    req->set_content("msg_" + std::to_string(i));

    const auto t0 = std::chrono::steady_clock::now();
    auto resp = client->SendRequestMs(req, 3000);
    const auto t1 = std::chrono::steady_clock::now();
    ASSERT_NE(resp, nullptr) << "Failed on round " << i;
    EXPECT_EQ(resp->seq(), static_cast<uint64_t>(i * 10 + 1));
    EXPECT_EQ(resp->content(), "reply:msg_" + std::to_string(i));
    rtt_us.push_back(
        std::chrono::duration<double, std::micro>(t1 - t0).count());
  }

  std::sort(rtt_us.begin(), rtt_us.end());
  const double p50 = rtt_us[rtt_us.size() / 2];
  const double p99 = rtt_us[std::min(rtt_us.size() - 1,
                                     (rtt_us.size() * 99) / 100)];
  std::printf("[ZenohCrossProcRpc] rounds=%d P50=%.1f us P99=%.1f us\n",
              kRounds, p50, p99);

  client->Destroy();
  client.reset();
  ResetZenohRouter();

  const uint8_t stop = 1;
  (void)WriteAll(stop_w.get(), &stop, 1);
  stop_w.Reset();

  int status = 0;
  ASSERT_TRUE(child.ReapWithTimeout(&status, 5000));
  EXPECT_TRUE(WIFEXITED(status)) << "status=" << status;
  EXPECT_EQ(WEXITSTATUS(status), 0);
#endif
}

// =============================================================================
// 2. In-process Zenoh Protobuf Sync + Async + Concurrent RPC
// =============================================================================
TEST(ZenohRpcServiceTest, InProcessZenohProtobufSyncAndAsyncRpc) {
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault("mode=peer;multicast=0;shm=0"));

  auto backend = transport::TransportRegistry::Instance()->GetBackend("zenoh");
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->SupportsRpc());

  const std::string svc_name = "/rpc/inproc_chatter";
  std::atomic<int> handled{0};
  auto service = std::make_shared<Service<proto::Chatter, proto::Chatter>>(
      "inproc_srv_node", svc_name,
      [&](const std::shared_ptr<proto::Chatter>& req,
          std::shared_ptr<proto::Chatter>& resp) {
        handled.fetch_add(1, std::memory_order_relaxed);
        resp->set_seq(req->seq() + 100);
        resp->set_content("ok:" + req->content());
      });
  ASSERT_TRUE(service->Init());
  EXPECT_EQ(service->ActiveBackendName(), "zenoh");

  auto client = std::make_shared<Client<proto::Chatter, proto::Chatter>>(
      "inproc_cli_node", svc_name);
  ASSERT_TRUE(client->Init());
  EXPECT_EQ(client->ActiveBackendName(), "zenoh");

  // Sync shared_ptr + timeout.
  {
    auto req = std::make_shared<proto::Chatter>();
    req->set_seq(7);
    req->set_content("hello");
    auto resp = client->SendRequestMs(req, 2000);
    ASSERT_NE(resp, nullptr);
    EXPECT_EQ(resp->seq(), 107u);
    EXPECT_EQ(resp->content(), "ok:hello");
  }

  // Sync const-ref overload.
  {
    proto::Chatter req;
    req.set_seq(8);
    req.set_content("ref");
    auto resp = client->SendRequest(req, std::chrono::seconds(2));
    ASSERT_NE(resp, nullptr);
    EXPECT_EQ(resp->seq(), 108u);
    EXPECT_EQ(resp->content(), "ok:ref");
  }

  // Async future + callback overload.
  {
    auto cb_prom = std::make_shared<std::promise<bool>>();
    auto cb_fut = cb_prom->get_future();
    auto req = std::make_shared<proto::Chatter>();
    req->set_seq(9);
    req->set_content("async");
    auto fut = client->AsyncSendRequest(
        req, [cb_prom](Client<proto::Chatter, proto::Chatter>::SharedFuture f) {
          auto r = f.get();
          cb_prom->set_value(r && r->seq() == 109u &&
                             r->content() == "ok:async");
        });
    ASSERT_EQ(fut.wait_for(std::chrono::seconds(3)), std::future_status::ready);
    auto resp = fut.get();
    ASSERT_NE(resp, nullptr);
    EXPECT_EQ(resp->seq(), 109u);
    ASSERT_EQ(cb_fut.wait_for(std::chrono::seconds(3)),
              std::future_status::ready);
    EXPECT_TRUE(cb_fut.get());
  }

  // Concurrent multi-thread client calls.
  constexpr int kThreads = 4;
  constexpr int kPerThread = 25;
  std::atomic<int> ok_count{0};
  std::vector<std::thread> workers;
  workers.reserve(kThreads);
  for (int t = 0; t < kThreads; ++t) {
    workers.emplace_back([&, t]() {
      for (int i = 0; i < kPerThread; ++i) {
        auto req = std::make_shared<proto::Chatter>();
        const uint64_t seq = static_cast<uint64_t>(t * 1000 + i);
        req->set_seq(seq);
        req->set_content("t" + std::to_string(t));
        auto resp = client->SendRequestMs(req, 3000);
        if (resp && resp->seq() == seq + 100 &&
            resp->content() == "ok:t" + std::to_string(t)) {
          ok_count.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto& w : workers) w.join();
  EXPECT_EQ(ok_count.load(), kThreads * kPerThread);
  EXPECT_EQ(handled.load(), 3 + kThreads * kPerThread);

  client->Destroy();
  service->destroy();
}

// =============================================================================
// 3. Zero-Deserialize POD RPC over Zenoh
// =============================================================================
TEST(ZenohRpcServiceTest, ZeroDeserializePodRpcOverZenoh) {
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault("mode=peer;multicast=0;shm=0"));

  const std::string svc_name = "/rpc/pod_math";
  auto service = std::make_shared<Service<TestRpcPodReq, TestRpcPodResp>>(
      "pod_srv_node", svc_name,
      [](const std::shared_ptr<TestRpcPodReq>& req,
         std::shared_ptr<TestRpcPodResp>& resp) {
        resp->seq = req->seq;
        resp->status = 0;
        resp->reserved = 0;
        if (req->op == 1) {
          resp->result = req->a + req->b;
        } else {
          resp->result = req->a * req->b;
        }
      });
  ASSERT_TRUE(service->Init());
  EXPECT_EQ(service->ActiveBackendName(), "zenoh");

  auto client = std::make_shared<Client<TestRpcPodReq, TestRpcPodResp>>(
      "pod_cli_node", svc_name);
  ASSERT_TRUE(client->Init());
  EXPECT_EQ(client->ActiveBackendName(), "zenoh");

  // Sync POD RPC.
  {
    auto req = std::make_shared<TestRpcPodReq>();
    req->seq = 42;
    req->a = 12.5;
    req->b = 4.0;
    req->op = 1;
    req->reserved = 0;

    auto resp = client->SendRequestMs(req, 2000);
    ASSERT_NE(resp, nullptr);
    EXPECT_EQ(resp->seq, 42u);
    EXPECT_DOUBLE_EQ(resp->result, 16.5);
    EXPECT_EQ(resp->status, 0u);
  }

  // Async POD RPC.
  {
    auto req = std::make_shared<TestRpcPodReq>();
    req->seq = 43;
    req->a = 3.5;
    req->b = 2.0;
    req->op = 2;
    req->reserved = 0;

    auto fut = client->AsyncSendRequest(req);
    ASSERT_EQ(fut.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto resp = fut.get();
    ASSERT_NE(resp, nullptr);
    EXPECT_EQ(resp->seq, 43u);
    EXPECT_DOUBLE_EQ(resp->result, 7.0);
  }

  client->Destroy();
  service->destroy();
}

// =============================================================================
// 4. Timeout, Duplicate Service Registration & Teardown Safety
// =============================================================================
TEST(ZenohRpcServiceTest, TimeoutDuplicateRegistrationAndTeardownSafety) {
  ScopeGuard router_guard{[]() { ResetZenohRouter(); }};
  ASSERT_TRUE(LoadZenohAsDefault("mode=peer;multicast=0;shm=0"));

  // 1) Missing service fails promptly with nullptr.
  {
    auto missing_client =
        std::make_shared<Client<proto::Chatter, proto::Chatter>>(
            "cli_missing", "/rpc/does_not_exist");
    ASSERT_TRUE(missing_client->Init());
    auto req = std::make_shared<proto::Chatter>();
    req->set_seq(1);
    const auto t0 = std::chrono::steady_clock::now();
    auto resp = missing_client->SendRequestMs(req, 150);
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0)
            .count();
    EXPECT_EQ(resp, nullptr);
    EXPECT_LT(elapsed_ms, 2000);
    missing_client->Destroy();
  }

  // 2) Duplicate service registration on same name fails cleanly.
  const std::string svc_name = "/rpc/teardown_test";
  auto service1 = std::make_shared<Service<proto::Chatter, proto::Chatter>>(
      "srv1", svc_name,
      [](const std::shared_ptr<proto::Chatter>& req,
         std::shared_ptr<proto::Chatter>& resp) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        resp->set_seq(req->seq());
      });
  ASSERT_TRUE(service1->Init());

  auto service2 = std::make_shared<Service<proto::Chatter, proto::Chatter>>(
      "srv2", svc_name,
      [](const std::shared_ptr<proto::Chatter>&,
         std::shared_ptr<proto::Chatter>&) {});
  EXPECT_FALSE(service2->Init());

  // 3) Async call + immediate Client::Destroy() joins cleanly without UAF.
  {
    auto client = std::make_shared<Client<proto::Chatter, proto::Chatter>>(
        "cli_teardown", svc_name);
    ASSERT_TRUE(client->Init());
    auto req = std::make_shared<proto::Chatter>();
    req->set_seq(55);
    auto fut = client->AsyncSendRequest(req);
    client->Destroy();
    ASSERT_EQ(fut.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    auto resp = fut.get();
    // Response may succeed (already dispatched) or return nullptr; either way
    // no crash or hang.
    if (resp) {
      EXPECT_EQ(resp->seq(), 55u);
    }
  }

  // 4) Reentrant Client::Destroy() from inside async callback never deadlocks.
  {
    auto client = std::make_shared<Client<proto::Chatter, proto::Chatter>>(
        "cli_reentrant", svc_name);
    ASSERT_TRUE(client->Init());
    auto cb_done = std::make_shared<std::promise<bool>>();
    auto cb_fut = cb_done->get_future();
    auto req = std::make_shared<proto::Chatter>();
    req->set_seq(77);
    auto fut = client->AsyncSendRequest(
        req, 2000,
        [client, cb_done](Client<proto::Chatter, proto::Chatter>::SharedFuture f) {
          auto r = f.get();
          client->Destroy();
          cb_done->set_value(r != nullptr && r->seq() == 77u);
        });
    ASSERT_EQ(cb_fut.wait_for(std::chrono::seconds(3)),
              std::future_status::ready);
    EXPECT_TRUE(cb_fut.get());
    ASSERT_EQ(fut.wait_for(std::chrono::seconds(1)), std::future_status::ready);
  }

  // 5) Empty Protobuf request & empty Protobuf response (0-byte payload path)
  //    plus null SharedRequest guards.
  {
    const std::string empty_svc = "/rpc/empty_payload";
    auto empty_srv = std::make_shared<Service<proto::Chatter, proto::Chatter>>(
        "srv_empty", empty_svc,
        [](const std::shared_ptr<proto::Chatter>&,
           std::shared_ptr<proto::Chatter>&) {
          // Leave response completely default/empty (0 serialized bytes).
        });
    ASSERT_TRUE(empty_srv->Init());
    auto empty_cli = std::make_shared<Client<proto::Chatter, proto::Chatter>>(
        "cli_empty", empty_svc);
    ASSERT_TRUE(empty_cli->Init());
    EXPECT_TRUE(empty_cli->WaitForService(std::chrono::milliseconds(50)));

    // Null SharedRequest returns nullptr / invalid future safely.
    std::shared_ptr<proto::Chatter> null_req;
    EXPECT_EQ(empty_cli->SendRequestMs(null_req, 100), nullptr);
    EXPECT_EQ(empty_cli->SendRequest(null_req, std::chrono::seconds(1)), nullptr);
    EXPECT_FALSE(empty_cli->AsyncSendRequest(null_req).valid());

    // Empty request -> empty response succeeds.
    auto empty_req = std::make_shared<proto::Chatter>();
    auto empty_resp = empty_cli->SendRequestMs(empty_req, 1000);
    ASSERT_NE(empty_resp, nullptr);
    EXPECT_EQ(empty_resp->seq(), 0u);
    EXPECT_TRUE(empty_resp->content().empty());

    empty_cli->Destroy();
    empty_srv->destroy();
  }

  // 6) Calls after Service::destroy() return nullptr cleanly.
  service1->destroy();
  {
    auto client = std::make_shared<Client<proto::Chatter, proto::Chatter>>(
        "cli_after_destroy", svc_name);
    ASSERT_TRUE(client->Init());
    auto req = std::make_shared<proto::Chatter>();
    req->set_seq(99);
    auto resp = client->SendRequestMs(req, 150);
    EXPECT_EQ(resp, nullptr);
    client->Destroy();
  }
}

}  // namespace
}  // namespace cyber
}  // namespace apollo
