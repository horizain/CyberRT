/******************************************************************************
 * Copyright 2026 The CyberRT V11 Authors. All Rights Reserved.
 * Licensed under the Apache License, Version 2.0.
 *****************************************************************************/
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "cyber/proto/role_attributes.pb.h"

#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"
#include "cyber/node/writer.h"
#include "cyber/transport/backend/transport_backend.h"
extern char** environ;
#ifndef CYBER_ZENOH_PLUGIN_PATH
#define CYBER_ZENOH_PLUGIN_PATH ""
#endif
namespace pod_lifecycle_test {
namespace layout_a {
struct alignas(8) DrivePod {
  uint8_t status;
  uint8_t speed;
  uint8_t mode;
};
}  // namespace layout_a
namespace layout_b {
struct alignas(8) DrivePod {
  uint8_t status;
  alignas(4) uint8_t speed;
  uint8_t mode;
};
}  // namespace layout_b
struct RestartPod {
  uint64_t timestamp_ns;
  uint32_t seq;
  float ax;
};
}  // namespace pod_lifecycle_test
CYBER_DEFINE_POD_MESSAGE(pod_lifecycle_test::layout_a::DrivePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_lifecycle_test::layout_b::DrivePod, 1)
CYBER_DEFINE_POD_MESSAGE(pod_lifecycle_test::RestartPod, 1)
namespace apollo {
namespace cyber {
namespace {
using namespace message;
using namespace transport;
#ifdef CYBER_TEST_NATIVE_ZENOH
constexpr bool kHasNativeZenoh = true;
#else
constexpr bool kHasNativeZenoh = false;
#endif
#define SKIP_UNLESS_NATIVE()                                          \
  if (!kHasNativeZenoh) {                                             \
    GTEST_SKIP() << "Native zenoh-c not linked; skipping lifecycle."; \
    return;                                                           \
  }
int64_t NowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}
struct ScopedEnvVar {
  std::string name, old;
  bool had = false;
  ScopedEnvVar(const char* n, const std::string& v) : name(n) {
    const char* p = std::getenv(n);
    if (p) {
      had = true;
      old = p;
    }
    ::setenv(n, v.c_str(), 1);
  }
  ~ScopedEnvVar() {
    if (had)
      ::setenv(name.c_str(), old.c_str(), 1);
    else
      ::unsetenv(name.c_str());
  }
};
using DriveA = pod_lifecycle_test::layout_a::DrivePod;
using DriveB = pod_lifecycle_test::layout_b::DrivePod;
constexpr uint32_t kDriveVersion = PodMessageTraits<DriveA>::kVersion;
constexpr uint32_t kDriveSize = sizeof(DriveA);
uint64_t DriveTypeHash() { return PodMessageTraits<DriveA>::kTypeHash; }
uint64_t DriveLayoutHash(bool a) {
  return a ? PodMessageTraits<DriveA>::kLayoutHash
           : PodMessageTraits<DriveB>::kLayoutHash;
}
PodSchemaDesc MakeDriveSchema(bool a) {
  PodSchemaDesc s =
      a ? BuildPodSchemaDesc<DriveA>() : BuildPodSchemaDesc<DriveB>();
  s.name = "DrivePod";
  s.type_hash = DriveTypeHash();
  return s;
}
uint16_t PickEphemeralPort() {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 0;
  int opt = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  uint16_t port = 0;
  socklen_t len = sizeof(addr);
  if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) ==
          0 &&
      ::getsockname(fd, reinterpret_cast<struct sockaddr*>(&addr), &len) == 0)
    port = ntohs(addr.sin_port);
  ::close(fd);
  return port;
}
struct ZenohListener {
  TransportBackendPtr be;
  std::string cfg, name;
  ~ZenohListener() { Shutdown(); }
  bool Start(uint16_t* port_out) {
    Shutdown();
    const uint16_t port = PickEphemeralPort();
    if (port == 0) return false;
    auto* reg = TransportRegistry::Instance();
    if (!reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &name, true)) return false;
    be = reg->GetBackend(name);
    if (!be) return false;
    cfg = "mode=peer;multicast=0;shm=0;listen=tcp/127.0.0.1:" +
          std::to_string(port);
    if (!be->Init(cfg)) return false;
    if (port_out) *port_out = port;
    return true;
  }
  void Shutdown() {
    if (be) {
      PodSchemaRegistry::Instance()->ClearForTest();
      be->Shutdown();
      be.reset();
    }
    HybridTransportRouter::Global()->SetDefaultBackend("local");
    if (!name.empty()) {
      TransportRegistry::Instance()->UnloadAllPlugins();
      name.clear();
    }
  }
};
std::string NextToken() {
  static int c = 0;
  return std::to_string(getpid()) + "_" + std::to_string(++c);
}
struct Child {
  pid_t pid = -1;
  int ready = -1, stop = -1;
  std::string token;
  ~Child() { Stop(); }
  void CloseReady() {
    if (ready >= 0) ::close(ready);
    ready = -1;
  }
  void CloseStop() {
    if (stop >= 0) ::close(stop);
    stop = -1;
  }
  bool WaitExit(int timeout_ms) {
    if (pid <= 0) return false;
    const int64_t deadline = NowMs() + timeout_ms;
    int status = 0;
    while (NowMs() < deadline) {
      const pid_t r = ::waitpid(pid, &status, WNOHANG);
      if (r == pid) {
        pid = -1;
        CloseReady();
        return WIFEXITED(status) && WEXITSTATUS(status) == 0;
      }
      if (r < 0 && errno != EINTR) {
        pid = -1;
        CloseReady();
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    (void)::kill(pid, SIGTERM);
    while (NowMs() < deadline + 200) {
      const pid_t r = ::waitpid(pid, &status, WNOHANG);
      if (r == pid || (r < 0 && errno != EINTR)) {
        pid = -1;
        CloseReady();
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    (void)::kill(pid, SIGKILL);
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    pid = -1;
    CloseReady();
    return false;
  }
  bool Stop() {
    CloseStop();
    return WaitExit(3000);
  }
  bool IsAlive() {
    if (pid <= 0) return false;
    int status = 0;
    const pid_t r = ::waitpid(pid, &status, WNOHANG);
    if (r == pid) {
      pid = -1;
      CloseReady();
      return false;
    }
    return r == 0;
  }
};
bool Spawn(Child* c, const std::string& layout, uint16_t port,
           std::string* err) {
  int rp[2] = {-1, -1}, sp[2] = {-1, -1};
  auto fail = [&](const char* msg) {
    if (err) *err = msg;
    for (int* fd : {&rp[0], &rp[1], &sp[0], &sp[1]})
      if (*fd >= 0) ::close(*fd);
    return false;
  };
  if (::pipe(rp) != 0 || ::pipe(sp) != 0) return fail("pipe");
  for (int* fd : {&rp[0], &rp[1], &sp[0], &sp[1]})
    if (::fcntl(*fd, F_SETFD, FD_CLOEXEC) != 0) return fail("cloexec");
  if (::fcntl(rp[1], F_SETFD, 0) != 0 || ::fcntl(sp[0], F_SETFD, 0) != 0)
    return fail("fcntl");
  char self[4096];
  const ssize_t n = ::readlink("/proc/self/exe", self, sizeof(self) - 1);
  if (n <= 0) return fail("readlink");
  self[n] = '\0';
  c->token = NextToken();
  std::vector<std::string> env_storage;
  for (char** e = environ; e && *e; ++e) {
    const char* entry = *e;
    const char* eq = std::strchr(entry, '=');
    if (!eq) continue;
    const std::string key(entry, eq);
    if (key.rfind("GTEST_", 0) == 0 || key.rfind("CYBER_POD_CHILD_", 0) == 0 ||
        key == "CYBER_POD_READY_FD" || key == "CYBER_POD_STOP_FD" ||
        key == "CYBER_POD_SCHEMA_DIR")
      continue;
    env_storage.emplace_back(entry);
  }
  env_storage.push_back("CYBER_POD_CHILD_LAYOUT=" + layout);
  env_storage.push_back("CYBER_POD_CHILD_PORT=" + std::to_string(port));
  env_storage.push_back("CYBER_POD_CHILD_TOKEN=" + c->token);
  env_storage.push_back("CYBER_POD_READY_FD=" + std::to_string(rp[1]));
  env_storage.push_back("CYBER_POD_STOP_FD=" + std::to_string(sp[0]));
  env_storage.push_back("CYBER_POD_SCHEMA_DIR=");
  std::vector<char*> envp;
  envp.reserve(env_storage.size() + 1);
  for (std::string& s : env_storage) envp.push_back(&s[0]);
  envp.push_back(nullptr);
  char* argv[] = {self,
                  const_cast<char*>("--gtest_filter=PodSchemaLifecycleTest."
                                    "DISABLED_ChildPublisherWorker"),
                  const_cast<char*>("--gtest_also_run_disabled_tests"),
                  nullptr};
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY,
                                   0);
  posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY,
                                   0);
  const int rc = ::posix_spawn(&c->pid, self, &fa, nullptr, argv, envp.data());
  posix_spawn_file_actions_destroy(&fa);
  if (rc != 0) {
    c->pid = -1;
    return fail("posix_spawn");
  }
  ::close(rp[1]);
  ::close(sp[0]);
  c->ready = rp[0];
  c->stop = sp[1];
  return true;
}
bool WaitReady(Child* c, int timeout_ms, std::string* err) {
  const int64_t deadline = NowMs() + timeout_ms;
  while (true) {
    const int64_t remaining = deadline - NowMs();
    if (remaining <= 0) break;
    struct pollfd pfd {
      c->ready, POLLIN | POLLHUP, 0
    };
    const int r = ::poll(&pfd, 1, static_cast<int>(remaining));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    char ch = 0;
    ssize_t n = 0;
    do {
      n = ::read(c->ready, &ch, 1);
    } while (n < 0 && errno == EINTR);
    const bool ok = (n == 1 && ch == 'R');
    c->CloseReady();
    if (ok) return true;
    if (err) *err = "child exited before ready";
    return false;
  }
  if (err) *err = "ready timeout";
  return false;
}
template <typename Pred>
bool PollUntil(Pred&& pred, int timeout_ms, int interval_ms = 10) {
  const int64_t deadline = NowMs() + timeout_ms;
  while (true) {
    if (pred()) return true;
    if (NowMs() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms));
  }
}
bool WaitForProbe(const TransportBackendPtr& be, const std::string& token,
                  int timeout_ms) {
  const std::string service = "pod_lifecycle_probe/" + token;
  return PollUntil(
      [&]() {
        std::string response;
        return be->CallService(service, nullptr, 0, 100, &response) &&
               response == "ok";
      },
      timeout_ms);
}
PodSchemaLookupResult QueryDrive(const TransportBackendPtr& be,
                                 uint64_t layout_hash, uint64_t timeout_ms) {
  return PodSchemaRegistry::Instance()->QueryRemote(
      be, DriveTypeHash(), layout_hash, kDriveVersion, kDriveSize, timeout_ms);
}
PodSchemaLookupResult WaitForSchema(const TransportBackendPtr& be,
                                    uint64_t type_hash, uint64_t layout_hash,
                                    uint32_t version, uint32_t size,
                                    int timeout_ms) {
  PodSchemaLookupResult result;
  PollUntil(
      [&]() {
        result = PodSchemaRegistry::Instance()->QueryRemote(
            be, type_hash, layout_hash, version, size, 150);
        return result.status == PodSchemaLookupStatus::kFound &&
               result.schema.layout_hash == layout_hash;
      },
      timeout_ms);
  return result;
}
PodSchemaLookupResult WaitForDrive(const TransportBackendPtr& be,
                                   uint64_t layout_hash, int timeout_ms) {
  return WaitForSchema(be, DriveTypeHash(), layout_hash, kDriveVersion,
                       kDriveSize, timeout_ms);
}
bool ExpectDriveHit(const TransportBackendPtr& be, uint64_t layout_hash,
                    uint32_t speed_offset, std::string* err) {
  const auto result = QueryDrive(be, layout_hash, 150);
  const auto* speed = result.schema.FindField("speed");
  if (result.status != PodSchemaLookupStatus::kFound ||
      result.schema.layout_hash != layout_hash || !speed ||
      speed->offset != speed_offset) {
    if (err)
      *err = "status=" + std::to_string(static_cast<int>(result.status)) +
             " detail=" + result.conflict_detail;
    return false;
  }
  return true;
}
bool LaunchPublisher(const TransportBackendPtr& be, uint16_t port,
                     const std::string& layout, Child* child, std::string* err,
                     std::string* token_out = nullptr) {
  if (!Spawn(child, layout, port, err)) return false;
  if (token_out) *token_out = child->token;
  if (!WaitReady(child, 3000, err)) return false;
  if (!WaitForProbe(be, child->token, 5000)) {
    if (err) *err = "probe unavailable";
    return false;
  }
  return true;
}
void RunTwoPublisherScenario(const std::string& first_layout,
                             const std::string& second_layout) {
  ScopedEnvVar env("CYBER_POD_SCHEMA_DIR", "");
  PodSchemaRegistry::Instance()->ClearForTest();
  ZenohListener z;
  uint16_t port = 0;
  ASSERT_TRUE(z.Start(&port)) << "listener start failed";
  auto be = z.be;
  const uint64_t la = DriveLayoutHash(true), lb = DriveLayoutHash(false);
  ASSERT_NE(la, lb);
  ASSERT_NE(la, 0u);
  ASSERT_NE(lb, 0u);
  const bool fa = first_layout == "A", sa = second_layout == "A";
  const uint64_t fh = fa ? la : lb, sh = sa ? la : lb;
  const uint32_t fo = fa ? 1u : 4u, so = sa ? 1u : 4u;
  Child first, second;
  std::string err, token2;
  ASSERT_TRUE(LaunchPublisher(be, port, first_layout, &first, &err)) << err;
  auto fr = WaitForDrive(be, fh, 5000);
  ASSERT_EQ(fr.status, PodSchemaLookupStatus::kFound)
      << "first layout " << first_layout << " detail=" << fr.conflict_detail;
  ASSERT_TRUE(LaunchPublisher(be, port, second_layout, &second, &err, &token2))
      << err;
  if (first_layout != second_layout) {
    auto ra = WaitForDrive(be, la, 5000);
    ASSERT_EQ(ra.status, PodSchemaLookupStatus::kFound)
        << "layout A missing (" << first_layout << "->" << second_layout
        << ") detail=" << ra.conflict_detail;
    auto rb = WaitForDrive(be, lb, 5000);
    ASSERT_EQ(rb.status, PodSchemaLookupStatus::kFound)
        << "layout B missing (" << first_layout << "->" << second_layout
        << ") detail=" << rb.conflict_detail;
    for (int i = 0; i < 8; ++i) {
      std::string e;
      ASSERT_TRUE(ExpectDriveHit(be, la, 1, &e))
          << "A cycle " << i << ": " << e;
      ASSERT_TRUE(ExpectDriveHit(be, lb, 4, &e))
          << "B cycle " << i << ": " << e;
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  } else {
    for (int i = 0; i < 6; ++i) {
      std::string e;
      ASSERT_TRUE(ExpectDriveHit(be, fh, fo, &e))
          << "replica cycle " << i << ": " << e;
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
  ASSERT_TRUE(first.Stop());
  ASSERT_TRUE(second.IsAlive()) << "second publisher exited unexpectedly";
  ASSERT_TRUE(WaitForProbe(be, token2, 2000)) << "probe lost after exit";
  auto rem = WaitForDrive(be, sh, 5000);
  ASSERT_EQ(rem.status, PodSchemaLookupStatus::kFound)
      << "remaining layout " << second_layout
      << " unavailable; detail=" << rem.conflict_detail;
  for (int i = 0; i < 12; ++i) {
    std::string e;
    ASSERT_TRUE(ExpectDriveHit(be, sh, so, &e))
        << "remaining cycle " << i << ": " << e;
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  ASSERT_TRUE(second.Stop());
}
TEST(PodSchemaLifecycleTest, DifferentLayoutsOrderAB) {
  SKIP_UNLESS_NATIVE();
  RunTwoPublisherScenario("A", "B");
}
TEST(PodSchemaLifecycleTest, DifferentLayoutsOrderBA) {
  SKIP_UNLESS_NATIVE();
  RunTwoPublisherScenario("B", "A");
}
TEST(PodSchemaLifecycleTest, SameLayoutReplicaTakeover) {
  SKIP_UNLESS_NATIVE();
  RunTwoPublisherScenario("A", "A");
}
TEST(PodSchemaLifecycleTest, RestartBackendReExposesWriterSchema) {
  SKIP_UNLESS_NATIVE();
  ScopedEnvVar env("CYBER_POD_SCHEMA_DIR", "");
  PodSchemaRegistry::Instance()->ClearForTest();
  ZenohListener z;
  uint16_t port = 0;
  ASSERT_TRUE(z.Start(&port)) << "listener start failed";
  auto be = z.be;
  const std::string cfg = z.cfg;
  HybridTransportRouter::Global()->SetDefaultBackend(z.name);
  proto::RoleAttributes attr;
  attr.set_node_name("pod_lifecycle_restart_node");
  attr.set_channel_name("/pod_lifecycle/restart");
  using Restart = pod_lifecycle_test::RestartPod;
  const uint64_t th = PodMessageTraits<Restart>::kTypeHash;
  const uint64_t lh = PodMessageTraits<Restart>::kLayoutHash;
  const uint32_t ver = PodMessageTraits<Restart>::kVersion;
  const uint32_t sz = sizeof(Restart);
  ASSERT_NE(th, 0u);
  ASSERT_NE(lh, 0u);
  {
    Writer<Restart> w(attr);
    ASSERT_TRUE(w.Init());
    const auto b = WaitForSchema(be, th, lh, ver, sz, 4000);
    ASSERT_EQ(b.status, PodSchemaLookupStatus::kFound)
        << "pre-restart detail=" << b.conflict_detail;
    w.Shutdown();
  }
  be->Shutdown();
  ASSERT_TRUE(be->Init(cfg));
  HybridTransportRouter::Global()->SetDefaultBackend(z.name);
  Writer<Restart> w2(attr);
  ASSERT_TRUE(w2.Init());
  const auto a = WaitForSchema(be, th, lh, ver, sz, 4000);
  ASSERT_EQ(a.status, PodSchemaLookupStatus::kFound)
      << "unavailable after Backend Shutdown/Init + Writer; detail="
      << a.conflict_detail;
  for (int i = 0; i < 4; ++i) {
    const auto r =
        PodSchemaRegistry::Instance()->QueryRemote(be, th, lh, ver, sz, 150);
    EXPECT_EQ(r.status, PodSchemaLookupStatus::kFound)
        << "post-restart query " << i << " detail=" << r.conflict_detail;
  }
  w2.Shutdown();
  z.Shutdown();
}
TEST(PodSchemaLifecycleTest, DISABLED_ChildPublisherWorker) {
  const char* layout = std::getenv("CYBER_POD_CHILD_LAYOUT");
  const char* port = std::getenv("CYBER_POD_CHILD_PORT");
  const char* token = std::getenv("CYBER_POD_CHILD_TOKEN");
  const char* ready_fd_env = std::getenv("CYBER_POD_READY_FD");
  const char* stop_fd_env = std::getenv("CYBER_POD_STOP_FD");
  if (!layout || !port || !token || !ready_fd_env || !stop_fd_env) {
    GTEST_SKIP() << "Spawned only as a child publisher worker.";
    return;
  }
  if (!kHasNativeZenoh) FAIL() << "Native Zenoh required for child worker.";
  const int ready_fd = std::atoi(ready_fd_env),
            stop_fd = std::atoi(stop_fd_env);
  ASSERT_GE(ready_fd, 0);
  ASSERT_GE(stop_fd, 0);
  ::setenv("CYBER_POD_SCHEMA_DIR", "", 1);
  auto* registry = TransportRegistry::Instance();
  std::string backend_name;
  ASSERT_TRUE(
      registry->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &backend_name, true));
  auto be = registry->GetBackend(backend_name);
  ASSERT_NE(be, nullptr);
  ASSERT_TRUE(be->Init("mode=peer;multicast=0;shm=0;connect=tcp/127.0.0.1:" +
                       std::string(port)));
  PodSchemaRegistry::Instance()->ClearForTest();
  PodSchemaDesc schema = MakeDriveSchema(std::string(layout) == "A");
  ASSERT_TRUE(PodSchemaRegistry::Instance()->Register(schema, false));
  ASSERT_TRUE(
      PodSchemaRegistry::Instance()->ServeOnBackend(be, schema.type_hash));
  ASSERT_TRUE(be->RegisterService("pod_lifecycle_probe/" + std::string(token),
                                  [](const void*, size_t, std::string* out) {
                                    if (out) *out = "ok";
                                    return true;
                                  }));
  const char ready = 'R';
  ASSERT_EQ(::write(ready_fd, &ready, 1), 1);
  ::close(ready_fd);
  char stop_byte = 0;
  ssize_t rc = 0;
  do {
    rc = ::read(stop_fd, &stop_byte, 1);
  } while (rc < 0 && errno == EINTR);
  ::close(stop_fd);
  (void)rc;
  PodSchemaRegistry::Instance()->ClearForTest();
  be->Shutdown();
  be.reset();
  registry->UnloadAllPlugins();
}
}  // namespace
}  // namespace cyber
}  // namespace apollo
