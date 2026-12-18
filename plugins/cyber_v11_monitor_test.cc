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
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "cyber/cyber.h"
#include "cyber/message/external_memory_handle.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/node.h"
#include "cyber/proto/topology_change.pb.h"
#include "cyber/service_discovery/zenoh_topology_beacon.h"
#include "cyber/tools/cyber_monitor/monitor_engine.h"
#include "cyber/transport/backend/monitor_preview.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace tools {
struct MonitorOpaquePod {
  uint32_t tag;
  uint32_t value;
};
}  // namespace tools
}  // namespace cyber
}  // namespace apollo
CYBER_DISABLE_POD_AUTO_REFLECT(apollo::cyber::tools::MonitorOpaquePod)
CYBER_DEFINE_POD_MESSAGE(apollo::cyber::tools::MonitorOpaquePod, 1)

namespace apollo {
namespace cyber {
namespace tools {
namespace {

#ifdef CYBER_TEST_NATIVE_ZENOH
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

class ScopeGuard {
 public:
  explicit ScopeGuard(std::function<void()> fn) : fn_(std::move(fn)) {}
  ~ScopeGuard() {
    if (fn_) fn_();
  }
  ScopeGuard(const ScopeGuard&) = delete;
  ScopeGuard& operator=(const ScopeGuard&) = delete;

 private:
  std::function<void()> fn_;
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
      int st = 0;
      while (waitpid(pid_, &st, 0) < 0 && errno == EINTR) {
      }
      pid_ = -1;
    }
  }

 private:
  pid_t pid_ = -1;
};
#endif

void EnsureCyberInit() {
  static bool inited = false;
  if (!inited && !OK()) {
    Init("cyber_v11_monitor_test");
    inited = true;
  }
}

class InTestMonitorBackend : public transport::ITransportBackend {
 public:
  std::string Name() const override { return "test_monitor_backend"; }
  bool Init(const std::string& = "") override { return true; }
  void Shutdown() override {
    std::lock_guard<std::mutex> lk(mtx_);
    subs_.clear();
  }
  bool Publish(const std::string&, const void*, size_t,
               const transport::MessageInfo&) override {
    return true;
  }
  bool Subscribe(const std::string& channel,
                 transport::RawMessageCallback callback) override {
    if (channel.empty() || !callback) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    subs_[channel] = std::move(callback);
    return true;
  }
  void Unsubscribe(const std::string& channel) override {
    std::lock_guard<std::mutex> lk(mtx_);
    subs_.erase(channel);
  }
  bool HasSubscriber(const std::string& channel) const {
    std::lock_guard<std::mutex> lk(mtx_);
    return subs_.count(channel) != 0;
  }
  size_t SubscriberCount() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return subs_.size();
  }
  bool Deliver(const std::string& channel, const std::string& payload) const {
    transport::RawMessageCallback cb;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = subs_.find(channel);
      if (it == subs_.end() || !it->second) return false;
      cb = it->second;
    }
    transport::MessageInfo info;
    cb(payload.data(), payload.size(), info);
    return true;
  }

 private:
  mutable std::mutex mtx_;
  std::unordered_map<std::string, transport::RawMessageCallback> subs_;
};

// =============================================================================
// 1. Cross-Process Native Zenoh Lazy Discovery & Live Probe
//    (Runs FIRST while process is single-threaded before fork())
// =============================================================================
TEST(CyberV11MonitorTest, CrossProcessZenohLazyDiscoveryAndLiveProbe) {
#ifndef CYBER_TEST_NATIVE_ZENOH
  GTEST_SKIP() << "Native zenoh-c not linked; skipping live Zenoh monitor test.";
#else
  ASSERT_FALSE(OK()) << "Cross-process fork test must run before CyberRT Init()";
  signal(SIGPIPE, SIG_IGN);
  const std::string prod_node = "mon_prod_" + std::to_string(getpid());

  std::string endpoint;
  ScopedFd stop_w;
  ScopedChild child;
  bool ready = false;

  for (int attempt = 0; attempt < 3 && !ready; ++attempt) {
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

      Init("mon_prod_proc");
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

      auto node = CreateNode(prod_node);
      if (!node) _exit(12);
      auto writer = node->CreateWriter<message::RawMessage>("/telemetry/odom");
      if (!writer) _exit(13);

      service_discovery::TopologyNodeSnapshot snap;
      snap.node_name = prod_node;
      snap.host_name = "edge-rk3588";
      snap.pid = static_cast<int32_t>(getpid());
      snap.writers = {"/sensor/lidar", "/telemetry/odom"};
      snap.channel_backends["/sensor/lidar"] = "iceoryx2";
      snap.channel_backends["/telemetry/odom"] = "zenoh";

      service_discovery::ZenohTopologyBeacon beacon;
      if (!beacon.Start(backend, snap)) _exit(14);

      const uint8_t ok = 1;
      if (!WriteAll(ready_w.get(), &ok, 1)) _exit(15);
      ready_w.Reset();

      // Publish periodic messages until parent writes stop byte.
      uint64_t seq = 0;
      while (!PollReadable(stop_r.get(), 40)) {
        auto msg = std::make_shared<message::RawMessage>(
            "odom_payload_" + std::to_string(++seq));
        writer->Write(msg);
      }

      beacon.Stop();
      writer.reset();
      node.reset();
      backend.reset();
      router->ClearRoutes();
      router->SetDefaultBackend("local");
      registry->UnloadAllPlugins();
      _exit(0);
    }

    child.Set(pid);
    ready_w.Reset();
    stop_r.Reset();
    uint8_t b = 0;
    if (PollReadable(ready_r.get(), 8000) && ReadExact(ready_r.get(), &b, 1) &&
        b == 1) {
      ready = true;
    } else {
      stop_w.Reset();
      child.KillAndReap();
    }
  }
  ASSERT_TRUE(ready);

  EnsureCyberInit();
  auto* router = transport::HybridTransportRouter::Global();
  router->ClearRoutes();
  router->SetDefaultBackend("local");
  auto* registry = transport::TransportRegistry::Instance();
  registry->UnloadAllPlugins();

  transport::TransportBackendPtr backend;
  MonitorConfig cfg;
  cfg.sample_interval_ms = 50;
  cfg.max_active_subs = 4;
  V11MonitorEngine engine(cfg);

  // Guarantee clean shutdown of engine, backend, and plugins even if an
  // ASSERT_* fails mid-test.
  ScopeGuard cleanup_guard([&]() {
    engine.Shutdown();
    backend.reset();
    router->ClearRoutes();
    router->SetDefaultBackend("local");
    registry->UnloadAllPlugins();
  });

  std::string loaded;
  ASSERT_TRUE(registry->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &loaded));
  backend = registry->GetBackend(loaded);
  ASSERT_NE(backend, nullptr);
  ASSERT_TRUE(backend->Init("mode=peer;multicast=0;shm=0;connect=" + endpoint));
  router->SetDefaultBackend(loaded);
  ASSERT_TRUE(engine.AttachZenohBeacon(backend));

  // Wait for discovery without subscribing to ANY channel.
  bool discovered = false;
  const auto disc_deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(4);
  while (std::chrono::steady_clock::now() < disc_deadline) {
    (void)engine.RequestTopologyRefresh();
    const auto ov = engine.BuildOverviewSnapshot("", ChannelSortMode::kName);
    if (ov.total_channels >= 2) {
      discovered = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
  }
  ASSERT_TRUE(discovered);
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 0u)
      << "Lazy monitor must maintain 0 active subscriptions during discovery";

  const auto ov_before =
      engine.BuildOverviewSnapshot("", ChannelSortMode::kName);
  ASSERT_EQ(ov_before.channels.size(), 2u);
  EXPECT_EQ(ov_before.channels[0].channel_name, "/sensor/lidar");
  EXPECT_EQ(ov_before.channels[0].backend, "iceoryx2");
  EXPECT_FALSE(ov_before.channels[0].subscribed);
  EXPECT_EQ(ov_before.channels[1].channel_name, "/telemetry/odom");
  EXPECT_EQ(ov_before.channels[1].backend, "zenoh");

  // Lazily subscribe ONLY to /telemetry/odom and verify live traffic capture.
  std::string err;
  ASSERT_TRUE(engine.AttachChannel("/telemetry/odom", /*pin=*/false, &err))
      << err;
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 1u);

  ChannelSnapshot detail;
  bool got_msgs = false;
  const auto msg_deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(4);
  while (std::chrono::steady_clock::now() < msg_deadline) {
    if (engine.BuildChannelDetail("/telemetry/odom", &detail) &&
        detail.total_msgs >= 3) {
      got_msgs = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
  ASSERT_TRUE(got_msgs);
  EXPECT_FALSE(detail.preview_bytes.empty());
  EXPECT_NE(detail.preview_bytes.find("odom_payload_"), std::string::npos);

  // Detaching restores 0 active subscriptions (zero observer effect), AND
  // re-attaching the same channel must succeed (verifies DeleteReader cleanup).
  engine.DetachChannel("/telemetry/odom", /*force_unpin=*/false);
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 0u);
  ASSERT_TRUE(engine.AttachChannel("/telemetry/odom", /*pin=*/false, &err))
      << "Re-attach after DetachChannel failed: " << err;
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 1u);
  engine.DetachChannel("/telemetry/odom", /*force_unpin=*/false);
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 0u);

  const uint8_t stop = 1;
  (void)WriteAll(stop_w.get(), &stop, 1);
  stop_w.Reset();
  int st = 0;
  ASSERT_TRUE(child.ReapWithTimeout(&st, 5000));
  EXPECT_TRUE(WIFEXITED(st));
  EXPECT_EQ(WEXITSTATUS(st), 0);
#endif
}

// =============================================================================
// 2. Zero-Observer-Effect Lazy Subscription, Re-Attach & Pinning Cap
// =============================================================================
TEST(CyberV11MonitorTest, LazySubscriptionReattachAndPinningCap) {
  EnsureCyberInit();
  MonitorConfig cfg;
  cfg.max_active_subs = 2;
  V11MonitorEngine engine(cfg);

  service_discovery::TopologyNodeSnapshot snap;
  snap.node_name = "perception_node";
  for (int i = 0; i < 20; ++i) {
    const std::string ch = "/ch_" + std::to_string(i);
    snap.writers.push_back(ch);
    snap.channel_backends[ch] = (i % 2 == 0) ? "iceoryx2" : "zenoh";
  }
  engine.IngestTopologySnapshot(snap);

  const auto ov = engine.BuildOverviewSnapshot("", ChannelSortMode::kName);
  EXPECT_EQ(ov.total_nodes, 1u);
  EXPECT_EQ(ov.total_channels, 20u);
  EXPECT_EQ(ov.active_subs, 0u);
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 0u);

  // Transient inspect attaches, auto-detaches, and can be re-attached cleanly.
  std::string err;
  ASSERT_TRUE(engine.AttachChannel("/ch_0", /*pin=*/false, &err)) << err;
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 1u);
  engine.DetachChannel("/ch_0", /*force_unpin=*/false);
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 0u);
  ASSERT_TRUE(engine.AttachChannel("/ch_0", /*pin=*/false, &err))
      << "Re-attach failed: " << err;
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 1u);
  engine.DetachChannel("/ch_0", /*force_unpin=*/false);
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 0u);

  // Pinning respects max_active_subs = 2.
  ASSERT_TRUE(engine.TogglePin("/ch_1", &err)) << err;
  ASSERT_TRUE(engine.TogglePin("/ch_2", &err)) << err;
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 2u);
  EXPECT_FALSE(engine.TogglePin("/ch_3", &err));
  EXPECT_NE(err.find("Max pinned subscriptions"), std::string::npos);

  // Non-forced detach keeps pinned channel active; TogglePin unpins it.
  engine.DetachChannel("/ch_1", /*force_unpin=*/false);
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 2u);
  ASSERT_TRUE(engine.TogglePin("/ch_1", &err));
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 1u);

  engine.Shutdown();
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 0u);
}

// =============================================================================
// 3. Hot-Path Throttling, Bounded Preview, Pause/Resume & ClearStats
// =============================================================================
TEST(CyberV11MonitorTest, HotPathThrottlingBoundedPreviewPauseAndClear) {
  MonitorConfig cfg;
  cfg.sample_interval_ms = 500;
  cfg.max_preview_bytes = 512;
  V11MonitorEngine engine(cfg);

  const std::string big_payload(8192, 'A');
  for (int i = 0; i < 500; ++i) {
    engine.InjectMessageForTest("/camera/front", big_payload);
  }

  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/camera/front", &snap));
  EXPECT_EQ(snap.total_msgs, 500u);
  EXPECT_EQ(snap.total_bytes, 500u * 8192u);
  EXPECT_GE(snap.sampled_msgs, 1u);
  EXPECT_LE(snap.sampled_msgs, 3u);
  EXPECT_EQ(snap.sampled_msgs + snap.throttled_msgs, 500u);
  EXPECT_EQ(snap.last_msg_size, 8192u);
  EXPECT_EQ(snap.preview_orig_size, 8192u);
  EXPECT_EQ(snap.preview_bytes.size(), 512u);
  EXPECT_TRUE(snap.preview_truncated);

  // Pause freezes preview even after sample interval elapses, while counters
  // continue to advance.
  engine.SetPaused("/camera/front", true);
  std::this_thread::sleep_for(std::chrono::milliseconds(550));
  const std::string new_payload(128, 'B');
  engine.InjectMessageForTest("/camera/front", new_payload);

  const uint64_t sampled_before = snap.sampled_msgs;
  ASSERT_TRUE(engine.BuildChannelDetail("/camera/front", &snap));
  EXPECT_EQ(snap.total_msgs, 501u);
  EXPECT_EQ(snap.sampled_msgs, sampled_before);
  EXPECT_EQ(snap.preview_bytes[0], 'A');
  EXPECT_TRUE(snap.paused);

  // Unpause resumes preview updates immediately (interval already elapsed).
  EXPECT_FALSE(engine.TogglePause("/camera/front"));
  engine.InjectMessageForTest("/camera/front", new_payload);
  ASSERT_TRUE(engine.BuildChannelDetail("/camera/front", &snap));
  EXPECT_EQ(snap.total_msgs, 502u);
  EXPECT_EQ(snap.sampled_msgs, sampled_before + 1);
  EXPECT_EQ(snap.preview_bytes.size(), 128u);
  EXPECT_EQ(snap.preview_bytes[0], 'B');
  EXPECT_FALSE(snap.preview_truncated);
  EXPECT_FALSE(snap.paused);

  // ClearStats resets all counters, timestamps, and preview buffers cleanly.
  engine.ClearStats();
  ASSERT_TRUE(engine.BuildChannelDetail("/camera/front", &snap));
  EXPECT_EQ(snap.total_msgs, 0u);
  EXPECT_EQ(snap.total_bytes, 0u);
  EXPECT_EQ(snap.last_msg_size, 0u);
  EXPECT_EQ(snap.last_msg_ns, 0u);
  EXPECT_TRUE(snap.preview_bytes.empty());
  EXPECT_EQ(snap.payload_kind, PayloadKind::kNone);
}

// =============================================================================
// 4. V11 Payload Inspection: ExternalMemoryDescriptor & POD Hex Preview
// =============================================================================
TEST(CyberV11MonitorTest, ExternalMemoryAndPodPayloadInspection) {
  V11MonitorEngine engine;
  service_discovery::TopologyNodeSnapshot topo;
  topo.node_name = "cam_node";
  topo.writers = {"/cam/dmabuf", "/imu/pod"};
  topo.channel_backends["/cam/dmabuf"] = "iceoryx2";
  topo.channel_backends["/imu/pod"] = "iceoryx2";
  engine.IngestTopologySnapshot(topo);

  // 192B ExternalMemoryDescriptor (DMA-BUF NV12 1920x1080)
  message::ExternalMemoryDescriptor desc{};
  desc.kind = static_cast<uint32_t>(message::ExternalMemoryKind::kDmaBufFd);
  desc.format = static_cast<uint32_t>(message::PixelOrTensorFormat::kNv12);
  desc.width = 1920;
  desc.height = 1080;
  desc.num_planes = 2;
  desc.flags = message::kExternalMemoryFlagNeedsDmaSync;
  desc.byte_size = 3110400;
  desc.timestamp_ns = 123456789ULL;
  desc.sequence_id = 42;
  desc.fd_token = 777;
  desc.producer_pid = 1234;
  desc.plane_offsets[0] = 0;
  desc.plane_strides[0] = 1920;
  desc.plane_offsets[1] = 1920 * 1080;
  desc.plane_strides[1] = 1920;

  std::string raw_desc(reinterpret_cast<const char*>(&desc), sizeof(desc));
  engine.InjectMessageForTest("/cam/dmabuf", raw_desc);

  // Overview snapshot must ALSO classify ExternalMemoryDescriptor accurately.
  const auto ov = engine.BuildOverviewSnapshot("dmabuf", ChannelSortMode::kName);
  ASSERT_EQ(ov.channels.size(), 1u);
  EXPECT_EQ(ov.channels[0].payload_kind, PayloadKind::kExternalMemory);

  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/cam/dmabuf", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kExternalMemory);
  snap.subscribed = true;  // For DecodePayloadPreviewLines
  const auto lines = DecodePayloadPreviewLines(snap);
  std::string joined;
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("DMA_BUF_FD"), std::string::npos) << joined;
  EXPECT_NE(joined.find("NV12"), std::string::npos) << joined;
  EXPECT_NE(joined.find("1920 x 1080"), std::string::npos) << joined;
  EXPECT_NE(joined.find("NEEDS_DMA_SYNC"), std::string::npos) << joined;

  // Binary POD preview
  engine.InjectMessageForTest("/imu/pod", std::string("\x01\x02\x03HelloPOD", 11));
  ASSERT_TRUE(engine.BuildChannelDetail("/imu/pod", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPodOrBinary);
  snap.subscribed = true;
  const auto pod_lines = DecodePayloadPreviewLines(snap);
  std::string pod_joined;
  for (const auto& l : pod_lines) pod_joined += l + "\n";
  EXPECT_NE(pod_joined.find("01 02 03"), std::string::npos) << pod_joined;
  EXPECT_NE(pod_joined.find("HelloPOD"), std::string::npos) << pod_joined;
}

// =============================================================================
// 5. Filtering, All Sort Modes, Legacy DDS Topology & Hybrid Node Deduplication
// =============================================================================
TEST(CyberV11MonitorTest, FilteringSortingLegacyDdsAndHybridDedup) {
  V11MonitorEngine engine;

  service_discovery::TopologyNodeSnapshot n1;
  n1.node_name = "node_lidar";
  n1.writers = {"/perception/lidar", "/common/clock"};
  n1.channel_backends["/perception/lidar"] = "iceoryx2";
  n1.channel_backends["/common/clock"] = "zenoh";
  engine.IngestTopologySnapshot(n1);

  service_discovery::TopologyNodeSnapshot n2;
  n2.node_name = "node_ctrl";
  n2.writers = {"/common/clock", "/control/cmd"};
  n2.channel_backends["/control/cmd"] = "local";
  engine.IngestTopologySnapshot(n2);

  // Hybrid node_lidar also reports over legacy DDS -> must NOT double-count!
  proto::ChangeMsg dds_join;
  dds_join.set_operate_type(proto::OperateType::OPT_JOIN);
  dds_join.set_role_type(proto::RoleType::ROLE_WRITER);
  dds_join.mutable_role_attr()->set_node_name("node_lidar");
  dds_join.mutable_role_attr()->set_channel_name("/legacy/status");
  dds_join.mutable_role_attr()->set_message_type("apollo.cyber.proto.Chatter");
  engine.OnLegacyTopologyChange(dds_join);

  // Non-writer/reader role (ROLE_NODE) must be ignored cleanly.
  proto::ChangeMsg node_only;
  node_only.set_operate_type(proto::OperateType::OPT_JOIN);
  node_only.set_role_type(proto::RoleType::ROLE_NODE);
  node_only.mutable_role_attr()->set_node_name("ghost_node");
  node_only.mutable_role_attr()->set_channel_name("/ghost");
  engine.OnLegacyTopologyChange(node_only);

  auto ov = engine.BuildOverviewSnapshot("", ChannelSortMode::kName);
  EXPECT_EQ(ov.total_nodes, 2u) << "Hybrid Zenoh+DDS node must be deduplicated";
  EXPECT_FALSE(engine.HasChannel("/ghost"));

  // DDS leave decrements refcount and removes writer.
  dds_join.set_operate_type(proto::OperateType::OPT_LEAVE);
  engine.OnLegacyTopologyChange(dds_join);
  ChannelSnapshot leg_snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/legacy/status", &leg_snap));
  EXPECT_TRUE(leg_snap.writers.empty());

  // Filter by backend name ("ICEORYX2" case-insensitive)
  const auto filtered =
      engine.BuildOverviewSnapshot("ICEORYX2", ChannelSortMode::kName);
  ASSERT_EQ(filtered.channels.size(), 1u);
  EXPECT_EQ(filtered.channels[0].channel_name, "/perception/lidar");

  // Sort by Writers descending (/common/clock has 2 writers)
  const auto by_writers =
      engine.BuildOverviewSnapshot("", ChannelSortMode::kWritersDesc);
  ASSERT_GE(by_writers.channels.size(), 3u);
  EXPECT_EQ(by_writers.channels[0].channel_name, "/common/clock");
  EXPECT_EQ(by_writers.channels[0].writers.size(), 2u);

  // Sort by Backend ascending (dds < iceoryx2 < local < zenoh)
  const auto by_backend =
      engine.BuildOverviewSnapshot("", ChannelSortMode::kBackend);
  ASSERT_EQ(by_backend.channels.size(), 4u);
  EXPECT_EQ(by_backend.channels[0].backend, "dds");
  EXPECT_EQ(by_backend.channels[1].backend, "iceoryx2");
  EXPECT_EQ(by_backend.channels[2].backend, "local");
  EXPECT_EQ(by_backend.channels[3].backend, "zenoh");

  // Sort by Hz and Bandwidth after >= 500 ms window elapsed:
  // /common/clock gets 10 small msgs (higher Hz), /perception/lidar gets 2 large
  // msgs (higher Bandwidth).
  for (int i = 0; i < 10; ++i) {
    engine.InjectMessageForTest("/common/clock", "12345678");
  }
  for (int i = 0; i < 2; ++i) {
    engine.InjectMessageForTest("/perception/lidar", std::string(4096, 'L'));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(550));

  const auto by_hz = engine.BuildOverviewSnapshot("", ChannelSortMode::kHzDesc);
  ASSERT_GE(by_hz.channels.size(), 2u);
  EXPECT_EQ(by_hz.channels[0].channel_name, "/common/clock");
  EXPECT_GT(by_hz.channels[0].hz, by_hz.channels[1].hz);

  const auto by_bw =
      engine.BuildOverviewSnapshot("", ChannelSortMode::kBandwidthDesc);
  ASSERT_GE(by_bw.channels.size(), 2u);
  EXPECT_EQ(by_bw.channels[0].channel_name, "/perception/lidar");
  EXPECT_GT(by_bw.channels[0].bytes_per_sec, by_bw.channels[1].bytes_per_sec);

  // Update node_lidar snapshot removing /common/clock -> writer count drops to 1
  n1.writers = {"/perception/lidar"};
  engine.IngestTopologySnapshot(n1);
  ChannelSnapshot clk;
  ASSERT_TRUE(engine.BuildChannelDetail("/common/clock", &clk));
  EXPECT_EQ(clk.writers.size(), 1u);
}


// =============================================================================
// 6. Monitor Preview Wire Codec, Normalization & Malformed Envelope Rejection
// =============================================================================
TEST(CyberV11MonitorTest, MonitorPreviewCodecRoundTripAndMalformedRejects) {
  namespace mp = transport::monitor_preview;
  EXPECT_EQ(mp::Key("/a/b"), "cyber/monitor/preview/v1/a/b");
  EXPECT_EQ(mp::Key("a/b"), "cyber/monitor/preview/v1/a/b");
  EXPECT_EQ(mp::Key("//a///b//c"), "cyber/monitor/preview/v1/a/b/c");
  EXPECT_EQ(mp::Key("/"), "cyber/monitor/preview/v1/");
  EXPECT_EQ(mp::Key("/a/b/"), "cyber/monitor/preview/v1/a/b");

  const std::string prefix("pre\0fix\xff", 8);
  const std::string wire = mp::Encode(1234567890123ULL, 42ULL, 9876543210123ULL,
                                      prefix);
  uint64_t original_size = 0;
  uint64_t messages = 0;
  uint64_t total_bytes = 0;
  std::string_view decoded_prefix;
  ASSERT_TRUE(mp::Decode(wire, &original_size, &messages, &total_bytes,
                         &decoded_prefix));
  EXPECT_EQ(original_size, 1234567890123ULL);
  EXPECT_EQ(messages, 42ULL);
  EXPECT_EQ(total_bytes, 9876543210123ULL);
  EXPECT_EQ(decoded_prefix.size(), prefix.size());
  EXPECT_EQ(decoded_prefix, prefix);

  const std::string oversized(mp::kMaxBytes + 64, 'x');
  const uint64_t capped_orig = mp::kMaxBytes + 4096ULL;
  const std::string capped =
      mp::Encode(capped_orig, 8, capped_orig + 128ULL, oversized);
  ASSERT_TRUE(mp::Decode(capped, &original_size, &messages, &total_bytes,
                         &decoded_prefix));
  EXPECT_EQ(decoded_prefix.size(), mp::kMaxBytes);
  EXPECT_EQ(original_size, capped_orig);
  EXPECT_EQ(messages, 8ULL);
  EXPECT_EQ(total_bytes, capped_orig + 128ULL);

  const std::string sentinel = "keep";
  auto expect_rejected = [&](const std::string& bad) {
    uint64_t os = 11;
    uint64_t m = 22;
    uint64_t tb = 33;
    std::string_view p = sentinel;
    EXPECT_FALSE(mp::Decode(bad, &os, &m, &tb, &p)) << "payload size "
                                                     << bad.size();
    EXPECT_EQ(os, 11u);
    EXPECT_EQ(m, 22u);
    EXPECT_EQ(tb, 33u);
    EXPECT_EQ(p, sentinel);
  };

  EXPECT_TRUE(mp::Decode(mp::Encode(1, 2, 3, ""), nullptr, nullptr, nullptr,
                         nullptr));
  EXPECT_TRUE(mp::Decode(mp::Encode(0, 1, 0, ""), nullptr, nullptr, nullptr,
                         nullptr));
  expect_rejected("");
  expect_rejected("CMP1");
  expect_rejected(wire.substr(0, 27));
  std::string bad_magic = wire;
  bad_magic[3] = '2';
  expect_rejected(bad_magic);
  const std::string header_only = mp::Encode(1, 2, 3, "");
  expect_rejected(header_only + std::string(mp::kMaxBytes + 1, 'z'));
  expect_rejected(mp::Encode(100, 0, 100, "abc"));
  expect_rejected(mp::Encode(100, 1, 99, "abc"));
  expect_rejected(mp::Encode(3, 1, 10, "abcd"));
}

// =============================================================================
// 7. Zenoh Preview Receiver Path: Dedicated Keys, Deltas, Malformed & Lifecycle
// =============================================================================
TEST(CyberV11MonitorTest, ZenohPreviewReceiverDeltasAndLifecycle) {
  namespace mp = transport::monitor_preview;
  EnsureCyberInit();
  auto* registry = transport::TransportRegistry::Instance();
  auto* router = transport::HybridTransportRouter::Global();
  auto backend = std::make_shared<InTestMonitorBackend>();
  (void)registry->UnregisterBackend("test_monitor_backend");
  ASSERT_TRUE(registry->RegisterBackend(backend));
  router->ClearRoutes();
  router->SetDefaultBackend("test_monitor_backend");

  MonitorConfig cfg;
  cfg.zenoh_preview = true;
  cfg.sample_interval_ms = 500;
  V11MonitorEngine engine(cfg);
  struct Cleanup {
    V11MonitorEngine* engine;
    transport::HybridTransportRouter* router;
    transport::TransportRegistry* registry;
    ~Cleanup() {
      engine->Shutdown();
      router->ClearRoutes();
      router->SetDefaultBackend("local");
      (void)registry->UnregisterBackend("test_monitor_backend");
    }
  } cleanup{&engine, router, registry};

  service_discovery::TopologyNodeSnapshot topo;
  topo.node_name = "preview_sender_node";
  topo.writers = {"/demo/zenoh", "/demo/other"};
  topo.channel_backends["/demo/zenoh"] = "zenoh";
  topo.channel_backends["/demo/other"] = "iceoryx2";
  engine.IngestTopologySnapshot(topo);

  const std::string preview_key = mp::Key("/demo/zenoh");
  std::string err;
  ASSERT_TRUE(engine.AttachChannel("/demo/zenoh", /*pin=*/false, &err)) << err;
  ASSERT_TRUE(engine.AttachChannel("/demo/other", /*pin=*/false, &err)) << err;
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 2u);

  // Zenoh channel subscribes only to the dedicated preview key, no raw key.
  EXPECT_TRUE(backend->HasSubscriber(preview_key));
  EXPECT_FALSE(backend->HasSubscriber("/demo/zenoh"));
  EXPECT_TRUE(backend->HasSubscriber("/demo/other"));

  auto wait_total_msgs = [](V11MonitorEngine* eng, const std::string& channel,
                            uint64_t expected) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(1);
    for (;;) {
      ChannelSnapshot current;
      if (eng->BuildChannelDetail(channel, &current) &&
          current.total_msgs == expected) {
        return true;
      }
      if (std::chrono::steady_clock::now() >= deadline) return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  };

  ChannelSnapshot snap;
  // Raw channel data on a zenoh channel is not consumed and has no fallback.
  const std::string raw_noise = "raw_noise_should_be_ignored";
  EXPECT_FALSE(backend->Deliver("/demo/zenoh", raw_noise));
  ASSERT_TRUE(engine.BuildChannelDetail("/demo/zenoh", &snap));
  EXPECT_EQ(snap.total_msgs, 0u);

  // Non-zenoh channel still receives normal raw traffic.
  const std::string raw_other = "other_raw_payload";
  ASSERT_TRUE(backend->Deliver("/demo/other", raw_other));
  ASSERT_TRUE(wait_total_msgs(&engine, "/demo/other", 1u));
  ChannelSnapshot other_snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/demo/other", &other_snap));
  EXPECT_EQ(other_snap.total_msgs, 1u);
  EXPECT_EQ(other_snap.preview_bytes, raw_other);

  // Structurally and semantically malformed envelopes leave stats untouched.
  // The next good frame follows them in FIFO order and must be counted
  // exactly, proving none of the malformed deliveries advanced counters.
  std::string bad_magic = mp::Encode(100, 1, 100, "abc");
  bad_magic[0] = 'X';
  const std::vector<std::string> malformed = {
      bad_magic,
      mp::Encode(100, 1, 100, "") + std::string(mp::kMaxBytes + 1, 'q'),
      mp::Encode(100, 0, 100, "abc"),
      mp::Encode(100, 1, 99, "abc"),
      mp::Encode(3, 1, 10, "abcd"),
  };
  for (const auto& wire : malformed) {
    ASSERT_TRUE(backend->Deliver(preview_key, wire));
  }

  // First valid sampled preview (orig 1024, truncated prefix 256, delta 5).
  const std::string prefix(256, 'P');
  const std::string wire1 = mp::Encode(1024ULL, 5ULL, 5120ULL, prefix);
  ASSERT_TRUE(backend->Deliver(preview_key, wire1));
  ASSERT_TRUE(wait_total_msgs(&engine, "/demo/zenoh", 5u));
  ASSERT_TRUE(engine.BuildChannelDetail("/demo/zenoh", &snap));
  EXPECT_EQ(snap.total_msgs, 5u);
  EXPECT_EQ(snap.total_bytes, 5120u);
  EXPECT_EQ(snap.sampled_msgs, 1u);
  EXPECT_EQ(snap.throttled_msgs, 4u);
  EXPECT_EQ(snap.last_msg_size, 1024u);
  EXPECT_EQ(snap.preview_orig_size, 1024u);
  EXPECT_EQ(snap.preview_bytes.size(), 256u);
  EXPECT_TRUE(snap.preview_truncated);
  EXPECT_TRUE(snap.preview_sampled);
  EXPECT_EQ(snap.preview_bytes, prefix);

  // Within --sample-ms cap: delta stats advance, preview copy is untouched.
  const std::string wire2 = mp::Encode(2048ULL, 3ULL, 6144ULL,
                                       std::string(256, 'Q'));
  ASSERT_TRUE(backend->Deliver(preview_key, wire2));
  ASSERT_TRUE(wait_total_msgs(&engine, "/demo/zenoh", 8u));
  ASSERT_TRUE(engine.BuildChannelDetail("/demo/zenoh", &snap));
  EXPECT_EQ(snap.total_msgs, 8u);
  EXPECT_EQ(snap.total_bytes, 11264u);
  EXPECT_EQ(snap.sampled_msgs, 1u);
  EXPECT_EQ(snap.throttled_msgs, 7u);
  EXPECT_EQ(snap.last_msg_size, 2048u);
  EXPECT_EQ(snap.preview_orig_size, 1024u);
  EXPECT_EQ(snap.preview_bytes, prefix);
  EXPECT_TRUE(snap.preview_truncated);

  // Paused preview freezes sample updates while stats still advance.
  std::this_thread::sleep_for(std::chrono::milliseconds(520));
  engine.SetPaused("/demo/zenoh", true);
  const std::string wire3 = mp::Encode(512ULL, 2ULL, 1024ULL,
                                       std::string(128, 'R'));
  ASSERT_TRUE(backend->Deliver(preview_key, wire3));
  ASSERT_TRUE(wait_total_msgs(&engine, "/demo/zenoh", 10u));
  ASSERT_TRUE(engine.BuildChannelDetail("/demo/zenoh", &snap));
  EXPECT_EQ(snap.total_msgs, 10u);
  EXPECT_EQ(snap.total_bytes, 12288u);
  EXPECT_EQ(snap.sampled_msgs, 1u);
  EXPECT_EQ(snap.throttled_msgs, 9u);
  EXPECT_EQ(snap.last_msg_size, 512u);
  EXPECT_EQ(snap.preview_orig_size, 1024u);
  EXPECT_EQ(snap.preview_bytes, prefix);
  EXPECT_TRUE(snap.preview_truncated);

  // Unpause after interval: complete payload (orig 256) replaces preview.
  EXPECT_FALSE(engine.TogglePause("/demo/zenoh"));
  const std::string complete(256, 'S');
  const std::string wire4 = mp::Encode(256ULL, 1ULL, 256ULL, complete);
  ASSERT_TRUE(backend->Deliver(preview_key, wire4));
  ASSERT_TRUE(wait_total_msgs(&engine, "/demo/zenoh", 11u));
  ASSERT_TRUE(engine.BuildChannelDetail("/demo/zenoh", &snap));
  EXPECT_EQ(snap.total_msgs, 11u);
  EXPECT_EQ(snap.total_bytes, 12544u);
  EXPECT_EQ(snap.sampled_msgs, 2u);
  EXPECT_EQ(snap.throttled_msgs, 9u);
  EXPECT_EQ(snap.last_msg_size, 256u);
  EXPECT_EQ(snap.preview_orig_size, 256u);
  EXPECT_EQ(snap.preview_bytes, complete);
  EXPECT_FALSE(snap.preview_truncated);
  EXPECT_FALSE(snap.paused);

  // Traffic rates derive from the preview delta fields.
  const auto ov = engine.BuildOverviewSnapshot("demo/zenoh",
                                               ChannelSortMode::kName);
  ASSERT_EQ(ov.channels.size(), 1u);
  EXPECT_GT(ov.channels[0].hz, 0.0);
  EXPECT_GT(ov.channels[0].bytes_per_sec, 0.0);
  EXPECT_TRUE(ov.channels[0].preview_sampled);

  // Detach removes the dedicated preview-key reader; no further delivery.
  engine.DetachChannel("/demo/zenoh", /*force_unpin=*/false);
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 1u);
  EXPECT_FALSE(backend->HasSubscriber(preview_key));
  EXPECT_FALSE(backend->Deliver(preview_key, wire1));
  ASSERT_TRUE(engine.BuildChannelDetail("/demo/zenoh", &snap));
  EXPECT_EQ(snap.total_msgs, 11u);

  // Re-attach and pin/unpin work with the preview key and clean up properly.
  ASSERT_TRUE(engine.TogglePin("/demo/zenoh", &err)) << err;
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 2u);
  EXPECT_TRUE(backend->HasSubscriber(preview_key));
  ASSERT_TRUE(backend->Deliver(preview_key, wire4));
  ASSERT_TRUE(wait_total_msgs(&engine, "/demo/zenoh", 12u));
  ASSERT_TRUE(engine.BuildChannelDetail("/demo/zenoh", &snap));
  EXPECT_EQ(snap.total_msgs, 12u);
  engine.DetachChannel("/demo/zenoh", /*force_unpin=*/false);
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 2u);
  EXPECT_TRUE(backend->HasSubscriber(preview_key));
  ASSERT_TRUE(engine.TogglePin("/demo/zenoh", &err)) << err;
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 1u);
  EXPECT_FALSE(backend->HasSubscriber(preview_key));

  engine.Shutdown();
  EXPECT_EQ(engine.ActiveSubscriptionCount(), 0u);
  EXPECT_FALSE(backend->HasSubscriber("/demo/other"));
  EXPECT_EQ(backend->SubscriberCount(), 0u);

  // Raw mode remains unchanged: Zenoh channels subscribe raw, never preview.
  MonitorConfig raw_cfg;
  V11MonitorEngine raw_engine(raw_cfg);
  raw_engine.IngestTopologySnapshot(topo);
  ASSERT_TRUE(raw_engine.AttachChannel("/demo/zenoh", false, &err)) << err;
  EXPECT_TRUE(backend->HasSubscriber("/demo/zenoh"));
  EXPECT_FALSE(backend->HasSubscriber(preview_key));
  const std::string raw_payload = "legacy_raw_payload";
  ASSERT_TRUE(backend->Deliver("/demo/zenoh", raw_payload));
  ASSERT_TRUE(wait_total_msgs(&raw_engine, "/demo/zenoh", 1u));
  ChannelSnapshot raw_snap;
  ASSERT_TRUE(raw_engine.BuildChannelDetail("/demo/zenoh", &raw_snap));
  EXPECT_EQ(raw_snap.total_msgs, 1u);
  EXPECT_EQ(raw_snap.preview_bytes, raw_payload);
  EXPECT_FALSE(raw_snap.preview_sampled);
  raw_engine.Shutdown();
  EXPECT_EQ(backend->SubscriberCount(), 0u);

  // Preview-looking channels with a leading slash are not prefixed again.
  service_discovery::TopologyNodeSnapshot already;
  already.node_name = "already_preview_node";
  already.writers = {"/cyber/monitor/preview/v1/already"};
  already.channel_backends["/cyber/monitor/preview/v1/already"] = "zenoh";
  V11MonitorEngine guard_engine(cfg);
  guard_engine.IngestTopologySnapshot(already);
  ASSERT_TRUE(guard_engine.AttachChannel("/cyber/monitor/preview/v1/already",
                                         false, &err))
      << err;
  EXPECT_TRUE(backend->HasSubscriber("/cyber/monitor/preview/v1/already"));
  EXPECT_FALSE(backend->HasSubscriber(
      mp::Key("/cyber/monitor/preview/v1/already")));
  guard_engine.Shutdown();
  EXPECT_EQ(backend->SubscriberCount(), 0u);

  // Previously unknown channel (e.g. -c before first topology refresh) must
  // still attach via the preview key in explicit preview mode.
  const std::string unknown_channel = "/unknown/auto_preview";
  const std::string unknown_preview_key = mp::Key(unknown_channel);
  V11MonitorEngine unknown_engine(cfg);
  ASSERT_TRUE(unknown_engine.AttachChannel(unknown_channel, false, &err))
      << err;
  EXPECT_TRUE(backend->HasSubscriber(unknown_preview_key));
  EXPECT_FALSE(backend->HasSubscriber(unknown_channel));
  ChannelSnapshot unknown_snap;
  ASSERT_TRUE(unknown_engine.BuildChannelDetail(unknown_channel,
                                                &unknown_snap));
  EXPECT_TRUE(unknown_snap.preview_sampled);
  const std::string unknown_wire =
      mp::Encode(64ULL, 2ULL, 128ULL, std::string(64, 'U'));
  ASSERT_TRUE(backend->Deliver(unknown_preview_key, unknown_wire));
  ASSERT_TRUE(wait_total_msgs(&unknown_engine, unknown_channel, 2u));
  ASSERT_TRUE(unknown_engine.BuildChannelDetail(unknown_channel,
                                                &unknown_snap));
  EXPECT_EQ(unknown_snap.total_msgs, 2u);
  EXPECT_EQ(unknown_snap.total_bytes, 128u);
  EXPECT_EQ(unknown_snap.preview_orig_size, 64u);
  EXPECT_EQ(unknown_snap.preview_bytes, std::string(64, 'U'));
  unknown_engine.Shutdown();
  EXPECT_EQ(backend->SubscriberCount(), 0u);
}

// =============================================================================
// 8. Sampled Preview UI Labels and Truncated Payload Handling
// =============================================================================
TEST(CyberV11MonitorTest, SampledPreviewUiLabelsAndTruncation) {
  namespace mp = transport::monitor_preview;
  MonitorConfig cfg;
  cfg.zenoh_preview = true;
  V11MonitorEngine engine(cfg);

  const std::string truncated_prefix(256, 'Z');
  engine.InjectPreviewEnvelopeForTest(
      "/ui/truncated", mp::Encode(1024ULL, 4ULL, 4096ULL, truncated_prefix));

  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/ui/truncated", &snap));
  EXPECT_TRUE(snap.preview_sampled);
  EXPECT_TRUE(snap.preview_truncated);
  EXPECT_EQ(snap.total_msgs, 4u);
  snap.subscribed = true;
  snap.message_type = "apollo.cyber.proto.Chatter";
  const auto truncated_lines = DecodePayloadPreviewLines(snap);
  std::string truncated_joined;
  for (const auto& l : truncated_lines) truncated_joined += l + "\n";
  EXPECT_NE(truncated_joined.find("Sampled Zenoh preview"),
            std::string::npos) << truncated_joined;
  EXPECT_NE(truncated_joined.find("approximate"), std::string::npos)
      << truncated_joined;
  EXPECT_NE(truncated_joined.find("truncated"), std::string::npos)
      << truncated_joined;
  EXPECT_EQ(truncated_joined.find("Protobuf"), std::string::npos)
      << truncated_joined;

  const std::string complete("complete_payload");
  engine.InjectPreviewEnvelopeForTest(
      "/ui/full", mp::Encode(complete.size(), 1ULL, complete.size(), complete));
  ASSERT_TRUE(engine.BuildChannelDetail("/ui/full", &snap));
  EXPECT_TRUE(snap.preview_sampled);
  EXPECT_FALSE(snap.preview_truncated);
  EXPECT_EQ(snap.preview_bytes, complete);
  snap.subscribed = true;
  const auto full_lines = DecodePayloadPreviewLines(snap);
  std::string full_joined;
  for (const auto& l : full_lines) full_joined += l + "\n";
  EXPECT_NE(full_joined.find("Sampled Zenoh preview"), std::string::npos)
      << full_joined;
  EXPECT_NE(full_joined.find("approximate"), std::string::npos) << full_joined;
}

class CountingRpcBackendForMonitor : public transport::ITransportBackend {
 public:
  std::string Name() const override { return "counting_rpc_monitor"; }
  bool Init(const std::string&) override { return true; }
  void Shutdown() override {}
  bool Publish(const std::string&, const void*, size_t,
               const transport::MessageInfo&) override {
    return true;
  }
  bool Subscribe(const std::string&, transport::RawMessageCallback) override {
    return true;
  }
  void Unsubscribe(const std::string&) override {}
  bool SupportsRpc() const override { return true; }
  bool CallService(const std::string&, const void*, size_t, uint64_t,
                   std::string*) override {
    call_count_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
  size_t CallCount() const {
    return call_count_.load(std::memory_order_relaxed);
  }

 private:
  std::atomic<size_t> call_count_{0};
};

std::string MonitorPodWireMagicHexBytes() {
  message::PodWireHeader hdr{};
  hdr.magic = message::kPodWireMagic;
  const auto* bytes = reinterpret_cast<const uint8_t*>(&hdr);
  std::string out;
  char hex[4];
  for (size_t i = 0; i < sizeof(hdr.magic); ++i) {
    if (i != 0) out += ' ';
    std::snprintf(hex, sizeof(hex), "%02x", static_cast<unsigned>(bytes[i]));
    out += hex;
  }
  return out;
}

TEST(CyberV11MonitorTest, ExternalMemoryPreviewPaddingTruncationUnified) {
  namespace mp = transport::monitor_preview;
  auto* reg = message::PodSchemaRegistry::Instance();
  reg->ClearForTest();

  message::ExternalMemoryDescriptor d{};
  d.kind = static_cast<uint32_t>(message::ExternalMemoryKind::kDmaBufFd);
  d.format = static_cast<uint32_t>(message::PixelOrTensorFormat::kNv12);
  d.width = 1920;
  d.height = 1080;
  d.num_planes = 1;
  d.byte_size = 3110400;
  d.fd_token = 999;
  d.producer_pid = 123;
  d.plane_offsets[0] = 0;
  d.plane_strides[0] = 1920;

  alignas(64) uint8_t wire_buf[message::PodWireAllocSize<
      message::ExternalMemoryDescriptor>()] = {};
  ASSERT_EQ(sizeof(wire_buf), 287u);
  ASSERT_TRUE(message::WritePodInBuffer<message::ExternalMemoryDescriptor>(
      wire_buf, sizeof(wire_buf), d));
  std::string wire(reinterpret_cast<const char*>(wire_buf), sizeof(wire_buf));
  message::PodWireHeader hdr{};
  std::memcpy(&hdr, wire.data(), sizeof(hdr));
  EXPECT_EQ(hdr.payload_offset, 64u);
  EXPECT_EQ(hdr.payload_size, 192u);
  ASSERT_EQ(hdr.payload_offset + hdr.payload_size, 256u);

  MonitorConfig cfg;
  cfg.zenoh_preview = true;
  cfg.sample_interval_ms = 10;
  V11MonitorEngine engine(cfg);
  ChannelSnapshot snap;

  // 287-byte frame truncated to 256 bytes still contains the full 192-byte
  // descriptor payload; only trailing alignment padding is missing.
  const std::string prefix256 = wire.substr(0, 256);
  const std::string prefix255 = wire.substr(0, 255);
  engine.InjectPreviewEnvelopeForTest(
      "/ext/pad256", mp::Encode(wire.size(), 1ULL, wire.size(), prefix256));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/pad256", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kExternalMemory);
  EXPECT_TRUE(snap.preview_truncated);
  EXPECT_EQ(snap.preview_orig_size, wire.size());
  EXPECT_EQ(snap.preview_bytes.size(), 256u);
  snap.subscribed = true;
  auto lines = DecodePayloadPreviewLines(snap);
  std::string joined;
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;
  EXPECT_NE(joined.find("DMA_BUF_FD"), std::string::npos) << joined;
  EXPECT_NE(joined.find("1920 x 1080"), std::string::npos) << joined;
  EXPECT_NE(joined.find("truncated"), std::string::npos) << joined;

  message::ExternalMemoryDescriptor decoded_desc{};
  EXPECT_TRUE(
      TryDecodeExternalMemoryDescriptor(prefix256, &decoded_desc));
  EXPECT_EQ(decoded_desc.width, 1920u);
  decoded_desc = message::ExternalMemoryDescriptor{};
  EXPECT_FALSE(
      TryDecodeExternalMemoryDescriptor(prefix255, &decoded_desc));

  // 255 bytes cuts into the descriptor payload -> must fail special decode.
  engine.InjectPreviewEnvelopeForTest(
      "/ext/pad255", mp::Encode(wire.size(), 1ULL, wire.size(), prefix255));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/pad255", &snap));
  EXPECT_NE(snap.payload_kind, PayloadKind::kExternalMemory);
  EXPECT_TRUE(snap.preview_truncated);
  snap.subscribed = true;
  lines = DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_EQ(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;

  // With the descriptor schema registered, 256 still uses the specialized
  // summary while 255 stays on the normal (truncated) POD path.
  const auto ext_schema =
      message::BuildPodSchemaDesc<message::ExternalMemoryDescriptor>();
  ASSERT_TRUE(reg->Register(ext_schema, false));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/pad256", &snap));
  snap.subscribed = true;
  lines = DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/pad255", &snap));
  snap.subscribed = true;
  lines = DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_EQ(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;

  // Bad nonzero layout fingerprint must be refused as a conflict.
  std::string bad_wire = wire;
  message::PodWireHeader bad_hdr = hdr;
  bad_hdr.reserved ^= 0x55ULL;
  ASSERT_NE(bad_hdr.reserved, 0u);
  ASSERT_NE(bad_hdr.reserved, hdr.reserved);
  std::memcpy(bad_wire.data(), &bad_hdr, sizeof(bad_hdr));
  engine.InjectPreviewEnvelopeForTest(
      "/ext/badfp",
      mp::Encode(bad_wire.size(), 1ULL, bad_wire.size(),
                 bad_wire.substr(0, 256)));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/badfp", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);
  EXPECT_EQ(snap.pod_layout_hash, bad_hdr.reserved);
  snap.subscribed = true;
  lines = DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("POD LAYOUT CONFLICT"), std::string::npos) << joined;
  EXPECT_EQ(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;

  // Full framed frame decodes without a truncation marker.
  engine.InjectPreviewEnvelopeForTest(
      "/ext/full", mp::Encode(wire.size(), 1ULL, wire.size(), wire));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/full", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kExternalMemory);
  EXPECT_FALSE(snap.preview_truncated);
  snap.subscribed = true;
  lines = DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;
  EXPECT_EQ(joined.find("truncated"), std::string::npos) << joined;

  // Headerless raw descriptor requires the complete 192-byte frame: a larger
  // raw frame or a 192-byte capped preview must not masquerade as a descriptor.
  const std::string raw_desc(reinterpret_cast<const char*>(&d), sizeof(d));
  const std::string raw_trailing = raw_desc + std::string(64, 'X');
  engine.InjectPreviewEnvelopeForTest(
      "/ext/raw_trailing",
      mp::Encode(raw_trailing.size(), 1ULL, raw_trailing.size(),
                 raw_trailing));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/raw_trailing", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPodOrBinary);
  snap.subscribed = true;
  lines = DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_EQ(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;

  const std::string raw_long = raw_desc + std::string(108, 'Y');
  engine.InjectPreviewEnvelopeForTest(
      "/ext/raw_capped",
      mp::Encode(raw_long.size(), 1ULL, raw_long.size(), raw_desc));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/raw_capped", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPodOrBinary);
  EXPECT_TRUE(snap.preview_truncated);
  snap.subscribed = true;
  lines = DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_EQ(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;

  engine.InjectPreviewEnvelopeForTest(
      "/ext/raw_full",
      mp::Encode(raw_desc.size(), 1ULL, raw_desc.size(), raw_desc));
  ASSERT_TRUE(engine.BuildChannelDetail("/ext/raw_full", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kExternalMemory);
  EXPECT_FALSE(snap.preview_truncated);
  snap.subscribed = true;
  lines = DecodePayloadPreviewLines(snap);
  joined.clear();
  for (const auto& l : lines) joined += l + "\n";
  EXPECT_NE(joined.find("ExternalMemoryDescriptor (192 B zero-copy handle):"),
            std::string::npos)
      << joined;

  engine.Shutdown();
  reg->ClearForTest();
}

TEST(CyberV11MonitorTest, OpaquePodSkipsOldSchemaAndRpcButKeepsLegacyZero) {
  auto* reg = message::PodSchemaRegistry::Instance();
  reg->ClearForTest();

  using OpaqueTraits = message::PodMessageTraits<
      apollo::cyber::tools::MonitorOpaquePod>;
  ASSERT_EQ(OpaqueTraits::kLayoutHash, 0u);

  // Simulate an old reflected schema already registered for the same
  // type_hash/version/size (legacy reserved == 0 frames previously matched it).
  message::PodSchemaDesc old_schema;
  old_schema.name = "LegacyOpaqueView";
  old_schema.version = OpaqueTraits::kVersion;
  old_schema.type_hash = OpaqueTraits::kTypeHash;
  old_schema.size = sizeof(apollo::cyber::tools::MonitorOpaquePod);
  old_schema.align = alignof(apollo::cyber::tools::MonitorOpaquePod);
  message::PodFieldDesc tag_field;
  tag_field.name = "legacy_tag";
  tag_field.type = message::PodFieldType::kUInt32;
  tag_field.type_name = "uint32";
  tag_field.offset = 0;
  tag_field.size = 4;
  tag_field.elem_size = 4;
  tag_field.align = 4;
  message::PodFieldDesc value_field = tag_field;
  value_field.name = "legacy_value";
  value_field.offset = 4;
  old_schema.fields = {tag_field, value_field};
  old_schema.layout_hash = message::ComputePodSchemaLayoutHash(old_schema);
  ASSERT_NE(old_schema.layout_hash, 0u);
  ASSERT_NE(old_schema.layout_hash, message::kPodOpaqueLayoutHash);
  ASSERT_TRUE(reg->Register(old_schema, false));

  apollo::cyber::tools::MonitorOpaquePod sample{0x11223344u, 0x55667788u};
  std::string wire(message::PodWireAllocSize<
                       apollo::cyber::tools::MonitorOpaquePod>(),
                   '\0');
  ASSERT_TRUE(message::WritePodInBuffer<
              apollo::cyber::tools::MonitorOpaquePod>(
      reinterpret_cast<uint8_t*>(wire.data()), wire.size(), sample));
  message::PodWireHeader hdr{};
  std::memcpy(&hdr, wire.data(), sizeof(hdr));
  ASSERT_EQ(hdr.type_hash, OpaqueTraits::kTypeHash);
  ASSERT_EQ(hdr.reserved, message::kPodOpaqueLayoutHash);

  auto rpc_be = std::make_shared<CountingRpcBackendForMonitor>();
  V11MonitorEngine engine;
  engine.SetSchemaRpcBackend(rpc_be);
  engine.InjectMessageForTest("/pod/opaque", wire);

  ChannelSnapshot snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/pod/opaque", &snap));
  EXPECT_EQ(snap.payload_kind, PayloadKind::kPod);
  EXPECT_EQ(snap.pod_type_hash, OpaqueTraits::kTypeHash);
  EXPECT_EQ(snap.pod_layout_hash, message::kPodOpaqueLayoutHash);
  EXPECT_TRUE(snap.message_type.empty());
  EXPECT_FALSE(engine.IsPodSchemaPending(OpaqueTraits::kTypeHash,
                                         message::kPodOpaqueLayoutHash));
  EXPECT_FALSE(engine.RequestPodSchemaAsync(OpaqueTraits::kTypeHash,
                                            message::kPodOpaqueLayoutHash, 1,
                                            sizeof(sample)));

  const auto ov = engine.BuildOverviewSnapshot("", ChannelSortMode::kName);
  ASSERT_EQ(ov.channels.size(), 1u);
  EXPECT_TRUE(ov.channels[0].message_type.empty());

  snap.subscribed = true;
  const auto lines = DecodePayloadPreviewLines(snap);
  std::string joined;
  for (const auto& l : lines) joined += l + "\n";
  std::string lower = joined;
  for (char& c : lower) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  EXPECT_NE(joined.find("OPAQUE"), std::string::npos) << joined;
  EXPECT_NE(lower.find("opaque"), std::string::npos) << joined;
  EXPECT_NE(joined.find(MonitorPodWireMagicHexBytes()), std::string::npos)
      << joined;
  EXPECT_NE(joined.find("44 33 22 11"), std::string::npos) << joined;
  EXPECT_EQ(joined.find("LegacyOpaqueView"), std::string::npos) << joined;
  EXPECT_EQ(joined.find("legacy_tag"), std::string::npos) << joined;

  message::DecodedPodMessage decoded;
  engine.DecodePodDetail(snap, message::PodDecodeOptions{}, &decoded);
  EXPECT_EQ(decoded.status, message::PodDecodeStatus::kSchemaNotFound)
      << decoded.status_detail;
  EXPECT_EQ(decoded.layout_hash, message::kPodOpaqueLayoutHash);
  EXPECT_TRUE(decoded.rows.empty());
  EXPECT_TRUE(decoded.current_values.empty());
  EXPECT_NE(decoded.status_detail.find("OPAQUE"), std::string::npos)
      << decoded.status_detail;
  std::this_thread::sleep_for(std::chrono::milliseconds(80));
  EXPECT_EQ(rpc_be->CallCount(), 0u);

  // Legacy reserved == 0 frames keep the previous schema cache behavior.
  std::string legacy_wire = wire;
  message::PodWireHeader legacy_hdr = hdr;
  legacy_hdr.reserved = 0;
  std::memcpy(legacy_wire.data(), &legacy_hdr, sizeof(legacy_hdr));
  engine.InjectMessageForTest("/pod/legacy_zero", legacy_wire);
  ChannelSnapshot legacy_snap;
  ASSERT_TRUE(engine.BuildChannelDetail("/pod/legacy_zero", &legacy_snap));
  EXPECT_EQ(legacy_snap.payload_kind, PayloadKind::kPod);
  EXPECT_EQ(legacy_snap.pod_layout_hash, 0u);
  EXPECT_EQ(legacy_snap.message_type, "LegacyOpaqueView");
  legacy_snap.subscribed = true;
  auto legacy_lines = DecodePayloadPreviewLines(legacy_snap);
  joined.clear();
  for (const auto& l : legacy_lines) joined += l + "\n";
  EXPECT_EQ(joined.find("OPAQUE"), std::string::npos) << joined;

  message::DecodedPodMessage legacy_decoded;
  engine.DecodePodDetail(legacy_snap, message::PodDecodeOptions{},
                         &legacy_decoded);
  EXPECT_EQ(legacy_decoded.status, message::PodDecodeStatus::kOk)
      << legacy_decoded.status_detail;
  EXPECT_FALSE(legacy_decoded.layout_verified);
  EXPECT_EQ(legacy_decoded.current_values.count("legacy_tag"), 1u);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  EXPECT_EQ(rpc_be->CallCount(), 0u);

  engine.Shutdown();
  reg->ClearForTest();
}

}  // namespace
}  // namespace tools
}  // namespace cyber
}  // namespace apollo
