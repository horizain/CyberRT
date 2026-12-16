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
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "cyber/common/global_data.h"
#include "cyber/message/raw_message.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/proto/role_attributes.pb.h"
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
  void Reset(int new_fd = -1) {
    if (fd_ >= 0) {
      close(fd_);
    }
    fd_ = new_fd;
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

pid_t WaitPidNoIntr(pid_t pid, int* status) {
  pid_t rc = -1;
  do {
    rc = waitpid(pid, status, 0);
  } while (rc < 0 && errno == EINTR);
  return rc;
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
  explicit ScopedChild(pid_t pid) : pid_(pid) {}
  ScopedChild(const ScopedChild&) = delete;
  ScopedChild& operator=(const ScopedChild&) = delete;
  ~ScopedChild() { KillAndReap(); }

  void Set(pid_t pid) { pid_ = pid; }
  pid_t pid() const { return pid_; }

  bool Reap(int* status) {
    if (pid_ <= 0) return false;
    const pid_t rc = WaitPidNoIntr(pid_, status);
    if (rc == pid_) {
      pid_ = -1;
      return true;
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

constexpr size_t kChaosPayloadSize = 1024;

void FillChaosPayload(uint8_t* dst, char tag, uint32_t seq) {
  std::memset(dst, static_cast<int>(tag), kChaosPayloadSize);
  std::memcpy(dst + 4, &seq, sizeof(seq));
}

bool VerifyChaosPayload(const std::string& msg, char expected_tag) {
  if (msg.size() != kChaosPayloadSize) return false;
  if (msg[0] != expected_tag || msg[1] != expected_tag ||
      msg[2] != expected_tag || msg[3] != expected_tag) {
    return false;
  }
  for (size_t i = 8; i < kChaosPayloadSize; ++i) {
    if (msg[i] != expected_tag) return false;
  }
  return true;
}

proto::RoleAttributes MakeAttr(const std::string& node_name,
                               const std::string& channel_name) {
  proto::RoleAttributes attr;
  attr.set_node_name(node_name);
  attr.set_channel_name(channel_name);
  attr.set_channel_id(common::GlobalData::RegisterChannel(channel_name));
  attr.mutable_qos_profile()->set_depth(64);
  return attr;
}

class PluginChaosRecoveryTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("");
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }

  void TearDown() override {
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->SetDefaultBackend("");
    transport::TransportRegistry::Instance()->UnloadAllPlugins();
  }
};

#if defined(CYBER_ZENOH_PLUGIN_PATH) && defined(CYBER_ICEORYX2_PLUGIN_PATH)

// Verifies that when an iceoryx2 publisher process is terminated with SIGKILL
// mid-stream while holding multiple loaned SHM samples, the surviving
// subscriber does not hang or crash, and a fresh publisher process on the exact
// same channel recovers SHM slots and delivers byte-verified messages cleanly.
// Note: This test must run first (single-threaded before fork()); do not run
// with --gtest_shuffle after multi-threaded tests.
TEST_F(PluginChaosRecoveryTest, SigkillPublisherSelfHealingAndReconnection) {
  const std::string ch =
      "/chaos/sigkill_" + std::to_string(static_cast<long>(getpid()));

  int ready1_raw[2] = {-1, -1};
  int start2_raw[2] = {-1, -1};
  int stop2_raw[2] = {-1, -1};
  ASSERT_EQ(pipe(ready1_raw), 0);
  ScopedFd ready1_r(ready1_raw[0]);
  ScopedFd ready1_w(ready1_raw[1]);

  ASSERT_EQ(pipe(start2_raw), 0);
  ScopedFd start2_r(start2_raw[0]);
  ScopedFd start2_w(start2_raw[1]);

  ASSERT_EQ(pipe(stop2_raw), 0);
  ScopedFd stop2_r(stop2_raw[0]);
  ScopedFd stop2_w(stop2_raw[1]);

  ScopedChild child1;
  ScopedChild child2;

  // Fork BOTH child publishers BEFORE the parent loads any plugins or spawns
  // background threads (POSIX fork() is only safe in single-threaded state).
  const pid_t pid1 = fork();
  ASSERT_GE(pid1, 0);
  if (pid1 == 0) {
    ready1_r.Reset();
    start2_r.Reset();
    start2_w.Reset();
    stop2_r.Reset();
    stop2_w.Reset();

    auto* reg = transport::TransportRegistry::Instance();
    std::string iname;
    if (!reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname)) _exit(10);
    auto iox = reg->GetBackend("iceoryx2");
    if (!iox || !iox->Init("shm_hint=4096;buffer_size=16;wait_ms=2;spin_us=50")) {
      _exit(11);
    }
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->AddRoute("/chaos/", "iceoryx2");

    auto writer = std::make_shared<Writer<message::RawMessage>>(
        MakeAttr("chaos_child1_pub", ch));
    if (!writer->Init()) _exit(12);

    // Hold multiple active SHM loans while streaming so SIGKILL interrupts
    // live loaned slots that must be reclaimed by iceoryx2's dead-node cleanup.
    std::vector<transport::LoanedBuffer> held_loans;
    held_loans.reserve(4);
    for (int k = 0; k < 4; ++k) {
      auto loan = writer->LoanRaw(kChaosPayloadSize);
      if (!loan.valid() || loan.data() == nullptr ||
          loan.capacity() < kChaosPayloadSize) {
        _exit(14);
      }
      FillChaosPayload(loan.data(), '1', static_cast<uint32_t>(k));
      held_loans.push_back(std::move(loan));
    }

    const char ready = 'R';
    if (!WriteAll(ready1_w.get(), &ready, 1)) _exit(13);
    ready1_w.Reset();

    for (uint32_t i = 0; i < 5000; ++i) {
      auto buf = writer->LoanRaw(kChaosPayloadSize);
      if (buf.valid() && buf.data() != nullptr &&
          buf.capacity() >= kChaosPayloadSize) {
        FillChaosPayload(buf.data(), '1', i);
        buf.resize(kChaosPayloadSize);
        writer->WriteLoaned(std::move(buf));
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    _exit(0);
  }
  child1.Set(pid1);

  const pid_t pid2 = fork();
  ASSERT_GE(pid2, 0);
  if (pid2 == 0) {
    ready1_r.Reset();
    ready1_w.Reset();
    start2_w.Reset();
    stop2_w.Reset();

    char go = 0;
    const bool got_go = ReadExact(start2_r.get(), &go, 1);
    start2_r.Reset();
    if (!got_go || go != 'G') _exit(20);

    auto* reg = transport::TransportRegistry::Instance();
    std::string iname;
    if (!reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname)) _exit(21);
    auto iox = reg->GetBackend("iceoryx2");
    if (!iox || !iox->Init("shm_hint=4096;buffer_size=16;wait_ms=2;spin_us=50")) {
      _exit(22);
    }
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->AddRoute("/chaos/", "iceoryx2");

    auto writer = std::make_shared<Writer<message::RawMessage>>(
        MakeAttr("chaos_child2_pub", ch));
    if (!writer->Init()) _exit(23);

    int ok_sent = 0;
    // Publish until Parent signals completion on stop2_r (or 10s safety cap).
    for (uint32_t i = 0; i < 2000; ++i) {
      auto buf = writer->LoanRaw(kChaosPayloadSize);
      if (buf.valid() && buf.data() != nullptr &&
          buf.capacity() >= kChaosPayloadSize) {
        FillChaosPayload(buf.data(), '2', i);
        buf.resize(kChaosPayloadSize);
        if (writer->WriteLoaned(std::move(buf))) {
          ++ok_sent;
        }
      }
      if (ok_sent >= 20 && PollReadable(stop2_r.get(), 0)) {
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    stop2_r.Reset();
    writer->Shutdown();
    reg->UnloadAllPlugins();
    _exit(ok_sent >= 20 ? 0 : 24);
  }
  child2.Set(pid2);

  // Parent process closes child-side FDs.
  ready1_w.Reset();
  start2_r.Reset();
  stop2_r.Reset();

  auto* reg = transport::TransportRegistry::Instance();
  std::string iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=16;wait_ms=2;spin_us=50"));

  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/chaos/", "iceoryx2");

  struct RxCounters {
    std::atomic<int> child1{0};
    std::atomic<int> child2{0};
    std::atomic<int> corrupted{0};
  };
  auto rx = std::make_shared<RxCounters>();
  auto reader = std::make_shared<Reader<message::RawMessage>>(
      MakeAttr("chaos_parent_sub", ch),
      [rx](const std::shared_ptr<message::RawMessage>& msg) {
        if (!msg || msg->message.empty()) {
          rx->corrupted.fetch_add(1, std::memory_order_release);
          return;
        }
        if (msg->message[0] == '1') {
          if (VerifyChaosPayload(msg->message, '1')) {
            rx->child1.fetch_add(1, std::memory_order_release);
          } else {
            rx->corrupted.fetch_add(1, std::memory_order_release);
          }
        } else if (msg->message[0] == '2') {
          if (VerifyChaosPayload(msg->message, '2')) {
            rx->child2.fetch_add(1, std::memory_order_release);
          } else {
            rx->corrupted.fetch_add(1, std::memory_order_release);
          }
        } else {
          rx->corrupted.fetch_add(1, std::memory_order_release);
        }
      });
  ASSERT_TRUE(reader->Init());
  ScopeGuard stop_reader{[&]() { reader->Shutdown(); }};

  // Wait for Child 1 to initialize, hold 4 active loans, and start streaming.
  char ready = 0;
  ASSERT_TRUE(ReadExact(ready1_r.get(), &ready, 1));
  ASSERT_EQ(ready, 'R');
  ready1_r.Reset();

#ifdef CYBER_TEST_NATIVE_ICEORYX2
  // Native iceoryx2: verify cross-process frames arrive from Child 1 first.
  for (int i = 0; i < 500 && rx->child1.load(std::memory_order_acquire) < 5;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_GE(rx->child1.load(std::memory_order_acquire), 5);
#else
  std::this_thread::sleep_for(std::chrono::milliseconds(30));
#endif

  // Hard-kill Child 1 mid-stream with SIGKILL while it holds 4 loaned slots.
  ASSERT_EQ(kill(child1.pid(), SIGKILL), 0);
  int st1 = 0;
  ASSERT_TRUE(child1.Reap(&st1));
  EXPECT_TRUE(WIFSIGNALED(st1) && WTERMSIG(st1) == SIGKILL);

  // Signal Child 2 to start publishing on the exact same channel.
  const char go = 'G';
  ASSERT_TRUE(WriteAll(start2_w.get(), &go, 1));
  start2_w.Reset();

#ifdef CYBER_TEST_NATIVE_ICEORYX2
  for (int i = 0; i < 800 && rx->child2.load(std::memory_order_acquire) < 10;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_GE(rx->child2.load(std::memory_order_acquire), 10);
#else
  // In pure C++20 in-process shim mode, verify parent subscriber remains healthy
  // after child SIGKILL by publishing from a fresh local Writer on the same
  // channel.
  auto local_w = std::make_shared<Writer<message::RawMessage>>(
      MakeAttr("chaos_local_recovery_pub", ch));
  ASSERT_TRUE(local_w->Init());
  for (uint32_t i = 0; i < 20; ++i) {
    auto buf = local_w->LoanRaw(kChaosPayloadSize);
    ASSERT_TRUE(buf.valid());
    ASSERT_NE(buf.data(), nullptr);
    ASSERT_GE(buf.capacity(), kChaosPayloadSize);
    FillChaosPayload(buf.data(), '2', i);
    buf.resize(kChaosPayloadSize);
    ASSERT_TRUE(local_w->WriteLoaned(std::move(buf)));
  }
  for (int i = 0; i < 200 && rx->child2.load(std::memory_order_acquire) < 10;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_GE(rx->child2.load(std::memory_order_acquire), 10);
  local_w->Shutdown();
#endif

  // Signal Child 2 to shut down cleanly now that Parent has verified recovery.
  const char stop = 'S';
  (void)WriteAll(stop2_w.get(), &stop, 1);
  stop2_w.Reset();

  int st2 = 0;
  ASSERT_TRUE(child2.Reap(&st2));
  EXPECT_TRUE(WIFEXITED(st2) && WEXITSTATUS(st2) == 0);
  EXPECT_EQ(rx->corrupted.load(std::memory_order_acquire), 0);
}

// Soak test: 15 consecutive LoadPlugin -> Init -> HybridRoute -> Pub/Sub ->
// Shutdown -> UnloadAllPlugins cycles with zero leaks or deadlocks.
TEST_F(PluginChaosRecoveryTest, RepeatedInitShutdownSoakAndChurn) {
  auto* reg = transport::TransportRegistry::Instance();
  auto* router = transport::HybridTransportRouter::Global();
  const std::string pid_tag = std::to_string(static_cast<long>(getpid()));

  constexpr int kCycles = 15;
  for (int c = 0; c < kCycles; ++c) {
    std::string iname, zname;
    ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname))
        << "cycle " << c;
    ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &zname))
        << "cycle " << c;

    auto iox = reg->GetBackend("iceoryx2");
    auto zen = reg->GetBackend("zenoh");
    ASSERT_NE(iox, nullptr);
    ASSERT_NE(zen, nullptr);
    ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=16;wait_ms=2;spin_us=50"));
    ASSERT_TRUE(zen->Init("mode=peer;multicast=0;shm=0"));

    router->ClearRoutes();
    router->AddRoute("/ctrl/", "iceoryx2");
    router->AddRoute("/cloud/", "zenoh");

    std::atomic<int> iox_rx{0};
    std::atomic<int> zen_rx{0};
    const std::string ctrl_ch =
        "/ctrl/soak_" + pid_tag + "_" + std::to_string(c);
    const std::string cloud_ch =
        "/cloud/soak_" + pid_tag + "_" + std::to_string(c);

    auto ctrl_r = std::make_shared<Reader<message::RawMessage>>(
        MakeAttr("soak_ctrl_sub", ctrl_ch),
        [&](const std::shared_ptr<message::RawMessage>&) {
          iox_rx.fetch_add(1, std::memory_order_release);
        });
    auto cloud_r = std::make_shared<Reader<message::RawMessage>>(
        MakeAttr("soak_cloud_sub", cloud_ch),
        [&](const std::shared_ptr<message::RawMessage>&) {
          zen_rx.fetch_add(1, std::memory_order_release);
        });
    ASSERT_TRUE(ctrl_r->Init());
    ASSERT_TRUE(cloud_r->Init());

    auto ctrl_w = std::make_shared<Writer<message::RawMessage>>(
        MakeAttr("soak_ctrl_pub", ctrl_ch));
    auto cloud_w = std::make_shared<Writer<message::RawMessage>>(
        MakeAttr("soak_cloud_pub", cloud_ch));
    ASSERT_TRUE(ctrl_w->Init());
    ASSERT_TRUE(cloud_w->Init());

    for (int i = 0; i < 5; ++i) {
      auto buf = ctrl_w->LoanRaw(256);
      ASSERT_TRUE(buf.valid());
      ASSERT_NE(buf.data(), nullptr);
      ASSERT_GE(buf.capacity(), 256u);
      std::memset(buf.data(), i, 256);
      ASSERT_TRUE(ctrl_w->WriteLoaned(std::move(buf)));
      ASSERT_TRUE(cloud_w->Write(
          std::make_shared<message::RawMessage>(std::string(256, 'Z'))));
    }

    for (int wait = 0;
         wait < 200 && (iox_rx.load(std::memory_order_acquire) < 5 ||
                        zen_rx.load(std::memory_order_acquire) < 5);
         ++wait) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    EXPECT_EQ(iox_rx.load(), 5) << "cycle " << c;
    EXPECT_EQ(zen_rx.load(), 5) << "cycle " << c;

    ctrl_w->Shutdown();
    cloud_w->Shutdown();
    ctrl_r->Shutdown();
    cloud_r->Shutdown();
    router->ClearRoutes();
    reg->UnloadAllPlugins();
  }
}

// Stress & exhaustion test:
// 1. Explicitly exhausts all 16 max_loaned_samples on a channel, verifies the
//    17th LoanRaw() fails cleanly without crashing (guards upstream iceoryx2
//    0.10.1 loan_slice_uninit null-deref), verifies resized WriteLoaned() at
//    full loan capacity succeeds, and verifies recovery after RAII release.
// 2. Runs 4 concurrent publisher threads across 2 channels with mixed
//    WriteLoaned and intentionally dropped RAII LoanedBuffers.
TEST_F(PluginChaosRecoveryTest, ConcurrentMultiChannelLoanExhaustionAndRecovery) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=8;wait_ms=2;spin_us=50"));

  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/stress/", "iceoryx2");

  const std::string pid_tag = std::to_string(static_cast<long>(getpid()));
  const std::string ch0 = "/stress/pool0_" + pid_tag;
  const std::string ch1 = "/stress/pool1_" + pid_tag;

  std::atomic<int> rx0{0};
  std::atomic<int> rx1{0};
  auto sub0 = std::make_shared<Reader<message::RawMessage>>(
      MakeAttr("stress_sub_0", ch0),
      [&](const std::shared_ptr<message::RawMessage>&) {
        rx0.fetch_add(1, std::memory_order_release);
      });
  auto sub1 = std::make_shared<Reader<message::RawMessage>>(
      MakeAttr("stress_sub_1", ch1),
      [&](const std::shared_ptr<message::RawMessage>&) {
        rx1.fetch_add(1, std::memory_order_release);
      });
  ASSERT_TRUE(sub0->Init());
  ASSERT_TRUE(sub1->Init());

  auto writer0 = std::make_shared<Writer<message::RawMessage>>(
      MakeAttr("stress_pub_0", ch0));
  auto writer1 = std::make_shared<Writer<message::RawMessage>>(
      MakeAttr("stress_pub_1", ch1));
  ASSERT_TRUE(writer0->Init());
  ASSERT_TRUE(writer1->Init());

  // Phase 1: Deterministic loan exhaustion & resized WriteLoaned() at capacity.
  {
    std::vector<transport::LoanedBuffer> held;
    held.reserve(16);
    for (int i = 0; i < 16; ++i) {
      auto b = writer0->LoanRaw(1024);
      ASSERT_TRUE(b.valid()) << "expected loan #" << i << " to succeed";
      ASSERT_NE(b.data(), nullptr);
      ASSERT_GE(b.capacity(), 1024u);
      std::memset(b.data(), 'E', 1024);
      held.push_back(std::move(b));
    }

#ifdef CYBER_TEST_NATIVE_ICEORYX2
    // In native iceoryx2 mode (max_loaned_samples = 16), the 17th loan must
    // return an invalid buffer cleanly rather than crashing.
    auto overflow = writer0->LoanRaw(1024);
    EXPECT_FALSE(overflow.valid());

    // Shrunk WriteLoaned() while at max capacity must release its slot before
    // re-publishing via Publish() so it still succeeds.
    auto shrunk = std::move(held.back());
    held.pop_back();
    shrunk.resize(128);
    EXPECT_TRUE(writer0->WriteLoaned(std::move(shrunk)));
#endif
    // Release remaining held loans via RAII.
    held.clear();

    // Recovery: fresh loan and publish must succeed immediately.
    auto recovered = writer0->LoanRaw(1024);
    ASSERT_TRUE(recovered.valid());
    ASSERT_NE(recovered.data(), nullptr);
    std::memset(recovered.data(), 'R', 1024);
    EXPECT_TRUE(writer0->WriteLoaned(std::move(recovered)));
  }

  // Phase 2: 4 concurrent threads across 2 channels with mixed drops & publishes.
  std::atomic<int> published{0};
  std::vector<std::thread> workers;
  for (int t = 0; t < 4; ++t) {
    workers.emplace_back([&, t]() {
      auto& w = (t % 2 == 0) ? writer0 : writer1;
      for (int i = 0; i < 40; ++i) {
        auto buf = w->LoanRaw(1024);
        if (!buf.valid() || buf.data() == nullptr || buf.capacity() < 1024) {
          continue;
        }
        if ((i + t) % 4 == 0) {
          // Intentionally drop loaned buffer without publishing (RAII return).
          continue;
        }
        buf.data()[0] = static_cast<uint8_t>(t);
        if (w->WriteLoaned(std::move(buf))) {
          published.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto& th : workers) th.join();

  for (int wait = 0;
       wait < 200 && (rx0.load(std::memory_order_acquire) < 10 ||
                      rx1.load(std::memory_order_acquire) < 10);
       ++wait) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  EXPECT_GT(published.load(), 40);
  EXPECT_GT(rx0.load(std::memory_order_acquire), 0);
  EXPECT_GT(rx1.load(std::memory_order_acquire), 0);

  writer0->Shutdown();
  writer1->Shutdown();
  sub0->Shutdown();
  sub1->Shutdown();
}

#endif

}  // namespace
}  // namespace cyber
}  // namespace apollo
