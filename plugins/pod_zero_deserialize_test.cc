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
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "cyber/common/global_data.h"
#include "cyber/message/pod_traits.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/transport/backend/transport_backend.h"

struct TestImuPod {
  uint64_t timestamp_ns;
  uint32_t seq;
  uint32_t flags;
  double ax;
  double ay;
  double az;
  double gx;
  double gy;
  double gz;
};

struct TestImuPodV2 {
  uint64_t timestamp_ns;
  uint32_t seq;
  uint32_t flags;
  double ax;
  double ay;
  double az;
  double gx;
  double gy;
  double gz;
};

struct alignas(64) CacheLineControlPod {
  uint64_t seq;
  double steering_rad;
  double throttle;
  double brake;
  uint8_t payload[128];
};

struct alignas(64) LargeHeapFallbackPod {
  uint64_t seq;
  uint8_t payload[8192];
};

// Same size/alignment/version but different layout: the anonymous union makes
// OpaqueWiredPod non-reflectable while ReflectiveWiredPod has a layout hash.
struct alignas(8) ReflectiveWiredPod {
  uint8_t status;
  uint8_t speed;
  uint8_t mode;
};

struct alignas(8) OpaqueWiredPod {
  uint8_t status;
  union {
    uint8_t speed;
    uint16_t raw;
  };
  uint8_t mode;
};

namespace ns_a {
struct SameNamePod {
  uint64_t v;
};
}  // namespace ns_a

namespace ns_b {
struct SameNamePod {
  uint64_t v;
};
}  // namespace ns_b

CYBER_DEFINE_POD_MESSAGE(TestImuPod, 1)
CYBER_DEFINE_POD_MESSAGE(TestImuPodV2, 2)
CYBER_DEFINE_POD_MESSAGE(CacheLineControlPod, 1)
CYBER_DEFINE_POD_MESSAGE(LargeHeapFallbackPod, 1)
CYBER_DEFINE_POD_MESSAGE(ReflectiveWiredPod, 1)
CYBER_DEFINE_POD_MESSAGE(OpaqueWiredPod, 1)
CYBER_DEFINE_POD_MESSAGE(ns_a::SameNamePod, 1)
CYBER_DEFINE_POD_MESSAGE(ns_b::SameNamePod, 1)

namespace apollo {
namespace cyber {
namespace {

proto::RoleAttributes MakeAttr(const std::string& node_name,
                               const std::string& channel_name) {
  proto::RoleAttributes attr;
  attr.set_node_name(node_name);
  attr.set_channel_name(channel_name);
  attr.set_channel_id(common::GlobalData::RegisterChannel(channel_name));
  attr.mutable_qos_profile()->set_depth(64);
  return attr;
}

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

bool WriteByte(int fd, char c) {
  ssize_t rc = -1;
  do {
    rc = write(fd, &c, 1);
  } while (rc < 0 && errno == EINTR);
  return rc == 1;
}

bool ReadByte(int fd, char* out) {
  ssize_t rc = -1;
  do {
    rc = read(fd, out, 1);
  } while (rc < 0 && errno == EINTR);
  return rc == 1;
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

pid_t WaitPidNoIntr(pid_t pid, int* st) {
  pid_t rc = -1;
  do {
    rc = waitpid(pid, st, 0);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

class ScopedChild {
 public:
  ScopedChild() = default;
  ScopedChild(const ScopedChild&) = delete;
  ScopedChild& operator=(const ScopedChild&) = delete;
  ~ScopedChild() { KillAndReap(); }

  void Set(pid_t pid) { pid_ = pid; }
  bool Reap(int* st) {
    if (pid_ <= 0) return false;
    const pid_t rc = WaitPidNoIntr(pid_, st);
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

class PodZeroDeserializeTest : public ::testing::Test {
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

// Must run first while process is single-threaded (POSIX fork() safety).
#if defined(CYBER_ICEORYX2_PLUGIN_PATH) && defined(CYBER_TEST_NATIVE_ICEORYX2)
TEST_F(PodZeroDeserializeTest, CrossProcessIceoryx2ZeroDeserializePod) {
  const std::string ch =
      "/pod/xproc_" + std::to_string(static_cast<long>(getpid()));

  int start_raw[2] = {-1, -1};
  int done_raw[2] = {-1, -1};
  ASSERT_EQ(pipe(start_raw), 0);
  ScopedFd start_r(start_raw[0]);
  ScopedFd start_w(start_raw[1]);
  ASSERT_EQ(pipe(done_raw), 0);
  ScopedFd done_r(done_raw[0]);
  ScopedFd done_w(done_raw[1]);

  ScopedChild child;
  const pid_t pid = fork();
  ASSERT_GE(pid, 0);
  if (pid == 0) {
    start_w.Reset();
    done_w.Reset();

    // Wait for parent subscriber to finish Init() before streaming.
    char go = 0;
    if (!ReadByte(start_r.get(), &go) || go != 'G') _exit(9);
    start_r.Reset();

    auto* reg = transport::TransportRegistry::Instance();
    std::string name;
    if (!reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &name)) _exit(10);
    auto iox = reg->GetBackend("iceoryx2");
    if (!iox || !iox->Init("shm_hint=4096;buffer_size=32;wait_ms=2;spin_us=50")) {
      _exit(11);
    }
    auto* router = transport::HybridTransportRouter::Global();
    router->ClearRoutes();
    router->AddRoute("/pod/", "iceoryx2");

    auto writer = std::make_shared<Writer<CacheLineControlPod>>(
        MakeAttr("pod_xproc_pub", ch));
    if (!writer->Init()) _exit(12);

    // Stream continuously until parent signals done (or 5s safety cap) so slow
    // 2-vCPU CI runners never miss frames during discovery.
    for (uint64_t i = 1; i <= 2500; ++i) {
      auto loan = writer->LoanPod();
      if (!loan.valid() || !loan.is_zero_copy()) _exit(14);
      loan->seq = i;
      loan->steering_rad = 0.01 * static_cast<double>(i);
      loan->throttle = 0.5;
      loan->brake = 0.0;
      std::memset(loan->payload, static_cast<int>(i & 0xFFu),
                  sizeof(loan->payload));
      if (!writer->WriteLoaned(std::move(loan))) _exit(15);
      if (i >= 20 && PollReadable(done_r.get(), 2)) {
        break;
      }
    }

    done_r.Reset();
    writer->Shutdown();
    reg->UnloadAllPlugins();
    _exit(0);
  }
  child.Set(pid);

  start_r.Reset();
  done_r.Reset();

  auto* reg = transport::TransportRegistry::Instance();
  std::string name;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &name));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=32;wait_ms=2;spin_us=50"));
  transport::HybridTransportRouter::Global()->AddRoute("/pod/", "iceoryx2");

  std::atomic<int> rx_count{0};
  std::atomic<int> bad_frames{0};
  auto reader = std::make_shared<Reader<CacheLineControlPod>>(
      MakeAttr("pod_xproc_sub", ch), kPodView,
      [&](const CacheLineControlPod& view) {
        if ((reinterpret_cast<uintptr_t>(&view) % alignof(CacheLineControlPod)) !=
            0) {
          bad_frames.fetch_add(1, std::memory_order_relaxed);
          return;
        }
        const uint8_t expect = static_cast<uint8_t>(view.seq & 0xFFu);
        if (view.seq == 0 || view.throttle != 0.5 || view.payload[0] != expect ||
            view.payload[127] != expect) {
          bad_frames.fetch_add(1, std::memory_order_relaxed);
          return;
        }
        rx_count.fetch_add(1, std::memory_order_release);
      });
  ASSERT_TRUE(reader->Init());

  // Release child now that parent subscriber is live.
  ASSERT_TRUE(WriteByte(start_w.get(), 'G'));
  start_w.Reset();

  for (int i = 0; i < 800 && rx_count.load(std::memory_order_acquire) < 20;
       ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }

  (void)WriteByte(done_w.get(), 'D');
  done_w.Reset();

  int st = 0;
  ASSERT_TRUE(child.Reap(&st));
  EXPECT_TRUE(WIFEXITED(st) && WEXITSTATUS(st) == 0);
  EXPECT_GE(rx_count.load(std::memory_order_acquire), 20);
  EXPECT_EQ(bad_frames.load(std::memory_order_acquire), 0);
  EXPECT_TRUE(reader->HasReceived());
  EXPECT_GE(reader->GetDelaySec(), 0.0);
  reader->Shutdown();
}
#endif

TEST_F(PodZeroDeserializeTest, WireFormatAlignmentAndSchemaRejection) {
  static_assert(message::IsPodMessageV<TestImuPod>);
  static_assert(message::IsPodMessageV<CacheLineControlPod>);
  static_assert(message::IsPodMessageV<LargeHeapFallbackPod>);
  static_assert(!message::IsPodMessageV<std::string>);
  static_assert(message::PodMessageTraits<TestImuPod>::kTypeHash !=
                message::PodMessageTraits<TestImuPodV2>::kTypeHash);
  static_assert(message::PodMessageTraits<ns_a::SameNamePod>::kTypeHash !=
                message::PodMessageTraits<ns_b::SameNamePod>::kTypeHash);

  // 1. Valid round-trip with 64-byte alignment requirement.
  std::vector<uint8_t> raw(message::PodWireAllocSize<CacheLineControlPod>());
  auto* dst =
      message::InitPodInBuffer<CacheLineControlPod>(raw.data(), raw.size());
  ASSERT_NE(dst, nullptr);
  EXPECT_EQ(reinterpret_cast<uintptr_t>(dst) % 64u, 0u);
  dst->seq = 42;
  dst->steering_rad = 0.25;
  dst->payload[127] = 0xAB;

  bool invoked = false;
  bool was_zero_copy = false;
  ASSERT_TRUE(message::DispatchPodView<CacheLineControlPod>(
      raw.data(), raw.size(), [&](const CacheLineControlPod& v, bool zc) {
        invoked = true;
        was_zero_copy = zc;
        EXPECT_EQ(reinterpret_cast<uintptr_t>(&v) % 64u, 0u);
        EXPECT_EQ(v.seq, 42u);
        EXPECT_DOUBLE_EQ(v.steering_rad, 0.25);
        EXPECT_EQ(v.payload[127], 0xAB);
      }));
  EXPECT_TRUE(invoked);
  EXPECT_TRUE(was_zero_copy);

  // 2. Unaligned network receive buffer fallback (stack path <= 4 KiB).
  std::vector<uint8_t> shifted(raw.size() + 1, 0);
  std::memcpy(shifted.data() + 1, raw.data(), raw.size());
  invoked = false;
  was_zero_copy = true;
  ASSERT_TRUE(message::DispatchPodView<CacheLineControlPod>(
      shifted.data() + 1, raw.size(),
      [&](const CacheLineControlPod& v, bool zc) {
        invoked = true;
        was_zero_copy = zc;
        EXPECT_EQ(reinterpret_cast<uintptr_t>(&v) % 64u, 0u);
        EXPECT_EQ(v.seq, 42u);
        EXPECT_EQ(v.payload[127], 0xAB);
      }));
  EXPECT_TRUE(invoked);
  EXPECT_FALSE(was_zero_copy);

  // 3. Large >4 KiB unaligned fallback (heap path, no stack overflow).
  std::vector<uint8_t> large_raw(
      message::PodWireAllocSize<LargeHeapFallbackPod>());
  LargeHeapFallbackPod large_in{};
  large_in.seq = 99;
  large_in.payload[8191] = 0xCD;
  ASSERT_TRUE(message::WritePodInBuffer(large_raw.data(), large_raw.size(),
                                        large_in));
  std::vector<uint8_t> large_shifted(large_raw.size() + 1, 0);
  std::memcpy(large_shifted.data() + 1, large_raw.data(), large_raw.size());
  invoked = false;
  ASSERT_TRUE(message::DispatchPodView<LargeHeapFallbackPod>(
      large_shifted.data() + 1, large_raw.size(),
      [&](const LargeHeapFallbackPod& v, bool zc) {
        invoked = true;
        EXPECT_FALSE(zc);
        EXPECT_EQ(reinterpret_cast<uintptr_t>(&v) % 64u, 0u);
        EXPECT_EQ(v.seq, 99u);
        EXPECT_EQ(v.payload[8191], 0xCD);
      }));
  EXPECT_TRUE(invoked);

  // 4. Schema mismatch rejection (TestImuPodV2 buffer decoded as TestImuPod).
  std::vector<uint8_t> imu_v2(message::PodWireAllocSize<TestImuPodV2>());
  ASSERT_NE(message::InitPodInBuffer<TestImuPodV2>(imu_v2.data(), imu_v2.size()),
            nullptr);
  EXPECT_FALSE(message::DispatchPodView<TestImuPod>(
      imu_v2.data(), imu_v2.size(), [](const TestImuPod&, bool) {
        FAIL() << "mismatched schema must not invoke callback";
      }));

  // 5. Full header-corruption matrix: truncated, bad magic, bad flags,
  // bad payload_offset (< sizeof(Header) and OOB), bad payload_size.
  auto noop = [](const CacheLineControlPod&, bool) {
    FAIL() << "corrupted header must not invoke callback";
  };
  EXPECT_FALSE(message::DispatchPodView<CacheLineControlPod>(
      raw.data(), sizeof(message::PodWireHeader) - 1, noop));

  auto mutate_hdr = [&](auto fn) {
    auto copy = raw;
    message::PodWireHeader hdr{};
    std::memcpy(&hdr, copy.data(), sizeof(hdr));
    fn(hdr);
    std::memcpy(copy.data(), &hdr, sizeof(hdr));
    return copy;
  };
  auto bad_magic = mutate_hdr([](auto& h) { h.magic ^= 0xFFu; });
  EXPECT_FALSE(message::DispatchPodView<CacheLineControlPod>(
      bad_magic.data(), bad_magic.size(), noop));

  auto bad_flags = mutate_hdr([](auto& h) { h.flags ^= 0xFFFFu; });
  EXPECT_FALSE(message::DispatchPodView<CacheLineControlPod>(
      bad_flags.data(), bad_flags.size(), noop));

  auto bad_off_small = mutate_hdr([](auto& h) { h.payload_offset = 16; });
  EXPECT_FALSE(message::DispatchPodView<CacheLineControlPod>(
      bad_off_small.data(), bad_off_small.size(), noop));

  auto bad_off_oob = mutate_hdr([](auto& h) { h.payload_offset = 0xFFFFu; });
  EXPECT_FALSE(message::DispatchPodView<CacheLineControlPod>(
      bad_off_oob.data(), bad_off_oob.size(), noop));

  auto bad_psize = mutate_hdr([](auto& h) { h.payload_size += 1; });
  EXPECT_FALSE(message::DispatchPodView<CacheLineControlPod>(
      bad_psize.data(), bad_psize.size(), noop));
}

TEST_F(PodZeroDeserializeTest,
       OpaqueWireMarkerDispatchRejectsCrossLayoutAndKeepsLegacy) {
  static_assert(message::IsPodMessageV<ReflectiveWiredPod>);
  static_assert(message::IsPodMessageV<OpaqueWiredPod>);
  static_assert(sizeof(ReflectiveWiredPod) == sizeof(OpaqueWiredPod));
  static_assert(alignof(ReflectiveWiredPod) == alignof(OpaqueWiredPod));
  static_assert(message::PodMessageTraits<ReflectiveWiredPod>::kVersion ==
                message::PodMessageTraits<OpaqueWiredPod>::kVersion);
  ASSERT_NE(message::PodMessageTraits<ReflectiveWiredPod>::kLayoutHash, 0u);
  ASSERT_EQ(message::PodMessageTraits<OpaqueWiredPod>::kLayoutHash, 0u);

  ReflectiveWiredPod known{};
  known.status = 1;
  known.speed = 42;
  known.mode = 7;
  OpaqueWiredPod opaque{};
  opaque.status = 1;
  opaque.speed = 42;
  opaque.mode = 7;

  std::vector<uint8_t> known_buf(
      message::PodWireAllocSize<ReflectiveWiredPod>());
  std::vector<uint8_t> known_init_buf = known_buf;
  ASSERT_TRUE(message::WritePodInBuffer<ReflectiveWiredPod>(
      known_buf.data(), known_buf.size(), known));
  ASSERT_NE(message::InitPodInBuffer<ReflectiveWiredPod>(known_init_buf.data(),
                                                          known_init_buf.size()),
            nullptr);

  std::vector<uint8_t> opaque_buf(
      message::PodWireAllocSize<OpaqueWiredPod>());
  std::vector<uint8_t> opaque_init_buf = opaque_buf;
  ASSERT_TRUE(message::WritePodInBuffer<OpaqueWiredPod>(
      opaque_buf.data(), opaque_buf.size(), opaque));
  ASSERT_NE(message::InitPodInBuffer<OpaqueWiredPod>(
                opaque_init_buf.data(), opaque_init_buf.size()),
            nullptr);

  auto read_header = [](const std::vector<uint8_t>& buf) {
    message::PodWireHeader hdr{};
    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    return hdr;
  };
  EXPECT_EQ(read_header(known_buf).reserved,
            message::PodMessageTraits<ReflectiveWiredPod>::kLayoutHash);
  EXPECT_EQ(read_header(known_init_buf).reserved,
            message::PodMessageTraits<ReflectiveWiredPod>::kLayoutHash);
  EXPECT_EQ(read_header(opaque_buf).reserved,
            message::kPodOpaqueLayoutHash);
  EXPECT_EQ(read_header(opaque_init_buf).reserved,
            message::kPodOpaqueLayoutHash);

  auto mutate = [](std::vector<uint8_t> buf, auto fn) {
    message::PodWireHeader hdr{};
    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    fn(hdr);
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    return buf;
  };
  auto align_type_hash = [&](std::vector<uint8_t> buf, uint64_t type_hash) {
    return mutate(std::move(buf), [&](auto& h) { h.type_hash = type_hash; });
  };

  // Positive round-trips for both known-layout and opaque frames.
  bool invoked = false;
  ASSERT_TRUE(message::DispatchPodView<ReflectiveWiredPod>(
      known_buf.data(), known_buf.size(),
      [&](const ReflectiveWiredPod& v, bool) {
        invoked = true;
        EXPECT_EQ(v.speed, 42);
        EXPECT_EQ(v.mode, 7);
      }));
  EXPECT_TRUE(invoked);
  invoked = false;
  ASSERT_TRUE(message::DispatchPodView<ReflectiveWiredPod>(
      known_init_buf.data(), known_init_buf.size(),
      [&](const ReflectiveWiredPod& v, bool) {
        invoked = true;
        EXPECT_EQ(v.speed, 0);
      }));
  EXPECT_TRUE(invoked);

  invoked = false;
  ASSERT_TRUE(message::DispatchPodView<OpaqueWiredPod>(
      opaque_buf.data(), opaque_buf.size(),
      [&](const OpaqueWiredPod& v, bool) {
        invoked = true;
        EXPECT_EQ(v.speed, 42);
        EXPECT_EQ(v.mode, 7);
      }));
  EXPECT_TRUE(invoked);
  invoked = false;
  ASSERT_TRUE(message::DispatchPodView<OpaqueWiredPod>(
      opaque_init_buf.data(), opaque_init_buf.size(),
      [&](const OpaqueWiredPod& v, bool) {
        invoked = true;
        EXPECT_EQ(v.speed, 0);
      }));
  EXPECT_TRUE(invoked);

  // Same type name/size/alignment/version (only type_hash aligned), layout
  // differs because the anonymous union shifts speed/mode by one byte.
  auto known_as_opaque = align_type_hash(
      known_buf, message::PodMessageTraits<OpaqueWiredPod>::kTypeHash);
  EXPECT_FALSE(message::DispatchPodView<OpaqueWiredPod>(
      known_as_opaque.data(), known_as_opaque.size(),
      [](const OpaqueWiredPod&, bool) {
        FAIL() << "known layout marker must not reach opaque callback";
      }));
  auto opaque_as_known = align_type_hash(
      opaque_buf, message::PodMessageTraits<ReflectiveWiredPod>::kTypeHash);
  EXPECT_FALSE(message::DispatchPodView<ReflectiveWiredPod>(
      opaque_as_known.data(), opaque_as_known.size(),
      [](const ReflectiveWiredPod&, bool) {
        FAIL() << "opaque marker must not reach known-layout callback";
      }));

  // Legacy reserved == 0 frames stay accepted by both receiver kinds.
  auto known_legacy = mutate(known_buf, [](auto& h) { h.reserved = 0; });
  invoked = false;
  ASSERT_TRUE(message::DispatchPodView<ReflectiveWiredPod>(
      known_legacy.data(), known_legacy.size(),
      [&](const ReflectiveWiredPod& v, bool) {
        invoked = true;
        EXPECT_EQ(v.speed, 42);
        EXPECT_EQ(v.mode, 7);
      }));
  EXPECT_TRUE(invoked);
  auto opaque_legacy = mutate(opaque_buf, [](auto& h) { h.reserved = 0; });
  invoked = false;
  ASSERT_TRUE(message::DispatchPodView<OpaqueWiredPod>(
      opaque_legacy.data(), opaque_legacy.size(),
      [&](const OpaqueWiredPod& v, bool) {
        invoked = true;
        EXPECT_EQ(v.speed, 42);
        EXPECT_EQ(v.mode, 7);
      }));
  EXPECT_TRUE(invoked);

  // Reader callback paths: direct POD view and standard pointer callback.
  auto* router = transport::HybridTransportRouter::Global();
  router->AddRoute("/pod/opaque/", "local");
  auto local = transport::TransportRegistry::Instance()->GetBackend("local");
  ASSERT_NE(local, nullptr);

  std::atomic<int> opaque_count{0};
  std::atomic<int> opaque_speed{0};
  const std::string opaque_ch = "/pod/opaque/v2_schema";
  auto view_reader = std::make_shared<Reader<OpaqueWiredPod>>(
      MakeAttr("pod_opaque_view_sub", opaque_ch), kPodView,
      [&](const OpaqueWiredPod& v) {
        opaque_speed.store(v.speed, std::memory_order_relaxed);
        opaque_count.fetch_add(1, std::memory_order_release);
      });
  ASSERT_TRUE(view_reader->Init());

  auto wait_count = [](const std::atomic<int>& c, int want) {
    for (int i = 0; i < 100 && c.load(std::memory_order_acquire) < want; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  };
  ASSERT_TRUE(local->Publish(opaque_ch, known_as_opaque.data(),
                             known_as_opaque.size(),
                             transport::MessageInfo{}));
  std::this_thread::sleep_for(std::chrono::milliseconds(30));
  EXPECT_EQ(opaque_count.load(std::memory_order_acquire), 0);

  ASSERT_TRUE(local->Publish(opaque_ch, opaque_legacy.data(),
                             opaque_legacy.size(),
                             transport::MessageInfo{}));
  wait_count(opaque_count, 1);
  EXPECT_EQ(opaque_count.load(std::memory_order_acquire), 1);
  EXPECT_EQ(opaque_speed.load(std::memory_order_relaxed), 42);

  ASSERT_TRUE(local->Publish(opaque_ch, opaque_buf.data(), opaque_buf.size(),
                             transport::MessageInfo{}));
  wait_count(opaque_count, 2);
  EXPECT_EQ(opaque_count.load(std::memory_order_acquire), 2);

  std::atomic<int> known_count{0};
  std::atomic<uint8_t> known_speed{0};
  const std::string known_ch = "/pod/opaque/v1_schema";
  auto ptr_reader = std::make_shared<Reader<ReflectiveWiredPod>>(
      MakeAttr("pod_opaque_ptr_sub", known_ch),
      [&](const std::shared_ptr<ReflectiveWiredPod>& msg) {
        ASSERT_NE(msg, nullptr);
        known_speed.store(msg->speed, std::memory_order_relaxed);
        known_count.fetch_add(1, std::memory_order_release);
      });
  ASSERT_TRUE(ptr_reader->Init());

  ASSERT_TRUE(local->Publish(known_ch, opaque_as_known.data(),
                             opaque_as_known.size(),
                             transport::MessageInfo{}));
  std::this_thread::sleep_for(std::chrono::milliseconds(30));
  EXPECT_EQ(known_count.load(std::memory_order_acquire), 0);

  ASSERT_TRUE(local->Publish(known_ch, known_buf.data(), known_buf.size(),
                             transport::MessageInfo{}));
  wait_count(known_count, 1);
  EXPECT_EQ(known_count.load(std::memory_order_acquire), 1);
  EXPECT_EQ(known_speed.load(std::memory_order_relaxed), 42);

  ASSERT_TRUE(local->Publish(known_ch, known_legacy.data(),
                             known_legacy.size(), transport::MessageInfo{}));
  wait_count(known_count, 2);
  EXPECT_EQ(known_count.load(std::memory_order_acquire), 2);

  view_reader->Shutdown();
  ptr_reader->Shutdown();
  router->ClearRoutes();
}

#ifdef CYBER_ICEORYX2_PLUGIN_PATH
TEST_F(PodZeroDeserializeTest, Iceoryx2LoanPodDirectViewAndEdgeCases) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string iname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &iname));
  auto iox = reg->GetBackend("iceoryx2");
  ASSERT_NE(iox, nullptr);
  ASSERT_TRUE(iox->Init("shm_hint=4096;buffer_size=32;wait_ms=2;spin_us=50"));

  transport::HybridTransportRouter::Global()->AddRoute("/pod/iox/", "iceoryx2");
  const std::string ch =
      "/pod/iox/imu_" + std::to_string(static_cast<long>(getpid()));

  std::atomic<int> count{0};
  std::atomic<uint32_t> last_seq{0};
  auto reader = std::make_shared<Reader<TestImuPod>>(
      MakeAttr("pod_iox_sub", ch), kPodView, [&](const TestImuPod& v) {
        EXPECT_DOUBLE_EQ(v.az, 9.81);
        last_seq.store(v.seq, std::memory_order_release);
        count.fetch_add(1, std::memory_order_release);
      });
  ASSERT_TRUE(reader->Init());
  EXPECT_EQ(reader->ActiveBackendName(), "iceoryx2");
  EXPECT_FALSE(reader->HasReceived());
  EXPECT_LT(reader->GetDelaySec(), 0.0);

  // End-to-end rejection: send mismatched schema (TestImuPodV2) and corrupted
  // raw frame on the same channel; reader must ignore both and keep
  // HasReceived() == false.
  auto bad_writer =
      std::make_shared<Writer<TestImuPodV2>>(MakeAttr("pod_bad_pub", ch));
  ASSERT_TRUE(bad_writer->Init());
  auto bad_loan = bad_writer->LoanPod();
  ASSERT_TRUE(bad_loan.valid());
  ASSERT_TRUE(bad_writer->WriteLoaned(std::move(bad_loan)));
  auto raw_garbage = bad_writer->LoanRaw(16);
  ASSERT_TRUE(raw_garbage.valid());
  std::memset(raw_garbage.data(), 0xEE, 16);
  ASSERT_TRUE(bad_writer->WriteLoaned(std::move(raw_garbage)));
  bad_writer->Shutdown();
  std::this_thread::sleep_for(std::chrono::milliseconds(40));
  EXPECT_EQ(count.load(std::memory_order_acquire), 0);
  EXPECT_FALSE(reader->HasReceived());

  auto writer = std::make_shared<Writer<TestImuPod>>(MakeAttr("pod_iox_pub", ch));
  ASSERT_TRUE(writer->Init());
  EXPECT_EQ(writer->ActiveBackendName(), "iceoryx2");

  // Dropping 64 unpublished LoanedPod<T>s must never exhaust the 16-loan pool.
  for (int i = 0; i < 64; ++i) {
    auto dropped = writer->LoanPod();
    ASSERT_TRUE(dropped.valid());
  }

  // Invalid / moved-from LoanedPod must return false cleanly.
  EXPECT_FALSE(writer->WriteLoaned(message::LoanedPod<TestImuPod>{}));

  for (uint32_t i = 1; i <= 10; ++i) {
    auto loan = writer->LoanPod();
    ASSERT_TRUE(loan.valid());
#ifdef CYBER_TEST_NATIVE_ICEORYX2
    EXPECT_TRUE(loan.is_zero_copy());
#endif
    loan->timestamp_ns = 1000000ull + i;
    loan->seq = i;
    loan->az = 9.81;
    ASSERT_TRUE(writer->WriteLoaned(std::move(loan)));
    EXPECT_FALSE(loan.valid());
    EXPECT_FALSE(writer->WriteLoaned(std::move(loan)));
  }

  for (int w = 0; w < 200 && count.load(std::memory_order_acquire) < 10; ++w) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_EQ(count.load(std::memory_order_acquire), 10);
  EXPECT_EQ(last_seq.load(std::memory_order_acquire), 10u);
  EXPECT_TRUE(reader->HasReceived());
  EXPECT_GE(reader->GetDelaySec(), 0.0);
  reader->ClearData();
  EXPECT_FALSE(reader->HasReceived());

  // LoanPod() after Shutdown() must return invalid.
  writer->Shutdown();
  EXPECT_FALSE(writer->LoanPod().valid());
  reader->Shutdown();
}
#endif

#ifdef CYBER_ZENOH_PLUGIN_PATH
TEST_F(PodZeroDeserializeTest, ZenohPodAndStandardBlockerCompatibility) {
  auto* reg = transport::TransportRegistry::Instance();
  std::string zname;
  ASSERT_TRUE(reg->LoadPlugin(CYBER_ZENOH_PLUGIN_PATH, &zname));
  auto zen = reg->GetBackend("zenoh");
  ASSERT_NE(zen, nullptr);
  ASSERT_TRUE(zen->Init("mode=peer;multicast=0;shm=0"));

  transport::HybridTransportRouter::Global()->AddRoute("/pod/zen/", "zenoh");
  const std::string ch =
      "/pod/zen/ctrl_" + std::to_string(static_cast<long>(getpid()));

  std::atomic<int> count{0};
  auto reader = std::make_shared<Reader<CacheLineControlPod>>(
      MakeAttr("pod_zen_sub", ch),
      [&](const std::shared_ptr<CacheLineControlPod>& msg) {
        ASSERT_NE(msg, nullptr);
        EXPECT_DOUBLE_EQ(msg->steering_rad, -0.15);
        count.fetch_add(1, std::memory_order_release);
      });
  ASSERT_TRUE(reader->Init());
  EXPECT_EQ(reader->ActiveBackendName(), "zenoh");

  auto writer = std::make_shared<Writer<CacheLineControlPod>>(
      MakeAttr("pod_zen_pub", ch));
  ASSERT_TRUE(writer->Init());

  CacheLineControlPod pod{};
  pod.seq = 7;
  pod.steering_rad = -0.15;
  pod.throttle = 0.3;
  pod.payload[0] = 0x5A;
  ASSERT_TRUE(writer->Write(pod));

  for (int w = 0; w < 200 && count.load(std::memory_order_acquire) < 1; ++w) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  EXPECT_EQ(count.load(std::memory_order_acquire), 1);
  reader->Observe();
  auto latest = reader->GetLatestObserved();
  ASSERT_NE(latest, nullptr);
  EXPECT_EQ(latest->seq, 7u);
  EXPECT_EQ(latest->payload[0], 0x5A);

  writer->Shutdown();
  reader->Shutdown();
}
#endif

}  // namespace
}  // namespace cyber
}  // namespace apollo
