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

#include <fcntl.h>
#include <gtest/gtest.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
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
#include <vector>

#include "cyber/common/global_data.h"
#include "cyber/message/external_memory_handle.h"
#include "cyber/node/reader.h"
#include "cyber/node/writer.h"
#include "cyber/proto/role_attributes.pb.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace {

using message::ExternalMemoryDescriptor;
using message::ExternalMemoryFdServer;
using message::ExternalMemoryKind;
using message::FetchExternalMemoryFd;
using message::PixelOrTensorFormat;
using message::ScopedDmaBufCpuAccess;
using message::ScopedMemoryFd;
using message::ScopedMemoryMapping;
using message::ValidateExternalMemoryDescriptor;

std::atomic<uint64_t> g_test_seq{0};

struct ScopeGuard {
  std::function<void()> fn;
  ~ScopeGuard() {
    if (fn) fn();
  }
};

class ScopedSigpipeIgnore {
 public:
  ScopedSigpipeIgnore() { prev_ = ::signal(SIGPIPE, SIG_IGN); }
  ScopedSigpipeIgnore(const ScopedSigpipeIgnore&) = delete;
  ScopedSigpipeIgnore& operator=(const ScopedSigpipeIgnore&) = delete;
  ~ScopedSigpipeIgnore() {
    if (prev_ != SIG_ERR) {
      ::signal(SIGPIPE, prev_);
    }
  }

 private:
  void (*prev_)(int) = SIG_ERR;
};

bool WriteAll(int fd, const void* buf, size_t len) {
  const auto* p = static_cast<const uint8_t*>(buf);
  size_t off = 0;
  while (off < len) {
    const ssize_t n = ::write(fd, p + off, len - off);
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
    const ssize_t n = ::read(fd, p + off, len - off);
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
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(timeout_ms);
  while (true) {
    const auto now = std::chrono::steady_clock::now();
    int rem = 0;
    if (now < deadline) {
      rem = static_cast<int>(
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
              .count());
      if (rem == 0) rem = 1;
    }
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLIN | POLLHUP;
    const int rc = ::poll(&pfd, 1, rem);
    if (rc > 0) return (pfd.revents & (POLLIN | POLLHUP)) != 0;
    if (rc < 0 && errno == EINTR) continue;
    return false;
  }
}

class ScopedChild {
 public:
  ScopedChild() = default;
  ScopedChild(const ScopedChild&) = delete;
  ScopedChild& operator=(const ScopedChild&) = delete;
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
      const pid_t rc = ::waitpid(pid_, status, WNOHANG);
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
      ::kill(pid_, SIGKILL);
      while (::waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {
      }
      pid_ = -1;
    }
  }

 private:
  pid_t pid_ = -1;
};

proto::RoleAttributes MakeAttr(const std::string& node_name,
                               const std::string& channel_name) {
  proto::RoleAttributes attr;
  attr.set_node_name(node_name);
  attr.set_channel_name(channel_name);
  attr.set_channel_id(common::GlobalData::RegisterChannel(channel_name));
  attr.mutable_qos_profile()->set_depth(16);
  return attr;
}

void ResetRouter() {
  auto* router = transport::HybridTransportRouter::Global();
  router->ClearRoutes();
  router->SetDefaultBackend("local");
  transport::TransportRegistry::Instance()->UnloadAllPlugins();
}

bool LoadIceoryx2AsDefault() {
  ResetRouter();
  auto* registry = transport::TransportRegistry::Instance();
  std::string loaded_name;
  if (!registry->LoadPlugin(CYBER_ICEORYX2_PLUGIN_PATH, &loaded_name)) {
    return false;
  }
  auto backend = registry->GetBackend(loaded_name);
  if (!backend ||
      !backend->Init("shm_hint=4096;buffer_size=32;wait_ms=2;spin_us=50")) {
    return false;
  }
  transport::HybridTransportRouter::Global()->SetDefaultBackend(loaded_name);
  return true;
}

ScopedMemoryFd CreateSizedMemfd(const char* name, size_t size_bytes) {
  const int fd = ::memfd_create(name, MFD_CLOEXEC);
  if (fd < 0) return ScopedMemoryFd();
  ScopedMemoryFd guard(fd);
  if (::ftruncate(fd, static_cast<off_t>(size_bytes)) != 0) {
    return ScopedMemoryFd();
  }
  return guard;
}

// =============================================================================
// 1. Cross-process 4 MiB Zero-Copy FD Passing (SCM_RIGHTS + mmap + DMA sync)
//    Runs first while single-threaded before any in-process threads exist.
// =============================================================================
TEST(ExternalMemoryDmaBufTest, CrossProcessMemfdScmRightsZeroCopy4MiB) {
  ScopedSigpipeIgnore sigpipe_guard;
  constexpr size_t kFrameBytes = 4u * 1024u * 1024u;
  constexpr uint64_t kToken = 0xCAFEBABE00000042ull;
  const uint64_t seq = g_test_seq.fetch_add(1, std::memory_order_relaxed);
  const std::string endpoint = "@cyber_v11_extmem_test_" +
                               std::to_string(::getpid()) + "_" +
                               std::to_string(seq);

  int ready_pipe[2] = {-1, -1};
  int stop_pipe[2] = {-1, -1};
  ASSERT_EQ(::pipe2(ready_pipe, O_CLOEXEC), 0);
  ScopedMemoryFd ready_r(ready_pipe[0]);
  ScopedMemoryFd ready_w(ready_pipe[1]);
  ASSERT_EQ(::pipe2(stop_pipe, O_CLOEXEC), 0);
  ScopedMemoryFd stop_r(stop_pipe[0]);
  ScopedMemoryFd stop_w(stop_pipe[1]);

  ScopedChild child;
  const pid_t pid = ::fork();
  ASSERT_GE(pid, 0);

  if (pid == 0) {
    ready_r.reset();
    stop_w.reset();

    ScopedMemoryFd memfd = CreateSizedMemfd("cyber_4m_frame", kFrameBytes);
    if (!memfd.valid()) _exit(10);

    ScopedMemoryMapping map =
        ScopedMemoryMapping::MapReadWrite(memfd.get(), kFrameBytes);
    if (!map.valid()) _exit(11);

    {
      ScopedDmaBufCpuAccess cpu_write(memfd.get(), DMA_BUF_SYNC_WRITE);
      if (!cpu_write.ok()) _exit(12);
      auto* words = static_cast<uint64_t*>(map.data());
      const size_t count = kFrameBytes / sizeof(uint64_t);
      for (size_t i = 0; i < count; ++i) {
        words[i] =
            0x5A00000000000000ull ^ static_cast<uint64_t>(i * 1315423911u);
      }
    }

    ExternalMemoryFdServer server;
    if (!server.Start(endpoint)) _exit(13);
    if (!server.RegisterFd(kToken, memfd.get(), kFrameBytes,
                           ExternalMemoryKind::kPosixShmFd)) {
      _exit(14);
    }

    const uint8_t ready = 1;
    if (!WriteAll(ready_w.get(), &ready, 1)) _exit(15);
    ready_w.reset();

    uint8_t stop_byte = 0;
    (void)ReadExact(stop_r.get(), &stop_byte, 1);

    server.Stop();
    _exit(0);
  }

  child.Set(pid);
  ready_w.reset();
  stop_r.reset();

  ASSERT_TRUE(PollReadable(ready_r.get(), 10000));
  uint8_t ready_byte = 0;
  if (!ReadExact(ready_r.get(), &ready_byte, 1) || ready_byte != 1u) {
    int st = 0;
    (void)child.ReapWithTimeout(&st, 3000);
    FAIL() << "Child exited early with status=" << st
           << " exit_code=" << (WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  }

  ScopedMemoryFd remote_fd;
  uint64_t remote_size = 0;
  ExternalMemoryKind remote_kind = ExternalMemoryKind::kUnknown;
  ASSERT_TRUE(FetchExternalMemoryFd(endpoint, kToken, 3000, &remote_fd,
                                    &remote_size, &remote_kind));
  ASSERT_TRUE(remote_fd.valid());
  EXPECT_EQ(remote_size, kFrameBytes);
  EXPECT_EQ(remote_kind, ExternalMemoryKind::kPosixShmFd);

  // Verify FD_CLOEXEC was set atomically via MSG_CMSG_CLOEXEC.
  const int fd_flags = ::fcntl(remote_fd.get(), F_GETFD);
  ASSERT_GE(fd_flags, 0);
  EXPECT_NE(fd_flags & FD_CLOEXEC, 0);

  uint64_t stat_size = 0;
  ASSERT_TRUE(remote_fd.SizeBytes(&stat_size));
  EXPECT_EQ(stat_size, kFrameBytes);

  // Map read-only in consumer process and verify all 4 MiB with zero copy.
  ScopedMemoryMapping rx_map =
      ScopedMemoryMapping::MapReadOnly(remote_fd.get(), kFrameBytes);
  ASSERT_TRUE(rx_map.valid());
  {
    ScopedDmaBufCpuAccess cpu_read(remote_fd.get(), DMA_BUF_SYNC_READ);
    ASSERT_TRUE(cpu_read.ok());
    const auto* words = static_cast<const uint64_t*>(rx_map.data());
    const size_t count = kFrameBytes / sizeof(uint64_t);
    for (size_t i = 0; i < count; ++i) {
      const uint64_t expected =
          0x5A00000000000000ull ^ static_cast<uint64_t>(i * 1315423911u);
      ASSERT_EQ(words[i], expected) << "Mismatch at word " << i;
    }
  }

  // Missing token must fail cleanly without leaking FDs.
  ScopedMemoryFd missing_fd;
  EXPECT_FALSE(
      FetchExternalMemoryFd(endpoint, 0xDEADBEEFull, 1000, &missing_fd));
  EXPECT_FALSE(missing_fd.valid());

  const uint8_t stop = 1;
  (void)WriteAll(stop_w.get(), &stop, 1);
  stop_w.reset();

  int status = 0;
  ASSERT_TRUE(child.ReapWithTimeout(&status, 5000));
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
}

// =============================================================================
// 2. End-to-End Cross-Process iceoryx2 LoanedPod(ExternalMemoryDescriptor) +
//    SCM_RIGHTS 4 MiB Zero-Copy Frame Delivery
// =============================================================================
TEST(ExternalMemoryDmaBufTest, CrossProcessIceoryx2PodDescriptorAndMemfd) {
#ifndef CYBER_TEST_NATIVE_ICEORYX2
  GTEST_SKIP()
      << "Native iceoryx2-cxx not linked; skipping cross-process iceoryx2 POD.";
#else
  ScopedSigpipeIgnore sigpipe_guard;
  constexpr size_t kFrameBytes = 4u * 1024u * 1024u;
  constexpr uint64_t kToken = 777001ull;
  const uint64_t seq = g_test_seq.fetch_add(1, std::memory_order_relaxed);
  const std::string channel = "/camera/front/dmabuf_" +
                              std::to_string(::getpid()) + "_" +
                              std::to_string(seq);
  const std::string endpoint = "@cyber_v11_iox_extmem_" +
                               std::to_string(::getpid()) + "_" +
                               std::to_string(seq);

  int ready_pipe[2] = {-1, -1};
  int go_pipe[2] = {-1, -1};
  int stop_pipe[2] = {-1, -1};
  ASSERT_EQ(::pipe2(ready_pipe, O_CLOEXEC), 0);
  ScopedMemoryFd ready_r(ready_pipe[0]), ready_w(ready_pipe[1]);
  ASSERT_EQ(::pipe2(go_pipe, O_CLOEXEC), 0);
  ScopedMemoryFd go_r(go_pipe[0]), go_w(go_pipe[1]);
  ASSERT_EQ(::pipe2(stop_pipe, O_CLOEXEC), 0);
  ScopedMemoryFd stop_r(stop_pipe[0]), stop_w(stop_pipe[1]);

  ScopedChild child;
  const pid_t pid = ::fork();
  ASSERT_GE(pid, 0);

  if (pid == 0) {
    ready_r.reset();
    go_w.reset();
    stop_w.reset();

    if (!LoadIceoryx2AsDefault()) _exit(20);
    ScopedMemoryFd memfd = CreateSizedMemfd("cyber_iox_4m", kFrameBytes);
    if (!memfd.valid()) _exit(21);
    ScopedMemoryMapping map =
        ScopedMemoryMapping::MapReadWrite(memfd.get(), kFrameBytes);
    if (!map.valid()) _exit(22);

    {
      ScopedDmaBufCpuAccess cpu_write(memfd.get(), DMA_BUF_SYNC_WRITE);
      if (!cpu_write.ok()) _exit(23);
      auto* bytes = static_cast<uint8_t*>(map.data());
      bytes[0] = 0xAB;
      bytes[kFrameBytes / 2] = 0xCD;
      bytes[kFrameBytes - 1] = 0xEF;
    }

    ExternalMemoryFdServer fd_server;
    if (!fd_server.Start(endpoint)) _exit(24);
    if (!fd_server.RegisterFd(kToken, memfd.get(), kFrameBytes,
                              ExternalMemoryKind::kPosixShmFd)) {
      _exit(25);
    }

    Writer<ExternalMemoryDescriptor> writer(MakeAttr("cam_pub", channel));
    if (!writer.Init()) _exit(26);

    const uint8_t ready = 1;
    if (!WriteAll(ready_w.get(), &ready, 1)) _exit(27);
    ready_w.reset();

    uint8_t go = 0;
    if (!ReadExact(go_r.get(), &go, 1)) _exit(28);

    // Republish periodically until parent signals stop so slow 2-vCPU CI
    // runners never miss the frame during iceoryx2 discovery.
    for (uint64_t frame = 1; frame <= 200; ++frame) {
      auto loan = writer.LoanPod();
      if (!loan.valid() || !loan.is_zero_copy()) _exit(29);
      loan->kind = static_cast<uint32_t>(ExternalMemoryKind::kPosixShmFd);
      loan->format = static_cast<uint32_t>(PixelOrTensorFormat::kRgba8888);
      loan->width = 1024;
      loan->height = 1024;
      loan->num_planes = 1;
      loan->flags = message::kExternalMemoryFlagReadOnly |
                    message::kExternalMemoryFlagNeedsDmaSync;
      loan->byte_size = kFrameBytes;
      loan->timestamp_ns = 123456789ull;
      loan->sequence_id = frame;
      loan->fd_token = kToken;
      loan->producer_pid = static_cast<int32_t>(::getpid());
      loan->producer_epoch = 1;
      loan->plane_offsets[0] = 0;
      loan->plane_strides[0] = 1024 * 4;
      if (!writer.WriteLoaned(std::move(loan))) _exit(30);
      if (PollReadable(stop_r.get(), 20)) break;
    }

    writer.Shutdown();
    fd_server.Stop();
    ResetRouter();
    _exit(0);
  }

  child.Set(pid);
  ready_w.reset();
  go_r.reset();
  stop_r.reset();

  ASSERT_TRUE(PollReadable(ready_r.get(), 10000));
  uint8_t ready_byte = 0;
  if (!ReadExact(ready_r.get(), &ready_byte, 1) || ready_byte != 1u) {
    int st = 0;
    (void)child.ReapWithTimeout(&st, 3000);
    FAIL() << "Child exited early with status=" << st
           << " exit_code=" << (WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  }

  ScopeGuard router_guard{[]() { ResetRouter(); }};
  ASSERT_TRUE(LoadIceoryx2AsDefault());

  std::mutex rx_mtx;
  std::condition_variable rx_cv;
  bool got_desc = false;
  bool was_aligned_view = false;
  ExternalMemoryDescriptor rx_desc{};

  Reader<ExternalMemoryDescriptor> reader(
      MakeAttr("cam_sub", channel), kPodView,
      [&](const ExternalMemoryDescriptor& desc) {
        {
          std::lock_guard<std::mutex> lk(rx_mtx);
          if (!got_desc) {
            rx_desc = desc;
            was_aligned_view = (reinterpret_cast<uintptr_t>(&desc) %
                                alignof(ExternalMemoryDescriptor)) == 0;
            got_desc = true;
          }
        }
        rx_cv.notify_all();
      });
  ASSERT_TRUE(reader.Init());

  const uint8_t go = 1;
  ASSERT_TRUE(WriteAll(go_w.get(), &go, 1));
  go_w.reset();

  {
    std::unique_lock<std::mutex> lk(rx_mtx);
    ASSERT_TRUE(rx_cv.wait_for(lk, std::chrono::seconds(10),
                               [&]() { return got_desc; }));
  }

  EXPECT_TRUE(was_aligned_view);
  ASSERT_TRUE(ValidateExternalMemoryDescriptor(rx_desc));
  EXPECT_EQ(rx_desc.width, 1024u);
  EXPECT_EQ(rx_desc.height, 1024u);
  EXPECT_EQ(rx_desc.byte_size, kFrameBytes);
  EXPECT_EQ(rx_desc.fd_token, kToken);

  ScopedMemoryFd remote_fd;
  ASSERT_TRUE(
      FetchExternalMemoryFd(endpoint, rx_desc.fd_token, 3000, &remote_fd));
  ScopedMemoryMapping rx_map =
      ScopedMemoryMapping::MapReadOnly(remote_fd.get(), rx_desc.byte_size);
  ASSERT_TRUE(rx_map.valid());
  {
    ScopedDmaBufCpuAccess cpu_read(remote_fd.get(), DMA_BUF_SYNC_READ);
    ASSERT_TRUE(cpu_read.ok());
    const auto* bytes = static_cast<const uint8_t*>(rx_map.data());
    EXPECT_EQ(bytes[0], 0xAB);
    EXPECT_EQ(bytes[kFrameBytes / 2], 0xCD);
    EXPECT_EQ(bytes[kFrameBytes - 1], 0xEF);
  }

  reader.Shutdown();
  ResetRouter();

  const uint8_t stop = 1;
  (void)WriteAll(stop_w.get(), &stop, 1);
  stop_w.reset();

  int status = 0;
  ASSERT_TRUE(child.ReapWithTimeout(&status, 5000));
  EXPECT_TRUE(WIFEXITED(status));
  EXPECT_EQ(WEXITSTATUS(status), 0);
#endif
}

// =============================================================================
// 3. Descriptor ABI/Validation, CUDA IPC POD Transport & DMA_BUF_IOCTL_SYNC
// =============================================================================
TEST(ExternalMemoryDmaBufTest, DescriptorValidationCudaHandleAndDmaSync) {
  static_assert(message::IsPodMessageV<ExternalMemoryDescriptor>);
  static_assert(sizeof(ExternalMemoryDescriptor) == 192);
  static_assert(
      std::has_unique_object_representations_v<ExternalMemoryDescriptor>);

  ExternalMemoryDescriptor desc{};
  EXPECT_FALSE(ValidateExternalMemoryDescriptor(desc));  // kind == kUnknown

  desc.kind = static_cast<uint32_t>(ExternalMemoryKind::kCudaIpcMemHandle);
  desc.format = static_cast<uint32_t>(PixelOrTensorFormat::kFp16Tensor);
  desc.byte_size = 1024 * 1024;
  desc.num_planes = 1;
  desc.plane_offsets[0] = 0;
  desc.producer_pid = static_cast<int32_t>(::getpid());
  for (size_t i = 0; i < message::kExternalMemoryOpaqueHandleBytes; ++i) {
    desc.opaque_handle[i] = static_cast<uint8_t>(i ^ 0x5Au);
  }
  EXPECT_TRUE(ValidateExternalMemoryDescriptor(desc));

  // Invalid plane count, boundary offset (== byte_size), unknown flags/format,
  // negative pid, and missing fd_token for FD-backed kinds all rejected.
  ExternalMemoryDescriptor bad = desc;
  bad.num_planes = 5;
  EXPECT_FALSE(ValidateExternalMemoryDescriptor(bad));

  bad = desc;
  bad.plane_offsets[0] = desc.byte_size;  // must be strictly < byte_size
  EXPECT_FALSE(ValidateExternalMemoryDescriptor(bad));

  bad = desc;
  bad.producer_pid = -1;
  EXPECT_FALSE(ValidateExternalMemoryDescriptor(bad));

  bad = desc;
  bad.flags = 0x8000u;
  EXPECT_FALSE(ValidateExternalMemoryDescriptor(bad));

  bad = desc;
  bad.format = 999u;
  EXPECT_FALSE(ValidateExternalMemoryDescriptor(bad));

  bad = desc;
  bad.kind = static_cast<uint32_t>(ExternalMemoryKind::kDmaBufFd);
  bad.fd_token = 0;
  EXPECT_FALSE(ValidateExternalMemoryDescriptor(bad));

  // In-process POD LoanedPod -> kPodView roundtrip via local backend.
  ScopeGuard router_guard{[]() { ResetRouter(); }};
  ResetRouter();

  std::mutex mtx;
  std::condition_variable cv;
  bool received = false;
  ExternalMemoryDescriptor got{};

  const std::string ch = "/tensor/cuda_ipc_test";
  Reader<ExternalMemoryDescriptor> reader(
      MakeAttr("tensor_sub", ch), kPodView,
      [&](const ExternalMemoryDescriptor& d) {
        {
          std::lock_guard<std::mutex> lk(mtx);
          got = d;
          received = true;
        }
        cv.notify_all();
      });
  ASSERT_TRUE(reader.Init());

  Writer<ExternalMemoryDescriptor> writer(MakeAttr("tensor_pub", ch));
  ASSERT_TRUE(writer.Init());
  auto loan = writer.LoanPod();
  ASSERT_TRUE(loan.valid());
  *loan = desc;
  ASSERT_TRUE(writer.WriteLoaned(std::move(loan)));

  {
    std::unique_lock<std::mutex> lk(mtx);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::seconds(2),
                            [&]() { return received; }));
  }
  EXPECT_EQ(got.kind, desc.kind);
  EXPECT_EQ(got.byte_size, desc.byte_size);
  EXPECT_EQ(std::memcmp(got.opaque_handle, desc.opaque_handle,
                        message::kExternalMemoryOpaqueHandleBytes),
            0);

  // ScopedDmaBufCpuAccess: non-dmabuf memfd succeeds in noop-fallback mode,
  // fails cleanly in strict mode, and invalid flags/fd always fail.
  ScopedMemoryFd memfd = CreateSizedMemfd("cyber_sync_test", 4096);
  ASSERT_TRUE(memfd.valid());
  {
    ScopedDmaBufCpuAccess relaxed(memfd.get(), DMA_BUF_SYNC_RW, true);
    EXPECT_TRUE(relaxed.ok());
    EXPECT_FALSE(relaxed.used_dmabuf_ioctl());
  }
  {
    ScopedDmaBufCpuAccess strict(memfd.get(), DMA_BUF_SYNC_RW, false);
    EXPECT_FALSE(strict.ok());
  }
  {
    ScopedDmaBufCpuAccess bad_zero_flags(memfd.get(), 0, true);
    EXPECT_FALSE(bad_zero_flags.ok());
  }
  {
    ScopedDmaBufCpuAccess bad_end_flag(
        memfd.get(), DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ, true);
    EXPECT_FALSE(bad_end_flag.ok());
  }
  {
    ScopedDmaBufCpuAccess invalid_fd(-1, DMA_BUF_SYNC_READ, true);
    EXPECT_FALSE(invalid_fd.ok());
  }

  writer.Shutdown();
  reader.Shutdown();
}

// =============================================================================
// 4. Broker Edge Cases: Filesystem Socket, Unregister/Re-register, LRU Cap,
//    ScopedMemoryFd & ScopedMemoryMapping Error Paths
// =============================================================================
TEST(ExternalMemoryDmaBufTest, BrokerLifecycleFilesystemSocketAndRaiiEdges) {
  ScopedSigpipeIgnore sigpipe_guard;
  const uint64_t seq = g_test_seq.fetch_add(1, std::memory_order_relaxed);
  const std::string sock_path = "/tmp/cyber_v11_extmem_" +
                                std::to_string(::getpid()) + "_" +
                                std::to_string(seq) + ".sock";

  // Oversized sun_path must fail cleanly.
  ExternalMemoryFdServer server;
  EXPECT_FALSE(server.Start(std::string(200, 'a')));
  EXPECT_FALSE(server.Start(std::string("bad\0path", 8)));

  ASSERT_TRUE(server.Start(sock_path));
  ASSERT_TRUE(server.IsRunning());

  // Verify 0600 permissions on filesystem socket.
  struct stat st {};
  ASSERT_EQ(::lstat(sock_path.c_str(), &st), 0);
  EXPECT_TRUE(S_ISSOCK(st.st_mode));
  EXPECT_EQ(st.st_mode & 0777, 0600);

  const long page_sz = ::sysconf(_SC_PAGE_SIZE);
  ASSERT_GT(page_sz, 0);
  const size_t two_pages = static_cast<size_t>(page_sz) * 2;
  ScopedMemoryFd memfd = CreateSizedMemfd("cyber_edge_fd", two_pages);
  ASSERT_TRUE(memfd.valid());

  // Reject non-FD kind (kCudaIpcMemHandle) and oversized byte_size.
  EXPECT_FALSE(server.RegisterFd(1, memfd.get(), two_pages,
                                 ExternalMemoryKind::kCudaIpcMemHandle));
  EXPECT_FALSE(server.RegisterFd(1, memfd.get(), two_pages * 2,
                                 ExternalMemoryKind::kPosixShmFd));

  // Register -> Fetch -> Unregister -> Fetch fails -> Re-register -> Fetch ok.
  ASSERT_TRUE(server.RegisterFd(10, memfd.get(), two_pages,
                                ExternalMemoryKind::kPosixShmFd));
  EXPECT_EQ(server.RegisteredCount(), 1u);
  ScopedMemoryFd fetched;
  ASSERT_TRUE(FetchExternalMemoryFd(sock_path, 10, 1000, &fetched));
  EXPECT_TRUE(fetched.valid());

  server.UnregisterFd(10);
  EXPECT_EQ(server.RegisteredCount(), 0u);
  EXPECT_FALSE(FetchExternalMemoryFd(sock_path, 10, 1000, &fetched));

  ASSERT_TRUE(server.RegisterFd(10, memfd.get(), two_pages,
                                ExternalMemoryKind::kPosixShmFd));
  ASSERT_TRUE(FetchExternalMemoryFd(sock_path, 10, 1000, &fetched));

  // Stop() must remove filesystem socket cleanly.
  server.Stop();
  EXPECT_FALSE(server.IsRunning());
  EXPECT_NE(::lstat(sock_path.c_str(), &st), 0);

  // ScopedMemoryFd: Dup(), self-reset, move ctor/assign, release().
  ScopedMemoryFd dup = memfd.Dup();
  ASSERT_TRUE(dup.valid());
  EXPECT_NE(dup.get(), memfd.get());
  const int orig_dup_fd = dup.get();
  dup.reset(orig_dup_fd);  // self-reset must NOT close fd
  EXPECT_EQ(dup.get(), orig_dup_fd);
  uint64_t sz = 0;
  EXPECT_TRUE(dup.SizeBytes(&sz));
  EXPECT_EQ(sz, two_pages);

  ScopedMemoryFd moved(std::move(dup));
  EXPECT_FALSE(dup.valid());
  EXPECT_EQ(moved.get(), orig_dup_fd);

  // ScopedMemoryMapping: error paths & page-aligned non-zero offset.
  EXPECT_FALSE(ScopedMemoryMapping::MapReadOnly(-1, 4096).valid());
  EXPECT_FALSE(ScopedMemoryMapping::MapReadOnly(memfd.get(), 0).valid());
  EXPECT_FALSE(ScopedMemoryMapping::MapReadOnly(memfd.get(), 4096, -1).valid());
  EXPECT_FALSE(ScopedMemoryMapping::MapReadOnly(memfd.get(), 4096, 13).valid());
  // Mapping past backing file size rejected before SIGBUS can occur.
  EXPECT_FALSE(
      ScopedMemoryMapping::MapReadOnly(memfd.get(), two_pages + page_sz).valid());

  ScopedMemoryMapping page1 = ScopedMemoryMapping::MapReadWrite(
      memfd.get(), static_cast<size_t>(page_sz), static_cast<off_t>(page_sz));
  ASSERT_TRUE(page1.valid());
  static_cast<uint8_t*>(page1.data())[0] = 0x77;

  ScopedMemoryMapping page1_ro = ScopedMemoryMapping::MapReadOnly(
      memfd.get(), static_cast<size_t>(page_sz), static_cast<off_t>(page_sz));
  ASSERT_TRUE(page1_ro.valid());
  EXPECT_EQ(static_cast<const uint8_t*>(page1_ro.data())[0], 0x77);
}

}  // namespace
}  // namespace cyber
}  // namespace apollo
