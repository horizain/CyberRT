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

#ifndef CYBER_MESSAGE_EXTERNAL_MEMORY_HANDLE_H_
#define CYBER_MESSAGE_EXTERNAL_MEMORY_HANDLE_H_

#include <fcntl.h>
#include <linux/dma-buf.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <list>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"

namespace apollo {
namespace cyber {
namespace message {

enum class ExternalMemoryKind : uint32_t {
  kUnknown = 0,
  // Linux kernel DMA-BUF file descriptor (V4L2, DRM, RK3588 RGA/NPU, Jetson).
  kDmaBufFd = 1,
  // Linux memfd_create / POSIX shm_open file descriptor.
  kPosixShmFd = 2,
  // NVIDIA CUDA IPC memory handle (64-byte cudaIpcMemHandle_t in opaque_handle).
  kCudaIpcMemHandle = 3,
  // Vulkan VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT file descriptor.
  kVulkanOpaqueFd = 4,
};

enum class PixelOrTensorFormat : uint32_t {
  kRawBytes = 0,
  kNv12 = 1,
  kRgb888 = 2,
  kBgr888 = 3,
  kRgba8888 = 4,
  kFp16Tensor = 5,
  kFp32Tensor = 6,
  kInt8Tensor = 7,
};

inline constexpr size_t kExternalMemoryMaxPlanes = 4;
inline constexpr size_t kExternalMemoryOpaqueHandleBytes = 64;

inline constexpr uint32_t kExternalMemoryFlagReadOnly = 1u << 0;
inline constexpr uint32_t kExternalMemoryFlagNeedsDmaSync = 1u << 1;
inline constexpr uint32_t kExternalMemoryValidFlagsMask =
    kExternalMemoryFlagReadOnly | kExternalMemoryFlagNeedsDmaSync;

// Zero-deserialize POD descriptor for cross-process heterogeneous zero-copy
// memory (DMA-BUF / POSIX memfd / CUDA IPC / Vulkan opaque FD).
// Never embeds a process-local raw FD; FD-backed kinds carry a token resolved
// via ExternalMemoryFdServer (AF_UNIX SCM_RIGHTS + SO_PEERCRED), while
// handle-backed kinds (e.g. CUDA IPC) embed their 64-byte opaque_handle inline.
// Layout is explicitly padded to 192 bytes (3 cache lines) with zero implicit
// padding so std::has_unique_object_representations_v holds.
struct alignas(64) ExternalMemoryDescriptor {
  uint32_t kind;
  uint32_t format;
  uint32_t width;
  uint32_t height;
  uint32_t num_planes;
  uint32_t flags;
  uint64_t byte_size;
  uint64_t timestamp_ns;
  uint64_t sequence_id;
  uint64_t fd_token;
  int32_t producer_pid;
  uint32_t producer_epoch;
  uint64_t plane_offsets[kExternalMemoryMaxPlanes];
  uint32_t plane_strides[kExternalMemoryMaxPlanes];
  uint8_t opaque_handle[kExternalMemoryOpaqueHandleBytes];
  uint8_t reserved[16];
};

static_assert(std::is_trivially_copyable_v<ExternalMemoryDescriptor>);
static_assert(std::is_standard_layout_v<ExternalMemoryDescriptor>);
static_assert(std::is_trivially_default_constructible_v<ExternalMemoryDescriptor>);
static_assert(alignof(ExternalMemoryDescriptor) == 64);
static_assert(sizeof(ExternalMemoryDescriptor) == 192);
static_assert(std::has_unique_object_representations_v<ExternalMemoryDescriptor>);

inline bool IsValidExternalMemoryKind(uint32_t raw_kind) noexcept {
  return raw_kind >= static_cast<uint32_t>(ExternalMemoryKind::kDmaBufFd) &&
         raw_kind <= static_cast<uint32_t>(ExternalMemoryKind::kVulkanOpaqueFd);
}

inline bool IsFdBackedExternalMemoryKind(uint32_t raw_kind) noexcept {
  return raw_kind == static_cast<uint32_t>(ExternalMemoryKind::kDmaBufFd) ||
         raw_kind == static_cast<uint32_t>(ExternalMemoryKind::kPosixShmFd) ||
         raw_kind == static_cast<uint32_t>(ExternalMemoryKind::kVulkanOpaqueFd);
}

inline bool IsValidPixelOrTensorFormat(uint32_t raw_format) noexcept {
  return raw_format <= static_cast<uint32_t>(PixelOrTensorFormat::kInt8Tensor);
}

inline bool ValidateExternalMemoryDescriptor(
    const ExternalMemoryDescriptor& desc) noexcept {
  if (!IsValidExternalMemoryKind(desc.kind)) return false;
  if (!IsValidPixelOrTensorFormat(desc.format)) return false;
  if ((desc.flags & ~kExternalMemoryValidFlagsMask) != 0) return false;
  if (desc.byte_size == 0 ||
      desc.byte_size > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) ||
      desc.byte_size > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
    return false;
  }
  if (desc.producer_pid < 0) return false;
  if (IsFdBackedExternalMemoryKind(desc.kind) && desc.fd_token == 0) {
    return false;
  }
  if (desc.num_planes > kExternalMemoryMaxPlanes) return false;
  for (uint32_t i = 0; i < desc.num_planes; ++i) {
    if (desc.plane_offsets[i] >= desc.byte_size) {
      return false;
    }
  }
  return true;
}

// Move-only RAII wrapper for Linux file descriptors (DMA-BUF / memfd / socket).
class ScopedMemoryFd {
 public:
  ScopedMemoryFd() noexcept = default;
  explicit ScopedMemoryFd(int fd) noexcept : fd_(fd) {}
  ScopedMemoryFd(const ScopedMemoryFd&) = delete;
  ScopedMemoryFd& operator=(const ScopedMemoryFd&) = delete;

  ScopedMemoryFd(ScopedMemoryFd&& other) noexcept : fd_(other.fd_) {
    other.fd_ = -1;
  }

  ScopedMemoryFd& operator=(ScopedMemoryFd&& other) noexcept {
    if (this != &other) {
      reset();
      fd_ = other.fd_;
      other.fd_ = -1;
    }
    return *this;
  }

  ~ScopedMemoryFd() { reset(); }

  bool valid() const noexcept { return fd_ >= 0; }
  explicit operator bool() const noexcept { return valid(); }
  int get() const noexcept { return fd_; }

  int release() noexcept {
    const int out = fd_;
    fd_ = -1;
    return out;
  }

  void reset(int fd = -1) noexcept {
    if (fd_ == fd) return;
    if (fd_ >= 0) {
      (void)::close(fd_);
    }
    fd_ = fd;
  }

  ScopedMemoryFd Dup() const noexcept {
    if (fd_ < 0) return ScopedMemoryFd();
    const int dup_fd = ::fcntl(fd_, F_DUPFD_CLOEXEC, 0);
    return ScopedMemoryFd(dup_fd);
  }

  bool SizeBytes(uint64_t* out_size) const noexcept {
    if (fd_ < 0 || out_size == nullptr) return false;
    struct stat st {};
    if (::fstat(fd_, &st) != 0 || st.st_size < 0) return false;
    *out_size = static_cast<uint64_t>(st.st_size);
    return true;
  }

 private:
  int fd_ = -1;
};

// Move-only RAII wrapper for mmap() views of DMA-BUF / POSIX SHM buffers.
// Validates page alignment, offset+size overflow, and backing FD size to
// prevent SIGBUS on out-of-bounds mappings.
class ScopedMemoryMapping {
 public:
  ScopedMemoryMapping() noexcept = default;
  ScopedMemoryMapping(const ScopedMemoryMapping&) = delete;
  ScopedMemoryMapping& operator=(const ScopedMemoryMapping&) = delete;

  ScopedMemoryMapping(ScopedMemoryMapping&& other) noexcept
      : addr_(other.addr_), size_(other.size_) {
    other.addr_ = nullptr;
    other.size_ = 0;
  }

  ScopedMemoryMapping& operator=(ScopedMemoryMapping&& other) noexcept {
    if (this != &other) {
      reset();
      addr_ = other.addr_;
      size_ = other.size_;
      other.addr_ = nullptr;
      other.size_ = 0;
    }
    return *this;
  }

  ~ScopedMemoryMapping() { reset(); }

  static ScopedMemoryMapping MapReadOnly(int fd, size_t size,
                                         off_t offset = 0) noexcept {
    return MapImpl(fd, size, offset, PROT_READ);
  }

  static ScopedMemoryMapping MapReadWrite(int fd, size_t size,
                                          off_t offset = 0) noexcept {
    return MapImpl(fd, size, offset, PROT_READ | PROT_WRITE);
  }

  bool valid() const noexcept { return addr_ != nullptr && size_ > 0; }
  explicit operator bool() const noexcept { return valid(); }
  void* data() noexcept { return addr_; }
  const void* data() const noexcept { return addr_; }
  size_t size() const noexcept { return size_; }

  void reset() noexcept {
    if (addr_ != nullptr && size_ > 0) {
      (void)::munmap(addr_, size_);
    }
    addr_ = nullptr;
    size_ = 0;
  }

 private:
  ScopedMemoryMapping(void* addr, size_t size) noexcept
      : addr_(addr), size_(size) {}

  static ScopedMemoryMapping MapImpl(int fd, size_t size, off_t offset,
                                     int prot) noexcept {
    if (fd < 0 || size == 0 || offset < 0) return ScopedMemoryMapping();
    const long page_size = ::sysconf(_SC_PAGE_SIZE);
    if (page_size <= 0 || (offset % page_size) != 0) {
      return ScopedMemoryMapping();
    }
    const uint64_t uoff = static_cast<uint64_t>(offset);
    const uint64_t usize = static_cast<uint64_t>(size);
    if (uoff > std::numeric_limits<uint64_t>::max() - usize) {
      return ScopedMemoryMapping();
    }
    const uint64_t end_pos = uoff + usize;
    struct stat st {};
    if (::fstat(fd, &st) == 0 && st.st_size > 0) {
      if (end_pos > static_cast<uint64_t>(st.st_size)) {
        return ScopedMemoryMapping();
      }
    }
    void* p = ::mmap(nullptr, size, prot, MAP_SHARED, fd, offset);
    if (p == MAP_FAILED) return ScopedMemoryMapping();
    return ScopedMemoryMapping(p, size);
  }

  void* addr_ = nullptr;
  size_t size_ = 0;
};

// Wraps Linux DMA_BUF_IOCTL_SYNC with strict flag validation and bounded
// EINTR/EAGAIN retry.
inline bool SyncDmaBufFd(int fd, uint64_t sync_flags,
                         int* out_errno = nullptr) noexcept {
  if (fd < 0) {
    if (out_errno) *out_errno = EBADF;
    return false;
  }
  constexpr uint64_t kAllowedSyncMask = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW;
  if ((sync_flags & ~kAllowedSyncMask) != 0 ||
      (sync_flags & DMA_BUF_SYNC_RW) == 0) {
    if (out_errno) *out_errno = EINVAL;
    return false;
  }
  struct dma_buf_sync sync {};
  sync.flags = sync_flags;
  int rc = -1;
  int eagain_retries = 0;
  constexpr int kMaxEagainRetries = 1024;
  while (true) {
    rc = ::ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync);
    if (rc == 0) break;
    if (errno == EINTR) continue;
    if (errno == EAGAIN && eagain_retries < kMaxEagainRetries) {
      ++eagain_retries;
      continue;
    }
    if (out_errno) *out_errno = errno;
    return false;
  }
  if (out_errno) *out_errno = 0;
  return true;
}

// RAII cache-coherency guard for CPU access to a DMA-BUF (or memfd fallback).
// Issues DMA_BUF_SYNC_START on construction and DMA_BUF_SYNC_END on
// destruction. Validates rw_flags up front and treats only ENOTTY/ENOSYS (never
// EINVAL) as a benign non-DMA-BUF no-op when allow_non_dmabuf_noop == true.
class ScopedDmaBufCpuAccess {
 public:
  ScopedDmaBufCpuAccess(int fd, uint64_t rw_flags,
                        bool allow_non_dmabuf_noop = true) noexcept
      : fd_(fd), rw_flags_(rw_flags) {
    if (fd_ < 0 || (rw_flags_ & ~DMA_BUF_SYNC_RW) != 0 ||
        (rw_flags_ & DMA_BUF_SYNC_RW) == 0) {
      ok_ = false;
      needs_end_ = false;
      return;
    }
    int err = 0;
    if (SyncDmaBufFd(fd_, DMA_BUF_SYNC_START | rw_flags_, &err)) {
      ok_ = true;
      needs_end_ = true;
    } else if (allow_non_dmabuf_noop && (err == ENOTTY || err == ENOSYS)) {
      ok_ = true;
      needs_end_ = false;
    } else {
      ok_ = false;
      needs_end_ = false;
    }
  }

  ScopedDmaBufCpuAccess(const ScopedDmaBufCpuAccess&) = delete;
  ScopedDmaBufCpuAccess& operator=(const ScopedDmaBufCpuAccess&) = delete;

  ~ScopedDmaBufCpuAccess() {
    if (needs_end_ && fd_ >= 0) {
      (void)SyncDmaBufFd(fd_, DMA_BUF_SYNC_END | rw_flags_);
    }
  }

  bool ok() const noexcept { return ok_; }
  explicit operator bool() const noexcept { return ok_; }
  bool used_dmabuf_ioctl() const noexcept { return needs_end_; }

 private:
  int fd_ = -1;
  uint64_t rw_flags_ = 0;
  bool ok_ = false;
  bool needs_end_ = false;
};

namespace detail {

inline constexpr uint32_t kFdBrokerMagic = 0x46444231u;  // "FDB1"
inline constexpr size_t kFdBrokerMaxRegisteredFds = 1024;
inline constexpr size_t kFdBrokerMaxConcurrentClients = 64;
inline constexpr int kFdBrokerClientDeadlineMs = 500;

struct FdBrokerRequest {
  uint32_t magic;
  uint32_t reserved;
  uint64_t token;
};

struct FdBrokerReply {
  uint32_t magic;
  int32_t status;  // 0 on success, positive errno on failure
  uint64_t token;
  uint64_t byte_size;
  uint32_t kind;
  uint32_t reserved;
};

static_assert(std::is_trivially_copyable_v<FdBrokerRequest>);
static_assert(std::is_trivially_copyable_v<FdBrokerReply>);

// Builds a sockaddr_un from an endpoint string.
// Endpoints starting with '@' bind to Linux's abstract Unix namespace
// (kernel-managed, no filesystem path to clean up); all other non-empty paths
// bind to a filesystem Unix socket path. Rejects embedded NUL bytes.
inline bool BuildUnixAddress(const std::string& endpoint,
                             struct sockaddr_un* addr, socklen_t* addr_len,
                             bool* is_abstract) noexcept {
  if (endpoint.empty() || addr == nullptr || addr_len == nullptr ||
      is_abstract == nullptr ||
      endpoint.find('\0') != std::string::npos) {
    return false;
  }
  std::memset(addr, 0, sizeof(*addr));
  addr->sun_family = AF_UNIX;
  if (endpoint[0] == '@') {
    const size_t name_len = endpoint.size() - 1;
    if (name_len == 0 || name_len > sizeof(addr->sun_path) - 1) {
      return false;
    }
    addr->sun_path[0] = '\0';
    std::memcpy(addr->sun_path + 1, endpoint.data() + 1, name_len);
    *addr_len = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) +
                                       1 + name_len);
    *is_abstract = true;
    return true;
  }
  if (endpoint.size() >= sizeof(addr->sun_path)) {
    return false;
  }
  std::memcpy(addr->sun_path, endpoint.data(), endpoint.size() + 1);
  *addr_len = static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) +
                                     endpoint.size() + 1);
  *is_abstract = false;
  return true;
}

inline int RemainingMs(
    std::chrono::steady_clock::time_point deadline) noexcept {
  const auto now = std::chrono::steady_clock::now();
  if (now >= deadline) return 0;
  const auto ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
          .count();
  if (ms > std::numeric_limits<int>::max()) {
    return std::numeric_limits<int>::max();
  }
  return ms == 0 ? 1 : static_cast<int>(ms);
}

inline bool PollSingleFdUntil(
    int fd, short events,
    std::chrono::steady_clock::time_point deadline) noexcept {
  while (true) {
    const int rem_ms = RemainingMs(deadline);
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = events;
    const int rc = ::poll(&pfd, 1, rem_ms);
    if (rc > 0) {
      if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 &&
          (pfd.revents & events) == 0) {
        return false;
      }
      return (pfd.revents & (events | POLLHUP)) != 0;
    }
    if (rc < 0 && errno == EINTR) continue;
    return false;
  }
}

// Non-blocking sendmsg with MSG_NOSIGNAL | MSG_DONTWAIT.
inline bool TrySendFdPacket(int sock_fd, const void* payload,
                            size_t payload_len, int fd_to_send,
                            bool* would_block = nullptr) noexcept {
  if (would_block) *would_block = false;
  if (payload == nullptr || payload_len == 0) return false;
  struct iovec iov {};
  iov.iov_base = const_cast<void*>(payload);
  iov.iov_len = payload_len;

  alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int))] = {};
  struct msghdr msg {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;

  if (fd_to_send >= 0) {
    msg.msg_control = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);
    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));
  }

  ssize_t n = -1;
  do {
    n = ::sendmsg(sock_fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
  } while (n < 0 && errno == EINTR);
  if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
    if (would_block) *would_block = true;
    return false;
  }
  return n == static_cast<ssize_t>(payload_len);
}

inline bool SendFdPacketUntil(
    int sock_fd, const void* payload, size_t payload_len, int fd_to_send,
    std::chrono::steady_clock::time_point deadline) noexcept {
  while (true) {
    bool would_block = false;
    if (TrySendFdPacket(sock_fd, payload, payload_len, fd_to_send,
                        &would_block)) {
      return true;
    }
    if (!would_block) return false;
    if (!PollSingleFdUntil(sock_fd, POLLOUT, deadline)) return false;
  }
}

// Non-blocking recvmsg with MSG_CMSG_CLOEXEC | MSG_DONTWAIT.
// Rejects truncated messages or messages containing more than 1 FD without
// leaking any FDs.
inline bool TryRecvFdPacket(int sock_fd, void* payload, size_t payload_len,
                            ScopedMemoryFd* out_fd,
                            bool* would_block = nullptr) noexcept {
  if (would_block) *would_block = false;
  if (out_fd) out_fd->reset();
  if (payload == nullptr || payload_len == 0) return false;

  struct iovec iov {};
  iov.iov_base = payload;
  iov.iov_len = payload_len;

  alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int) * 4)] = {};
  struct msghdr msg {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg_buf;
  msg.msg_controllen = sizeof(cmsg_buf);

  ssize_t n = -1;
  do {
    n = ::recvmsg(sock_fd, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
  } while (n < 0 && errno == EINTR);

  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      if (would_block) *would_block = true;
    }
    return false;
  }

  int received_fd = -1;
  size_t total_fds = 0;
  for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
       cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
      const size_t data_len = cmsg->cmsg_len >= CMSG_LEN(0)
                                  ? static_cast<size_t>(cmsg->cmsg_len -
                                                        CMSG_LEN(0))
                                  : 0;
      const size_t num_fds = data_len / sizeof(int);
      for (size_t i = 0; i < num_fds; ++i) {
        int f = -1;
        std::memcpy(&f, CMSG_DATA(cmsg) + i * sizeof(int), sizeof(int));
        if (f >= 0) {
          ++total_fds;
          if (received_fd < 0) {
            received_fd = f;
          } else {
            (void)::close(f);
          }
        }
      }
    }
  }

  if (n != static_cast<ssize_t>(payload_len) ||
      (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 || total_fds > 1) {
    if (received_fd >= 0) (void)::close(received_fd);
    return false;
  }

  if (out_fd) {
    out_fd->reset(received_fd);
  } else if (received_fd >= 0) {
    (void)::close(received_fd);
  }
  return true;
}

inline bool RecvFdPacketUntil(
    int sock_fd, void* payload, size_t payload_len,
    std::chrono::steady_clock::time_point deadline,
    ScopedMemoryFd* out_fd) noexcept {
  while (true) {
    bool would_block = false;
    if (TryRecvFdPacket(sock_fd, payload, payload_len, out_fd, &would_block)) {
      return true;
    }
    if (!would_block) return false;
    if (!PollSingleFdUntil(sock_fd, POLLIN, deadline)) return false;
  }
}

inline bool CheckPeerSameUid(int client_fd) noexcept {
  struct ucred cred {};
  socklen_t len = sizeof(cred);
  if (::getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 ||
      len != sizeof(cred)) {
    return false;
  }
  return cred.uid == ::geteuid();
}

}  // namespace detail

// Local-host Unix domain socket (AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS) broker
// that serves registered DMA-BUF / memfd file descriptors by token without
// copying any payload bytes.
// - Enforces SO_PEERCRED UID matching (same effective UID only).
// - Uses non-blocking multiplexed poll() to prevent slow-loris DoS.
// - Uses O(1) std::list FIFO/LRU eviction capped at 1024 entries.
class ExternalMemoryFdServer {
 public:
  ExternalMemoryFdServer() = default;
  ~ExternalMemoryFdServer() { Stop(); }

  ExternalMemoryFdServer(const ExternalMemoryFdServer&) = delete;
  ExternalMemoryFdServer& operator=(const ExternalMemoryFdServer&) = delete;

  bool Start(const std::string& endpoint) {
    std::lock_guard<std::mutex> life_lk(lifecycle_mtx_);
    StopLocked();

    struct sockaddr_un addr {};
    socklen_t addr_len = 0;
    bool is_abstract = false;
    if (!detail::BuildUnixAddress(endpoint, &addr, &addr_len, &is_abstract)) {
      return false;
    }

    int wake_fds[2] = {-1, -1};
    if (::pipe2(wake_fds, O_NONBLOCK | O_CLOEXEC) != 0) {
      return false;
    }
    ScopedMemoryFd wake_r(wake_fds[0]);
    ScopedMemoryFd wake_w(wake_fds[1]);

    const int sfd =
        ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) return false;
    ScopedMemoryFd listen_guard(sfd);

    if (!is_abstract) {
      // Only remove a pre-existing Unix domain socket; never unlink regular
      // files, directories, or symlinks.
      struct stat existing {};
      if (::lstat(endpoint.c_str(), &existing) == 0) {
        if (!S_ISSOCK(existing.st_mode)) {
          return false;
        }
        (void)::unlink(endpoint.c_str());
      }
    }

    if (::bind(sfd, reinterpret_cast<struct sockaddr*>(&addr), addr_len) != 0) {
      return false;
    }

    dev_t bound_dev = 0;
    ino_t bound_ino = 0;
    bool has_bound_stat = false;
    if (!is_abstract) {
      (void)::chmod(endpoint.c_str(), 0600);
      struct stat bound_st {};
      if (::lstat(endpoint.c_str(), &bound_st) == 0 &&
          S_ISSOCK(bound_st.st_mode)) {
        bound_dev = bound_st.st_dev;
        bound_ino = bound_st.st_ino;
        has_bound_stat = true;
      }
    }

    if (::listen(sfd, 64) != 0) {
      if (!is_abstract && has_bound_stat) {
        SafeUnlinkSocket(endpoint, bound_dev, bound_ino);
      }
      return false;
    }

    endpoint_ = endpoint;
    is_abstract_ = is_abstract;
    bound_dev_ = bound_dev;
    bound_ino_ = bound_ino;
    has_bound_stat_ = has_bound_stat;
    listen_fd_ = std::move(listen_guard);
    wake_read_fd_ = std::move(wake_r);
    wake_write_fd_ = std::move(wake_w);
    running_.store(true, std::memory_order_release);
    try {
      worker_ = std::thread([this]() { ServeLoop(); });
    } catch (...) {
      running_.store(false, std::memory_order_release);
      listen_fd_.reset();
      wake_read_fd_.reset();
      wake_write_fd_.reset();
      if (!is_abstract_ && has_bound_stat_) {
        SafeUnlinkSocket(endpoint_, bound_dev_, bound_ino_);
      }
      endpoint_.clear();
      is_abstract_ = false;
      has_bound_stat_ = false;
      return false;
    }
    return true;
  }

  void Stop() {
    std::lock_guard<std::mutex> life_lk(lifecycle_mtx_);
    StopLocked();
  }

  bool RegisterFd(uint64_t token, int fd, uint64_t byte_size,
                  ExternalMemoryKind kind) {
    if (token == 0 || fd < 0 || byte_size == 0 ||
        !IsFdBackedExternalMemoryKind(static_cast<uint32_t>(kind))) {
      return false;
    }
    // Validate backing size when stat reports a positive regular/memfd size.
    struct stat st {};
    if (::fstat(fd, &st) == 0 && st.st_size > 0 &&
        static_cast<uint64_t>(st.st_size) < byte_size) {
      return false;
    }
    const int dup_raw = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (dup_raw < 0) return false;
    ScopedMemoryFd owned(dup_raw);

    std::lock_guard<std::mutex> lk(table_mtx_);
    auto it = entries_.find(token);
    if (it != entries_.end()) {
      it->second.fd = std::move(owned);
      it->second.byte_size = byte_size;
      it->second.kind = kind;
      order_list_.splice(order_list_.end(), order_list_, it->second.order_it);
      return true;
    }
    while (entries_.size() >= detail::kFdBrokerMaxRegisteredFds &&
           !order_list_.empty()) {
      const uint64_t oldest = order_list_.front();
      order_list_.pop_front();
      entries_.erase(oldest);
    }
    order_list_.push_back(token);
    auto order_it = std::prev(order_list_.end());
    Entry e;
    e.fd = std::move(owned);
    e.byte_size = byte_size;
    e.kind = kind;
    e.order_it = order_it;
    entries_.emplace(token, std::move(e));
    return true;
  }

  void UnregisterFd(uint64_t token) {
    std::lock_guard<std::mutex> lk(table_mtx_);
    auto it = entries_.find(token);
    if (it != entries_.end()) {
      order_list_.erase(it->second.order_it);
      entries_.erase(it);
    }
  }

  size_t RegisteredCount() const {
    std::lock_guard<std::mutex> lk(table_mtx_);
    return entries_.size();
  }

  bool IsRunning() const noexcept {
    return running_.load(std::memory_order_acquire);
  }

 private:
  struct Entry {
    ScopedMemoryFd fd;
    uint64_t byte_size = 0;
    ExternalMemoryKind kind = ExternalMemoryKind::kUnknown;
    std::list<uint64_t>::iterator order_it;
  };

  struct PendingClient {
    ScopedMemoryFd fd;
    std::chrono::steady_clock::time_point deadline;
  };

  static void SafeUnlinkSocket(const std::string& path, dev_t expected_dev,
                               ino_t expected_ino) noexcept {
    struct stat st {};
    if (::lstat(path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) &&
        st.st_dev == expected_dev && st.st_ino == expected_ino) {
      (void)::unlink(path.c_str());
    }
  }

  void StopLocked() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
      return;
    }
    if (wake_write_fd_.valid()) {
      const uint8_t b = 1;
      (void)::write(wake_write_fd_.get(), &b, 1);
    }
    if (worker_.joinable()) {
      worker_.join();
    }
    listen_fd_.reset();
    wake_read_fd_.reset();
    wake_write_fd_.reset();
    if (!is_abstract_ && has_bound_stat_ && !endpoint_.empty()) {
      SafeUnlinkSocket(endpoint_, bound_dev_, bound_ino_);
    }
    endpoint_.clear();
    is_abstract_ = false;
    has_bound_stat_ = false;
    {
      std::lock_guard<std::mutex> lk(table_mtx_);
      entries_.clear();
      order_list_.clear();
    }
  }

  void ServeLoop() {
    std::vector<PendingClient> clients;
    clients.reserve(detail::kFdBrokerMaxConcurrentClients);

    while (running_.load(std::memory_order_acquire)) {
      std::vector<struct pollfd> pfds;
      pfds.reserve(2 + clients.size());
      pfds.push_back(pollfd{listen_fd_.get(), POLLIN, 0});
      pfds.push_back(pollfd{wake_read_fd_.get(), POLLIN, 0});
      for (const auto& c : clients) {
        pfds.push_back(pollfd{c.fd.get(), POLLIN, 0});
      }

      const int poll_timeout = clients.empty() ? 200 : 50;
      const int rc = ::poll(pfds.data(), pfds.size(), poll_timeout);
      if (rc < 0) {
        if (errno == EINTR) continue;
        break;
      }

      if ((pfds[0].revents & (POLLERR | POLLNVAL)) != 0 ||
          (pfds[1].revents & (POLLERR | POLLNVAL)) != 0) {
        break;
      }

      if ((pfds[1].revents & POLLIN) != 0) {
        uint8_t drain[16];
        while (::read(wake_read_fd_.get(), drain, sizeof(drain)) > 0) {
        }
        if (!running_.load(std::memory_order_acquire)) break;
      }

      // Process ready or expired clients without blocking the loop.
      const auto now = std::chrono::steady_clock::now();
      for (size_t i = clients.size(); i > 0; --i) {
        const size_t idx = i - 1;
        const short rev = pfds[2 + idx].revents;
        bool done = false;
        if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (rev & POLLIN) == 0) {
          done = true;
        } else if ((rev & POLLIN) != 0) {
          done = HandleClientNonBlocking(clients[idx].fd.get());
        } else if (now >= clients[idx].deadline) {
          done = true;
        }
        if (done) {
          clients.erase(clients.begin() + static_cast<std::ptrdiff_t>(idx));
        }
      }

      // Accept new clients up to kFdBrokerMaxConcurrentClients.
      if ((pfds[0].revents & POLLIN) != 0) {
        while (running_.load(std::memory_order_acquire) &&
               clients.size() < detail::kFdBrokerMaxConcurrentClients) {
          const int cfd = ::accept4(listen_fd_.get(), nullptr, nullptr,
                                    SOCK_NONBLOCK | SOCK_CLOEXEC);
          if (cfd < 0) {
            if (errno == EINTR) continue;
            if (errno == EMFILE || errno == ENFILE) {
              std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            break;
          }
          ScopedMemoryFd client(cfd);
          if (!detail::CheckPeerSameUid(client.get())) {
            continue;  // Reject cross-UID peers immediately.
          }
          // Fast path: if request is already queued, serve immediately.
          if (!HandleClientNonBlocking(client.get())) {
            PendingClient pc;
            pc.fd = std::move(client);
            pc.deadline =
                std::chrono::steady_clock::now() +
                std::chrono::milliseconds(detail::kFdBrokerClientDeadlineMs);
            clients.push_back(std::move(pc));
          }
        }
      }
    }
  }

  // Returns true if the client transaction is finished (or errored) and the
  // socket should be closed; false if the request has not arrived yet.
  bool HandleClientNonBlocking(int client_fd) {
    detail::FdBrokerRequest req{};
    bool would_block = false;
    if (!detail::TryRecvFdPacket(client_fd, &req, sizeof(req), nullptr,
                                 &would_block)) {
      return !would_block;
    }

    detail::FdBrokerReply rep{};
    rep.magic = detail::kFdBrokerMagic;
    rep.token = req.token;
    if (req.magic != detail::kFdBrokerMagic || req.token == 0) {
      rep.status = EINVAL;
      (void)detail::TrySendFdPacket(client_fd, &rep, sizeof(rep), -1);
      return true;
    }

    ScopedMemoryFd dup_to_send;
    {
      std::lock_guard<std::mutex> lk(table_mtx_);
      auto it = entries_.find(req.token);
      if (it == entries_.end() || !it->second.fd.valid()) {
        rep.status = ENOENT;
      } else {
        dup_to_send = it->second.fd.Dup();
        if (!dup_to_send.valid()) {
          rep.status = errno != 0 ? errno : EMFILE;
        } else {
          rep.status = 0;
          rep.byte_size = it->second.byte_size;
          rep.kind = static_cast<uint32_t>(it->second.kind);
        }
      }
    }

    (void)detail::TrySendFdPacket(client_fd, &rep, sizeof(rep),
                                  rep.status == 0 ? dup_to_send.get() : -1);
    return true;
  }

  std::mutex lifecycle_mtx_;
  std::atomic<bool> running_{false};
  std::string endpoint_;
  bool is_abstract_ = false;
  dev_t bound_dev_ = 0;
  ino_t bound_ino_ = 0;
  bool has_bound_stat_ = false;
  ScopedMemoryFd listen_fd_;
  ScopedMemoryFd wake_read_fd_;
  ScopedMemoryFd wake_write_fd_;
  std::thread worker_;

  mutable std::mutex table_mtx_;
  std::unordered_map<uint64_t, Entry> entries_;
  std::list<uint64_t> order_list_;
};

// Connects to an ExternalMemoryFdServer over AF_UNIX SOCK_SEQPACKET and
// retrieves a kernel file descriptor by token via SCM_RIGHTS (zero payload
// copy). Enforces a single end-to-end deadline across non-blocking connect,
// sendmsg, and recvmsg, and verifies backing FD size >= reported byte_size.
inline bool FetchExternalMemoryFd(
    const std::string& endpoint, uint64_t token, int timeout_ms,
    ScopedMemoryFd* out_fd, uint64_t* out_byte_size = nullptr,
    ExternalMemoryKind* out_kind = nullptr) {
  if (endpoint.empty() || token == 0 || out_fd == nullptr) return false;
  out_fd->reset();

  struct sockaddr_un addr {};
  socklen_t addr_len = 0;
  bool is_abstract = false;
  if (!detail::BuildUnixAddress(endpoint, &addr, &addr_len, &is_abstract)) {
    return false;
  }

  const int eff_timeout = timeout_ms < 0 ? 0 : timeout_ms;
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(eff_timeout);

  const int sfd =
      ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (sfd < 0) return false;
  ScopedMemoryFd sock(sfd);

  int rc = -1;
  do {
    rc = ::connect(sfd, reinterpret_cast<struct sockaddr*>(&addr), addr_len);
  } while (rc < 0 && errno == EINTR);
  if (rc < 0) {
    if (errno != EINPROGRESS && errno != EAGAIN) return false;
    if (!detail::PollSingleFdUntil(sfd, POLLOUT, deadline)) return false;
    int so_err = 0;
    socklen_t err_len = sizeof(so_err);
    if (::getsockopt(sfd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) != 0 ||
        so_err != 0) {
      return false;
    }
  }

  detail::FdBrokerRequest req{};
  req.magic = detail::kFdBrokerMagic;
  req.reserved = 0;
  req.token = token;
  if (!detail::SendFdPacketUntil(sfd, &req, sizeof(req), -1, deadline)) {
    return false;
  }

  detail::FdBrokerReply rep{};
  ScopedMemoryFd received;
  if (!detail::RecvFdPacketUntil(sfd, &rep, sizeof(rep), deadline, &received)) {
    return false;
  }
  if (rep.magic != detail::kFdBrokerMagic || rep.status != 0 ||
      rep.token != token || rep.byte_size == 0 || !received.valid() ||
      !IsFdBackedExternalMemoryKind(rep.kind)) {
    return false;
  }

  uint64_t actual_size = 0;
  if (received.SizeBytes(&actual_size) && actual_size > 0 &&
      actual_size < rep.byte_size) {
    return false;
  }

  if (out_byte_size) *out_byte_size = rep.byte_size;
  if (out_kind) *out_kind = static_cast<ExternalMemoryKind>(rep.kind);
  *out_fd = std::move(received);
  return true;
}

}  // namespace message
}  // namespace cyber
}  // namespace apollo

CYBER_DEFINE_POD_MESSAGE(apollo::cyber::message::ExternalMemoryDescriptor, 1)

CYBER_POD_SCHEMA_CUSTOMIZE(apollo::cyber::message::ExternalMemoryDescriptor) {
  schema->SetFieldEnum("kind", {
                                   {0, "UNKNOWN"},
                                   {1, "DMA_BUF_FD"},
                                   {2, "POSIX_SHM_FD"},
                                   {3, "CUDA_IPC_MEM_HANDLE"},
                                   {4, "VULKAN_OPAQUE_FD"},
                               });
  schema->SetFieldEnum("format", {
                                     {0, "RAW_BYTES"},
                                     {1, "NV12"},
                                     {2, "RGB888"},
                                     {3, "BGR888"},
                                     {4, "RGBA8888"},
                                     {5, "FP16_TENSOR"},
                                     {6, "FP32_TENSOR"},
                                     {7, "INT8_TENSOR"},
                                 });
  schema->SetFieldBitflags("flags", {
                                        {1, "READ_ONLY"},
                                        {2, "NEEDS_DMA_SYNC"},
                                    });
}

#endif  // CYBER_MESSAGE_EXTERNAL_MEMORY_HANDLE_H_
