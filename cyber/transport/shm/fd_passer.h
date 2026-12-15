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

#ifndef CYBER_TRANSPORT_SHM_FD_PASSER_H_
#define CYBER_TRANSPORT_SHM_FD_PASSER_H_

#include <unistd.h>

#include <cstddef>
#include <cstdint>

namespace apollo {
namespace cyber {
namespace transport {

/**
 * @brief Minimal RAII wrapper for a POSIX file descriptor.
 */
class ScopedFd {
 public:
  ScopedFd() = default;
  explicit ScopedFd(int fd) : fd_(fd) {}
  ~ScopedFd() { Reset(); }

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

  int get() const { return fd_; }
  bool valid() const { return fd_ >= 0; }

  int Release() {
    int old = fd_;
    fd_ = -1;
    return old;
  }

  void Reset(int new_fd = -1) {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = new_fd;
  }

 private:
  int fd_ = -1;
};

/**
 * @brief Unix domain socket SCM_RIGHTS file descriptor passing utility
 *        for DMA-BUF / memfd zero-copy cross-process sharing.
 */
class FdPasser {
 public:
  static bool SendFd(int unix_sock_fd, int fd_to_send,
                     const void* meta = nullptr, std::size_t meta_len = 0);

  static bool RecvFd(int unix_sock_fd, ScopedFd* out_fd,
                     void* meta_buf = nullptr, std::size_t meta_buf_len = 0,
                     std::size_t* out_meta_len = nullptr);
};

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_FD_PASSER_H_
