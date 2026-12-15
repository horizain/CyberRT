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

#include "cyber/transport/shm/fd_passer.h"

#include <sys/socket.h>
#include <sys/types.h>

#include <cerrno>
#include <cstring>

namespace apollo {
namespace cyber {
namespace transport {

bool FdPasser::SendFd(int unix_sock_fd, int fd_to_send, const void* meta,
                      std::size_t meta_len) {
  if (unix_sock_fd < 0 || fd_to_send < 0) {
    return false;
  }
  if (meta == nullptr && meta_len > 0) {
    return false;
  }

  // 1-byte framing prefix: 0 = empty metadata, 1 = payload metadata follows.
  uint8_t has_meta = (meta != nullptr && meta_len > 0) ? 1 : 0;
  struct iovec iov[2] = {};
  iov[0].iov_base = &has_meta;
  iov[0].iov_len = sizeof(has_meta);
  std::size_t iov_cnt = 1;
  std::size_t expected_bytes = sizeof(has_meta);

  if (has_meta) {
    iov[1].iov_base = const_cast<void*>(meta);
    iov[1].iov_len = meta_len;
    iov_cnt = 2;
    expected_bytes += meta_len;
  }

  alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int))];
  std::memset(cmsg_buf, 0, sizeof(cmsg_buf));

  struct msghdr msg {};
  msg.msg_iov = iov;
  msg.msg_iovlen = iov_cnt;
  msg.msg_control = cmsg_buf;
  msg.msg_controllen = sizeof(cmsg_buf);

  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  std::memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

  ssize_t n = -1;
  do {
    n = ::sendmsg(unix_sock_fd, &msg, MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);

  return n >= 0 && static_cast<std::size_t>(n) == expected_bytes;
}

bool FdPasser::RecvFd(int unix_sock_fd, ScopedFd* out_fd, void* meta_buf,
                      std::size_t meta_buf_len, std::size_t* out_meta_len) {
  if (out_meta_len != nullptr) {
    *out_meta_len = 0;
  }
  if (unix_sock_fd < 0 || out_fd == nullptr) {
    return false;
  }
  if (meta_buf == nullptr && meta_buf_len > 0) {
    return false;
  }
  out_fd->Reset();

  uint8_t has_meta = 0;
  struct iovec iov[2] = {};
  iov[0].iov_base = &has_meta;
  iov[0].iov_len = sizeof(has_meta);
  std::size_t iov_cnt = 1;

  if (meta_buf != nullptr && meta_buf_len > 0) {
    iov[1].iov_base = meta_buf;
    iov[1].iov_len = meta_buf_len;
    iov_cnt = 2;
  }

  // Room for multiple fds in case peer sends extra fds so we can detect & close.
  alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int) * 4)];
  std::memset(cmsg_buf, 0, sizeof(cmsg_buf));

  struct msghdr msg {};
  msg.msg_iov = iov;
  msg.msg_iovlen = iov_cnt;
  msg.msg_control = cmsg_buf;
  msg.msg_controllen = sizeof(cmsg_buf);

  ssize_t n = -1;
  do {
    n = ::recvmsg(unix_sock_fd, &msg, MSG_CMSG_CLOEXEC);
  } while (n < 0 && errno == EINTR);

  const bool truncated =
      (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) != 0;

  // Always walk ALL SCM_RIGHTS control messages to avoid leaking extra fds
  // even on error/truncation paths.
  int first_fd = -1;
  for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
       cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
        cmsg->cmsg_len >= CMSG_LEN(0)) {
      const std::size_t data_bytes = cmsg->cmsg_len - CMSG_LEN(0);
      const std::size_t num_fds = data_bytes / sizeof(int);
      const unsigned char* data_ptr = CMSG_DATA(cmsg);
      for (std::size_t i = 0; i < num_fds; ++i) {
        int fd = -1;
        std::memcpy(&fd, data_ptr + i * sizeof(int), sizeof(int));
        if (fd < 0) {
          continue;
        }
        if (n > 0 && !truncated && first_fd < 0) {
          first_fd = fd;
        } else {
          ::close(fd);
        }
      }
    }
  }

  if (n <= 0 || truncated || first_fd < 0) {
    if (first_fd >= 0) {
      ::close(first_fd);
    }
    return false;
  }

  std::size_t actual_meta_len = 0;
  if (has_meta != 0) {
    actual_meta_len = static_cast<std::size_t>(n) - sizeof(has_meta);
  }
  if (out_meta_len != nullptr) {
    *out_meta_len = actual_meta_len;
  }

  out_fd->Reset(first_fd);
  return true;
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
