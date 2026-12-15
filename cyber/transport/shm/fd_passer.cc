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

  uint8_t dummy = 0xA5;
  struct iovec iov {};
  if (meta != nullptr && meta_len > 0) {
    iov.iov_base = const_cast<void*>(meta);
    iov.iov_len = meta_len;
  } else {
    iov.iov_base = &dummy;
    iov.iov_len = sizeof(dummy);
  }

  alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int))];
  std::memset(cmsg_buf, 0, sizeof(cmsg_buf));

  struct msghdr msg {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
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

  return n > 0;
}

bool FdPasser::RecvFd(int unix_sock_fd, ScopedFd* out_fd, void* meta_buf,
                      std::size_t meta_buf_len, std::size_t* out_meta_len) {
  if (unix_sock_fd < 0 || out_fd == nullptr) {
    return false;
  }
  out_fd->Reset();

  uint8_t dummy = 0;
  struct iovec iov {};
  if (meta_buf != nullptr && meta_buf_len > 0) {
    iov.iov_base = meta_buf;
    iov.iov_len = meta_buf_len;
  } else {
    iov.iov_base = &dummy;
    iov.iov_len = sizeof(dummy);
  }

  alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int))];
  std::memset(cmsg_buf, 0, sizeof(cmsg_buf));

  struct msghdr msg {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg_buf;
  msg.msg_controllen = sizeof(cmsg_buf);

  ssize_t n = -1;
  do {
    n = ::recvmsg(unix_sock_fd, &msg, MSG_CMSG_CLOEXEC);
  } while (n < 0 && errno == EINTR);

  if (n <= 0 || (msg.msg_flags & MSG_CTRUNC)) {
    return false;
  }

  if (out_meta_len != nullptr) {
    *out_meta_len = static_cast<std::size_t>(n);
  }

  for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
       cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
        cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
      int received_fd = -1;
      std::memcpy(&received_fd, CMSG_DATA(cmsg), sizeof(int));
      if (received_fd >= 0) {
        out_fd->Reset(received_fd);
        return true;
      }
    }
  }

  return false;
}

}  // namespace transport
}  // namespace cyber
}  // namespace apollo
