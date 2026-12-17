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

#ifndef CYBER_TRANSPORT_SHM_SHM_PERMISSIONS_H_
#define CYBER_TRANSPORT_SHM_SHM_PERMISSIONS_H_

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <thread>

namespace apollo {
namespace cyber {
namespace transport {
namespace shm_permissions {

// Opt-in group sharing is enabled only by the exact value "1".
inline bool GroupAccessEnabled() {
  const char* value = std::getenv("CYBER_SHM_GROUP_ACCESS");
  return value != nullptr && std::strcmp(value, "1") == 0;
}

inline mode_t CreateMode(mode_t default_mode) {
  return GroupAccessEnabled() ? 0660 : default_mode;
}

// Only for a descriptor returned by exclusive creation. Defeat a restrictive
// umask without touching the process umask or any pre-existing object.
inline bool FinalizeCreatedFd(int fd) {
  if (!GroupAccessEnabled()) return true;
  int rc = 0;
  do {
    rc = fchmod(fd, 0660);
  } while (rc < 0 && errno == EINTR);
  return rc == 0;
}

inline int CreateExclusive(const char* name, mode_t default_mode,
                           int extra_flags) {
  const int fd =
      shm_open(name, O_RDWR | O_CREAT | O_EXCL | extra_flags,
               CreateMode(default_mode));
  if (fd < 0) return -1;
  if (!FinalizeCreatedFd(fd)) {
    const int saved_errno = errno;
    close(fd);
    shm_unlink(name);
    errno = saved_errno;
    return -1;
  }
  return fd;
}

// Open an existing POSIX shm object read-write without O_CREAT so Linux
// sticky-directory protected_regular allows same-group cross-UID access.
// Optionally retry EACCES briefly while a creator may still be applying
// fchmod(). Callers serialized by MappingLock can disable the retry.
inline int OpenExistingReadWrite(const char* name, int extra_flags,
                                 bool retry_on_eacces) {
  constexpr int kMaxRetries = 100;
  constexpr auto kRetryDelay = std::chrono::microseconds(100);
  for (int retry = 0;; ++retry) {
    const int fd = shm_open(name, O_RDWR | extra_flags, 0);
    if (fd >= 0) return fd;
    const int saved_errno = errno;
    if (saved_errno != EACCES || !GroupAccessEnabled() || !retry_on_eacces ||
        retry >= kMaxRetries) {
      errno = saved_errno;
      return -1;
    }
    std::this_thread::sleep_for(kRetryDelay);
  }
}

}  // namespace shm_permissions
}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_SHM_PERMISSIONS_H_
