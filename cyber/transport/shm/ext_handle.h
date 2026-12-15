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

#ifndef CYBER_TRANSPORT_SHM_EXT_HANDLE_H_
#define CYBER_TRANSPORT_SHM_EXT_HANDLE_H_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace apollo {
namespace cyber {
namespace transport {

/**
 * @brief Opaque, trivially-copyable external memory handle for zero-copy
 *        same-host cross-process hardware buffer handoff (DMA-BUF, CUDA IPC,
 *        Vulkan). Native host byte order (same-architecture IPC contract).
 *
 * Fixed 40-byte wire layout compatible with SHM block headers and SCM_RIGHTS
 * out-of-band file descriptor passing.
 */
struct ExtHandle {
  enum class Kind : uint32_t {
    kNone = 0,
    kDmaBufFd = 1,
    kCudaIpc = 2,
    kVulkanMem = 3,
  };

  Kind kind = Kind::kNone;
  uint32_t flags = 0;
  uint64_t size = 0;
  uint8_t meta[24] = {0};

  static ExtHandle MakeDmaBuf(uint64_t bytes, uint32_t dma_flags = 0,
                              uint64_t offset = 0, uint32_t stride = 0,
                              uint32_t format_fourcc = 0) {
    ExtHandle h;
    h.kind = Kind::kDmaBufFd;
    h.flags = dma_flags;
    h.size = bytes;
    std::memcpy(h.meta, &offset, sizeof(offset));
    std::memcpy(h.meta + 8, &stride, sizeof(stride));
    std::memcpy(h.meta + 12, &format_fourcc, sizeof(format_fourcc));
    return h;
  }

  uint64_t DmaBufOffset() const {
    uint64_t v = 0;
    std::memcpy(&v, meta, sizeof(v));
    return v;
  }

  uint32_t DmaBufStride() const {
    uint32_t v = 0;
    std::memcpy(&v, meta + 8, sizeof(v));
    return v;
  }

  uint32_t DmaBufFormat() const {
    uint32_t v = 0;
    std::memcpy(&v, meta + 12, sizeof(v));
    return v;
  }

  bool Valid() const {
    const bool known_kind =
        (kind == Kind::kDmaBufFd || kind == Kind::kCudaIpc ||
         kind == Kind::kVulkanMem);
    return known_kind && size > 0;
  }
};

static_assert(sizeof(ExtHandle) == 40, "ExtHandle wire size must be 40 bytes");
static_assert(alignof(ExtHandle) == 8, "ExtHandle alignment must be 8 bytes");
static_assert(offsetof(ExtHandle, meta) == 16,
              "ExtHandle::meta offset must be 16 bytes");
static_assert(std::is_trivially_copyable_v<ExtHandle>,
              "ExtHandle must be trivially copyable");
static_assert(std::is_standard_layout_v<ExtHandle>,
              "ExtHandle must have standard layout");

}  // namespace transport
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_TRANSPORT_SHM_EXT_HANDLE_H_
