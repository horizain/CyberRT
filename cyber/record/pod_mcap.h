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

#ifndef CYBER_RECORD_POD_MCAP_H_
#define CYBER_RECORD_POD_MCAP_H_

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "cyber/message/pod_traits.h"

namespace apollo {
namespace cyber {
namespace record {

inline constexpr char kPodMcapSchemaEncoding[] = "cyber.pod.schema.v1";
inline constexpr char kPodMcapMessageEncoding[] = "cyber.pod.v1";

struct PodMcapIdentity {
  uint32_t version = 0;
  uint64_t type_hash = 0;
  uint64_t layout_hash = 0;  // Wire reserved; 0 legacy, opaque sentinel if opaque
  uint32_t payload_size = 0;
  bool opaque = false;
};

// Parses a complete POD1 wire frame. Returns false for non-POD1 or truncated /
// inconsistent frames so callers keep their existing raw/protobuf behavior.
inline bool ParsePodMcapIdentity(const void* data, std::size_t size,
                                 PodMcapIdentity* out) noexcept {
  if (data == nullptr || out == nullptr ||
      size < sizeof(message::PodWireHeader)) {
    return false;
  }
  message::PodWireHeader hdr{};
  std::memcpy(&hdr, data, sizeof(hdr));
  if (hdr.magic != message::kPodWireMagic ||
      hdr.flags != message::NativePodEndianFlag() ||
      hdr.payload_offset < sizeof(message::PodWireHeader) ||
      hdr.payload_offset > size || hdr.payload_size == 0 ||
      hdr.payload_size > size - hdr.payload_offset) {
    return false;
  }
  out->version = hdr.version;
  out->type_hash = hdr.type_hash;
  out->layout_hash = hdr.reserved;
  out->payload_size = hdr.payload_size;
  out->opaque = (hdr.reserved == message::kPodOpaqueLayoutHash);
  return true;
}

}  // namespace record
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_RECORD_POD_MCAP_H_
