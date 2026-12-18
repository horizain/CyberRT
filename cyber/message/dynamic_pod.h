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

#ifndef CYBER_MESSAGE_DYNAMIC_POD_H_
#define CYBER_MESSAGE_DYNAMIC_POD_H_

#include <cstddef>
#include <cstdint>
#include <limits>

namespace apollo {
namespace cyber {
namespace message {
namespace dynamic_pod {

inline constexpr uint32_t kMagic = 0x43504450u;  // "CPDP"
inline constexpr uint32_t kVersion = 1u;
inline constexpr size_t kMaxFrameBytes = 32u * 1024u * 1024u;

// Rounds `value` up to a power-of-two alignment without overflowing.
inline bool AlignUp(uint64_t value, uint64_t align, uint64_t* out) {
  if (out == nullptr || align == 0 || (align & (align - 1)) != 0) {
    return false;
  }
  if (value > std::numeric_limits<uint64_t>::max() - (align - 1)) {
    return false;
  }
  *out = (value + align - 1) & ~(align - 1);
  return true;
}

// Returns `value * count` or false on overflow.
inline bool CheckedMul(uint64_t value, uint64_t count, uint64_t* out) {
  if (out == nullptr) {
    return false;
  }
  if (value != 0 && count > std::numeric_limits<uint64_t>::max() / value) {
    return false;
  }
  *out = value * count;
  return true;
}

// Serialized booleans are stored as uint8_t to avoid reading an invalid
// (non-0/1) byte through a C++ bool lvalue.
inline bool IsValidBool(uint8_t value) { return value <= 1u; }

}  // namespace dynamic_pod
}  // namespace message
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_MESSAGE_DYNAMIC_POD_H_
