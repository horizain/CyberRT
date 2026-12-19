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

#ifndef CYBER_MESSAGE_POD_NUMERIC_H_
#define CYBER_MESSAGE_POD_NUMERIC_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "cyber/message/pod_schema.h"

namespace apollo {
namespace cyber {
namespace message {

// Precompiled single-field scalar descriptor. Cheap to copy, default
// constructible (invalid until resolved).
struct PodNumericField {
  uint64_t offset = 0;      // Absolute byte offset within payload
  uint64_t type_hash = 0;
  uint64_t layout_hash = 0;  // Recomputed schema layout fingerprint
  uint32_t payload_size = 0;
  uint32_t version = 0;
  uint8_t type = 0;  // PodFieldType
  uint8_t elem_size = 0;
  bool enum_signed = false;
  bool valid = false;
};

// Resolves `path` (dot-separated struct path with complete array index
// sequences, e.g. "pose.position.x", "cov[1][2]", "items[2].gear") against a
// validated POD schema into a precompiled scalar descriptor.
bool ResolvePodNumericField(const PodSchemaDesc& schema, std::string_view path,
                            PodNumericField* out, std::string* error = nullptr);

// Reads one scalar numeric value (integer, float, bool, enum) from a POD1 wire
// buffer. Exact layout, legacy reserved==0 allowed when schema is known, opaque
// frames rejected, no non-finite floats. When `allow_partial_payload` is false
// the full declared payload must be captured; when true a truncated payload is
// accepted if all bytes of the target field are present and within payload.
bool ReadPodNumericField(const PodNumericField& field, const void* wire,
                         size_t size, long double* value,
                         bool allow_partial_payload = false) noexcept;

// Formats a numeric value preserving exact int64/uint64 (e.g. nanosecond
// timestamps) and using concise round-trip precision for floating values.
std::string FormatPodNumericValue(long double value);

}  // namespace message
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_MESSAGE_POD_NUMERIC_H_
