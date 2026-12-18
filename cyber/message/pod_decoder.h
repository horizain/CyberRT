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

#ifndef CYBER_MESSAGE_POD_DECODER_H_
#define CYBER_MESSAGE_POD_DECODER_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cyber/message/pod_schema.h"
#include "cyber/message/pod_traits.h"

namespace apollo {
namespace cyber {
namespace message {

// Parses and validates a PodWireHeader prefix from raw wire bytes (including
// truncated Zenoh preview prefixes where `size < payload_offset + payload_size`).
bool TryParsePodWireHeader(const void* data, size_t size, PodWireHeader* out,
                           size_t* available_payload_bytes = nullptr,
                           bool* payload_truncated = nullptr) noexcept;

enum class PodDecodeStatus : uint8_t {
  kNotPod = 0,
  kOk = 1,
  kSchemaPending = 2,
  kSchemaNotFound = 3,
  kLayoutConflict = 4,
};

struct PodArrayStats {
  bool valid = false;  // True ONLY when entire array falls in captured payload.
  uint64_t count = 0;
  double min_val = 0.0;
  double max_val = 0.0;
  double mean_val = 0.0;
};

enum class PodRowKind : uint8_t {
  kField = 0,          // Scalar / enum / bitflags / string field
  kStructHeader = 1,   // Expandable/collapsible nested struct header
  kArrayHeader = 2,    // Expandable/collapsible array header
  kArrayStat = 3,      // Indented min / max / mean line under numeric array
  kArrayElement = 4,   // Expanded array element `[i]`
  kInfoNote = 5,       // Informational line (e.g. `... (N more elements)`)
};

struct DecodedPodRow {
  PodRowKind kind = PodRowKind::kField;
  std::string path;       // Canonical dot path (used for expand/change state)
  std::string label;      // Display name (leaf field name or `[idx]` or `min`)
  std::string type_label; // e.g. `float32[3600]`, `Vec3`
  std::string value;      // Formatted value
  int depth = 0;
  bool expandable = false;
  bool expanded = false;
  bool truncated = false;  // Field outside captured Zenoh preview prefix
  bool changed = false;    // Value changed compared to prev_values snapshot
};

struct PodDecodeOptions {
  // Dot paths of currently expanded arrays / nested structs.
  // Note: nested structs are expanded by default unless listed in
  // `collapsed_paths`; arrays are collapsed by default unless listed in
  // `expanded_paths` (or `expand_all == true`).
  const std::unordered_set<std::string>* expanded_paths = nullptr;
  const std::unordered_set<std::string>* collapsed_paths = nullptr;
  bool expand_all = false;
  bool collapse_all = false;

  // Max array elements to materialize when an array is expanded.
  size_t max_array_elements = 64;

  // Optional case-insensitive substring filter applied to field path/name/type.
  std::string field_filter;

  // Optional previous frame values (`path -> value`) for change highlighting.
  const std::unordered_map<std::string, std::string>* prev_values = nullptr;
};

struct DecodedPodMessage {
  PodDecodeStatus status = PodDecodeStatus::kNotPod;
  PodWireHeader header{};
  bool wire_little_endian = true;
  bool payload_truncated = false;
  size_t available_payload_bytes = 0;

  std::string type_name;
  uint32_t version = 0;
  uint64_t type_hash = 0;
  uint64_t layout_hash = 0;
  bool layout_verified = false;
  std::string status_detail;

  std::vector<DecodedPodRow> rows;
  // Snapshot of current scalar/summary values (`path -> value`) that the caller
  // can store for next-frame change highlighting.
  std::unordered_map<std::string, std::string> current_values;
};

// Decodes a POD wire buffer using `schema` (which may be nullptr if unknown).
// Performs layout-hash/version/size validation, endian conversion, truncation
// handling, numeric array statistics (only when complete), field filtering,
// and changed-value diffing.
void DecodePodPayload(const void* data, size_t size,
                      const PodSchemaDesc* schema,
                      const PodDecodeOptions& opts, DecodedPodMessage* out);

// Formats a single DecodedPodRow into an aligned human-readable line.
std::string FormatDecodedPodRow(const DecodedPodRow& row,
                                size_t name_col_width = 20);

// Formats a complete DecodedPodMessage (metadata header + rows) into lines.
std::vector<std::string> FormatDecodedPodLines(const DecodedPodMessage& msg);

}  // namespace message
}  // namespace cyber
}  // namespace apollo

#endif  // CYBER_MESSAGE_POD_DECODER_H_
