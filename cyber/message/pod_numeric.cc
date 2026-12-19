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

#include "cyber/message/pod_numeric.h"

#include <bit>
#include <cfloat>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>

#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 11
#define CYBER_POD_NUMERIC_USE_TO_CHARS 1
#include <charconv>
#endif

#include "cyber/message/pod_decoder.h"

namespace apollo {
namespace cyber {
namespace message {

namespace {

constexpr size_t kMaxIndices = pod_reflect::kMaxPodArrayDimensions;

bool Fail(std::string* error, const char* msg) {
  if (error != nullptr) *error = msg;
  return false;
}

bool WidthMatches(PodFieldType type, uint32_t elem_size) noexcept {
  switch (type) {
    case PodFieldType::kBool:
    case PodFieldType::kChar:
    case PodFieldType::kInt8:
    case PodFieldType::kUInt8:
      return elem_size == 1;
    case PodFieldType::kInt16:
    case PodFieldType::kUInt16:
      return elem_size == 2;
    case PodFieldType::kInt32:
    case PodFieldType::kUInt32:
    case PodFieldType::kFloat32:
      return elem_size == 4;
    case PodFieldType::kInt64:
    case PodFieldType::kUInt64:
    case PodFieldType::kFloat64:
      return elem_size == 8;
    case PodFieldType::kEnum:
      return elem_size == 1 || elem_size == 2 || elem_size == 4 ||
             elem_size == 8;
    case PodFieldType::kStruct:
    case PodFieldType::kUnknown:
      return elem_size > 0;
  }
  return false;
}

bool IsResolvableNumeric(PodFieldType t) noexcept {
  switch (t) {
    case PodFieldType::kBool:
    case PodFieldType::kInt8:
    case PodFieldType::kUInt8:
    case PodFieldType::kInt16:
    case PodFieldType::kUInt16:
    case PodFieldType::kInt32:
    case PodFieldType::kUInt32:
    case PodFieldType::kInt64:
    case PodFieldType::kUInt64:
    case PodFieldType::kFloat32:
    case PodFieldType::kFloat64:
    case PodFieldType::kEnum:
      return true;
    default:
      return false;
  }
}

bool ParseU32Index(std::string_view s, size_t* pos, uint32_t* out) {
  const size_t start = *pos;
  uint64_t v = 0;
  while (*pos < s.size() && s[*pos] >= '0' && s[*pos] <= '9') {
    const uint32_t d = static_cast<uint32_t>(s[*pos] - '0');
    if (v > (static_cast<uint64_t>(UINT32_MAX) - d) / 10) return false;
    v = v * 10 + d;
    ++*pos;
  }
  if (*pos == start) return false;
  if (*pos >= s.size() || s[*pos] != ']') return false;
  ++*pos;
  *out = static_cast<uint32_t>(v);
  return true;
}

bool ReadWireUnsigned(const uint8_t* p, size_t n, bool wire_little,
                      uint64_t* out) noexcept {
  if (n == 0 || n > 8) return false;
  uint8_t bytes[8];
  std::memcpy(bytes, p, n);
  uint64_t v = 0;
  if (wire_little) {
    for (size_t i = 0; i < n; ++i) {
      v |= static_cast<uint64_t>(bytes[i]) << (8 * i);
    }
  } else {
    for (size_t i = 0; i < n; ++i) {
      v = (v << 8) | static_cast<uint64_t>(bytes[i]);
    }
  }
  *out = v;
  return true;
}

int64_t SignExtend(uint64_t raw, size_t n) noexcept {
  if (n < 8) {
    const uint64_t bits = n * 8;
    const uint64_t mask = (uint64_t{1} << bits) - 1;
    raw &= mask;
    if (raw & (uint64_t{1} << (bits - 1))) raw |= ~mask;
  }
  return std::bit_cast<int64_t>(raw);
}

#if defined(CYBER_POD_NUMERIC_USE_TO_CHARS)
template <typename T>
bool FormatShortestDecimal(T value, std::string* out) {
  char buf[128];
  const auto res = std::to_chars(buf, buf + sizeof(buf), value,
                                 std::chars_format::general);
  if (res.ec != std::errc()) return false;
  out->assign(buf, res.ptr);
  return true;
}
#endif

std::string FormatDecimal(long double value) {
#if defined(CYBER_POD_NUMERIC_USE_TO_CHARS)
  {
    std::string out;
    if (static_cast<long double>(static_cast<float>(value)) == value &&
        FormatShortestDecimal(static_cast<float>(value), &out)) {
      return out;
    }
    if (static_cast<long double>(static_cast<double>(value)) == value &&
        FormatShortestDecimal(static_cast<double>(value), &out)) {
      return out;
    }
    if (FormatShortestDecimal(value, &out)) return out;
  }
#endif
  char buf[128];
  char* end = nullptr;
  if (static_cast<long double>(static_cast<float>(value)) == value) {
    const float target = static_cast<float>(value);
    for (int prec = 1; prec <= 9; ++prec) {
      std::snprintf(buf, sizeof(buf), "%.*g", prec, target);
      const float parsed = std::strtof(buf, &end);
      if (end != buf && *end == '\0' && parsed == target) return buf;
    }
  } else if (static_cast<long double>(static_cast<double>(value)) == value) {
    const double target = static_cast<double>(value);
    for (int prec = 1; prec <= 17; ++prec) {
      std::snprintf(buf, sizeof(buf), "%.*g", prec, target);
      const double parsed = std::strtod(buf, &end);
      if (end != buf && *end == '\0' && parsed == target) return buf;
    }
  } else {
    for (int prec = 1; prec <= LDBL_DECIMAL_DIG; ++prec) {
      std::snprintf(buf, sizeof(buf), "%.*Lg", prec, value);
      const long double parsed = std::strtold(buf, &end);
      if (end != buf && *end == '\0' && parsed == value) return buf;
    }
  }
  std::snprintf(buf, sizeof(buf), "%.*Lg", LDBL_DECIMAL_DIG, value);
  return buf;
}

}  // namespace

bool ResolvePodNumericField(const PodSchemaDesc& schema, std::string_view path,
                            PodNumericField* out, std::string* error) {
  if (error != nullptr) error->clear();
  if (out == nullptr) return Fail(error, "null output descriptor");
  *out = PodNumericField{};
  if (path.empty()) return Fail(error, "empty path");
  uint64_t recomputed = 0;
  if (!ValidatePodFieldSchema(schema, &recomputed, error)) return false;

  const std::vector<PodFieldDesc>* fields = &schema.fields;
  uint64_t base_offset = 0;
  size_t pos = 0;
  size_t depth = 0;
  std::vector<uint32_t> indices;
  while (true) {
    if (pos >= path.size()) return Fail(error, "truncated path");
    const size_t name_start = pos;
    while (pos < path.size() && path[pos] != '.' && path[pos] != '[' &&
           path[pos] != ']') {
      const unsigned char c = static_cast<unsigned char>(path[pos]);
      if (c <= 0x20 || c == 0x7F) {
        return Fail(error, "invalid character in field path");
      }
      ++pos;
    }
    if (pos == name_start) return Fail(error, "empty path segment");
    const std::string_view name = path.substr(name_start, pos - name_start);

    indices.clear();
    while (pos < path.size() && path[pos] == '[') {
      ++pos;
      if (indices.size() >= kMaxIndices) {
        return Fail(error, "too many array indices");
      }
      uint32_t idx = 0;
      if (!ParseU32Index(path, &pos, &idx)) {
        return Fail(error, "malformed array index");
      }
      indices.push_back(idx);
    }
    if (pos < path.size() && path[pos] == ']') {
      return Fail(error, "unmatched ']' in path");
    }
    const bool last = (pos == path.size());
    if (!last) {
      if (path[pos] != '.' || pos + 1 == path.size()) {
        return Fail(error, "malformed path separator");
      }
      ++pos;
    }

    const PodFieldDesc* field = nullptr;
    for (const auto& candidate : *fields) {
      if (candidate.name == name) {
        if (field != nullptr) return Fail(error, "ambiguous field name");
        field = &candidate;
      }
    }
    if (field == nullptr) return Fail(error, "field not found");

    uint64_t linear = 0;
    if (field->IsArray()) {
      if (indices.size() != field->dims.size()) {
        return Fail(error, "incomplete or extra array index sequence");
      }
      for (size_t i = 0; i < indices.size(); ++i) {
        if (indices[i] >= field->dims[i]) {
          return Fail(error, "array index out of bounds");
        }
        linear = linear * field->dims[i] + indices[i];
      }
    } else if (!indices.empty()) {
      return Fail(error, "index applied to non-array field");
    }

    if (linear > std::numeric_limits<uint64_t>::max() / field->elem_size ||
        linear * field->elem_size >
            std::numeric_limits<uint64_t>::max() - field->offset) {
      return Fail(error, "array offset overflow");
    }
    const uint64_t rel =
        static_cast<uint64_t>(field->offset) + linear * field->elem_size;
    if (base_offset > schema.size || rel > schema.size - base_offset ||
        field->elem_size > schema.size - base_offset - rel) {
      return Fail(error, "resolved field exceeds schema bounds");
    }
    const uint64_t abs_offset = base_offset + rel;

    if (last) {
      if (!IsResolvableNumeric(field->type)) {
        return Fail(error, "field is not a supported numeric scalar");
      }
      if (!WidthMatches(field->type, field->elem_size) ||
          field->elem_size > 8) {
        return Fail(error, "field width mismatch");
      }
      out->offset = abs_offset;
      out->type = static_cast<uint8_t>(field->type);
      out->elem_size = static_cast<uint8_t>(field->elem_size);
      out->enum_signed = field->enum_signed;
      out->type_hash = schema.type_hash;
      out->layout_hash = recomputed;
      out->payload_size = schema.size;
      out->version = schema.version;
      out->valid = true;
      return true;
    }

    if (field->type != PodFieldType::kStruct || field->nested_fields.empty()) {
      return Fail(error, "path traverses a non-struct or opaque field");
    }
    if (++depth > pod_reflect::kMaxReflectDepth) {
      return Fail(error, "path nesting too deep");
    }
    base_offset = abs_offset;
    fields = &field->nested_fields;
  }
}

bool ReadPodNumericField(const PodNumericField& field, const void* wire,
                         size_t size, long double* value,
                         bool allow_partial_payload) noexcept {
  if (!field.valid || wire == nullptr || value == nullptr) return false;
  if (field.elem_size == 0 || field.elem_size > 8) return false;
  const auto type = static_cast<PodFieldType>(field.type);
  if (!IsResolvableNumeric(type) || !WidthMatches(type, field.elem_size)) {
    return false;
  }

  PodWireHeader hdr{};
  size_t avail = 0;
  bool truncated = false;
  if (!TryParsePodWireHeader(wire, size, &hdr, &avail, &truncated)) {
    return false;
  }
  if (hdr.payload_offset > size) return false;
  if (!allow_partial_payload) {
    if (truncated || avail < hdr.payload_size) return false;
    if (hdr.payload_size > size - hdr.payload_offset) return false;
  }
  if (hdr.type_hash != field.type_hash || hdr.version != field.version ||
      hdr.payload_size != field.payload_size) {
    return false;
  }
  if (hdr.reserved == kPodOpaqueLayoutHash) return false;
  if (hdr.reserved != 0 && hdr.reserved != field.layout_hash) return false;
  if (field.layout_hash == 0 || field.layout_hash == kPodOpaqueLayoutHash) {
    return false;
  }
  if (field.offset > hdr.payload_size ||
      field.elem_size > hdr.payload_size - field.offset) {
    return false;
  }
  if (allow_partial_payload &&
      (field.offset > avail || field.elem_size > avail - field.offset)) {
    return false;
  }

  const auto* payload =
      static_cast<const uint8_t*>(wire) + hdr.payload_offset;
  const uint8_t* p = payload + field.offset;
  const bool wire_little = (hdr.flags == kPodFlagLittleEndian);
  uint64_t raw = 0;
  if (!ReadWireUnsigned(p, field.elem_size, wire_little, &raw)) return false;

  switch (type) {
    case PodFieldType::kBool:
      if (raw > 1) return false;
      *value = raw ? 1.0L : 0.0L;
      return true;
    case PodFieldType::kInt8:
    case PodFieldType::kInt16:
    case PodFieldType::kInt32:
    case PodFieldType::kInt64:
      *value = static_cast<long double>(SignExtend(raw, field.elem_size));
      return true;
    case PodFieldType::kUInt8:
    case PodFieldType::kUInt16:
    case PodFieldType::kUInt32:
    case PodFieldType::kUInt64:
      *value = static_cast<long double>(raw);
      return true;
    case PodFieldType::kEnum:
      if (field.enum_signed) {
        *value = static_cast<long double>(SignExtend(raw, field.elem_size));
      } else {
        *value = static_cast<long double>(raw);
      }
      return true;
    case PodFieldType::kFloat32: {
      const float f = std::bit_cast<float>(static_cast<uint32_t>(raw));
      if (!std::isfinite(f)) return false;
      *value = static_cast<long double>(f);
      return true;
    }
    case PodFieldType::kFloat64: {
      const double d = std::bit_cast<double>(raw);
      if (!std::isfinite(d)) return false;
      *value = static_cast<long double>(d);
      return true;
    }
    default:
      return false;
  }
}

std::string FormatPodNumericValue(long double value) {
  if (std::isnan(value)) return "nan";
  if (std::isinf(value)) return value < 0 ? "-inf" : "inf";
  if (value == 0) return "0";
  if (std::trunc(value) == value) {
    if (value >= 0 && value < 18446744073709551616.0L) {
      return std::to_string(static_cast<uint64_t>(value));
    }
    if (value >= -9223372036854775808.0L && value < 9223372036854775808.0L) {
      return std::to_string(static_cast<int64_t>(value));
    }
  }
  return FormatDecimal(value);
}

}  // namespace message
}  // namespace cyber
}  // namespace apollo
