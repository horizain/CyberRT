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

#include "cyber/message/pod_decoder.h"

#include <algorithm>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <limits>
#include <locale>
#include <sstream>

namespace apollo {
namespace cyber {
namespace message {

namespace {

inline bool NativeIsLittleEndian() noexcept {
  return std::endian::native == std::endian::little;
}

inline uint16_t ByteSwap16(uint16_t v) noexcept {
  return static_cast<uint16_t>((v >> 8) | (v << 8));
}

inline uint32_t ByteSwap32(uint32_t v) noexcept {
  return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
         ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}

inline uint64_t ByteSwap64(uint64_t v) noexcept {
  return ((v & 0x00000000000000FFull) << 56) |
         ((v & 0x000000000000FF00ull) << 40) |
         ((v & 0x0000000000FF0000ull) << 24) |
         ((v & 0x00000000FF000000ull) << 8) |
         ((v & 0x000000FF00000000ull) >> 8) |
         ((v & 0x0000FF0000000000ull) >> 24) |
         ((v & 0x00FF000000000000ull) >> 40) |
         ((v & 0xFF00000000000000ull) >> 56);
}

template <typename T>
T ReadWireScalar(const uint8_t* ptr, bool need_swap) noexcept {
  T val{};
  std::memcpy(&val, ptr, sizeof(T));
  if (!need_swap || sizeof(T) == 1) return val;
  if constexpr (sizeof(T) == 2) {
    uint16_t bits = 0;
    std::memcpy(&bits, &val, 2);
    bits = ByteSwap16(bits);
    std::memcpy(&val, &bits, 2);
  } else if constexpr (sizeof(T) == 4) {
    uint32_t bits = 0;
    std::memcpy(&bits, &val, 4);
    bits = ByteSwap32(bits);
    std::memcpy(&val, &bits, 4);
  } else if constexpr (sizeof(T) == 8) {
    uint64_t bits = 0;
    std::memcpy(&bits, &val, 8);
    bits = ByteSwap64(bits);
    std::memcpy(&val, &bits, 8);
  }
  return val;
}

std::string ToLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string FormatFloat(double v, bool is_f32) {
  if (std::isnan(v)) return "NaN";
  if (std::isinf(v)) return v > 0 ? "+Inf" : "-Inf";
  char buf[64];
  const double av = std::fabs(v);
  if (av != 0.0 && (av >= 1e7 || av < 1e-4)) {
    std::snprintf(buf, sizeof(buf), is_f32 ? "%+.4e" : "%+.6e", v);
  } else {
    std::snprintf(buf, sizeof(buf), is_f32 ? "%+.4f" : "%+.6f", v);
  }
  return std::string(buf);
}

std::string FormatStatNum(double v) {
  if (std::isnan(v)) return "NaN";
  if (std::isinf(v)) return v > 0 ? "+Inf" : "-Inf";
  char buf[64];
  const double av = std::fabs(v);
  if (av != 0.0 && (av >= 1e7 || av < 1e-4)) {
    std::snprintf(buf, sizeof(buf), "%.4e", v);
  } else {
    std::snprintf(buf, sizeof(buf), "%.3f", v);
  }
  return std::string(buf);
}

bool IsIntegerFieldType(PodFieldType t) noexcept {
  switch (t) {
    case PodFieldType::kInt8:
    case PodFieldType::kUInt8:
    case PodFieldType::kInt16:
    case PodFieldType::kUInt16:
    case PodFieldType::kInt32:
    case PodFieldType::kUInt32:
    case PodFieldType::kInt64:
    case PodFieldType::kUInt64:
      return true;
    default:
      return false;
  }
}

// Formats an exact integer-array mean using 128-bit integer arithmetic so
// nanosecond-scale differences in 64-bit timestamps survive rounding.
std::string FormatIntegerMean(bool is_signed, __int128 sum_s,
                              unsigned __int128 sum_u, uint64_t count) {
  if (count == 0) return "0.000";
  bool negative = false;
  unsigned __int128 mag = 0;
  if (is_signed) {
    if (sum_s < 0) {
      negative = true;
      mag = static_cast<unsigned __int128>(-sum_s);
    } else {
      mag = static_cast<unsigned __int128>(sum_s);
    }
  } else {
    mag = sum_u;
  }
  uint64_t q = static_cast<uint64_t>(mag / count);
  const unsigned __int128 r = mag % count;
  unsigned __int128 scaled =
      (r * 1000000000u + static_cast<unsigned __int128>(count / 2)) / count;
  if (scaled >= 1000000000u) {
    ++q;
    scaled -= 1000000000u;
  }
  char frac_buf[16];
  std::snprintf(frac_buf, sizeof(frac_buf), "%09u",
                static_cast<unsigned>(scaled));
  std::string frac(frac_buf);
  while (frac.size() > 3 && frac.back() == '0') frac.pop_back();
  std::string out;
  if (negative) out.push_back('-');
  out += std::to_string(q);
  out.push_back('.');
  out += frac;
  return out;
}

constexpr uint64_t kArrayHashSeed = 14695981039346656037ull;
constexpr uint64_t kArrayHashPrime = 1099511628211ull;

inline uint64_t MixArrayHashU64(uint64_t h, uint64_t v) noexcept {
  h ^= v;
  h *= kArrayHashPrime;
  return h ^ (h >> 32);
}

inline uint64_t HashArrayBytes(uint64_t h, const uint8_t* ptr,
                               size_t len) noexcept {
  size_t i = 0;
  while (len - i >= 8) {
    uint64_t v = 0;
    std::memcpy(&v, ptr + i, sizeof(v));
    h = MixArrayHashU64(h, v);
    i += 8;
  }
  while (i < len) {
    h ^= static_cast<uint64_t>(ptr[i]);
    h *= kArrayHashPrime;
    ++i;
  }
  return h;
}

std::string FormatHexInt(uint64_t val, uint32_t elem_size) {
  char buf[32];
  const uint32_t clamped = std::clamp<uint32_t>(elem_size, 1, 8);
  if (clamped < 8) {
    val &= (1ULL << (clamped * 8)) - 1ULL;
  }
  const int width = static_cast<int>(clamped * 2);
  std::snprintf(buf, sizeof(buf), "0x%0*llx", width,
                static_cast<unsigned long long>(val));
  return std::string(buf);
}

bool ReadIntBits(const uint8_t* ptr, PodFieldType type, uint32_t elem_size,
                 bool enum_signed, bool need_swap, bool* is_signed,
                 int64_t* out_s, uint64_t* out_u) {
  switch (type) {
    case PodFieldType::kInt8:
      *is_signed = true;
      *out_s = ReadWireScalar<int8_t>(ptr, need_swap);
      *out_u = static_cast<uint64_t>(*out_s);
      return true;
    case PodFieldType::kUInt8:
      *is_signed = false;
      *out_u = ReadWireScalar<uint8_t>(ptr, need_swap);
      *out_s = static_cast<int64_t>(*out_u);
      return true;
    case PodFieldType::kInt16:
      *is_signed = true;
      *out_s = ReadWireScalar<int16_t>(ptr, need_swap);
      *out_u = static_cast<uint64_t>(*out_s);
      return true;
    case PodFieldType::kUInt16:
      *is_signed = false;
      *out_u = ReadWireScalar<uint16_t>(ptr, need_swap);
      *out_s = static_cast<int64_t>(*out_u);
      return true;
    case PodFieldType::kInt32:
      *is_signed = true;
      *out_s = ReadWireScalar<int32_t>(ptr, need_swap);
      *out_u = static_cast<uint64_t>(*out_s);
      return true;
    case PodFieldType::kUInt32:
      *is_signed = false;
      *out_u = ReadWireScalar<uint32_t>(ptr, need_swap);
      *out_s = static_cast<int64_t>(*out_u);
      return true;
    case PodFieldType::kInt64:
      *is_signed = true;
      *out_s = ReadWireScalar<int64_t>(ptr, need_swap);
      *out_u = static_cast<uint64_t>(*out_s);
      return true;
    case PodFieldType::kUInt64:
      *is_signed = false;
      *out_u = ReadWireScalar<uint64_t>(ptr, need_swap);
      *out_s = static_cast<int64_t>(*out_u);
      return true;
    case PodFieldType::kEnum:
      *is_signed = enum_signed;
      if (elem_size == 1) {
        if (enum_signed) {
          *out_s = ReadWireScalar<int8_t>(ptr, need_swap);
          *out_u = static_cast<uint64_t>(*out_s);
        } else {
          *out_u = ReadWireScalar<uint8_t>(ptr, need_swap);
          *out_s = static_cast<int64_t>(*out_u);
        }
        return true;
      } else if (elem_size == 2) {
        if (enum_signed) {
          *out_s = ReadWireScalar<int16_t>(ptr, need_swap);
          *out_u = static_cast<uint64_t>(*out_s);
        } else {
          *out_u = ReadWireScalar<uint16_t>(ptr, need_swap);
          *out_s = static_cast<int64_t>(*out_u);
        }
        return true;
      } else if (elem_size == 4) {
        if (enum_signed) {
          *out_s = ReadWireScalar<int32_t>(ptr, need_swap);
          *out_u = static_cast<uint64_t>(*out_s);
        } else {
          *out_u = ReadWireScalar<uint32_t>(ptr, need_swap);
          *out_s = static_cast<int64_t>(*out_u);
        }
        return true;
      } else if (elem_size == 8) {
        if (enum_signed) {
          *out_s = ReadWireScalar<int64_t>(ptr, need_swap);
          *out_u = static_cast<uint64_t>(*out_s);
        } else {
          *out_u = ReadWireScalar<uint64_t>(ptr, need_swap);
          *out_s = static_cast<int64_t>(*out_u);
        }
        return true;
      }
      return false;
    default:
      return false;
  }
}

bool IsNumericFieldType(PodFieldType t) noexcept {
  switch (t) {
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
      return true;
    default:
      return false;
  }
}

bool HasValidPrimitiveElemSize(PodFieldType type, uint32_t elem_size) noexcept {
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

std::string FormatOpaqueBytes(const uint8_t* ptr, size_t len) {
  std::string out = "<" + std::to_string(len) + " B:";
  const size_t show = std::min<size_t>(len, 16);
  char buf[8];
  for (size_t i = 0; i < show; ++i) {
    std::snprintf(buf, sizeof(buf), " %02x", static_cast<unsigned>(ptr[i]));
    out += buf;
  }
  if (len > show) out += " ...";
  out.push_back('>');
  return out;
}

std::string FormatScalarElement(const uint8_t* ptr, const PodFieldDesc& f,
                                bool need_swap) {
  if (!HasValidPrimitiveElemSize(f.type, f.elem_size)) {
    return "<invalid elem_size>";
  }
  if (f.type == PodFieldType::kUnknown || f.type == PodFieldType::kStruct) {
    return FormatOpaqueBytes(ptr, f.elem_size);
  }
  if (f.type == PodFieldType::kBool) {
    const uint8_t b = *ptr;
    return b ? "true" : "false";
  }
  if (f.type == PodFieldType::kChar) {
    const unsigned char c = *ptr;
    char buf[16];
    if (c >= 0x20 && c <= 0x7E) {
      std::snprintf(buf, sizeof(buf), "'%c' (0x%02x)", static_cast<char>(c), c);
    } else {
      std::snprintf(buf, sizeof(buf), "0x%02x", c);
    }
    return std::string(buf);
  }
  if (f.type == PodFieldType::kFloat32) {
    return FormatFloat(
        static_cast<double>(ReadWireScalar<float>(ptr, need_swap)), true);
  }
  if (f.type == PodFieldType::kFloat64) {
    return FormatFloat(ReadWireScalar<double>(ptr, need_swap), false);
  }

  bool is_signed = false;
  int64_t sv = 0;
  uint64_t uv = 0;
  if (!ReadIntBits(ptr, f.type, f.elem_size, f.enum_signed, need_swap,
                   &is_signed, &sv, &uv)) {
    return "<unsupported>";
  }

  if (f.display_hint == PodDisplayHint::kBitflags) {
    std::string flags_str;
    uint64_t matched = 0;
    for (const auto& ev : f.enum_values) {
      const uint64_t bit = static_cast<uint64_t>(ev.value);
      if (bit != 0 && (uv & bit) == bit) {
        if (!flags_str.empty()) flags_str += " | ";
        flags_str += ev.name;
        matched |= bit;
      }
    }
    if (uv == 0) {
      flags_str = "NONE";
    } else if (uv != matched) {
      if (!flags_str.empty()) flags_str += " | ";
      flags_str += FormatHexInt(uv & ~matched, f.elem_size);
    }
    return FormatHexInt(uv, f.elem_size) + " (" + flags_str + ")";
  }

  if (f.display_hint == PodDisplayHint::kEnum ||
      f.type == PodFieldType::kEnum) {
    for (const auto& ev : f.enum_values) {
      if (ev.value == sv) {
        return ev.name + " (" +
               (is_signed ? std::to_string(sv) : std::to_string(uv)) + ")";
      }
    }
    return is_signed ? std::to_string(sv) : std::to_string(uv);
  }

  if (f.display_hint == PodDisplayHint::kHex) {
    return FormatHexInt(uv, f.elem_size);
  }

  return is_signed ? std::to_string(sv) : std::to_string(uv);
}

std::string FormatCharArrayString(const uint8_t* ptr, size_t len,
                                  bool truncated) {
  std::string out = "\"";
  const size_t cap = std::min<size_t>(len, 128);
  bool hit_nul = false;
  for (size_t i = 0; i < cap; ++i) {
    const unsigned char c = ptr[i];
    if (c == '\0') {
      hit_nul = true;
      break;
    }
    if (c >= 0x20 && c <= 0x7E) {
      out.push_back(static_cast<char>(c));
    } else {
      char esc[8];
      std::snprintf(esc, sizeof(esc), "\\x%02x", c);
      out += esc;
    }
  }
  if (!hit_nul && len > cap) out += "...";
  out.push_back('"');
  if (!hit_nul && truncated) out += " [truncated]";
  return out;
}

bool FieldMatchesFilter(const PodFieldDesc& f, const std::string& path,
                        const std::string& filter_lower, size_t depth) {
  if (filter_lower.empty()) return true;
  if (ToLowerAscii(path).find(filter_lower) != std::string::npos ||
      ToLowerAscii(f.name).find(filter_lower) != std::string::npos ||
      ToLowerAscii(f.FullTypeLabel()).find(filter_lower) != std::string::npos) {
    return true;
  }
  if (f.type == PodFieldType::kStruct && depth < pod_reflect::kMaxReflectDepth) {
    for (const auto& child : f.nested_fields) {
      const std::string child_path = path + "." + child.name;
      if (FieldMatchesFilter(child, child_path, filter_lower, depth + 1)) {
        return true;
      }
    }
  }
  return false;
}

bool FieldSummaryMatchesFilter(const PodFieldDesc& f, const std::string& path,
                               const std::string& filter_lower) {
  if (filter_lower.empty()) return true;
  return ToLowerAscii(path).find(filter_lower) != std::string::npos ||
         ToLowerAscii(f.name).find(filter_lower) != std::string::npos ||
         ToLowerAscii(f.FullTypeLabel()).find(filter_lower) !=
             std::string::npos;
}

bool IsChangedValue(const PodDecodeOptions& opts, const std::string& path,
                    const std::string& val) {
  if (opts.prev_values == nullptr) return false;
  auto it = opts.prev_values->find(path);
  return it != opts.prev_values->end() && it->second != val;
}

bool IsExpandedArray(const PodDecodeOptions& opts, const std::string& path) {
  if (opts.collapse_all) return false;
  if (opts.expand_all) return true;
  return opts.expanded_paths != nullptr && opts.expanded_paths->count(path) != 0;
}

bool IsExpandedStruct(const PodDecodeOptions& opts, const std::string& path) {
  if (opts.collapse_all) return false;
  if (opts.expand_all) return true;
  // Nested structs default to expanded unless explicitly collapsed.
  return opts.collapsed_paths == nullptr ||
         opts.collapsed_paths->count(path) == 0;
}

std::string FormatMultiDimIndex(uint64_t linear_idx,
                                const std::vector<uint32_t>& dims) {
  if (dims.size() <= 1) {
    return "[" + std::to_string(linear_idx) + "]";
  }
  std::vector<uint64_t> coords(dims.size(), 0);
  uint64_t rem = linear_idx;
  for (size_t i = dims.size(); i-- > 0;) {
    if (dims[i] == 0) return "[?]";
    coords[i] = rem % dims[i];
    rem /= dims[i];
  }
  std::string out;
  for (uint64_t c : coords) {
    out += "[" + std::to_string(c) + "]";
  }
  return out;
}

void DecodeStructFields(const uint8_t* payload, size_t avail_bytes,
                        size_t base_offset,
                        const std::vector<PodFieldDesc>& fields,
                        const std::string& prefix_path, int depth,
                        bool need_swap, const PodDecodeOptions& opts,
                        const std::string& filter_lower,
                        DecodedPodMessage* out) {
  if (depth > static_cast<int>(pod_reflect::kMaxReflectDepth)) return;

  for (const auto& f : fields) {
    const std::string path =
        prefix_path.empty() ? f.name : (prefix_path + "." + f.name);
    if (!FieldMatchesFilter(f, path, filter_lower, static_cast<size_t>(depth))) {
      continue;
    }

    const bool off_in_bounds =
        (payload != nullptr && base_offset <= avail_bytes &&
         f.offset <= avail_bytes - base_offset);
    const size_t abs_off = off_in_bounds ? (base_offset + f.offset) : avail_bytes;
    const bool valid_field_size = (f.elem_size > 0 && f.elem_size <= f.size);
    const bool fully_in_bounds =
        (off_in_bounds && valid_field_size && f.size <= avail_bytes - abs_off);

    // 1. Array fields (1D or multi-dimensional)
    if (f.IsArray()) {
      const uint64_t total_elems = f.TotalElements();
      const size_t field_avail_bytes =
          off_in_bounds ? std::min<size_t>(avail_bytes - abs_off, f.size) : 0;
      const uint64_t avail_elems =
          (f.elem_size > 0)
              ? std::min<uint64_t>(total_elems, field_avail_bytes / f.elem_size)
              : 0;
      const bool array_complete =
          fully_in_bounds && (total_elems > 0) &&
          (total_elems <= static_cast<uint64_t>(f.size) / f.elem_size) &&
          (avail_elems == total_elems);

      // Special case: 1D char[N] string hint renders cleanly inline, still expandable!
      if (f.type == PodFieldType::kChar &&
          f.display_hint == PodDisplayHint::kString && f.dims.size() == 1) {
        DecodedPodRow row;
        row.kind = PodRowKind::kField;
        row.path = path;
        row.label = f.name;
        row.type_label = f.FullTypeLabel();
        row.depth = depth;
        if (avail_elems == 0) {
          row.truncated = true;
          row.value = "<not captured (truncated)>";
        } else {
          row.truncated = !array_complete;
          row.value = FormatCharArrayString(
              payload + abs_off, static_cast<size_t>(avail_elems),
              !array_complete);
        }
        row.changed = IsChangedValue(opts, path, row.value);
        out->current_values[path] = row.value;
        out->rows.push_back(std::move(row));
        continue;
      }

      const bool expanded = IsExpandedArray(opts, path);
      DecodedPodRow hdr;
      hdr.kind = PodRowKind::kArrayHeader;
      hdr.path = path;
      hdr.label = f.name;
      hdr.type_label = f.FullTypeLabel();
      hdr.depth = depth;
      hdr.expandable = true;
      hdr.expanded = expanded;
      hdr.truncated = !array_complete;

      // Inline compact preview for small numeric/enum/bool arrays (<= 4 elements).
      if (total_elems <= 4 && f.type != PodFieldType::kStruct &&
          avail_elems > 0) {
        std::string preview = "[";
        for (uint64_t i = 0; i < avail_elems; ++i) {
          if (i > 0) preview += ", ";
          preview += FormatScalarElement(payload + abs_off + i * f.elem_size, f,
                                         need_swap);
        }
        if (!array_complete) preview += ", ...";
        preview += "]";
        hdr.value = hdr.type_label + "  " + preview;
      } else if (!array_complete) {
        hdr.value = hdr.type_label + "  (truncated: " +
                    std::to_string(avail_elems) + "/" +
                    std::to_string(total_elems) + " captured)";
      } else {
        hdr.value = hdr.type_label;
      }

      // Compute array statistics ONLY when the entire array is captured!
      // Also build a streaming content hash over the actual captured elements
      // for change detection (no full-array copy, order-sensitive).
      bool stats_valid = false;
      std::string min_text;
      std::string max_text;
      std::string mean_text;
      uint64_t elem_hash = kArrayHashSeed;
      const bool valid_elem_size =
          HasValidPrimitiveElemSize(f.type, f.elem_size);
      const bool numeric_type = IsNumericFieldType(f.type) && valid_elem_size;
      const bool integer_type = IsIntegerFieldType(f.type) && valid_elem_size;
      const bool compute_stats =
          array_complete && total_elems > 0 && numeric_type;
      if (avail_elems > 0 && f.elem_size > 0) {
        if (integer_type) {
          bool have_int = false;
          bool int_signed = false;
          int64_t min_i = 0;
          int64_t max_i = 0;
          uint64_t min_u = 0;
          uint64_t max_u = 0;
          __int128 sum_s = 0;
          unsigned __int128 sum_u = 0;
          for (uint64_t i = 0; i < avail_elems; ++i) {
            const uint8_t* ep =
                payload + abs_off + static_cast<size_t>(i) * f.elem_size;
            bool is_signed = false;
            int64_t sv = 0;
            uint64_t uv = 0;
            if (!ReadIntBits(ep, f.type, f.elem_size, f.enum_signed,
                             need_swap, &is_signed, &sv, &uv)) {
              continue;
            }
            elem_hash = MixArrayHashU64(
                elem_hash,
                is_signed ? static_cast<uint64_t>(sv) : uv);
            if (!compute_stats) continue;
            if (!have_int) {
              have_int = true;
              int_signed = is_signed;
              if (is_signed) {
                min_i = max_i = sv;
              } else {
                min_u = max_u = uv;
              }
            } else if (is_signed) {
              if (sv < min_i) min_i = sv;
              if (sv > max_i) max_i = sv;
            } else {
              if (uv < min_u) min_u = uv;
              if (uv > max_u) max_u = uv;
            }
            if (is_signed) {
              sum_s += static_cast<__int128>(sv);
            } else {
              sum_u += static_cast<unsigned __int128>(uv);
            }
          }
          if (compute_stats && have_int) {
            stats_valid = true;
            if (int_signed) {
              min_text = std::to_string(min_i);
              max_text = std::to_string(max_i);
              mean_text = FormatIntegerMean(true, sum_s, 0, avail_elems);
            } else {
              min_text = std::to_string(min_u);
              max_text = std::to_string(max_u);
              mean_text = FormatIntegerMean(false, 0, sum_u, avail_elems);
            }
          }
        } else if (numeric_type) {
          double min_v = std::numeric_limits<double>::infinity();
          double max_v = -std::numeric_limits<double>::infinity();
          double mean_v = 0.0;
          uint64_t finite_count = 0;
          for (uint64_t i = 0; i < avail_elems; ++i) {
            const uint8_t* ep =
                payload + abs_off + static_cast<size_t>(i) * f.elem_size;
            double dv = 0.0;
            uint64_t bits = 0;
            if (f.type == PodFieldType::kFloat32) {
              const float fv = ReadWireScalar<float>(ep, need_swap);
              uint32_t raw = 0;
              std::memcpy(&raw, &fv, sizeof(raw));
              bits = raw;
              dv = static_cast<double>(fv);
            } else if (f.type == PodFieldType::kFloat64) {
              const double fv = ReadWireScalar<double>(ep, need_swap);
              std::memcpy(&bits, &fv, sizeof(bits));
              dv = fv;
            } else {
              continue;
            }
            elem_hash = MixArrayHashU64(elem_hash, bits);
            if (compute_stats && std::isfinite(dv)) {
              if (dv < min_v) min_v = dv;
              if (dv > max_v) max_v = dv;
              ++finite_count;
              const double inv_n = 1.0 / static_cast<double>(finite_count);
              mean_v += (dv * inv_n) - (mean_v * inv_n);
            }
          }
          if (compute_stats && finite_count > 0) {
            stats_valid = true;
            min_text = FormatStatNum(min_v);
            max_text = FormatStatNum(max_v);
            mean_text = FormatStatNum(mean_v);
          }
        } else {
          const size_t elem_bytes =
              static_cast<size_t>(avail_elems) * f.elem_size;
          elem_hash = HashArrayBytes(elem_hash, payload + abs_off, elem_bytes);
        }
      }

      // Track change signature from actual captured elements and truncation
      // boundary, never from formatted statistics.
      std::string change_sig =
          std::string("array:") + (array_complete ? "complete" : "partial") +
          ":" + std::to_string(total_elems) + ":" +
          std::to_string(avail_elems) + ":" + FormatPodHexU64(elem_hash);
      hdr.changed = IsChangedValue(opts, path, change_sig);
      out->current_values[path] = change_sig;
      out->rows.push_back(std::move(hdr));

      // Show statistics under numeric arrays with > 4 elements (matching spec).
      if (stats_valid && total_elems > 4) {
        auto push_stat = [&](const char* stat_name, const std::string& val) {
          DecodedPodRow sr;
          sr.kind = PodRowKind::kArrayStat;
          sr.path = path + "." + stat_name;
          sr.label = stat_name;
          sr.value = val;
          sr.depth = depth + 1;
          sr.changed = IsChangedValue(opts, sr.path, sr.value);
          out->current_values[sr.path] = sr.value;
          out->rows.push_back(std::move(sr));
        };
        push_stat("min", min_text);
        push_stat("max", max_text);
        push_stat("mean", mean_text);
      }

      // Materialize elements when expanded (bounded by max_array_elements).
      if (expanded) {
        const bool parent_matched =
            FieldSummaryMatchesFilter(f, path, filter_lower);
        const uint64_t show_count =
            std::min<uint64_t>(avail_elems, opts.max_array_elements);
        for (uint64_t i = 0; i < show_count; ++i) {
          const std::string idx_label = FormatMultiDimIndex(i, f.dims);
          const std::string elem_path = path + idx_label;
          if (f.type == PodFieldType::kStruct && !f.nested_fields.empty()) {
            DecodedPodRow elem_hdr;
            elem_hdr.kind = PodRowKind::kArrayElement;
            elem_hdr.path = elem_path;
            elem_hdr.label = idx_label;
            elem_hdr.type_label = f.type_name;
            elem_hdr.value = f.type_name;
            elem_hdr.depth = depth + 1;
            out->rows.push_back(std::move(elem_hdr));
            DecodeStructFields(payload, avail_bytes,
                               abs_off + static_cast<size_t>(i * f.elem_size),
                               f.nested_fields, elem_path, depth + 2, need_swap,
                               opts, parent_matched ? "" : filter_lower, out);
          } else {
            DecodedPodRow elem;
            elem.kind = PodRowKind::kArrayElement;
            elem.path = elem_path;
            elem.label = idx_label;
            elem.value = FormatScalarElement(
                payload + abs_off + static_cast<size_t>(i * f.elem_size), f,
                need_swap);
            elem.depth = depth + 1;
            elem.changed = IsChangedValue(opts, elem_path, elem.value);
            out->current_values[elem_path] = elem.value;
            out->rows.push_back(std::move(elem));
          }
        }
        if (avail_elems > show_count) {
          DecodedPodRow note;
          note.kind = PodRowKind::kInfoNote;
          note.path = path + ".__more";
          note.label = "...";
          note.value = "(" + std::to_string(avail_elems - show_count) +
                       " more captured elements; total " +
                       std::to_string(total_elems) + ")";
          note.depth = depth + 1;
          out->rows.push_back(std::move(note));
        } else if (!array_complete) {
          DecodedPodRow note;
          note.kind = PodRowKind::kInfoNote;
          note.path = path + ".__trunc";
          note.label = "...";
          note.value = "(" + std::to_string(total_elems - avail_elems) +
                       " elements not captured in truncated preview)";
          note.depth = depth + 1;
          note.truncated = true;
          out->rows.push_back(std::move(note));
        }
      }
      continue;
    }

    // 2. Nested struct field
    if (f.type == PodFieldType::kStruct && !f.nested_fields.empty()) {
      const bool expanded = IsExpandedStruct(opts, path);
      DecodedPodRow hdr;
      hdr.kind = PodRowKind::kStructHeader;
      hdr.path = path;
      hdr.label = f.name;
      hdr.type_label = f.type_name;
      hdr.value = f.type_name + (fully_in_bounds ? "" : " [partial]");
      hdr.depth = depth;
      hdr.expandable = true;
      hdr.expanded = expanded;
      hdr.truncated = !fully_in_bounds;
      out->rows.push_back(std::move(hdr));

      if (expanded) {
        // If parent struct name/type itself matched the filter, show all its
        // children (same rule as expanded struct arrays).
        const bool parent_matched =
            FieldSummaryMatchesFilter(f, path, filter_lower);
        DecodeStructFields(payload, avail_bytes, abs_off, f.nested_fields, path,
                           depth + 1, need_swap, opts,
                           parent_matched ? "" : filter_lower, out);
      }
      continue;
    }

    // 3. Scalar / enum / bitflags field
    DecodedPodRow row;
    row.kind = PodRowKind::kField;
    row.path = path;
    row.label = f.name;
    row.type_label = f.FullTypeLabel();
    row.depth = depth;
    if (!fully_in_bounds) {
      row.truncated = true;
      row.value = "<not captured (truncated)>";
    } else {
      row.value = FormatScalarElement(payload + abs_off, f, need_swap);
    }
    row.changed = IsChangedValue(opts, path, row.value);
    out->current_values[path] = row.value;
    out->rows.push_back(std::move(row));
  }
}

}  // namespace

bool TryParsePodWireHeader(const void* data, size_t size, PodWireHeader* out,
                           size_t* available_payload_bytes,
                           bool* payload_truncated) noexcept {
  if (data == nullptr || size < sizeof(PodWireHeader)) return false;
  PodWireHeader hdr{};
  std::memcpy(&hdr, data, sizeof(PodWireHeader));
  if (hdr.magic != kPodWireMagic) {
    if (ByteSwap32(hdr.magic) != kPodWireMagic) {
      return false;
    }
    // Cross-endian wire header (e.g., big-endian producer on little-endian
    // host): byte-swap header fields into host byte order.
    hdr.magic = ByteSwap32(hdr.magic);
    hdr.version = ByteSwap32(hdr.version);
    hdr.type_hash = ByteSwap64(hdr.type_hash);
    hdr.payload_size = ByteSwap32(hdr.payload_size);
    hdr.payload_offset = ByteSwap16(hdr.payload_offset);
    hdr.flags = ByteSwap16(hdr.flags);
    hdr.reserved = ByteSwap64(hdr.reserved);
  }
  if (hdr.flags != kPodFlagLittleEndian && hdr.flags != kPodFlagBigEndian) {
    return false;
  }
  if (hdr.payload_offset < sizeof(PodWireHeader) || hdr.payload_size == 0) {
    return false;
  }
  const size_t avail =
      (size > hdr.payload_offset)
          ? std::min<size_t>(hdr.payload_size, size - hdr.payload_offset)
          : 0;
  const bool trunc = avail < static_cast<size_t>(hdr.payload_size);
  if (out != nullptr) *out = hdr;
  if (available_payload_bytes != nullptr) *available_payload_bytes = avail;
  if (payload_truncated != nullptr) *payload_truncated = trunc;
  return true;
}

void DecodePodPayload(const void* data, size_t size,
                      const PodSchemaDesc* schema,
                      const PodDecodeOptions& opts, DecodedPodMessage* out) {
  if (out == nullptr) return;
  *out = DecodedPodMessage{};

  PodWireHeader hdr{};
  size_t avail = 0;
  bool trunc = false;
  if (!TryParsePodWireHeader(data, size, &hdr, &avail, &trunc)) {
    out->status = PodDecodeStatus::kNotPod;
    return;
  }

  out->header = hdr;
  out->wire_little_endian = (hdr.flags == kPodFlagLittleEndian);
  out->payload_truncated = trunc;
  out->available_payload_bytes = avail;
  out->version = hdr.version;
  out->type_hash = hdr.type_hash;
  out->layout_hash = hdr.reserved;

  if (schema == nullptr) {
    out->status = PodDecodeStatus::kSchemaNotFound;
    out->status_detail = "POD schema not found for type_hash=0x" +
                         FormatPodHexU64(hdr.type_hash) + " v" +
                         std::to_string(hdr.version);
    return;
  }

  out->type_name = schema->name;

  // Explicitly reject new non-reflectable frames: kPodOpaqueLayoutHash marks a
  // payload whose layout is unknown to the producer-side schema. Overlaying any
  // reflected schema would mis-parse fields; legacy reserved==0 keeps prior
  // best-effort semantics below.
  if (hdr.reserved == kPodOpaqueLayoutHash) {
    out->status = PodDecodeStatus::kLayoutConflict;
    out->layout_verified = false;
    out->status_detail =
        "wire carries opaque layout marker 0x" +
        FormatPodHexU64(hdr.reserved) +
        " (non-reflectable frame) -- refusing to overlay schema '" +
        schema->name + "'";
    out->rows.clear();
    out->current_values.clear();
    return;
  }

  // Validate compatibility (type_hash, version, size, layout_hash).
  if (schema->type_hash != hdr.type_hash) {
    out->status = PodDecodeStatus::kLayoutConflict;
    out->status_detail = "type_hash mismatch (wire 0x" +
                         FormatPodHexU64(hdr.type_hash) + " vs schema 0x" +
                         FormatPodHexU64(schema->type_hash) + ")";
    return;
  }
  if (schema->version != hdr.version) {
    out->status = PodDecodeStatus::kLayoutConflict;
    out->status_detail = "version mismatch (wire v" +
                         std::to_string(hdr.version) + " vs schema v" +
                         std::to_string(schema->version) + ")";
    return;
  }
  if (schema->size != hdr.payload_size) {
    out->status = PodDecodeStatus::kLayoutConflict;
    out->status_detail = "payload size mismatch (wire " +
                         std::to_string(hdr.payload_size) + " B vs schema " +
                         std::to_string(schema->size) + " B)";
    return;
  }
  const bool has_fields = !schema->fields.empty();
  uint64_t effective_layout = 0;
  if (!has_fields) {
    if (schema->layout_hash != 0) {
      out->status = PodDecodeStatus::kLayoutConflict;
      out->status_detail =
          "schema '" + schema->name +
          "' has no fields but carries layout fingerprint 0x" +
          FormatPodHexU64(schema->layout_hash) + " -- refusing mis-parse";
      return;
    }
  } else {
    if (schema->layout_hash == kPodOpaqueLayoutHash) {
      out->status = PodDecodeStatus::kLayoutConflict;
      out->status_detail =
          "schema '" + schema->name +
          "' carries reserved opaque layout fingerprint -- refusing mis-parse";
      return;
    }
    const uint64_t recomputed = ComputePodSchemaLayoutHash(*schema);
    if (recomputed == 0) {
      out->status = PodDecodeStatus::kLayoutConflict;
      out->status_detail =
          "schema '" + schema->name +
          "' has incomplete nested struct layout -- refusing mis-parse";
      return;
    }
    if (recomputed == kPodOpaqueLayoutHash) {
      out->status = PodDecodeStatus::kLayoutConflict;
      out->status_detail = "schema '" + schema->name +
                           "' has invalid field layout fingerprint -- "
                           "refusing mis-parse";
      return;
    }
    if (schema->layout_hash != 0 && schema->layout_hash != recomputed) {
      out->status = PodDecodeStatus::kLayoutConflict;
      out->status_detail =
          "schema field layout fingerprint mismatch (stored 0x" +
          FormatPodHexU64(schema->layout_hash) + " vs recomputed 0x" +
          FormatPodHexU64(recomputed) + ") -- refusing mis-parse";
      return;
    }
    effective_layout =
        (schema->layout_hash != 0) ? schema->layout_hash : recomputed;
  }
  if (hdr.reserved != 0) {
    if (effective_layout == 0) {
      out->status = PodDecodeStatus::kLayoutConflict;
      out->status_detail =
          "wire carries field layout fingerprint 0x" +
          FormatPodHexU64(hdr.reserved) +
          " but schema has no usable fingerprint -- refusing mis-parse";
      return;
    }
    if (hdr.reserved != effective_layout) {
      out->status = PodDecodeStatus::kLayoutConflict;
      out->status_detail = "field layout fingerprint mismatch (wire 0x" +
                           FormatPodHexU64(hdr.reserved) + " vs schema 0x" +
                           FormatPodHexU64(effective_layout) +
                           ") -- refusing mis-parse; check struct changes / "
                           "version bump";
      return;
    }
  }

  out->layout_verified = (has_fields && hdr.reserved != 0 &&
                          effective_layout != 0 &&
                          hdr.reserved == effective_layout);
  out->status = PodDecodeStatus::kOk;

  if (!has_fields) {
    DecodedPodRow note;
    note.kind = PodRowKind::kInfoNote;
    note.label = "(no fields)";
    note.value = "Schema has no reflected fields (press 'x' for Hex)";
    out->rows.push_back(std::move(note));
    return;
  }

  const uint8_t* payload =
      (avail > 0) ? (static_cast<const uint8_t*>(data) + hdr.payload_offset)
                  : nullptr;
  const bool need_swap = (out->wire_little_endian != NativeIsLittleEndian());
  const std::string filter_lower = ToLowerAscii(opts.field_filter);

  DecodeStructFields(payload, avail, 0, schema->fields, "", 0, need_swap, opts,
                     filter_lower, out);
}

std::string FormatDecodedPodRow(const DecodedPodRow& row,
                                size_t name_col_width) {
  std::string indent(static_cast<size_t>(std::max(0, row.depth)) * 2, ' ');
  std::string prefix;
  if (row.expandable) {
    prefix = row.expanded ? "v " : "> ";
  } else {
    prefix = "  ";
  }

  std::string left = indent + prefix + row.label;
  if (left.size() < name_col_width) {
    left.append(name_col_width - left.size(), ' ');
  } else {
    left += "  ";
  }
  return left + row.value;
}

std::vector<std::string> FormatDecodedPodLines(const DecodedPodMessage& msg) {
  std::vector<std::string> lines;
  if (msg.status == PodDecodeStatus::kNotPod) return lines;

  if (msg.status == PodDecodeStatus::kLayoutConflict) {
    lines.push_back("[POD LAYOUT CONFLICT] " + msg.status_detail);
    lines.push_back("Type     " +
                    (msg.type_name.empty() ? "(unknown)" : msg.type_name) +
                    "   Format  POD v" + std::to_string(msg.version) +
                    "   Payload  " + std::to_string(msg.header.payload_size) +
                    " B");
    return lines;
  }

  if (msg.status == PodDecodeStatus::kSchemaPending ||
      msg.status == PodDecodeStatus::kSchemaNotFound) {
    lines.push_back("POD v" + std::to_string(msg.version) + "  type_hash=0x" +
                    FormatPodHexU64(msg.type_hash) + "  payload=" +
                    std::to_string(msg.header.payload_size) + " B  [" +
                    (msg.status == PodDecodeStatus::kSchemaPending
                         ? "fetching schema..."
                         : "schema unavailable, hex fallback") +
                    "]");
    return lines;
  }

  lines.push_back("Type     " + msg.type_name);
  lines.push_back("Format   POD v" + std::to_string(msg.version) +
                  (msg.wire_little_endian ? " (LE)" : " (BE)") +
                  (msg.layout_verified ? "  [layout verified]"
                                       : "  [legacy header]"));
  std::string payload_line =
      "Payload  " + std::to_string(msg.header.payload_size) + " B";
  if (msg.payload_truncated) {
    payload_line += " (captured " + std::to_string(msg.available_payload_bytes) +
                    " B)";
  }
  lines.push_back(std::move(payload_line));
  lines.push_back("");

  for (const auto& r : msg.rows) {
    lines.push_back(FormatDecodedPodRow(r));
  }
  return lines;
}

}  // namespace message
}  // namespace cyber
}  // namespace apollo
