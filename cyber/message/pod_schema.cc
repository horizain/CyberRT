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

#include "cyber/message/pod_schema.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <limits>
#include <sstream>
#include <utility>

#include "nlohmann/json.hpp"

namespace apollo {
namespace cyber {
namespace message {

namespace {

using nlohmann::json;

inline constexpr size_t kMaxPodSchemaJsonBytes = 256 * 1024;  // 256 KiB
inline constexpr size_t kMaxFieldsPerStruct = 256;
inline constexpr size_t kMaxTotalFields = 2048;
inline constexpr size_t kMaxDimsPerField =
    pod_reflect::kMaxPodArrayDimensions;
inline constexpr size_t kMaxEnumValuesPerField = 256;
inline constexpr size_t kMaxFieldNameLen = 256;

const char* DisplayHintToString(PodDisplayHint h) noexcept {
  switch (h) {
    case PodDisplayHint::kDefault:
      return "default";
    case PodDisplayHint::kHex:
      return "hex";
    case PodDisplayHint::kBitflags:
      return "bitflags";
    case PodDisplayHint::kEnum:
      return "enum";
    case PodDisplayHint::kString:
      return "string";
  }
  return "default";
}

PodDisplayHint DisplayHintFromString(std::string_view s) noexcept {
  if (s == "hex") return PodDisplayHint::kHex;
  if (s == "bitflags") return PodDisplayHint::kBitflags;
  if (s == "enum") return PodDisplayHint::kEnum;
  if (s == "string") return PodDisplayHint::kString;
  return PodDisplayHint::kDefault;
}

PodFieldType FieldTypeFromString(std::string_view s) noexcept {
  if (s == "bool") return PodFieldType::kBool;
  if (s == "char") return PodFieldType::kChar;
  if (s == "int8") return PodFieldType::kInt8;
  if (s == "uint8") return PodFieldType::kUInt8;
  if (s == "int16") return PodFieldType::kInt16;
  if (s == "uint16") return PodFieldType::kUInt16;
  if (s == "int32") return PodFieldType::kInt32;
  if (s == "uint32") return PodFieldType::kUInt32;
  if (s == "int64") return PodFieldType::kInt64;
  if (s == "uint64") return PodFieldType::kUInt64;
  if (s == "float32") return PodFieldType::kFloat32;
  if (s == "float64") return PodFieldType::kFloat64;
  if (s == "enum") return PodFieldType::kEnum;
  if (s == "struct") return PodFieldType::kStruct;
  return PodFieldType::kUnknown;
}

bool ParseHexU64Strict(std::string_view s, uint64_t* out) {
  if (out == nullptr || s.empty() || s.size() > 18) return false;
  if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    s.remove_prefix(2);
  }
  if (s.empty() || s.size() > 16) return false;
  uint64_t v = 0;
  for (char c : s) {
    uint64_t d = 0;
    if (c >= '0' && c <= '9') {
      d = static_cast<uint64_t>(c - '0');
    } else if (c >= 'a' && c <= 'f') {
      d = static_cast<uint64_t>(10 + (c - 'a'));
    } else if (c >= 'A' && c <= 'F') {
      d = static_cast<uint64_t>(10 + (c - 'A'));
    } else {
      return false;
    }
    v = (v << 4) | d;
  }
  *out = v;
  return true;
}

bool ParseU64Field(const json& obj, const char* key, uint64_t* out) {
  if (!obj.contains(key)) return false;
  const auto& v = obj.at(key);
  if (v.is_string()) {
    return ParseHexU64Strict(v.get<std::string>(), out);
  }
  if (v.is_number_unsigned()) {
    *out = v.get<uint64_t>();
    return true;
  }
  if (v.is_number_integer()) {
    const int64_t iv = v.get<int64_t>();
    if (iv < 0) return false;
    *out = static_cast<uint64_t>(iv);
    return true;
  }
  return false;
}

bool ParseU32Field(const json& obj, const char* key, uint32_t* out) {
  if (!obj.contains(key)) return false;
  const auto& v = obj.at(key);
  uint64_t val = 0;
  if (v.is_number_unsigned()) {
    val = v.get<uint64_t>();
  } else if (v.is_number_integer()) {
    const int64_t iv = v.get<int64_t>();
    if (iv < 0) return false;
    val = static_cast<uint64_t>(iv);
  } else {
    return false;
  }
  if (val > std::numeric_limits<uint32_t>::max()) return false;
  *out = static_cast<uint32_t>(val);
  return true;
}

bool SerializeFieldToJson(const PodFieldDesc& f, size_t depth, json* out) {
  if (depth > pod_reflect::kMaxReflectDepth || f.name.empty() ||
      f.name.size() > kMaxFieldNameLen)
    return false;
  if (f.dims.size() > kMaxDimsPerField) return false;
  for (uint32_t d : f.dims) {
    if (d == 0) return false;
  }
  json jf;
  jf["name"] = f.name;
  jf["type"] = std::string(PodFieldTypeName(f.type));
  if (!f.type_name.empty() && f.type_name != PodFieldTypeName(f.type)) {
    jf["type_name"] = f.type_name;
  }
  jf["offset"] = f.offset;
  jf["size"] = f.size;
  jf["elem_size"] = f.elem_size;
  jf["align"] = f.align;
  if (!f.dims.empty()) {
    jf["dims"] = f.dims;
  }
  if (f.display_hint != PodDisplayHint::kDefault) {
    jf["hint"] = DisplayHintToString(f.display_hint);
  }
  if (f.type == PodFieldType::kEnum) {
    jf["enum_signed"] = f.enum_signed;
  }
  if (!f.enum_values.empty()) {
    json je = json::array();
    for (const auto& ev : f.enum_values) {
      je.push_back(json{{"value", ev.value}, {"name", ev.name}});
    }
    jf["enum_values"] = std::move(je);
  }
  if (!f.nested_fields.empty()) {
    json jn = json::array();
    for (const auto& nf : f.nested_fields) {
      json child;
      if (!SerializeFieldToJson(nf, depth + 1, &child)) return false;
      jn.push_back(std::move(child));
    }
    jf["fields"] = std::move(jn);
  }
  *out = std::move(jf);
  return true;
}

bool IsValidElemSizeForType(PodFieldType type, uint32_t elem_size) noexcept {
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

bool IsPowerOfTwo(uint32_t v) noexcept {
  return v != 0 && (v & (v - 1)) == 0;
}

// Recursively detects partial struct fields (kStruct with empty nested_fields)
// and fields whose array rank exceeds the shared pod_numeric/reflect limit.
bool HasIncompletePodFields(const std::vector<PodFieldDesc>& fields,
                            size_t depth) {
  if (depth > pod_reflect::kMaxReflectDepth) return true;
  for (const auto& f : fields) {
    if (f.dims.size() > kMaxDimsPerField) return true;
    if (f.type == PodFieldType::kStruct) {
      if (f.nested_fields.empty()) return true;
      if (HasIncompletePodFields(f.nested_fields, depth + 1)) return true;
    } else if (!f.nested_fields.empty()) {
      return true;
    }
  }
  return false;
}

bool FailSchema(std::string* error, std::string msg) {
  if (error != nullptr) *error = std::move(msg);
  return false;
}

bool ValidatePodFieldList(const std::vector<PodFieldDesc>& fields,
                          uint64_t parent_size, size_t depth,
                          std::string* error) {
  if (depth > pod_reflect::kMaxReflectDepth) {
    return FailSchema(error, "schema nesting too deep");
  }
  for (size_t i = 0; i < fields.size(); ++i) {
    const PodFieldDesc& f = fields[i];
    if (f.name.empty()) {
      return FailSchema(error, "schema field has empty name");
    }
    if (f.name.size() > kMaxFieldNameLen) {
      return FailSchema(error, "schema field name is too long");
    }
    for (size_t j = 0; j < i; ++j) {
      if (fields[j].name == f.name) {
        return FailSchema(error, "ambiguous duplicate schema field name");
      }
    }
    if (!IsPowerOfTwo(f.align) || f.align > kMaxPodAlignment) {
      return FailSchema(error, "schema field alignment is not a power of two");
    }
    if (f.elem_size == 0 || !IsValidElemSizeForType(f.type, f.elem_size)) {
      return FailSchema(error, "schema field width does not match type");
    }
    if (f.dims.size() > kMaxDimsPerField) {
      return FailSchema(error, "schema field has too many array dimensions");
    }
    uint64_t elems = 1;
    for (uint32_t d : f.dims) {
      if (d == 0) return FailSchema(error, "schema array dimension is zero");
      if (elems > std::numeric_limits<uint64_t>::max() / d) {
        return FailSchema(error, "schema array dimension overflow");
      }
      elems *= d;
    }
    if (f.elem_size > std::numeric_limits<uint64_t>::max() / elems ||
        elems * f.elem_size != f.size) {
      return FailSchema(error,
                        "schema field size does not match its dimensions");
    }
    if (f.offset > parent_size || f.size > parent_size - f.offset) {
      return FailSchema(error, "schema field exceeds parent bounds");
    }
    if (f.type == PodFieldType::kStruct) {
      if (f.nested_fields.empty()) {
        return FailSchema(error, "partial struct schema field '" + f.name +
                                     "' has no nested fields");
      }
      if (!ValidatePodFieldList(f.nested_fields, f.elem_size, depth + 1,
                                error)) {
        return false;
      }
    } else if (!f.nested_fields.empty()) {
      return FailSchema(error, "non-struct schema field has nested fields");
    }
  }
  return true;
}

bool ValidateSchemaStructure(const PodSchemaDesc& schema,
                             std::string* error) {
  if (schema.schema_format_version != kPodSchemaFormatVersion) {
    return FailSchema(error, "unsupported POD schema format version");
  }
  if (schema.name.empty() || schema.type_hash == 0 || schema.size == 0) {
    return FailSchema(error, "POD schema missing name/type_hash/size");
  }
  if (!IsPowerOfTwo(schema.align) || schema.align > kMaxPodAlignment) {
    return FailSchema(error, "schema alignment is not a power of two");
  }
  if (schema.fields.empty()) return true;
  return ValidatePodFieldList(schema.fields, schema.size, 0, error);
}

bool DeserializeFieldsFromJson(const json& arr, uint32_t enclosing_size,
                               size_t depth, size_t* total_fields,
                               std::vector<PodFieldDesc>* out) {
  if (!arr.is_array() || depth > pod_reflect::kMaxReflectDepth ||
      arr.size() > kMaxFieldsPerStruct) {
    return false;
  }
  out->clear();
  out->reserve(arr.size());
  for (const auto& item : arr) {
    if (!item.is_object()) return false;
    if (++(*total_fields) > kMaxTotalFields) return false;

    PodFieldDesc f;
    if (!item.contains("name") || !item.at("name").is_string()) return false;
    f.name = item.at("name").get<std::string>();
    if (f.name.empty() || f.name.size() > kMaxFieldNameLen) return false;

    if (!item.contains("type") || !item.at("type").is_string()) return false;
    const std::string raw_type = item.at("type").get<std::string>();
    f.type = FieldTypeFromString(raw_type);
    if (f.type == PodFieldType::kUnknown && raw_type != "unknown") return false;

    if (item.contains("type_name")) {
      if (!item.at("type_name").is_string()) return false;
      f.type_name = item.at("type_name").get<std::string>();
      if (f.type_name.size() > kMaxFieldNameLen) return false;
    } else {
      f.type_name = std::string(PodFieldTypeName(f.type));
    }

    if (!ParseU32Field(item, "offset", &f.offset)) return false;
    if (!ParseU32Field(item, "size", &f.size) || f.size == 0) return false;
    if (!ParseU32Field(item, "elem_size", &f.elem_size) ||
        !IsValidElemSizeForType(f.type, f.elem_size)) {
      return false;
    }
    if (item.contains("align")) {
      if (!ParseU32Field(item, "align", &f.align) || f.align == 0) return false;
    } else {
      f.align = 1;
    }

    // Strict bounds check against enclosing struct size (overflow-safe).
    if (f.offset > enclosing_size || f.size > enclosing_size - f.offset) {
      return false;
    }

    if (item.contains("dims")) {
      const auto& jd = item.at("dims");
      if (!jd.is_array() || jd.size() > kMaxDimsPerField) return false;
      uint64_t total_elems = 1;
      for (const auto& dim_val : jd) {
        uint32_t d = 0;
        if (dim_val.is_number_unsigned()) {
          const uint64_t uv = dim_val.get<uint64_t>();
          if (uv == 0 || uv > std::numeric_limits<uint32_t>::max()) {
            return false;
          }
          d = static_cast<uint32_t>(uv);
        } else if (dim_val.is_number_integer()) {
          const int64_t dv = dim_val.get<int64_t>();
          if (dv <= 0 || dv > std::numeric_limits<uint32_t>::max()) {
            return false;
          }
          d = static_cast<uint32_t>(dv);
        } else {
          return false;
        }
        if (total_elems > (UINT64_MAX / d)) return false;
        total_elems *= d;
        f.dims.push_back(d);
      }
      if (total_elems > (UINT64_MAX / f.elem_size) ||
          total_elems * f.elem_size != f.size) {
        return false;
      }
    } else if (f.elem_size != f.size) {
      return false;
    }

    if (item.contains("hint")) {
      if (!item.at("hint").is_string()) return false;
      f.display_hint = DisplayHintFromString(item.at("hint").get<std::string>());
    }
    if (item.contains("enum_signed")) {
      if (!item.at("enum_signed").is_boolean()) return false;
      f.enum_signed = item.at("enum_signed").get<bool>();
    }
    if (item.contains("enum_values")) {
      const auto& je = item.at("enum_values");
      if (!je.is_array() || je.size() > kMaxEnumValuesPerField) return false;
      f.enum_values.reserve(je.size());
      for (const auto& ev_j : je) {
        if (!ev_j.is_object() || !ev_j.contains("value") ||
            !ev_j.contains("name") || !ev_j.at("name").is_string()) {
          return false;
        }
        PodEnumValue ev;
        if (ev_j.at("value").is_number_unsigned()) {
          const uint64_t uv = ev_j.at("value").get<uint64_t>();
          if (uv > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            return false;
          }
          ev.value = static_cast<int64_t>(uv);
        } else if (ev_j.at("value").is_number_integer()) {
          ev.value = ev_j.at("value").get<int64_t>();
        } else {
          return false;
        }
        ev.name = ev_j.at("name").get<std::string>();
        if (ev.name.empty() || ev.name.size() > kMaxFieldNameLen) return false;
        f.enum_values.push_back(std::move(ev));
      }
    }

    if (f.type == PodFieldType::kStruct) {
      if (!item.contains("fields")) return false;
      if (!DeserializeFieldsFromJson(item.at("fields"), f.elem_size, depth + 1,
                                     total_fields, &f.nested_fields)) {
        return false;
      }
      if (f.nested_fields.empty()) return false;
    } else if (item.contains("fields")) {
      return false;
    }

    out->push_back(std::move(f));
  }
  return true;
}

void MixFieldsDynamic(uint64_t& h, uint32_t struct_size, uint32_t struct_align,
                      const std::vector<PodFieldDesc>& fields, size_t depth) {
  pod_reflect::MixU64(h, static_cast<uint64_t>(struct_size));
  pod_reflect::MixU64(h, static_cast<uint64_t>(struct_align));
  pod_reflect::MixU64(h, static_cast<uint64_t>(fields.size()));
  for (const auto& f : fields) {
    pod_reflect::MixStr(h, f.name);
    pod_reflect::MixByte(h, static_cast<uint8_t>(f.type));
    pod_reflect::MixU64(h, static_cast<uint64_t>(f.size));
    pod_reflect::MixU64(h, static_cast<uint64_t>(f.elem_size));
    pod_reflect::MixU64(h, static_cast<uint64_t>(f.align));
    pod_reflect::MixU64(h, static_cast<uint64_t>(f.offset));
    pod_reflect::MixU64(h, static_cast<uint64_t>(f.dims.size()));
    for (uint32_t d : f.dims) {
      pod_reflect::MixU64(h, static_cast<uint64_t>(d));
    }
    if (f.type == PodFieldType::kEnum) {
      pod_reflect::MixByte(h, f.enum_signed ? 1u : 0u);
    } else if (f.type == PodFieldType::kStruct &&
               depth < pod_reflect::kMaxReflectDepth) {
      MixFieldsDynamic(h, f.elem_size, f.align, f.nested_fields, depth + 1);
    }
  }
}

bool ReadWholeFileBounded(const std::filesystem::path& path, size_t max_bytes,
                          std::string* out) {
  // Refuse symlinks/FIFOs/devices in shared cache directories.
  const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      static_cast<size_t>(st.st_size) > max_bytes) {
    ::close(fd);
    return false;
  }
  std::string buf(static_cast<size_t>(st.st_size), '\0');
  size_t off = 0;
  while (off < buf.size()) {
    const ssize_t n = ::read(fd, buf.data() + off, buf.size() - off);
    if (n > 0) {
      off += static_cast<size_t>(n);
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      ::close(fd);
      return false;
    }
  }
  ::close(fd);
  *out = std::move(buf);
  return true;
}

bool AtomicWriteFile(const std::filesystem::path& target,
                     const std::string& content) {
  static std::atomic<uint64_t> tmp_seq{1};
  const std::filesystem::path dir = target.parent_path();
  std::error_code ec;
  const bool created = std::filesystem::create_directories(dir, ec);
  if (ec) return false;
  if (created && dir == "/dev/shm/cyber_pod_schemas") {
    ::chmod(dir.c_str(), 01777);
  }

  std::filesystem::path tmp_path;
  int fd = -1;
  for (int attempt = 0; attempt < 8 && fd < 0; ++attempt) {
    const std::string tmp_name =
        ".tmp." + std::to_string(getpid()) + "." +
        std::to_string(tmp_seq.fetch_add(1, std::memory_order_relaxed)) +
        ".json";
    tmp_path = dir / tmp_name;
    fd = ::open(tmp_path.c_str(),
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
  }
  if (fd < 0) return false;

  size_t off = 0;
  bool write_ok = true;
  while (off < content.size()) {
    const ssize_t n = ::write(fd, content.data() + off, content.size() - off);
    if (n > 0) {
      off += static_cast<size_t>(n);
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      write_ok = false;
      break;
    }
  }
  if (::close(fd) != 0) write_ok = false;
  if (!write_ok) {
    std::error_code rm_ec;
    std::filesystem::remove(tmp_path, rm_ec);
    return false;
  }
  ::chmod(tmp_path.c_str(), 0644);
  std::filesystem::rename(tmp_path, target, ec);
  if (ec) {
    std::error_code rm_ec;
    std::filesystem::remove(tmp_path, rm_ec);
    return false;
  }
  return true;
}

void AppendU64LE(std::string* out, uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    out->push_back(static_cast<char>((v >> (i * 8)) & 0xFFu));
  }
}

bool ReadU64LE(const void* data, size_t size, uint64_t* out) {
  if (data == nullptr || size != 8 || out == nullptr) return false;
  const auto* p = static_cast<const uint8_t*>(data);
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v |= static_cast<uint64_t>(p[i]) << (i * 8);
  }
  *out = v;
  return true;
}

void NormalizeMissingSchemaLayout(PodSchemaDesc* schema) {
  if (schema->layout_hash == 0 && !schema->fields.empty()) {
    schema->layout_hash = ComputePodSchemaLayoutHash(*schema);
  }
}

bool ValidateParsedSchemaLayout(PodSchemaDesc* schema,
                                std::string* conflict_out) {
  if (schema == nullptr) return false;
  if (schema->layout_hash == kPodOpaqueLayoutHash) {
    if (conflict_out) {
      *conflict_out = "reserved opaque layout fingerprint is not a valid "
                      "schema layout_hash for type " + schema->name + " v" +
                      std::to_string(schema->version);
    }
    return false;
  }
  std::string err;
  if (!ValidateSchemaStructure(*schema, &err)) {
    if (conflict_out) *conflict_out = std::move(err);
    return false;
  }
  if (schema->fields.empty()) {
    if (schema->layout_hash != 0) {
      if (conflict_out) {
        *conflict_out = "empty fields schema carries non-zero layout "
                        "fingerprint 0x" +
                        FormatPodHexU64(schema->layout_hash) + " for type " +
                        schema->name + " v" + std::to_string(schema->version);
      }
      return false;
    }
    return true;
  }
  if (HasIncompletePodFields(schema->fields, 0)) {
    if (conflict_out) {
      *conflict_out = "partial/incomplete POD schema layout for type " +
                      schema->name + " v" + std::to_string(schema->version);
    }
    return false;
  }
  const uint64_t recomputed = ComputePodSchemaLayoutHash(*schema);
  if (recomputed == 0 || recomputed == kPodOpaqueLayoutHash) {
    if (conflict_out) {
      *conflict_out = "schema field layout fingerprint is not usable for type " +
                      schema->name + " v" + std::to_string(schema->version);
    }
    return false;
  }
  if (schema->layout_hash != 0 && schema->layout_hash != recomputed) {
    if (conflict_out) {
      *conflict_out = "schema field layout fingerprint mismatch (stored 0x" +
                      FormatPodHexU64(schema->layout_hash) +
                      " vs recomputed 0x" + FormatPodHexU64(recomputed) +
                      " for type " + schema->name + " v" +
                      std::to_string(schema->version) + ")";
    }
    return false;
  }
  if (schema->layout_hash == 0) schema->layout_hash = recomputed;
  return true;
}

bool FileMatchesSchema(const std::filesystem::path& path,
                       const std::string& json_str) {
  std::string raw;
  if (!ReadWholeFileBounded(path, kMaxPodSchemaJsonBytes, &raw)) return false;
  if (raw == json_str) return true;
  PodSchemaDesc parsed;
  if (!DeserializePodSchemaJson(raw, &parsed)) return false;
  std::string canonical;
  if (!SerializePodSchemaJson(parsed, &canonical)) return false;
  return canonical == json_str;
}

bool EnsureSchemaFile(const std::filesystem::path& path,
                      const std::string& json_str) {
  if (FileMatchesSchema(path, json_str)) return true;
  if (AtomicWriteFile(path, json_str)) return true;
  return FileMatchesSchema(path, json_str);
}

}  // namespace

uint64_t ComputePodSchemaLayoutHash(const PodSchemaDesc& schema) {
  if (schema.fields.empty()) return 0ull;
  if (HasIncompletePodFields(schema.fields, 0)) return 0ull;
  uint64_t h = 14695981039346656037ull;
  pod_reflect::MixU64(h, static_cast<uint64_t>(schema.version));
  MixFieldsDynamic(h, schema.size, schema.align, schema.fields, 0);
  // 0 and UINT64_MAX are reserved sentinel values (legacy unknown / opaque).
  if (h == 0ull || h == std::numeric_limits<uint64_t>::max()) return 1ull;
  return h;
}

bool ValidatePodFieldSchema(const PodSchemaDesc& schema,
                            uint64_t* computed_layout, std::string* error) {
  if (computed_layout != nullptr) *computed_layout = 0;
  if (error != nullptr) error->clear();
  if (schema.schema_format_version != kPodSchemaFormatVersion) {
    return FailSchema(error, "unsupported POD schema format version");
  }
  if (schema.fields.empty() || schema.size == 0) {
    return FailSchema(error, "schema has no fields or zero size");
  }
  if (schema.name.empty() || schema.type_hash == 0) {
    return FailSchema(error, "POD schema missing name/type_hash/size");
  }
  if (schema.layout_hash == kPodOpaqueLayoutHash) {
    return FailSchema(error, "schema uses reserved opaque layout fingerprint");
  }
  if (!ValidateSchemaStructure(schema, error)) return false;
  const uint64_t recomputed = ComputePodSchemaLayoutHash(schema);
  if (recomputed == 0 || recomputed == kPodOpaqueLayoutHash) {
    return FailSchema(error, "schema layout fingerprint is invalid");
  }
  if (schema.layout_hash != 0 && schema.layout_hash != recomputed) {
    if (error != nullptr) {
      *error = "schema field layout fingerprint mismatch (stored 0x" +
               FormatPodHexU64(schema.layout_hash) + " vs recomputed 0x" +
               FormatPodHexU64(recomputed) + ")";
    }
    return false;
  }
  if (computed_layout != nullptr) *computed_layout = recomputed;
  return true;
}

bool SerializePodSchemaJson(const PodSchemaDesc& schema, std::string* out) {
  if (out == nullptr || schema.name.empty() || schema.type_hash == 0 ||
      schema.size == 0) {
    return false;
  }
  if (schema.layout_hash == kPodOpaqueLayoutHash) return false;
  if (schema.fields.empty() && schema.layout_hash != 0) return false;
  if (!ValidateSchemaStructure(schema, nullptr)) return false;
  json root;
  root["schema_format"] = schema.schema_format_version;
  root["name"] = schema.name;
  root["version"] = schema.version;
  root["type_hash"] = FormatPodHexU64(schema.type_hash);
  root["layout_hash"] = FormatPodHexU64(schema.layout_hash);
  root["size"] = schema.size;
  root["align"] = schema.align;
  root["endian"] = schema.little_endian ? "little" : "big";

  json jfields = json::array();
  for (const auto& f : schema.fields) {
    json jf;
    if (!SerializeFieldToJson(f, 0, &jf)) return false;
    jfields.push_back(std::move(jf));
  }
  root["fields"] = std::move(jfields);

  std::string dumped = root.dump();
  if (dumped.size() > kMaxPodSchemaJsonBytes) return false;
  *out = std::move(dumped);
  return true;
}

bool DeserializePodSchemaJson(std::string_view json_str, PodSchemaDesc* out) {
  if (out == nullptr || json_str.empty() ||
      json_str.size() > kMaxPodSchemaJsonBytes) {
    return false;
  }
  json root;
  try {
    root = json::parse(json_str.begin(), json_str.end());
  } catch (...) {
    return false;
  }
  if (!root.is_object()) return false;

  PodSchemaDesc parsed;
  if (root.contains("schema_format")) {
    if (!ParseU32Field(root, "schema_format", &parsed.schema_format_version) ||
        parsed.schema_format_version != kPodSchemaFormatVersion) {
      return false;
    }
  }
  if (!root.contains("name") || !root.at("name").is_string()) return false;
  parsed.name = root.at("name").get<std::string>();
  if (parsed.name.empty() || parsed.name.size() > kMaxFieldNameLen) {
    return false;
  }

  if (!ParseU32Field(root, "version", &parsed.version)) return false;
  if (!ParseU64Field(root, "type_hash", &parsed.type_hash) ||
      parsed.type_hash == 0) {
    return false;
  }
  if (root.contains("layout_hash")) {
    if (!ParseU64Field(root, "layout_hash", &parsed.layout_hash)) return false;
    if (parsed.layout_hash == kPodOpaqueLayoutHash) return false;
  }
  if (!ParseU32Field(root, "size", &parsed.size) || parsed.size == 0) {
    return false;
  }
  if (root.contains("align")) {
    if (!ParseU32Field(root, "align", &parsed.align) || parsed.align == 0) {
      return false;
    }
  } else {
    parsed.align = 1;
  }
  if (root.contains("endian")) {
    if (!root.at("endian").is_string()) return false;
    const std::string e = root.at("endian").get<std::string>();
    if (e == "little") {
      parsed.little_endian = true;
    } else if (e == "big") {
      parsed.little_endian = false;
    } else {
      return false;
    }
  }

  if (!root.contains("fields")) return false;
  size_t total_fields = 0;
  if (!DeserializeFieldsFromJson(root.at("fields"), parsed.size, 0,
                                 &total_fields, &parsed.fields)) {
    return false;
  }
  if (!ValidateSchemaStructure(parsed, nullptr)) return false;
  if (parsed.fields.empty() && parsed.layout_hash != 0) return false;
  NormalizeMissingSchemaLayout(&parsed);

  *out = std::move(parsed);
  return true;
}

// =============================================================================
// PodSchemaRegistry
// =============================================================================
PodSchemaRegistry* PodSchemaRegistry::Instance() {
  static PodSchemaRegistry* instance = new PodSchemaRegistry();
  return instance;
}

PodSchemaRegistry::~PodSchemaRegistry() { ClearForTest(); }

std::string PodSchemaRegistry::ServiceNameForTypeHash(uint64_t type_hash) {
  return std::string(kPodSchemaServicePrefix) + FormatPodHexU64(type_hash);
}

std::string PodSchemaRegistry::ServiceNameForTypeAndLayoutHash(
    uint64_t type_hash, uint64_t layout_hash) {
  return ServiceNameForTypeHash(type_hash) + "/" +
         FormatPodHexU64(layout_hash);
}

std::string PodSchemaRegistry::LocalCacheDir() {
  const char* env_dir = std::getenv("CYBER_POD_SCHEMA_DIR");
  if (env_dir != nullptr) {
    return std::string(env_dir);  // Empty string disables Tier 2 file cache.
  }
  return "/dev/shm/cyber_pod_schemas";
}

bool PodSchemaRegistry::ValidateSchemaCompat(const PodSchemaDesc& schema,
                                             uint64_t layout_hash,
                                             uint32_t version,
                                             uint32_t payload_size,
                                             std::string* conflict_out) {
  if (version != 0 && schema.version != version) {
    if (conflict_out) {
      *conflict_out = "version mismatch (wire v" + std::to_string(version) +
                      " vs schema v" + std::to_string(schema.version) + ")";
    }
    return false;
  }
  if (payload_size != 0 && schema.size != payload_size) {
    if (conflict_out) {
      *conflict_out = "payload size mismatch (wire " +
                      std::to_string(payload_size) + " B vs schema " +
                      std::to_string(schema.size) + " B)";
    }
    return false;
  }
  if (layout_hash != 0) {
    if (schema.layout_hash == 0) {
      if (conflict_out) {
        *conflict_out = "wire carries field layout fingerprint 0x" +
                        FormatPodHexU64(layout_hash) +
                        " but schema has no usable fingerprint for type " +
                        schema.name + " v" + std::to_string(schema.version);
      }
      return false;
    }
    if (schema.layout_hash != layout_hash) {
      if (conflict_out) {
        *conflict_out = "field layout fingerprint mismatch (wire 0x" +
                        FormatPodHexU64(layout_hash) + " vs schema 0x" +
                        FormatPodHexU64(schema.layout_hash) +
                        " for type " + schema.name + " v" +
                        std::to_string(schema.version) + ")";
      }
      return false;
    }
  }
  return true;
}

PodSchemaLookupResult PodSchemaRegistry::MatchBucket(const TypeBucket& bucket,
                                                     uint64_t type_hash,
                                                     uint64_t layout_hash,
                                                     uint32_t version,
                                                     uint32_t payload_size) {
  PodSchemaLookupResult res;
  if (bucket.by_layout.empty()) {
    res.status = PodSchemaLookupStatus::kNotFound;
    return res;
  }

  // Case 1: Wire carries a layout_hash -> require exact match or report conflict.
  if (layout_hash != 0) {
    auto it = bucket.by_layout.find(layout_hash);
    if (it != bucket.by_layout.end()) {
      std::string err;
      if (ValidateSchemaCompat(it->second, layout_hash, version, payload_size,
                               &err)) {
        res.status = PodSchemaLookupStatus::kFound;
        res.schema = it->second;
      } else {
        res.status = PodSchemaLookupStatus::kConflict;
        res.schema = it->second;
        res.conflict_detail = std::move(err);
      }
      return res;
    }
    // Check if there is a legacy (layout_hash == 0) entry with same type_hash.
    auto legacy_it = bucket.by_layout.find(0);
    if (legacy_it != bucket.by_layout.end() && bucket.by_layout.size() == 1) {
      std::string err;
      if (ValidateSchemaCompat(legacy_it->second, layout_hash, version,
                               payload_size, &err)) {
        res.status = PodSchemaLookupStatus::kFound;
        res.schema = legacy_it->second;
      } else {
        res.status = PodSchemaLookupStatus::kConflict;
        res.schema = legacy_it->second;
        res.conflict_detail = std::move(err);
      }
      return res;
    }
    // Same type_hash registered with a different layout_hash -> explicit conflict!
    const auto& other = bucket.by_layout.begin()->second;
    res.status = PodSchemaLookupStatus::kConflict;
    res.schema = other;
    res.conflict_detail = "field layout conflict for " + other.name + " (type 0x" +
                          FormatPodHexU64(type_hash) + "): wire layout 0x" +
                          FormatPodHexU64(layout_hash) +
                          " does not match registered layout 0x" +
                          FormatPodHexU64(other.layout_hash);
    return res;
  }

  // Case 2: Legacy wire (layout_hash == 0).
  if (bucket.by_layout.size() > 1) {
    res.status = PodSchemaLookupStatus::kConflict;
    res.schema = bucket.by_layout.begin()->second;
    res.conflict_detail = "ambiguous legacy POD (no layout_hash): " +
                          std::to_string(bucket.by_layout.size()) +
                          " conflicting layouts registered for " +
                          res.schema.name;
    return res;
  }

  const auto& only = bucket.by_layout.begin()->second;
  std::string err;
  if (ValidateSchemaCompat(only, 0, version, payload_size, &err)) {
    res.status = PodSchemaLookupStatus::kFound;
    res.schema = only;
  } else {
    res.status = PodSchemaLookupStatus::kConflict;
    res.schema = only;
    res.conflict_detail = std::move(err);
  }
  return res;
}

bool PodSchemaRegistry::Register(PodSchemaDesc schema, bool persist_local) {
  if (schema.name.empty() || schema.type_hash == 0 || schema.size == 0) {
    return false;
  }
  if (!ValidateParsedSchemaLayout(&schema, nullptr)) return false;
  const PodSchemaDesc copy_for_persist = schema;
  {
    std::unique_lock<std::shared_mutex> lk(mtx_);
    auto& bucket = schemas_[schema.type_hash];
    bucket.latest_layout_hash = schema.layout_hash;
    bucket.local_layouts.insert(schema.layout_hash);
    bucket.by_layout[schema.layout_hash] = std::move(schema);
  }
  if (persist_local) {
    PersistLocalFileOnce(copy_for_persist);
  }
  return true;
}

bool PodSchemaRegistry::CacheRemote(PodSchemaDesc schema) {
  if (schema.name.empty() || schema.type_hash == 0 || schema.size == 0) {
    return false;
  }
  if (!ValidateParsedSchemaLayout(&schema, nullptr)) return false;
  std::unique_lock<std::shared_mutex> lk(mtx_);
  auto& bucket = schemas_[schema.type_hash];
  // Never overwrite an already-registered local or cached entry for the same
  // (type_hash, layout_hash) to prevent remote cache poisoning.
  if (bucket.by_layout.count(schema.layout_hash) != 0) {
    return true;
  }
  if (bucket.by_layout.empty()) {
    bucket.latest_layout_hash = schema.layout_hash;
  }
  bucket.by_layout.emplace(schema.layout_hash, std::move(schema));
  return true;
}

void PodSchemaRegistry::PersistLocalFileOnce(const PodSchemaDesc& schema) {
  const std::string dir = LocalCacheDir();
  if (dir.empty()) return;

  std::lock_guard<std::mutex> lk(persist_mtx_);
  std::string json_str;
  if (!SerializePodSchemaJson(schema, &json_str)) return;

  const std::filesystem::path base(dir);
  const std::string hex_type = FormatPodHexU64(schema.type_hash);
  const std::filesystem::path exact_path =
      base / (hex_type + "_" + FormatPodHexU64(schema.layout_hash) + ".json");
  const std::filesystem::path latest_path = base / (hex_type + "_latest.json");

  (void)EnsureSchemaFile(exact_path, json_str);
  // Keep the legacy latest fallback correct even when the exact path is
  // read-only/sticky and cannot be replaced.
  (void)EnsureSchemaFile(latest_path, json_str);
}

PodSchemaLookupResult PodSchemaRegistry::LookupInMemory(
    uint64_t type_hash, uint64_t layout_hash, uint32_t version,
    uint32_t payload_size) const {
  PodSchemaLookupResult res;
  if (type_hash == 0) return res;
  std::shared_lock<std::shared_mutex> lk(mtx_);
  auto it = schemas_.find(type_hash);
  if (it == schemas_.end()) return res;
  return MatchBucket(it->second, type_hash, layout_hash, version, payload_size);
}

PodSchemaLookupResult PodSchemaRegistry::LookupLocalFile(
    uint64_t type_hash, uint64_t layout_hash, uint32_t version,
    uint32_t payload_size) {
  PodSchemaLookupResult res;
  if (type_hash == 0) return res;
  const std::string dir = LocalCacheDir();
  if (dir.empty()) return res;

  const std::string hex_type = FormatPodHexU64(type_hash);
  const std::filesystem::path base(dir);

  PodSchemaLookupResult conflict;
  bool has_conflict = false;
  auto try_file = [&](const std::filesystem::path& path) -> bool {
    std::string raw;
    PodSchemaDesc parsed;
    if (!ReadWholeFileBounded(path, kMaxPodSchemaJsonBytes, &raw) ||
        !DeserializePodSchemaJson(raw, &parsed) ||
        parsed.type_hash != type_hash) {
      return false;
    }
    std::string err;
    if (!ValidateParsedSchemaLayout(&parsed, &err) ||
        !ValidateSchemaCompat(parsed, layout_hash, version, payload_size,
                              &err)) {
      if (!has_conflict) {
        has_conflict = true;
        conflict.status = PodSchemaLookupStatus::kConflict;
        conflict.schema = parsed;
        conflict.conflict_detail = std::move(err);
      }
      return false;
    }
    CacheRemote(parsed);
    res.status = PodSchemaLookupStatus::kFound;
    res.schema = std::move(parsed);
    return true;
  };

  // 1. Try the exact `(type_hash, layout_hash)` file first, continuing to the
  // latest file if a valid alternative is available.
  if (layout_hash != 0) {
    const std::filesystem::path exact =
        base / (hex_type + "_" + FormatPodHexU64(layout_hash) + ".json");
    if (try_file(exact)) return res;
  }

  // 2. Fall back to `<type_hash>_latest.json` (handles legacy frames and
  // surfaces layout conflicts when a producer changed fields without bumping
  // version).
  const std::filesystem::path latest = base / (hex_type + "_latest.json");
  if (try_file(latest)) return res;

  if (has_conflict) return conflict;
  return res;
}

PodSchemaLookupResult PodSchemaRegistry::Lookup(uint64_t type_hash,
                                                uint64_t layout_hash,
                                                uint32_t version,
                                                uint32_t payload_size,
                                                bool check_local_cache) {
  PodSchemaLookupResult mem =
      LookupInMemory(type_hash, layout_hash, version, payload_size);
  if (mem.status == PodSchemaLookupStatus::kFound) {
    return mem;
  }
  if (check_local_cache) {
    PodSchemaLookupResult file_res =
        LookupLocalFile(type_hash, layout_hash, version, payload_size);
    if (file_res.status != PodSchemaLookupStatus::kNotFound) {
      return file_res;
    }
  }
  return mem;
}

bool PodSchemaRegistry::ServeOnBackend(
    const transport::TransportBackendPtr& backend, uint64_t type_hash) {
  if (!backend || !backend->SupportsRpc() || type_hash == 0) {
    return false;
  }
  const uint64_t be_id = backend->backend_id();

  std::vector<uint64_t> layouts;
  {
    std::shared_lock<std::shared_mutex> lk(mtx_);
    auto it = schemas_.find(type_hash);
    if (it == schemas_.end() || it->second.local_layouts.empty()) {
      return false;
    }
    for (uint64_t layout : it->second.local_layouts) {
      if (layout != 0 && layout != kPodOpaqueLayoutHash) {
        layouts.push_back(layout);
      }
    }
  }

  {
    std::lock_guard<std::mutex> lk(rpc_mtx_);
    for (auto it = served_backends_.begin(); it != served_backends_.end();) {
      if (it->second.backend.expired()) {
        it = served_backends_.erase(it);
      } else {
        ++it;
      }
    }
  }

  auto ensure_service = [&](const std::string& svc_name,
                            auto&& raw_handler) -> bool {
    std::shared_ptr<uint8_t> token;
    {
      std::unique_lock<std::mutex> lk(rpc_mtx_);
      while (true) {
        auto& entry = served_backends_[be_id];
        entry.backend = backend;
        auto sit = entry.services.find(svc_name);
        if (sit != entry.services.end()) {
          if (sit->second.registering) {
            rpc_cv_.wait(lk);
            continue;
          }
          if (!sit->second.token.expired()) {
            return true;
          }
        }
        token = std::make_shared<uint8_t>(0);
        ServedService ss;
        ss.token = token;
        ss.registering = true;
        entry.services[svc_name] = std::move(ss);
        break;
      }
    }

    // The handler owns a strong token; backend Shutdown/drop destroys the
    // handler and expires the weak token observed by the registry.
    const std::weak_ptr<uint8_t> weak_token = token;
    bool ok = false;
    try {
      transport::RpcRequestHandler handler(
          std::forward<decltype(raw_handler)>(raw_handler));
      auto wrapped = [handler = std::move(handler), token](
                         const void* req_data, size_t req_size,
                         std::string* out_resp) -> bool {
        (void)token;
        return handler(req_data, req_size, out_resp);
      };
      ok = backend->RegisterService(svc_name, std::move(wrapped));
    } catch (...) {
      ok = false;
    }
    token.reset();
    bool orphan = false;
    {
      std::lock_guard<std::mutex> lk(rpc_mtx_);
      auto bit = served_backends_.find(be_id);
      if (bit == served_backends_.end()) {
        orphan = true;
      } else {
        auto sit = bit->second.services.find(svc_name);
        if (sit == bit->second.services.end() ||
            sit->second.token.owner_before(weak_token) ||
            weak_token.owner_before(sit->second.token)) {
          orphan = true;
        } else {
          sit->second.registering = false;
          if (!ok) bit->second.services.erase(sit);
        }
      }
      rpc_cv_.notify_all();
    }
    if (orphan && ok && !weak_token.expired()) {
      backend->UnregisterService(svc_name);
    }
    return ok;
  };

  bool all_ok = true;

  // Legacy type-level service kept for older clients and direct probes. It
  // never substitutes a different layout for a layout-specific request.
  const std::string legacy_name = ServiceNameForTypeHash(type_hash);
  const bool legacy_ok = ensure_service(
      legacy_name, [this, type_hash](const void* req_data, size_t req_size,
                                     std::string* out_resp) -> bool {
        if (out_resp == nullptr) return false;
        uint64_t req_layout = 0;
        if (req_size == 8) {
          if (!ReadU64LE(req_data, req_size, &req_layout)) return false;
        } else if (req_size != 0) {
          return false;
        }
        std::shared_lock<std::shared_mutex> lk(mtx_);
        auto it = schemas_.find(type_hash);
        if (it == schemas_.end() || it->second.local_layouts.empty()) {
          return false;
        }
        const PodSchemaDesc* chosen = nullptr;
        if (req_layout != 0) {
          if (it->second.local_layouts.count(req_layout) == 0) return false;
          auto lit = it->second.by_layout.find(req_layout);
          if (lit == it->second.by_layout.end()) return false;
          chosen = &lit->second;
        } else {
          auto lit = it->second.by_layout.find(it->second.latest_layout_hash);
          if (lit != it->second.by_layout.end() &&
              it->second.local_layouts.count(lit->first) != 0) {
            chosen = &lit->second;
          } else {
            for (uint64_t layout : it->second.local_layouts) {
              auto local_it = it->second.by_layout.find(layout);
              if (local_it != it->second.by_layout.end()) {
                chosen = &local_it->second;
                break;
              }
            }
          }
        }
        if (chosen == nullptr) return false;
        return SerializePodSchemaJson(*chosen, out_resp);
      });
  // With exact layout services present, a legacy-key registration failure
  // (e.g. an older/manual type-level publisher already owns that key) must not
  // fail the layout-scoped services. Exact services still gate success.
  if (!legacy_ok && layouts.empty()) all_ok = false;

  for (uint64_t layout : layouts) {
    const std::string svc_name =
        ServiceNameForTypeAndLayoutHash(type_hash, layout);
    const bool ok = ensure_service(
        svc_name, [this, type_hash, layout](const void* req_data,
                                             size_t req_size,
                                             std::string* out_resp) -> bool {
          if (out_resp == nullptr) return false;
          if (req_size == 8) {
            uint64_t req_layout = 0;
            if (!ReadU64LE(req_data, req_size, &req_layout)) return false;
            if (req_layout != 0 && req_layout != layout) return false;
          } else if (req_size != 0) {
            return false;
          }
          std::shared_lock<std::shared_mutex> lk(mtx_);
          auto it = schemas_.find(type_hash);
          if (it == schemas_.end() ||
              it->second.local_layouts.count(layout) == 0) {
            return false;
          }
          auto lit = it->second.by_layout.find(layout);
          if (lit == it->second.by_layout.end()) return false;
          const PodSchemaDesc& desc = lit->second;
          if (desc.type_hash != type_hash || desc.layout_hash != layout) {
            return false;
          }
          return SerializePodSchemaJson(desc, out_resp);
        });
    if (!ok) all_ok = false;
  }
  return all_ok;
}

void PodSchemaRegistry::ServeOnAllRegisteredBackends(uint64_t type_hash) {
  if (type_hash == 0) return;
  auto* reg = transport::TransportRegistry::Instance();
  if (reg == nullptr) return;
  for (const auto& name : reg->ListBackends()) {
    auto be = reg->GetBackend(name);
    if (be != nullptr && be->SupportsRpc()) {
      (void)ServeOnBackend(be, type_hash);
    }
  }
}

void PodSchemaRegistry::UnregisterBackendServices(uint64_t backend_id) {
  transport::TransportBackendPtr be;
  std::vector<std::string> service_names;
  {
    std::unique_lock<std::mutex> lk(rpc_mtx_);
    rpc_cv_.wait(lk, [&]() {
      auto it = served_backends_.find(backend_id);
      if (it == served_backends_.end()) return true;
      for (const auto& kv : it->second.services) {
        if (kv.second.registering && !kv.second.token.expired()) return false;
      }
      return true;
    });
    auto it = served_backends_.find(backend_id);
    if (it == served_backends_.end()) return;
    be = it->second.backend.lock();
    for (const auto& kv : it->second.services) {
      if (!kv.second.token.expired()) service_names.push_back(kv.first);
    }
    served_backends_.erase(it);
  }
  if (be != nullptr) {
    for (const auto& name : service_names) {
      be->UnregisterService(name);
    }
  }
}

PodSchemaLookupResult PodSchemaRegistry::QueryRemote(
    const transport::TransportBackendPtr& backend, uint64_t type_hash,
    uint64_t layout_hash, uint32_t version, uint32_t payload_size,
    uint64_t timeout_ms) {
  PodSchemaLookupResult res;
  if (!backend || !backend->SupportsRpc() || type_hash == 0) {
    return res;
  }
  // Opaque frames cannot be matched against any reflected schema; do not
  // query remote services for the reserved opaque sentinel.
  if (layout_hash == kPodOpaqueLayoutHash) {
    return res;
  }
  const uint64_t budget_ms = (timeout_ms == 0) ? 500 : timeout_ms;
  const auto start = std::chrono::steady_clock::now();
  auto remaining_ms = [&]() -> uint64_t {
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - start)
                             .count();
    if (elapsed < 0) return budget_ms;
    const uint64_t used = static_cast<uint64_t>(elapsed);
    return (used < budget_ms) ? (budget_ms - used) : 0;
  };

  auto parse_and_finish = [&](const std::string& resp,
                              PodSchemaLookupResult* out) -> bool {
    PodSchemaDesc parsed;
    if (!DeserializePodSchemaJson(resp, &parsed) ||
        parsed.type_hash != type_hash) {
      return false;
    }
    std::string err;
    if (!ValidateParsedSchemaLayout(&parsed, &err) ||
        !ValidateSchemaCompat(parsed, layout_hash, version, payload_size,
                              &err)) {
      out->status = PodSchemaLookupStatus::kConflict;
      out->schema = std::move(parsed);
      out->conflict_detail = std::move(err);
      return true;
    }
    CacheRemote(parsed);
    out->status = PodSchemaLookupStatus::kFound;
    out->schema = std::move(parsed);
    return true;
  };

  std::string req;
  if (layout_hash != 0) {
    AppendU64LE(&req, layout_hash);
  }
  const void* req_data = req.empty() ? nullptr : req.data();
  const size_t req_size = req.size();

  if (layout_hash != 0) {
    const std::string exact_name =
        ServiceNameForTypeAndLayoutHash(type_hash, layout_hash);
    const uint64_t exact_budget =
        (budget_ms > 2) ? (budget_ms / 2) : budget_ms;
    std::string resp;
    if (backend->CallService(exact_name, req_data, req_size, exact_budget,
                             &resp)) {
      PodSchemaLookupResult exact_res;
      if (parse_and_finish(resp, &exact_res)) {
        return exact_res;
      }
      // Unparseable/wrong-type reply: treat as miss and try legacy fallback.
    }
  }

  const std::string svc_name = ServiceNameForTypeHash(type_hash);
  std::string resp;
  const uint64_t fallback_budget =
      (layout_hash != 0) ? remaining_ms() : budget_ms;
  if (fallback_budget == 0) return res;
  if (!backend->CallService(svc_name, req_data, req_size, fallback_budget,
                            &resp)) {
    return res;
  }
  PodSchemaLookupResult legacy_res;
  if (!parse_and_finish(resp, &legacy_res)) {
    return res;
  }
  return legacy_res;
}

std::vector<PodSchemaDesc> PodSchemaRegistry::ListAll() const {
  std::vector<PodSchemaDesc> out;
  std::shared_lock<std::shared_mutex> lk(mtx_);
  for (const auto& kv : schemas_) {
    for (const auto& lkv : kv.second.by_layout) {
      out.push_back(lkv.second);
    }
  }
  return out;
}

void PodSchemaRegistry::ClearForTest() {
  std::vector<std::pair<transport::TransportBackendPtr, std::vector<std::string>>>
      to_unreg;
  {
    std::unique_lock<std::mutex> lk(rpc_mtx_);
    rpc_cv_.wait(lk, [&]() {
      for (const auto& kv : served_backends_) {
        for (const auto& skv : kv.second.services) {
          if (skv.second.registering && !skv.second.token.expired()) {
            return false;
          }
        }
      }
      return true;
    });
    for (auto& kv : served_backends_) {
      if (auto be = kv.second.backend.lock()) {
        std::vector<std::string> names;
        for (const auto& skv : kv.second.services) {
          if (!skv.second.token.expired()) names.push_back(skv.first);
        }
        to_unreg.emplace_back(std::move(be), std::move(names));
      }
    }
    served_backends_.clear();
  }
  for (auto& item : to_unreg) {
    for (const auto& name : item.second) {
      item.first->UnregisterService(name);
    }
  }
  {
    std::unique_lock<std::shared_mutex> lk(mtx_);
    schemas_.clear();
  }
}

}  // namespace message
}  // namespace cyber
}  // namespace apollo
