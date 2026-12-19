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

#ifndef CYBER_MESSAGE_POD_SCHEMA_H_
#define CYBER_MESSAGE_POD_SCHEMA_H_

#include <bit>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "cyber/message/pod_reflection.h"
#include "cyber/message/pod_traits.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace message {

inline constexpr uint32_t kPodSchemaFormatVersion = 1;
inline constexpr const char* kPodSchemaServicePrefix = "/cyber/pod_schema/v1/";

enum class PodDisplayHint : uint8_t {
  kDefault = 0,
  kHex = 1,
  kBitflags = 2,
  kEnum = 3,
  kString = 4,
};

struct PodEnumValue {
  int64_t value = 0;
  std::string name;
};

struct PodFieldDesc {
  std::string name;
  PodFieldType type = PodFieldType::kUnknown;
  std::string type_name;
  uint32_t offset = 0;     // Byte offset relative to enclosing struct
  uint32_t size = 0;       // Total byte size (including all array elements)
  uint32_t elem_size = 0;  // Single element byte size
  uint32_t align = 1;
  std::vector<uint32_t> dims;  // Empty for scalar/struct; e.g. {3600} for [3600]
  PodDisplayHint display_hint = PodDisplayHint::kDefault;
  bool enum_signed = false;
  std::vector<PodEnumValue> enum_values;
  std::vector<PodFieldDesc> nested_fields;

  bool IsArray() const noexcept { return !dims.empty(); }

  uint64_t TotalElements() const noexcept {
    if (dims.empty()) return 1;
    uint64_t total = 1;
    for (uint32_t d : dims) {
      if (d == 0) return 0;
      if (total > (UINT64_MAX / d)) return 0;
      total *= d;
    }
    return total;
  }

  std::string FullTypeLabel() const {
    std::string out =
        type_name.empty() ? std::string(PodFieldTypeName(type)) : type_name;
    for (uint32_t d : dims) {
      out += "[" + std::to_string(d) + "]";
    }
    return out;
  }
};

struct PodSchemaDesc {
  uint32_t schema_format_version = kPodSchemaFormatVersion;
  std::string name;
  uint32_t version = 0;
  uint64_t type_hash = 0;
  uint64_t layout_hash = 0;
  uint32_t size = 0;
  uint32_t align = 1;
  bool little_endian = (std::endian::native == std::endian::little);
  std::vector<PodFieldDesc> fields;

  // Lookup a field by dot-separated path (e.g. "flags" or "pose.position.x").
  PodFieldDesc* FindField(std::string_view dot_path) {
    return FindFieldInVec(&fields, dot_path);
  }
  const PodFieldDesc* FindField(std::string_view dot_path) const {
    return FindFieldInVecConst(fields, dot_path);
  }

  bool SetFieldHint(std::string_view dot_path, PodDisplayHint hint) {
    PodFieldDesc* f = FindField(dot_path);
    if (f == nullptr) return false;
    f->display_hint = hint;
    return true;
  }

  bool SetFieldEnum(std::string_view dot_path,
                    std::vector<PodEnumValue> values) {
    PodFieldDesc* f = FindField(dot_path);
    if (f == nullptr) return false;
    f->display_hint = PodDisplayHint::kEnum;
    f->enum_values = std::move(values);
    return true;
  }

  bool SetFieldBitflags(std::string_view dot_path,
                        std::vector<PodEnumValue> bits) {
    PodFieldDesc* f = FindField(dot_path);
    if (f == nullptr) return false;
    f->display_hint = PodDisplayHint::kBitflags;
    f->enum_values = std::move(bits);
    return true;
  }

 private:
  static PodFieldDesc* FindFieldInVec(std::vector<PodFieldDesc>* vec,
                                      std::string_view dot_path) {
    if (vec == nullptr || dot_path.empty()) return nullptr;
    const std::size_t dot = dot_path.find('.');
    const std::string_view head =
        (dot == std::string_view::npos) ? dot_path : dot_path.substr(0, dot);
    for (auto& f : *vec) {
      if (f.name == head) {
        if (dot == std::string_view::npos) return &f;
        return FindFieldInVec(&f.nested_fields, dot_path.substr(dot + 1));
      }
    }
    return nullptr;
  }

  static const PodFieldDesc* FindFieldInVecConst(
      const std::vector<PodFieldDesc>& vec, std::string_view dot_path) {
    if (dot_path.empty()) return nullptr;
    const std::size_t dot = dot_path.find('.');
    const std::string_view head =
        (dot == std::string_view::npos) ? dot_path : dot_path.substr(0, dot);
    for (const auto& f : vec) {
      if (f.name == head) {
        if (dot == std::string_view::npos) return &f;
        return FindFieldInVecConst(f.nested_fields, dot_path.substr(dot + 1));
      }
    }
    return nullptr;
  }
};

inline std::string FormatPodHexU64(uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), "%016llx",
                static_cast<unsigned long long>(v));
  return std::string(buf);
}

// Strict bounded JSON serialization / deserialization (implemented in
// pod_schema.cc so public headers do not depend on nlohmann_json).
bool SerializePodSchemaJson(const PodSchemaDesc& schema, std::string* out);
bool DeserializePodSchemaJson(std::string_view json_str, PodSchemaDesc* out);

// Recomputes layout fingerprint dynamically from a PodSchemaDesc (matches the
// cached per-type ComputePodLayoutHash including measured field offsets).
// Returns 0 for incomplete/partial schemas (e.g. a struct field without nested
// field descriptions).
uint64_t ComputePodSchemaLayoutHash(const PodSchemaDesc& schema);

// Validates a complete POD field schema (identity, field bounds/widths,
// alignments, recursion depth, and layout fingerprint agreement). Implemented
// in pod_schema.cc.
bool ValidatePodFieldSchema(const PodSchemaDesc& schema,
                            uint64_t* computed_layout = nullptr,
                            std::string* error = nullptr);

// Optional customization hook specialized via CYBER_POD_SCHEMA_CUSTOMIZE(Type)
// to attach enum/bitflag labels, hex hints, or manually describe non-aggregate
// / >64-field POD types.
template <typename T>
struct PodSchemaCustomizer {
  static void Apply(PodSchemaDesc* /*schema*/) {}
};

namespace pod_schema_detail {

inline bool NameLooksLikeFlags(std::string_view name) noexcept {
  if (name == "flags" || name == "flag" || name == "bitmask" ||
      name == "mask") {
    return true;
  }
  return name.ends_with("_flags") || name.ends_with("_mask") ||
         name.ends_with("_bits");
}

inline bool IsUnsignedIntField(PodFieldType t) noexcept {
  return t == PodFieldType::kUInt8 || t == PodFieldType::kUInt16 ||
         t == PodFieldType::kUInt32 || t == PodFieldType::kUInt64;
}

template <typename T, std::size_t Depth>
void PopulateStructFields(const T& sample, std::vector<PodFieldDesc>* out);

template <typename FieldT, std::size_t Depth>
PodFieldDesc BuildSingleFieldDesc(std::string_view name, uint32_t rel_offset,
                                  const FieldT& field_ref) {
  using CleanField = std::remove_cv_t<FieldT>;
  using BaseT = typename pod_reflect::ArrayTraits<CleanField>::BaseType;
  constexpr PodFieldType ft = pod_reflect::ClassifyBaseType<BaseT>();

  PodFieldDesc desc;
  desc.name.assign(name.data(), name.size());
  desc.type = ft;
  desc.offset = rel_offset;
  desc.size = static_cast<uint32_t>(sizeof(CleanField));
  desc.elem_size = static_cast<uint32_t>(sizeof(BaseT));
  desc.align = static_cast<uint32_t>(alignof(CleanField));

  constexpr auto extents = pod_reflect::CollectArrayExtents<CleanField>();
  desc.dims.assign(extents.begin(), extents.end());

  if constexpr (ft == PodFieldType::kStruct || ft == PodFieldType::kEnum) {
    constexpr std::string_view short_name =
        pod_reflect::ExtractShortTypeName(pod_reflect::RawTypeSignature<BaseT>());
    desc.type_name.assign(short_name.data(), short_name.size());
    if (desc.type_name.empty()) {
      desc.type_name = std::string(PodFieldTypeName(ft));
    }
  } else {
    desc.type_name = std::string(PodFieldTypeName(ft));
  }

  if constexpr (ft == PodFieldType::kEnum) {
    desc.enum_signed = std::is_signed_v<std::underlying_type_t<BaseT>>;
    desc.display_hint = PodDisplayHint::kEnum;
  } else if (ft == PodFieldType::kChar && desc.dims.size() == 1) {
    desc.display_hint = PodDisplayHint::kString;
  } else if (IsUnsignedIntField(ft) && !desc.IsArray() &&
             NameLooksLikeFlags(name)) {
    desc.display_hint = PodDisplayHint::kHex;
  }

  if constexpr (ft == PodFieldType::kStruct &&
                Depth < pod_reflect::kMaxReflectDepth) {
    if constexpr (pod_reflect::kCanAutoReflectV<BaseT>) {
      const BaseT& nested_sample = pod_reflect::GetPodReflectSample<BaseT>();
      PopulateStructFields<BaseT, Depth + 1>(nested_sample,
                                             &desc.nested_fields);
    }
  }
  (void)field_ref;
  return desc;
}

template <typename T, std::size_t Depth, std::size_t... Is>
void PopulateStructFieldsImpl(const T& sample, std::vector<PodFieldDesc>* out,
                              std::index_sequence<Is...>) {
  constexpr std::size_t N = sizeof...(Is);
  const auto ptrs = pod_reflect::TieAsPtrTuple<N>(sample);
  const auto* base_bytes = reinterpret_cast<const uint8_t*>(&sample);
  out->reserve(N);
  (out->push_back(BuildSingleFieldDesc<
                  std::remove_cv_t<std::remove_pointer_t<
                      std::tuple_element_t<Is, decltype(ptrs)>>>,
                  Depth>(
       pod_reflect::FieldName<T, Is>(),
       static_cast<uint32_t>(
           reinterpret_cast<const uint8_t*>(std::get<Is>(ptrs)) - base_bytes),
       *std::get<Is>(ptrs))),
   ...);
}

template <typename T, std::size_t Depth>
void PopulateStructFields(const T& sample, std::vector<PodFieldDesc>* out) {
  using Clean = std::remove_cv_t<T>;
  if constexpr (pod_reflect::kCanAutoReflectV<Clean>) {
    constexpr std::size_t N = pod_reflect::AggregateFieldCount<Clean>();
    PopulateStructFieldsImpl<Clean, Depth>(sample, out,
                                           std::make_index_sequence<N>{});
  }
}

}  // namespace pod_schema_detail

namespace pod_schema_detail {

struct PodSchemaBuildResult {
  PodSchemaDesc schema;
  bool customizer_ok = true;
};

template <typename T>
inline bool PodSchemaRootIdentityMatchesTraits(const PodSchemaDesc& schema) {
  return schema.schema_format_version == kPodSchemaFormatVersion &&
         schema.name == PodMessageTraits<T>::kName &&
         schema.version == PodMessageTraits<T>::kVersion &&
         schema.type_hash == PodMessageTraits<T>::kTypeHash &&
         schema.size == static_cast<uint32_t>(sizeof(T)) &&
         schema.align == static_cast<uint32_t>(alignof(T)) &&
         schema.little_endian ==
             (std::endian::native == std::endian::little);
}

template <typename T>
PodSchemaBuildResult BuildPodSchemaResult() {
  static_assert(IsPodMessageV<T>,
                "T must be registered via CYBER_DEFINE_POD_MESSAGE");
  PodSchemaBuildResult result;
  PodSchemaDesc& schema = result.schema;
  schema.schema_format_version = kPodSchemaFormatVersion;
  schema.name = PodMessageTraits<T>::kName;
  schema.version = PodMessageTraits<T>::kVersion;
  schema.type_hash = PodMessageTraits<T>::kTypeHash;
  schema.size = static_cast<uint32_t>(sizeof(T));
  schema.align = static_cast<uint32_t>(alignof(T));
  schema.little_endian = (std::endian::native == std::endian::little);

  const uint64_t reflected_hash =
      pod_reflect::ComputePodLayoutHash<T>(schema.version);
  if constexpr (pod_reflect::kCanAutoReflectV<T>) {
    const T& sample = pod_reflect::GetPodReflectSample<T>();
    PopulateStructFields<T, 0>(sample, &schema.fields);
  }

  if constexpr (PodLayoutPolicy<T>::kCustomized) {
    schema.layout_hash = reflected_hash;
    bool ok = true;
    try {
      PodSchemaCustomizer<T>::Apply(&schema);
      if (!PodSchemaRootIdentityMatchesTraits<T>(schema) ||
          schema.fields.empty()) {
        ok = false;
      } else {
        schema.layout_hash = 0;
        uint64_t computed = 0;
        if (!ValidatePodFieldSchema(schema, &computed, nullptr) ||
            computed == 0 || computed == kPodOpaqueLayoutHash) {
          ok = false;
        } else {
          schema.layout_hash = computed;
        }
      }
    } catch (...) {
      ok = false;
    }
    if (!ok) {
      // Reserved marker makes invalid customized schemas fail registration /
      // serialization instead of masquerading as a legacy opaque schema.
      schema.layout_hash = kPodOpaqueLayoutHash;
      result.customizer_ok = false;
    }
  } else if constexpr (pod_reflect::kHasIncompletePodLayoutV<T>) {
    // Keep outer fields for diagnostics; never promote partial layout to a
    // complete fingerprint.
    schema.layout_hash = 0;
  } else {
    schema.layout_hash = reflected_hash;
  }
  return result;
}

template <typename T>
inline const PodSchemaBuildResult& GetStaticPodSchemaBuildResult() {
  static const PodSchemaBuildResult kBuilt = BuildPodSchemaResult<T>();
  return kBuilt;
}

}  // namespace pod_schema_detail

// Resolves the effective layout fingerprint for a customized type (called by
// the PodLayoutPolicy specialization emitted by CYBER_POD_SCHEMA_CUSTOMIZE).
// Only a fully validated customized schema yields a usable nonzero layout.
template <typename T>
inline PodLayoutResolution ResolveCustomizedPodLayout(
    uint32_t version) {
  PodLayoutResolution out;
  const pod_schema_detail::PodSchemaBuildResult& built =
      pod_schema_detail::GetStaticPodSchemaBuildResult<T>();
  if (built.customizer_ok && built.schema.version == version &&
      built.schema.layout_hash != 0 &&
      built.schema.layout_hash != kPodOpaqueLayoutHash) {
    out.usable = true;
    out.layout_hash = built.schema.layout_hash;
  }
  return out;
}

// Builds a complete PodSchemaDesc for a registered POD type T using pure C++20
// compile-time reflection + target-compiler byte offsets + optional customizer.
template <typename T>
inline PodSchemaDesc BuildPodSchemaDesc() {
  static_assert(IsPodMessageV<T>, "T must be registered via CYBER_DEFINE_POD_MESSAGE");
  return pod_schema_detail::GetStaticPodSchemaBuildResult<T>().schema;
}

template <typename T>
inline const PodSchemaDesc& GetStaticPodSchema() {
  static_assert(IsPodMessageV<T>, "T must be registered via CYBER_DEFINE_POD_MESSAGE");
  return pod_schema_detail::GetStaticPodSchemaBuildResult<T>().schema;
}

// =============================================================================
// Three-Tier POD Schema Registry & Auto-Discovery
//   Tier 1: In-process thread-safe registry
//   Tier 2: Same-machine cross-process atomic cache (/dev/shm/cyber_pod_schemas
//           or CYBER_POD_SCHEMA_DIR) -- covers iceoryx2 SHM / no-Zenoh hosts
//   Tier 3: Cross-machine sharded Zenoh Queryable RPC
//           (/cyber/pod_schema/v1/<type_hash_hex>)
// =============================================================================
enum class PodSchemaLookupStatus : uint8_t {
  kNotFound = 0,
  kFound = 1,
  kConflict = 2,
};

struct PodSchemaLookupResult {
  PodSchemaLookupStatus status = PodSchemaLookupStatus::kNotFound;
  PodSchemaDesc schema;
  std::string conflict_detail;
};

class PodSchemaRegistry {
 public:
  static PodSchemaRegistry* Instance();

  static std::string ServiceNameForTypeHash(uint64_t type_hash);
  // Layout-scoped service key used by current publishers so different layouts
  // of the same type never contend on one Zenoh queryable key.
  static std::string ServiceNameForTypeAndLayoutHash(uint64_t type_hash,
                                                     uint64_t layout_hash);
  static std::string LocalCacheDir();

  // Registers a locally produced POD schema in Tier 1 and (by default) persists
  // atomically to Tier 2 local shared cache.
  bool Register(PodSchemaDesc schema, bool persist_local = true);

  // Caches a remotely discovered POD schema in Tier 1 (without overwriting
  // local cache).
  bool CacheRemote(PodSchemaDesc schema);

  // Looks up a schema matching (type_hash, layout_hash, version, payload_size).
  // Checks Tier 1 first, then Tier 2 local shared cache if `check_local_cache`
  // is true. Detects layout/version/size conflicts explicitly.
  PodSchemaLookupResult Lookup(uint64_t type_hash, uint64_t layout_hash = 0,
                               uint32_t version = 0, uint32_t payload_size = 0,
                               bool check_local_cache = true);

  PodSchemaLookupResult LookupInMemory(uint64_t type_hash,
                                       uint64_t layout_hash = 0,
                                       uint32_t version = 0,
                                       uint32_t payload_size = 0) const;

  PodSchemaLookupResult LookupLocalFile(uint64_t type_hash,
                                        uint64_t layout_hash = 0,
                                        uint32_t version = 0,
                                        uint32_t payload_size = 0);

  // Tier 3 (Publisher): Exposes locally registered layouts as
  // `/cyber/pod_schema/v1/<type_hash_hex>/<layout_hash_hex>` on an RPC-capable
  // backend (deduplicated per live service handler). Also serves the legacy
  // type-level `/cyber/pod_schema/v1/<type_hash_hex>` key for compatibility
  // with older clients and direct probes.
  bool ServeOnBackend(const transport::TransportBackendPtr& backend,
                      uint64_t type_hash);

  // Exposes `type_hash` on all currently registered RPC-capable backends.
  void ServeOnAllRegisteredBackends(uint64_t type_hash);

  // Unregisters any schema RPC services bound to `backend_id`.
  void UnregisterBackendServices(uint64_t backend_id);

  // Tier 3 (Monitor / Consumer): Queries the exact layout-scoped service first
  // and falls back (bounded) to legacy `/cyber/pod_schema/v1/<type_hash_hex>`
  // services, validates response, and caches into Tier 1.
  PodSchemaLookupResult QueryRemote(
      const transport::TransportBackendPtr& backend, uint64_t type_hash,
      uint64_t layout_hash = 0, uint32_t version = 0,
      uint32_t payload_size = 0, uint64_t timeout_ms = 500);

  std::vector<PodSchemaDesc> ListAll() const;

  // Test-only helper to reset in-memory state (unregisters active RPC hooks).
  void ClearForTest();

 private:
  PodSchemaRegistry() = default;
  ~PodSchemaRegistry();

  struct TypeBucket {
    // Keyed by layout_hash (0 allowed for legacy schemas without layout_hash).
    std::unordered_map<uint64_t, PodSchemaDesc> by_layout;
    // Layouts registered by this process (CacheRemote entries are not served).
    std::unordered_set<uint64_t> local_layouts;
    uint64_t latest_layout_hash = 0;
  };

  struct ServedService {
    // Handler owns a strong reference; the registry only observes liveness so
    // backend Shutdown/drop invalidates the registration automatically.
    std::weak_ptr<void> token;
    bool registering = false;
  };

  struct ServedBackend {
    std::weak_ptr<transport::ITransportBackend> backend;
    std::unordered_map<std::string, ServedService> services;
  };

  static PodSchemaLookupResult MatchBucket(const TypeBucket& bucket,
                                           uint64_t type_hash,
                                           uint64_t layout_hash,
                                           uint32_t version,
                                           uint32_t payload_size);
  static bool ValidateSchemaCompat(const PodSchemaDesc& schema,
                                   uint64_t layout_hash, uint32_t version,
                                   uint32_t payload_size,
                                   std::string* conflict_out);
  void PersistLocalFileOnce(const PodSchemaDesc& schema);

  mutable std::shared_mutex mtx_;
  std::unordered_map<uint64_t, TypeBucket> schemas_;

  std::mutex persist_mtx_;

  std::mutex rpc_mtx_;
  std::condition_variable rpc_cv_;
  std::unordered_map<uint64_t, ServedBackend> served_backends_;
};

// Convenience helper called by Writer<T>::Init() to register and advertise T's
// POD schema across all available discovery tiers (once per process/backend).
template <typename T>
inline void RegisterPodTypeSchema(
    const transport::TransportBackendPtr& preferred_backend = nullptr) {
  static_assert(IsPodMessageV<T>, "T must be a POD message");
  auto* reg = PodSchemaRegistry::Instance();
  const PodSchemaDesc& schema = GetStaticPodSchema<T>();
  reg->Register(schema, /*persist_local=*/true);
  if (preferred_backend != nullptr && preferred_backend->SupportsRpc()) {
    reg->ServeOnBackend(preferred_backend, schema.type_hash);
  }
  reg->ServeOnAllRegisteredBackends(schema.type_hash);
}

}  // namespace message
}  // namespace cyber
}  // namespace apollo

// Optional customization macro to add enum labels, bitflags, hex hints, or
// manual field descriptions for non-aggregate / >64-field POD types.
// Must be invoked at global scope after CYBER_DEFINE_POD_MESSAGE(Type, Ver).
#define CYBER_POD_SCHEMA_CUSTOMIZE(Type)                                       \
  namespace apollo {                                                           \
  namespace cyber {                                                            \
  namespace message {                                                          \
  template <>                                                                  \
  struct PodSchemaCustomizer<Type> {                                           \
    static void Apply(PodSchemaDesc* schema);                                  \
  };                                                                           \
  template <>                                                                  \
  struct PodLayoutPolicy<Type> {                                               \
    static constexpr bool kCustomized = true;                                  \
    static PodLayoutResolution Resolve(uint32_t version) {                     \
      return ResolveCustomizedPodLayout<Type>(version);                        \
    }                                                                          \
  };                                                                           \
  }                                                                            \
  }                                                                            \
  }                                                                            \
  inline void apollo::cyber::message::PodSchemaCustomizer<Type>::Apply(        \
      apollo::cyber::message::PodSchemaDesc* schema)

#endif  // CYBER_MESSAGE_POD_SCHEMA_H_
