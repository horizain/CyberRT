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

#ifndef CYBER_MESSAGE_POD_REFLECTION_H_
#define CYBER_MESSAGE_POD_REFLECTION_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>

namespace apollo {
namespace cyber {
namespace message {

// Canonical primitive/composite field kinds for POD Schema reflection.
enum class PodFieldType : uint8_t {
  kUnknown = 0,
  kBool = 1,
  kChar = 2,
  kInt8 = 3,
  kUInt8 = 4,
  kInt16 = 5,
  kUInt16 = 6,
  kInt32 = 7,
  kUInt32 = 8,
  kInt64 = 9,
  kUInt64 = 10,
  kFloat32 = 11,
  kFloat64 = 12,
  kEnum = 13,
  kStruct = 14,
};

inline constexpr std::string_view PodFieldTypeName(PodFieldType t) noexcept {
  switch (t) {
    case PodFieldType::kBool:
      return "bool";
    case PodFieldType::kChar:
      return "char";
    case PodFieldType::kInt8:
      return "int8";
    case PodFieldType::kUInt8:
      return "uint8";
    case PodFieldType::kInt16:
      return "int16";
    case PodFieldType::kUInt16:
      return "uint16";
    case PodFieldType::kInt32:
      return "int32";
    case PodFieldType::kUInt32:
      return "uint32";
    case PodFieldType::kInt64:
      return "int64";
    case PodFieldType::kUInt64:
      return "uint64";
    case PodFieldType::kFloat32:
      return "float32";
    case PodFieldType::kFloat64:
      return "float64";
    case PodFieldType::kEnum:
      return "enum";
    case PodFieldType::kStruct:
      return "struct";
    case PodFieldType::kUnknown:
      return "unknown";
  }
  return "unknown";
}

// Opt-out trait for exotic standard-layout types that cannot be decomposed by
// C++20 structured bindings (e.g. structs with unnamed anonymous union members).
// Specialize via CYBER_DISABLE_POD_AUTO_REFLECT(Type) before
// CYBER_DEFINE_POD_MESSAGE(Type, Version).
template <typename T>
struct PodAutoReflectEnabled : std::true_type {};

// Explicit opt-in for union-containing (or otherwise conservative) types that
// are known to support structured-binding decomposition. Specialize via
// CYBER_ENABLE_POD_AUTO_REFLECT(Type) before CYBER_DEFINE_POD_MESSAGE.
template <typename T>
struct PodForceAutoReflect : std::false_type {};

namespace pod_reflect {

inline constexpr std::size_t kMaxAutoReflectFields = 64;
inline constexpr std::size_t kMaxReflectDepth = 16;
inline constexpr std::size_t kMaxPodArrayDimensions = 32;

// Detect std::array<T, N> so it is reflected as an array rather than recursing
// into libstdc++ / libc++ internal member names (e.g. `_M_elems`).
template <typename T>
struct IsStdArray : std::false_type {};

template <typename T, std::size_t N>
struct IsStdArray<std::array<T, N>> : std::true_type {};

template <typename T>
inline constexpr bool kIsStdArrayV = IsStdArray<std::remove_cv_t<T>>::value;

// Strip both C-array and non-empty std::array dimensions to extract base
// element type and array extents (outermost first). Zero-length std::array<T,0>
// is intentionally excluded so it never produces invalid 0-extent dims.
template <typename T>
struct ArrayTraits {
  using BaseType = std::remove_cv_t<T>;
  using ElementType = std::remove_cv_t<T>;
  static constexpr std::size_t kRank = 0;
};

template <typename T, std::size_t N>
struct ArrayTraits<T[N]> {
  using Inner = ArrayTraits<std::remove_cv_t<T>>;
  using BaseType = typename Inner::BaseType;
  using ElementType = std::remove_cv_t<T>;
  static constexpr std::size_t kRank = 1 + Inner::kRank;
  static constexpr std::size_t kExtent = N;
};

template <typename T, std::size_t N>
  requires(N > 0)
struct ArrayTraits<std::array<T, N>> {
  using Inner = ArrayTraits<std::remove_cv_t<T>>;
  using BaseType = typename Inner::BaseType;
  using ElementType = std::remove_cv_t<T>;
  static constexpr std::size_t kRank = 1 + Inner::kRank;
  static constexpr std::size_t kExtent = N;
};

template <typename T>
inline constexpr auto CollectArrayExtents() noexcept {
  using Clean = std::remove_cv_t<T>;
  constexpr std::size_t R = ArrayTraits<Clean>::kRank;
  std::array<uint32_t, R> dims{};
  if constexpr (R > 0) {
    dims[0] = static_cast<uint32_t>(ArrayTraits<Clean>::kExtent);
    if constexpr (R > 1) {
      using InnerT = typename ArrayTraits<Clean>::ElementType;
      const auto rest = CollectArrayExtents<InnerT>();
      for (std::size_t i = 0; i < R - 1; ++i) {
        dims[i + 1] = rest[i];
      }
    }
  }
  return dims;
}

// Detects whether an aggregate T inherits from any base class (empty or
// non-empty). Structured-binding count diverges from braced-init element count
// when base classes are present, so inherited PODs degrade gracefully.
template <typename T>
struct BaseClassProbe {
  template <typename B>
    requires(std::is_class_v<B> && std::is_base_of_v<B, T> &&
             !std::is_same_v<std::remove_cv_t<B>, std::remove_cv_t<T>>)
  operator B() const noexcept;
};

template <typename T>
inline constexpr bool kHasBaseClassV = []() consteval {
  using Clean = std::remove_cv_t<T>;
  if constexpr (!std::is_class_v<Clean> || !std::is_aggregate_v<Clean>) {
    return false;
  } else {
    return requires { Clean{BaseClassProbe<Clean>{}}; };
  }
}();

// Structural aggregate shape (independent of per-type opt-out/opt-in) used to
// probe union containment recursively through nested members.
template <typename T>
inline constexpr bool kStructuralAggregateV =
    std::is_class_v<std::remove_cv_t<T>> &&
    std::is_aggregate_v<std::remove_cv_t<T>> &&
    std::is_standard_layout_v<std::remove_cv_t<T>> &&
    std::is_trivially_default_constructible_v<std::remove_cv_t<T>> &&
    !std::is_empty_v<std::remove_cv_t<T>> && !kIsStdArrayV<T> &&
    !kHasBaseClassV<T>;

template <typename T>
inline constexpr bool kBasicReflectableAggregateV =
    PodAutoReflectEnabled<std::remove_cv_t<T>>::value &&
    kStructuralAggregateV<T>;


template <typename RawT>
inline constexpr PodFieldType ClassifyBaseType() noexcept {
  using T = std::remove_cv_t<RawT>;
  if constexpr (kIsStdArrayV<T>) {
    // Only reached for zero-length std::array<U, 0> -> treat as opaque bytes.
    return PodFieldType::kUnknown;
  } else if constexpr (std::is_same_v<T, bool>) {
    return PodFieldType::kBool;
  } else if constexpr (std::is_same_v<T, char>) {
    return PodFieldType::kChar;
  } else if constexpr (std::is_enum_v<T>) {
    return PodFieldType::kEnum;
  } else if constexpr (std::is_floating_point_v<T>) {
    if constexpr (sizeof(T) == 4) return PodFieldType::kFloat32;
    if constexpr (sizeof(T) == 8) return PodFieldType::kFloat64;
    return PodFieldType::kUnknown;
  } else if constexpr (std::is_integral_v<T>) {
    if constexpr (std::is_signed_v<T>) {
      if constexpr (sizeof(T) == 1) return PodFieldType::kInt8;
      if constexpr (sizeof(T) == 2) return PodFieldType::kInt16;
      if constexpr (sizeof(T) == 4) return PodFieldType::kInt32;
      if constexpr (sizeof(T) == 8) return PodFieldType::kInt64;
    } else {
      if constexpr (sizeof(T) == 1) return PodFieldType::kUInt8;
      if constexpr (sizeof(T) == 2) return PodFieldType::kUInt16;
      if constexpr (sizeof(T) == 4) return PodFieldType::kUInt32;
      if constexpr (sizeof(T) == 8) return PodFieldType::kUInt64;
    }
    return PodFieldType::kUnknown;
  } else if constexpr (std::is_class_v<T>) {
    return PodFieldType::kStruct;
  } else {
    return PodFieldType::kUnknown;
  }
}

// =============================================================================
// Exact Aggregate Member Counting (zero brace-elision for C-arrays & structs)
// For trivially-default-constructible aggregates, each empty `{}` consumes
// EXACTLY ONE direct member (scalar, enum, C-array, std::array, or sub-struct)
// without brace elision.
// =============================================================================
// Conversion-only probe used to reject union and pointer slots without
// materializing object values. Copy-initialization of a union/pointer slot
// selects the deleted conversion overload so the requires-expression fails.
struct PodUnionProbe {
  template <typename U>
    requires(!std::is_union_v<std::remove_cv_t<U>> &&
             !std::is_pointer_v<std::remove_cv_t<U>> &&
             !std::is_member_pointer_v<std::remove_cv_t<U>>)
  operator U() const noexcept;

  template <typename U>
    requires(std::is_union_v<std::remove_cv_t<U>> ||
             std::is_pointer_v<std::remove_cv_t<U>> ||
             std::is_member_pointer_v<std::remove_cv_t<U>>)
  operator U() const = delete;
};

template <typename T, std::size_t N>
struct FitsBracedInit : std::false_type {};

template <typename T, std::size_t K, typename = void>
struct PodUnionProbeSlot : std::true_type {};

template <typename T>
struct PodUnionProbeSlot<T, 0>
    : std::bool_constant<requires { T{PodUnionProbe{}}; }> {};

#define CYBER_POD_FITS_N(N, ...)                                               \
  template <typename T>                                                        \
  struct FitsBracedInit<T, N>                                                  \
      : std::bool_constant<requires { T{__VA_ARGS__}; }> {};                   \
  template <typename T>                                                        \
  struct PodUnionProbeSlot<T, N>                                               \
      : std::bool_constant<requires { T{__VA_ARGS__, PodUnionProbe{}}; }> {};

CYBER_POD_FITS_N(1, {})
CYBER_POD_FITS_N(2, {}, {})
CYBER_POD_FITS_N(3, {}, {}, {})
CYBER_POD_FITS_N(4, {}, {}, {}, {})
CYBER_POD_FITS_N(5, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(6, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(7, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(8, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(9, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(10, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(11, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(12, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(13, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(14, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(15, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(16, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(17, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(18, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(19, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(20, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(21, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(22, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(23, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(24, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(25, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(26, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(27, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(28, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(29, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(30, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(31, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(32, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(33, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(34, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(35, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(36, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(37, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(38, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(39, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(40, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(41, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(42, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(43, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(44, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(45, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(46, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(47, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(48, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(49, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(50, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(51, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(52, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(53, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(54, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(55, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(56, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(57, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(58, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(59, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(60, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(61, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(62, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(63, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(64, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
CYBER_POD_FITS_N(65, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})

#undef CYBER_POD_FITS_N

// Binary search for exact field count in [0, 65]. Returns 65 if struct has
// more than kMaxAutoReflectFields (64) direct members.
template <typename T, std::size_t Lo, std::size_t Hi>
inline constexpr std::size_t CountFieldsBinarySearch() noexcept {
  if constexpr (Lo == Hi) {
    return Lo;
  } else {
    constexpr std::size_t Mid = Lo + (Hi - Lo + 1) / 2;
    if constexpr (FitsBracedInit<T, Mid>::value) {
      return CountFieldsBinarySearch<T, Mid, Hi>();
    } else {
      return CountFieldsBinarySearch<T, Lo, Mid - 1>();
    }
  }
}

template <typename T>
inline constexpr std::size_t AggregateFieldCount() noexcept {
  using Clean = std::remove_cv_t<T>;
  if constexpr (!kBasicReflectableAggregateV<Clean>) {
    return 0;
  } else {
    return CountFieldsBinarySearch<Clean, 0, kMaxAutoReflectFields + 1>();
  }
}

template <typename T>
inline constexpr std::size_t StructuralFieldCount() noexcept {
  using Clean = std::remove_cv_t<T>;
  if constexpr (!kStructuralAggregateV<Clean>) {
    return 0;
  } else {
    return CountFieldsBinarySearch<Clean, 0, kMaxAutoReflectFields + 1>();
  }
}

// =============================================================================
// Structured-Binding Tie to Tuple of Const Member Pointers (1..64)
// Using pointers preserves exact C-array types `const E (*)[N]` without decay.
// =============================================================================
template <std::size_t N, typename T>
inline constexpr auto TieAsPtrTuple(const T& obj) noexcept {
  if constexpr (N == 1) {
    const auto& [f0] = obj;
    if constexpr (requires { &f0; }) {
      return std::make_tuple(&f0);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 2) {
    const auto& [f0, f1] = obj;
    if constexpr (requires { &f0; &f1; }) {
      return std::make_tuple(&f0, &f1);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 3) {
    const auto& [f0, f1, f2] = obj;
    if constexpr (requires { &f0; &f1; &f2; }) {
      return std::make_tuple(&f0, &f1, &f2);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 4) {
    const auto& [f0, f1, f2, f3] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 5) {
    const auto& [f0, f1, f2, f3, f4] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 6) {
    const auto& [f0, f1, f2, f3, f4, f5] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 7) {
    const auto& [f0, f1, f2, f3, f4, f5, f6] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 8) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 9) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 10) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 11) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 12) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 13) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 14) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 15) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 16) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 17) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 18) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 19) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 20) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 21) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 22) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 23) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 24) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 25) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 26) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 27) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 28) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 29) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 30) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 31) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 32) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 33) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 34) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 35) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 36) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 37) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 38) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 39) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 40) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 41) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 42) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 43) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 44) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 45) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 46) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 47) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 48) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 49) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 50) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 51) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 52) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 53) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 54) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 55) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 56) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54, f55] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; &f55; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54, &f55);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 57) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54, f55, f56] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; &f55; &f56; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54, &f55, &f56);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 58) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54, f55, f56, f57] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; &f55; &f56; &f57; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54, &f55, &f56, &f57);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 59) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54, f55, f56, f57, f58] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; &f55; &f56; &f57; &f58; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54, &f55, &f56, &f57, &f58);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 60) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54, f55, f56, f57, f58, f59] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; &f55; &f56; &f57; &f58; &f59; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54, &f55, &f56, &f57, &f58, &f59);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 61) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54, f55, f56, f57, f58, f59, f60] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; &f55; &f56; &f57; &f58; &f59; &f60; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54, &f55, &f56, &f57, &f58, &f59, &f60);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 62) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54, f55, f56, f57, f58, f59, f60, f61] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; &f55; &f56; &f57; &f58; &f59; &f60; &f61; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54, &f55, &f56, &f57, &f58, &f59, &f60, &f61);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 63) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54, f55, f56, f57, f58, f59, f60, f61, f62] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; &f55; &f56; &f57; &f58; &f59; &f60; &f61; &f62; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54, &f55, &f56, &f57, &f58, &f59, &f60, &f61, &f62);
    } else {
      return std::tuple<>{};
    }
  } else if constexpr (N == 64) {
    const auto& [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19, f20, f21, f22, f23, f24, f25, f26, f27, f28, f29, f30, f31, f32, f33, f34, f35, f36, f37, f38, f39, f40, f41, f42, f43, f44, f45, f46, f47, f48, f49, f50, f51, f52, f53, f54, f55, f56, f57, f58, f59, f60, f61, f62, f63] = obj;
    if constexpr (requires { &f0; &f1; &f2; &f3; &f4; &f5; &f6; &f7; &f8; &f9; &f10; &f11; &f12; &f13; &f14; &f15; &f16; &f17; &f18; &f19; &f20; &f21; &f22; &f23; &f24; &f25; &f26; &f27; &f28; &f29; &f30; &f31; &f32; &f33; &f34; &f35; &f36; &f37; &f38; &f39; &f40; &f41; &f42; &f43; &f44; &f45; &f46; &f47; &f48; &f49; &f50; &f51; &f52; &f53; &f54; &f55; &f56; &f57; &f58; &f59; &f60; &f61; &f62; &f63; }) {
      return std::make_tuple(&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12, &f13, &f14, &f15, &f16, &f17, &f18, &f19, &f20, &f21, &f22, &f23, &f24, &f25, &f26, &f27, &f28, &f29, &f30, &f31, &f32, &f33, &f34, &f35, &f36, &f37, &f38, &f39, &f40, &f41, &f42, &f43, &f44, &f45, &f46, &f47, &f48, &f49, &f50, &f51, &f52, &f53, &f54, &f55, &f56, &f57, &f58, &f59, &f60, &f61, &f62, &f63);
    } else {
      return std::tuple<>{};
    }
  } else {
    return std::tuple<>{};
  }
}

// =============================================================================
// Low-memory union/pointer containment detection
//
// GCC 11's constexpr std::bit_cast rejects union-containing and pointer-
// containing types, but evaluating it on a full T allocates O(sizeof(T))
// compiler memory (hundreds of MiB for multi-MiB PODs). PodUnionProbeSlot<T,K>
// probes direct slots without materializing object values (specializations are
// generated by CYBER_POD_FITS_N above). Nested member types are then inspected
// recursively through structured-binding member pointers.
// =============================================================================

template <typename T, std::size_t N, std::size_t I>
consteval bool PodAllSlotsUnionFree() {
  if constexpr (I >= N) {
    return true;
  } else if constexpr (!PodUnionProbeSlot<T, I>::value) {
    return false;
  } else {
    return PodAllSlotsUnionFree<T, N, I + 1>();
  }
}

template <typename T>
inline constexpr bool kDirectUnionFreeRawV = []() consteval {
  using Clean = std::remove_cv_t<T>;
  if constexpr (!kStructuralAggregateV<Clean>) {
    return false;
  } else {
    constexpr std::size_t N = StructuralFieldCount<Clean>();
    if constexpr (N < 1 || N > kMaxAutoReflectFields) {
      return true;
    } else {
      return PodAllSlotsUnionFree<Clean, N, 0>();
    }
  }
}();

template <typename T>
struct StdArrayElementType {
  using Type = std::remove_cv_t<T>;
};

template <typename T, std::size_t N>
struct StdArrayElementType<std::array<T, N>> {
  using Type = std::remove_cv_t<T>;
};

template <typename T>
struct ContainsUnionV;

template <typename Tuple, std::size_t... Is>
consteval bool PodTupleFieldsContainUnion(std::index_sequence<Is...>) {
  return (... ||
          ContainsUnionV<std::remove_cv_t<std::remove_pointer_t<
              std::tuple_element_t<Is, Tuple>>>>::value);
}

template <typename T>
struct ContainsUnionV {
  using Clean = std::remove_cv_t<T>;
  static constexpr bool value = []() consteval {
    if constexpr (std::is_union_v<Clean> || std::is_pointer_v<Clean> ||
                  std::is_member_pointer_v<Clean>) {
      return true;
    } else if constexpr (std::is_array_v<Clean>) {
      return ContainsUnionV<std::remove_extent_t<Clean>>::value;
    } else if constexpr (kIsStdArrayV<Clean>) {
      return ContainsUnionV<
          typename StdArrayElementType<Clean>::Type>::value;
    } else if constexpr (kStructuralAggregateV<Clean>) {
      constexpr std::size_t N = StructuralFieldCount<Clean>();
      if constexpr (N < 1 || N > kMaxAutoReflectFields) {
        return false;
      } else if constexpr (!kDirectUnionFreeRawV<Clean>) {
        return true;
      } else if constexpr (!PodAutoReflectEnabled<Clean>::value) {
        return false;
      } else {
        using Tuple =
            decltype(TieAsPtrTuple<N>(std::declval<const Clean&>()));
        if constexpr (std::tuple_size_v<Tuple> != N) {
          return false;
        } else {
          return PodTupleFieldsContainUnion<Tuple>(
              std::make_index_sequence<N>{});
        }
      }
    } else {
      return false;
    }
  }();
};

template <typename T>
inline constexpr bool kUnionFreeOrForcedV = []() consteval {
  using Clean = std::remove_cv_t<T>;
  if constexpr (PodForceAutoReflect<Clean>::value) {
    return true;
  } else {
    return !ContainsUnionV<Clean>::value;
  }
}();

template <typename T>
inline constexpr bool kIsReflectableAggregateV = []() consteval {
  using Clean = std::remove_cv_t<T>;
  if constexpr (!kBasicReflectableAggregateV<Clean>) {
    return false;
  } else {
    return kUnionFreeOrForcedV<Clean>;
  }
}();

template <typename T>
inline constexpr bool kCanAutoReflectV = []() consteval {
  if constexpr (!kIsReflectableAggregateV<T>) {
    return false;
  } else {
    constexpr std::size_t N = AggregateFieldCount<T>();
    if constexpr (N < 1 || N > kMaxAutoReflectFields) {
      return false;
    } else {
      using Tup = decltype(TieAsPtrTuple<N>(std::declval<const T&>()));
      return std::tuple_size_v<Tup> == N;
    }
  }
}();

// A root type is "incomplete" when the root itself is auto-reflectable but a
// nested kStruct member (through any C-array / std::array nesting) cannot be
// reflected further: nested reflection disabled, union/pointer/over-limit
// rejection, or truncation by kMaxReflectDepth. Array ranks beyond
// kMaxPodArrayDimensions are also incomplete. Root opaque types stay false.
template <typename StructT, std::size_t Depth>
consteval bool PodStructHasIncompleteLayout();

template <typename FieldT, std::size_t Depth>
consteval bool PodFieldHasIncompleteLayout() {
  using CleanField = std::remove_cv_t<FieldT>;
  using BaseT = typename ArrayTraits<CleanField>::BaseType;
  constexpr PodFieldType ft = ClassifyBaseType<BaseT>();
  if constexpr (ArrayTraits<CleanField>::kRank > kMaxPodArrayDimensions) {
    return true;
  } else if constexpr (ft == PodFieldType::kStruct) {
    if constexpr (Depth >= kMaxReflectDepth) {
      return true;
    } else {
      return PodStructHasIncompleteLayout<BaseT, Depth + 1>();
    }
  } else {
    return false;
  }
}

template <typename Tuple, std::size_t Depth, std::size_t... Is>
consteval bool PodTupleHasIncompleteLayout(std::index_sequence<Is...>) {
  return (... || PodFieldHasIncompleteLayout<
                   std::remove_cv_t<std::remove_pointer_t<
                       std::tuple_element_t<Is, Tuple>>>,
                   Depth>());
}

template <typename StructT, std::size_t Depth>
consteval bool PodStructHasIncompleteLayout() {
  using Clean = std::remove_cv_t<StructT>;
  if constexpr (!kCanAutoReflectV<Clean>) {
    return true;
  } else {
    constexpr std::size_t N = AggregateFieldCount<Clean>();
    using Tuple = decltype(TieAsPtrTuple<N>(std::declval<const Clean&>()));
    return PodTupleHasIncompleteLayout<Tuple, Depth>(
        std::make_index_sequence<N>{});
  }
}

template <typename T>
inline constexpr bool kHasIncompletePodLayoutV = []() consteval {
  using Clean = std::remove_cv_t<T>;
  if constexpr (!kCanAutoReflectV<Clean>) {
    return false;
  } else {
    constexpr std::size_t N = AggregateFieldCount<Clean>();
    using Tuple = decltype(TieAsPtrTuple<N>(std::declval<const Clean&>()));
    return PodTupleHasIncompleteLayout<Tuple, 0>(
        std::make_index_sequence<N>{});
  }
}();

// =============================================================================
// Compile-Time Member Name & Clean Type Name Extraction via NTTP
// =============================================================================
template <typename T>
extern const T kFakePodObject;

template <auto Ptr>
consteval std::string_view RawMemberPtrSignature() noexcept {
#if defined(__clang__) || defined(__GNUC__)
  return __PRETTY_FUNCTION__;
#elif defined(_MSC_VER)
  return __FUNCSIG__;
#else
  return "";
#endif
}

template <typename T>
consteval std::string_view RawTypeSignature() noexcept {
#if defined(__clang__) || defined(__GNUC__)
  return __PRETTY_FUNCTION__;
#elif defined(_MSC_VER)
  return __FUNCSIG__;
#else
  return "";
#endif
}

// Extracts the trailing unqualified identifier (field name) from GCC / Clang
// `__PRETTY_FUNCTION__` of a member pointer to `kFakePodObject<T>`.
// Example GCC:
//   "... [with auto Ptr = (& ...::kFakePodObject<Foo>.Foo::bar); ...]" -> "bar"
// Example Clang:
//   "... [Ptr = &kFakePodObject<Foo>.bar]" -> "bar"
consteval std::string_view ParseFieldNameFromSig(
    std::string_view sig) noexcept {
  // Trim at the first ';' or ']' after '='.
  const std::size_t eq_pos = sig.find('=');
  if (eq_pos == std::string_view::npos) return "";
  sig.remove_prefix(eq_pos + 1);
  const std::size_t end_pos = sig.find_first_of(";]");
  if (end_pos != std::string_view::npos) {
    sig = sig.substr(0, end_pos);
  }
  while (!sig.empty() &&
         (sig.back() == ' ' || sig.back() == ')' || sig.back() == '}')) {
    sig.remove_suffix(1);
  }
  // Scan backwards over valid C++ identifier characters [A-Za-z0-9_].
  std::size_t start = sig.size();
  while (start > 0) {
    const char c = sig[start - 1];
    const bool is_ident = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || (c == '_');
    if (!is_ident) break;
    --start;
  }
  return sig.substr(start);
}

// Extracts clean type spelling for nested structs / enums from
// `RawTypeSignature<T>()`.
consteval std::string_view ExtractShortTypeName(std::string_view sig) noexcept {
  const std::size_t eq_pos = sig.find('=');
  if (eq_pos == std::string_view::npos) return "";
  sig.remove_prefix(eq_pos + 1);
  while (!sig.empty() && sig.front() == ' ') sig.remove_prefix(1);
  const std::size_t end_pos = sig.find_first_of(";]");
  if (end_pos != std::string_view::npos) {
    sig = sig.substr(0, end_pos);
  }
  while (!sig.empty() && sig.back() == ' ') sig.remove_suffix(1);
  // Strip leading "struct " / "class " / "enum " if present.
  if (sig.starts_with("struct ")) sig.remove_prefix(7);
  if (sig.starts_with("class ")) sig.remove_prefix(6);
  if (sig.starts_with("enum ")) sig.remove_prefix(5);
  return sig;
}

template <typename T, std::size_t I>
consteval std::string_view FieldName() noexcept {
  constexpr std::size_t N = AggregateFieldCount<T>();
  constexpr auto ptrs = TieAsPtrTuple<N>(kFakePodObject<T>);
  return ParseFieldNameFromSig(RawMemberPtrSignature<std::get<I>(ptrs)>());
}

// =============================================================================
// Compile-Time Layout Fingerprint (FNV-1a 64-bit, Compiler-Independent)
// Covers struct size, align, version, and recursively every field's exact
// name, canonical type tag, element size, field size, alignment, and array
// dimensions. Remaps 0 -> 1 so 0 is strictly reserved for legacy wire frames.
// =============================================================================
inline constexpr void MixByte(uint64_t& h, uint8_t b) noexcept {
  h ^= static_cast<uint64_t>(b);
  h *= 1099511628211ull;
}

inline constexpr void MixU64(uint64_t& h, uint64_t v) noexcept {
  for (int i = 0; i < 8; ++i) {
    MixByte(h, static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
  }
}

inline constexpr void MixStr(uint64_t& h, std::string_view sv) noexcept {
  MixU64(h, static_cast<uint64_t>(sv.size()));
  for (char c : sv) {
    MixByte(h, static_cast<uint8_t>(c));
  }
}

// Per-type static sample used only for measured field offsets. Trivial default
// construction requires no writes or reads; function-local static storage is
// zero-initialized and thread-safe without heap allocation.
template <typename T>
const T& GetPodReflectSample() noexcept {
  static T sample;
  return sample;
}

template <typename T, std::size_t Depth>
void MixStructLayout(uint64_t& h) noexcept;

template <typename FieldT, std::size_t Depth>
void MixFieldLayout(uint64_t& h, std::string_view name,
                    uint32_t field_offset) noexcept {
  using CleanField = std::remove_cv_t<FieldT>;
  using BaseT = typename ArrayTraits<CleanField>::BaseType;
  constexpr PodFieldType ft = ClassifyBaseType<BaseT>();

  MixStr(h, name);
  MixByte(h, static_cast<uint8_t>(ft));
  MixU64(h, static_cast<uint64_t>(sizeof(CleanField)));
  MixU64(h, static_cast<uint64_t>(sizeof(BaseT)));
  MixU64(h, static_cast<uint64_t>(alignof(CleanField)));
  MixU64(h, static_cast<uint64_t>(field_offset));

  constexpr auto dims = CollectArrayExtents<CleanField>();
  MixU64(h, static_cast<uint64_t>(dims.size()));
  for (uint32_t d : dims) {
    MixU64(h, static_cast<uint64_t>(d));
  }

  if constexpr (ft == PodFieldType::kEnum) {
    MixByte(h, std::is_signed_v<std::underlying_type_t<BaseT>> ? 1u : 0u);
  } else if constexpr (ft == PodFieldType::kStruct && Depth < kMaxReflectDepth) {
    MixStructLayout<BaseT, Depth + 1>(h);
  }
}

template <typename T, std::size_t Depth, std::size_t... Is>
void MixStructFieldsImpl(uint64_t& h,
                         const T& sample,
                         std::index_sequence<Is...>) noexcept {
  constexpr std::size_t N = sizeof...(Is);
  using PtrTuple = decltype(TieAsPtrTuple<N>(std::declval<const T&>()));
  const auto ptrs = TieAsPtrTuple<N>(sample);
  const auto* base = reinterpret_cast<const uint8_t*>(&sample);
  (MixFieldLayout<std::remove_cv_t<std::remove_pointer_t<
                      std::tuple_element_t<Is, PtrTuple>>>,
                  Depth>(
       h, FieldName<T, Is>(),
       static_cast<uint32_t>(reinterpret_cast<const uint8_t*>(
                                 std::get<Is>(ptrs)) -
                             base)),
   ...);
}

template <typename T, std::size_t Depth>
void MixStructLayout(uint64_t& h) noexcept {
  using Clean = std::remove_cv_t<T>;
  MixU64(h, static_cast<uint64_t>(sizeof(Clean)));
  MixU64(h, static_cast<uint64_t>(alignof(Clean)));
  if constexpr (kCanAutoReflectV<Clean>) {
    constexpr std::size_t N = AggregateFieldCount<Clean>();
    MixU64(h, static_cast<uint64_t>(N));
    const Clean& sample = GetPodReflectSample<Clean>();
    MixStructFieldsImpl<Clean, Depth>(h, sample,
                                      std::make_index_sequence<N>{});
  } else {
    MixU64(h, 0u);
  }
}

// Chain hash remaps 0/UINT64_MAX -> 1; opaque-layout wire marker is
// kPodOpaqueLayoutHash / UINT64_MAX; non-reflectable traits return 0.
template <typename T>
uint64_t ComputePodLayoutHashUncached(uint32_t version) noexcept {
  using Clean = std::remove_cv_t<T>;
  if constexpr (!kCanAutoReflectV<Clean> ||
                kHasIncompletePodLayoutV<Clean>) {
    return 0ull;
  }
  uint64_t h = 14695981039346656037ull;
  MixU64(h, static_cast<uint64_t>(version));
  MixStructLayout<Clean, 0>(h);
  // Both 0 (legacy/unknown) and UINT64_MAX (opaque-layout wire marker) are
  // reserved, so a real reflected fingerprint must never collide with them.
  if (h == 0ull || h == std::numeric_limits<uint64_t>::max()) {
    return 1ull;
  }
  return h;
}

template <typename T>
uint64_t ComputePodLayoutHash(uint32_t version) noexcept {
  using Clean = std::remove_cv_t<T>;
  if constexpr (!kCanAutoReflectV<Clean> ||
                kHasIncompletePodLayoutV<Clean>) {
    return 0ull;
  } else {
    static const uint32_t cached_version = version;
    static const uint64_t cached_hash =
        ComputePodLayoutHashUncached<Clean>(cached_version);
    if (version == cached_version) return cached_hash;
    return ComputePodLayoutHashUncached<Clean>(version);
  }
}

}  // namespace pod_reflect
}  // namespace message
}  // namespace cyber
}  // namespace apollo

// Opt-out macro for exotic standard-layout POD types containing unnamed
// anonymous unions (which C++20 structured bindings cannot decompose).
#define CYBER_DISABLE_POD_AUTO_REFLECT(Type)                                   \
  namespace apollo {                                                           \
  namespace cyber {                                                            \
  namespace message {                                                          \
  template <>                                                                  \
  struct PodAutoReflectEnabled<Type> : std::false_type {};                     \
  }                                                                            \
  }                                                                            \
  }

// Explicit opt-in for named/known-safe union-containing types when the
// conservative GCC11 union probe would otherwise disable auto-reflection.
#define CYBER_ENABLE_POD_AUTO_REFLECT(Type)                                    \
  namespace apollo {                                                           \
  namespace cyber {                                                            \
  namespace message {                                                          \
  template <>                                                                  \
  struct PodForceAutoReflect<Type> : std::true_type {};                        \
  }                                                                            \
  }                                                                            \
  }

#endif  // CYBER_MESSAGE_POD_REFLECTION_H_
