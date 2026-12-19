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

#ifndef CYBER_MESSAGE_POD_TRAITS_H_
#define CYBER_MESSAGE_POD_TRAITS_H_

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>

#include "cyber/message/message_traits.h"
#include "cyber/message/pod_reflection.h"
#include "cyber/transport/backend/transport_backend.h"

namespace apollo {
namespace cyber {
namespace message {

inline constexpr uint32_t kPodWireMagic = 0x504F4431u;  // "POD1"
inline constexpr uint16_t kPodFlagLittleEndian = 0x0001u;
inline constexpr uint16_t kPodFlagBigEndian = 0x0002u;
// Wire `reserved` marker for types whose layout cannot be reflected
// (kLayoutHash == 0). Distinct from legacy frames that leave reserved == 0, so
// a known-layout reader will not treat an opaque frame as its own layout.
// Two opaque types with the same type_hash are indistinguishable on the wire;
// callers still rely on the version field to reject incompatible ABI changes.
inline constexpr uint64_t kPodOpaqueLayoutHash =
    std::numeric_limits<uint64_t>::max();
inline constexpr size_t kMaxPodAlignment = 4096;
inline constexpr size_t kMaxStackPodFallbackBytes = 4096;

inline constexpr uint16_t NativePodEndianFlag() noexcept {
  if constexpr (std::endian::native == std::endian::little) {
    return kPodFlagLittleEndian;
  } else if constexpr (std::endian::native == std::endian::big) {
    return kPodFlagBigEndian;
  } else {
    return 0;
  }
}

// Returns a compiler-canonicalized type signature (including full namespace
// qualification) so distinct types with the same unqualified name cannot
// collide and aliases/qualified spellings produce identical hashes.
template <typename T>
inline constexpr std::string_view CanonicalPodTypeName() noexcept {
#if defined(__clang__) || defined(__GNUC__)
  return __PRETTY_FUNCTION__;
#elif defined(_MSC_VER)
  return __FUNCSIG__;
#else
  return "";
#endif
}

// Compile-time FNV-1a 64-bit schema fingerprint combining canonical type name,
// size, alignment, and user-declared version so ABI/layout mismatches fail fast.
inline constexpr uint64_t PodSchemaHash(std::string_view canonical_name,
                                        size_t size, size_t alignment,
                                        uint32_t version) noexcept {
  uint64_t h = 14695981039346656037ull;
  auto mix_byte = [&h](uint8_t b) {
    h ^= static_cast<uint64_t>(b);
    h *= 1099511628211ull;
  };
  for (char c : canonical_name) {
    mix_byte(static_cast<uint8_t>(c));
  }
  auto mix_u64 = [&](uint64_t v) {
    for (int i = 0; i < 8; ++i) {
      mix_byte(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
    }
  };
  mix_u64(static_cast<uint64_t>(size));
  mix_u64(static_cast<uint64_t>(alignment));
  mix_u64(static_cast<uint64_t>(version));
  return h;
}

// Wire envelope prepended to zero-deserialize POD payloads.
// payload_offset ensures the embedded T starts on an alignof(T) boundary inside
// the SHM buffer without UB, while keeping logical_size == capacity so SHM
// backends (e.g., iceoryx2) stay on the 100% zero-copy PublishLoaned() path.
struct PodWireHeader {
  uint32_t magic;
  uint32_t version;
  uint64_t type_hash;
  uint32_t payload_size;
  uint16_t payload_offset;
  uint16_t flags;
  uint64_t reserved;
};

static_assert(sizeof(PodWireHeader) == 32, "PodWireHeader must be 32 bytes");
static_assert(std::is_trivially_copyable_v<PodWireHeader>);
static_assert(std::is_standard_layout_v<PodWireHeader>);

// Opt-in traits specialization populated by CYBER_DEFINE_POD_MESSAGE(Type, Ver).
// Primary template PodMessageTraits<T> is declared in message_traits.h so
// MessageType<T>() resolves POD names without requiring pod_traits.h.
// Contract: Type MUST NOT contain raw pointers, file descriptors, or process-
// local handles (C++20 traits cannot generically inspect nested pointer fields).

struct PodLayoutResolution {
  uint64_t layout_hash = 0;
  bool usable = false;
};

// Per-type default layout policy. Automatic types stay on the lightweight
// reflection path; CYBER_POD_SCHEMA_CUSTOMIZE specializes this to route
// through the validated manual schema builder in pod_schema.h. Keeping the
// policy separate from PodMessageTraits avoids static-init ordering between the
// traits definition and a later customizer specialization.
template <typename T>
struct PodLayoutPolicy {
  static constexpr bool kCustomized = false;

  static PodLayoutResolution Resolve(uint32_t version) {
    using Clean = std::remove_cv_t<T>;
    PodLayoutResolution out;
    if constexpr (pod_reflect::kHasIncompletePodLayoutV<Clean>) {
      out.usable = false;
      out.layout_hash = 0;
    } else {
      out.usable = true;
      out.layout_hash = pod_reflect::ComputePodLayoutHash<Clean>(version);
    }
    return out;
  }
};

namespace pod_traits_detail {

template <typename T>
inline const PodLayoutResolution& GetPodLayoutResolution() noexcept {
  static const PodLayoutResolution kResolution = []() noexcept {
    try {
      return PodLayoutPolicy<T>::Resolve(PodMessageTraits<T>::kVersion);
    } catch (...) {
      return PodLayoutResolution{};
    }
  }();
  return kResolution;
}

}  // namespace pod_traits_detail

template <typename T>
inline constexpr bool IsPodMessageV =
    PodMessageTraits<T>::enabled && std::is_trivially_copyable_v<T> &&
    std::is_standard_layout_v<T> &&
    std::is_trivially_default_constructible_v<T> && !std::is_empty_v<T> &&
    !std::is_pointer_v<T> && !std::is_member_pointer_v<T> &&
    !std::is_const_v<T> && !std::is_volatile_v<T> &&
    (alignof(T) <= kMaxPodAlignment) &&
    (sizeof(T) <= std::numeric_limits<uint32_t>::max()) &&
    (sizeof(T) <= std::numeric_limits<size_t>::max() - sizeof(PodWireHeader) -
                      (alignof(T) > 1 ? alignof(T) - 1 : 0)) &&
    !HasSerializer<T>::value;

template <typename T>
inline constexpr size_t PodWireAllocSize() noexcept {
  static_assert(IsPodMessageV<T>, "T must be registered as a POD message");
  constexpr size_t kAlignPad = (alignof(T) > 1) ? (alignof(T) - 1) : 0;
  return sizeof(PodWireHeader) + sizeof(T) + kAlignPad;
}

template <typename T>
inline bool ComputeAlignedPodOffset(uint8_t* base, size_t capacity,
                                    size_t* out_offset) noexcept {
  if (base == nullptr || out_offset == nullptr ||
      capacity < PodWireAllocSize<T>()) {
    return false;
  }
  constexpr uintptr_t kAlign = static_cast<uintptr_t>(alignof(T));
  const uintptr_t base_addr = reinterpret_cast<uintptr_t>(base);
  const uintptr_t raw_payload = base_addr + sizeof(PodWireHeader);
  const uintptr_t aligned_addr = (raw_payload + (kAlign - 1)) & ~(kAlign - 1);
  const size_t offset = static_cast<size_t>(aligned_addr - base_addr);
  if (offset > 0xFFFFu || capacity < offset || capacity - offset < sizeof(T)) {
    return false;
  }
  *out_offset = offset;
  return true;
}

template <typename T>
inline void WritePodHeader(uint8_t* base, size_t offset) noexcept {
  PodWireHeader hdr{};
  hdr.magic = kPodWireMagic;
  hdr.version = PodMessageTraits<T>::kVersion;
  hdr.type_hash = PodMessageTraits<T>::kTypeHash;
  hdr.payload_size = static_cast<uint32_t>(sizeof(T));
  hdr.payload_offset = static_cast<uint16_t>(offset);
  hdr.flags = NativePodEndianFlag();
  const uint64_t layout_hash =
      pod_traits_detail::GetPodLayoutResolution<T>().layout_hash;
  hdr.reserved =
      (layout_hash == 0) ? kPodOpaqueLayoutHash : layout_hash;
  std::memcpy(base, &hdr, sizeof(PodWireHeader));
}

// Initializes PodWireHeader and zero-initializes the entire [0, capacity) span
// before placement-constructing T at the aligned offset (preserving pointer
// provenance and preventing SHM info leaks across IPC).
template <typename T>
inline T* InitPodInBuffer(uint8_t* base, size_t capacity) noexcept {
  static_assert(IsPodMessageV<T>, "T must be registered as a POD message");
  if (!pod_traits_detail::GetPodLayoutResolution<T>().usable) {
    return nullptr;
  }
  size_t offset = 0;
  if (!ComputeAlignedPodOffset<T>(base, capacity, &offset)) {
    return nullptr;
  }
  std::memset(base, 0, capacity);
  WritePodHeader<T>(base, offset);
  return ::new (static_cast<void*>(base + offset)) T{};
}

// Writes PodWireHeader + msg directly into [0, capacity), zeroing only the
// non-payload header/padding bytes to avoid redundant full-buffer zero-fills on
// large POD messages.
template <typename T>
inline bool WritePodInBuffer(uint8_t* base, size_t capacity,
                             const T& msg) noexcept {
  static_assert(IsPodMessageV<T>, "T must be registered as a POD message");
  if (!pod_traits_detail::GetPodLayoutResolution<T>().usable) {
    return false;
  }
  size_t offset = 0;
  if (!ComputeAlignedPodOffset<T>(base, capacity, &offset)) {
    return false;
  }
  if (offset > sizeof(PodWireHeader)) {
    std::memset(base + sizeof(PodWireHeader), 0,
                offset - sizeof(PodWireHeader));
  }
  const size_t tail_start = offset + sizeof(T);
  if (capacity > tail_start) {
    std::memset(base + tail_start, 0, capacity - tail_start);
  }
  WritePodHeader<T>(base, offset);
  std::memcpy(base + offset, &msg, sizeof(T));
  return true;
}

template <typename T>
inline const T* StartLifetimeAsConst(const void* p) noexcept {
#if defined(__cpp_lib_start_lifetime_as) && __cpp_lib_start_lifetime_as >= 202207L
  return std::start_lifetime_as<const T>(p);
#else
  // C++20 IPC implicit-lifetime boundary: T is trivially copyable and standard
  // layout; caller guarantees alignment >= alignof(T) and read-only SHM backing.
  return std::launder(reinterpret_cast<const T*>(p));
#endif
}

// Shared wire-header contract for a registered POD type T: magic, native
// endian, version, type hash, payload size and minimum payload offset must
// match T. Legacy frames (reserved == 0) remain compatible with any type.
// kPodOpaqueLayoutHash is accepted only by opaque types (kLayoutHash == 0), and
// opaque types reject known layout fingerprints in the opposite direction.
// For opaque types, wire compatibility still depends on matching kVersion;
// any layout ABI change must bump the version.
template <typename T>
inline bool PodHeaderMatches(const PodWireHeader& hdr) noexcept {
  const auto& resolution = pod_traits_detail::GetPodLayoutResolution<T>();
  if (!resolution.usable) {
    return false;
  }
  if (hdr.magic != kPodWireMagic || hdr.flags != NativePodEndianFlag() ||
      hdr.version != PodMessageTraits<T>::kVersion ||
      hdr.type_hash != PodMessageTraits<T>::kTypeHash ||
      hdr.payload_size != sizeof(T) ||
      hdr.payload_offset < sizeof(PodWireHeader)) {
    return false;
  }
  if (hdr.reserved == 0) {
    return true;
  }
  const uint64_t expected = resolution.layout_hash;
  if (hdr.reserved == kPodOpaqueLayoutHash) {
    return expected == 0;
  }
  if (expected == 0) {
    return false;
  }
  return hdr.reserved == expected;
}

// Validates the wire header, then invokes fn(const T& view, bool zero_copy).
// Aligned payloads (common on iceoryx2 SHM) are viewed zero-copy; unaligned
// payloads copy to an aligned buffer (stack for <= 4 KiB, heap above that).
template <typename T, typename Fn>
inline bool DispatchPodView(const void* data, size_t size, Fn&& fn) {
  static_assert(IsPodMessageV<T>, "T must be registered as a POD message");
  if (data == nullptr || size < sizeof(PodWireHeader)) {
    return false;
  }
  PodWireHeader hdr{};
  std::memcpy(&hdr, data, sizeof(PodWireHeader));
  if (!PodHeaderMatches<T>(hdr)) {
    return false;
  }
  if (size < static_cast<size_t>(hdr.payload_offset) ||
      size - static_cast<size_t>(hdr.payload_offset) < sizeof(T)) {
    return false;
  }

  const uint8_t* payload =
      static_cast<const uint8_t*>(data) + hdr.payload_offset;
  if ((reinterpret_cast<uintptr_t>(payload) % alignof(T)) == 0) {
    fn(*StartLifetimeAsConst<T>(payload), true);
  } else if constexpr (sizeof(T) <= kMaxStackPodFallbackBytes) {
    T aligned_copy;
    std::memcpy(&aligned_copy, payload, sizeof(T));
    fn(aligned_copy, false);
  } else {
    // C++17+ operator new honors over-alignment (up to kMaxPodAlignment) and
    // avoids stack overflow for multi-megabyte POD payloads.
    std::unique_ptr<T> heap_copy(new T);
    std::memcpy(heap_copy.get(), payload, sizeof(T));
    fn(*heap_copy, false);
  }
  return true;
}

// Move-only RAII typed SHM loan for Zero-Deserialize POD messages.
// Dropping an unpublished LoanedPod<T> releases the underlying SHM slot cleanly.
template <typename T>
class LoanedPod {
  static_assert(IsPodMessageV<T>, "T must be registered as a POD message");

 public:
  LoanedPod() = default;
  LoanedPod(transport::LoanedBuffer&& buffer, T* ptr) noexcept
      : buffer_(std::move(buffer)), ptr_(ptr) {
    if (!buffer_.valid() || ptr_ == nullptr) {
      buffer_.reset();
      ptr_ = nullptr;
    }
  }

  LoanedPod(const LoanedPod&) = delete;
  LoanedPod& operator=(const LoanedPod&) = delete;

  LoanedPod(LoanedPod&& other) noexcept
      : buffer_(std::move(other.buffer_)), ptr_(other.ptr_) {
    other.ptr_ = nullptr;
  }

  LoanedPod& operator=(LoanedPod&& other) noexcept {
    if (this != &other) {
      buffer_ = std::move(other.buffer_);
      ptr_ = other.ptr_;
      other.ptr_ = nullptr;
    }
    return *this;
  }

  ~LoanedPod() = default;

  bool valid() const noexcept { return buffer_.valid() && ptr_ != nullptr; }
  explicit operator bool() const noexcept { return valid(); }
  bool is_zero_copy() const noexcept { return buffer_.is_zero_copy(); }

  T* get() noexcept { return ptr_; }
  const T* get() const noexcept { return ptr_; }
  T& operator*() noexcept { return *ptr_; }
  const T& operator*() const noexcept { return *ptr_; }
  T* operator->() noexcept { return ptr_; }
  const T* operator->() const noexcept { return ptr_; }

  void reset() noexcept {
    buffer_.reset();
    ptr_ = nullptr;
  }

  transport::LoanedBuffer ReleaseBuffer() noexcept {
    ptr_ = nullptr;
    return std::move(buffer_);
  }

 private:
  transport::LoanedBuffer buffer_;
  T* ptr_ = nullptr;
};

}  // namespace message
}  // namespace cyber
}  // namespace apollo

// Registers a trivially-copyable, standard-layout struct for CyberRT V11
// zero-deserialize POD transport. Must be invoked at global scope.
// Note: Type must not contain raw pointers or process-local handles.
#define CYBER_DEFINE_POD_MESSAGE(Type, Version)                                \
  namespace apollo {                                                           \
  namespace cyber {                                                            \
  namespace message {                                                          \
  template <>                                                                  \
  struct PodMessageTraits<Type> {                                              \
    static_assert(std::is_trivially_copyable_v<Type>,                          \
                  #Type " must be trivially copyable");                        \
    static_assert(std::is_standard_layout_v<Type>,                             \
                  #Type " must be standard layout");                           \
    static_assert(std::is_trivially_default_constructible_v<Type>,             \
                  #Type " must be trivially default constructible");           \
    static_assert(!std::is_empty_v<Type>, #Type " must not be empty");         \
    static_assert(!std::is_pointer_v<Type> && !std::is_member_pointer_v<Type>, \
                  #Type " must not be a pointer type");                        \
    static_assert(!std::is_const_v<Type> && !std::is_volatile_v<Type>,         \
                  #Type " must be cv-unqualified");                            \
    static_assert(!HasSerializer<Type>::value,                                 \
                  #Type " already defines a CyberRT serializer");              \
    static_assert(alignof(Type) <= kMaxPodAlignment,                           \
                  #Type " alignment exceeds kMaxPodAlignment (4096)");         \
    static_assert(sizeof(Type) <= std::numeric_limits<uint32_t>::max(),        \
                  #Type " size exceeds uint32_t wire limit");                  \
    static_assert(sizeof(Type) <= std::numeric_limits<size_t>::max() -         \
                                      sizeof(PodWireHeader) -                  \
                                      (alignof(Type) > 1 ? alignof(Type) - 1   \
                                                         : 0),                 \
                  #Type " wire allocation overflows size_t");                  \
    static constexpr bool enabled = true;                                      \
    static constexpr uint32_t kVersion = static_cast<uint32_t>(Version);       \
    static constexpr const char* kName = #Type;                                \
    static constexpr uint64_t kTypeHash = PodSchemaHash(                       \
        CanonicalPodTypeName<Type>(), sizeof(Type), alignof(Type),             \
        static_cast<uint32_t>(Version));                                       \
    static inline const uint64_t kLayoutHash =                                 \
        pod_traits_detail::GetPodLayoutResolution<Type>().layout_hash;         \
  };                                                                           \
  }                                                                            \
  }                                                                            \
  }

#endif  // CYBER_MESSAGE_POD_TRAITS_H_
